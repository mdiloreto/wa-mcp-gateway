import { isGatewayError, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

function createTestStore() {
  const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-entities-'));
  tempDirs.push(dir);
  const dbPath = path.join(dir, 'broker.db');
  const blobsDir = path.join(dir, 'blobs');
  return { dir, dbPath, blobsDir, store: openDurableStore({ dbPath, blobsDir }) };
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Accounts, aliases, policies, mandates, tokens, step-up, and immutable audit_events', () => {
  it('enforces unique slot bindings, self-chat denial on aliases (PN/LID/device-suffix), and policy profiles', () => {
    const { store } = createTestStore();
    try {
      const acc1 = store.accounts.create({
        id: 'acc_1',
        displayName: 'Primary',
        slotId: 'slot-1',
        pnJid: '15551234567:2@s.whatsapp.net',
        lidJid: '9988776655:4@lid',
      });
      expect(acc1.pnJid).toBe('15551234567@s.whatsapp.net');
      expect(acc1.lidJid).toBe('9988776655@lid');
      expect(acc1.policyProfiles).toEqual(['read-only']);

      // Slot-1 cannot be bound to a second account.
      try {
        store.accounts.create({ id: 'acc_2', displayName: 'Second', slotId: 'slot-1' });
        expect.unreachable('Expected ERR_SLOT_UNAVAILABLE');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_SLOT_UNAVAILABLE').toBe(true);
      }

      // Self-chat JIDs (PN, LID, or device-suffixed) are unconditionally rejected for aliases.
      for (const selfJid of [
        '15551234567@s.whatsapp.net',
        '15551234567:9@s.whatsapp.net',
        '9988776655@lid',
        '9988776655:12@lid',
      ]) {
        try {
          store.aliases.create({
            accountId: 'acc_1',
            alias: 'self',
            jid: selfJid,
            type: 'dm',
            displayName: 'Self',
          });
          expect.unreachable(`Expected ERR_FORBIDDEN_SELF_CHAT for ${selfJid}`);
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_FORBIDDEN_SELF_CHAT').toBe(true);
        }
      }

      const alias = store.aliases.create({
        accountId: 'acc_1',
        alias: 'finance',
        jid: '15559990000:1@s.whatsapp.net',
        type: 'dm',
        displayName: 'Finance Team',
        allowlisted: true,
      });
      expect(alias.jid).toBe('15559990000@s.whatsapp.net');
      expect(alias.allowlisted).toBe(true);

      // Update account policy to composed group-allowlist + mandate-scoped.
      const policy = store.policies.upsert({
        accountId: 'acc_1',
        profiles: ['group-allowlist', 'mandate-scoped'],
        approvalDefault: 'required',
        quotas: { maxMessagesPerMinute: 20 },
      });
      expect(policy.profiles).toEqual(['group-allowlist', 'mandate-scoped']);
      expect(store.accounts.getById('acc_1')?.policyProfiles).toEqual([
        'group-allowlist',
        'mandate-scoped',
      ]);

      // Unbind frees slot-1 for another account.
      store.accounts.unbindSlot('acc_1');
      const acc2 = store.accounts.create({
        id: 'acc_2',
        displayName: 'Second',
        slotId: 'slot-1',
      });
      expect(acc2.slotId).toBe('slot-1');
    } finally {
      store.close();
    }
  });

  it('versions mandates via previous_mandate_id on renewal without ever deleting prior rows', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Work' });
      const t0 = '2026-06-01T00:00:00.000Z';

      const v1 = store.mandates.create({
        accountId: 'acc_1',
        tokenIds: ['tok_a'],
        aliasIds: ['als_1'],
        actions: ['send:text'],
        budgetTotal: 10,
        expiresAt: '2026-07-01T00:00:00.000Z',
        approvalMode: 'required',
        now: t0,
      });
      expect(v1.version).toBe(1);
      expect(v1.previousMandateId).toBeNull();
      expect(v1.budgetRemaining).toBe(10);

      const v2 = store.mandates.renew({
        previousMandateId: v1.id,
        budgetTotal: 25,
        expiresAt: '2026-08-01T00:00:00.000Z',
        approvalMode: 'auto',
        now: t0,
      });
      expect(v2.version).toBe(2);
      expect(v2.previousMandateId).toBe(v1.id);
      expect(v2.budgetTotal).toBe(25);
      expect(v2.budgetRemaining).toBe(25);
      expect(v2.approvalMode).toBe('auto');

      const v3 = store.mandates.renew({
        previousMandateId: v2.id,
        expiresAt: '2026-08-15T00:00:00.000Z',
        now: t0,
      });
      expect(v3.version).toBe(3);
      expect(v3.previousMandateId).toBe(v2.id);

      // All prior mandate rows remain intact in storage.
      expect(store.mandates.getById(v1.id)).not.toBeNull();
      expect(store.mandates.getById(v2.id)).not.toBeNull();
      expect(store.mandates.getById(v3.id)).not.toBeNull();

      const chain = store.mandates.getVersionChain(v3.id);
      expect(chain.map((m) => [m.id, m.version])).toEqual([
        [v1.id, 1],
        [v2.id, 2],
        [v3.id, 3],
      ]);
    } finally {
      store.close();
    }
  });

  it('stores only SHA-256 token hashes and durably taints read-scoped tokens across restarts', () => {
    const { dbPath, blobsDir, store } = createTestStore();
    let readTokenId: string;
    let sendOnlyTokenId: string;

    try {
      // Raw plaintext token is rejected.
      try {
        store.tokens.create({
          name: 'bad',
          tokenHash: 'raw-plaintext-secret-token',
          scopes: ['read'],
          accountIds: ['acc_1'],
        });
        expect.unreachable('Expected ERR_VALIDATION for raw token');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      const readTok = store.tokens.create({
        name: 'reader-sender',
        tokenHash: sha256('secret-token-1'),
        scopes: ['read', 'send:text'],
        accountIds: ['acc_1'],
      });
      expect(readTok.tainted).toBe(true);
      readTokenId = readTok.id;

      const dlTok = store.tokens.create({
        name: 'downloader',
        tokenHash: sha256('secret-token-2'),
        scopes: ['media:download'],
        accountIds: ['acc_1'],
      });
      expect(dlTok.tainted).toBe(true);

      const sendOnlyTok = store.tokens.create({
        name: 'send-only',
        tokenHash: sha256('secret-token-3'),
        scopes: ['send:text'],
        accountIds: ['acc_1'],
      });
      expect(sendOnlyTok.tainted).toBe(false);
      sendOnlyTokenId = sendOnlyTok.id;
    } finally {
      store.close();
    }

    // Reopen database and verify durable taint persisted.
    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.tokens.getById(readTokenId)?.tainted).toBe(true);
      expect(reopened.tokens.getById(sendOnlyTokenId)?.tainted).toBe(false);
      expect(reopened.tokens.markTainted(sendOnlyTokenId).tainted).toBe(true);
    } finally {
      reopened.close();
    }
  });

  it('enforces one-time bootstrap secret, operation-bound step-up op_hash, and 5-attempt lockout', () => {
    const { store } = createTestStore();
    try {
      const secretHash = sha256('one-time-bootstrap-secret');
      store.stepUp.initBootstrapSecretHash(secretHash);
      expect(store.stepUp.hasEnrolledFactor()).toBe(false);

      const factor = store.stepUp.consumeBootstrapAndEnrollFactor({
        presentedSecretHash: secretHash,
        factorType: 'totp',
        label: 'Owner TOTP',
        metadata: { algorithm: 'SHA1', digits: 6 },
      });
      expect(store.stepUp.hasEnrolledFactor()).toBe(true);

      // Replaying bootstrap secret fails with ERR_STEP_UP_INVALID.
      try {
        store.stepUp.consumeBootstrapAndEnrollFactor({
          presentedSecretHash: secretHash,
          factorType: 'passphrase',
          label: 'Replay',
          metadata: {},
        });
        expect.unreachable('Expected bootstrap replay rejection');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_STEP_UP_INVALID').toBe(true);
      }

      // Challenge bound to opA fails and invalidates on cross-op swap to opB.
      const opHashA = sha256('alias.add:{"alias":"a"}');
      const opHashB = sha256('alias.update:{"alias":"b"}');
      const c1 = store.stepUp.createChallenge({
        factorId: factor.id,
        operation: 'alias.add',
        opHash: opHashA,
      });

      try {
        store.stepUp.recordChallengeAttempt({
          challengeId: c1.id,
          expectedOpHash: opHashB,
          verified: true,
        });
        expect.unreachable('Expected op_hash swap failure');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_STEP_UP_INVALID').toBe(true);
      }
      expect(store.stepUp.getChallengeById(c1.id)?.invalidatedAt).not.toBeNull();
      // R3-1: opHash mismatch invalidates challenge but does NOT increment factor failed_attempts!
      expect(store.stepUp.getFactorLockState(factor.id)?.failedAttempts).toBe(0);

      // R3-1: countFactorFailure: false records challenge attempts++ without incrementing factor failed_attempts!
      const cNonSecret = store.stepUp.createChallenge({
        factorId: factor.id,
        operation: 'token.issue',
        opHash: opHashA,
        maxAttempts: 5,
      });
      expect(() =>
        store.stepUp.recordChallengeAttempt({
          challengeId: cNonSecret.id,
          expectedOpHash: opHashA,
          verified: false,
          countFactorFailure: false,
        }),
      ).toThrow();
      expect(store.stepUp.getChallengeById(cNonSecret.id)?.attempts).toBe(1);
      expect(store.stepUp.getFactorLockState(factor.id)?.failedAttempts).toBe(0);

      // 5 wrong secret attempts on c2 bring the cumulative factor failures to 5, triggering durable lockout!
      const c2 = store.stepUp.createChallenge({
        factorId: factor.id,
        operation: 'token.issue',
        opHash: opHashA,
        maxAttempts: 5,
      });
      for (let i = 0; i < 5; i += 1) {
        expect(() =>
          store.stepUp.recordChallengeAttempt({
            challengeId: c2.id,
            expectedOpHash: opHashA,
            verified: false,
          }),
        ).toThrow();
      }
      const lockState = store.stepUp.getFactorLockState(factor.id);
      expect(lockState?.failedAttempts).toBe(5);
      expect(lockState?.lockedUntil).not.toBeNull();

      // Next attempt while locked returns ERR_RATE_LIMITED before evaluating!
      try {
        store.stepUp.recordChallengeAttempt({
          challengeId: c2.id,
          expectedOpHash: opHashA,
          verified: true,
        });
        expect.unreachable('Expected ERR_RATE_LIMITED while factor is locked');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_RATE_LIMITED').toBe(true);
      }

      // R3-1: Quiet-window decay (> 1h past locked_until) resets failed_attempts = 0 before evaluating!
      const lockedUntilMs = Date.parse(lockState?.lockedUntil ?? '');
      const afterQuietWindow = new Date(lockedUntilMs + 3_600_000 + 1000);
      const cDecay = store.stepUp.createChallenge({
        factorId: factor.id,
        operation: 'token.issue',
        opHash: opHashA,
        maxAttempts: 5,
        now: afterQuietWindow,
      });
      expect(() =>
        store.stepUp.recordChallengeAttempt({
          challengeId: cDecay.id,
          expectedOpHash: opHashA,
          verified: false,
          now: afterQuietWindow,
        }),
      ).toThrow();
      expect(store.stepUp.getFactorLockState(factor.id)?.failedAttempts).toBe(1);
      expect(store.stepUp.getFactorLockState(factor.id)?.lockedUntil).toBeNull();

      // R3-1: resetAllFactorLocks() clears failed_attempts / locked_until across all factors!
      const resetCount = store.stepUp.resetAllFactorLocks();
      expect(resetCount).toBe(1);
      expect(store.stepUp.getFactorLockState(factor.id)?.failedAttempts).toBe(0);
      expect(store.stepUp.getFactorLockState(factor.id)?.lockedUntil).toBeNull();

      // On a clean factor, 5 failed attempts on a single challenge also invalidate the challenge itself.
      const factor2 = store.stepUp.enrollFactor({
        factorType: 'passphrase',
        label: 'secondary',
        metadata: { salt: 'xyz' },
      });
      const c3 = store.stepUp.createChallenge({
        factorId: factor2.id,
        operation: 'token.issue',
        opHash: opHashA,
        maxAttempts: 5,
      });
      for (let i = 0; i < 5; i += 1) {
        expect(() =>
          store.stepUp.recordChallengeAttempt({
            challengeId: c3.id,
            expectedOpHash: opHashA,
            verified: false,
          }),
        ).toThrow();
      }
      const locked = store.stepUp.getChallengeById(c3.id);
      expect(locked?.attempts).toBe(5);
      expect(locked?.invalidatedAt).not.toBeNull();

      // R4-A: Below-threshold failures (4 typos, locked_until === NULL) decay back to 0 after 1h quiet window!
      const t0 = new Date('2026-12-10T10:00:00.000Z');
      const totpFactor = store.stepUp.enrollFactor({
        factorType: 'totp',
        label: 'r4a-decay-totp',
        metadata: { secretBase32: 'JBSWY3DPEHPK3PXP' },
      });
      const cTypos = store.stepUp.createChallenge({
        factorId: totpFactor.id,
        operation: 'backup:create',
        opHash: opHashA,
        maxAttempts: 5,
        now: t0,
      });
      for (let i = 0; i < 4; i += 1) {
        expect(() =>
          store.stepUp.recordChallengeAttempt({
            challengeId: cTypos.id,
            expectedOpHash: opHashA,
            verified: false,
            now: t0,
          }),
        ).toThrow();
      }
      expect(store.stepUp.getFactorLockState(totpFactor.id)?.failedAttempts).toBe(4);
      expect(store.stepUp.getFactorLockState(totpFactor.id)?.lockedUntil).toBeNull();

      // Still 4 before 1h quiet window expires
      const beforeHour = t0.getTime() + 3_599_000;
      expect(store.stepUp.decayFactorLockIfExpired(totpFactor.id, beforeHour)?.failedAttempts).toBe(
        4,
      );

      // Decays cleanly to 0 after 1h quiet window
      const afterHour = t0.getTime() + 3_600_000;
      expect(store.stepUp.decayFactorLockIfExpired(totpFactor.id, afterHour)?.failedAttempts).toBe(
        0,
      );
      expect(store.stepUp.getFactorLockState(totpFactor.id)?.failedAttempts).toBe(0);

      // R4-A: Passkey factor NEVER increments failed_attempts or sets locked_until (per-challenge maxAttempts still holds).
      const pkFactor = store.stepUp.enrollFactor({
        factorType: 'passkey',
        label: 'r4a-passkey',
        metadata: { credentialId: 'cred_r4a_repo' },
      });
      const cPk = store.stepUp.createChallenge({
        factorId: pkFactor.id,
        operation: 'backup:create',
        opHash: opHashA,
        maxAttempts: 5,
      });
      for (let i = 0; i < 5; i += 1) {
        expect(() =>
          store.stepUp.markChallengeVerified({
            challengeId: cPk.id,
            expectedOpHash: opHashA,
            verified: false,
            acr: 'phishing_resistant',
          }),
        ).toThrow();
      }
      expect(store.stepUp.getChallengeById(cPk.id)?.attempts).toBe(5);
      expect(store.stepUp.getChallengeById(cPk.id)?.invalidatedAt).not.toBeNull();
      expect(store.stepUp.getFactorLockState(pkFactor.id)?.failedAttempts).toBe(0);
      expect(store.stepUp.getFactorLockState(pkFactor.id)?.lockedUntil).toBeNull();

      // R4-A: OOB challenge (codeHash !== null) NEVER increments failed_attempts on the referenced factor.
      const cOob = store.stepUp.createChallenge({
        factorId: totpFactor.id,
        operation: 'backup:create',
        opHash: opHashA,
        codeHash: sha256('oob-code-hash'),
        maxAttempts: 5,
      });
      for (let i = 0; i < 5; i += 1) {
        expect(() =>
          store.stepUp.recordChallengeAttempt({
            challengeId: cOob.id,
            expectedOpHash: opHashA,
            verified: false,
          }),
        ).toThrow();
      }
      expect(store.stepUp.getChallengeById(cOob.id)?.attempts).toBe(5);
      expect(store.stepUp.getChallengeById(cOob.id)?.invalidatedAt).not.toBeNull();
      expect(store.stepUp.getFactorLockState(totpFactor.id)?.failedAttempts).toBe(0);
      expect(store.stepUp.getFactorLockState(totpFactor.id)?.lockedUntil).toBeNull();
    } finally {
      store.close();
    }
  });

  it('protects audit_events via SQLite UPDATE/DELETE abort triggers, zero FKs, and secret-free metadata', () => {
    const { store } = createTestStore();
    try {
      // Zero foreign keys on audit_events.
      const fks = store.database.db
        .prepare("PRAGMA foreign_key_list('audit_events')")
        .all();
      expect(fks).toHaveLength(0);

      store.accounts.create({ id: 'acc_audit', displayName: 'Audited' });

      const evt = store.audit.append({
        severity: 'info',
        eventType: 'policy_evaluated',
        actorType: 'agent',
        actorId: 'tok_1',
        accountId: 'acc_audit',
        ruleId: 'rule_mandate_check',
        payloadHash: sha256('canonical-payload'),
        metadata: { decision: 'allow', budgetRemaining: 4 },
      });
      expect(evt.seq).toBeGreaterThanOrEqual(1);

      // Reject sensitive/raw message keys in metadata.
      for (const badMeta of [
        { body: 'secret message text' },
        { rawToken: 'tok_raw_secret' },
        { qrPayload: '2@qrdata' },
        { stepUpCode: '123456' },
      ]) {
        try {
          store.audit.append({
            severity: 'info',
            eventType: 'bad_event',
            actorType: 'broker',
            actorId: 'broker',
            metadata: badMeta,
          });
          expect.unreachable('Expected ERR_VALIDATION for sensitive audit metadata');
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
        }
      }

      // Raw SQL UPDATE on audit_events MUST abort via trigger.
      expect(() => {
        store.database.db
          .prepare("UPDATE audit_events SET event_type = 'tampered' WHERE seq = ?")
          .run(evt.seq);
      }).toThrow(/audit_events is immutable/);

      // Raw SQL DELETE on audit_events MUST abort via trigger.
      expect(() => {
        store.database.db.prepare('DELETE FROM audit_events WHERE seq = ?').run(evt.seq);
      }).toThrow(/audit_events is immutable/);

      // Deleting the mutable account row leaves audit_events completely intact.
      store.database.db.prepare('DELETE FROM accounts WHERE id = ?').run('acc_audit');
      const remaining = store.audit.list({ accountId: 'acc_audit' });
      expect(remaining).toHaveLength(1);
      expect(remaining[0]?.eventId).toBe(evt.eventId);
    } finally {
      store.close();
    }
  });

  it('persists token readAliasIds, identityAliasIds, and principalId inheritance via replacesTokenId while rejecting empty arrays', () => {
    const { store } = createTestStore();
    try {
      // Empty readAliasIds / identityAliasIds MUST be rejected fail-closed with ERR_VALIDATION.
      for (const badInput of [
        { readAliasIds: [] as string[] },
        { identityAliasIds: [] as string[] },
        { readAliasIds: ['   '] },
      ]) {
        try {
          store.tokens.create({
            name: 'bad-scope',
            tokenHash: sha256(`bad-${JSON.stringify(badInput)}`),
            scopes: ['read'],
            accountIds: ['acc_1'],
            ...badInput,
          });
          expect.unreachable('Expected ERR_VALIDATION for empty alias scope');
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
        }
      }

      const tok1 = store.tokens.create({
        id: 'tok_v1',
        name: 'Expense Agent v1',
        tokenHash: sha256('secret-v1'),
        scopes: ['read', 'send:text'],
        accountIds: ['acc_1'],
        readAliasIds: ['als_group', 'als_group'],
        identityAliasIds: ['als_alice', 'als_bob'],
      });
      expect(tok1.readAliasIds).toEqual(['als_group']);
      expect(tok1.identityAliasIds).toEqual(['als_alice', 'als_bob']);
      expect(tok1.principalId).toBe('tok_v1');

      // Rotate tok_v1 -> tok_v2 -> tok_v3: principalId stays anchored to tok_v1 across multi-hop rotation.
      const tok2 = store.tokens.create({
        id: 'tok_v2',
        name: 'Expense Agent v2',
        tokenHash: sha256('secret-v2'),
        scopes: ['read', 'send:text'],
        accountIds: ['acc_1'],
        readAliasIds: ['als_group'],
        replacesTokenId: tok1.id,
      });
      expect(tok2.principalId).toBe('tok_v1');
      expect(tok2.identityAliasIds).toBeNull();

      const tok3 = store.tokens.create({
        id: 'tok_v3',
        name: 'Expense Agent v3',
        tokenHash: sha256('secret-v3'),
        scopes: ['read'],
        accountIds: ['acc_1'],
        replacesTokenId: tok2.id,
      });
      expect(tok3.principalId).toBe('tok_v1');

      // Replacing a nonexistent token fails with ERR_NOT_FOUND.
      try {
        store.tokens.create({
          name: 'orphan-replace',
          tokenHash: sha256('secret-orphan'),
          scopes: ['read'],
          accountIds: ['acc_1'],
          replacesTokenId: 'tok_does_not_exist',
        });
        expect.unreachable('Expected ERR_NOT_FOUND');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_NOT_FOUND').toBe(true);
      }

      // Specifying both replacesTokenId and principalId fails with ERR_VALIDATION.
      try {
        store.tokens.create({
          name: 'conflict-principal',
          tokenHash: sha256('secret-conflict'),
          scopes: ['read'],
          accountIds: ['acc_1'],
          replacesTokenId: tok1.id,
          principalId: 'prn_other',
        });
        expect.unreachable('Expected ERR_VALIDATION');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }
    } finally {
      store.close();
    }
  });

  it('enforces DM-only altJids, alias_jid_index uniqueness, fail-closed @lid guard, resolveByJids conflicts, and preserves participant_alias_id on delete', () => {
    const { store } = createTestStore();
    try {
      // Account without lidJid yet (unlinked LID)
      store.accounts.create({
        id: 'acc_unlinked_lid',
        displayName: 'Unlinked LID',
        pnJid: '15550001111@s.whatsapp.net',
        lidJid: null,
      });

      // Adding an @lid altJid before account.lidJid is known MUST fail closed with ERR_ACCOUNT_NOT_LINKED.
      try {
        store.aliases.create({
          accountId: 'acc_unlinked_lid',
          alias: 'alice-early',
          jid: '15552223333@s.whatsapp.net',
          altJids: ['88776655@lid'],
          type: 'dm',
          displayName: 'Alice',
        });
        expect.unreachable('Expected ERR_ACCOUNT_NOT_LINKED for @lid altJid with unknown account LID');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_ACCOUNT_NOT_LINKED').toBe(true);
      }

      // Linked account with known PN + LID
      store.accounts.create({
        id: 'acc_1',
        displayName: 'Linked',
        pnJid: '15550001111@s.whatsapp.net',
        lidJid: '11110000@lid',
      });

      // Group alias MUST reject non-empty altJids with ERR_VALIDATION.
      try {
        store.aliases.create({
          accountId: 'acc_1',
          alias: 'bad-group',
          jid: '120363000111222@g.us',
          altJids: ['22220000@lid'],
          type: 'group',
          displayName: 'Bad Group',
        });
        expect.unreachable('Expected ERR_VALIDATION for group altJids');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // Self-chat denial across altJids (both PN and LID, with device suffixes)
      for (const selfAlt of ['15550001111:5@s.whatsapp.net', '11110000:3@lid']) {
        try {
          store.aliases.create({
            accountId: 'acc_1',
            alias: 'self-alt',
            jid: '15552223333@s.whatsapp.net',
            altJids: [selfAlt],
            type: 'dm',
            displayName: 'Self Alt',
          });
          expect.unreachable(`Expected ERR_FORBIDDEN_SELF_CHAT for altJid ${selfAlt}`);
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_FORBIDDEN_SELF_CHAT').toBe(true);
        }
      }

      // DM alias with primary PN JID + device-suffixed @lid altJid unifies cleanly in alias_jid_index.
      const alice = store.aliases.create({
        id: 'als_alice',
        accountId: 'acc_1',
        alias: 'alice',
        jid: '15552223333:2@s.whatsapp.net',
        altJids: ['22223333:9@lid', '15552223333@s.whatsapp.net'],
        type: 'dm',
        displayName: 'Alice',
        allowlisted: true,
      });
      expect(alice.jid).toBe('15552223333@s.whatsapp.net');
      expect(alice.altJids).toEqual(['22223333@lid']);

      // Both primary and alt JID resolve to the exact same alias via getByJid and resolveByJids.
      expect(store.aliases.getByJid('acc_1', '22223333:4@lid')?.id).toBe('als_alice');
      expect(
        store.aliases.resolveByJids('acc_1', ['999999@lid', '22223333:7@lid']),
      ).toEqual({
        status: 'matched',
        alias: alice,
        matchedJid: '22223333@lid',
      });

      // Second alias claiming Alice's primary OR alt JID MUST fail with ERR_VALIDATION.
      for (const claimedJid of ['15552223333@s.whatsapp.net', '22223333:1@lid']) {
        try {
          store.aliases.create({
            accountId: 'acc_1',
            alias: 'duplicate-claim',
            jid: claimedJid,
            type: 'dm',
            displayName: 'Dup',
          });
          expect.unreachable(`Expected duplicate JID rejection for ${claimedJid}`);
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
        }
      }

      const bob = store.aliases.create({
        id: 'als_bob',
        accountId: 'acc_1',
        alias: 'bob',
        jid: '15554445555@s.whatsapp.net',
        altJids: ['44445555@lid'],
        type: 'dm',
        displayName: 'Bob',
      });

      // resolveByJids returns explicit conflict when two JIDs resolve to different aliases.
      const conflictRes = store.aliases.resolveByJids('acc_1', [
        '15552223333@s.whatsapp.net',
        '44445555@lid',
      ]);
      expect(conflictRes.status).toBe('conflict');
      expect(conflictRes.alias).toBeNull();
      if (conflictRes.status === 'conflict') {
        expect(conflictRes.aliases.map((a) => a.id)).toEqual(['als_alice', 'als_bob']);
      }

      // Updating account self PN/LID to an already-registered alias JID fails closed with ERR_FORBIDDEN_SELF_CHAT.
      try {
        store.accounts.update('acc_1', { lidJid: '44445555@lid' });
        expect.unreachable('Expected ERR_FORBIDDEN_SELF_CHAT when account LID collides with alias_jid_index');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_FORBIDDEN_SELF_CHAT').toBe(true);
      }

      // Updating DM alias to group while it still has altJids fails with ERR_VALIDATION.
      try {
        store.aliases.update(bob.id, { type: 'group' });
        expect.unreachable('Expected ERR_VALIDATION when converting alias with altJids to group');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // Deleting an alias removes alias_jid_index entries while preserving opaque
      // messages.participant_alias_id so read blacklists keep hiding historical group rows (#2).
      const grp = store.aliases.create({
        id: 'als_grp',
        accountId: 'acc_1',
        alias: 'family',
        jid: '120363000999888@g.us',
        type: 'group',
        displayName: 'Family',
      });
      const { record: groupMsg } = store.messages.append({
        accountId: 'acc_1',
        aliasId: grp.id,
        messageId: 'grp-msg-1',
        direction: 'inbound',
        participantAliasId: alice.id,
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'hi from alice' }),
      });
      expect(groupMsg.participantAliasId).toBe(alice.id);

      expect(store.aliases.remove(alice.id)).toBe(true);
      expect(store.aliases.getByJid('acc_1', '22223333@lid')).toBeNull();
      expect(store.messages.getByMessageId('acc_1', 'grp-msg-1')?.participantAliasId).toBe(alice.id);
      expect(store.aliases.getExistingIds('acc_1', [alice.id, bob.id, grp.id])).toEqual(
        new Set([bob.id, grp.id]),
      );
    } finally {
      store.close();
    }
  });

  it('returns the oldest stored message per alias by WhatsApp timestamp for history backfill anchors', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Primary', slotId: 'slot-1' });
      const alias = store.aliases.create({
        accountId: 'acc_1',
        alias: 'finance',
        jid: '15559990000@s.whatsapp.net',
        type: 'dm',
        displayName: 'Finance',
      });
      const other = store.aliases.create({
        accountId: 'acc_1',
        alias: 'other',
        jid: '15559991111@s.whatsapp.net',
        type: 'dm',
        displayName: 'Other',
      });

      expect(store.messages.getOldestForAlias('acc_1', alias.id)).toBeNull();

      store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg-newer',
        direction: 'outbound',
        timestamp: '2026-06-02T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'newer' }),
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg-oldest',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'oldest' }),
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: other.id,
        messageId: 'msg-other',
        direction: 'inbound',
        timestamp: '2026-05-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'other alias' }),
      });

      const oldest = store.messages.getOldestForAlias('acc_1', alias.id);
      expect(oldest?.messageId).toBe('msg-oldest');
      expect(oldest?.direction).toBe('inbound');
      expect(oldest?.timestamp).toBe('2026-06-01T00:00:00.000Z');
    } finally {
      store.close();
    }
  });

  it('getNextNewerForAlias returns nearest newer message, skips excluded messageId, and returns null when none newer', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Account 1' });
      const alias = store.aliases.create({
        accountId: 'acc_1',
        alias: 'partner',
        jid: '15551234567@s.whatsapp.net',
        type: 'dm',
        displayName: 'Partner',
      });
      const other = store.aliases.create({
        accountId: 'acc_1',
        alias: 'other',
        jid: '15559991111@s.whatsapp.net',
        type: 'dm',
        displayName: 'Other',
      });

      store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg-1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'first' }),
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg-2',
        direction: 'outbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'same-ts-second' }),
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg-3',
        direction: 'inbound',
        timestamp: '2026-06-02T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'later' }),
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: other.id,
        messageId: 'msg-other',
        direction: 'inbound',
        timestamp: '2026-06-03T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'other alias' }),
      });

      const afterFirst = store.messages.getNextNewerForAlias(
        'acc_1',
        alias.id,
        '2026-06-01T00:00:00.000Z',
        'msg-1',
      );
      expect(afterFirst?.messageId).toBe('msg-2');

      const afterSecond = store.messages.getNextNewerForAlias(
        'acc_1',
        alias.id,
        '2026-06-01T00:00:00.000Z',
        'msg-2',
      );
      expect(afterSecond?.messageId).toBe('msg-1');

      const afterMid = store.messages.getNextNewerForAlias(
        'acc_1',
        alias.id,
        '2026-06-01T12:00:00.000Z',
        'msg-mid',
      );
      expect(afterMid?.messageId).toBe('msg-3');

      const afterNewest = store.messages.getNextNewerForAlias(
        'acc_1',
        alias.id,
        '2026-06-02T00:00:00.000Z',
        'msg-3',
      );
      expect(afterNewest).toBeNull();
    } finally {
      store.close();
    }
  });
});
