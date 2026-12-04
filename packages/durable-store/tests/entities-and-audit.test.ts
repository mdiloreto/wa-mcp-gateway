import { isGatewayError } from '@wa-mcp-gateway/core-contracts';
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

      const v1 = store.mandates.create({
        accountId: 'acc_1',
        tokenIds: ['tok_a'],
        aliasIds: ['als_1'],
        actions: ['send:text'],
        budgetTotal: 10,
        expiresAt: '2027-01-01T00:00:00.000Z',
        approvalMode: 'required',
      });
      expect(v1.version).toBe(1);
      expect(v1.previousMandateId).toBeNull();
      expect(v1.budgetRemaining).toBe(10);

      const v2 = store.mandates.renew({
        previousMandateId: v1.id,
        budgetTotal: 25,
        expiresAt: '2027-06-01T00:00:00.000Z',
        approvalMode: 'auto',
      });
      expect(v2.version).toBe(2);
      expect(v2.previousMandateId).toBe(v1.id);
      expect(v2.budgetTotal).toBe(25);
      expect(v2.budgetRemaining).toBe(25);
      expect(v2.approvalMode).toBe('auto');

      const v3 = store.mandates.renew({
        previousMandateId: v2.id,
        expiresAt: '2028-01-01T00:00:00.000Z',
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

      // 5 failed attempts lock out and invalidate the challenge.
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
      const locked = store.stepUp.getChallengeById(c2.id);
      expect(locked?.attempts).toBe(5);
      expect(locked?.invalidatedAt).not.toBeNull();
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
});
