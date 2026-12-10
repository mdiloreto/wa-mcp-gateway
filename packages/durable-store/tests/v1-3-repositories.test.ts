import { GatewayError, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { openDurableStore, type DurableStore } from '../src/index.js';

const tempDirs: string[] = [];

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function createStore(prefix: string): DurableStore {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return openDurableStore({
    dbPath: path.join(dir, 'broker.db'),
    blobsDir: path.join(dir, 'blobs'),
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('V1.3 durable-store repositories', () => {
  it('persists BrokerKeysRepository keys idempotently as 256-bit hex secrets', () => {
    const store = createStore('wa-ds-v13-keys-');
    try {
      expect(store.brokerKeys.getKey('alias_hmac_key')).toBeNull();
      const first = store.brokerKeys.getOrCreateKey('alias_hmac_key');
      expect(first).toMatch(/^[0-9a-f]{64}$/);
      expect(store.brokerKeys.getOrCreateKey('alias_hmac_key')).toBe(first);
      expect(store.brokerKeys.getKey('alias_hmac_key')).toBe(first);

      const second = store.brokerKeys.getOrCreateKey('other_key');
      expect(second).toMatch(/^[0-9a-f]{64}$/);
      expect(second).not.toBe(first);
    } finally {
      store.close();
    }
  });

  it('records PN<->LID pairs in JidPairsRepository and matches multi-JID / scoped BlacklistsRepository entries', () => {
    const store = createStore('wa-ds-v13-bl-');
    try {
      const now = '2026-12-10T10:00:00.000Z';
      store.accounts.create({
        id: 'acc_1',
        displayName: 'Personal',
        role: 'personal',
        pnJid: '15550000001@s.whatsapp.net',
        lidJid: '10000001@lid',
        now,
      });

      const tok1 = store.tokens.create({
        id: 'tok_1',
        name: 'Agent 1',
        tokenHash: sha256Hex('raw_tok_1'),
        scopes: ['read', 'send:text'],
        accountIds: ['acc_1'],
        permissionTier: 'L3',
        now,
      });
      const tok2 = store.tokens.create({
        id: 'tok_2',
        name: 'Agent 2',
        tokenHash: sha256Hex('raw_tok_2'),
        scopes: ['read', 'send:text'],
        accountIds: ['acc_1'],
        permissionTier: 'L3',
        now,
      });

      const alice = store.aliases.create({
        id: 'als_alice',
        accountId: 'acc_1',
        alias: 'alice',
        jid: '15551112222@s.whatsapp.net',
        altJids: ['22223333@lid'],
        type: 'dm',
        displayName: 'Alice',
        now,
      });
      const bob = store.aliases.create({
        id: 'als_bob',
        accountId: 'acc_1',
        alias: 'bob',
        jid: '15554445555@s.whatsapp.net',
        type: 'dm',
        displayName: 'Bob',
        now,
      });

      // Record Bob's PN<->LID pair in jid_pairs (not yet in bob.altJids!).
      store.jidPairs.recordPair('acc_1', '15554445555:2@s.whatsapp.net', '44445555:0@lid', now);
      expect(
        store.jidPairs.resolveRelatedJids('acc_1', ['44445555@lid']).sort(),
      ).toEqual(['15554445555@s.whatsapp.net', '44445555@lid']);

      // Account-wide 'read' blacklist by aliasId includes Alice's PN + LID altJid.
      const blAlice = store.blacklists.create({
        id: 'blk_alice',
        accountId: 'acc_1',
        aliasId: alice.id,
        scope: 'read',
        reason: 'Private DM',
        now,
      });
      expect(blAlice.jids).toEqual(['15551112222@s.whatsapp.net', '22223333@lid']);

      // Token-specific 'both' blacklist for Bob by PN expands via jid_pairs to Bob's LID.
      const blBobTok1 = store.blacklists.create({
        id: 'blk_bob_tok1',
        accountId: 'acc_1',
        tokenId: tok1.id,
        jids: ['15554445555@s.whatsapp.net'],
        scope: 'both',
        reason: 'Token 1 blocked from Bob',
        now: '2026-12-10T10:01:00.000Z',
      });
      expect(blBobTok1.aliasId).toBe(bob.id);
      expect(blBobTok1.jids).toEqual(['15554445555@s.whatsapp.net', '44445555@lid']);

      // Matching queries:
      // 1. Account-wide check (no tokenId): sees Alice on 'read', NOT on 'write', and NOT tok1's Bob entry.
      expect(
        store.blacklists
          .findActiveMatchingJids('acc_1', ['22223333:9@lid'], 'read')
          .map((e) => e.id),
      ).toEqual(['blk_alice']);
      expect(
        store.blacklists.findActiveMatchingJids('acc_1', ['22223333@lid'], 'write'),
      ).toEqual([]);
      expect(
        store.blacklists.findActiveMatchingJids('acc_1', ['44445555@lid'], 'read'),
      ).toEqual([]);

      // 2. Token-scoped check: tok1 sees BOTH Alice (account-wide) and Bob (token-specific) via LID!
      expect(
        store.blacklists
          .findActiveMatchingJids('acc_1', ['44445555@lid'], 'write', tok1.id)
          .map((e) => e.id),
      ).toEqual(['blk_bob_tok1']);
      expect(
        store.blacklists.findActiveMatchingJids('acc_1', ['44445555@lid'], 'write', tok2.id),
      ).toEqual([]);

      // 3. resolveExcludedAliasIds
      expect([...store.blacklists.resolveExcludedAliasIds('acc_1')].sort()).toEqual(['als_alice']);
      expect([...store.blacklists.resolveExcludedAliasIds('acc_1', tok1.id)].sort()).toEqual([
        'als_alice',
        'als_bob',
      ]);
      expect([...store.blacklists.resolveExcludedAliasIds('acc_1', tok2.id)].sort()).toEqual([
        'als_alice',
      ]);

      // 4. addJidsToEntry + countCreatedSince + revoke
      const extended = store.blacklists.addJidsToEntry('blk_alice', ['99990000:1@lid']);
      expect(extended.jids).toContain('99990000@lid');
      expect(store.blacklists.countCreatedSince('acc_1', '2026-12-10T10:00:00.000Z')).toBe(2);
      expect(store.blacklists.countCreatedSince('acc_1', '2026-12-10T10:00:30.000Z')).toBe(1);

      store.blacklists.revoke('blk_alice', '2026-12-10T10:05:00.000Z');
      expect(store.blacklists.findActiveMatchingJids('acc_1', ['22223333@lid'], 'read')).toEqual(
        [],
      );
      expect(store.blacklists.list({ accountId: 'acc_1', includeRevoked: false })).toHaveLength(1);
      expect(store.blacklists.list({ accountId: 'acc_1', includeRevoked: true })).toHaveLength(2);
    } finally {
      store.close();
    }
  });

  it('enforces ElevationsRepository lifecycle, OutboxRepository elevation debit/refund/rate-limit, ownerApprovedAt, and cancelPendingAndQueuedByToken', () => {
    const store = createStore('wa-ds-v13-elv-');
    try {
      const t0 = '2026-12-10T10:00:00.000Z';
      const t30m = '2026-12-10T10:30:00.000Z';
      store.accounts.create({
        id: 'acc_1',
        displayName: 'Personal',
        role: 'personal',
        policyProfiles: ['mandate-scoped'],
        pnJid: '15550000001@s.whatsapp.net',
        lidJid: '10000001@lid',
        now: t0,
      });

      const tok = store.tokens.create({
        id: 'tok_l4',
        name: 'Elevated Agent',
        tokenHash: sha256Hex('tok_l4'),
        scopes: ['read', 'send:text', 'send:media'],
        accountIds: ['acc_1'],
        permissionTier: 'L4',
        now: t0,
      });
      expect(tok.permissionTier).toBe('L4');

      // Token rotation never inherits permissionTier implicitly.
      const rotated = store.tokens.create({
        id: 'tok_rotated',
        name: 'Rotated Agent',
        tokenHash: sha256Hex('tok_rotated'),
        scopes: ['read'],
        accountIds: ['acc_1'],
        replacesTokenId: tok.id,
        now: t0,
      });
      expect(rotated.principalId).toBe(tok.id);
      expect(rotated.permissionTier).toBeNull();

      // updatePermissionTier works
      const downgraded = store.tokens.updatePermissionTier(rotated.id, 'L1', t0);
      expect(downgraded.permissionTier).toBe('L1');

      const alice = store.aliases.create({
        id: 'als_alice',
        accountId: 'acc_1',
        alias: 'alice',
        jid: '15551112222@s.whatsapp.net',
        type: 'dm',
        displayName: 'Alice',
        now: t0,
      });

      // Validation: TTL < 300s or > 3600s rejected; all_except_blacklist + auto rejected.
      expect(() =>
        store.elevations.create({
          accountId: 'acc_1',
          tokenId: tok.id,
          actions: ['send:text'],
          aliasIds: [alice.id],
          budgetTotal: 2,
          approverAcr: 'phishing_resistant',
          reason: 'Too short',
          expiresAt: '2026-12-10T10:02:00.000Z',
          now: t0,
        }),
      ).toThrow(GatewayError);

      expect(() =>
        store.elevations.create({
          accountId: 'acc_1',
          tokenId: tok.id,
          actions: ['send:text'],
          targetMode: 'all_except_blacklist',
          aliasIds: [],
          approvalMode: 'auto',
          budgetTotal: 2,
          approverAcr: 'phishing_resistant',
          reason: 'Forbidden auto wildcard',
          expiresAt: t30m,
          now: t0,
        }),
      ).toThrow(GatewayError);

      const grant = store.elevations.create({
        id: 'elv_1',
        accountId: 'acc_1',
        tokenId: tok.id,
        actions: ['send:text'],
        targetMode: 'whitelist',
        aliasIds: [alice.id],
        budgetTotal: 2,
        rateLimit: { count: 1, periodSeconds: 60 },
        approvalMode: 'required',
        approverAcr: 'phishing_resistant',
        reason: 'Follow up with Alice',
        expiresAt: t30m,
        now: t0,
      });
      expect(grant.budgetRemaining).toBe(2);

      // Mutual exclusion with mandateId throws ERR_VALIDATION.
      const mandate = store.mandates.create({
        id: 'mnd_1',
        accountId: 'acc_1',
        tokenIds: [tok.id],
        aliasIds: [alice.id],
        actions: ['send:text'],
        budgetTotal: 5,
        expiresAt: '2026-12-20T00:00:00.000Z',
        now: t0,
      });
      expect(() =>
        store.outbox.create({
          accountId: 'acc_1',
          aliasId: alice.id,
          tokenId: tok.id,
          mandateId: mandate.id,
          elevationGrantId: grant.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'idem_both',
          payload: { action: 'send:text', text: 'bad' },
          now: t0,
        }),
      ).toThrow(GatewayError);

      // Creating an elevation outbox item debits elevation budget atomically.
      const obx1 = store.outbox.create({
        id: 'obx_elv_1',
        accountId: 'acc_1',
        aliasId: alice.id,
        tokenId: tok.id,
        elevationGrantId: grant.id,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: 'idem_elv_1',
        payload: { action: 'send:text', text: 'hi 1' },
        now: t0,
      });
      expect(obx1.elevationGrantId).toBe(grant.id);
      expect(obx1.ownerApprovedAt).toBeNull();
      expect(store.elevations.getById(grant.id)?.budgetRemaining).toBe(1);

      // Rolling rate limit (1 per 60s) rejects a second send within 60s.
      expect(() =>
        store.outbox.create({
          id: 'obx_elv_2',
          accountId: 'acc_1',
          aliasId: alice.id,
          tokenId: tok.id,
          elevationGrantId: grant.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'idem_elv_2',
          payload: { action: 'send:text', text: 'hi 2' },
          now: '2026-12-10T10:00:30.000Z',
        }),
      ).toThrow(GatewayError);

      // Approving obx1 records ownerApprovedAt (R9).
      const approved = store.outbox.approve(obx1.id, { now: '2026-12-10T10:01:05.000Z' });
      expect(approved.status).toBe('queued');
      expect(approved.ownerApprovedAt).toBe('2026-12-10T10:01:05.000Z');

      // After 60s window passes, second send succeeds and exhausts elevation budget (0 remaining).
      const obx2 = store.outbox.create({
        id: 'obx_elv_2',
        accountId: 'acc_1',
        aliasId: alice.id,
        tokenId: tok.id,
        elevationGrantId: grant.id,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: 'idem_elv_2',
        payload: { action: 'send:text', text: 'hi 2' },
        now: '2026-12-10T10:01:10.000Z',
      });
      expect(store.elevations.getById(grant.id)?.budgetRemaining).toBe(0);

      // Create a mandate-backed queued row as well, then test cancelPendingAndQueuedByToken (L0 kill-switch).
      const obxMandate = store.outbox.create({
        id: 'obx_mnd_1',
        accountId: 'acc_1',
        aliasId: alice.id,
        tokenId: tok.id,
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'idem_mnd_1',
        payload: { action: 'send:text', text: 'mandate msg' },
        now: '2026-12-10T10:01:15.000Z',
      });
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(4);

      const cancelled = store.outbox.cancelPendingAndQueuedByToken(
        tok.id,
        'policy_reeval',
        '2026-12-10T10:02:00.000Z',
      );
      expect(cancelled.map((c) => c.id)).toEqual([obx1.id, obx2.id, obxMandate.id]);
      expect(store.elevations.getById(grant.id)?.budgetRemaining).toBe(2);
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(5);

      // revokeByAliasId revokes grants referencing alice
      const revokedGrants = store.elevations.revokeByAliasId(
        'acc_1',
        alice.id,
        '2026-12-10T10:03:00.000Z',
      );
      expect(revokedGrants.map((g) => g.id)).toEqual([grant.id]);
      expect(() => store.elevations.debitBudget(grant.id, '2026-12-10T10:03:01.000Z')).toThrow(
        GatewayError,
      );
    } finally {
      store.close();
    }
  });

  it('atomically re-points all 11 references on AliasesRepository.mergeAliases (R6) and supports auto-alias lifecycle + self-chat purge (C2)', () => {
    const store = createStore('wa-ds-v13-merge-');
    try {
      const now = '2026-12-10T10:00:00.000Z';
      store.accounts.create({
        id: 'acc_1',
        displayName: 'Personal',
        role: 'personal',
        readMode: 'all_except_blacklist',
        pnJid: '15550000001@s.whatsapp.net',
        lidJid: '10000001@lid',
        now,
      });

      // Reserved 'auto_' prefix rejected for owner aliases.
      expect(() =>
        store.aliases.create({
          accountId: 'acc_1',
          alias: 'auto_illegal',
          jid: '15559990001@s.whatsapp.net',
          type: 'dm',
          displayName: 'Illegal',
          source: 'owner',
          now,
        }),
      ).toThrow(GatewayError);

      // Auto-aliases allowed with 'auto_' prefix.
      const srcAuto = store.aliases.create({
        id: 'als_auto_src',
        accountId: 'acc_1',
        alias: 'auto_111122223333',
        jid: '77778888@lid',
        type: 'dm',
        displayName: 'auto_111122223333',
        source: 'auto',
        now,
      });
      const targetOwner = store.aliases.create({
        id: 'als_owner_tgt',
        accountId: 'acc_1',
        alias: 'carol',
        jid: '15557778888@s.whatsapp.net',
        type: 'dm',
        displayName: 'Carol',
        source: 'owner',
        now,
      });
      const groupAlias = store.aliases.create({
        id: 'als_group',
        accountId: 'acc_1',
        alias: 'team-chat',
        jid: '120363000001@g.us',
        type: 'group',
        displayName: 'Team Chat',
        source: 'owner',
        now,
      });

      expect(store.aliases.countAutoByAccount('acc_1')).toBe(1);
      expect(store.aliases.countAutoCreatedSince('acc_1', '2026-12-10T09:59:00.000Z')).toBe(1);

      // Seed ALL 11 references pointing to srcAuto!
      const tok = store.tokens.create({
        id: 'tok_merge',
        name: 'Merge Token',
        tokenHash: sha256Hex('tok_merge'),
        scopes: ['read', 'send:text'],
        accountIds: ['acc_1'],
        readAliasIds: [srcAuto.id, groupAlias.id],
        identityAliasIds: [srcAuto.id],
        permissionTier: 'L4',
        now,
      });

      // 1 & 2. messages.alias_id & messages.participant_alias_id
      store.messages.append({
        accountId: 'acc_1',
        aliasId: srcAuto.id,
        messageId: 'MSG_DM_1',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'dm from auto' }),
        now,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: groupAlias.id,
        participantAliasId: srcAuto.id,
        messageId: 'MSG_GRP_1',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'grp msg by auto' }),
        now,
      });

      // 4. outbox.alias_id
      const obx = store.outbox.create({
        id: 'obx_merge',
        accountId: 'acc_1',
        aliasId: srcAuto.id,
        tokenId: tok.id,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: 'idem_merge',
        payload: { action: 'send:text', text: 'hello' },
        now,
      });

      // 5. mandates.alias_ids_json
      const mnd = store.mandates.create({
        id: 'mnd_merge',
        accountId: 'acc_1',
        tokenIds: [tok.id],
        aliasIds: [srcAuto.id],
        actions: ['send:text'],
        budgetTotal: 5,
        expiresAt: '2026-12-20T00:00:00.000Z',
        now,
      });

      // 6. elevation_grants.alias_ids_json
      const elv = store.elevations.create({
        id: 'elv_merge',
        accountId: 'acc_1',
        tokenId: tok.id,
        actions: ['send:text'],
        aliasIds: [srcAuto.id],
        budgetTotal: 3,
        approverAcr: 'phishing_resistant',
        reason: 'Merge test',
        expiresAt: '2026-12-10T10:30:00.000Z',
        now,
      });

      // 9. alias_prune_watermarks
      store.database.db
        .prepare(
          'INSERT INTO alias_prune_watermarks (account_id, alias_id, max_pruned_seq) VALUES (?, ?, ?)',
        )
        .run('acc_1', srcAuto.id, 42);

      // 10. chat_blacklists.alias_id
      const bl = store.blacklists.create({
        id: 'blk_merge',
        accountId: 'acc_1',
        aliasId: srcAuto.id,
        scope: 'write',
        reason: 'Merge bl',
        now,
      });

      // 11. idempotency_records.alias_id
      store.idempotency.execute({
        principalId: tok.principalId,
        accountId: 'acc_1',
        aliasId: srcAuto.id,
        tokenId: tok.id,
        toolName: 'wa_send_text',
        idempotencyKey: 'idem_merge',
        payload: { text: 'hello' },
        now: new Date(now),
        create: () => ({ response: { outboxId: obx.id }, outboxId: obx.id }),
      });

      // Execute atomic merge!
      const merged = store.aliases.mergeAliases('acc_1', srcAuto.id, targetOwner.id, now);
      expect(merged.mergedAlias.id).toBe(targetOwner.id);
      expect(merged.mergedAlias.altJids).toContain('77778888@lid');
      expect(store.aliases.getById(srcAuto.id)).toBeNull();
      expect(store.aliases.getByJid('acc_1', '77778888@lid')?.id).toBe(targetOwner.id);

      // Verify ALL 11 references now point to targetOwner.id!
      expect(store.messages.getByMessageId('acc_1', 'MSG_DM_1')?.aliasId).toBe(targetOwner.id);
      expect(store.messages.getByMessageId('acc_1', 'MSG_GRP_1')?.participantAliasId).toBe(
        targetOwner.id,
      );
      expect(store.outbox.getById(obx.id)?.aliasId).toBe(targetOwner.id);
      expect(store.mandates.getById(mnd.id)?.aliasIds).toEqual([targetOwner.id]);
      expect(store.elevations.getById(elv.id)?.aliasIds).toEqual([targetOwner.id]);
      const reloadedTok = store.tokens.getById(tok.id);
      expect(reloadedTok?.readAliasIds).toEqual([targetOwner.id, groupAlias.id]);
      expect(reloadedTok?.identityAliasIds).toEqual([targetOwner.id]);
      expect(store.messages.getAliasPruneWatermark('acc_1', targetOwner.id)).toBe(42);
      expect(store.messages.getAliasPruneWatermark('acc_1', srcAuto.id)).toBe(0);
      expect(store.blacklists.getById(bl.id)?.aliasId).toBe(targetOwner.id);
      const idemCheck = store.idempotency.check<{ outboxId: string }>({
        principalId: tok.principalId,
        accountId: 'acc_1',
        aliasId: targetOwner.id,
        toolName: 'wa_send_text',
        idempotencyKey: 'idem_merge',
        payload: { text: 'hello' },
        now: new Date(now),
      });
      expect(idemCheck.status).toBe('replay');
      expect(idemCheck.record?.aliasId).toBe(targetOwner.id);

      // Test promoteAutoToOwner & MessagesRepository hideAutoAliases/excludedAliasIds/deleteByAliasIds
      const anotherAuto = store.aliases.create({
        id: 'als_auto_2',
        accountId: 'acc_1',
        alias: 'auto_abcdef012345',
        jid: '15556667777@s.whatsapp.net',
        type: 'dm',
        displayName: 'auto_abcdef012345',
        source: 'auto',
        now,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: anotherAuto.id,
        messageId: 'MSG_AUTO_2',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'auto msg' }),
        now,
      });

      // hideAutoAliases hides anotherAuto's message
      const hiddenAuto = store.messages.listAfterSeq('acc_1', 0, { hideAutoAliases: true });
      expect(hiddenAuto.map((m) => m.messageId)).not.toContain('MSG_AUTO_2');

      // excludedAliasIds hides BOTH direct alias_id AND group participant_alias_id
      const excluded = store.messages.listAfterSeq('acc_1', 0, {
        excludedAliasIds: [targetOwner.id],
      });
      expect(excluded.map((m) => m.messageId)).toEqual(['MSG_AUTO_2']);

      // Promoting auto alias rejects 'auto_' prefix, succeeds with owner name
      expect(() =>
        store.aliases.promoteAutoToOwner(anotherAuto.id, { alias: 'auto_still_bad', now }),
      ).toThrow(GatewayError);
      const promoted = store.aliases.promoteAutoToOwner(anotherAuto.id, {
        alias: 'dave',
        displayName: 'Dave',
        now,
      });
      expect(promoted.source).toBe('owner');
      expect(promoted.alias).toBe('dave');

      // Self-chat collision recovery (C2): setting account lidJid colliding with an auto-alias purges it!
      const selfAuto = store.aliases.create({
        id: 'als_auto_self',
        accountId: 'acc_1',
        alias: 'auto_999988887777',
        jid: '55556666@lid',
        type: 'dm',
        displayName: 'auto_999988887777',
        source: 'auto',
        now,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: selfAuto.id,
        messageId: 'MSG_SELF_AUTO',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'accidental self msg' }),
        now,
      });

      const purgeRes = store.accounts.updateWithSelfChatPurge('acc_1', {
        lidJid: '55556666@lid',
        now,
      });
      expect(purgeRes.account.lidJid).toBe('55556666@lid');
      expect(purgeRes.purgedAutoAliases).toEqual([
        {
          aliasId: selfAuto.id,
          alias: 'auto_999988887777',
          jid: '55556666@lid',
          purgedMessagesCount: 1,
        },
      ]);
      expect(store.aliases.getById(selfAuto.id)).toBeNull();
      expect(store.messages.getByMessageId('acc_1', 'MSG_SELF_AUTO')).toBeNull();

      // Colliding with an OWNER alias still throws ERR_FORBIDDEN_SELF_CHAT!
      expect(() =>
        store.accounts.update('acc_1', { pnJid: '15557778888@s.whatsapp.net', now }),
      ).toThrow(GatewayError);
      try {
        store.accounts.update('acc_1', { pnJid: '15557778888@s.whatsapp.net', now });
      } catch (err) {
        expect((err as GatewayError).code).toBe('ERR_FORBIDDEN_SELF_CHAT');
      }
    } finally {
      store.close();
    }
  });

  it('supports StepUpRepository passkey enrollment, last-factor revoke refusal, PoP challenges (R12), two-phase verified flow (R2), and batch executions (M11)', () => {
    const store = createStore('wa-ds-v13-stepup-');
    try {
      const t0 = new Date('2026-12-10T10:00:00.000Z');
      const totp = store.stepUp.enrollFactor({
        id: 'fac_totp',
        factorType: 'totp',
        label: 'Phone TOTP',
        metadata: { secretBase32: 'JBSWY3DPEHPK3PXP' },
        now: t0.toISOString(),
      });
      expect(store.stepUp.hasActivePasskeyFactor()).toBe(false);

      // Refuses to revoke the last active factor.
      expect(() => store.stepUp.revokeFactor(totp.id, t0.toISOString())).toThrow(GatewayError);
      try {
        store.stepUp.revokeFactor(totp.id, t0.toISOString());
      } catch (err) {
        expect((err as GatewayError).code).toBe('ERR_VALIDATION');
      }

      // Enroll passkey factor -> now revoking TOTP succeeds, then revoking passkey fails!
      const passkey = store.stepUp.enrollFactor({
        id: 'fac_pk',
        factorType: 'passkey',
        label: 'Touch ID',
        metadata: { credentialId: 'cred1', rpId: 'gateway.tailnet.ts.net', signCount: 0 },
        now: t0.toISOString(),
      });
      expect(store.stepUp.hasActivePasskeyFactor()).toBe(true);

      const updatedMeta = store.stepUp.updateFactorMetadata(passkey.id, {
        credentialId: 'cred1',
        rpId: 'gateway.tailnet.ts.net',
        signCount: 1,
      });
      expect(updatedMeta.metadata.signCount).toBe(1);

      const revokedTotp = store.stepUp.revokeFactor(totp.id, t0.toISOString());
      expect(revokedTotp.active).toBe(false);
      expect(revokedTotp.revokedAt).toBe(t0.toISOString());
      expect(() => store.stepUp.revokeFactor(passkey.id, t0.toISOString())).toThrow(GatewayError);

      // Dedicated PoP challenge (R12)
      const spkiHash = sha256Hex('spki_bytes');
      const pop = store.stepUp.createPopChallenge({
        id: 'pop_1',
        publicKeySpkiSha256: spkiHash,
        rpId: 'gateway.tailnet.ts.net',
        now: t0,
      });
      expect(pop.nonce).toMatch(/^[0-9a-f]{64}$/);
      expect(() =>
        store.stepUp.consumePopChallenge({
          id: pop.id,
          expectedPublicKeySpkiSha256: sha256Hex('wrong_spki'),
          now: t0,
        }),
      ).toThrow(GatewayError);
      const consumedPop = store.stepUp.consumePopChallenge({
        id: pop.id,
        expectedPublicKeySpkiSha256: spkiHash,
        expectedRpId: 'gateway.tailnet.ts.net',
        now: t0,
      });
      expect(consumedPop.consumedAt).toBe(t0.toISOString());
      // Replay rejected
      expect(() =>
        store.stepUp.consumePopChallenge({ id: pop.id, now: t0 }),
      ).toThrow(GatewayError);

      // Two-phase passkey approval flow (R2)
      const opHash = sha256Hex('elevation:grant\n{"accountId":"acc_1"}');
      const chg = store.stepUp.createChallenge({
        id: 'chg_r2',
        factorId: passkey.id,
        operation: 'elevation:grant',
        opHash,
        paramsJson: '{"accountId":"acc_1"}',
        now: t0,
      });
      expect(chg.challengeNonce).toMatch(/^[0-9a-f]{32}$/);
      expect(chg.paramsJson).toBe('{"accountId":"acc_1"}');

      // Failed attempt commits attempts=1
      expect(() =>
        store.stepUp.markChallengeVerified({
          challengeId: chg.id,
          expectedOpHash: opHash,
          verified: false,
          acr: 'phishing_resistant',
          now: t0,
        }),
      ).toThrow(GatewayError);
      expect(store.stepUp.getChallengeById(chg.id)?.attempts).toBe(1);

      // Unverified challenge cannot be consumed
      expect(() =>
        store.stepUp.consumeVerifiedChallenge({
          challengeId: chg.id,
          expectedOpHash: opHash,
          now: t0,
        }),
      ).toThrow(GatewayError);

      // Mark verified -> sets verifiedAt, verifiedAcr, verifiedExpiresAt (+60s)
      const t1 = new Date(t0.getTime() + 5000);
      const verified = store.stepUp.markChallengeVerified({
        challengeId: chg.id,
        expectedOpHash: opHash,
        verified: true,
        acr: 'phishing_resistant',
        now: t1,
      });
      expect(verified.verifiedAt).toBe(t1.toISOString());
      expect(verified.verifiedAcr).toBe('phishing_resistant');
      expect(verified.verifiedExpiresAt).toBe(new Date(t1.getTime() + 60_000).toISOString());
      expect(verified.consumedAt).toBeNull();

      // Consume within 60s window succeeds once
      const t2 = new Date(t1.getTime() + 10_000);
      const consumed = store.stepUp.consumeVerifiedChallenge({
        challengeId: chg.id,
        expectedOpHash: opHash,
        now: t2,
      });
      expect(consumed.consumedAt).toBe(t2.toISOString());

      // Replay rejected
      expect(() =>
        store.stepUp.consumeVerifiedChallenge({
          challengeId: chg.id,
          expectedOpHash: opHash,
          now: t2,
        }),
      ).toThrow(GatewayError);

      // Expired verified window rejected
      const chgExp = store.stepUp.createChallenge({
        id: 'chg_r2_exp',
        factorId: passkey.id,
        operation: 'elevation:grant',
        opHash,
        now: t0,
      });
      store.stepUp.markChallengeVerified({
        challengeId: chgExp.id,
        expectedOpHash: opHash,
        verified: true,
        acr: 'phishing_resistant',
        now: t1,
      });
      expect(() =>
        store.stepUp.consumeVerifiedChallenge({
          challengeId: chgExp.id,
          expectedOpHash: opHash,
          now: new Date(t1.getTime() + 61_000),
        }),
      ).toThrow(GatewayError);

      // Batch executions (M11)
      expect(store.stepUp.getBatchExecution('bat_1')).toBeNull();
      const rec = store.stepUp.recordBatchExecution({
        batchId: 'bat_1',
        status: 'committed',
        summary: { operationCount: 3 },
        now: t0.toISOString(),
      });
      expect(rec.batchId).toBe('bat_1');
      expect(store.stepUp.getBatchExecution('bat_1')).toEqual(rec);
      expect(() =>
        store.stepUp.recordBatchExecution({
          batchId: 'bat_1',
          status: 'committed',
          summary: { operationCount: 3 },
        }),
      ).toThrow(GatewayError);
    } finally {
      store.close();
    }
  });

  it('aborts active MessageWaitBus waiters via abortWaitersForToken', async () => {
    const store = createStore('wa-ds-v13-wait-');
    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Test' });
      const waitPromise = store.waitBus.waitForMessages({
        tokenId: 'tok_kill',
        accountId: 'acc_1',
        timeoutMs: 10_000,
      });
      expect(store.waitBus.getActiveWaiterCounts('tok_kill').token).toBe(1);

      const abortedCount = store.waitBus.abortWaitersForToken('tok_kill');
      expect(abortedCount).toBe(1);
      await expect(waitPromise).rejects.toThrow(GatewayError);
      expect(store.waitBus.getActiveWaiterCounts('tok_kill').token).toBe(0);
    } finally {
      store.close();
    }
  });
});
