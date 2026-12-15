import {
  GatewayError,
  MAX_AUTO_ALIASES_PER_ACCOUNT,
  MAX_AUTO_ALIASES_PER_HOUR,
  isFullSyncAlias,
  isHistoryAlias,
  sanitizeUntrustedInboundFields,
} from '@wa-mcp-gateway/core-contracts';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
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
  it('isolates read-only sync aliases from ordinary inbound quotas and hides rows on downgrade', () => {
    const store = createStore('wa-ds-sync-');
    try {
      const accountId = 'acc_1';
      const now = '2026-12-10T10:00:00.000Z';
      store.accounts.create({ id: accountId, displayName: 'Personal', readMode: 'all_except_blacklist' });
      const input = {
        accountId, now, source: 'auto' as const, type: 'dm' as const,
        alias: 'auto_sync_abcdef123456', jid: '15550001234@s.whatsapp.net', displayName: 'Sync',
      };
      expect(() => store.aliases.create(input)).toThrow(GatewayError);
      store.accounts.update(accountId, { readMode: 'full' });
      for (const alias of ['auto_sync_ab', 'Auto_Sync_abcdef123456', 'auto_sync_ABCDEF123456']) {
        expect(() => store.aliases.create({ ...input, alias })).toThrow(GatewayError);
      }
      expect(() => store.aliases.create({ ...input, source: 'owner' })).toThrow(GatewayError);
      expect(() => store.aliases.create({ ...input, allowlisted: true })).toThrow(GatewayError);
      const sync = store.aliases.create(input);
      const ordinary = store.aliases.create({
        ...input, alias: 'auto_abcdef123456', jid: '15550004321@s.whatsapp.net',
      });
      expect(() => store.aliases.update(ordinary.id, { alias: 'auto_sync_000000000000' })).toThrow();
      expect(() => store.aliases.update(sync.id, { alias: 'auto_000000000000' })).toThrow();
      expect(() => store.aliases.update(sync.id, { allowlisted: true })).toThrow();
      expect(store.aliases.countAutoByAccount(accountId)).toBe(1);
      expect(store.aliases.countAutoCreatedSince(accountId, now)).toBe(1);
      expect(store.aliases.listFullSyncAliasIds(accountId)).toEqual(new Set([sync.id]));
      expect(store.aliases.listByAccount(accountId)).toHaveLength(2);
      const message = {
        accountId, aliasId: sync.id, messageId: 'msg_sync', direction: 'inbound' as const,
        timestamp: now, fields: sanitizeUntrustedInboundFields({ text: 'private' }),
      };
      store.messages.append(message);
      expect(store.messages.getByMessageId(accountId, message.messageId)).not.toBeNull();
      store.accounts.update(accountId, { readMode: 'all_except_blacklist' });
      expect(store.messages.getByMessageId(accountId, message.messageId)).toBeNull();
      expect(() => store.messages.append({ ...message, messageId: 'late' })).toThrow(GatewayError);
      expect(store.aliases.listFullSyncAliasIds(accountId)).toEqual(new Set([sync.id]));
      expect(store.aliases.getByName(accountId, sync.alias)?.id).toBe(sync.id);
    } finally {
      store.close();
    }
  });

  it('activates an eligible sync alias for future reads only, counting it against both caps', () => {
    const store = createStore('wa-ds-live-');
    try {
      const accountId = 'acc_1';
      store.accounts.create({ id: accountId, displayName: 'Personal', readMode: 'full' });
      const input = {
        accountId, now: '2001-01-01T00:00:00.000Z', source: 'auto' as const, type: 'dm' as const,
        alias: 'auto_sync_abcdef123456', jid: '15550001234@s.whatsapp.net', displayName: 'Sync',
      };
      const liveName = 'auto_live_abcdef123456';
      for (const alias of [liveName, liveName.toUpperCase(), ' auto_live_xyz']) {
        expect(() => store.aliases.create({ ...input, alias })).toThrow(GatewayError);
      }
      const sync = store.aliases.create(input);
      const activate = () => store.aliases.activateFullSyncAlias(sync.id);
      const message = {
        accountId, aliasId: sync.id, messageId: 'old', direction: 'inbound' as const,
        timestamp: input.now, fields: sanitizeUntrustedInboundFields({ text: 'message' }),
      };
      store.messages.append({ ...message, history: true });
      expect(isHistoryAlias(sync.alias)).toBe(true);
      expect(() => store.aliases.update(sync.id, { alias: liveName })).toThrow(GatewayError);
      expect(activate).toThrow(GatewayError);
      store.accounts.update(accountId, { readMode: 'all_except_blacklist' });
      expect(activate).toThrow(GatewayError);
      store.accounts.update(accountId, {
        pnJid: '15550000001@s.whatsapp.net', lidJid: '10000001@lid', readMode: 'whitelist',
      });
      expect(activate).toThrow(GatewayError);
      store.accounts.update(accountId, { readMode: 'all_except_blacklist' });
      vi.spyOn(store.aliases, 'countAutoByAccount').mockReturnValueOnce(MAX_AUTO_ALIASES_PER_ACCOUNT);
      expect(activate).toThrow(/limit/);
      vi.spyOn(store.aliases, 'countAutoCreatedSince').mockReturnValueOnce(MAX_AUTO_ALIASES_PER_HOUR);
      expect(activate).toThrow(/limit/);
      expect(store.aliases.getById(sync.id)).toEqual(sync);
      const since = new Date().toISOString();
      const live = activate();
      expect(live).toMatchObject({
        id: sync.id, alias: liveName, displayName: liveName, source: 'auto', allowlisted: false,
      });
      expect(isFullSyncAlias(live.alias)).toBe(false);
      expect(isHistoryAlias(live.alias)).toBe(true);
      expect(isHistoryAlias('auto_abcdef123456')).toBe(false);
      expect(activate).toThrow(GatewayError);
      expect(() => store.aliases.update(sync.id, { alias: 'auto_000000000000' })).toThrow();
      expect(() => store.aliases.update(sync.id, { allowlisted: true })).toThrow();
      expect(store.aliases.getByJid(accountId, input.jid)).toEqual(live);
      expect(store.aliases.countAutoByAccount(accountId)).toBe(1);
      expect(store.aliases.countAutoCreatedSince(accountId, since)).toBe(1);
      expect(store.aliases.listFullSyncAliasIds(accountId).size).toBe(0);
      store.messages.append({ ...message, messageId: 'new' });
      expect(store.messages.list({ accountId }).messages.map(m => m.messageId)).toEqual(['new']);
      expect(store.messages.getByMessageId(accountId, 'old')).toBeNull();
      expect(store.messages.hasStoredMessage(accountId, 'old')).toBe(true);
      expect(store.messages.hasStoredMessage('acc_2', 'old')).toBe(false);
      store.accounts.update(accountId, { readMode: 'full' });
      expect(store.messages.getByMessageId(accountId, 'old')?.history).toBe(true);
    } finally {
      vi.restoreAllMocks();
      store.close();
    }
  });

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

  it('refuses nested recordChallengeAttempt inside an outer transaction (#1) and enforces outer expiresAt in consumeVerifiedChallenge (#23)', () => {
    const store = createStore('wa-ds-v13-stepup-hardening-');
    try {
      const t0 = new Date('2026-12-10T10:00:00.000Z');
      const totp = store.stepUp.enrollFactor({
        id: 'fac_totp_1',
        factorType: 'totp',
        label: 'TOTP',
        metadata: { secretBase32: 'JBSWY3DPEHPK3PXP' },
        now: t0.toISOString(),
      });
      const opHash = sha256Hex('token:issue\n{"name":"a"}');
      const ch = store.stepUp.createChallenge({
        id: 'chg_nested_guard',
        factorId: totp.id,
        operation: 'token:issue',
        opHash,
        maxAttempts: 2,
        now: t0,
      });

      // #1: Calling recordChallengeAttempt inside an outer transaction MUST throw immediately
      expect(() =>
        store.database.transaction(() =>
          store.stepUp.recordChallengeAttempt({
            challengeId: ch.id,
            expectedOpHash: opHash,
            verified: false,
            now: t0,
          }),
        ),
      ).toThrow(/must not run inside an outer transaction/i);
      expect(store.stepUp.getChallengeById(ch.id)?.attempts).toBe(0);

      // Top-level failures commit attempt increments & lockout
      expect(() =>
        store.stepUp.recordChallengeAttempt({
          challengeId: ch.id,
          expectedOpHash: opHash,
          verified: false,
          now: t0,
        }),
      ).toThrow(GatewayError);
      expect(store.stepUp.getChallengeById(ch.id)?.attempts).toBe(1);
      expect(store.stepUp.getChallengeById(ch.id)?.invalidatedAt).toBeNull();

      expect(() =>
        store.stepUp.recordChallengeAttempt({
          challengeId: ch.id,
          expectedOpHash: opHash,
          verified: false,
          now: t0,
        }),
      ).toThrow(GatewayError);
      expect(store.stepUp.getChallengeById(ch.id)?.attempts).toBe(2);
      expect(store.stepUp.getChallengeById(ch.id)?.invalidatedAt).toBe(t0.toISOString());

      // #23: consumeVerifiedChallenge rejects when outer expiresAt has passed even if verifiedExpiresAt is still in the future
      const passkey = store.stepUp.enrollFactor({
        id: 'fac_pk_23',
        factorType: 'passkey',
        label: 'Passkey',
        metadata: { credentialId: 'c1', rpId: 'localhost', signCount: 0 },
        now: t0.toISOString(),
      });
      const ch23 = store.stepUp.createChallenge({
        id: 'chg_outer_exp',
        factorId: passkey.id,
        operation: 'elevation:grant',
        opHash,
        ttlMs: 300_000, // expires at t0 + 300s
        now: t0,
      });
      // Verify at t0 + 299s -> verifiedExpiresAt = t0 + 359s (> outer expiresAt)
      store.stepUp.markChallengeVerified({
        challengeId: ch23.id,
        expectedOpHash: opHash,
        verified: true,
        acr: 'phishing_resistant',
        verifiedTtlMs: 60_000,
        now: new Date(t0.getTime() + 299_000),
      });
      // Attempt consume at t0 + 301s: verifiedExpiresAt is still future, but outer expiresAt passed -> MUST fail!
      expect(() =>
        store.stepUp.consumeVerifiedChallenge({
          challengeId: ch23.id,
          expectedOpHash: opHash,
          now: new Date(t0.getTime() + 301_000),
        }),
      ).toThrow(GatewayError);
      expect(store.stepUp.getChallengeById(ch23.id)?.invalidatedAt).not.toBeNull();
    } finally {
      store.close();
    }
  });

  it('purges participant-authored group rows without advancing min_retained_seq (#2, #11), hides unaliased participants via participant_jid (#8), and preserves unscoped cursor parity (#9)', async () => {
    const store = createStore('wa-ds-v13-msg-blacklist-');
    try {
      const now = '2026-12-10T10:00:00.000Z';
      store.accounts.create({ id: 'acc_1', displayName: 'Work', now });
      const alice = store.aliases.create({
        id: 'als_alice',
        accountId: 'acc_1',
        alias: 'alice',
        jid: '15551110001@s.whatsapp.net',
        type: 'dm',
        displayName: 'Alice',
        now,
      });
      const bob = store.aliases.create({
        id: 'als_bob',
        accountId: 'acc_1',
        alias: 'bob',
        jid: '15551110002@s.whatsapp.net',
        type: 'dm',
        displayName: 'Bob',
        now,
      });
      const grp = store.aliases.create({
        id: 'als_grp',
        accountId: 'acc_1',
        alias: 'team',
        jid: '120363000123456@g.us',
        type: 'group',
        displayName: 'Team',
        now,
      });

      // Seed messages: Alice DM (seq 1), Bob DM (seq 2), Group msg from Bob (seq 3),
      // Group msg from unaliased participant Eve (seq 4), Group msg from Alice (seq 5), Bob DM (seq 6)
      const eveJid = '15559990009@s.whatsapp.net';
      const m1 = store.messages.append({
        accountId: 'acc_1',
        aliasId: alice.id,
        messageId: 'M_ALICE_1',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'alice 1' }),
        now,
      }).record;
      store.messages.append({
        accountId: 'acc_1',
        aliasId: bob.id,
        messageId: 'M_BOB_DM_1',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'bob dm' }),
        now,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: grp.id,
        messageId: 'M_GRP_BOB',
        direction: 'inbound',
        participantAliasId: bob.id,
        participantJid: bob.jid,
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'bob in group' }),
        now,
      });
      const eveRecord = store.messages.append({
        accountId: 'acc_1',
        aliasId: grp.id,
        messageId: 'M_GRP_EVE',
        direction: 'inbound',
        participantAliasId: null,
        participantJid: eveJid,
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'eve unaliased in group' }),
        now,
      }).record;
      store.messages.append({
        accountId: 'acc_1',
        aliasId: grp.id,
        messageId: 'M_GRP_ALICE',
        direction: 'inbound',
        participantAliasId: alice.id,
        participantJid: alice.jid,
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'alice in group' }),
        now,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: bob.id,
        messageId: 'M_BOB_DM_2',
        direction: 'inbound',
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'bob dm latest' }),
        now,
      });

      // #8: participant_jid is NEVER exposed in StoredMessageRecord / AgentMessage DTO
      expect('participantJid' in eveRecord).toBe(false);
      expect(store.messages.getParticipantJidByMessageId('acc_1', 'M_GRP_EVE')).toBe(eveJid);

      // #8: Blacklist unaliased Eve by JID -> resolveExcludedJids + excludedParticipantJids hides Eve's historical group message
      store.blacklists.create({
        accountId: 'acc_1',
        jids: [eveJid],
        scope: 'read',
        reason: 'Block unaliased Eve',
        now,
      });
      const excludedJids = store.blacklists.resolveExcludedJids('acc_1', 'read');
      expect(excludedJids).toContain(eveJid);
      const visibleAfterEveBlacklist = store.messages.list({
        accountId: 'acc_1',
        aliasId: grp.id,
        excludedParticipantJids: excludedJids,
      });
      expect(visibleAfterEveBlacklist.messages.map((m) => m.messageId)).toEqual([
        'M_GRP_BOB',
        'M_GRP_ALICE',
      ]);

      // #2 & #11: Blacklist purge of Bob deletes BOTH Bob's DM rows AND Bob's participant-authored group row,
      // records alias_prune_watermarks ONLY for Bob, and does NOT advance min_retained_seq!
      const minRetainedBefore = store.messages.getMinRetainedSeq('acc_1');
      const purgedCount = store.messages.purgeForBlacklist('acc_1', {
        aliasIds: [bob.id],
        participantJids: [bob.jid],
      });
      expect(purgedCount).toBe(3); // M_BOB_DM_1, M_GRP_BOB, M_BOB_DM_2
      expect(store.messages.getByMessageId('acc_1', 'M_GRP_BOB')).toBeNull();
      expect(store.messages.getByMessageId('acc_1', 'M_GRP_ALICE')).not.toBeNull();
      expect(store.messages.getMinRetainedSeq('acc_1')).toBe(minRetainedBefore);
      expect(store.messages.getAliasPruneWatermark('acc_1', bob.id)).toBe(6);
      expect(store.messages.getAliasPruneWatermark('acc_1', grp.id)).toBe(0);

      // Unscoped reader at Alice's cursor (seq 1) does NOT see cursorExpired and does NOT skip Alice's seq 5!
      const afterPurgeUnscoped = store.messages.list({
        accountId: 'acc_1',
        cursor: m1.cursor,
        excludedAliasIds: [bob.id],
        excludedParticipantJids: excludedJids,
      });
      expect(afterPurgeUnscoped.cursorExpired).toBe(false);
      expect(afterPurgeUnscoped.messages.map((m) => m.messageId)).toEqual(['M_GRP_ALICE']);

      // #9 (M4 parity): For an unscoped token, querying blacklisted (and even purged!) alias Bob
      // produces byte-identical list & wait responses to querying nonexistent alias 'als_nonexistent'
      const listBlacklistedNoCursor = store.messages.list({
        accountId: 'acc_1',
        aliasId: bob.id,
        excludedAliasIds: [bob.id],
      });
      const listNonexistentNoCursor = store.messages.list({
        accountId: 'acc_1',
        aliasId: 'als_nonexistent',
        excludedAliasIds: [bob.id],
      });
      expect(JSON.stringify(listBlacklistedNoCursor)).toBe(JSON.stringify(listNonexistentNoCursor));
      expect(listBlacklistedNoCursor.nextCursor).not.toBeNull();

      const listBlacklistedWithCursor = store.messages.list({
        accountId: 'acc_1',
        aliasId: bob.id,
        cursor: m1.cursor,
        excludedAliasIds: [bob.id],
      });
      const listNonexistentWithCursor = store.messages.list({
        accountId: 'acc_1',
        aliasId: 'als_nonexistent',
        cursor: m1.cursor,
        excludedAliasIds: [bob.id],
      });
      expect(JSON.stringify(listBlacklistedWithCursor)).toBe(
        JSON.stringify(listNonexistentWithCursor),
      );
      expect(listBlacklistedWithCursor.cursorExpired).toBe(false);

      const waitBlacklisted = await store.waitBus.waitForMessages({
        tokenId: 'tok_unscoped',
        accountId: 'acc_1',
        aliasId: bob.id,
        excludedAliasIds: [bob.id],
        timeoutMs: 20,
      });
      const waitNonexistent = await store.waitBus.waitForMessages({
        tokenId: 'tok_unscoped',
        accountId: 'acc_1',
        aliasId: 'als_nonexistent',
        excludedAliasIds: [bob.id],
        timeoutMs: 20,
      });
      expect(JSON.stringify(waitBlacklisted)).toBe(JSON.stringify(waitNonexistent));
      expect(waitBlacklisted.cursor).not.toBeNull();

      // #8: MessageWaitBus filters newly arrived unaliased group messages by excludedParticipantJids
      const waitPromise = store.waitBus.waitForMessages({
        tokenId: 'tok_wait_eve',
        accountId: 'acc_1',
        aliasId: grp.id,
        excludedParticipantJids: [eveJid],
        timeoutMs: 500,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: grp.id,
        messageId: 'M_GRP_EVE_LIVE',
        direction: 'inbound',
        participantJid: eveJid,
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'eve live should not wake' }),
        now,
      });
      store.messages.append({
        accountId: 'acc_1',
        aliasId: grp.id,
        messageId: 'M_GRP_ALICE_LIVE',
        direction: 'inbound',
        participantAliasId: alice.id,
        participantJid: alice.jid,
        timestamp: now,
        fields: sanitizeUntrustedInboundFields({ text: 'alice live wakes' }),
        now,
      });
      const waitResult = await waitPromise;
      expect(waitResult.timedOut).toBe(false);
      expect(waitResult.messages.map((m) => m.messageId)).toEqual(['M_GRP_ALICE_LIVE']);
    } finally {
      store.close();
    }
  });

  it('clones active token blacklists & preserves lower permission tiers on rotation (#10, #22), supports fast-path blacklist queries (#37), and validates 295s elevation skew (#15)', () => {
    const store = createStore('wa-ds-v13-rot-blk-');
    try {
      const t0 = '2026-12-10T10:00:00.000Z';
      store.accounts.create({ id: 'acc_1', displayName: 'Work', now: t0 });
      const tokL1 = store.tokens.create({
        id: 'tok_l1',
        name: 'Reader L1',
        tokenHash: sha256Hex('tok_l1'),
        scopes: ['read'],
        accountIds: ['acc_1'],
        permissionTier: 'L1',
        now: t0,
      });

      const activeBlk = store.blacklists.create({
        accountId: 'acc_1',
        tokenId: tokL1.id,
        jids: ['15553334444@s.whatsapp.net'],
        scope: 'both',
        reason: 'Token-scoped deny',
        now: t0,
      });
      const revokedBlk = store.blacklists.create({
        accountId: 'acc_1',
        tokenId: tokL1.id,
        jids: ['15553335555@s.whatsapp.net'],
        scope: 'read',
        reason: 'Revoked deny',
        now: t0,
      });
      store.blacklists.revoke(revokedBlk.id, t0);

      // #37: Indexed fast-path queries match active entries and skip revoked entries
      expect(
        store.blacklists.hasActiveMatchByJids(
          'acc_1',
          ['15553334444@s.whatsapp.net'],
          'read',
          tokL1.id,
        ),
      ).toBe(true);
      expect(
        store.blacklists.findActiveIdsMatchingJids(
          'acc_1',
          ['15553334444@s.whatsapp.net'],
          'write',
          tokL1.id,
        ),
      ).toEqual([activeBlk.id]);
      expect(
        store.blacklists.hasActiveMatchByJids(
          'acc_1',
          ['15553335555@s.whatsapp.net'],
          'read',
          tokL1.id,
        ),
      ).toBe(false);

      // #10 & #22: Rotating tokL1 without permissionTier preserves 'L1' AND clones active token blacklists
      const rotatedL1 = store.tokens.create({
        id: 'tok_l1_v2',
        name: 'Reader L1 v2',
        tokenHash: sha256Hex('tok_l1_v2'),
        scopes: ['read'],
        accountIds: ['acc_1'],
        replacesTokenId: tokL1.id,
        now: t0,
      });
      expect(rotatedL1.principalId).toBe(tokL1.id);
      expect(rotatedL1.permissionTier).toBe('L1');

      const clonedEntries = store.blacklists.list({ accountId: 'acc_1', tokenId: rotatedL1.id });
      expect(clonedEntries).toHaveLength(1);
      expect(clonedEntries[0]?.jids).toEqual(['15553334444@s.whatsapp.net']);
      expect(clonedEntries[0]?.scope).toBe('both');
      expect(
        store.blacklists.hasActiveMatchByJids(
          'acc_1',
          ['15553334444@s.whatsapp.net'],
          'write',
          rotatedL1.id,
        ),
      ).toBe(true);

      // #15: ElevationsRepository.create allows 5s clock skew (295s) and rejects 294s
      const tokL4 = store.tokens.create({
        id: 'tok_l4_skew',
        name: 'Elevated L4',
        tokenHash: sha256Hex('tok_l4_skew'),
        scopes: ['send:text'],
        accountIds: ['acc_1'],
        permissionTier: 'L4',
        now: t0,
      });
      const alice = store.aliases.create({
        id: 'als_skew',
        accountId: 'acc_1',
        alias: 'alice_skew',
        jid: '15557770001@s.whatsapp.net',
        type: 'dm',
        displayName: 'Alice Skew',
        now: t0,
      });
      const t0Ms = Date.parse(t0);
      const skewGrant = store.elevations.create({
        accountId: 'acc_1',
        tokenId: tokL4.id,
        actions: ['send:text'],
        aliasIds: [alice.id],
        budgetTotal: 1,
        approverAcr: 'phishing_resistant',
        reason: '5m skew test',
        expiresAt: new Date(t0Ms + 295 * 1000).toISOString(),
        now: t0,
      });
      expect(skewGrant.budgetTotal).toBe(1);
      expect(() =>
        store.elevations.create({
          accountId: 'acc_1',
          tokenId: tokL4.id,
          actions: ['send:text'],
          aliasIds: [alice.id],
          budgetTotal: 1,
          approverAcr: 'phishing_resistant',
          reason: 'Below 295s skew',
          expiresAt: new Date(t0Ms + 294 * 1000).toISOString(),
          now: t0,
        }),
      ).toThrow(GatewayError);
    } finally {
      store.close();
    }
  });

  it('merges per-alias policies keeping stricter constraints (#12), extends blacklists on alias update/merge (#18), and reserves auto_ case-insensitively & trimmed (#21)', () => {
    const store = createStore('wa-ds-v13-alias-policy-');
    try {
      const now = '2026-12-10T10:00:00.000Z';
      store.accounts.create({
        id: 'acc_1',
        displayName: 'Work',
        pnJid: '15550009999@s.whatsapp.net',
        lidJid: '99990001@lid',
        now,
      });

      // #21: Case-insensitive and trimmed 'auto_' prefix rejected for owner aliases
      for (const badName of ['AUTO_fake', '  auto_padded', 'AuTo_mixed']) {
        expect(() =>
          store.aliases.create({
            accountId: 'acc_1',
            alias: badName,
            jid: '15558880001@s.whatsapp.net',
            type: 'dm',
            displayName: 'Bad',
            source: 'owner',
            now,
          }),
        ).toThrow(GatewayError);
      }

      const target = store.aliases.create({
        id: 'als_target',
        accountId: 'acc_1',
        alias: 'target_contact',
        jid: '15558881111@s.whatsapp.net',
        type: 'dm',
        displayName: 'Target',
        source: 'owner',
        now,
      });
      expect(() =>
        store.aliases.update(target.id, { alias: '  AUTO_renamed', now }),
      ).toThrow(GatewayError);

      // #18: Adding an altJid to a blacklisted alias automatically extends chat_blacklist_jids
      const blk = store.blacklists.create({
        accountId: 'acc_1',
        aliasId: target.id,
        scope: 'both',
        reason: 'Blocked target',
        now,
      });
      store.aliases.update(target.id, { altJids: ['8881111@lid'], now });
      expect(store.blacklists.getById(blk.id)?.jids).toContain('8881111@lid');
      expect(
        store.blacklists.hasActiveMatchByJids('acc_1', ['8881111@lid'], 'read'),
      ).toBe(true);

      // #12 (Case 1: only source has a per-alias policy -> re-pointed to target)
      const src1 = store.aliases.create({
        id: 'als_src_1',
        accountId: 'acc_1',
        alias: 'auto_src1',
        jid: '8882222@lid',
        type: 'dm',
        displayName: 'Src 1',
        source: 'auto',
        now,
      });
      store.policies.upsert({
        accountId: 'acc_1',
        aliasId: src1.id,
        profiles: ['read-only'],
        approvalDefault: 'required',
        quotas: { maxMessagesPerMinute: 5 },
        now,
      });
      store.aliases.mergeAliases('acc_1', src1.id, target.id, now);
      // #18: Merged source JID is also added to target's active blacklist
      expect(store.blacklists.getById(blk.id)?.jids).toContain('8882222@lid');
      const movedPolicy = store.policies.getEffectivePolicy('acc_1', target.id);
      expect(movedPolicy?.aliasId).toBe(target.id);
      expect(movedPolicy?.profiles).toEqual(['read-only']);
      expect(movedPolicy?.quotas.maxMessagesPerMinute).toBe(5);

      // #12 (Case 2: both source and target have per-alias policies -> stricter wins & tighter quotas kept)
      const target2 = store.aliases.create({
        id: 'als_target_2',
        accountId: 'acc_1',
        alias: 'target_two',
        jid: '15558883333@s.whatsapp.net',
        type: 'dm',
        displayName: 'Target 2',
        source: 'owner',
        now,
      });
      const src2 = store.aliases.create({
        id: 'als_src_2',
        accountId: 'acc_1',
        alias: 'auto_src2',
        jid: '8883333@lid',
        type: 'dm',
        displayName: 'Src 2',
        source: 'auto',
        now,
      });
      store.policies.upsert({
        accountId: 'acc_1',
        aliasId: target2.id,
        profiles: ['mandate-scoped'],
        approvalDefault: 'auto',
        quotas: { maxMessagesPerMinute: 20, maxMediaFilesPerToken: 10 },
        now,
      });
      store.policies.upsert({
        accountId: 'acc_1',
        aliasId: src2.id,
        profiles: ['read-only'],
        approvalDefault: 'required',
        quotas: { maxMessagesPerMinute: 3 },
        now,
      });
      store.aliases.mergeAliases('acc_1', src2.id, target2.id, now);
      const mergedStrict = store.policies.getEffectivePolicy('acc_1', target2.id);
      expect(mergedStrict?.aliasId).toBe(target2.id);
      expect(mergedStrict?.profiles).toEqual(['read-only']);
      expect(mergedStrict?.approvalDefault).toBe('required');
      expect(mergedStrict?.quotas).toEqual({
        maxMessagesPerMinute: 3,
        maxMediaFilesPerToken: 10,
      });
      // Source policy row was deleted
      expect(
        store.policies.listByAccount('acc_1').filter((p) => p.aliasId === src2.id),
      ).toHaveLength(0);
    } finally {
      store.close();
    }
  });

  it('round-trips account write axes, token writeCeiling (rotation reset + updateWriteCeiling), and outbox authPath', () => {
    const store = createStore('wa-ds-v6-axes-');
    try {
      const t0 = '2026-12-10T10:00:00.000Z';
      const t1 = '2026-12-10T10:05:00.000Z';

      // New accounts default to the narrow axes.
      const created = store.accounts.create({ id: 'acc_1', displayName: 'Personal', now: t0 });
      expect(created.writeScope).toBe('mandate');
      expect(created.openApproval).toBe('required');
      expect(created.mediaApproval).toBe('required');
      expect(created.sendQuota).toEqual({});

      // Partial updates keep untouched axes at their previous values.
      const stepped = store.accounts.update('acc_1', {
        openApproval: 'elevation',
        mediaApproval: 'auto',
        now: t0,
      });
      expect(stepped.openApproval).toBe('elevation');
      expect(stepped.mediaApproval).toBe('auto');
      expect(stepped.writeScope).toBe('mandate');
      expect(stepped.sendQuota).toEqual({});

      const widened = store.accounts.update('acc_1', {
        writeScope: 'known_chats',
        sendQuota: { perHour: 30 },
        now: t1,
      });
      expect(widened.writeScope).toBe('known_chats');
      expect(widened.sendQuota).toEqual({ perHour: 30 });
      expect(widened.openApproval).toBe('elevation');
      expect(widened.mediaApproval).toBe('auto');

      const reloaded = store.accounts.getById('acc_1');
      expect(reloaded?.writeScope).toBe('known_chats');
      expect(reloaded?.sendQuota).toEqual({ perHour: 30 });
      expect(store.accounts.list()[0]?.openApproval).toBe('elevation');

      // Explicit axes on create round-trip too.
      const explicit = store.accounts.create({
        id: 'acc_2',
        displayName: 'Explicit',
        writeScope: 'none',
        openApproval: 'auto',
        mediaApproval: 'auto',
        sendQuota: { perDay: 10, distinctRecipientsPerDay: 3 },
        now: t0,
      });
      expect(explicit.writeScope).toBe('none');
      expect(explicit.openApproval).toBe('auto');
      expect(explicit.sendQuota).toEqual({ perDay: 10, distinctRecipientsPerDay: 3 });

      // Invalid quota values are rejected by the shared schema normalizer.
      expect(() =>
        store.accounts.update('acc_1', { sendQuota: { perHour: 0 }, now: t1 }),
      ).toThrow(GatewayError);

      // Tokens default to the mandate ceiling and read it back on every read path.
      const tokDefault = store.tokens.create({
        id: 'tok_default',
        name: 'Default Ceiling',
        tokenHash: sha256Hex('tok_default_v6'),
        scopes: ['send:text'],
        accountIds: ['acc_1'],
        now: t0,
      });
      expect(tokDefault.writeCeiling).toBe('mandate');

      const tokKnown = store.tokens.create({
        id: 'tok_known',
        name: 'Known Chats',
        tokenHash: sha256Hex('tok_known_v6'),
        scopes: ['send:text'],
        accountIds: ['acc_1'],
        writeCeiling: 'known_chats',
        now: t0,
      });
      expect(tokKnown.writeCeiling).toBe('known_chats');
      expect(store.tokens.getById('tok_known')?.writeCeiling).toBe('known_chats');
      expect(store.tokens.getByHash(sha256Hex('tok_known_v6'))?.writeCeiling).toBe(
        'known_chats',
      );
      expect(store.tokens.list().find((t) => t.id === 'tok_known')?.writeCeiling).toBe(
        'known_chats',
      );

      // updateWriteCeiling advances updatedAt and persists.
      const raised = store.tokens.updateWriteCeiling(tokDefault.id, 'known_chats', t1);
      expect(raised.writeCeiling).toBe('known_chats');
      expect(raised.updatedAt).toBe(t1);
      expect(store.tokens.getById('tok_default')?.writeCeiling).toBe('known_chats');

      // Rotation never inherits known_chats unless the rotation states a ceiling.
      const rotatedReset = store.tokens.create({
        id: 'tok_known_v2',
        name: 'Known Chats Rotated',
        tokenHash: sha256Hex('tok_known_v2_v6'),
        scopes: ['send:text'],
        accountIds: ['acc_1'],
        replacesTokenId: tokKnown.id,
        now: t1,
      });
      expect(rotatedReset.writeCeiling).toBe('mandate');

      const rotatedExplicit = store.tokens.create({
        id: 'tok_known_v3',
        name: 'Known Chats Rotated Explicit',
        tokenHash: sha256Hex('tok_known_v3_v6'),
        scopes: ['send:text'],
        accountIds: ['acc_1'],
        replacesTokenId: tokKnown.id,
        writeCeiling: 'known_chats',
        now: t1,
      });
      expect(rotatedExplicit.writeCeiling).toBe('known_chats');

      // Outbox auth_path round-trips; absent means NULL.
      const obxOpen = store.outbox.create({
        id: 'obx_open',
        accountId: 'acc_1',
        aliasId: 'als_any',
        tokenId: tokKnown.id,
        authPath: 'open',
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'idem_open_v6',
        payload: { action: 'send:text', text: 'open path' },
        now: t0,
      });
      expect(obxOpen.authPath).toBe('open');
      expect(store.outbox.getById('obx_open')?.authPath).toBe('open');

      const obxMandate = store.outbox.create({
        id: 'obx_mandate_path',
        accountId: 'acc_1',
        aliasId: 'als_any',
        tokenId: tokKnown.id,
        authPath: 'mandate',
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'idem_mandate_path_v6',
        payload: { action: 'send:text', text: 'mandate path' },
        now: t0,
      });
      expect(obxMandate.authPath).toBe('mandate');

      const obxNone = store.outbox.create({
        id: 'obx_none_path',
        accountId: 'acc_1',
        aliasId: 'als_any',
        tokenId: tokKnown.id,
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'idem_none_path_v6',
        payload: { action: 'send:text', text: 'no path' },
        now: t0,
      });
      expect(obxNone.authPath).toBeNull();
      expect(store.outbox.getById('obx_none_path')?.authPath).toBeNull();
      expect(
        store.outbox.list({ accountId: 'acc_1' }).find((o) => o.id === 'obx_open')?.authPath,
      ).toBe('open');
    } finally {
      store.close();
    }
  });

  it('counts account usage across tokens, excluding cancelled/refunded/failed_prewrite rows and rows outside the window or account', () => {
    const store = createStore('wa-ds-v6-quota-');
    try {
      const t0 = '2026-12-10T10:00:00.000Z';
      store.accounts.create({ id: 'acc_q', displayName: 'Quota', now: t0 });
      store.accounts.create({ id: 'acc_other', displayName: 'Other', now: t0 });

      const tokA = store.tokens.create({
        id: 'tok_qa',
        name: 'Quota A',
        tokenHash: sha256Hex('tok_qa_v6'),
        scopes: ['send:text'],
        accountIds: ['acc_q'],
        now: t0,
      });
      const tokB = store.tokens.create({
        id: 'tok_qb',
        name: 'Quota B',
        tokenHash: sha256Hex('tok_qb_v6'),
        scopes: ['send:text'],
        accountIds: ['acc_q'],
        now: t0,
      });

      const alsA = store.aliases.create({
        id: 'als_a',
        accountId: 'acc_q',
        alias: 'quota_a',
        jid: '15551000001@s.whatsapp.net',
        type: 'dm',
        displayName: 'Quota A',
        now: t0,
      });
      const alsB = store.aliases.create({
        id: 'als_b',
        accountId: 'acc_q',
        alias: 'quota_b',
        jid: '15551000002@s.whatsapp.net',
        type: 'dm',
        displayName: 'Quota B',
        now: t0,
      });
      const alsOther = store.aliases.create({
        id: 'als_other',
        accountId: 'acc_other',
        alias: 'other_a',
        jid: '15551000003@s.whatsapp.net',
        type: 'dm',
        displayName: 'Other A',
        now: t0,
      });

      const mkRow = (
        id: string,
        tokenId: string,
        aliasId: string,
        accountId: string,
        now: string,
        authPath?: 'open' | 'mandate',
      ) =>
        store.outbox.create({
          id,
          accountId,
          aliasId,
          tokenId,
          ...(authPath !== undefined ? { authPath } : {}),
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: `idem_${id}`,
          payload: { action: 'send:text', text: `row ${id}` },
          now,
        });

      // Counted rows: cross-token, two distinct aliases.
      const row1 = mkRow('obx_q1', tokA.id, alsA.id, 'acc_q', '2026-12-10T10:05:00.000Z', 'open');
      mkRow('obx_q2', tokB.id, alsA.id, 'acc_q', '2026-12-10T10:06:00.000Z');
      const row3 = mkRow('obx_q3', tokA.id, alsB.id, 'acc_q', '2026-12-10T10:07:00.000Z');

      // Excluded rows inside the window: cancelled, failed_prewrite, refunded.
      const cancelledRow = mkRow(
        'obx_q4',
        tokA.id,
        alsA.id,
        'acc_q',
        '2026-12-10T10:08:00.000Z',
      );
      store.outbox.cancel(cancelledRow.id, { now: '2026-12-10T10:08:30.000Z' });

      const failedRow = mkRow('obx_q5', tokB.id, alsB.id, 'acc_q', '2026-12-10T10:09:00.000Z');
      store.outbox.claim(failedRow.id, { now: '2026-12-10T10:09:30.000Z' });
      store.outbox.recordDispatchOutcome(
        failedRow.id,
        { outcome: 'failed_prewrite', errorCode: 'ERR_VALIDATION' },
        '2026-12-10T10:09:45.000Z',
      );

      const refundedRow = mkRow(
        'obx_q6',
        tokA.id,
        alsB.id,
        'acc_q',
        '2026-12-10T10:11:00.000Z',
      );
      store.database.db
        .prepare('UPDATE outbox SET budget_refunded = 1 WHERE id = ?')
        .run(refundedRow.id);

      // Excluded rows: before the window, exactly at the window start, other account.
      mkRow('obx_q7', tokA.id, alsA.id, 'acc_q', '2026-12-10T09:00:00.000Z');
      mkRow('obx_q8', tokA.id, alsA.id, 'acc_q', t0);
      mkRow('obx_q9', tokA.id, alsOther.id, 'acc_other', '2026-12-10T10:05:00.000Z');

      const windowStart = t0;
      expect(store.outbox.countAccountUsageInWindow('acc_q', windowStart)).toEqual({
        count: 3,
        distinctAliases: 2,
        targetAliasAlreadyCounted: false,
      });
      expect(
        store.outbox.countAccountUsageInWindow('acc_q', windowStart, {
          targetAliasId: alsA.id,
        }),
      ).toEqual({ count: 3, distinctAliases: 2, targetAliasAlreadyCounted: true });
      expect(
        store.outbox.countAccountUsageInWindow('acc_q', windowStart, {
          targetAliasId: 'als_c',
        }),
      ).toEqual({ count: 3, distinctAliases: 2, targetAliasAlreadyCounted: false });

      // Excluding the row being claimed removes it from the count.
      expect(
        store.outbox.countAccountUsageInWindow('acc_q', windowStart, {
          excludeOutboxId: row1.id,
        }),
      ).toEqual({ count: 2, distinctAliases: 2, targetAliasAlreadyCounted: false });
      expect(
        store.outbox.countAccountUsageInWindow('acc_q', windowStart, {
          excludeOutboxId: row3.id,
          targetAliasId: alsB.id,
        }),
      ).toEqual({ count: 2, distinctAliases: 1, targetAliasAlreadyCounted: false });

      // The other account only sees its own row.
      expect(store.outbox.countAccountUsageInWindow('acc_other', windowStart)).toEqual({
        count: 1,
        distinctAliases: 1,
        targetAliasAlreadyCounted: false,
      });
    } finally {
      store.close();
    }
  });
});
