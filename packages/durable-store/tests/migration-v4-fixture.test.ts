import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { MIGRATIONS, applyMigrations, openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

const V1_TO_V3_MIGRATIONS = MIGRATIONS.filter((m) => m.version <= 3);

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function seedPopulatedV3Database(dbPath: string): void {
  const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true });
  try {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = FULL;');
    db.exec('PRAGMA foreign_keys = ON;');
    applyMigrations(db, V1_TO_V3_MIGRATIONS);

    const now = '2026-12-09T12:00:00.000Z';
    const expiresAt = '2026-12-09T12:05:00.000Z';

    db.prepare(
      `INSERT INTO accounts (
        id, slot_id, display_name, role, status, self_pn_jid, self_lid_jid,
        disconnect_reason, linked_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'personal', 'connected', ?, ?, NULL, ?, ?, ?)`,
    ).run(
      'acc_v3',
      'slot-1',
      'V3 Personal',
      '15550001111@s.whatsapp.net',
      '10001111@lid',
      now,
      now,
      now,
    );

    db.prepare(
      `INSERT INTO policies (
        id, account_id, alias_id, profiles_json, approval_default, quotas_json, created_at, updated_at
      ) VALUES ('pol_v3', 'acc_v3', NULL, '["mandate-scoped"]', 'required', '{}', ?, ?)`,
    ).run(now, now);

    db.prepare(
      `INSERT INTO aliases (
        alias_id, account_id, alias_name, jid, alt_jids_json, kind, display_name, allowlisted, created_at, updated_at
      ) VALUES ('als_v3', 'acc_v3', 'alice', '15552223333@s.whatsapp.net', '[]', 'dm', 'Alice', 1, ?, ?)`,
    ).run(now, now);

    db.prepare(
      `INSERT INTO alias_jid_index (account_id, jid, alias_id)
       VALUES ('acc_v3', '15552223333@s.whatsapp.net', 'als_v3')`,
    ).run();

    db.prepare(
      `INSERT INTO tokens (
        id, name, token_hash, scopes_json, account_ids_json,
        read_alias_ids_json, identity_alias_ids_json, principal_id,
        tainted, expires_at, revoked_at, created_at, updated_at
      ) VALUES ('tok_v3', 'agent', ?, '["read","send:text"]', '["acc_v3"]', NULL, NULL, 'tok_v3', 1, NULL, NULL, ?, ?)`,
    ).run(sha256Hex('tok_v3_raw'), now, now);

    db.prepare(
      `INSERT INTO mandates (
        id, version, previous_mandate_id, account_id, token_ids_json, alias_ids_json, actions_json,
        budget_total, budget_remaining, expires_at, revoked_at, approval_mode, created_at
      ) VALUES ('mnd_v3', 1, NULL, 'acc_v3', '["tok_v3"]', '["als_v3"]', '["send:text"]', 5, 4, '2026-12-30T00:00:00.000Z', NULL, 'required', ?)`,
    ).run(now);

    db.prepare(
      `INSERT INTO outbox (
        id, account_id, alias_id, token_id, mandate_id, action, status,
        message_id, idempotency_key, payload_json, media_ref, media_sha256,
        approval_reason, cancel_reason, error_code,
        budget_debited, budget_refunded, created_at, updated_at, dispatched_at, claimed_at
      ) VALUES (
        'obx_v3', 'acc_v3', 'als_v3', 'tok_v3', 'mnd_v3', 'send:text', 'pending_approval',
        NULL, 'idem_v3', '{"action":"send:text","text":"hello"}', NULL, NULL,
        'default_policy', NULL, NULL, 1, 0, ?, ?, NULL, NULL
      )`,
    ).run(now, now);

    // Seed LIVE stepup_factors AND LIVE stepup_challenges referencing those factors (C4 regression test!).
    db.prepare(
      `INSERT INTO stepup_factors (id, factor_type, label, metadata_json, active, created_at, revoked_at)
       VALUES ('fac_totp_v3', 'totp', 'Legacy TOTP', '{"secretBase32":"JBSWY3DPEHPK3PXP"}', 1, ?, NULL)`,
    ).run(now);
    db.prepare(
      `INSERT INTO stepup_factors (id, factor_type, label, metadata_json, active, created_at, revoked_at)
       VALUES ('fac_pass_v3', 'passphrase', 'Legacy Passphrase', '{"saltHex":"aa"}', 0, ?, ?)`,
    ).run(now, now);

    db.prepare(
      `INSERT INTO stepup_challenges (
        id, factor_id, operation, op_hash, code_hash,
        attempts, max_attempts, expires_at, consumed_at, invalidated_at, created_at
      ) VALUES ('chg_v3_1', 'fac_totp_v3', 'alias:add', ?, NULL, 1, 5, ?, NULL, NULL, ?)`,
    ).run(sha256Hex('op_v3_1'), expiresAt, now);

    db.prepare(
      `INSERT INTO stepup_challenges (
        id, factor_id, operation, op_hash, code_hash,
        attempts, max_attempts, expires_at, consumed_at, invalidated_at, created_at
      ) VALUES ('chg_v3_2', 'fac_pass_v3', 'token:issue', ?, NULL, 1, 5, ?, ?, NULL, ?)`,
    ).run(sha256Hex('op_v3_2'), expiresAt, now, now);
  } finally {
    db.close();
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('V1.2 (schema v3) -> V1.3 (schema v4) migration fixture (C4 FK-safe stepup_factors rebuild)', () => {
  it('rebuilds stepup_factors with live referencing stepup_challenges, keeps FK integrity and foreign_keys=1, preserves all rows, and enforces v4 constraints', () => {
    const dir = makeTempDir('wa-ds-mig-v4-');
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    seedPopulatedV3Database(dbPath);

    // Verify pre-upgrade state is strictly v3.
    const preCheck = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const preVersions = preCheck
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as { version: number }[];
      expect(preVersions).toEqual([{ version: 1 }, { version: 2 }, { version: 3 }]);
    } finally {
      preCheck.close();
    }

    // Upgrade via openDurableStore -> runs migration v4 with requiresForeignKeysOff: true.
    const store = openDurableStore({ dbPath, blobsDir });
    try {
      const applied = store.database.getAppliedMigrations();
      expect(applied.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(applied[3]?.name).toBe('v4_permission_hierarchy_and_passkey_stepup');
      expect(applied[4]?.name).toBe('v5_stepup_factor_lockout_and_compat');

      // 1. PRAGMA foreign_keys MUST be re-enabled (1) and PRAGMA foreign_key_check MUST be empty.
      expect(store.getPragmaStatus().foreignKeys).toBe(1);
      expect(store.database.db.prepare('PRAGMA foreign_key_check').all()).toEqual([]);

      // 2. Existing stepup_factors and stepup_challenges rows are intact, NO acr column exists,
      // and messages.participant_jid + index exist (#8).
      const factorCols = store.database.db
        .prepare('PRAGMA table_info(stepup_factors)')
        .all() as { name: string }[];
      expect(factorCols.map((c) => c.name)).not.toContain('acr');

      const messageCols = store.database.db
        .prepare('PRAGMA table_info(messages)')
        .all() as { name: string }[];
      expect(messageCols.map((c) => c.name)).toContain('participant_jid');

      const messageIndexes = store.database.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'messages'")
        .all() as { name: string }[];
      expect(messageIndexes.map((i) => i.name)).toContain('idx_messages_account_participant_jid');

      const factors = store.stepUp.listAllFactors();
      expect(factors.map((f) => [f.id, f.factorType, f.active])).toEqual([
        ['fac_totp_v3', 'totp', true],
        ['fac_pass_v3', 'passphrase', false],
      ]);

      const chg1 = store.stepUp.getChallengeById('chg_v3_1');
      expect(chg1).not.toBeNull();
      expect(chg1?.factorId).toBe('fac_totp_v3');
      expect(chg1?.attempts).toBe(1);
      expect(chg1?.challengeNonce).toBeNull();
      expect(chg1?.paramsJson).toBeNull();
      expect(chg1?.verifiedAt).toBeNull();
      expect(chg1?.verifiedAcr).toBeNull();
      expect(chg1?.verifiedExpiresAt).toBeNull();

      // 3. New passkey factor + new stepup_challenges rows succeed AND FK enforcement works!
      const passkeyFactor = store.stepUp.enrollFactor({
        id: 'fac_passkey_v4',
        factorType: 'passkey',
        label: 'YubiKey 5',
        metadata: { credentialId: 'Y3JlZA', rpId: 'gateway.tailnet.ts.net', signCount: 0 },
      });
      expect(passkeyFactor.factorType).toBe('passkey');

      const newChallenge = store.stepUp.createChallenge({
        id: 'chg_v4_new',
        factorId: 'fac_passkey_v4',
        operation: 'elevation:grant',
        opHash: sha256Hex('op_v4_new'),
        paramsJson: '{"accountId":"acc_v3"}',
      });
      expect(newChallenge.factorId).toBe('fac_passkey_v4');
      expect(newChallenge.challengeNonce).toMatch(/^[0-9a-f]{32}$/);

      // FK constraint on stepup_challenges(factor_id) MUST still reject missing factor IDs.
      expect(() => {
        store.database.db
          .prepare(
            `INSERT INTO stepup_challenges (
              id, factor_id, operation, op_hash, code_hash,
              attempts, max_attempts, expires_at, consumed_at, invalidated_at, created_at
            ) VALUES ('chg_orphan', 'fac_nonexistent', 'alias:add', ?, NULL, 0, 5, '2026-12-10T00:00:00.000Z', NULL, NULL, '2026-12-09T12:00:00.000Z')`,
          )
          .run(sha256Hex('orphan'));
      }).toThrow(/FOREIGN KEY constraint failed/i);

      // 4. Existing accounts, aliases, tokens, outbox rows preserved with V1.3 defaults.
      const acc = store.accounts.getById('acc_v3');
      expect(acc?.readMode).toBe('whitelist');
      expect(acc?.allowUnresolvedLidAutoAlias).toBe(false);

      const alias = store.aliases.getById('als_v3');
      expect(alias?.source).toBe('owner');

      const token = store.tokens.getById('tok_v3');
      expect(token?.permissionTier).toBeNull();

      const outbox = store.outbox.getById('obx_v3');
      expect(outbox?.mandateId).toBe('mnd_v3');
      expect(outbox?.elevationGrantId).toBeNull();
      expect(outbox?.ownerApprovedAt).toBeNull();

      // 5. Outbox mutual-exclusion triggers prevent setting both mandate_id and elevation_grant_id.
      const grant = store.elevations.create({
        id: 'elv_v4',
        accountId: 'acc_v3',
        tokenId: 'tok_v3',
        actions: ['send:text'],
        aliasIds: ['als_v3'],
        budgetTotal: 3,
        approverAcr: 'phishing_resistant',
        reason: 'Test grant',
        expiresAt: '2026-12-09T12:30:00.000Z',
        now: '2026-12-09T12:00:00.000Z',
      });

      expect(() => {
        store.database.db
          .prepare('UPDATE outbox SET elevation_grant_id = ? WHERE id = ?')
          .run(grant.id, 'obx_v3');
      }).toThrow(/cannot reference both mandate_id and elevation_grant_id/i);

      expect(() => {
        store.database.db
          .prepare(
            `INSERT INTO outbox (
              id, account_id, alias_id, token_id, mandate_id, elevation_grant_id, action, status,
              idempotency_key, payload_json, budget_debited, budget_refunded, created_at, updated_at
            ) VALUES (
              'obx_dual', 'acc_v3', 'als_v3', 'tok_v3', 'mnd_v3', ?, 'send:text', 'queued',
              'idem_dual', '{"action":"send:text","text":"x"}', 1, 0, '2026-12-09T12:00:00.000Z', '2026-12-09T12:00:00.000Z'
            )`,
          )
          .run(grant.id);
      }).toThrow(/cannot reference both mandate_id and elevation_grant_id/i);
    } finally {
      store.close();
    }

    // Reopening after v4 is completely idempotent.
    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.database.getAppliedMigrations().map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(reopened.getPragmaStatus().foreignKeys).toBe(1);
      expect(reopened.stepUp.getChallengeById('chg_v4_new')).not.toBeNull();
    } finally {
      reopened.close();
    }
  });
});
