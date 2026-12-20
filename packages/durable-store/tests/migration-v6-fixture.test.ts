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

const V1_TO_V5_MIGRATIONS = MIGRATIONS.filter((m) => m.version <= 5);

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function seedPopulatedV5Database(dbPath: string): void {
  const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true });
  try {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = FULL;');
    db.exec('PRAGMA foreign_keys = ON;');
    applyMigrations(db, V1_TO_V5_MIGRATIONS);

    const now = '2026-12-10T12:00:00.000Z';

    db.prepare(
      `INSERT INTO accounts (
        id, slot_id, display_name, role, read_mode, allow_unresolved_lid_auto_alias,
        status, self_pn_jid, self_lid_jid, disconnect_reason, linked_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'personal', 'whitelist', 0, 'connected', ?, ?, NULL, ?, ?, ?)`,
    ).run('acc_v5', 'slot-1', 'V5 Personal', '15550001111@s.whatsapp.net', '10001111@lid', now, now, now);

    db.prepare(
      `INSERT INTO policies (
        id, account_id, alias_id, profiles_json, approval_default, quotas_json, created_at, updated_at
      ) VALUES ('pol_v5', 'acc_v5', NULL, '["mandate-scoped"]', 'required', '{}', ?, ?)`,
    ).run(now, now);

    db.prepare(
      `INSERT INTO tokens (
        id, name, token_hash, scopes_json, account_ids_json,
        read_alias_ids_json, identity_alias_ids_json, principal_id, permission_tier,
        tainted, expires_at, revoked_at, created_at, updated_at
      ) VALUES ('tok_v5', 'agent', ?, '["read","send:text"]', '["acc_v5"]', NULL, NULL, 'tok_v5', 'L3', 1, NULL, NULL, ?, ?)`,
    ).run(sha256Hex('tok_v5_raw'), now, now);

    db.prepare(
      `INSERT INTO outbox (
        id, account_id, alias_id, token_id, mandate_id, elevation_grant_id, owner_approved_at,
        action, status, message_id, idempotency_key, payload_json, media_ref, media_sha256,
        approval_reason, cancel_reason, error_code,
        budget_debited, budget_refunded, created_at, updated_at, dispatched_at, claimed_at
      ) VALUES (
        'obx_v5', 'acc_v5', 'als_v5', 'tok_v5', NULL, NULL, NULL,
        'send:text', 'queued', NULL, 'idem_v5', '{"action":"send:text","text":"hello"}', NULL, NULL,
        NULL, NULL, NULL, 0, 0, ?, ?, NULL, NULL
      )`,
    ).run(now, now);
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

describe('schema v5 -> v6 migration fixture (open permission axes)', () => {
  it('adds the write axes, token ceiling and outbox auth_path with narrow defaults, rejects invalid enum values, and applies exactly once', () => {
    const dir = makeTempDir('wa-ds-mig-v6-');
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    seedPopulatedV5Database(dbPath);

    // Pre-upgrade state is strictly v5.
    const preCheck = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const preVersions = preCheck
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as { version: number }[];
      expect(preVersions.map((r) => r.version)).toEqual([1, 2, 3, 4, 5]);
    } finally {
      preCheck.close();
    }

    const store = openDurableStore({ dbPath, blobsDir });
    try {
      const applied = store.database.getAppliedMigrations();
      expect(applied.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7]);
      expect(applied[5]?.name).toBe('v6_open_permission_axes');

      // Existing rows read back with the narrow defaults.
      const acc = store.accounts.getById('acc_v5');
      expect(acc?.writeScope).toBe('mandate');
      expect(acc?.openApproval).toBe('required');
      expect(acc?.mediaApproval).toBe('required');
      expect(acc?.sendQuota).toEqual({});

      const token = store.tokens.getById('tok_v5');
      expect(token?.writeCeiling).toBe('mandate');

      // Existing outbox rows have no recorded authorization path.
      const outbox = store.outbox.getById('obx_v5');
      expect(outbox?.authPath).toBeNull();

      const rawAccount = store.database.db
        .prepare(
          'SELECT write_scope, open_approval, media_approval, send_quota_json FROM accounts WHERE id = ?',
        )
        .get('acc_v5') as {
        write_scope: string;
        open_approval: string;
        media_approval: string;
        send_quota_json: string;
      };
      expect(rawAccount).toEqual({
        write_scope: 'mandate',
        open_approval: 'required',
        media_approval: 'required',
        send_quota_json: '{}',
      });

      const rawOutbox = store.database.db
        .prepare('SELECT auth_path FROM outbox WHERE id = ?')
        .get('obx_v5') as { auth_path: string | null };
      expect(rawOutbox.auth_path).toBeNull();

      // Enum columns reject invalid values via CHECK constraints.
      expect(() => {
        store.database.db
          .prepare("UPDATE accounts SET write_scope = 'any_number' WHERE id = 'acc_v5'")
          .run();
      }).toThrow(/CHECK constraint failed/i);
      expect(() => {
        store.database.db
          .prepare("UPDATE accounts SET open_approval = 'always' WHERE id = 'acc_v5'")
          .run();
      }).toThrow(/CHECK constraint failed/i);
      expect(() => {
        store.database.db
          .prepare("UPDATE accounts SET media_approval = 'elevation' WHERE id = 'acc_v5'")
          .run();
      }).toThrow(/CHECK constraint failed/i);
      expect(() => {
        store.database.db
          .prepare("UPDATE tokens SET write_ceiling = 'none' WHERE id = 'tok_v5'")
          .run();
      }).toThrow(/CHECK constraint failed/i);
      expect(() => {
        store.database.db
          .prepare("UPDATE outbox SET auth_path = 'other' WHERE id = 'obx_v5'")
          .run();
      }).toThrow(/CHECK constraint failed/i);

      // The migration is recorded exactly once; a second run applies nothing.
      const v6Rows = store.database.db
        .prepare('SELECT version FROM schema_migrations WHERE version = 6')
        .all() as { version: number }[];
      expect(v6Rows).toHaveLength(1);
      expect(applyMigrations(store.database.db)).toEqual([]);
    } finally {
      store.close();
    }

    // Reopening after v6 is idempotent and reads stay at the defaults.
    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.database.getAppliedMigrations().map((m) => m.version)).toEqual([
        1, 2, 3, 4, 5, 6, 7,
      ]);
      expect(reopened.accounts.getById('acc_v5')?.writeScope).toBe('mandate');
      expect(reopened.outbox.getById('obx_v5')?.authPath).toBeNull();
    } finally {
      reopened.close();
    }
  });
});
