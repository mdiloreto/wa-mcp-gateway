import { sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MIGRATIONS,
  applyMigrations,
  openDurableStore,
} from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

const V1_TO_V2_MIGRATIONS = MIGRATIONS.filter((m) => m.version <= 2);

function createV2Database(dbPath: string): DatabaseSync {
  const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true });
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = FULL;');
  db.exec('PRAGMA foreign_keys = ON;');
  applyMigrations(db, V1_TO_V2_MIGRATIONS);
  return db;
}

function seedPopulatedV2Database(dbPath: string): void {
  const db = createV2Database(dbPath);
  try {
    const now = '2026-06-15T12:00:00.000Z';

    const insertAccount = db.prepare(
      `INSERT INTO accounts (
        id, slot_id, display_name, status, self_pn_jid, self_lid_jid,
        disconnect_reason, linked_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'connected', ?, ?, NULL, ?, ?, ?)`,
    );
    insertAccount.run(
      'acc_v1_1_primary',
      'slot-1',
      'V1.1 Primary Bot',
      '15550000101@s.whatsapp.net',
      '200000101@lid',
      now,
      now,
      now,
    );
    insertAccount.run(
      'acc_v1_1_secondary',
      'slot-2',
      'V1.1 Secondary Bot',
      '15550000102@s.whatsapp.net',
      '200000102@lid',
      now,
      now,
      now,
    );

    db.prepare(
      `INSERT INTO policies (
        id, account_id, alias_id, profiles_json, approval_default, quotas_json, created_at, updated_at
      ) VALUES (?, ?, NULL, ?, 'required', '{}', ?, ?)`,
    ).run('pol_1', 'acc_v1_1_primary', JSON.stringify(['mandate-scoped']), now, now);

    db.prepare(
      `INSERT INTO aliases (
        alias_id, account_id, alias_name, jid, alt_jids_json, kind, display_name, allowlisted, created_at, updated_at
      ) VALUES (?, ?, ?, ?, '[]', 'dm', ?, 1, ?, ?)`,
    ).run(
      'als_telecom',
      'acc_v1_1_primary',
      'telecom-bot',
      '15551112222@s.whatsapp.net',
      'Telecom Bot',
      now,
      now,
    );
    db.prepare(
      'INSERT INTO alias_jid_index (account_id, jid, alias_id) VALUES (?, ?, ?)',
    ).run('acc_v1_1_primary', '15551112222@s.whatsapp.net', 'als_telecom');

    db.prepare(
      'INSERT INTO account_message_counters (account_id, last_seq, min_retained_seq) VALUES (?, 2, 1)',
    ).run('acc_v1_1_primary');

    const insertMessage = db.prepare(
      `INSERT INTO messages (
        id, account_id, alias_id, message_id, account_seq, direction,
        origin, participant_alias_id, quoted_message_id,
        timestamp, fields_json, media_meta_json, interactive_menu_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'device', NULL, NULL, ?, ?, NULL, NULL, ?)`,
    );
    insertMessage.run(
      'msg_v2_1',
      'acc_v1_1_primary',
      'als_telecom',
      'WA_V1_1_MSG_001',
      1,
      'inbound',
      now,
      JSON.stringify(sanitizeUntrustedInboundFields({ text: 'Legacy V1.1 inbound text' })),
      now,
    );
    insertMessage.run(
      'msg_v2_2',
      'acc_v1_1_primary',
      'als_telecom',
      'WA_V1_1_MSG_002',
      2,
      'outbound',
      now,
      JSON.stringify(sanitizeUntrustedInboundFields({ text: 'Legacy V1.1 outbound text' })),
      now,
    );

    db.prepare(
      `INSERT INTO audit_events (
        event_id, timestamp, severity, event_type, actor_type, actor_id,
        account_id, alias_id, outbox_id, mandate_id, rule_id, payload_hash, metadata_json
      ) VALUES ('aud_v2_1', ?, 'info', 'account_created', 'owner', 'owner', 'acc_v1_1_primary', NULL, NULL, NULL, NULL, NULL, '{}')`,
    ).run(now);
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

describe('V1.1 (schema v2) -> V1.2 (schema v3) migration fixture suite (v3_public_desktop_readiness)', () => {
  it('upgrades a populated V1.1 database atomically, defaults accounts.role to bot, leaves messages.menu_options_json NULL, and enforces known_chats constraints', () => {
    const dir = makeTempDir('wa-ds-mig-v3-');
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    seedPopulatedV2Database(dbPath);

    // Confirm fixture is strictly at schema v2 prior to upgrade.
    const preCheck = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const preVersions = preCheck
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as { version: number }[];
      expect(preVersions).toEqual([{ version: 1 }, { version: 2 }]);

      const preKnownChats = preCheck
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'known_chats'")
        .get();
      expect(preKnownChats).toBeUndefined();
    } finally {
      preCheck.close();
    }

    // Reopen through V1.2 DurableStore to run migration v3 transactionally.
    const store = openDurableStore({ dbPath, blobsDir });
    try {
      const applied = store.database.getAppliedMigrations();
      expect(applied.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(applied[2]?.name).toBe('v3_public_desktop_readiness');
      expect(applied[3]?.name).toBe('v4_permission_hierarchy_and_passkey_stepup');
      expect(applied[4]?.name).toBe('v5_stepup_factor_lockout_and_compat');

      // 1. Existing V1.1 accounts default cleanly to role = 'bot'.
      const rawAccountRoles = store.database.db
        .prepare('SELECT id, role FROM accounts ORDER BY id ASC')
        .all() as { id: string; role: string }[];
      expect(rawAccountRoles).toEqual([
        { id: 'acc_v1_1_primary', role: 'bot' },
        { id: 'acc_v1_1_secondary', role: 'bot' },
      ]);
      expect(store.accounts.getById('acc_v1_1_primary')?.role).toBe('bot');
      expect(store.accounts.getById('acc_v1_1_secondary')?.role).toBe('bot');

      // CHECK constraint on accounts.role rejects invalid role values.
      expect(() => {
        store.database.db
          .prepare("UPDATE accounts SET role = 'admin' WHERE id = 'acc_v1_1_primary'")
          .run();
      }).toThrow(/CHECK constraint failed/i);

      // 2. Existing V1.1 messages have menu_options_json = NULL and project menuOptions as undefined.
      const rawMsgMenus = store.database.db
        .prepare('SELECT id, menu_options_json FROM messages ORDER BY id ASC')
        .all() as { id: string; menu_options_json: string | null }[];
      expect(rawMsgMenus).toEqual([
        { id: 'msg_v2_1', menu_options_json: null },
        { id: 'msg_v2_2', menu_options_json: null },
      ]);
      const msg1 = store.messages.getByMessageId('acc_v1_1_primary', 'WA_V1_1_MSG_001');
      expect(msg1).not.toBeNull();
      expect(msg1?.menuOptions).toBeUndefined();
      expect('menuOptions' in (msg1 ?? {})).toBe(false);

      // 3. known_chats table + idx_known_chats_account_activity index exist and enforce constraints.
      const knownChatsIndexes = store.database.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'known_chats'")
        .all() as { name: string }[];
      expect(knownChatsIndexes.map((i) => i.name)).toContain('idx_known_chats_account_activity');

      // Valid inserts succeed for 'dm' and 'group'.
      const now = '2026-06-15T12:05:00.000Z';
      store.database.db
        .prepare(
          `INSERT INTO known_chats (account_id, jid, chat_type, display_name, last_activity_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run('acc_v1_1_primary', '15551112222@s.whatsapp.net', 'dm', 'Telecom Bot', now, now);
      store.database.db
        .prepare(
          `INSERT INTO known_chats (account_id, jid, chat_type, display_name, last_activity_at, updated_at)
           VALUES (?, ?, ?, ?, NULL, ?)`,
        )
        .run('acc_v1_1_secondary', '120363000999111@g.us', 'group', 'Savings', now);

      // CHECK constraint rejects invalid chat_type.
      expect(() => {
        store.database.db
          .prepare(
            `INSERT INTO known_chats (account_id, jid, chat_type, display_name, last_activity_at, updated_at)
             VALUES ('acc_v1_1_primary', 'status@broadcast', 'broadcast', 'Status', NULL, ?)`,
          )
          .run(now);
      }).toThrow(/CHECK constraint failed/i);

      // PRIMARY KEY (account_id, jid) rejects duplicates.
      expect(() => {
        store.database.db
          .prepare(
            `INSERT INTO known_chats (account_id, jid, chat_type, display_name, last_activity_at, updated_at)
             VALUES ('acc_v1_1_primary', '15551112222@s.whatsapp.net', 'dm', 'Duplicate', NULL, ?)`,
          )
          .run(now);
      }).toThrow(/UNIQUE constraint failed|PRIMARY KEY constraint failed/i);

      // Foreign key rejects unknown account_id.
      expect(() => {
        store.database.db
          .prepare(
            `INSERT INTO known_chats (account_id, jid, chat_type, display_name, last_activity_at, updated_at)
             VALUES ('acc_missing', '15553334444@s.whatsapp.net', 'dm', 'Orphan', NULL, ?)`,
          )
          .run(now);
      }).toThrow(/FOREIGN KEY constraint failed/i);

      // ON DELETE CASCADE cleans up known_chats when account is deleted.
      store.database.db.prepare("DELETE FROM accounts WHERE id = 'acc_v1_1_secondary'").run();
      const remainingSecondaryChats = store.database.db
        .prepare("SELECT * FROM known_chats WHERE account_id = 'acc_v1_1_secondary'")
        .all();
      expect(remainingSecondaryChats).toHaveLength(0);

      // Existing audit_events remain intact.
      expect(store.audit.list({ accountId: 'acc_v1_1_primary' })).toHaveLength(1);
    } finally {
      store.close();
    }

    // Reopening after migration v3 is completely idempotent.
    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.database.getAppliedMigrations().map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(reopened.knownChats.listByAccount('acc_v1_1_primary')).toEqual([
        {
          jid: '15551112222@s.whatsapp.net',
          type: 'dm',
          displayName: 'Telecom Bot',
          lastActivityAt: '2026-06-15T12:05:00.000Z',
          updatedAt: '2026-06-15T12:05:00.000Z',
          registeredAliasId: 'als_telecom',
        },
      ]);
    } finally {
      reopened.close();
    }
  });
});
