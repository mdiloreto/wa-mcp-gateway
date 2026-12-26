import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DurableSqliteDatabase,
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

const V1_ONLY_MIGRATIONS = MIGRATIONS.filter((m) => m.version === 1);

function createV1Database(dbPath: string): DatabaseSync {
  const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true });
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = FULL;');
  db.exec('PRAGMA foreign_keys = ON;');
  applyMigrations(db, V1_ONLY_MIGRATIONS);
  return db;
}

function seedPopulatedV1Database(dbPath: string): void {
  const db = createV1Database(dbPath);
  try {
    const now = '2026-06-01T12:00:00.000Z';
    const futureExpiry = '2099-01-01T00:00:00.000Z';
    const pastExpiry = '2020-01-01T00:00:00.000Z';

    // Accounts: acc_pruned (has pruned messages), acc_unpruned (no pruned messages), acc_sender (cross-account sender)
    const insertAccount = db.prepare(
      `INSERT INTO accounts (
        id, slot_id, display_name, status, self_pn_jid, self_lid_jid,
        disconnect_reason, linked_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'connected', ?, ?, NULL, ?, ?, ?)`,
    );
    insertAccount.run(
      'acc_pruned',
      'slot-1',
      'Pruned Account',
      '15550000001@s.whatsapp.net',
      '100000001@lid',
      now,
      now,
      now,
    );
    insertAccount.run(
      'acc_unpruned',
      'slot-2',
      'Unpruned Account',
      '15550000002@s.whatsapp.net',
      '100000002@lid',
      now,
      now,
      now,
    );
    insertAccount.run(
      'acc_sender',
      'slot-3',
      'Sender Account',
      '15550000003@s.whatsapp.net',
      '100000003@lid',
      now,
      now,
      now,
    );

    // Aliases with device-suffixed / un-normalized JIDs (M3)
    const insertAlias = db.prepare(
      `INSERT INTO aliases (
        alias_id, account_id, alias_name, jid, kind, display_name, allowlisted, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
    );
    insertAlias.run(
      'als_device',
      'acc_pruned',
      'alice',
      '15551234567:4@S.WHATSAPP.NET',
      'dm',
      'Alice',
      now,
      now,
    );
    insertAlias.run(
      'als_group',
      'acc_pruned',
      'ops-group',
      '120363000111222@g.us',
      'group',
      'Ops Group',
      now,
      now,
    );
    insertAlias.run(
      'als_unpruned_dm',
      'acc_unpruned',
      'bob',
      '15559876543:12@s.whatsapp.net',
      'dm',
      'Bob',
      now,
      now,
    );

    // Tokens
    const insertToken = db.prepare(
      `INSERT INTO tokens (
        id, name, token_hash, scopes_json, account_ids_json,
        tainted, expires_at, revoked_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 1, NULL, NULL, ?, ?)`,
    );
    insertToken.run(
      'tok_alpha',
      'Alpha Agent',
      'a'.repeat(64),
      JSON.stringify(['read', 'send:text']),
      JSON.stringify(['acc_pruned', 'acc_unpruned']),
      now,
      now,
    );
    insertToken.run(
      'tok_beta',
      'Beta Agent',
      'b'.repeat(64),
      JSON.stringify(['read', 'send:text', 'media:stage']),
      JSON.stringify(['acc_pruned']),
      now,
      now,
    );
    insertToken.run(
      'tok_multi',
      'Multi Account Agent',
      'c'.repeat(64),
      JSON.stringify(['media:stage']),
      JSON.stringify(['acc_pruned', 'acc_unpruned']),
      now,
      now,
    );

    // Grandfathered V1 mandate (> 90 day expiry)
    db.prepare(
      `INSERT INTO mandates (
        id, version, previous_mandate_id, account_id, token_ids_json, alias_ids_json, actions_json,
        budget_total, budget_remaining, expires_at, revoked_at, approval_mode, created_at
      ) VALUES (?, 1, NULL, ?, ?, ?, ?, 50, 45, ?, NULL, 'auto', ?)`,
    ).run(
      'mnd_v1_long',
      'acc_pruned',
      JSON.stringify(['tok_alpha']),
      JSON.stringify(['als_device']),
      JSON.stringify(['send:text']),
      futureExpiry,
      now,
    );

    // Outbox rows (covering dispatched, claimed, cancelled, failed_prewrite, queued)
    const insertOutbox = db.prepare(
      `INSERT INTO outbox (
        id, account_id, alias_id, token_id, mandate_id, action, status, message_id,
        idempotency_key, payload_json, media_ref, media_sha256, approval_reason, cancel_reason,
        error_code, budget_debited, budget_refunded, created_at, updated_at, dispatched_at
      ) VALUES (?, ?, ?, ?, ?, 'send:text', ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, 1, 0, ?, ?, ?)`,
    );
    // Same-account dispatched message (M10 same-account outbound echo + claimed_at backfill)
    insertOutbox.run(
      'obx_same_acct',
      'acc_pruned',
      'als_device',
      'tok_alpha',
      'mnd_v1_long',
      'dispatched',
      '3EB0SAMEACCT00000000000000000001',
      'key-same',
      JSON.stringify({ action: 'send:text', text: 'sent from gateway' }),
      '2026-06-01T10:00:00.000Z',
      '2026-06-01T10:00:02.000Z',
      '2026-06-01T10:00:01.000Z',
    );
    // Cross-account delivered message from acc_sender observed on acc_pruned (M10 cross-account echo)
    insertOutbox.run(
      'obx_cross_acct',
      'acc_sender',
      'als_group',
      'tok_alpha',
      null,
      'delivered',
      '3EB0CROSSACCT0000000000000000002',
      'key-cross',
      JSON.stringify({ action: 'send:text', text: 'cross-account gateway message' }),
      '2026-06-01T10:05:00.000Z',
      '2026-06-01T10:05:02.000Z',
      null, // dispatched_at NULL -> claimed_at should backfill from updated_at
    );
    // Failed_prewrite outbox row (must NOT tag message as gateway)
    insertOutbox.run(
      'obx_failed_prewrite',
      'acc_pruned',
      'als_device',
      'tok_alpha',
      null,
      'failed_prewrite',
      '3EB0PREWRITE00000000000000000003',
      'key-prewrite',
      JSON.stringify({ action: 'send:text', text: 'never written' }),
      '2026-06-01T10:06:00.000Z',
      '2026-06-01T10:06:01.000Z',
      null,
    );
    // Queued outbox row (claimed_at must remain NULL)
    insertOutbox.run(
      'obx_queued',
      'acc_pruned',
      'als_device',
      'tok_beta',
      null,
      'queued',
      null,
      'key-queued',
      JSON.stringify({ action: 'send:text', text: 'still queued' }),
      '2026-06-01T10:10:00.000Z',
      '2026-06-01T10:10:00.000Z',
      null,
    );

    // Account message counters & messages (M2 pruned vs unpruned + M10 origin backfill)
    db.prepare('INSERT INTO account_message_counters (account_id, last_seq) VALUES (?, ?)').run(
      'acc_pruned',
      10, // Only 4 messages remain -> pruned! min_retained_seq must become 11.
    );
    db.prepare('INSERT INTO account_message_counters (account_id, last_seq) VALUES (?, ?)').run(
      'acc_unpruned',
      2, // All 2 messages remain -> unpruned! min_retained_seq must stay 1.
    );

    const insertMessage = db.prepare(
      `INSERT INTO messages (
        id, account_id, alias_id, message_id, account_seq, direction,
        timestamp, fields_json, media_meta_json, interactive_menu_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
    );
    // 1. Same-account outbound echo of obx_same_acct -> must backfill origin = 'gateway'
    insertMessage.run(
      'msg_p7',
      'acc_pruned',
      'als_device',
      '3EB0SAMEACCT00000000000000000001',
      7,
      'outbound',
      now,
      JSON.stringify({ text: 'sent from gateway' }),
      now,
    );
    // 2. Cross-account inbound echo of obx_cross_acct -> must backfill origin = 'gateway'
    insertMessage.run(
      'msg_p8',
      'acc_pruned',
      'als_group',
      '3EB0CROSSACCT0000000000000000002',
      8,
      'inbound',
      now,
      JSON.stringify({ text: 'cross-account gateway message' }),
      now,
    );
    // 3. Same-account outbound matching failed_prewrite -> must stay 'device'
    insertMessage.run(
      'msg_p9',
      'acc_pruned',
      'als_device',
      '3EB0PREWRITE00000000000000000003',
      9,
      'outbound',
      now,
      JSON.stringify({ text: 'failed prewrite' }),
      now,
    );
    // 4. Normal phone-sent inbound message -> must stay 'device'
    insertMessage.run(
      'msg_p10',
      'acc_pruned',
      'als_device',
      'WA_DEVICE_MSG_10',
      10,
      'inbound',
      now,
      JSON.stringify({ text: 'from phone' }),
      now,
    );

    // Unpruned account: 2 messages matching last_seq = 2
    insertMessage.run(
      'msg_u1',
      'acc_unpruned',
      'als_unpruned_dm',
      'WA_UNPRUNED_1',
      1,
      'inbound',
      now,
      JSON.stringify({ text: 'u1' }),
      now,
    );
    insertMessage.run(
      'msg_u2',
      'acc_unpruned',
      'als_unpruned_dm',
      'WA_UNPRUNED_2',
      2,
      'outbound',
      now,
      JSON.stringify({ text: 'u2' }),
      now,
    );

    // Media blob + ref for recoverable non-alias idempotency record
    db.prepare(
      'INSERT INTO media_blobs (sha256, size_bytes, mime_type, created_at) VALUES (?, 100, ?, ?)',
    ).run('d'.repeat(64), 'image/png', now);
    db.prepare(
      `INSERT INTO media_refs (
        media_ref, sha256, token_id, account_id, mime_type, file_name, size_bytes, expires_at, created_at
      ) VALUES (?, ?, ?, ?, 'image/png', 'pic.png', 100, ?, ?)`,
    ).run('mref_1', 'd'.repeat(64), 'tok_beta', 'acc_pruned', futureExpiry, now);

    // Idempotency records covering ALL C1 edge cases:
    const insertIdem = db.prepare(
      `INSERT INTO idempotency_records (
        token_id, tool_name, idempotency_key, payload_hash, response_json, outbox_id, created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    // (1) Non-expired send record with valid outbox_id -> recoverable (account_id + alias_id from outbox)
    insertIdem.run(
      'tok_alpha',
      'wa_send_text',
      'shared-send-key',
      '1'.repeat(64),
      JSON.stringify({ outboxId: 'obx_same_acct', status: 'dispatched', replayed: false }),
      'obx_same_acct',
      '2026-06-01T10:00:00.000Z',
      futureExpiry,
    );
    // (2) Distinct token with SAME key on same (account_id, alias_id) -> distinct principal_id, BOTH preserved!
    insertIdem.run(
      'tok_beta',
      'wa_send_text',
      'shared-send-key',
      '2'.repeat(64),
      JSON.stringify({ outboxId: 'obx_queued', status: 'queued', replayed: false }),
      'obx_queued',
      '2026-06-01T10:10:00.000Z',
      futureExpiry,
    );
    // (3) Expired record -> dropped silently (NOT counted in dropped unrecoverable audit event)
    insertIdem.run(
      'tok_alpha',
      'wa_send_text',
      'expired-key',
      '3'.repeat(64),
      JSON.stringify({ outboxId: 'obx_missing', status: 'queued', replayed: false }),
      'obx_missing',
      '2020-01-01T00:00:00.000Z',
      pastExpiry,
    );
    // (4) Non-expired non-alias record (outbox_id = NULL) recoverable via media_refs -> alias_id = ''
    insertIdem.run(
      'tok_beta',
      'wa_media_stage',
      'stage-recoverable-key',
      '4'.repeat(64),
      JSON.stringify({ mediaRef: 'mref_1', mimeType: 'image/png' }),
      null,
      '2026-06-01T10:15:00.000Z',
      futureExpiry,
    );
    // (5) Non-expired orphaned send record (outbox_id points to deleted/nonexistent outbox) -> UNRECOVERABLE!
    insertIdem.run(
      'tok_alpha',
      'wa_send_text',
      'orphaned-send-key',
      '5'.repeat(64),
      JSON.stringify({ outboxId: 'obx_purged', status: 'queued', replayed: false }),
      'obx_purged',
      '2026-06-01T10:20:00.000Z',
      futureExpiry,
    );
    // (6) Non-expired non-alias record with multi-account token and unrecoverable account_id -> UNRECOVERABLE!
    insertIdem.run(
      'tok_multi',
      'wa_media_stage',
      'unrecoverable-stage-key',
      '6'.repeat(64),
      JSON.stringify({ mediaRef: 'mref_deleted', mimeType: 'image/png' }),
      null,
      '2026-06-01T10:25:00.000Z',
      futureExpiry,
    );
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

describe('V1 -> V2 migration fixture suite (v2_agent_mesh_readiness)', () => {
  it('migrates a populated V1 database atomically and backfills M2, M3, M10, C1/C2, claimed_at, and token principal_id', () => {
    const dir = makeTempDir('wa-ds-mig-v2-');
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    seedPopulatedV1Database(dbPath);

    // Reopen through V2-capable DurableStore to run migration v2 transactionally.
    const store = openDurableStore({ dbPath, blobsDir });
    try {
      const applied = store.database.getAppliedMigrations();
      expect(applied.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(applied[1]?.name).toBe('v2_agent_mesh_readiness');
      expect(applied[2]?.name).toBe('v3_public_desktop_readiness');
      expect(applied[3]?.name).toBe('v4_permission_hierarchy_and_passkey_stepup');
      expect(applied[4]?.name).toBe('v5_stepup_factor_lockout_and_compat');

      // 1. Tokens: principal_id backfilled to id; read/identity alias scopes NULL (legacy grandfathered)
      const tokRows = store.database.db
        .prepare(
          'SELECT id, principal_id, read_alias_ids_json, identity_alias_ids_json FROM tokens ORDER BY id ASC',
        )
        .all() as {
        id: string;
        principal_id: string | null;
        read_alias_ids_json: string | null;
        identity_alias_ids_json: string | null;
      }[];
      expect(tokRows).toEqual([
        {
          id: 'tok_alpha',
          principal_id: 'tok_alpha',
          read_alias_ids_json: null,
          identity_alias_ids_json: null,
        },
        {
          id: 'tok_beta',
          principal_id: 'tok_beta',
          read_alias_ids_json: null,
          identity_alias_ids_json: null,
        },
        {
          id: 'tok_multi',
          principal_id: 'tok_multi',
          read_alias_ids_json: null,
          identity_alias_ids_json: null,
        },
      ]);

      // 2. M3: alias_jid_index backfilled via normalizeJid (device suffix & uppercase stripped)
      const idxRows = store.database.db
        .prepare('SELECT account_id, jid, alias_id FROM alias_jid_index ORDER BY alias_id ASC')
        .all() as { account_id: string; jid: string; alias_id: string }[];
      expect(idxRows).toEqual([
        {
          account_id: 'acc_pruned',
          jid: '15551234567@s.whatsapp.net',
          alias_id: 'als_device',
        },
        {
          account_id: 'acc_pruned',
          jid: '120363000111222@g.us',
          alias_id: 'als_group',
        },
        {
          account_id: 'acc_unpruned',
          jid: '15559876543@s.whatsapp.net',
          alias_id: 'als_unpruned_dm',
        },
      ]);

      // 3. M2: pruned account gets min_retained_seq = last_seq + 1 (11); unpruned stays 1
      const counters = store.database.db
        .prepare(
          'SELECT account_id, last_seq, min_retained_seq FROM account_message_counters ORDER BY account_id ASC',
        )
        .all() as { account_id: string; last_seq: number; min_retained_seq: number }[];
      expect(counters).toEqual([
        { account_id: 'acc_pruned', last_seq: 10, min_retained_seq: 11 },
        { account_id: 'acc_unpruned', last_seq: 2, min_retained_seq: 1 },
      ]);

      // 4. M10: messages.origin backfilled to 'gateway' for same-account outbound AND cross-account echoes
      const msgOrigins = store.database.db
        .prepare('SELECT id, origin FROM messages ORDER BY id ASC')
        .all() as { id: string; origin: string }[];
      expect(msgOrigins).toEqual([
        { id: 'msg_p10', origin: 'device' },
        { id: 'msg_p7', origin: 'gateway' },
        { id: 'msg_p8', origin: 'gateway' },
        { id: 'msg_p9', origin: 'device' },
        { id: 'msg_u1', origin: 'device' },
        { id: 'msg_u2', origin: 'device' },
      ]);

      // 5. Outbox claimed_at backfilled from COALESCE(dispatched_at, updated_at, created_at) for rows past queued
      const outboxClaimed = store.database.db
        .prepare('SELECT id, status, claimed_at FROM outbox ORDER BY id ASC')
        .all() as { id: string; status: string; claimed_at: string | null }[];
      expect(outboxClaimed).toEqual([
        {
          id: 'obx_cross_acct',
          status: 'delivered',
          claimed_at: '2026-06-01T10:05:02.000Z',
        },
        {
          id: 'obx_failed_prewrite',
          status: 'failed_prewrite',
          claimed_at: null,
        },
        {
          id: 'obx_queued',
          status: 'queued',
          claimed_at: null,
        },
        {
          id: 'obx_same_acct',
          status: 'dispatched',
          claimed_at: '2026-06-01T10:00:01.000Z',
        },
      ]);

      // Verify idx_outbox_mandate_window expression index exists
      const outboxIndexes = store.database.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'outbox'")
        .all() as { name: string }[];
      expect(outboxIndexes.map((i) => i.name)).toContain('idx_outbox_mandate_window');

      // 6. C1/C2: idempotency_records migrated to principal-scoped PK + dropped unrecoverable audit event
      const idemRows = store.database.db
        .prepare(
          `SELECT principal_id, account_id, alias_id, tool_name, idempotency_key, token_id
           FROM idempotency_records
           ORDER BY principal_id ASC, tool_name ASC, idempotency_key ASC`,
        )
        .all() as {
        principal_id: string;
        account_id: string;
        alias_id: string;
        tool_name: string;
        idempotency_key: string;
        token_id: string;
      }[];
      expect(idemRows).toEqual([
        {
          principal_id: 'tok_alpha',
          account_id: 'acc_pruned',
          alias_id: 'als_device',
          tool_name: 'wa_send_text',
          idempotency_key: 'shared-send-key',
          token_id: 'tok_alpha',
        },
        {
          principal_id: 'tok_beta',
          account_id: 'acc_pruned',
          alias_id: '',
          tool_name: 'wa_media_stage',
          idempotency_key: 'stage-recoverable-key',
          token_id: 'tok_beta',
        },
        {
          principal_id: 'tok_beta',
          account_id: 'acc_pruned',
          alias_id: 'als_device',
          tool_name: 'wa_send_text',
          idempotency_key: 'shared-send-key',
          token_id: 'tok_beta',
        },
      ]);

      // Exactly 2 non-expired unrecoverable rows were dropped (orphaned-send-key + unrecoverable-stage-key);
      // the expired row is NOT counted as unrecoverable.
      const dropAudits = store.audit.list({ eventType: 'migration_v2_idempotency_dropped' });
      expect(dropAudits).toHaveLength(1);
      expect(dropAudits[0]?.metadata.droppedCount).toBe(2);
    } finally {
      store.close();
    }
  });

  it('rolls back migration v2 cleanly with a descriptive collision error when two V1 aliases normalize to the same JID (M3)', () => {
    const dir = makeTempDir('wa-ds-mig-collision-');
    const dbPath = path.join(dir, 'broker.db');
    const now = '2026-06-01T12:00:00.000Z';

    const db = createV1Database(dbPath);
    try {
      db.prepare(
        `INSERT INTO accounts (
          id, slot_id, display_name, status, self_pn_jid, self_lid_jid,
          disconnect_reason, linked_at, created_at, updated_at
        ) VALUES ('acc_1', 'slot-1', 'Main', 'connected', '15550000001@s.whatsapp.net', NULL, NULL, ?, ?, ?)`,
      ).run(now, now, now);

      // Two distinct aliases with different raw strings that normalize to the exact same JID!
      const insertAlias = db.prepare(
        `INSERT INTO aliases (
          alias_id, account_id, alias_name, jid, kind, display_name, allowlisted, created_at, updated_at
        ) VALUES (?, 'acc_1', ?, ?, 'dm', ?, 1, ?, ?)`,
      );
      insertAlias.run('als_1', 'alice-phone', '15551234567:1@s.whatsapp.net', 'Alice 1', now, now);
      insertAlias.run('als_2', 'alice-web', '15551234567:2@s.whatsapp.net', 'Alice 2', now, now);
    } finally {
      db.close();
    }

    // Attempting to open with migration v2 MUST throw a descriptive collision error.
    expect(() => new DurableSqliteDatabase({ dbPath })).toThrow(/collision.*15551234567@s\.whatsapp\.net/i);

    // Verify full atomic rollback: schema_migrations still only has v1, and V2 tables/columns do NOT exist!
    const verifyDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const versions = verifyDb
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as { version: number }[];
      expect(versions).toEqual([{ version: 1 }]);

      const aliasJidIndexTable = verifyDb
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'alias_jid_index'")
        .get();
      expect(aliasJidIndexTable).toBeUndefined();
    } finally {
      verifyDb.close();
    }
  });

  it('resolves colliding idempotency keys via INSERT OR IGNORE ORDER BY created_at ASC so the earliest record wins (C1)', () => {
    const dir = makeTempDir('wa-ds-mig-idem-collide-');
    const dbPath = path.join(dir, 'broker.db');
    const now = '2026-06-01T12:00:00.000Z';
    const futureExpiry = '2099-01-01T00:00:00.000Z';

    const db = createV1Database(dbPath);
    try {
      db.prepare(
        `INSERT INTO accounts (
          id, slot_id, display_name, status, self_pn_jid, self_lid_jid,
          disconnect_reason, linked_at, created_at, updated_at
        ) VALUES ('acc_1', 'slot-1', 'Main', 'connected', '15550000001@s.whatsapp.net', NULL, NULL, ?, ?, ?)`,
      ).run(now, now, now);

      // Simulate two tokens sharing an identity (where both rows map to the same principal_id during v2 upFn)
      // by pre-populating an earlier and later non-expired idempotency row for the same (account, alias, tool, key)
      // plus verifying migration v2's upFn directly when tokens share principal_id.
      const insertOutbox = db.prepare(
        `INSERT INTO outbox (
          id, account_id, alias_id, token_id, mandate_id, action, status, message_id,
          idempotency_key, payload_json, media_ref, media_sha256, approval_reason, cancel_reason,
          error_code, budget_debited, budget_refunded, created_at, updated_at, dispatched_at
        ) VALUES (?, 'acc_1', 'als_1', ?, NULL, 'send:text', 'queued', NULL, 'collide-key', ?, NULL, NULL, NULL, NULL, NULL, 0, 0, ?, ?, NULL)`,
      );
      insertOutbox.run(
        'obx_early',
        'tok_old',
        JSON.stringify({ action: 'send:text', text: 'first' }),
        '2026-06-01T09:00:00.000Z',
        '2026-06-01T09:00:00.000Z',
      );
      insertOutbox.run(
        'obx_late',
        'tok_new',
        JSON.stringify({ action: 'send:text', text: 'second' }),
        '2026-06-01T11:00:00.000Z',
        '2026-06-01T11:00:00.000Z',
      );

      // Insert the LATER row first into V1 idempotency_records to prove ORDER BY created_at ASC (not rowid) decides!
      const insertIdem = db.prepare(
        `INSERT INTO idempotency_records (
          token_id, tool_name, idempotency_key, payload_hash, response_json, outbox_id, created_at, expires_at
        ) VALUES (?, 'wa_send_text', 'collide-key', ?, ?, ?, ?, ?)`,
      );
      insertIdem.run(
        'tok_new',
        '9'.repeat(64),
        JSON.stringify({ outboxId: 'obx_late', status: 'queued' }),
        'obx_late',
        '2026-06-01T11:00:00.000Z',
        futureExpiry,
      );
      insertIdem.run(
        'tok_old',
        '1'.repeat(64),
        JSON.stringify({ outboxId: 'obx_early', status: 'queued' }),
        'obx_early',
        '2026-06-01T09:00:00.000Z',
        futureExpiry,
      );

      // Pre-create tokens sharing principal_id via a custom v2 test wrapper that links tok_new -> tok_old
      // right before running migration v2's upFn, verifying ORDER BY created_at ASC + INSERT OR IGNORE.
      const v2 = MIGRATIONS.find((m) => m.version === 2);
      expect(v2).toBeDefined();
      expect(v2?.upFn).toBeTypeOf('function');
      if (v2?.upFn === undefined) {
        throw new Error('Expected migration v2 with upFn');
      }

      db.exec('BEGIN IMMEDIATE');
      try {
        db.exec(v2.upSql);
        db.prepare(
          `INSERT INTO tokens (
            id, name, token_hash, scopes_json, account_ids_json,
            tainted, expires_at, revoked_at, created_at, updated_at, principal_id
          ) VALUES
            ('tok_old', 'Old', '${'a'.repeat(64)}', '["send:text"]', '["acc_1"]', 0, NULL, NULL, ?, ?, 'prn_shared'),
            ('tok_new', 'New', '${'b'.repeat(64)}', '["send:text"]', '["acc_1"]', 0, NULL, NULL, ?, ?, 'prn_shared')`,
        ).run(now, now, now, now);

        v2.upFn(db);
        db.exec('COMMIT');
      } catch (err) {
        if (db.isTransaction) {
          db.exec('ROLLBACK');
        }
        throw err;
      }

      const migrated = db
        .prepare(
          `SELECT principal_id, token_id, outbox_id, payload_hash, created_at
           FROM idempotency_records`,
        )
        .all() as {
        principal_id: string;
        token_id: string;
        outbox_id: string;
        payload_hash: string;
        created_at: string;
      }[];
      expect(migrated).toEqual([
        {
          principal_id: 'prn_shared',
          token_id: 'tok_old',
          outbox_id: 'obx_early',
          payload_hash: '1'.repeat(64),
          created_at: '2026-06-01T09:00:00.000Z',
        },
      ]);
    } finally {
      db.close();
    }
  });
});
