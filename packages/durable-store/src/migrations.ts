import type { DatabaseSync } from 'node:sqlite';

export interface SqliteMigration {
  readonly version: number;
  readonly name: string;
  readonly upSql: string;
}

export const MIGRATIONS: readonly SqliteMigration[] = Object.freeze([
  {
    version: 1,
    name: 'v1_initial_durable_schema',
    upSql: `
      CREATE TABLE accounts (
        id TEXT PRIMARY KEY,
        slot_id TEXT UNIQUE,
        display_name TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('unbound','disconnected','connecting','connected','unlinked','halted')),
        self_pn_jid TEXT,
        self_lid_jid TEXT,
        disconnect_reason TEXT,
        linked_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE aliases (
        alias_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        alias_name TEXT NOT NULL,
        jid TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('dm','group')),
        display_name TEXT NOT NULL,
        allowlisted INTEGER NOT NULL DEFAULT 0 CHECK (allowlisted IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (account_id, alias_name)
      );
      CREATE INDEX idx_aliases_account_jid ON aliases (account_id, jid);

      CREATE TABLE policies (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        alias_id TEXT,
        profiles_json TEXT NOT NULL,
        approval_default TEXT NOT NULL DEFAULT 'required' CHECK (approval_default IN ('required','auto')),
        quotas_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE UNIQUE INDEX idx_policies_account_default
        ON policies (account_id)
        WHERE alias_id IS NULL;
      CREATE UNIQUE INDEX idx_policies_account_alias
        ON policies (account_id, alias_id)
        WHERE alias_id IS NOT NULL;

      CREATE TABLE mandates (
        id TEXT PRIMARY KEY,
        version INTEGER NOT NULL CHECK (version >= 1),
        previous_mandate_id TEXT REFERENCES mandates(id),
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        token_ids_json TEXT NOT NULL,
        alias_ids_json TEXT NOT NULL,
        actions_json TEXT NOT NULL,
        budget_total INTEGER NOT NULL CHECK (budget_total >= 0),
        budget_remaining INTEGER NOT NULL CHECK (budget_remaining >= 0 AND budget_remaining <= budget_total),
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        approval_mode TEXT NOT NULL DEFAULT 'required' CHECK (approval_mode IN ('required','auto')),
        created_at TEXT NOT NULL
      );
      CREATE INDEX idx_mandates_account_active ON mandates (account_id, revoked_at, expires_at);
      CREATE INDEX idx_mandates_previous ON mandates (previous_mandate_id);

      CREATE TABLE tokens (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        scopes_json TEXT NOT NULL,
        account_ids_json TEXT NOT NULL,
        tainted INTEGER NOT NULL CHECK (tainted IN (0, 1)),
        expires_at TEXT,
        revoked_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX idx_tokens_hash ON tokens (token_hash);

      CREATE TABLE stepup_bootstrap (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        secret_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        consumed_at TEXT
      );

      CREATE TABLE stepup_factors (
        id TEXT PRIMARY KEY,
        factor_type TEXT NOT NULL CHECK (factor_type IN ('totp','passphrase')),
        label TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX idx_stepup_factors_active ON stepup_factors (active);

      CREATE TABLE stepup_challenges (
        id TEXT PRIMARY KEY,
        factor_id TEXT NOT NULL REFERENCES stepup_factors(id),
        operation TEXT NOT NULL,
        op_hash TEXT NOT NULL,
        code_hash TEXT,
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        invalidated_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX idx_stepup_challenges_op_hash ON stepup_challenges (op_hash, expires_at);

      -- Immutable append-only audit log: ZERO foreign keys to mutable tables.
      CREATE TABLE audit_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('info','warn','high','critical')),
        event_type TEXT NOT NULL,
        actor_type TEXT NOT NULL CHECK (actor_type IN ('owner','agent','broker','transport')),
        actor_id TEXT NOT NULL,
        account_id TEXT,
        alias_id TEXT,
        outbox_id TEXT,
        mandate_id TEXT,
        rule_id TEXT,
        payload_hash TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX idx_audit_events_timestamp ON audit_events (timestamp);
      CREATE INDEX idx_audit_events_account_seq ON audit_events (account_id, seq);
      CREATE INDEX idx_audit_events_type_seq ON audit_events (event_type, seq);

      CREATE TRIGGER audit_events_no_update
      BEFORE UPDATE ON audit_events
      BEGIN
        SELECT RAISE(ABORT, 'audit_events is immutable');
      END;

      CREATE TRIGGER audit_events_no_delete
      BEFORE DELETE ON audit_events
      BEGIN
        SELECT RAISE(ABORT, 'audit_events is immutable');
      END;

      CREATE TABLE account_message_counters (
        account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        last_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_seq >= 0)
      );

      CREATE TABLE messages (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        alias_id TEXT NOT NULL,
        message_id TEXT NOT NULL,
        account_seq INTEGER NOT NULL CHECK (account_seq >= 1),
        direction TEXT NOT NULL CHECK (direction IN ('inbound','outbound')),
        timestamp TEXT NOT NULL,
        fields_json TEXT NOT NULL,
        media_meta_json TEXT,
        interactive_menu_json TEXT,
        created_at TEXT NOT NULL,
        UNIQUE (account_id, account_seq),
        UNIQUE (account_id, message_id)
      );
      CREATE INDEX idx_messages_account_seq ON messages (account_id, account_seq);
      CREATE INDEX idx_messages_account_alias_seq ON messages (account_id, alias_id, account_seq);

      CREATE TABLE media_blobs (
        sha256 TEXT PRIMARY KEY,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 1),
        mime_type TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE media_refs (
        media_ref TEXT PRIMARY KEY,
        sha256 TEXT NOT NULL REFERENCES media_blobs(sha256),
        token_id TEXT NOT NULL,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        mime_type TEXT NOT NULL,
        file_name TEXT NOT NULL,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 1),
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX idx_media_refs_token_expires ON media_refs (token_id, expires_at);
      CREATE INDEX idx_media_refs_sha256 ON media_refs (sha256);
      CREATE INDEX idx_media_refs_account ON media_refs (account_id, media_ref);

      CREATE TABLE media_stage_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_id TEXT NOT NULL,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 1),
        created_at TEXT NOT NULL
      );
      CREATE INDEX idx_media_stage_events_token_created ON media_stage_events (token_id, created_at);

      CREATE TABLE outbox (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        alias_id TEXT NOT NULL,
        token_id TEXT NOT NULL,
        mandate_id TEXT REFERENCES mandates(id),
        action TEXT NOT NULL CHECK (action IN ('send:text','send:media','send:menu')),
        status TEXT NOT NULL CHECK (status IN (
          'pending_approval',
          'queued',
          'claimed',
          'dispatched',
          'server_ack',
          'delivered',
          'read',
          'failed_prewrite',
          'failed',
          'uncertain',
          'cancelled'
        )),
        message_id TEXT UNIQUE,
        idempotency_key TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        media_ref TEXT,
        media_sha256 TEXT,
        approval_reason TEXT CHECK (
          approval_reason IS NULL OR
          approval_reason IN ('default_policy','group_send','lethal_trifecta','media_send')
        ),
        cancel_reason TEXT CHECK (
          cancel_reason IS NULL OR
          cancel_reason IN ('owner_rejected','agent_cancelled','policy_reeval')
        ),
        error_code TEXT,
        budget_debited INTEGER NOT NULL DEFAULT 0 CHECK (budget_debited IN (0, 1)),
        budget_refunded INTEGER NOT NULL DEFAULT 0 CHECK (budget_refunded IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        dispatched_at TEXT
      );
      CREATE INDEX idx_outbox_account_status_created ON outbox (account_id, status, created_at);
      CREATE INDEX idx_outbox_status ON outbox (status);
      CREATE INDEX idx_outbox_media_ref ON outbox (media_ref);
      CREATE INDEX idx_outbox_media_sha256 ON outbox (media_sha256);
      CREATE INDEX idx_outbox_message_id ON outbox (message_id);

      CREATE TABLE idempotency_records (
        token_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        response_json TEXT NOT NULL,
        outbox_id TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        PRIMARY KEY (token_id, tool_name, idempotency_key)
      );
      CREATE INDEX idx_idempotency_expires ON idempotency_records (expires_at);
    `,
  },
]);

export function applyMigrations(
  db: DatabaseSync,
  migrations: readonly SqliteMigration[] = MIGRATIONS,
): number[] {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db
    .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
    .all() as { version: number }[];
  const appliedSet = new Set<number>(appliedRows.map((row) => row.version));

  const sorted = [...migrations].sort((a, b) => a.version - b.version);
  const newlyApplied: number[] = [];

  for (const migration of sorted) {
    if (appliedSet.has(migration.version)) {
      continue;
    }

    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(migration.upSql);
      db.prepare(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
      ).run(migration.version, migration.name, new Date().toISOString());
      db.exec('COMMIT');
      newlyApplied.push(migration.version);
    } catch (err) {
      if (db.isTransaction) {
        db.exec('ROLLBACK');
      }
      throw err;
    }
  }

  return newlyApplied;
}
