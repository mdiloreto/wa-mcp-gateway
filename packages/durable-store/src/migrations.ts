import { normalizeJid } from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export interface SqliteMigration {
  readonly version: number;
  readonly name: string;
  readonly upSql: string;
  readonly upFn?: (db: DatabaseSync) => void;
  readonly requiresForeignKeysOff?: boolean;
}

const SEND_IDEMPOTENCY_TOOLS = new Set<string>([
  'wa_send_text',
  'wa_send_media',
  'wa_menu_reply',
]);

function tryParseJsonRecord(json: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(json);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Ignore malformed JSON payloads during legacy idempotency recovery.
  }
  return null;
}

function tryParseStringArray(json: string): string[] {
  try {
    const parsed: unknown = JSON.parse(json);
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === 'string' && v.length > 0);
    }
  } catch {
    // Ignore malformed JSON arrays.
  }
  return [];
}

function migrateV2UpFn(db: DatabaseSync): void {
  const nowIso = new Date().toISOString();

  // 1. M3: Backfill alias_jid_index using TS normalizeJid (rolling back on duplicate normalized JID).
  const aliasRows = db
    .prepare(
      'SELECT alias_id, account_id, alias_name, jid, alt_jids_json FROM aliases ORDER BY alias_id ASC',
    )
    .all() as {
    alias_id: string;
    account_id: string;
    alias_name: string;
    jid: string;
    alt_jids_json: string;
  }[];

  const seenJids = new Map<string, { readonly aliasId: string; readonly aliasName: string }>();
  const updateAliasJid = db.prepare('UPDATE aliases SET jid = ? WHERE alias_id = ?');
  const insertAliasJidIndex = db.prepare(
    'INSERT INTO alias_jid_index (account_id, jid, alias_id) VALUES (?, ?, ?)',
  );

  for (const row of aliasRows) {
    const normalizedPrimary = normalizeJid(row.jid);
    if (normalizedPrimary !== row.jid) {
      updateAliasJid.run(normalizedPrimary, row.alias_id);
    }

    const rawAlts = tryParseStringArray(row.alt_jids_json);
    const allNormalized: string[] = [normalizedPrimary];
    const perAliasSeen = new Set<string>([normalizedPrimary]);
    for (const rawAlt of rawAlts) {
      const normalizedAlt = normalizeJid(rawAlt);
      if (!perAliasSeen.has(normalizedAlt)) {
        perAliasSeen.add(normalizedAlt);
        allNormalized.push(normalizedAlt);
      }
    }

    for (const normJid of allNormalized) {
      const key = `${row.account_id}\0${normJid}`;
      const existing = seenJids.get(key);
      if (existing !== undefined) {
        throw new Error(
          `Migration v2 failed: normalized JID collision for account '${row.account_id}' on '${normJid}' between alias '${existing.aliasId}' (${existing.aliasName}) and alias '${row.alias_id}' (${row.alias_name})`,
        );
      }
      seenJids.set(key, { aliasId: row.alias_id, aliasName: row.alias_name });
      insertAliasJidIndex.run(row.account_id, normJid, row.alias_id);
    }
  }

  // 2. M2: Backfill min_retained_seq = last_seq + 1 for pre-existing pruned accounts.
  const counterRows = db
    .prepare('SELECT account_id, last_seq FROM account_message_counters')
    .all() as { account_id: string; last_seq: number }[];
  const countAccountMessages = db.prepare(
    'SELECT COUNT(*) AS cnt FROM messages WHERE account_id = ?',
  );
  const updateMinRetained = db.prepare(
    'UPDATE account_message_counters SET min_retained_seq = ? WHERE account_id = ?',
  );

  for (const counter of counterRows) {
    const countRow = countAccountMessages.get(counter.account_id) as { cnt: number } | undefined;
    const retainedCount = countRow?.cnt ?? 0;
    if (counter.last_seq > retainedCount) {
      updateMinRetained.run(counter.last_seq + 1, counter.account_id);
    }
  }

  // 3. M10: Backfill messages.origin = 'gateway' for previously gateway-sent echoes
  //    (both same-account outbound echoes and cross-account observed echoes).
  db.exec(`
    UPDATE messages
    SET origin = 'gateway'
    WHERE EXISTS (
      SELECT 1 FROM outbox o
      WHERE o.message_id = messages.message_id
        AND o.message_id IS NOT NULL
        AND o.status IN ('claimed','dispatched','server_ack','delivered','read','uncertain')
        AND (o.account_id != messages.account_id OR messages.direction = 'outbound')
    );
  `);

  // 4. C1/C2: Rebuild idempotency_records with principal-scoped composite PK and audit dropped unrecoverable rows.
  db.exec(`
    CREATE TABLE idempotency_records_v2 (
      principal_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      alias_id TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      token_id TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      response_json TEXT NOT NULL,
      outbox_id TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      PRIMARY KEY (principal_id, account_id, alias_id, tool_name, idempotency_key)
    );
  `);

  const activeIdemRows = db
    .prepare(
      `SELECT token_id, tool_name, idempotency_key, payload_hash, response_json, outbox_id, created_at, expires_at
       FROM idempotency_records
       WHERE expires_at > ?
       ORDER BY created_at ASC, token_id ASC, tool_name ASC, idempotency_key ASC`,
    )
    .all(nowIso) as {
    token_id: string;
    tool_name: string;
    idempotency_key: string;
    payload_hash: string;
    response_json: string;
    outbox_id: string | null;
    created_at: string;
    expires_at: string;
  }[];

  const selectToken = db.prepare(
    'SELECT id, principal_id, account_ids_json FROM tokens WHERE id = ?',
  );
  const selectOutbox = db.prepare('SELECT account_id, alias_id FROM outbox WHERE id = ?');
  const selectMediaRefAccount = db.prepare('SELECT account_id FROM media_refs WHERE media_ref = ?');
  const insertIdemV2 = db.prepare(
    `INSERT OR IGNORE INTO idempotency_records_v2 (
      principal_id, account_id, alias_id, tool_name, idempotency_key,
      token_id, payload_hash, response_json, outbox_id, created_at, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  let droppedUnrecoverableCount = 0;
  let collidedCount = 0;

  for (const row of activeIdemRows) {
    const tokenRow = selectToken.get(row.token_id) as
      | { id: string; principal_id: string | null; account_ids_json: string }
      | undefined;
    const principalId = tokenRow?.principal_id ?? tokenRow?.id ?? row.token_id;
    const isSendTool = SEND_IDEMPOTENCY_TOOLS.has(row.tool_name);

    let accountId: string | null = null;
    let aliasId: string | null = null;

    if (row.outbox_id !== null) {
      const outboxRow = selectOutbox.get(row.outbox_id) as
        | { account_id: string; alias_id: string }
        | undefined;
      if (outboxRow !== undefined) {
        accountId = outboxRow.account_id;
        aliasId = isSendTool ? outboxRow.alias_id : '';
      }
    }

    if (accountId === null && !isSendTool) {
      const parsedResp = tryParseJsonRecord(row.response_json);
      if (
        parsedResp !== null &&
        typeof parsedResp.accountId === 'string' &&
        parsedResp.accountId.length > 0
      ) {
        accountId = parsedResp.accountId;
      } else if (
        parsedResp !== null &&
        typeof parsedResp.mediaRef === 'string' &&
        parsedResp.mediaRef.length > 0
      ) {
        const mediaRefRow = selectMediaRefAccount.get(parsedResp.mediaRef) as
          | { account_id: string }
          | undefined;
        if (mediaRefRow !== undefined) {
          accountId = mediaRefRow.account_id;
        }
      }

      if (accountId === null && tokenRow !== undefined) {
        const tokenAccountIds = tryParseStringArray(tokenRow.account_ids_json);
        if (tokenAccountIds.length === 1 && tokenAccountIds[0] !== undefined) {
          accountId = tokenAccountIds[0];
        }
      }

      if (accountId !== null) {
        aliasId = '';
      }
    }

    if (accountId === null || aliasId === null) {
      droppedUnrecoverableCount += 1;
      continue;
    }

    const res = insertIdemV2.run(
      principalId,
      accountId,
      aliasId,
      row.tool_name,
      row.idempotency_key,
      row.token_id,
      row.payload_hash,
      row.response_json,
      row.outbox_id,
      row.created_at,
      row.expires_at,
    );
    if (Number(res.changes) === 0) {
      collidedCount += 1;
    }
  }

  db.exec(`
    DROP TABLE idempotency_records;
    ALTER TABLE idempotency_records_v2 RENAME TO idempotency_records;
    CREATE INDEX idx_idempotency_expires ON idempotency_records (expires_at);
  `);

  if (droppedUnrecoverableCount > 0) {
    db.prepare(
      `INSERT INTO audit_events (
        event_id, timestamp, severity, event_type, actor_type, actor_id,
        account_id, alias_id, outbox_id, mandate_id, rule_id, payload_hash, metadata_json
      ) VALUES (?, ?, 'warn', 'migration_v2_idempotency_dropped', 'broker', 'migration_v2', NULL, NULL, NULL, NULL, NULL, NULL, ?)`,
    ).run(
      `aud_${randomUUID()}`,
      nowIso,
      JSON.stringify({
        droppedCount: droppedUnrecoverableCount,
        ...(collidedCount > 0 ? { collidedCount } : {}),
      }),
    );
  }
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
  {
    version: 2,
    name: 'v2_agent_mesh_readiness',
    upSql: `
      ALTER TABLE tokens ADD COLUMN read_alias_ids_json TEXT NULL;
      ALTER TABLE tokens ADD COLUMN identity_alias_ids_json TEXT NULL;
      ALTER TABLE tokens ADD COLUMN principal_id TEXT NULL;
      UPDATE tokens SET principal_id = id WHERE principal_id IS NULL;

      ALTER TABLE aliases ADD COLUMN alt_jids_json TEXT NOT NULL DEFAULT '[]';
      CREATE TABLE alias_jid_index (
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        jid TEXT NOT NULL,
        alias_id TEXT NOT NULL REFERENCES aliases(alias_id) ON DELETE CASCADE,
        PRIMARY KEY (account_id, jid)
      );
      CREATE INDEX idx_alias_jid_index_alias ON alias_jid_index (alias_id);

      ALTER TABLE messages ADD COLUMN participant_alias_id TEXT NULL;
      ALTER TABLE messages ADD COLUMN origin TEXT NOT NULL DEFAULT 'device' CHECK (origin IN ('device', 'gateway'));
      ALTER TABLE messages ADD COLUMN quoted_message_id TEXT NULL;

      ALTER TABLE account_message_counters ADD COLUMN min_retained_seq INTEGER NOT NULL DEFAULT 1 CHECK (min_retained_seq >= 1);

      CREATE TABLE alias_prune_watermarks (
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        alias_id TEXT NOT NULL,
        max_pruned_seq INTEGER NOT NULL CHECK (max_pruned_seq >= 1),
        PRIMARY KEY (account_id, alias_id)
      );

      ALTER TABLE outbox ADD COLUMN claimed_at TEXT NULL;
      UPDATE outbox
        SET claimed_at = COALESCE(dispatched_at, updated_at, created_at)
        WHERE status IN ('claimed','dispatched','server_ack','delivered','read','failed','uncertain')
          AND claimed_at IS NULL;
      DROP INDEX IF EXISTS idx_outbox_mandate;
      CREATE INDEX idx_outbox_mandate_window ON outbox (mandate_id, COALESCE(claimed_at, created_at));

      ALTER TABLE mandates ADD COLUMN rate_limit_count INTEGER NULL CHECK (rate_limit_count IS NULL OR (rate_limit_count >= 1 AND rate_limit_count <= 10000));
      ALTER TABLE mandates ADD COLUMN rate_limit_period_seconds INTEGER NULL CHECK (rate_limit_period_seconds IS NULL OR (rate_limit_period_seconds >= 60 AND rate_limit_period_seconds <= 7776000));
    `,
    upFn: migrateV2UpFn,
  },
  {
    version: 3,
    name: 'v3_public_desktop_readiness',
    upSql: `
      ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'bot' CHECK (role IN ('bot', 'personal'));
      ALTER TABLE messages ADD COLUMN menu_options_json TEXT NULL;

      CREATE TABLE known_chats (
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        jid TEXT NOT NULL,
        chat_type TEXT NOT NULL CHECK (chat_type IN ('dm', 'group')),
        display_name TEXT NOT NULL,
        last_activity_at TEXT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (account_id, jid)
      );
      CREATE INDEX idx_known_chats_account_activity
        ON known_chats (account_id, last_activity_at DESC, updated_at DESC);
    `,
  },
  {
    version: 4,
    name: 'v4_permission_hierarchy_and_passkey_stepup',
    requiresForeignKeysOff: true,
    upSql: `
      ALTER TABLE accounts ADD COLUMN read_mode TEXT NOT NULL DEFAULT 'whitelist' CHECK (read_mode IN ('whitelist', 'all_except_blacklist'));
      ALTER TABLE accounts ADD COLUMN allow_unresolved_lid_auto_alias INTEGER NOT NULL DEFAULT 0 CHECK (allow_unresolved_lid_auto_alias IN (0, 1));

      ALTER TABLE aliases ADD COLUMN source TEXT NOT NULL DEFAULT 'owner' CHECK (source IN ('owner', 'auto'));

      ALTER TABLE messages ADD COLUMN participant_jid TEXT NULL;
      CREATE INDEX idx_messages_account_participant_jid ON messages (account_id, participant_jid);

      ALTER TABLE tokens ADD COLUMN permission_tier TEXT NULL CHECK (permission_tier IS NULL OR permission_tier IN ('L0','L1','L2','L3','L4'));

      CREATE TABLE broker_keys (
        name TEXT PRIMARY KEY,
        key_hex TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE jid_pairs (
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        pn_jid TEXT NOT NULL,
        lid_jid TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (account_id, pn_jid, lid_jid)
      );
      CREATE INDEX idx_jid_pairs_account_pn ON jid_pairs (account_id, pn_jid);
      CREATE INDEX idx_jid_pairs_account_lid ON jid_pairs (account_id, lid_jid);

      CREATE TABLE chat_blacklists (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        token_id TEXT NULL REFERENCES tokens(id) ON DELETE CASCADE,
        alias_id TEXT NULL,
        scope TEXT NOT NULL CHECK (scope IN ('read', 'write', 'both')),
        reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        revoked_at TEXT NULL
      );
      CREATE TABLE chat_blacklist_jids (
        blacklist_id TEXT NOT NULL REFERENCES chat_blacklists(id) ON DELETE CASCADE,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        jid TEXT NOT NULL,
        PRIMARY KEY (blacklist_id, jid)
      );
      CREATE INDEX idx_chat_blacklists_account_active ON chat_blacklists (account_id, revoked_at);
      CREATE INDEX idx_chat_blacklists_token_active ON chat_blacklists (token_id, revoked_at);
      CREATE INDEX idx_chat_blacklist_jids_lookup ON chat_blacklist_jids (account_id, jid);

      CREATE TABLE elevation_grants (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
        actions_json TEXT NOT NULL,
        target_mode TEXT NOT NULL CHECK (target_mode IN ('whitelist', 'all_except_blacklist')),
        alias_ids_json TEXT NOT NULL DEFAULT '[]',
        budget_total INTEGER NOT NULL CHECK (budget_total >= 1 AND budget_total <= 100),
        budget_remaining INTEGER NOT NULL CHECK (budget_remaining >= 0 AND budget_remaining <= budget_total),
        rate_limit_count INTEGER NULL CHECK (rate_limit_count IS NULL OR (rate_limit_count >= 1 AND rate_limit_count <= 1000)),
        rate_limit_period_seconds INTEGER NULL CHECK (rate_limit_period_seconds IS NULL OR (rate_limit_period_seconds >= 60 AND rate_limit_period_seconds <= 3600)),
        approval_mode TEXT NOT NULL DEFAULT 'required' CHECK (approval_mode IN ('required', 'auto')),
        approver_acr TEXT NOT NULL CHECK (approver_acr IN ('mfa', 'phishing_resistant')),
        reason TEXT NOT NULL DEFAULT '',
        expires_at TEXT NOT NULL,
        revoked_at TEXT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX idx_elevation_grants_lookup ON elevation_grants (account_id, token_id, revoked_at, expires_at);

      ALTER TABLE outbox ADD COLUMN elevation_grant_id TEXT NULL REFERENCES elevation_grants(id);
      ALTER TABLE outbox ADD COLUMN owner_approved_at TEXT NULL;
      CREATE INDEX idx_outbox_elevation_window ON outbox (elevation_grant_id, COALESCE(claimed_at, created_at));

      CREATE TRIGGER outbox_single_auth_source_insert
      BEFORE INSERT ON outbox
      WHEN NEW.mandate_id IS NOT NULL AND NEW.elevation_grant_id IS NOT NULL
      BEGIN
        SELECT RAISE(ABORT, 'outbox row cannot reference both mandate_id and elevation_grant_id');
      END;

      CREATE TRIGGER outbox_single_auth_source_update
      BEFORE UPDATE ON outbox
      WHEN NEW.mandate_id IS NOT NULL AND NEW.elevation_grant_id IS NOT NULL
      BEGIN
        SELECT RAISE(ABORT, 'outbox row cannot reference both mandate_id and elevation_grant_id');
      END;

      CREATE TABLE stepup_factors_new (
        id TEXT PRIMARY KEY,
        factor_type TEXT NOT NULL CHECK (factor_type IN ('totp','passphrase','passkey')),
        label TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );
      INSERT INTO stepup_factors_new (id, factor_type, label, metadata_json, active, created_at, revoked_at)
        SELECT id, factor_type, label, metadata_json, active, created_at, revoked_at FROM stepup_factors;
      DROP TABLE stepup_factors;
      ALTER TABLE stepup_factors_new RENAME TO stepup_factors;
      CREATE INDEX idx_stepup_factors_active ON stepup_factors (active);

      ALTER TABLE stepup_challenges ADD COLUMN challenge_nonce TEXT NULL;
      ALTER TABLE stepup_challenges ADD COLUMN params_json TEXT NULL;
      ALTER TABLE stepup_challenges ADD COLUMN verified_at TEXT NULL;
      ALTER TABLE stepup_challenges ADD COLUMN verified_acr TEXT NULL CHECK (verified_acr IS NULL OR verified_acr IN ('mfa','phishing_resistant'));
      ALTER TABLE stepup_challenges ADD COLUMN verified_expires_at TEXT NULL;

      CREATE TABLE stepup_pop_challenges (
        id TEXT PRIMARY KEY,
        nonce TEXT NOT NULL,
        public_key_spki_sha256 TEXT NOT NULL,
        rp_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE batch_executions (
        batch_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 5,
    name: 'v5_stepup_factor_lockout_and_compat',
    upSql: `
      ALTER TABLE stepup_factors ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0);
      ALTER TABLE stepup_factors ADD COLUMN locked_until TEXT NULL;
    `,
    upFn: (db) => {
      const msgCols = db.prepare('PRAGMA table_info(messages)').all() as { name: string }[];
      if (!msgCols.some((c) => c.name === 'participant_jid')) {
        db.exec('ALTER TABLE messages ADD COLUMN participant_jid TEXT NULL');
      }
      db.exec(
        'CREATE INDEX IF NOT EXISTS idx_messages_account_participant_jid ON messages (account_id, participant_jid)',
      );
    },
  },
  {
    version: 6,
    name: 'v6_open_permission_axes',
    upSql: `
      ALTER TABLE accounts ADD COLUMN write_scope TEXT NOT NULL DEFAULT 'mandate' CHECK (write_scope IN ('none', 'mandate', 'known_chats'));
      ALTER TABLE accounts ADD COLUMN open_approval TEXT NOT NULL DEFAULT 'required' CHECK (open_approval IN ('required', 'elevation', 'auto'));
      ALTER TABLE accounts ADD COLUMN media_approval TEXT NOT NULL DEFAULT 'required' CHECK (media_approval IN ('required', 'auto'));
      ALTER TABLE accounts ADD COLUMN send_quota_json TEXT NOT NULL DEFAULT '{}';

      ALTER TABLE tokens ADD COLUMN write_ceiling TEXT NOT NULL DEFAULT 'mandate' CHECK (write_ceiling IN ('mandate', 'known_chats'));

      ALTER TABLE outbox ADD COLUMN auth_path TEXT NULL CHECK (auth_path IS NULL OR auth_path IN ('mandate', 'elevation', 'open', 'policy'));
      CREATE INDEX idx_outbox_account_window ON outbox (account_id, COALESCE(claimed_at, created_at));
    `,
  },
  {
    version: 7,
    name: 'v7_full_read_history',
    upSql: `
      ALTER TABLE accounts RENAME COLUMN read_mode TO read_mode_v6;
      ALTER TABLE accounts ADD COLUMN read_mode TEXT NOT NULL DEFAULT 'whitelist'
        CHECK (read_mode IN ('whitelist', 'all_except_blacklist', 'full'));
      UPDATE accounts SET read_mode = read_mode_v6;
      ALTER TABLE accounts DROP COLUMN read_mode_v6;

      ALTER TABLE messages ADD COLUMN history INTEGER NOT NULL DEFAULT 0 CHECK (history IN (0, 1));
      ALTER TABLE messages ADD COLUMN full_only INTEGER NOT NULL DEFAULT 0 CHECK (full_only IN (0, 1));
      CREATE INDEX idx_messages_chat_time ON messages (account_id, alias_id, timestamp, account_seq);
      CREATE INDEX idx_messages_account_time ON messages (account_id, timestamp, account_seq);
      CREATE INDEX idx_messages_rolling ON messages (
        account_id, alias_id, history ASC, CASE WHEN history = 1 THEN timestamp END DESC, account_seq DESC
      ) WHERE history = 0 OR full_only = 0;
      CREATE INDEX idx_messages_live_seq ON messages (account_id, account_seq) WHERE history = 0;

      -- messages has a TEXT primary key. Give FTS stable integer keys across VACUUM and backups.
      CREATE TABLE message_search_keys (
        id INTEGER PRIMARY KEY,
        message_id TEXT NOT NULL UNIQUE REFERENCES messages(id) ON DELETE CASCADE
      );
      CREATE VIRTUAL TABLE message_search USING fts5(
        body, caption, content='', contentless_delete=1
      );
      INSERT INTO message_search(message_search, rank) VALUES ('secure-delete', 1);
      INSERT INTO message_search_keys(message_id) SELECT id FROM messages;
      INSERT INTO message_search(rowid, body, caption)
        SELECT k.id, json_extract(m.fields_json, '$.text.value'), json_extract(m.fields_json, '$.caption.value')
        FROM messages m JOIN message_search_keys k ON k.message_id = m.id;

      CREATE TRIGGER message_search_insert AFTER INSERT ON messages BEGIN
        INSERT INTO message_search_keys(message_id) VALUES (NEW.id);
        INSERT INTO message_search(rowid, body, caption)
          VALUES (last_insert_rowid(), json_extract(NEW.fields_json, '$.text.value'),
                  json_extract(NEW.fields_json, '$.caption.value'));
      END;
      CREATE TRIGGER message_search_delete AFTER DELETE ON message_search_keys BEGIN
        DELETE FROM message_search WHERE rowid = OLD.id;
      END;
      CREATE TRIGGER message_search_update AFTER UPDATE OF fields_json ON messages BEGIN
        UPDATE message_search SET body = json_extract(NEW.fields_json, '$.text.value'),
                                  caption = json_extract(NEW.fields_json, '$.caption.value')
          WHERE rowid = (SELECT id FROM message_search_keys WHERE message_id = NEW.id);
      END;
    `,
  },
  {
    version: 8,
    name: 'v8_stepup_oob_lock_state',
    upSql: `
      CREATE TABLE stepup_oob_lock (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
        locked_until TEXT NULL,
        last_failed_at TEXT NULL
      );
      INSERT INTO stepup_oob_lock (id) VALUES (1);
    `,
  },
  {
    version: 9,
    name: 'v9_stepup_auto_approve_outbox',
    // Additive and nullable: the previous broker keeps working on a migrated database.
    upSql: `
      ALTER TABLE stepup_challenges ADD COLUMN auto_approve_outbox_id TEXT NULL;
      CREATE INDEX idx_stepup_challenges_auto_approve_outbox
        ON stepup_challenges (auto_approve_outbox_id) WHERE auto_approve_outbox_id IS NOT NULL;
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

    const toggleFk = migration.requiresForeignKeysOff === true;
    if (toggleFk) {
      db.exec('PRAGMA foreign_keys = OFF');
    }

    let fkRestoreError: Error | null = null;
    try {
      db.exec('BEGIN IMMEDIATE');
      try {
        db.exec(migration.upSql);
        if (migration.upFn !== undefined) {
          migration.upFn(db);
        }
        if (toggleFk) {
          const fkViolations = db.prepare('PRAGMA foreign_key_check').all();
          if (fkViolations.length > 0) {
            throw new Error(
              `Migration v${migration.version} (${migration.name}) failed PRAGMA foreign_key_check with ${fkViolations.length} violation(s): ${JSON.stringify(fkViolations)}`,
            );
          }
        }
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
    } finally {
      if (toggleFk) {
        db.exec('PRAGMA foreign_keys = ON');
        const fkRow = db.prepare('PRAGMA foreign_keys').get() as
          | { foreign_keys?: number }
          | undefined;
        if (fkRow?.foreign_keys !== 1) {
          fkRestoreError = new Error(
            `Failed to re-enable SQLite foreign_keys after migration v${migration.version}: got ${String(fkRow?.foreign_keys)}`,
          );
        }
      }
    }

    if (fkRestoreError !== null) {
      throw fkRestoreError;
    }
  }

  return newlyApplied;
}
