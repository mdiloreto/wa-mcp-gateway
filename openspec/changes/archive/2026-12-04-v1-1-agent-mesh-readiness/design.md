# Design

## Context

`wa-mcp-gateway` V1 (`b5d5fe2`) is a pnpm/TypeScript monorepo split into four library packages (`core-contracts`, `durable-store`, `policy-guard`, `transport-baileys`) and five runtime apps (`broker`, `mcp-server`, `owner-cli`, `transport-worker`, `egress-proxy`). See `proposal.md` for motivation and scope.

Key existing architectural invariants that V1.1 MUST preserve:
- `core-contracts` has zero dependencies on storage, transport, or MCP SDK packages, and defines all shared/MCP schemas as pure Zod v4 `z.strictObject` primitives without `.transform`, `.pipe`, or `.refine` so JSON Schema exports emit `additionalProperties: false`.
- `apps/broker` is the sole process opening `durable-store` (SQLite WAL, `synchronous=FULL`, `foreign_keys=ON`) and executing `policy-guard`. Broker is the security enforcement authority for all Agent API calls (MCP-server validation is defense-in-depth only).
- `apps/mcp-server` registers exactly 12 curated tools, holds zero super-credentials, and instantiates a per-request `McpServer` verified via broker `POST /v1/token/introspect` on every JSON-RPC method.
- `apps/owner-cli` depends only on `core-contracts` among workspace packages and communicates exclusively over `/run/wa-gateway/owner.sock` (`0600`).
- `apps/transport-worker` / `packages/transport-baileys` never leak raw JIDs outside transport/broker RPC boundaries.
- V1 `packages/durable-store/src/database.ts` already executes `VACUUM INTO ?` via parameterized SQLite binding with `SAFE_BACKUP_FILENAME_REGEX` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`), so pre-upgrade backups are SQL-injection safe.

## Goals / Non-Goals

**Goals:**
- Deliver all 9 V1.1 additive capabilities while grandfathering legacy V1 tokens (`readAliasIds: null`) and V1 mandates (>90d expiry), keeping the exact curated 12-tool MCP allowlist, and preserving workspace dependency boundaries.
- Execute a single transactional SQLite migration v2 (`v2_agent_mesh_readiness`, combining DDL SQL and an in-transaction TypeScript `upFn` hook) that preserves valid V1 data, normalizes `alias_jid_index` via `normalizeJid`, backfills `messages.origin`, `outbox.claimed_at`, pruned-account watermarks, and principal-scoped `idempotency_records`, and audits dropped unrecoverable idempotency rows.
- Close all identified security, oracle, and liveness edge cases: principal-scoped idempotency (`tokens.principal_id` + `--replaces`), sender-verified anti-forgery `origin`, separate `identityAliasIds` for group participants, oracle-free `ERR_FORBIDDEN` on aliases/media/outbox, per-alias prune watermarks with non-hot-looping cursor advancement, approval-burst-safe rolling rate limits anchored on `COALESCE(claimed_at, created_at)` with non-cancelling claim skips, and same-chat batched `quotedMessageId` verification.

**Non-Goals:**
- Introducing webhooks, push delivery, routing tables, domain-specific schemas, sender roles, or a 13th MCP tool.
- Altering `egress-proxy`, `sandbox-runtime`, or the 11-state outbox transition matrix (`pending_approval`, `queued`, `claimed`, `dispatched`, `server_ack`, `delivered`, `read`, `failed_prewrite`, `failed`, `uncertain`, `cancelled`).
- Retroactively invalidating existing V1 mandates with expiry horizons beyond 90 days or forcing legacy tokens to become scoped before operator rotation.

## Decisions

### 1. Canonical `ERR_FORBIDDEN`, Fail-Closed `readAliasIds` & Separate `identityAliasIds`
- **Decision:** Add `ERR_FORBIDDEN` (`httpStatus: 403`, `retryable: false`) to `core-contracts` `ERROR_CODES` / `ERROR_REGISTRY`. Add nullable `read_alias_ids_json TEXT NULL`, `identity_alias_ids_json TEXT NULL`, and `principal_id TEXT NULL` to `tokens`.
- **Non-empty fail-closed schema (`H8`):** Both `readAliasIds` and `identityAliasIds` use `z.array(z.string().min(1)).min(1).nullable()` (rejecting empty `[]` at schema and issuance with `ERR_VALIDATION`).
- **Multi-account fail-closed rule (`H8`):** When `token.readAliasIds !== null`, compute the per-account authorized alias subset by intersecting `token.readAliasIds` with the target account's registered aliases. If that intersection is empty for an authorized account `acct_b`, grant **zero read access** on `acct_b` (unfiltered `wa_aliases_list` / `wa_messages_list` / `wa_messages_wait` return empty; any explicit alias request returns `ERR_FORBIDDEN`) — never fall back to account-wide read.
- **Oracle-free enforcement (`H4`, `H8`) — broker is the authority:**
  - `wa_aliases_list`: Filter strictly to `id ∈ readAliasIds`.
  - `wa_messages_list` / `wa_messages_wait`: Validate every requested `aliasId` / `aliasIds` entry against `token.readAliasIds` **before** querying `aliases` or `messages`, failing closed with identical `ERR_FORBIDDEN` for nonexistent and unauthorized aliases.
  - `wa_media_download`: When `token.readAliasIds !== null`, if the target `messageId` does not exist, has no media, OR belongs to an alias outside `readAliasIds`, return the **identical** `ERR_FORBIDDEN` error (zero message-existence oracle).
  - `wa_outbox_status`: For any caller, permit access only when the outbox item's owning token shares the caller's effective `principal_id` (`COALESCE(owner.principal_id, owner.id) === callerPrincipalId`) OR (`readAliasIds === null` on the authorized account, OR `readAliasIds !== null && item.aliasId ∈ readAliasIds`). Return identical `ERR_FORBIDDEN` (for scoped tokens) or `ERR_NOT_FOUND` (for unscoped tokens) when missing or unauthorized.
- **Separate participant identity grant (`H5`, `L4`):** Group agents (e.g., `expense-agent`) need to identify group participants (`flor`, `mateo`) without being able to read those people's DMs. Adding optional `identityAliasIds` (`--identity-aliases <id,...>`, step-up bound) separates participant identity visibility from chat read scope:
  - For tokens with `readAliasIds !== null`: project `participantAliasId` ONLY when `participantAliasId` is in `token.identityAliasIds` (if non-null) OR `token.readAliasIds` (fallback when `identityAliasIds` is null), AND the alias still exists.
  - For legacy unscoped tokens (`readAliasIds === null`): project `participantAliasId` when resolved and alias exists (or restricted to `identityAliasIds` if explicitly set).
- **Startup self-inspection (`H7`):** Expose `readAliasIds`, `identityAliasIds`, and `gatewayCapabilities` on `WaAccountsListOutputSchema` so downstream SDKs can verify both gateway support AND their own token's scoping fail-closed at startup.
- **CLI warning:** `wa-owner token issue` emits a clear warning to `stderr` (and `warnings: string[]` in `--json`) when issuing a token with `read` or `media:download` scope without `--read-aliases`.

### 2. Pure `z.strictObject` Mutual Exclusivity for `aliasId` vs `aliasIds`
- **Decision:** Add `aliasIds: z.array(z.string().min(1)).min(1).max(64).optional()` to `WaMessagesListInputSchema` and `WaMessagesWaitInputSchema` without `.refine()`. Provide a shared `resolveRequestedAliasFilter(input)` helper in `core-contracts` throwing `GatewayError('ERR_VALIDATION', ...)` when both `aliasId` and `aliasIds` are supplied. Enforce in `broker` (authoritative) and `mcp-server` (defense-in-depth). On `GET /v1/messages`, parse repeated and/or comma-separated `aliasIds` query params into `string[]`.
- **Alternative considered:** Zod `.refine()`. Rejected because `core-contracts` forbids combinators so JSON Schema export sets `additionalProperties: false`.

### 3. Normalized `alias_jid_index` for DM and Group Participant LID/PN Unification (`M3`, `M4`, `L4`)
- **Decision:** Add `aliases.alt_jids_json TEXT NOT NULL DEFAULT '[]'` and `alias_jid_index(account_id, jid, alias_id)` with `PRIMARY KEY (account_id, jid)` and `idx_alias_jid_index_alias (alias_id)`.
- **DM-only `altJids` and self-LID guard (`M3`):**
  - Reject non-empty `altJids` on `type === 'group'` aliases (`ERR_VALIDATION` — WhatsApp groups have one `@g.us` JID).
  - Normalize primary `jid` and all `altJids` via `normalizeJid` (stripping `:N` device suffixes), deduplicate, and enforce `assertNotSelfChat` across primary `jid` AND all `altJids` (`ERR_FORBIDDEN_SELF_CHAT`).
  - If an `@lid` `altJid` is added/updated while `account.lidJid` is still `null` (unknown), fail closed with `ERR_ACCOUNT_NOT_LINKED` so an owner cannot inadvertently register the account's own LID before linking; additionally re-verify `alias_jid_index` whenever `account.pnJid` or `account.lidJid` is updated.
- **Transport capture & DM unification (`M4`, `M5`):**
  - `packages/transport-baileys/src/inbound-mapper.ts` captures `remoteJidAlt` (`msg.key.remoteJidAlt`) and `participantAltJid` (`msg.key.participantAlt`), validating both with `normalizeJid` (dropping invalid strings cleanly).
  - Broker inbound ingest checks self-chat drop across BOTH `remoteJid` and `remoteJidAlt` before storage/audit, resolves the chat alias via `alias_jid_index` using `[remoteJid, remoteJidAlt]` (unifying LID-addressed DMs to PN-registered aliases), and for group chats resolves `participantAliasId` via `[participantJid, participantAltJid]` (if both resolve to conflicting aliases, fail safe by omitting `participantAliasId` and logging a warning).
- **Alias deletion hygiene (`L4`):** `AliasesRepository.remove(aliasId)` atomically runs `UPDATE messages SET participant_alias_id = NULL WHERE participant_alias_id = ?`, and message projection also verifies referenced participant aliases exist so deleted aliases are never leaked.

### 4. Anti-Forgery `origin` Tagging and Same-Chat Batched `quotedMessageId` (`H1`, `M5`, `M9`, `M10`)
- **Decision (`origin` anti-forgery, `H1`):** Add `messages.origin TEXT NOT NULL DEFAULT 'device' CHECK (origin IN ('device', 'gateway'))`. On ingest, tag `origin = 'gateway'` ONLY when ALL three conditions hold:
  1. An `outbox` row across **all accounts** matches `outbox.message_id = event.payload.messageId`;
  2. `outbox.status IN ('claimed', 'dispatched', 'server_ack', 'delivered', 'read', 'uncertain')` (exact V1 11-state subset representing rows that may have been transmitted);
  3. The normalized inbound sender (`participantJid`/`participantAltJid` for groups, or `remoteJid`/`remoteJidAlt` for DMs, or `event.payload.fromMe === true` on the sending account) matches the **sending** account's `self_pn_jid` or `self_lid_jid`.
  Otherwise tag `origin = 'device'`. Never expose the sending token, outbox ID, or source account on `AgentMessage`.
- **Decision (`quotedMessageId` format + same-chat batching, `M5`):**
  - Validate `contextInfo?.stanzaId` against `QUOTED_MESSAGE_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/` in `inbound-mapper.ts`, dropping invalid strings instead of forwarding untrusted data.
  - Apply ONE unified rule for ALL tokens (scoped and legacy): expose `quotedMessageId` ONLY when a row exists in `messages` or `outbox` with `account_id = record.accountId AND alias_id = record.aliasId AND message_id = record.quotedMessageId`. Quotes are always same-chat, eliminating cross-alias existence oracles and inconsistencies.
  - Execute quote verification as a **batched** per-page query (`WHERE account_id = ? AND (alias_id, message_id) IN (...)` / grouped per alias) rather than N+1 queries per message.
- **Decision (immutable claim `message_id`, `M9`):** In `OutboxRepository.claim`, execute `SET status = 'claimed', message_id = COALESCE(message_id, ?), claimed_at = COALESCE(claimed_at, ?), updated_at = ?` so an already-generated `message_id` is never overwritten. Include `messageId` on `wa_send_text`, `wa_send_media`, and `wa_menu_reply` responses whenever `outbox.messageId !== null`.

### 5. Per-Alias Prune Watermarks, All-Delete-Path Tracking & Non-Hot-Looping Wait (`H2`, `H3`, `M1`, `M2`)
- **Decision (`alias_prune_watermarks`, `H2`, `M1`):** Add table:
  ```sql
  CREATE TABLE alias_prune_watermarks (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    alias_id TEXT NOT NULL,
    max_pruned_seq INTEGER NOT NULL CHECK (max_pruned_seq >= 1),
    PRIMARY KEY (account_id, alias_id)
  );
  ```
  alongside `account_message_counters.min_retained_seq INTEGER NOT NULL DEFAULT 1 CHECK (min_retained_seq >= 1)`.
  **Every** `DELETE FROM messages` path in `MessagesRepository` (bounded per-chat retention in `append` AND any TTL/retention purge method) runs inside the same SQLite transaction to compute `MAX(account_seq)` grouped by `alias_id` for the rows being deleted, upserts `alias_prune_watermarks` (`max_pruned_seq = MAX(max_pruned_seq, excluded.max_pruned_seq)`), and advances `account_message_counters.min_retained_seq = MAX(min_retained_seq, overallMaxDeleted + 1)`.
- **Scoped vs unscoped gap evaluation (`M1`):**
  - When an effective allowed alias set `S` is present (scoped token `readAliasIds !== null` or explicit `aliasId`/`aliasIds` filter): query `effectiveMaxPrunedSeq = MAX(max_pruned_seq)` over `alias_prune_watermarks WHERE account_id = ? AND alias_id IN (S)`. Then `cursorExpired = afterSeq > 0 && effectiveMaxPrunedSeq > afterSeq`. Busy unrelated aliases NEVER trigger false expirations or leak cross-alias activity!
  - When legacy unscoped (`readAliasIds === null` and no explicit alias filter): `effectiveMaxPrunedSeq = min_retained_seq - 1`, and `cursorExpired = afterSeq > 0 && min_retained_seq > afterSeq + 1`.
- **Non-hot-looping cursor advancement (`H3`):** When `cursorExpired === true`, both `wa_messages_list` and `wa_messages_wait` return immediately (`timedOut: false`, `cursorExpired: true`, plus any retained messages past `afterSeq`) AND advance `nextCursor` / `cursor` to `encodeMessageCursor(accountId, Math.max(afterSeq, effectiveMaxPrunedSeq, lastReturnedSeq))`. Calling `wa_messages_wait` again with that returned cursor sees `afterSeq >= effectiveMaxPrunedSeq` (`cursorExpired: false`) and parks cleanly instead of hot-looping!
- **Server-side wait bus filtering:** `MessageWaitBus` stores `allowedAliasIds?: ReadonlySet<string>` on each `ActiveWaiter` and skips non-matching aliases in `notify(record)`, preventing thundering-herd wakeups.

### 6. Approval-Burst-Safe Rolling-Rate Mandates, Create/Renew 90-Day Cap & Non-Cancelling Claim Skip (`H6`, `M6`, `M7`, `M8`, `L1`, `L2`, `L3`, `L5`)
- **Decision (bounds & create/renew-only cap, `M6`, `L5`):**
  - Constants in `core-contracts`: `MAX_MANDATE_TTL_DAYS = 90`, `MIN_MANDATE_RATE_PERIOD_SECONDS = 60`, `MAX_MANDATE_RATE_PERIOD_SECONDS = 90 * 86_400` (`7_776_000`), `MAX_MANDATE_RATE_COUNT = 10_000`, `MANDATE_EXPIRING_SOON_DAYS = 7`, `MANDATE_LOW_BUDGET_RATIO = 0.1`.
  - Enforce `expiresAt > now && expiresAt - now <= 90 days` **only** on `mandate create` and `mandate renew` (`ERR_VALIDATION`), grandfathering existing V1 mandates with longer expiry horizons.
  - On `mandate renew`: omitting rate flags preserves `prev.rateLimit`; `--clear-rate-limit` sets `rateLimit: null` (mutually exclusive with `--rate-count`/`--rate-period-seconds`, step-up bound, bumps `version`).
- **Decision (approval-burst-safe window anchor, `H6`, `L1`, `L3`):**
  - Add `outbox.claimed_at TEXT NULL` (populated atomically on `queued -> claimed`, backfilled in migration v2 with `COALESCE(dispatched_at, updated_at, created_at)` for rows past `queued`).
  - Drop any redundant legacy index (`DROP INDEX IF EXISTS idx_outbox_mandate`) and create expression index `CREATE INDEX idx_outbox_mandate_window ON outbox (mandate_id, COALESCE(claimed_at, created_at))`.
  - Trailing-window usage count (matching V1's exact 11-state enum; no `'expired'` status exists):
    ```sql
    SELECT COUNT(*) AS used
    FROM outbox
    WHERE mandate_id = ?
      AND COALESCE(claimed_at, created_at) > ?
      AND budget_refunded = 0
      AND status NOT IN ('cancelled', 'failed_prewrite')
      AND (? IS NULL OR id != ?)
    ```
    Because `claimed_at` updates when rows enter `claimed`, approving 100 week-old `pending_approval` rows simultaneously cannot bypass the rolling rate cap!
- **Decision (non-cancelling claim skip, `M8`):**
  - At send creation (`evaluateSendPolicy` + transactional `outbox.create`): if `used >= rateLimit.count`, fail synchronously with `ERR_RATE_LIMITED` (`retryable: true`) without creating an outbox row or debiting budget.
  - At dispatch/claim (`claimNext`): if a `queued` row's mandate currently has `used (excluding item.id) >= rateLimit.count`, **skip** the row and leave it `queued` (do NOT cancel it with `policy_reeval`!), scheduling a deferred dispatch re-check. Reserve `policy_reeval` cancellation strictly for non-retryable policy/mandate/token/self-chat failures (revocation, expiry, scope/profile change, self-chat).
- **Decision (edge-safe lifecycle flags & owner-only expiry filter, `M7`, `L2`):**
  - `rateUsedInWindow`: `number | null` (`null` when `rateLimit === null`).
  - `expiringSoon`: `mandate.revokedAt === null && expiresMs > nowMs && expiresMs - nowMs <= 7 * 86_400_000` (already-expired mandates return `false`).
  - `lowBudget`: `mandate.budgetTotal !== null && mandate.budgetRemaining <= Math.max(1, Math.floor(mandate.budgetTotal * 0.1))`.
  - `--expiring-within-days <n>` is strictly owner-only (`GET /owner/mandates`, `wa-owner mandate list`), never exposed on Agent `GET /v1/mandates`.

### 7. Principal-Scoped Durable Idempotency (`C1`, `C2`)
- **Decision:** Add `tokens.principal_id TEXT NULL`. When `wa-owner token issue --replaces <tokenId>` is used (step-up bound, `<tokenId>` verified to exist), the new token persists `principal_id = COALESCE(old.principal_id, old.id)`; otherwise `principal_id = newToken.id` (effective principal is always `COALESCE(principal_id, id)`).
- Rebuild `idempotency_records` with `PRIMARY KEY (principal_id, account_id, alias_id, tool_name, idempotency_key)` and audit column `token_id TEXT NOT NULL`, preserving `DEFAULT_IDEMPOTENCY_TTL_MS = 7 days`:
  - Send tools (`wa_send_text`, `wa_send_media`, `wa_menu_reply`) store the real `alias_id`.
  - Non-alias tools (`wa_media_stage`, `wa_outbox_cancel`) use sentinel `alias_id = ''` so the primary key accommodates every idempotent tool cleanly without NULL PK pitfalls.
- **Isolation & rotation guarantee:**
  - Two tokens belonging to the same `principal_id` (rotated via `--replaces`) share the exact idempotency namespace and replay cleanly (`replayed: true`, merging `outbox.messageId` if already claimed/dispatched).
  - Two unrelated agents (distinct `principal_id`s) sending to the same `alias_id` with identical keys (e.g., `daily-2026-12-04`) NEVER collide: each sees a cache miss on the other's key (zero silent send loss, zero `ERR_IDEMPOTENCY_CONFLICT` probing oracle, and no cross-token authorization heuristic needed).
- **Alternative considered:** Keying solely by `(account_id, alias_id, tool_name, idempotency_key)` with a cross-token authorization guard. Rejected because unrelated agents legitimately authorized on the same alias would silently lose sends or probe each other's keys via `ERR_IDEMPOTENCY_CONFLICT`.

### 8. Capability Advertisement Sequenced Last (`H7`, `L7`)
- **Decision:** Keep `MCP_TOOL_NAMES` locked to the exact 12 V1 tools. Expose `gatewayCapabilities` (the 8 V1.1 flags), `readAliasIds`, and `identityAliasIds` on `WaAccountsListOutputSchema`, wiring `GATEWAY_V1_1_CAPABILITIES` in broker ONLY after every flagged V1.1 feature has landed and passed verification.

## Risks / Trade-offs

- **[V1 DB has duplicate JIDs after normalization during migration v2 (`M3`)] → Mitigation:** TypeScript backfill inside migration v2 runs `normalizeJid` on every alias and throws a descriptive collision error naming the conflicting aliases, rolling back the entire transaction atomically without mutating the DB.
- **[Unrecoverable V1 `idempotency_records` rows with `outbox_id IS NULL` or purged outbox (`C1`)] → Mitigation:** Migration v2 backfills non-expired rows with `INSERT OR IGNORE ... ORDER BY created_at ASC` (earliest record wins), derives `(account_id, alias_id)` from `outbox` for send tools and `alias_id = ''` for recoverable non-alias tools, drops unrecoverable/expired rows cleanly, and records the dropped count in an immutable `audit_events` row (`event_type = 'migration_v2_idempotency_dropped'`).
- **[Pre-existing V1 accounts that already pruned messages before V1.1 (`M2`)] → Mitigation:** Migration v2 detects accounts where `last_seq > COUNT(messages)` and initializes `min_retained_seq = last_seq + 1`, conservatively preventing silent gaps for stale V1 cursors.
- **[Owner adds `@lid` alt-JID before account is linked (`M3`)] → Mitigation:** Fails closed (`ERR_ACCOUNT_NOT_LINKED`) until `account.lidJid` is known, eliminating the window where an account's own LID could be registered as a contact alt-JID.
- **[Queued rows deferred by claim-time rolling rate skip (`M8`)] → Mitigation:** Broker dispatch loop schedules a timer re-trigger when rows are skipped due to rolling rate limits so deferred sends drain automatically as soon as the earliest window slot expires.

## Migration Plan

1. **Pre-upgrade backup:** Operators run `wa-owner backup --out pre-v1.1.db` (parameterized `VACUUM INTO ?` inside `backups` volume, verified by `PRAGMA integrity_check`).
2. **Extend `SqliteMigration` runner:** Support optional `upFn?: (db: DatabaseSync) => void` executed inside the same `BEGIN IMMEDIATE ... COMMIT` transaction immediately after `upSql`.
3. **Single transactional migration v2 (`v2_agent_mesh_readiness`):**
   - `upSql`:
     - `ALTER TABLE tokens ADD COLUMN read_alias_ids_json TEXT NULL;`
     - `ALTER TABLE tokens ADD COLUMN identity_alias_ids_json TEXT NULL;`
     - `ALTER TABLE tokens ADD COLUMN principal_id TEXT NULL;`
     - `UPDATE tokens SET principal_id = id WHERE principal_id IS NULL;`
     - `ALTER TABLE aliases ADD COLUMN alt_jids_json TEXT NOT NULL DEFAULT '[]';`
     - Create `alias_jid_index(account_id, jid, alias_id)` (`PRIMARY KEY (account_id, jid)`) + `idx_alias_jid_index_alias`.
     - `ALTER TABLE messages ADD COLUMN participant_alias_id TEXT NULL;`
     - `ALTER TABLE messages ADD COLUMN origin TEXT NOT NULL DEFAULT 'device' CHECK (origin IN ('device', 'gateway'));`
     - `ALTER TABLE messages ADD COLUMN quoted_message_id TEXT NULL;`
     - `ALTER TABLE account_message_counters ADD COLUMN min_retained_seq INTEGER NOT NULL DEFAULT 1 CHECK (min_retained_seq >= 1);`
     - Create `alias_prune_watermarks(account_id, alias_id, max_pruned_seq)` (`PRIMARY KEY (account_id, alias_id)`).
     - `ALTER TABLE outbox ADD COLUMN claimed_at TEXT NULL;`
     - `UPDATE outbox SET claimed_at = COALESCE(dispatched_at, updated_at, created_at) WHERE status IN ('claimed','dispatched','server_ack','delivered','read','failed','uncertain') AND claimed_at IS NULL;`
     - `DROP INDEX IF EXISTS idx_outbox_mandate;`
     - `CREATE INDEX idx_outbox_mandate_window ON outbox (mandate_id, COALESCE(claimed_at, created_at));`
     - `ALTER TABLE mandates ADD COLUMN rate_limit_count INTEGER NULL CHECK (rate_limit_count IS NULL OR (rate_limit_count >= 1 AND rate_limit_count <= 10000));`
     - `ALTER TABLE mandates ADD COLUMN rate_limit_period_seconds INTEGER NULL CHECK (rate_limit_period_seconds IS NULL OR (rate_limit_period_seconds >= 60 AND rate_limit_period_seconds <= 7776000));`
   - `upFn(db)` (same transaction):
     - **M3 (`alias_jid_index`):** Iterate all `aliases`, normalize `jid` with `normalizeJid`, insert into `alias_jid_index` (throwing a clear collision error if duplicate normalized `(account_id, jid)` is found).
     - **M2 (`min_retained_seq`):** For each `account_message_counters` row where `last_seq > COUNT(messages for account)`, set `min_retained_seq = last_seq + 1`; otherwise `1`.
     - **M10 (`messages.origin`):** Backfill `UPDATE messages SET origin = 'gateway' WHERE EXISTS (SELECT 1 FROM outbox o WHERE o.message_id = messages.message_id AND o.message_id IS NOT NULL AND o.status IN ('claimed','dispatched','server_ack','delivered','read','uncertain') AND (o.account_id != messages.account_id OR messages.direction = 'outbound'))` so previously gateway-sent messages (both same-account outbound echoes and cross-account observed echoes) do not replay as `'device'` on first V1.1 start.
     - **C1/C2 (`idempotency_records`):** Create `idempotency_records_v2` with `PRIMARY KEY (principal_id, account_id, alias_id, tool_name, idempotency_key)` and `token_id TEXT NOT NULL`; migrate non-expired rows (`WHERE expires_at > :now ORDER BY created_at ASC`) using `INSERT OR IGNORE`, resolving `principal_id = COALESCE(t.principal_id, t.id, r.token_id)` and `(account_id, alias_id)` from `outbox` for send tools (or `alias_id = ''` when `account_id` is recoverable for non-alias tools); drop old table, rename to `idempotency_records`, recreate `idx_idempotency_expires`; if any unrecoverable non-expired rows were dropped, append an immutable `audit_events` row (`migration_v2_idempotency_dropped`) recording the dropped count.
4. **Coordinated deployment & rollback:** Deploy `broker`, `mcp-server`, `transport-worker`, and `wa-owner` together; if rollback is ever required, stop V1.1 services and restore `pre-v1.1.db`.
