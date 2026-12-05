# Durable Store Specification

## Purpose

Provides single-writer SQLite WAL (`synchronous=FULL`) persistence with `fstype` mount verification for slot-bound accounts, aliases, versioned mandates, trigger-protected immutable audit logs, crash-safe *at-most-once* outbox records, RFC 8785 scoped idempotency, content-addressed media blobs, cursor-based reactive wait notifications, and safe `VACUUM INTO` backups.

## Requirements

### Requirement: Single-writer durable SQLite configuration
The store SHALL open SQLite via built-in `node:sqlite` exclusively inside the broker process with a non-zero constructor `timeout`, `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, and `PRAGMA foreign_keys=ON`, filtering only the `node:sqlite` `ExperimentalWarning`.

#### Scenario: Store initializes with durable WAL settings
- **WHEN** the broker initializes the durable store on a fresh local database path
- **THEN** `journal_mode` is `wal`, `synchronous` is `2` (`FULL`), `foreign_keys` is `1`, and versioned schema migrations apply cleanly

### Requirement: WAL-safe filesystem type denylist guard
At startup, the store MUST inspect `/proc/self/mountinfo` (via an injectable reader for tests) and abort startup if the database path resides on a WAL-unsafe filesystem type (`virtiofs`, `9p`, `fuse.*`, `nfs*`, `cifs`, `smb3`, `fakeowner`, or `grpcfuse`).

#### Scenario: Startup rejects WAL-unsafe filesystem type
- **WHEN** the database path resolves to a mount entry with `fstype` matching `virtiofs`, `9p`, `fuse.sshfs`, `nfs4`, `cifs`, `smb3`, `fakeowner`, or `grpcfuse`
- **THEN** store initialization aborts with a clear startup error before opening SQLite

#### Scenario: Local ext4 or overlayfs container volume passes mount check
- **WHEN** the database path resolves to a mount entry with `fstype` `ext4` or `xfs`
- **THEN** the mount guard passes and SQLite opens cleanly

### Requirement: Random 128-bit broker messageId and atomic budget accounting
Before committing `queued -> claimed`, the store SHALL generate a random 128-bit WhatsApp-compatible `messageId` once and persist `message_id = COALESCE(message_id, ?)` and `claimed_at = COALESCE(claimed_at, ?)` atomically (`synchronous=FULL`); mandate `budgetRemaining` MUST decrement atomically on outbox creation and refund atomically on owner reject (`cancelled`), agent cancel (`cancelled`), policy re-evaluation cancellation, or `failed_prewrite`.

#### Scenario: Claim commits random 128-bit messageId atomically
- **WHEN** the broker claims a `queued` outbox row for dispatch
- **THEN** the committed row enters `claimed` with a unique random 128-bit `messageId` and `claimed_at` persisted before any transport RPC call begins
- **AND** `COALESCE(message_id, ?)` preserves any previously assigned `message_id` so origin tagging and quote correlation never break

#### Scenario: Cancel or failed_prewrite refunds mandate budget atomically
- **WHEN** an outbox item created under a mandate is cancelled via `WHERE status IN ('pending_approval','queued')` or transitions to `failed_prewrite`
- **THEN** `budgetRemaining` is incremented by 1 in the same transaction, while attempting to cancel an already `claimed` row fails with `ERR_OUTBOX_NOT_CANCELLABLE`

### Requirement: Crash-safe startup recovery using transport seen-set
On broker startup, the store SHALL query the bound transport's `queryOutboxSeen` for each `claimed` row: if the `outboxId` is confirmed unseen, the broker SHALL call `tombstoneOutbox` and transition the row to `failed_prewrite` (refunding budget); otherwise (seen, `dispatched`, or slot offline), the store SHALL transition the row to `uncertain` without auto-retrying.

#### Scenario: Unseen claimed row tombstones cleanly to failed_prewrite
- **WHEN** the broker restarts after crashing on a `claimed` row and `queryOutboxSeen` returns `seen: false`
- **THEN** the broker calls `tombstoneOutbox(outboxId)`, transitions the row to `failed_prewrite`, and refunds the mandate budget

#### Scenario: Seen or unreachable in-flight row transitions to uncertain
- **WHEN** the broker restarts with a `dispatched` row or a `claimed` row whose slot is offline or reports `seen: true`
- **THEN** recovery transitions the row to `uncertain` and never re-queues it automatically

### Requirement: Monotonic server-evidence receipt reconciliation
Outbox status reconciliation MUST accept ONLY server-originated evidence (`messages.update` status ≥ `SERVER_ACK`, delivery/read receipts, server-pushed upserts, or server `ERROR` NACKs → `failed`), MUST accept receipts from `claimed`, `dispatched`, `uncertain`, and `failed_prewrite` (emitting a high-severity misclassification alert on `failed_prewrite`), and MUST enforce monotonic ordering (`server_ack < delivered < read`).

#### Scenario: Out-of-order READ advances state without later downgrade
- **WHEN** a `READ` receipt arrives for an `uncertain` row before `DELIVERY_ACK`, followed later by `DELIVERY_ACK`
- **THEN** the row transitions `uncertain -> read` on the first receipt and ignores the lower-rank `DELIVERY_ACK` without downgrading from `read`

#### Scenario: Receipt matching a failed_prewrite row reconciles and alerts
- **WHEN** a server `SERVER_ACK` arrives for a `messageId` currently recorded as `failed_prewrite`
- **THEN** the store transitions the row to `server_ack` and appends a high-severity `prewrite_misclassification` audit alert

### Requirement: Scoped RFC 8785 idempotency with 7-day TTL
Idempotency records MUST be keyed by `(principalId, accountId, aliasId, toolName, idempotencyKey)` (using `aliasId = ""` for non-alias tools and real `aliasId` for send tools, keeping `tokenId` as audit metadata), hash RFC 8785 canonical JSON with SHA-256, expire after 7 days, replay matching keys across rotated tokens sharing a `principalId`, treat other principals as cache misses, and fail same-principal payload mismatches with `ERR_IDEMPOTENCY_CONFLICT`.

#### Scenario: Canonical JSON replay succeeds while modified payload conflicts
- **WHEN** a caller replays the same `(principalId, accountId, aliasId, toolName, idempotencyKey)` with reordered JSON keys representing the same canonical payload
- **THEN** the store returns the original outbox item without duplicate creation
- **AND** replaying the same key under the same `principalId` with a different recipient or text fails with `ERR_IDEMPOTENCY_CONFLICT`

#### Scenario: Token rotation preserves dedupe while distinct principals stay isolated
- **WHEN** Token A submits a send with `key1` on `als_1` and replacement Token B (issued with `--replaces` sharing `principalId`) replays `key1` within 7 days
- **THEN** the store returns the original response with `replayed: true`
- **AND** when unrelated Token C (different `principalId`) sends with `key1` on `als_1`, lookup is a cache miss without replaying Token A or raising `ERR_IDEMPOTENCY_CONFLICT`

### Requirement: Trigger-protected immutable audit log without mutable FKs
The `audit_events` table MUST declare zero foreign keys to mutable tables (storing immutable IDs and snapshots), MUST enforce SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers calling `RAISE(ABORT, 'audit_events is immutable')`, MUST store only hashes, rule IDs, and metadata (never raw message bodies, QR payloads, step-up codes, or raw tokens), and MUST retain events indefinitely until explicit owner-driven archival export.

#### Scenario: SQLite triggers block audit tampering and store zero secrets
- **WHEN** any query attempts to `UPDATE` or `DELETE` a row in `audit_events`
- **THEN** SQLite aborts the statement via trigger, and normal audit writes contain zero raw message text, step-up codes, or raw tokens

### Requirement: Scoped content-addressed media blobs with quotas and GC
Staged media blobs MUST reside on a dedicated size-capped blob volume separate from SQLite, strip EXIF/GPS metadata from JPEG and WebP before SHA-256 hashing, bind each `mediaRef` to `(tokenId, accountId)` (or owner origin) with a 24-hour default TTL, enforce per-token bytes/count/rate quotas (`ERR_MEDIA_QUOTA_EXCEEDED`), run refcount GC preserving blobs referenced by non-terminal outbox rows, and sweep unreferenced orphan files at startup.

#### Scenario: Exceeding per-token media quota fails with ERR_MEDIA_QUOTA_EXCEEDED
- **WHEN** a token exceeds its configured staged bytes, file count, or staging rate quota
- **THEN** staging fails with `ERR_MEDIA_QUOTA_EXCEEDED` without writing to the blob volume

#### Scenario: Refcount GC preserves blobs referenced by pending outbox rows
- **WHEN** a `mediaRef` passes its 24-hour TTL while referenced by a `pending_approval` or `queued` outbox row
- **THEN** GC retains the underlying content-addressed blob until all referencing outbox rows reach a terminal state

### Requirement: Opaque cursor reactive wait with subscribe-before-query
Reactive wait MUST use an opaque monotonic per-account sequence cursor, subscribe BEFORE querying rows past the cursor, filter wakeups server-side by the caller's effective allowed alias set, track per-alias prune watermarks (`alias_prune_watermarks`) and `min_retained_seq` across every `DELETE FROM messages` path, advance returned cursors past pruned watermarks when `cursorExpired: true` (preventing hot-loops), cap active waiters (`ERR_RATE_LIMITED`) and wakes (100), and release on abort.

#### Scenario: Subscribe-before-query captures concurrent commit without race
- **WHEN** an inbound message commits between waiter subscription and initial cursor query
- **THEN** the waiter resolves immediately with the message and the next opaque cursor without losing or duplicating the event

#### Scenario: Aborted waiter releases slot immediately
- **WHEN** a client disconnects mid-wait
- **THEN** the waiter subscription is removed immediately and decrements the token and global active-waiter counts

#### Scenario: Server-side alias filter wakes only matching waiters
- **WHEN** Waiter A subscribes for `aliasIds: ["als_1"]` and Waiter B subscribes for `aliasIds: ["als_2"]` on the same account and a message commits on `als_1`
- **THEN** only Waiter A wakes and resolves while Waiter B remains parked with zero spurious wakeups

#### Scenario: Per-alias prune watermarks detect retention or TTL gaps without cross-alias noise or hot-loop
- **WHEN** retention or TTL deletion removes messages up to sequence `D` on `als_1` advancing `alias_prune_watermarks(acct, als_1) = D` while `als_2` has zero pruned messages
- **THEN** a waiter scoped to `als_2` with cursor `seq < D` observes `cursorExpired: false` (no cross-alias side channel or noise)
- **AND** a waiter scoped to `als_1` with cursor `seq < D` resolves immediately with `cursorExpired: true` and `cursor` advanced to at least `D` so its next wait does not hot-loop

### Requirement: Safe WAL-consistent backups via VACUUM INTO
Database backups MUST execute SQLite `VACUUM INTO` targeting a sanitized filename inside the dedicated `backups` volume rather than copying the live `.db` file.

#### Scenario: Backup succeeds during active WAL writes
- **WHEN** a backup runs while SQLite operates in WAL mode with uncheckpointed frames
- **THEN** `VACUUM INTO` produces a self-contained, integrity-checked snapshot file inside the `backups` volume

### Requirement: Transactional SQLite migration v2 for V1.1 additive storage
The store SHALL run a single transactional migration v2 adding `tokens` (`read_alias_ids_json`, `identity_alias_ids_json`, `principal_id`), `aliases.alt_jids_json`, TS-normalized `alias_jid_index`, `messages` (`participant_alias_id`, `origin`, `quoted_message_id`), `alias_prune_watermarks`, `account_message_counters.min_retained_seq`, `outbox.claimed_at` + window expression index, `mandates.rate_limit_*`, and principal-scoped `idempotency_records`.

#### Scenario: Upgrading a populated v1 database backfills all V1.1 structures safely
- **WHEN** migration v2 runs on a v1 fixture database containing device-suffixed JIDs, pruned accounts, gateway-sent messages, and colliding or orphaned idempotency rows
- **THEN** `alias_jid_index` is backfilled via `normalizeJid` (failing cleanly on collision), pruned accounts set `min_retained_seq = last_seq + 1`, existing gateway messages backfill `origin = 'gateway'`, non-expired recoverable `idempotency_records` backfill via `INSERT OR IGNORE ... ORDER BY created_at ASC`, and dropped unrecoverable idempotency rows are recorded in `audit_events`

### Requirement: Unified alias JID index and anti-forgery origin lookup
The store MUST maintain `alias_jid_index(account_id, jid, alias_id)` with `PRIMARY KEY (account_id, jid)` covering primary JIDs and DM-only `altJids` (rejecting `altJids` on group aliases, duplicate JID claims, and self-chat JIDs), clear `messages.participant_alias_id` on alias deletion, and provide cross-account outbox lookup returning status and sending account identities for anti-forgery `origin` tagging.

#### Scenario: Primary PN JID and DM alt LID JID unify while group altJids are rejected
- **WHEN** a DM alias is created with primary PN JID and an `@lid` entry in `altJids`
- **THEN** both normalized JIDs resolve to the same `aliasId` in `alias_jid_index`, and deleting the alias sets referencing `messages.participant_alias_id = NULL`
- **AND** attempting to supply `altJids` on a `type: "group"` alias fails with `ERR_VALIDATION`

#### Scenario: Cross-account origin lookup returns outbox status and sending account identities
- **WHEN** the broker queries a message ID across all accounts during ingest
- **THEN** the store returns the matching outbox status and sending account's `(self_pn_jid, self_lid_jid)` only for rows in `('claimed', 'dispatched', 'server_ack', 'delivered', 'read', 'uncertain')`

### Requirement: Approval-burst-safe rolling mandate accounting and 90-day create/renew cap
Mandate creation and renewal MUST reject `expiresAt` beyond 90 days (`ERR_VALIDATION`, grandfathering existing mandates) and enforce bounded `rateLimit` (`count` `1..10000`, `periodSeconds` `60..7776000`); rolling usage MUST count non-refunded rows not in `('cancelled', 'failed_prewrite')` where `COALESCE(claimed_at, created_at) > windowStart`, rejecting sends with `ERR_RATE_LIMITED` and skipping rate-limited rows at claim without cancelling them.

#### Scenario: Approval burst cannot bypass rolling rate limit and claim skips without cancelling
- **WHEN** a mandate with `rateLimit: { count: 2, periodSeconds: 3600 }` has 5 older `pending_approval` rows approved simultaneously by the owner
- **THEN** the first 2 rows claim and record `claimed_at`, while the remaining 3 rows are skipped and left `queued` (never terminally cancelled) until the rolling window opens

#### Scenario: Create and renew enforce 90-day cap while grandfathered V1 mandates keep working
- **WHEN** a new or renewed mandate specifies `expiresAt` 91 days ahead
- **THEN** creation or renewal fails with `ERR_VALIDATION`
- **AND** an existing V1 mandate with a 180-day expiry continues to authorize sends until it expires or is revoked
