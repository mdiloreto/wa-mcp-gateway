# Durable Store Specification

## Purpose

Provides single-writer SQLite WAL (`synchronous=FULL`) persistence with `fstype` mount verification for slot-bound accounts, aliases, versioned mandates, trigger-protected immutable audit logs, crash-safe *at-most-once* outbox records, RFC 8785 scoped idempotency, content-addressed media blobs, cursor-based reactive wait notifications, and safe `VACUUM INTO` backups.

## ADDED Requirements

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
Before committing `queued -> claimed`, the store SHALL generate a random 128-bit WhatsApp-compatible `messageId` once and persist it atomically (`synchronous=FULL`); mandate `budgetRemaining` MUST decrement atomically on outbox creation and refund atomically on owner reject (`cancelled`), agent cancel (`cancelled`), policy re-evaluation cancellation, or `failed_prewrite`.

#### Scenario: Claim commits random 128-bit messageId atomically
- **WHEN** the broker claims a `queued` outbox row for dispatch
- **THEN** the committed row enters `claimed` with a unique random 128-bit `messageId` persisted before any transport RPC call begins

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
Idempotency records MUST be keyed by `(tokenId, toolName, idempotencyKey)`, hash the RFC 8785 canonical JSON request payload with SHA-256, expire after a 7-day TTL, return the original result on matching replay, and fail with `ERR_IDEMPOTENCY_CONFLICT` on payload mismatch.

#### Scenario: Canonical JSON replay succeeds while modified payload conflicts
- **WHEN** a caller replays the same `(tokenId, toolName, idempotencyKey)` with reordered JSON keys representing the same canonical payload
- **THEN** the store returns the original outbox item without duplicate creation
- **AND** replaying the same key with a different recipient or text fails with `ERR_IDEMPOTENCY_CONFLICT`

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
Reactive wait MUST use an opaque monotonic per-account sequence cursor, subscribe to the in-process notifier BEFORE querying rows past the cursor (closing the commit race), enforce configurable per-token and global active-waiter caps (`ERR_RATE_LIMITED`), cap wake payloads at 100 messages, and immediately release the waiter on caller abort.

#### Scenario: Subscribe-before-query captures concurrent commit without race
- **WHEN** an inbound message commits between waiter subscription and initial cursor query
- **THEN** the waiter resolves immediately with the message and the next opaque cursor without losing or duplicating the event

#### Scenario: Aborted waiter releases slot immediately
- **WHEN** a client disconnects mid-wait
- **THEN** the waiter subscription is removed immediately and decrements the token and global active-waiter counts

### Requirement: Safe WAL-consistent backups via VACUUM INTO
Database backups MUST execute SQLite `VACUUM INTO` targeting a sanitized filename inside the dedicated `backups` volume rather than copying the live `.db` file.

#### Scenario: Backup succeeds during active WAL writes
- **WHEN** a backup runs while SQLite operates in WAL mode with uncheckpointed frames
- **THEN** `VACUUM INTO` produces a self-contained, integrity-checked snapshot file inside the `backups` volume
