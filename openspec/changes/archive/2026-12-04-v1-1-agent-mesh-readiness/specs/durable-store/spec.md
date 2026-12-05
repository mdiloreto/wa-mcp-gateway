# Durable Store Spec Delta

## MODIFIED Requirements

### Requirement: Random 128-bit broker messageId and atomic budget accounting
Before committing `queued -> claimed`, the store SHALL generate a random 128-bit WhatsApp-compatible `messageId` once and persist `message_id = COALESCE(message_id, ?)` and `claimed_at = COALESCE(claimed_at, ?)` atomically (`synchronous=FULL`); mandate `budgetRemaining` MUST decrement atomically on outbox creation and refund atomically on owner reject (`cancelled`), agent cancel (`cancelled`), policy re-evaluation cancellation, or `failed_prewrite`.

#### Scenario: Claim commits random 128-bit messageId atomically
- **WHEN** the broker claims a `queued` outbox row for dispatch
- **THEN** the committed row enters `claimed` with a unique random 128-bit `messageId` and `claimed_at` persisted before any transport RPC call begins
- **AND** `COALESCE(message_id, ?)` preserves any previously assigned `message_id` so origin tagging and quote correlation never break

#### Scenario: Cancel or failed_prewrite refunds mandate budget atomically
- **WHEN** an outbox item created under a mandate is cancelled via `WHERE status IN ('pending_approval','queued')` or transitions to `failed_prewrite`
- **THEN** `budgetRemaining` is incremented by 1 in the same transaction, while attempting to cancel an already `claimed` row fails with `ERR_OUTBOX_NOT_CANCELLABLE`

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

## ADDED Requirements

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
