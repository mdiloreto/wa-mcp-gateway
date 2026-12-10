# Owner Plane Specification

## Purpose

Defines the broker daemon control plane (`/run/wa-gateway/owner.sock` mode `0600` and per-slot authenticated Transport RPC server) and host-installed `wa-owner` CLI for step-up bootstrap, online slot binding, `account unlink` with auth wipe, linking, alias/policy/mandate/token lifecycle, outbox approval/resolution, backups, and hard-failing host `doctor`.

## Requirements

### Requirement: Broker daemon socket ownership, UID mapping, and slot RPC auth
The `broker` daemon MUST be the sole process opening `durable-store` and executing `policy-guard`, MUST expose the Owner Unix domain socket at `/run/wa-gateway/owner.sock` (`0600`) inside a dedicated bind-mounted `/run/wa-gateway` directory mapped to the host owner UID, and MUST authenticate each transport slot over `rpc-slot-k` via HMAC-SHA256 challenge-response bound strictly to that slot's secret.

#### Scenario: Transport cannot spoof another slot or account identity
- **WHEN** `transport-slot-1` sends an RPC event claiming an account ID bound to `slot-2`
- **THEN** the broker rejects the event as unauthorized because slot identity is bound strictly to `slot-1`'s authenticated secret and network

#### Scenario: Owner socket uses 0600 mode under host owner UID
- **WHEN** the broker starts with `/run/wa-gateway` bind-mounted from the host
- **THEN** `/run/wa-gateway/owner.sock` is created with mode `0600` owned by the configured owner UID and rejects non-owner connections

### Requirement: Host-installed decoupled wa-owner CLI with JSON contract
The `wa-owner` CLI MUST be installable and runnable directly on the host (talking exclusively to `/run/wa-gateway/owner.sock`), MUST depend only on `core-contracts` among workspace packages (zero imports of `durable-store`, `transport-baileys`, or `baileys`), and MUST support `--json` structured output on every subcommand.

#### Scenario: Owner CLI workspace dependency boundary holds
- **WHEN** `apps/owner-cli` package dependencies and imports are inspected
- **THEN** its only workspace dependency is `core-contracts` and it contains zero imports of `durable-store`, `transport-baileys`, or `baileys`

### Requirement: Step-up bootstrap via wa-owner init and factor enrollment
The Owner Plane MUST provide `wa-owner init` consuming a one-time bootstrap secret written to the broker volume (readable only by the owner) to enroll the initial step-up factor (TOTP or in-memory passphrase-derived key), and MUST provide step-up-gated `wa-owner stepup enroll` to add or rotate factors; sensitive operations prior to `init` MUST fail with `ERR_STEP_UP_NOT_ENROLLED`.

#### Scenario: First-time operator initializes step-up via one-time bootstrap secret
- **WHEN** the owner runs `wa-owner init` presenting the one-time bootstrap secret and enrolls TOTP or passphrase
- **THEN** the broker consumes and invalidates the bootstrap secret, stores the enrolled factor, and enables step-up challenges

#### Scenario: Reusing bootstrap secret or changing factor without step-up fails
- **WHEN** a caller replays the consumed bootstrap secret or runs `wa-owner stepup enroll` without existing step-up verification
- **THEN** the broker rejects the call with `ERR_STEP_UP_INVALID` or `ERR_STEP_UP_REQUIRED`

### Requirement: Online slot binding and account unlink with acknowledged auth wipe
`wa-owner account add` SHALL bind a logical account only to a pre-provisioned slot (`slot-1..N`) that is both unbound AND online (returning `ERR_SLOT_OFFLINE` if configured slots are offline or `ERR_SLOT_UNAVAILABLE` if all online slots are bound), without Docker socket access; `wa-owner account unlink` (step-up gated) MUST complete a transport-acknowledged `wipeAuth` RPC before marking the slot free.

#### Scenario: Adding account when slot is offline returns ERR_SLOT_OFFLINE
- **WHEN** an owner runs `wa-owner account add --id personal` while `slot-1` is unbound but its transport worker is offline
- **THEN** the broker rejects the call with `ERR_SLOT_OFFLINE`

#### Scenario: Unlinking account wipes slot auth before freeing slot
- **WHEN** an owner completes step-up verification and runs `wa-owner account unlink --account personal`
- **THEN** the broker invokes `wipeAuth` on `slot-1`, waits for wipe acknowledgment, and only then releases `slot-1` for future rebinding

### Requirement: Step-up gated linking, aliases, policies, mandates, and tokens
`wa-owner` SHALL require operation-bound step-up confirmation for `account link` (server-push QR stream never logged/persisted, or `--pairing-code <E.164>`), `alias add/update/remove`, `policy set`, `mandate create/renew`, `token issue` (printing the 256-bit secret once with explicit `TokenScope` values such as `--scope read,send:text`), `outbox approve`, `outbox resolve`, `media stage`, `backup`, `account unlink`, and `stepup enroll`.

#### Scenario: Alias update requires operation-bound step-up confirmation
- **WHEN** a caller runs `wa-owner alias update --alias finance --jid <newJid>` without a step-up code bound to that exact operation and parameters
- **THEN** the broker rejects the request with `ERR_STEP_UP_REQUIRED` or `ERR_STEP_UP_INVALID`

#### Scenario: Token issue displays 256-bit token once with explicit scopes
- **WHEN** an owner completes step-up and runs `wa-owner token issue --account personal --scope read,send:text`
- **THEN** the CLI prints the raw 256-bit token once, stores only its SHA-256 digest, and subsequent `token list` calls never return the secret

### Requirement: Outbox approval/resolution, owner media staging, and filename-only backups
The Owner Plane SHALL support `outbox approve` (step-up gated, re-evaluating policy/mandate/self-chat), `outbox reject` (`pending_approval -> cancelled` with `cancelReason: "owner_rejected"` and budget refund), `outbox resolve` (step-up gated manual resolution of `uncertain -> delivered | failed`), step-up-gated owner `media stage` (same MIME allowlist, no `text/plain`, ≤ 64 MiB), `audit list/export`, and step-up-gated `backup --out <filename>` writing exclusively inside the `backups` volume.

#### Scenario: Backup rejects directory traversal and writes inside backups volume
- **WHEN** an owner invokes `wa-owner backup --out ../escape.db` or `--out /tmp/a.db`
- **THEN** validation rejects the command with `ERR_VALIDATION`, while `wa-owner backup --out snap-2026.db` with valid step-up executes `VACUUM INTO` inside the `backups` volume

#### Scenario: Owner resolves uncertain outbox row to terminal state
- **WHEN** an owner runs `wa-owner outbox resolve --id <outboxId> --status failed` with valid step-up confirmation
- **THEN** the broker transitions the `uncertain` row to `failed` and appends an immutable audit event

### Requirement: Hard-failing host security doctor command
`wa-owner doctor` MUST run on the host, read `agentUser` from configuration, verify `/run/wa-gateway/owner.sock` mode `0600`, SQLite `fstype`/WAL/`synchronous=FULL` pragmas, and slot health, and MUST exit non-zero (fail hard) if the agent UID equals the owner UID, if `agentUser` can connect to `/run/wa-gateway/owner.sock`, if `kernel.yama.ptrace_scope` is `0`, or if `agentUser` can access `docker` or `sbx`.

#### Scenario: Doctor fails hard on shared UID, ptrace_scope 0, socket access, or docker/sbx access
- **WHEN** `wa-owner doctor` detects `agentUser` shares the owner UID, can connect to `/run/wa-gateway/owner.sock`, has `docker`/`sbx` access, or `kernel.yama.ptrace_scope == 0`
- **THEN** `wa-owner doctor` prints the specific security invariant violations and exits with a non-zero exit code

#### Scenario: Doctor exits zero only when host and broker invariants pass
- **WHEN** dedicated `agentUser` separation, socket denial, `ptrace_scope >= 1`, no docker/sbx access for `agentUser`, WAL/`synchronous=FULL` pragmas, and slot checks all pass
- **THEN** `wa-owner doctor --json` reports `status: "ok"` and exits with code `0`

### Requirement: DM alias secondary JIDs and LID/PN unification
`wa-owner alias add` and `wa-owner alias update` MUST accept repeatable/comma-separated `--alt-jid` for `dm` aliases only (rejecting `group` aliases with `ERR_VALIDATION`, binding into step-up, rejecting self-chat JIDs, and failing closed on `@lid` alt-JIDs until account self-LID is known); on ingest, the broker MUST unify DM chats via `(remoteJid, remoteJidAlt)` and resolve group `participantAliasId` via `(participantJid, participantAltJid)` without leaking raw JIDs.

#### Scenario: Owner registers DM alias with PN primary JID and LID alt-JID under step-up
- **WHEN** an owner completes step-up on a linked account with known self-LID and runs `wa-owner alias add --account bot --alias alice --type dm --name Alice --jid 15551234567@s.whatsapp.net --alt-jid 987654321@lid`
- **THEN** the broker persists both normalized JIDs in `alias_jid_index` pointing to the same `aliasId`
- **AND** both a DM arriving with `remoteJid: "987654321@lid"` and a group message with `participantJid: "987654321:3@lid"` unify to `alice`'s `aliasId`

#### Scenario: Group alias with --alt-jid or @lid alt-JID on unknown self-LID fails closed
- **WHEN** an owner passes `--alt-jid` to a `type: "group"` alias or passes an `@lid` `--alt-jid` while the account's own `lidJid` is unknown
- **THEN** the broker rejects the request with `ERR_VALIDATION` or `ERR_ACCOUNT_NOT_LINKED` without modifying `aliases`

### Requirement: Token read/identity alias scoping, rotation lineage, and unscoped-read warning
`wa-owner token issue` MUST accept step-up-bound `--read-aliases`, `--identity-aliases` (both rejecting empty sets with `ERR_VALIDATION`), and `--replaces <tokenId>` (inheriting `principal_id = COALESCE(old.principal_id, old.id)` for rotation-safe idempotency), and MUST emit a warning when issuing `read` or `media:download` without `--read-aliases`; broker message projection MUST filter `participantAliasId` by `identityAliasIds` (or `readAliasIds`) and alias existence.

#### Scenario: Issuing group-scoped token with --identity-aliases and --replaces preserves lineage
- **WHEN** an owner completes step-up and runs `wa-owner token issue --name expense-v2 --account bot --scope read,send:text --read-aliases als_expense --identity-aliases als_alice,als_bob --replaces tok_expense_v1`
- **THEN** the new token persists `readAliasIds`, `identityAliasIds`, and inherits `tok_expense_v1`'s `principal_id` with no unscoped-read warning
- **AND** messages in `als_expense` project `participantAliasId` only for existing aliases in `identityAliasIds` while DM reads on `als_alice` return `ERR_FORBIDDEN`

#### Scenario: Issuing read or media:download token without --read-aliases warns operator
- **WHEN** an owner completes step-up and runs `wa-owner token issue --name legacy-ro --account bot --scope read` without `--read-aliases`
- **THEN** the broker issues the token with `readAliasIds: null` for legacy compatibility and `wa-owner` prints a warning about unscoped account-wide read access

### Requirement: Anti-forgery cross-account origin tagging
On ingest, the broker MUST tag `origin: "gateway"` ONLY when `messageId` matches an `outbox` row across all accounts with `status IN ('claimed','dispatched','server_ack','delivered','read','uncertain')` AND the normalized inbound sender matches the sending account's PN or LID (or `fromMe === true`), otherwise tagging `"device"` and never exposing sender tokens.

#### Scenario: Spoofed message ID from external contact cannot forge origin gateway
- **WHEN** an external contact learns gateway `messageId: "3EB0XYZ"` and sends a message reusing that ID into a group observed by another account
- **THEN** the broker detects the inbound sender does not match the sending account's PN/LID and tags `origin: "device"`
- **AND** a genuine message sent by gateway account `personal` observed by `bot` (sender matches `personal`'s PN/LID) is tagged `origin: "gateway"`

### Requirement: Same-chat batched quoted message projection
On message reads for ALL tokens (scoped and legacy), the broker MUST expose `quotedMessageId` ONLY via batched per-page lookup confirming a matching row exists in `messages` or `outbox` with `account_id = record.accountId AND alias_id = record.aliasId`.

#### Scenario: Cross-chat or unknown quotedMessageId is stripped for all tokens via batched lookup
- **WHEN** a message in `als_a` carries `quotedMessageId: "3EB0OTHER"` belonging to `als_b` (or not found in `als_a`)
- **THEN** the broker strips `quotedMessageId` for both scoped and legacy tokens without emitting per-message N+1 queries
- **AND** when `"3EB0SAME"` exists in `messages` or `outbox` under `(accountId, als_a)`, `quotedMessageId` is included

### Requirement: Mandate rolling-rate CLI flags, renewal clearing, and owner-only expiry filter
`wa-owner mandate create` and `wa-owner mandate renew` MUST accept paired `--rate-count <n>` (`1..10000`) and `--rate-period-seconds <s>` (`60..7776000`) plus `--clear-rate-limit` on `renew` (preserving existing `rateLimit` when omitted, step-up bound, enforcing the 90-day expiry cap); owner-only `GET /owner/mandates` and `wa-owner mandate list` MUST support `--expiring-within-days <n>` and surface `rateLimit`, `rateUsedInWindow`, `expiringSoon`, and `lowBudget`.

#### Scenario: Renewing mandate preserves rateLimit by default and clears it with --clear-rate-limit
- **WHEN** an owner renews a rate-limited mandate without rate flags
- **THEN** the new mandate version inherits `rateLimit`
- **AND** renewing with `--clear-rate-limit` sets `rateLimit: null` (rejecting simultaneous `--clear-rate-limit` and `--rate-count` with `ERR_VALIDATION`)

#### Scenario: Owner-only expiring-within-days filter returns active soon-expiring mandates
- **WHEN** an owner runs `wa-owner mandate list --account bot --expiring-within-days 7 --json`
- **THEN** only non-revoked, non-expired mandates expiring within 7 days are returned with `expiringSoon: true`, edge-safe `lowBudget`, `rateLimit`, and `rateUsedInWindow` (and Agent `GET /v1/mandates` does not accept `expiringWithinDays`)

### Requirement: Broker V1.1 capability/scope advertisement and canonical send messageId
Broker `GET /v1/accounts` MUST return `gatewayCapabilities`, `readAliasIds`, and `identityAliasIds` (with `gatewayCapabilities` populated only once all flagged features are active), and send endpoints MUST include `messageId` whenever the outbox item has already been claimed or dispatched, matching `GET /v1/outbox/:id`.

#### Scenario: Accounts endpoint advertises V1.1 capabilities and caller token scopes
- **WHEN** an authenticated agent calls `GET /v1/accounts`
- **THEN** the response includes `gatewayCapabilities` (all eight V1.1 flags), the caller token's `readAliasIds`, and `identityAliasIds`
- **AND** replaying an idempotent send after claim or dispatch includes `messageId` matching `GET /v1/outbox/:id`

### Requirement: Step-up-gated wa-owner group create with atomic alias registration
`wa-owner group create --account <id> --subject <name> [--participants ...] --alias <aliasId>` MUST require operation-bound step-up confirmation (`group:create`), create the WhatsApp group via the bound slot's `createGroup` Transport RPC, and atomically register the returned canonical group JID as the named `group` alias in `durable-store`.

#### Scenario: Step-up verified group creation registers canonical group alias atomically
- **WHEN** an owner completes step-up confirmation and runs `wa-owner group create --account acct_bot --subject "Household Savings" --participants +15550101001 --alias alias_savings_group --json`
- **THEN** the broker invokes `createGroup` on `acct_bot`'s bound transport slot, persists `alias_savings_group` (`type: "group"`, canonical `@g.us` JID) in `aliases` and `alias_jid_index`, appends an immutable audit event, and returns the created group and alias metadata

#### Scenario: Group create fails closed without step-up or when alias already exists
- **WHEN** a caller invokes `wa-owner group create` without valid step-up confirmation or supplies an `--alias` name already registered on `acct_bot`
- **THEN** the broker rejects the request with `ERR_STEP_UP_REQUIRED` / `ERR_STEP_UP_INVALID` or `ERR_VALIDATION` before calling the transport worker

#### Scenario: Group create rejects self-chat participant or offline slot
- **WHEN** `wa-owner group create` runs against an unlinked account or an offline transport slot
- **THEN** the broker fails closed with `ERR_ACCOUNT_NOT_LINKED` or `ERR_SLOT_OFFLINE` without leaving an orphaned alias record

### Requirement: Account role flag on wa-owner account add and account update
`wa-owner account add` and `wa-owner account update` MUST accept `--role bot|personal` (defaulting to `bot` when omitted on creation), persist the role on the account record, require step-up when changing an existing account's role, and return `role` in owner and agent account views.

#### Scenario: Adding account defaults role to bot and accepts explicit personal role
- **WHEN** an owner runs `wa-owner account add --id acct_bot` without `--role` and `wa-owner account add --id acct_personal --role personal`
- **THEN** `acct_bot` is persisted with `role: "bot"` and `acct_personal` is persisted with `role: "personal"`

#### Scenario: Updating an existing account role requires step-up confirmation
- **WHEN** an owner runs `wa-owner account update --account acct_bot --role personal` with valid operation-bound step-up confirmation
- **THEN** the broker updates `acct_bot.role` to `"personal"` and records an immutable audit event
- **AND** invoking the update without step-up fails with `ERR_STEP_UP_REQUIRED`

### Requirement: Owner-only known chat and group discovery command
`wa-owner chats list --account <id> --json` and its broker Owner Plane endpoint MUST expose synced known contact and group display names, chat types, normalized JIDs, and any linked alias IDs strictly on the Owner Plane (excluding self-chat JIDs) so operators and the Control Center can register aliases without manually copying raw JIDs.

#### Scenario: Owner lists synced chats and groups with sanitized display names and JIDs
- **WHEN** an owner runs `wa-owner chats list --account acct_bot --json`
- **THEN** the broker returns known DMs and groups (such as `alias_telecom_bot` and `alias_savings_group`) with normalized JID, chat type, display name, and existing `registeredAliasId` (if any), omitting self-chat PN/LID JIDs
- **AND** Agent Plane HTTP/MCP endpoints expose no chat-discovery endpoint and never leak raw JIDs

### Requirement: Profile-aware wa-owner doctor command
`wa-owner doctor` MUST support `--profile hardened|desktop` with default `hardened`, preserving all existing fail-hard Linux UID, socket, `ptrace_scope`, and `docker`/`sbx` checks under `hardened`, while checking container, broker, SQLite WAL/mount, and egress invariants with explicit desktop tradeoff warnings under `desktop`.

#### Scenario: Default doctor invocation preserves hardened profile checks
- **WHEN** an operator runs `wa-owner doctor --json` without `--profile`
- **THEN** it executes the `hardened` profile and exits non-zero if `agentUser` shares the owner UID, can access `/run/wa-gateway/owner.sock`, has `docker`/`sbx` access, or `kernel.yama.ptrace_scope == 0`

#### Scenario: Desktop doctor profile validates core invariants and surfaces tradeoff warnings
- **WHEN** an operator runs `wa-owner doctor --profile desktop --json` against a healthy Docker Desktop deployment
- **THEN** it verifies broker reachability, SQLite WAL/`synchronous=FULL`/mount-guard status, slot health, and egress isolation, emits explicit `warnings` for shared desktop OS user and `ptrace_scope`, and exits `0`
- **AND** passing an unknown `--profile` value fails with `ERR_VALIDATION`
