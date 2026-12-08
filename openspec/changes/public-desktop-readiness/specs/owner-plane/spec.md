# Owner Plane Spec Delta

## ADDED Requirements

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
