# Desktop Profile Spec Delta

## Purpose

Defines the cross-platform Docker Desktop deployment profile (`deploy/desktop/compose.desktop.yaml`), profile-aware `wa-owner doctor --profile hardened|desktop` diagnostics with explicit desktop tradeoff warnings, and the opt-in loopback-only authenticated Owner HTTP Bridge enabling local Control Center UI workflows without weakening fail-closed gateway security invariants.

## ADDED Requirements

### Requirement: Docker Desktop deployment profile preserving fail-closed security invariants
The gateway SHALL provide a Docker Desktop profile (`deploy/desktop/compose.desktop.yaml`) for macOS, Windows, and Linux that preserves `read-only` default policy, mandates, `ERR_SECRET_TRIPWIRE`, untrusted inbound framing, `egress-proxy` isolation, `enable_ipv6: false`, non-root `read_only` containers, `cap_drop: [ALL]`, loopback-only publishing, and Docker-managed ext4/overlay named volumes for SQLite.

#### Scenario: Desktop profile preserves container hardening and egress isolation
- **WHEN** the stack is started from `deploy/desktop/compose.desktop.yaml` on Docker Desktop (macOS, Windows, or Linux)
- **THEN** every container runs non-root with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and zero `/var/run/docker.sock` mounts
- **AND** only `egress-proxy` joins `egress-wan`, all networks have `enable_ipv6: false`, and published ports bind exclusively to `127.0.0.1`

#### Scenario: Desktop profile keeps fail-closed broker policy defaults intact
- **WHEN** an account `acct_bot` is created and linked under the Docker Desktop profile
- **THEN** the account defaults to `read-only` policy, requires mandates for outbound sends, enforces `ERR_SECRET_TRIPWIRE`, and wraps all inbound payloads with `untrusted: true`

### Requirement: WAL-safe SQLite named volumes without host filesystem mounts
The Docker Desktop profile MUST store `broker-data`, `broker-blobs`, `backups`, and `auth-slot-k` exclusively in Docker-managed named volumes backed by the Linux VM ext4/overlay filesystem, and MUST NOT bind-mount SQLite databases over WAL-unsafe host mounts (`virtiofs`, `grpcfuse`, `9p`, or SMB).

#### Scenario: SQLite passes mount guard inside Docker Desktop named volume
- **WHEN** `broker` starts under `deploy/desktop/compose.desktop.yaml`
- **THEN** `broker-data` resolves to a Docker-managed Linux VM volume (`ext4` or `overlay`) that passes the WAL-safe `fstype` mount guard with `journal_mode=WAL` and `synchronous=FULL`

#### Scenario: Misconfigured host bind mount on virtiofs or grpcfuse aborts startup
- **WHEN** an operator overrides `broker-data` to a host bind mount reported as `virtiofs` or `grpcfuse`
- **THEN** `durable-store` aborts startup before opening SQLite and reports the WAL-unsafe filesystem type

### Requirement: Profile-aware wa-owner doctor diagnostics with desktop tradeoff warnings
`wa-owner doctor` MUST accept `--profile hardened|desktop` (defaulting to `hardened`), keeping all existing fail-hard Linux host isolation checks in `hardened` mode while in `desktop` mode validating container, broker, SQLite WAL/mount, and egress invariants and emitting explicit warnings for shared desktop OS user and `ptrace_scope` tradeoffs.

#### Scenario: Desktop profile passes healthy Docker Desktop stack with explicit tradeoff warnings
- **WHEN** an operator runs `wa-owner doctor --profile desktop --json` on a healthy Docker Desktop workstation with a shared desktop OS user
- **THEN** container, broker health, SQLite WAL/`synchronous=FULL`/mount-guard, slot, and egress checks pass with exit code `0`
- **AND** the report emits explicit tradeoff warnings documenting shared desktop OS user token readability and `ptrace_scope` limitations

#### Scenario: Desktop profile still fails hard on broken core invariants
- **WHEN** `wa-owner doctor --profile desktop` detects an unreachable broker, WAL-unsafe SQLite mount, disabled `synchronous=FULL`, or broken egress isolation
- **THEN** `wa-owner doctor` reports the failed core check and exits with a non-zero exit code

### Requirement: Opt-in loopback-only authenticated Owner HTTP Bridge
The gateway SHALL support an opt-in Owner HTTP Bridge bound strictly to `127.0.0.1:<port>` (disabled by default) requiring a dedicated short-lived session/pairing secret distinct from Agent Plane tokens, enforcing pre-handler `Host`/`Origin` rejection and operation-bound step-up confirmation for all sensitive mutations.

#### Scenario: Bridge rejects non-loopback Host, disallowed Origin, or Agent Plane tokens
- **WHEN** an HTTP request reaches the Owner HTTP Bridge with `Host: attacker.example:8790`, an untrusted `Origin` header, or an Agent Plane capability token
- **THEN** the bridge fails closed with HTTP `403` (`Host`/`Origin`) or HTTP `401` (`ERR_UNAUTHORIZED`) before executing any owner handler

#### Scenario: Bridge requires separate short-lived session secret and preserves step-up
- **WHEN** a local Control Center UI pairs with the Owner HTTP Bridge using the short-lived pairing secret and invokes a sensitive mutation such as `alias add` or `outbox approve`
- **THEN** the bridge verifies the short-lived session credential and enforces the same operation-bound step-up confirmation (`ERR_STEP_UP_REQUIRED` / `ERR_STEP_UP_INVALID`) as `/run/wa-gateway/owner.sock`

### Requirement: Owner HTTP Bridge workflow parity for local Control Center UI
When enabled, the Owner HTTP Bridge MUST expose authenticated Owner Plane endpoints for QR/pairing-code linking, known-chat discovery, visual alias management, step-up-gated group creation, and outbox approval/rejection without exposing raw JIDs or owner controls to Agent Plane tokens.

#### Scenario: Local Control Center drives onboarding and approval flows over loopback bridge
- **WHEN** an authenticated local Control Center session calls the Owner HTTP Bridge to stream QR linking events, list synced known chats, create a group alias `alias_savings_group`, or approve/reject a `pending_approval` outbox item
- **THEN** each operation executes through the broker Owner Plane with identical audit logging, step-up checks, and zero secret/QR persistence
- **AND** Agent Plane MCP endpoints on `mcp-server` expose none of these owner bridge routes
