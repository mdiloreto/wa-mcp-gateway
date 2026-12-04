# Owner Plane Specification

## Purpose

Defines the broker daemon control plane (`/run/wa-gateway/owner.sock` mode `0600` and per-slot authenticated Transport RPC server) and host-installed `wa-owner` CLI for step-up bootstrap, online slot binding, `account unlink` with auth wipe, linking, alias/policy/mandate/token lifecycle, outbox approval/resolution, backups, and hard-failing host `doctor`.

## ADDED Requirements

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
