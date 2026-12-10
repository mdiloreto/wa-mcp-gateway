# Desktop Profile Delta Specification

## ADDED Requirements

### Requirement: Zero-clone prebuilt GHCR image startup with contributor local-build override
`deploy/desktop/compose.desktop.yaml` MUST pull prebuilt GHCR images (`ghcr.io/mdiloreto/wa-mcp-gateway/{broker,transport-worker,egress-proxy,mcp-server}`) by default via configurable `WA_GATEWAY_IMAGE_TAG` (with optional `@sha256:` digest pinning) without requiring a repository clone, while supplying an additive `deploy/desktop/compose.desktop.build.yaml` override for local `--build` workflows and preserving all V1.2 security invariants.

#### Scenario: Standalone compose.desktop.yaml resolves prebuilt GHCR images without a git clone
- **WHEN** an operator copies only `deploy/desktop/compose.desktop.yaml` into an empty folder on macOS, Windows, or Linux and runs `docker compose -f compose.desktop.yaml --profile slot-1 config`
- **THEN** Compose resolves without requiring `Dockerfile` or parent repository paths and assigns `ghcr.io/mdiloreto/wa-mcp-gateway/{broker,transport-worker,egress-proxy,mcp-server}` images pinned by `WA_GATEWAY_IMAGE_TAG` (or explicit digest reference)
- **AND** all V1.2 invariants remain intact (`read_only: true`, `cap_drop: [ALL]`, non-root `10001:10001`, zero `docker.sock`, `egress-proxy` sole `egress-wan` member, `enable_ipv6: false`, `127.0.0.1` loopback publishing, WAL-safe named volumes, and `owner-bridge` disabled by default)

#### Scenario: Contributor uses additive build override for local Dockerfile builds
- **WHEN** a contributor runs `docker compose -f deploy/desktop/compose.desktop.yaml -f deploy/desktop/compose.desktop.build.yaml --profile slot-1 up -d --build` inside the repository
- **THEN** Compose builds all required targets from the local `Dockerfile` while preserving every network, volume, secret, and container hardening setting from `compose.desktop.yaml`

### Requirement: One-command cross-platform slot-secret bootstrap for Docker Desktop
The gateway MUST provide a single cross-platform command (`wa-owner secrets init`) that idempotently generates 32-byte random hex per-slot secret files for `deploy/desktop/compose.desktop.yaml` with restrictive permissions (`0400` on POSIX, owner-restricted on Windows), defaulting `compose.desktop.yaml` to a self-contained `./secrets` directory configurable via `WA_SECRETS_DIR` without requiring manual shell or PowerShell loops.

#### Scenario: First-time operator bootstraps slot secrets in one command across OS platforms
- **WHEN** a user on macOS, Windows, or Linux runs `wa-owner secrets init --dir ./secrets --slots 3` (or via `npx @wa-mcp-gateway/owner-cli secrets init`)
- **THEN** the command atomically writes `slot-1.secret`, `slot-2.secret`, and `slot-3.secret` containing 64 lowercase hexadecimal characters (32 cryptographically random bytes) with mode `0400` on POSIX (and owner-restricted permissions on Windows)
- **AND** never prints secret values to stdout or stderr

#### Scenario: Re-running secret bootstrap preserves existing secrets unless --force is set
- **WHEN** an operator re-runs `wa-owner secrets init --dir ./secrets --slots 3` when `slot-1.secret` already exists
- **THEN** existing secret files are preserved unchanged and their restrictive permissions are enforced
- **AND** only passing `--force` rotates and overwrites existing slot secret files
