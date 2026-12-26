# Hardened Sandbox Runtime & Deployment Guide

This guide covers deploying `wa-mcp-gateway` on **Docker Engine >= 28** (the CI-verified runtime target), setting up host OS user isolation for `wa-owner doctor`, running the optional **`sbx` microVM** packaging gated on host `sbx login`, rotating per-slot RPC secrets, and performing crash-safe backups and restores.

---

## 1. Host Prerequisites & Dedicated Agent OS User

Security isolation on a workstation or server **requires a dedicated agent OS user distinct from the owner OS user**. If an AI agent shares the owner's UID, it can directly access `/run/wa-gateway/owner.sock`, `docker`/`sbx`, or `ptrace` `wa-owner`.

### Verify Docker Engine >= 28 and `ptrace_scope`

```bash
# 1. Require Docker Engine >= 28 (needed for enable_ipv6: false + non-masqueraded loopback isolation)
docker info --format '{{.ServerVersion}}'

# 2. Enforce ptrace protection so non-root processes cannot inspect wa-owner memory
sudo sysctl -w kernel.yama.ptrace_scope=1
# Persist across reboots:
echo 'kernel.yama.ptrace_scope = 1' | sudo tee /etc/sysctl.d/99-wa-gateway-ptrace.conf
```

### Create a Dedicated Agent OS User

```bash
# Create a non-privileged OS user exclusively for running AI agents / MCP clients
sudo useradd --create-home --shell /bin/bash wa-agent

# Verify wa-agent is NOT in docker, sbx, sudo, or wheel groups
id wa-agent
```

### Prepare the Owner Socket Directory (`/run/wa-gateway`)

Run the following as your **owner OS user** (never as `wa-agent`):

```bash
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" /run/wa-gateway
```

---

## 2. Container & Network Security Architecture

All four runtime images are built from a single multi-stage [`Dockerfile`](../Dockerfile) pinned by immutable `sha256` digest to `node:26-bookworm-slim`, installed with `npm ci --ignore-scripts`, pruned of all `devDependencies` and test sources, and run as non-root UID/GID `10001:10001` (`wa-gateway`) by default.

| Service | Target | Networks | Volumes / Mounts | Hardening Flags |
| --- | --- | --- | --- | --- |
| `broker` | `broker` | `broker-mcp` (`internal: true`), `rpc-slot-1..3` (`internal: true`) | `broker-data`, `broker-blobs`, `backups`, `/run/wa-gateway` bind, `0400` slot secrets | `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `init`, `pids_limit`, `mem_limit`, `cpus` |
| `egress-proxy` | `egress-proxy` | **`egress-wan`** *(sole member)*, `egress-slot-1..3` (`internal: true`) | None | Same |
| `mcp-server` | `mcp-server` | `broker-mcp` (`internal: true`), `mcp-ingress` (`enable_ip_masquerade: false`, `127.0.0.1:8788:8788`) | None | Same |
| `transport-slot-k` | `transport-worker` | `rpc-slot-k` (`internal: true`), `egress-slot-k` (`internal: true`) | `auth-slot-k`, `tmpfs /tmp` (`192m,noexec,nosuid,nodev`), `0400` `slot_k_secret` | Same |

Key invariants:
- **Zero `/var/run/docker.sock` mounts** in any runtime container.
- **`enable_ipv6: false`** on every Compose network.
- **`egress-wan` sole membership**: only `egress-proxy` can reach public WAN endpoints (`whatsapp.com` and `whatsapp.net` on port `443` only, global unicast IPs only).
- **Non-masqueraded `mcp-ingress`**: host loopback `127.0.0.1:8788` reaches `mcp-server`, while `mcp-server` cannot reach the public internet or host-local listeners via the bridge gateway.
- **Isolated storage volumes**: `broker-data` (SQLite WAL + `synchronous=FULL`), `broker-blobs` (size-capped media staging so disk fill cannot stall SQLite), `backups` (`VACUUM INTO`), and per-slot `auth-slot-k`.

---

## 3. Deploying with Hardened Docker Compose

### Step 1: Generate Per-Slot `0400` Secrets

```bash
./deploy/sandbox/generate-slot-secrets.sh --slots 3
```

This creates `deploy/sandbox/secrets/slot-1.secret` .. `slot-3.secret` with strict `0400` permissions inside a `0700` directory (already gitignored). Re-running the script without `--force` preserves existing secrets. The broker generates `/run/wa-gateway/bootstrap-secret` on first startup.

### Step 2: Build and Start the Stack (Profile `slot-1`)

Pass your host **owner** UID/GID via `WA_UID`/`WA_GID` so `broker` creates `/run/wa-gateway/owner.sock` (`0600`) owned by your owner user and can read your `0400` Compose secret files:

```bash
WA_UID="$(id -u)" WA_GID="$(id -g)" \
  docker compose -f deploy/sandbox/compose.yaml \
  --profile slot-1 \
  up -d --build
```

To enable additional isolated WhatsApp accounts, include `--profile slot-2` and/or `--profile slot-3`. Unbound slots stay idle and disconnected from WhatsApp until bound by `wa-owner account add`.

**Passkey approval link by WhatsApp (optional):** set all three of `BROKER_APPROVAL_URL_BASE` (an `https:` URL without query, fragment or credentials), `BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID` (the connected account that sends) and `BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID` (the owner's own account; the message always goes to that account's own chat, and may be the same account as the sender). When all three are set, `wa-owner` passes `notifyOwner: true` when it creates a passkey challenge and the broker sends the approval link `<BROKER_APPROVAL_URL_BASE>/approve/<challengeId>` there. A partial set stops the broker at startup. `BROKER_STEPUP_CHALLENGE_TTL_SECONDS` (integer `60`-`3600`, default `300`) sets how long a passkey challenge lives; TOTP, passphrase and OOB challenges stay at 5 minutes.

**Automatic approval links (optional):** set `BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS` to a comma-separated list of principal ids (a token's principal id is its token id unless it was rotated) to have the broker send the approval link itself when one of their sends lands in `pending_approval`, instead of waiting for `wa-owner outbox approve --wait-passkey`. It needs the three variables above (set without them, the broker stops at startup); without an active passkey no link is sent. Empty by default, which turns it off. Upgrade the MCP server together with the broker: an older one rejects the new `ownerNotice` response field.

**Account-down owner alert (optional):** set `BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID` to the linked account that should receive owner self-chat alerts (for example `acct_personal`). When set, the broker sends one WhatsApp message to that account's own chat if another account stays disconnected/connecting/halted/unlinked past `BROKER_ACCOUNT_DOWN_ALERT_AFTER_MS` (default `600000`, 10 minutes), then one recovery message when it reconnects. Leave `BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID` empty to disable the feature. The alert account must be the owner's own account, because the messages name the other accounts, their ids and status.

### Step 3: Validate Host Isolation & Initialize Owner Step-Up

```bash
# Run host doctor (MUST exit 0 before linking accounts)
wa-owner doctor --agent-user wa-agent --json

# Consume one-time bootstrap secret generated by broker on first startup
wa-owner init \
  --secret-file /run/wa-gateway/bootstrap-secret \
  --type totp \
  --label primary-totp \
  --json
```

---

## 4. CI-Verifiable Docker Engine >= 28 Verification Suite

Run the full automated sandbox hardening suite locally or in CI:

```bash
npm run build
npm run test:sandbox
```

`scripts/test-sandbox.mjs` creates an isolated temporary Compose project, ephemeral `0400` secrets, ephemeral loopback port, and temporary volumes (cleaning up all containers, networks, and volumes in `finally`), verifying:

1. Docker Engine >= 28 and `docker compose config` schema validity.
2. Static `sbx v0.47+` `schemaVersion: "1"` manifest validation, immutable Dockerfile digest & DinD template checks, exact `egress-proxy` allowlist parity (`whatsapp.com`, `whatsapp.net`, port `443`), and `sbx-helper.sh` unauthenticated/authenticated stub tests.
3. `generate-slot-secrets.sh` `0400` mode, 32-byte hex uniqueness, and non-overwrite default.
4. Multi-stage builds of all 4 targets (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`).
5. Live `docker inspect` checks: non-root UID, `ReadonlyRootfs: true`, `CapDrop: ["ALL"]`, `no-new-privileges:true`, `Init: true`, memory/PID limits, transport `/tmp` `tmpfs` >= 192 MiB (`noexec`), isolated named volumes, zero `docker.sock` mounts.
6. Network checks: `EnableIPv6: false` on every network, `egress-wan` sole membership (`egress-proxy`), `mcp-ingress` `enable_ip_masquerade: "false"`, loopback-only `127.0.0.1` publishing.
7. Live egress & DNS probes: zero internet egress from `broker`/`mcp-server`, `mcp-server` cannot reach a host-local listener via bridge gateway, direct non-proxy TCP and `node:dns` resolution of `example.com` fail inside `transport-slot-1`.
8. Egress proxy enforcement from `transport-slot-1`: `403` for `1.1.1.1:443`, `127.0.0.1:443`, and `example.com:443`; `405` for `GET http://whatsapp.com/`.
9. Loopback `mcp-server`: `/healthz` returns `200`, `Origin: https://evil.example` returns `403`, bad `Host` returns `403`, unauthenticated `/mcp` returns `401`.
10. Durable SQLite persistence (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) across `docker compose restart broker`.

### Optional Network-Dependent Live WhatsApp Probe

Offline CI skips live internet probes by default. On a network-enabled host, opt in explicitly:

```bash
WA_LIVE_NETWORK_TEST=1 npm run test:sandbox
```

This additionally verifies `CONNECT web.whatsapp.com:443` through `egress-proxy` returns `200 Connection Established`.

---

## 5. `sbx` MicroVM Packaging (Docker Sandboxes `sbx v0.47+`, Gated on Host `sbx login`)

`deploy/sandbox/` ships real **Docker Sandboxes (`sbx v0.47+`)** microVM artifacts that add microVM kernel isolation on top of the hardened `deploy/sandbox/compose.yaml` container and network stack:

- [`deploy/sandbox/Dockerfile.sandbox`](../deploy/sandbox/Dockerfile.sandbox) — DinD shell template image pinned by immutable `sha256` digest to `docker:29.7.2-dind`, labeled with `com.docker.sandboxes.start-docker="true"` and `com.docker.sandboxes.flavor="shell"`, and running as non-root `USER agent`. Boots an isolated inner Docker Engine inside the microVM so `deploy/sandbox/compose.yaml` runs all four hardened Node 26 runtime containers (built from the root `Dockerfile`).
- [`deploy/sandbox/wa-gateway.sbxenv.yaml`](../deploy/sandbox/wa-gateway.sbxenv.yaml) — real `sbx v0.47+` `schemaVersion: "1"` environment manifest (`name: wa-mcp-gateway`, `agent: shell`, `sandboxOptions.template: docker.io/local/wa-mcp-gateway-sandbox:local`, `pullPolicy: never`, `cpus: 2`, `memory: 2g`, `skills: "off"`, loopback-only port forwarding `127.0.0.1:8788 -> 8788`). Intentionally omits `workspace:` so the host repository is not mounted writable into the microVM.
- [`deploy/sandbox/sbx-egress-policy.yaml`](../deploy/sandbox/sbx-egress-policy.yaml) — canonical reference egress policy mirroring `apps/egress-proxy` allowlist (`whatsapp.com`, `whatsapp.net`, port `443`, `CONNECT` only, zero IP literals/private networks), paired with host `sbx policy` rules.
- [`deploy/sandbox/sbx-helper.sh`](../deploy/sandbox/sbx-helper.sh) — non-interactive auth check (`sbx ls`), plan validation (`sbx env plan`), local template build/load (`sbx template load`), image streaming into the microVM (`load-images`), `sbx policy` command printer, and detached launch helper (`sbx env run --detached`). Automatically detects `sbx` from `PATH` or `~/.local/share/docker-sandboxes/v*/bin/sbx` (choosing the highest installed version) unless `SBX_BIN` is explicitly set.

CI validates these files statically (YAML parse, `schemaVersion: "1"` structure, Dockerfile digest pinning and template labels, exact allowlist parity with `apps/egress-proxy`, and `sbx-helper.sh` stub tests) without needing `sbx login`.

### Live `sbx v0.47.0` End-to-End Procedure (Authenticated Host)

Run as the **owner** OS user (never `wa-agent`). The step ordering below matches live-verified `sbx v0.47.0` behavior:

```bash
# 1. Authenticate interactively once
sbx login

# 2. Verify non-interactive auth and daemon connectivity
#    (auto-detects `sbx` on PATH or ~/.local/share/docker-sandboxes/v*/bin/sbx)
./deploy/sandbox/sbx-helper.sh check-auth

# 3. One-time host global policy init BEFORE creating the sandbox
#    Required once on the host or `sbx env run` returns `412 Precondition Failed`.
#    Reversible via `sbx policy reset` (or use `balanced` if shared with dev sandboxes).
sbx policy init deny-all

# 4. Build and load the local DinD shell template image into sbx
./deploy/sandbox/sbx-helper.sh build-template

# 5. Validate the schemaVersion "1" manifest plan with `sbx env plan`
./deploy/sandbox/sbx-helper.sh smoke

# 6. Create and start the wa-mcp-gateway microVM environment detached
./deploy/sandbox/sbx-helper.sh run

# 7. Add the per-sandbox WhatsApp Web :443 egress allow rule AFTER the sandbox exists
#    (`sbx` rejects `--sandbox wa-mcp-gateway` before step 6 creates the sandbox)
./deploy/sandbox/sbx-helper.sh policy-commands
sbx policy allow network --sandbox wa-mcp-gateway \
  "whatsapp.com:443,*.whatsapp.com:443,**.whatsapp.com:443,whatsapp.net:443,*.whatsapp.net:443,**.whatsapp.net:443"
```

If `sbx` is not installed or `sbx login` has not been completed (such as in CI), `sbx-helper.sh` fails immediately with a non-zero exit code instructing `sbx login` rather than hanging on an OAuth prompt.

### Running the Hardened 4-Container Compose Stack Inside the `deny-all` MicroVM

Because the microVM enforces `deny-all` (allowing only WhatsApp Web `:443`), Docker Hub is unreachable from inside the guest. Build the 4 runtime images on the host and stream them into the microVM's inner Docker Engine:

```bash
# 1. Build the 4 hardened runtime images on the host
docker compose -f deploy/sandbox/compose.yaml --profile slot-1 build

# 2. Stream all 4 images into the microVM's inner Docker Engine
./deploy/sandbox/sbx-helper.sh load-images

# 3. Copy only the Compose manifest and slot-secret helper into the guest workspace
sbx exec wa-mcp-gateway -- mkdir -p /home/agent/workspace/deploy/sandbox /tmp/wa-run
sbx exec -i wa-mcp-gateway -- tee /home/agent/workspace/deploy/sandbox/compose.yaml >/dev/null < deploy/sandbox/compose.yaml
sbx exec -i wa-mcp-gateway -- tee /home/agent/workspace/deploy/sandbox/generate-slot-secrets.sh >/dev/null < deploy/sandbox/generate-slot-secrets.sh
sbx exec wa-mcp-gateway -- chmod 0755 /home/agent/workspace/deploy/sandbox/generate-slot-secrets.sh
sbx exec wa-mcp-gateway -- chmod 0700 /tmp/wa-run

# 4. Generate 0400 slot secrets inside the microVM and start Compose without building
sbx exec wa-mcp-gateway -- bash -lc '
  cd /home/agent/workspace &&
  ./deploy/sandbox/generate-slot-secrets.sh --slots 3 &&
  WA_UID="$(id -u)" WA_GID="$(id -g)" WA_OWNER_SOCK_DIR=/tmp/wa-run WA_MCP_BIND_HOST=0.0.0.0 \
    docker compose -f deploy/sandbox/compose.yaml --profile slot-1 up -d --no-build
'
```

> **Why `WA_MCP_BIND_HOST=0.0.0.0` is safe ONLY inside the microVM**: On host Docker Engine deployments, `compose.yaml` defaults `WA_MCP_BIND_HOST` strictly to `127.0.0.1` so `mcp-server` is never exposed on LAN interfaces. Inside an `sbx` microVM, `sbx`'s host-to-guest port forwarder connects to the microVM's guest interface (requiring `0.0.0.0` inside the guest to avoid `Connection reset by peer`), while [`wa-gateway.sbxenv.yaml`](../deploy/sandbox/wa-gateway.sbxenv.yaml) strictly pins the **host** side of the forward to `hostIP: 127.0.0.1`, port `8788/tcp4`.

Verify the forwarded MCP endpoint from the host:

```bash
# Expect HTTP 200 OK
curl -i http://127.0.0.1:8788/healthz

# Expect HTTP 403 Forbidden (pre-SDK Origin guard)
curl -i -H 'Origin: https://evil.example' http://127.0.0.1:8788/mcp

# Expect HTTP 401 Unauthorized (missing Bearer capability token)
curl -i -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:8788/mcp
```

Manage the microVM lifecycle from the host with `sbx stop wa-mcp-gateway` and `sbx run --name wa-mcp-gateway` (preserving the microVM's inner Docker volumes across restarts).

### Verification Status

| Environment | Scope Verified |
| --- | --- |
| **Linux Docker Engine >= 28** | Full `npm run build && npm run typecheck && npm run lint && npm test` and `WA_LIVE_NETWORK_TEST=1 npm run test:sandbox` (container hardening, network isolation, DNS failure, egress proxy enforcement, live `CONNECT web.whatsapp.com:443` `200`, SQLite WAL/FULL persistence). |
| **Linux `sbx v0.47.0` microVM** | Live end-to-end `deny-all` global policy + per-sandbox WhatsApp-only `:443` allow rule, DinD template (`docker:29.7.2-dind`), `load-images`, inner 4-container Compose stack with `WA_MCP_BIND_HOST=0.0.0.0`, and host `127.0.0.1:8788` `/healthz` (`200`), `Origin` (`403`), and unauth `/mcp` (`401`) probes. |
| **macOS OrbStack / Docker 29** | Host-native `npm test` and `npm run test:sandbox` (with broker-container `owner.sock` execution; see Section 8). |
| **GitHub Actions CI** | `verify` job (dependency hygiene, strict OpenSpec validation, build, typecheck, lint, unit/adversarial tests) + `sandbox` job (`npm run test:sandbox`). |

Live WhatsApp Web account linking (`wa-owner account link` via QR or pairing code) requires an operator-supplied dedicated test phone number and is performed manually by the operator rather than automated CI.

---

## 6. Slot Secret Rotation

To rotate per-slot HMAC-SHA256 RPC secrets cleanly:

```bash
# 1. Stop running stack
WA_UID="$(id -u)" WA_GID="$(id -g)" \
  docker compose -f deploy/sandbox/compose.yaml --profile slot-1 down

# 2. Overwrite slot secrets with fresh 32-byte random hex values (mode 0400)
./deploy/sandbox/generate-slot-secrets.sh --slots 3 --force

# 3. Restart stack (preserves named volumes: broker-data, broker-blobs, backups, auth-slot-k)
WA_UID="$(id -u)" WA_GID="$(id -g)" \
  docker compose -f deploy/sandbox/compose.yaml --profile slot-1 up -d
```

---

## 7. Backup & Restore

### Hot Consistent Backup (`VACUUM INTO`)

`wa-owner backup` triggers SQLite `VACUUM INTO` inside the isolated `backups` volume (filename-only; directory traversal is rejected; requires owner step-up):

```bash
wa-owner backup \
  --out "gateway-$(date -u +%Y%m%dT%H%M%SZ).db" \
  --stepup-code 123456 \
  --json
```

Copy the snapshot off the Docker volume to encrypted off-host storage:

```bash
docker run --rm \
  -v wa-mcp-gateway_backups:/backups:ro \
  -v "$PWD/offsite-backups:/out" \
  node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c \
  cp /backups/gateway-20260101T000000Z.db /out/
```

### Upgrading from V1 to V1.1 (SQLite Migration v2)

Upgrading `broker` to V1.1 automatically executes a single transactional SQLite migration (`v2_agent_mesh_readiness`) on startup. **Always take a pre-upgrade `VACUUM INTO` backup before upgrading:**

```bash
wa-owner backup \
  --out "pre-v1.1-$(date -u +%Y%m%dT%H%M%SZ).db" \
  --stepup-code 123456 \
  --json
```

What migration v2 does inside a single atomic transaction:
1. **Alias JID unification (`alias_jid_index`)**: Adds `aliases.alt_jids_json` and backfills `alias_jid_index(account_id, jid, alias_id)` using `normalizeJid` (stripping `:N` device suffixes and lowercasing domains). If two legacy aliases on the same account normalize to the same JID, migration v2 rolls back cleanly with a descriptive collision error so the operator can deduplicate them before retrying.
2. **Per-alias cursor expiration (`alias_prune_watermarks`, `min_retained_seq`)**: Adds `alias_prune_watermarks` and `account_message_counters.min_retained_seq`. For accounts whose message history was already pruned before upgrade, `min_retained_seq` initializes cleanly so stale cursors do not silently miss gaps.
3. **Origin & quote metadata (`messages`)**: Adds `participant_alias_id`, `origin`, and `quoted_message_id`, backfilling `origin = 'gateway'` for previously gateway-dispatched messages already present in `messages`.
4. **Rolling-rate mandates & claim timestamps (`mandates`, `outbox`)**: Adds `mandates.rate_limit_count`, `mandates.rate_limit_period_seconds`, `outbox.claimed_at`, and the rolling-window index.
5. **Principal-scoped idempotency (`tokens`, `idempotency_records`)**: Adds `tokens.read_alias_ids_json`, `tokens.identity_alias_ids_json`, and `tokens.principal_id`, rebuilds `idempotency_records` keyed by `(principal_id, account_id, alias_id, tool_name, idempotency_key)`, backfills non-expired recoverable rows deterministically (`INSERT OR IGNORE ... ORDER BY created_at ASC`), and records the count of any dropped unrecoverable/orphaned rows in `audit_events`.

#### Legacy V1 Grandfathering
- **Existing V1 tokens** remain valid without re-issuance: `readAliasIds: null` (legacy account-wide read), `identityAliasIds: null`, and `principalId = token.id`. Operators can rotate them onto least-privilege `--read-aliases` / `--identity-aliases` tokens using `wa-owner token issue --replaces <oldTokenId>`.
- **Existing V1 mandates** remain valid until expiry or revocation: `rateLimit: null`, and any existing mandate whose `expiresAt` exceeds the V1.1 90-day create/renew cap is grandfathered (the 90-day cap applies only to new `mandate create` and `mandate renew` calls).

### Offline Restore

1. Stop `broker`, `mcp-server`, and all `transport-slot-k` containers (`docker compose down` — do **not** pass `-v` if keeping `auth-slot-k` and `broker-blobs`).
2. Copy the verified snapshot into the `broker-data` volume as `/var/lib/wa-gateway/data/broker.db` and remove any stale `broker.db-wal` / `broker.db-shm` files.
3. Start the stack (`docker compose --profile slot-1 up -d`). On startup, `broker` automatically runs `queryOutboxSeen` / `tombstoneOutbox` recovery against online slots so in-flight rows never double-send.
4. Verify integrity with `wa-owner doctor --agent-user wa-agent --json`.

---

## 8. macOS Hosts (Docker in a Linux VM)

This workflow was verified on macOS with OrbStack and Docker 29.8.2. On macOS, Docker runs containers inside a Linux VM: the broker creates `owner.sock` on the bind-mounted socket directory and the file is visible on the host (`srw-------`), but a host `connect()` fails with `ECONNREFUSED`. Host-native `wa-owner` and its `doctor` therefore cannot reach the broker, while a sibling container that mounts the same directory can.

macOS has no `/run`, so after Step 1, from the repo root, create a host socket directory and point Compose at it as your **owner OS user**:

```bash
install -d -m 0700 "$HOME/.local/state/wa-mcp-gateway/run"
export WA_OWNER_SOCK_DIR="$HOME/.local/state/wa-mcp-gateway/run"

# As in Step 2, pass your UID/GID so the broker creates owner.sock as you
WA_UID="$(id -u)" WA_GID="$(id -g)" \
  docker compose -f deploy/sandbox/compose.yaml --profile slot-1 up -d --build
```

Still from the repo root, run owner commands in a short-lived container on that mount; `apps/owner-cli/dist` must exist on the host first (`npm ci` and `npm run build`):

```bash
# Consume the one-time bootstrap secret for a passphrase factor
docker run --rm --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --network none \
  -v "$PWD:/repo:ro" \
  -v "$WA_OWNER_SOCK_DIR:/run/wa-gateway" \
  node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c \
  node /repo/apps/owner-cli/dist/main.js --json init \
  --secret-file /run/wa-gateway/bootstrap-secret \
  --type passphrase \
  --label primary-passphrase \
  --passphrase "<strong-owner-passphrase>"

# Routine owner commands, e.g. listing accounts
docker run --rm --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --network none \
  -v "$PWD:/repo:ro" \
  -v "$WA_OWNER_SOCK_DIR:/run/wa-gateway" \
  node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c \
  node /repo/apps/owner-cli/dist/main.js --json account list
```

`wa-owner doctor` cannot return `ok` on macOS. `yama_ptrace_scope` reads `/proc/sys/kernel/yama/ptrace_scope`, which is Linux-only and always fails; `broker_sqlite_durability` fails because the host cannot reach the broker socket; and `agent_no_docker_or_sbx` reports `docker=true` for a non-owner user because the OrbStack socket target is `srwxr-xr-x`, even though `~/.orbstack` is `0700`. On macOS, `doctor` cannot validate the host's isolation either way.

Host-native `npm test` passes on macOS: the durable-store mount guard supports macOS `/sbin/mount` while still failing closed on unsafe filesystems, whereas `wa-owner doctor` remains Linux-only for host isolation checks. `npm run test:sandbox` also runs on macOS — it executes its owner-socket requests inside the broker container and prints an `[INFO] macOS: ...` line saying so, while all its other checks run unchanged.

> **Security note**: on macOS the dedicated-agent-user isolation that `doctor` enforces on Linux is not verified, and any process that can reach the Docker socket can reach `owner.sock` through a container.
