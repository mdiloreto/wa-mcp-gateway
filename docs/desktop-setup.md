# Docker Desktop Setup Guide (macOS, Windows & Linux)

This guide covers running `wa-mcp-gateway` with the **zero-clone Docker Desktop profile** (`compose.desktop.yaml`) on **macOS**, **Windows (WSL2 / Docker Desktop)**, and **Linux Docker Desktop** using prebuilt multi-architecture (`linux/amd64`, `linux/arm64`) GHCR images and standalone `wa-owner` / `wa-mcp-stdio` CLIs. It also covers enabling the opt-in loopback **Owner HTTP Bridge** for local Control Center UIs and host `wa-owner` CLI workflows, understanding **Desktop vs Hardened Linux** security tradeoffs, using account roles (`bot` vs `personal`), 1-click group creation, known-chat discovery, and building images locally as a contributor (`deploy/desktop/compose.desktop.build.yaml`).

For dedicated Linux hosts with OS-user separation (`wa-agent`), host-mounted `/run/wa-gateway/owner.sock`, and `sbx` microVM packaging, use the unchanged hardened profile in [`docs/sandbox-deployment.md`](sandbox-deployment.md).

---

## 1. Desktop Profile vs Hardened Linux Security Tradeoffs

`deploy/desktop/compose.desktop.yaml` is intentionally **additive** alongside an untouched `deploy/sandbox/compose.yaml`. Every core fail-closed gateway invariant remains enforced; only host OS-level isolation primitives that do not exist on single-user macOS/Windows workstations differ, and those tradeoffs are surfaced explicitly by `wa-owner doctor --profile desktop`.

| Security Control | Hardened Linux (`deploy/sandbox/compose.yaml`) | Docker Desktop (`deploy/desktop/compose.desktop.yaml`) |
| --- | --- | --- |
| **Container hardening** (`10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true`, zero `docker.sock`) | Enforced | **Enforced identically** |
| **Network & egress isolation** (`egress-proxy` sole `egress-wan` member, `enable_ipv6: false`, internal `rpc-slot-k`/`egress-slot-k`/`broker-mcp`, `127.0.0.1` loopback publishing) | Enforced | **Enforced identically** |
| **SQLite WAL + `synchronous=FULL` + mount guard** | Named volumes (`broker-data`, `broker-blobs`, `backups`, `auth-slot-k`) | **Enforced identically** (Docker VM ext4/overlay named volumes; never host `virtiofs`/`grpcfuse`/`9p`/`SMB` bind mounts) |
| **Fail-closed policy defaults** (`read-only` default, mandates, `ERR_SECRET_TRIPWIRE`, `untrusted: true` framing, self-chat drop, exact 12-tool MCP surface) | Enforced | **Enforced identically** |
| **Owner Plane transport** | Host bind mount `/run/wa-gateway/owner.sock` (`0600`) | Container-managed `owner-runtime` named volume + opt-in loopback Owner HTTP Bridge (`--profile owner-bridge`, `127.0.0.1:8790`, disabled by default) |
| **Host OS-user isolation** | Dedicated `wa-agent` OS user verified by `wa-owner doctor --profile hardened` | **Shared desktop OS user** (explicitly warned as `shared_desktop_os_user` by `wa-owner doctor --profile desktop`) |
| **Process memory inspection protection** | `kernel.yama.ptrace_scope >= 1` (Linux) / SIP (macOS) fail-hard | **Not enforced on host OS** (explicitly warned as `ptrace_scope_unverified_on_desktop`) |

> **Why host bind mounts are forbidden for SQLite on Docker Desktop:** macOS (`virtiofs`, `grpcfuse`) and Windows (`9p`, `SMB`) host mounts do not guarantee POSIX shared-memory locking required by SQLite `WAL` mode. `compose.desktop.yaml` stores `broker-data`, `broker-blobs`, `backups`, `owner-runtime`, and `auth-slot-1..3` exclusively in Docker-managed Linux VM named volumes. If an operator overrides `broker-data` to a WAL-unsafe host mount, `durable-store`'s mount guard aborts startup before opening SQLite.

---

## 2. Zero-Clone Quickstart (macOS, Windows & Linux Docker Desktop)

No `git clone`, `Dockerfile`, or local TypeScript build is required. `compose.desktop.yaml` pulls prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images from `ghcr.io/mdiloreto/wa-mcp-gateway/{broker,transport-worker,egress-proxy,mcp-server}` by default.

### Prerequisites

- **Docker Desktop** (macOS, Windows with WSL2 backend, or Linux) with Docker Compose v2
- **Node.js `26.x`** on the host (for running standalone `wa-owner` and `wa-mcp-stdio`)

### Step 1: Download `compose.desktop.yaml` & Install Standalone CLIs

Create a dedicated directory and download `compose.desktop.yaml` (recommended: use the digest-pinned `compose.desktop.yaml` and `SHA256SUMS` attached to a GitHub Release):

```bash
mkdir -p wa-mcp-gateway && cd wa-mcp-gateway

# Option A (recommended): download the digest-pinned compose.desktop.yaml from a GitHub Release
curl -fsSLO https://github.com/mdiloreto/wa-mcp-gateway/releases/latest/download/compose.desktop.yaml
curl -fsSLO https://github.com/mdiloreto/wa-mcp-gateway/releases/latest/download/SHA256SUMS
grep 'compose.desktop.yaml' SHA256SUMS | sha256sum -c -
```

Install the standalone CLIs from npm (or run one-off commands with `npx`):

```bash
# Install both wa-owner (Owner Plane CLI) and wa-mcp-stdio (loopback MCP stdio bridge)
npm install -g @wa-mcp-gateway/owner-cli @wa-mcp-gateway/mcp-stdio

wa-owner --help
```

> **Air-gapped / tarball install:** Every GitHub Release also attaches checksummed `.tgz` tarballs for `@wa-mcp-gateway/core-contracts`, `@wa-mcp-gateway/owner-cli`, and `@wa-mcp-gateway/mcp-stdio` covered by `SHA256SUMS`. After verifying `sha256sum -c SHA256SUMS`, install them offline with:
> ```bash
> npm install --ignore-scripts \
>   ./wa-mcp-gateway-core-contracts-*.tgz \
>   ./wa-mcp-gateway-owner-cli-*.tgz \
>   ./wa-mcp-gateway-mcp-stdio-*.tgz
> ```

### Step 2: Bootstrap Per-Slot Secrets (One Cross-Platform Command)

Generate 32-byte random hex per-slot secrets in `./secrets` (`slot-1.secret`..`slot-3.secret`) using the same command on **macOS**, **Windows**, and **Linux** (no shell or PowerShell loops required):

```bash
wa-owner secrets init --dir ./secrets --slots 3
# Or without a global install:
# npx @wa-mcp-gateway/owner-cli secrets init --dir ./secrets --slots 3
```

- Sets `0400` permissions on POSIX (`0700` directory) and owner-restricted read-only ACLs (`icacls`) on Windows.
- Idempotent by default: re-running preserves existing secret files and enforces restrictive permissions without printing secret bytes. Pass `--force` only when intentionally rotating slot secrets.
- `compose.desktop.yaml` reads `./secrets/slot-{1,2,3}.secret` by default (configurable via `WA_SECRETS_DIR`).

### Step 3: Boot the Desktop Stack (Prebuilt GHCR Images)

Start `broker`, `egress-proxy`, `mcp-server` (`127.0.0.1:8788`), and `transport-slot-1` (**Owner HTTP Bridge remains disabled by default**):

```bash
docker compose -f compose.desktop.yaml --profile slot-1 up -d
```

Add `--profile slot-2` and/or `--profile slot-3` to start additional isolated WhatsApp account slots.

**Image version & digest overrides:**
- `WA_GATEWAY_IMAGE_TAG` (default: `1.3.0`) pins the SemVer tag across all four services.
- `WA_GATEWAY_IMAGE_REGISTRY` (default: `ghcr.io/mdiloreto/wa-mcp-gateway`) overrides the image registry prefix.
- `WA_GATEWAY_BROKER_IMAGE`, `WA_GATEWAY_TRANSPORT_IMAGE`, `WA_GATEWAY_EGRESS_IMAGE`, and `WA_GATEWAY_MCP_IMAGE` override individual service image references (for example, immutable `@sha256:...` digests). The GitHub Release `compose.desktop.yaml` pre-pins all four defaults to immutable `@sha256:` digests automatically.

### Step 4: Opt In to the Loopback Owner HTTP Bridge (Optional)

If you want to run `wa-owner` directly from your macOS/Windows host (without `docker compose exec`) or connect a local Control Center UI, explicitly opt in with `--profile owner-bridge`:

```bash
# CLI-only loopback bridge (rejects all browser Origin headers by default)
docker compose -f compose.desktop.yaml \
  --profile slot-1 \
  --profile owner-bridge \
  up -d
```

If a local browser-based Control Center UI runs on `http://127.0.0.1:3000`, explicitly allowlist ONLY its loopback origin via `WA_OWNER_BRIDGE_ALLOWED_ORIGINS` (which Compose passes into the `owner-bridge` container's `BROKER_OWNER_BRIDGE_ALLOWED_ORIGINS`):

```bash
WA_OWNER_BRIDGE_ALLOWED_ORIGINS="http://127.0.0.1:3000" \
  docker compose -f compose.desktop.yaml \
  --profile slot-1 \
  --profile owner-bridge \
  up -d
```

Security guarantees on the Owner HTTP Bridge (`127.0.0.1:8790`):
- **Pre-handler DNS-rebinding & CSRF protection:** Any non-loopback `Host` header or non-allowlisted `Origin` header is rejected with **HTTP `403`** before authentication or routing.
- **Credential isolation:** Uses dedicated short-lived pairing (`obp_*`) and session (`obs_*`) secrets with constant-time `timingSafeEqual` checks. Agent Plane capability tokens (`wag_*`) always fail with **HTTP `401`**, and bridge secrets always fail on `mcp-server` / Agent Plane `/v1/*`.
- **Full step-up & audit parity:** All sensitive mutations enforce the exact same operation-bound step-up confirmation (`ERR_STEP_UP_REQUIRED` / `ERR_STEP_UP_INVALID`) and append-only audit logging as `/run/wa-gateway/owner.sock`.

---

## 3. Pairing with the Owner HTTP Bridge & Running `wa-owner doctor`

### Step 1: Exchange the Short-Lived Pairing Secret for a Session Secret

Read the one-time/short-lived pairing secret from the container-managed `owner-runtime` volume and exchange it at `POST /owner-bridge/pair`:

```bash
PAIRING_SECRET="$(docker compose -f compose.desktop.yaml --profile owner-bridge exec -T owner-bridge cat /run/wa-gateway/owner-bridge-pairing-secret)"

SESSION_SECRET="$(curl -fsS -X POST http://127.0.0.1:8790/owner-bridge/pair \
  -H 'Content-Type: application/json' \
  -d "{\"pairingSecret\":\"${PAIRING_SECRET}\"}" \
  | node -e "const d = JSON.parse(require('node:fs').readFileSync(0,'utf8')); process.stdout.write(d.sessionSecret);")"

# Save session secret to a 0600 file or export for the current shell
export WA_OWNER_BRIDGE_URL="http://127.0.0.1:8790"
export WA_OWNER_BRIDGE_SESSION_SECRET="${SESSION_SECRET}"
```

Session secrets expire after 15 minutes by default (`WA_OWNER_BRIDGE_SESSION_TTL_MS=900000`, passed into the container's `BROKER_OWNER_BRIDGE_SESSION_TTL_MS`; pairing secrets default to `WA_OWNER_BRIDGE_PAIRING_TTL_MS=900000`, and the loopback host port defaults to `WA_OWNER_BRIDGE_PORT=8790`) and can be rotated via `POST /owner-bridge/session/rotate` or revoked via `POST /owner-bridge/session/revoke`.

### Step 2: Run Profile-Aware Diagnostics (`wa-owner doctor --profile desktop`)

```bash
wa-owner doctor \
  --profile desktop \
  --bridge-url http://127.0.0.1:8790 \
  --json
```

On a healthy Docker Desktop stack:
- Core invariants **pass** with exit code `0`: `broker_sqlite_durability` (`mountSafe: true`, `journalMode: "wal"`, `synchronous: 2`, `foreignKeys: 1`), `broker_slots_health`, and `egress_isolation`.
- `warnings[]` explicitly records `shared_desktop_os_user` and `ptrace_scope_unverified_on_desktop` so desktop threat-model tradeoffs are always visible.
- Any broken core invariant (unreachable broker, WAL-unsafe mount, disabled `synchronous=FULL`, offline bound slot or zero online slots, or broken egress isolation) still **fails hard** with a non-zero exit code.

### Step 3: Initialize Owner Step-Up

Read the broker's one-time bootstrap secret and enroll a step-up factor (TOTP or passphrase):

```bash
BOOTSTRAP_SECRET="$(docker compose -f compose.desktop.yaml exec -T broker cat /run/wa-gateway/bootstrap-secret)"

wa-owner init \
  --bridge-url http://127.0.0.1:8790 \
  --secret "${BOOTSTRAP_SECRET}" \
  --type totp \
  --label desktop-totp \
  --json
```

---

## 4. Account Roles (`bot` vs `personal`), Group Creation & Known Chats

### Account Roles (`bot` vs `personal`)

Every account carries an explicit `role` (`"bot"` default, or `"personal"`), visible to agents via `wa_accounts_list` (alongside the `account_role_metadata` capability flag):

```bash
# Dedicated bot/automation account (default role: bot)
wa-owner account add --id acct_bot --name "Assistant Bot" --role bot --slot slot-1 --json

# Personal WhatsApp account with extra safety guardrails
wa-owner account add --id acct_personal --name "Personal Phone" --role personal --slot slot-2 --json

# Change role later (step-up required)
wa-owner account update --account acct_bot --role personal --stepup-code <6-digit-totp> --json

# Link via streaming QR or pairing code
wa-owner account link --account acct_bot --stepup-code <6-digit-totp>
```

**Personal-account mandate guardrails (`role: "personal"`):**
1. **Single-alias default scope:** `wa-owner mandate create` rejects more than 1 alias with `ERR_VALIDATION` unless you explicitly pass `--allow-multi-alias-personal` under step-up confirmation.
2. **Conservative human-pacing rolling rate limit:** Omitting `--rate-count` / `--rate-period-seconds` automatically applies `{ count: 5, periodSeconds: 3600 }` (5 sends per hour). Clearing the rate limit on `wa-owner mandate renew --clear-rate-limit` is rejected unless you explicitly pass `--allow-unthrottled-personal` under step-up confirmation.
3. **Explicit risk warnings:** Creating or renewing any mandate on a `personal` account emits structured `warnings[]` (elevated when `--approval-mode auto` or override flags are used) in both the CLI output and immutable `audit_events`.
4. **Unchanged baseline defenses:** `read-only` default policy, PN/LID self-chat drop, lethal-trifecta taint, and `ERR_SECRET_TRIPWIRE` apply identically to both roles.

### 1-Click Step-Up-Gated Group Creation (`wa-owner group create`)

Create a WhatsApp group and atomically register its opaque alias on the Owner Plane (never exposed as an MCP tool):

```bash
wa-owner group create \
  --account acct_bot \
  --subject "Household Savings" \
  --participants +15550101001,+15550101002 \
  --alias alias_savings_group \
  --display-name "Household Savings" \
  --allowlisted true \
  --stepup-code <6-digit-totp> \
  --json
```

### Owner-Only Known-Chat Discovery (`wa-owner chats list`)

While keeping Baileys `syncFullHistory: false`, lightweight chat/contact/group metadata is synced into an owner-only `known_chats` cache (dropping all self-chat PN/LID JIDs before storage):

```bash
wa-owner chats list --account acct_bot --json
```

Each entry reports `jid`, `type` (`"dm"` or `"group"`), `displayName`, `lastActivityAt`, and `registeredAliasId` (nullable) so you or a local Control Center UI can visually register aliases with `wa-owner alias add` without hand-typing JIDs. Agent Plane endpoints and the 12 MCP tools never expose `known_chats` or raw JIDs.

### Interactive Business Menus (`menuOptions`)

Inbound WhatsApp Business interactive messages (`buttonsMessage`, `listMessage`, and `interactiveMessage.nativeFlowMessage` quick-reply/single-select) are extracted into Unicode-sanitized, bounded `menuOptions` wrapped with `untrusted: true` on `wa_messages_list` and `wa_messages_wait`. If `wa_menu_reply` cannot encode a native reply for a menu kind, it fails cleanly with `ERR_UNSUPPORTED_OPERATION` and `{ fallback: "wa_send_text" }` (refunding any mandate budget) instead of silently downgrading to a free-form text message.

---

## 5. Connecting AI Agents

Connect Claude Code, Codex CLI, OpenCode, Cursor, or any MCP client to `http://127.0.0.1:8788/mcp` with an Agent Plane Bearer token (`wag_*`) issued via `wa-owner token issue`.

For subprocess-only MCP clients, use the standalone `wa-mcp-stdio` bridge installed from `@wa-mcp-gateway/mcp-stdio` (or via `npx -y @wa-mcp-gateway/mcp-stdio`), pointing `WA_MCP_URL` to `http://127.0.0.1:8788/mcp` and `WA_MCP_TOKEN_FILE` to a `0600` token file. `wa-mcp-stdio` enforces loopback-only `WA_MCP_URL` validation fail-closed. See [`docs/mcp-clients.md`](mcp-clients.md) for copy-paste client configurations.

---

## 6. Contributor Local-Build Workflow (`compose.desktop.build.yaml`)

When developing locally inside a cloned repository, overlay the additive `deploy/desktop/compose.desktop.build.yaml` override to build all four container targets (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`) from your local `Dockerfile` while preserving every network, volume, secret, profile gate, and hardening setting from `deploy/desktop/compose.desktop.yaml`:

```bash
git clone https://github.com/mdiloreto/wa-mcp-gateway.git
cd wa-mcp-gateway

npm ci --ignore-scripts
npm run build

# Generate per-slot secrets inside deploy/desktop/secrets (gitignored)
node apps/owner-cli/dist/main.js secrets init --dir deploy/desktop/secrets --slots 3

# Build and start local images
docker compose \
  -f deploy/desktop/compose.desktop.yaml \
  -f deploy/desktop/compose.desktop.build.yaml \
  --profile slot-1 \
  up -d --build

# Add `--profile owner-bridge` only when testing the opt-in loopback Owner HTTP Bridge
```
