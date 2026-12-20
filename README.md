<p align="center"><img src="docs/assets/gateway-logo.png" width="88" height="88" alt="WhatsApp MCP Gateway logo"></p>

<h1 align="center">WhatsApp MCP Gateway</h1>

<p align="center"><strong>Give AI agents access to WhatsApp with policies you control.</strong></p>

<p align="center">
  <a href="#quickstart">Get started</a> · <a href="docs/mcp-clients.md">Connect your agent</a> · <a href="#architecture-overview">Explore the architecture</a>
</p>

![A terminal connects through a glowing green gateway to two chat bubbles](docs/assets/gateway-banner.webp)

`wa-mcp-gateway` lets coding and automation agents—**Claude Code**, **Codex CLI**, **OpenCode**, **Hermes**, **Cursor**, or any MCP client—read and send WhatsApp messages through a **curated, fail-closed 12-tool surface**. It keeps WhatsApp session keys, raw JIDs, unrestricted outbound sending, internet egress, and host credentials strictly out of the agent's reach.

`Status: Public Beta` · `Node.js 26.x` · `Docker Engine >= 28` · `12 Curated MCP Tools` · `MIT License`

> [!NOTE]
> **Public Beta:** The security architecture, multi-arch GHCR container images (with SBOM and SLSA provenance attestations), and Docker Compose profiles are hardened and ready to test. Cross-platform Docker Desktop UX (macOS / Windows WSL2) and npm Trusted Publishing are still stabilizing — we recommend starting with a dedicated or secondary WhatsApp account and tracking GA progress or sharing feedback in [#38](https://github.com/mdiloreto/wa-mcp-gateway/issues/38).

---

## Why `wa-mcp-gateway`?

Connecting an AI agent directly to WhatsApp creates a classic **lethal trifecta**: untrusted inbound messages (prompt injection) + access to private local files or chat history + the ability to exfiltrate data or spam contacts. Existing tools solve connectivity, not agent governance:

| Capability | `wa-mcp-gateway` | Generic REST Gateways (WAHA / Evolution API) | Single-Account Local MCPs (`lharries/whatsapp-mcp`) |
| --- | --- | --- | --- |
| **Multi-account isolation** | Pre-provisioned `slot-1..N` containers with dedicated volumes, internal networks, and `0400` HMAC secrets; zero `docker.sock` mounts | Single shared runtime or manual container orchestration | Single WhatsApp account per local process |
| **Sandbox & egress hardening** | Zero-egress `broker` & `mcp-server`; non-root, read-only rootfs, `cap_drop: [ALL]`, IPv6 disabled, `egress-proxy` (`whatsapp.com`/`whatsapp.net:443` only) | Full WAN egress by default; no per-slot network firewall | Runs directly in the host user session with full host & WAN access |
| **Prompt-injection & send governance** | Fail-closed `read-only` default, token-bound mandates, durable lethal-trifecta taint, `untrusted: true` Unicode sanitization, human approval defaults, secret tripwire | Broad API keys; no mandate budgets, taint tracking, or human-in-the-loop outbox | Direct tool calls to raw JIDs; no policy profiles, mandates, or step-up approvals |
| **Crash-safe delivery** | *At-most-once* 11-state outbox on SQLite WAL (`synchronous=FULL`), `seenOutboxIds` deduplication, startup recovery, monotonic server-evidence receipts | Best-effort HTTP dispatch; retries risk double-sends | Direct client send without durable outbox or recovery |
| **Identity & host hygiene** | Opaque aliases (zero raw JIDs), pre-storage PN/LID self-chat drop, operation-bound owner step-up, dedicated agent OS user verified by `wa-owner doctor` | Raw JIDs exposed directly in API payloads | Raw JIDs exposed to model; shares host OS user with owner |

---

## Key Features

- **Multi-Account Isolation**: Each WhatsApp account binds to a pre-provisioned Compose slot (`transport-slot-1..N`) with its own `auth-slot-k` volume, `rpc-slot-k` and `egress-slot-k` internal networks, and `0400` HMAC-SHA256 RPC secret. Unlinking waits for transport-acknowledged `wipeAuth` before freeing a slot. No container ever mounts `/var/run/docker.sock`.
- **Security & Prompt-Injection Defense**:
  - **Zero super-credentials**: `mcp-server` holds no broker service secret and forwards the caller's 256-bit capability token on every JSON-RPC request (including `initialize` and `tools/list`). Out-of-scope accounts return oracle-free `ERR_NOT_FOUND`, and out-of-scope aliases, media, or cross-principal outbox queries return oracle-free `ERR_FORBIDDEN`.
  - **Fail-closed policies, alias-scoped tokens & lethal-trifecta taint**: Accounts start `read-only`. Outbound sends require `mandate-scoped` (bound to `mandate.tokenIds[]`, with optional rolling rate limits and a 90-day create/renew expiry cap) and/or `group-allowlist`. Tokens can be pinned to `--read-aliases` (fail-closed per-alias reads) and `--identity-aliases` (group `participantAliasId` visibility without DM read), and rotated via `--replaces <tokenId>` preserving `principalId` idempotency lineage. Read-capable tokens start durably tainted (`tainted: true`); group, media, and tainted sends default to `pending_approval`.
  - **Untrusted inbound framing, LID/PN unification & self-chat drop**: All 11 inbound text/metadata fields are wrapped with `untrusted: true` and stripped of bidi controls, zero-width characters, and Unicode Tags. DM aliases support `--alt-jid` LID/PN unification, group messages expose scoped `participantAliasId`, anti-forgery `origin` (`"device" | "gateway"`), and same-chat `quotedMessageId`, and self-chat events across PN, LID, `remoteJidAlt`, and `:N` device suffixes are dropped before SQLite, audit logs, and Agent APIs.
  - **Operation-bound owner step-up & outbound hygiene**: All 26 sensitive owner operations bind to `sha256(op + RFC 8785 canonical params)` (5-minute TTL, 5-attempt lockout) using TOTP, passphrase, or WhatsApp self-chat OOB codes. Outbound text runs through a secret/PII tripwire (`ERR_SECRET_TRIPWIRE`), media uploads enforce magic-byte allowlists + JPEG/WebP EXIF/GPS stripping, and `audit_events` is append-only via SQLite `RAISE(ABORT)` triggers.
- **Agent-Mesh Ready (V1.1, Pull-Only & Domain-Agnostic)**: Keeps the exact **12-tool** pull-only MCP surface (zero webhooks, push callbacks, routing tables, or domain schemas in the gateway) while adding `readAliasIds`/`identityAliasIds` token scoping, `principalId` rotation-safe idempotency, DM `--alt-jid` LID/PN unification, `participantAliasId`, anti-forgery `origin`, same-chat `quotedMessageId`, multi-alias `aliasIds` wait/list filtering, per-alias `cursorExpired` gap signals, rolling-rate mandates + lifecycle signals, canonical send `messageId`, and `gatewayCapabilities` advertisement on `wa_accounts_list`.
- **Crash-Safe *At-Most-Once* Delivery**: Random 128-bit `messageId` persisted under SQLite `journal_mode=WAL` + `synchronous=FULL` (with `/proc/self/mountinfo` WAL-safety guard), `fsync`'d `seenOutboxIds` deduplication on `auth-slot-k`, startup `queryOutboxSeen`/`tombstoneOutbox` recovery, approve/claim policy re-evaluation with atomic budget refunds, and monotonic server-evidence receipt reconciliation (`server_ack < delivered < read`).
- **Universal MCP Surface**: Stateless per-request **Streamable HTTP** (`http://127.0.0.1:8788/mcp`) guarded by pre-SDK `Origin`/`Host` `403` middleware and a `6 MiB` raw body parser (for `4 MiB` decoded media), plus a thin `stdio` bridge (`wa-mcp-stdio`) for subprocess-only MCP clients.
- **Pluggable `AccountTransport`**: V1 isolates `baileys@7.1.1` strictly inside `packages/transport-baileys` and `apps/transport-worker`. Alternative transports (`whatsmeow`, WAHA, official Meta Cloud API) plug into the `AccountTransport` contract without modifying `broker`, `policy-guard`, `durable-store`, or `mcp-server`.

---

## Architecture Overview

```mermaid
flowchart TB
  accTitle: Gateway trust planes
  agent["Agent plane · MCP client"] -->|"Scoped MCP access"| mcp["MCP server"]
  owner["Owner plane · wa-owner"] -->|"Policies and approvals"| broker["Broker · Policy and outbox"]
  mcp --> broker
  broker -->|"Authenticated RPC"| slot["Transport plane · Per-account slots"]
  slot --> proxy["Allowlisted egress proxy"] --> wa["WhatsApp Web"]
  classDef gateway fill:#113a32,stroke:#24b482,color:#ecfdf5
  class broker,slot gateway
```

<details>
<summary>Container and network topology</summary>

```mermaid
flowchart TB
  subgraph host["Host OS (Separate Owner and Agent Users)"]
    owner["wa-owner CLI and wa-owner doctor (Owner OS User)"]
    agent["AI CLIs: Claude Code, Codex CLI, OpenCode, Hermes, Cursor (Dedicated Agent OS User)"]
  end

  subgraph docker["Hardened Docker Engine >= 28 Sandbox (enable_ipv6: false)"]
    mcp["mcp-server (Stateless HTTP, Origin/Host 403, 6 MiB cap, zero credentials)"]
    broker["broker (SQLite WAL/FULL + policy-guard, zero WAN egress)"]

    subgraph slots["Pre-Provisioned Transport Slots"]
      slot1["transport-slot-1 (Baileys v7, auth-slot-1, tmpfs /tmp >= 192 MiB)"]
      slotN["transport-slot-2..N (Isolated auth-slot-k, idle until bound)"]
    end

    egress["egress-proxy (Sole egress-wan member; CONNECT :443 whatsapp.com/net, global unicast IPs only)"]
  end

  wa["WhatsApp Web (WAN :443)"]

  owner -- "/run/wa-gateway/owner.sock (0600)" --> broker
  agent -- "127.0.0.1:8788/mcp (Bearer token, non-masqueraded mcp-ingress)" --> mcp
  mcp -- "broker-mcp (internal: true)" --> broker
  broker -- "rpc-slot-1 (internal: true, HMAC-SHA256)" --> slot1
  broker -- "rpc-slot-2..N (internal: true, HMAC-SHA256)" --> slotN
  slot1 -- "egress-slot-1 (internal: true)" --> egress
  slotN -- "egress-slot-2..N (internal: true)" --> egress
  egress -- "egress-wan" --> wa
```

</details>

`wa-mcp-gateway` enforces three strict trust planes:

1. **Owner Plane (Host Owner OS User -> `broker`)**: Human operators run `wa-owner` over a `0600` Unix socket (`/run/wa-gateway/owner.sock`) to bootstrap step-up auth, link accounts, register opaque aliases, configure policies and token-bound mandates, approve outbox items, and run `VACUUM INTO` backups.
2. **Agent Plane (Dedicated Agent OS User -> `mcp-server` -> `broker`)**: AI clients interact exclusively with the 12 curated MCP tools over loopback HTTP or the `stdio` bridge. `mcp-server` has no credentials and no WAN egress; `broker` enforces every token, scope, mandate, and policy check.
3. **Transport Plane (`transport-slot-1..N` -> `egress-proxy` -> WhatsApp Web)**: Protocol parsing and WhatsApp keys live inside isolated per-slot containers whose only path to the internet is `egress-proxy` (`CONNECT :443` to `whatsapp.com` / `whatsapp.net`).

For the full container topology, dependency graph, 11-state outbox FSM, crash-recovery sequence, media pipeline, and `AccountTransport` extension guide, read **[`docs/architecture.md`](docs/architecture.md)**.

---

## The 12 Curated MCP Tools

Every tool input and output schema is built with pure Zod v4 `z.strictObject` (`additionalProperties: false`)—undeclared keys such as `rawJid` fail closed with `ERR_VALIDATION` instead of being silently stripped. All inbound message content returned by `wa_messages_list` and `wa_messages_wait` is wrapped in `{ untrusted: true, ... }` envelopes with Unicode sanitization across all 11 inbound fields.

| Tool | Required `TokenScope` | Key Parameters | Purpose & Guardrails |
| --- | --- | --- | --- |
| `wa_accounts_list` | `read` | *(none)* | Lists accounts authorized for the caller token (including `role: "bot" \| "personal"`) plus V1.1/V1.2 `gatewayCapabilities`, `readAliasIds`, and `identityAliasIds`. |
| `wa_aliases_list` | `read` | `accountId` | Lists registered DM and group aliases authorized by the caller's `readAliasIds` scope. Never exposes raw JIDs. |
| `wa_messages_list` | `read` | `accountId`, `aliasId?` \| `aliasIds?`, `cursor?`, `limit?`, `order?`, `search?` | [Full read mode](docs/owner-cli.md#full-read-mode) supports newest-first pagination and literal history search. Lists up to `100` recent messages wrapped in Unicode-sanitized `untrusted: true` envelopes (including structured `menuOptions`) with `origin`, scoped `participantAliasId`, same-chat `quotedMessageId`, and per-alias `cursorExpired`. |
| `wa_messages_wait` | `read` | `accountId`, `aliasId?` \| `aliasIds?`, `cursor?`, `timeoutSeconds?`, `limit?` | Long-polls for new messages after a monotonic cursor (`<= 45s`, `<= 100` messages) with server-side alias filtering and `cursorExpired` gap signaling. Empty timeouts add no new taint; client aborts release waiters immediately. |
| `wa_outbox_status` | `read` | `accountId`, `outboxId` | Inspects the 11-state delivery lifecycle (`pending_approval` through `read` / `failed` / `cancelled`), scoped to caller principal or `readAliasIds` (oracle-free `ERR_FORBIDDEN`). |
| `wa_mandates_list` | `mandates:read` | `accountId`, `check?: { aliasId, action, mandateId? }` | Lists active token-bound mandates, permitted actions, remaining budgets, rolling `rateLimit` / `rateUsedInWindow`, `expiringSoon`, `lowBudget`, and approval modes. The optional [send preview](docs/mcp-clients.md#advisory-send-preflight-on-wa_mandates_list) checks current permissions without sending or consuming quota. |
| `wa_send_text` | `send:text` | `accountId`, `aliasId`, `text`, `idempotencyKey`, `quotedMessageId?`, `mandateId?` | Submits an idempotent text message (`<= 4096` chars) through policy, rolling rate limit, secret tripwire, and durable outbox; returns canonical `messageId` once claimed/dispatched. |
| `wa_send_media` | `send:media` | `accountId`, `aliasId`, `mediaRef`, `idempotencyKey`, `caption?`, `mandateId?` | Submits an idempotent media message referencing a caller-owned `mediaRef` (returns canonical `messageId` once claimed/dispatched). Defaults to `pending_approval`. |
| `wa_menu_reply` | `send:menu` | `accountId`, `aliasId`, `targetMessageId`, `selectedOptionId`, `idempotencyKey`, `selectedText?`, `mandateId?` | Best-effort reply to an interactive menu message (`ERR_UNSUPPORTED_OPERATION` fallback if unsupported; returns canonical `messageId` once claimed/dispatched). |
| `wa_media_stage` | `media:stage` | `accountId`, `mimeType`, `fileName`, `contentBase64` | Stages outbound media (`<= 4 MiB` decoded, verified PDF, PNG, JPEG, WebP, Ogg audio, MP4 video, DOCX or XLSX, JPEG/WebP EXIF strip) into an opaque content-addressed `mediaRef`. |
| `wa_media_download` | `media:download` | `accountId`, `messageId` | Downloads policy- and `readAliasIds`-authorized inbound media (`16 MiB` for Ogg audio and `4 MiB` otherwise, content verified, oracle-free `ERR_FORBIDDEN`). Durably taints the caller token. |
| `wa_outbox_cancel` | `outbox:cancel` | `accountId`, `outboxId` | Atomically cancels an outbox item if it is still `pending_approval` or `queued` (refunding mandate budget). |

---

## Quickstart

### Desktop / Zero-Clone Quickstart (macOS, Windows & Linux Docker Desktop)

Running on a personal macOS, Windows (WSL2 / Docker Desktop), or Linux workstation? Use the **zero-clone** **`compose.desktop.yaml`** profile instead of cloning or building the monorepo:

- Pulls prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images from `ghcr.io/mdiloreto/wa-mcp-gateway/{broker,transport-worker,egress-proxy,mcp-server}` parameterized by `WA_GATEWAY_IMAGE_TAG` (with digest-pinned `compose.desktop.yaml` and `SHA256SUMS` attached to every GitHub Release).
- Preserves every container, network, egress-proxy, SQLite WAL named-volume, `read-only` default, mandate, and `ERR_SECRET_TRIPWIRE` invariant while avoiding WAL-unsafe host mounts (`virtiofs`/`grpcfuse`/`9p`/`SMB`).
- Ships standalone npm packages (`@wa-mcp-gateway/owner-cli` providing `wa-owner`, and `@wa-mcp-gateway/mcp-stdio` providing `wa-mcp-stdio`) plus checksummed GitHub Release `.tgz` tarballs, with one-command cross-platform slot-secret setup (`wa-owner secrets init`).
- Offers an **opt-in** loopback-only Owner HTTP Bridge (`--profile owner-bridge`, `127.0.0.1:8790`, disabled by default) for local Control Center UIs and host `wa-owner --bridge-url` workflows, plus `wa-owner doctor --profile desktop --json` with explicit shared-OS-user and `ptrace_scope` tradeoff warnings.

```bash
# 1. Install standalone CLIs (Node.js 26.x) or run via `npx @wa-mcp-gateway/owner-cli`
npm install -g @wa-mcp-gateway/owner-cli @wa-mcp-gateway/mcp-stdio
```

If npm Trusted Publishing is not yet active, install the checksummed `.tgz` tarballs attached to the [GitHub Release](https://github.com/mdiloreto/wa-mcp-gateway/releases/latest) or run the CLIs from a local build as shown below.

```bash
# 2. Download digest-pinned compose.desktop.yaml into a fresh folder & generate 0400 slot secrets
mkdir -p wa-mcp-gateway && cd wa-mcp-gateway
curl -fsSLO https://github.com/mdiloreto/wa-mcp-gateway/releases/latest/download/compose.desktop.yaml
wa-owner secrets init --dir ./secrets --slots 3

# 3. Boot prebuilt multi-arch GHCR containers (add `--profile owner-bridge` only to opt in to the loopback Owner HTTP Bridge)
docker compose -f compose.desktop.yaml --profile slot-1 up -d
```

Contributors building locally from a cloned repository can overlay the additive build file:

```bash
node apps/owner-cli/dist/main.js secrets init --dir deploy/desktop/secrets --slots 3
docker compose -f deploy/desktop/compose.desktop.yaml -f deploy/desktop/compose.desktop.build.yaml --profile slot-1 up -d --build
```

See **[`docs/desktop-setup.md`](docs/desktop-setup.md)** for full macOS/Windows/Linux setup, tarball checksum verification, security tradeoffs, and Owner HTTP Bridge pairing instructions.

### Verify published container image provenance

Use GitHub CLI to verify each image's build attestation against this repository. Replace `<role>` with `broker`, `transport-worker`, `egress-proxy`, or `mcp-server` and select your release version:

```bash
gh attestation verify 'oci://ghcr.io/mdiloreto/wa-mcp-gateway/<role>:1.3.0' -R mdiloreto/wa-mcp-gateway
```

### Prerequisites (Hardened Linux Profile)

- **Linux host** with **Docker Engine >= 28** and Docker Compose v2/v5
- **Node.js `26.x`** on the host (for building and running host-installed `wa-owner` and `wa-mcp-stdio`)
- **Dedicated agent OS user** (e.g., `wa-agent`) separate from your owner OS user, NOT in `docker` or `sbx` groups
- **`kernel.yama.ptrace_scope >= 1`** (`sudo sysctl -w kernel.yama.ptrace_scope=1`)

See [`docs/sandbox-deployment.md`](docs/sandbox-deployment.md) for full host setup commands.

### Step 1: Clone, Build & Prepare Secrets

Run as your **owner OS user**:

```bash
git clone https://github.com/mdiloreto/wa-mcp-gateway.git
cd wa-mcp-gateway

# Install with lifecycle scripts disabled and compile all workspaces
npm ci --ignore-scripts
npm run build

# Generate 0400 per-slot HMAC-SHA256 secrets (slot-1..3)
./deploy/sandbox/generate-slot-secrets.sh --slots 3

# Prepare owner-only Unix socket directory
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" /run/wa-gateway
```

### Step 2: Boot Hardened Docker Compose

Start `broker`, `egress-proxy`, `mcp-server`, and `transport-slot-1` (add `--profile slot-2` / `--profile slot-3` for additional isolated WhatsApp accounts):

```bash
WA_UID="$(id -u)" WA_GID="$(id -g)" \
  docker compose -f deploy/sandbox/compose.yaml \
  --profile slot-1 \
  up -d --build
```

### Step 3: Verify Isolation, Bootstrap Step-Up & Configure Account (`wa-owner`)

```bash
alias wa-owner='node apps/owner-cli/dist/main.js'

# 1. Verify host OS user isolation, socket permissions, ptrace_scope, and SQLite WAL/FULL durability (must exit 0)
wa-owner doctor --agent-user wa-agent --json

# 2. Consume the one-time bootstrap secret and enroll your TOTP factor (prints otpauth URI once)
wa-owner init \
  --secret-file /run/wa-gateway/bootstrap-secret \
  --type totp \
  --label primary-totp \
  --json

# 3. Bind online slot-1 to a logical account and link WhatsApp via streaming QR (or --pairing-code +15551234567)
wa-owner account add --id work --name "Work Account" --slot slot-1 --json
wa-owner account link --account work --stepup-code <6-digit-totp>

# 4. Register an allowlisted contact alias (raw JIDs stay strictly inside the broker)
wa-owner alias add \
  --account work --alias alice --jid 15552223333@s.whatsapp.net \
  --type dm --name "Alice" --allowlisted true \
  --stepup-code <6-digit-totp> --json

# 5. Switch account policy from fail-closed `read-only` to `mandate-scoped`
wa-owner policy set \
  --account work --profiles mandate-scoped --approval-default required \
  --stepup-code <6-digit-totp> --json

# 6. Issue a least-privilege, alias-scoped capability token (token plaintext is printed once)
wa-owner token issue \
  --name claude-agent --account work \
  --scope read,mandates:read,send:text,send:media,media:stage \
  --read-aliases <aliasId> \
  --stepup-code <6-digit-totp> --json

# 7. Create a token-bound, budgeted, rolling-rate-limited mandate (max 90-day expiry)
wa-owner mandate create \
  --account work --tokens <tokenId> --aliases <aliasId> \
  --actions send:text,send:media --budget 10 \
  --rate-count 5 --rate-period-seconds 3600 \
  --expires 2026-12-31T00:00:00Z --approval-mode required \
  --stepup-code <6-digit-totp> --json
```

Store the one-time capability token in a `0600` file owned by `wa-agent` (for example `/home/wa-agent/.config/wa-mcp/token`).

### Step 4: Connect Your AI CLI

All MCP clients below connect as your dedicated **agent OS user** (`wa-agent`) over loopback Streamable HTTP (`http://127.0.0.1:8788/mcp`). For `stdio` bridge configs using `WA_MCP_TOKEN_FILE` (`0600`), **Hermes**, and the shared-OS-user token-exposure caveat, see **[`docs/mcp-clients.md`](docs/mcp-clients.md)**.

**Claude Code** (`.mcp.json` or `claude mcp add`):

```json
{
  "mcpServers": {
    "whatsapp-gateway": {
      "type": "http",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": {
        "Authorization": "Bearer ${WA_MCP_TOKEN}"
      }
    }
  }
}
```

**Codex CLI** (`~/.codex/config.toml`):

```toml
[mcp_servers.whatsapp_gateway]
url = "http://127.0.0.1:8788/mcp"
bearer_token_env_var = "WA_MCP_TOKEN"
```

**OpenCode** (`opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "whatsapp-gateway": {
      "type": "remote",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": {
        "Authorization": "Bearer {env:WA_MCP_TOKEN}"
      },
      "enabled": true
    }
  }
}
```

> **Tip**: Set your MCP client tool-call timeout to at least **60 seconds** when calling `wa_messages_wait` (which supports up to `45s` of server-side long polling).

**Optional — Install the bundled Agent Skill ([`skills/wa-mcp-gateway/SKILL.md`](skills/wa-mcp-gateway/SKILL.md)):** Teach OpenCode, Claude Code, Codex CLI, Cursor, or Hermes to configure accounts, aliases, `L0`–`L4` tiers, mandates, and JIT elevation grants with human Passkey/TOTP step-up hand-off by symlinking or copying `skills/wa-mcp-gateway/` into `~/.config/opencode/skills/`, `~/.claude/skills/`, or `~/.agents/skills/` (see [`docs/mcp-clients.md`](docs/mcp-clients.md#7-bundled-agent-skill-skillswa-mcp-gateway)).

### Step 5: Example End-to-End Agent Workflow

When a send requires approval, the broker holds it in the outbox until the owner approves and authorization is rechecked.

```mermaid
---
config:
  sequence:
    actorMargin: 25
    width: 90
    mirrorActors: false
---
sequenceDiagram
  accTitle: Owner approval and delivery tracking
  participant A as Agent
  participant G as Gateway
  participant O as Owner
  participant W as WhatsApp
  A->>G: Request send
  G-->>A: Pending approval
  O->>G: Review and approve
  G->>G: Recheck policy
  G->>W: Dispatch via account slot
  W-->>G: Delivery receipt
  A->>G: Check outbox status
  G-->>A: Recorded status
```

1. **Discover scope & wait for inbound messages** (Agent Plane):
   - Call `wa_accounts_list` and `wa_aliases_list({ accountId: "work" })` to discover opaque `aliasId` values.
   - Call `wa_messages_wait({ accountId: "work", timeoutSeconds: 30 })` to receive Unicode-sanitized `untrusted: true` inbound messages with a monotonic `cursor`.
2. **Stage media & queue an idempotent send** (Agent Plane):
   - Call `wa_media_stage({ accountId: "work", mimeType: "application/pdf", fileName: "invoice.pdf", contentBase64: "..." })` -> returns an opaque `mediaRef`.
   - Call `wa_send_media({ accountId: "work", aliasId: "<aliasId>", mediaRef: "<mediaRef>", caption: "Here is the invoice.", idempotencyKey: "inv-2026-042" })` -> returns `{ outboxId, status: "pending_approval", approvalReason: "media_send" }`.
3. **Human owner reviews & approves** (Owner Plane):
   ```bash
   wa-owner outbox list --account work --status pending_approval --json
   wa-owner outbox approve --id <outboxId> --stepup-code <6-digit-totp> --json
   ```
   `broker` re-evaluates token, mandate, and policy, transitions `pending_approval -> queued -> claimed`, streams the `mediaRef` in `64 KiB` chunks over `rpc-slot-1`, and dispatches once.
4. **Verify server-backed delivery receipt** (Agent Plane):
   - Call `wa_outbox_status({ accountId: "work", outboxId: "<outboxId>" })` to observe monotonic delivery progression: `dispatched -> server_ack -> delivered -> read`.

---

## Documentation & Monorepo Layout

### Documentation Index

| Document | Contents |
| --- | --- |
| **[`docs/architecture.md`](docs/architecture.md)** | System design principles, container/network topology, monorepo dependency graph, end-to-end flows (inbound drop, 11-state outbox & crash recovery, media pipeline, step-up & slots), key trade-offs, and `AccountTransport` extension guide |
| [`docs/security-model.md`](docs/security-model.md) | Threat model, trust planes, fail-closed policy profiles, lethal-trifecta taint, self-chat drop, secret tripwire & honest PDF/DLP limitations, shared-OS-user `stdio` caveats |
| [`docs/owner-cli.md`](docs/owner-cli.md) | Full `wa-owner` CLI reference (`init`, `stepup`, `account`, `alias`, `policy`, `mandate`, `token`, `outbox`, `media`, `audit`, `backup`, `doctor`) |
| [`docs/mcp-clients.md`](docs/mcp-clients.md) | Copy-paste Streamable HTTP and `stdio` bridge configs for Claude Code, Codex CLI, OpenCode, and Hermes |
| [`skills/wa-mcp-gateway/SKILL.md`](skills/wa-mcp-gateway/SKILL.md) | Portable agent skill for configuring accounts, aliases, `L0`–`L4` tiers, mandates, JIT elevations, and human Passkey/TOTP step-up flows (with Mermaid diagrams & `wa-owner` recipes) |
| [`docs/contracts.md`](docs/contracts.md) | Pure Zod v4 `z.strictObject` schemas, 28-code error registry, V1.1 agent-mesh contracts, 11-state outbox matrix, Transport RPC binary framing, Broker Agent HTTP API v1, and `AccountTransport` contract |
| [`docs/sandbox-deployment.md`](docs/sandbox-deployment.md) | Docker Engine >= 28 hardening & CI verification suite, dedicated agent OS user setup, verified `sbx v0.47+` microVM end-to-end packaging, secret rotation, and `VACUUM INTO` backup/restore |
| [`docs/desktop-setup.md`](docs/desktop-setup.md) | Cross-platform Docker Desktop profile (`deploy/desktop/compose.desktop.yaml`) for macOS/Windows/Linux, Desktop vs Hardened security tradeoffs, opt-in Owner HTTP Bridge pairing, `wa-owner doctor --profile desktop`, `bot` vs `personal` roles, `group create`, and `chats list` |

### Workspace Layout

```text
packages/
  core-contracts/      Pure Zod v4 schemas, 28 error codes, 11-state outbox FSM, RPC framing, AccountTransport
  durable-store/       Single-writer node:sqlite WAL/FULL store, mount guard, EXIF stripper, WaitBus, blob GC
  policy-guard/        Pure fail-closed policy, taint, self-chat normalization, step-up/TOTP, secret tripwire
  transport-baileys/   Isolated Baileys v7 driver, dual proxy agents, SQLite exclusive lock, seenOutboxIds
apps/
  broker/              Authoritative daemon (Owner Unix socket, Agent HTTP API v1, Slot RPC server, outbox loop)
  mcp-server/          Zero-credential stateless Streamable HTTP MCP server
  mcp-stdio/           Published @wa-mcp-gateway/mcp-stdio thin loopback stdio bridge (wa-mcp-stdio)
  transport-worker/    Per-slot container process hosting AccountTransport over HMAC-authenticated RPC
  egress-proxy/        Audited HTTP CONNECT :443 allowlist proxy (whatsapp.com/whatsapp.net, global unicast IPs)
  owner-cli/           Published @wa-mcp-gateway/owner-cli host CLI (wa-owner), secrets init & isolation doctor
deploy/sandbox/        Hardened Docker Compose stack, slot-secret generator, and verified sbx v0.47+ microVM manifests
deploy/desktop/        Zero-clone Docker Desktop Compose (prebuilt GHCR images) + compose.desktop.build.yaml override
openspec/specs/        Canonical V1 capability specifications (validated strictly in CI)
```

---

## Verification & Testing

```bash
npm run lint          # Strict TypeScript ESLint checks across all workspaces
npm run typecheck     # Composite TypeScript declaration & type checks
npm run build         # Full monorepo build
npm test              # Unit, contract, policy, durable-store, broker, MCP, and owner-cli tests
npm run test:sandbox  # Live Docker Engine >= 28 container, network, DNS, egress, and persistence suite
```

On a network-enabled host, run `WA_LIVE_NETWORK_TEST=1 npm run test:sandbox` to additionally verify `CONNECT web.whatsapp.com:443` through `egress-proxy`.

---

## Roadmap (V2)

- **Pluggable `AccountTransport` Drivers**: First-class `whatsmeow`, WAHA, and official **Meta WhatsApp Cloud API** drivers sharing the exact same `broker`, `policy-guard`, `durable-store`, and `mcp-server` security core.
- **Optional Domain Plugins**: Composable workflow add-ons (such as structured audit SIEM exporters and domain approval integrations) kept strictly outside the core trust planes.

---

## Unofficial WhatsApp Web Protocol Notice (Baileys ToS Disclaimer)

`wa-mcp-gateway` V1 uses [`baileys@7.1.1`](https://github.com/WhiskeySockets/Baileys) to speak the unofficial WhatsApp Web multi-device protocol. This project is **not** affiliated with, endorsed by, or supported by WhatsApp LLC or Meta Platforms, Inc. Automated use of unofficial WhatsApp Web clients may violate WhatsApp's Terms of Service and can result in temporary or permanent account suspension. Use responsibly for personal or explicitly controlled automation; official Meta Cloud API and alternative transports are planned behind the `AccountTransport` interface in V2.

---

## License

MIT — see [`LICENSE`](LICENSE).
