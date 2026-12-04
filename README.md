# wa-mcp-gateway

A security-hardened, local-first **WhatsApp MCP Gateway** that lets AI agents (Claude Code, Codex, OpenCode, Hermes, and any MCP client) read and send WhatsApp messages through a **curated, fail-closed 12-tool surface**—without ever exposing WhatsApp session keys, raw JIDs, unrestricted outbound sending, or host credentials to the agent.

> **Unofficial WhatsApp Web Protocol Notice (Baileys ToS Disclaimer)**
>
> `wa-mcp-gateway` V1 uses [`baileys@7.0.1`](https://github.com/WhiskeySockets/Baileys) to speak the unofficial WhatsApp Web multi-device protocol. It is **not** affiliated with, endorsed by, or supported by WhatsApp LLC or Meta Platforms, Inc. Automated use of unofficial WhatsApp Web clients may violate WhatsApp's Terms of Service and can result in temporary or permanent account suspension. Use responsibly for personal or explicitly controlled automation; official Meta Cloud API / alternative transports are planned behind the `AccountTransport` abstraction in V2.

---

## Architecture

`wa-mcp-gateway` separates trust into three strict planes across isolated containers and host OS users:

```text
  Owner OS User (host)                        Dedicated Agent OS User (host)
  ┌─────────────────────┐                     ┌──────────────────────────────┐
  │ wa-owner (CLI)      │                     │ Claude / Codex / OpenCode /  │
  │ + wa-owner doctor   │                     │ Hermes (HTTP or stdio bridge)│
  └──────────┬──────────┘                     └──────────────┬───────────────┘
             │ /run/wa-gateway/owner.sock (0600)             │ http://127.0.0.1:8788/mcp
             │                                               │ (Bearer 256-bit token)
  ═══════════╪═══════════════════ Docker Engine >= 28 ═══════╪═══════════════════════════
             │                                               ▼
             │                                ┌──────────────────────────────┐
             │                                │ mcp-server                   │
             │                                │ (stateless HTTP, zero creds, │
             │                                │  Origin/Host 403, 6 MiB cap) │
             │                                └──────────────┬───────────────┘
             ▼                                               │ broker-mcp (internal: true)
  ┌──────────────────────────────────────────────────────────▼───────────────┐
  │ broker (sole SQLite WAL/FULL + policy-guard owner, zero WAN egress)      │
  │   Volumes: broker-data | broker-blobs | backups                          │
  └───────────────────┬──────────────────────────────────┬───────────────────┘
                      │ rpc-slot-1 (HMAC-SHA256)         │ rpc-slot-2 (HMAC-SHA256)
                      ▼                                  ▼
        ┌──────────────────────────┐       ┌──────────────────────────┐
        │ transport-slot-1         │       │ transport-slot-2         │
        │ (Baileys v7, auth-slot-1 │       │ (Baileys v7, auth-slot-2 │
        │  tmpfs /tmp >= 192 MiB)  │       │  tmpfs /tmp >= 192 MiB)  │
        └─────────────┬────────────┘       └─────────────┬────────────┘
                      │ egress-slot-1                    │ egress-slot-2
                      └────────────────┬─────────────────┘
                                       ▼
                        ┌─────────────────────────────┐
                        │ egress-proxy (sole member   │
                        │ of egress-wan; CONNECT :443 │
                        │ whatsapp.com / whatsapp.net │
                        │ global unicast IPs only)    │
                        └──────────────┬──────────────┘
                                       ▼
                              WhatsApp Web (WAN)
```

---

## Security Model Highlights

- **Strict Plane Separation & Zero Super-Credentials**: `mcp-server` holds no broker service credential and never imports `durable-store`, `policy-guard`, or `baileys`. Every JSON-RPC call (including `initialize` and `tools/list`) forwards the caller's 256-bit capability token to `broker` for constant-time SHA-256 verification.
- **Curated 12-Tool `z.strictObject` Surface**: All 12 MCP tools enforce `additionalProperties: false`—undeclared fields like `rawJid` fail closed rather than being stripped. Out-of-scope accounts return oracle-free `ERR_NOT_FOUND`.
- **Fail-Closed Policy Profiles & Lethal-Trifecta Mitigation**: Accounts default to `read-only`. Outbound sends require `mandate-scoped` (explicit `mandate.tokenIds[]` binding) and/or `group-allowlist`. Tokens with any read scope start durably tainted (`tainted: true`); group, media, and tainted sends default to `pending_approval` unless explicitly overridden by owner step-up.
- **Crash-Safe *At-Most-Once* Outbox (11 States)**: Random 128-bit WhatsApp `messageId` persisted with SQLite `journal_mode=WAL` + `synchronous=FULL`, `fsync`'d `seenOutboxIds` deduplication on `auth-slot-k`, startup `queryOutboxSeen`/`tombstoneOutbox` recovery, monotonic server-evidence receipt reconciliation, and approve/claim-time policy re-evaluation.
- **Operation-Bound Owner Step-Up & Pre-Storage Self-Chat Drop**: All 14 sensitive owner ops bind to `sha256(op + RFC 8785 canonical params)` (5-attempt lockout, 5-minute TTL) using TOTP, passphrase, or WhatsApp self-chat OOB codes. Self-chat events across PN, LID, and `:N` device suffixes are dropped before SQLite, audit logs, and Agent APIs.
- **Immutable Audit Log & Outbound Hygiene**: `audit_events` is protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` `RAISE(ABORT)` triggers and stores zero message bodies, tokens, or codes. Outbound text runs through a secret/PII tripwire (`ERR_SECRET_TRIPWIRE`), media uploads enforce magic-byte allowlists (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`, `audio/ogg`; no `text/plain`), and JPEG/WebP EXIF/GPS metadata is stripped before hashing.
- **Hardened Docker Engine >= 28 Sandbox**: Immutable Node.js 26 slim digest, `npm ci --ignore-scripts`, non-root UID, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `enable_ipv6: false` on all networks, `egress-wan` joined solely by `egress-proxy`, non-masqueraded `mcp-ingress` loopback publishing, and zero `/var/run/docker.sock` mounts.

---

## Quickstart (Docker Compose + `wa-owner`)

### Prerequisites

- **Linux host with Docker Engine >= 28** and Docker Compose v2/v5
- **Node.js `26.x`** on the host (for building and running host-installed `wa-owner` and `wa-mcp-stdio`)
- **Dedicated agent OS user** (e.g. `wa-agent`) separate from your owner OS user, with `kernel.yama.ptrace_scope >= 1`

### 1. Build Workspace & Generate Per-Slot Secrets

```bash
npm ci --ignore-scripts
npm run build

# Generate 0400 per-slot HMAC-SHA256 secrets
./deploy/sandbox/generate-slot-secrets.sh --slots 3

# Prepare owner-only Unix socket directory
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" /run/wa-gateway
```

### 2. Start the Hardened Gateway Stack

```bash
WA_UID="$(id -u)" WA_GID="$(id -g)" \
  docker compose -f deploy/sandbox/compose.yaml \
  --profile slot-1 \
  up -d --build
```

### 3. Verify Host Isolation & Bootstrap Step-Up (`wa-owner`)

```bash
alias wa-owner='node apps/owner-cli/dist/main.js'

# 1. Confirm host isolation & SQLite durability (must exit 0)
wa-owner doctor --agent-user wa-agent --json

# 2. Consume one-time bootstrap secret and enroll TOTP (or passphrase)
wa-owner init \
  --secret-file /run/wa-gateway/bootstrap-secret \
  --type totp \
  --label primary-totp \
  --json

# 3. Bind online slot-1 and link WhatsApp via streaming QR (or --pairing-code)
wa-owner account add --id work --name "Work Account" --slot slot-1 --json
wa-owner account link --account work --stepup-code <6-digit-totp>

# 4. Register an alias, enable mandate-scoped policy, issue token, and create a token-bound mandate
wa-owner alias add \
  --account work --alias alice --jid 15552223333@s.whatsapp.net \
  --type dm --name "Alice" --allowlisted true \
  --stepup-code <6-digit-totp> --json

wa-owner policy set --account work --profiles mandate-scoped --stepup-code <6-digit-totp> --json

wa-owner token issue \
  --name claude-agent --accounts work --scopes read,mandates:read,send:text \
  --stepup-code <6-digit-totp> --json

wa-owner mandate create \
  --account work --tokens <tokenId> --aliases <aliasId> \
  --actions send:text --budget 10 --ttl 24h --approval required \
  --stepup-code <6-digit-totp> --json
```

---

## MCP Client Setup

Store the one-time capability token in a `0600` file owned by your dedicated agent OS user (for example `/home/wa-agent/.config/wa-mcp/token`).

- **Streamable HTTP (loopback)**: `http://127.0.0.1:8788/mcp` with `Authorization: Bearer <token>`
- **Thin `stdio` Bridge**: `node /path/to/wa-mcp-gateway/apps/mcp-server/dist/stdio-bridge.js` with `WA_MCP_URL=http://127.0.0.1:8788/mcp` and `WA_MCP_TOKEN_FILE=/home/wa-agent/.config/wa-mcp/token`

Complete copy-paste configurations for **Claude Code**, **Codex CLI**, **OpenCode**, and **Hermes**—along with the shared-OS-user config-file token-exposure warning—are documented in **[`docs/mcp-clients.md`](docs/mcp-clients.md)**.

---

## Documentation

| Document | Contents |
| --- | --- |
| [`docs/contracts.md`](docs/contracts.md) | `core-contracts` Zod v4 schemas, canonical error registry, 11-state outbox transitions, RPC framing, and `AccountTransport` extension guide |
| [`docs/security-model.md`](docs/security-model.md) | Threat model, trust boundaries, lethal-trifecta taint, self-chat drop, secret tripwire & PDF limitations, and shared-OS-user stdio caveats |
| [`docs/owner-cli.md`](docs/owner-cli.md) | Complete `wa-owner` CLI reference (`init`, `stepup`, `account`, `alias`, `policy`, `mandate`, `token`, `outbox`, `media`, `audit`, `backup`, `doctor`) |
| [`docs/mcp-clients.md`](docs/mcp-clients.md) | Claude Code, Codex CLI, OpenCode, and Hermes Streamable HTTP & `stdio` bridge setup |
| [`docs/sandbox-deployment.md`](docs/sandbox-deployment.md) | Docker Engine >= 28 hardening & CI verification, dedicated agent OS user setup, `sbx` microVM packaging (`sbx login`), secret rotation, backup/restore |

---

## Verification & Testing

```bash
npm run lint          # Strict TypeScript ESLint checks across all workspaces
npm run typecheck     # Composite TypeScript declaration/type check
npm run build         # Full monorepo build
npm test              # Unit, contract, broker, MCP, and end-to-end adversarial checklist tests
npm run test:sandbox  # Live Docker Engine >= 28 container/network/DNS/egress/persistence suite
```

---

## License

MIT — see [`LICENSE`](LICENSE).
