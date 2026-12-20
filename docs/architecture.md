# Architecture & How `wa-mcp-gateway` Works

This document explains the internal design, container and network topology, workspace dependency boundaries, runtime data flows, V1.3 permission evaluation & Passkey step-up architecture, crash-recovery guarantees, and extension model of `wa-mcp-gateway`.

---

## 1. System Overview & Design Principles

`wa-mcp-gateway` is built around four non-negotiable engineering principles:

1. **Three Strict Trust Planes + OS User Separation**
   - **Owner Plane** (`wa-owner` CLI on the host -> `/run/wa-gateway/owner.sock`, mode `0600`, or opt-in loopback `OwnerHttpBridge` `127.0.0.1:8790`): Human administration only. All **26** sensitive mutations (`STEP_UP_GATED_OPS`) require operation-bound step-up confirmation (`ACR-3` WebAuthn Passkey whenever a passkey is enrolled).
   - **Agent Plane** (AI CLIs under a dedicated OS user -> `mcp-server` -> `broker`): Curated 12-tool `z.strictObject` surface, opaque aliases (zero raw JIDs), zero owner endpoints, and zero broker super-credentials. Host-installed `wa-owner doctor` enforces that the agent OS user has a distinct UID, cannot connect to `/run/wa-gateway/owner.sock`, cannot access `docker`/`sbx`, and runs under `kernel.yama.ptrace_scope >= 1`.
   - **Transport Plane** (`transport-slot-1..N` -> `egress-proxy` -> WhatsApp Web): External WhatsApp Web protocol and media parsing represent the highest-risk attack surface. Each account runs in its own isolated container with its own volume, networks, and HMAC-SHA256 RPC secret.
2. **Zero-Egress `broker` and `mcp-server` (Zero Super-Credentials)**
   - Neither `broker` nor `mcp-server` can reach the public internet (`broker-mcp`, `rpc-slot-k`, and `egress-slot-k` are `internal: true`; `mcp-ingress` disables IP masquerading).
   - `mcp-server` holds no broker service secret and never imports `durable-store`, `policy-guard`, or `baileys`. It forwards the caller's 256-bit bearer capability token unchanged to `broker` on every JSON-RPC request, including `initialize` and `tools/list`.
3. **Single-Writer SQLite WAL (`synchronous=FULL`)**
   - `broker` is the sole process touching SQLite (`node:sqlite` `DatabaseSync`), running with `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=FULL;` (`2`), and `PRAGMA foreign_keys=ON;` (`1`).
   - At startup, `verifyMountSafety()` parses `/proc/self/mountinfo` and refuses to open SQLite on WAL-unsafe filesystems (`virtiofs`, `9p`, `fuse`, `fuse.*`, `nfs*`, `cifs`, `smb3`, `fakeowner`, `grpcfuse`), preventing silent WAL corruption on shared VM mounts.
   - `audit_events` is protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` `RAISE(ABORT)` triggers and stores zero message bodies, tokens, QR payloads, or confirmation codes.
4. **Pre-Provisioned Compose Slot Profiles Instead of `/var/run/docker.sock`**
   - Mounting `/var/run/docker.sock` into `broker` to spawn per-account containers dynamically would grant root-equivalent host takeover if `broker` were compromised.
   - Instead, multi-account isolation uses pre-provisioned Compose profiles (`--profile slot-1`, `--profile slot-2`, `--profile slot-3` in [`deploy/sandbox/compose.yaml`](../deploy/sandbox/compose.yaml)). Unbound slots boot idle and stay disconnected from WhatsApp until explicitly bound via `wa-owner account add --slot slot-k`.

---

## 2. Container & Network Topology

All four runtime images are built from a single multi-stage [`Dockerfile`](../Dockerfile) pinned by immutable `sha256` digest to `node:26-bookworm-slim`, installed with `npm ci --ignore-scripts`, pruned of `devDependencies` and unrelated workspace symlinks, and executed as non-root `wa-gateway` (`10001:10001`, overridable via `WA_UID`/`WA_GID`).

```mermaid
flowchart TB
  subgraph host["Host OS"]
    owner["wa-owner CLI and doctor (Owner OS User)"]
    agent["AI CLIs / wa-mcp-stdio (Dedicated Agent OS User)"]
  end

  subgraph compose["Docker Compose Stack (Docker Engine >= 28, enable_ipv6: false)"]
    mcp["mcp-server (0.0.0.0:8788, read_only, Host/Origin 403, 6 MiB cap)"]
    broker["broker (HTTP :8080, RPC :9101-9103, SQLite WAL/FULL + policy-guard)"]

    subgraph storage["Broker Volumes and Host Socket"]
      vdata[("broker-data (broker.db WAL)")]
      vblobs[("broker-blobs (SHA-256 media)")]
      vbackup[("backups (VACUUM INTO)")]
      sock["/run/wa-gateway (owner.sock 0600)"]
    end

    slot1["transport-slot-1 (profile: slot-1, Baileys v7, tmpfs /tmp 192m)"]
    slot2["transport-slot-2 (profile: slot-2, Baileys v7, tmpfs /tmp 192m)"]
    slot3["transport-slot-3 (profile: slot-3, Baileys v7, tmpfs /tmp 192m)"]

    a1[("auth-slot-1")]
    a2[("auth-slot-2")]
    a3[("auth-slot-3")]

    proxy["egress-proxy (0.0.0.0:3128, CONNECT :443, whatsapp.com/net, global unicast IP pinning)"]
  end

  wan["WhatsApp Web and CDN (WAN TCP :443)"]

  owner -- "Unix socket 0600" --> sock
  sock --- broker
  agent -- "127.0.0.1:8788/mcp (mcp-ingress: masquerade=false)" --> mcp
  mcp -- "broker-mcp (internal: true, http://broker:8080)" --> broker
  broker --- vdata
  broker --- vblobs
  broker --- vbackup

  broker -- "rpc-slot-1 (internal: true, :9101 HMAC-SHA256)" --> slot1
  broker -- "rpc-slot-2 (internal: true, :9102 HMAC-SHA256)" --> slot2
  broker -- "rpc-slot-3 (internal: true, :9103 HMAC-SHA256)" --> slot3

  slot1 --- a1
  slot2 --- a2
  slot3 --- a3

  slot1 -- "egress-slot-1 (internal: true, http://egress-proxy:3128)" --> proxy
  slot2 -- "egress-slot-2 (internal: true, http://egress-proxy:3128)" --> proxy
  slot3 -- "egress-slot-3 (internal: true, http://egress-proxy:3128)" --> proxy

  proxy -- "egress-wan (sole member)" --> wan
```

### Network Matrix

Every Compose network sets `driver: bridge` and `enable_ipv6: false`.

| Network | `internal` | Special Options | Attached Services | Security Property |
| --- | :---: | --- | --- | --- |
| `mcp-ingress` | `false` | `com.docker.network.bridge.enable_ip_masquerade: "false"` | `mcp-server` (`127.0.0.1:${WA_MCP_PORT:-8788}:8788`) | Accepts host loopback ingress only; blocks outbound NAT/WAN egress and host-gateway traversal from `mcp-server`. |
| `broker-mcp` | `true` | — | `mcp-server`, `broker` (`:8080`) | Isolates Broker Agent HTTP API v1 with zero internet routing. |
| `rpc-slot-1..3` | `true` | One dedicated bridge per slot | `broker` (`:9101`..`:9103`), `transport-slot-k` | Prevents lateral movement between slots; enforces per-slot listener + HMAC-SHA256 binding. |
| `egress-slot-1..3` | `true` | One dedicated bridge per slot | `transport-slot-k`, `egress-proxy` (`:3128`) | Forces all WhatsApp WebSocket and media traffic through `egress-proxy`; direct WAN TCP and public DNS fail closed. |
| `egress-wan` | `false` | Joined **solely** by `egress-proxy` | `egress-proxy` | Single audited WAN choke point (`CONNECT :443`, `whatsapp.com` / `whatsapp.net`, global unicast IPs only). |

### Volumes, Bind Mounts, Secrets & `tmpfs`

| Mount / Secret | Attached Service(s) | Path & Permissions / Size | Isolation Guarantee |
| --- | --- | --- | --- |
| `broker-data` (named volume) | `broker` | `/var/lib/wa-gateway/data` (`broker.db`) | Dedicated WAL-safe volume isolated from media staging so disk fill cannot stall SQLite commits. |
| `broker-blobs` (named volume) | `broker` | `/var/lib/wa-gateway/blobs` | Content-addressed SHA-256 staged media with per-token quotas, 24h TTL, and refcount GC. |
| `backups` (named volume) | `broker` | `/var/lib/wa-gateway/backups` | Destination for `VACUUM INTO` hot backups; filename-only validation blocks path traversal. |
| `${WA_OWNER_SOCK_DIR:-/run/wa-gateway}` (host bind) | `broker` + Host `wa-owner` | `/run/wa-gateway` (`0700` dir, `owner.sock` `0600`, one-time `bootstrap-secret` `0600`) | Sole host-to-broker administrative channel; unreadable by the dedicated agent OS user. |
| `auth-slot-1..3` (named volumes) | `transport-slot-k` (1:1) | `/var/lib/wa-gateway/auth` | Holds only slot `k`'s Baileys credentials, `auth.lock.sqlite`, and `seen-outbox-ids.json`. Never shared across slots or with `broker`. |
| `slot_1..3_secret` (Compose secrets) | `broker` + matching `transport-slot-k` | `/run/secrets/slot_k_secret` (host file mode `0400`) | Unique 32-byte random hex secret per slot; prevents a compromised slot from impersonating another slot. |
| `tmpfs /tmp` (`broker`) | `broker` | `rw,noexec,nosuid,nodev,size=32m,mode=1777` | Minimal ephemeral scratch on `read_only: true` rootfs. |
| `tmpfs /tmp` (`transport-slot-k`) | `transport-slot-k` | `rw,noexec,nosuid,nodev,size=192m,mode=1777` | Sized `>= 64 MiB x 3` concurrent media uploads for Baileys encryption on `read_only: true` rootfs without persisting plaintext media on disk. |

### Service Hardening Baseline

Every service inherits `x-hardened-common` (`read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `init: true`, `restart: unless-stopped`, non-root `WA_UID:WA_GID`):

| Service | `pids_limit` | `mem_limit` | `cpus` | Healthcheck |
| --- | ---: | ---: | ---: | --- |
| `broker` | `128` | `512m` | `1.0` | `GET /owner/health` over `/run/wa-gateway/owner.sock` |
| `egress-proxy` | `128` | `256m` | `0.5` | TCP connect `127.0.0.1:3128` |
| `mcp-server` | `128` | `256m` | `0.5` | `GET /healthz` with `Host: 127.0.0.1:8788` |
| `transport-slot-1..3` | `256` | `512m` | `1.0` | Starts after `broker` and `egress-proxy` are healthy |

---

## 3. Monorepo Dependency Graph

The repository contains 9 TypeScript workspaces (`4` libraries under `packages/` and `5` executables under `apps/`) with strictly acyclic dependencies verified by unit boundary tests and enforced physically by the multi-stage `Dockerfile`:

```mermaid
graph LR
  contracts["@wa-mcp-gateway/core-contracts (zod only)"]
  store["@wa-mcp-gateway/durable-store (node:sqlite WAL/FULL)"]
  policy["@wa-mcp-gateway/policy-guard (pure policy and crypto)"]
  tbaileys["@wa-mcp-gateway/transport-baileys (baileys@7.1.1, undici, https-proxy-agent)"]

  broker["@wa-mcp-gateway/broker"]
  tworker["@wa-mcp-gateway/transport-worker"]
  proxy["@wa-mcp-gateway/egress-proxy"]
  mcp["@wa-mcp-gateway/mcp-server (@modelcontextprotocol/sdk)"]
  cli["@wa-mcp-gateway/owner-cli (qrcode-terminal)"]

  store --> contracts
  policy --> contracts
  tbaileys --> contracts

  broker --> contracts
  broker --> store
  broker --> policy

  tworker --> contracts
  tworker --> tbaileys

  proxy --> contracts
  mcp --> contracts
  cli --> contracts
```

Key enforced boundaries:
- **`core-contracts`** has zero runtime dependencies outside `zod@4.6.7`.
- **`policy-guard`** is pure evaluation with zero I/O or database imports; **`durable-store`** owns atomic SQLite persistence, budget debit/refund transactions, blob storage, and the in-memory `MessageWaitBus`.
- **`mcp-server`** and **`owner-cli`** depend **only** on `core-contracts`—neither ever imports `durable-store`, `policy-guard`, or `transport-baileys`.
- **`broker`** never imports `baileys` or `transport-baileys`; it communicates with transport slots exclusively over framed, HMAC-authenticated RPC (`rpc-slot-k`).
- Each `Dockerfile` runtime stage (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`) installs only its own `--omit=dev` workspace graph and explicitly removes unrelated `@wa-mcp-gateway/*` symlinks from `node_modules`.

---

## 4. End-to-End Flows

### 4.1 Inbound Message & Self-Chat Pre-Storage Drop Flow

Self-chat ("Message Yourself") can carry owner out-of-band step-up confirmation codes, and WhatsApp multi-device addresses self-chat via both Phone Number JIDs (`<pn>@s.whatsapp.net`) and Linked Identity JIDs (`<lid>@lid`), often with `:N` device suffixes. Therefore, `broker` drops all self-chat events **before** SQLite, `audit_events`, and Agent APIs.

```mermaid
sequenceDiagram
  participant WA as "WhatsApp Web"
  participant TB as "transport-slot-k (Baileys)"
  participant BR as "broker (BrokerCore)"
  participant PG as "policy-guard and core-contracts"
  participant DB as "durable-store (SQLite + WaitBus)"
  participant MCP as "mcp-server (Per-Request)"
  participant AG as "AI Agent"

  WA->>TB: "messages.upsert (WAMessage)"
  TB->>TB: "mapInboundWAMessage() sanitizes 11 untrusted fields"
  TB->>BR: "RPC 0x01 control frame: inboundMessage (HMAC rpc-slot-k)"
  BR->>PG: "isSelfChatEvent(payload, { pnJid, lidJid }) strips :N suffixes"
  alt "Self-chat event"
    PG-->>BR: "true"
    BR->>BR: "Drop before SQLite, audit_events, and Agent APIs"
  else "External chat"
    PG-->>BR: "false"
    BR->>DB: "aliases.getByJid(accountId, remoteJid)"
    alt "Unregistered JID"
      DB-->>BR: "null -> drop (never exposed to agents)"
    else "Registered aliasId"
      BR->>DB: "messages.append() commits to SQLite WAL/FULL"
      DB->>DB: "MessageWaitBus.notify(record) wakes subscribed waiters"
      AG->>MCP: "wa_messages_list / wa_messages_wait (Bearer, cursor, timeoutSeconds <= 45)"
      MCP->>BR: "POST /v1/token/introspect + GET /v1/messages or POST /v1/messages/wait"
      BR->>DB: "Subscribe BEFORE query (closes commit race)"
      DB-->>BR: "StoredMessageRecord[] + nextCursor"
      BR-->>MCP: "AgentMessage[] (untrusted: true)"
      MCP->>MCP: "hardenMessages() defense-in-depth re-sanitization"
      MCP-->>AG: "Validated z.strictObject response"
    end
  end
```

History sync keeps `syncFullHistory: false` and rejects every history type except owner-requested `ON_DEMAND`, which is processed only while a step-up-gated `wa-owner chats backfill` fetch for one registered alias is in flight. Fetched messages are re-emitted through the same broker `inboundMessage` pipeline, so unregistered JIDs are still dropped, self-chat is still stripped, and storage stays deduplicated by message id.

Highlights:
- **Untrusted Unicode Sanitization**: `sanitizeUntrustedText()` strips bidi controls (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E–U+200F`, `U+061C`), zero-width characters (`U+200B–U+200D`, `U+FEFF`, `U+2060`), and Unicode Tag characters (`U+E0000–U+E007F`) both before and after `NFKC` normalization, and enforces code-point-safe truncation across all 11 inbound fields (`text`, `caption`, `pushName`, `groupSubject`, `groupDescription`, `fileName`, `quotedMessage`, `pollOptions`, `vcard`, `locationName`, `reaction`).
- **Subscribe-Before-Query Long Polling**: `MessageWaitBus` registers the waiter (capped at `4` per token / `64` global -> `ERR_RATE_LIMITED`) *before* querying SQLite so messages committed concurrently with a `wa_messages_wait` call are never lost or duplicated. Client disconnects propagate via `AbortSignal` to release broker waiters immediately.

---

### 4.2 Outbound *At-Most-Once* 11-State Lifecycle & Crash Recovery

Outbound WhatsApp messages cannot be retracted once accepted by WhatsApp servers. Every outbound tool (`wa_send_text`, `wa_send_media`, `wa_menu_reply`) flows through an 11-state finite state machine enforced by `ALLOWED_OUTBOX_TRANSITIONS` (`packages/core-contracts/src/outbox.ts`):

```mermaid
stateDiagram-v2
  [*] --> pending_approval : "default / media / group / tainted"
  [*] --> queued : "explicit approvalMode auto"

  pending_approval --> queued : "owner approve + policy_reeval pass"
  pending_approval --> cancelled : "owner_rejected / agent_cancelled / policy_reeval"

  queued --> claimed : "claim + random 128-bit messageId + policy_reeval pass"
  queued --> cancelled : "agent_cancelled / policy_reeval"

  claimed --> dispatched : "TransportSendResult: written"
  claimed --> failed_prewrite : "TransportSendResult: failed_prewrite or unseen + tombstoned"
  claimed --> uncertain : "TransportSendResult: uncertain / timeout / crash + seen or offline"
  claimed --> cancelled : "policy_reeval fail at claim"
  claimed --> server_ack : "early server receipt"
  claimed --> delivered : "early server receipt"
  claimed --> read : "early server receipt"
  claimed --> failed : "server NACK (ERROR)"

  dispatched --> server_ack : "SERVER_ACK"
  dispatched --> delivered : "DELIVERY_ACK"
  dispatched --> read : "READ"
  dispatched --> failed : "server NACK (ERROR)"
  dispatched --> uncertain : "dispatch anomaly"

  failed_prewrite --> server_ack : "misclassification alert"
  failed_prewrite --> delivered : "misclassification alert"
  failed_prewrite --> read : "misclassification alert"

  uncertain --> server_ack : "server receipt"
  uncertain --> delivered : "server receipt or owner resolve"
  uncertain --> read : "server receipt"
  uncertain --> failed : "server NACK or owner resolve"

  server_ack --> delivered : "DELIVERY_ACK"
  server_ack --> read : "READ (out-of-order allowed)"
  server_ack --> failed : "server NACK (ERROR)"

  delivered --> read : "READ"

  read --> [*]
  failed --> [*]
  cancelled --> [*]
```

#### Step-by-Step Durability & Safety Mechanics

1. **Ingress, Idempotency & Atomic Budget Debit**:
   - `policy-guard` verifies token validity, scope, account membership (oracle-free `ERR_NOT_FOUND`), policy profile (`read-only` denies all sends; `mandate-scoped` requires an active mandate explicitly listing `tokenId` in `mandate.tokenIds[]`; `group-allowlist` requires an allowlisted group alias; composed profiles require both), absolute PN+LID self-chat denial (`ERR_FORBIDDEN_SELF_CHAT`), and the outbound secret/PII tripwire (`ERR_SECRET_TRIPWIRE`).
   - `idempotencyKey` is checked against the canonical payload hash (`RFC 8785`). Identical retries replay the existing `outboxId` (`replayed: true`); mismatched payloads fail with `ERR_IDEMPOTENCY_CONFLICT`.
   - `durable-store` atomically debits `mandate.budgetRemaining` and inserts the outbox row (`pending_approval` or `queued`) in a single SQLite transaction (`synchronous=FULL`).
2. **Approve-Time & Claim-Time Re-Evaluation**:
   - Before transitioning `pending_approval -> queued` (`wa-owner outbox approve`) and again before claiming `queued -> claimed`, `broker` calls `reevaluateOutboxAuthorization()`. If the token was revoked/expired, the mandate was revoked/expired, the policy profile changed, or self-chat rules now reject the target, the row transitions to `cancelled` (`cancelReason: "policy_reeval"`) and `mandate.budgetRemaining` is atomically refunded.
   - Budget is likewise refunded on `owner_rejected`, `agent_cancelled`, and `failed_prewrite`.
3. **Random 128-Bit `messageId` & Pre-Write Boundary (`BaileysAccountTransport`)**:
   - When claiming a row, `broker` generates a random 128-bit WhatsApp-compatible `messageId` and commits `status = 'claimed'` + `messageId` to SQLite (`synchronous=FULL`) *before* sending the RPC command.
   - Inside `packages/transport-baileys/src/baileys-transport.ts`, `persistAndRelay()` first calls `SeenOutboxStore.recordPreDispatch(outboxId, messageId)`, which atomically writes and `fsync`s `seen-outbox-ids.json` (plus parent-directory `fsync`, 30-day GC) on `auth-slot-k`. Any duplicate `outboxId` or `messageId` returns `{ outcome: "failed_prewrite", errorCode: "ERR_OUTBOX_DUPLICATE" }` without touching the wire.
   - `BaileysAccountTransport` builds the protobuf via `generateWAMessage` and wraps `socket.relayMessage` / `sendNode` with a `stanzaWriteHooks` tracker:
     - Errors thrown **before** `sendNode` begins writing the stanza return `{ outcome: "failed_prewrite", errorCode }`.
     - Timeouts (`relayTimeoutMs`) or errors thrown **after** `sendNode` begins return `{ outcome: "uncertain", errorCode }`.
     - Successful completion returns `{ outcome: "written" }` (`broker` moves the row to `dispatched`).
   - Transport workers **never** auto-retry sends. The broker retries the same row (same `outboxId`, same `messageId`, no new approval) only when the transport answered `failed_prewrite` with `ERR_TRANSPORT_DISCONNECTED` or `ERR_MEDIA_UPLOAD_FAILED`, at most three times after 5 s, 20 s and 60 s. The retry goes to the same recipient JID as the first attempt; if the alias now points elsewhere nothing is sent. The row stays `claimed` while it waits. Before each retry the broker calls `queryOutboxSeen` and then repeats the claim-time authorization check immediately before the send; an authorization that no longer holds, `seen: true`, a failing query or an offline slot never results in a send. An orderly broker stop closes each waiting row as `failed_prewrite` (budget refunded), and an owner reject or agent cancel during the wait stops the retry the same way; a crash is resolved by startup recovery. Budget is refunded once, when the last `failed_prewrite` is recorded.
4. **Startup Crash Recovery (`queryOutboxSeen` / `tombstoneOutbox`)**:
   - On startup, `broker` scans any rows left in `claimed` after an abrupt crash (`SIGKILL`/power loss):
     - Queries the bound slot via `queryOutboxSeen(outboxId)`.
     - If the transport confirms `{ seen: false }`, `broker` calls `tombstoneOutbox(outboxId)` (durably blocking future dispatch of that ID on the slot), transitions the row to `failed_prewrite`, and refunds the mandate budget.
     - If `{ seen: true }` or the slot is offline/unreachable, `broker` transitions the row to `uncertain` so it can never be double-sent; it resolves either automatically upon receiving a server receipt or manually via `wa-owner outbox resolve --id <outboxId> --status delivered|failed`.
5. **Monotonic Server-Evidence Receipt Reconciliation**:
   - `reconcileReceipt()` accepts **only** server-originated evidence (`messages.update` status `>= SERVER_ACK`, delivery/read receipts, server-pushed upserts—`emitOwnEvents: false` disables local echoes).
   - Progression is strictly monotonic (`server_ack (1) < delivered (2) < read (3)`): out-of-order `READ` arriving before `DELIVERY_ACK` is accepted, while reverse downgrades (e.g., `read -> delivered`) are ignored/rejected. Server NACK (`ERROR`) transitions to `failed`.
   - If a row marked `failed_prewrite` ever receives a server receipt, `broker` upgrades the status to reflect reality and emits a high-severity `prewrite_misclassification` alert.

---

### 4.3 Media Staging & Streaming Pipeline

Media never crosses a shared host filesystem path between `broker` and `transport-slot-k`. Instead, `broker` stages content-addressed blobs on `broker-blobs` and streams `64 KiB` binary RPC chunks (`0x02`) to the slot.

```mermaid
sequenceDiagram
  participant Caller as "Agent (<= 4 MiB) or Owner (<= 64 MiB)"
  participant MCP as "mcp-server (6 MiB raw cap)"
  participant BR as "broker (policy-guard + durable-store)"
  participant Blobs as "broker-blobs (SHA-256 volume)"
  participant Slot as "transport-slot-k (tmpfs /tmp 192m)"
  participant Proxy as "egress-proxy (CONNECT :443)"
  participant CDN as "WhatsApp Media CDN"

  alt "Agent staging path"
    Caller->>MCP: "wa_media_stage (base64 <= 4 MiB decoded)"
    MCP->>MCP: "readJsonBodyWithLimit (6 MiB raw -> 413 if exceeded)"
    MCP->>BR: "POST /v1/media/stage (Bearer token)"
  else "Owner staging path"
    Caller->>BR: "POST /owner/media/stage (<= 64 MiB, step-up gated)"
  end

  BR->>BR: "Validate MIME allowlist + magic bytes (pdf, png, jpeg, webp, ogg; no text/plain)"
  BR->>BR: "stripMediaMetadata() strips JPEG/WebP EXIF and GPS"
  BR->>BR: "Enforce per-token quotas (32 MiB / 50 files / 30 per 60s)"
  BR->>Blobs: "Compute SHA-256, atomic write blob, bind mediaRef to (tokenId, accountId), 24h TTL"
  BR-->>Caller: "{ mediaRef, sha256, mimeType, sizeBytes, expiresAt }"

  Note over Caller,BR: "wa_send_media -> pending_approval -> owner approves -> claimed"

  BR->>Slot: "RPC 0x01 sendMedia metadata (streamId, sha256, sizeBytes, mimeType; zero filePath)"
  loop "64 KiB binary frames (RPC 0x02)"
    BR->>Slot: "blobStream chunk (seq, data <= 65536 bytes, final)"
  end
  Slot->>Slot: "stageAndVerifyBlobStream() writes /tmp (0600) and verifies sizeBytes + SHA-256"
  Slot->>Proxy: "HttpsProxyAgent (fetchAgent) CONNECT media host :443"
  Proxy->>CDN: "Pin verified global unicast IP + TLS tunnel"
  Slot->>CDN: "Encrypted WhatsApp media upload + unlink /tmp file"
  Slot-->>BR: "TransportSendResult: written"
```

Key protections:
- **Refcount GC & Orphan Sweep**: `broker-blobs` runs garbage collection that deletes expired `mediaRef` blobs *only* when no non-terminal outbox row still references the SHA-256 digest, plus a startup orphan sweep for partial/unreferenced files.
- **Honest DLP Boundary**: Because PDFs and images cannot be reliably scanned by regex/entropy tripwires, `text/plain` is excluded in V1, EXIF/GPS metadata is stripped before hashing, and all `wa_send_media` sends default to `pending_approval` (`approvalReason: "media_send"`).

---

### 4.4 Owner Step-Up & Multi-Account Slot Lifecycle

Every sensitive owner operation is bound to its exact canonical parameters (`RFC 8785`) so a step-up confirmation code can never be replayed against a different command or altered recipient JID.

```mermaid
sequenceDiagram
  participant Owner as "Host Owner (wa-owner CLI)"
  participant BR as "broker (/run/wa-gateway/owner.sock)"
  participant Slot as "transport-slot-1 (rpc-slot-1 :9101)"
  participant WA as "WhatsApp Web (via egress-proxy)"

  Note over BR,Slot: "1. Per-slot RPC authentication on container boot"
  Slot->>BR: "TCP connect broker:9101 (rpc-slot-1)"
  BR->>Slot: "auth.challenge (slotId, 32+ char nonce)"
  Slot->>BR: "auth.response (HMAC-SHA256(slot_1_secret, slotId:nonce))"
  BR->>Slot: "auth.result { ok: true } (verified via timingSafeEqual; slot stays idle)"

  Note over Owner,BR: "2. One-time step-up bootstrap"
  Owner->>BR: "wa-owner init --secret-file /run/wa-gateway/bootstrap-secret --type totp"
  BR->>BR: "Verify single-use 256-bit secret, store TOTP factor, invalidate hash and unlink file"
  BR-->>Owner: "{ factorId, otpauthUri, secretBase32 }"

  Note over Owner,WA: "3. Online slot binding and operation-bound linking"
  Owner->>BR: "wa-owner account add --id work --slot slot-1"
  BR->>BR: "Verify slot-1 is online and unbound (else ERR_SLOT_OFFLINE / ERR_SLOT_UNAVAILABLE)"
  BR-->>Owner: "Account bound (status: disconnected, policy: [read-only])"

  Owner->>BR: "POST /owner/stepup/challenge { op: account:link, params: { accountId, mode } }"
  BR->>BR: "Bind challenge to opHash = sha256(op + RFC 8785 canonicalJson(params)) (5m TTL, 5 attempts)"
  BR-->>Owner: "{ challengeId, opHash, expiresAt }"

  Owner->>BR: "wa-owner account link --account work --stepup-code TOTP_CODE (or --pairing-code / OOB)"
  BR->>BR: "Verify TOTP (constant-time, monotonic lastAcceptedStep) and exact opHash"
  BR->>Slot: "RPC linkQr (or linkPairingCode)"
  Slot->>WA: "Open multi-device WebSocket via HttpsProxyAgent -> egress-proxy"
  WA-->>Slot: "QR payload (or pairing code)"
  Slot-->>BR: "RPC push event: qr (never logged or persisted)"
  BR-->>Owner: "NDJSON stream -> rendered in terminal via qrcode-terminal"

  Note over Owner,Slot: "4. Safe unlink before slot reuse"
  Owner->>BR: "wa-owner account unlink --account work --stepup-code TOTP_CODE"
  BR->>Slot: "RPC wipeAuth"
  Slot->>Slot: "Disconnect WA, wipe auth-slot-1 + seen-outbox-ids.json + fsyncDir"
  Slot-->>BR: "{ wiped: true }"
  BR->>BR: "Release slot-1 only after wipeAuth ack (prevents session leakage on rebind)"
  BR-->>Owner: "Account unlinked and slot-1 free"
```

The **26** step-up-gated owner operations (`STEP_UP_GATED_OPS`) are: `mandate:create`, `mandate:renew`, `policy:set`, `token:issue`, `outbox:approve`, `account:link`, `alias:add`, `alias:update`, `alias:remove`, `account:unlink`, `media:stage`, `backup:create`, `outbox:resolve`, `stepup:enroll`, `group:create`, `account:update`, `blacklist:remove`, `blacklist:purge`, `elevation:grant`, `stepup:batch`, `stepup:revoke`, `token:update_tier`, `account:identity`, `chat:backfill`, `chat:backfill-all`, and `token:update_ceiling`.

---

### 4.5 V1.3 Permission Evaluation Pipeline, `jid_pairs`, HMAC Auto-Aliases & Two-Phase Passkey Approval

1. **5-Layer Fail-Closed Permission Pipeline**: Every inbound ingest, read/wait/download query, send, approve, and claim executes **Layer 0** (self-chat PN+LID drop, outbound secret tripwire, media allowlist/magic-byte/EXIF/size caps) -> **Layer 1** (account-wide and token-specific multi-JID blacklists resolved through `chat_blacklist_jids`, normalized `participant_jid`, and global `jid_pairs`, oracle-free parity across all 8 read paths and send path) -> **Layer 2** (`accounts.read_mode`: `whitelist`, `all_except_blacklist` or `full` with HMAC auto aliases) -> **Layer 3** (`tokens.permission_tier` `L0`–`L4` pure scope ceiling, `L0` immediate cancel/waiter-abort kill-switch, `L2` `pending_approval` clamp) -> **Layer 4** (`policyProfiles`, bound mandates, and `L4`-only Scoped JIT Elevation Grants with `resolveElevationApprovalDecision`).
2. **Global `jid_pairs` PN↔LID Table**: On every inbound event carrying paired `(remoteJid, remoteJidAlt)` or `(participantJid, participantAltJid)`, `broker` upserts `(account_id, pn_jid, lid_jid)` into `jid_pairs` and atomically extends matching active `chat_blacklist_jids` rows via indexed lookup. Blacklist checks query both `chat_blacklist_jids` and `jid_pairs` so PN blacklists catch LID-only group participants as soon as the pair has been observed.
3. **HMAC `auto_` Aliases**: Under `readMode: 'all_except_blacklist'`, once both self `pnJid` and `lidJid` are known (and ignoring `fromMe`, non-`@s.whatsapp.net`/`@lid`/`@g.us` domains, and unresolved `@lid` unless enabled), `broker` derives irreversible alias names `auto_<12-hex HMAC-SHA256(brokerAliasHmacKey, accountId + "\0" + normalizedJid)>` (extending to 16/24-hex on collision) using a broker-only 256-bit key in SQLite `broker_keys`, enforces caps (`500` per account, `50`/hour), sets `displayName` strictly to the opaque alias name, and atomically merges all 12 DB references (including per-alias policies) whenever paired PN/LID JIDs converge.
4. **Two-Phase Passkey (`ACR-3`) Approval Architecture**:
   - WebAuthn assertions are verified in pure `node:crypto` (`packages/policy-guard/src/webauthn.ts`, ES256 DER-only / EdDSA / RS256 `>= 2048` bits with `e=65537`, `UP=1 && UV=1`, `AT=0`, `!(BS && !BE)`, exact `origin`, monotonic `signCount`). Passkey enrollment uses a single-use Proof-of-Possession challenge (`stepup_pop_challenges`) plus key-bound `opHash`.
   - `wa-mcp-gateway` implements the complete Passkey WebAuthn backend protocol and CLI two-phase hand-off, while browser WebAuthn enrollment and approval UI pages are hosted by the companion `control-center` Web UI (or an explicitly configured origin in `WA_OWNER_BRIDGE_ALLOWED_ORIGINS`); `wa-mcp-gateway` does not serve `:8795` itself and trusts zero implicit origins by default (verification intersects factor origins with current broker config).
   - For CLI-initiated operations when a passkey is enrolled, `wa-owner` creates a challenge (`POST /owner/stepup/challenges`) and displays `challengeId`, authoritative server-computed `summary`, sanitized `params`, and the approval URL (`<approval-url-base>/approve/<challengeId>`). The browser reads authoritative server-stored params via `GET /owner/stepup/challenges/:id` and submits the WebAuthn assertion to `POST /owner/stepup/challenges/:id/assert` (committing `attempts++`, `signCount`, and `verified_at` for 60s, bounded by challenge `expiresAt`). `wa-owner` (either manually via `--stepup-challenge-id` or automatically via `--wait-passkey`) submits `{ challengeId }` to consume the pre-verified challenge atomically in its own transaction before executing the gated mutation or atomic `stepup:batch`.

---

## 5. Key Architectural Decisions & Trade-offs

| Decision | Chosen Design | Alternatives Rejected & Rationale |
| --- | --- | --- |
| **Database Engine** | Built-in Node.js 26 `node:sqlite` (`DatabaseSync`) inside single-writer `broker` with `WAL`, `synchronous=FULL`, `foreign_keys=ON`, and `/proc/self/mountinfo` `fstype` guard. | **PostgreSQL** adds a second network-accessible stateful service and operational overhead for a local-first single-host gateway. **`better-sqlite3`** requires native C++ toolchains incompatible with `--ignore-scripts` slim builds. **`synchronous=NORMAL`** risks rolling back committed `claimed` outbox rows on OS power loss. |
| **WhatsApp Protocol Driver** | Isolate `baileys@7.1.1` strictly behind `AccountTransport` in `transport-baileys`/`transport-worker`, with live WA Web version resolution (`fetchLatestWaWebVersion`, which only fetches `https://web.whatsapp.com/sw.js` through the `egress-proxy` undici `fetchDispatcher`) falling back to pinned `[2, 3000, 1057620564]`, overridable via the optional `WA_VERSION` env var (never the GitHub-hitting `fetchLatestBaileysVersion`), `HttpsProxyAgent` (`agent`, also Baileys `fetchAgent` for media upload) + Undici `ProxyAgent` (`fetchDispatcher`, for native `fetch` downloads and the version lookup), `generateHighQualityLinkPreview: false`, `syncFullHistory: false`, `markOnlineOnConnect: false`, and `emitOwnEvents: false`. | **WAHA / external REST gateways** expand the network/container trust boundary and do not expose a pre-`sendNode` boundary, `seenOutboxIds` deduplication, or per-slot `wipeAuth` handshakes. Keeping Baileys behind `AccountTransport` preserves a clean V2 migration path. |
| **MCP Network & HTTP Ingress** | Require Docker Engine `>= 28`, disable IPv6 on every network, publish `127.0.0.1:8788:8788` on a non-masqueraded `mcp-ingress` bridge (`enable_ip_masquerade: "false"`), run custom pre-SDK middleware rejecting any `Origin` header (`403`) and any non-loopback `Host` (`403`), and parse raw JSON bodies up to `6 MiB` (`parsedBody` passed to the SDK). | Relying solely on SDK `allowedOrigins: []` risks empty-list bypass semantics; the SDK's default `4 MiB` raw parser rejects valid `4 MiB` decoded base64 `wa_media_stage` payloads (~5.6 MB JSON) with `413`; enabling bridge masquerading would allow a compromised `mcp-server` to reach the internet or host listeners. |
| **Stateless Per-Request `McpServer`** | Instantiate a fresh `McpServer` + stateless Streamable HTTP transport (`sessionIdGenerator: undefined`) per HTTP request bound strictly to that request's broker-verified bearer token. | A shared singleton `McpServer` risks cross-request token or context bleed across concurrent agents; a broker super-credential inside `mcp-server` would turn an `mcp-server` compromise into full multi-account takeover. |
| **Auth Directory Locking & Durability** | Replace Baileys' `useMultiFileAuthState` with `AtomicAuthStore` (temp write -> `fsync` -> `rename` -> parent-directory `fsync`) guarded by `SqliteExclusiveLock` (`PRAGMA locking_mode=EXCLUSIVE` + `BEGIN IMMEDIATE` on `auth.lock.sqlite`). | Node.js has no built-in `flock`, and native `fs-ext` addons conflict with `--ignore-scripts` slim builds. SQLite exclusive locking uses built-in `node:sqlite`, fails fast with `ERR_SLOT_UNAVAILABLE` on contention, and is released automatically by the OS kernel on `SIGKILL`. |
| **Zero Native Image Addons (`.npmrc`)** | Root `.npmrc` sets `legacy-peer-deps=true`, builds run with `npm ci --ignore-scripts`, and `sharp`/`jimp` are intentionally omitted—`BaileysAccountTransport` passes precomputed `jpegThumbnailBase64` when supplied or `""` to skip thumbnailing. | Pulling native `sharp`/`jimp` binaries balloons image size, introduces native image-decoder CVEs into the highest-risk container, and breaks `--ignore-scripts` supply-chain hardening. |

---

## 6. Extending `wa-mcp-gateway` (Implementing a New `AccountTransport` Driver)

Because `broker`, `policy-guard`, `durable-store`, `mcp-server`, and `owner-cli` never import `baileys`, a V2 contributor can add a new WhatsApp backend—such as **`whatsmeow`** (Go sidecar/bridge), **WAHA**, or the official **Meta WhatsApp Cloud API**—by implementing the `AccountTransport` interface defined in [`packages/core-contracts/src/transport.ts`](../packages/core-contracts/src/transport.ts).

### 1. Implement the 12 `AccountTransport` Methods

Create a new workspace (for example `packages/transport-meta-cloud/` or `packages/transport-whatsmeow/`) depending only on `@wa-mcp-gateway/core-contracts` and implement:

```ts
export interface AccountTransport {
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  linkQr(): Promise<void>;
  linkPairingCode(phoneNumberE164: string): Promise<string>;
  sendText(input: TransportSendTextInput): Promise<TransportSendResult>;
  sendMedia(input: TransportSendMediaInput): Promise<TransportSendResult>;
  sendMenuReply(input: TransportSendMenuReplyInput): Promise<TransportSendResult>;
  downloadMedia(input: TransportDownloadMediaInput): Promise<TransportDownloadedMedia>;
  queryOutboxSeen(outboxId: string): Promise<TransportOutboxSeenResult>;
  tombstoneOutbox(outboxId: string): Promise<TransportTombstoneResult>;
  wipeAuth(): Promise<TransportWipeAuthResult>;
  onEvent(listener: (event: TransportPushEvent) => void): () => void;
}
```

### 2. Preserve Mandatory Security & *At-Most-Once* Invariants

Every `AccountTransport` driver **must** uphold these five contract guarantees:

1. **Pre-Write Deduplication & Zero Auto-Retries**: Before writing any outbound payload to the upstream API/socket, durably persist `(outboxId, messageId)` on the slot's auth volume (`fsync`'d). Reject duplicates with `{ outcome: "failed_prewrite", errorCode: "ERR_OUTBOX_DUPLICATE" }`. Return `failed_prewrite` only for failures proven to happen before wire transmission, `uncertain` for timeouts or post-write errors, and `written` on wire/API acceptance. Never auto-retry a send, except the broker's bounded retry of the same row after a `failed_prewrite` with a transient code, which is allowed only while `queryOutboxSeen` still answers `seen: false`.
2. **Crash Recovery & Clean Unlink**: Implement `queryOutboxSeen(outboxId)`, `tombstoneOutbox(outboxId)`, and `wipeAuth()` (disconnecting and wiping all local session credentials and seen-outbox state before resolving `{ wiped: true }`).
3. **Streamed Media with SHA-256 Verification (No Host `filePath`)**: Validate `sendMedia` inputs against `TransportSendMediaPayloadSchema` (which rejects undeclared keys like `filePath`). Consume `input.blobStream`, verify both `sizeBytes` and `sha256` before uploading, and stream inbound media back via `downloadMedia` enforcing `input.maxBytes`.
4. **Honest Capabilities & Server-Only Receipts**: If a driver does not support QR/pairing linking (e.g., official Meta Cloud API) or interactive menu replies, throw `new GatewayError('ERR_UNSUPPORTED_OPERATION', ...)`. Emit `receipt` push events strictly from server-originated acknowledgments (`server_ack`, `delivered`, `read`, `failed`), never from local send echoes. Map disconnects through `classifyDisconnectCode()` so `401` triggers `halt_quarantine_unlink` and fatal errors trigger `halt_alert`.
5. **Egress Proxy Discipline**: Route all upstream WebSocket and HTTP connections through `EGRESS_PROXY_URL` and update `egress-proxy` / `sbx-egress-policy.yaml` allowlists explicitly if the new backend requires a different official Meta API domain (for example `graph.facebook.com`).

### 3. Wire Into `apps/transport-worker`

Select your driver inside `apps/transport-worker` (for example via a `TRANSPORT_DRIVER` environment variable) while reusing the existing `rpc-client.ts` HMAC-SHA256 handshake, `0x01`/`0x02` binary framing, and `blob-stream-channel.ts` chunking unchanged. No edits are required in `broker`, `policy-guard`, `durable-store`, `mcp-server`, or `owner-cli`.

---

## Related Documentation

- [`README.md`](../README.md) — Project overview, comparison table, 12 MCP tools, and quickstart
- [`docs/security-model.md`](security-model.md) — Threat model, policy profiles, lethal-trifecta taint, and secret tripwire limitations
- [`docs/contracts.md`](contracts.md) — Zod v4 schemas, 33 error codes, 11-state outbox matrix, and RPC protocol
- [`docs/owner-cli.md`](owner-cli.md) — Complete `wa-owner` operator CLI reference
- [`docs/mcp-clients.md`](mcp-clients.md) — Claude Code, Codex CLI, OpenCode, and Hermes setup
- [`docs/sandbox-deployment.md`](sandbox-deployment.md) — Hardened Docker Engine >= 28 deployment, `sbx` microVM packaging, and backups
