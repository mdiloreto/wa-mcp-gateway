# Design

## Context

`wa-mcp-gateway` V1.1 is an npm/TypeScript workspace monorepo with four library packages (`core-contracts`, `durable-store`, `policy-guard`, `transport-baileys`), five runtime apps (`broker`, `mcp-server`, `owner-cli`, `transport-worker`, `egress-proxy`), and hardened Linux deployment manifests under `deploy/sandbox/`. See `proposal.md` for motivation and scope, and `specs/` for normative behavioral contracts.

Existing architectural invariants that V1.2 MUST preserve:
- `core-contracts` remains dependency-free of storage, transport, and MCP SDK packages and defines all shared/MCP schemas with pure Zod v4 `z.strictObject` primitives (zero `.transform`, `.pipe`, or `.refine`) so JSON Schema export emits `additionalProperties: false`.
- `apps/broker` is the sole SQLite (`node:sqlite`, WAL, `synchronous=FULL`, `foreign_keys=ON`) writer and `policy-guard` enforcement authority.
- `apps/mcp-server` remains locked to the exact curated 12-tool allowlist, holds zero broker super-credentials, and verifies bearer tokens on every method via `POST /v1/token/introspect`.
- `apps/owner-cli` depends only on `core-contracts` among workspace packages and emits `--json` output on every subcommand.
- `deploy/sandbox/compose.yaml` and `wa-owner doctor` (default `hardened` profile) keep all Linux host-isolation checks fail-hard and untouched.

## Goals / Non-Goals

**Goals:**
- Ship a cross-platform Docker Desktop deployment profile (`deploy/desktop/compose.desktop.yaml`) and profile-aware `wa-owner doctor --profile hardened|desktop` that preserve core fail-closed container, network, egress, policy, and SQLite WAL invariants across macOS, Windows, and Linux.
- Provide an opt-in loopback-only authenticated Owner HTTP Bridge (`127.0.0.1:<port>`, disabled by default) enabling local Control Center UIs (`whatsapp-agents`) to drive QR linking, known-chat discovery, visual alias registration, 1-click group creation, and outbox approvals with full step-up enforcement and zero Agent Plane exposure.
- Add `AccountRoleSchema` (`"bot" | "personal"`) with formal `policy-guard` guardrails for personal accounts, step-up-gated owner-only group creation (`createGroup` RPC + atomic alias registration), owner-only known-chat discovery (`wa-owner chats list`), structured untrusted `menuOptions` extraction from WhatsApp Business interactive menus, and three additive V1.2 `gatewayCapabilities` flags via a single transactional SQLite migration v3.

**Non-Goals:**
- Expanding the Agent Plane MCP surface beyond 12 tools (no `wa_group_create`, no `wa_chats_list`, no raw JIDs on Agent Plane).
- Modifying hardened Linux defaults in `deploy/sandbox/compose.yaml` or weakening `wa-owner doctor --profile hardened`.
- Exposing the Owner HTTP Bridge to LAN/WAN interfaces, allowing Agent Plane tokens on Owner routes, or enabling Baileys `syncFullHistory`.

## Decisions

### 1. Cross-Platform Docker Desktop Profile (`deploy/desktop/compose.desktop.yaml`)
- **Decision:** Keep `deploy/sandbox/compose.yaml` completely untouched and add a sibling `deploy/desktop/compose.desktop.yaml` tailored for Docker Desktop on macOS, Windows, and Linux.
  - All storage volumes (`broker-data`, `broker-blobs`, `backups`, `auth-slot-1..N`) remain Docker-managed named volumes backed by the Docker Desktop Linux VM's native ext4/overlay filesystem, ensuring `durable-store`'s `/proc/self/mountinfo` WAL-safe `fstype` guard passes with `journal_mode=WAL` and `synchronous=FULL` while preventing operators from accidentally binding `virtiofs`, `grpcfuse`, `9p`, or SMB paths.
  - Container hardening flags match `compose.yaml` verbatim: fixed non-root UID/GID (`10001:10001` default), `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `init: true`, zero `/var/run/docker.sock` mounts, `tmpfs` `/tmp` ≥ 192 MiB on transport slots, `enable_ipv6: false` on every network, `egress-proxy` as the sole member of `egress-wan`, and `127.0.0.1:${WA_MCP_PORT:-8788}:8788` loopback publishing for `mcp-server`.
  - Because Docker Desktop on macOS/Windows does not reliably bridge host-mounted Unix domain sockets across the VM boundary, `compose.desktop.yaml` stores `/run/wa-gateway` in a container-managed named volume (`owner-runtime`) for in-VM broker healthchecks and optional container-exec `wa-owner`, while enabling local host UI/CLI access through the opt-in loopback Owner HTTP Bridge (Decision 2).
- **Alternative considered:** Adding conditional overrides inside `deploy/sandbox/compose.yaml` or bind-mounting SQLite from host directories. Rejected because mutating `compose.yaml` risks regressing hardened Linux guarantees and host bind mounts on macOS/Windows use WAL-unsafe `virtiofs`/`grpcfuse`.

### 2. Opt-In Loopback-Only Authenticated Owner HTTP Bridge
- **Decision:** Add an opt-in Owner HTTP Bridge listener in `apps/broker` (`owner-http-bridge.ts`), disabled by default (`BROKER_OWNER_BRIDGE_ENABLED=false`) and gated in `deploy/desktop/compose.desktop.yaml` behind an explicit Compose profile (`owner-bridge`) publishing only `127.0.0.1:${WA_OWNER_BRIDGE_PORT:-8790}:8790`.
  - **Authentication isolation:** Uses a dedicated short-lived pairing/session secret (256-bit random, constant-time `timingSafeEqual` verification, rotating TTL, bootstrapped separately from `tokens` and never persisted in `audit_events` or logs). Agent Plane capability tokens presented to the bridge ALWAYS fail with HTTP `401` (`ERR_UNAUTHORIZED`), and bridge session secrets ALWAYS fail on Agent Plane `/v1/*` and `mcp-server`.
  - **DNS-rebinding & CSRF protection:** Runs pre-handler middleware identical in rigor to `mcp-server`: rejects any `Host` header outside `[127.0.0.1:<port>, localhost:<port>]` with HTTP `403`, and rejects any `Origin` header unless explicitly listed in a loopback-only allowlist (default empty → rejects all `Origin` headers with HTTP `403`).
  - **Full step-up & handler reuse:** Routes directly into the exact same Owner Plane handlers and operation-bound step-up verifier as `/run/wa-gateway/owner.sock` (`owner.sock` remains primary on hardened Linux). Supports chunked NDJSON/SSE streaming for QR linking events without logging or persisting QR payloads.
  - **`wa-owner` CLI transport selection:** `apps/owner-cli` defaults to `/run/wa-gateway/owner.sock` and supports an explicit desktop bridge URL + session credential (`--bridge-url` / `WA_OWNER_BRIDGE_URL`) when running from macOS/Windows hosts against Docker Desktop, maintaining zero workspace dependencies beyond `core-contracts`.
- **Alternative considered:** Exposing Owner operations through `mcp-server` or reusing Agent tokens with an `owner` scope. Rejected because it would break the 12-tool Agent Plane boundary and collapse Owner/Agent privilege separation.

### 3. Profile-Aware `wa-owner doctor --profile hardened|desktop`
- **Decision:** Extend `apps/owner-cli/src/doctor.ts` to accept `--profile hardened|desktop` (default `hardened`, rejecting unknown values with `ERR_VALIDATION`).
  - `hardened` profile runs the exact existing fail-hard Linux check suite (`owner_uid_distinct`, `owner_socket_mode`, `agent_socket_denied`, `ptrace_scope`, `agent_docker_denied`, `agent_sbx_denied`, broker health, SQLite WAL/`synchronous=FULL`/`mountSafe`, slot health).
  - `desktop` profile keeps core gateway invariants fail-hard (broker reachability, step-up enrollment visibility, SQLite `mountSafe === true`, `journalMode === 'wal'`, `synchronous === 2`, slot health, and egress isolation check) while replacing host-Linux-only UID/`ptrace_scope` hard failures with explicit structured `warnings[]` (`shared_desktop_os_user`, `ptrace_scope_unverified_on_desktop`) so non-technical desktop operators get clear pass/fail feedback without hiding desktop threat-model tradeoffs.
- **Alternative considered:** Weakening default `wa-owner doctor` checks when non-Linux OS is detected. Rejected because silent fallback violates fail-closed design; desktop mode must be explicitly opted into via `--profile desktop`.

### 4. Pure Strict V1.2 Contracts & Additive Capability Flags (`core-contracts`)
- **Decision:** Keep all new schemas pure Zod v4 `z.strictObject` without `.transform`, `.pipe`, or `.refine`, preserving `additionalProperties: false` JSON Schema export and keeping `MCP_TOOL_NAMES` locked at 12 tools:
  - `AccountRoleSchema = z.enum(['bot', 'personal'])` + `DEFAULT_ACCOUNT_ROLE = 'bot'` + `normalizeAccountRole(role?)` helper; added to `AccountSchema` and `AgentAccountSummarySchema`.
  - `MenuKindSchema = z.enum(['buttons', 'list', 'native_flow'])`, `MAX_MENU_OPTIONS_COUNT = 50`, `UntrustedMenuOptionSchema` (`id: z.string().min(1).max(256)`, `label: UntrustedTextSchema`, optional `description: UntrustedTextSchema`), and `UntrustedMenuOptionsSchema` (`untrusted: z.literal(true)`, `menuKind: MenuKindSchema`, `options: z.array(UntrustedMenuOptionSchema).min(1).max(50)`, optional `expiresAtHint: z.string().min(1).max(64)`, `truncated: z.boolean()`). Added as optional `menuOptions` on `AgentMessageSchema` and `TransportInboundMessageEventPayloadSchema`.
  - Transport RPC extensions: `createGroup` command (`TransportCreateGroupInputSchema` → `TransportCreateGroupResultSchema`) and `knownChats` server-push event (`TransportKnownChatsEventPayloadSchema`) strictly on Transport RPC schemas.
  - Owner DTOs: `OwnerGroupCreateBodySchema`, `OwnerGroupCreateResponseSchema`, `OwnerKnownChatSchema`, `OwnerChatsListResponseSchema`, and `DoctorProfileSchema = z.enum(['hardened', 'desktop'])`.
  - V1.2 `gatewayCapabilities`: extend the capability enum with `owner_group_create`, `structured_menu_options`, and `account_role_metadata` (11 total flags across V1.1 + V1.2), wired into broker `GET /v1/accounts` only after every flagged V1.2 feature passes verification.
- **Alternative considered:** Adding `wa_group_create` as a 13th MCP tool. Rejected because group creation is an administrative account mutation that belongs strictly on the step-up-gated Owner Plane.

### 5. Formal `bot` vs `personal` Account-Role Guardrails (`policy-guard`)
- **Decision:** Introduce explicit role-aware mandate policy rules in `packages/policy-guard` and enforce them at broker mandate create/renew:
  - Default role is `'bot'` (zero breaking change for existing deployments).
  - For `account.role === 'personal'`:
    1. **Single-alias default scope:** Reject `aliasIds.length > 1` with `ERR_VALIDATION` unless the owner supplies explicit step-up-bound `allowMultiAliasPersonal: true`.
    2. **Conservative default human-pacing rolling rate limit:** When `rateLimit` is omitted on `mandate create`, default to `PERSONAL_DEFAULT_MANDATE_RATE_LIMIT = { count: 5, periodSeconds: 3600 }`. On `mandate renew`, reject `clearRateLimit: true` with `ERR_VALIDATION` unless the owner supplies explicit step-up-bound `allowUnthrottledPersonal: true`.
    3. **Explicit risk warnings:** Every `mandate create` / `mandate renew` on a `personal` account returns structured `warnings[]` (elevated warning when `approvalMode === 'auto'` or overrides are used) and persists the warning codes in immutable `audit_events` metadata.
    4. **Unchanged invariants:** `read-only` default policy, PN/LID self-chat denial (`ERR_FORBIDDEN_SELF_CHAT`), lethal-trifecta tainting, and `ERR_SECRET_TRIPWIRE` apply identically to both roles.
  - Add `'group:create'` and `'account:update'` to `STEP_UP_GATED_OPS`.
- **Alternative considered:** Hard-banning `approvalMode: "auto"` or multi-alias mandates on `personal` accounts with no override. Rejected because power users may consciously accept the risk under step-up confirmation, whereas fail-closed defaults + explicit overrides + audit warnings protect typical desktop users safely.

### 6. Owner-Only Group Creation & Synced Known-Chat Discovery (`transport-baileys` + `broker`)
- **Decision (`createGroup`):**
  - `BaileysAccountTransport.createGroup` validates socket readiness (`ERR_TRANSPORT_DISCONNECTED` when offline), normalizes participant inputs (E.164 digits → `<digits>@s.whatsapp.net` or normalized PN JIDs), calls `sock.groupCreate(subject, participantJids)` over the existing `egress-proxy`-routed socket, and returns `{ groupJid, subject, participantJids, createdAt }`.
  - Broker `ownerCreateGroup` verifies operation-bound step-up (`group:create`), validates account linked + slot online + alias uniqueness + non-self-chat participants, executes `createGroup` RPC, and atomically inserts the `group` alias into `aliases`, `alias_jid_index`, `known_chats`, and `audit_events`.
- **Decision (`listKnownChats`):**
  - While keeping `syncFullHistory: false`, `BaileysAccountTransport` listens to lightweight chat/contact/group metadata events (`chats.upsert`, `chats.update`, `contacts.upsert`, `contacts.update`, `groups.upsert`, `groups.update`, plus inbound message metadata) and pushes normalized `{ jid, chatType, displayName, lastActivityAt }` batches over authenticated slot RPC (`knownChats` event).
  - Broker drops self-chat PN/LID JIDs before storage, upserts `known_chats(account_id, jid, chat_type, display_name, last_activity_at, updated_at)`, and serves `GET /owner/accounts/:id/chats` (`wa-owner chats list --account <id> --json`) joined with `alias_jid_index` to show `registeredAliasId`. Agent Plane endpoints never query or expose `known_chats`.
- **Alternative considered:** Enabling `syncFullHistory: true` to populate contacts. Rejected because `transport-baileys` forbids full history sync to minimize inbound data exposure and resource usage; lightweight chat/contact/group metadata sync already yields names and JIDs cleanly.

### 7. WhatsApp Business Interactive Menu Extraction & Text-Fallback Signaling
- **Decision:** Extend `mapInboundWAMessage` in `packages/transport-baileys/src/inbound-mapper.ts` to extract structured `menuOptions` from:
  - `buttonsMessage` → `menuKind: 'buttons'` (`buttonId`, `buttonText.displayText`)
  - `listMessage` → `menuKind: 'list'` (`sections[].rows[]` `rowId`, `title`, optional `description`)
  - `interactiveMessage.nativeFlowMessage` → `menuKind: 'native_flow'` (`buttons[]` with `name === 'quick_reply'` or `'single_select'`, parsing `buttonParamsJson` under strict byte/depth caps to extract `id`, `display_text`/`title`, optional `description`, and optional `expiresAtHint`).
  - Sanitize every `label` and `description` via `sanitizeUntrustedText` (bidi/zero-width/Unicode-tag strip, NFKC, length cap, `untrusted: true`), cap at `MAX_MENU_OPTIONS_COUNT = 50` setting `truncated: true` if clipped, validate `id` non-empty and strip controls, and drop malformed menu JSON safely without failing message ingest.
  - Persist optional `menu_options_json TEXT NULL` on `messages` (migration v3) and surface as `menuOptions` on `AgentMessage` in broker and `mcp-server` (re-sanitized at the MCP boundary).
  - Keep `sendMenuReply` best-effort: when native reply encoding is unsupported for a menu kind or rejected by protocol, return `{ outcome: 'failed_prewrite', errorCode: 'ERR_UNSUPPORTED_OPERATION' }` with structured fallback metadata (`fallback: 'wa_send_text'`) rather than silently sending an unapproved free-form text message.
- **Alternative considered:** Auto-falling back inside transport from `sendMenuReply` to `sendText`. Rejected because silently downgrading a `send:menu` call into a `send:text` send bypasses `send:text` scope and mandate action checks.

## Risks / Trade-offs

- **[Shared desktop OS user allows same-user processes to read local tokens/bridge secrets] → Mitigation:** Keep `hardened` Linux profile unchanged as the default, require explicit `--profile desktop` and opt-in `owner-bridge` profile, bind bridge strictly to `127.0.0.1` with short-lived session secrets and `Host`/`Origin` checks, preserve operation-bound step-up on all sensitive mutations, and emit explicit tradeoff warnings in `wa-owner doctor --profile desktop`.
- **[Remote WhatsApp group creation succeeds, then local SQLite alias insert fails] → Mitigation:** Pre-validate alias uniqueness, account state, and slot health before calling `createGroup` RPC; if the local transaction still fails unexpectedly after remote creation, append a high-severity `audit_events` record and return the canonical group JID in the error details so the owner can register the alias without losing the created group.
- **[Untrusted `buttonParamsJson` in `nativeFlowMessage` contains prompt-injection controls or oversized payloads] → Mitigation:** Enforce strict byte/nesting caps before `JSON.parse`, cap extracted options at 50, sanitize every `label` and `description` through `sanitizeUntrustedText` with `untrusted: true`, and drop malformed menu payloads safely without crashing ingest.
- **[Personal WhatsApp accounts face higher platform ban risk if over-automated] → Mitigation:** Formalize `role: "personal"` with conservative default human-pacing rate limits, single-alias mandate defaults, explicit step-up-bound override flags, and visible risk warnings in CLI/Control Center responses and immutable audit logs.

## Migration Plan

1. **Pre-upgrade backup:** Operators run `wa-owner backup --out pre-v1.2.db` (`VACUUM INTO ?` inside `backups` volume).
2. **Transactional SQLite migration v3 (`v3_public_desktop_readiness`):**
   - `ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'bot' CHECK (role IN ('bot', 'personal'));`
   - `ALTER TABLE messages ADD COLUMN menu_options_json TEXT NULL;`
   - Create owner-only discovery cache table:
     ```sql
     CREATE TABLE known_chats (
       account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
       jid TEXT NOT NULL,
       chat_type TEXT NOT NULL CHECK (chat_type IN ('dm', 'group')),
       display_name TEXT NOT NULL,
       last_activity_at TEXT NULL,
       updated_at TEXT NOT NULL,
       PRIMARY KEY (account_id, jid)
     );
     CREATE INDEX idx_known_chats_account_activity ON known_chats (account_id, last_activity_at DESC, updated_at DESC);
     ```
3. **Backward compatibility & rollback:** Existing V1.1 accounts default cleanly to `role = 'bot'`, existing messages have `menu_options_json = NULL`, and `deploy/sandbox/compose.yaml` + `wa-owner doctor` default behavior remain identical. Rollback restores `pre-v1.2.db` and V1.1 containers.
