# Proposal

## Why

`wa-mcp-gateway` V1.1 delivers a hardened Linux gateway and agent-mesh contract, but non-technical desktop users on macOS, Windows, and Linux cannot easily deploy or operate it via Docker Desktop and a local Control Center UI (`whatsapp-agents`). Currently, `deploy/sandbox/compose.yaml` and `wa-owner doctor` assume dedicated Linux OS users, host `/run/wa-gateway` bind mounts, and `ptrace_scope >= 1`, while common desktop workflows—creating a WhatsApp group, picking contacts/groups without copying raw JIDs, interacting with WhatsApp Business menus, and applying stricter safety defaults to personal accounts—require raw CLI/JID friction or lack formal contract support.

## What Changes

All V1.2 public desktop readiness additions are strictly additive, preserve existing hardened Linux defaults (`deploy/sandbox/compose.yaml` and `wa-owner doctor --profile hardened` unchanged), and keep the Agent Plane MCP surface locked to the curated 12-tool allowlist:

1. **Docker Desktop deployment profile & opt-in loopback Owner HTTP Bridge (`desktop-profile`):** Add `deploy/desktop/compose.desktop.yaml` for macOS, Windows, and Linux Docker Desktop while preserving fail-closed security invariants (`read-only` default policy, mandates, `ERR_SECRET_TRIPWIRE`, untrusted inbound framing, `egress-proxy` isolation, `enable_ipv6: false`, non-root `read_only` containers, `cap_drop: [ALL]`, loopback-only publishing, and WAL-safe Docker-managed ext4/overlay named volumes for SQLite—never WAL-unsafe host mounts such as `virtiofs` or `grpcfuse`). Add an opt-in loopback-only authenticated Owner HTTP Bridge (`127.0.0.1:<port>`) with strict `Host`/`Origin` rejection, separate short-lived session/pairing secret, zero exposure to Agent Plane tokens, and full operation-bound step-up enforcement so a local Control Center UI can drive QR linking, visual alias onboarding, 1-click group creation, and outbox approvals.
2. **Profile-aware security diagnostics (`wa-owner doctor --profile hardened|desktop`):** Keep `--profile hardened` as the default preserving all existing fail-hard Linux checks (distinct `agentUser` UID, `0600` socket denial, `ptrace_scope >= 1`, no `docker`/`sbx` access), and add `--profile desktop` verifying container, broker, SQLite WAL/mount, and egress invariants while emitting explicit structured tradeoff warnings for shared desktop OS user and `ptrace_scope`.
3. **Account role metadata & personal-account guardrails (`bot` vs `personal`):** Add `AccountRoleSchema` (`"bot" | "personal"`, defaulting to `"bot"`) to `core-contracts`, expose `--role bot|personal` on `wa-owner account add` and `wa-owner account update`, and enforce stricter `policy-guard` defaults for `personal` accounts (single-alias mandate target scope unless explicitly overridden, conservative default human-pacing rolling rate limit, and explicit risk warnings on personal-account mandate creation or `approvalMode: "auto"`).
4. **Owner-only group creation and chat/group discovery:** Add the `createGroup` Transport RPC command (`Baileys` `groupCreate` routed through `egress-proxy`), step-up-gated `wa-owner group create --account <id> --subject <name> [--participants ...] --alias <aliasId>` (atomically creating the group and registering its alias in `durable-store`), and owner-only chat/group discovery (`wa-owner chats list --account <id> --json`) exposing synced contact/group display names and JIDs strictly on the Owner Plane so users never copy raw JIDs. No `wa_group_create` tool is added to the Agent Plane.
5. **Structured WhatsApp Business interactive menu extraction (`menuOptions`):** Extend `transport-baileys` inbound mapping and `AgentMessageSchema` to extract `buttonsMessage`, `listMessage`, and `nativeFlowMessage` (`quick_reply` / `single_select`) menus into Unicode-sanitized, untrusted-framed `menuOptions` (`menuKind`: `"buttons" | "list" | "native_flow"`, options with `id`, `label`, optional `description`, and `expiresAtHint`) without leaking raw JIDs, while preserving best-effort `sendMenuReply` with explicit `ERR_UNSUPPORTED_OPERATION` / text-fallback signaling.
6. **Additive V1.2 capability advertisement:** Extend `gatewayCapabilities` with three V1.2 flags (`owner_group_create`, `structured_menu_options`, `account_role_metadata`) while keeping all schemas pure Zod v4 `z.strictObject` without `.transform`, `.pipe`, or `.refine`.

### Out of Scope

- **No 13th MCP tool:** The Agent Plane remains locked at exactly 12 tools (no `wa_group_create`, no owner chat-discovery tool, no raw JID exposure to agents).
- **No relaxation of hardened Linux defaults:** `deploy/sandbox/compose.yaml`, `wa-owner doctor` default (`hardened`), `read-only` default policy, PN/LID self-chat denial, lethal-trifecta tainting, and `ERR_SECRET_TRIPWIRE` remain unchanged.
- **No remote/LAN exposure of the Owner HTTP Bridge:** The bridge is opt-in, binds strictly to `127.0.0.1:<port>`, and rejects non-loopback `Host` or untrusted `Origin` headers.

## Capabilities

### New Capabilities

- `desktop-profile`: Docker Desktop cross-platform deployment profile (`deploy/desktop/compose.desktop.yaml`), profile-aware `wa-owner doctor --profile hardened|desktop` diagnostics with explicit desktop tradeoff warnings, and opt-in loopback-only authenticated Owner HTTP Bridge for local Control Center UI workflows.

### Modified Capabilities

- `core-contracts`: Add `AccountRoleSchema` (`"bot" | "personal"`), `createGroup` Transport RPC and Owner DTOs, `listKnownChats` Owner discovery DTOs, Unicode-sanitized untrusted `menuOptions` on `AgentMessageSchema`, and three V1.2 `gatewayCapabilities` flags (`owner_group_create`, `structured_menu_options`, `account_role_metadata`) under pure `z.strictObject` rules while keeping Agent Plane at 12 tools.
- `owner-plane`: Add step-up-gated `wa-owner group create` with atomic alias registration, `--role bot|personal` on `account add`/`account update`, owner-only `wa-owner chats list --account <id> --json` discovery, and `wa-owner doctor --profile hardened|desktop` (default `hardened`).
- `policy-guard`: Add `bot` vs `personal` account-role guardrails imposing single-alias default mandate scope (unless explicitly overridden), conservative default human-pacing rolling rate limits, and explicit risk warnings on personal-account mandate creation or auto-approval while preserving all existing fail-closed invariants.
- `transport-baileys`: Add `createGroup` RPC implementation via Baileys `groupCreate` over `egress-proxy`, synced known-chat metadata projection for Owner discovery, and inbound WhatsApp Business interactive menu extraction (`buttonsMessage`, `listMessage`, `nativeFlowMessage`) into sanitized `menuOptions` while preserving best-effort `sendMenuReply` and `ERR_UNSUPPORTED_OPERATION` / text-fallback signaling.
- `sandbox-runtime`: Add `deploy/desktop/compose.desktop.yaml` alongside unchanged hardened `deploy/sandbox/compose.yaml`, preserving `egress-proxy`, `enable_ipv6: false`, `read_only`, `cap_drop: [ALL]`, non-root UID, loopback-only publishing, and WAL-safe Docker named volumes on macOS/Windows/Linux Docker Desktop.

## Impact

- **Workspaces & files affected:** `packages/core-contracts`, `packages/durable-store` (additive migration v3 for `accounts.role`, `messages.menu_options_json`, and owner-only `known_chats` cache), `packages/policy-guard`, `packages/transport-baileys`, `apps/transport-worker`, `apps/broker`, `apps/mcp-server` (forwarding `menuOptions`, `role`, and V1.2 capability flags within the 12-tool surface), `apps/owner-cli`, `deploy/desktop/compose.desktop.yaml`, CI validation tests, and operator/desktop docs.
- **Compatibility:** Strictly additive over V1.1. Existing accounts default to `role: "bot"`, hardened Linux deployments using `deploy/sandbox/compose.yaml` and `wa-owner doctor` keep identical behavior, and `gatewayCapabilities` advertises the three V1.2 flags only once all corresponding features are active.
