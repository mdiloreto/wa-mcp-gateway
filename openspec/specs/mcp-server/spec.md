# MCP Server Specification

## Purpose

Exposes the curated 12-tool universal Agent Plane MCP interface (`@modelcontextprotocol/sdk@1.32.2`) using per-request `McpServer` instances over stateless Streamable HTTP with pre-SDK `Host`/`Origin` middleware, 6 MiB custom body parsing, broker token introspection on every method, and a thin `stdio` bridge.

## Requirements

### Requirement: Curated 12-tool strict-schema allowlist
The MCP server MUST register exactly 12 `z.strictObject` pure-schema tools (`wa_accounts_list`, `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, `wa_send_text`, `wa_send_media`, `wa_menu_reply`, `wa_outbox_status`, `wa_outbox_cancel`, `wa_mandates_list`, `wa_media_download`, `wa_media_stage`), expose zero owner commands, and reject unknown tools or extra arguments (`additionalProperties: false`) with `ERR_VALIDATION` rather than stripping unknown keys.

#### Scenario: Extra argument such as rawJid returns validation error
- **WHEN** an authenticated MCP client calls `wa_send_text` with an extra `rawJid` property
- **THEN** `z.strictObject` validation fails closed with `ERR_VALIDATION` instead of silently stripping `rawJid`

### Requirement: Per-request McpServer isolation and introspection on every method
`mcp-server` MUST hold no broker super-credential, MUST import neither `durable-store` nor `transport-baileys`, MUST instantiate a fresh `McpServer` and stateless Streamable HTTP transport (`sessionIdGenerator: undefined`) per HTTP request bound to that request's token, and MUST verify the caller's bearer token via broker `POST /v1/token/introspect` on EVERY JSON-RPC method including `initialize` and `tools/list`.

#### Scenario: Unauthenticated initialize or tools/list is rejected
- **WHEN** a client sends MCP `initialize` or `tools/list` without a valid `Authorization: Bearer <token>` header
- **THEN** broker introspection rejects the request with HTTP `401` / `ERR_UNAUTHORIZED` before creating or executing MCP handlers

#### Scenario: Concurrent requests with distinct tokens never bleed state
- **WHEN** Client A (Token A) and Client B (Token B) issue concurrent tool calls against `mcp-server`
- **THEN** each request runs in an isolated per-request `McpServer` instance and receives only data within its own token's scope

### Requirement: Custom pre-SDK Host and Origin middleware
Ahead of `@modelcontextprotocol/sdk` (in addition to `enableDnsRebindingProtection: true`), `mcp-server` MUST run explicit HTTP middleware rejecting any request carrying ANY `Origin` header with HTTP `403` (even when `allowedOrigins` is empty) and rejecting any `Host` header outside `[127.0.0.1:<port>, localhost:<port>]` with HTTP `403`.

#### Scenario: Any Origin header returns HTTP 403 even with empty allowedOrigins
- **WHEN** an HTTP request includes `Origin: http://localhost:3000` against a server configured with `allowedOrigins: []`
- **THEN** the pre-SDK middleware rejects the request with HTTP `403` before the SDK handles it

#### Scenario: Non-allowlisted Host header returns HTTP 403
- **WHEN** an HTTP request arrives with `Host: attacker.example:8787`
- **THEN** the pre-SDK middleware rejects the request with HTTP `403`

### Requirement: Custom 6 MiB body parsing for 4 MiB decoded media staging
`mcp-server` MUST parse incoming JSON request bodies itself with a `6 MiB` raw body limit and pass `parsedBody` to the SDK transport (matched by the `stdio` bridge), so `wa_media_stage` accepts a 4 MiB decoded base64 payload (~5.6 MB JSON), returns structured `ERR_MEDIA_TOO_LARGE` (HTTP `422`, NOT HTTP `413`) for 4 MiB + 1 byte decoded, and returns `ERR_PAYLOAD_TOO_LARGE` (HTTP `413`) only when raw body size exceeds 6 MiB.

#### Scenario: 4 MiB decoded payload succeeds while 4 MiB + 1 byte returns ERR_MEDIA_TOO_LARGE
- **WHEN** a caller invokes `wa_media_stage` with a valid 4,194,304-byte decoded PDF encoded in base64
- **THEN** staging succeeds and returns an opaque `mediaRef`
- **AND** submitting a 4,194,305-byte decoded PDF returns structured `ERR_MEDIA_TOO_LARGE` (HTTP `422`, not HTTP `413`)

### Requirement: Cursor-based reactive wait and untrusted framing
`wa_messages_list` and `wa_messages_wait` MUST wrap all inbound fields in the `core-contracts` Unicode-sanitized untrusted envelope (`untrusted: true`); `wa_messages_wait` MUST accept and return an opaque monotonic `cursor`, cap `timeoutSeconds` at `45` seconds (with broker↔MCP HTTP timeout > 45 s), cap `messages[]` at 100 items per wake, NOT taint on an empty timeout result, and release its broker waiter immediately on client HTTP abort.

#### Scenario: Empty wait timeout returns cursor without adding taint
- **WHEN** `wa_messages_wait` times out with zero new messages after 5 seconds
- **THEN** it returns `messages: []` with the unchanged `cursor` and does not mutate token taint

#### Scenario: Wait timeout over 45s fails validation and abort releases waiter
- **WHEN** a caller passes `timeoutSeconds: 60`
- **THEN** `z.strictObject` validation returns `ERR_VALIDATION`
- **AND** aborting an active `wa_messages_wait` HTTP connection immediately releases the broker waiter slot

### Requirement: Policy-gated wa_media_download and idempotent send tools
`wa_media_download` MUST require `media:download` scope and account/mandate permission, validate allowlisted content, return base64 with `{ mimeType, sha256, sizeBytes, fileName }`, and durably taint the token. Downloads MUST stay within 4 MiB decoded, or 16 MiB for inbound Ogg audio verified by stored and downloaded MIME. `wa_send_text`, `wa_send_media`, and `wa_menu_reply` MUST require `idempotencyKey`.

#### Scenario: Authorized inbound media download validates MIME and taints token
- **WHEN** a token with `media:download` scope and policy permission calls `wa_media_download` for a valid ≤ 4 MiB inbound PDF
- **THEN** the broker validates magic bytes, returns base64 data with verified metadata, and records durable taint on the token

#### Scenario: Authorized WhatsApp voice note at the decoded limit
- **WHEN** a permitted agent downloads a 16,777,216-byte inbound Ogg note recorded as `audio/ogg; codecs=opus`
- **THEN** the agent receives the complete base64 content with canonical MIME `audio/ogg`
- **AND** only `audio/ogg` and `audio/ogg; codecs=opus` qualify for the higher limit, ignoring case and surrounding whitespace
- **AND** the same download with one additional decoded byte fails with `ERR_MEDIA_TOO_LARGE`

#### Scenario: Only inbound Ogg audio qualifies for the higher limit
- **WHEN** a permitted agent downloads a 4,194,305-byte PDF, an outbound Ogg message of that size, or a PDF of that size recorded as an inbound Ogg note
- **THEN** the broker returns `ERR_MEDIA_TOO_LARGE`

#### Scenario: Unauthorized inbound media download is rejected
- **WHEN** `wa_media_download` is called without `media:download` permission
- **THEN** the call fails with `ERR_POLICY_DENIED`

### Requirement: Thin stdio bridge and shared-OS-user token boundary documentation
The thin `stdio` bridge MUST proxy MCP JSON-RPC over stdin/stdout with a 6 MiB request cap to the loopback Streamable HTTP endpoint using the configured capability token without adding owner privileges or DB access, and operator documentation MUST warn that per-agent tokens stored in config files under a single shared OS user are mutually readable, requiring a distinct OS user per agent profile for cross-agent isolation.

#### Scenario: Stdio bridge enforces token scope and 6 MiB framing
- **WHEN** a local MCP client runs the `stdio` bridge with a scoped token
- **THEN** authorized tool calls succeed via loopback Streamable HTTP, including voice note responses larger than 6 MiB, while oversized (> 6 MiB) requests fail with `ERR_PAYLOAD_TOO_LARGE`

### Requirement: V1.1 alias-scoped read enforcement and multi-alias message filtering
`wa_messages_list` and `wa_messages_wait` MUST accept optional `aliasIds` (1 to 64 IDs, rejecting simultaneous `aliasId` and `aliasIds` with `ERR_VALIDATION` as defense-in-depth ahead of broker enforcement), and `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, `wa_media_download`, and `wa_outbox_status` MUST surface broker-enforced fail-closed `ERR_FORBIDDEN` without exposing unauthorized aliases, messages, or outbox records.

#### Scenario: Passing both aliasId and aliasIds to wa_messages_wait returns ERR_VALIDATION
- **WHEN** an authenticated client invokes `wa_messages_wait` with both `aliasId: "als_1"` and `aliasIds: ["als_1"]`
- **THEN** `mcp-server` rejects the tool call with `ERR_VALIDATION` before contacting the broker

#### Scenario: Alias-scoped token receives only authorized resources and identical ERR_FORBIDDEN on denials
- **WHEN** a client authenticated with `readAliasIds: ["als_a"]` invokes `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, `wa_media_download`, or `wa_outbox_status`
- **THEN** `wa_aliases_list` returns only `als_a`, and unauthorized or nonexistent alias, media, or cross-principal outbox requests return identical `ERR_FORBIDDEN` errors

### Requirement: Cursor gap signaling, message metadata preservation, and canonical send messageId
`wa_messages_list` and `wa_messages_wait` MUST forward `cursorExpired: boolean` with advanced `nextCursor`/`cursor` on expiration and preserve `origin`, scoped `participantAliasId`, and same-chat `quotedMessageId` alongside Unicode-sanitized untrusted fields; `wa_send_text`, `wa_send_media`, and `wa_menu_reply` MUST forward optional `messageId` (matching `wa_outbox_status`) and preserve principal-scoped token-rotation-safe idempotency replay.

#### Scenario: Wait and list responses preserve cursorExpired, advanced cursor, origin, participantAliasId, and quotedMessageId
- **WHEN** the broker returns messages containing `origin: "device"`, `participantAliasId: "als_user1"`, `quotedMessageId: "3EB0123456"`, `cursorExpired: true`, and an advanced cursor
- **THEN** `mcp-server` re-sanitizes all untrusted text fields and returns `cursorExpired: true`, the advanced cursor, `origin`, `participantAliasId`, and `quotedMessageId` intact

#### Scenario: Send tool responses surface canonical messageId when already claimed or dispatched
- **WHEN** an agent invokes or replays `wa_send_text`, `wa_send_media`, or `wa_menu_reply` for an outbox item that has been claimed or dispatched
- **THEN** `mcp-server` returns the broker's `messageId` matching `wa_outbox_status` without adding undeclared fields

### Requirement: Gateway capability/scope advertisement and mandate lifecycle visibility within 12-tool surface
Without expanding the curated 12-tool allowlist, `wa_accounts_list` MUST return `gatewayCapabilities`, `readAliasIds`, and `identityAliasIds` so downstream SDKs can fail closed at startup, and `wa_mandates_list` MUST return enriched mandate lifecycle fields (`rateLimit`, `rateUsedInWindow: number | null`, `expiringSoon`, and `lowBudget`).

#### Scenario: wa_accounts_list advertises V1.1 capabilities and caller token scopes while tool count stays 12
- **WHEN** a client calls `tools/list` and `wa_accounts_list` against a V1.1 `mcp-server`
- **THEN** `tools/list` exposes only tools from the curated 12-tool allowlist and `wa_accounts_list` returns `gatewayCapabilities` (all eight V1.1 flags), `readAliasIds`, and `identityAliasIds`

#### Scenario: wa_mandates_list exposes rolling rate usage and edge-safe expiry/budget flags
- **WHEN** an authorized client with `mandates:read` scope invokes `wa_mandates_list`
- **THEN** each returned mandate includes `rateLimit`, `rateUsedInWindow` (`null` when not rate-limited), `expiringSoon`, and `lowBudget`

### Requirement: wa_mandates_list send preflight
Without new tools, `wa_mandates_list` MUST accept optional payload-free `check` (`{ aliasId, action, mandateId? }`) and return optional `check` (`{ decision, authPath?, approvalReason?, errorCode? }`) evaluated read-only against policy, quotas, mandates, and `L4` grants. It MUST NOT create outbox rows, mutate audit/budgets, dispatch, consume quota, or leak secrets/chat/JIDs; inaccessible aliases and missing send scope MUST deny identically.

#### Scenario: Preflight reports open, media, mandate, and elevation decisions without side effects
- **WHEN** an authorized caller requests a preflight for an accessible alias on the open path, a media send requiring approval, a bound mandate, or an `L4` whitelist elevation grant
- **THEN** the response reports `queued` or `pending_approval` with the applicable `authPath` and `approvalReason`, while outbox rows, audit entries, mandate/elevation budgets, and rolling rate-limit/quota counters are unchanged, and documentation identifies the result as advisory only

#### Scenario: Inaccessible aliases, missing send scope, and policy blocks deny consistently
- **WHEN** the caller requests a preflight for an unknown alias, an alias outside its read visibility or `readAliasIds`, a write-blacklisted alias, or an action whose send scope its token lacks
- **THEN** the response is the identical `{ decision: 'denied', errorCode: 'ERR_POLICY_DENIED' }` with no raw JID or message payload leaked, and an account send quota or policy rolling rate limit that is already exhausted reports `denied` with `ERR_RATE_LIMITED`
