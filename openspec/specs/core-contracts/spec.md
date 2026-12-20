# Core Contracts Specification

## Purpose

Defines the shared pure strict Zod v4 schemas, canonical `ErrorCode` registry, 11-state outbox contract, `Mandate`/`TokenScope`/`TransportSendResult` DTOs, Transport RPC and Agent HTTP API protocols, `AccountTransport` interface, and Unicode-normalized untrusted-data framing.

## Requirements

### Requirement: Pure strict Zod v4 schemas and E.164 normalization
All shared domain, RPC, and MCP tool input schemas MUST be defined using pure Zod v4 `z.strictObject` primitives without `.transform`, `.pipe`, or `.refine` combinators so JSON Schema export sets `additionalProperties: false` across one deduplicated `zod` instance; E.164 phone inputs MUST match `/^\+?[1-9]\d{6,14}$/` and normalize to 7–15 digits via a dedicated helper.

#### Scenario: MCP tool schema exports with additionalProperties false
- **WHEN** an MCP tool input schema from `core-contracts` is exported to JSON Schema
- **THEN** the export succeeds cleanly with `additionalProperties: false` and rejects extra keys such as `rawJid` with `ERR_VALIDATION`

#### Scenario: E.164 normalization strips leading plus and validates length
- **WHEN** `+15551234567` is passed to the E.164 validator and normalizer
- **THEN** validation succeeds and the normalized output is `15551234567`, while inputs with fewer than 7 or more than 15 digits fail with `ERR_VALIDATION`

### Requirement: Canonical error code registry with HTTP status and retryability
All gateway boundaries SHALL emit a structured error envelope (`code`, `message`, `retryable`, optional redacted `details`) whose `code` belongs to the canonical `ErrorCode` enum with fixed HTTP status and `retryable` mappings and zero secret or stack-trace leakage.

#### Scenario: Every canonical error code maps deterministically to HTTP status and retryable
- **WHEN** any module constructs an error from `ErrorCode`
- **THEN** the registry maps `ERR_VALIDATION` (`400`, `false`), `ERR_MEDIA_INVALID` (`400`, `false`), `ERR_UNAUTHORIZED` (`401`, `false`), `ERR_FORBIDDEN` (`403`, `false`), `ERR_POLICY_DENIED` (`403`, `false`), `ERR_FORBIDDEN_SELF_CHAT` (`403`, `false`), `ERR_MANDATE_EXPIRED` (`403`, `false`), `ERR_MANDATE_REVOKED` (`403`, `false`), `ERR_MANDATE_BUDGET_EXCEEDED` (`403`, `false`), `ERR_APPROVAL_REQUIRED` (`403`, `false`), `ERR_STEP_UP_REQUIRED` (`403`, `false`), `ERR_STEP_UP_INVALID` (`403`, `false`), `ERR_NOT_FOUND` (`404`, `false`), `ERR_IDEMPOTENCY_CONFLICT` (`409`, `false`), `ERR_OUTBOX_DUPLICATE` (`409`, `false`), `ERR_OUTBOX_NOT_CANCELLABLE` (`409`, `false`), `ERR_OUTBOX_UNCERTAIN` (`409`, `false`), `ERR_SLOT_UNAVAILABLE` (`409`, `false`), `ERR_ACCOUNT_NOT_LINKED` (`409`, `false`), `ERR_STEP_UP_NOT_ENROLLED` (`412`, `false`), `ERR_PAYLOAD_TOO_LARGE` (`413`, `false`), `ERR_SECRET_TRIPWIRE` (`422`, `false`), `ERR_MEDIA_TOO_LARGE` (`422`, `false`), `ERR_MEDIA_QUOTA_EXCEEDED` (`429`, `false`), `ERR_RATE_LIMITED` (`429`, `true`), `ERR_UNSUPPORTED_OPERATION` (`501`, `false`), `ERR_SLOT_OFFLINE` (`503`, `true`), and `ERR_TRANSPORT_DISCONNECTED` (`503`, `true`)

### Requirement: Eleven-state outbox enumeration and allowed transition table
The shared outbox schema SHALL enumerate exactly eleven states (`pending_approval`, `queued`, `claimed`, `dispatched`, `server_ack`, `delivered`, `read`, `failed_prewrite`, `failed`, `uncertain`, and `cancelled`) with optional `cancelReason` and an explicit allowed-transition matrix.

#### Scenario: Allowed transitions cover approval, dispatch, reconciliation, and cancellation
- **WHEN** outbox state transitions are validated against the transition contract
- **THEN** allowed transitions are `pending_approval -> queued | cancelled`, `queued -> claimed | cancelled`, `claimed -> dispatched | failed_prewrite | uncertain | server_ack | delivered | read | failed | cancelled`, `dispatched -> server_ack | delivered | read | failed | uncertain`, `failed_prewrite -> server_ack | delivered | read` (misclassification alert), `uncertain -> server_ack | delivered | read | failed`, `server_ack -> delivered | read | failed`, and `delivered -> read`
- **AND** unknown states or reverse status downgrades such as `read -> delivered` fail validation with `ERR_VALIDATION`

### Requirement: Separate TransportSendResult discriminated union
The `AccountTransport` send contract MUST return a `TransportSendResult` discriminated union (`{ outcome: "written" }` | `{ outcome: "failed_prewrite", errorCode: ErrorCode }` | `{ outcome: "uncertain", errorCode: ErrorCode }`) distinct from the 11-state broker outbox status enum.

#### Scenario: Pre-write transport rejection carries explicit ErrorCode
- **WHEN** a transport rejects a media send before writing to the socket due to a SHA-256 mismatch
- **THEN** the RPC response conforms to `{ outcome: "failed_prewrite", errorCode: "ERR_MEDIA_INVALID" }`

### Requirement: Mandate DTO and TokenScope to tool mapping
The `Mandate` DTO MUST define `id`, `version`, `accountId`, `tokenIds[]`, `aliasIds[]`, `actions[]`, `budgetTotal`, `budgetRemaining`, `expiresAt`, `revokedAt`, `approvalMode` (`"required" | "auto"`), nullable `rateLimit` (`count` `1..10000`, `periodSeconds` `60..7776000`), and lifecycle indicators (`rateUsedInWindow: number | null`, `expiringSoon`, `lowBudget`); `TokenScope` MUST map deterministically to the 12 MCP tools.

#### Scenario: TokenScope enum maps all 12 MCP tools explicitly
- **WHEN** a token's `scopes[]` are evaluated against the scope registry
- **THEN** `read` grants `wa_accounts_list`, `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, and `wa_outbox_status`; `mandates:read` grants `wa_mandates_list`; `send:text` grants `wa_send_text`; `send:media` grants `wa_send_media`; `send:menu` grants `wa_menu_reply`; `media:stage` grants `wa_media_stage`; `media:download` grants `wa_media_download`; and `outbox:cancel` grants `wa_outbox_cancel`

#### Scenario: Mandate rateLimit enforces lower and upper bounds and edge-safe lifecycle signals
- **WHEN** a `Mandate` DTO specifies `rateLimit` with `periodSeconds < 60`, `periodSeconds > 7776000` (90 days), or `count > 10000`
- **THEN** schema validation fails with `ERR_VALIDATION`
- **AND** valid `Mandate` DTOs expose `rateUsedInWindow: number | null` (`null` when `rateLimit` is `null`), `expiringSoon: false` for already-expired mandates, and `lowBudget` safely handling nullable `budgetTotal`

### Requirement: Send preflight check contract
`WaMandatesListInputSchema`/`WaMandatesListOutputSchema` MUST add optional strict `check`: input `{ aliasId, action: send:text|send:media|send:menu, mandateId? }` with no payload fields; output `{ decision: queued|pending_approval|denied, authPath?, approvalReason?, errorCode? }`. `GET /v1/mandates` carries optional `checkAliasId`, `checkAction`, `checkMandateId` query parameters; omitting them keeps existing responses.

#### Scenario: Strict check schemas reject payload, unknown fields, and undeclared outcomes
- **WHEN** a caller sends `text`, `caption`, an undeclared decision, an unknown auth path or error code, or another extra key inside `check`
- **THEN** validation fails closed with `ERR_VALIDATION` while a valid check request and output round-trip unchanged

#### Scenario: Agent HTTP mandates route carries check as optional query parameters
- **WHEN** `mcp-server` forwards a `wa_mandates_list` check to the broker
- **THEN** `GET /v1/mandates` receives optional `checkAliasId`, `checkAction`, and `checkMandateId` query parameters alongside `accountId`, and a request without them returns the backward-compatible response with no `check` field

### Requirement: Transport RPC framing and HMAC handshake contract
`core-contracts` MUST define the Transport RPC protocol using length-prefixed JSON control frames capped at 1 MiB, 64 KiB chunked binary `blobStream` frames, an HMAC-SHA256 challenge-response handshake using each slot's unique secret, and typed command and server-push event DTOs.

#### Scenario: Oversized Transport RPC control frame is rejected
- **WHEN** a Transport RPC frame header declares a control frame larger than 1 MiB
- **THEN** frame decoding fails closed with `ERR_PAYLOAD_TOO_LARGE` before allocating the full buffer

#### Scenario: Transport RPC enumerates all control commands and push events
- **WHEN** broker and transport worker serialize RPC messages from `core-contracts`
- **THEN** commands cover `connect`, `disconnect`, `linkQr`, `linkPairingCode`, `sendText`, `sendMedia`, `sendMenuReply`, `downloadMedia`, `queryOutboxSeen`, `tombstoneOutbox`, and `wipeAuth`, and push events cover `qr`, `pairingCode`, `inboundMessage`, `receipt`, and `disconnect`

### Requirement: Broker Agent HTTP API v1 path contracts
`core-contracts` MUST define the canonical Broker Agent HTTP API v1 endpoint paths and request/response DTOs shared between `apps/broker` and `apps/mcp-server`.

#### Scenario: Agent HTTP API paths cover introspection and all 12 tools
- **WHEN** `mcp-server` or `broker` binds Agent HTTP API routes from `core-contracts`
- **THEN** the contract defines `POST /v1/token/introspect`, `GET /v1/accounts`, `GET /v1/aliases`, `GET /v1/messages`, `POST /v1/messages/wait`, `POST /v1/send/text`, `POST /v1/send/media`, `POST /v1/send/menu-reply`, `GET /v1/outbox/:id`, `POST /v1/outbox/:id/cancel`, `GET /v1/mandates`, `POST /v1/media/stage`, and `POST /v1/media/download`

### Requirement: Pluggable AccountTransport interface without shared paths
The `AccountTransport` interface SHALL expose transport-agnostic operations using `TransportSendResult`, broker-generated `messageId`, and RPC media streaming (`blobStream`, `sha256`, `mimeType`, `fileName`) without importing Baileys types or accepting shared host filesystem paths.

#### Scenario: Media send DTO excludes shared filesystem paths
- **WHEN** a transport media send payload is validated against the `AccountTransport` contract
- **THEN** it accepts `blobStream`, `sha256`, `mimeType`, and `fileName` and rejects any undeclared `filePath` field with `ERR_VALIDATION`

### Requirement: Complete untrusted inbound data framing and Unicode sanitization
Every inbound WhatsApp field exposed to the Agent Plane (message text, caption, `pushName`, group subject, group description, filenames, quoted messages, poll options, vCards, locations, reactions) MUST be wrapped with `untrusted: true`, stripped of bidi controls (U+202A–U+202E, U+2066–U+2069, U+200E–U+200F, U+061C), zero-width chars (U+200B–U+200D, U+FEFF), and Unicode tags (U+E0000–U+E007F), NFKC-normalized, and length-capped with `truncated: true`.

#### Scenario: Hidden prompt-injection controls are stripped and oversized text capped
- **WHEN** an inbound `pushName` or group description contains bidi overrides, zero-width joiners, Unicode tags, and exceeds the per-field limit
- **THEN** all stripped controls are removed, NFKC normalization is applied, the value is truncated to the cap with `truncated: true`, and `untrusted: true` is preserved

### Requirement: Acyclic zero-infrastructure workspace dependency boundary
The `core-contracts` package MUST NOT declare workspace or package dependencies on `durable-store`, `transport-baileys`, `baileys`, or `@modelcontextprotocol/sdk`.

#### Scenario: Workspace dependency graph check passes
- **WHEN** workspace manifests and imports for `core-contracts` are verified
- **THEN** `core-contracts` has zero direct or transitive dependencies on storage, transport, or MCP runtime packages

### Requirement: Alias-scoped token introspection and gateway capability advertisement
`TokenIntrospectResponseSchema` and `WaAccountsListOutputSchema` MUST expose nullable non-empty (`min(1)`) `readAliasIds` and `identityAliasIds` arrays (rejecting empty `[]`), and `WaAccountsListOutputSchema` MUST expose `gatewayCapabilities` listing all V1.1 capability flags so downstream SDKs can inspect their own token scoping and fail closed at startup.

#### Scenario: Empty readAliasIds or identityAliasIds arrays fail validation while null succeeds
- **WHEN** `TokenIntrospectResponseSchema` or `WaAccountsListOutputSchema` validates `readAliasIds: []` or `identityAliasIds: []`
- **THEN** validation fails with `ERR_VALIDATION`
- **AND** `readAliasIds: ["als_group1"]`, `identityAliasIds: ["als_user1"]`, or `null` validate cleanly under `z.strictObject`

#### Scenario: Accounts list exposes gatewayCapabilities alongside caller token scoping
- **WHEN** `WaAccountsListOutputSchema` validates a V1.1 broker response
- **THEN** it includes `readAliasIds`, `identityAliasIds`, and `gatewayCapabilities` containing `read_alias_scoping`, `participant_alias_id`, `message_origin`, `quoted_message_id`, `wait_alias_filter`, `cursor_gap_signal`, `rolling_rate_mandates`, and `account_alias_idempotency`

### Requirement: Enriched agent message, alias, and transport inbound contracts
`AgentMessageSchema` MUST expose `origin` (`"device" | "gateway"`), optional `participantAliasId`, and optional `quotedMessageId` without raw JIDs; owner `AliasSchema` MUST expose `altJids` while `AgentAliasSchema` omits all JIDs; `TransportInboundMessageEventPayloadSchema` MUST accept optional `remoteJidAlt`, `participantAltJid`, and `quotedMessageId`.

#### Scenario: AgentMessageSchema includes origin, participantAliasId, and quotedMessageId without raw JIDs
- **WHEN** a group message payload includes `origin: "device"`, `participantAliasId: "als_member1"`, and `quotedMessageId: "3EB0AABBCC"`
- **THEN** `AgentMessageSchema` accepts the payload and rejects undeclared fields such as `participantJid` or `remoteJid` with `ERR_VALIDATION`

#### Scenario: Transport inbound event carries remoteJidAlt, participantAltJid, and quotedMessageId
- **WHEN** a transport worker emits an `inboundMessage` push event containing `remoteJidAlt`, `participantAltJid`, and `quotedMessageId`
- **THEN** `TransportInboundMessageEventPayloadSchema` validates the event strictly and preserves those fields for broker-side unification

### Requirement: Multi-alias message filters, cursor gap signal, and send messageId
`WaMessagesListInputSchema` and `WaMessagesWaitInputSchema` MUST accept optional `aliasIds` (1 to 64 non-empty strings) using pure `z.strictObject` without `.refine`, rejecting simultaneous `aliasId` and `aliasIds` via validation helper with `ERR_VALIDATION`; list and wait outputs MUST include `cursorExpired: boolean` with `nextCursor`/`cursor` advanced past the pruned watermark when expired; send outputs MUST allow optional `messageId`.

#### Scenario: Passing both aliasId and aliasIds fails validation while JSON Schema stays strict
- **WHEN** a caller supplies both `aliasId` and `aliasIds` to `wa_messages_list` or `wa_messages_wait`
- **THEN** validation fails with `ERR_VALIDATION`
- **AND** exporting both schemas to JSON Schema still produces `additionalProperties: false` without combinator errors

#### Scenario: Expired cursor responses advance cursor past pruned watermark and sends expose messageId
- **WHEN** `WaMessagesListOutputSchema` or `WaMessagesWaitOutputSchema` reports `cursorExpired: true`
- **THEN** the returned `nextCursor` or `cursor` advances to at least the pruned watermark so subsequent calls do not hot-loop
- **AND** `wa_send_text`, `wa_send_media`, and `wa_menu_reply` accept optional `messageId` in the same namespace returned by `wa_outbox_status`

### Requirement: AccountRoleSchema and account role metadata
`core-contracts` MUST define pure `z.strictObject`-compatible `AccountRoleSchema` (`"bot" | "personal"`, defaulting to `"bot"` in normalization/store defaults) and expose `role` on `AccountSchema` and `AgentAccountSummarySchema` without leaking raw JIDs or adding combinators (`.transform`, `.pipe`, `.refine`).

#### Scenario: Account schemas accept bot and personal roles and reject unknown roles
- **WHEN** `AccountSchema` or `AgentAccountSummarySchema` validates an account payload with `role: "bot"` or `role: "personal"`
- **THEN** validation succeeds under `z.strictObject` and JSON Schema export emits `additionalProperties: false`
- **AND** supplying an undeclared role such as `"admin"` or extra keys fails with `ERR_VALIDATION`

#### Scenario: Omitted role defaults safely to bot in account normalization
- **WHEN** an account creation DTO omits `role`
- **THEN** the account role normalizer resolves `"bot"` without requiring Zod `.transform` or `.default` combinators that break pure strict JSON Schema export

### Requirement: Owner group creation RPC and known-chat discovery DTOs
`core-contracts` MUST define pure `z.strictObject` schemas for the `createGroup` Transport RPC command (`subject`, optional participant JIDs/E.164, returning canonical group JID and metadata), Owner `group create` DTOs (including auto-registered alias metadata), and Owner-only `listKnownChats` discovery DTOs, while keeping Agent Plane MCP strictly at 12 tools (no `wa_group_create`).

#### Scenario: createGroup Transport RPC and Owner DTOs validate strictly
- **WHEN** a caller validates a `createGroup` command with `subject: "Household Savings"`, optional participants `["+15550101001"]`, and alias metadata `{ alias: "alias_savings_group", displayName: "Household Savings" }`
- **THEN** the `z.strictObject` DTOs validate cleanly and return canonical group JID (`120363000000000001@g.us`) and group metadata strictly on Transport/Owner schemas
- **AND** `MCP_TOOL_NAMES` and `TOKEN_SCOPE_TOOL_MAP` remain locked to the exact 12 Agent Plane tools with zero `wa_group_create` tool

#### Scenario: Owner listKnownChats DTO remains strictly Owner Plane
- **WHEN** the broker serializes synced known chats (`jid`, `type`, `displayName`, `lastActivityAt`, optional `registeredAliasId`) using the Owner `listKnownChats` DTO
- **THEN** the DTO validates strictly on Owner Plane routes while Agent Plane schemas (`AgentAliasSchema`, `AgentMessageSchema`) continue to reject raw `jid` fields with `ERR_VALIDATION`

### Requirement: Structured untrusted menuOptions on AgentMessageSchema
`AgentMessageSchema` and `TransportInboundMessageEventPayloadSchema` MUST support optional structured `menuOptions` (`menuKind`: `"buttons" | "list" | "native_flow"`, bounded option list with sanitized `id`, `label`, optional `description`, and optional `expiresAtHint`) framed with `untrusted: true`, Unicode-sanitized, and free of raw JIDs.

#### Scenario: Structured menuOptions validates under z.strictObject with untrusted framing
- **WHEN** an inbound message from `alias_telecom_bot` carries `menuOptions` with `menuKind: "native_flow"`, `untrusted: true`, options `[{ id: "opt_balance", label: { untrusted: true, value: "Check Balance", truncated: false }, description: { untrusted: true, value: "View current plan", truncated: false } }]`, and optional `expiresAtHint`
- **THEN** `AgentMessageSchema` validates the payload cleanly with `additionalProperties: false` and strips hidden bidi/zero-width/Unicode-tag controls from `label` and `description`
- **AND** injecting an undeclared `rawJid` field inside `menuOptions` fails with `ERR_VALIDATION`

### Requirement: Additive V1.2 gateway capability flags
`core-contracts` MUST extend the `gatewayCapabilities` enum with three additive V1.2 flags (`owner_group_create`, `structured_menu_options`, `account_role_metadata`) alongside all eight V1.1 flags while preserving `MCP_TOOL_NAMES` at exactly 12 tools and pure JSON Schema export (`additionalProperties: false`).

#### Scenario: WaAccountsListOutputSchema validates all V1.1 and V1.2 gatewayCapabilities flags
- **WHEN** `WaAccountsListOutputSchema` validates a V1.2 broker response containing all eight V1.1 flags plus `owner_group_create`, `structured_menu_options`, and `account_role_metadata`
- **THEN** schema validation succeeds cleanly and JSON Schema export preserves `additionalProperties: false` without expanding `MCP_TOOL_NAMES` beyond 12 tools
