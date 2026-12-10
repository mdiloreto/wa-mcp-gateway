# MCP Server Spec Delta

## ADDED Requirements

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
