# Core Contracts Spec Delta

## MODIFIED Requirements

### Requirement: Canonical error code registry with HTTP status and retryability
All gateway boundaries SHALL emit a structured error envelope (`code`, `message`, `retryable`, optional redacted `details`) whose `code` belongs to the canonical `ErrorCode` enum with fixed HTTP status and `retryable` mappings and zero secret or stack-trace leakage.

#### Scenario: Every canonical error code maps deterministically to HTTP status and retryable
- **WHEN** any module constructs an error from `ErrorCode`
- **THEN** the registry maps `ERR_VALIDATION` (`400`, `false`), `ERR_MEDIA_INVALID` (`400`, `false`), `ERR_UNAUTHORIZED` (`401`, `false`), `ERR_FORBIDDEN` (`403`, `false`), `ERR_POLICY_DENIED` (`403`, `false`), `ERR_FORBIDDEN_SELF_CHAT` (`403`, `false`), `ERR_MANDATE_EXPIRED` (`403`, `false`), `ERR_MANDATE_REVOKED` (`403`, `false`), `ERR_MANDATE_BUDGET_EXCEEDED` (`403`, `false`), `ERR_APPROVAL_REQUIRED` (`403`, `false`), `ERR_STEP_UP_REQUIRED` (`403`, `false`), `ERR_STEP_UP_INVALID` (`403`, `false`), `ERR_NOT_FOUND` (`404`, `false`), `ERR_IDEMPOTENCY_CONFLICT` (`409`, `false`), `ERR_OUTBOX_DUPLICATE` (`409`, `false`), `ERR_OUTBOX_NOT_CANCELLABLE` (`409`, `false`), `ERR_OUTBOX_UNCERTAIN` (`409`, `false`), `ERR_SLOT_UNAVAILABLE` (`409`, `false`), `ERR_ACCOUNT_NOT_LINKED` (`409`, `false`), `ERR_STEP_UP_NOT_ENROLLED` (`412`, `false`), `ERR_PAYLOAD_TOO_LARGE` (`413`, `false`), `ERR_SECRET_TRIPWIRE` (`422`, `false`), `ERR_MEDIA_TOO_LARGE` (`422`, `false`), `ERR_MEDIA_QUOTA_EXCEEDED` (`429`, `false`), `ERR_RATE_LIMITED` (`429`, `true`), `ERR_UNSUPPORTED_OPERATION` (`501`, `false`), `ERR_SLOT_OFFLINE` (`503`, `true`), and `ERR_TRANSPORT_DISCONNECTED` (`503`, `true`)

### Requirement: Mandate DTO and TokenScope to tool mapping
The `Mandate` DTO MUST define `id`, `version`, `accountId`, `tokenIds[]`, `aliasIds[]`, `actions[]`, `budgetTotal`, `budgetRemaining`, `expiresAt`, `revokedAt`, `approvalMode` (`"required" | "auto"`), nullable `rateLimit` (`count` `1..10000`, `periodSeconds` `60..7776000`), and lifecycle indicators (`rateUsedInWindow: number | null`, `expiringSoon`, `lowBudget`); `TokenScope` MUST map deterministically to the 12 MCP tools.

#### Scenario: TokenScope enum maps all 12 MCP tools explicitly
- **WHEN** a token's `scopes[]` are evaluated against the scope registry
- **THEN** `read` grants `wa_accounts_list`, `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, and `wa_outbox_status`; `mandates:read` grants `wa_mandates_list`; `send:text` grants `wa_send_text`; `send:media` grants `wa_send_media`; `send:menu` grants `wa_menu_reply`; `media:stage` grants `wa_media_stage`; `media:download` grants `wa_media_download`; and `outbox:cancel` grants `wa_outbox_cancel`

#### Scenario: Mandate rateLimit enforces lower and upper bounds and edge-safe lifecycle signals
- **WHEN** a `Mandate` DTO specifies `rateLimit` with `periodSeconds < 60`, `periodSeconds > 7776000` (90 days), or `count > 10000`
- **THEN** schema validation fails with `ERR_VALIDATION`
- **AND** valid `Mandate` DTOs expose `rateUsedInWindow: number | null` (`null` when `rateLimit` is `null`), `expiringSoon: false` for already-expired mandates, and `lowBudget` safely handling nullable `budgetTotal`

## ADDED Requirements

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
