# Core Contracts (`@wa-mcp-gateway/core-contracts`)

`@wa-mcp-gateway/core-contracts` defines the shared pure Zod v4 (`4.6.7`) contracts, canonical error registry, 11-state outbox contract, untrusted-data sanitization envelope, Transport RPC protocol, Broker Agent HTTP API v1 paths, and the pluggable `AccountTransport` interface.

It has **zero** runtime dependencies outside `zod` (no `durable-store`, `transport-baileys`, `baileys`, or `@modelcontextprotocol/sdk`).

## 1. Pure Strict Zod v4 Schemas & E.164 / JID Helpers

- Every shared domain, RPC, and MCP tool schema is constructed with pure `z.strictObject(...)` primitives without `.transform`, `.pipe`, or `.refine`, so Zod v4 `z.toJSONSchema(schema)` emits `additionalProperties: false` and rejects undeclared keys (such as `rawJid`) with `ERR_VALIDATION`.
- **E.164 validation & normalization**: `E164_REGEX` (`^\+?[1-9]\d{6,14}$`) validates 7–15 digit phone numbers with optional leading `+`. `normalizeE164Digits()` strips any leading `+` and throws `GatewayError('ERR_VALIDATION')` on invalid inputs.
- **JID normalization**: `normalizeJid()` strips `:N` device suffixes and lowercases domains across PN (`<pn>@s.whatsapp.net`), LID (`<lid>@lid`), and group (`<id>@g.us`) JIDs. `isSelfChatJid()` compares normalized candidates against both PN and LID self identities.
- **RFC 8785 Canonical JSON**: `canonicalJson()` and `canonicalSha256Hex()` serialize JSON deterministically (UTF-16 key ordering, `-0` -> `0`, finite numbers only) for step-up operation binding (`opHash = sha256(op + "\n" + canonicalJson(params))`) and idempotency payload hashing.

### Curated 12 MCP Tools & `TokenScope` Mapping

The Agent Plane MCP surface remains **strictly locked at 12 tools** across V1, V1.1, V1.2, and V1.3:

| `TokenScope` | Granted MCP Tools |
| --- | --- |
| `read` | `wa_accounts_list`, `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, `wa_outbox_status` |
| `mandates:read` | `wa_mandates_list` |
| `send:text` | `wa_send_text` |
| `send:media` | `wa_send_media` |
| `send:menu` | `wa_menu_reply` |
| `media:stage` | `wa_media_stage` |
| `media:download` | `wa_media_download` |
| `outbox:cancel` | `wa_outbox_cancel` |

Read-tainting scopes (fail-closed taint at token issuance): `read`, `media:download`.

## 2. Canonical Error Code Registry (33 Codes)

All gateway boundaries emit `{ code, message, retryable, details? }` via `GatewayError.toEnvelope()` without leaking stack traces or secrets. V1.3 adds 4 error codes (`ERR_ELEVATION_EXPIRED`, `ERR_ELEVATION_REVOKED`, `ERR_ELEVATION_BUDGET_EXCEEDED`, `ERR_STEP_UP_ASSURANCE_TOO_LOW`):

| ErrorCode | HTTP Status | Retryable |
| --- | ---: | :---: |
| `ERR_VALIDATION` | 400 | `false` |
| `ERR_MEDIA_INVALID` | 400 | `false` |
| `ERR_UNAUTHORIZED` | 401 | `false` |
| `ERR_FORBIDDEN` | 403 | `false` |
| `ERR_POLICY_DENIED` | 403 | `false` |
| `ERR_FORBIDDEN_SELF_CHAT` | 403 | `false` |
| `ERR_MANDATE_EXPIRED` | 403 | `false` |
| `ERR_MANDATE_REVOKED` | 403 | `false` |
| `ERR_MANDATE_BUDGET_EXCEEDED` | 403 | `false` |
| `ERR_ELEVATION_EXPIRED` | 403 | `false` |
| `ERR_ELEVATION_REVOKED` | 403 | `false` |
| `ERR_ELEVATION_BUDGET_EXCEEDED` | 403 | `false` |
| `ERR_APPROVAL_REQUIRED` | 403 | `false` |
| `ERR_STEP_UP_REQUIRED` | 403 | `false` |
| `ERR_STEP_UP_INVALID` | 403 | `false` |
| `ERR_STEP_UP_ASSURANCE_TOO_LOW` | 403 | `false` |
| `ERR_NOT_FOUND` | 404 | `false` |
| `ERR_IDEMPOTENCY_CONFLICT` | 409 | `false` |
| `ERR_OUTBOX_DUPLICATE` | 409 | `false` |
| `ERR_OUTBOX_NOT_CANCELLABLE` | 409 | `false` |
| `ERR_OUTBOX_UNCERTAIN` | 409 | `false` |
| `ERR_SLOT_UNAVAILABLE` | 409 | `false` |
| `ERR_ACCOUNT_NOT_LINKED` | 409 | `false` |
| `ERR_STEP_UP_NOT_ENROLLED` | 412 | `false` |
| `ERR_PAYLOAD_TOO_LARGE` | 413 | `false` |
| `ERR_SECRET_TRIPWIRE` | 422 | `false` |
| `ERR_MEDIA_TOO_LARGE` | 422 | `false` |
| `ERR_MEDIA_UPLOAD_FAILED` | 502 | `true` |
| `ERR_MEDIA_QUOTA_EXCEEDED` | 429 | `false` |
| `ERR_RATE_LIMITED` | 429 | `true` |
| `ERR_UNSUPPORTED_OPERATION` | 501 | `false` |
| `ERR_SLOT_OFFLINE` | 503 | `true` |
| `ERR_TRANSPORT_DISCONNECTED` | 503 | `true` |

### Additive Capabilities & Domain Contracts (V1.1 – V1.3, 12-Tool Surface Preserved)

All V1.1, V1.2, and V1.3 extensions are additive, pull-only, domain-agnostic, and built with pure `z.strictObject` (`additionalProperties: false`, zero `.refine`/`.transform`):

- **Gateway Capabilities (`GATEWAY_CAPABILITIES` — 17 total)**:
  - **V1.1 (8 — `GATEWAY_V1_1_CAPABILITIES`)**: `read_alias_scoping`, `participant_alias_id`, `message_origin`, `quoted_message_id`, `wait_alias_filter`, `cursor_gap_signal`, `rolling_rate_mandates`, `account_alias_idempotency`.
  - **V1.2 (3 — `GATEWAY_V1_2_CAPABILITIES`)**: `owner_group_create`, `structured_menu_options`, `account_role_metadata`.
  - **V1.3 (6 — `GATEWAY_V1_3_CAPABILITIES`)**: `permission_tiers`, `chat_blacklists`, `read_all_except_blacklist`, `passkey_stepup_acr`, `batch_stepup`, `jit_elevation_grants`.
  - Advertised via `WaAccountsListOutputSchema.gatewayCapabilities`.
- **Step-up challenge request**: `POST /owner/stepup/challenges` (alias `/owner/stepup/challenge`) accepts an optional boolean `notifyOwner` (default `false`). When `true`, the broker is configured for approval notices and the challenge is a passkey challenge in `factor` mode, the broker sends the approval link to the owner's WhatsApp and the response carries `ownerNotified: true | false`; the field is absent when `notifyOwner` was not `true`. The body is strict: callers cannot send a URL or message text.
- **V1.1 Agent-Mesh Additions**:
  - `readAliasIds` and `identityAliasIds` (nullable non-empty arrays, rejecting `[]`) on `WaAccountsListOutputSchema` and `TokenIntrospectResponseSchema` (`principalId` on introspection).
  - DM-only `altJids: string[]` on `AliasSchema` (`AgentAliasSchema` omits all JIDs); `remoteJidAlt`, `participantAltJid`, and format-validated `quotedMessageId` (`^[A-Za-z0-9_-]{8,64}$`) on `TransportInboundMessageEventPayloadSchema`.
  - `AgentMessageSchema` adds `origin: "device" | "gateway"`, optional `participantAliasId`, optional `quotedMessageId`, and V1.2 `menuOptions`.
  - In full mode `WaMessagesListInput` accepts `order: 'backward'` or `search` (a literal phrase up to 256 characters). `AgentMessage.history` marks imported rows. `AgentAlias.untrustedName` carries an optional `UntrustedText` envelope.
  - `WaMessagesList*` / `WaMessagesWait*` accept `aliasIds` (`1..64`) and return `cursorExpired: boolean`.
  - `MandateSchema` exposes `rateLimit`, `rateUsedInWindow`, `expiringSoon`, and `lowBudget` (90-day TTL cap).
  - Principal-scoped idempotency `(principalId, accountId, aliasId, toolName, idempotencyKey)` surviving `--replaces` rotation.
- **V1.3 Permission Hierarchy, Blacklists, Tiers, Elevation Grants, Passkeys & Batch Contracts**:
  - **`AccountReadMode` (`AccountReadModeSchema`)**: `'whitelist' | 'all_except_blacklist' | 'full'` (default `'whitelist'`), plus `allowUnresolvedLidAutoAlias?: boolean` and `autoAliasState?: AutoAliasState` (`{ enabled, disabledReason: 'missing_self_identity' | 'cap_reached' | null, autoAliasCount, autoAliasCap }`) on `AccountSchema`.
  - **Additive `AgentAlias.source` & `wa_aliases_list` Pagination**: `AliasSchema` and `AgentAliasSchema` expose additive `source?: 'owner' | 'auto'` (`AliasSourceSchema`). `WaAliasesListInputSchema` adds optional `limit` (`1..500`, `MAX_AUTO_ALIASES_PER_ACCOUNT`) and opaque `cursor`; `WaAliasesListOutputSchema` adds optional `nextCursor: string | null`.
  - **`PermissionTier` (`PermissionTierSchema`)**: `'L0' | 'L1' | 'L2' | 'L3' | 'L4'` with `PERMISSION_TIER_RANK` and `resolvePermissionTierRank()` (legacy `null` ranks as `L3` = `3`). Exposed via `TokenIntrospectResponseSchema.permissionTier`.
  - **`ChatBlacklistEntry` (`ChatBlacklistEntrySchema`)**: `{ id, accountId, tokenId, aliasId, jids, scope: 'read' | 'write' | 'both', reason, createdAt, revokedAt }` (Owner Plane only; never exposed to agents).
  - **`ElevationGrant` & `wa_mandates_list.elevations`**:
    - Owner `ElevationGrantSchema`: `{ id, accountId, tokenId, actions, targetMode: 'whitelist' | 'all_except_blacklist', aliasIds, budgetTotal (1..100), budgetRemaining, rateLimit ({ count: 1..1000, periodSeconds: 60..3600 } | null), approvalMode, approverAcr, reason, expiresAt, revokedAt, createdAt }` (`ELEVATION_ACTIONS = ['send:text', 'send:menu', 'send:media']`, TTL `300..3600s`).
    - Agent `WaMandatesListOutputSchema` adds optional `elevations?: AgentElevationSummary[]` (opaque alias IDs, remaining budget, rate limit/window usage, actions, expiry — zero raw JIDs).
  - **Payload-Free Advisory Send Preflight (`wa_mandates_list.check`)**: `WaMandatesListInputSchema` adds optional strict `check: { aliasId, action: 'send:text' | 'send:media' | 'send:menu', mandateId? }` (no message payload fields), and `WaMandatesListOutputSchema` adds optional strict `check: { decision: 'queued' | 'pending_approval' | 'denied', authPath?: 'open' | 'mandate' | 'elevation' | 'policy', approvalReason?: OutboxApprovalReason, errorCode?: ErrorCode }`. `GET /v1/mandates` carries the check as optional `checkAliasId`, `checkAction`, and `checkMandateId` query parameters alongside `accountId`; omitting them preserves the existing response shape.
  - **`StepUpAcr` & WebAuthn Contracts (26 `STEP_UP_GATED_OPS`, including `blacklist:purge`, `chat:backfill`, `chat:backfill-all`, and `token:update_ceiling`)**: `StepUpAcrSchema` (`'mfa' | 'phishing_resistant'`), `StepUpFactorTypeSchema` (`'totp' | 'passphrase' | 'passkey'`), `WebAuthnCoseAlgorithmSchema` (`-7 | -8 | -257`), `WebAuthnAssertionSchema`, `WebAuthnPopAssertionSchema`, `WebAuthnPasskeyEnrollPayloadSchema`, and `OwnerStepUpCredentialSchema` (`{ challengeId, code?, passphrase?, webAuthnAssertion? }`). `wa-mcp-gateway` provides the backend WebAuthn protocol and CLI two-phase hand-off; browser WebAuthn enrollment/approval UI pages are hosted by the companion `control-center` Web UI on an origin explicitly allowlisted via `WA_OWNER_BRIDGE_ALLOWED_ORIGINS`.
  - **Account Write Axes & Token Write Ceiling**: `AccountWriteScopeSchema` (`'none' | 'mandate' | 'known_chats'`, default `'mandate'`), `AccountOpenApprovalSchema` (`'required' | 'elevation' | 'auto'`, default `'required'`), `AccountMediaApprovalSchema` (`'required' | 'auto'`, default `'required'`), the strict `AccountSendQuotaSchema` (optional positive-integer `perMinute`, `perHour`, `perDay`, `distinctRecipientsPerDay`; default `{}`), and `TokenWriteCeilingSchema` (`'mandate' | 'known_chats'`, default `'mandate'`) are additive optional fields on `AccountSchema` and `OwnerAccountUpdateBodySchema` (the token issue/ceiling bodies live in the broker and reuse `TokenWriteCeilingSchema`). Matching `normalize*` helpers supply the narrow defaults for missing or `null` values and reject anything else with `ERR_VALIDATION`. `ACCOUNT_PRESETS` (`read-only`, `allowlist`, `elevated`, `open-supervised`, `open`) and `PRESET_DEFAULT_SEND_QUOTA` (`{ perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`) are constants only — preset names are never stored on an account. `AgentAccountSummarySchema`, `TokenIntrospectResponseSchema`, and the 12-tool `MCP_TOOL_NAMES` surface are unchanged, so agents never see the axes.
  - **`BatchStepUp` (`OwnerBatchStepUpBodySchema`)**: `{ batchId?, operations: BatchStepUpOperation[] (1..8), revealTokens?, stepUp? }` with `BATCH_STEP_UP_ALLOWED_OPS` (10 ops: `alias:add`, `alias:update`, `blacklist:add`, `policy:set`, `token:issue`, `mandate:create`, `mandate:renew`, `elevation:grant`, `outbox:approve`, `outbox:send`). `outbox:send` params are `{ action: 'send:text', accountId, aliasId, recipientJid, tokenId, idempotencyKey, text }` or `{ action: 'send:media', accountId, aliasId, recipientJid, tokenId, idempotencyKey, mediaRef, mediaSha256, mimeType, fileName, caption? }`.

### Strict Pull-Only, Domain-Agnostic Boundary

`wa-mcp-gateway` intentionally excludes webhooks, push callbacks, routing tables, and domain-specific schemas. Downstream agent meshes poll via `wa_messages_wait` / `wa_messages_list`, verify `gatewayCapabilities` from `wa_accounts_list` at startup, and keep all domain logic outside the gateway.

## 3. Eleven-State Outbox Contract & `TransportSendResult`

States (`OUTBOX_STATUSES`): `pending_approval`, `queued`, `claimed`, `dispatched`, `server_ack`, `delivered`, `read`, `failed_prewrite`, `failed`, `uncertain`, `cancelled`.

### Allowed Transition Matrix (`ALLOWED_OUTBOX_TRANSITIONS`)

| From State | Allowed Next States |
| --- | --- |
| `pending_approval` | `queued`, `cancelled` |
| `queued` | `claimed`, `cancelled` |
| `claimed` | `dispatched`, `failed_prewrite`, `uncertain`, `server_ack`, `delivered`, `read`, `failed`, `cancelled` |
| `dispatched` | `server_ack`, `delivered`, `read`, `failed`, `uncertain` |
| `failed_prewrite` | `server_ack`, `delivered`, `read` *(emits misclassification alert)* |
| `uncertain` | `server_ack`, `delivered`, `read`, `failed` |
| `server_ack` | `delivered`, `read`, `failed` |
| `delivered` | `read` |
| `read`, `failed`, `cancelled` | *(terminal — none)* |

Unknown states or reverse downgrades (e.g. `read -> delivered`) fail `assertOutboxTransition()` with `ERR_VALIDATION`.

### `TransportSendResult` (Separate from Outbox Status)

- `{ outcome: "written" }`
- `{ outcome: "failed_prewrite", errorCode: ErrorCode }`
- `{ outcome: "uncertain", errorCode: ErrorCode }`

## 4. Untrusted Inbound Data Framing & Unicode Sanitization

`sanitizeUntrustedText()` and `sanitizeUntrustedInboundFields()` enforce:
1. Removal of bidi controls (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E–U+200F`, `U+061C`), zero-width characters (`U+200B–U+200D`, `U+FEFF`, `U+2060`), and Unicode Tag characters (`U+E0000–U+E007F`) before and after `NFKC` normalization.
2. Code-point-safe per-field truncation setting `truncated: true`.
3. Mandatory `untrusted: true` wrapping across all 11 inbound fields: `text` (4096), `caption` (2048), `pushName` (128), `groupSubject` (256), `groupDescription` (2048), `fileName` (255), `quotedMessage` (1024), `pollOptions` (256 each, max 20), `vcard` (2048), `locationName` (256), and `reaction` (32).

## 5. Transport RPC Protocol & Broker Agent HTTP API v1

### Transport RPC Framing & Auth
- **Frame header**: 5 bytes (`[uint8 frameType][uint32BE payloadLength]`): `0x01` JSON control frame (max `1 MiB` = `1,048,576` bytes), `0x02` binary `blobStream` chunk frame (max `64 KiB` = `65,536` payload bytes). Oversized control frame headers fail closed in `RpcFrameDecoder` with `ERR_PAYLOAD_TOO_LARGE` before buffer allocation.
- **Handshake**: HMAC-SHA256 challenge-response (`auth.challenge` -> `auth.response` -> `auth.result`) verified via `crypto.timingSafeEqual` against the slot's unique secret.
- **Commands (12)**: `connect`, `disconnect`, `linkQr`, `linkPairingCode`, `createGroup`, `sendText`, `sendMedia`, `sendMenuReply`, `downloadMedia`, `queryOutboxSeen`, `tombstoneOutbox`, `wipeAuth`.
- **Push events (6)**: `qr`, `pairingCode`, `connected`, `inboundMessage`, `receipt`, `disconnect`.

### Broker Agent HTTP API v1 Routes (`AGENT_API_V1_ROUTES`)
- `POST /v1/token/introspect`
- `GET /v1/accounts`
- `GET /v1/aliases`
- `GET /v1/messages`
- `POST /v1/messages/wait`
- `POST /v1/send/text`
- `POST /v1/send/media`
- `POST /v1/send/menu-reply`
- `GET /v1/outbox/:id`
- `POST /v1/outbox/:id/cancel`
- `GET /v1/mandates`
- `POST /v1/media/stage`
- `POST /v1/media/download`

## 6. `AccountTransport` Extension Contract

Alternative transports (e.g., `whatsmeow`, WAHA, Meta Cloud API in V2) implement `AccountTransport` from `packages/core-contracts/src/transport.ts`:

- **No shared host paths**: `sendMedia` accepts `{ blobStream, sha256, mimeType, fileName, sizeBytes, outboxId, messageId, recipientJid, caption?, jpegThumbnailBase64? }` and rejects undeclared `filePath` keys (`ERR_VALIDATION`).
- **Pre-write / uncertain discipline**: `sendText`, `sendMedia`, and `sendMenuReply` return `TransportSendResult`, must deduplicate `outboxId` and `messageId` durably before writing to the wire (`ERR_OUTBOX_DUPLICATE`), and must never auto-retry sends.
- **Recovery & wipe**: Implement `queryOutboxSeen`, `tombstoneOutbox`, and `wipeAuth` (disconnecting and wiping slot auth/seen state before acknowledgment).
- **Disconnect taxonomy (`classifyDisconnectCode`)**:
  - `515`: `reconnect_clean` (no owner alert)
  - `408`, `428`, `503`: `reconnect_backoff` (no owner alert)
  - `440`: `halt_alert` (owner alert, no automatic reconnect)
  - `403`, `411`, `500`, `unknown`: `halt_alert` (owner alert; linked accounts retry at a slow fixed interval, default 5 minutes, until reconnected; unlinked pairing attempts do not retry)
  - `401`: `halt_quarantine_unlink` (quarantine auth state, unlink account, owner alert)
