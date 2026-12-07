# Core Contracts (`@wa-mcp-gateway/core-contracts`)

`@wa-mcp-gateway/core-contracts` defines the shared pure Zod v4 (`4.6.7`) contracts, canonical error registry, 11-state outbox contract, untrusted-data sanitization envelope, Transport RPC protocol, Broker Agent HTTP API v1 paths, and the pluggable `AccountTransport` interface.

It has **zero** runtime dependencies outside `zod` (no `durable-store`, `transport-baileys`, `baileys`, or `@modelcontextprotocol/sdk`).

## 1. Pure Strict Zod v4 Schemas & E.164 / JID Helpers

- Every shared domain, RPC, and MCP tool schema is constructed with pure `z.strictObject(...)` primitives without `.transform`, `.pipe`, or `.refine`, so Zod v4 `z.toJSONSchema(schema)` emits `additionalProperties: false` and rejects undeclared keys (such as `rawJid`) with `ERR_VALIDATION`.
- **E.164 validation & normalization**: `E164_REGEX` (`^\+?[1-9]\d{6,14}$`) validates 7–15 digit phone numbers with optional leading `+`. `normalizeE164Digits()` strips any leading `+` and throws `GatewayError('ERR_VALIDATION')` on invalid inputs.
- **JID normalization**: `normalizeJid()` strips `:N` device suffixes and lowercases domains across PN (`<pn>@s.whatsapp.net`), LID (`<lid>@lid`), and group (`<id>@g.us`) JIDs. `isSelfChatJid()` compares normalized candidates against both PN and LID self identities.
- **RFC 8785 Canonical JSON**: `canonicalJson()` and `canonicalSha256Hex()` serialize JSON deterministically (UTF-16 key ordering, `-0` -> `0`, finite numbers only) for step-up operation binding and idempotency payload hashing.

### Curated 12 MCP Tools & `TokenScope` Mapping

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

## 2. Canonical Error Code Registry (28 Codes)

All gateway boundaries emit `{ code, message, retryable, details? }` via `GatewayError.toEnvelope()` without leaking stack traces or secrets.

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
| `ERR_APPROVAL_REQUIRED` | 403 | `false` |
| `ERR_STEP_UP_REQUIRED` | 403 | `false` |
| `ERR_STEP_UP_INVALID` | 403 | `false` |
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
| `ERR_MEDIA_QUOTA_EXCEEDED` | 429 | `false` |
| `ERR_RATE_LIMITED` | 429 | `true` |
| `ERR_UNSUPPORTED_OPERATION` | 501 | `false` |
| `ERR_SLOT_OFFLINE` | 503 | `true` |
| `ERR_TRANSPORT_DISCONNECTED` | 503 | `true` |

### V1.1 Additive Agent-Mesh Contracts (Exact 12-Tool Surface Preserved)

All V1.1 extensions are additive, pull-only, domain-agnostic, and built with pure `z.strictObject` (`additionalProperties: false`, zero `.refine`/`.transform`):

- **Capability advertisement & token scope introspection (`WaAccountsListOutputSchema`, `TokenIntrospectResponseSchema`)**:
  - `WaAccountsListOutputSchema` exposes `gatewayCapabilities` advertising all 8 V1.1 flags (`GATEWAY_V1_1_CAPABILITIES`): `read_alias_scoping`, `participant_alias_id`, `message_origin`, `quoted_message_id`, `wait_alias_filter`, `cursor_gap_signal`, `rolling_rate_mandates`, `account_alias_idempotency`.
  - Both schemas expose nullable non-empty (`min(1)`, rejecting `[]`) `readAliasIds` and `identityAliasIds` arrays (`TokenIntrospectResponseSchema` also exposes `principalId`).
- **LID/PN alias unification (`AliasSchema`, `TransportInboundMessageEventPayloadSchema`)**:
  - Owner `AliasSchema` exposes DM-only `altJids: string[]` (`AgentAliasSchema` continues to omit all JIDs).
  - `TransportInboundMessageEventPayloadSchema` carries optional `remoteJidAlt`, `participantAltJid`, and format-validated `quotedMessageId` (`QUOTED_MESSAGE_ID_REGEX`: `^[A-Za-z0-9_-]{8,64}$`).
- **Enriched agent messages (`AgentMessageSchema`)**:
  - Adds `origin: "device" | "gateway"`, optional scoped `participantAliasId`, and optional same-chat-verified `quotedMessageId` without exposing raw JIDs.
- **Multi-alias filtering & per-alias cursor gap signals (`WaMessagesList*`, `WaMessagesWait*`)**:
  - Inputs accept optional `aliasIds` (`1..64` IDs); passing both `aliasId` and `aliasIds` fails validation via `resolveRequestedAliasFilter` with `ERR_VALIDATION`.
  - Outputs include `cursorExpired: boolean`; when `true`, `nextCursor` / `cursor` advances past the pruned watermark to prevent hot-loops.
- **Rolling-rate mandates & lifecycle signals (`MandateSchema`)**:
  - `rateLimit: { count: 1..10000, periodSeconds: 60..7776000 } | null`, `rateUsedInWindow: number | null` (`null` when `rateLimit` is `null`), `expiringSoon: boolean` (`false` when already expired; threshold `7` days), and edge-safe `lowBudget: boolean` (`<= 10%` remaining). Create and renew cap `expiresAt` at `90` days (`MAX_MANDATE_TTL_DAYS = 90`).
- **Canonical send `messageId` & principal-scoped idempotency**:
  - `WaSendTextOutputSchema`, `WaSendMediaOutputSchema`, and `WaMenuReplyOutputSchema` expose optional `messageId` (matching `wa_outbox_status`) once claimed or dispatched.
  - Idempotency is keyed by `(principalId, accountId, aliasId, toolName, idempotencyKey)` (`aliasId = ""` for non-alias tools), surviving `--replaces` token rotation while keeping distinct principals isolated.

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
- **Commands (11)**: `connect`, `disconnect`, `linkQr`, `linkPairingCode`, `sendText`, `sendMedia`, `sendMenuReply`, `downloadMedia`, `queryOutboxSeen`, `tombstoneOutbox`, `wipeAuth`.
- **Push events (5)**: `qr`, `pairingCode`, `inboundMessage`, `receipt`, `disconnect`.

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
