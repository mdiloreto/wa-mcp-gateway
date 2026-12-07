# Transport Baileys Specification

## Purpose

Implements the pluggable `AccountTransport` contract on `baileys@7.1.1` inside `apps/transport-worker` with explicit proxy routing, live WA Web version resolution via egress-proxy with pinned fallback, SQLite exclusive-lock atomic auth storage, `seenOutboxIds` deduplication, `relayMessage` pre-write classification, full disconnect taxonomy, server-push linking, auth wipe on unlink, and RPC media streaming.

## Requirements

### Requirement: Verified dual proxy plumbing and live WA Web version resolution
The Baileys socket MUST pass `HttpsProxyAgent` via `agent` (WebSocket) and Undici `ProxyAgent` via `fetchAgent` (native `fetch` media upload/download, whose redirects fail closed at `egress-proxy`), and MUST resolve the WhatsApp Web protocol `version` live via `fetchLatestWaWebVersion` (only `web.whatsapp.com/sw.js`, routed through `fetchAgent`/egress-proxy) with a pinned fallback and optional operator pin, without ever calling `fetchLatestBaileysVersion`.

#### Scenario: Startup and messaging perform zero non-WhatsApp fetches
- **WHEN** the worker initializes and connects to WhatsApp
- **THEN** it resolves the WA Web version live via `fetchLatestWaWebVersion` (`web.whatsapp.com/sw.js` through `fetchAgent`, falling back to the pinned version, or using an explicit `WA_VERSION` override) without ever contacting GitHub, and routes all WebSocket and media HTTP traffic through `agent` and `fetchAgent`

### Requirement: Hardened Baileys flags, zero auto-download, and thumbnail omission
The worker MUST configure `generateHighQualityLinkPreview: false` (without installing `link-preview-js`), `syncFullHistory: false`, `markOnlineOnConnect: false`, `emitOwnEvents: false`, zero automatic download of unapproved inbound media, and MUST omit native thumbnail addons (`sharp`/`jimp`) by passing precomputed `jpegThumbnail` or omitting thumbnails.

#### Scenario: Outbound URL and inbound media trigger zero unapproved fetches
- **WHEN** the worker sends text containing an external `https://` URL or receives an inbound image or PDF
- **THEN** it performs zero link-preview fetches and zero automatic CDN downloads until an authorized `downloadMedia` RPC arrives

### Requirement: SQLite exclusive-lock atomic auth store with parent-dir fsync
The worker MUST persist auth credentials and Signal keys on its dedicated auth volume using atomic write-temp-`fsync`-rename followed by parent-directory `fsync`, guarded by a SQLite lock file (`PRAGMA locking_mode=EXCLUSIVE` + `BEGIN IMMEDIATE` via built-in `node:sqlite`, zero native addons), and MUST NOT use `useMultiFileAuthState`.

#### Scenario: Second worker on same auth volume fails lock acquisition
- **WHEN** a second transport worker attempts to acquire the SQLite exclusive lock on an already-locked `auth-slot-k` volume
- **THEN** lock acquisition fails immediately and the second process exits without touching auth files

#### Scenario: Process death releases kernel lock while leaving auth intact
- **WHEN** a running transport worker is killed with `SIGKILL` mid-update
- **THEN** the kernel releases the SQLite exclusive lock automatically and the previous `fsync`'d credential state remains uncorrupted

### Requirement: Unbound slot idle mode and acknowledged auth wipe on unlink
An unbound slot worker MUST remain idle without opening a WhatsApp WebSocket connection, and upon receiving an authenticated `wipeAuth` RPC during `account unlink`, the worker MUST disconnect, wipe all auth credentials and `seenOutboxIds` state on `auth-slot-k`, `fsync` the parent directory, and return acknowledgment before the broker frees the slot.

#### Scenario: Unbound slot stays disconnected from WhatsApp
- **WHEN** `transport-slot-2` starts while no logical account is bound to `slot-2`
- **THEN** it authenticates to broker RPC and idles with zero outbound WhatsApp connection attempts

#### Scenario: Unlink wipes auth state before slot can be rebound
- **WHEN** the broker issues `wipeAuth` to `transport-slot-1`
- **THEN** the worker disconnects, removes all session keys and `seenOutboxIds` files on `auth-slot-1`, fsyncs the directory, and acknowledges completion

### Requirement: Durable seenOutboxIds deduplication and recovery RPCs
Before calling `relayMessage`, the worker MUST durably persist both `outboxId` and `messageId` in an `fsync`'d `seenOutboxIds` store on `auth-slot-k` (with 30-day GC), reject duplicate `outboxId` or `messageId` dispatches with `{ outcome: "failed_prewrite", errorCode: "ERR_OUTBOX_DUPLICATE" }`, never retry sends, and expose `queryOutboxSeen` and `tombstoneOutbox` RPCs for broker startup recovery.

#### Scenario: Duplicate outboxId or reused messageId rejected before stanza write
- **WHEN** a send RPC arrives carrying an `outboxId` or `messageId` already present in `seenOutboxIds`
- **THEN** the worker returns `{ outcome: "failed_prewrite", errorCode: "ERR_OUTBOX_DUPLICATE" }` without calling `relayMessage`

#### Scenario: Broker tombstones unseen claimed outboxId during recovery
- **WHEN** the broker calls `queryOutboxSeen(outboxId)` returning `false` and then `tombstoneOutbox(outboxId)`
- **THEN** the worker durably records `outboxId` as tombstoned so any subsequent dispatch of that ID is rejected

### Requirement: RelayMessage pre-write boundary and server-evidence receipts
The worker MUST construct messages with `generateWAMessage` and wrap `relayMessage` so errors thrown prior to `relayMessage`/`sendNode` stanza write return `{ outcome: "failed_prewrite", errorCode }` and post-write errors/timeouts return `{ outcome: "uncertain", errorCode }`; with `emitOwnEvents: false`, it MUST forward ONLY server-originated evidence (`messages.update` status ≥ `SERVER_ACK`, delivery/read receipts, server-pushed upserts, and server `ERROR` NACKs).

#### Scenario: Failure before sendNode stanza write returns failed_prewrite
- **WHEN** socket disconnection or USync/media failure occurs before `relayMessage` invokes `sendNode`
- **THEN** the worker returns `{ outcome: "failed_prewrite", errorCode: "ERR_TRANSPORT_DISCONNECTED" }`

#### Scenario: Local own-message event is never emitted as server ack
- **WHEN** `relayMessage` completes frame write without a server response yet
- **THEN** the worker returns `{ outcome: "written" }` and emits zero `server_ack` events until WhatsApp sends a server-originated `messages.update` or receipt

### Requirement: Complete disconnect taxonomy and 401 auth quarantine
The worker MUST classify close codes explicitly: `515` (`restart_required`) triggers automatic clean reconnect; `408`, `428`, and `503` trigger bounded backoff reconnect; `440` (`connection_replaced`) halts with an owner alert and no retry; `403`, `411`, `500`, and any unknown code halt with an owner alert and, for a linked account, retry at a slow fixed interval; `401` (`logged_out`) halts reconnect, quarantines the auth state, and notifies the broker to mark the account unlinked.

#### Scenario: Code 503 triggers backoff while unknown code halts and alerts
- **WHEN** WhatsApp closes the socket with status `503`
- **THEN** the worker schedules a bounded backoff reconnect
- **AND** when WhatsApp closes with an unknown status code such as `499`, the worker halts automatic reconnect and emits an owner alert

#### Scenario: Halted linked account retries at a slow fixed interval
- **WHEN** a linked (registered) account closes with `403`, `411`, `500`, or an unknown code
- **THEN** the worker halts, emits an owner alert, and schedules one retry after the slow fixed interval (default 5 minutes), again after each further halt close, until the account reconnects
- **AND** a `440` close, or a halt close of an unregistered pairing attempt, schedules no retry

#### Scenario: Code 401 quarantines auth state and unlinks account
- **WHEN** WhatsApp closes the socket with status `401`
- **THEN** the worker halts reconnect, moves credentials into quarantine on `auth-slot-k`, and notifies the broker to mark the account unlinked

### Requirement: Server-push QR and digits-normalized E.164 pairing codes
The worker MUST stream rotating QR tokens via server-push RPC events without ever logging, auditing, or persisting QR bytes, and MUST support `requestPairingCode` only while connecting after stripping any leading `+` and verifying 7–15 digits.

#### Scenario: Pairing code strips plus and runs only while connecting
- **WHEN** the broker invokes `linkPairingCode` with `+15551234567` while the socket is connecting
- **THEN** the worker normalizes the input to `15551234567`, calls `requestPairingCode("15551234567")`, and pushes the pairing code to the broker without logging QR or pairing secrets

### Requirement: Authenticated slot RPC, streamed media, and best-effort menus
The worker MUST authenticate over `rpc-slot-k` via HMAC-SHA256 challenge-response using its per-slot secret, verify SHA-256 digests on RPC `blobStream` uploads (returning `{ outcome: "failed_prewrite", errorCode: "ERR_MEDIA_INVALID" }` on mismatch) using a size-capped `tmpfs` `/tmp` on read-only root, and handle interactive menu replies as best-effort returning `ERR_UNSUPPORTED_OPERATION` when unsupported.

#### Scenario: Media digest mismatch aborts before CDN upload
- **WHEN** streamed RPC media bytes fail SHA-256 verification against the declared digest
- **THEN** the worker aborts upload and returns `{ outcome: "failed_prewrite", errorCode: "ERR_MEDIA_INVALID" }`

### Requirement: Inbound alt-JID and format-validated quoted stanzaId extraction
Inbound message mapping MUST capture `remoteJidAlt` (`msg.key.remoteJidAlt`), `participantAltJid` (`msg.key.participantAlt`), and `quotedMessageId` (`contextInfo?.stanzaId`) on `TransportInboundMessageEvent`, validating `stanzaId` against `^[A-Za-z0-9_-]{8,64}$` and alt-JIDs against JID format (dropping invalid or absent values) while preserving untrusted sanitization and raw-JID containment.

#### Scenario: Group message maps valid participantJid and participantAltJid
- **WHEN** Baileys delivers a group `WAMessage` with `key.participant = "1234567890:2@lid"` and `key.participantAlt = "5491112345678:1@s.whatsapp.net"`
- **THEN** the emitted `inboundMessage` event includes both `participantJid` and `participantAltJid` for broker-side LID/PN unification

#### Scenario: Direct message maps remoteJidAlt for LID-addressed DM unification
- **WHEN** Baileys delivers a direct `WAMessage` with `key.remoteJid = "1234567890@lid"` and `key.remoteJidAlt = "5491112345678@s.whatsapp.net"`
- **THEN** the emitted `inboundMessage` event includes `remoteJidAlt: "5491112345678@s.whatsapp.net"` so the broker unifies the DM and self-chat drop across both JIDs

#### Scenario: Valid quoted stanzaId is extracted while malformed stanzaId or alt-JID is dropped
- **WHEN** Baileys delivers a reply with `contextInfo.stanzaId = "3EB0AABBCCDD"`
- **THEN** the emitted `inboundMessage` event sets `quotedMessageId: "3EB0AABBCCDD"` alongside the sanitized untrusted `quotedMessage` text
- **AND** when `contextInfo.stanzaId` or `participantAlt` fails format validation (e.g. contains whitespace, control chars, or exceeds 64 chars), the mapper drops that invalid field instead of forwarding untrusted data
