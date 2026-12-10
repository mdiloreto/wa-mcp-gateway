# Transport Baileys Spec Delta

## ADDED Requirements

### Requirement: Owner-requested ON_DEMAND history only

The Baileys transport MUST keep `syncFullHistory: false`. It MUST process `ON_DEMAND` history ONLY while an owner-requested `fetchHistory` RPC is in flight on that transport instance, and MUST reject unsolicited `ON_DEMAND` notifications. Returned messages MUST be emitted through the same `inboundMessage` mapping path as live `messages.upsert` events, filtered to the requested chat, so broker alias resolution, self-chat drop, and message-id dedupe still apply. The history blob download MUST use the existing Baileys `fetchAgent` / egress proxy with no new egress path.

#### Scenario: ON_DEMAND history is processed only during an owner-requested fetch

- **WHEN** Baileys delivers a `messaging-history.set` with `syncType: ON_DEMAND` while no `fetchHistory` call is pending
- **THEN** `shouldSyncHistoryMessage` returns false, the history is not downloaded or emitted, and no inbound message is stored
- **AND** while a `fetchHistory` call is pending, the same predicate returns true for `ON_DEMAND`

### Requirement: Link-time history is kept and emitted

The Baileys transport MUST keep link-time history sync (`INITIAL_BOOTSTRAP`, `RECENT`, `FULL`) whether or not a fetch is pending, and MUST emit such a batch oldest-first through the same `inboundMessage` mapping path as live messages, without transport-side alias filtering; the broker drops unregistered chats and the self-chat before storage. It MUST skip `status@broadcast`, `@newsletter`, and keyless messages, and MUST NOT put link-time messages in the inbound lookup cache. For a LID-keyed message without `remoteJidAlt`, the transport MUST inject the phone-number JID from the socket's stored LID mapping (device suffixes normalized), falling back to `lidPnMappings` and then the matching chat's `pnJid`. `PUSH_NAME`, `NON_BLOCKING_DATA`, and `INITIAL_STATUS_V3` MUST stay rejected, and a link-time batch MUST NOT count toward or settle a pending `fetchHistory`.

#### Scenario: Link-time batch is emitted

- **WHEN** Baileys delivers a `messaging-history.set` with `syncType: INITIAL_BOOTSTRAP`, `RECENT`, or `FULL` containing messages from multiple chats
- **THEN** one `inboundMessage` event is emitted per message through the normal inbound pipeline

#### Scenario: Link-time batch does not affect a pending fetch

- **WHEN** a link-time batch arrives while a `fetchHistory` call is pending
- **THEN** the fetch still resolves only from its own `ON_DEMAND` batch or timeout, with `received` unchanged by the link-time messages

#### Scenario: Requested chat messages are emitted, other chats dropped

- **WHEN** an in-flight fetch for `15550101001@s.whatsapp.net` receives an `ON_DEMAND` batch containing messages of that chat (directly or via `remoteJidAlt`), messages of another chat, and self-authored messages
- **THEN** only the requested chat's messages are mapped and emitted as `inboundMessage` events, and the RPC resolves `{ received }` with the number emitted

#### Scenario: Empty or timed-out fetch resolves received 0

- **WHEN** the phone sends no `ON_DEMAND` batch before the overall fetch timeout, or has nothing older to return
- **THEN** `fetchHistory` resolves `{ received: 0 }` instead of failing, leaving the transport usable for a later fetch

### Requirement: fetchHistory Transport RPC with single in-flight request

The transport worker MUST implement the `fetchHistory` RPC command by calling Baileys `fetchMessageHistory(count, { remoteJid, id, fromMe }, timestampMs)` on the connected and linked socket, MUST reject a second concurrent fetch on the same transport with a clear busy `GatewayError`, and MUST fail closed with `ERR_TRANSPORT_DISCONNECTED` when offline or unlinked and `ERR_UNSUPPORTED_OPERATION` when the active socket lacks `fetchMessageHistory`.

#### Scenario: Concurrent and offline fetches fail closed

- **WHEN** a second `fetchHistory` RPC arrives while one is in flight, or the slot is disconnected/unlinked
- **THEN** the worker rejects with `ERR_SLOT_UNAVAILABLE` for the concurrent call and `ERR_TRANSPORT_DISCONNECTED` when offline, without issuing another history request
