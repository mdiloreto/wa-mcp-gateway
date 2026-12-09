# Transport Baileys Spec Delta

## ADDED Requirements

### Requirement: createGroup Transport RPC via Baileys groupCreate over egress-proxy
The Baileys transport worker MUST implement the `createGroup` RPC command by invoking Baileys `groupCreate(subject, participants)` over the existing `egress-proxy`-routed socket, normalizing participant E.164/JID inputs, validating the returned canonical `@g.us` group JID and subject metadata, and returning `ERR_TRANSPORT_DISCONNECTED` when offline.

#### Scenario: Connected slot creates WhatsApp group and returns canonical group JID
- **WHEN** the broker sends an authenticated `createGroup` RPC command with `subject: "Household Savings"` and `participants: ["15550101001@s.whatsapp.net"]` to an online linked slot
- **THEN** the worker calls Baileys `groupCreate` through `egress-proxy` and returns the normalized canonical group JID (`120363000000000001@g.us`), subject, and participant metadata

#### Scenario: Disconnected or unlinked slot rejects createGroup before socket write
- **WHEN** `createGroup` arrives on a disconnected or unbound transport slot
- **THEN** the worker fails closed with `ERR_TRANSPORT_DISCONNECTED` without initiating unapproved network traffic

### Requirement: Inbound WhatsApp Business interactive menu extraction into menuOptions
Inbound message mapping MUST extract WhatsApp Business interactive menus from `buttonsMessage`, `listMessage`, and `nativeFlowMessage` (`quick_reply` and `single_select` payloads) into Unicode-sanitized, untrusted-framed `menuOptions` (`menuKind`, bounded options with `id`, `label`, optional `description`, and optional `expiresAtHint`) without leaking raw JIDs.

#### Scenario: buttonsMessage and listMessage map cleanly to sanitized menuOptions
- **WHEN** Baileys delivers an inbound `buttonsMessage` or `listMessage` from `alias_telecom_bot` containing option titles, descriptions, and hidden bidi/zero-width control characters
- **THEN** the inbound mapper extracts `menuKind: "buttons"` or `"list"`, strips hidden controls, NFKC-normalizes and length-caps `label` and `description` with `untrusted: true`, and emits bounded `menuOptions`

#### Scenario: nativeFlowMessage quick_reply and single_select extract safely while malformed JSON drops cleanly
- **WHEN** Baileys delivers a `nativeFlowMessage` containing `quick_reply` or `single_select` `buttonParamsJson`
- **THEN** valid options map into `menuKind: "native_flow"` with `id`, sanitized `label`, optional sanitized `description`, and optional `expiresAtHint`
- **AND** malformed or deeply nested `buttonParamsJson` fails safely by dropping only the unparseable menu payload without crashing message ingest

### Requirement: Best-effort sendMenuReply with explicit unsupported and text-fallback signaling
`sendMenuReply` MUST remain best-effort across interactive menu kinds and MUST return explicit `ERR_UNSUPPORTED_OPERATION` (with structured fallback guidance) whenever WhatsApp or Baileys rejects or cannot natively encode a reply for a given `menuKind` so callers can fall back explicitly to `wa_send_text`.

#### Scenario: Unsupported interactive menu reply returns ERR_UNSUPPORTED_OPERATION with text-fallback signal
- **WHEN** a caller invokes `sendMenuReply` targeting an interactive `native_flow` menu whose native stanza reply is unsupported by the current protocol
- **THEN** the worker returns `{ outcome: "failed_prewrite", errorCode: "ERR_UNSUPPORTED_OPERATION" }` with explicit text-fallback signaling rather than silently rewriting the call into an unapproved text message

### Requirement: Synced chat and group metadata projection for Owner Plane discovery
The transport worker MUST forward sanitized known-chat metadata (normalized JID, chat type, and display name/subject from synced chats, contacts, and group updates) to the broker strictly for Owner Plane `chats list` discovery, without enabling `syncFullHistory` or exposing raw JIDs to the Agent Plane.

#### Scenario: Chat and group metadata events update broker Owner Plane discovery cache
- **WHEN** Baileys emits synced contact names, group subjects, or chat updates while `syncFullHistory: false` remains enforced
- **THEN** the transport worker forwards normalized chat discovery metadata over authenticated slot RPC to the broker for Owner Plane `wa-owner chats list`, keeping `syncFullHistory: false` and zero raw JIDs on Agent Plane views
