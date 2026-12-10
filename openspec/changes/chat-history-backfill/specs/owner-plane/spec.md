# Owner Plane Spec Delta

## ADDED Requirements

### Requirement: Step-up-gated wa-owner chats backfill for one registered alias

`wa-owner chats backfill --account <accountId> --alias <aliasName> [--count <1..200, default 50>]` and the broker `POST /owner/chats/backfill` endpoint MUST require operation-bound step-up confirmation (`chat:backfill`) over `{ accountId, alias, count }`, target only an alias registered on that account, and request on-demand history from that account's online linked transport slot. The response MUST report `{ accountId, alias, requested, received, anchor, timedOut }`.

#### Scenario: Backfill uses the oldest stored message as anchor

- **WHEN** an owner completes step-up confirmation and runs `wa-owner chats backfill --account acct_bot --alias finance --count 5` while `finance` has stored messages
- **THEN** the broker sends `fetchHistory` to `acct_bot`'s slot with `remoteJid` = the alias chat JID, the alias's `altJids` when present, and the alias's oldest stored message by WhatsApp timestamp as anchor: its id, `fromMe` from its direction, and its timestamp in milliseconds
- **AND** it returns `{ requested: 5, received: <n>, anchor: "stored", timedOut: <bool> }`

#### Scenario: Alias without stored messages uses a synthetic anchor

- **WHEN** the registered alias has no stored message yet
- **THEN** the broker sends a synthetic 20-character uppercase hex message id with `fromMe: true` and the current timestamp, and reports `anchor: "synthetic"` (whether the phone honours it is a live-verified best effort)

#### Scenario: Received and timedOut report what the transport saw

- **WHEN** the transport answers a backfill
- **THEN** `received` counts the messages the transport emitted for the requested chat, an upper bound on what the broker stored after its drops and dedupe
- **AND** `timedOut: true` means the phone did not answer within 30 seconds or the socket dropped
- **AND** a message the gateway dropped is not delivered again until the transport reconnects, because Baileys remembers delivered message keys on a socket

#### Scenario: Backfilled messages are stored as new events

- **WHEN** a backfill stores older messages of the alias chat
- **THEN** they get new message sequence numbers, so agents that follow the message cursor (`wa_messages_wait`) see them as new events out of chronological order
- **AND** per-chat retention keeps the highest sequence numbers, so backfilling a near-cap chat can push its oldest original messages out

#### Scenario: Backfill fails closed without step-up, unknown alias, or offline slot

- **WHEN** the request omits or presents an invalid step-up code, names an alias that does not exist on the account, targets an unlinked account, or the slot is offline
- **THEN** the broker rejects with `ERR_STEP_UP_REQUIRED`/`ERR_STEP_UP_INVALID`, `ERR_NOT_FOUND`, `ERR_ACCOUNT_NOT_LINKED`, or `ERR_SLOT_OFFLINE` respectively before any transport history request

#### Scenario: Count and alias bounds are validated

- **WHEN** `--count` is outside `1..200`, is not an integer, or the alias is empty/over 128 characters
- **THEN** the request is rejected with `ERR_VALIDATION`

### Requirement: Backfill is audited without content or JIDs

Every backfill that returns a response MUST append an immutable audit event recording the alias id and name, the requested and received counts, the anchor kind, and `timedOut`, without message content or JIDs.

#### Scenario: Backfill audit event omits content and JIDs

- **WHEN** a backfill returns a response, with or without a timeout
- **THEN** the audit log gains one `chat_history_backfill` event with the alias id and name, `requested`, `received`, `anchor`, and `timedOut`
- **AND** the event contains no message content and no JID
