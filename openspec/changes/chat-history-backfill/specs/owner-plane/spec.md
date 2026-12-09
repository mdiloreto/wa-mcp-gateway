# Owner Plane Spec Delta

## ADDED Requirements

### Requirement: Step-up-gated wa-owner chats backfill for one registered alias

`wa-owner chats backfill --account <accountId> --alias <aliasName> [--count <1..200, default 50>]` and the broker `POST /owner/chats/backfill` endpoint MUST require operation-bound step-up confirmation (`chat:backfill`) over `{ accountId, alias, count }`, target only an alias registered on that account, and request on-demand history from that account's online linked transport slot. The anchor MUST be the oldest stored message for the alias by WhatsApp timestamp (`anchor: "stored"`, `fromMe` from direction), or a synthetic key when the alias has no stored message (`anchor: "synthetic"`). The response MUST report `{ accountId, alias, requested, received, anchor }`, and an immutable audit event MUST record alias id/name plus requested/received counts and anchor kind WITHOUT message content or JIDs.

#### Scenario: Backfill uses the oldest stored message as anchor

- **WHEN** an owner completes step-up confirmation and runs `wa-owner chats backfill --account acct_bot --alias finance --count 5` while `finance` has stored messages
- **THEN** the broker sends `fetchHistory` to `acct_bot`'s slot with `remoteJid` = the alias chat JID and the oldest stored message's id/fromMe/timestamp in milliseconds, then returns `{ requested: 5, received: <n>, anchor: "stored" }` and appends an audit event without JIDs or content

#### Scenario: Alias without stored messages uses a synthetic anchor

- **WHEN** the registered alias has no stored message yet
- **THEN** the broker sends a synthetic 20-character uppercase hex message id with `fromMe: true` and the current timestamp, and reports `anchor: "synthetic"` (whether the phone honours it is a live-verified best effort)

#### Scenario: Backfill fails closed without step-up, unknown alias, or offline slot

- **WHEN** the request omits or presents an invalid step-up code, names an alias that does not exist on the account, targets an unlinked account, or the slot is offline
- **THEN** the broker rejects with `ERR_STEP_UP_REQUIRED`/`ERR_STEP_UP_INVALID`, `ERR_NOT_FOUND`, `ERR_ACCOUNT_NOT_LINKED`, or `ERR_SLOT_OFFLINE` respectively before any transport history request

#### Scenario: Count and alias bounds are validated

- **WHEN** `--count` is outside `1..200`, is not an integer, or the alias is empty/over 128 characters
- **THEN** the request is rejected with `ERR_VALIDATION`
