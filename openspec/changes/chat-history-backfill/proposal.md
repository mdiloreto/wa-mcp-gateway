# Proposal

## Why

The gateway stores only messages that arrive live after a chat alias is registered: the transport rejects every history sync and the broker drops messages from unregistered JIDs. An owner who registers an alias for an existing conversation therefore cannot read anything said before registration, and agents with read scope on that alias see an empty history. Bulk history sync stays disabled on purpose (`syncFullHistory: false`), so the missing piece is a narrow owner-requested path.

## What Changes

- Add the `fetchHistory` Transport RPC command (`TransportFetchHistoryInputSchema` / `TransportFetchHistoryResultSchema`) and an optional `AccountTransport.fetchHistory`.
- `transport-baileys` keeps `syncFullHistory: false`. `shouldSyncHistoryMessage` keeps link-time history (`INITIAL_BOOTSTRAP`, `RECENT`, `FULL`), which a fresh link needs so a registered chat has a stored message to anchor on, and returns true for `ON_DEMAND` history only while an owner-requested fetch is in flight. It calls Baileys `fetchMessageHistory(count, key, timestampMs)` over the existing fetchAgent/egress proxy, and forwards returned messages through the same `inboundMessage` mapper as live upserts (filtered to the requested chat).
- The broker adds step-up-gated (`chat:backfill`) `POST /owner/chats/backfill`, anchored on the oldest stored message for the alias (synthetic anchor when the alias has none), auditing alias id/name plus counts only.
- `wa-owner chats backfill --account <id> --alias <name> [--count 1..200]` CLI, owner docs, and tests at every layer.

Non-goals: no bulk or all-chat mode, no automatic/periodic backfill, no MCP or agent HTTP API change (agents already read stored messages), no `syncFullHistory` change, no new egress path, no compose/CI/deploy changes.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `transport-baileys`: gated `ON_DEMAND` history processing and `fetchHistory` RPC implementation.
- `owner-plane`: step-up-gated `wa-owner chats backfill` and its broker endpoint.
- `policy-guard`: `chat:backfill` added to the step-up gated operations.

## Impact

- **Workspaces & files affected:** `packages/core-contracts` (RPC command, transport DTOs, owner DTOs), `packages/transport-baileys`, `apps/transport-worker`, `apps/broker` (slot RPC, core, owner socket), `packages/durable-store` (oldest-message query), `packages/policy-guard`, `apps/owner-cli`, `docs/owner-cli.md`, `docs/architecture.md`, and tests.
- **Security:** Backfilled messages re-enter the normal broker inbound pipeline, so alias resolution, self-chat drop, and message-id dedupe remain in force; unregistered JIDs are still never stored or exposed. The operation is operation-bound step-up gated and runs over the existing proxy-routed socket.
- **Compatibility:** Strictly additive. Existing RPC commands, agent tools, and `syncFullHistory: false` behavior are unchanged.
