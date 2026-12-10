# Tasks

## 1. Core Contracts (`packages/core-contracts`)

- [x] 1.1 Add `fetchHistory` to `RPC_COMMAND_NAMES`, its command request member (`TransportFetchHistoryInputSchema`), and `TransportFetchHistoryResultSchema` to the command result union in `rpc.ts` (13 commands).
- [x] 1.2 Add `TransportFetchHistoryAnchorSchema`, `TransportFetchHistoryInputSchema` (remoteJid, count `1..200`, anchor `{messageId, fromMe, timestampMs}`), `TransportFetchHistoryResultSchema` (`received >= 0`), and optional `fetchHistory?` on `AccountTransport` in `transport.ts`.
- [x] 1.3 Add `OwnerChatBackfillBodySchema` / `OwnerChatBackfillResponseSchema` (`anchor: "stored" | "synthetic"`) next to the group-create owner DTOs and shared `MAX_CHAT_BACKFILL_COUNT` / `DEFAULT_CHAT_BACKFILL_COUNT` constants in `schemas.ts`.
- [x] 1.4 Verify schema round-trip, bounds, strictness, and result-union discrimination in `packages/core-contracts/tests/transport-and-rpc.test.ts` and `schemas.test.ts`.

## 2. Policy Guard (`packages/policy-guard`)

- [x] 2.1 Add `chat:backfill` to `STEP_UP_GATED_OPS` in `packages/policy-guard/src/stepup.ts`; verify the exact set assertion in `tests/tokens-and-stepup.test.ts` passes.

## 3. Durable Store (`packages/durable-store`)

- [x] 3.1 Add `MessagesRepository.getOldestForAlias(accountId, aliasId)` ordered by WhatsApp `timestamp` (account sequence tie-break); verify with a repository test in `packages/durable-store/tests/entities-and-audit.test.ts`.

## 4. Transport Baileys & Transport Worker (`packages/transport-baileys`, `apps/transport-worker`)

- [x] 4.1 Add `fetchHistory` to `BaileysAccountTransport`: connected/linked checks, one in-flight fetch (`ERR_SLOT_UNAVAILABLE`), Baileys `fetchMessageHistory(count, {remoteJid, id, fromMe}, timestampMs)`, injectable settle (`~1.5s`) and overall (`~30s`) windows resolving `{received}`, and `messaging-history.set` handling that emits only ON_DEMAND messages of the requested chat through the shared inbound mapper.
- [x] 4.2 Change `shouldSyncHistoryMessage` to allow only `ON_DEMAND` while a fetch is pending (all other types and unsolicited ON_DEMAND stay rejected) and keep `syncFullHistory: false`.
- [x] 4.3 Wire the `fetchHistory` RPC case in `apps/transport-worker/src/rpc-client.ts` with `ERR_UNSUPPORTED_OPERATION` when the transport lacks the method.
- [x] 4.4 Verify predicate gating, key/timestamp forwarding, chat filtering, timeout `{received: 0}`, concurrent rejection, RPC dispatch, and unsupported-transport errors.
- [x] 4.5 Keep link-time history (`INITIAL_BOOTSTRAP`, `RECENT`, `FULL`) in `shouldSyncHistoryMessage` and emit a link-time `messaging-history.set` oldest-first through the shared inbound mapper, injecting `remoteJidAlt` from the socket's stored LID mapping (fallback `lidPnMappings`, then chat `pnJid`), skipping broadcast/newsletter/keyless messages and leaving the lookup cache untouched; leave the ON_DEMAND path and its filtering unchanged.
- [x] 4.6 Verify link-time predicate coverage with and without a pending fetch, multi-chat and oldest-first emission, LID-to-PN alt injection (stored mapping, payload, chat), broadcast/newsletter/keyless skips, no lookup-cache pollution, and that a link-time batch does not settle a pending fetch.

## 5. Broker (`apps/broker`)

- [x] 5.1 Add `SlotRpcServer.fetchHistory` with a 45s per-command timeout and parsed result schema.
- [x] 5.2 Add `BrokerCore.backfillChatHistory`: count bounds/default, `chat:backfill` step-up, account/link/slot checks, alias lookup by name, stored/synthetic anchor, `fetchHistory` RPC, and JID/content-free audit event.
- [x] 5.3 Add `POST /owner/chats/backfill` to the Owner Plane HTTP handler with the strict owner body schema.
- [x] 5.4 Verify step-up required, unknown alias, offline slot, stored anchor = oldest message, synthetic anchor, and audit metadata in `apps/broker/tests/owner-socket.test.ts`.

## 6. Owner CLI (`apps/owner-cli`)

- [x] 6.1 Add `chats backfill` to the flag table and dispatcher, defaulting/validating `--count`, resolving the `chat:backfill` step-up credential, and rendering the one-line human summary plus `--json`.
- [x] 6.2 Document the command in help text and `docs/owner-cli.md`; verify flag validation and request body in `apps/owner-cli/tests/owner-cli.test.ts`.

## 7. Documentation & Spec

- [x] 7.1 Document the single accepted history path near the unregistered-JID drop in `docs/architecture.md`.
- [x] 7.2 Record this OpenSpec change with proposal, tasks, and spec deltas for `transport-baileys`, `owner-plane`, and `policy-guard`.
