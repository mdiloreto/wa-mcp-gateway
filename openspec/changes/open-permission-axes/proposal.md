# Proposal

## Why

Every agent send needs an existing alias plus a token-bound mandate or a short elevation grant. An owner who runs the gateway on their own machine and wants a coding agent to read and write any chat, as the Slack and Microsoft 365 connectors allow, has no setting for it: the only route is one multi-alias mandate per token, re-issued for each new chat. The policy profile also mixes read reach, write reach and approval in one value, so an owner cannot pick a middle point such as "write to any known chat, but approve each send".

## What Changes

- Accounts get independent write axes next to the existing `readMode`: `writeScope` (`none | mandate | known_chats`), `openApproval` (`required | elevation | auto`), `mediaApproval` (`required | auto`) and `sendQuota`. Defaults keep today's behaviour.
- Tokens get `writeCeiling` (`mandate | known_chats`, default `mandate`). The effective write scope is the narrower of the account's `writeScope` and the token's `writeCeiling`, so opening an account never widens a token that was not opted in.
- New "open path" in send policy: when no mandate and no elevation grant matches and the effective write scope is `known_chats`, a send to any non-blacklisted alias of the account is authorized under `openApproval`. A matching mandate always wins.
- Account-level durable send quota (per minute, hour, day, and distinct recipients per day), shared by all tokens of the account.
- Elevation grants cover `auto_` aliases when the account's `writeScope` is `known_chats`.
- Approve and claim re-evaluation re-checks ceiling, axes and quota, so narrowing takes effect on rows already queued.
- New step-up gated operation `token:update_ceiling` (25 gated operations). Widening any axis needs step-up; narrowing is ungated.
- `wa-owner account preset <accountId> <name>` writes a fixed tuple of axes: `read-only`, `allowlist`, `elevated`, `open-supervised`, `open`. `wa-owner token issue --write-ceiling` and `wa-owner token ceiling`.
- Docs: `docs/security-model.md`, `docs/owner-cli.md`, `docs/architecture.md` and `docs/contracts.md`, including the gated-operation count (the docs say 23; the code has 24 today).

Non-goals: no `readScope = full` (storing the owner's own messages, aliasing every known chat, contact names, search, bulk backfill), no `any_number` write scope, no new MCP tool, no raw JID in any agent contract, no change to Layer 0, blacklists, the secret tripwire or the audit trail, no change to how mandates or legacy `approvalDefault` behave.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `policy-guard`: effective write scope, open path, taint on the open path, elevation coverage of auto aliases, re-evaluation, `token:update_ceiling` gating.
- `owner-plane`: account axes on `account update`, `account preset`, token ceiling flags, asymmetric gating.
- `core-contracts`: axis enums, account and token DTO fields, send quota schema, preset table.
- `durable-store`: migration for the new columns and the account send-quota counting query.

## Impact

- **Workspaces & files affected:** `packages/core-contracts`, `packages/policy-guard`, `packages/durable-store`, `apps/broker`, `apps/owner-cli`, `docs/security-model.md`, `docs/owner-cli.md`, `docs/architecture.md`, `docs/contracts.md`, and tests in each workspace.
- **Security:** With `writeScope = known_chats` and `openApproval = auto`, a contact can prompt-inject an agent into sending as the owner to any aliased chat, with no server-side human check. The remaining server-side limits are the blacklist, the account send quota, `mediaApproval` and the token ceiling. The mode is off by default, needs step-up to enable on the account and on each token, and can be turned off without step-up.
- **Compatibility:** Additive. After migration every account has `writeScope = mandate` and no quota, and every token has `writeCeiling = mandate`; policy decisions for the existing configuration do not change.
