# Design

## Context

Send authorization today (`packages/policy-guard/src/policy.ts`, `evaluateSendPolicy`): Layer 0 and blacklist checks, then `selectActiveMandate`; with no mandate an L4 token may fall back to an elevation grant, otherwise the send is denied. `resolveApprovalDecision` queues directly when the mandate's approval mode is `auto`, regardless of taint. `reevaluateOutboxAuthorization` repeats the check at approve and claim. `account:update` is already asymmetric: widening fields need step-up, narrowing fields do not. `policy.approvalDefault` applies only to legacy tokens with `permissionTier === null`.

## Goals / Non-Goals

**Goals:** an owner-chosen, per-account way to let opted-in tokens send to any aliased chat; independent axes; no behaviour change for existing configuration; turning it off is immediate and ungated.

**Non-Goals:** complete reads (`readScope = full`), sending to numbers with no alias, new agent tools.

## Decisions

### 1. Axes live on the account, the ceiling on the token

| Field | Values | Default | Stored in |
| --- | --- | --- | --- |
| `readMode` (existing) | `whitelist`, `all_except_blacklist` | `whitelist` | `accounts.read_mode` |
| `writeScope` | `none`, `mandate`, `known_chats` | `mandate` | `accounts.write_scope` |
| `openApproval` | `required`, `elevation`, `auto` | `required` | `accounts.open_approval` |
| `mediaApproval` | `required`, `auto` | `required` | `accounts.media_approval` |
| `sendQuota` | `{ perMinute?, perHour?, perDay?, distinctRecipientsPerDay? }` | `{}` | `accounts.send_quota_json` |
| `writeCeiling` | `mandate`, `known_chats` | `mandate` | `tokens.write_ceiling` |

Order used for "narrower": `none < mandate < known_chats`; `required < elevation < auto` for `openApproval`; `required < auto` for `mediaApproval`; a quota is narrower when every limit is lower or newly set.

`effectiveWriteScope = min(account.writeScope, token.writeCeiling)`, except that `account.writeScope = none` denies every agent send.

Alternative considered: a boolean per token (`openSendEligible`). Rejected because a later `any_number` scope would need a second flag; one ordered ceiling extends without a schema change.

Alternative considered: reuse `policy.approvalDefault` for the open path. Rejected because that field has legacy-token meaning; a separate `openApproval` keeps the migration behaviour-neutral.

### 2. Resolution order: mandate, elevation grant, open path

1. Layer 0, blacklist, scope and tier checks as today. `writeScope = none` denies here.
2. A matching active mandate authorizes the send with that mandate's approval mode, rate and budget. This is unchanged and independent of the account axes.
3. No mandate: an elevation grant that covers the alias authorizes the send as today. Coverage of `auto_` aliases is added only when `account.writeScope = known_chats`.
4. No mandate and no grant, and `effectiveWriteScope = known_chats`: the open path. The alias must belong to the account and must not be write-blacklisted, and when the token has a non-null `readAliasIds` the alias must be listed in it. `openApproval = auto` queues, `required` creates `pending_approval`, `elevation` denies (a grant is then the only route).
5. Otherwise deny with `ERR_POLICY_DENIED` as today.

On every path the L2 clamp to `pending_approval` stays. On the open path a media send with `mediaApproval = required` goes to `pending_approval`.

Mandate precedence on failure: a rate-limited matching mandate denies the send. With an exhausted mandate budget, an eligible L4 elevation grant can still authorize a send that did not pin a mandate. Neither failure permits the open path. A revoked or expired mandate does not block the open path.

Media staging (`evaluateMediaStagePolicy`): it denies when `account.writeScope` is `none`, and with no mandate and no grant it allows staging when the effective write scope is `known_chats` and `openApproval` is not `elevation`. Otherwise staging follows today's rules.

"Known chats" in this change means chats that already have an alias (owner or auto). No alias is created by a send.

### 3. Taint follows the path taken

On the open path with `openApproval = auto`, a tainted token still queues, and the audit event records `tainted: true`. This matches the existing rule for `auto` mandates. On the mandate and elevation paths nothing changes.

### 4. Account send quota

Counted from outbox rows of the account, all tokens and all paths, in rolling windows (60 s, 3600 s, 86400 s) plus distinct destination aliases in 86400 s. The accept-time check runs inside `evaluateSendPolicy`, after Layer 0, blacklist and authorization-path checks, so a denied send never returns the rate-limit error; the broker only supplies the usage getter. The check runs again at claim. A send is rejected for the distinct limit only when its target alias is not already counted in the window and the distinct count has reached `distinctRecipientsPerDay`. At accept, over quota returns the existing rate-limit error and creates no row. At acceptance, pending and queued reservations count toward distinct destinations. At claim, only destinations with an eligible claimed row count as prior contact. A queued sibling cannot authorize another row after the owner lowers the limit. Over quota at claim, the row is deferred and stays `queued`, following the existing rolling-rate convention (`deferReevalRateLimited`). An empty quota means no account limit, which is today's behaviour. The `elevated`, `open-supervised` and `open` presets set `{ perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`. These defaults are a judgment call against account bans; no measured threshold backs them.

The existing per-token `maxMessagesPerMinute` policy quota is unchanged.

### 5. Re-evaluation

The authorization path is stored on the outbox row. Migration v6 adds `outbox.auth_path` (nullable `TEXT`, `CHECK` in `mandate | elevation | open | policy`), and send acceptance writes it. Rows created before v6 have `NULL` and keep today's re-evaluation logic. `reevaluateOutboxAuthorization` treats a row as an open-path row only when `auth_path = 'open'`. It never infers the open path from a null mandate id and a null grant id: accounts with profile `group-allowlist` and no `mandate-scoped` legitimately create rows with neither id (`policy.ts` ~1883), and those rows must keep working and must never skip the owner-approval check.

For an open-path row, re-evaluation repeats step 4 with the current account axes, token ceiling and blacklist. It checks for a newly applicable mandate (even if its budget is exhausted) or eligible elevation grant. It cancels a stale open row because the original acceptance never reserved a budget for the new authorization. A row that no longer qualifies is denied with an audit event. Rows are not cancelled eagerly when an axis is narrowed.

`account.writeScope = none` is checked near the top of `reevaluateOutboxAuthorization`, next to the read-only profile check. It denies rows of every path at approve and claim, including queued rows backed by a mandate.

The claim-time owner-approval rule (an L3 or L4 row with no mandate and no grant needs `ownerApprovedAt`) changes for open-path rows, and applies to open-path rows of every tier, including legacy tokens with `permissionTier === null`. At claim, an open-path row without `ownerApprovedAt` passes only when the account's current `openApproval` is `auto` and either the action is not `send:media` or `mediaApproval` is `auto`, and the open path still qualifies. A row created under `openApproval: required` still needs `ownerApprovedAt` at claim, like other approval-required rows. If the account moved from `auto` to `required` after the row was queued, or `mediaApproval` moved from `auto` to `required` for a media row, the unapproved row is denied. Only authorization failures (axes, ceiling, blacklist) deny; account quota exhaustion at claim defers the row (decision 4).

### 6. Gating

- `account:update`: the new fields join the existing asymmetric rule. Any field moving to a wider value needs step-up; an update where every changed field is narrower or equal is ungated.
- Every existing gated case of `account:update` stays gated exactly as today: `displayName` present, `role` present, `purgeAutoAliases: true`, and an unknown account id (no stored account to compare). The stored-value comparison is added only for the axis fields.
- `token:update_ceiling` (new): raising needs step-up bound to `{ tokenId, writeCeiling }`; lowering is ungated. Raising enforces the issuance rule below.
- `token:issue` (already gated) accepts `writeCeiling`. A ceiling above `mandate` is rejected with `ERR_VALIDATION` for a token with neither `read` nor `media:download` scope.
- Rotation: a rotated token gets `writeCeiling: mandate` unless the rotation request states a ceiling explicitly. It never inherits `known_chats`.
- `stepup:batch`: `writeCeiling` is not accepted in `BatchTokenIssueParamsSchema` (a strict object, so it rejects the field), and `token:update_ceiling` is not batchable.
- `token:update_ceiling` must also be registered in the broker's gated-route body schema map and in the step-up operation summary fields.

### 7. Presets are CLI shortcuts

`wa-owner account preset <accountId> <name>` sends one `account update` with a fixed tuple. The account stores axes only.

| Preset | `readMode` | `writeScope` | `openApproval` | `mediaApproval` | `sendQuota` |
| --- | --- | --- | --- | --- | --- |
| `read-only` | unchanged | `none` | `required` | `required` | unchanged |
| `allowlist` | `whitelist` | `mandate` | `required` | `required` | unchanged |
| `elevated` | `all_except_blacklist` | `known_chats` | `elevation` | `required` | default |
| `open-supervised` | `all_except_blacklist` | `known_chats` | `required` | `required` | default |
| `open` | `all_except_blacklist` | `known_chats` | `auto` | `required` | default |

`open` and `open-supervised` require `--confirm-open`. The command prints which axes widen.

### 8. Interaction with policy profiles

The existing profile checks run first and are unchanged: profile `read-only` (or no profile) still denies every send, and the `group-allowlist` constraint still applies to the target before any path. The open path exists only inside the `mandate-scoped` branch, as the fallback after mandate and elevation grant. Presets do not change `policy.profiles`. `wa-owner account preset` and `wa-owner account update` print a warning when the result has `writeScope: known_chats` but the account's policy profiles do not include `mandate-scoped`, naming `wa-owner policy set` as the fix.

## Risks / Trade-offs

- **Prompt injection to send as the owner** in `open` → off by default; two separate step-up opt-ins (account and token); blacklist, quota and `mediaApproval` stay; ungated narrowing.
- **Account ban from automated sending** → account-wide quota with conservative preset defaults.
- **`open-supervised` costs one step-up approval per message** (`outbox:approve` is gated; batches of up to 8) → documented; suited to a few sends per day.
- **A wrong migration default would open accounts silently** → defaults are the narrowest behaviour-preserving values, and a test replays the current decision matrix before and after.
- **Quota counted at accept and at claim can stop a row that was accepted** → at claim the row is deferred and stays `queued` until the window frees, the same outcome as the mandate rolling-rate limit.

## Migration Plan

One additive SQLite migration: four `accounts` columns, one `tokens` column and one nullable `outbox.auth_path` column, with the defaults above and `CHECK` constraints. No data rewrite. Rollback is setting `writeScope = mandate` on the account (ungated); the columns can stay.

## Open Questions

- Preset quota defaults and whether `mediaApproval` should default to `required` in `open` are the owner's call; the values above are the proposal.
