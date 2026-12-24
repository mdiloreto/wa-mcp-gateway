# Policy Guard Spec Delta

## ADDED Requirements

### Requirement: Effective write scope from account write scope and token write ceiling

Send policy MUST compute the effective write scope as the narrower of the account's `writeScope` and the token's `writeCeiling`, using the order `none < mandate < known_chats`. When the account's `writeScope` is `none`, every agent send MUST be denied with `ERR_POLICY_DENIED`, including sends that match a mandate. Accounts and tokens without stored values MUST be treated as `mandate`.

#### Scenario: Open account does not widen a token left at the default ceiling

- **WHEN** an account has `writeScope: "known_chats"` and `openApproval: "auto"`, and a token with `writeCeiling: "mandate"` and no mandate for the alias sends text
- **THEN** the send is denied with `ERR_POLICY_DENIED`

#### Scenario: Write scope none denies a send that has a mandate

- **WHEN** an account has `writeScope: "none"` and a token holds an active mandate for the alias
- **THEN** the send is denied with `ERR_POLICY_DENIED`

### Requirement: Open send path below mandates and elevation grants

Send policy MUST resolve authorization in this order: matching active mandate, then covering elevation grant, then the open path. The open path MUST apply only when no mandate and no grant authorizes the send and the effective write scope is `known_chats`. It MUST require that the alias belongs to the account and is not write-blacklisted, and MUST keep all Layer 0 checks and the token scope checks.

#### Scenario: Open path queues a send with no mandate

- **WHEN** an account has `writeScope: "known_chats"` and `openApproval: "auto"`, and an L4 token with `writeCeiling: "known_chats"`, `send:text` scope and no mandate sends text to a non-blacklisted alias
- **THEN** the send is accepted as `queued`

#### Scenario: Blacklisted alias is denied before any path

- **WHEN** an open-path send targets an alias that is write-blacklisted
- **THEN** the send is denied and no outbox row is created

### Requirement: Open path respects token readAliasIds

When the token's `readAliasIds` is non-null, the open path MUST apply only to aliases listed in it, at accept and at approve and claim re-evaluation; a mandate or elevation grant for another alias is unaffected.

#### Scenario: Blacklisted alias stays denied on the open path

- **WHEN** a token with `writeCeiling: "known_chats"` and `readAliasIds: ["als_a"]` sends on an open account to `als_b` with no mandate
- **THEN** the send is denied with `ERR_POLICY_DENIED`, while a send to `als_a` is accepted on the open path

### Requirement: Open and media approval govern the open path

The account's `openApproval` MUST govern only the open path: `auto` queues, `required` creates `pending_approval`, and `elevation` denies, except that an open send to a history alias (`auto_sync_`, `auto_live_`) MUST always create `pending_approval` under `auto`. The L2 clamp to `pending_approval` MUST apply on the open path, and a media send on the open path MUST go to `pending_approval` when the account's `mediaApproval` is `required`.

#### Scenario: Media on the open path waits for approval by default

- **WHEN** an open-path media send is made on an account with `openApproval: "auto"` and `mediaApproval: "required"`
- **THEN** the send is accepted as `pending_approval`

#### Scenario: Open approval elevation leaves grants as the only route

- **WHEN** an account has `writeScope: "known_chats"` and `openApproval: "elevation"`, and a token with `writeCeiling: "known_chats"` has no mandate and no active grant
- **THEN** the send is denied with `ERR_POLICY_DENIED`

### Requirement: Mandate path is unchanged by account write axes

A send that matches a mandate MUST keep that mandate's approval mode, rate limit and budget regardless of the account axes.

#### Scenario: A required mandate is not turned into auto by an open account

- **WHEN** the same account is open with `openApproval: "auto"` and a token holds a mandate for the alias with approval mode `required`
- **THEN** the send is accepted as `pending_approval` under that mandate, and the mandate's rate limit and budget are applied

### Requirement: Open path exists only after profile checks in the mandate-scoped branch

The existing profile checks MUST run first and stay unchanged: a `read-only` profile (or no profile) MUST still deny every send, and the `group-allowlist` constraint MUST still apply to the target before any path. The open path MUST exist only inside the `mandate-scoped` branch, as the fallback after mandate and elevation grant.

#### Scenario: Open account with read-only profile still denies

- **WHEN** an account has `writeScope: "known_chats"` and `openApproval: "auto"` but its policy profile is `read-only`, and an opted-in token sends text
- **THEN** the send is denied with `ERR_POLICY_DENIED`

#### Scenario: Open path applies only with the mandate-scoped profile

- **WHEN** an account has `writeScope: "known_chats"`, its profiles do not include `mandate-scoped`, and an opted-in token with no mandate sends text
- **THEN** the send follows the existing profile rules and its recorded authorization path is never `open`

### Requirement: Exhausted active mandate does not fall through to the open path

A non-revoked, non-expired mandate covering the alias and action MUST block the open path even if its budget or rate limit is exhausted. A rate-limited mandate MUST deny the send. With an exhausted mandate budget the send MUST return the budget error unless an eligible L4 elevation grant authorizes the send and the caller did not pin a mandate. A revoked or expired mandate MUST NOT block the open path.

#### Scenario: Exhausted mandate does not fall through to the open path

- **WHEN** an opted-in token holds a non-revoked, non-expired mandate for the alias whose budget is exhausted, with no eligible elevation grant, on an open account
- **THEN** the send is rejected with `ERR_MANDATE_BUDGET_EXCEEDED`

#### Scenario: Rate-limited mandate does not fall through to the open path

- **WHEN** an opted-in token holds an active mandate for the alias whose rolling rate limit is reached, on an open account
- **THEN** the send is rejected with `ERR_RATE_LIMITED`

#### Scenario: Revoked or expired mandate does not block the open path

- **WHEN** an opted-in token's only mandate for the alias is revoked or expired, on an account with `writeScope: "known_chats"` and `openApproval: "auto"`
- **THEN** the send is accepted as `queued` on the open path

### Requirement: Media staging under write axes

Media staging policy MUST deny when the account's `writeScope` is `none`. With no mandate and no elevation grant, it MUST allow staging when the effective write scope is `known_chats` and the account's `openApproval` is not `elevation`. In every other case staging MUST follow the existing rules.

#### Scenario: Staging denied when write scope is none

- **WHEN** an account has `writeScope: "none"` and a token with `send:media` and `media:stage` scopes stages media
- **THEN** staging is denied with `ERR_POLICY_DENIED`

#### Scenario: Staging allowed on an open account without a mandate

- **WHEN** an account has `writeScope: "known_chats"` and `openApproval: "required"`, and a token with `writeCeiling: "known_chats"` and no mandate or grant stages media
- **THEN** staging is allowed, and with `openApproval: "elevation"` the same request is denied

### Requirement: Taint is audit-only on the auto open path

On the open path with `openApproval: "auto"`, a tainted token MUST NOT be forced to `pending_approval` because of taint, and the send audit event MUST record that the token was tainted. On the mandate path and the elevation path taint handling MUST be unchanged.

#### Scenario: Tainted token queues on the auto open path and is audited

- **WHEN** a tainted token sends text on the open path with `openApproval: "auto"`
- **THEN** the send is `queued` and the audit event metadata records `tainted: true` and the authorization path `open`

### Requirement: Elevation grants cover auto aliases on accounts with known-chats write scope

An elevation grant on an account whose `writeScope` is `known_chats` MUST cover aliases with `source: "auto"` under the same rules it applies to owner aliases. On accounts with any other `writeScope`, grant coverage MUST be unchanged.

#### Scenario: Grant covers an auto alias only when the account allows known chats

- **WHEN** an account-wide elevation grant is active and the send targets an `auto_` alias
- **THEN** the send is authorized if the account's `writeScope` is `known_chats`, and denied if it is `mandate`

### Requirement: Account send quota across tokens and paths

When an account has a `sendQuota`, send policy MUST count the account's agent sends from all tokens and all authorization paths in rolling windows of 60 seconds, 3600 seconds and 86400 seconds, and distinct destination aliases in 86400 seconds, and MUST reject a send that would exceed any configured limit. An empty `sendQuota` MUST impose no account limit.

#### Scenario: Two tokens share the account quota

- **WHEN** an account has `sendQuota: { perHour: 2 }`, token A has sent two messages in the last hour, and token B sends one
- **THEN** token B's send is rejected with the rate-limit error and no outbox row is created

### Requirement: Account send-quota check ordering at accept

The accept-time quota check MUST run inside send policy evaluation after the Layer 0, blacklist and authorization-path checks, so a send that is denied for another reason MUST NOT return the rate-limit error.

#### Scenario: Denied send is not reported as rate limited

- **WHEN** an account is over its `sendQuota` and a send targets a write-blacklisted alias
- **THEN** the send returns the oracle-free denial and not the rate-limit error

### Requirement: Distinct-recipient account quota limit

A send MUST be rejected for the distinct-recipient limit only when its target alias is not already counted in the window and the distinct count has reached `distinctRecipientsPerDay`.

#### Scenario: Distinct recipient limit

- **WHEN** an account has `sendQuota: { distinctRecipientsPerDay: 1 }`, one alias was messaged in the last 24 hours, and a send targets a second alias
- **THEN** the send is rejected, while a further send to the first alias is accepted

### Requirement: Step-up gating for raising a token write ceiling

Operation-bound step-up confirmation MUST additionally gate `token:update_ceiling` when the new `writeCeiling` is wider than the stored one, bound to `{ tokenId, writeCeiling }` with the same attempt limit and TTL as the other sensitive Owner Plane operations. Lowering a `writeCeiling` MUST NOT require step-up.

#### Scenario: Raising needs step-up, lowering does not

- **WHEN** `token:update_ceiling` is invoked without a step-up credential
- **THEN** a change from `mandate` to `known_chats` is rejected with `ERR_STEP_UP_REQUIRED`, and a change from `known_chats` to `mandate` succeeds

### Requirement: Send-only tokens cannot get an open write ceiling

Token issuance MUST reject a `writeCeiling` above `mandate` for a token that has neither `read` nor `media:download` scope, and raising a ceiling with `token:update_ceiling` MUST enforce the same rule with `ERR_VALIDATION`.

#### Scenario: Send-only token cannot be issued with an open ceiling

- **WHEN** a token with only `send:text` scope is issued with `writeCeiling: "known_chats"`
- **THEN** issuance is rejected with `ERR_VALIDATION`

#### Scenario: Send-only token cannot have its ceiling raised

- **WHEN** `token:update_ceiling` raises the ceiling of a token with only `send:text` scope to `known_chats`, with a valid step-up credential
- **THEN** the update is rejected with `ERR_VALIDATION`

### Requirement: Rotated tokens reset write ceiling

A rotated token MUST get `writeCeiling: mandate` unless the rotation request states a ceiling explicitly, and MUST NOT inherit `known_chats`.

#### Scenario: Rotation does not inherit an open ceiling

- **WHEN** a token with `writeCeiling: "known_chats"` is rotated without a stated ceiling
- **THEN** the new token has `writeCeiling: "mandate"`

### Requirement: Write ceiling is not batchable

`writeCeiling` MUST NOT be accepted in batch token issuance, and `token:update_ceiling` MUST NOT be batchable.

#### Scenario: Batch issuance rejects a ceiling

- **WHEN** a `stepup:batch` token issue operation carries `writeCeiling`
- **THEN** the batch is rejected with `ERR_VALIDATION`

### Requirement: Outbox rows record authorization path for re-evaluation

Each outbox row MUST record the authorization path it was accepted under (`mandate`, `elevation`, `open` or `policy`), and re-evaluation MUST treat a row as an open-path row only when that recorded path is `open`; it MUST NOT infer the open path from a missing mandate id and grant id. Rows with no recorded path (created before the change) MUST keep the existing re-evaluation logic.

#### Scenario: Policy-path row is not inferred as open-path

- **WHEN** re-evaluation sees a row with recorded path `policy` and no mandate id and no grant id
- **THEN** re-evaluation does not treat the row as an open-path row

### Requirement: Group-allowlist policy rows keep owner-approval check

A row accepted under profile `group-allowlist` without `mandate-scoped` (no mandate, no grant, recorded path `policy`) MUST keep working and MUST NOT skip the owner-approval check.

#### Scenario: Group-allowlist row without a mandate keeps working and needs approval

- **WHEN** an account has profile `group-allowlist` without `mandate-scoped`, an L3 token sends to an allowlisted group, and the row (recorded path `policy`, no mandate, no grant) reaches claim without `ownerApprovedAt`
- **THEN** claim re-evaluation applies the existing owner-approval requirement and does not treat the row as open-path

### Requirement: Write scope none denies every path at re-evaluation

When the account's `writeScope` is `none`, re-evaluation at approval and at claim MUST deny rows of every path, including queued rows backed by a mandate.

#### Scenario: Write scope none denies a queued mandate-backed row

- **WHEN** a `queued` row backed by a mandate exists, and the owner then sets the account's `writeScope` to `none` before the row is claimed
- **THEN** claim re-evaluation denies the row and nothing is sent

### Requirement: Open-path rows are re-checked at approval and claim

For an open-path row, re-evaluation at approval and at claim MUST repeat the open-path check against the current account `writeScope`, `openApproval`, `mediaApproval`, token `writeCeiling`, and blacklist state. A row that no longer qualifies MUST be denied with an audit event and MUST NOT be sent.

#### Scenario: Narrowing the account stops a queued open-path row

- **WHEN** an open-path row is `queued`, and the owner then sets the account's `writeScope` to `mandate` before the row is claimed
- **THEN** claim re-evaluation denies the row, records an audit event, and nothing is sent

#### Scenario: Lowering the token ceiling stops a pending open-path row

- **WHEN** an open-path row is `pending_approval`, and the token's `writeCeiling` is lowered to `mandate` before approval
- **THEN** approval re-evaluation denies the row

### Requirement: New mandates and grants invalidate stale open rows

A matching active mandate, including one with no remaining budget, or an eligible L4 elevation grant MUST invalidate the open row at either check. The broker MUST cancel and audit the row without rebinding it or spending the new budget.

#### Scenario: A new mandate requires approval for a queued send

- **WHEN** an automatic open row is queued and the owner creates a matching required mandate before claim
- **THEN** the broker cancels and audits the original row without sending it

### Requirement: Send-quota exhaustion at claim defers the row

If the account's `sendQuota` is exhausted at claim, the row MUST be skipped and left `queued`, not denied.

At claim, the distinct recipient check MUST consider only previously claimed destinations. The broker SHOULD schedule the next check from the limiting rolling window.

#### Scenario: A queued sibling is not prior contact

- **WHEN** a message to A was claimed today and two messages to B are queued when the distinct limit drops to one
- **THEN** both B messages remain queued until the window permits B

#### Scenario: Quota exhausted at claim defers the row

- **WHEN** a `queued` row reaches claim while the account's `sendQuota` is already exhausted by other counted rows
- **THEN** claim skips the row and leaves it `queued`, without cancelling it

### Requirement: Open-path claim without owner approval

At claim, an open-path row without `ownerApprovedAt` MUST pass only when the account `openApproval` is `auto`, and either the action is not `send:media` or `mediaApproval` is `auto`, and the open path still qualifies, and the alias is not a history alias (those need `ownerApprovedAt`). This applies to open-path rows of every permission tier, including legacy tokens with `permissionTier === null`.

#### Scenario: Legacy token open-path row follows the same approval rule

- **WHEN** an open-path row of a token with `permissionTier: null` reaches claim without `ownerApprovedAt` under `openApproval: "required"`
- **THEN** claim re-evaluation denies the row

#### Scenario: Auto open-path row passes claim without owner approval

- **WHEN** an open-path row was queued under `openApproval: "auto"` with no `ownerApprovedAt`, the account is still `auto`, and the open path still qualifies at claim
- **THEN** claim re-evaluation allows the row

### Requirement: Narrowing open or media approval denies unapproved open-path rows

An open-path row created under `openApproval: required` MUST still have `ownerApprovedAt` at claim. A row without `ownerApprovedAt` MUST be denied if the account's `openApproval` moved from `auto` to `required`, or its `mediaApproval` moved from `auto` to `required` for a media row, after the row was queued.

#### Scenario: Narrowing media approval denies an unapproved queued media row

- **WHEN** an open-path `send:media` row was queued under `openApproval: "auto"` and `mediaApproval: "auto"` with no `ownerApprovedAt`, and the owner then sets `mediaApproval` to `required` before claim
- **THEN** claim re-evaluation denies the row and nothing is sent

#### Scenario: Moving from auto to required denies an unapproved queued row

- **WHEN** an open-path row was queued under `openApproval: "auto"` with no `ownerApprovedAt`, and the owner then sets the account's `openApproval` to `required` before the row is claimed
- **THEN** claim re-evaluation denies the row and nothing is sent

## MODIFIED Requirements

### Requirement: Mandate-to-token binding and approve/claim re-evaluation

Every mandate MUST explicitly bind authorized callers via `tokenIds[]` (preventing other tokens on the same account from inheriting the mandate), and the broker MUST re-evaluate token validity, mandate expiry/revocation, and self-chat denial at BOTH `outbox approve` and `outbox claim`, transitioning failed rows to `cancelled` (`cancelReason: "policy_reeval"`) and refunding budget, while claim-time rolling rate exhaustion MUST skip the row and leave it `queued`.

#### Scenario: Unbound token cannot use another token's mandate

- **WHEN** Token B invokes `wa_send_text` on account A where an active mandate lists only `tokenIds: [tokenA]`
- **THEN** evaluation rejects the send with `ERR_POLICY_DENIED`

#### Scenario: Revoked token or expired mandate cancels pending item at claim

- **WHEN** a `pending_approval` or `queued` outbox row reaches approve or claim after its token was revoked or its mandate expired/revoked
- **THEN** re-evaluation transitions the row to `cancelled` with `cancelReason: "policy_reeval"` and refunds the mandate budget

#### Scenario: Exceeded rolling rate limit at claim defers row without cancelling

- **WHEN** a queued outbox row reaches claim while other non-refunded rows for its mandate within the trailing `periodSeconds` window (anchored on `COALESCE(claimed_at, created_at)`) already meet `rateLimit.count`
- **THEN** claim skips the row and leaves it in `queued` state without cancelling it or refunding budget
