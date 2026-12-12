# Owner Plane Spec Delta

## ADDED Requirements

### Requirement: Account write axes on wa-owner account update

`wa-owner account update` MUST accept `--write-scope <none|mandate|known_chats>`, `--open-approval <required|elevation|auto>` and `--media-approval <required|auto>`. An invalid value MUST fail with `ERR_VALIDATION` before any broker request.

#### Scenario: Update sets the write axes

- **WHEN** the owner runs `wa-owner account update acct_bot --write-scope known_chats --open-approval required` with a valid step-up credential
- **THEN** the broker stores both values and `account list --json` reports `writeScope: "known_chats"` and `openApproval: "required"` for `acct_bot`

#### Scenario: Invalid axis value is rejected locally

- **WHEN** the owner runs `wa-owner account update acct_bot --write-scope any_number`
- **THEN** the command exits with `ERR_VALIDATION` and sends no request

### Requirement: Account send-quota flags on wa-owner account update

`wa-owner account update` MUST accept `--send-quota <json>` (an object with optional positive-integer `perMinute`, `perHour`, `perDay` and `distinctRecipientsPerDay`) plus `--clear-send-quota` to remove every account limit. An invalid value, an unknown quota key, or `--send-quota` combined with `--clear-send-quota` MUST fail with `ERR_VALIDATION` before any broker request.

#### Scenario: Quota can be set and cleared

- **WHEN** the owner runs `account update acct_bot --send-quota '{"perHour":30}'` and later `account update acct_bot --clear-send-quota`
- **THEN** `account list --json` first reports `sendQuota: { perHour: 30 }` and then `sendQuota: {}`

### Requirement: Account list shows write axes

`wa-owner account list` and its `--json` output MUST show `writeScope`, `openApproval`, `mediaApproval` and `sendQuota` for every account, using the narrow defaults for accounts that never set them.

#### Scenario: Account list shows narrow defaults

- **WHEN** the owner runs `wa-owner account list --json` for an account that never set its write axes
- **THEN** the output shows `writeScope: "mandate"`, `openApproval: "required"`, `mediaApproval: "required"` and `sendQuota: {}` for that account

### Requirement: Asymmetric step-up gating of account write axes

`account:update` MUST require step-up when any changed field moves wider (`writeScope`: `none < mandate < known_chats`; `openApproval`: `required < elevation < auto`; `mediaApproval`: `required < auto`; `sendQuota`: wider when any limit is removed or raised). The step-up binding MUST cover every new field present in the request.

#### Scenario: Widening an axis without step-up is rejected

- **WHEN** an update sets `writeScope` from `mandate` to `known_chats` without a step-up credential
- **THEN** the broker rejects it with `ERR_STEP_UP_REQUIRED` and the stored value does not change

#### Scenario: One widening field gates the whole update

- **WHEN** an update lowers `openApproval` from `auto` to `required` and in the same request raises `mediaApproval` from `required` to `auto`, without a step-up credential
- **THEN** the broker rejects the whole update with `ERR_STEP_UP_REQUIRED`

### Requirement: Narrowing account write axes does not require step-up

For `account:update`, an update in which every changed field is narrower than or equal to its stored value MUST NOT require step-up.

#### Scenario: Narrowing is ungated

- **WHEN** an update sets `writeScope` from `known_chats` to `mandate`, `openApproval` from `auto` to `required`, and lowers `sendQuota.perHour`, without a step-up credential
- **THEN** the update succeeds

### Requirement: Preserved step-up gating for account update

Every existing gated case MUST stay gated exactly as today: `displayName` present, `role` present, `purgeAutoAliases: true`, and an unknown account id (no stored account to compare). The stored-value comparison MUST apply only to the axis fields. The existing widening rules for `readMode`, `role`, `allowUnresolvedLidAutoAlias` and `purgeAutoAliases` MUST be unchanged.

#### Scenario: Existing gated cases are unchanged

- **WHEN** an update carries only `displayName`, or only `purgeAutoAliases: true`, or targets an unknown account id, without a step-up credential
- **THEN** the broker requires step-up exactly as before this change

### Requirement: Account preset command

`wa-owner account preset <accountId> <name>` MUST send a single `account update` that sets the axes of the named preset and MUST NOT store the preset name on the account.

#### Scenario: Preset sends a single update without storing its name

- **WHEN** the owner runs `wa-owner account preset acct_bot allowlist`
- **THEN** exactly one account update is sent and no preset name is stored on the account

### Requirement: Account presets read-only and allowlist axes

Presets `read-only` and `allowlist` MUST set these values:

| Preset | `readMode` | `writeScope` | `openApproval` | `mediaApproval` | `sendQuota` |
| --- | --- | --- | --- | --- | --- |
| `read-only` | unchanged | `none` | `required` | `required` | unchanged |
| `allowlist` | `whitelist` | `mandate` | `required` | `required` | unchanged |

#### Scenario: Allowlist preset sets its axes

- **WHEN** the owner runs `wa-owner account preset acct_bot allowlist`
- **THEN** the account has `readMode: whitelist`, `writeScope: mandate`, `openApproval: required`, `mediaApproval: required` and `sendQuota` unchanged

### Requirement: Account preset elevated axes

Preset `elevated` MUST set `readMode: all_except_blacklist`, `writeScope: known_chats`, `openApproval: elevation`, `mediaApproval: required` and `sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`.

#### Scenario: Elevated preset sets its axes

- **WHEN** the owner runs `wa-owner account preset acct_bot elevated`
- **THEN** the account has `readMode: all_except_blacklist`, `writeScope: known_chats`, `openApproval: elevation`, `mediaApproval: required` and `sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`

### Requirement: Account preset open-supervised axes

Preset `open-supervised` MUST set `readMode: all_except_blacklist`, `writeScope: known_chats`, `openApproval: required`, `mediaApproval: required` and `sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`.

#### Scenario: Open-supervised preset sets its axes

- **WHEN** the owner runs `wa-owner account preset acct_bot open-supervised --confirm-open`
- **THEN** the account has `readMode: all_except_blacklist`, `writeScope: known_chats`, `openApproval: required`, `mediaApproval: required` and `sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`

### Requirement: Account preset open axes

Preset `open` MUST set `readMode: all_except_blacklist`, `writeScope: known_chats`, `openApproval: auto`, `mediaApproval: required` and `sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`.

#### Scenario: Open preset sets its axes

- **WHEN** the owner runs `wa-owner account preset acct_bot open --confirm-open`
- **THEN** the account has `readMode: all_except_blacklist`, `writeScope: known_chats`, `openApproval: auto`, `mediaApproval: required` and `sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`

### Requirement: Account preset confirmation, widening output and validation

`open` and `open-supervised` MUST require `--confirm-open`; without it the command MUST fail with `ERR_VALIDATION` and send no request. The command MUST print which axes widen, and an unknown preset name MUST fail with `ERR_VALIDATION`. Step-up gating MUST follow the asymmetric rule of the underlying `account update`, and presets MUST NOT change the account's policy profiles.

#### Scenario: Open preset needs explicit confirmation

- **WHEN** the owner runs `wa-owner account preset acct_bot open` without `--confirm-open`
- **THEN** the command fails with `ERR_VALIDATION` and the account is unchanged

#### Scenario: Preset prints widening axes

- **WHEN** the owner runs `wa-owner account preset acct_bot open-supervised --confirm-open` on an account at the narrow defaults
- **THEN** the output lists `readMode` and `writeScope` as widening (setting a quota on an account that had none is narrowing, so `sendQuota` is not listed) and the stored axes match the `open-supervised` row

#### Scenario: Unknown preset is rejected

- **WHEN** the owner runs `wa-owner account preset acct_bot everything`
- **THEN** the command fails with `ERR_VALIDATION`

#### Scenario: Narrowing preset is ungated

- **WHEN** the owner runs `wa-owner account preset acct_bot read-only` on an open account without a step-up credential
- **THEN** the update succeeds and `writeScope` is `none`

### Requirement: Account preset and update warn about missing mandate-scoped profile

Both `account preset` and `account update` MUST print a warning when the resulting `writeScope` is `known_chats` but the account's policy profiles do not include `mandate-scoped`, naming `wa-owner policy set` as the fix.

#### Scenario: Warning when the profile blocks the open path

- **WHEN** the owner runs `wa-owner account preset acct_bot open --confirm-open` on an account whose policy profile is `read-only`
- **THEN** the update succeeds and the output warns that the open path needs the `mandate-scoped` profile and points to `wa-owner policy set`

### Requirement: Token write ceiling flags

`wa-owner token issue` MUST accept `--write-ceiling <mandate|known_chats>`, defaulting to `mandate`. `wa-owner token ceiling <tokenId> --write-ceiling <mandate|known_chats>` MUST change the ceiling of an existing token. `wa-owner token list` and its `--json` output MUST show `writeCeiling` for every token.

#### Scenario: Issue with an open ceiling

- **WHEN** the owner issues a token with `read` and `send:text` scopes and `--write-ceiling known_chats` with a valid step-up credential
- **THEN** `token list --json` shows `writeCeiling: "known_chats"` for that token

#### Scenario: Default ceiling on issue

- **WHEN** the owner issues a token without `--write-ceiling`
- **THEN** `token list --json` shows `writeCeiling: "mandate"`

### Requirement: Token write ceiling step-up, validation and batching

Raising a ceiling MUST require step-up under `token:update_ceiling`; lowering or keeping it MUST NOT. An invalid ceiling value MUST fail with `ERR_VALIDATION`. Raising a ceiling above `mandate` on a token with neither `read` nor `media:download` scope MUST fail with `ERR_VALIDATION`, as issuance does. `token:update_ceiling` MUST NOT be accepted in `batch`.

#### Scenario: Raising the ceiling needs step-up and lowering does not

- **WHEN** the owner runs `token ceiling tok_a --write-ceiling known_chats` without step-up, and then `token ceiling tok_a --write-ceiling mandate` without step-up
- **THEN** the first call fails with `ERR_STEP_UP_REQUIRED` and the second succeeds

#### Scenario: Raising the ceiling of a send-only token is rejected

- **WHEN** the owner runs `token ceiling tok_a --write-ceiling known_chats` for a token with only `send:text` scope
- **THEN** the command fails with `ERR_VALIDATION`
