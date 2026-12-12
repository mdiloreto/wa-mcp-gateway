# Core Contracts Spec Delta

## ADDED Requirements

### Requirement: Account and token write axis schemas

`core-contracts` MUST export strict enum schemas `AccountWriteScopeSchema` (`none | mandate | known_chats`), `AccountOpenApprovalSchema` (`required | elevation | auto`), `AccountMediaApprovalSchema` (`required | auto`) and `TokenWriteCeilingSchema` (`mandate | known_chats`), and a strict object schema `AccountSendQuotaSchema` with optional positive-integer fields `perMinute`, `perHour`, `perDay` and `distinctRecipientsPerDay` that rejects unknown keys, zero, negatives and non-integers. It MUST export normalizer functions that map a missing or null value to the narrow default (`mandate`, `required`, `required`, `{}` and `mandate` respectively) and throw `ERR_VALIDATION` on an invalid value. It MUST export a preset table constant that holds the axes of each owner preset (`read-only`, `allowlist`, `elevated`, `open-supervised`, `open`).

#### Scenario: Missing values normalize to the narrow defaults

- **WHEN** the normalizers receive `undefined` or `null`
- **THEN** they return `mandate` for write scope, `required` for open approval, `required` for media approval, `{}` for send quota and `mandate` for write ceiling

#### Scenario: Strict schemas reject unknown values

- **WHEN** `AccountWriteScopeSchema` parses `any_number`, `AccountSendQuotaSchema` parses `{ perHour: 0 }`, and `AccountSendQuotaSchema` parses `{ perWeek: 5 }`
- **THEN** all three parses fail

#### Scenario: Preset table matches the documented axes

- **WHEN** a test reads the preset table entry for `open`
- **THEN** it holds `writeScope: "known_chats"`, `openApproval: "auto"`, `mediaApproval: "required"` and the default send quota, and every entry parses against the axis schemas

### Requirement: Account and token DTOs carry write axes

`core-contracts` owns the account DTO, the owner account update body and the shared `TokenWriteCeilingSchema`. The account DTO and the owner account update body MUST carry optional `writeScope`, `openApproval`, `mediaApproval` and `sendQuota` using the schemas above. The broker's owner token issue body and token ceiling update body are defined in the broker and the token record is a durable-store type; they MUST reuse `TokenWriteCeilingSchema` and stay strict. All of these schemas MUST reject an unknown field or an out-of-enum value. A DTO that omits the fields MUST remain valid so earlier clients keep working.

#### Scenario: Update body accepts the new fields

- **WHEN** the owner account update body schema parses `{ writeScope: "known_chats", openApproval: "required", sendQuota: { perDay: 100 } }`
- **THEN** the parse succeeds

#### Scenario: Update body rejects an invalid axis value

- **WHEN** the owner account update body schema parses `{ openApproval: "always" }`
- **THEN** the parse fails

#### Scenario: Older account DTO without axes still parses

- **WHEN** the account DTO schema parses an account object that has no write axis fields
- **THEN** the parse succeeds

### Requirement: Agent-facing contracts do not change for write axes

The change MUST NOT add an MCP tool, MUST NOT add a raw JID to any agent-facing schema, and MUST NOT add the write axes to any agent-visible response other than what token introspection already shows for the calling token. `MCP_TOOL_NAMES` MUST keep its current 12 entries.

#### Scenario: Tool list is unchanged

- **WHEN** a test reads `MCP_TOOL_NAMES`
- **THEN** it contains the same 12 tool names as before this change

#### Scenario: Agent account listing hides write axes

- **WHEN** an agent calls `wa_accounts_list`
- **THEN** the response contains no `writeScope`, `openApproval`, `mediaApproval` or `sendQuota` field
