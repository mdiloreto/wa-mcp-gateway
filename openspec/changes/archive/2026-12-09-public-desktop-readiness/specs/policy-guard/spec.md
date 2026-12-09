# Policy Guard Spec Delta

## ADDED Requirements

### Requirement: Personal account single-alias mandate scope and explicit multi-alias override
For accounts with `role: "personal"`, mandate creation and renewal MUST restrict `aliasIds` to a single target alias by default, rejecting multi-alias mandates with `ERR_VALIDATION` unless the owner supplies an explicit step-up-bound multi-alias override flag.

#### Scenario: Multi-alias mandate on personal account fails closed without explicit override
- **WHEN** an owner attempts to create a mandate on `acct_personal` (`role: "personal"`) targeting `["alias_savings_group", "alias_telecom_bot"]` without the explicit multi-alias override flag
- **THEN** policy evaluation rejects the request with `ERR_VALIDATION` explaining the single-alias default for personal accounts
- **AND** creating the same multi-alias mandate on `acct_bot` (`role: "bot"`) succeeds without requiring the override

#### Scenario: Explicit step-up-bound override allows multi-alias mandate on personal account
- **WHEN** an owner completes step-up confirmation bound to the explicit multi-alias override flag for `acct_personal`
- **THEN** mandate creation succeeds and records both the override flag and a structured risk warning in the response and audit metadata

### Requirement: Personal account conservative human-pacing default rolling rate limit
For accounts with `role: "personal"`, mandate creation MUST apply a conservative default human-pacing rolling `rateLimit` when none is specified and reject clearing the rate limit unless explicitly overridden under step-up, while preserving existing `bot` account mandate behavior.

#### Scenario: Personal account mandate receives default human-pacing rate limit when omitted
- **WHEN** an owner creates a mandate on `acct_personal` (`role: "personal"`) for `alias_telecom_bot` without specifying `--rate-count` or `--rate-period-seconds`
- **THEN** policy guard applies the conservative default human-pacing rolling `rateLimit` (such as `count: 5, periodSeconds: 3600`) and enforces it across send and claim paths
- **AND** attempting `mandate renew --clear-rate-limit` on `acct_personal` fails closed with `ERR_VALIDATION` unless explicitly overridden under step-up

### Requirement: Personal account risk warnings and preserved fail-closed invariants
Mandate creation, renewal, or `approvalMode: "auto"` on a `role: "personal"` account MUST emit explicit structured risk warnings in owner responses and audit metadata while unconditionally preserving `read-only` account defaults, PN/LID self-chat denial, lethal-trifecta tainting, and `ERR_SECRET_TRIPWIRE`.

#### Scenario: Personal account auto-approval emits risk warnings and preserves core invariants
- **WHEN** an owner creates a mandate on `acct_personal` (`role: "personal"`) with `approvalMode: "auto"`
- **THEN** the response and immutable audit metadata include explicit personal-account risk warnings (highlighting elevated account-ban and blast-radius exposure)
- **AND** `acct_personal` still enforces `read-only` default before policy changes, absolute PN/LID self-chat denial (`ERR_FORBIDDEN_SELF_CHAT`), lethal-trifecta token tainting, and `ERR_SECRET_TRIPWIRE` on outbound payloads

### Requirement: Step-up gating for group creation and account role updates
Operation-bound step-up confirmation MUST additionally gate `group:create` and `account:update` (including role changes between `bot` and `personal`) using the same `sha256(op + RFC 8785 canonical params)` binding, 5-attempt limit, and 5-minute TTL.

#### Scenario: Step-up code for group create cannot be replayed on account role update
- **WHEN** a step-up confirmation code bound to `group:create` for `alias_savings_group` is replayed against `account:update` to change `acct_personal` from `personal` to `bot`
- **THEN** step-up verification fails closed with `ERR_STEP_UP_INVALID` and invalidates the challenge
