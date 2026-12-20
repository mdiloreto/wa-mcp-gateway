# Durable Store Spec Delta

## ADDED Requirements

### Requirement: Transactional migration v6 for account write axes, token write ceiling and outbox authorization path

The store MUST add one additive transactional migration, version 6. It MUST NOT rewrite or delete existing rows. Version 6 MUST appear once in `schema_migrations`, and a second run MUST apply nothing. The migration's enum columns MUST reject values outside their `CHECK` sets below.

#### Scenario: Enum columns reject invalid values

- **WHEN** a statement writes `accounts.write_scope = 'any_number'`, `tokens.write_ceiling = 'none'` or `outbox.auth_path = 'other'`
- **THEN** the `CHECK` constraint rejects it

#### Scenario: Migration is recorded once

- **WHEN** migrations are applied twice to the same database
- **THEN** version 6 appears once in `schema_migrations` and the second run applies nothing

### Requirement: Migration v6 adds account write axis columns

The store MUST add `accounts.write_scope` (`NOT NULL DEFAULT 'mandate'`, `CHECK` in `none | mandate | known_chats`), `accounts.open_approval` (`NOT NULL DEFAULT 'required'`, `CHECK` in `required | elevation | auto`), `accounts.media_approval` (`NOT NULL DEFAULT 'required'`, `CHECK` in `required | auto`) and `accounts.send_quota_json` (`NOT NULL DEFAULT '{}'`). Pre-existing rows MUST read back with these narrow defaults.

#### Scenario: Upgrade keeps existing rows at the narrow defaults

- **WHEN** a database at schema version 5 with an account and a token is migrated
- **THEN** the account reads `writeScope: "mandate"`, `openApproval: "required"`, `mediaApproval: "required"` and `sendQuota: {}`, and the token reads `writeCeiling: "mandate"`

### Requirement: Migration v6 adds token write-ceiling and outbox auth_path columns

The migration MUST add `tokens.write_ceiling` (`NOT NULL DEFAULT 'mandate'`, `CHECK` in `mandate | known_chats`) and `outbox.auth_path` (nullable `TEXT`, `CHECK` in `mandate | elevation | open | policy`; `NULL` for rows created before the migration). Pre-existing tokens MUST read back with `writeCeiling: mandate`.

#### Scenario: Existing outbox rows have no recorded path

- **WHEN** a database at schema version 5 with outbox rows is migrated
- **THEN** every existing row reads `auth_path` as `NULL`

### Requirement: Repository read and write support for write axes

The accounts repository MUST read and write `writeScope`, `openApproval`, `mediaApproval` and `sendQuota` on create, get, list and update, validating them with the shared schemas and defaulting missing values to the narrow defaults.

#### Scenario: Account axes round-trip

- **WHEN** a test updates an account with `writeScope: "known_chats"` and `sendQuota: { perHour: 30 }` and reads it back
- **THEN** both values are returned unchanged and untouched axes keep their previous values

### Requirement: Tokens repository write-ceiling support

The tokens repository MUST read `writeCeiling` on every token read, accept it on create, and expose an update operation for it.

#### Scenario: Token ceiling update

- **WHEN** a test updates a token's `writeCeiling` to `known_chats` and reads the token
- **THEN** the token reports `known_chats` and its `updatedAt` advances

### Requirement: Rotated tokens reset write ceiling to mandate

A rotated token MUST get `writeCeiling: mandate` unless the rotation input states a ceiling explicitly; it MUST NOT inherit `known_chats` from the replaced token.

#### Scenario: Rotation does not inherit an open ceiling

- **WHEN** a token with `writeCeiling: "known_chats"` is replaced by a rotation that states no ceiling
- **THEN** the new token reads `writeCeiling: "mandate"`

### Requirement: Outbox repository records authorization path

The outbox repository MUST accept an authorization path on create, store it, and return it on every outbox record.

#### Scenario: Outbox row records its authorization path

- **WHEN** a test creates outbox rows with paths `open` and `mandate`
- **THEN** each record returns the path it was created with, and a row created without a path returns `null`

### Requirement: Account send-quota counting over outbox rows

The outbox repository MUST provide `countAccountUsageInWindow(accountId, windowStartIso, opts)` returning `{ count, distinctAliases, targetAliasAlreadyCounted }` for an account and window start: the number of outbox rows of that account, the number of distinct destination aliases among them, and whether the optional `opts.targetAliasId` is among those aliases, across all tokens and all authorization paths.

#### Scenario: Rows from different tokens are counted together

- **WHEN** token A and token B each have one `queued` row for `acct_bot` inside the window
- **THEN** the count for `acct_bot` is 2

#### Scenario: Distinct destinations are counted once

- **WHEN** three counted rows target two distinct aliases
- **THEN** the count is 3 and the distinct destination count is 2

#### Scenario: Target alias already counted

- **WHEN** the window holds rows for aliases `als_a` and `als_b`, and the query is made with `targetAliasId: "als_a"` and then with `targetAliasId: "als_c"`
- **THEN** the first result has `targetAliasAlreadyCounted: true` and the second `false`, both with `distinctAliases: 2`

### Requirement: Distinct recipients at claim

At claim, the store MUST restrict both distinct alias counts and target membership to rows with a non-null `claimed_at`. Other row counts retain the same reservation rules.

#### Scenario: An unclaimed reservation is not a contacted destination

- **WHEN** only queued rows target B in the window
- **THEN** B counts toward distinct recipients at acceptance but does not count at claim

### Requirement: Account usage counting row eligibility and exclusion

A row MUST count when `COALESCE(claimed_at, created_at)` is after the window start, `budget_refunded = 0` and `status` is not `cancelled` or `failed_prewrite`, the same rule as the existing mandate and elevation rolling-rate counts. The options MUST also accept an optional outbox id to exclude, so a row being claimed does not count itself.

#### Scenario: Cancelled and refunded rows do not count

- **WHEN** an account has one `cancelled` row, one `failed_prewrite` row, one row with `budget_refunded = 1` and one `queued` row inside the window
- **THEN** the count is 1

#### Scenario: Rows outside the window and other accounts are ignored

- **WHEN** a row of the account is older than the window start, and a row of another account is inside it
- **THEN** neither is counted
