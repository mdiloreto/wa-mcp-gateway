## ADDED Requirements

### Requirement: Explicit full read mode

The owner plane MUST require an operation-bound approval to enter full read mode. A read-only downgrade MUST hide full-only data without another approval. The open preset MUST continue to select all_except_blacklist.

#### Scenario: Owner reduces read access

- **WHEN** the owner changes only the mode from full to all_except_blacklist
- **THEN** the request succeeds without step-up and full-only rows become invisible

### Requirement: Account-scoped history import

The owner plane MUST bind chat:backfill-all to one account and either an explicit all-available selection or a per-chat count from 1 to 500, default 200. It MUST report timeouts, failures and stalled progress separately.

#### Scenario: Owner requests all available history

- **WHEN** the owner approves an all-available import for a full-mode account
- **THEN** the broker serially requests pages of up to 200 messages per eligible chat and stops each chat on exhaustion, timeout, failure or lack of progress
