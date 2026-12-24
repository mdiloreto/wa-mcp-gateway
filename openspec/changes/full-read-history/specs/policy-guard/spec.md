## ADDED Requirements

### Requirement: Read synchronization preserves write limits

The gateway MUST prevent synchronized discovery aliases from being covered by broad elevation grants. An open send to such an alias MUST always require owner approval, whatever the account's `openApproval`, and MUST be denied as for a missing alias once the account's read mode no longer shows the alias to agents. Full mode MUST preserve blacklists, self-chat exclusion and token restrictions.

#### Scenario: A previously unknown chat is synchronized

- **WHEN** an agent with open write access sends to a discovery-only alias that the read mode still shows, with `openApproval` set to `auto`
- **THEN** the gateway creates a `pending_approval` outbox row and does not dispatch it before owner approval

#### Scenario: The read mode hides the synchronized chat

- **WHEN** an agent with open write access sends to a discovery-only alias after the read mode was narrowed so the alias is hidden
- **THEN** the gateway denies the send exactly as for a missing alias
