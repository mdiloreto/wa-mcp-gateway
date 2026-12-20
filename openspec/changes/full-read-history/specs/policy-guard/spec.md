## ADDED Requirements

### Requirement: Read synchronization preserves write limits

The gateway MUST prevent synchronized discovery aliases from authorizing open sends or broad elevation grants. Full mode MUST preserve blacklists, self-chat exclusion and token restrictions.

#### Scenario: A previously unknown chat is synchronized

- **WHEN** an agent with open write access attempts to send to a discovery-only alias without explicit authorization
- **THEN** the gateway denies the send
