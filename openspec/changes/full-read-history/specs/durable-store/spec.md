## ADDED Requirements

### Requirement: History storage and wait isolation

The store MUST preserve the existing account modes during migration and keep full imports outside the rolling live limit. Imported rows MUST neither notify waiters nor appear in the immediate wait query.

#### Scenario: An old chat is imported

- **WHEN** a full import exceeds 500 messages for one chat
- **THEN** the retained live messages remain available and the import triggers no live delivery

### Requirement: Scoped historical pages

The store MUST order backward pages by descending timestamp and sequence and apply account, alias and participant visibility before the page limit.

#### Scenario: Two results have equal timestamps

- **WHEN** a caller follows the backward cursor with a page size of one
- **THEN** each matching authorized message appears once
