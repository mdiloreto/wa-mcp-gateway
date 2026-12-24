## Context

Insertion order supports forward cursors but cannot establish when an imported message was sent. WhatsApp also supplies names that the owner has never verified.

## Decisions

- Retain the monotonic live cursor. Historical pages use descending timestamp and sequence, including a sequence tie-breaker for messages sent together.
- Apply account, alias and participant filters before pagination. Bind literal searches as a single quoted FTS phrase.
- Require separate approvals to widen an account and run a bulk import. Synchronizing a chat cannot grant open write access without owner approval: an open send to a history alias always waits for the owner, and a wildcard elevation grant never covers it.
- Exclude history from notification and initial wait queries. Keep full-only archive rows outside rolling retention and hide them when the owner narrows the mode.

## Risks and migration

Back up the database before installing schema v7. The migration leaves existing modes intact and builds the search index. Restore the pre-upgrade backup before rolling back to an older broker. Monitor free disk space during all-available imports. Timeouts and unsupported anchors can leave gaps even when the phone returned messages.
