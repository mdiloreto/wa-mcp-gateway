# Policy Guard Spec Delta

## ADDED Requirements

### Requirement: Step-up gating for chat history backfill

Operation-bound step-up confirmation MUST additionally gate `chat:backfill` using the same `sha256(op + RFC 8785 canonical params)` binding over `{ accountId, alias, count }`, with the same 5-attempt limit and 5-minute TTL as the other sensitive Owner Plane operations. A challenge bound to `chat:backfill` MUST NOT be replayable against another gated operation, and a challenge bound to different backfill parameters MUST be rejected and invalidated.

#### Scenario: Step-up code bound to one backfill cannot be replayed on another operation or parameter set

- **WHEN** a step-up confirmation code issued for `chat:backfill` with `{ accountId: "acct_bot", alias: "finance", count: 50 }` is submitted for `group:create`, or for `chat:backfill` with a different alias or count
- **THEN** verification fails closed with `ERR_STEP_UP_INVALID` and invalidates the challenge

#### Scenario: Missing step-up blocks backfill before transport

- **WHEN** `chat:backfill` is invoked without a step-up credential after enrollment
- **THEN** the broker rejects with `ERR_STEP_UP_REQUIRED` and no transport history request is made
