## Why

Owners need to inspect older conversations, including their own messages, without making reactive agents process imported rows as new messages.

## What Changes

- Add an explicit full read mode and an owner-approved history import.
- Store imported history separately from the live message window.
- Support literal search and newest-first pagination within the existing message list tool.

## Capabilities

### New Capabilities

### Modified Capabilities

- `owner-plane` adds an account mode and a gated import.
- `durable-store` adds scoped historical reads and import retention.
- `mcp-server` exposes search and history metadata.
- `policy-guard` separates synchronized chat visibility from write authorization.

## Impact

Schema v7 indexes existing messages. Existing account modes and token scopes remain unchanged. Full imports may consume additional disk space and depend on the linked phone's history availability.
