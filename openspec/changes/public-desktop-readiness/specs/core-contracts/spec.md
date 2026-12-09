# Core Contracts Spec Delta

## ADDED Requirements

### Requirement: AccountRoleSchema and account role metadata
`core-contracts` MUST define pure `z.strictObject`-compatible `AccountRoleSchema` (`"bot" | "personal"`, defaulting to `"bot"` in normalization/store defaults) and expose `role` on `AccountSchema` and `AgentAccountSummarySchema` without leaking raw JIDs or adding combinators (`.transform`, `.pipe`, `.refine`).

#### Scenario: Account schemas accept bot and personal roles and reject unknown roles
- **WHEN** `AccountSchema` or `AgentAccountSummarySchema` validates an account payload with `role: "bot"` or `role: "personal"`
- **THEN** validation succeeds under `z.strictObject` and JSON Schema export emits `additionalProperties: false`
- **AND** supplying an undeclared role such as `"admin"` or extra keys fails with `ERR_VALIDATION`

#### Scenario: Omitted role defaults safely to bot in account normalization
- **WHEN** an account creation DTO omits `role`
- **THEN** the account role normalizer resolves `"bot"` without requiring Zod `.transform` or `.default` combinators that break pure strict JSON Schema export

### Requirement: Owner group creation RPC and known-chat discovery DTOs
`core-contracts` MUST define pure `z.strictObject` schemas for the `createGroup` Transport RPC command (`subject`, optional participant JIDs/E.164, returning canonical group JID and metadata), Owner `group create` DTOs (including auto-registered alias metadata), and Owner-only `listKnownChats` discovery DTOs, while keeping Agent Plane MCP strictly at 12 tools (no `wa_group_create`).

#### Scenario: createGroup Transport RPC and Owner DTOs validate strictly
- **WHEN** a caller validates a `createGroup` command with `subject: "Household Savings"`, optional participants `["+15550101001"]`, and alias metadata `{ alias: "alias_savings_group", displayName: "Household Savings" }`
- **THEN** the `z.strictObject` DTOs validate cleanly and return canonical group JID (`120363000000000001@g.us`) and group metadata strictly on Transport/Owner schemas
- **AND** `MCP_TOOL_NAMES` and `TOKEN_SCOPE_TOOL_MAP` remain locked to the exact 12 Agent Plane tools with zero `wa_group_create` tool

#### Scenario: Owner listKnownChats DTO remains strictly Owner Plane
- **WHEN** the broker serializes synced known chats (`jid`, `type`, `displayName`, `lastActivityAt`, optional `registeredAliasId`) using the Owner `listKnownChats` DTO
- **THEN** the DTO validates strictly on Owner Plane routes while Agent Plane schemas (`AgentAliasSchema`, `AgentMessageSchema`) continue to reject raw `jid` fields with `ERR_VALIDATION`

### Requirement: Structured untrusted menuOptions on AgentMessageSchema
`AgentMessageSchema` and `TransportInboundMessageEventPayloadSchema` MUST support optional structured `menuOptions` (`menuKind`: `"buttons" | "list" | "native_flow"`, bounded option list with sanitized `id`, `label`, optional `description`, and optional `expiresAtHint`) framed with `untrusted: true`, Unicode-sanitized, and free of raw JIDs.

#### Scenario: Structured menuOptions validates under z.strictObject with untrusted framing
- **WHEN** an inbound message from `alias_telecom_bot` carries `menuOptions` with `menuKind: "native_flow"`, `untrusted: true`, options `[{ id: "opt_balance", label: { untrusted: true, value: "Check Balance", truncated: false }, description: { untrusted: true, value: "View current plan", truncated: false } }]`, and optional `expiresAtHint`
- **THEN** `AgentMessageSchema` validates the payload cleanly with `additionalProperties: false` and strips hidden bidi/zero-width/Unicode-tag controls from `label` and `description`
- **AND** injecting an undeclared `rawJid` field inside `menuOptions` fails with `ERR_VALIDATION`

### Requirement: Additive V1.2 gateway capability flags
`core-contracts` MUST extend the `gatewayCapabilities` enum with three additive V1.2 flags (`owner_group_create`, `structured_menu_options`, `account_role_metadata`) alongside all eight V1.1 flags while preserving `MCP_TOOL_NAMES` at exactly 12 tools and pure JSON Schema export (`additionalProperties: false`).

#### Scenario: WaAccountsListOutputSchema validates all V1.1 and V1.2 gatewayCapabilities flags
- **WHEN** `WaAccountsListOutputSchema` validates a V1.2 broker response containing all eight V1.1 flags plus `owner_group_create`, `structured_menu_options`, and `account_role_metadata`
- **THEN** schema validation succeeds cleanly and JSON Schema export preserves `additionalProperties: false` without expanding `MCP_TOOL_NAMES` beyond 12 tools
