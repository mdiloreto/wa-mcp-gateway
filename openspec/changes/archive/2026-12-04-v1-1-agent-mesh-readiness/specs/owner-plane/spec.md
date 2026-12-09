# Owner Plane Spec Delta

## ADDED Requirements

### Requirement: DM alias secondary JIDs and LID/PN unification
`wa-owner alias add` and `wa-owner alias update` MUST accept repeatable/comma-separated `--alt-jid` for `dm` aliases only (rejecting `group` aliases with `ERR_VALIDATION`, binding into step-up, rejecting self-chat JIDs, and failing closed on `@lid` alt-JIDs until account self-LID is known); on ingest, the broker MUST unify DM chats via `(remoteJid, remoteJidAlt)` and resolve group `participantAliasId` via `(participantJid, participantAltJid)` without leaking raw JIDs.

#### Scenario: Owner registers DM alias with PN primary JID and LID alt-JID under step-up
- **WHEN** an owner completes step-up on a linked account with known self-LID and runs `wa-owner alias add --account bot --alias alice --type dm --name Alice --jid 15551234567@s.whatsapp.net --alt-jid 987654321@lid`
- **THEN** the broker persists both normalized JIDs in `alias_jid_index` pointing to the same `aliasId`
- **AND** both a DM arriving with `remoteJid: "987654321@lid"` and a group message with `participantJid: "987654321:3@lid"` unify to `alice`'s `aliasId`

#### Scenario: Group alias with --alt-jid or @lid alt-JID on unknown self-LID fails closed
- **WHEN** an owner passes `--alt-jid` to a `type: "group"` alias or passes an `@lid` `--alt-jid` while the account's own `lidJid` is unknown
- **THEN** the broker rejects the request with `ERR_VALIDATION` or `ERR_ACCOUNT_NOT_LINKED` without modifying `aliases`

### Requirement: Token read/identity alias scoping, rotation lineage, and unscoped-read warning
`wa-owner token issue` MUST accept step-up-bound `--read-aliases`, `--identity-aliases` (both rejecting empty sets with `ERR_VALIDATION`), and `--replaces <tokenId>` (inheriting `principal_id = COALESCE(old.principal_id, old.id)` for rotation-safe idempotency), and MUST emit a warning when issuing `read` or `media:download` without `--read-aliases`; broker message projection MUST filter `participantAliasId` by `identityAliasIds` (or `readAliasIds`) and alias existence.

#### Scenario: Issuing group-scoped token with --identity-aliases and --replaces preserves lineage
- **WHEN** an owner completes step-up and runs `wa-owner token issue --name expense-v2 --account bot --scope read,send:text --read-aliases als_expense --identity-aliases als_alice,als_bob --replaces tok_expense_v1`
- **THEN** the new token persists `readAliasIds`, `identityAliasIds`, and inherits `tok_expense_v1`'s `principal_id` with no unscoped-read warning
- **AND** messages in `als_expense` project `participantAliasId` only for existing aliases in `identityAliasIds` while DM reads on `als_alice` return `ERR_FORBIDDEN`

#### Scenario: Issuing read or media:download token without --read-aliases warns operator
- **WHEN** an owner completes step-up and runs `wa-owner token issue --name legacy-ro --account bot --scope read` without `--read-aliases`
- **THEN** the broker issues the token with `readAliasIds: null` for legacy compatibility and `wa-owner` prints a warning about unscoped account-wide read access

### Requirement: Anti-forgery cross-account origin tagging
On ingest, the broker MUST tag `origin: "gateway"` ONLY when `messageId` matches an `outbox` row across all accounts with `status IN ('claimed','dispatched','server_ack','delivered','read','uncertain')` AND the normalized inbound sender matches the sending account's PN or LID (or `fromMe === true`), otherwise tagging `"device"` and never exposing sender tokens.

#### Scenario: Spoofed message ID from external contact cannot forge origin gateway
- **WHEN** an external contact learns gateway `messageId: "3EB0XYZ"` and sends a message reusing that ID into a group observed by another account
- **THEN** the broker detects the inbound sender does not match the sending account's PN/LID and tags `origin: "device"`
- **AND** a genuine message sent by gateway account `personal` observed by `bot` (sender matches `personal`'s PN/LID) is tagged `origin: "gateway"`

### Requirement: Same-chat batched quoted message projection
On message reads for ALL tokens (scoped and legacy), the broker MUST expose `quotedMessageId` ONLY via batched per-page lookup confirming a matching row exists in `messages` or `outbox` with `account_id = record.accountId AND alias_id = record.aliasId`.

#### Scenario: Cross-chat or unknown quotedMessageId is stripped for all tokens via batched lookup
- **WHEN** a message in `als_a` carries `quotedMessageId: "3EB0OTHER"` belonging to `als_b` (or not found in `als_a`)
- **THEN** the broker strips `quotedMessageId` for both scoped and legacy tokens without emitting per-message N+1 queries
- **AND** when `"3EB0SAME"` exists in `messages` or `outbox` under `(accountId, als_a)`, `quotedMessageId` is included

### Requirement: Mandate rolling-rate CLI flags, renewal clearing, and owner-only expiry filter
`wa-owner mandate create` and `wa-owner mandate renew` MUST accept paired `--rate-count <n>` (`1..10000`) and `--rate-period-seconds <s>` (`60..7776000`) plus `--clear-rate-limit` on `renew` (preserving existing `rateLimit` when omitted, step-up bound, enforcing the 90-day expiry cap); owner-only `GET /owner/mandates` and `wa-owner mandate list` MUST support `--expiring-within-days <n>` and surface `rateLimit`, `rateUsedInWindow`, `expiringSoon`, and `lowBudget`.

#### Scenario: Renewing mandate preserves rateLimit by default and clears it with --clear-rate-limit
- **WHEN** an owner renews a rate-limited mandate without rate flags
- **THEN** the new mandate version inherits `rateLimit`
- **AND** renewing with `--clear-rate-limit` sets `rateLimit: null` (rejecting simultaneous `--clear-rate-limit` and `--rate-count` with `ERR_VALIDATION`)

#### Scenario: Owner-only expiring-within-days filter returns active soon-expiring mandates
- **WHEN** an owner runs `wa-owner mandate list --account bot --expiring-within-days 7 --json`
- **THEN** only non-revoked, non-expired mandates expiring within 7 days are returned with `expiringSoon: true`, edge-safe `lowBudget`, `rateLimit`, and `rateUsedInWindow` (and Agent `GET /v1/mandates` does not accept `expiringWithinDays`)

### Requirement: Broker V1.1 capability/scope advertisement and canonical send messageId
Broker `GET /v1/accounts` MUST return `gatewayCapabilities`, `readAliasIds`, and `identityAliasIds` (with `gatewayCapabilities` populated only once all flagged features are active), and send endpoints MUST include `messageId` whenever the outbox item has already been claimed or dispatched, matching `GET /v1/outbox/:id`.

#### Scenario: Accounts endpoint advertises V1.1 capabilities and caller token scopes
- **WHEN** an authenticated agent calls `GET /v1/accounts`
- **THEN** the response includes `gatewayCapabilities` (all eight V1.1 flags), the caller token's `readAliasIds`, and `identityAliasIds`
- **AND** replaying an idempotent send after claim or dispatch includes `messageId` matching `GET /v1/outbox/:id`
