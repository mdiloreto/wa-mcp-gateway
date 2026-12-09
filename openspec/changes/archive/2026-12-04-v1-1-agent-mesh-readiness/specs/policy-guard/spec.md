# Policy Guard Spec Delta

## MODIFIED Requirements

### Requirement: Mandate-to-token binding and approve/claim re-evaluation
Every mandate MUST explicitly bind authorized callers via `tokenIds[]` (preventing other tokens on the same account from inheriting the mandate), and the broker MUST re-evaluate token validity, mandate expiry/revocation, and self-chat denial at BOTH `outbox approve` and `outbox claim`, transitioning failed rows to `cancelled` (`cancelReason: "policy_reeval"`) and refunding budget, while claim-time rolling rate exhaustion MUST skip the row and leave it `queued`.

#### Scenario: Unbound token cannot use another token's mandate
- **WHEN** Token B invokes `wa_send_text` on account A where an active mandate lists only `tokenIds: [tokenA]`
- **THEN** evaluation rejects the send with `ERR_POLICY_DENIED`

#### Scenario: Revoked token or expired mandate cancels pending item at claim
- **WHEN** a `pending_approval` or `queued` outbox row reaches approve or claim after its token was revoked or its mandate expired/revoked
- **THEN** re-evaluation transitions the row to `cancelled` with `cancelReason: "policy_reeval"` and refunds the mandate budget

#### Scenario: Exceeded rolling rate limit at claim defers row without cancelling
- **WHEN** a queued outbox row reaches claim while other non-refunded rows for its mandate within the trailing `periodSeconds` window (anchored on `COALESCE(claimed_at, created_at)`) already meet `rateLimit.count`
- **THEN** claim skips the row and leaves it in `queued` state without cancelling it or refunding budget

### Requirement: Absolute PN and LID self-chat denial with pre-storage drop
Policy evaluation and inbound ingestion MUST normalize self-chat across BOTH `<pn>@s.whatsapp.net` and `<lid>@lid` forms after stripping `:N` device suffixes, unconditionally reject granting self-chat to any agent alias (across primary `jid` and DM `altJids`, failing closed on `@lid` `altJids` while account self-LID is unknown), mandate, or allowlist (`ERR_FORBIDDEN_SELF_CHAT`), and drop self-chat inbound and `fromMe` events across `remoteJid` and `remoteJidAlt` before storage.

#### Scenario: LID or device-suffixed self-chat JID is denied
- **WHEN** an alias, mandate, or agent request targets `<self_lid>:4@lid` or `<self_pn>:12@s.whatsapp.net`
- **THEN** policy guard rejects the request with `ERR_FORBIDDEN_SELF_CHAT`

#### Scenario: Self-chat JID in altJids or @lid altJid before self-LID is known fails closed
- **WHEN** an owner adds or updates an alias with `<self_lid>@lid` in `altJids`
- **THEN** policy guard rejects the mutation with `ERR_FORBIDDEN_SELF_CHAT`
- **AND** adding an `@lid` `altJid` while the account's own `lidJid` is still unknown fails closed until self-LID is learned

#### Scenario: Self-chat step-up messages never enter storage or audit
- **WHEN** an inbound or `fromMe` event arrives with the account's PN or LID self-chat JID in either `remoteJid` or `remoteJidAlt`
- **THEN** the broker drops the event before writing to `messages`, `audit_events`, or Agent API waiters

### Requirement: Constant-time capability token verification and oracle-free scoping
Capability tokens MUST be 256-bit cryptographically random, displayed once on issue, persisted only as SHA-256 digests, verified in constant time against expiry, revocation, and `TokenScope` -> tool permissions on every Agent API call, expose `readAliasIds` and `identityAliasIds` during introspection, and MUST return `ERR_NOT_FOUND` for out-of-scope accounts (indistinguishable from nonexistent accounts).

#### Scenario: Out-of-scope account returns ERR_NOT_FOUND
- **WHEN** a valid token scoped only to account A queries account B (which exists) or account Z (which does not exist)
- **THEN** both requests return identical `ERR_NOT_FOUND` responses without leaking account existence

#### Scenario: Missing tool scope returns ERR_POLICY_DENIED
- **WHEN** a token with `scopes: ["read"]` invokes `wa_media_stage` or `wa_send_text`
- **THEN** token scope evaluation rejects the call with `ERR_POLICY_DENIED`

#### Scenario: Token introspection returns readAliasIds and identityAliasIds faithfully
- **WHEN** a token issued with `readAliasIds: ["als_group"]` and `identityAliasIds: ["als_user1"]` (or legacy `null`) is introspected
- **THEN** introspection returns the verified `readAliasIds` and `identityAliasIds` values alongside `tokenId`, `accountIds`, `scopes`, `tainted`, and `expiresAt`

## ADDED Requirements

### Requirement: Fail-closed alias-scoped read, identity, media, and outbox authorization
When `readAliasIds` is non-null (`.min(1)`, rejecting `[]`), broker-authoritative policy MUST grant zero read access on accounts having no listed alias, reject unauthorized or nonexistent alias/media requests with identical `ERR_FORBIDDEN`, scope `wa_outbox_status` to caller principal or `readAliasIds` (identical error otherwise), and project `participantAliasId` only if in `identityAliasIds` (or `readAliasIds` when `identityAliasIds` is null).

#### Scenario: Nonexistent and unauthorized alias or media requests return identical ERR_FORBIDDEN
- **WHEN** a token with `readAliasIds: ["als_a"]` requests `als_b` or `als_nonexistent` on `wa_messages_list`/`wa_messages_wait`, or calls `wa_media_download` for an unauthorized or nonexistent `messageId`
- **THEN** every call fails closed with identical `ERR_FORBIDDEN` without revealing whether the alias or message exists

#### Scenario: Multi-account token with no readAliasIds on account B gets zero read access on account B
- **WHEN** a token has `accountIds: ["acct_a", "acct_b"]` and `readAliasIds: ["als_a1"]` (belonging only to `acct_a`) and queries `acct_b`
- **THEN** unfiltered `wa_aliases_list`, `wa_messages_list`, and `wa_messages_wait` on `acct_b` return empty results rather than failing open to account-wide reads, and any explicit alias filter on `acct_b` returns `ERR_FORBIDDEN`

#### Scenario: identityAliasIds grants group participant visibility without DM read access
- **WHEN** a token has `readAliasIds: ["als_group"]` and `identityAliasIds: ["als_alice"]`
- **THEN** group messages in `als_group` project `participantAliasId: "als_alice"` (while omitting unlisted participants), and reading `als_alice` DMs fails closed with `ERR_FORBIDDEN`

#### Scenario: wa_outbox_status enforces caller principal or readAliasIds boundary
- **WHEN** a scoped token queries `wa_outbox_status` for an outbox item belonging to another principal on an unauthorized alias or a nonexistent `outboxId`
- **THEN** both queries fail closed with identical `ERR_FORBIDDEN` without revealing outbox existence

### Requirement: Rolling-rate mandate limits and 90-day create/renew expiry cap
Mandate create and renew validation MUST reject `expiresAt` exceeding 90 days (`ERR_VALIDATION`, grandfathering existing mandates) and invalid or unpaired `rateLimit` values (`count` outside `1..10000` or `periodSeconds` outside `60..7776000`); send evaluation MUST check trailing-window usage anchored on `COALESCE(claimed_at, created_at)` alongside finite `budgetRemaining`, returning `ERR_RATE_LIMITED` when exceeded.

#### Scenario: Send exceeding mandate rolling rate returns ERR_RATE_LIMITED while budget remains
- **WHEN** an active mandate has `budgetRemaining: 50`, `rateLimit: { count: 3, periodSeconds: 3600 }`, and `3` non-refunded outbox rows within the trailing 3600 seconds
- **THEN** send policy evaluation rejects the next send attempt with `ERR_RATE_LIMITED` without creating an outbox item or debiting budget

#### Scenario: Invalid or unpaired rateLimit or expiry beyond 90 days fails create and renew
- **WHEN** mandate create or renew specifies `expiresAt` 91 days ahead, `periodSeconds: 30`, `periodSeconds: 8000000`, `count: 10001`, or only one of count/period
- **THEN** validation fails closed with `ERR_VALIDATION`
