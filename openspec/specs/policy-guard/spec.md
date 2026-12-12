# Policy Guard Specification

## Purpose

Enforces fail-closed authorization across the Owner and Agent Planes, including policy profiles, `group-allowlist` composition, token-bound mandates, approve/claim re-evaluation, fail-closed lethal-trifecta tainting, PN/LID self-chat denial, constant-time capability token verification, bootstrapped operation-bound step-up verification, outbound secret tripwire scanning, and media validation.

## Requirements

### Requirement: Fail-closed account policy profiles and group-allowlist composition
Each account SHALL default to `read-only` and support `read-only`, `mandate-scoped`, and `group-allowlist` profiles; `group-allowlist` permits sends only to allowlisted group aliases and when composed with `mandate-scoped` BOTH allowlist membership and an active bound mandate MUST pass, denying unknown aliases or raw JIDs with `ERR_POLICY_DENIED`.

#### Scenario: Group-allowlist composed with mandate-scoped enforces both rules
- **WHEN** an account runs `group-allowlist` composed with `mandate-scoped` and an agent sends to a group in the allowlist without an active matching mandate
- **THEN** evaluation fails closed with `ERR_POLICY_DENIED`

#### Scenario: Bypassing pending_approval requires explicit owner mandate override
- **WHEN** a non-tainted mandate specifies `approvalMode: "auto"` (configured via step-up-gated owner command) for an allowlisted target
- **THEN** eligible text sends queue directly as `queued`, whereas all default mandates without that override enter `pending_approval`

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

### Requirement: Fail-closed lethal-trifecta token tainting
Any capability token issued with a read scope (`read` or `media:download`) MUST be marked tainted at issuance and persisted durably across broker restarts; `wa_media_download` also preserves/marks taint, while an empty `wa_messages_wait` timeout adds no taint; sends to group chats or from tainted tokens SHALL default to `pending_approval`.

#### Scenario: Token issued with read scope is tainted immediately and across restart
- **WHEN** a token with `read` and `send:text` scopes submits a send before or after a broker restart under default mandate policy
- **THEN** the token's durable `tainted: true` flag forces the outbox row into `pending_approval` with `approvalReason: "lethal_trifecta"`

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

### Requirement: Step-up bootstrap and factor enrollment
Step-up MUST be bootstrapped via `wa-owner init` consuming a one-time owner-readable broker secret to enroll an initial TOTP or in-memory passphrase-derived key factor; any sensitive owner action invoked before enrollment MUST fail with `ERR_STEP_UP_NOT_ENROLLED`, and factor changes via `stepup enroll` MUST require existing step-up confirmation.

#### Scenario: Unenrolled gateway blocks sensitive owner ops with ERR_STEP_UP_NOT_ENROLLED
- **WHEN** an owner invokes `account link` or `token issue` before completing `wa-owner init`
- **THEN** the broker rejects the request with `ERR_STEP_UP_NOT_ENROLLED`

### Requirement: Operation-bound step-up verification across sensitive ops
Confirmation codes MUST bind to `sha256(op + RFC 8785 canonical params)` with a 5-attempt limit and 5-minute TTL, gating `mandate create/renew`, `policy set`, `token issue`, `outbox approve`, `account link`, `alias add/update/remove`, `account unlink`, `media stage`, `backup`, `outbox resolve`, and `stepup enroll`.

#### Scenario: Step-up code bound to operation A fails if replayed on operation B
- **WHEN** a confirmation code issued for `alias add` with JID X is submitted to approve `alias update` with JID Y or after 5 failed attempts
- **THEN** verification rejects the request with `ERR_STEP_UP_INVALID` and invalidates the challenge

### Requirement: Outbound secret and PII tripwire
Outbound text, captions, and filenames SHALL be scanned for high-signal secret patterns (API keys, private key headers, bearer tokens, `.env` assignments), blocking matches with `ERR_SECRET_TRIPWIRE` while documenting honestly that the scanner is a tripwire rather than full DLP and that PDFs rely on approval defaults.

#### Scenario: Outbound text containing an API key is blocked
- **WHEN** an agent attempts to send text containing a PEM private key block or provider API token pattern
- **THEN** evaluation blocks the send with `ERR_SECRET_TRIPWIRE` and logs the matched rule ID without storing the secret value

### Requirement: Strict media magic-byte, MIME allowlist, and size validation
Staging and downloads MUST match the declared MIME to PDF, PNG, JPEG, WebP or Ogg audio signatures or MP4 video, DOCX or XLSX container structure. Unsupported or mismatched media MUST fail with `ERR_MEDIA_INVALID`. Staging MUST enforce decoded limits of 4 MiB for agents and 64 MiB for owners (`ERR_MEDIA_TOO_LARGE`), including Ogg audio. Media sends MUST default to `pending_approval`.

#### Scenario: File signatures match the declared MIME
- **WHEN** the declared type is `application/pdf`, `image/png`, `image/jpeg`, `image/webp` or `audio/ogg`
- **THEN** the corresponding file signature is required

#### Scenario: MP4 validation requires a video track and media data
- **WHEN** a file declared as `video/mp4` has a supported MP4 brand in its initial `ftyp` box, a `vide` handler under `moov/trak/mdia/hdlr`, and a nonempty `mdat` box
- **THEN** the file passes container validation
- **AND** an audio-only track, a standalone `ftyp` header or a truncated box fails with `ERR_MEDIA_INVALID`

#### Scenario: DOCX and XLSX require matching non-macro Office packages
- **WHEN** a standard ZIP package contains `_rels/.rels` and a matching main part (`word/document.xml` for DOCX or `xl/workbook.xml` for XLSX) with the corresponding non-macro override in `[Content_Types].xml`
- **AND** the declared MIME matches DOCX (`application/vnd.openxmlformats-officedocument.wordprocessingml.document`) or XLSX (`application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`) respectively
- **THEN** it passes container validation within the limits of 4,096 entries, 128 MiB declared expanded size and 256 KiB expanded manifest size
- **AND** a generic ZIP, mismatched main part, VBA project, macro-enabled declaration, encrypted entry or unsafe path fails with `ERR_MEDIA_INVALID`

#### Scenario: The inbound voice note exception leaves staging limits unchanged
- **WHEN** an agent stages an Ogg audio file containing 4,194,305 decoded bytes
- **THEN** staging fails with `ERR_MEDIA_TOO_LARGE`

#### Scenario: Spoofed MIME or text/plain fails magic-byte validation
- **WHEN** an agent or owner stages `text/plain` or plaintext bytes claiming `application/pdf`
- **THEN** validation fails with `ERR_MEDIA_INVALID`

#### Scenario: Valid media send defaults to pending_approval
- **WHEN** an agent submits `wa_send_media` with a valid staged PDF under default policy
- **THEN** policy evaluation requires owner approval and creates the outbox item in `pending_approval` state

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

### Requirement: Personal account single-alias mandate scope and explicit multi-alias override
For accounts with `role: "personal"`, mandate creation and renewal MUST restrict `aliasIds` to a single target alias by default, rejecting multi-alias mandates with `ERR_VALIDATION` unless the owner supplies an explicit step-up-bound multi-alias override flag.

#### Scenario: Multi-alias mandate on personal account fails closed without explicit override
- **WHEN** an owner attempts to create a mandate on `acct_personal` (`role: "personal"`) targeting `["alias_savings_group", "alias_telecom_bot"]` without the explicit multi-alias override flag
- **THEN** policy evaluation rejects the request with `ERR_VALIDATION` explaining the single-alias default for personal accounts
- **AND** creating the same multi-alias mandate on `acct_bot` (`role: "bot"`) succeeds without requiring the override

#### Scenario: Explicit step-up-bound override allows multi-alias mandate on personal account
- **WHEN** an owner completes step-up confirmation bound to the explicit multi-alias override flag for `acct_personal`
- **THEN** mandate creation succeeds and records both the override flag and a structured risk warning in the response and audit metadata

### Requirement: Personal account conservative human-pacing default rolling rate limit
For accounts with `role: "personal"`, mandate creation MUST apply a conservative default human-pacing rolling `rateLimit` when none is specified and reject clearing the rate limit unless explicitly overridden under step-up, while preserving existing `bot` account mandate behavior.

#### Scenario: Personal account mandate receives default human-pacing rate limit when omitted
- **WHEN** an owner creates a mandate on `acct_personal` (`role: "personal"`) for `alias_telecom_bot` without specifying `--rate-count` or `--rate-period-seconds`
- **THEN** policy guard applies the conservative default human-pacing rolling `rateLimit` (such as `count: 5, periodSeconds: 3600`) and enforces it across send and claim paths
- **AND** attempting `mandate renew --clear-rate-limit` on `acct_personal` fails closed with `ERR_VALIDATION` unless explicitly overridden under step-up

### Requirement: Personal account risk warnings and preserved fail-closed invariants
Mandate creation, renewal, or `approvalMode: "auto"` on a `role: "personal"` account MUST emit explicit structured risk warnings in owner responses and audit metadata while unconditionally preserving `read-only` account defaults, PN/LID self-chat denial, lethal-trifecta tainting, and `ERR_SECRET_TRIPWIRE`.

#### Scenario: Personal account auto-approval emits risk warnings and preserves core invariants
- **WHEN** an owner creates a mandate on `acct_personal` (`role: "personal"`) with `approvalMode: "auto"`
- **THEN** the response and immutable audit metadata include explicit personal-account risk warnings (highlighting elevated account-ban and blast-radius exposure)
- **AND** `acct_personal` still enforces `read-only` default before policy changes, absolute PN/LID self-chat denial (`ERR_FORBIDDEN_SELF_CHAT`), lethal-trifecta token tainting, and `ERR_SECRET_TRIPWIRE` on outbound payloads

### Requirement: Step-up gating for group creation and account role updates
Operation-bound step-up confirmation MUST additionally gate `group:create` and `account:update` (including role changes between `bot` and `personal`) using the same `sha256(op + RFC 8785 canonical params)` binding, 5-attempt limit, and 5-minute TTL.

#### Scenario: Step-up code for group create cannot be replayed on account role update
- **WHEN** a step-up confirmation code bound to `group:create` for `alias_savings_group` is replayed against `account:update` to change `acct_personal` from `personal` to `bot`
- **THEN** step-up verification fails closed with `ERR_STEP_UP_INVALID` and invalidates the challenge
