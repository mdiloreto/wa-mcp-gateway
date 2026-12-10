# Policy Guard Specification

## Purpose

Enforces fail-closed authorization across the Owner and Agent Planes, including policy profiles, `group-allowlist` composition, token-bound mandates, approve/claim re-evaluation, fail-closed lethal-trifecta tainting, PN/LID self-chat denial, constant-time capability token verification, bootstrapped operation-bound step-up verification, outbound secret tripwire scanning, and media validation.

## ADDED Requirements

### Requirement: Fail-closed account policy profiles and group-allowlist composition
Each account SHALL default to `read-only` and support `read-only`, `mandate-scoped`, and `group-allowlist` profiles; `group-allowlist` permits sends only to allowlisted group aliases and when composed with `mandate-scoped` BOTH allowlist membership and an active bound mandate MUST pass, denying unknown aliases or raw JIDs with `ERR_POLICY_DENIED`.

#### Scenario: Group-allowlist composed with mandate-scoped enforces both rules
- **WHEN** an account runs `group-allowlist` composed with `mandate-scoped` and an agent sends to a group in the allowlist without an active matching mandate
- **THEN** evaluation fails closed with `ERR_POLICY_DENIED`

#### Scenario: Bypassing pending_approval requires explicit owner mandate override
- **WHEN** a non-tainted mandate specifies `approvalMode: "auto"` (configured via step-up-gated owner command) for an allowlisted target
- **THEN** eligible text sends queue directly as `queued`, whereas all default mandates without that override enter `pending_approval`

### Requirement: Mandate-to-token binding and approve/claim re-evaluation
Every mandate MUST explicitly bind authorized callers via `tokenIds[]` (preventing other tokens on the same account from inheriting the mandate), and the broker MUST re-evaluate token validity, mandate expiry/revocation, and self-chat denial at BOTH `outbox approve` and `outbox claim`, transitioning failed rows to `cancelled` (`cancelReason: "policy_reeval"`) and refunding budget.

#### Scenario: Unbound token cannot use another token's mandate
- **WHEN** Token B invokes `wa_send_text` on account A where an active mandate lists only `tokenIds: [tokenA]`
- **THEN** evaluation rejects the send with `ERR_POLICY_DENIED`

#### Scenario: Revoked token or expired mandate cancels pending item at claim
- **WHEN** a `pending_approval` or `queued` outbox row reaches approve or claim after its token was revoked or its mandate expired/revoked
- **THEN** re-evaluation transitions the row to `cancelled` with `cancelReason: "policy_reeval"` and refunds the mandate budget

### Requirement: Absolute PN and LID self-chat denial with pre-storage drop
Policy evaluation and inbound ingestion MUST normalize self-chat across BOTH `<pn>@s.whatsapp.net` and `<lid>@lid` forms after stripping `:N` device suffixes, unconditionally reject granting self-chat to any agent alias, mandate, or allowlist (`ERR_FORBIDDEN_SELF_CHAT`), and drop all self-chat inbound and `fromMe` events before storage, audit, and Agent APIs.

#### Scenario: LID or device-suffixed self-chat JID is denied
- **WHEN** an alias, mandate, or agent request targets `<self_lid>:4@lid` or `<self_pn>:12@s.whatsapp.net`
- **THEN** policy guard rejects the request with `ERR_FORBIDDEN_SELF_CHAT`

#### Scenario: Self-chat step-up messages never enter storage or audit
- **WHEN** an inbound or `fromMe` event arrives for the linked account's PN or LID self-chat JID
- **THEN** the broker drops the event before writing to `messages`, `audit_events`, or Agent API waiters

### Requirement: Fail-closed lethal-trifecta token tainting
Any capability token issued with a read scope (`read` or `media:download`) MUST be marked tainted at issuance and persisted durably across broker restarts; `wa_media_download` also preserves/marks taint, while an empty `wa_messages_wait` timeout adds no taint; sends to group chats or from tainted tokens SHALL default to `pending_approval`.

#### Scenario: Token issued with read scope is tainted immediately and across restart
- **WHEN** a token with `read` and `send:text` scopes submits a send before or after a broker restart under default mandate policy
- **THEN** the token's durable `tainted: true` flag forces the outbox row into `pending_approval` with `approvalReason: "lethal_trifecta"`

### Requirement: Constant-time capability token verification and oracle-free scoping
Capability tokens MUST be 256-bit cryptographically random, displayed once on issue, persisted only as SHA-256 digests, verified in constant time against expiry, revocation, and `TokenScope` -> tool permissions on every Agent API call, and MUST return `ERR_NOT_FOUND` for out-of-scope accounts (indistinguishable from nonexistent accounts).

#### Scenario: Out-of-scope account returns ERR_NOT_FOUND
- **WHEN** a valid token scoped only to account A queries account B (which exists) or account Z (which does not exist)
- **THEN** both requests return identical `ERR_NOT_FOUND` responses without leaking account existence

#### Scenario: Missing tool scope returns ERR_POLICY_DENIED
- **WHEN** a token with `scopes: ["read"]` invokes `wa_media_stage` or `wa_send_text`
- **THEN** token scope evaluation rejects the call with `ERR_POLICY_DENIED`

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
Media staging MUST validate magic bytes against `application/pdf`, `image/png`, `image/jpeg`, `image/webp`, and `audio/ogg`, MUST reject `text/plain` (`ERR_MEDIA_INVALID`), MUST enforce decoded caps (≤ 4 MiB agent inline, ≤ 64 MiB owner → `ERR_MEDIA_TOO_LARGE`), and MUST default media sends to `pending_approval`.

#### Scenario: Spoofed MIME or text/plain fails magic-byte validation
- **WHEN** an agent or owner stages `text/plain` or plaintext bytes claiming `application/pdf`
- **THEN** validation fails with `ERR_MEDIA_INVALID`

#### Scenario: Valid media send defaults to pending_approval
- **WHEN** an agent submits `wa_send_media` with a valid staged PDF under default policy
- **THEN** policy evaluation requires owner approval and creates the outbox item in `pending_approval` state
