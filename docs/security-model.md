# Security Model (`wa-mcp-gateway` V1 / V1.1 / V1.2 / V1.3)

This document defines the threat model, trust boundaries, 5-layer fail-closed permission hierarchy, explicit multi-JID blacklists, permission tiers (`L0`–`L4`), V1.1 alias-scoped multi-agent isolation guarantees, V1.3 Passkey WebAuthn (`ACR-3`) step-up authentication, atomic batch step-up, scoped JIT elevation grants, and explicit limitations enforced by `@wa-mcp-gateway/policy-guard` and the surrounding gateway planes.

## 1. Trust Boundaries: Owner Plane vs. Agent Plane

| Plane | Actors & Entrypoints | Privilege & Boundary |
| --- | --- | --- |
| **Owner Plane** | Human operator via host-installed `wa-owner` CLI -> `/run/wa-gateway/owner.sock` (`0600`, owner UID) or opt-in loopback `OwnerHttpBridge` (`127.0.0.1:8790`) | Full lifecycle administration (linking accounts, managing aliases, blacklists, policies, mandates, elevation grants, tokens, tiers, approving/resolving outbox items, atomic batches, backups). All **26** sensitive owner operations (`STEP_UP_GATED_OPS`) require operation-bound step-up confirmation. |
| **Agent Plane** | AI agents / MCP clients -> `apps/mcp-server` (loopback Streamable HTTP or `stdio` bridge) -> Broker Agent HTTP API v1 | Curated **12-tool** surface strictly locked across V1–V1.3, zero raw JIDs, zero owner commands, zero broker super-credential. Every JSON-RPC call forwards the caller's 256-bit capability token to `broker`, where `policy-guard` verifies digest, expiry, revocation, permission tier ceiling, `TokenScope`, blacklists, and account scope on every request. |
| **Transport Plane** | Pre-provisioned `transport-slot-k` containers (`baileys@7.1.1`) | Highest-risk attack surface (external WhatsApp connectivity + protobuf/media parsing). Isolated per slot (`auth-slot-k`, `rpc-slot-k`, `egress-slot-k`, unique `0400` HMAC secret), read-only root, non-root, `cap_drop: ALL`, egress restricted to `whatsapp.com`/`whatsapp.net:443` via `egress-proxy`. |

### Dedicated Agent OS User Requirement

On a developer workstation or host, **agents MUST run under a dedicated OS user distinct from the owner OS user**. If an agent process shares the owner's UID, it can directly:
- Connect to `/run/wa-gateway/owner.sock` (`0600`),
- Access `docker` or `sbx` sockets/volumes to read broker state or auth keys, or
- Attach to `wa-owner` via `ptrace` to intercept step-up credentials.

Host-installed `wa-owner doctor` enforces this boundary by failing hard if `agentUser` UID == owner UID, if `agentUser` can connect to `/run/wa-gateway/owner.sock`, if `kernel.yama.ptrace_scope == 0`, or if `agentUser` can access `docker`/`sbx`.

### Shared-OS-User `stdio` Bridge Token Caveat

Local MCP clients that connect via the thin `stdio` bridge typically store their capability token in client configuration files or process environments. **If multiple local agents execute under the same OS user, those processes can read each other's config files and steal each other's capability tokens.** Whenever cross-agent token isolation is required on a single host, run each agent profile under its own distinct OS user with `0600` config permissions.

## 2. Five-Layer Fail-Closed Precedence Chain (V1.3 Normative)

Every inbound ingest, read query, live wait delivery, media download, send request, approve-time re-evaluation, and claim-time re-evaluation evaluates in this exact fail-closed order. **Any earlier denial is terminal** and cannot be overridden by a lower layer:

### Layer 0: Hard Invariants (Immutable)
- **Absolute Self-Chat Denial (PN + LID)**: Self-chat (`<pn>@s.whatsapp.net` and `<lid>@lid`, including `:N` device suffixes and `altJids`) is dropped pre-storage and unconditionally rejected with `ERR_FORBIDDEN_SELF_CHAT`.
- **Outbound Secret/PII Tripwire**: Outbound `text`, `caption`, and `fileName` fields fail closed with `ERR_SECRET_TRIPWIRE`.
- **Media Validation**: Strict MIME allowlist (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`, `audio/ogg`, `video/mp4`, DOCX, XLSX), file signature and container checks, JPEG/WebP EXIF/GPS stripping, and size caps (`4 MiB` agent, `16 MiB` inbound Ogg downloads, `64 MiB` owner) -> `ERR_MEDIA_INVALID` / `ERR_MEDIA_TOO_LARGE`.

### Layer 1: Explicit Multi-JID Blacklists & Global `jid_pairs` (Hard Deny)
Explicit blacklists **ALWAYS win** over whitelists, `readMode: 'all_except_blacklist'`, mandates, and elevation grants:
- **Multi-JID + Global `jid_pairs` Model**: Stored in `chat_blacklists` (entry) + `chat_blacklist_jids` (normalized JID set) + optional `alias_id`. Whenever any inbound event carries a paired `(pnJid, lidJid)`, the broker records it in the global `jid_pairs (account_id, pn_jid, lid_jid, updated_at)` table and atomically extends matching active blacklist entries with the newly observed paired JID. Blacklist lookups resolve through BOTH `chat_blacklist_jids` and `jid_pairs`, catching LID-only group participants as soon as the PN↔LID pair has been seen.
- **Scopes & Levels**: Scopes `'read' | 'write' | 'both'`; levels account-wide (`tokenId === null`) and token-specific (`tokenId = 'tok_...'`). Adding by `aliasId` automatically resolves and includes the alias's primary `jid` and all `altJids`.
- **Tombstone Default vs. Hard Purge**: `blacklist:add` is **ungated** (defensive narrowing, rate-limited at `30` adds per 10 minutes per account) and immediately hides matching aliases/messages (including historical unaliased group participant rows via normalized `participant_jid`) from all agent read paths (tombstone semantics). Passing `purge: true` (`--purge`, forbidden on token-scoped blacklists) hard-deletes both chat rows and participant-authored group rows without advancing account `min_retained_seq`, and requires dedicated step-up confirmation (`blacklist:purge`).
- **Pre-Storage Drop & Personal Group Safety**: On inbound ingest, if `remoteJid`, `remoteJidAlt`, `participantJid`, or `participantAltJid` matches an account-wide `read`/`both` blacklist, the broker drops the event pre-storage (neither `messages` nor `audit_events` stores it). On `personal` accounts with any active `read`/`both` blacklist entry, group messages with unresolved-LID participants are dropped unless `allowUnresolvedLidAutoAlias` is explicitly enabled. (Third-party quote text of a blacklisted contact is out of scope.)
- **All 8 Read Paths + Oracle-Free Parity**: Account-wide and token-specific `read`/`both` blacklists are enforced across `wa_messages_list`, `wa_messages_wait` (re-checked on every wait-bus delivery), `wa_media_download`, `participantAliasId` projection, `quotedMessageId`, `wa_aliases_list`, `wa_outbox_status` / `wa_outbox_cancel`, and `wa_mandates_list`. Blacklisted resources return the **byte-identical** error envelope a nonexistent resource produces for that token class (`ERR_FORBIDDEN` for scoped tokens; `ERR_NOT_FOUND` on single-item lookups or omitted/empty on list filters for unscoped tokens).
- **Send-Path Parity (`write`/`both`)**: Checked at send, approve, and claim across primary `jid`, `altJids`, and `jid_pairs`; returns the exact same `ERR_POLICY_DENIED` envelope (`'Target must be a registered alias belonging to the account (raw JIDs are forbidden)'`).
- **Mutation Friction**: `blacklist:add` (without `purge`) is ungated; `blacklist:remove` and `blacklist:purge` (`blacklist:add` with `purge: true`) are step-up gated and NEVER allowed in `stepup:batch` or via elevation grants.

### Layer 2: Account `readMode` & HMAC `auto_` Aliases
- **Read modes** in increasing order are `whitelist` (default), `all_except_blacklist` and `full`. Widening requires `account:update` step-up. Lowering the read mode alone is ungated. Narrowing from `full` hides full-only messages, synchronized aliases and optional WhatsApp names. Returning to `whitelist` also hides ordinary auto aliases.
- **Full history** includes eligible owner messages and authorized imports. Synchronizing known chats produces separate `auto_sync_` aliases outside the normal inbound caps. After a downgrade to `all_except_blacklist`, an eligible live inbound message can convert an `auto_sync_` alias to `auto_live_` under the normal inbound caps. Full-only history stays hidden. Neither alias permits open sends or broad elevation grants. The caller still needs explicit write authorization. An alias's optional `untrustedName` remains separate from its opaque display name.
- **Strict Fail-Closed Auto-Alias Guards (C2, C5, H4, H5, M2, M3, R6, R13, R15)**:
  1. **Self-Identity Precondition (C2)**: Auto-aliasing is disabled whenever `account.pnJid === null || account.lidJid === null`. `GET /owner/health` and `GET /owner/accounts` expose `autoAliasState: { enabled, disabledReason, autoAliasCount, autoAliasCap }` so disabled states are never silent.
  2. **`fromMe` Guard (C2)**: Only full mode can create an auto alias from owner messages. Self-chat checks still apply.
  3. **Self-Identity Collision Recovery (C2)**: When a newly learned `pnJid` or `lidJid` collides with an existing `source: 'auto'` alias, the broker atomically deletes that auto-alias, purges its messages, and emits `high`-severity `auto_alias_purged_self_chat`. `PATCH /owner/accounts/:id/identity` is step-up gated (`account:identity`).
  4. **JID Domain Allowlist (C5/M3)**: Auto-aliases ONLY `@s.whatsapp.net`, `@lid`, and `@g.us`. Drops `@broadcast`, `@newsletter`, `@call`, and unknown domains.
  5. **Unresolved LID Quarantine (C5)**: `@lid` chats without a paired `remoteJidAlt` PN are not auto-aliased unless `allowUnresolvedLidAutoAlias` is explicitly enabled (`false` by default).
  6. **Irreversible HMAC Naming & Trusted Display Name (H4/H5/R13)**: `alias = auto_<12-hex HMAC-SHA256(brokerAliasHmacKey, accountId + "\0" + normalizedJid)>` using a broker-only 256-bit key in SQLite `broker_keys` (extending deterministically to 16-hex / 24-hex on collision). Owner `alias:add`/`alias:update` reserves prefix `auto_`. Auto-alias `displayName` is strictly set to the opaque `alias` string (never untrusted WhatsApp `pushName`).
  7. **Complete Reference Merge & Promotion (M2/R6)**: Paired `(remoteJid, remoteJidAlt)` resolving to duplicate auto-aliases or an owner+auto pair atomically merges and re-points every DB reference (`messages`, `alias_jid_index`, `outbox`, `mandates`, `elevation_grants`, `tokens`, `alias_prune_watermarks`, `chat_blacklists`, `idempotency_records`). Calling `alias:update` on an auto-alias promotes it to `source: 'owner'`.
  8. **DoS Caps (M3)**: Ordinary inbound auto aliases have a hard cap `MAX_AUTO_ALIASES_PER_ACCOUNT = 500` and rolling hourly cap `MAX_AUTO_ALIASES_PER_HOUR = 50`; overflow drops new auto-aliases and emits a rate-limited `warn` audit event. `wa_aliases_list` supports optional `limit`/`cursor` pagination while preserving the 12-tool surface.

### Layer 3: Permission Tiers (`L0`–`L4`, Pure Ceiling)
Tokens carry an optional `permissionTier: 'L0' | 'L1' | 'L2' | 'L3' | 'L4' | null` enforcing pure ceiling semantics (`effectiveScopes = token.scopes ∩ TIER_ALLOWED_SCOPES[tier]`):

| Tier | Name | Allowed Scopes / Ceiling Behavior |
| --- | --- | --- |
| `L0` | `locked` | Zero tools allowed (instant kill-switch). Moving a token to `L0` (or revoking it) atomically cancels all `pending_approval`/`queued` outbox rows (`cancelReason: 'policy_reeval'`, refunding budgets) and immediately aborts active `wa_messages_wait` waiters. |
| `L1` | `observer` | Read-only tools only (`read`, `mandates:read`, `media:download`). Zero outbound send/stage/cancel tools. |
| `L2` | `operator-gated` | Read + outbound (`send:*`, `media:stage`, `outbox:cancel`), **clamped** so every send always lands in `pending_approval` (overrides `approvalMode: 'auto'` on policies and mandates). |
| `L3` | `operator-delegated` | Read + outbound governed by active bound mandates (or `group-allowlist`), allowing `approvalMode: 'auto'` ONLY where the bound mandate explicitly sets `'auto'`. |
| `L4` | `elevated-session` | Same as `L3`, plus eligible to use active **Scoped JIT Elevation Grants**. |
| `null` | *(legacy)* | Retained for 100% V1–V1.2 backward compatibility; ranked as `L3` for tier-transition gating (`null -> L4` is a step-up-gated upgrade; `null -> L0..L3` is ungated). Issuing a new token with `permissionTier` omitted logs a `warn` audit event. |

- **Issuance Validation**: `token:issue` rejects any scope exceeding the requested `permissionTier` with `ERR_VALIDATION`.
- **Tier Transition Friction**: Downgrades (e.g. `L4 -> L3 -> L2 -> L1 -> L0`) are **ungated** kill-switches (`L3 -> L2` causes claim-time re-eval to cancel previously auto-queued rows with `policy_reeval`). Upgrades (`token:update_tier`) are step-up gated.
- **Rotation Safety**: Token rotation (`--replaces`) never implicitly inherits a higher `permissionTier` or active `elevation_grants`.

### Layer 4: Policy Profiles, Mandates & Scoped JIT Elevation Grants
- **Capability Tokens & Oracle-Free Scoping**: 256-bit random tokens (`wag_...`), stored as SHA-256 digests, verified in constant time. Non-null `readAliasIds` / `identityAliasIds`, same-chat `quotedMessageId` verification, anti-forgery `origin: "device" | "gateway"` tagging, and principal-scoped idempotency across `--replaces` rotation apply identically across V1.1–V1.3.
- **Policy Profiles & Mandates**: `read-only` (default, denies all outbound sends and `wa_media_stage`), `mandate-scoped` (90-day TTL cap, rolling `rateLimit`), `group-allowlist` (allowlisted group aliases), and explicit composition (both must pass).
- **Scoped JIT Elevation Grants (`elevation:grant` / `elevation:revoke`)**:
  - **Strict Scope**: Substitutes **ONLY** for the mandate-binding check under `mandate-scoped`. Never bypasses Layer 0 (self-chat, secret tripwire, media caps), Layer 1 (blacklists), Layer 3 (`L4` required), token `scopes`, `readAliasIds`, or account `policyProfiles` (rejected on `read-only` accounts).
  - **Precedence under `mandate-scoped`**: (1) explicit `requestedMandateId`, (2) matching active bound `Mandate`, (3) matching active bound `ElevationGrant` (only when `token.permissionTier === 'L4'`). `outbox` enforces `mandate_id IS NULL OR elevation_grant_id IS NULL` via SQLite trigger so budgets are never double-debited.
  - **Bounds**: Actions strictly subset of `['send:text', 'send:menu', 'send:media']`; TTL strictly `300s`–`3600s` (5–60 min); budget `1..100`; rolling `rateLimit` (`count: 1..1000`, `periodSeconds: 60..3600`, defaulting to `5/3600s` on `personal` accounts); `targetMode: 'all_except_blacklist'` covers ONLY `source: 'owner'` aliases (never `auto_` aliases), rejects `approvalMode: 'auto'`, and requires `--allow-multi-alias-personal` on `personal` accounts.
  - **Dedicated Approval Decision (`resolveElevationApprovalDecision`)**:
    - `send:media` -> **ALWAYS** `pending_approval` (`approvalReason: 'media_send'`), regardless of `grant.approvalMode`.
    - `tainted === true` -> **ALWAYS** `pending_approval` (`approvalReason: 'lethal_trifecta'`), regardless of `grant.approvalMode`.
    - `grant.targetMode === 'all_except_blacklist'` -> **ALWAYS** `pending_approval`.
    - `queued` **ONLY** when `grant.approvalMode === 'auto' && grant.targetMode === 'whitelist' && !tainted && action !== 'send:media'`.
  - **Approve-Time & Claim-Time Re-Evaluation**: `outbox` tracks `owner_approved_at` so claim-time re-eval distinguishes explicit owner approvals from auto-queued rows; pending elevation rows older than 24h fail approve-time re-eval (`ERR_ELEVATION_EXPIRED`); active rate-limited rows are deferred (skipped, not cancelled).
- **Account Write Axes, Token Write Ceiling & the Open Path**:
  - **Axes (account)**: `writeScope: 'none' | 'mandate' | 'known_chats'` (default `'mandate'`, today's behaviour), `openApproval: 'required' | 'elevation' | 'auto'` (default `'required'`), `mediaApproval: 'required' | 'auto'` (default `'required'`), and `sendQuota: { perMinute?, perHour?, perDay?, distinctRecipientsPerDay? }` (default `{}`, meaning no account limit). `writeScope: 'none'` denies every agent send on every path, including mandate-backed rows at approve and claim.
  - **Token write ceiling**: Each token also carries `writeCeiling: 'mandate' | 'known_chats'` (default `'mandate'`). The effective write scope is the narrower of the two (`min` by `none < mandate < known_chats`), except that account `writeScope: 'none'` always denies. Raising a ceiling requires step-up (`token:update_ceiling`, bound to `{ tokenId, writeCeiling }`); lowering it is ungated. A ceiling above `'mandate'` is rejected with `ERR_VALIDATION` for a token holding neither `read` nor `media:download`, at issuance and on raise alike. Token rotation never inherits a ceiling: a rotated token gets `'mandate'` unless the rotation explicitly states one.
  - **Resolution order (inside the `mandate-scoped` branch only)**: (1) a matching active mandate authorizes as today, and rate exhaustion denies the send. An exhausted mandate budget still permits an eligible L4 elevation grant when the caller did not pin a mandate, but blocks the open path. Revoked or expired mandates do not block the open path; (2) otherwise an elevation grant covering the alias authorizes as today, now including `auto_` aliases when `writeScope` is `'known_chats'`; (3) otherwise, with effective scope `'known_chats'`, the **open path** authorizes a send to any chat that already has an alias on the account (never a bare number, and no alias is created by sending), subject to the write blacklist and any token `readAliasIds` restriction. `openApproval: 'auto'` queues the send, `'required'` creates a `pending_approval` row for owner approval, and `'elevation'` denies (a grant is then the only route). The L2 clamp to `pending_approval` applies on every path. Account `mediaApproval: 'required'` applies only to open sends. Elevation always requires approval for media, and mandates keep their own approval rules. At approval and dispatch the broker cancels and audits open rows newly covered by a live mandate or eligible grant. A new send must use that authorization and its budget. Media staging follows the same shape: denied at `writeScope: 'none'`, and allowed with no mandate or grant when the effective scope is `'known_chats'` and `openApproval` is not `'elevation'`.
  - **Profile interaction**: The open path exists only as the fallback inside `mandate-scoped`. The pre-existing profile checks run first and are unchanged: `read-only` (or no profile) still denies every send, and the `group-allowlist` constraint still applies to the target before any path is tried. Account presets (`wa-owner account preset`) never change policy profiles; because `known_chats` without `mandate-scoped` silently authorizes nothing, both `account preset` and `account update` warn in that case and name `wa-owner policy set` as the fix.
  - **Taint on the open path**: With `openApproval: 'auto'`, a tainted token still queues on the open path, matching the existing rule for `auto` mandates, and the audit event records `tainted: true` so the decision stays visible. Nothing changes on the mandate or elevation paths, where taint still forces `pending_approval` under elevation grants.
  - **Account send quota**: When set, `sendQuota` caps sends across **all** tokens and paths on the account in rolling 60 s / 3600 s / 86400 s windows, plus distinct destination aliases per 86400 s (a destination already counted in the window does not consume a distinct slot). Pending and queued destinations reserve distinct slots at acceptance. At dispatch, only a prior claim counts as contact, so queued messages to the same destination cannot authorize one another after a limit reduction. The check runs at accept, after authorization, so a denied send never returns the rate-limit error, and again at claim, where exhaustion defers the row (it stays `queued`) rather than denying it. `{}` means no account limit, exactly as today; the `elevated`, `open-supervised`, and `open` presets ship `{ perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }`. The per-token mandate rate limit is unchanged.
  - **Prompt-injection risk of `open` (plainly)**: The `open` preset (`writeScope: 'known_chats'` with `openApproval: 'auto'`) lets an agent send to any known chat with no per-message owner approval. A prompt-injected agent can therefore be steered by a single malicious inbound message into sending arbitrary messages **as the owner** to any existing chat, and taint does not stop it on this path. That is the deliberate trade-off of `open`: it is off by default, needs two separate step-up opt-ins (account axes and token ceiling), and still sits behind the write blacklist, the account quota, and `mediaApproval`. Prefer `open-supervised` (`openApproval: 'required'`) unless unattended sending to known chats is the point.
  - **Re-evaluation**: The authorization path taken (`mandate | elevation | open | policy`) is stored on the outbox row (`auth_path`, migration v6; rows created before v6 keep today's logic). Open-path rows are re-checked at approve and claim against the **current** axes, token ceiling, and blacklist, so narrowing an account or lowering a ceiling takes effect immediately for queued rows; rows that no longer qualify are denied with an audit event, and quota exhaustion at claim defers instead of denying. Narrowing is ungated, so turning the open path off is immediate.

## 3. Owner Step-Up Authentication: Passkeys (`ACR-3`), Uniform Assurance & Atomic Batch

### 3.1 Verification-Time Assurance (`StepUpAcr`)
`StepUpAcr = 'mfa' | 'phishing_resistant'` is derived **strictly from the cryptographic verification method actually executed**:
- **`phishing_resistant` (`ACR-3`)**: Verified WebAuthn Passkey assertion (`UP=1 && UV=1`, `AT=0`, exact `rawId`, exact `origin`, valid `rpIdHash`, valid signature, monotonic `signCount`) via pure `node:crypto` (`packages/policy-guard/src/webauthn.ts`). Supports COSE `-7` (ES256 P-256, strict ASN.1 DER signatures only — rejects raw P1363), `-8` (EdDSA Ed25519), and `-257` (RS256 RSA `>= 2048` bits).
- **`mfa` (`ACR-2`)**: Verified RFC 6238 TOTP (`±1` 30s window, constant-time, monotonic `lastAcceptedStep`), scrypt passphrase-derived key, or WhatsApp self-chat out-of-band (OOB) one-time code (rate-limited at 5 challenges / 10 min per broker).

### 3.2 Uniform `ACR-3` Rule & Emergency Fallback
- **Uniform ACR-3**: Once **at least one active `passkey` factor is enrolled**, **EVERY** step-up-gated operation REQUIRES `approverAcr === 'phishing_resistant'` at both challenge creation and verification (rejecting TOTP/passphrase/OOB with `ERR_STEP_UP_ASSURANCE_TOO_LOW`, HTTP `403`).
- **Startup-Only Emergency Headless Fallback (`WA_ALLOW_ACR_FALLBACK=1`)**: Strictly a broker startup environment/config flag (never mutable via Owner Plane APIs). When enabled at startup, logs a `critical` audit event and sends a best-effort OOB self-chat warning.
- **Synced Passkey Trust Caveat & Hardware-Only Policy**: Passkeys synced via a cloud keychain (iCloud Keychain, Google Password Manager, 1Password) rely on the security of that sync account (`BE=1` backup-eligible flag). Operators requiring strictly hardware-bound security keys (e.g. YubiKey) can set startup flag **`WA_PASSKEY_REQUIRE_DEVICE_BOUND=1`**, which rejects any passkey reporting `BE === 1` at both enrollment and assertion time.
- **Key-Bound Proof-of-Possession (PoP) Enrollment**: Passkey enrollment never trusts unauthenticated registration `clientDataJSON`. Clients request a single-use 5-minute PoP challenge (`POST /owner/stepup/passkey/enroll-challenge`, stored in `stepup_pop_challenges`), sign `sha256("wa-pop:" + popChallengeId + ":" + popNonce + ":" + publicKeySpkiSha256)` with the new credential, and bind `{ factorType: 'passkey', label, deactivateExisting, credentialId, rpId, coseAlgorithm, publicKeySpkiSha256 }` into the existing step-up `opHash`.
- **Two-Phase Passkey Approval for CLI (`R2`) & Companion Control Center UI**: `wa-mcp-gateway` implements the complete Passkey WebAuthn backend verification protocol (`POST /owner/stepup/passkey/enroll-challenge`, `POST /owner/stepup/challenges`, `GET /owner/stepup/challenges/:id`, `POST /owner/stepup/challenges/:id/assert`) and CLI two-phase hand-off, while browser WebAuthn enrollment and approval UI pages are hosted by the companion `control-center` Web UI (or another explicitly configured origin). `wa-mcp-gateway` does **not** serve `:8795` itself and trusts **zero** implicit passkey origins by default; operators must explicitly configure allowed origins via `WA_OWNER_BRIDGE_ALLOWED_ORIGINS` (and assertion verification intersects each passkey's enrolled origins with the broker's current `passkeyAllowedOrigins` so removing an origin immediately revokes it). `wa-owner` requests a challenge (`POST /owner/stepup/challenges`), displays the server-computed `summary`, sanitized `params`, and approval URL (`<WA_APPROVAL_URL_BASE>/approve/<challengeId>`), and consumes `{ challengeId }` atomically once the browser submits the WebAuthn assertion (valid for 60s single-use, bound to `opHash`, capped by challenge `expiresAt`). Passkey challenges live `BROKER_STEPUP_CHALLENGE_TTL_SECONDS` (`60`-`3600`, default `300`); other factors keep 5 minutes, and the 60s window after verification does not change.
- **Approval link by WhatsApp (opt-in)**: when `wa-owner` creates a passkey challenge it sends `notifyOwner: true`, and a broker configured with `BROKER_APPROVAL_URL_BASE`, `BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID` and `BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID` sends one message with the link to the owner account's own chat. The link is built only from the configured `https:` base and the challenge id; callers cannot supply a URL, host, recipient or text, and the summary is flattened to one line. Sending approves nothing and checks nothing differently: the passkey assertion is still required. The text goes straight to the slot (never the outbox or messages tables) and neither text nor link is logged; the audit event `approval_notice_sent` records only the challenge id and operation. A failed delivery never fails the challenge (`ownerNotified: false`).
- **Exact Origin/Host Rules & Tailscale Funnel Prohibition**: `OwnerHttpBridge` binds strictly to `127.0.0.1` and enforces exact string matching on `Host` and `Origin` headers (no port wildcards; `127.0.0.1` is never a valid WebAuthn `rpId`). Optional Tailscale Serve HTTPS origins (`https://<machine>.<tailnet>.ts.net`) are permitted ONLY when explicitly listed in `WA_OWNER_BRIDGE_ALLOWED_ORIGINS` and `WA_OWNER_BRIDGE_ALLOWED_HOSTS`. **Exposing `OwnerHttpBridge` or Control Center via Tailscale Funnel or any public reverse proxy is strictly prohibited.** Bridge responses set `Content-Security-Policy: default-src 'self'; script-src 'self'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

### 3.3 Exact Gated (26) vs. Ungated Operations
Every step-up challenge binds to the **full validated request body** using `opHash = sha256(op + "\n" + RFC 8785 canonicalJson(params))` (5-minute TTL, 5-attempt lockout). `outbox:approve` (both single and inside `stepup:batch`) binds `{ outboxId, aliasId, action, payloadSha256 }` and displays a sanitized `payloadPreview` / full summary so approvals are never blind.

- **Step-Up-Gated Operations (exact 26 — `STEP_UP_GATED_OPS`)**:
  1. `mandate:create`
  2. `mandate:renew`
  3. `policy:set`
  4. `token:issue`
  5. `outbox:approve`
  6. `account:link`
  7. `alias:add`
  8. `alias:update` *(mutating `jid`/`altJids` on an alias automatically revokes referencing `approvalMode: 'auto'` mandates and active elevation grants in the same transaction)*
  9. `alias:remove`
  10. `account:unlink`
  11. `media:stage`
  12. `backup:create`
  13. `outbox:resolve`
  14. `stepup:enroll` *(requires explicit `deactivateExisting: boolean`; emits `high` audit + OOB self-chat notice)*
  15. `group:create`
  16. `account:update` *(widening `readMode`, any write axis moving wider (`writeScope`, `openApproval`, `mediaApproval`, or a `sendQuota` limit removed or raised), `allowUnresolvedLidAutoAlias: true`, `purgeAutoAliases: true`, `role`, or `displayName`)*
  17. `blacklist:remove`
  18. `blacklist:purge` *(hard-purging stored messages via `blacklist:add` with `purge: true`)*
  19. `elevation:grant`
  20. `stepup:batch`
  21. `stepup:revoke` *(refuses revoking the last active factor; emits `high` audit + OOB self-chat notice)*
  22. `token:update_tier` *(upgrades only; legacy `null` ranks as `L3`)*
  23. `account:identity`
  24. `chat:backfill`
  25. `token:update_ceiling` *(raising the write ceiling only, bound to `{ tokenId, writeCeiling }`; also rejected above `mandate` for tokens without `read` or `media:download`)*
  26. `chat:backfill-all` *(one approval bound to the account and either a per-chat count or the all-available option)*
- **Ungated Kill-Switches & Strictly Narrowing Operations**:
  - `token:revoke`, `mandate:revoke`, `elevation:revoke`, `outbox:reject`, `blacklist:add` *(without `purge: true`)*, `token:update_tier` downgrades/equal (`L4 -> L3 -> L2 -> L1 -> L0`), `token:update_ceiling` lowering/equal, and narrowing-only `account:update` (`readMode: 'whitelist'`, `allowUnresolvedLidAutoAlias: false`, any write axis moving narrower or staying equal, and newly set or lowered `sendQuota` limits). Existing gated `account:update` cases (`displayName` present, `role` present, `purgeAutoAliases: true`, unknown account id) stay gated exactly as before.

### 3.4 Atomic Batch Step-Up (`stepup:batch` — `POST /owner/batch`)
- **No `$refStep` / Explicit Literal IDs**: Accepts `1..8` operations with explicit, unique literal IDs bound directly into `opHash` (rejects any `$refStep` key or value).
- **Allowed Batchable Ops (10)**: `alias:add`, `alias:update`, `blacklist:add`, `policy:set`, `token:issue`, `mandate:create`, `mandate:renew`, `elevation:grant`, `outbox:approve` *(payload-bound with `{ outboxId, aliasId, action, payloadSha256 }`)*, `outbox:send` *(batch-only, never a standalone gated op)*.
- **`outbox:send` (batch-only)**: creates one outbox row and records the owner approval in the same transaction, so a new contact and its first messages need one passkey confirmation. The parameters bound into `opHash` are the exact `recipientJid` and content (`text`, or `mediaRef` with `mediaSha256`, `mimeType`, `fileName` and `caption`), plus `accountId`, `aliasId`, `tokenId` and `idempotencyKey`. It is not a new authority to send: the row goes through the same send policy, blacklist, quota, secret scan and mandate/elevation checks as `wa_send_text`/`wa_send_media`, so a covering mandate or elevation grant must exist (an earlier operation of the same batch counts). The alias must belong to `accountId` and its current `jid` must equal `recipientJid`, and staged media must match the signed digest, MIME type and file name. A replayed idempotency key, or an approval that policy re-evaluation cancels, rolls back the whole batch. It always requires phishing-resistant (ACR-3) step-up, and dispatch starts only after the batch commits.
- **Forbidden in Batch**: `chat:backfill-all`, `account:unlink`, `backup:create`, `stepup:enroll`, `stepup:revoke`, `blacklist:remove`, `blacklist:purge`, `account:identity`, `token:update_ceiling` (and `writeCeiling` is not accepted in a batch `token:issue` either).
- **Strict TOTP/ACR-2 Restrictions (`approverAcr === 'mfa'`)**: When no passkey is enrolled, `stepup:batch` rejects `elevation:grant`, `L3`/`L4` `token:issue`, `policy:set` widening (leaving `read-only` or setting `approvalDefault: 'auto'`), `mandate:create` with `approvalMode: 'auto'` or personal overrides, `mandate:renew` unless `approvalMode: 'required'` without widening targets/actions/budget or clearing `rateLimit`, `alias:add` with `allowlisted: true`, and `alias:update` mutating `jid`/`altJids`/`allowlisted`, and any `outbox:send` (`ERR_STEP_UP_ASSURANCE_TOO_LOW`).
- **Transaction & Side-Effect Isolation**: Step-up verification, `attempts++`, challenge consumption, and WebAuthn `signCount` update **commit in their own top-level transaction BEFORE** the batch SQLite transaction starts (a failed attempt or failed batch never rolls back lockout). All batch DB mutations run in one atomic transaction; failed batches with a `batchId` record sanitized `status: 'failed'` outside the rolled-back transaction; post-commit side effects (such as `triggerOutboxDispatch()`) fire only after `COMMIT`. Over `OwnerHttpBridge` (enforced both via the in-process `WeakSet` marker AND response-layer redaction inside `OwnerHttpBridge` for sidecar `owner-bridge` -> `owner.sock` deployments), plaintext `wag_*` tokens on `POST /owner/tokens` and `POST /owner/batch` are redacted unless `revealTokens: true` is explicitly bound in `opHash`.

## 4. Lethal-Trifecta Mitigation (Fail-Closed Durable Taint)

Prompt injection in untrusted inbound WhatsApp messages combined with private data access and outbound exfiltration forms the "lethal trifecta." The gateway enforces fail-closed tainting:

1. **Taint at Issuance**: Any capability token issued with a read scope (`read`, `mandates:read`, or `media:download`) starts durably marked `tainted: true` across broker restarts.
2. **Download Taint Enforcement**: `wa_media_download` authorizes via a matching `media:download` mandate, or without a mandate when the account uses `all_except_blacklist` or `full` (requiring explicit `media:download` token scope, a non-blacklisted and `readAliasIds`-authorized alias, self-chat denial, `group-allowlist` compliance, and durable token taint `mustTaintToken: true`). An empty `wa_messages_wait` timeout adds no new taint.
3. **Human-in-the-Loop Approval Defaults**:
   - All media sends (`send:media`) default to `pending_approval` (`approvalReason: "media_send"`), and under Elevation Grants are **always** `pending_approval`.
   - Sends from tainted tokens default to `pending_approval` (`approvalReason: "lethal_trifecta"`), and under Elevation Grants are **always** `pending_approval`.
   - Group sends default to `pending_approval` (`approvalReason: "group_send"`). An explicit `approvalMode: "auto"` mandate, or the open path with `openApproval: "auto"`, queues group sends without approval.
   - Standard DM sends default to `pending_approval` (`approvalReason: "default_policy"`).
   - `L2` tokens clamp every send to `pending_approval` regardless of mandate or policy `approvalMode`.
   - Auto-queueing (`initialStatus: "queued"`) occurs **only** when explicitly authorized on an `L3`/`L4` (or legacy `null`) token via `approvalMode: "auto"` on a narrow mandate/policy, or on an untainted `L4` token via a whitelisted non-media `approvalMode: "auto"` elevation grant. The one deliberate exception is the open path: with `openApproval: "auto"` a tainted token queues too (audited with `tainted: true`), which is why `open` must be treated as prompt-injection-exposed (see Layer 4).
4. **Known Trade-Off (Dual-Token Laundering)**: A single agent process that holds both a separate read token and a separate send-only token could copy untrusted data between them in memory. Mitigations: issue one scoped, tiered token per agent profile, enforce `mandate.tokenIds[]` / `elevation.tokenId` binding, and preserve `pending_approval` defaults on group and media sends regardless of taint.

## 5. Absolute PN + LID Self-Chat Denial & Pre-Storage Drop

WhatsApp multi-device sessions address a linked account's self-chat ("Message Yourself") using both Phone Number JIDs (`<pn>@s.whatsapp.net`) and Linked Identity JIDs (`<lid>@lid`), often carrying `:N` device suffixes (`<pn>:12@s.whatsapp.net`, `<lid>:3@lid`).

- `policy-guard` normalizes all JIDs by stripping `:N` device suffixes and lowercasing before comparing against both `account.pnJid` and `account.lidJid`.
- Any attempt to register a self-chat alias (across primary `jid` or DM `altJids`), include self-chat in a mandate, elevation grant, or allowlist, send to self-chat, or download from self-chat is unconditionally rejected with `ERR_FORBIDDEN_SELF_CHAT`. Adding an `@lid` entry to `altJids` while the account's own `lidJid` is still unknown fails closed (`ERR_ACCOUNT_NOT_LINKED`) until the self-LID is learned.
- `isSelfChatEvent()` identifies self-chat inbound, `fromMe`, and receipt events across PN, LID, `remoteJidAlt`, and `:N` forms so the broker drops them **before** SQLite `messages`, `audit_events`, and Agent APIs. This ensures out-of-band step-up confirmation codes and security notices sent to self-chat are never exposed to agents or persisted in audit logs.

## 6. Outbound Secret/PII Tripwire & Media Validation (Honest Limitations)

### Outbound Secret/PII Tripwire (`ERR_SECRET_TRIPWIRE`)

Outbound `text`, `caption`, and `fileName` fields are scanned by `scanOutboundText` / `assertNoOutboundSecrets` for high-signal patterns:
- Provider API keys and tokens: OpenAI (`sk-...`), Anthropic (`sk-ant-...`), GitHub (`ghp_`, `github_pat_`, `gho_`, `ghs_`, `ghu_`, `ghr_`), AWS (`AKIA...`/`ASIA...`), Google (`AIza...`), Slack (`xox[baprs]-`).
- Cryptographic & auth material: JWTs (`eyJ...` with valid JSON header), PEM private key headers (`-----BEGIN ... PRIVATE KEY-----`), high-entropy `Bearer <token>` headers, and secret assignments (`password=`, `secret=`, `api_key=`, etc.).
- Payment cards: 13–19 digit sequences passing Luhn checksum validation (excluding all-identical digit strings).

**Zero Secret Echo**: The scanner returns and logs **only** matched `ruleIds`—never the matched secret substring.

### Honest Limitations (Tripwire, Not Full DLP)

The outbound scanner is a **high-signal tripwire, NOT full Data Loss Prevention (DLP)**:
- **Bypass vectors**: Secrets embedded inside PDFs, rendered inside images, spoken in OGG audio, encoded in base64/hex/ROT13/custom ciphers, split across multiple messages, or hidden via steganography **will bypass regex/entropy text scanning**.
- **Defense-in-depth mitigations**:
  1. **Strict Media Allowlist & Magic-Byte Validation**: Only `application/pdf` (`%PDF-`), `image/png` (`89 50 4E 47 0D 0A 1A 0A`), `image/jpeg` (`FF D8 FF`), `image/webp` (`RIFF....WEBP`), `audio/ogg` (`OggS`), `video/mp4` (MP4 brand, video track and media data), DOCX and XLSX are permitted. Office files require a matching non-macro content type, relationships and main part in a bounded ZIP directory. Only the manifest is inflated, up to 256 KiB. `text/plain` and any mismatched/spoofed magic bytes fail closed with `ERR_MEDIA_INVALID`.
  2. **Decoded Size Caps**: `4 MiB` (`4,194,304` bytes) for agent staging and normal downloads, `16 MiB` for inbound Ogg audio downloads, and `64 MiB` (`67,108,864` bytes) for owner staging (`ERR_MEDIA_TOO_LARGE` when exceeded by even 1 byte).
  3. **EXIF/GPS Stripping**: JPEG and WebP uploads have EXIF/GPS metadata stripped before content-addressed hashing in `durable-store`.
  4. **Mandatory Approval Default for Media**: Because PDFs and images cannot be reliably text-scanned, all `wa_send_media` requests default to `pending_approval` (`approvalReason: "media_send"`) for human owner review.
