# Security Model (`wa-mcp-gateway` V1 / V1.1)

This document defines the threat model, trust boundaries, fail-closed policy invariants, V1.1 alias-scoped multi-agent isolation guarantees, step-up authentication, and explicit limitations enforced by `@wa-mcp-gateway/policy-guard` and the surrounding gateway planes.

## 1. Trust Boundaries: Owner Plane vs. Agent Plane

| Plane | Actors & Entrypoints | Privilege & Boundary |
| --- | --- | --- |
| **Owner Plane** | Human operator via host-installed `wa-owner` CLI -> `/run/wa-gateway/owner.sock` (`0600`, owner UID) | Full lifecycle administration (linking accounts, managing aliases/policies/mandates/tokens, approving/resolving outbox items, backups). All 14 sensitive owner operations require operation-bound step-up confirmation. |
| **Agent Plane** | AI agents / MCP clients -> `apps/mcp-server` (loopback Streamable HTTP or `stdio` bridge) -> Broker Agent HTTP API v1 | Curated 12-tool surface only, zero raw JIDs, zero owner commands, zero broker super-credential. Every JSON-RPC call forwards the caller's 256-bit capability token to `broker`, where `policy-guard` verifies digest, expiry, revocation, `TokenScope`, and account scope on every request. |
| **Transport Plane** | Pre-provisioned `transport-slot-k` containers (`baileys@7.0.1`) | Highest-risk attack surface (external WhatsApp connectivity + protobuf/media parsing). Isolated per slot (`auth-slot-k`, `rpc-slot-k`, `egress-slot-k`, unique `0400` HMAC secret), read-only root, non-root, `cap_drop: ALL`, egress restricted to `whatsapp.com`/`whatsapp.net:443` via `egress-proxy`. |

### Dedicated Agent OS User Requirement

On a developer workstation or host, **agents MUST run under a dedicated OS user distinct from the owner OS user**. If an agent process shares the owner's UID, it can directly:
- Connect to `/run/wa-gateway/owner.sock` (`0600`),
- Access `docker` or `sbx` sockets/volumes to read broker state or auth keys, or
- Attach to `wa-owner` via `ptrace` to intercept step-up credentials.

Host-installed `wa-owner doctor` enforces this boundary by failing hard if `agentUser` UID == owner UID, if `agentUser` can connect to `/run/wa-gateway/owner.sock`, if `kernel.yama.ptrace_scope == 0`, or if `agentUser` can access `docker`/`sbx`.

### Shared-OS-User `stdio` Bridge Token Caveat

Local MCP clients that connect via the thin `stdio` bridge typically store their capability token in client configuration files or process environments. **If multiple local agents execute under the same OS user, those processes can read each other's config files and steal each other's capability tokens.** Whenever cross-agent token isolation is required on a single host, run each agent profile under its own distinct OS user with `0600` config permissions.

## 2. Fail-Closed Policy Profiles, Token Scoping & Oracle-Free Errors

- **Capability Tokens**: Issued with 256 bits of cryptographic randomness (`crypto.randomBytes(32)`), displayed once, persisted strictly as lowercase SHA-256 hex digests, and verified in constant time (`crypto.timingSafeEqual`) against expiry, revocation, and `TOKEN_SCOPE_TOOL_MAP`.
- **Oracle-Free Account & Alias Scoping**:
  - Querying an account outside a token's `accountIds[]` returns the exact same `ERR_NOT_FOUND` response (identical message, no details) as querying a nonexistent account, preventing account-existence enumeration.
  - When a token has non-null `readAliasIds` (`.min(1)`, rejecting `[]`), broker-authoritative policy enforces fail-closed per-alias reads across `wa_aliases_list`, `wa_messages_list`, `wa_messages_wait`, `wa_media_download`, and `wa_outbox_status`:
    - Multi-account tokens with zero listed aliases on account `B` receive empty results on unfiltered queries (never failing open to account-wide reads) and `ERR_FORBIDDEN` on explicit alias queries.
    - Requesting an unauthorized existing alias, unauthorized inbound media `messageId`, unauthorized cross-principal `outboxId`, or a nonexistent ID returns byte-for-byte identical `ERR_FORBIDDEN` (`HTTP 403`) envelopes without leaking resource existence.
    - `identityAliasIds` grants group `participantAliasId` projection for listed contacts **without** granting DM read access to those contacts (`wa_messages_list` / `wa_messages_wait` on those DMs still fails closed with `ERR_FORBIDDEN`).
    - Same-chat `quotedMessageId` verification runs for **all** tokens (scoped and legacy), stripping cross-chat or unknown stanza IDs so messages cannot leak cross-chat message IDs.
    - Per-alias `cursorExpired` evaluates only `alias_prune_watermarks` for the caller's effective aliases, avoiding cross-alias pruning side channels and noise.
- **Anti-Forgery Cross-Account Origin Tagging (`origin: "device" | "gateway"`)**:
  - On inbound ingest, the broker tags `origin: "gateway"` **only** when `messageId` matches an outbox row across all accounts in a transmitted state (`claimed`, `dispatched`, `server_ack`, `delivered`, `read`, `uncertain`) **and** the normalized inbound sender matches the sending account's own PN or LID JID (or `fromMe === true` on the same account). External contacts reusing a learned gateway `messageId` cannot forge `origin: "gateway"` (always tagged `"device"`).
- **Principal-Scoped Idempotency & Rotation Lineage (`--replaces`)**:
  - Idempotency records are keyed by `(principalId, accountId, aliasId, toolName, idempotencyKey)` (`aliasId = ""` for non-alias tools). Rotating a token via `wa-owner token issue --replaces <oldTokenId>` preserves `principalId` so retries deduplicate cleanly across rotation, while distinct principals on the same account and alias remain completely isolated from each other's idempotency cache.
- **Policy Profiles & Rolling-Rate Mandates**:
  - `read-only` *(account default)*: Denies all outbound sends (`send:text`, `send:media`, `send:menu`) and `wa_media_stage` with `ERR_POLICY_DENIED`.
  - `mandate-scoped`: Requires an active, non-expired, non-revoked mandate explicitly bound to the caller via `mandate.tokenIds[]`, matching `accountId`, `aliasId`, and `action`, with `budgetRemaining > 0` and trailing rolling-window usage below `rateLimit.count` (when configured). Mandate create/renew enforces a **90-day expiry cap** (`expiresAt <= now + 90d`) and bounded `rateLimit` (`count: 1..10000`, `periodSeconds: 60..7776000`); legacy V1 mandates with longer expiry are grandfathered until expiry or revocation.
  - `group-allowlist`: Permits sends only to allowlisted group aliases (`type === 'group' && allowlisted === true`) and authorized sender aliases when configured; rejects unknown aliases and raw JIDs with `ERR_POLICY_DENIED`.
  - **Explicit Composition**: When `group-allowlist` is composed with `mandate-scoped`, **both** allowlist membership and an active token-bound mandate must pass.
- **Approve-Time & Claim-Time Re-Evaluation (Approval-Burst Safe)**: `reevaluateOutboxAuthorization` re-verifies token validity/scope, mandate expiry/revocation/binding, policy profile changes, and self-chat denial at both `outbox approve` and `outbox claim`. Any authorization failure transitions the outbox row to `cancelled` (`cancelReason: "policy_reeval"`) and atomically refunds the mandate budget. Rolling mandate rate limits count non-refunded rows anchored on `COALESCE(claimed_at, created_at)` so simultaneous owner approval bursts cannot bypass `rateLimit`; rows exceeding the rolling limit at claim are **skipped and left `queued`** (never terminally cancelled) until the window opens.

## 3. Owner Step-Up Authentication

- **One-Time Bootstrap (`wa-owner init`)**: Consumes a single-use 256-bit owner-readable bootstrap secret to enroll the initial TOTP or in-memory passphrase-derived key factor. Any sensitive owner operation invoked before enrollment fails closed with `ERR_STEP_UP_NOT_ENROLLED`. Rotating or enrolling factors afterward (`stepup:enroll`) requires existing step-up confirmation.
- **Supported Factors**:
  - **RFC 6238 TOTP**: Pure `node:crypto` HMAC-SHA1 with `±1` 30-second window, constant-time comparison, and monotonic `lastAcceptedStep` replay protection.
  - **In-Memory Passphrase-Derived Key**: `scryptSync` key derivation with per-factor random salt and `timingSafeEqual` verification (raw passphrases are never persisted).
  - **WhatsApp Self-Chat Out-of-Band (OOB) Codes**: High-entropy one-time codes bound to `opHash`, stored strictly as SHA-256 digests, and delivered via broker self-chat hooks without logging or persisting plaintext codes.
- **Operation-Bound Confirmation Codes**: Every challenge binds to `opHash = sha256(op + RFC 8785 canonicalJson(params))` with a strict **5-attempt lockout** and **5-minute TTL**. Presenting a code for a different operation or altered parameters immediately invalidates the challenge and fails with `ERR_STEP_UP_INVALID`.
- **Gated Operations (14)**: `mandate:create`, `mandate:renew`, `policy:set`, `token:issue`, `outbox:approve`, `account:link`, `alias:add`, `alias:update`, `alias:remove`, `account:unlink`, `media:stage`, `backup:create`, `outbox:resolve`, and `stepup:enroll`.

## 4. Lethal-Trifecta Mitigation (Fail-Closed Durable Taint)

Prompt injection in untrusted inbound WhatsApp messages combined with private data access and outbound exfiltration forms the "lethal trifecta." V1 enforces fail-closed tainting:

1. **Taint at Issuance**: Any capability token issued with a read scope (`read`, `mandates:read`, or `media:download`) starts durably marked `tainted: true` across broker restarts.
2. **Download Taint Enforcement**: `wa_media_download` requires explicit account/mandate permission and always enforces durable token taint (`mustTaintToken: true`). An empty `wa_messages_wait` timeout adds no new taint.
3. **Human-in-the-Loop Approval Defaults**:
   - All media sends (`send:media`) default to `pending_approval` (`approvalReason: "media_send"`).
   - Sends from tainted tokens default to `pending_approval` (`approvalReason: "lethal_trifecta"`).
   - Group sends default to `pending_approval` (`approvalReason: "group_send"`).
   - Standard DM sends default to `pending_approval` (`approvalReason: "default_policy"`).
   - Auto-queueing (`initialStatus: "queued"`) occurs **only** when the owner explicitly configures `approvalMode: "auto"` on a narrow mandate or policy via a step-up-gated owner command.
4. **Known Trade-Off (Dual-Token Laundering)**: A single agent process that holds both a separate read token and a separate send-only token could copy untrusted data between them in memory. Mitigations: issue one scoped token per agent profile, enforce `mandate.tokenIds[]` binding, and preserve `pending_approval` defaults on group and media sends regardless of taint.

## 5. Absolute PN + LID Self-Chat Denial & Pre-Storage Drop

WhatsApp multi-device sessions address a linked account's self-chat ("Message Yourself") using both Phone Number JIDs (`<pn>@s.whatsapp.net`) and Linked Identity JIDs (`<lid>@lid`), often carrying `:N` device suffixes (`<pn>:12@s.whatsapp.net`, `<lid>:3@lid`).

- `policy-guard` normalizes all JIDs by stripping `:N` device suffixes and lowercasing before comparing against both `account.pnJid` and `account.lidJid`.
- Any attempt to register a self-chat alias (across primary `jid` or DM `altJids`), include self-chat in a mandate or allowlist, send to self-chat, or download from self-chat is unconditionally rejected with `ERR_FORBIDDEN_SELF_CHAT`. Adding an `@lid` entry to `altJids` while the account's own `lidJid` is still unknown fails closed (`ERR_ACCOUNT_NOT_LINKED`) until the self-LID is learned.
- `isSelfChatEvent()` identifies self-chat inbound, `fromMe`, and receipt events across PN, LID, `remoteJidAlt`, and `:N` forms so the broker drops them **before** SQLite `messages`, `audit_events`, and Agent APIs. This ensures out-of-band step-up confirmation codes sent to self-chat are never exposed to agents or persisted in audit logs.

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
  1. **Strict Media Allowlist & Magic-Byte Validation**: Only `application/pdf` (`%PDF-`), `image/png` (`89 50 4E 47 0D 0A 1A 0A`), `image/jpeg` (`FF D8 FF`), `image/webp` (`RIFF....WEBP`), and `audio/ogg` (`OggS`) are permitted. `text/plain` and any mismatched/spoofed magic bytes fail closed with `ERR_MEDIA_INVALID`.
  2. **Decoded Size Caps**: `4 MiB` (`4,194,304` bytes) for agent staging and `64 MiB` (`67,108,864` bytes) for owner staging (`ERR_MEDIA_TOO_LARGE` when exceeded by even 1 byte).
  3. **EXIF/GPS Stripping**: JPEG and WebP uploads have EXIF/GPS metadata stripped before content-addressed hashing in `durable-store`.
  4. **Mandatory Approval Default for Media**: Because PDFs and images cannot be reliably text-scanned, all `wa_send_media` requests default to `pending_approval` (`approvalReason: "media_send"`) for human owner review.
