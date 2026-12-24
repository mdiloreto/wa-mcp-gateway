# Host Owner CLI (`wa-owner`) Operator Guide

`wa-owner` (`@wa-mcp-gateway/owner-cli`) is the host-side administrative CLI for the **Owner Plane** of `wa-mcp-gateway`. It communicates exclusively with the broker daemon over the host Unix domain socket (`/run/wa-gateway/owner.sock`) or an opt-in loopback Owner HTTP Bridge (`--bridge-url http://127.0.0.1:<port> --bridge-secret <secret>`), and has zero direct access to SQLite, Baileys, or transport secrets.

Every subcommand supports `--json` for machine-readable output (and emits `{ "error": { "code", "message", "retryable", "details?" } }` on failure with a non-zero exit code).

## 1. Host Installation & OS User Isolation

Run `wa-owner` under your dedicated **owner OS user**, never under the OS user that executes AI agents or MCP clients. On macOS, Docker runs containers in a Linux VM and the host-native `wa-owner` cannot reach the broker socket; see [macOS Hosts](sandbox-deployment.md#8-macos-hosts-docker-in-a-linux-vm) in the deployment guide.

```bash
# Build workspace binaries (requires Node.js 26.x)
npm ci
npm run build

# Link or invoke the host binary
node apps/owner-cli/dist/main.js --help
# or after linking:
wa-owner --help
```

### Socket Permissions (`/run/wa-gateway/owner.sock`)

- The broker creates `/run/wa-gateway/owner.sock` with strict permissions **`0600`** owned by the owner UID (parent directory mode `0700`).
- Override the socket path via `--socket <path>`, `WA_OWNER_SOCKET`, or a JSON config file (`--config <path>` / `WA_OWNER_CONFIG`):

```json
{
  "socketPath": "/run/wa-gateway/owner.sock",
  "agentUser": "wa-agent"
}
```

- **Never** add the agent OS user to the owner's UID, `docker` group, or `sbx` group, and ensure `kernel.yama.ptrace_scope >= 1`.

## 2. One-Time Bootstrap (`wa-owner init`)

On first startup, before any step-up factor is enrolled, the broker generates a single-use 256-bit bootstrap secret file (mode `0600`). The Compose deployment sets `BROKER_BOOTSTRAP_SECRET_FILE` to `/run/wa-gateway/bootstrap-secret` (`deploy/sandbox/compose.yaml`), which is `$WA_OWNER_SOCK_DIR/bootstrap-secret` on the host. All sensitive owner commands fail closed with `ERR_STEP_UP_NOT_ENROLLED` until `wa-owner init` succeeds.

Enroll either an RFC 6238 TOTP authenticator factor or a passphrase-derived factor:

```bash
# Option A: Enroll TOTP factor (prints otpauth URI & Base32 secret once)
wa-owner init \
  --secret-file /run/wa-gateway/bootstrap-secret \
  --type totp \
  --label primary-totp \
  --json

# Option B: Enroll passphrase factor (scrypt key derivation; raw passphrase is never stored)
wa-owner init \
  --secret-file /run/wa-gateway/bootstrap-secret \
  --type passphrase \
  --label primary-passphrase \
  --passphrase "<strong-owner-passphrase>" \
  --json
```

Once consumed, the bootstrap secret hash is invalidated in SQLite and the secret file is unlinked from disk.

## 3. Operation-Bound Step-Up Confirmation & Two-Phase Passkey Approval

All **26** sensitive owner mutations (`mandate:create`, `mandate:renew`, `policy:set`, `token:issue`, `outbox:approve`, `account:link`, `alias:add`, `alias:update`, `alias:remove`, `account:unlink`, `media:stage`, `backup:create`, `outbox:resolve`, `stepup:enroll`, `group:create`, `account:update`, `blacklist:remove`, `blacklist:purge`, `elevation:grant`, `stepup:batch`, `stepup:revoke`, `token:update_tier`, `account:identity`, `chat:backfill`, `chat:backfill-all`, and `token:update_ceiling`) bind to `opHash = sha256(op + "\n" + RFC 8785 canonicalJson(params))` over the full validated request body with a 5-minute TTL and 5-attempt lockout. Reusing a challenge across operations or modified parameters fails with `ERR_STEP_UP_INVALID`.

Once at least one active WebAuthn **passkey** factor is enrolled, **all** 26 gated operations require `ACR-3` (`phishing_resistant`) confirmation unless startup-only `WA_ALLOW_ACR_FALLBACK=1` is enabled on the broker.

> **Companion Control Center UI Requirement for Browser Passkeys**: `wa-mcp-gateway` implements the complete Passkey WebAuthn backend verification protocol and `wa-owner` two-phase hand-off, while browser WebAuthn enrollment and approval UI pages are hosted by the companion `control-center` Web UI (or another explicitly configured origin). `wa-mcp-gateway` does **not** serve port `8795` itself and trusts **zero** implicit passkey origins by default — explicitly allowlist your UI origin via `WA_OWNER_BRIDGE_ALLOWED_ORIGINS` (e.g. `http://localhost:8795` or `https://<machine>.<tailnet>.ts.net`) before enrolling or verifying passkeys.

### Factor Modes

1. **Two-Phase Passkey Approval (`ACR-3`, Recommended when Control Center Web UI is configured)**:
   - **One-command polling (`--wait-passkey`)**: `wa-owner` requests a challenge, displays the `challengeId`, authoritative server-computed `summary`, sanitized `params`, and approval URL (`<approval-url-base>/approve/<challengeId>`, customizable via `--approval-url-base <url>` or `WA_APPROVAL_URL_BASE`), polls `GET /owner/stepup/challenges/:id` (with a hard client-side deadline) until verified in your browser, and submits `{ challengeId }` to consume it atomically. It waits until the challenge's `expiresAt`. When the broker has the approval notice configured, the link is also sent to your WhatsApp and the output shows `Sent to your WhatsApp: yes` or `no (open the link from this terminal)` (`ownerNotified` in `--json`):
     ```bash
     wa-owner account update work --read-mode all_except_blacklist --wait-passkey --json
     ```
   - **Manual two-step (`--stepup-passkey` -> `--stepup-challenge-id <id>`)**:
     ```bash
     # Step 1: Create challenge and print approval URL + server-computed summary & params
     wa-owner blacklist remove <blacklistId> --stepup-passkey --approval-url-base http://localhost:8795 --json

     # Step 2: After approving with your passkey in the browser, consume the challenge atomically
     wa-owner blacklist remove <blacklistId> --stepup-challenge-id <challengeId> --json
     ```
2. **TOTP (`ACR-2`)**: Pass `--stepup-code <6-digit-code>` (or pre-create a challenge via `wa-owner stepup challenge` and pass `--stepup-challenge-id <id> --stepup-code <code>`).
3. **Passphrase (`ACR-2`)**: Pass `--stepup-passphrase <passphrase>`.
4. **WhatsApp Self-Chat Out-of-Band (OOB, `ACR-2`)**:
   - Trigger delivery to the linked account's own self-chat (`pnJid`/`lidJid`) by passing `--stepup-oob-account <accountId>` on the command. The CLI returns `{ "status": "challenge_sent", "challenge": { "challengeId": "..." } }`.
   - Re-run the exact same command with `--stepup-challenge-id <challengeId> --stepup-code <XXXX-XXXX>` from your WhatsApp self-chat.
   - Self-chat messages and receipts across PN, LID, and `:N` device suffixes are dropped by the broker before storage, audit logs, and Agent APIs.

### Managing Step-Up Factors (`stepup factors | enroll | revoke`)

```bash
# List active factors (pass --include-revoked to include revoked factors)
wa-owner stepup factors --json
wa-owner stepup factors --include-revoked --json

# Add or rotate a factor: MUST explicitly specify --keep-existing OR --deactivate-existing (no implicit default).
# If --deactivate-existing would deactivate an active passkey, --confirm-deactivate-passkey is also required.
wa-owner stepup enroll \
  --type totp \
  --label rotated-totp \
  --keep-existing \
  --stepup-passphrase "<current-passphrase>" \
  --json

# Revoke a factor (step-up gated; revoking the last active factor is rejected with ERR_VALIDATION)
wa-owner stepup revoke <factorId> --wait-passkey --json
```

## 4. Key Operator Commands

All examples below accept `--json` for structured scripting.

### Accounts, Roles, `readMode` & Identity

```bash
# Bind an online pre-provisioned transport slot (fails with ERR_SLOT_OFFLINE / ERR_SLOT_UNAVAILABLE if not ready)
wa-owner account add --id work --name "Work Account" --role bot --slot slot-1 --json
wa-owner account list --json

# Widen account readMode to all_except_blacklist (step-up gated; auto-aliases require both self PN and LID)
wa-owner account update work \
  --read-mode all_except_blacklist \
  --allow-unresolved-lid-auto-alias false \
  --stepup-code 123456 --json

# Narrow back to whitelist (UNGATED — immediately hides all source=auto aliases & messages)
wa-owner account update work --read-mode whitelist --json

# Hard-purge all source=auto aliases and their stored messages (step-up gated)
wa-owner account update work --purge-auto-aliases --stepup-code 123456 --json

# Update account self-identity or status (step-up gated: account:identity)
wa-owner account identity work \
  --pn-jid 15550001111@s.whatsapp.net \
  --lid-jid 111222333@lid \
  --status connected \
  --stepup-code 123456 --json

# Link via streaming terminal QR (never logged or persisted)
wa-owner account link --account work --stepup-code 123456

# Or link via E.164 pairing code
wa-owner account link --account work --pairing-code +15551234567 --stepup-code 123456 --json

# Unlink (waits for transport wipeAuth acknowledgment before freeing the slot)
wa-owner account unlink --account work --stepup-code 123456 --json
```

#### Account write axes & presets

Accounts also carry outbound write axes, shown by `account list` (human and `--json`): `writeScope` (`none|mandate|known_chats`, default `mandate`), `openApproval` (`required|elevation|auto`, default `required`), `mediaApproval` (`required|auto`, default `required`), and `sendQuota` (default `{}` — no account limit). Set them with `account update`; widening any axis (or removing/raising a quota limit) is step-up gated, while narrowing or keeping a value is ungated. `--clear-send-quota` removes every limit and therefore counts as widening. Invalid values, unknown quota keys, and combining `--send-quota` with `--clear-send-quota` fail with `ERR_VALIDATION` before any broker request.

```bash
# Widen the write axes (step-up gated; the CLI compares against the stored account)
wa-owner account update work \
  --write-scope known_chats --open-approval required \
  --stepup-code 123456 --json

# Set / clear the account-wide send quota
wa-owner account update work --send-quota '{"perHour":30}' --json
wa-owner account update work --clear-send-quota --stepup-code 123456 --json
```

`wa-owner account preset <accountId> <name>` applies a named axis bundle in a single `account update` (the preset name itself is never stored, and presets never change policy profiles). It prints which axes widen compared with the stored account — setting a quota where none existed is narrowing, so `sendQuota` is not listed for widening. The `open` and `open-supervised` presets additionally require `--confirm-open`; without it the command fails with `ERR_VALIDATION` and changes nothing. An unknown preset name also fails with `ERR_VALIDATION`.

| Preset | `readMode` | `writeScope` | `openApproval` | `mediaApproval` | `sendQuota` |
| --- | --- | --- | --- | --- | --- |
| `read-only` | unchanged | `none` | `required` | `required` | unchanged |
| `allowlist` | `whitelist` | `mandate` | `required` | `required` | unchanged |
| `elevated` | `all_except_blacklist` | `known_chats` | `elevation` | `required` | `{ perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }` |
| `open-supervised` | `all_except_blacklist` | `known_chats` | `required` | `required` | `{ perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }` |
| `open` | `all_except_blacklist` | `known_chats` | `auto` | `required` | `{ perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 }` |

```bash
# Apply a preset (open/open-supervised need --confirm-open)
wa-owner account preset work open-supervised --confirm-open --stepup-code 123456 --json

# Narrow everything back off (UNGATED)
wa-owner account preset work read-only --json
```

The open path only operates inside the `mandate-scoped` policy profile. When an `account update` or `account preset` leaves `writeScope: 'known_chats'` on an account whose policy profiles do not include `mandate-scoped`, the CLI prints a warning naming the fix — run `wa-owner policy set --account <accountId> --profiles mandate-scoped` (see below) — because the axes alone authorize nothing on a `read-only` account. The `open` preset lets agents send to known chats without per-message approval (chats known only from synchronized history still wait for one), so treat it as exposed to prompt injection; see [Security Model](security-model.md).

### Explicit Multi-JID Blacklists (`blacklist add | list | remove`)

Explicit blacklists sit at **Layer 1** and override all account read modes, mandates, and elevation grants:

```bash
# Add an account-wide read+write blacklist by JID(s) or registered alias (UNGATED tombstone — hides immediately)
wa-owner blacklist add \
  --account work \
  --jid 15556667777@s.whatsapp.net \
  --scope both \
  --reason "private family chat" \
  --json

# Add a token-specific read blacklist by alias ID
wa-owner blacklist add \
  --account work \
  --alias <aliasId> \
  --token <tokenId> \
  --scope read \
  --json

# Add a read blacklist AND hard-purge stored messages for matching aliases (step-up gated!)
wa-owner blacklist add \
  --account work \
  --jid 15556667778@s.whatsapp.net \
  --scope read \
  --purge \
  --stepup-code 123456 --json

# List active blacklists (optional --account, --token, --scope, --include-revoked)
wa-owner blacklist list --account work --json

# Remove (revoke) a blacklist entry (step-up gated: blacklist:remove)
wa-owner blacklist remove <blacklistId> --stepup-code 123456 --json
```

### Aliases, Policies, Tokens, Permission Tiers & Mandates

```bash
# Register a DM alias with optional secondary LID/PN JIDs (DM only; repeatable or comma-separated;
# self-chat JIDs rejected with ERR_FORBIDDEN_SELF_CHAT; @lid alt-JIDs fail closed while account self-LID is unknown)
wa-owner alias add \
  --account work --alias alice --jid 15552223333@s.whatsapp.net \
  --alt-jid 987654321@lid \
  --type dm --name "Alice" --allowlisted true \
  --stepup-code 123456 --json
wa-owner alias list --account work --json
wa-owner alias update --id <aliasId> --name "Alice Smith" --alt-jid 987654321@lid --stepup-code 123456 --json
wa-owner alias remove --id <aliasId> --stepup-code 123456 --json

# Configure policy profile (accounts default to fail-closed `read-only`)
wa-owner policy set \
  --account work --profiles mandate-scoped --approval-default required \
  --stepup-code 123456 --json
wa-owner policy get --account work --json

# Issue an alias-scoped, tiered capability token (--tier L0|L1|L2|L3|L4)
# Over Owner HTTP Bridge (--bridge-url), plaintext tokens are redacted unless --reveal-tokens is passed
wa-owner token issue \
  --name support-agent --account work --scope read,send:text \
  --tier L3 \
  --read-aliases <groupAliasId> \
  --identity-aliases <aliceAliasId> \
  --stepup-code 123456 --json

# Instant kill-switch / tier downgrade (UNGATED — moving to L0 cancels pending/queued outbox & aborts waiters)
wa-owner token tier <tokenId> --tier L0 --json

# Tier upgrade (step-up gated: token:update_tier)
wa-owner token tier <tokenId> --tier L4 --stepup-code 123456 --json

# Token write ceiling: caps the account writeScope a token may use (shown by token list).
# Issue with an open ceiling, raise it (step-up gated: token:update_ceiling), or lower it (UNGATED).
# A known_chats ceiling requires the read or media:download scope, at issue and on raise.
wa-owner token issue \
  --name support-agent --account work --scope read,send:text \
  --write-ceiling known_chats \
  --stepup-code 123456 --json
wa-owner token ceiling <tokenId> --write-ceiling known_chats --stepup-code 123456 --json
wa-owner token ceiling <tokenId> --write-ceiling mandate --json

# Rotate an existing token while preserving principalId idempotency lineage
wa-owner token issue \
  --name support-agent-v2 --account work --scope read,send:text \
  --tier L3 \
  --read-aliases <groupAliasId> \
  --identity-aliases <aliceAliasId> \
  --replaces <oldTokenId> \
  --stepup-code 123456 --json

wa-owner token list --json
wa-owner token revoke --id <tokenId> --json

# Create, renew, list, and revoke token-bound mandates
wa-owner mandate create \
  --account work --tokens <tokenId> --aliases <aliasId> \
  --actions send:text --budget 10 \
  --rate-count 5 --rate-period-seconds 3600 \
  --expires 2026-12-31T00:00:00Z \
  --approval-mode required --stepup-code 123456 --json

wa-owner mandate renew \
  --id <mandateId> --budget 20 --expires 2027-01-31T00:00:00Z \
  --clear-rate-limit --stepup-code 123456 --json

wa-owner mandate list --account work --active-only --expiring-within-days 7 --json
wa-owner mandate revoke --id <mandateId> --json
```

### Scoped JIT Elevation Grants (`elevation grant | list | revoke`)

Short-lived (`5m`–`60m`), bounded (`budget 1..100`) outbound elevation grants for `L4` tokens under `mandate-scoped` (never bypassing Layer 0 invariants, Layer 1 blacklists, `read-only` accounts, taint, or media approval):

```bash
# Grant a 15-minute JIT elevation (step-up gated: elevation:grant)
wa-owner elevation grant \
  --account work \
  --token <l4TokenId> \
  --actions send:text,send:menu \
  --ttl 15m \
  --budget 10 \
  --reason "incident response escalation" \
  --target-mode whitelist \
  --aliases <aliasId> \
  --approval required \
  --rate-limit 5/60m \
  --stepup-code 123456 --json

# List active elevation grants (pass --include-inactive to include revoked/expired grants)
wa-owner elevation list --account work --token <l4TokenId> --json

# Instant kill-switch revocation (UNGATED)
wa-owner elevation revoke <grantId> --json
```

### Atomic Batch Step-Up (`batch` & `batch status`)

Execute `1..8` setup operations (`alias:add`, `alias:update`, `blacklist:add`, `policy:set`, `token:issue`, `mandate:create`, `mandate:renew`, `elevation:grant`, `outbox:approve`, `outbox:send`) under a single step-up confirmation with explicit literal IDs (no `$refStep`). `outbox:send` creates and approves one text or media message in the batch (passkey only), so a new contact and its first messages need one confirmation:

```bash
# Execute from a JSON file (array of { op, params } or { batchId?, operations, revealTokens? })
wa-owner batch \
  --file ./onboard-agent.json \
  --batch-id setup_2026_12_10 \
  --wait-passkey --json

# Or pass inline JSON directly
wa-owner batch \
  --json '[{"op":"blacklist:add","params":{"accountId":"work","jids":["15559990002@s.whatsapp.net"],"scope":"read"}}]' \
  --stepup-code 123456 --json

# Inspect a recorded batch execution (sanitized summary — never exposes plaintext tokens)
wa-owner batch status setup_2026_12_10 --json
```

#### Subcommand Flag Reference (V1.1 – V1.3, Matches `wa-owner --help`)

| Command | Flag | Behavior |
| --- | --- | --- |
| *(all gated ops)* | `--stepup-challenge-id <id>` | Consume a pre-verified two-phase passkey challenge (or pre-created challenge; alias `--stepup-challenge`). |
| *(all gated ops)* | `--stepup-passkey` / `--wait-passkey` | Initiate a two-phase passkey challenge and print the approval URL; `--wait-passkey` polls until verified and submits atomically. |
| *(all gated ops)* | `--approval-url-base <url>` | Companion Control Center Web UI base URL for passkey approval links (default: `http://localhost:8795`, or `WA_APPROVAL_URL_BASE`; origin must be explicitly allowlisted in `WA_OWNER_BRIDGE_ALLOWED_ORIGINS`). |
| `stepup enroll` | `--keep-existing` / `--deactivate-existing <true\|false>`, `--confirm-deactivate-passkey` | **Required** explicit choice (`--keep-existing` or `--deactivate-existing`; no implicit default). Deactivating an active passkey also requires `--confirm-deactivate-passkey`. |
| `stepup factors` | `--include-revoked` | Include revoked factors alongside active factors. |
| `account update` | `--read-mode <whitelist\|all_except_blacklist\|full>` | Switch account read mode (widening gated; narrowing alone is ungated). |
| `account update` | `--allow-unresolved-lid-auto-alias <true\|false>` | Allow auto-aliasing unresolved `@lid` chats without paired PN (enabling gated; disabling ungated). |
| `account update` | `--purge-auto-aliases` | Atomically delete all `source=auto` aliases and their stored messages (step-up gated). |
| `account update` | `--write-scope <none\|mandate\|known_chats>`, `--open-approval <required\|elevation\|auto>`, `--media-approval <required\|auto>` | Account write axes (widening step-up gated against the stored account; narrowing ungated). |
| `account update` | `--send-quota <json>`, `--clear-send-quota` | Account send quota object with optional positive-integer `perMinute`/`perHour`/`perDay`/`distinctRecipientsPerDay` (no unknown keys), or clear every limit (removing/raising a limit step-up gated; the two flags cannot combine). |
| `account preset` | `<accountId> <name>`, `--confirm-open` | Apply a preset bundle (`read-only`, `allowlist`, `elevated`, `open-supervised`, `open`) in one `account update`; prints widening axes; `--confirm-open` required for `open`/`open-supervised`. |
| `blacklist add` | `--jid <jid>` / `--alias <aliasId>`, `--scope`, `--token`, `--reason`, `--purge` | Add account-wide or token-specific hard-deny blacklist (`--purge` hard-deletes chat & participant group messages under `blacklist:purge` step-up and cannot be combined with `--token`). |
| `alias add` / `alias update` | `--alt-jid <jid>` | Secondary DM JID(s), repeatable or comma-separated (`dm` aliases only; rejected on `group` aliases; normalized via `normalizeJid`; bound into step-up). |
| `token issue` | `--tier <L0\|L1\|L2\|L3\|L4>`, `--reveal-tokens` | Assign declarative permission ceiling tier; `--reveal-tokens` reveals plaintext token over `OwnerHttpBridge` (bound in `opHash`). |
| `token issue` | `--read-aliases <id1,id2>`, `--identity-aliases <id1,id2>`, `--replaces <tokenId>` | Alias-scoped read/identity grants and token rotation preserving `principalId` idempotency lineage and token-scoped blacklists. |
| `token tier` | `--tier <L0\|L1\|L2\|L3\|L4>` | Adjust token permission ceiling (downgrades ungated; upgrades step-up gated). |
| `token issue` | `--write-ceiling <mandate\|known_chats>` | Initial write ceiling (default `mandate`; `known_chats` requires `read` or `media:download`). |
| `token ceiling` | `--write-ceiling <mandate\|known_chats>` | Change a token's write ceiling (raising step-up gated as `token:update_ceiling`; lowering ungated). |
| `mandate create` / `mandate renew` | `--rate-count <n>`, `--rate-period-seconds <s>`, `--clear-rate-limit` | Rolling rate limit (`1..10000` / `60..7776000s`); `--clear-rate-limit` on renew removes inherited rate limit. |
| `mandate list` | `--active-only`, `--expiring-within-days <n>` | Exclude inactive mandates or filter active mandates expiring within `N` days. |
| `elevation grant` | `--actions`, `--ttl` / `--expires-at`, `--budget`, `--reason`, `--target-mode`, `--aliases`, `--approval`, `--rate-limit` | Grant short-lived (`5m..60m`), bounded (`1..100`) elevation to an `L4` token (`--rate-limit <count>/<period>` or `none`). Manual two-phase passkey flows print `--expires-at <iso>` and automatically reuse the challenge's bound `expiresAt` when `--stepup-challenge-id` is supplied. |
| `batch` | `--file <path>` / `--json <raw>`, `--batch-id <id>`, `--reveal-tokens` | Execute `1..8` operations atomically under one step-up confirmation. |

### Chat Discovery & History Backfill

Use `chats list` for owner-only discovery. Use `chats backfill` for one registered alias or `chats backfill-all` for eligible chats on a linked account in `full` mode. Each import requires its own operation-bound approval.

#### Full read mode

```bash
wa-owner account update work --read-mode full --wait-passkey --json
wa-owner chats backfill-all --account work --all-available --wait-passkey --json
```

Choose `--count-per-chat N` (1–500, default 200) instead of `--all-available` for a bounded run. The broker requests at most 200 messages per page, one page at a time. A run can take hours. The CLI keeps the import connection open and the broker records per-chat progress as `chat_history_import_progress`.

If the WhatsApp account disconnects during a bulk import, the broker records `chat_history_import_interrupted` and stops requesting pages. Messages already stored remain available. After the account reconnects, a new run requires a fresh approval.

With `--all-available`, the broker starts at a synthetic anchor for the current time and pages toward older messages. If the first request returns no messages, the broker retries once from the newest stored message when available. It flags the possible gap because that fallback can miss newer messages. Inspect `timedOut`, `failed` and `incomplete` even when `received` is positive. Any of those three counts above zero gives exit status 1 with the summary intact. `skipped` includes ineligible chats. The phone determines how much history is available.

Use [`wa_messages_list`](mcp-clients.md#searching-imported-history) with `search` to find a literal phrase in message text or captions. Full mode also includes eligible owner messages and synchronized aliases. The `open` preset still selects `all_except_blacklist`. A downgrade to that mode hides full-only data without deleting it. Explicit purges still apply.

#### Single chat

`chats backfill` anchors on the oldest stored message in the chat. With none, it sends a synthetic anchor, which the phone ignored in a live test, so the chat needs one stored message first: wait for a new message in that chat before backfilling.

```bash
# List synced known chats/groups (normalized JID, type, display name, registered alias id)
wa-owner chats list --account work --json

# Fetch older messages for one registered alias (count defaults to 50, max 200)
wa-owner chats backfill --account work --alias finance --count 100 --stepup-code 123456 --json
# Human output: Backfill for alias 'finance' on account 'work': requested 100, received 12 (anchor: stored).

# Request a step-up challenge first, then submit the code (same as other gated commands)
wa-owner chats backfill --account work --alias finance --stepup-oob-account work
wa-owner chats backfill --account work --alias finance \
  --stepup-challenge <challengeId> --stepup-code <XXXX-XXXX> --json
```

The anchor is the oldest stored WhatsApp timestamp for the alias (`anchor: "stored"`). If the alias has no stored messages yet, a synthetic anchor is sent (`anchor: "synthetic"`) and whether the phone honours it depends on WhatsApp. `received: 0` is a valid answer when the phone has nothing older or is offline.

#### Limitations

- `received` counts messages the transport emitted for the requested chat. The broker may still drop or dedupe some (for example unregistered or duplicate messages), so it is an upper bound on what was stored.
- Group history messages whose sender is not a phone number and cannot be resolved to one (for example a LID with no stored mapping) are skipped and not counted in `received`: without the phone number a phone-number blacklist could not be applied to the sender.
- Imported messages appear in `wa_messages_list` with `history: true`. They never wake `wa_messages_wait` or appear in its initial query.
- Full imports use a separate archive outside the 500-message rolling limit. Other imports fill only free slots. Live messages reclaim imported slots first, oldest timestamp first.
- Baileys remembers the message keys it already delivered on a socket. A message the gateway dropped is not delivered again until the transport reconnects.
- `timedOut: true` means no message for the chat arrived within 30 seconds: the phone did not answer, answered with nothing older, or the socket dropped. A repeat backfill of the same chat before the transport reconnects can also time out, because Baileys does not resend the chat's LID mapping on that socket.
- A LID/PN mapping lookup that fails or returns nothing is not retried during the same backfill.
- A slow mapping lookup can hold later batches until the 30-second limit, and the backfill then reports `timedOut: true`.
- A sender identity is learned only from the message key (`key.participant` / `key.participantAlt`), not from the top-level `participant` field.
- In a one-to-one chat, history keyed by a hosted LID (`@hosted.lid`) may not match a chat registered by phone number, and the backfill can time out.

| Command | Flag | Behavior |
| --- | --- | --- |
| `chats backfill` | `--account <id>` | Linked account that owns the alias. |
| `chats backfill` | `--alias <aliasName>` | Registered alias chat to backfill (required). |
| `chats backfill` | `--count <n>` | Messages to request (`1..200`, default `50`). |

### Outbox Approvals, Media Staging, Audit & Backups

```bash
# Inspect pending approvals or uncertain sends (includes sanitized payloadPreview)
wa-owner outbox list --account work --status pending_approval --json

# Approve (fetches & displays target alias, action, and sanitized payloadPreview before confirming so approvals are never blind; it stops before asking for a credential if the item cannot be fetched with a preview:
# full text/caption with line breaks shown as " ⏎ " and long blank runs shown as "[N blank characters]", a size line after each (characters and lines), quoted message id, menu target, media type and hash, a warning when the message carries hidden characters, and a note when special characters are shown in a simplified form)
wa-owner outbox approve <outboxId> --stepup-code 123456 --json
wa-owner outbox reject <outboxId> --json

# Manually resolve an `uncertain` row after verifying WhatsApp delivery state
wa-owner outbox resolve <outboxId> --status delivered --stepup-code 123456 --json

# Stage owner media (<= 64 MiB, strict MIME allowlist + magic-byte validation)
wa-owner media stage \
  --account work --file ./report.pdf --mime application/pdf \
  --stepup-code 123456 --json

# Query or export the append-only audit log
wa-owner audit list --account work --limit 50 --json
wa-owner audit export --after-seq 0 --json

# WAL-consistent VACUUM INTO backup (filename-only inside broker backupsDir; path traversal rejected)
wa-owner backup --out broker-2026-12-10.db --stepup-code 123456 --json
```

## 5. Security & Durability Verification (`wa-owner doctor`)

Run `wa-owner doctor` on the host before starting agent workloads and after any host/container changes:

```bash
wa-owner doctor --agent-user wa-agent --json
```

`wa-owner doctor` **fails hard (exit code `1`)** if any security or durability invariant is violated:

| Check ID | Enforced Invariant |
| --- | --- |
| `agent_user_separation` | `agentUser` is configured, exists on the host, and its UID differs from the owner UID. |
| `owner_socket_permissions` | `/run/wa-gateway/owner.sock` exists, is a Unix socket, has mode `0600`, and is owned by the owner UID. |
| `agent_owner_socket_denied` | `agentUser` cannot connect to `/run/wa-gateway/owner.sock`. |
| `yama_ptrace_scope` | `/proc/sys/kernel/yama/ptrace_scope` is readable and `>= 1` (blocks same-host `ptrace` credential snooping). |
| `agent_no_docker_or_sbx` | `agentUser` has neither `docker` nor `sbx` group/socket access. |
| `broker_sqlite_durability` | Broker `/owner/health` confirms a WAL-safe local filesystem (rejects `virtiofs`, `9p`, `nfs*`, `cifs`, `smb3`, `fuse*`, `fakeowner`, `grpcfuse`), `journal_mode=wal`, `synchronous=FULL (2)`, and `foreign_keys=ON (1)`. |
| `broker_slots_health` | Broker owner socket is reachable and reports configured/online transport slot status. |
