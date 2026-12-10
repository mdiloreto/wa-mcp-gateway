# Host Owner CLI (`wa-owner`) Operator Guide

`wa-owner` (`@wa-mcp-gateway/owner-cli`) is the host-side administrative CLI for the **Owner Plane** of `wa-mcp-gateway`. It communicates exclusively with the broker daemon over the host Unix domain socket (`/run/wa-gateway/owner.sock`) and has zero direct access to SQLite, Baileys, or transport secrets.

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

## 3. Operation-Bound Step-Up Confirmation

All 14 sensitive owner mutations (`mandate:create`, `mandate:renew`, `policy:set`, `token:issue`, `outbox:approve`, `account:link`, `alias:add`, `alias:update`, `alias:remove`, `account:unlink`, `media:stage`, `backup:create`, `outbox:resolve`, and `stepup:enroll`) bind to `opHash = sha256(op + RFC 8785 canonicalJson(params))` with a 5-minute TTL and 5-attempt lockout. Reusing a challenge across operations or modified parameters fails with `ERR_STEP_UP_INVALID`.

### Factor Modes

1. **TOTP**: Pass `--stepup-code <6-digit-code>` (or pre-create a challenge via `wa-owner stepup challenge` and pass `--stepup-challenge <id> --stepup-code <code>`).
2. **Passphrase**: Pass `--stepup-passphrase <passphrase>`.
3. **WhatsApp Self-Chat Out-of-Band (OOB)**:
   - Trigger delivery to the linked account's own self-chat (`pnJid`/`lidJid`) by passing `--stepup-oob-account <accountId>` on the command. The CLI returns `{ "status": "challenge_sent", "challenge": { "challengeId": "..." } }`.
   - Re-run the exact same command with `--stepup-challenge <challengeId> --stepup-code <XXXX-XXXX>` from your WhatsApp self-chat.
   - Self-chat messages and receipts across PN, LID, and `:N` device suffixes are dropped by the broker before storage, audit logs, and Agent APIs.

### Rotating Factors (`wa-owner stepup enroll`)

```bash
wa-owner stepup enroll \
  --type totp \
  --label rotated-totp \
  --stepup-passphrase "<current-passphrase>" \
  --json
```

Pass `--keep-existing` to keep previously enrolled factors active alongside the new one.

## 4. Key Operator Commands

All examples below accept `--json` for structured scripting.

### Accounts & Pre-Provisioned Transport Slots

```bash
# Bind an online pre-provisioned transport slot (fails with ERR_SLOT_OFFLINE / ERR_SLOT_UNAVAILABLE if not ready)
wa-owner account add --id work --name "Work Account" --slot slot-1 --json
wa-owner account list --json

# Link via streaming terminal QR (never logged or persisted)
wa-owner account link --account work --stepup-code 123456

# Or link via E.164 pairing code
wa-owner account link --account work --pairing-code +15551234567 --stepup-code 123456 --json

# Unlink (waits for transport wipeAuth acknowledgment before freeing the slot)
wa-owner account unlink --account work --stepup-code 123456 --json
```

### Aliases, Policies, Tokens & Mandates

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

# Issue an alias-scoped capability token (--read-aliases restricts read/media:download;
# --identity-aliases grants group participantAliasId visibility without DM read access;
# omitting --read-aliases on a read or media:download token emits an explicit operator warning)
wa-owner token issue \
  --name support-agent --account work --scope read,send:text \
  --read-aliases <groupAliasId> \
  --identity-aliases <aliceAliasId> \
  --stepup-code 123456 --json

# Rotate an existing token while preserving principalId idempotency lineage
wa-owner token issue \
  --name support-agent-v2 --account work --scope read,send:text \
  --read-aliases <groupAliasId> \
  --identity-aliases <aliceAliasId> \
  --replaces <oldTokenId> \
  --stepup-code 123456 --json

wa-owner token list --json
wa-owner token revoke --id <tokenId> --json

# Create, renew, list, and revoke token-bound mandates
# (create/renew enforce a 90-day expiry cap; --rate-count 1..10000 and --rate-period-seconds 60..7776000 must be paired)
wa-owner mandate create \
  --account work --tokens <tokenId> --aliases <aliasId> \
  --actions send:text --budget 10 \
  --rate-count 5 --rate-period-seconds 3600 \
  --expires 2026-12-31T00:00:00Z \
  --approval-mode required --stepup-code 123456 --json

# Renew preserves inherited rateLimit when rate flags are omitted; pass --clear-rate-limit to remove it
# (--clear-rate-limit is mutually exclusive with --rate-count / --rate-period-seconds)
wa-owner mandate renew \
  --id <mandateId> --budget 20 --expires 2027-01-31T00:00:00Z \
  --clear-rate-limit --stepup-code 123456 --json

# List mandates with optional --active-only or owner-only --expiring-within-days <n>
# Output surfaces rateLimit, rateUsedInWindow, expiringSoon, and lowBudget
wa-owner mandate list --account work --active-only --expiring-within-days 7 --json
wa-owner mandate revoke --id <mandateId> --json
```

#### V1.1 Subcommand Flag Reference (Matches `wa-owner --help`)

| Command | Flag | Behavior |
| --- | --- | --- |
| `alias add` / `alias update` | `--alt-jid <jid>` | Secondary DM JID(s), repeatable or comma-separated (`dm` aliases only; rejected on `group` aliases; normalized via `normalizeJid`; bound into step-up). |
| `token issue` | `--read-aliases <id1,id2>` | Restricts `read` and `media:download` to specific alias IDs (repeatable/comma-separated; empty sets rejected; omitting on `read`/`media:download` prints a warning). |
| `token issue` | `--identity-aliases <id1,id2>` | Restricts group `participantAliasId` projection to specific alias IDs without granting DM read access (repeatable/comma-separated; empty sets rejected). |
| `token issue` | `--replaces <tokenId>` | Rotates an existing token while inheriting its `principalId` so in-flight idempotency keys deduplicate safely across rotation. |
| `mandate create` / `mandate renew` | `--rate-count <n>` | Rolling rate limit max sends (`1..10000`; requires `--rate-period-seconds`). |
| `mandate create` / `mandate renew` | `--rate-period-seconds <s>` | Rolling rate limit window in seconds (`60..7776000`; requires `--rate-count`). |
| `mandate renew` | `--clear-rate-limit` | Clears the inherited rolling rate limit (`rateLimit: null`); mutually exclusive with `--rate-count` / `--rate-period-seconds`. |
| `mandate list` | `--active-only` | Excludes revoked and expired mandates. |
| `mandate list` | `--expiring-within-days <n>` | Owner-only filter returning active mandates expiring within `N` days (positive integer). |

### Chat Discovery & History Backfill

`wa-owner chats` exposes synced chat/group metadata and on-demand history for ONE registered alias chat. Backfill asks the linked phone for older messages (WhatsApp on-demand history sync), is gated by operation-bound step-up (`chat:backfill`), and stores whatever comes back through the normal inbound pipeline so agents with read scope on that alias see it via `wa_messages_list`.

A fresh link (`account unlink` then `account link`) now also stores the link-time history WhatsApp sends, for registered chats only: the broker drops unregistered chats and the account's own self-chat before storage. Existing links get no history without a relink. With no stored message in a chat, `chats backfill` sends a synthetic anchor, which the phone ignored in a live test, so relink first to store link-time history. Media in link-time messages cannot be downloaded through the gateway (they are not kept in the transport lookup cache). After this change, an account linked before it waits up to 20 s on its first reconnect while Baileys waits for history, then reconnects normally.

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
- Backfilled messages get new message sequence numbers. An agent that follows the message cursor (`wa_messages_wait`) sees them as new events, out of chronological order. Only backfill chats whose agents can handle old messages.
- Per-chat retention keeps the highest sequence numbers. Backfilling a chat that is near the retention cap can push its oldest original messages out.
- Baileys remembers the message keys it already delivered on a socket. A message the gateway dropped is not delivered again until the transport reconnects.
- `timedOut: true` means no message for the chat arrived within 30 seconds: the phone did not answer, answered with nothing older, or the socket dropped. A repeat backfill of the same chat before the transport reconnects can also time out, because Baileys does not resend the chat's LID mapping on that socket.

| Command | Flag | Behavior |
| --- | --- | --- |
| `chats backfill` | `--account <id>` | Linked account that owns the alias. |
| `chats backfill` | `--alias <aliasName>` | Registered alias chat to backfill (required). |
| `chats backfill` | `--count <n>` | Messages to request (`1..200`, default `50`). |

### Outbox Approvals, Media Staging, Audit & Backups

```bash
# Inspect pending approvals or uncertain sends
wa-owner outbox list --account work --status pending_approval --json

# Approve (re-evaluates policy/mandate; cancels with policy_reeval + refunds budget if invalidated)
wa-owner outbox approve --id <outboxId> --stepup-code 123456 --json
wa-owner outbox reject --id <outboxId> --json

# Manually resolve an `uncertain` row after verifying WhatsApp delivery state
wa-owner outbox resolve --id <outboxId> --status delivered --stepup-code 123456 --json

# Stage owner media (<= 64 MiB, strict MIME allowlist + magic-byte validation)
wa-owner media stage \
  --account work --file ./report.pdf --mime application/pdf \
  --stepup-code 123456 --json

# Query or export the append-only audit log
wa-owner audit list --account work --limit 50 --json
wa-owner audit export --after-seq 0 --json

# WAL-consistent VACUUM INTO backup (filename-only inside broker backupsDir; path traversal rejected)
wa-owner backup --out broker-2026-12-04.db --stepup-code 123456 --json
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
