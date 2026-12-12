# Permissions, Mandates, JIT Elevations & Step-Up Reference (`wa-mcp-gateway` V1.3)

Use this reference alongside [`SKILL.md`](../SKILL.md) for architecture diagrams, tier rules, pattern comparisons, and verified `wa-owner` CLI recipes. All examples below use synthetic zero-PII identifiers.

---

## 1. Five-Layer Fail-Closed Permission Pipeline & Elevation Approval Decision

Every inbound ingest, read query, send request, approve-time re-evaluation, and claim-time re-evaluation evaluates in strict fail-closed order. An earlier denial is terminal and cannot be overridden by a lower layer.

```mermaid
flowchart TD
  accTitle: Five-layer fail-closed permission pipeline and elevation approval decision
  req["Outbound Send Request<br/>(wa_send_text / wa_send_media / wa_menu_reply)"]

  l0{"Layer 0: Hard Invariants<br/>Self-chat PN/LID? Secret tripwire?<br/>Invalid MIME or >4 MiB media?"}
  l0_deny["TERMINAL DENY<br/>ERR_FORBIDDEN_SELF_CHAT /<br/>ERR_SECRET_TRIPWIRE / ERR_MEDIA_*"]

  l1{"Layer 1: Multi-JID Blacklists<br/>Account or token write/both match<br/>via chat_blacklist_jids or jid_pairs?"}
  l1_deny["TERMINAL DENY<br/>ERR_POLICY_DENIED<br/>(oracle-free parity)"]

  l2{"Layer 2: Alias Ownership<br/>Registered source='owner' alias?<br/>(auto_ aliases are read-only)"}
  l2_deny["TERMINAL DENY<br/>ERR_POLICY_DENIED"]

  l3{"Layer 3: Token Tier Ceiling<br/>L0 locked / L1 observer?<br/>Scope in token.scopes ∩ tier?"}
  l3_deny["TERMINAL DENY<br/>ERR_FORBIDDEN / ERR_TOKEN_REVOKED"]

  l4_ro{"Layer 4: Account Policy<br/>Is account read-only?"}
  l4_ro_deny["TERMINAL DENY<br/>ERR_POLICY_DENIED"]

  l4_bind{"Layer 4: mandate-scoped Binding<br/>1) requestedMandateId<br/>2) Active bound Mandate<br/>3) Active ElevationGrant (L4 only)"}
  l4_none["TERMINAL DENY<br/>ERR_POLICY_DENIED /<br/>ERR_MANDATE_* / ERR_ELEVATION_*"]

  mandate_branch{"Bound Mandate Path<br/>L2 clamped? Or approvalMode?"}
  m_queue["initialStatus: queued<br/>(L3/L4 + approvalMode='auto')"]
  m_pend["initialStatus: pending_approval<br/>(L2, approvalMode='required',<br/>media_send / lethal_trifecta / group_send)"]

  elev_media{"resolveElevationApprovalDecision<br/>action === 'send:media'?"}
  elev_taint{"tainted === true?<br/>(any read, mandates:read,<br/>or media:download scope)"}
  elev_mode{"targetMode ===<br/>'all_except_blacklist'?"}
  elev_auto{"grant.approvalMode === 'auto'<br/>AND targetMode === 'whitelist'?"}

  e_pend_media["pending_approval<br/>approvalReason: media_send"]
  e_pend_taint["pending_approval<br/>approvalReason: lethal_trifecta"]
  e_pend_pol["pending_approval<br/>approvalReason: group_send / default_policy"]
  e_queue["initialStatus: queued<br/>(untainted L4 + whitelist +<br/>non-media + approvalMode='auto')"]

  req --> l0
  l0 -- "Violation" --> l0_deny
  l0 -- "Pass" --> l1
  l1 -- "Blacklisted" --> l1_deny
  l1 -- "Pass" --> l2
  l2 -- "auto_ or missing" --> l2_deny
  l2 -- "source='owner'" --> l3
  l3 -- "Denied / L0 / L1" --> l3_deny
  l3 -- "L2 / L3 / L4" --> l4_ro
  l4_ro -- "read-only" --> l4_ro_deny
  l4_ro -- "mandate-scoped" --> l4_bind
  l4_bind -- "No match / exhausted" --> l4_none
  l4_bind -- "Matched Mandate" --> mandate_branch
  l4_bind -- "Matched ElevationGrant (L4)" --> elev_media

  mandate_branch -- "L3/L4 + approvalMode='auto'" --> m_queue
  mandate_branch -- "L2 or approvalMode='required'" --> m_pend

  elev_media -- "Yes" --> e_pend_media
  elev_media -- "No" --> elev_taint
  elev_taint -- "Yes" --> e_pend_taint
  elev_taint -- "No" --> elev_mode
  elev_mode -- "Yes" --> e_pend_pol
  elev_mode -- "No (whitelist)" --> elev_auto
  elev_auto -- "Yes" --> e_queue
  elev_auto -- "No (required)" --> e_pend_pol
```

---

## 2. Agent-Driven Two-Phase Passkey (`ACR-3`) & TOTP (`ACR-2`) Step-Up Flow

The agent drives `wa-owner` on the user's behalf, presents the server-computed approval summary and link (or requests a single-use TOTP/OOB code when no passkey is enrolled), submits the message on the Agent Plane, handles `outbox:approve` if `pending_approval`, and confirms delivery.

```mermaid
sequenceDiagram
  accTitle: Agent-driven two-phase passkey and TOTP step-up approval flow
  participant H as Human Owner
  participant A as AI Agent
  participant CLI as wa-owner (Owner Plane)
  participant B as Broker
  participant UI as Control Center (Browser UI)
  participant WA as WhatsApp

  A->>CLI: wa-owner stepup factors --json
  CLI->>B: GET /owner/stepup/factors
  B-->>A: Active factors (passkey => Uniform ACR-3)

  alt Active Passkey Enrolled (ACR-3 / phishing_resistant)
    A->>CLI: wa-owner elevation grant ... --wait-passkey --json
    CLI->>B: POST /owner/stepup/challenges (opHash = sha256(op + canonicalParams))
    B-->>CLI: challengeId + summary + sanitized params
    CLI-->>A: Approval URL (http://localhost:8795/approve/:challengeId)
    A->>H: Share summary, params & approval URL
    H->>UI: Open URL & verify Passkey (WebAuthn UP=1, UV=1)
    UI->>B: POST /owner/stepup/challenges/:id/assert
    B-->>UI: Verified (60s single-use, opHash-bound)
    CLI->>B: Poll GET /owner/stepup/challenges/:id -> verifiedAt != null
    CLI->>B: Submit elevation:grant with { challengeId } (atomic consume)
    B-->>A: Grant created (elevationGrantId)
  else No Passkey Enrolled (ACR-2 / TOTP or Self-Chat OOB)
    A->>H: Request single-use 6-digit TOTP (or trigger --stepup-oob-account)
    H-->>A: Provide single-use code (never stored or logged)
    A->>CLI: wa-owner elevation grant ... --stepup-code TOTP_CODE --json
    CLI->>B: Create challenge + verify TOTP + execute elevation:grant
    B-->>A: Grant created (elevationGrantId)
  end

  A->>B: MCP wa_send_text({ accountId, aliasId, text, idempotencyKey })
  B-->>A: { outboxId, status: "pending_approval", approvalReason }
  A->>H: Present target alias, outboxId & payload preview
  A->>CLI: wa-owner outbox approve OUTBOX_ID --wait-passkey (or --stepup-code)
  CLI->>B: Operation-bound step-up ({ outboxId, aliasId, action, payloadSha256 })
  H->>UI: Approve passkey (or provide TOTP under ACR-2)
  B->>B: Re-evaluate Layers 0-4 -> queued -> claimed
  B->>WA: Dispatch via isolated transport-slot-k
  WA-->>B: server_ack -> delivered -> read
  A->>B: MCP wa_outbox_status({ accountId, outboxId })
  B-->>A: status: "delivered" (confirmed)
```

---

## 3. Permission Tiers (`L0`–`L4` + Legacy `null`)

Tokens enforce pure ceiling semantics: `effectiveScopes = token.scopes ∩ TIER_ALLOWED_SCOPES[tier]`. `token:issue` rejects any scope above the requested tier with `ERR_VALIDATION`.

| Tier | Name | Allowed Scopes / Ceiling Behavior | Tier Transition Gating |
| --- | --- | --- | --- |
| `L0` | `locked` | Zero tools allowed (instant kill-switch). Moving to `L0` atomically cancels `pending_approval`/`queued` outbox rows (`policy_reeval`, refunding budgets) and aborts active `wa_messages_wait` waiters. | Downgrade to `L0`: **ungated**. Upgrade from `L0`: **step-up gated**. |
| `L1` | `observer` | Read-only only (`read`, `mandates:read`, `media:download`). Zero outbound send/stage/cancel tools. | Downgrade (`L2..L4 -> L1`): **ungated**. Upgrade (`L0 -> L1`): **step-up gated**. |
| `L2` | `operator-gated` | Read + outbound (`send:*`, `media:stage`, `outbox:cancel`), **clamped** so every send lands in `pending_approval` regardless of mandate or policy `approvalMode`. | Downgrade (`L3/L4 -> L2`): **ungated** (claim-time re-eval cancels previously auto-queued rows). Upgrade: **step-up gated**. |
| `L3` | `operator-delegated` | Read + outbound governed by active bound mandates (or `group-allowlist`); `approvalMode: 'auto'` works **only** where a bound mandate explicitly sets `'auto'`. | Downgrade (`L4 -> L3`): **ungated**. Upgrade (`L0..L2 -> L3`): **step-up gated**. |
| `L4` | `elevated-session` | Same as `L3`, plus eligible for active **Scoped JIT Elevation Grants**. | Upgrade (`L0..L3` or `null -> L4`): **step-up gated** (`token:update_tier`). |
| `null` | *(legacy)* | Retained for V1–V1.2 backward compatibility; ranked as `L3` for tier transitions. Issuing new tokens without `--tier` logs a `warn` audit event. | `null -> L0..L3`: **ungated**. `null -> L4`: **step-up gated**. |

> **Rotation safety:** `token issue --replaces <oldTokenId>` preserves `principalId` idempotency lineage and token-scoped blacklists, and **never** implicitly inherits a higher `permissionTier` or active `elevation_grants`.

---

## 4. JIT Elevation Grant vs. Bound Mandate vs. Scheduled Send-Only Token

| Dimension | JIT Elevation Grant (`L4`) | Bound Mandate (`L3` / `L4`) | Scheduled Unattended Send-Only Token (`L3`) + Mandate |
| --- | --- | --- | --- |
| **Best for** | Short, interactive ad-hoc sends across one or many owner-registered contacts | Ongoing recurring messaging to specific contacts/groups (interactive or assisted) | Cron jobs, timers, recurring reminders over days/weeks without a human present |
| **Token tier & scopes** | `L4` (`read`, `mandates:read`, `send:*`, etc.) | `L3` or `L4` (read + send scopes, or send-only) | Dedicated `L3` token with `--scope send:text` **only** (no read scopes) |
| **Taint (`tainted`)** | Read-capable token starts durably `tainted: true` | Read-capable token starts `tainted: true` | **`tainted: false`** (no read/download scopes -> eliminates lethal trifecta) |
| **Target aliases** | `whitelist` (`--aliases`) or `all_except_blacklist` (**`source: 'owner'` aliases ONLY; NEVER `auto_` aliases**) | Explicit `source: 'owner'` `--aliases` list | Narrow single `source: 'owner'` alias (`--aliases <aliasId>`) |
| **Lifetime / TTL** | `300s`–`3600s` (`5m`–`60m`) | Up to **90 days** (renewable via `mandate renew`) | Up to **90 days** (renewable via `mandate renew`) |
| **Budget & rate limit** | Budget `1..100`; rolling rate `1..1000` per `60..3600s` (`personal` defaults to `5/3600s`) | Explicit integer budget; rolling rate `1..10000` per `60..7776000s` (`personal` defaults to `5/3600s`) | Tight budget matching schedule + rolling rate limit (e.g. `2/86400s`) |
| **Personal guardrails** | Multi-alias whitelist or `all_except_blacklist` requires `--allow-multi-alias-personal`; `all_except_blacklist` forbids `--approval auto`; unthrottled requires `--allow-unthrottled-personal` | `>1` alias requires `--allow-multi-alias-personal`; unthrottled requires `--allow-unthrottled-personal` | Single alias + rolling rate limit satisfies `personal` guardrails cleanly without overrides |
| **Auto-queue (`queued`)?** | **Only** if `approvalMode: 'auto' && targetMode: 'whitelist' && !tainted && action !== 'send:media'`. Tainted tokens, `send:media`, and `all_except_blacklist` **always** land in `pending_approval`. | Yes on `L3`/`L4` when mandate sets `--approval-mode auto` (`L2` always clamps to `pending_approval`). | **Yes** (`L3` + `tainted: false` + `--approval-mode auto` + `send:text` -> queues & dispatches cleanly without human intervention). |
| **Expiry / approval edge cases** | Pending elevation rows older than 24h fail approve-time re-eval (`ERR_ELEVATION_EXPIRED`). | Re-evaluated at approve-time and claim-time; rate-limited rows are deferred. | Because token has no `read` scope, it cannot call `wa_outbox_status`; inspect delivery via `wa-owner outbox list` or a separate `L1` observer token. |

---

## 5. Step-Up Assurance Rules (`ACR-3` vs `ACR-2`)

- **Uniform `ACR-3` Rule:** Once **any** active `passkey` factor is enrolled (`wa-owner stepup factors --json`), **all** step-up-gated owner operations (all 23 V1.3 operations plus `chat:backfill`) require Passkey WebAuthn (`phishing_resistant`). TOTP, passphrase, and self-chat OOB fail with `ERR_STEP_UP_ASSURANCE_TOO_LOW` (HTTP `403`) unless startup-only `WA_ALLOW_ACR_FALLBACK=1` is set on the broker.
- **Passkey Origin Allowlist:** `wa-mcp-gateway` trusts **zero** implicit origins by default and does not serve `:8795` itself. Allowlist the companion Control Center UI origin explicitly via `WA_OWNER_BRIDGE_ALLOWED_ORIGINS` (e.g. `http://localhost:8795` or `https://my-host.tailnet.ts.net`). Exposing `OwnerHttpBridge` or Control Center via Tailscale Funnel or any public reverse proxy is strictly prohibited.
- **Hardware-Only Passkeys:** Set broker startup flag `WA_PASSKEY_REQUIRE_DEVICE_BOUND=1` to reject cloud-synced passkeys (`BE === 1`).
- **`stepup:batch` under `ACR-2` (`mfa`, no passkey enrolled):** Rejects `elevation:grant`, `L3`/`L4` `token:issue`, widening `policy:set`, `mandate:create` with `approvalMode: 'auto'` or personal overrides, `alias:add` with `allowlisted: true`, and `alias:update` mutating `jid`/`altJids`/`allowlisted`. With Passkey (`ACR-3`), all 9 batchable operations (`alias:add`, `alias:update`, `blacklist:add`, `policy:set`, `token:issue`, `mandate:create`, `mandate:renew`, `elevation:grant`, `outbox:approve`) work inside one atomic `1..8`-op batch.

---

## 6. Verified Copy-Pasteable `wa-owner` Recipes

Replace `--wait-passkey` with `--stepup-code <6-digit>` (or `--stepup-oob-account <accountId>`) **only** when no active passkey factor is enrolled.

### 6.1 Inspect Current State

```bash
wa-owner stepup factors --json
wa-owner account list --json
wa-owner chats list --account personal --json
wa-owner alias list --account personal --json
wa-owner policy get --account personal --json
wa-owner token list --json
wa-owner mandate list --account personal --active-only --json
wa-owner elevation list --account personal --json
wa-owner blacklist list --account personal --json
```

### 6.2 Account, Alias & Policy Setup

```bash
# 1. Bind a pre-provisioned transport slot as a personal or bot account
wa-owner account add --id personal --name "Personal Account" --role personal --slot slot-1 --json
wa-owner account add --id work --name "Ops Bot" --role bot --slot slot-2 --json

# 2. Link WhatsApp via streaming terminal QR (or --pairing-code +15550001111)
wa-owner account link --account personal --wait-passkey
wa-owner account link --account work --pairing-code +15550001111 --wait-passkey --json

# 3. Register source='owner' DM and group aliases (raw JIDs stay on the Owner Plane)
wa-owner alias add \
  --account personal --alias alice --jid 15552223333@s.whatsapp.net \
  --type dm --name "Alice" --allowlisted true \
  --wait-passkey --json

wa-owner alias add \
  --account work --alias team_ops --jid 120363000000000000@g.us \
  --type group --name "Ops Team" --allowlisted true \
  --wait-passkey --json

# 4. Promote an existing read-only auto_ alias to source='owner'
wa-owner alias update --id <autoAliasId> --alias alice --name "Alice" --wait-passkey --json

# 5. Switch account policy from fail-closed read-only to mandate-scoped
wa-owner policy set \
  --account work --profiles mandate-scoped --approval-default required \
  --wait-passkey --json
```

### 6.3 Pattern A — Short-Lived JIT Elevation Grant (`L4`, 5–60 min)

```bash
# Upgrade an interactive agent token to L4 (step-up gated: token:update_tier)
wa-owner token tier <tokenId> --tier L4 --wait-passkey --json

# Whitelist elevation grant (single alias, 15m TTL, budget 5, rate 5/60m)
wa-owner elevation grant \
  --account work \
  --token <l4TokenId> \
  --actions send:text \
  --ttl 15m \
  --budget 5 \
  --reason "interactive client follow-up" \
  --target-mode whitelist \
  --aliases <aliceAliasId> \
  --approval required \
  --rate-limit 5/60m \
  --wait-passkey --json

# Personal account all_except_blacklist grant (covers ONLY source='owner' aliases;
# requires --approval required and --allow-multi-alias-personal)
wa-owner elevation grant \
  --account personal \
  --token <l4TokenId> \
  --actions send:text \
  --ttl 15m \
  --budget 5 \
  --reason "reply to owner-registered personal contacts" \
  --target-mode all_except_blacklist \
  --approval required \
  --rate-limit 5/60m \
  --allow-multi-alias-personal \
  --wait-passkey --json

# Manual two-phase passkey hand-off (when not blocking on --wait-passkey):
# Phase 1 prints challengeId, approvalUrl, boundExpiresAt, and exact rerunCommand
wa-owner elevation grant \
  --account work --token <l4TokenId> --actions send:text --ttl 15m --budget 5 \
  --reason "two-phase escalation" --target-mode whitelist --aliases <aliceAliasId> \
  --approval required --stepup-passkey --approval-url-base http://localhost:8795 --json
# Phase 2 reuses the challenge's bound expiresAt automatically (or pass --expires-at <iso>)
wa-owner elevation grant \
  --account work --token <l4TokenId> --actions send:text --expires-at <boundExpiresAt> --budget 5 \
  --reason "two-phase escalation" --target-mode whitelist --aliases <aliceAliasId> \
  --approval required --stepup-challenge-id <challengeId> --json
```

### 6.4 Pattern B — Long-Lived Bound Mandate (Up to 90 Days)

```bash
# Create a 60-day recurring mandate for a contact or group
wa-owner mandate create \
  --account work \
  --tokens <l3OrL4TokenId> \
  --aliases <teamOpsAliasId> \
  --actions send:text \
  --budget 120 \
  --rate-count 5 --rate-period-seconds 3600 \
  --expires 2027-02-10T00:00:00Z \
  --approval-mode required \
  --wait-passkey --json

# Renew before expiry (max 90 days from renewal time)
wa-owner mandate renew \
  --id <mandateId> \
  --budget 120 \
  --expires 2027-05-01T00:00:00Z \
  --wait-passkey --json
```

### 6.5 Pattern C — Unattended Scheduled Tasks (Send-Only `L3` Token + Narrow Mandate)

```bash
# 1. Issue a dedicated send-only L3 token (zero read scopes => tainted: false)
# Store the one-time printed wag_... token in /home/wa-agent/.config/wa-mcp/scheduler-token (chmod 0600)
wa-owner token issue \
  --name daily-reminder-scheduler \
  --account work \
  --scope send:text \
  --tier L3 \
  --wait-passkey --json

# 2. Bind a narrow 90-day auto-approved Mandate with tight budget & daily rolling rate limit
wa-owner mandate create \
  --account work \
  --tokens <schedulerTokenId> \
  --aliases <teamOpsAliasId> \
  --actions send:text \
  --budget 90 \
  --rate-count 2 --rate-period-seconds 86400 \
  --expires 2027-03-10T00:00:00Z \
  --approval-mode auto \
  --wait-passkey --json
```

### 6.6 Atomic Batch Onboarding (`wa-owner batch`, 1–8 Ops in One Passkey Tap)

All IDs must be explicit literals matching `^[A-Za-z0-9_-]{4,128}$` (no `$refStep`). Save as `/home/user/onboard-agent.json`:

```json
{
  "batchId": "setup_ops_2026_12_15",
  "operations": [
    {
      "op": "alias:add",
      "params": {
        "id": "alias_alice_01",
        "accountId": "work",
        "alias": "alice",
        "jid": "15552223333@s.whatsapp.net",
        "type": "dm",
        "displayName": "Alice",
        "allowlisted": true
      }
    },
    {
      "op": "policy:set",
      "params": {
        "accountId": "work",
        "profiles": ["mandate-scoped"],
        "approvalDefault": "required"
      }
    },
    {
      "op": "token:issue",
      "params": {
        "id": "tok_scheduler_01",
        "name": "daily-reminder-scheduler",
        "accountIds": ["work"],
        "scopes": ["send:text"],
        "permissionTier": "L3"
      }
    },
    {
      "op": "mandate:create",
      "params": {
        "id": "mnd_scheduler_01",
        "accountId": "work",
        "tokenIds": ["tok_scheduler_01"],
        "aliasIds": ["alias_alice_01"],
        "actions": ["send:text"],
        "budgetTotal": 60,
        "rateLimit": { "count": 2, "periodSeconds": 86400 },
        "expiresAt": "2027-03-01T00:00:00Z",
        "approvalMode": "auto"
      }
    }
  ]
}
```

Execute atomically under one Passkey confirmation (add `--reveal-tokens` only if connecting over `OwnerHttpBridge` and you need the issued plaintext token returned once):

```bash
wa-owner batch --file /home/user/onboard-agent.json --wait-passkey --json
wa-owner batch status setup_ops_2026_12_15 --json
```

### 6.7 Approving or Rejecting Pending Outbox Items

```bash
# Inspect pending items (displays target alias, action, and sanitized payloadPreview)
wa-owner outbox list --account work --status pending_approval --json

# Approve with Passkey (ACR-3) or TOTP (ACR-2 when no passkey is enrolled)
wa-owner outbox approve <outboxId> --wait-passkey --json
wa-owner outbox approve <outboxId> --stepup-code <6-digit> --json

# Reject a pending send immediately (UNGATED)
wa-owner outbox reject <outboxId> --json
```

### 6.8 Instant Ungated Kill-Switches

None of the commands below require step-up confirmation:

```bash
# Revoke an active JIT elevation grant immediately
wa-owner elevation revoke <grantId> --json

# Lock a token at L0 (cancels pending/queued outbox rows and aborts active wa_messages_wait)
wa-owner token tier <tokenId> --tier L0 --json

# Revoke a token or mandate permanently
wa-owner token revoke --id <tokenId> --json
wa-owner mandate revoke --id <mandateId> --json

# Hard-deny a contact/group for read & write (tombstone; omit --purge to stay ungated)
wa-owner blacklist add --account work --alias <aliasId> --scope both --reason "incident containment" --json

# Narrow an account back to whitelist read mode (hides all auto_ aliases immediately)
wa-owner account update personal --read-mode whitelist --json
```
