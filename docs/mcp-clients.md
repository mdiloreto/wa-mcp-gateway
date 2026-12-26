# MCP Client Configuration (`wa-mcp-gateway`)

`apps/mcp-server` exposes the curated 12-tool WhatsApp Agent Plane over **stateless Streamable HTTP** (`http://127.0.0.1:8788/mcp` by default) plus a thin **`stdio` bridge** (`wa-mcp-stdio`) for clients that prefer subprocess MCP servers.

## Security Model & Prerequisites

- **Zero super-credentials**: `mcp-server` holds no broker service credential and never imports `durable-store`, `policy-guard`, `transport-baileys`, or `baileys`. Every JSON-RPC call—including `initialize` and `tools/list`—must carry a valid `Authorization: Bearer <token>` verified by the broker via `POST /v1/token/introspect`.
- **Loopback-only ingress**: Pre-SDK middleware rejects any request carrying an `Origin` header (`HTTP 403`) and any `Host` header outside `127.0.0.1:<port>` / `localhost:<port>` (`HTTP 403`). The `stdio` bridge likewise refuses any `WA_MCP_URL` outside `http://127.0.0.1:...` and `http://localhost:...`.
- **6 MiB framing for 4 MiB media**: Both the Streamable HTTP endpoint and the `stdio` bridge enforce a `6 MiB` (`6,291,456` bytes) raw JSON-RPC request cap (`ERR_PAYLOAD_TOO_LARGE` / `HTTP 413`), allowing `wa_media_stage` to carry up to `4 MiB` decoded base64 media (~5.6 MB JSON) while rejecting `4 MiB + 1 byte` decoded payloads with `ERR_MEDIA_TOO_LARGE` (`HTTP 422`).
- **Curated 12-tool strict allowlist**: All 12 tools enforce `z.strictObject` (`additionalProperties: false`). Undeclared parameters (such as `rawJid`) fail closed with `ERR_VALIDATION` rather than being stripped.

> **WARNING — Shared-OS-User Config-File Token Exposure**
>
> Per-agent capability tokens stored in client configuration files (`.mcp.json`, `~/.codex/config.toml`, `opencode.json`, Hermes config) or in `WA_MCP_TOKEN_FILE` under a **single shared OS user** are mutually readable by every process running as that same OS user. A compromised agent running under the same UID can read another agent's config file or token file and impersonate its capability token—or combine a read-scoped token with a separate send-only token.
>
> **Required best practice for real isolation:**
> 1. Always run AI agents under a **dedicated agent OS user** distinct from the host owner OS user (so agents cannot access `/run/wa-gateway/owner.sock`, `docker`, `sbx`, or `ptrace` `wa-owner`; verified by `wa-owner doctor`).
> 2. Whenever you need cross-agent token isolation between multiple agent profiles (for example, a read-only triage agent vs. a mandate-scoped billing agent), run **each agent profile under its own distinct OS user** with its own `chmod 0600` token file (`WA_MCP_TOKEN_FILE`) and `kernel.yama.ptrace_scope >= 1`.
> 3. Prefer `WA_MCP_TOKEN_FILE` (`chmod 0600`) over embedding raw tokens directly in JSON/TOML config files or process command-line arguments.

## 1. Issue a Scoped Capability Token

As the host **owner** user, issue a least-privilege token bound to the specific account(s), scope(s), and alias(es) the agent needs (`--read-aliases` restricts read/media access fail-closed; `--identity-aliases` enables group `participantAliasId` visibility without granting DM read access; omit `--read-aliases` only for legacy account-wide read, which prints an explicit operator warning):

```bash
wa-owner token issue \
  --name claude-agent \
  --account acct_main \
  --scope read,mandates:read,send:text \
  --read-aliases <groupAliasId> \
  --identity-aliases <memberDmAliasId> \
  --stepup-code <6-digit-totp>
```

When rotating a token for a running agent or agent-mesh worker, pass `--replaces <oldTokenId>` so the replacement token inherits the same `principalId` and in-flight idempotency keys deduplicate cleanly across rotation.

> **Pull-Only, Domain-Agnostic Integration & Startup Capability Check**: `wa-mcp-gateway` is strictly pull-only (no webhooks, push callbacks, routing tables, or domain schemas). Downstream agent-mesh SDKs should call `wa_accounts_list` at startup to verify `gatewayCapabilities` (all 8 V1.1 capability strings) plus their own `readAliasIds` and `identityAliasIds`, failing closed if required capabilities or alias scopes are missing.

Store the one-time printed token inside the target **agent OS user's** private directory with mode `0600`:

```bash
install -d -m 0700 /home/wa-agent/.config/wa-mcp
umask 077
printf '%s\n' '<PASTE_TOKEN_ONCE>' > /home/wa-agent/.config/wa-mcp/token
chmod 0600 /home/wa-agent/.config/wa-mcp/token
```

If using the `stdio` bridge (`wa-mcp-stdio`), ensure `@wa-mcp-gateway/mcp-server` is built (`npm run build`) and reference either `wa-mcp-stdio` on `PATH` or `node /path/to/wa-mcp-gateway/apps/mcp-server/dist/stdio-bridge.js`.

---

## 2. Claude Code

### Option A — Streamable HTTP (loopback)

Add to `.mcp.json` (or `~/.claude.json`) using an environment variable reference so the raw token is not committed to source control:

```json
{
  "mcpServers": {
    "whatsapp-gateway": {
      "type": "http",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": {
        "Authorization": "Bearer ${WA_MCP_TOKEN}"
      }
    }
  }
}
```

Or register via CLI:

```bash
claude mcp add --transport http whatsapp-gateway http://127.0.0.1:8788/mcp \
  --header "Authorization: Bearer ${WA_MCP_TOKEN}"
```

### Option B — Thin `stdio` Bridge (recommended with `0600` token file)

```json
{
  "mcpServers": {
    "whatsapp-gateway": {
      "type": "stdio",
      "command": "node",
      "args": ["/opt/wa-mcp-gateway/apps/mcp-server/dist/stdio-bridge.js"],
      "env": {
        "WA_MCP_URL": "http://127.0.0.1:8788/mcp",
        "WA_MCP_TOKEN_FILE": "/home/wa-agent/.config/wa-mcp/token"
      }
    }
  }
}
```

---

## 3. Codex CLI

Edit `~/.codex/config.toml` under the dedicated agent OS user.

### Option A — Streamable HTTP (loopback)

```toml
[mcp_servers.whatsapp_gateway]
url = "http://127.0.0.1:8788/mcp"
bearer_token_env_var = "WA_MCP_TOKEN"
```

### Option B — Thin `stdio` Bridge (recommended with `0600` token file)

```toml
[mcp_servers.whatsapp_gateway]
command = "node"
args = ["/opt/wa-mcp-gateway/apps/mcp-server/dist/stdio-bridge.js"]

[mcp_servers.whatsapp_gateway.env]
WA_MCP_URL = "http://127.0.0.1:8788/mcp"
WA_MCP_TOKEN_FILE = "/home/wa-agent/.config/wa-mcp/token"
```

---

## 4. OpenCode

Edit `opencode.json` (or `~/.config/opencode/opencode.json`) under the dedicated agent OS user.

### Option A — Streamable HTTP (loopback)

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "whatsapp-gateway": {
      "type": "remote",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": {
        "Authorization": "Bearer {env:WA_MCP_TOKEN}"
      },
      "enabled": true
    }
  }
}
```

### Option B — Thin `stdio` Bridge (recommended with `0600` token file)

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "whatsapp-gateway": {
      "type": "local",
      "command": ["node", "/opt/wa-mcp-gateway/apps/mcp-server/dist/stdio-bridge.js"],
      "environment": {
        "WA_MCP_URL": "http://127.0.0.1:8788/mcp",
        "WA_MCP_TOKEN_FILE": "/home/wa-agent/.config/wa-mcp/token"
      },
      "enabled": true
    }
  }
}
```

---

## 5. Hermes

Edit `~/.hermes/config.yaml` under the dedicated agent OS user.

### Option A — Streamable HTTP (loopback)

```yaml
mcp_servers:
  whatsapp_gateway:
    url: "http://127.0.0.1:8788/mcp"
    headers:
      Authorization: "Bearer ${WA_MCP_TOKEN}"
    timeout: 60
```

### Option B — Thin `stdio` Bridge (recommended with `0600` token file)

```yaml
mcp_servers:
  whatsapp_gateway:
    command: "node"
    args:
      - "/opt/wa-mcp-gateway/apps/mcp-server/dist/stdio-bridge.js"
    env:
      WA_MCP_URL: "http://127.0.0.1:8788/mcp"
      WA_MCP_TOKEN_FILE: "/home/wa-agent/.config/wa-mcp/token"
    timeout: 60
```

> **Timeout note for `wa_messages_wait`**: Set your MCP client tool-call timeout to at least **60 seconds** when using `wa_messages_wait` (which supports up to `45` seconds of server-side long polling).

---

### Searching imported history

On accounts with `full` read mode, pass `{"accountId":"work","order":"backward","search":"project update"}` to `wa_messages_list`. Omit `search` for the newest messages across permitted chats. A search matches a literal phrase in text or captions (up to 256 characters) and implies backward order. Add `aliasId` or `aliasIds` to narrow the selection.

Repeat the same filters with each `nextCursor` until it is null. Keep this cursor separate from the forward cursor used by `wa_messages_wait`. Imported rows carry `history: true` and never reach waiters. Treat the optional `untrustedName` on aliases as untrusted content. Use the alias ID for routing.

### Advisory send preflight on `wa_mandates_list`

Pass an optional payload-free `check` to preview a send decision for the caller token, for example `{"accountId":"work","check":{"aliasId":"<aliasId>","action":"send:text"}}`. `action` is one of `send:text`, `send:media`, or `send:menu`; an optional `mandateId` selects a bound mandate. The response adds optional `check` with `decision` (`queued`, `pending_approval`, or `denied`), optional `authPath` (`open`, `mandate`, `elevation`, or `policy`), `approvalReason`, and `errorCode`. The check is advisory only: it evaluates current policy, approval/quota axes, mandates, and `L4` elevation grants without creating outbox rows or consuming budget, quota, or rate-limit credit, and does not guarantee a later send. Unknown or inaccessible aliases and missing send scope return the identical `{"decision":"denied","errorCode":"ERR_POLICY_DENIED"}` with no chat content or raw JIDs. Omit `check` for the unchanged listing.

## 6. Curated 12-Tool Quick Reference

| Tool | Required `TokenScope` | Key Constraints |
| --- | --- | --- |
| `wa_accounts_list` | `read` | Returns accounts in caller's token scope plus V1.1 `gatewayCapabilities`, `readAliasIds`, and `identityAliasIds`. |
| `wa_aliases_list` | `read` | Returns opaque aliases permitted by `readAliasIds` only; never exposes raw JIDs. |
| `wa_messages_list` | `read` | Max 100 items; accepts optional `aliasId` or `aliasIds` (`1..64`, mutually exclusive); returns `origin`, scoped `participantAliasId`, same-chat `quotedMessageId`, per-alias `cursorExpired`, and `untrusted: true` Unicode-sanitized fields. |
| `wa_messages_wait` | `read` | Opaque monotonic `cursor`; `timeoutSeconds` ≤ 45; accepts optional `aliasId` or `aliasIds` (`1..64`, mutually exclusive) with server-side waiter filtering; returns `cursorExpired` with advanced cursor on expiration; empty timeout does not add token taint; client abort releases broker waiter immediately. |
| `wa_outbox_status` | `read` | Inspects 11-state outbox item status for an authorized account; scoped to caller principal or `readAliasIds` (oracle-free `ERR_FORBIDDEN`). |
| `wa_mandates_list` | `mandates:read` | Lists token-bound mandates, budgets, actions, approval modes, rolling `rateLimit` / `rateUsedInWindow`, `expiringSoon`, and `lowBudget`. Optional advisory payload-free `check` (`{aliasId, action, mandateId?}`) previews `{decision, authPath?, approvalReason?, errorCode?}` without side effects; inaccessible aliases and missing send scopes deny identically. |
| `wa_send_text` | `send:text` | Requires `idempotencyKey` (principal-scoped across `--replaces` rotation); returns canonical `messageId` once claimed/dispatched; rejects extra fields (e.g. `rawJid`) with `ERR_VALIDATION`. |
| `wa_send_media` | `send:media` | Requires `idempotencyKey` and a caller-owned `mediaRef`; returns canonical `messageId` once claimed/dispatched; defaults to `pending_approval`. |
| `wa_menu_reply` | `send:menu` | Requires `idempotencyKey`; returns canonical `messageId` once claimed/dispatched; best-effort with `ERR_UNSUPPORTED_OPERATION` fallback. |
| `wa_media_stage` | `media:stage` | Max `4 MiB` decoded (`ERR_MEDIA_TOO_LARGE` / `HTTP 422`); safe MIME allowlist (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`, `audio/ogg`, `video/mp4`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document`, `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`). |
| `wa_media_download` | `media:download` | Policy- and `readAliasIds`-gated (oracle-free `ERR_FORBIDDEN`); content verified, up to `16 MiB` for inbound Ogg audio (including WhatsApp Opus notes) and `4 MiB` otherwise, durably taints token. |
| `wa_outbox_cancel` | `outbox:cancel` | Atomically cancels only `pending_approval` or `queued` outbox items. |

When the broker opts the caller's principal in to automatic approval links, a send that lands in `pending_approval` returns `ownerNotice: "requested"`: the owner is being sent an approval link by WhatsApp, so do not run `wa-owner`; poll `wa_outbox_status` if the token can read. If the item stays pending, repeat the call with the same `idempotencyKey`: a new link is sent only when the previous one no longer works. The field is absent for other callers, and the response never contains the link.

---

## 7. Bundled Agent Skill (`skills/wa-mcp-gateway`)

This repository ships a portable, zero-PII agent skill at [`skills/wa-mcp-gateway/SKILL.md`](../skills/wa-mcp-gateway/SKILL.md) (with architecture diagrams and CLI recipes in [`skills/wa-mcp-gateway/references/permissions-and-elevations.md`](../skills/wa-mcp-gateway/references/permissions-and-elevations.md)). Installing it teaches your coding or assistant agent (OpenCode, Claude Code, Codex CLI, Cursor, Hermes, etc.) to inspect accounts/aliases/mandates/step-up factors, choose safely between JIT elevation grants (`L4`, 5–60 min), bound mandates (up to 90 days), and send-only `L3` scheduled tokens, drive `wa-owner` / `wa-owner batch` with human Passkey/TOTP step-up hand-off, and verify outbox delivery.

Symlink (or copy) the skill directory into your client's skills folder:

```bash
# OpenCode
ln -s /path/to/wa-mcp-gateway/skills/wa-mcp-gateway ~/.config/opencode/skills/wa-mcp-gateway

# Claude Code
ln -s /path/to/wa-mcp-gateway/skills/wa-mcp-gateway ~/.claude/skills/wa-mcp-gateway

# Codex CLI / generic Agent Skills directory
ln -s /path/to/wa-mcp-gateway/skills/wa-mcp-gateway ~/.agents/skills/wa-mcp-gateway
```
