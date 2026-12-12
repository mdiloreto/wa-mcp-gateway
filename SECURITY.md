# Security Policy

`wa-mcp-gateway` is designed around fail-closed isolation between human administration (**Owner Plane**), AI clients (**Agent Plane**), and external WhatsApp protocol handling (**Transport Plane**). This policy explains how to report vulnerabilities privately, which release lines receive security updates, where the gateway's threat-model boundaries lie across deployment profiles, and the Terms of Service risks of the unofficial WhatsApp Web transport.

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `1.3.x` | Yes | Current public release line; receives security patches and dependency updates. |
| `1.2.x` | Upgrade to `1.3.x` | Pre-public Docker Desktop readiness baseline; security fixes ship in `1.3.x`. |
| `< 1.2.0` | No | Unsupported; upgrade to the latest `1.3.x` release. |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Report vulnerabilities privately using **GitHub Security Advisories**:

- Submit a private report at: `https://github.com/mdiloreto/wa-mcp-gateway/security/advisories/new`

If you cannot access GitHub Security Advisories, contact the repository maintainer privately through their GitHub profile (`@mdiloreto`) and request an encrypted channel before sharing exploit details.

### What to Include

- Affected release version, container image digest (`@sha256:...`), or commit SHA.
- Deployment profile (`hardened` Linux `deploy/sandbox/compose.yaml` vs `desktop` `deploy/desktop/compose.desktop.yaml`).
- Step-by-step reproduction instructions or a minimal proof of concept.
- Assessment of which trust plane or security invariant is bypassed.

### Response Targets

- **Initial acknowledgment:** within **48 hours**.
- **Triage and severity confirmation:** within **5 business days**.
- **Remediation targets:** **14 days** for critical/high issues and **30 days** for medium/low issues.
- **Coordinated disclosure:** we coordinate public advisory publication after a patched SemVer release and updated container digests are available.

## Threat-Model Boundaries: Hardened Linux vs Docker Desktop

`wa-mcp-gateway` enforces three trust planes—detailed in [`docs/security-model.md`](docs/security-model.md) and [`docs/desktop-setup.md`](docs/desktop-setup.md):

1. **Owner Plane:** Human administration via `wa-owner` with operation-bound step-up confirmation on sensitive mutations.
2. **Agent Plane:** Locked 12-tool curated MCP surface (`mcp-server` + `wa-mcp-stdio`), zero raw JIDs, zero broker super-credentials, and fail-closed `read-only` / mandate / taint enforcement in `broker`.
3. **Transport Plane:** Isolated `transport-slot-k` containers whose sole WAN path is `egress-proxy` (`CONNECT :443` to `whatsapp.com` / `whatsapp.net`).

Both deployment profiles enforce the same container, network, storage, and policy invariants, while differing explicitly on host OS isolation primitives:

| Security Control | Hardened Linux (`deploy/sandbox/compose.yaml`) | Docker Desktop (`deploy/desktop/compose.desktop.yaml`) |
| --- | --- | --- |
| **Container hardening** (`10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true`, zero `/var/run/docker.sock`) | Enforced | Enforced identically |
| **Network & egress isolation** (`egress-proxy` sole `egress-wan` member, `enable_ipv6: false`, internal slot networks, `127.0.0.1` loopback publishing) | Enforced | Enforced identically |
| **SQLite WAL + `synchronous=FULL` + mount guard** | Enforced on WAL-safe volumes | Enforced identically inside Docker VM named volumes (host `virtiofs`/`grpcfuse`/`9p`/`SMB` bind mounts forbidden) |
| **Fail-closed policy & prompt-injection defenses** (`read-only` default, token-bound mandates, lethal-trifecta taint, PN/LID self-chat drop, `ERR_SECRET_TRIPWIRE`, 12-tool surface) | Enforced | Enforced identically |
| **Owner Plane transport** | Host Unix socket `/run/wa-gateway/owner.sock` (`0600`, owner UID) | Container-managed `owner-runtime` named volume + opt-in loopback Owner HTTP Bridge (`--profile owner-bridge`, `127.0.0.1:8790`, disabled by default, pre-handler `Host`/`Origin` `403`, dedicated `obp_*`/`obs_*` secrets) |
| **Host OS-user isolation** | Dedicated non-privileged agent OS user (`wa-agent`), enforced fail-hard by `wa-owner doctor --profile hardened` | **Shared desktop OS user** (explicitly surfaced as `shared_desktop_os_user` warning by `wa-owner doctor --profile desktop`) |
| **Process memory inspection protection** | `kernel.yama.ptrace_scope >= 1` enforced fail-hard | **Not enforced on single-user desktop hosts** (explicitly surfaced as `ptrace_scope_unverified_on_desktop` warning) |

### DNS and host connectivity

In our Docker tests, external DNS lookups failed closed (`ESERVFAIL`) in `broker` and `transport-slot-*`, which attach only to `internal: true` networks. `mcp-server` also joins the `mcp-host` bridge so Docker can forward traffic from `127.0.0.1:8788`. It can resolve external names through Docker's embedded resolver. Treat it as a stateless, bearer-authenticated endpoint with no WhatsApp credentials, not as DNS-isolated.

### Autonomous sends

A Passkey-approved mandate with `approvalMode: "auto"` lets an agent send without a human approving each message. Keep the permitted aliases, send budget, and rate limits narrow. L4 Elevation Grants have a different boundary: sends with tainted tokens and all `send:media` operations under those grants always require human approval.

### Explicit Out-of-Scope & Known Limitations

- **Host root, owner OS user, or Docker daemon compromise:** On a single-user Docker Desktop machine, any process running under your OS user account can access the Docker daemon or local files owned by that user. Use the Hardened Linux profile (or a dedicated VM/microVM) when running untrusted agent code that requires OS-user isolation from the owner.
- **Outbound secret tripwire (`ERR_SECRET_TRIPWIRE`) is not full DLP:** Text/caption/filename scanning catches high-signal credential patterns, but secrets encoded in custom ciphers, split across messages, or embedded in PDFs/images/audio can bypass regex scanning. Defense-in-depth relies on strict MIME/magic-byte allowlists, EXIF stripping, and mandatory `pending_approval` defaults on media and tainted sends.
- **Dual-token laundering:** A single agent process granted both a read token and a separate send-only token can copy data between them in memory. Issue one least-privilege token per agent profile and keep `pending_approval` defaults enabled.

## Unofficial WhatsApp Web Client (Baileys) & Terms of Service Risk Disclosure

`wa-mcp-gateway` V1 uses [`baileys@7.1.1`](https://github.com/WhiskeySockets/Baileys) inside the isolated Transport Plane to speak the **unofficial WhatsApp Web multi-device protocol**.

- **No affiliation:** This project is **not** affiliated with, endorsed by, sponsored by, or supported by WhatsApp LLC or Meta Platforms, Inc.
- **Terms of Service & account-ban risk:** Automated use of unofficial WhatsApp Web clients may violate WhatsApp's Terms of Service and can result in temporary rate-limiting, forced device logout, or **permanent suspension/ban** of the connected phone number.
- **Recommended account separation (`bot` vs `personal`):**
  - Prefer a **dedicated `bot` account** (`wa-owner account add --role bot ...`) provisioned specifically for controlled automation rather than your primary personal phone number.
  - If you connect a **`personal` account** (`wa-owner account add --role personal ...`), keep the built-in conservative personal-account guardrails enabled: single-alias mandate scope, human-pacing rolling rate limits (`5` sends/hour default), and human-in-the-loop `pending_approval` defaults.
- **Pluggable transport roadmap:** Protocol handling is strictly isolated behind the `AccountTransport` interface so official **Meta WhatsApp Cloud API** and alternative transports can plug in without changing the broker, policy engine, durable store, or MCP server.
