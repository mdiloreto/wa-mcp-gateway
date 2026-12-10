# Proposal

## Why

`wa-mcp-gateway` V1.2 delivered cross-platform Docker Desktop readiness (`deploy/desktop/compose.desktop.yaml`), profile-aware `wa-owner doctor --profile hardened|desktop`, the opt-in loopback Owner HTTP Bridge, account roles, group creation, known-chat discovery, and structured Business menu options—yet the repository remains private and every operator must still `git clone`, install `Node.js 26`, build all workspace TypeScript packages, compile four Docker images locally, and run platform-specific shell or PowerShell loops to generate slot secrets. Publishing `wa-mcp-gateway` publicly with prebuilt multi-arch container images, standalone CLI packages, zero-clone Desktop startup, and formal open-source security/hygiene gates unblocks non-technical desktop users as well as downstream ecosystems (`whatsapp-agents` Control Center/SDK and `billcutter`) without weakening any fail-closed gateway invariant.

## What Changes

All public release and distribution additions preserve the hardened Linux profile (`deploy/sandbox/compose.yaml` unchanged), the locked 12-tool MCP Agent Plane surface, and all V1.2 fail-closed security invariants:

1. **Tag-driven multi-arch GHCR container release pipeline (`release-distribution`):** Add an automated GitHub Actions release workflow triggered on SemVer tags (`v*`) that builds and publishes multi-architecture (`linux/amd64`, `linux/arm64`) images for all four runtime targets (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`) to `ghcr.io/mdiloreto/wa-mcp-gateway/<role>`, tagged by SemVer (`vX.Y.Z`, `X.Y`, `X`) and recorded with immutable `@sha256:...` digests, OCI source/revision/license labels, and build provenance attestations. All published images preserve the pinned Node.js 26 slim base digest, `npm ci --ignore-scripts`, non-root `10001:10001`, `read_only` rootfs compatibility, and zero `/var/run/docker.sock` access.
2. **Standalone CLI & contract package distribution (`release-distribution`):** Package and publish `@wa-mcp-gateway/owner-cli` (`wa-owner`), `@wa-mcp-gateway/mcp-stdio` (`wa-mcp-stdio`), and their shared `@wa-mcp-gateway/core-contracts` dependency to npm (with matching checksummed GitHub Release tarballs and `SHA256SUMS`) so macOS, Windows, and Linux users—and the `whatsapp-agents` Control Center—can invoke `wa-owner` and `wa-mcp-stdio` directly without cloning or building the monorepo.
3. **Public open-source launch gate & repository hygiene (`release-distribution`):** Add `SECURITY.md` (private vulnerability disclosure, response targets, supported versions, threat-model boundaries, and explicit Baileys/WhatsApp ToS risk disclosure), `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md`; add a repeatable pre-public audit script/checklist covering full `git log` history PII/secret scanning, workflow permission pinning, and automated release artifact verification (multi-arch manifest inspection, container smoke/hardening checks, and tarball/CLI smoke checks) required before changing repository visibility from `PRIVATE` to `PUBLIC`.
4. **Zero-clone prebuilt-image Docker Desktop startup & cross-platform secret bootstrap (`desktop-profile`):** Update `deploy/desktop/compose.desktop.yaml` to pull pinned GHCR images by default via configurable `WA_GATEWAY_IMAGE_TAG` (and optional digest pinning), moving local `Dockerfile` build overrides to an additive `deploy/desktop/compose.desktop.build.yaml` file for contributors so `docker compose -f compose.desktop.yaml --profile slot-1 up -d` works with zero `git clone`. Add a one-command cross-platform slot-secret bootstrap (`wa-owner secrets init` plus standalone desktop secret directory defaults) eliminating manual bash/PowerShell loops while preserving all V1.2 invariants (WAL-safe named volumes, `egress-proxy` sole `egress-wan` membership, `enable_ipv6: false`, `127.0.0.1` loopback publishing, opt-in `owner-bridge` disabled by default, and fail-closed `read-only` defaults).

### Out of Scope

- **No changes to hardened Linux deployment invariants:** `deploy/sandbox/compose.yaml`, `wa-owner doctor --profile hardened` defaults, and `deploy/sandbox/wa-gateway.sbxenv.yaml` remain unchanged.
- **No Agent Plane surface changes:** The MCP surface stays locked at 12 curated tools with zero new tools, webhooks, or broker policy relaxations.
- **No self-contained native binary compilation (e.g., Node SEA / pkg) in this release:** CLI distribution targets standard npm packages + checksummed release tarballs running on Node.js 26.x; standalone native executables remain a future enhancement.
- **No automatic repository visibility flip:** Flipping GitHub visibility from `PRIVATE` to `PUBLIC` remains an explicit human operator action gated on passing the pre-public launch checklist.

## Capabilities

### New Capabilities

- `release-distribution`: Automated tag-driven (`v*`) multi-arch (`linux/amd64`, `linux/arm64`) GHCR container image publishing with SemVer + immutable digest pinning and provenance, standalone CLI distribution (`@wa-mcp-gateway/owner-cli` and `@wa-mcp-gateway/mcp-stdio`) via npm and checksummed GitHub Release tarballs, and the public open-source launch gate (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, full git history PII/secret audit, and automated release verification).

### Modified Capabilities

- `desktop-profile`: Support zero-clone startup in `deploy/desktop/compose.desktop.yaml` using pinned GHCR images by default via configurable `WA_GATEWAY_IMAGE_TAG` (with an additive contributor local-build override file) and one-command cross-platform slot-secret bootstrap, while preserving all existing V1.2 Docker Desktop security, WAL-safe named volume, egress isolation, loopback binding, and opt-in `owner-bridge` invariants.

## Impact

- **Workflows & release automation:** New `.github/workflows/release.yml` (tag-driven `v*` multi-arch GHCR + CLI/tarball + GitHub Release + post-publish verification) and CI extensions in `.github/workflows/ci.yml` / `scripts/test-sandbox.mjs` covering `compose.desktop.yaml` prebuilt-image defaults and `compose.desktop.build.yaml` local-build override.
- **Packages & CLI entrypoints:** Publishable metadata (`files`, `publishConfig`, `repository`, `engines`) on `packages/core-contracts`, `apps/owner-cli`, and a thin `apps/mcp-stdio` workspace (`@wa-mcp-gateway/mcp-stdio` exposing `wa-mcp-stdio` while preserving backwards compatibility with `apps/mcp-server`), plus `wa-owner secrets init` for cross-platform `0400`/user-restricted slot-secret generation.
- **Desktop deployment & docs:** `deploy/desktop/compose.desktop.yaml` (prebuilt GHCR defaults + self-contained `./secrets` default), new `deploy/desktop/compose.desktop.build.yaml`, updated `docs/desktop-setup.md` and `README.md`, and new root community/security files (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`) plus a pre-public launch verification checklist/script.
- **Downstream compatibility:** Unblocks `whatsapp-agents` Control Center/SDK and `billcutter` to depend on versioned `ghcr.io/mdiloreto/wa-mcp-gateway/*` images and `@wa-mcp-gateway/owner-cli` / `@wa-mcp-gateway/mcp-stdio` releases without monorepo checkouts.
