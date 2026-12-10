# Design

## Context

`wa-mcp-gateway` V1.2 (`2026-12-09-public-desktop-readiness`) is implemented and archived on `main`. The current repository state shapes this distribution design:

- `Dockerfile` already defines four minimal, hardened multi-stage targets (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`) pinned to `node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c`, using `npm ci --ignore-scripts`, per-role `--omit=dev` installs, and `USER 10001:10001`.
- `deploy/desktop/compose.desktop.yaml` currently embeds relative `build: { context: ../.. }` blocks, local-only image names (`wa-mcp-gateway/<role>:local`), and `${WA_SECRETS_DIR:-../sandbox/secrets}/slot-k.secret`, making zero-clone startup impossible.
- All workspace `package.json` files currently set `"private": true` and `"version": "0.1.0"`. The `wa-mcp-stdio` binary currently lives inside `apps/mcp-server` (`apps/mcp-server/src/stdio-bridge.ts`), even though it imports only `@wa-mcp-gateway/core-contracts` and Node built-ins.
- `scripts/check-pii.mjs` scans tracked/working-tree files only and does not inspect historical commits in `git` history.
- Only `.github/workflows/ci.yml` exists today; there is no release workflow and no root `SECURITY.md`, `CONTRIBUTING.md`, or `CODE_OF_CONDUCT.md`.

See [proposal.md](proposal.md) for motivation and [specs/release-distribution/spec.md](specs/release-distribution/spec.md) and [specs/desktop-profile/spec.md](specs/desktop-profile/spec.md) for behavioral requirements.

## Goals / Non-Goals

**Goals:**
- Automate tag-driven (`v*`) multi-architecture (`linux/amd64`, `linux/arm64`) container publishing to GHCR (`ghcr.io/mdiloreto/wa-mcp-gateway/{broker,transport-worker,egress-proxy,mcp-server}`) with SemVer tags, immutable `@sha256:` digest recording, OCI labels, and SLSA build provenance attestations.
- Publish a minimal, dependency-clean CLI package set (`@wa-mcp-gateway/core-contracts`, `@wa-mcp-gateway/owner-cli`, `@wa-mcp-gateway/mcp-stdio`) to npm and as checksummed GitHub Release `.tgz` tarballs with `SHA256SUMS`.
- Enable zero-clone Docker Desktop startup with `deploy/desktop/compose.desktop.yaml` pulling pinned GHCR images by default, a companion `deploy/desktop/compose.desktop.build.yaml` override for contributors, and a single cross-platform `wa-owner secrets init` bootstrap command.
- Gate public launch on automated post-build release verification, root security/governance documentation (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`), and a full git-history PII/secret audit script.

**Non-Goals:**
- Modifying `deploy/sandbox/compose.yaml`, `deploy/sandbox/wa-gateway.sbxenv.yaml`, or `wa-owner doctor --profile hardened` defaults.
- Publishing internal server-only packages (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`, `durable-store`, `policy-guard`, `transport-baileys`) to npm.
- Building standalone native OS binaries (Node SEA / `pkg` / Homebrew bottles) in this iteration.
- Automating the GitHub repository `PRIVATE` → `PUBLIC` visibility toggle inside CI.

## Decisions

### 1. Multi-arch GHCR builds via single `Dockerfile` with `$BUILDPLATFORM` pure-JS builder stage

- **Choice:** Keep the single four-target `Dockerfile` and build `linux/amd64` and `linux/arm64` images in `.github/workflows/release.yml` using Docker Buildx, `docker/metadata-action`, `docker/build-push-action`, and `actions/attest-build-provenance`. Run the TypeScript compilation stage (`manifests` / `builder`) on `FROM --platform=$BUILDPLATFORM` while keeping the final runtime `FROM base` stages anchored to the multi-arch `node:26-bookworm-slim@sha256:...` manifest list digest.
- **Rationale:** CI already enforces zero native addons (`sharp`/`jimp` forbidden; SQLite uses Node 26 built-in `node:sqlite`), so all workspace dependencies and compiled `dist/` outputs are architecture-independent JavaScript. Compiling TypeScript on `$BUILDPLATFORM` avoids slow or crash-prone QEMU emulation of Node 26/V8 during `npm ci` and `tsc -b`, while still producing authentic `linux/amd64` and `linux/arm64` runtime images from the pinned multi-arch Node 26 base index.
- **Tagging & Digest Recording:**
  - Stable tags (`vX.Y.Z`) publish `X.Y.Z`, `X.Y`, `X`, and `latest`.
  - Pre-release tags (`vX.Y.Z-rc.N`, `vX.Y.Z-alpha.N`) publish only `X.Y.Z-rc.N` and never overwrite floating `X.Y`, `X`, or `latest` tags.
  - Each target's pushed manifest-list digest (`ghcr.io/mdiloreto/wa-mcp-gateway/<role>@sha256:...`) is collected into `image-digests.json` and `image-digests.txt` and embedded in the GitHub Release notes.
- **Alternatives Considered:**
  - *Separate per-arch native runners (`ubuntu-latest` + `ubuntu-24.04-arm`) merged via `imagetools create`*: Good fallback if native addons are ever introduced, but unnecessary while all JS deps are pure JS and `ubuntu-24.04-arm` availability differs between private and public repositories.
  - *Full QEMU emulation for `builder` stage*: Significantly slower and fragile with Node 26 V8 JIT under user-mode QEMU.

### 2. Dedicated thin `@wa-mcp-gateway/mcp-stdio` workspace package alongside `@wa-mcp-gateway/owner-cli`

- **Choice:** Introduce a thin workspace `apps/mcp-stdio` (`@wa-mcp-gateway/mcp-stdio`, bin `wa-mcp-stdio`) exporting the stdio bridge implementation that depends solely on `@wa-mcp-gateway/core-contracts`, and mark only three packages publishable:
  1. `@wa-mcp-gateway/core-contracts`
  2. `@wa-mcp-gateway/owner-cli` (bin: `wa-owner`)
  3. `@wa-mcp-gateway/mcp-stdio` (bin: `wa-mcp-stdio`)
  Keep `apps/mcp-server`'s existing `stdio-bridge.ts` re-exporting from `@wa-mcp-gateway/mcp-stdio` (preserving existing tests and `wa-mcp-stdio` workspace scripts without breaking callers).
- **Rationale:** `stdio-bridge.ts` has zero dependency on `@modelcontextprotocol/sdk` or `pino`. Publishing `@wa-mcp-gateway/mcp-stdio` separately avoids publishing the container-only `@wa-mcp-gateway/mcp-server` package and gives desktop users, `whatsapp-agents`, and `billcutter` a minimal, auditable stdio client package.
- **Release Versioning & Artifact Layout:**
  - During `.github/workflows/release.yml`, synchronize the three publishable packages' `package.json` versions (and their internal `@wa-mcp-gateway/core-contracts` dependency range) to the release tag's SemVer `X.Y.Z` (or fail if `package.json` versions do not match the tag, depending on strict tag-version parity — enforce exact version sync/check so git tag and package versions never drift).
  - Always run `npm pack` on all three packages to produce deterministic `.tgz` release artifacts and a `SHA256SUMS` file attached to the GitHub Release.
  - Publish to npm (`npm publish --access public --provenance`) gated on repository configuration (`vars.NPM_PUBLISH_ENABLED == 'true'`), using npm OIDC Trusted Publishing (or `NPM_TOKEN` secret as fallback), so pre-public dry-run tags (`v1.3.0-rc.1`) can verify the entire tarball + GHCR pipeline before public npm credentials are enabled.
- **Alternatives Considered:**
  - *Publishing `@wa-mcp-gateway/mcp-server` directly*: Bloats the client install with server-only dependencies and blurs the runtime boundary between containerized `mcp-server` and host `wa-mcp-stdio`.
  - *Single-file bundled CLI output via `esbuild`*: Introduces a new bundler dependency and diverges from the repo's plain `tsc -b` build pipeline; unnecessary for Node 26 ESM packages.

### 3. Zero-clone `deploy/desktop/compose.desktop.yaml` with additive `compose.desktop.build.yaml` override

- **Choice:** Refactor `deploy/desktop/compose.desktop.yaml` so it contains zero `build:` blocks and zero parent-directory (`../..`) references:
  - Service images resolve via configurable registry/tag variables with optional per-service immutable digest override:
    - `broker` and `owner-bridge`: `${WA_GATEWAY_BROKER_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/broker:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}`
    - `transport-slot-1..3`: `${WA_GATEWAY_TRANSPORT_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/transport-worker:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}`
    - `egress-proxy`: `${WA_GATEWAY_EGRESS_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/egress-proxy:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}`
    - `mcp-server`: `${WA_GATEWAY_MCP_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/mcp-server:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}`
  - Default `secrets:` directory changes from `${WA_SECRETS_DIR:-../sandbox/secrets}` to `${WA_SECRETS_DIR:-./secrets}` so a standalone downloaded `compose.desktop.yaml` is completely self-contained in one folder (`deploy/desktop/secrets/` added to `.gitignore`).
  - Add `deploy/desktop/compose.desktop.build.yaml` providing `build:` (`context: ../..`, `dockerfile: Dockerfile`, `target: <role>`) and local `:local` image overrides for contributors and CI local-build runs (`docker compose -f deploy/desktop/compose.desktop.yaml -f deploy/desktop/compose.desktop.build.yaml ... up -d --build`).
  - Release automation also generates and attaches a digest-pinned `compose.desktop.yaml` (resolving each service default to the exact `ghcr.io/mdiloreto/wa-mcp-gateway/<role>@sha256:...` built by that tag) to the GitHub Release alongside `SHA256SUMS`.
- **Rationale:** Non-technical users download one file (`compose.desktop.yaml`), run two commands (`wa-owner secrets init` + `docker compose -f compose.desktop.yaml --profile slot-1 up -d`), and never need `git`, `Dockerfile`, or local TypeScript compilation. Contributors retain full `--build` parity via the additive override file.
- **Alternatives Considered:**
  - *Keeping inline `build:` in `compose.desktop.yaml`*: Breaks standalone download semantics when `../..` or `Dockerfile` does not exist and encourages accidental local builds.
  - *Maintaining two independent full desktop compose files*: Risks security drift between prebuilt and contributor manifests; an additive build-only override preserves a single source of truth for all hardening flags, networks, and volumes.

### 4. Cross-platform one-command slot-secret bootstrap (`wa-owner secrets init`)

- **Choice:** Add `wa-owner secrets init [--dir <path>] [--slots <N>] [--force] [--json]` to `apps/owner-cli`:
  - Defaults to `--dir ./secrets` and `--slots 3` (valid range `1..32`, matching `deploy/sandbox/generate-slot-secrets.sh`).
  - Generates 32 cryptographically random bytes via `node:crypto.randomBytes(32).toString('hex')` (64 lowercase hex chars).
  - Writes atomically via temp file + rename inside target directory. On POSIX (`linux`, `darwin`), sets directory `0o700` and file `0o400`. On Windows (`win32`), marks the file read-only and invokes `icacls <file> /inheritance:r /grant:r "<user>:(R)"` best-effort to restrict ACLs to the current OS user (emitting a structured warning if `icacls` fails, never leaking secret bytes).
  - Preserves existing secret files by default (enforcing restrictive permissions without modifying content); overwrites only when `--force` is explicitly provided.
  - Never logs or prints secret contents to stdout or stderr.
- **Rationale:** Eliminates the fragile bash vs PowerShell branching in `docs/desktop-setup.md`, works identically on macOS, Windows, and Linux via `npx @wa-mcp-gateway/owner-cli secrets init` or installed `wa-owner secrets init`, and leaves `deploy/sandbox/generate-slot-secrets.sh` untouched for hardened Linux hosts.
- **Alternatives Considered:**
  - *Docker init container writing secrets to a host bind mount*: Fails before container start because Compose `secrets:` validates host secret file existence during `compose up` planning, and creates UID ownership mismatches on Linux/macOS/Windows.
  - *Separate `.sh` + `.ps1` download scripts*: Still requires downloading platform-specific scripts and triggers Windows PowerShell `ExecutionPolicy` blocks for non-technical users.

### 5. Automated release verification & full-history pre-public audit gate

- **Choice:**
  - **Release Verification Job (`verify-release` in `.github/workflows/release.yml`):** Runs after image push and tarball packing, before publishing/finalizing the GitHub Release:
    1. Inspects all four GHCR manifest lists with `docker buildx imagetools inspect` to assert both `linux/amd64` and `linux/arm64` digests are present.
    2. Verifies `Dockerfile` base digest pinning and `--ignore-scripts`.
    3. Pulls the published images and runs container config/smoke verification (`docker image inspect` confirming `User: 10001:10001`, zero `docker.sock`, plus startup smoke checks under `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true` and `compose.desktop.yaml` static parity validation against the tag-pinned manifest).
    4. Verifies `sha256sum -c SHA256SUMS` over all tarballs and release artifacts.
    5. Installs the packaged `.tgz` tarballs into an isolated temporary directory outside the repository and executes `wa-owner --help`, `wa-owner secrets init --dir <tmp>/secrets --slots 3 --json`, and `wa-mcp-stdio` startup validation (confirming loopback-only URL rejection on non-loopback `WA_MCP_URL`).
  - **Pre-Public Audit Script (`scripts/audit-public-release.mjs` / `npm run audit:public`):**
    1. Scans all reachable git commits (`git rev-list --all`) and working tree files for `check-pii.mjs` patterns plus secret/credential patterns (`wag_`, `obp_`, `obs_`, `ghp_`, `github_pat_`, `npm_`, `-----BEGIN .* PRIVATE KEY-----`), honoring explicit synthetic-test-value exclusions so tests using synthetic fixtures remain clean while real leaks fail hard with commit SHA + path + rule ID.
    2. Verifies presence and required sections of `LICENSE`, `SECURITY.md` (private reporting, supported versions, Desktop vs Hardened Linux threat model, Baileys/WhatsApp ToS disclosure), `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md`.
    3. Verifies `.github/workflows/*.yml` declare explicit least-privilege `permissions:` and zero broad write permissions at workflow root.
    4. Verifies `Dockerfile` pins an `@sha256:` base digest and uses `npm ci --ignore-scripts`.
  - Pair with `docs/public-release-checklist.md` detailing the human-verified final steps before toggling repository and GHCR package visibility from `PRIVATE` to `PUBLIC`.

## Risks / Trade-offs

- **[Pinned Node 26 base digest single-arch vs multi-arch index]** → Before tagging, verify with `docker buildx imagetools inspect` that the pinned `node:26-bookworm-slim@sha256:...` digest in `Dockerfile` is a multi-arch OCI manifest index covering both `linux/amd64` and `linux/arm64`; update to the official multi-arch index digest if it currently resolves to a single architecture.
- **[npm `@wa-mcp-gateway` org/scope or Trusted Publishing not yet provisioned on first test tag]** → Gate npm publication on `vars.NPM_PUBLISH_ENABLED == 'true'` while always producing and verifying `.tgz` tarballs + `SHA256SUMS` on GitHub Releases, allowing full pre-public rehearsal via `v1.3.0-rc.1`.
- **[Private GHCR packages require registry authentication before public flip]** → Verify pre-release pulls with authenticated `GITHUB_TOKEN` in CI and explicitly list switching GHCR package visibility (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`) to `Public` in `docs/public-release-checklist.md`.
- **[False positives when scanning full git history for synthetic test tokens]** → Scope credential regexes carefully (e.g., excluding known test files or synthetic prefix patterns like `wag_test_`/`1555...` only where strictly documented and verified) while never exempting real phone numbers, real home paths, real private keys, or real GitHub/npm tokens.
- **[Desktop secret path default change (`../sandbox/secrets` → `./secrets`)]** → Update `scripts/test-sandbox.mjs`, `docs/desktop-setup.md`, and `.gitignore` (`deploy/desktop/secrets/`) together so neither CI nor local contributor runs regress.

## Migration Plan

1. Implement all workspace packaging (`apps/mcp-stdio`, `wa-owner secrets init`), `compose.desktop.yaml` / `compose.desktop.build.yaml`, `.github/workflows/release.yml`, governance docs (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`), `scripts/audit-public-release.mjs`, and `docs/public-release-checklist.md` on `main` while the repository remains `PRIVATE`.
2. Run `npm run audit:public`, `npm run check:pii`, `npm test`, and `npm run test:sandbox` and remediate any findings (including any historical git commit findings before visibility change).
3. Push a pre-release tag (`v1.3.0-rc.1`) to validate multi-arch GHCR builds, provenance attestations, tarball packing, `SHA256SUMS`, and the automated `verify-release` job end-to-end.
4. Smoke-test zero-clone Desktop startup from a clean directory using only the release `compose.desktop.yaml` and `wa-owner secrets init`.
5. Complete `docs/public-release-checklist.md`: flip GitHub repository and the four GHCR packages from `PRIVATE` to `PUBLIC`, configure `@wa-mcp-gateway` npm scope & Trusted Publishing, enable `NPM_PUBLISH_ENABLED=true`, and push the first public stable release tag (e.g., `v1.3.0`).
6. **Rollback:** If a release contains a defect, mark the affected npm version deprecated (never force-push or delete published SemVer tags), keep `compose.desktop.yaml` pinned to the last known-good version/digest, and cut a forward patch tag (`vX.Y.(Z+1)`).
