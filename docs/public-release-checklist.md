# Public Release Launch Checklist

This runbook defines the **human-gated launch procedure** for transitioning `mdiloreto/wa-mcp-gateway` and its four GHCR container packages from `PRIVATE` to `PUBLIC`, enabling npm package publishing under `@wa-mcp-gateway`, and cutting the first public stable SemVer release.

> **Do not automate the repository or GHCR `PRIVATE -> PUBLIC` visibility toggle in CI.** Every step below must be verified and executed explicitly by a repository maintainer.

---

## 1. Pre-Public Audit & Repository Hygiene Gate

Run all automated hygiene, specification, build, and test gates on `main` while the repository is still `PRIVATE`:

```bash
npm ci --ignore-scripts
npm run check:pii
npm run audit:public
npm run build
npm run typecheck
npm run lint
npm test
npm run test:sandbox
node scripts/verify-cli-packages.mjs
npx --yes @fission-ai/openspec validate --all --strict
```

### Gate Criteria

- [ ] `npm run audit:public` (`scripts/audit-public-release.mjs`) exits `0` with **zero** findings across all reachable commits (`git rev-list --all`) and the working tree.
  - **If historical commits report PII or secret findings:** Do **not** flip visibility yet. Rewrite/scrub offending pre-public history (for example via `git filter-repo` or squashing pre-public history on a clean initial commit while the repository is still private), expire reflogs / garbage-collect unreachable objects, force-push the scrubbed private `main` branch, and re-run `npm run audit:public` until it exits `0`.
- [ ] Root governance documents exist and pass `audit:public`: `LICENSE`, `SECURITY.md` (private vulnerability reporting, supported versions, Hardened Linux vs Docker Desktop threat-model boundaries, and Baileys/WhatsApp ToS disclosure), `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md`.
- [ ] Every workflow under `.github/workflows/` (`ci.yml`, `release.yml`) declares least-privilege `permissions: contents: read` at the workflow root with write scopes granted only on the specific jobs that need them.
- [ ] `Dockerfile` pins an immutable multi-arch `@sha256:` base digest (`docker buildx imagetools inspect` confirms both `linux/amd64` and `linux/arm64`) and uses `npm ci --ignore-scripts` in every install stage.
- [ ] Dependency hygiene confirmed: single `zod` version, zero `sharp`/`jimp`.

---

## 2. Pre-Release Tag Rehearsal (`v1.3.0-rc.1`, Repository Still `PRIVATE`)

Before flipping visibility or enabling npm publishing, rehearse `.github/workflows/release.yml` end-to-end with a pre-release tag:

1. Ensure repository variable `NPM_PUBLISH_ENABLED` is unset or `false`.
2. (Optional) Trigger `.github/workflows/release.yml` via **Actions → Release → Run workflow** with `dry_run: true` and `tag: v1.3.0-rc.1` to confirm tag validation, multi-arch builds, `scripts/render-release-compose.mjs`, tarball packing, and `SHA256SUMS` before pushing.
3. Push the pre-release tag:
   ```bash
   git tag -a v1.3.0-rc.1 -m "Release v1.3.0-rc.1 (pre-public rehearsal)"
   git push origin v1.3.0-rc.1
   ```
4. Confirm every job in `.github/workflows/release.yml` succeeds:
   - [ ] `prepare`: SemVer tag parsed as `is_prerelease=true`; `Dockerfile` hardening passed.
   - [ ] `images`: All 4 targets (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`) pushed `linux/amd64` + `linux/arm64` manifests to `ghcr.io/mdiloreto/wa-mcp-gateway/<role>:1.3.0-rc.1` with OCI labels and `actions/attest-build-provenance`.
   - [ ] Pre-release tag isolation verified: floating tags `1.3`, `1`, and `latest` were **not** created or overwritten.
   - [ ] `assemble-manifests`: `scripts/render-release-compose.mjs` emitted `image-digests.json`, `image-digests.txt`, and digest-pinned `compose.desktop.yaml`.
   - [ ] `cli-packages`: Packed `@wa-mcp-gateway/core-contracts`, `@wa-mcp-gateway/owner-cli`, and `@wa-mcp-gateway/mcp-stdio` `.tgz` tarballs and generated `SHA256SUMS`.
   - [ ] `verify-release`: Blocking `scripts/verify-release-artifacts.mjs` check passed (multi-arch manifests, container `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true` + `10001:10001` + zero `docker.sock`, `SHA256SUMS`, and isolated CLI tarball smoke checks).
   - [ ] `publish-npm`: Skipped cleanly because `vars.NPM_PUBLISH_ENABLED != 'true'`.
   - [ ] `release`: GitHub Pre-release created with `.tgz` tarballs, `compose.desktop.yaml`, `image-digests.json`, `image-digests.txt`, and `SHA256SUMS`.

---

## 3. Zero-Clone Docker Desktop Smoke Test

Verify the zero-clone end-user flow in a clean temporary directory outside the git checkout (while private, run `docker login ghcr.io` first):

```bash
SMOKE_DIR="$(mktemp -d)"
cd "${SMOKE_DIR}"

# Download release artifacts from the v1.3.0-rc.1 GitHub Release
gh release download v1.3.0-rc.1 --repo mdiloreto/wa-mcp-gateway

# 1. Verify artifact checksums
sha256sum -c SHA256SUMS

# 2. Install CLI tarballs into a throwaway directory (no git clone)
npm init -y >/dev/null
npm install --ignore-scripts \
  ./wa-mcp-gateway-core-contracts-*.tgz \
  ./wa-mcp-gateway-owner-cli-*.tgz \
  ./wa-mcp-gateway-mcp-stdio-*.tgz

# 3. Bootstrap 0400 slot secrets in one command
npx wa-owner secrets init --dir ./secrets --slots 3 --json

# 4. Boot the digest-pinned Desktop stack (owner-bridge remains off by default)
docker compose -f compose.desktop.yaml --profile slot-1 up -d
docker compose -f compose.desktop.yaml --profile slot-1 ps

# 5. Clean up smoke test resources
docker compose -f compose.desktop.yaml --profile slot-1 down -v
rm -rf "${SMOKE_DIR}"
```

- [ ] `sha256sum -c SHA256SUMS` reports `OK` for every artifact.
- [ ] `compose.desktop.yaml` resolves and starts cleanly with zero repository files or `Dockerfile`.
- [ ] `broker`, `egress-proxy`, `mcp-server`, and `transport-slot-1` report healthy and non-root (`10001:10001`).
- [ ] `owner-bridge` is **not** started unless `--profile owner-bridge` is explicitly passed.

---

## 4. Flip Repository & GHCR Packages from `PRIVATE` to `PUBLIC`

Only proceed after Sections 1–3 are 100% green.

### 4.1 GitHub Repository Settings

- [ ] Verify GitHub Security Advisories / Private vulnerability reporting is enabled (**Settings → Code security → Private vulnerability reporting**).
- [ ] Verify branch protection on `main` requires passing `CI` (`Verify` + `Sandbox`) checks and blocks force-pushes.
- [ ] Flip repository visibility: **Settings → General → Danger Zone → Change repository visibility → Make public**.

### 4.2 GHCR Container Package Visibility (All 4 Packages)

Flip each GHCR package independently in GitHub Packages (**Package settings → Danger Zone → Change visibility → Public**) and verify it is linked to `mdiloreto/wa-mcp-gateway`:

- [ ] `ghcr.io/mdiloreto/wa-mcp-gateway/broker` → **Public**
- [ ] `ghcr.io/mdiloreto/wa-mcp-gateway/transport-worker` → **Public**
- [ ] `ghcr.io/mdiloreto/wa-mcp-gateway/egress-proxy` → **Public**
- [ ] `ghcr.io/mdiloreto/wa-mcp-gateway/mcp-server` → **Public**

Verify unauthenticated pulls from a clean Docker config without GHCR credentials:

```bash
DOCKER_CONFIG="$(mktemp -d)" docker pull ghcr.io/mdiloreto/wa-mcp-gateway/broker:1.3.0-rc.1
DOCKER_CONFIG="$(mktemp -d)" docker pull ghcr.io/mdiloreto/wa-mcp-gateway/transport-worker:1.3.0-rc.1
DOCKER_CONFIG="$(mktemp -d)" docker pull ghcr.io/mdiloreto/wa-mcp-gateway/egress-proxy:1.3.0-rc.1
DOCKER_CONFIG="$(mktemp -d)" docker pull ghcr.io/mdiloreto/wa-mcp-gateway/mcp-server:1.3.0-rc.1
```

- [ ] All four unauthenticated pulls succeed.

---

## 5. Configure npm `@wa-mcp-gateway` Scope & Trusted Publishing

- [ ] Create/verify the `@wa-mcp-gateway` npm organization/scope with 2FA required for publishing and account modifications.
- [ ] Configure **npm Trusted Publishing (OIDC)** for all three packages targeting:
  - Repository: `mdiloreto/wa-mcp-gateway`
  - Workflow: `.github/workflows/release.yml`
  - Packages:
    - `@wa-mcp-gateway/core-contracts`
    - `@wa-mcp-gateway/owner-cli`
    - `@wa-mcp-gateway/mcp-stdio`
  - *(For initial bootstrap before a package exists on npm, optionally set a short-lived granular `NPM_TOKEN` Actions secret scoped exclusively to `@wa-mcp-gateway`, then remove it once OIDC Trusted Publishing is active.)*
- [ ] Enable npm publishing in repository settings (**Settings → Secrets and variables → Actions → Variables**):
  - Set `NPM_PUBLISH_ENABLED=true`.

---

## 6. Cut the First Public Stable SemVer Release (`v1.3.0`)

1. Confirm `main` is up to date and CI is green.
2. Tag and push the stable release:
   ```bash
   git tag -a v1.3.0 -m "Release v1.3.0"
   git push origin v1.3.0
   ```
3. Monitor `.github/workflows/release.yml` and confirm:
   - [ ] `images` publishes `1.3.0`, `1.3`, `1`, and `latest` multi-arch (`linux/amd64`, `linux/arm64`) manifests + SLSA provenance attestations for all 4 roles.
   - [ ] `verify-release` passes all checks before `publish-npm` and `release`.
   - [ ] `publish-npm` publishes `@wa-mcp-gateway/core-contracts@1.3.0`, `@wa-mcp-gateway/owner-cli@1.3.0`, and `@wa-mcp-gateway/mcp-stdio@1.3.0` with `--access public --provenance`.
   - [ ] GitHub Release `v1.3.0` is published (not marked pre-release) with all `.tgz` tarballs, digest-pinned `compose.desktop.yaml`, `image-digests.json`, `image-digests.txt`, and `SHA256SUMS`.
4. Verify external end-user installation from an empty directory:
   ```bash
   npx @wa-mcp-gateway/owner-cli@1.3.0 --help
   ```

---

## 7. Rollback & Incident Response Procedure

Published SemVer tags, container digests, and npm tarballs are immutable. **Never force-push or delete a published SemVer tag.**

If a serious defect or security issue is discovered in `vX.Y.Z`:

1. **Deprecate affected npm versions** with a clear migration notice:
   ```bash
   npm deprecate @wa-mcp-gateway/owner-cli@X.Y.Z "Deprecated due to <issue>; upgrade to X.Y.(Z+1)"
   npm deprecate @wa-mcp-gateway/mcp-stdio@X.Y.Z "Deprecated due to <issue>; upgrade to X.Y.(Z+1)"
   npm deprecate @wa-mcp-gateway/core-contracts@X.Y.Z "Deprecated due to <issue>; upgrade to X.Y.(Z+1)"
   ```
2. **Pin operators to the last known-good digest:** Direct operators to the previous release's digest-pinned `compose.desktop.yaml` (or override `WA_GATEWAY_<ROLE>_IMAGE` to the previous `@sha256:...` digest from `image-digests.json`).
3. **Update GitHub Release notes** on `vX.Y.Z` with a prominent warning linking to the workaround or security advisory.
4. **Cut a forward patch release (`vX.Y.(Z+1)`)** containing the fix, passing the full `CI` + `verify-release` pipeline, which also updates floating `X.Y`, `X`, and `latest` tags cleanly.
