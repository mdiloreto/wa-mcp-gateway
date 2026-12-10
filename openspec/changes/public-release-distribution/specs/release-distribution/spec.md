# Release Distribution Specification

## Purpose

Defines automated tag-driven multi-architecture GHCR container publishing, standalone CLI distribution for `wa-owner` and `wa-mcp-stdio` via npm and checksummed release tarballs, automated post-build release verification, and the security/hygiene launch gate required before opening the repository publicly.

## ADDED Requirements

### Requirement: Tag-driven multi-architecture GHCR container image publishing
The release workflow MUST trigger on SemVer tags (`vX.Y.Z`) and publish `linux/amd64` and `linux/arm64` OCI images for `broker`, `transport-worker`, `egress-proxy`, and `mcp-server` to `ghcr.io/mdiloreto/wa-mcp-gateway/<role>` with SemVer tags, immutable `@sha256:` digests, OCI metadata labels, and build provenance attestations.

#### Scenario: Stable SemVer tag publishes multi-arch images and records immutable digests
- **WHEN** a maintainer pushes a SemVer tag such as `v1.3.0` to the repository
- **THEN** the release workflow builds and pushes `linux/amd64` and `linux/arm64` manifest lists for all four targets to `ghcr.io/mdiloreto/wa-mcp-gateway/{broker,transport-worker,egress-proxy,mcp-server}`
- **AND** each image carries SemVer tags (`1.3.0`, `1.3`, `1`), OCI `source`/`revision`/`version`/`licenses` labels, build provenance attestation, and its immutable `sha256` digest is published in the GitHub Release notes and digest manifest

#### Scenario: Pre-release SemVer tag does not overwrite stable floating tags
- **WHEN** a maintainer pushes a pre-release tag such as `v1.3.0-rc.1`
- **THEN** the release workflow publishes the exact pre-release tag (`1.3.0-rc.1`) and immutable digest
- **AND** does not update stable `major`, `major.minor`, or `latest` tags

### Requirement: Published container images preserve runtime hardening invariants
Every published container image MUST be built from the digest-pinned Node.js 26 slim base image with `npm ci --ignore-scripts`, run as non-root `10001:10001`, operate cleanly with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`, omit `devDependencies`, and require zero `/var/run/docker.sock` access.

#### Scenario: Published images pass container hardening inspection across architectures
- **WHEN** an operator or automated release check inspects the published `broker`, `transport-worker`, `egress-proxy`, and `mcp-server` images
- **THEN** every image configures default user `10001:10001`, derives from the pinned Node.js 26 slim base digest, excludes unrelated workspace packages and devDependencies, and starts cleanly under `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true` without `/var/run/docker.sock`

#### Scenario: Unpinned base image or lifecycle script execution fails release validation
- **WHEN** the `Dockerfile` omits an immutable `@sha256:` digest on the base image or omits `--ignore-scripts` during dependency installation
- **THEN** release verification fails before publishing images to GHCR

### Requirement: Standalone CLI package distribution via npm and checksummed release tarballs
The release pipeline MUST package and distribute `@wa-mcp-gateway/owner-cli` (`wa-owner`), `@wa-mcp-gateway/mcp-stdio` (`wa-mcp-stdio`), and `@wa-mcp-gateway/core-contracts` as publishable npm packages and checksummed GitHub Release `.tgz` tarballs with a `SHA256SUMS` manifest so desktop users and downstream apps can run the CLIs without cloning the monorepo.

#### Scenario: Operator runs wa-owner and wa-mcp-stdio outside the monorepo
- **WHEN** a macOS, Windows, or Linux operator with Node.js 26.x installs `@wa-mcp-gateway/owner-cli` or `@wa-mcp-gateway/mcp-stdio` from npm or a verified GitHub Release tarball in an empty directory
- **THEN** `wa-owner --help` and `wa-mcp-stdio` execute without a git checkout or local TypeScript build
- **AND** `wa-mcp-stdio` preserves strict loopback-only `WA_MCP_URL` validation and `WA_MCP_TOKEN_FILE` loading without bundling broker or Baileys dependencies

#### Scenario: GitHub Release includes standalone tarballs, compose manifest, and SHA256SUMS
- **WHEN** a release tag `vX.Y.Z` finishes publishing
- **THEN** the GitHub Release attaches the packaged `.tgz` tarballs for `@wa-mcp-gateway/core-contracts`, `@wa-mcp-gateway/owner-cli`, and `@wa-mcp-gateway/mcp-stdio`, the tag-pinned `compose.desktop.yaml`, an image digests manifest, and a `SHA256SUMS` file covering every attached artifact

### Requirement: Automated release artifact verification before release completion
Every release workflow execution MUST run automated verification against the built/published release artifacts—validating multi-arch manifest platforms, container hardening and startup smoke checks, tarball SHA-256 checksums, and clean-environment CLI smoke execution—before marking the release complete.

#### Scenario: Release verification catches missing architecture or corrupt checksum
- **WHEN** a built manifest lacks `linux/amd64` or `linux/arm64`, a container fails non-root `read_only` startup, or a tarball checksum mismatches `SHA256SUMS`
- **THEN** the verification job fails with a non-zero exit code and blocks finalizing the GitHub Release

#### Scenario: Successful release verification gates GitHub Release publication
- **WHEN** all multi-arch manifest checks, container smoke checks, tarball checksum validations, and isolated CLI smoke executions pass
- **THEN** the workflow finalizes the GitHub Release with verified digests and checksums

### Requirement: Public open-source governance, security policy, and Baileys ToS disclosure
The repository MUST provide root `SECURITY.md`, `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md` documents before public visibility, with `SECURITY.md` defining private vulnerability reporting, supported versions, threat-model boundaries, and an explicit unofficial-client (Baileys) / WhatsApp Terms of Service risk disclosure.

#### Scenario: Security and governance files satisfy public launch checks
- **WHEN** the pre-public launch check inspects the repository root
- **THEN** `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `LICENSE` exist and are non-empty
- **AND** `SECURITY.md` documents private security reporting instructions, supported release lines, explicit Desktop vs Hardened Linux threat-model boundaries, and Baileys/WhatsApp Terms of Service account-ban risk disclosure

### Requirement: Pre-public git history PII, secret, and hygiene audit gate
The repository MUST provide an automated pre-public audit script and launch gate checklist that scans all reachable commits in `git` history for non-synthetic PII and credential material, verifies least-privilege GitHub Actions permissions, and confirms clean release verification prior to flipping repository visibility from `PRIVATE` to `PUBLIC`.

#### Scenario: History audit fails if any reachable commit contains PII or secrets
- **WHEN** an operator runs the pre-public audit script against a repository containing a non-synthetic phone number, personal email, personal home path, or credential pattern in any reachable commit or tracked file
- **THEN** the audit reports the offending commit SHA, path, and rule ID and exits with a non-zero exit code

#### Scenario: Clean history and passing launch checks clear the pre-public gate
- **WHEN** the pre-public audit script scans a repository with zero PII/secret findings across `git` history, verified governance files, least-privilege workflow permissions, and green CI/release verification
- **THEN** the audit exits with code `0` and confirms readiness for explicit human repository visibility change from `PRIVATE` to `PUBLIC`
