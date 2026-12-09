# Contributing to `wa-mcp-gateway`

Thank you for your interest in contributing to `wa-mcp-gateway`. This repository prioritizes fail-closed security invariants, supply-chain hygiene, and zero-PII discipline across every change.

## Code of Conduct

All contributors and maintainers are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md). Security vulnerabilities must be reported privately as described in [SECURITY.md](SECURITY.md) rather than opened as public issues or pull requests.

## Prerequisites

- **Node.js `26.x`** (the workspace uses built-in `node:sqlite` and enforces `"engines": { "node": "26.x" }`)
- **Docker Engine >= 28** or **Docker Desktop** with Docker Compose v2 (for local container builds and sandbox tests)
- **Git**

## Local Development Setup

Always install dependencies with lifecycle scripts disabled:

```bash
npm ci --ignore-scripts
npm run build
```

### Running the Local Docker Desktop Stack from Source

Production users pull prebuilt GHCR images via `deploy/desktop/compose.desktop.yaml`. Contributors building local changes from `Dockerfile` layer the additive `deploy/desktop/compose.desktop.build.yaml` override:

```bash
# Bootstrap per-slot 0400 HMAC secrets (or use ./deploy/sandbox/generate-slot-secrets.sh --slots 3)
node apps/owner-cli/dist/main.js secrets init --dir ./deploy/desktop/secrets --slots 3

# Build and start slot-1 locally from Dockerfile
docker compose \
  -f deploy/desktop/compose.desktop.yaml \
  -f deploy/desktop/compose.desktop.build.yaml \
  --profile slot-1 \
  up -d --build
```

## Required Verification Before Opening a Pull Request

Run the full local quality and security gates before pushing your branch:

```bash
# 1. Code quality, type safety, and workspace build
npm run lint
npm run typecheck
npm run build

# 2. Unit, contract, policy, durable-store, broker, MCP, and CLI tests
npm test

# 3. OpenSpec strict validation
npx --yes @fission-ai/openspec validate --all --strict

# 4. Zero-PII and public-release hygiene audits
npm run check:pii
npm run audit:public
```

If your change modifies `Dockerfile`, `deploy/**`, container networking, egress proxy behavior, or runtime startup, also run:

```bash
npm run test:sandbox
```

## Architectural & Security Guardrails

Contributions must preserve the core invariants documented in [`docs/security-model.md`](docs/security-model.md) and [`docs/architecture.md`](docs/architecture.md):

- **Locked 12-tool Agent Plane:** Do not add MCP tools, webhooks, or push callbacks, and never expose raw WhatsApp JIDs or owner commands on the Agent Plane.
- **Fail-closed defaults:** Accounts default to `read-only`, sends default to `pending_approval`, and `owner-bridge` remains opt-in (`--profile owner-bridge`) and loopback-only.
- **Dependency hygiene:** Keep a single hoisted `zod` version, zero `sharp`/`jimp` native image dependencies, and `npm ci --ignore-scripts` in all CI and `Dockerfile` build stages.
- **Zero-PII test fixtures:** Never commit real phone numbers, real WhatsApp JIDs, personal emails, host home paths, or live tokens. Use synthetic `1555...@s.whatsapp.net` JIDs and clearly synthetic test tokens in tests.
- **Least-privilege CI workflows:** Every `.github/workflows/*.yml` file must declare `permissions: contents: read` at the workflow root and grant write scopes only on the specific jobs that require them.

## Pull Request Workflow

1. Create a focused branch from `main` (avoid bundling unrelated refactors).
2. For behavioral or specification changes, propose or update the corresponding OpenSpec artifacts under `openspec/` and confirm `npx --yes @fission-ai/openspec validate --all --strict` passes.
3. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`).
4. Ensure all local checks above pass and describe verification evidence in the PR description.
