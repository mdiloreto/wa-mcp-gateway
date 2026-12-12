# syntax=docker/dockerfile:1.7

# Immutable pinned multi-arch Node.js 26 slim base image (node:26-bookworm-slim: linux/amd64, linux/arm64)
FROM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS base

ENV NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false

RUN groupadd --gid 10001 wa-gateway \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin --no-create-home wa-gateway

WORKDIR /app

# ---------------------------------------------------------------------------
# Workspace manifests stage (runs on $BUILDPLATFORM; all deps/outputs are pure JS)
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS manifests

ENV NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false

WORKDIR /app

COPY .npmrc package.json package-lock.json tsconfig.base.json tsconfig.json ./
COPY packages/core-contracts/package.json packages/core-contracts/tsconfig.json ./packages/core-contracts/
COPY packages/durable-store/package.json packages/durable-store/tsconfig.json ./packages/durable-store/
COPY packages/policy-guard/package.json packages/policy-guard/tsconfig.json ./packages/policy-guard/
COPY packages/transport-baileys/package.json packages/transport-baileys/tsconfig.json ./packages/transport-baileys/
COPY apps/broker/package.json apps/broker/tsconfig.json ./apps/broker/
COPY apps/transport-worker/package.json apps/transport-worker/tsconfig.json ./apps/transport-worker/
COPY apps/egress-proxy/package.json apps/egress-proxy/tsconfig.json ./apps/egress-proxy/
COPY apps/mcp-server/package.json apps/mcp-server/tsconfig.json ./apps/mcp-server/
COPY apps/mcp-stdio/package.json apps/mcp-stdio/tsconfig.json ./apps/mcp-stdio/
COPY apps/owner-cli/package.json apps/owner-cli/tsconfig.json ./apps/owner-cli/

# ---------------------------------------------------------------------------
# Full TypeScript build stage (runs on $BUILDPLATFORM, zero postinstall scripts)
# ---------------------------------------------------------------------------
FROM manifests AS builder

ENV NODE_ENV=development

RUN npm ci --ignore-scripts

COPY packages/core-contracts/src ./packages/core-contracts/src
COPY packages/durable-store/src ./packages/durable-store/src
COPY packages/policy-guard/src ./packages/policy-guard/src
COPY packages/transport-baileys/src ./packages/transport-baileys/src
COPY apps/broker/src ./apps/broker/src
COPY apps/transport-worker/src ./apps/transport-worker/src
COPY apps/egress-proxy/src ./apps/egress-proxy/src
COPY apps/mcp-server/src ./apps/mcp-server/src
COPY apps/mcp-stdio/src ./apps/mcp-stdio/src
COPY apps/owner-cli/src ./apps/owner-cli/src

RUN npm run build

# ---------------------------------------------------------------------------
# Per-role minimal production dependency stages (no devDependencies, no scripts)
# Targets copy each workspace directory from these stages, not only root
# node_modules: npm nests a dependency under a workspace when its version
# differs from the hoisted copy, and Node resolves it from there.
# ---------------------------------------------------------------------------
FROM manifests AS deps-broker
RUN npm ci --omit=dev --ignore-scripts --workspace=@wa-mcp-gateway/broker --include-workspace-root=false

FROM manifests AS deps-transport-worker
RUN npm ci --omit=dev --ignore-scripts --workspace=@wa-mcp-gateway/transport-worker --include-workspace-root=false

FROM manifests AS deps-egress-proxy
RUN npm ci --omit=dev --ignore-scripts --workspace=@wa-mcp-gateway/egress-proxy --include-workspace-root=false

FROM manifests AS deps-mcp-server
RUN npm ci --omit=dev --ignore-scripts --workspace=@wa-mcp-gateway/mcp-server --include-workspace-root=false

# ---------------------------------------------------------------------------
# Target 1: broker (sole durable-store + policy-guard owner)
# ---------------------------------------------------------------------------
FROM base AS broker

COPY --from=deps-broker /app/package.json ./package.json
COPY --from=deps-broker /app/node_modules ./node_modules

COPY --from=deps-broker /app/packages/core-contracts ./packages/core-contracts
COPY --from=builder /app/packages/core-contracts/dist ./packages/core-contracts/dist
COPY --from=deps-broker /app/packages/durable-store ./packages/durable-store
COPY --from=builder /app/packages/durable-store/dist ./packages/durable-store/dist
COPY --from=deps-broker /app/packages/policy-guard ./packages/policy-guard
COPY --from=builder /app/packages/policy-guard/dist ./packages/policy-guard/dist
COPY --from=deps-broker /app/apps/broker ./apps/broker
COPY --from=builder /app/apps/broker/dist ./apps/broker/dist

RUN rm -f \
      /app/node_modules/@wa-mcp-gateway/transport-baileys \
      /app/node_modules/@wa-mcp-gateway/transport-worker \
      /app/node_modules/@wa-mcp-gateway/egress-proxy \
      /app/node_modules/@wa-mcp-gateway/mcp-server \
      /app/node_modules/@wa-mcp-gateway/mcp-stdio \
      /app/node_modules/@wa-mcp-gateway/owner-cli \
    && mkdir -p /var/lib/wa-gateway/data /var/lib/wa-gateway/blobs /var/lib/wa-gateway/backups /run/wa-gateway \
    && chown -R 10001:10001 /var/lib/wa-gateway /run/wa-gateway \
    && chmod 0700 /run/wa-gateway \
    && chmod 1777 /var/lib/wa-gateway/data /var/lib/wa-gateway/blobs /var/lib/wa-gateway/backups

USER 10001:10001

CMD ["node", "/app/apps/broker/dist/main.js"]

# ---------------------------------------------------------------------------
# Target 2: transport-worker (isolated Baileys v7 slot runtime)
# ---------------------------------------------------------------------------
FROM base AS transport-worker

COPY --from=deps-transport-worker /app/package.json ./package.json
COPY --from=deps-transport-worker /app/node_modules ./node_modules

COPY --from=deps-transport-worker /app/packages/core-contracts ./packages/core-contracts
COPY --from=builder /app/packages/core-contracts/dist ./packages/core-contracts/dist
COPY --from=deps-transport-worker /app/packages/transport-baileys ./packages/transport-baileys
COPY --from=builder /app/packages/transport-baileys/dist ./packages/transport-baileys/dist
COPY --from=deps-transport-worker /app/apps/transport-worker ./apps/transport-worker
COPY --from=builder /app/apps/transport-worker/dist ./apps/transport-worker/dist

RUN rm -f \
      /app/node_modules/@wa-mcp-gateway/durable-store \
      /app/node_modules/@wa-mcp-gateway/policy-guard \
      /app/node_modules/@wa-mcp-gateway/broker \
      /app/node_modules/@wa-mcp-gateway/egress-proxy \
      /app/node_modules/@wa-mcp-gateway/mcp-server \
      /app/node_modules/@wa-mcp-gateway/mcp-stdio \
      /app/node_modules/@wa-mcp-gateway/owner-cli \
    && mkdir -p /var/lib/wa-gateway/auth \
    && chown -R 10001:10001 /var/lib/wa-gateway \
    && chmod 1777 /var/lib/wa-gateway/auth

USER 10001:10001

CMD ["node", "/app/apps/transport-worker/dist/index.js"]

# ---------------------------------------------------------------------------
# Target 3: egress-proxy (minimal audited HTTP CONNECT proxy)
# ---------------------------------------------------------------------------
FROM base AS egress-proxy

COPY --from=deps-egress-proxy /app/package.json ./package.json
COPY --from=deps-egress-proxy /app/node_modules ./node_modules

COPY --from=deps-egress-proxy /app/packages/core-contracts ./packages/core-contracts
COPY --from=builder /app/packages/core-contracts/dist ./packages/core-contracts/dist
COPY --from=deps-egress-proxy /app/apps/egress-proxy ./apps/egress-proxy
COPY --from=builder /app/apps/egress-proxy/dist ./apps/egress-proxy/dist

RUN rm -f \
      /app/node_modules/@wa-mcp-gateway/durable-store \
      /app/node_modules/@wa-mcp-gateway/policy-guard \
      /app/node_modules/@wa-mcp-gateway/transport-baileys \
      /app/node_modules/@wa-mcp-gateway/broker \
      /app/node_modules/@wa-mcp-gateway/transport-worker \
      /app/node_modules/@wa-mcp-gateway/mcp-server \
      /app/node_modules/@wa-mcp-gateway/mcp-stdio \
      /app/node_modules/@wa-mcp-gateway/owner-cli

USER 10001:10001

CMD ["node", "/app/apps/egress-proxy/dist/main.js"]

# ---------------------------------------------------------------------------
# Target 4: mcp-server (zero-trust stateless Streamable HTTP MCP server)
# ---------------------------------------------------------------------------
FROM base AS mcp-server

ENV MCP_LISTEN_HOST=0.0.0.0

COPY --from=deps-mcp-server /app/package.json ./package.json
COPY --from=deps-mcp-server /app/node_modules ./node_modules

COPY --from=deps-mcp-server /app/packages/core-contracts ./packages/core-contracts
COPY --from=builder /app/packages/core-contracts/dist ./packages/core-contracts/dist
COPY --from=deps-mcp-server /app/apps/mcp-stdio ./apps/mcp-stdio
COPY --from=builder /app/apps/mcp-stdio/dist ./apps/mcp-stdio/dist
COPY --from=deps-mcp-server /app/apps/mcp-server ./apps/mcp-server
COPY --from=builder /app/apps/mcp-server/dist ./apps/mcp-server/dist

RUN rm -f \
      /app/node_modules/@wa-mcp-gateway/durable-store \
      /app/node_modules/@wa-mcp-gateway/policy-guard \
      /app/node_modules/@wa-mcp-gateway/transport-baileys \
      /app/node_modules/@wa-mcp-gateway/broker \
      /app/node_modules/@wa-mcp-gateway/transport-worker \
      /app/node_modules/@wa-mcp-gateway/egress-proxy \
      /app/node_modules/@wa-mcp-gateway/owner-cli

USER 10001:10001

CMD ["node", "/app/apps/mcp-server/dist/main.js"]
