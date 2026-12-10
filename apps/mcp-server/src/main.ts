#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MAX_MCP_RAW_BODY_BYTES, MAX_WAIT_TIMEOUT_SECONDS } from '@wa-mcp-gateway/core-contracts';
import {
  DEFAULT_BROKER_MEDIA_TIMEOUT_MS,
  DEFAULT_BROKER_TIMEOUT_MS,
  DEFAULT_BROKER_WAIT_TIMEOUT_MS,
} from './broker-client.js';
import {
  DEFAULT_LISTEN_HOST,
  DEFAULT_LISTEN_PORT,
  DEFAULT_MCP_PATH,
} from './http-security.js';
import {
  createMcpHttpServer,
  createMcpLogger,
  type McpHttpServerOptions,
} from './server.js';

export const DEFAULT_BROKER_BASE_URL = 'http://127.0.0.1:8787';

function parsePositiveIntEnv(
  env: NodeJS.ProcessEnv,
  name: string,
  defaultValue: number,
): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^[1-9]\d*$/.test(trimmed)) {
    throw new Error(`Invalid positive integer for ${name}`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`Out-of-range positive integer for ${name}`);
  }
  return parsed;
}

function parsePortEnv(env: NodeJS.ProcessEnv, name: string, defaultValue: number): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid port for ${name}`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Out-of-range port for ${name}`);
  }
  return parsed;
}

function parseAllowedHostsEnv(env: NodeJS.ProcessEnv): readonly string[] | undefined {
  const raw = env.MCP_ALLOWED_HOSTS;
  if (raw === undefined || raw.trim() === '') {
    return undefined;
  }
  const hosts = raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (hosts.length === 0) {
    throw new Error('MCP_ALLOWED_HOSTS must contain at least one host when specified');
  }
  return hosts;
}

export function buildMcpServerOptionsFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): McpHttpServerOptions {
  const rawHost = env.MCP_LISTEN_HOST?.trim();
  const listenHost =
    rawHost !== undefined && rawHost.length > 0 ? rawHost : DEFAULT_LISTEN_HOST;
  const listenPort = parsePortEnv(env, 'MCP_LISTEN_PORT', DEFAULT_LISTEN_PORT);
  const rawPath = env.MCP_PATH?.trim();
  const mcpPath = rawPath !== undefined && rawPath.length > 0 ? rawPath : DEFAULT_MCP_PATH;
  const rawBrokerUrl = env.BROKER_BASE_URL?.trim();
  const brokerBaseUrl =
    rawBrokerUrl !== undefined && rawBrokerUrl.length > 0
      ? rawBrokerUrl
      : DEFAULT_BROKER_BASE_URL;

  const brokerTimeoutMs = parsePositiveIntEnv(
    env,
    'BROKER_TIMEOUT_MS',
    DEFAULT_BROKER_TIMEOUT_MS,
  );
  const brokerWaitTimeoutMs = parsePositiveIntEnv(
    env,
    'BROKER_WAIT_TIMEOUT_MS',
    DEFAULT_BROKER_WAIT_TIMEOUT_MS,
  );
  if (brokerWaitTimeoutMs <= MAX_WAIT_TIMEOUT_SECONDS * 1000) {
    throw new Error(
      `BROKER_WAIT_TIMEOUT_MS must be strictly greater than ${MAX_WAIT_TIMEOUT_SECONDS * 1000}`,
    );
  }
  const brokerMediaTimeoutMs = parsePositiveIntEnv(
    env,
    'BROKER_MEDIA_TIMEOUT_MS',
    DEFAULT_BROKER_MEDIA_TIMEOUT_MS,
  );
  const maxBodyBytes = parsePositiveIntEnv(
    env,
    'MCP_MAX_BODY_BYTES',
    MAX_MCP_RAW_BODY_BYTES,
  );
  const allowedHosts = parseAllowedHostsEnv(env);

  return {
    listenHost,
    listenPort,
    mcpPath,
    brokerBaseUrl,
    brokerTimeoutMs,
    brokerWaitTimeoutMs,
    brokerMediaTimeoutMs,
    maxBodyBytes,
    logger: createMcpLogger(env.LOG_LEVEL ?? 'info'),
    ...(allowedHosts !== undefined ? { allowedHosts } : {}),
  };
}

export async function runMain(): Promise<void> {
  const options = buildMcpServerOptionsFromEnv(process.env);
  const server = createMcpHttpServer(options);
  await server.start();

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    void server.stop().finally(() => {
      process.exit(0);
    });
  };

  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

function isDirectExecution(): boolean {
  const entryArg = process.argv[1];
  if (entryArg === undefined) {
    return false;
  }
  const currentFile = fileURLToPath(import.meta.url);
  return path.resolve(entryArg) === path.resolve(currentFile);
}

if (isDirectExecution()) {
  runMain().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : 'Fatal startup error';
    process.stderr.write(`${JSON.stringify({ event: 'mcp_server_fatal', error: message })}\n`);
    process.exit(1);
  });
}
