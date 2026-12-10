#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createEgressProxy,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_HEADER_TIMEOUT_MS,
  DEFAULT_IDLE_TIMEOUT_MS,
  DEFAULT_LISTEN_HOST,
  DEFAULT_LISTEN_PORT,
  DEFAULT_MAX_CONCURRENT_TUNNELS,
  DEFAULT_MAX_TUNNEL_BYTES,
  type EgressProxyOptions,
} from './proxy.js';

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

function parseStringRecordJson(raw: string, label: string): Record<string, string> {
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object mapping strings to strings`);
  }
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (typeof value !== 'string') {
      throw new Error(`${label} entries must have string values`);
    }
    result[key] = value;
  }
  return result;
}

export function buildOptionsFromEnv(env: NodeJS.ProcessEnv = process.env): EgressProxyOptions {
  const listenHost = env.EGRESS_PROXY_HOST?.trim() ?? DEFAULT_LISTEN_HOST;
  const listenPort = parsePortEnv(env, 'EGRESS_PROXY_PORT', DEFAULT_LISTEN_PORT);
  const maxConcurrentTunnels = parsePositiveIntEnv(
    env,
    'EGRESS_PROXY_MAX_CONCURRENT_TUNNELS',
    DEFAULT_MAX_CONCURRENT_TUNNELS,
  );
  const idleTimeoutMs = parsePositiveIntEnv(
    env,
    'EGRESS_PROXY_IDLE_TIMEOUT_MS',
    DEFAULT_IDLE_TIMEOUT_MS,
  );
  const maxTunnelBytes = parsePositiveIntEnv(
    env,
    'EGRESS_PROXY_MAX_TUNNEL_BYTES',
    DEFAULT_MAX_TUNNEL_BYTES,
  );
  const headerTimeoutMs = parsePositiveIntEnv(
    env,
    'EGRESS_PROXY_HEADER_TIMEOUT_MS',
    DEFAULT_HEADER_TIMEOUT_MS,
  );
  const connectTimeoutMs = parsePositiveIntEnv(
    env,
    'EGRESS_PROXY_CONNECT_TIMEOUT_MS',
    DEFAULT_CONNECT_TIMEOUT_MS,
  );

  const slotMapRaw = env.EGRESS_PROXY_SLOT_MAP_JSON;
  const slotByIp =
    slotMapRaw !== undefined && slotMapRaw.trim() !== ''
      ? parseStringRecordJson(slotMapRaw, 'EGRESS_PROXY_SLOT_MAP_JSON')
      : undefined;

  const credFile = env.EGRESS_PROXY_SLOT_CREDENTIALS_FILE?.trim();
  const slotCredentials =
    credFile !== undefined && credFile.length > 0
      ? parseStringRecordJson(
          fs.readFileSync(credFile, 'utf8'),
          'EGRESS_PROXY_SLOT_CREDENTIALS_FILE',
        )
      : undefined;

  return {
    listenHost: listenHost.length > 0 ? listenHost : DEFAULT_LISTEN_HOST,
    listenPort,
    maxConcurrentTunnels,
    idleTimeoutMs,
    maxTunnelBytes,
    headerTimeoutMs,
    connectTimeoutMs,
    ...(slotByIp !== undefined ? { slotByIp } : {}),
    ...(slotCredentials !== undefined ? { slotCredentials } : {}),
  };
}

export async function runMain(): Promise<void> {
  const options = buildOptionsFromEnv(process.env);
  const proxy = createEgressProxy(options);
  await proxy.start();

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    void proxy.stop().finally(() => {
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
    process.stderr.write(`${JSON.stringify({ event: 'egress_proxy_fatal', error: message })}\n`);
    process.exit(1);
  });
}
