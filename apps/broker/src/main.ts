#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { z } from 'zod';
import { parseApprovalUrlBase, type ApprovalNoticeConfig } from './approval-notice.js';
import { createBrokerDaemon, type BrokerDaemonOptions } from './broker.js';
import type { BrokerEgressHealth } from './broker-core.js';
import {
  DEFAULT_OWNER_BRIDGE_HOST,
  DEFAULT_OWNER_BRIDGE_PAIRING_TTL_MS,
  DEFAULT_OWNER_BRIDGE_PORT,
  DEFAULT_OWNER_BRIDGE_SESSION_TTL_MS,
  type OwnerHttpBridgeConfig,
} from './owner-http-bridge.js';
import { DEFAULT_OWNER_SOCKET_PATH } from './owner-socket-server.js';
import type { SlotListenerConfig } from './slot-rpc-server.js';
import { DEFAULT_PASSKEY_ALLOWED_RP_IDS } from './stepup-service.js';

const SlotEnvEntrySchema = z.strictObject({
  slotId: z.string().min(1),
  host: z.string().min(1).optional(),
  port: z.number().int().min(1).max(65535),
  secretFile: z.string().min(1).optional(),
  secret: z.string().min(1).optional(),
});

const SlotsEnvArraySchema = z.array(SlotEnvEntrySchema);

function parsePortEnv(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new GatewayError('ERR_VALIDATION', `Invalid TCP port in ${name}`);
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < 0 || num > 65535) {
    throw new GatewayError('ERR_VALIDATION', `Out-of-range TCP port in ${name}`);
  }
  return num;
}

function parsePositiveIntegerEnv(
  raw: string | undefined,
  fallback: number,
  name: string,
): number {
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const trimmed = raw.trim();
  const num = Number(trimmed);
  if (!/^\d+$/.test(trimmed) || !Number.isSafeInteger(num) || num <= 0) {
    throw new GatewayError('ERR_VALIDATION', `Invalid positive integer in ${name}`);
  }
  return num;
}

function parseBoundedIntegerEnv(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
  name: string,
): number {
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const trimmed = raw.trim();
  const num = Number(trimmed);
  if (!/^\d+$/.test(trimmed) || !Number.isSafeInteger(num) || num < min || num > max) {
    throw new GatewayError('ERR_VALIDATION', `${name} must be an integer from ${min} to ${max}`);
  }
  return num;
}

function loadApprovalNoticeFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): ApprovalNoticeConfig | undefined {
  const urlBase = env.BROKER_APPROVAL_URL_BASE?.trim() ?? '';
  const fromAccountId = env.BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID?.trim() ?? '';
  const toAccountId = env.BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID?.trim() ?? '';
  const autoApprovalPrincipals = parseCommaListEnv(env.BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS) ?? [];
  if (urlBase === '' && fromAccountId === '' && toAccountId === '') {
    if (autoApprovalPrincipals.length > 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS requires BROKER_APPROVAL_URL_BASE, BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID and BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID',
      );
    }
    return undefined;
  }
  if (urlBase === '' || fromAccountId === '' || toAccountId === '') {
    throw new GatewayError(
      'ERR_VALIDATION',
      'BROKER_APPROVAL_URL_BASE, BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID and BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID must be set together or not at all',
    );
  }
  return {
    urlBase: parseApprovalUrlBase(urlBase, 'BROKER_APPROVAL_URL_BASE'),
    fromAccountId,
    toAccountId,
    ...(autoApprovalPrincipals.length > 0 ? { autoApprovalPrincipals } : {}),
  };
}

function parseBooleanEnv(
  raw: string | undefined,
  fallback: boolean,
  name: string,
): boolean {
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1') {
    return true;
  }
  if (normalized === 'false' || normalized === '0') {
    return false;
  }
  throw new GatewayError('ERR_VALIDATION', `Invalid boolean value in ${name}`);
}

function parseCommaListEnv(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw.trim().length === 0) {
    return undefined;
  }
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function mergeStringLists(
  ...lists: (readonly string[] | undefined)[]
): string[] | undefined {
  const merged: string[] = [];
  const seen = new Set<string>();
  for (const list of lists) {
    if (list === undefined) {
      continue;
    }
    for (const entry of list) {
      const trimmed = entry.trim();
      if (trimmed.length > 0 && !seen.has(trimmed)) {
        seen.add(trimmed);
        merged.push(trimmed);
      }
    }
  }
  return merged.length > 0 ? merged : undefined;
}

export function loadOwnerHttpBridgeConfigFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): OwnerHttpBridgeConfig | undefined {
  const enabled = parseBooleanEnv(
    env.BROKER_OWNER_BRIDGE_ENABLED,
    false,
    'BROKER_OWNER_BRIDGE_ENABLED',
  );
  if (!enabled) {
    return undefined;
  }

  const rawHost = env.BROKER_OWNER_BRIDGE_HOST?.trim();
  const host =
    rawHost !== undefined && rawHost.length > 0 ? rawHost : DEFAULT_OWNER_BRIDGE_HOST;
  const port = parsePortEnv(
    env.BROKER_OWNER_BRIDGE_PORT,
    DEFAULT_OWNER_BRIDGE_PORT,
    'BROKER_OWNER_BRIDGE_PORT',
  );
  const allowedHosts = mergeStringLists(
    parseCommaListEnv(env.BROKER_OWNER_BRIDGE_ALLOWED_HOSTS),
    parseCommaListEnv(env.WA_OWNER_BRIDGE_ALLOWED_HOSTS),
  );
  const allowedOrigins = mergeStringLists(
    parseCommaListEnv(env.BROKER_OWNER_BRIDGE_ALLOWED_ORIGINS),
    parseCommaListEnv(env.WA_OWNER_BRIDGE_ALLOWED_ORIGINS),
  );
  const pairingSecret = env.BROKER_OWNER_BRIDGE_PAIRING_SECRET?.trim();
  const pairingSecretFilePath = env.BROKER_OWNER_BRIDGE_PAIRING_SECRET_FILE?.trim();
  const pairingSecretTtlMs = parsePositiveIntegerEnv(
    env.BROKER_OWNER_BRIDGE_PAIRING_TTL_MS,
    DEFAULT_OWNER_BRIDGE_PAIRING_TTL_MS,
    'BROKER_OWNER_BRIDGE_PAIRING_TTL_MS',
  );
  const sessionSecret = env.BROKER_OWNER_BRIDGE_SESSION_SECRET?.trim();
  const sessionSecretFilePath = env.BROKER_OWNER_BRIDGE_SESSION_SECRET_FILE?.trim();
  const sessionTtlMs = parsePositiveIntegerEnv(
    env.BROKER_OWNER_BRIDGE_SESSION_TTL_MS,
    DEFAULT_OWNER_BRIDGE_SESSION_TTL_MS,
    'BROKER_OWNER_BRIDGE_SESSION_TTL_MS',
  );

  return {
    enabled: true,
    host,
    port,
    ...(allowedHosts !== undefined ? { allowedHosts } : {}),
    ...(allowedOrigins !== undefined ? { allowedOrigins } : {}),
    ...(pairingSecret !== undefined && pairingSecret.length > 0 ? { pairingSecret } : {}),
    ...(pairingSecretFilePath !== undefined && pairingSecretFilePath.length > 0
      ? { pairingSecretFilePath }
      : {}),
    pairingSecretTtlMs,
    ...(sessionSecret !== undefined && sessionSecret.length > 0 ? { sessionSecret } : {}),
    ...(sessionSecretFilePath !== undefined && sessionSecretFilePath.length > 0
      ? { sessionSecretFilePath }
      : {}),
    sessionTtlMs,
  };
}

export function loadEgressHealthFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): BrokerEgressHealth | undefined {
  const raw = env.BROKER_EGRESS_ISOLATED;
  if (raw === undefined || raw.trim().length === 0) {
    return undefined;
  }
  const isolated = parseBooleanEnv(raw, false, 'BROKER_EGRESS_ISOLATED');
  return isolated
    ? {
        isolated: true,
        detail: 'Docker internal egress-proxy topology (egress-wan isolated)',
      }
    : {
        isolated: false,
        detail: 'Broker configured with BROKER_EGRESS_ISOLATED=false (egress isolation disabled)',
      };
}

export function loadSlotConfigsFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): SlotListenerConfig[] {
  const rawJson = env.BROKER_SLOTS_JSON?.trim();
  if (rawJson === undefined || rawJson.length === 0) {
    return [];
  }
  const parsedUnknown: unknown = JSON.parse(rawJson);
  const entries = SlotsEnvArraySchema.parse(parsedUnknown);

  return entries.map((entry) => {
    let secret = entry.secret?.trim();
    if ((secret === undefined || secret.length === 0) && entry.secretFile !== undefined) {
      secret = readFileSync(entry.secretFile, 'utf8').trim();
    }
    if (secret === undefined || secret.length === 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Slot '${entry.slotId}' requires a non-empty secret or secretFile`,
      );
    }
    return {
      slotId: entry.slotId,
      ...(entry.host !== undefined ? { host: entry.host } : {}),
      port: entry.port,
      secret,
    };
  });
}

export function buildBrokerOptionsFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): BrokerDaemonOptions {
  const dbPath = env.BROKER_DB_PATH?.trim() ?? '/var/lib/wa-gateway/broker.db';
  const blobsDir = env.BROKER_BLOBS_DIR?.trim() ?? '/var/lib/wa-gateway/blobs';
  const backupsDir = env.BROKER_BACKUPS_DIR?.trim() ?? '/var/lib/wa-gateway/backups';
  const ownerSocketPath = env.BROKER_OWNER_SOCKET?.trim() ?? DEFAULT_OWNER_SOCKET_PATH;
  const bootstrapSecretFilePath =
    env.BROKER_BOOTSTRAP_SECRET_FILE?.trim() ?? path.join(path.dirname(dbPath), 'bootstrap-secret');
  const totpMasterKeyFile = env.WA_TOTP_MASTER_KEY_FILE?.trim();
  const agentHttpHost = env.BROKER_HTTP_HOST?.trim() ?? '127.0.0.1';
  const agentHttpPort = parsePortEnv(env.BROKER_HTTP_PORT, 8080, 'BROKER_HTTP_PORT');
  const logLevel = env.LOG_LEVEL?.trim() ?? 'info';
  const slots = loadSlotConfigsFromEnv(env);
  const accountDownAlertAccountId = env.BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID?.trim();
  const accountDownAlertAfterMs = parsePositiveIntegerEnv(
    env.BROKER_ACCOUNT_DOWN_ALERT_AFTER_MS,
    600_000,
    'BROKER_ACCOUNT_DOWN_ALERT_AFTER_MS',
  );
  const passkeyChallengeTtlSeconds = parseBoundedIntegerEnv(
    env.BROKER_STEPUP_CHALLENGE_TTL_SECONDS,
    300,
    60,
    3600,
    'BROKER_STEPUP_CHALLENGE_TTL_SECONDS',
  );
  const approvalNotice = loadApprovalNoticeFromEnv(env);
  const ownerHttpBridge = loadOwnerHttpBridgeConfigFromEnv(env);
  const egress = loadEgressHealthFromEnv(env);
  const allowAcrFallback = parseBooleanEnv(
    env.WA_ALLOW_ACR_FALLBACK,
    false,
    'WA_ALLOW_ACR_FALLBACK',
  );
  const requireDeviceBoundPasskey = parseBooleanEnv(
    env.WA_PASSKEY_REQUIRE_DEVICE_BOUND,
    false,
    'WA_PASSKEY_REQUIRE_DEVICE_BOUND',
  );
  const resetLocksOnStartup = parseBooleanEnv(
    env.WA_STEPUP_RESET_LOCKS,
    false,
    'WA_STEPUP_RESET_LOCKS',
  );
  // #13: Never merge implicit localhost origins into passkeyAllowedOrigins; require explicit config.
  const configuredPasskeyOrigins = mergeStringLists(
    parseCommaListEnv(env.BROKER_OWNER_BRIDGE_ALLOWED_ORIGINS),
    parseCommaListEnv(env.WA_OWNER_BRIDGE_ALLOWED_ORIGINS),
  );
  const configuredPasskeyRpIds = mergeStringLists(
    DEFAULT_PASSKEY_ALLOWED_RP_IDS,
    parseCommaListEnv(env.WA_OWNER_BRIDGE_RP_ID),
  );

  return {
    dbPath,
    blobsDir,
    backupsDir,
    ownerSocketPath,
    bootstrapSecretFilePath,
    ...(totpMasterKeyFile !== undefined && totpMasterKeyFile.length > 0
      ? { totpMasterKeyFile }
      : {}),
    agentHttpHost,
    agentHttpPort,
    slots,
    logLevel,
    allowAcrFallback,
    requireDeviceBoundPasskey,
    resetLocksOnStartup,
    passkeyChallengeTtlMs: passkeyChallengeTtlSeconds * 1000,
    ...(approvalNotice !== undefined ? { approvalNotice } : {}),
    ...(configuredPasskeyOrigins !== undefined
      ? { passkeyAllowedOrigins: configuredPasskeyOrigins }
      : {}),
    ...(configuredPasskeyRpIds !== undefined ? { passkeyAllowedRpIds: configuredPasskeyRpIds } : {}),
    ...(ownerHttpBridge !== undefined ? { ownerHttpBridge } : {}),
    ...(egress !== undefined ? { egress } : {}),
    ...(accountDownAlertAccountId !== undefined && accountDownAlertAccountId.length > 0
      ? {
          accountDownAlert: {
            accountId: accountDownAlertAccountId,
            thresholdMs: accountDownAlertAfterMs,
          },
        }
      : {}),
  };
}

export async function runMain(): Promise<void> {
  const options = buildBrokerOptionsFromEnv(process.env);
  const broker = createBrokerDaemon(options);
  await broker.start();

  let stopping = false;
  const shutdown = (): void => {
    if (stopping) {
      return;
    }
    stopping = true;
    void broker.stop().finally(() => {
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
  return path.resolve(entryArg) === path.resolve(fileURLToPath(import.meta.url));
}

if (isDirectExecution()) {
  runMain().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : 'Fatal broker startup error';
    process.stderr.write(`${JSON.stringify({ event: 'broker_fatal', error: message })}\n`);
    process.exit(1);
  });
}
