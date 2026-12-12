import { constants, lstatSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import {
  parseWaVersionString,
  validateProxyUrl,
} from '@wa-mcp-gateway/transport-baileys';
import type { WAVersion } from 'baileys';

export interface TransportWorkerConfig {
  readonly slotId: string;
  readonly brokerHost: string;
  readonly brokerPort: number;
  readonly slotSecret: string;
  readonly authDir: string;
  readonly proxyUrl: string;
  /** Explicit operator pin; when omitted the transport resolves the live version. */
  readonly waVersion?: WAVersion;
  readonly handshakeTimeoutMs: number;
  readonly logLevel: string;
}

export interface LoadWorkerConfigOptions {
  readonly env?: Readonly<Record<string, string | undefined>>;
}

function requireNonEmpty(value: string | undefined, name: string): string {
  const trimmed = value?.trim();
  if (trimmed === undefined || trimmed.length === 0) {
    throw new GatewayError('ERR_VALIDATION', `Missing required environment variable: ${name}`, {
      field: name,
    });
  }
  return trimmed;
}

export async function loadSlotSecretFromFile(filePath: string): Promise<string> {
  let raw: string;
  try {
    if (!lstatSync(filePath).isFile()) {
      throw new GatewayError('ERR_VALIDATION', 'SLOT_SECRET_FILE must be a regular file, not a symlink', {
        field: 'SLOT_SECRET_FILE',
      });
    }
    raw = await readFile(filePath, {
      encoding: 'utf8',
      flag: process.platform === 'win32' ? 'r' : constants.O_RDONLY | constants.O_NOFOLLOW,
    });
  } catch (err) {
    if (err instanceof GatewayError) {
      throw err;
    }
    throw new GatewayError('ERR_VALIDATION', 'Failed to read SLOT_SECRET_FILE', {
      field: 'SLOT_SECRET_FILE',
    });
  }
  const secret = raw.trim();
  if (secret.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'SLOT_SECRET_FILE is empty', {
      field: 'SLOT_SECRET_FILE',
    });
  }
  return secret;
}

export async function loadWorkerConfigFromEnv(
  options: LoadWorkerConfigOptions = {},
): Promise<TransportWorkerConfig> {
  const env = options.env ?? process.env;
  const slotId = requireNonEmpty(env.SLOT_ID, 'SLOT_ID');
  const brokerHost = requireNonEmpty(env.BROKER_RPC_HOST, 'BROKER_RPC_HOST');
  const portRaw = requireNonEmpty(env.BROKER_RPC_PORT, 'BROKER_RPC_PORT');
  const brokerPort = Number(portRaw);
  if (!Number.isInteger(brokerPort) || brokerPort < 1 || brokerPort > 65535) {
    throw new GatewayError('ERR_VALIDATION', 'BROKER_RPC_PORT must be a valid TCP port (1-65535)', {
      field: 'BROKER_RPC_PORT',
    });
  }

  const secretFile = requireNonEmpty(env.SLOT_SECRET_FILE, 'SLOT_SECRET_FILE');
  const slotSecret = await loadSlotSecretFromFile(secretFile);
  const authDir = requireNonEmpty(env.AUTH_DIR, 'AUTH_DIR');
  const rawProxyUrl = requireNonEmpty(
    env.EGRESS_PROXY_URL ?? env.HTTPS_PROXY,
    'EGRESS_PROXY_URL',
  );
  const proxyUrl = validateProxyUrl(rawProxyUrl);

  const rawVersion = env.WA_VERSION?.trim();
  const waVersion =
    rawVersion !== undefined && rawVersion.length > 0
      ? parseWaVersionString(rawVersion)
      : undefined;

  const timeoutRaw = env.RPC_HANDSHAKE_TIMEOUT_MS?.trim();
  const handshakeTimeoutMs =
    timeoutRaw !== undefined && timeoutRaw.length > 0 ? Number(timeoutRaw) : 10_000;
  if (!Number.isInteger(handshakeTimeoutMs) || handshakeTimeoutMs < 100) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'RPC_HANDSHAKE_TIMEOUT_MS must be an integer >= 100',
      { field: 'RPC_HANDSHAKE_TIMEOUT_MS' },
    );
  }

  const logLevel = env.LOG_LEVEL?.trim() ?? 'info';

  return {
    slotId,
    brokerHost,
    brokerPort,
    slotSecret,
    authDir,
    proxyUrl,
    ...(waVersion !== undefined ? { waVersion } : {}),
    handshakeTimeoutMs,
    logLevel,
  };
}
