import pino, { type DestinationStream, type Logger } from 'pino';

export const BROKER_REDACTED_PATHS: readonly string[] = Object.freeze([
  'qr',
  '*.qr',
  'qrPayload',
  '*.qrPayload',
  'pairingCode',
  '*.pairingCode',
  'code',
  '*.code',
  'stepUpCode',
  '*.stepUpCode',
  'confirmationCode',
  '*.confirmationCode',
  'oobCode',
  '*.oobCode',
  'plaintextCode',
  '*.plaintextCode',
  'passphrase',
  '*.passphrase',
  'bootstrapSecret',
  '*.bootstrapSecret',
  'pairingSecret',
  '*.pairingSecret',
  'sessionSecret',
  '*.sessionSecret',
  'bridgeSecret',
  '*.bridgeSecret',
  'secret',
  '*.secret',
  'secretBase32',
  '*.secretBase32',
  'secretEnc',
  '*.secretEnc',
  'otpauthUri',
  '*.otpauthUri',
  'slotSecret',
  '*.slotSecret',
  'hmacHex',
  '*.hmacHex',
  'token',
  '*.token',
  'rawToken',
  '*.rawToken',
  'plaintextToken',
  '*.plaintextToken',
  'bearerToken',
  '*.bearerToken',
  'authorization',
  '*.authorization',
  'headers.authorization',
  'headers["authorization"]',
  'headers["x-owner-bridge-secret"]',
  'text',
  '*.text',
  'body',
  '*.body',
  'caption',
  '*.caption',
  'messageBody',
  '*.messageBody',
  'messageText',
  '*.messageText',
  'contentBase64',
  '*.contentBase64',
  'creds',
  '*.creds',
]);

const SENSITIVE_KEY_NAMES = new Set<string>([
  'qr',
  'qrpayload',
  'qrstring',
  'pairingcode',
  'code',
  'stepupcode',
  'confirmationcode',
  'oobcode',
  'plaintextcode',
  'passphrase',
  'bootstrapsecret',
  'pairingsecret',
  'sessionsecret',
  'bridgesecret',
  'x-owner-bridge-secret',
  'secret',
  'secretbase32',
  'secretenc',
  'otpauthuri',
  'slotsecret',
  'hmachex',
  'token',
  'rawtoken',
  'plaintexttoken',
  'bearertoken',
  'authorization',
  'text',
  'body',
  'caption',
  'messagebody',
  'messagetext',
  'contentbase64',
  'creds',
]);

const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const GATEWAY_TOKEN_PATTERN = /\bwag_[A-Za-z0-9_-]{16,}\b/g;
const BRIDGE_SECRET_PATTERN = /\bob[ps]_[A-Za-z0-9_-]{16,}\b/g;
const OOB_CODE_PATTERN = /\b[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}\b/g;

export function scrubSensitiveString(input: string): string {
  return input
    .replace(BEARER_PATTERN, 'Bearer [REDACTED]')
    .replace(GATEWAY_TOKEN_PATTERN, '[REDACTED_TOKEN]')
    .replace(BRIDGE_SECRET_PATTERN, '[REDACTED_BRIDGE_SECRET]')
    .replace(OOB_CODE_PATTERN, '[REDACTED_CODE]');
}

export function scrubLogValue(value: unknown, seen = new WeakSet<object>()): unknown {
  if (typeof value === 'string') {
    return scrubSensitiveString(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => scrubLogValue(item, seen));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_NAMES.has(k.toLowerCase())) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = scrubLogValue(v, seen);
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export interface CreateBrokerLoggerOptions {
  readonly level?: string;
  readonly destination?: DestinationStream;
}

export function createBrokerLogger(options?: CreateBrokerLoggerOptions): Logger {
  const pinoOptions: pino.LoggerOptions = {
    level: options?.level ?? 'info',
    redact: {
      paths: [...BROKER_REDACTED_PATHS],
      censor: '[REDACTED]',
    },
    formatters: {
      log(obj) {
        return scrubLogValue(obj) as Record<string, unknown>;
      },
    },
    hooks: {
      logMethod(inputArgs, method) {
        const scrubbedArgs = inputArgs.map((arg) => scrubLogValue(arg)) as Parameters<
          typeof method
        >;
        method.apply(this, scrubbedArgs);
      },
    },
  };

  if (options?.destination !== undefined) {
    return pino(pinoOptions, options.destination);
  }
  return pino(pinoOptions);
}
