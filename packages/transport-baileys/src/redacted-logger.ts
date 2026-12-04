import pino, { type Logger } from 'pino';

export const REDACTED_LOG_PATHS: readonly string[] = [
  'qr',
  '*.qr',
  'pairingCode',
  '*.pairingCode',
  'creds',
  '*.creds',
  'slotSecret',
  '*.slotSecret',
  'hmacHex',
  '*.hmacHex',
  'text',
  '*.text',
  'caption',
  '*.caption',
  'authorization',
  '*.authorization',
  'headers.authorization',
  'headers["proxy-authorization"]',
];

export function createRedactedTransportLogger(level = 'info'): Logger {
  return pino({
    level,
    redact: {
      paths: [...REDACTED_LOG_PATHS],
      censor: '[REDACTED]',
    },
  });
}
