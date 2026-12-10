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
  'histNotification',
  '*.histNotification',
  'historySyncNotification',
  '*.historySyncNotification',
  'error.data.url',
  '*.error.data.url',
  'error.output.payload.message',
  '*.error.output.payload.message',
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

const CONSOLE_METHODS = [
  'log',
  'info',
  'warn',
  'error',
  'debug',
  'trace',
  'dir',
  'dirxml',
  'table',
  'assert',
  'group',
  'groupCollapsed',
  'timeLog',
] as const;
const CONSOLE_PLACEHOLDER = '[redacted]';

function redactConsoleArg(arg: unknown): unknown {
  if (arg instanceof Error) return arg.message;
  if (arg === null || (typeof arg !== 'object' && typeof arg !== 'function' && typeof arg !== 'symbol')) {
    return arg;
  }
  return CONSOLE_PLACEHOLDER;
}

// Dependencies such as libsignal console.* whole session objects, private keys included.
export function installConsoleRedaction(): () => void {
  const originals = CONSOLE_METHODS.map(
    (method) => [method, Reflect.get(console, method) as (...args: unknown[]) => void] as const,
  );
  for (const [method, original] of originals) {
    Reflect.set(console, method, (...args: unknown[]): void => {
      if (method === 'table') {
        // Column filters are meaningless once the data is redacted, and Node rejects a non-array.
        original.call(console, redactConsoleArg(args[0]));
      } else if (method === 'assert') {
        original.call(console, Boolean(args[0]), ...args.slice(1).map(redactConsoleArg));
      } else {
        original.apply(console, args.map(redactConsoleArg));
      }
    });
  }
  return (): void => {
    for (const [method, original] of originals) {
      Reflect.set(console, method, original);
    }
  };
}
