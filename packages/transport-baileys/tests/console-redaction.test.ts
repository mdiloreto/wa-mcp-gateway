import { Writable } from 'node:stream';
import { format } from 'node:util';
import pino from 'pino';
import { afterEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { REDACTED_LOG_PATHS, installConsoleRedaction } from '../src/redacted-logger.js';

type Spy = MockInstance<(...args: unknown[]) => void>;
const METHODS = ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const;

function snapshot(): unknown[] {
  return METHODS.map((method) => Reflect.get(console, method) as unknown);
}

describe('installConsoleRedaction', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function spyAll(): Map<(typeof METHODS)[number], Spy> {
    const spies = new Map<(typeof METHODS)[number], Spy>();
    for (const method of METHODS) {
      spies.set(method, vi.spyOn(console, method).mockImplementation(() => undefined));
    }
    return spies;
  }

  it('redacts SessionEntry-shaped output but keeps the message text', () => {
    const spies = spyAll();
    const uninstall = installConsoleRedaction();

    // The shape libsignal 6 printed when it closed or opened a session.
    const entry = {
      indexInfo: { closed: -1, baseKey: Buffer.alloc(4, 0xbb), used: Date.now() },
      currentRatchet: {
        ephemeralKeyPair: { pubKey: Buffer.alloc(4, 0xbb), privKey: Buffer.alloc(4, 0xaa) },
      },
    };
    console.info('Closing session:', entry);
    console.info('Opening session:', entry);
    uninstall();

    const calls = [...spies.values()].flatMap((spy) => spy.mock.calls);
    expect(calls.length).toBeGreaterThan(0);
    for (const args of calls) {
      for (const arg of args) {
        expect(typeof arg).not.toBe('object');
        expect(Buffer.isBuffer(arg)).toBe(false);
      }
    }
    const output = calls.map((args) => format(...args)).join('\n');
    expect(output).toContain('Closing session:');
    expect(output).toContain('Opening session:');
    expect(output).toContain('[redacted]');
    for (const forbidden of ['privKey', '<Buffer', 'aa aa']) {
      expect(output).not.toContain(forbidden);
    }
  });

  it('passes primitives through and reduces Error to its message', () => {
    const spies = spyAll();
    const uninstall = installConsoleRedaction();

    console.error('boom', 1, true, undefined, null, new Error('only message'));
    console.log([1, 2], new Uint8Array(2), { a: 1 });
    uninstall();

    expect(spies.get('error')?.mock.calls[0]).toEqual([
      'boom',
      1,
      true,
      undefined,
      null,
      'only message',
    ]);
    expect(spies.get('log')?.mock.calls[0]).toEqual(['[redacted]', '[redacted]', '[redacted]']);
  });

  it('redacts console.dir, table and assert', () => {
    const dir = vi.spyOn(console, 'dir').mockImplementation(() => undefined);
    const table = vi.spyOn(console, 'table').mockImplementation(() => undefined);
    const assertSpy = vi.spyOn(console, 'assert').mockImplementation(() => undefined);
    const secret = { privKey: Buffer.alloc(4, 0xaa) };
    const uninstall = installConsoleRedaction();
    try {
      console.dir(secret);
      console.table(secret);
      console.table(secret, ['privKey']);
      console.assert(false, secret);
      console.assert(new Error(''), secret);
    } finally {
      uninstall();
    }

    expect(dir.mock.calls).toEqual([['[redacted]']]);
    expect(table.mock.calls).toEqual([['[redacted]'], ['[redacted]']]);
    expect(assertSpy.mock.calls).toEqual([
      [false, '[redacted]'],
      [true, '[redacted]'],
    ]);
  });

  it('restores the originals on uninstall', () => {
    const originals = snapshot();
    const uninstall = installConsoleRedaction();

    expect(snapshot()[0]).not.toBe(originals[0]);
    uninstall();
    expect(snapshot()).toEqual(originals);
  });
});

describe('REDACTED_LOG_PATHS', () => {
  function captureChild(): { readonly log: pino.Logger; readonly output: () => string } {
    const lines: string[] = [];
    const sink = new Writable({
      write(chunk: Buffer, _encoding, cb) {
        lines.push(chunk.toString('utf8'));
        cb();
      },
    });
    const logger = pino({ redact: { paths: [...REDACTED_LOG_PATHS], censor: '[REDACTED]' } }, sink);
    return { log: logger.child({ class: 'baileys' }), output: () => lines.join('') };
  }

  it('redacts a history notification logged through a child logger', () => {
    const { log, output } = captureChild();
    log.info(
      { histNotification: { mediaKey: 'SENTINEL-MEDIA-KEY', directPath: 'SENTINEL-DIRECT-PATH' } },
      'got history notification',
    );

    expect(output()).toContain('[REDACTED]');
    expect(output()).not.toContain('SENTINEL-MEDIA-KEY');
    expect(output()).not.toContain('SENTINEL-DIRECT-PATH');
  });

  it('redacts a history sync notification nested in a logged protocol message', () => {
    const { log, output } = captureChild();
    log.info(
      { protocolMsg: { historySyncNotification: { mediaKey: 'SENTINEL-PROTO-KEY' } } },
      'got empty app state key share',
    );

    expect(output()).toContain('[REDACTED]');
    expect(output()).not.toContain('SENTINEL-PROTO-KEY');
  });

  it('redacts the signed download URL of a Boom-shaped failed-download error without dropping the error', () => {
    const { log, output } = captureChild();
    const url = 'https://cdn.example/SENTINEL-URL?sig=abc';
    // Shape of the Boom Baileys throws on a failed fetch; `@hapi/boom` is not a declared dependency here.
    const error = {
      isBoom: true,
      data: { url },
      output: {
        statusCode: 404,
        payload: {
          statusCode: 404,
          error: 'Not Found',
          message: `Failed to fetch stream from ${url}`,
        },
      },
    };
    log.error({ error }, 'failed to handle history');

    expect(output()).toContain('[REDACTED]');
    expect(output()).not.toContain('SENTINEL-URL');
    expect(output()).toContain('"statusCode":404');
  });
});
