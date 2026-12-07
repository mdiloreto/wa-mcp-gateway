import { createRequire } from 'node:module';
import { format } from 'node:util';
import { afterEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { installConsoleRedaction } from '../src/redacted-logger.js';

const require = createRequire(import.meta.url);
const SessionRecord = require('libsignal/src/session_record.js') as {
  new (): {
    closeSession(entry: unknown): void;
    openSession(entry: unknown): void;
  };
  createEntry(): { indexInfo: unknown; currentRatchet: unknown };
};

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

  it('redacts libsignal SessionEntry output but keeps the message text', () => {
    const spies = spyAll();
    const uninstall = installConsoleRedaction();

    const entry = SessionRecord.createEntry();
    entry.indexInfo = { closed: -1, baseKey: Buffer.alloc(4, 0xbb), used: Date.now() };
    entry.currentRatchet = {
      ephemeralKeyPair: { pubKey: Buffer.alloc(4, 0xbb), privKey: Buffer.alloc(4, 0xaa) },
    };
    const record = new SessionRecord();
    record.closeSession(entry);
    (entry.indexInfo as { closed: number }).closed = -1;
    record.openSession(entry);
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

  it('restores the originals on uninstall and does not double-wrap', () => {
    const originals = snapshot();
    const uninstallFirst = installConsoleRedaction();
    const wrapped = snapshot();
    const uninstallSecond = installConsoleRedaction();

    expect(snapshot()).toEqual(wrapped);
    expect(wrapped[0]).not.toBe(originals[0]);

    uninstallSecond();
    uninstallFirst();
    expect(snapshot()).toEqual(originals);
  });
});
