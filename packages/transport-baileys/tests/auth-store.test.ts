import { execFile } from 'node:child_process';
import { mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AUTH_LOCK_FILENAME,
  AtomicAuthStore,
  CREDS_FILENAME,
  KEYS_DIRNAME,
  QUARANTINE_DIRNAME,
  SqliteExclusiveLock,
  defaultAtomicFsOps,
  type AtomicFsOps,
} from '../src/index.js';

const execFileAsync = promisify(execFile);

interface FsTrace {
  readonly ops: string[];
  readonly fsyncedDirs: string[];
  readonly fsOps: AtomicFsOps;
}

function createSpyFsOps(): FsTrace {
  const ops: string[] = [];
  const fsyncedDirs: string[] = [];
  const fsOps: AtomicFsOps = {
    mkdir: (path, options) => defaultAtomicFsOps.mkdir(path, options),
    open: async (path, flags, mode) => {
      ops.push(`open:${path}`);
      const handle = await defaultAtomicFsOps.open(path, flags, mode);
      return {
        writeFile: async (data) => {
          ops.push(`writeFile:${path}`);
          await handle.writeFile(data);
        },
        sync: async () => {
          ops.push(`fsyncFile:${path}`);
          await handle.sync();
        },
        close: async () => {
          ops.push(`close:${path}`);
          await handle.close();
        },
      };
    },
    readFile: (path, encoding) => defaultAtomicFsOps.readFile(path, encoding),
    readdir: (path) => defaultAtomicFsOps.readdir(path),
    rename: async (oldPath, newPath) => {
      ops.push(`rename:${oldPath}->${newPath}`);
      await defaultAtomicFsOps.rename(oldPath, newPath);
    },
    unlink: async (path) => {
      ops.push(`unlink:${path}`);
      await defaultAtomicFsOps.unlink(path);
    },
    rm: (path, options) => defaultAtomicFsOps.rm(path, options),
    stat: (path) => defaultAtomicFsOps.stat(path),
    fsyncDir: async (dirPath) => {
      ops.push(`fsyncDir:${dirPath}`);
      fsyncedDirs.push(dirPath);
      await defaultAtomicFsOps.fsyncDir(dirPath);
    },
  };
  return { ops, fsyncedDirs, fsOps };
}

describe('AtomicAuthStore and SqliteExclusiveLock', () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), 'wa-auth-store-test-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir !== undefined) {
        await rm(dir, { recursive: true, force: true });
      }
    }
  });

  it('persists creds and Signal keys with temp-write -> fsync(fd) -> rename -> fsync(parentDir)', async () => {
    const dir = await makeTempDir();
    const trace = createSpyFsOps();
    const store = await AtomicAuthStore.open(dir, { fsOps: trace.fsOps });

    try {
      expect(store.isLockHeld()).toBe(true);
      expect(store.lockFilePath).toBe(join(dir, AUTH_LOCK_FILENAME));

      store.creds.registered = true;
      store.creds.me = { id: '15551234567@s.whatsapp.net', name: 'Owner' };
      await store.saveCreds();

      // Verify exact atomic durability ordering for creds.json
      const credsPath = join(dir, CREDS_FILENAME);
      const renameIdx = trace.ops.findIndex(
        (entry) => entry.startsWith('rename:') && entry.endsWith(`->${credsPath}`),
      );
      expect(renameIdx).toBeGreaterThanOrEqual(4);
      expect(trace.ops[renameIdx - 4]).toMatch(/^open:.*\.tmp$/);
      expect(trace.ops[renameIdx - 3]).toMatch(/^writeFile:.*\.tmp$/);
      expect(trace.ops[renameIdx - 2]).toMatch(/^fsyncFile:.*\.tmp$/);
      expect(trace.ops[renameIdx - 1]).toMatch(/^close:.*\.tmp$/);
      expect(trace.ops[renameIdx + 1]).toBe(`fsyncDir:${dir}`);

      // Persist Signal keys (including Buffer values & special chars in JID IDs)
      const state = store.getState();
      const sessionBytes = new Uint8Array([1, 2, 3, 4, 255]);
      await state.keys.set({
        session: {
          '15559998888:1@s.whatsapp.net': sessionBytes,
        },
        'lid-mapping': {
          '15559998888': '999888777666@lid',
        },
        'app-state-sync-key': {
          'key-1': {
            keyData: new Uint8Array([9, 8, 7]),
            fingerprint: { rawId: 42, currentIndex: 1, deviceIndexes: [0] },
            timestamp: 1700000000,
          },
        },
      });

      const sessionDir = join(dir, KEYS_DIRNAME, 'session');
      expect(trace.fsyncedDirs).toContain(sessionDir);

      const loadedSessions = await state.keys.get('session', ['15559998888:1@s.whatsapp.net']);
      expect(Buffer.from(loadedSessions['15559998888:1@s.whatsapp.net'] ?? [])).toEqual(
        Buffer.from(sessionBytes),
      );

      const loadedAppKeys = await state.keys.get('app-state-sync-key', ['key-1']);
      expect(loadedAppKeys['key-1']?.fingerprint?.rawId).toBe(42);

      // Deleting a key removes file and fsyncs parent dir
      const beforeFsyncCount = trace.fsyncedDirs.length;
      await state.keys.set({ session: { '15559998888:1@s.whatsapp.net': null } });
      expect(trace.fsyncedDirs.length).toBeGreaterThan(beforeFsyncCount);
      const afterDelete = await state.keys.get('session', ['15559998888:1@s.whatsapp.net']);
      expect(afterDelete['15559998888:1@s.whatsapp.net']).toBeUndefined();
    } finally {
      await store.close();
    }

    // Reopen after clean close and verify creds survived
    const reopened = await AtomicAuthStore.open(dir);
    try {
      expect(reopened.creds.registered).toBe(true);
      expect(reopened.creds.me?.id).toBe('15551234567@s.whatsapp.net');
      expect(reopened.creds.noiseKey.public).toBeInstanceOf(Uint8Array);
    } finally {
      await reopened.close();
    }
  });

  it('rejects a second concurrent exclusive lock open in-process and across OS processes', async () => {
    const dir = await makeTempDir();
    const store1 = await AtomicAuthStore.open(dir);

    try {
      store1.creds.registered = true;
      await store1.saveCreds();

      // Same-process second acquire fails cleanly with ERR_SLOT_UNAVAILABLE
      let sameProcessErr: unknown;
      try {
        await AtomicAuthStore.open(dir);
      } catch (err) {
        sameProcessErr = err;
      }
      expect(sameProcessErr).toBeInstanceOf(GatewayError);
      expect((sameProcessErr as GatewayError).code).toBe('ERR_SLOT_UNAVAILABLE');

      // Separate OS child process attempting lock acquisition fails immediately
      const lockPath = join(dir, AUTH_LOCK_FILENAME);
      const script = `
        import { DatabaseSync } from 'node:sqlite';
        const db = new DatabaseSync(${JSON.stringify(lockPath)}, { timeout: 0 });
        try {
          db.exec('PRAGMA busy_timeout = 0;');
          db.exec('PRAGMA locking_mode = EXCLUSIVE;');
          db.exec('BEGIN IMMEDIATE;');
          process.exit(0);
        } catch (err) {
          process.stderr.write(String(err.message));
          process.exit(42);
        } finally {
          try { db.close(); } catch {}
        }
      `;
      let childExitCode: number | undefined;
      try {
        await execFileAsync(process.execPath, ['--input-type=module', '-e', script]);
        childExitCode = 0;
      } catch (err) {
        childExitCode = (err as { code?: number }).code;
      }
      expect(childExitCode).toBe(42);
    } finally {
      await store1.close();
    }

    // Lock can be acquired cleanly once released
    const lock = SqliteExclusiveLock.acquire(join(dir, AUTH_LOCK_FILENAME));
    expect(lock.isHeld()).toBe(true);
    lock.release();
    expect(lock.isHeld()).toBe(false);
  });

  it('releases kernel SQLite exclusive lock automatically after SIGKILL while keeping auth intact', async () => {
    const dir = await makeTempDir();
    const store = await AtomicAuthStore.open(dir);
    store.creds.registered = true;
    store.creds.me = { id: '15550001111@s.whatsapp.net' };
    await store.saveCreds();
    await store.close();

    const lockPath = join(dir, AUTH_LOCK_FILENAME);
    const { spawn } = await import('node:child_process');
    const holder = spawn(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `
          import { DatabaseSync } from 'node:sqlite';
          const db = new DatabaseSync(${JSON.stringify(lockPath)}, { timeout: 0 });
          db.exec('PRAGMA busy_timeout = 0;');
          db.exec('PRAGMA locking_mode = EXCLUSIVE;');
          db.exec('BEGIN IMMEDIATE;');
          db.exec('CREATE TABLE IF NOT EXISTS _auth_lock (id INTEGER PRIMARY KEY CHECK (id = 1), pid INTEGER NOT NULL, acquired_at TEXT NOT NULL);');
          db.exec("INSERT OR REPLACE INTO _auth_lock (id, pid, acquired_at) VALUES (1, " + process.pid + ", 'now');");
          process.stdout.write('LOCKED\\n');
          setInterval(() => {}, 10000);
        `,
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    await new Promise<void>((resolve, reject) => {
      holder.stdout.once('data', () => {
        resolve();
      });
      holder.once('error', reject);
    });

    // While holder is alive, our lock attempt fails immediately
    await expect(AtomicAuthStore.open(dir)).rejects.toThrow(GatewayError);

    // Kill holder with SIGKILL
    const exitPromise = new Promise<void>((resolve) => {
      holder.once('exit', () => {
        resolve();
      });
    });
    holder.kill('SIGKILL');
    await exitPromise;

    // Kernel automatically released lock and creds remain uncorrupted
    const recovered = await AtomicAuthStore.open(dir);
    try {
      expect(recovered.creds.registered).toBe(true);
      expect(recovered.creds.me?.id).toBe('15550001111@s.whatsapp.net');
    } finally {
      await recovered.close();
    }
  });

  it('quarantines auth on 401 and wipes all auth files on unlink with parent-dir fsync', async () => {
    const dir = await makeTempDir();
    const trace = createSpyFsOps();
    const store = await AtomicAuthStore.open(dir, {
      fsOps: trace.fsOps,
      now: () => Date.parse('2026-12-03T12:00:00.000Z'),
    });

    try {
      store.creds.registered = true;
      await store.saveCreds();
      await store.getState().keys.set({
        'lid-mapping': { '15551112222': '111222@lid' },
      });

      const quarantinePath = await store.quarantineAuth();
      expect(dirname(quarantinePath)).toBe(join(dir, QUARANTINE_DIRNAME));
      expect(store.creds.registered).toBe(false);
      await expect(stat(join(dir, CREDS_FILENAME))).rejects.toThrow();
      await expect(stat(join(quarantinePath, CREDS_FILENAME))).resolves.toBeDefined();
      await expect(stat(join(quarantinePath, KEYS_DIRNAME))).resolves.toBeDefined();
      expect(trace.fsyncedDirs).toContain(dir);

      // Now wipe everything (including quarantine)
      trace.fsyncedDirs.length = 0;
      await store.wipeAuth();
      expect(trace.fsyncedDirs).toContain(dir);
      const remaining = await readdir(dir);
      // Only SQLite lock file(s) may remain while lock is held
      expect(remaining.every((name) => name.startsWith(AUTH_LOCK_FILENAME))).toBe(true);
    } finally {
      await store.close();
    }
  });
});
