import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import {
  BufferJSON,
  initAuthCreds,
  proto,
  type AuthenticationCreds,
  type AuthenticationState,
  type SignalDataSet,
  type SignalDataTypeMap,
  type SignalKeyStore,
} from 'baileys';
import {
  atomicRemoveFile,
  atomicWriteFile,
  defaultAtomicFsOps,
  isEnoent,
  type AtomicFsOps,
} from './fs-atomic.js';
import { AUTH_LOCK_FILENAME, SqliteExclusiveLock } from './sqlite-lock.js';

export const CREDS_FILENAME = 'creds.json';
export const KEYS_DIRNAME = 'keys';
export const QUARANTINE_DIRNAME = 'quarantine';

export interface AtomicAuthStoreOptions {
  readonly fsOps?: AtomicFsOps;
  readonly now?: () => number;
}

function encodeKeyFilename(id: string): string {
  return `${Buffer.from(id, 'utf8').toString('base64url')}.json`;
}

function isSafeCategoryName(category: string): boolean {
  return /^[a-z0-9-]+$/i.test(category);
}

/**
 * Crash-safe atomic auth store for Baileys v7.
 *
 * Replaces `useMultiFileAuthState` and native `flock`:
 * - Guards `<authDir>` with a `node:sqlite` exclusive lock (`auth.lock.sqlite`)
 * - Writes creds and Signal keys via temp-file -> `fsync(fd)` -> `rename` -> `fsync(parentDir)`
 * - Supports `quarantineAuth()` (on HTTP 401 logged_out) and `wipeAuth()` (on unlink)
 */
export class AtomicAuthStore {
  public readonly authDir: string;
  private readonly fsOps: AtomicFsOps;
  private readonly now: () => number;
  private readonly lock: SqliteExclusiveLock;
  private credsRef: AuthenticationCreds;
  private writeQueue: Promise<void> = Promise.resolve();
  private closed = false;

  private constructor(
    authDir: string,
    lock: SqliteExclusiveLock,
    creds: AuthenticationCreds,
    fsOps: AtomicFsOps,
    now: () => number,
  ) {
    this.authDir = authDir;
    this.lock = lock;
    this.credsRef = creds;
    this.fsOps = fsOps;
    this.now = now;
  }

  public static async open(
    authDir: string,
    options: AtomicAuthStoreOptions = {},
  ): Promise<AtomicAuthStore> {
    const fsOps = options.fsOps ?? defaultAtomicFsOps;
    const now = options.now ?? (() => Date.now());

    // Acquire exclusive SQLite lock FIRST before touching any auth files
    const lock = SqliteExclusiveLock.acquire(join(authDir, AUTH_LOCK_FILENAME));
    try {
      await fsOps.mkdir(authDir, { recursive: true, mode: 0o700 });
      const creds = await AtomicAuthStore.loadCredsFromDisk(authDir, fsOps);
      return new AtomicAuthStore(authDir, lock, creds, fsOps, now);
    } catch (error) {
      lock.release();
      throw error;
    }
  }

  private static async loadCredsFromDisk(
    authDir: string,
    fsOps: AtomicFsOps,
  ): Promise<AuthenticationCreds> {
    const credsPath = join(authDir, CREDS_FILENAME);
    try {
      const raw = await fsOps.readFile(credsPath, 'utf8');
      return JSON.parse(raw, BufferJSON.reviver) as AuthenticationCreds;
    } catch (error) {
      if (isEnoent(error)) {
        return initAuthCreds();
      }
      throw error;
    }
  }

  public get creds(): AuthenticationCreds {
    return this.credsRef;
  }

  public get lockFilePath(): string {
    return this.lock.lockFilePath;
  }

  public isLockHeld(): boolean {
    return this.lock.isHeld();
  }

  public getState(): AuthenticationState {
    return {
      creds: this.credsRef,
      keys: this.createSignalKeyStore(),
    };
  }

  public saveCreds(): Promise<void> {
    return this.enqueueWrite(async () => {
      const serialized = JSON.stringify(this.credsRef, BufferJSON.replacer);
      await atomicWriteFile(join(this.authDir, CREDS_FILENAME), serialized, this.fsOps);
    });
  }

  /**
   * Moves active auth credentials and Signal keys into a timestamped quarantine
   * subdirectory on `authDir`, fsyncs directories, and resets in-memory creds.
   */
  public quarantineAuth(): Promise<string> {
    return this.enqueueWrite(async () => {
      const quarantineRoot = join(this.authDir, QUARANTINE_DIRNAME);
      const stamp = new Date(this.now()).toISOString().replace(/[:.]/g, '-');
      const targetDir = join(quarantineRoot, `${stamp}-${randomBytes(4).toString('hex')}`);
      await this.fsOps.mkdir(targetDir, { recursive: true, mode: 0o700 });

      const credsPath = join(this.authDir, CREDS_FILENAME);
      try {
        await this.fsOps.rename(credsPath, join(targetDir, CREDS_FILENAME));
      } catch (error) {
        if (!isEnoent(error)) {
          throw error;
        }
      }

      const keysPath = join(this.authDir, KEYS_DIRNAME);
      try {
        await this.fsOps.rename(keysPath, join(targetDir, KEYS_DIRNAME));
      } catch (error) {
        if (!isEnoent(error)) {
          throw error;
        }
      }

      await this.fsOps.fsyncDir(targetDir);
      await this.fsOps.fsyncDir(quarantineRoot);
      await this.fsOps.fsyncDir(this.authDir);

      this.credsRef = initAuthCreds();
      return targetDir;
    });
  }

  /**
   * Removes all auth credentials, Signal keys, and quarantined auth data on `authDir`
   * (preserving `auth.lock.sqlite` while the exclusive lock is held), fsyncs `authDir`,
   * and resets in-memory creds.
   */
  public wipeAuth(): Promise<void> {
    return this.enqueueWrite(async () => {
      await this.fsOps.rm(join(this.authDir, CREDS_FILENAME), { force: true });
      await this.fsOps.rm(join(this.authDir, KEYS_DIRNAME), { recursive: true, force: true });
      await this.fsOps.rm(join(this.authDir, QUARANTINE_DIRNAME), {
        recursive: true,
        force: true,
      });
      await this.fsOps.fsyncDir(this.authDir);
      this.credsRef = initAuthCreds();
    });
  }

  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    try {
      await this.writeQueue;
    } finally {
      this.lock.release();
    }
  }

  private createSignalKeyStore(): SignalKeyStore {
    return {
      get: async <T extends keyof SignalDataTypeMap>(
        type: T,
        ids: string[],
      ): Promise<Record<string, SignalDataTypeMap[T]>> => {
        if (!isSafeCategoryName(type)) {
          return {};
        }
        const result: Record<string, SignalDataTypeMap[T]> = {};
        const categoryDir = join(this.authDir, KEYS_DIRNAME, type);
        await Promise.all(
          ids.map(async (id) => {
            const keyPath = join(categoryDir, encodeKeyFilename(id));
            try {
              const raw = await this.fsOps.readFile(keyPath, 'utf8');
              let parsed: unknown = JSON.parse(raw, BufferJSON.reviver);
              if (type === 'app-state-sync-key' && parsed !== null && typeof parsed === 'object') {
                parsed = proto.Message.AppStateSyncKeyData.fromObject(parsed);
              }
              if (parsed !== null && parsed !== undefined) {
                result[id] = parsed as SignalDataTypeMap[T];
              }
            } catch (error) {
              if (!isEnoent(error)) {
                throw error;
              }
            }
          }),
        );
        return result;
      },

      set: async (data: SignalDataSet): Promise<void> => {
        await this.enqueueWrite(async () => {
          for (const category of Object.keys(data) as (keyof SignalDataTypeMap)[]) {
            if (!isSafeCategoryName(category)) {
              continue;
            }
            const entries = data[category];
            if (entries === undefined) {
              continue;
            }
            const categoryDir = join(this.authDir, KEYS_DIRNAME, category);
            for (const [id, value] of Object.entries(entries)) {
              const keyPath = join(categoryDir, encodeKeyFilename(id));
              if (value !== null && value !== undefined) {
                const serialized = JSON.stringify(value, BufferJSON.replacer);
                await atomicWriteFile(keyPath, serialized, this.fsOps);
              } else {
                await atomicRemoveFile(keyPath, this.fsOps);
              }
            }
          }
        });
      },

      clear: async (): Promise<void> => {
        await this.enqueueWrite(async () => {
          await this.fsOps.rm(join(this.authDir, KEYS_DIRNAME), { recursive: true, force: true });
          await this.fsOps.fsyncDir(this.authDir);
        });
      },
    };
  }

  private enqueueWrite<T>(work: () => Promise<T>): Promise<T> {
    const next = this.writeQueue.then(work);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
}
