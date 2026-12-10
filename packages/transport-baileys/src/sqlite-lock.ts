import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';

export const AUTH_LOCK_FILENAME = 'auth.lock.sqlite';

/**
 * Kernel-enforced exclusive directory lock backed by built-in `node:sqlite`.
 *
 * Uses `PRAGMA locking_mode = EXCLUSIVE` + an active `BEGIN IMMEDIATE` transaction
 * held for the process lifetime. A second process (or second handle) fails
 * immediately with `ERR_SLOT_UNAVAILABLE`, and `SIGKILL` releases the OS kernel
 * lock automatically without corrupting auth state.
 */
export class SqliteExclusiveLock {
  private db: DatabaseSync | null;
  public readonly lockFilePath: string;

  private constructor(db: DatabaseSync, lockFilePath: string) {
    this.db = db;
    this.lockFilePath = lockFilePath;
  }

  public static acquire(lockFilePath: string): SqliteExclusiveLock {
    mkdirSync(dirname(lockFilePath), { recursive: true, mode: 0o700 });

    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(lockFilePath, { timeout: 0 });
      db.exec('PRAGMA busy_timeout = 0;');
      db.exec('PRAGMA locking_mode = EXCLUSIVE;');
      db.exec('BEGIN IMMEDIATE;');
      db.exec(
        'CREATE TABLE IF NOT EXISTS _auth_lock (id INTEGER PRIMARY KEY CHECK (id = 1), pid INTEGER NOT NULL, acquired_at TEXT NOT NULL);',
      );
      const stmt = db.prepare(
        'INSERT OR REPLACE INTO _auth_lock (id, pid, acquired_at) VALUES (1, ?, ?);',
      );
      stmt.run(process.pid, new Date().toISOString());
      return new SqliteExclusiveLock(db, lockFilePath);
    } catch (error) {
      if (db !== null) {
        try {
          db.close();
        } catch {
          // Best-effort cleanup so lock contention does not leak an open handle
        }
      }
      const message = error instanceof Error ? error.message : 'Unable to acquire SQLite lock';
      throw new GatewayError(
        'ERR_SLOT_UNAVAILABLE',
        `Failed to acquire exclusive SQLite auth lock: ${message}`,
        { lockFile: AUTH_LOCK_FILENAME },
      );
    }
  }

  public isHeld(): boolean {
    return this.db !== null;
  }

  public release(): void {
    if (this.db === null) {
      return;
    }
    const handle = this.db;
    this.db = null;
    try {
      handle.exec('COMMIT;');
    } catch {
      try {
        handle.exec('ROLLBACK;');
      } catch {
        // Ignore rollback errors during shutdown
      }
    }
    try {
      handle.close();
    } catch {
      // Ignore close errors during shutdown
    }
  }
}
