import { chmodSync, existsSync, mkdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { applyMigrations, type SqliteMigration, MIGRATIONS } from './migrations.js';
import {
  verifyMountSafety,
  type MountGuardOptions,
  type MountSafetyResult,
} from './mount-guard.js';
import { installSqliteWarningFilter } from './sqlite-warning.js';

export const DEFAULT_SQLITE_TIMEOUT_MS = 5000;

const SAFE_BACKUP_FILENAME_REGEX = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;

export interface DurableDatabaseOptions {
  readonly dbPath: string;
  readonly timeoutMs?: number;
  readonly mountGuard?: MountGuardOptions;
  readonly migrations?: readonly SqliteMigration[];
}

export interface SqlitePragmaStatus {
  readonly journalMode: string;
  readonly synchronous: number;
  readonly foreignKeys: number;
}

export interface BackupResult {
  readonly path: string;
  readonly filename: string;
  readonly sizeBytes: number;
  readonly integrityOk: boolean;
}

export function validateBackupFilename(filename: string): string {
  if (
    filename.length === 0 ||
    filename.length > 255 ||
    filename === '.' ||
    filename === '..' ||
    filename.includes('..') ||
    filename.includes('/') ||
    filename.includes('\\') ||
    filename.includes('\0') ||
    path.basename(filename) !== filename ||
    !SAFE_BACKUP_FILENAME_REGEX.test(filename)
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Backup filename must be a simple filename without path separators or directory traversal',
      { field: 'filename' },
    );
  }
  return filename;
}

function restrictFilePermissions(filePath: string): void {
  if (process.platform === 'win32') {
    return;
  }
  try {
    chmodSync(filePath, 0o600);
  } catch {
    // Some mounted volumes do not support POSIX permission changes.
  }
}

export class DurableSqliteDatabase {
  public readonly dbPath: string;
  public readonly timeoutMs: number;
  public readonly mountInfo: MountSafetyResult;
  public readonly db: DatabaseSync;
  private savepointCounter = 0;

  public constructor(options: DurableDatabaseOptions) {
    installSqliteWarningFilter();

    const timeoutMs = options.timeoutMs ?? DEFAULT_SQLITE_TIMEOUT_MS;
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'SQLite constructor timeoutMs must be a positive integer',
        { field: 'timeoutMs' },
      );
    }

    this.dbPath = options.dbPath;
    this.timeoutMs = timeoutMs;

    // Abort BEFORE opening SQLite if filesystem is WAL-unsafe.
    this.mountInfo = verifyMountSafety(options.dbPath, options.mountGuard);

    if (options.dbPath !== ':memory:') {
      const parentDir = path.dirname(path.resolve(options.dbPath));
      if (!existsSync(parentDir)) {
        mkdirSync(parentDir, { recursive: true, mode: 0o700 });
      }
    }

    this.db = new DatabaseSync(options.dbPath, {
      timeout: timeoutMs,
      enableForeignKeyConstraints: true,
    });

    try {
      if (this.dbPath !== ':memory:') {
        restrictFilePermissions(this.dbPath);
      }
      this.configurePragmas();
      applyMigrations(this.db, options.migrations ?? MIGRATIONS);
      if (this.dbPath !== ':memory:') {
        for (const sidecar of [`${this.dbPath}-wal`, `${this.dbPath}-shm`]) {
          if (existsSync(sidecar)) {
            restrictFilePermissions(sidecar);
          }
        }
      }
    } catch (err) {
      if (this.db.isOpen) {
        this.db.close();
      }
      throw err;
    }
  }

  private configurePragmas(): void {
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');

    const status = this.getPragmaStatus();
    if (this.dbPath !== ':memory:' && status.journalMode.toLowerCase() !== 'wal') {
      throw new Error(
        `Expected SQLite journal_mode='wal' for '${this.dbPath}', got '${status.journalMode}'`,
      );
    }
    if (status.synchronous !== 2) {
      throw new Error(
        `Expected SQLite synchronous=2 (FULL), got ${status.synchronous}`,
      );
    }
    if (status.foreignKeys !== 1) {
      throw new Error(
        `Expected SQLite foreign_keys=1 (ON), got ${status.foreignKeys}`,
      );
    }
  }

  public getPragmaStatus(): SqlitePragmaStatus {
    const jmRow = this.db.prepare('PRAGMA journal_mode').get() as
      | { journal_mode?: string }
      | undefined;
    const syncRow = this.db.prepare('PRAGMA synchronous').get() as
      | { synchronous?: number }
      | undefined;
    const fkRow = this.db.prepare('PRAGMA foreign_keys').get() as
      | { foreign_keys?: number }
      | undefined;

    return {
      journalMode: jmRow?.journal_mode ?? '',
      synchronous: syncRow?.synchronous ?? -1,
      foreignKeys: fkRow?.foreign_keys ?? -1,
    };
  }

  public getAppliedMigrations(): { version: number; name: string; appliedAt: string }[] {
    const rows = this.db
      .prepare('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC')
      .all() as { version: number; name: string; applied_at: string }[];
    return rows.map((row) => ({
      version: row.version,
      name: row.name,
      appliedAt: row.applied_at,
    }));
  }

  /**
   * Runs `fn` inside a synchronous write transaction (`BEGIN IMMEDIATE`) or
   * nested `SAVEPOINT` if already inside a transaction.
   */
  public transaction<T>(fn: () => T): T {
    if (this.db.isTransaction) {
      const spName = `sp_${++this.savepointCounter}`;
      this.db.exec(`SAVEPOINT ${spName}`);
      try {
        const result = fn();
        this.db.exec(`RELEASE SAVEPOINT ${spName}`);
        return result;
      } catch (err) {
        this.db.exec(`ROLLBACK TO SAVEPOINT ${spName}`);
        this.db.exec(`RELEASE SAVEPOINT ${spName}`);
        throw err;
      }
    }

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore if SQLite already auto-rolled back the transaction.
      }
      throw err;
    }
  }

  /**
   * Produces a WAL-consistent, integrity-checked snapshot file inside `backupsDir`
   * using SQLite `VACUUM INTO ?`. Rejects path separators, `..`, and overwrites.
   */
  public backupToDirectory(backupsDir: string, filename: string): BackupResult {
    const safeName = validateBackupFilename(filename);
    const resolvedDir = path.resolve(backupsDir);
    if (!existsSync(resolvedDir)) {
      mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
    }

    const targetPath = path.resolve(resolvedDir, safeName);
    if (path.dirname(targetPath) !== resolvedDir || path.basename(targetPath) !== safeName) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Backup target escapes configured backups directory',
        { field: 'filename' },
      );
    }

    if (existsSync(targetPath)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Backup file '${safeName}' already exists`,
        { field: 'filename' },
      );
    }

    this.db.prepare('VACUUM INTO ?').run(targetPath);
    restrictFilePermissions(targetPath);

    // Verify self-contained snapshot integrity in read-only mode.
    const verifyDb = new DatabaseSync(targetPath, { readOnly: true });
    let integrityOk: boolean;
    try {
      const row = verifyDb.prepare('PRAGMA integrity_check').get() as
        | { integrity_check?: string }
        | undefined;
      integrityOk = row?.integrity_check === 'ok';
    } finally {
      verifyDb.close();
    }

    if (!integrityOk) {
      throw new Error(`Backup snapshot '${targetPath}' failed SQLite integrity_check`);
    }

    const stat = statSync(targetPath);
    return {
      path: targetPath,
      filename: safeName,
      sizeBytes: stat.size,
      integrityOk,
    };
  }

  public close(): void {
    if (this.db.isOpen) {
      this.db.close();
    }
  }
}
