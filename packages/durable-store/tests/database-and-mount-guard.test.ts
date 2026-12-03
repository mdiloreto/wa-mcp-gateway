import { GatewayError, isGatewayError } from '@wa-mcp-gateway/core-contracts';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DurableSqliteDatabase,
  MountSafetyError,
  findMountForPath,
  installSqliteWarningFilter,
  isSqliteExperimentalWarning,
  isWalUnsafeFstype,
  openDurableStore,
  parseMountInfo,
  uninstallSqliteWarningFilter,
  validateBackupFilename,
  verifyMountSafety,
} from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  uninstallSqliteWarningFilter();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('DurableSqliteDatabase pragmas, warning filter, mount guard, and backups', () => {
  it('initializes local SQLite DB with WAL, synchronous=FULL, foreign_keys=ON, and versioned migrations', () => {
    const dir = makeTempDir('wa-ds-init-');
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    const store = openDurableStore({ dbPath, blobsDir, timeoutMs: 3000 });
    try {
      const pragmas = store.getPragmaStatus();
      expect(pragmas.journalMode.toLowerCase()).toBe('wal');
      expect(pragmas.synchronous).toBe(2);
      expect(pragmas.foreignKeys).toBe(1);

      const migrations = store.database.getAppliedMigrations();
      expect(migrations.length).toBeGreaterThanOrEqual(1);
      expect(migrations[0]?.version).toBe(1);
    } finally {
      store.close();
    }

    // Reopening applies migrations idempotently without error.
    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.database.getAppliedMigrations()).toHaveLength(1);
    } finally {
      reopened.close();
    }
  });

  it('rejects non-positive constructor timeoutMs', () => {
    const dir = makeTempDir('wa-ds-timeout-');
    expect(
      () => new DurableSqliteDatabase({ dbPath: path.join(dir, 'b.db'), timeoutMs: 0 }),
    ).toThrow(GatewayError);
    expect(
      () => new DurableSqliteDatabase({ dbPath: path.join(dir, 'b.db'), timeoutMs: -10 }),
    ).toThrow(GatewayError);
  });

  it('filters ONLY node:sqlite ExperimentalWarning and preserves all other warnings', () => {
    expect(
      isSqliteExperimentalWarning(
        'SQLite is an experimental feature and might change at any time',
        'ExperimentalWarning',
      ),
    ).toBe(true);
    expect(
      isSqliteExperimentalWarning('node:sqlite warning', { type: 'ExperimentalWarning' }),
    ).toBe(true);
    expect(
      isSqliteExperimentalWarning('Some other experimental feature', 'ExperimentalWarning'),
    ).toBe(false);
    expect(
      isSqliteExperimentalWarning(
        'SQLite is an experimental feature',
        'DeprecationWarning',
      ),
    ).toBe(false);

    const emitted: string[] = [];
    const spy = vi.spyOn(process, 'emitWarning').mockImplementation((warning: string | Error) => {
      emitted.push(typeof warning === 'string' ? warning : warning.message);
    });

    try {
      installSqliteWarningFilter();
      process.emitWarning(
        'SQLite is an experimental feature and might change at any time',
        'ExperimentalWarning',
      );
      process.emitWarning('Other experimental feature warning', 'ExperimentalWarning');
      process.emitWarning('SQLite deprecation warning', 'DeprecationWarning');

      expect(emitted).toEqual([
        'Other experimental feature warning',
        'SQLite deprecation warning',
      ]);
    } finally {
      uninstallSqliteWarningFilter();
      spy.mockRestore();
    }
  });

  it('rejects every WAL-unsafe filesystem type via injected /proc/self/mountinfo before opening SQLite', () => {
    const unsafeTypes = [
      'virtiofs',
      '9p',
      'fuse',
      'fuse.sshfs',
      'fuse.osxfs',
      'nfs',
      'nfs4',
      'cifs',
      'smb3',
      'fakeowner',
      'grpcfuse',
    ];

    for (const fstype of unsafeTypes) {
      expect(isWalUnsafeFstype(fstype)).toBe(true);

      const dir = makeTempDir('wa-ds-mount-deny-');
      const dbPath = path.join(dir, 'should-not-open.db');
      const mountInfo = [
        '22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw',
        `89 22 0:45 / /mnt/data rw,relatime shared:2 - ${fstype} share rw`,
      ].join('\n');

      expect(() => {
        new DurableSqliteDatabase({
          dbPath,
          mountGuard: {
            readMountInfo: () => mountInfo,
            resolveRealPath: () => '/mnt/data/broker.db',
          },
        });
      }).toThrow(MountSafetyError);

      // Verify startup aborted BEFORE SQLite created the database file.
      expect(existsSync(dbPath)).toBe(false);
    }
  });

  it('accepts local ext4, xfs, and overlayfs mounts and resolves longest mount prefix + octal escapes', () => {
    const mountInfo = [
      '22 1 8:1 / / rw,relatime - overlay overlay rw',
      '40 22 0:40 / /mnt/unsafe rw - virtiofs hostshare rw',
      '41 40 8:2 / /mnt/unsafe/local\\040vol rw - ext4 /dev/sdb1 rw',
      '42 22 8:3 / /var/lib/wa rw - xfs /dev/sdc1 rw',
    ].join('\n');

    const entries = parseMountInfo(mountInfo);
    expect(findMountForPath('/mnt/unsafe/local vol/broker.db', entries)?.fstype).toBe('ext4');
    expect(findMountForPath('/var/lib/wa/broker.db', entries)?.fstype).toBe('xfs');
    expect(findMountForPath('/etc/app/broker.db', entries)?.fstype).toBe('overlay');

    const ext4Res = verifyMountSafety('/mnt/unsafe/local vol/broker.db', {
      readMountInfo: () => mountInfo,
      resolveRealPath: () => '/mnt/unsafe/local vol/broker.db',
    });
    expect(ext4Res.safe).toBe(true);
    expect(ext4Res.fstype).toBe('ext4');

    const xfsRes = verifyMountSafety('/var/lib/wa/broker.db', {
      readMountInfo: () => mountInfo,
      resolveRealPath: () => '/var/lib/wa/broker.db',
    });
    expect(xfsRes.safe).toBe(true);
    expect(xfsRes.fstype).toBe('xfs');

    // Sibling directly under /mnt/unsafe still hits virtiofs and fails closed.
    expect(() =>
      verifyMountSafety('/mnt/unsafe/other/broker.db', {
        readMountInfo: () => mountInfo,
        resolveRealPath: () => '/mnt/unsafe/other/broker.db',
      }),
    ).toThrow(MountSafetyError);
  });

  it('executes WAL-consistent VACUUM INTO backups and rejects traversal/path filenames', () => {
    const dir = makeTempDir('wa-ds-backup-');
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');
    const backupsDir = path.join(dir, 'backups');

    const store = openDurableStore({ dbPath, blobsDir });
    try {
      store.accounts.create({
        id: 'acc_main',
        displayName: 'Personal',
        slotId: 'slot-1',
      });

      const invalidNames = [
        '../escape.db',
        '/tmp/abs.db',
        'nested/snap.db',
        'sub\\snap.db',
        '..',
        '.',
        '',
        'a..b.db',
      ];
      for (const bad of invalidNames) {
        expect(() => validateBackupFilename(bad)).toThrow(GatewayError);
        try {
          store.backupToDirectory(backupsDir, bad);
          expect.unreachable('Should have rejected invalid backup filename');
        } catch (err) {
          expect(isGatewayError(err)).toBe(true);
          if (isGatewayError(err)) {
            expect(err.code).toBe('ERR_VALIDATION');
          }
        }
      }

      const result = store.backupToDirectory(backupsDir, 'snap-2026.db');
      expect(result.integrityOk).toBe(true);
      expect(result.filename).toBe('snap-2026.db');
      expect(result.path).toBe(path.join(backupsDir, 'snap-2026.db'));
      expect(result.sizeBytes).toBeGreaterThan(0);

      // Re-using same filename refuses overwrite.
      expect(() => store.backupToDirectory(backupsDir, 'snap-2026.db')).toThrow(GatewayError);

      // Open the backup snapshot directly and verify committed data exists cleanly.
      const snapDb = new DatabaseSync(result.path, { readOnly: true });
      try {
        const account = snapDb
          .prepare('SELECT id, slot_id FROM accounts WHERE id = ?')
          .get('acc_main') as { id: string; slot_id: string } | undefined;
        expect(account).toEqual({ id: 'acc_main', slot_id: 'slot-1' });
      } finally {
        snapDb.close();
      }
    } finally {
      store.close();
    }
  });
});
