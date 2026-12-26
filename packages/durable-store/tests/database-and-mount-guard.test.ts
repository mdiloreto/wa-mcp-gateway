import { GatewayError, isGatewayError } from '@wa-mcp-gateway/core-contracts';
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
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
  parseDarwinMount,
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
  it.skipIf(process.platform === 'win32')('restricts new store directories and SQLite files to the owner', () => {
    const dir = makeTempDir('wa-ds-modes-');
    const dbPath = path.join(dir, 'data', 'broker.db');
    const blobsDir = path.join(dir, 'blobs');
    const backupsDir = path.join(dir, 'backups');
    const store = openDurableStore({ dbPath, blobsDir });
    try {
      const backup = store.backupToDirectory(backupsDir, 'snapshot.db');
      for (const directory of [path.dirname(dbPath), blobsDir, backupsDir]) {
        expect(statSync(directory).mode & 0o777).toBe(0o700);
      }
      for (const file of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, backup.path]) {
        expect(statSync(file).mode & 0o777).toBe(0o600);
      }
    } finally {
      store.close();
    }
  });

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
      expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(migrations[1]?.name).toBe('v2_agent_mesh_readiness');
      expect(migrations[2]?.name).toBe('v3_public_desktop_readiness');
      expect(migrations[3]?.name).toBe('v4_permission_hierarchy_and_passkey_stepup');
      expect(migrations[4]?.name).toBe('v5_stepup_factor_lockout_and_compat');
    } finally {
      store.close();
    }

    // Reopening applies migrations idempotently without error.
    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.database.getAppliedMigrations()).toHaveLength(9);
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
      'smbfs',
      'osxfuse',
      'macfuse',
      'afpfs',
      'webdav',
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

  it('parses macOS /sbin/mount output, allows apfs/hfs (including spaces in mount points), and rejects unsafe fstypes fail-closed', () => {
    const darwinMountOutput = [
      '/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)',
      'devfs on /dev (devfs, local, nobrowse)',
      '/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)',
      '/dev/disk4s2 on /Volumes/My Disk (apfs, local, nodev, nosuid, journaled)',
      '/dev/disk5s1 on /Volumes/Legacy (2026) (hfs, local, journaled)',
      '//alice@nas.local/share on /Volumes/Shared Drive (smbfs, nodev, nosuid, mounted by alice)',
      'macfuse@osxfuse0 on /Volumes/FUSE Mount (macfuse, nodev, nosuid, synchronous)',
      'osxfuse@osxfuse1 on /Volumes/Old FUSE (osxfuse, nodev, nosuid)',
      'afp://nas.local/vol on /Volumes/AFP Vol (afpfs, nodev, nosuid)',
      'https://dav.example/files on /Volumes/WebDAV Vol (webdav, nodev, nosuid)',
      'nas.local:/export/wa on /Volumes/NFS Vol (nfs, nodev, nosuid)',
      'virtiofs-tag on /Volumes/VM Share (virtiofs, local)',
    ].join('\n');

    const entries = parseDarwinMount(darwinMountOutput);
    expect(findMountForPath('/Volumes/My Disk/wa/broker.db', entries)).toEqual({
      source: '/dev/disk4s2',
      mountPoint: '/Volumes/My Disk',
      fstype: 'apfs',
    });
    expect(findMountForPath('/Volumes/Legacy (2026)/broker.db', entries)?.fstype).toBe('hfs');

    // Local apfs & hfs mounts succeed cleanly (including mount points with spaces).
    const apfsRootRes = verifyMountSafety('/System/Volumes/Data/wa/broker.db', {
      platform: 'darwin',
      readDarwinMount: () => darwinMountOutput,
      resolveRealPath: () => '/System/Volumes/Data/wa/broker.db',
    });
    expect(apfsRootRes.safe).toBe(true);
    expect(apfsRootRes.mountPoint).toBe('/System/Volumes/Data');
    expect(apfsRootRes.fstype).toBe('apfs');

    const spacedApfsRes = verifyMountSafety('/Volumes/My Disk/wa/broker.db', {
      platform: 'darwin',
      readDarwinMount: () => darwinMountOutput,
      resolveRealPath: () => '/Volumes/My Disk/wa/broker.db',
    });
    expect(spacedApfsRes.safe).toBe(true);
    expect(spacedApfsRes.mountPoint).toBe('/Volumes/My Disk');
    expect(spacedApfsRes.fstype).toBe('apfs');

    const hfsRes = verifyMountSafety('/Volumes/Legacy (2026)/broker.db', {
      platform: 'darwin',
      readDarwinMount: () => darwinMountOutput,
      resolveRealPath: () => '/Volumes/Legacy (2026)/broker.db',
    });
    expect(hfsRes.safe).toBe(true);
    expect(hfsRes.fstype).toBe('hfs');

    // Unsafe macOS network/FUSE/VM filesystems are rejected fail-closed.
    const unsafePaths: readonly [string, string][] = [
      ['/Volumes/Shared Drive/broker.db', 'smbfs'],
      ['/Volumes/FUSE Mount/broker.db', 'macfuse'],
      ['/Volumes/Old FUSE/broker.db', 'osxfuse'],
      ['/Volumes/AFP Vol/broker.db', 'afpfs'],
      ['/Volumes/WebDAV Vol/broker.db', 'webdav'],
      ['/Volumes/NFS Vol/broker.db', 'nfs'],
      ['/Volumes/VM Share/broker.db', 'virtiofs'],
    ];

    for (const [targetPath, expectedFstype] of unsafePaths) {
      try {
        verifyMountSafety(targetPath, {
          platform: 'darwin',
          readDarwinMount: () => darwinMountOutput,
          resolveRealPath: () => targetPath,
        });
        expect.unreachable(`Expected MountSafetyError for ${expectedFstype}`);
      } catch (err) {
        expect(err).toBeInstanceOf(MountSafetyError);
        expect((err as MountSafetyError).fstype).toBe(expectedFstype);
      }
    }

    // Execution failure of /sbin/mount fails closed.
    expect(() =>
      verifyMountSafety('/System/Volumes/Data/wa/broker.db', {
        platform: 'darwin',
        readDarwinMount: () => {
          throw new Error('ENOENT: /sbin/mount failed');
        },
        resolveRealPath: () => '/System/Volumes/Data/wa/broker.db',
      }),
    ).toThrow(MountSafetyError);

    // Empty/unmatched Darwin mount output fails closed.
    expect(() =>
      verifyMountSafety('/System/Volumes/Data/wa/broker.db', {
        platform: 'darwin',
        readDarwinMount: () => '',
        resolveRealPath: () => '/System/Volumes/Data/wa/broker.db',
      }),
    ).toThrow(MountSafetyError);

    // Explicit readMountInfo keeps Linux mountinfo compatibility even on platform === 'darwin'.
    const compatRes = verifyMountSafety('/var/lib/wa/broker.db', {
      platform: 'darwin',
      readMountInfo: () => '22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n',
      resolveRealPath: () => '/var/lib/wa/broker.db',
    });
    expect(compatRes.safe).toBe(true);
    expect(compatRes.fstype).toBe('ext4');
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
