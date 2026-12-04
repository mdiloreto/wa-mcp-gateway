import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';

export interface MountEntry {
  readonly mountPoint: string;
  readonly fstype: string;
  readonly source: string;
}

export interface MountGuardOptions {
  readonly platform?: NodeJS.Platform;
  readonly readMountInfo?: () => string;
  readonly readDarwinMount?: () => string;
  readonly resolveRealPath?: (targetPath: string) => string;
}

export interface MountSafetyResult {
  readonly safe: true;
  readonly resolvedPath: string;
  readonly mountPoint: string | null;
  readonly fstype: string | null;
}

export class MountSafetyError extends Error {
  public readonly dbPath: string;
  public readonly resolvedPath: string;
  public readonly mountPoint: string | null;
  public readonly fstype: string | null;

  public constructor(
    message: string,
    details: {
      readonly dbPath: string;
      readonly resolvedPath: string;
      readonly mountPoint: string | null;
      readonly fstype: string | null;
    },
  ) {
    super(message);
    this.name = 'MountSafetyError';
    this.dbPath = details.dbPath;
    this.resolvedPath = details.resolvedPath;
    this.mountPoint = details.mountPoint;
    this.fstype = details.fstype;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const EXACT_UNSAFE_FSTYPES = new Set([
  'virtiofs',
  '9p',
  'cifs',
  'smb3',
  'smbfs',
  'osxfuse',
  'macfuse',
  'afpfs',
  'webdav',
  'fakeowner',
  'grpcfuse',
]);

/**
 * Returns true if the given filesystem type is WAL-unsafe for SQLite.
 * Denylist: virtiofs, 9p, fuse, fuse.*, nfs*, cifs, smb3, smbfs, osxfuse, macfuse,
 * afpfs, webdav, fakeowner, grpcfuse.
 */
export function isWalUnsafeFstype(fstype: string): boolean {
  const normalized = fstype.trim().toLowerCase();
  if (normalized.length === 0) {
    return true;
  }
  if (EXACT_UNSAFE_FSTYPES.has(normalized)) {
    return true;
  }
  if (normalized === 'fuse' || normalized.startsWith('fuse.')) {
    return true;
  }
  if (normalized.startsWith('nfs')) {
    return true;
  }
  return false;
}

function unescapeMountInfoField(raw: string): string {
  return raw.replace(/\\([0-7]{3})/g, (_match, octal: string) =>
    String.fromCharCode(Number.parseInt(octal, 8)),
  );
}

function normalizePosixPath(p: string): string {
  const normalized = path.posix.normalize(p);
  if (normalized.length > 1 && normalized.endsWith('/')) {
    return normalized.slice(0, -1);
  }
  return normalized;
}

/**
 * Parses `/proc/self/mountinfo` entries.
 * Format (man 5 proc):
 *   mountID parentID major:minor root mountPoint mountOptions [optionalFields...] - fstype mountSource superOptions
 */
export function parseMountInfo(content: string): MountEntry[] {
  const entries: MountEntry[] = [];
  const lines = content.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }

    const fields = trimmed.split(' ');
    if (fields.length < 10) {
      continue;
    }

    const separatorIndex = fields.indexOf('-', 6);
    if (separatorIndex === -1 || separatorIndex + 2 >= fields.length) {
      continue;
    }

    const rawMountPoint = fields[4];
    const rawFstype = fields[separatorIndex + 1];
    const rawSource = fields[separatorIndex + 2];

    if (rawMountPoint === undefined || rawFstype === undefined || rawSource === undefined) {
      continue;
    }

    entries.push({
      mountPoint: normalizePosixPath(unescapeMountInfoField(rawMountPoint)),
      fstype: rawFstype,
      source: unescapeMountInfoField(rawSource),
    });
  }

  return entries;
}

const DARWIN_MOUNT_LINE_REGEX = /^(.+?) on (\/.*) \(([^,()]+)(?:,[^()]*)?\)$/;

/**
 * Parses macOS `/sbin/mount` output lines of the form:
 *   `<source> on <mountPoint> (<fstype>, <flags...>)`
 * Handles mount points containing spaces or parentheses by anchoring on the
 * final `(<fstype>...)` parenthesized options group.
 */
export function parseDarwinMount(content: string): MountEntry[] {
  const entries: MountEntry[] = [];
  const lines = content.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }

    const match = DARWIN_MOUNT_LINE_REGEX.exec(trimmed);
    if (match === null) {
      continue;
    }

    const rawSource = match[1];
    const rawMountPoint = match[2];
    const rawFstype = match[3];
    if (rawSource === undefined || rawMountPoint === undefined || rawFstype === undefined) {
      continue;
    }

    const fstype = rawFstype.trim();
    if (fstype.length === 0) {
      continue;
    }

    entries.push({
      mountPoint: normalizePosixPath(rawMountPoint),
      fstype,
      source: rawSource.trim(),
    });
  }

  return entries;
}

export function findMountForPath(
  targetPath: string,
  entries: readonly MountEntry[],
): MountEntry | undefined {
  const normalizedTarget = normalizePosixPath(targetPath);
  let bestMatch: MountEntry | undefined;

  for (const entry of entries) {
    const mp = entry.mountPoint;
    const matches =
      mp === '/' ||
      normalizedTarget === mp ||
      normalizedTarget.startsWith(`${mp}/`);

    if (!matches) {
      continue;
    }

    // Prefer the longest matching mountPoint; on equal length, later lines shadow earlier mounts.
    if (bestMatch === undefined || mp.length >= bestMatch.mountPoint.length) {
      bestMatch = entry;
    }
  }

  return bestMatch;
}

function resolveWithExistingAncestor(targetPath: string): string {
  const absolutePath = path.resolve(targetPath);
  const tailSegments: string[] = [];
  let cursor = absolutePath;

  while (!existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return absolutePath;
    }
    tailSegments.unshift(path.basename(cursor));
    cursor = parent;
  }

  const realBase = realpathSync(cursor);
  return tailSegments.length === 0 ? realBase : path.join(realBase, ...tailSegments);
}

export function verifyMountSafety(
  dbPath: string,
  options?: MountGuardOptions,
): MountSafetyResult {
  if (dbPath === ':memory:') {
    return {
      safe: true,
      resolvedPath: ':memory:',
      mountPoint: null,
      fstype: null,
    };
  }

  const resolvedPath = options?.resolveRealPath
    ? normalizePosixPath(options.resolveRealPath(dbPath))
    : normalizePosixPath(resolveWithExistingAncestor(dbPath));

  const platform = options?.platform ?? process.platform;
  const useDarwin =
    options?.readMountInfo === undefined &&
    (platform === 'darwin' || options?.readDarwinMount !== undefined);

  let entries: MountEntry[];
  let sourceLabel: string;

  if (useDarwin) {
    sourceLabel = '/sbin/mount';
    let darwinMountText: string;
    try {
      darwinMountText = options?.readDarwinMount
        ? options.readDarwinMount()
        : execFileSync('/sbin/mount', [], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
          });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new MountSafetyError(
        `Failed to execute /sbin/mount to verify WAL filesystem safety for '${dbPath}': ${detail}`,
        {
          dbPath,
          resolvedPath,
          mountPoint: null,
          fstype: null,
        },
      );
    }
    entries = parseDarwinMount(darwinMountText);
  } else {
    sourceLabel = '/proc/self/mountinfo';
    let mountInfoText: string;
    try {
      mountInfoText = options?.readMountInfo
        ? options.readMountInfo()
        : readFileSync('/proc/self/mountinfo', 'utf8');
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new MountSafetyError(
        `Failed to read /proc/self/mountinfo to verify WAL filesystem safety for '${dbPath}': ${detail}`,
        {
          dbPath,
          resolvedPath,
          mountPoint: null,
          fstype: null,
        },
      );
    }
    entries = parseMountInfo(mountInfoText);
  }

  const matched = findMountForPath(resolvedPath, entries);

  if (matched === undefined) {
    throw new MountSafetyError(
      `Unable to determine mount entry in ${sourceLabel} for database path '${resolvedPath}'`,
      {
        dbPath,
        resolvedPath,
        mountPoint: null,
        fstype: null,
      },
    );
  }

  if (isWalUnsafeFstype(matched.fstype)) {
    throw new MountSafetyError(
      `Refusing to open SQLite WAL database '${dbPath}' (resolved '${resolvedPath}'): filesystem type '${matched.fstype}' mounted at '${matched.mountPoint}' is on the WAL-unsafe denylist`,
      {
        dbPath,
        resolvedPath,
        mountPoint: matched.mountPoint,
        fstype: matched.fstype,
      },
    );
  }

  return {
    safe: true,
    resolvedPath,
    mountPoint: matched.mountPoint,
    fstype: matched.fstype,
  };
}
