import { randomBytes } from 'node:crypto';
import {
  constants as fsConstants,
  type MakeDirectoryOptions,
  type RmOptions,
  type Stats,
} from 'node:fs';
import {
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  unlink,
  type FileHandle,
} from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';

export interface AtomicFileHandle {
  writeFile(data: string | Uint8Array): Promise<void>;
  sync(): Promise<void>;
  close(): Promise<void>;
}

export interface AtomicFsOps {
  mkdir(path: string, options?: MakeDirectoryOptions): Promise<string | undefined>;
  open(path: string, flags: string | number, mode?: number): Promise<AtomicFileHandle>;
  readFile(path: string, encoding: 'utf8'): Promise<string>;
  readdir(path: string): Promise<string[]>;
  rename(oldPath: string, newPath: string): Promise<void>;
  unlink(path: string): Promise<void>;
  rm(path: string, options?: RmOptions): Promise<void>;
  stat(path: string): Promise<Stats>;
  fsyncDir(dirPath: string): Promise<void>;
}

async function defaultFsyncDir(dirPath: string): Promise<void> {
  const dirHandle: FileHandle = await open(dirPath, fsConstants.O_RDONLY);
  try {
    await dirHandle.sync();
  } finally {
    await dirHandle.close();
  }
}

export const defaultAtomicFsOps: AtomicFsOps = {
  mkdir: (path, options) => mkdir(path, options),
  open: async (path, flags, mode) => {
    const handle = await open(path, flags, mode);
    return {
      writeFile: (data) => handle.writeFile(data),
      sync: () => handle.sync(),
      close: () => handle.close(),
    };
  },
  readFile: (path, encoding) => readFile(path, encoding),
  readdir: (path) => readdir(path),
  rename: (oldPath, newPath) => rename(oldPath, newPath),
  unlink: (path) => unlink(path),
  rm: (path, options) => rm(path, options),
  stat: (path) => stat(path),
  fsyncDir: defaultFsyncDir,
};

export function isEnoent(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: unknown }).code === 'ENOENT'
  );
}

/**
 * Durably writes a file using:
 * 1. Create temp file in the same parent directory (mode 0600)
 * 2. Write payload + fsync(fd)
 * 3. Atomic POSIX rename(tmp, target)
 * 4. fsync(parentDir)
 */
export async function atomicWriteFile(
  filePath: string,
  data: string | Uint8Array,
  fsOps: AtomicFsOps = defaultAtomicFsOps,
): Promise<void> {
  const parentDir = dirname(filePath);
  await fsOps.mkdir(parentDir, { recursive: true, mode: 0o700 });

  const suffix = randomBytes(8).toString('hex');
  const tmpPath = join(parentDir, `.${basename(filePath)}.${process.pid}.${suffix}.tmp`);

  let handle: AtomicFileHandle | undefined;
  let renamed = false;
  try {
    handle = await fsOps.open(tmpPath, 'wx', 0o600);
    await handle.writeFile(data);
    await handle.sync();
    await handle.close();
    handle = undefined;

    await fsOps.rename(tmpPath, filePath);
    renamed = true;
    await fsOps.fsyncDir(parentDir);
  } catch (error) {
    if (handle !== undefined) {
      try {
        await handle.close();
      } catch {
        // Best-effort close on error path
      }
    }
    if (!renamed) {
      try {
        await fsOps.unlink(tmpPath);
      } catch {
        // Best-effort temp cleanup
      }
    }
    throw error;
  }
}

export async function atomicRemoveFile(
  filePath: string,
  fsOps: AtomicFsOps = defaultAtomicFsOps,
): Promise<boolean> {
  try {
    await fsOps.unlink(filePath);
  } catch (error) {
    if (isEnoent(error)) {
      return false;
    }
    throw error;
  }
  await fsOps.fsyncDir(dirname(filePath));
  return true;
}
