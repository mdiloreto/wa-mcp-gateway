import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';

export const DEFAULT_SECRETS_DIR = './secrets';
export const DEFAULT_SLOT_SECRET_COUNT = 3;
export const MIN_SLOT_SECRET_COUNT = 1;
export const MAX_SLOT_SECRET_COUNT = 32;
export const SLOT_SECRET_RANDOM_BYTES = 32;

export type SecretSlotStatus = 'created' | 'rotated' | 'preserved';

export interface SecretSlotResult {
  readonly slot: number;
  readonly fileName: string;
  readonly path: string;
  readonly status: SecretSlotStatus;
  readonly mode: string;
}

export interface SecretInitWarning {
  readonly code: string;
  readonly file: string;
  readonly message: string;
}

export interface SecretInitResult {
  readonly dir: string;
  readonly slots: number;
  readonly force: boolean;
  readonly platform: NodeJS.Platform;
  readonly files: readonly SecretSlotResult[];
  readonly warnings: readonly SecretInitWarning[];
}

export interface SecretInitOptions {
  readonly dir?: string;
  readonly slots?: number;
  readonly force?: boolean;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly platform?: NodeJS.Platform;
  readonly runIcacls?: (args: readonly string[]) => void;
  readonly windowsUser?: string;
}

function defaultRunIcacls(args: readonly string[]): void {
  execFileSync('icacls', args, {
    stdio: 'pipe',
    windowsHide: true,
  });
}

function resolveWindowsUser(options: SecretInitOptions): string {
  if (options.windowsUser !== undefined) {
    return options.windowsUser.trim();
  }
  const envUser = options.env?.USERNAME?.trim();
  if (envUser !== undefined && envUser.length > 0) {
    return envUser;
  }
  try {
    return os.userInfo().username.trim();
  } catch {
    return '';
  }
}

function applyWindowsFilePermissions(
  filePath: string,
  windowsUser: string,
  runIcacls: (args: readonly string[]) => void,
  warnings: SecretInitWarning[],
): void {
  fs.chmodSync(filePath, 0o444);

  if (windowsUser.length === 0) {
    warnings.push({
      code: 'WINDOWS_ACL_USER_UNRESOLVED',
      file: filePath,
      message:
        'Could not determine current Windows user for icacls restriction; verify owner-only ACLs manually',
    });
    return;
  }

  try {
    runIcacls([filePath, '/inheritance:r', '/grant:r', `${windowsUser}:(R)`]);
  } catch {
    warnings.push({
      code: 'WINDOWS_ACL_RESTRICT_FAILED',
      file: filePath,
      message:
        'icacls failed to restrict Windows ACL to current user; verify owner-only permissions manually',
    });
  }
}

function prepareWindowsTargetForOverwrite(
  filePath: string,
  windowsUser: string,
  runIcacls: (args: readonly string[]) => void,
): void {
  if (windowsUser.length > 0) {
    try {
      runIcacls([filePath, '/grant:r', `${windowsUser}:(F)`]);
    } catch {
      // Best effort; chmod below may still unlock the read-only attribute.
    }
  }
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Best effort; rename will surface any remaining permission error.
  }
}

function lstatIfExists(filePath: string): fs.Stats | null {
  try {
    return fs.lstatSync(filePath);
  } catch (err) {
    if (
      typeof err === 'object' &&
      err !== null &&
      'code' in err &&
      (err as { code?: unknown }).code === 'ENOENT'
    ) {
      return null;
    }
    throw err;
  }
}

/**
 * Atomically initializes per-slot 32-byte random hex secret files (`slot-1.secret` .. `slot-N.secret`).
 * Never returns or logs secret bytes.
 */
export function initSlotSecrets(options: SecretInitOptions = {}): SecretInitResult {
  const envDir = options.env?.WA_SECRETS_DIR?.trim();
  const rawDir =
    options.dir !== undefined
      ? options.dir.trim()
      : envDir !== undefined && envDir.length > 0
        ? envDir
        : DEFAULT_SECRETS_DIR;

  if (rawDir.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Flag --dir must be a non-empty path', {
      field: 'dir',
    });
  }

  const slots = options.slots ?? DEFAULT_SLOT_SECRET_COUNT;
  if (
    !Number.isInteger(slots) ||
    slots < MIN_SLOT_SECRET_COUNT ||
    slots > MAX_SLOT_SECRET_COUNT
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Flag --slots must be an integer between ${MIN_SLOT_SECRET_COUNT} and ${MAX_SLOT_SECRET_COUNT}`,
      { field: 'slots', min: MIN_SLOT_SECRET_COUNT, max: MAX_SLOT_SECRET_COUNT },
    );
  }

  const force = options.force ?? false;
  const platform = options.platform ?? process.platform;
  const runIcacls = options.runIcacls ?? defaultRunIcacls;
  const windowsUser = platform === 'win32' ? resolveWindowsUser(options) : '';
  const resolvedDir = path.resolve(rawDir);

  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
  const dirStat = fs.statSync(resolvedDir);
  if (!dirStat.isDirectory()) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Secrets target path '${resolvedDir}' is not a directory`,
      { field: 'dir' },
    );
  }
  if (platform !== 'win32') {
    fs.chmodSync(resolvedDir, 0o700);
  }

  const files: SecretSlotResult[] = [];
  const warnings: SecretInitWarning[] = [];
  const modeLabel = platform === 'win32' ? 'readonly' : '0400';

  for (let slot = 1; slot <= slots; slot += 1) {
    const fileName = `slot-${slot}.secret`;
    const filePath = path.join(resolvedDir, fileName);
    const existingStat = lstatIfExists(filePath);

    if (existingStat !== null) {
      if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Refusing to manage non-regular file at '${filePath}'`,
          { field: 'dir', file: fileName },
        );
      }

      if (!force) {
        if (platform !== 'win32') {
          fs.chmodSync(filePath, 0o400);
        } else {
          applyWindowsFilePermissions(filePath, windowsUser, runIcacls, warnings);
        }
        files.push({
          slot,
          fileName,
          path: filePath,
          status: 'preserved',
          mode: modeLabel,
        });
        continue;
      }
    }

    const secretHex = randomBytes(SLOT_SECRET_RANDOM_BYTES).toString('hex');
    const tmpPath = path.join(
      resolvedDir,
      `.${fileName}.tmp.${process.pid}.${randomBytes(6).toString('hex')}`,
    );

    try {
      fs.writeFileSync(tmpPath, secretHex, {
        mode: 0o600,
        flag: 'wx',
        encoding: 'utf8',
      });

      if (platform !== 'win32') {
        fs.chmodSync(tmpPath, 0o400);
        fs.renameSync(tmpPath, filePath);
        fs.chmodSync(filePath, 0o400);
      } else {
        if (existingStat !== null) {
          prepareWindowsTargetForOverwrite(filePath, windowsUser, runIcacls);
        }
        fs.renameSync(tmpPath, filePath);
        applyWindowsFilePermissions(filePath, windowsUser, runIcacls, warnings);
      }
    } catch (err) {
      fs.rmSync(tmpPath, { force: true });
      throw err;
    }

    files.push({
      slot,
      fileName,
      path: filePath,
      status: existingStat !== null ? 'rotated' : 'created',
      mode: modeLabel,
    });
  }

  return {
    dir: resolvedDir,
    slots,
    force,
    platform,
    files,
    warnings,
  };
}
