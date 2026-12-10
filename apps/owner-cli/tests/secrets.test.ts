import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  initSlotSecrets,
  runOwnerCli,
  type SecretInitResult,
} from '../src/index.js';

const HEX_64_REGEX = /^[0-9a-f]{64}$/;

describe('wa-owner secrets init', () => {
  const tempDirs: string[] = [];

  function makeTempDir(prefix = 'wa-owner-secrets-test-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  async function execSecretsCli(
    args: readonly string[],
    env: Readonly<Record<string, string | undefined>> = {},
  ): Promise<{
    readonly exitCode: number;
    readonly data: unknown;
    readonly stdout: string;
    readonly stderr: string;
  }> {
    const outChunks: string[] = [];
    const errChunks: string[] = [];
    const res = await runOwnerCli(args, {
      stdout: (text) => outChunks.push(text),
      stderr: (text) => errChunks.push(text),
      env,
    });
    return {
      exitCode: res.exitCode,
      data: res.data,
      stdout: outChunks.join(''),
      stderr: errChunks.join(''),
    };
  }

  it('generates 3 distinct 64-hex slot secrets by default with 0700 dir and 0400 files without leaking secrets', async () => {
    const root = makeTempDir();
    const secretsDir = path.join(root, 'secrets');

    const res = await execSecretsCli(['secrets', 'init', '--dir', secretsDir]);
    expect(res.exitCode).toBe(0);
    expect(res.stderr).toBe('');

    const dirMode = fs.statSync(secretsDir).mode & 0o777;
    expect(dirMode).toBe(0o700);

    const seen = new Set<string>();
    for (let i = 1; i <= 3; i += 1) {
      const filePath = path.join(secretsDir, `slot-${i}.secret`);
      expect(fs.existsSync(filePath)).toBe(true);
      const fileMode = fs.statSync(filePath).mode & 0o777;
      expect(fileMode).toBe(0o400);

      const content = fs.readFileSync(filePath, 'utf8');
      expect(content).toMatch(HEX_64_REGEX);
      expect(seen.has(content)).toBe(false);
      seen.add(content);

      // Secret material must never appear in stdout or stderr.
      expect(res.stdout).not.toContain(content);
      expect(res.stdout).not.toContain(content.slice(0, 16));
      expect(res.stderr).not.toContain(content);
    }

    // No temp files left behind
    const entries = fs.readdirSync(secretsDir).sort();
    expect(entries).toEqual(['slot-1.secret', 'slot-2.secret', 'slot-3.secret']);
  });

  it('preserves existing secret content by default and enforces 0400 permissions, while creating additional slots', async () => {
    const root = makeTempDir();
    const secretsDir = path.join(root, 'secrets');

    const first = await execSecretsCli(['secrets', 'init', '--dir', secretsDir, '--slots', '2', '--json']);
    expect(first.exitCode).toBe(0);
    const firstJson = JSON.parse(first.stdout) as SecretInitResult;
    expect(firstJson.files.map((f) => f.status)).toEqual(['created', 'created']);

    const slot1Path = path.join(secretsDir, 'slot-1.secret');
    const slot2Path = path.join(secretsDir, 'slot-2.secret');
    const orig1 = fs.readFileSync(slot1Path, 'utf8');
    const orig2 = fs.readFileSync(slot2Path, 'utf8');

    // Loosen permissions on slot-1 and dir to verify enforcement on re-run
    fs.chmodSync(slot1Path, 0o644);
    fs.chmodSync(secretsDir, 0o755);

    const second = await execSecretsCli([
      'secrets',
      'init',
      '--dir',
      secretsDir,
      '--slots',
      '3',
      '--json',
    ]);
    expect(second.exitCode).toBe(0);
    expect(second.stderr).toBe('');

    const secondJson = JSON.parse(second.stdout) as SecretInitResult;
    expect(secondJson.files.map((f) => f.status)).toEqual(['preserved', 'preserved', 'created']);

    // Existing contents preserved verbatim
    expect(fs.readFileSync(slot1Path, 'utf8')).toBe(orig1);
    expect(fs.readFileSync(slot2Path, 'utf8')).toBe(orig2);

    // Permissions re-tightened
    expect(fs.statSync(secretsDir).mode & 0o777).toBe(0o700);
    expect(fs.statSync(slot1Path).mode & 0o777).toBe(0o400);
    expect(fs.statSync(slot2Path).mode & 0o777).toBe(0o400);

    const slot3Path = path.join(secretsDir, 'slot-3.secret');
    const val3 = fs.readFileSync(slot3Path, 'utf8');
    expect(val3).toMatch(HEX_64_REGEX);
    expect(fs.statSync(slot3Path).mode & 0o777).toBe(0o400);

    // --json output must never leak any secret bytes
    for (const secret of [orig1, orig2, val3]) {
      expect(second.stdout).not.toContain(secret);
      expect(second.stdout).not.toContain(secret.slice(0, 16));
      expect(second.stdout).not.toContain(secret.slice(-16));
    }
  });

  it('rotates existing 0400 secrets only when --force is passed and leaves no temp files', async () => {
    const root = makeTempDir();
    const secretsDir = path.join(root, 'secrets');

    const initRes = await execSecretsCli(['secrets', 'init', '--dir', secretsDir, '--slots', '2', '--json']);
    expect(initRes.exitCode).toBe(0);

    const before1 = fs.readFileSync(path.join(secretsDir, 'slot-1.secret'), 'utf8');
    const before2 = fs.readFileSync(path.join(secretsDir, 'slot-2.secret'), 'utf8');

    const rotateRes = await execSecretsCli([
      'secrets',
      'init',
      '--dir',
      secretsDir,
      '--slots',
      '2',
      '--force',
      '--json',
    ]);
    expect(rotateRes.exitCode).toBe(0);
    expect(rotateRes.stderr).toBe('');

    const rotateJson = JSON.parse(rotateRes.stdout) as SecretInitResult;
    expect(rotateJson.force).toBe(true);
    expect(rotateJson.files.map((f) => f.status)).toEqual(['rotated', 'rotated']);

    const after1 = fs.readFileSync(path.join(secretsDir, 'slot-1.secret'), 'utf8');
    const after2 = fs.readFileSync(path.join(secretsDir, 'slot-2.secret'), 'utf8');
    expect(after1).toMatch(HEX_64_REGEX);
    expect(after2).toMatch(HEX_64_REGEX);
    expect(after1).not.toBe(before1);
    expect(after2).not.toBe(before2);
    expect(after1).not.toBe(after2);

    expect(fs.statSync(path.join(secretsDir, 'slot-1.secret')).mode & 0o777).toBe(0o400);
    expect(fs.statSync(path.join(secretsDir, 'slot-2.secret')).mode & 0o777).toBe(0o400);
    expect(fs.readdirSync(secretsDir).sort()).toEqual(['slot-1.secret', 'slot-2.secret']);

    for (const secret of [before1, before2, after1, after2]) {
      expect(rotateRes.stdout).not.toContain(secret);
      expect(rotateRes.stderr).not.toContain(secret);
    }
  });

  it('rejects invalid --slots values, empty --dir, symlink targets, and unknown subcommands', async () => {
    const root = makeTempDir();
    const secretsDir = path.join(root, 'secrets');

    for (const badSlots of ['0', '-1', '33', '2.5', 'abc', '3x']) {
      const res = await execSecretsCli([
        'secrets',
        'init',
        '--dir',
        secretsDir,
        '--slots',
        badSlots,
        '--json',
      ]);
      expect(res.exitCode).toBe(1);
      const parsed = JSON.parse(res.stdout) as { error: { code: string } };
      expect(parsed.error.code).toBe('ERR_VALIDATION');
    }

    const emptyDirRes = await execSecretsCli(['secrets', 'init', '--dir', '   ', '--json']);
    expect(emptyDirRes.exitCode).toBe(1);

    const badSubRes = await execSecretsCli(['secrets', 'rotate', '--json']);
    expect(badSubRes.exitCode).toBe(1);

    // Refuse symlink at slot-1.secret
    fs.mkdirSync(secretsDir, { recursive: true });
    const dummyTarget = path.join(root, 'target.txt');
    fs.writeFileSync(dummyTarget, 'do-not-touch');
    fs.symlinkSync(dummyTarget, path.join(secretsDir, 'slot-1.secret'));

    const symRes = await execSecretsCli(['secrets', 'init', '--dir', secretsDir, '--slots', '1', '--json']);
    expect(symRes.exitCode).toBe(1);
  });

  it('honors WA_SECRETS_DIR when --dir is omitted and supports max 32 slots', async () => {
    const root = makeTempDir();
    const envDir = path.join(root, 'env-secrets');

    const res = await execSecretsCli(['secrets', 'init', '--slots', '32', '--json'], {
      WA_SECRETS_DIR: envDir,
    });
    expect(res.exitCode).toBe(0);
    const parsed = JSON.parse(res.stdout) as SecretInitResult;
    expect(parsed.dir).toBe(path.resolve(envDir));
    expect(parsed.files).toHaveLength(32);
    expect(fs.existsSync(path.join(envDir, 'slot-32.secret'))).toBe(true);
  });

  it('applies Windows read-only + icacls user restriction and emits structured warning without secret leakage on icacls failure', () => {
    const root = makeTempDir();
    const secretsDir = path.join(root, 'win-secrets');
    const icaclsCalls: (readonly string[])[] = [];

    const okResult = initSlotSecrets({
      dir: secretsDir,
      slots: 1,
      platform: 'win32',
      windowsUser: 'testuser',
      runIcacls: (args) => {
        icaclsCalls.push(args);
      },
    });
    expect(okResult.warnings).toEqual([]);
    expect(okResult.files[0]?.mode).toBe('readonly');
    expect(icaclsCalls).toEqual([
      [path.join(secretsDir, 'slot-1.secret'), '/inheritance:r', '/grant:r', 'testuser:(R)'],
    ]);

    const secretBefore = fs.readFileSync(path.join(secretsDir, 'slot-1.secret'), 'utf8');
    expect(secretBefore).toMatch(HEX_64_REGEX);

    const warnResult = initSlotSecrets({
      dir: secretsDir,
      slots: 1,
      force: true,
      platform: 'win32',
      windowsUser: 'testuser',
      runIcacls: () => {
        throw new Error('icacls unavailable');
      },
    });
    expect(warnResult.files[0]?.status).toBe('rotated');
    expect(warnResult.warnings).toHaveLength(1);
    expect(warnResult.warnings[0]?.code).toBe('WINDOWS_ACL_RESTRICT_FAILED');

    const secretAfter = fs.readFileSync(path.join(secretsDir, 'slot-1.secret'), 'utf8');
    expect(secretAfter).toMatch(HEX_64_REGEX);
    expect(secretAfter).not.toBe(secretBefore);
    expect(JSON.stringify(warnResult)).not.toContain(secretAfter);
    expect(JSON.stringify(warnResult)).not.toContain(secretBefore);
  });
});
