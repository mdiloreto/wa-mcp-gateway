#!/usr/bin/env node
/**
 * Packs the three publishable CLI/contract packages, generates & verifies
 * SHA256SUMS, installs the tarballs into an isolated temp directory outside
 * the repository, and smoke-tests `wa-owner` and `wa-mcp-stdio`.
 *
 * Usage:
 *   node scripts/verify-cli-packages.mjs [--out-dir <path>]
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');

const PUBLISHABLE_PACKAGES = [
  { name: '@wa-mcp-gateway/core-contracts', relDir: 'packages/core-contracts' },
  { name: '@wa-mcp-gateway/owner-cli', relDir: 'apps/owner-cli' },
  { name: '@wa-mcp-gateway/mcp-stdio', relDir: 'apps/mcp-stdio' },
];

const PUBLISHABLE_NAMES = new Set(PUBLISHABLE_PACKAGES.map((p) => p.name));
const HEX_64_REGEX = /^[0-9a-f]{64}$/;

function fail(message) {
  console.error(`ERROR: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  let outDir = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out-dir') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        fail('Flag --out-dir requires a directory path');
      }
      outDir = path.resolve(next);
      i += 1;
    } else if (arg?.startsWith('--out-dir=')) {
      const val = arg.slice('--out-dir='.length);
      if (!val) {
        fail('Flag --out-dir requires a non-empty directory path');
      }
      outDir = path.resolve(val);
    } else if (arg === '-h' || arg === '--help') {
      console.log('Usage: node scripts/verify-cli-packages.mjs [--out-dir <path>]');
      process.exit(0);
    } else {
      fail(`Unknown argument: ${arg}`);
    }
  }
  return { outDir };
}

function npmCommand() {
  return process.platform === 'win32' ? 'npm.cmd' : 'npm';
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function verifyWorkspacePrivacyMetadata() {
  for (const parent of ['packages', 'apps']) {
    const parentDir = path.join(REPO_ROOT, parent);
    if (!fs.existsSync(parentDir)) {
      continue;
    }
    for (const entry of fs.readdirSync(parentDir)) {
      const pkgPath = path.join(parentDir, entry, 'package.json');
      if (!fs.existsSync(pkgPath)) {
        continue;
      }
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const isPublishable = PUBLISHABLE_NAMES.has(pkg.name);
      if (isPublishable) {
        if (pkg.private !== false) {
          fail(`Publishable package ${pkg.name} must set "private": false`);
        }
        if (pkg.publishConfig?.access !== 'public') {
          fail(`Publishable package ${pkg.name} must set publishConfig.access = "public"`);
        }
        if (pkg.engines?.node !== '26.x') {
          fail(`Publishable package ${pkg.name} must set engines.node = "26.x"`);
        }
        if (!Array.isArray(pkg.files) || !pkg.files.includes('dist')) {
          fail(`Publishable package ${pkg.name} must declare "files" including "dist"`);
        }
      } else if (pkg.private !== true) {
        fail(`Server-only workspace ${pkg.name} must remain "private": true`);
      }
    }
  }
}

function verifyPackedFiles(pkgName, packEntry) {
  const files = Array.isArray(packEntry.files) ? packEntry.files : [];
  if (files.length === 0) {
    fail(`Packed tarball for ${pkgName} reported zero files`);
  }

  let hasDistJs = false;
  for (const file of files) {
    const relPath = String(file.path ?? '');
    if (relPath.startsWith('dist/')) {
      if (relPath.endsWith('.tsbuildinfo')) {
        fail(`Packed tarball for ${pkgName} must not include tsbuildinfo file: ${relPath}`);
      }
      if (relPath.endsWith('.js')) {
        hasDistJs = true;
      }
      continue;
    }
    if (relPath === 'package.json' || relPath === 'README.md' || relPath === 'LICENSE') {
      continue;
    }
    fail(`Unexpected non-dist file in tarball for ${pkgName}: ${relPath}`);
  }

  if (!hasDistJs) {
    fail(`Packed tarball for ${pkgName} contains no compiled dist/*.js files; run npm run build first`);
  }
}

function packAllPackages(packDir) {
  fs.mkdirSync(packDir, { recursive: true });
  const packed = [];

  for (const target of PUBLISHABLE_PACKAGES) {
    const pkgDir = path.join(REPO_ROOT, target.relDir);
    const distDir = path.join(pkgDir, 'dist');
    if (!fs.existsSync(distDir)) {
      fail(`Missing built dist/ directory at ${distDir}; run npm run build first`);
    }

    const stdout = execFileSync(
      npmCommand(),
      ['pack', '--json', '--pack-destination', packDir],
      {
        cwd: pkgDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );

    const parsed = JSON.parse(stdout);
    const entry = Array.isArray(parsed) ? parsed[0] : parsed;
    if (!entry || typeof entry.filename !== 'string') {
      fail(`Unexpected npm pack --json output for ${target.name}`);
    }

    verifyPackedFiles(target.name, entry);

    const tarballPath = path.join(packDir, entry.filename);
    if (!fs.existsSync(tarballPath)) {
      fail(`Expected packed tarball not found: ${tarballPath}`);
    }

    packed.push({
      name: target.name,
      filename: entry.filename,
      path: tarballPath,
    });
  }

  return packed;
}

function writeAndVerifyChecksums(packDir, packed) {
  const sorted = [...packed].sort((a, b) => a.filename.localeCompare(b.filename));
  const lines = sorted.map((item) => `${sha256File(item.path)}  ${item.filename}`);
  const checksumPath = path.join(packDir, 'SHA256SUMS');
  fs.writeFileSync(checksumPath, `${lines.join('\n')}\n`, 'utf8');

  // Independently parse and verify SHA256SUMS
  const content = fs.readFileSync(checksumPath, 'utf8').trim();
  const parsedLines = content.split(/\r?\n/);
  if (parsedLines.length !== sorted.length) {
    fail(`SHA256SUMS line count mismatch: expected ${sorted.length}, got ${parsedLines.length}`);
  }

  for (const line of parsedLines) {
    const match = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!match) {
      fail(`Malformed SHA256SUMS entry: ${line}`);
    }
    const expectedHash = match[1];
    const filename = match[2];
    const fullPath = path.join(packDir, filename);
    if (!fs.existsSync(fullPath)) {
      fail(`SHA256SUMS references missing file: ${filename}`);
    }
    const actualHash = sha256File(fullPath);
    if (actualHash !== expectedHash) {
      fail(`SHA-256 mismatch for ${filename}: expected ${expectedHash}, got ${actualHash}`);
    }
  }

  return checksumPath;
}

function resolveBinPath(installDir, binName) {
  const ext = process.platform === 'win32' ? '.cmd' : '';
  return path.join(installDir, 'node_modules', '.bin', `${binName}${ext}`);
}

function installAndSmokeTest(packed) {
  const installDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-cli-isolated-install-'));
  try {
    const corePkg = packed.find((p) => p.name === '@wa-mcp-gateway/core-contracts');
    const ownerPkg = packed.find((p) => p.name === '@wa-mcp-gateway/owner-cli');
    const stdioPkg = packed.find((p) => p.name === '@wa-mcp-gateway/mcp-stdio');
    if (!corePkg || !ownerPkg || !stdioPkg) {
      fail('Missing one or more required packed tarballs');
    }

    // Resolve internal @wa-mcp-gateway/core-contracts dependency from the local packed tarball
    // so pre-publication verification never requires @wa-mcp-gateway/core-contracts on npmjs.
    const rootPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    const zodOverride = rootPkg.overrides?.zod;
    const isolatedManifest = {
      name: 'wa-cli-isolated-smoke',
      version: '0.0.0',
      private: true,
      dependencies: {
        '@wa-mcp-gateway/core-contracts': `file:${corePkg.path}`,
        '@wa-mcp-gateway/owner-cli': `file:${ownerPkg.path}`,
        '@wa-mcp-gateway/mcp-stdio': `file:${stdioPkg.path}`,
      },
      overrides: {
        '@wa-mcp-gateway/core-contracts': '$@wa-mcp-gateway/core-contracts',
        ...(typeof zodOverride === 'string' ? { zod: zodOverride } : {}),
      },
    };
    fs.writeFileSync(
      path.join(installDir, 'package.json'),
      `${JSON.stringify(isolatedManifest, null, 2)}\n`,
      'utf8',
    );

    const installRes = spawnSync(
      npmCommand(),
      ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline'],
      {
        cwd: installDir,
        encoding: 'utf8',
      },
    );
    if (installRes.status !== 0) {
      fail(
        `Isolated npm install failed (exit ${String(installRes.status)}):\n${installRes.stdout}\n${installRes.stderr}`,
      );
    }

    const waOwnerBin = resolveBinPath(installDir, 'wa-owner');
    const waStdioBin = resolveBinPath(installDir, 'wa-mcp-stdio');
    if (!fs.existsSync(waOwnerBin)) {
      fail(`Installed wa-owner bin not found at ${waOwnerBin}`);
    }
    if (!fs.existsSync(waStdioBin)) {
      fail(`Installed wa-mcp-stdio bin not found at ${waStdioBin}`);
    }

    // 1. Smoke-test `wa-owner --help`
    const helpRes = spawnSync(waOwnerBin, ['--help'], {
      cwd: installDir,
      encoding: 'utf8',
    });
    if (helpRes.status !== 0) {
      fail(`wa-owner --help failed (exit ${String(helpRes.status)}): ${helpRes.stderr}`);
    }
    if (!helpRes.stdout.includes('secrets init') || !helpRes.stdout.includes('doctor')) {
      fail(`wa-owner --help output missing expected commands:\n${helpRes.stdout}`);
    }

    // 2. Smoke-test `wa-owner secrets init --dir <tmp>/secrets --slots 3 --json`
    const secretsDir = path.join(installDir, 'secrets');
    const initRes = spawnSync(
      waOwnerBin,
      ['secrets', 'init', '--dir', secretsDir, '--slots', '3', '--json'],
      {
        cwd: installDir,
        encoding: 'utf8',
      },
    );
    if (initRes.status !== 0) {
      fail(
        `wa-owner secrets init failed (exit ${String(initRes.status)}): ${initRes.stdout}\n${initRes.stderr}`,
      );
    }
    const initJson = JSON.parse(initRes.stdout);
    if (initJson.slots !== 3 || !Array.isArray(initJson.files) || initJson.files.length !== 3) {
      fail(`Unexpected wa-owner secrets init JSON payload: ${initRes.stdout}`);
    }

    const secretValues = new Set();
    for (let slot = 1; slot <= 3; slot += 1) {
      const secretPath = path.join(secretsDir, `slot-${slot}.secret`);
      if (!fs.existsSync(secretPath)) {
        fail(`Missing generated secret file: ${secretPath}`);
      }
      if (process.platform !== 'win32') {
        const mode = fs.statSync(secretPath).mode & 0o777;
        if (mode !== 0o400) {
          fail(`Expected mode 0400 on ${secretPath}, got 0${mode.toString(8)}`);
        }
      }
      const value = fs.readFileSync(secretPath, 'utf8');
      if (!HEX_64_REGEX.test(value)) {
        fail(`Secret file ${secretPath} is not 64 lowercase hex chars`);
      }
      if (secretValues.has(value)) {
        fail(`Duplicate secret generated at slot ${slot}`);
      }
      secretValues.add(value);
      if (initRes.stdout.includes(value) || initRes.stderr.includes(value)) {
        fail(`Secret material leaked in wa-owner secrets init output for slot ${slot}`);
      }
    }

    // 3. Re-run `wa-owner secrets init` without --force and verify idempotency
    const rerunRes = spawnSync(
      waOwnerBin,
      ['secrets', 'init', '--dir', secretsDir, '--slots', '3', '--json'],
      {
        cwd: installDir,
        encoding: 'utf8',
      },
    );
    if (rerunRes.status !== 0) {
      fail(`wa-owner secrets init re-run failed (exit ${String(rerunRes.status)})`);
    }
    const rerunJson = JSON.parse(rerunRes.stdout);
    const statuses = rerunJson.files.map((f) => f.status);
    if (statuses.some((s) => s !== 'preserved')) {
      fail(`Expected all slot secrets to be preserved on re-run, got: ${statuses.join(', ')}`);
    }

    // 4. Smoke-test `wa-mcp-stdio` loopback-URL fail-closed validation
    const dummyToken = 'tok-isolated-smoke-never-leak';
    for (const badUrl of ['https://evil.example/mcp', 'http://10.0.0.5:8788/mcp']) {
      const stdioRes = spawnSync(waStdioBin, [], {
        cwd: installDir,
        env: {
          ...process.env,
          WA_MCP_URL: badUrl,
          WA_MCP_TOKEN: dummyToken,
        },
        encoding: 'utf8',
      });
      if (stdioRes.status === 0) {
        fail(`wa-mcp-stdio must fail closed for non-loopback WA_MCP_URL=${badUrl}`);
      }
      if (!stdioRes.stderr.includes('stdio_bridge_fatal')) {
        fail(`wa-mcp-stdio did not emit structured fatal error for ${badUrl}: ${stdioRes.stderr}`);
      }
      if (stdioRes.stderr.includes(dummyToken) || stdioRes.stdout.includes(dummyToken)) {
        fail(`wa-mcp-stdio leaked token material for ${badUrl}`);
      }
    }
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
}

function main() {
  const { outDir } = parseArgs(process.argv.slice(2));
  const managedPackDir = outDir === null;
  const packDir = outDir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'wa-cli-pack-'));

  try {
    verifyWorkspacePrivacyMetadata();
    const packed = packAllPackages(packDir);
    const checksumPath = writeAndVerifyChecksums(packDir, packed);
    installAndSmokeTest(packed);

    console.log(
      `CLI package verification PASSED (${packed.length} tarballs packed, SHA256SUMS verified at ${checksumPath}, isolated wa-owner + wa-mcp-stdio smoke checks succeeded).`,
    );
  } finally {
    if (managedPackDir) {
      fs.rmSync(packDir, { recursive: true, force: true });
    }
  }
}

main();
