#!/usr/bin/env node
/**
 * Automated release artifact verification script.
 *
 * Invoked by the blocking `verify-release` job in `.github/workflows/release.yml`
 * and runnable locally against built images and packed CLI tarballs.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REQUIRED_IMAGE_ROLES } from './render-release-compose.mjs';

const REQUIRED_PLATFORMS = ['linux/amd64', 'linux/arm64'];
const DIGEST_LINE_REGEX = /^([0-9a-f]{64}) {2}([^\s/\\][^/\\]*)$/;

const ROLE_SMOKE_SPEC = {
  broker: {
    entrypoint: '/app/apps/broker/dist/main.js',
    forbiddenWorkspaces: [
      '@wa-mcp-gateway/transport-baileys',
      '@wa-mcp-gateway/transport-worker',
      '@wa-mcp-gateway/egress-proxy',
      '@wa-mcp-gateway/mcp-server',
      '@wa-mcp-gateway/mcp-stdio',
      '@wa-mcp-gateway/owner-cli',
    ],
  },
  'transport-worker': {
    entrypoint: '/app/apps/transport-worker/dist/index.js',
    forbiddenWorkspaces: [
      '@wa-mcp-gateway/durable-store',
      '@wa-mcp-gateway/policy-guard',
      '@wa-mcp-gateway/broker',
      '@wa-mcp-gateway/egress-proxy',
      '@wa-mcp-gateway/mcp-server',
      '@wa-mcp-gateway/mcp-stdio',
      '@wa-mcp-gateway/owner-cli',
    ],
  },
  'egress-proxy': {
    entrypoint: '/app/apps/egress-proxy/dist/main.js',
    forbiddenWorkspaces: [
      '@wa-mcp-gateway/durable-store',
      '@wa-mcp-gateway/policy-guard',
      '@wa-mcp-gateway/transport-baileys',
      '@wa-mcp-gateway/broker',
      '@wa-mcp-gateway/transport-worker',
      '@wa-mcp-gateway/mcp-server',
      '@wa-mcp-gateway/mcp-stdio',
      '@wa-mcp-gateway/owner-cli',
    ],
  },
  'mcp-server': {
    entrypoint: '/app/apps/mcp-server/dist/main.js',
    forbiddenWorkspaces: [
      '@wa-mcp-gateway/durable-store',
      '@wa-mcp-gateway/policy-guard',
      '@wa-mcp-gateway/transport-baileys',
      '@wa-mcp-gateway/broker',
      '@wa-mcp-gateway/transport-worker',
      '@wa-mcp-gateway/egress-proxy',
      '@wa-mcp-gateway/owner-cli',
    ],
  },
};

/**
 * Validates Dockerfile hardening invariants:
 * - All external FROM base images pin an immutable @sha256:<64 hex> digest
 * - All `npm ci` invocations include `--ignore-scripts`
 * - Zero `/var/run/docker.sock` references
 * - All four runtime target stages configure `USER 10001:10001`
 */
export function verifyDockerfileHardening(dockerfilePath) {
  const absPath = resolve(dockerfilePath);
  if (!existsSync(absPath)) {
    return { ok: false, errors: [`Dockerfile not found at ${absPath}`] };
  }

  const content = readFileSync(absPath, 'utf8');
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const errors = [];
  const declaredStages = new Set();
  const stageUsers = new Map();
  let currentStage = null;
  let externalFromCount = 0;
  let npmCiCount = 0;

  const nonCommentContent = lines.filter((l) => !l.trim().startsWith('#')).join('\n');
  if (nonCommentContent.includes('/var/run/docker.sock') || nonCommentContent.includes('docker.sock')) {
    errors.push('Dockerfile must never reference docker.sock');
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) {
      continue;
    }

    const fromMatch = /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (fromMatch) {
      const imageRef = fromMatch[1];
      const stageName = fromMatch[2] ?? null;
      if (stageName) {
        declaredStages.add(stageName);
      }
      currentStage = stageName;

      // External image if not referencing a previously declared build stage or scratch
      if (imageRef !== 'scratch' && !declaredStages.has(imageRef)) {
        externalFromCount += 1;
        if (!/@sha256:[0-9a-f]{64}$/i.test(imageRef)) {
          errors.push(
            `Dockerfile:${i + 1} external base image "${imageRef}" must pin an immutable @sha256:<64 hex> digest`,
          );
        }
      }
      continue;
    }

    const userMatch = /^USER\s+(\S+)/i.exec(line);
    if (userMatch && currentStage) {
      stageUsers.set(currentStage, userMatch[1]);
      continue;
    }

    if (/\bnpm\s+ci\b/.test(line)) {
      npmCiCount += 1;
      if (!/--ignore-scripts\b/.test(line)) {
        errors.push(`Dockerfile:${i + 1} npm ci invocation must include --ignore-scripts`);
      }
    }
  }

  if (externalFromCount === 0) {
    errors.push('Dockerfile contains no external FROM base image');
  }
  if (npmCiCount === 0) {
    errors.push('Dockerfile contains no `npm ci --ignore-scripts` invocation');
  }

  for (const role of REQUIRED_IMAGE_ROLES) {
    if (!declaredStages.has(role)) {
      errors.push(`Dockerfile is missing required target stage "${role}"`);
    } else if (stageUsers.get(role) !== '10001:10001') {
      errors.push(
        `Dockerfile target "${role}" must set USER 10001:10001 (got "${stageUsers.get(role) ?? 'unset'}")`,
      );
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Verifies SHA256SUMS integrity over all listed files inside `artifactsDir`.
 */
export function verifySha256Sums(artifactsDir, { requireTarballs = true } = {}) {
  const dir = resolve(artifactsDir);
  const sumsPath = resolve(dir, 'SHA256SUMS');
  const errors = [];

  if (!existsSync(sumsPath)) {
    return { ok: false, errors: [`Missing SHA256SUMS at ${sumsPath}`], verifiedFiles: [] };
  }

  const lines = readFileSync(sumsPath, 'utf8')
    .replace(/\r\n/g, '\n')
    .split('\n')
    .filter((l) => l.trim().length > 0);

  if (lines.length === 0) {
    return { ok: false, errors: ['SHA256SUMS is empty'], verifiedFiles: [] };
  }

  const verifiedFiles = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const match = DIGEST_LINE_REGEX.exec(line);
    if (!match) {
      errors.push(`SHA256SUMS:${i + 1} invalid format: "${line}"`);
      continue;
    }
    const expectedHash = match[1];
    const filename = match[2];
    if (filename.includes('..') || filename === 'SHA256SUMS') {
      errors.push(`SHA256SUMS:${i + 1} invalid filename "${filename}"`);
      continue;
    }
    const filePath = resolve(dir, filename);
    if (!existsSync(filePath)) {
      errors.push(`SHA256SUMS:${i + 1} listed artifact not found: ${filename}`);
      continue;
    }
    const actualHash = createHash('sha256').update(readFileSync(filePath)).digest('hex');
    if (actualHash !== expectedHash) {
      errors.push(
        `SHA256SUMS checksum mismatch for ${filename}: expected ${expectedHash}, got ${actualHash}`,
      );
      continue;
    }
    verifiedFiles.push(filename);
  }

  for (const requiredFile of ['compose.desktop.yaml', 'image-digests.json', 'image-digests.txt']) {
    if (!verifiedFiles.includes(requiredFile)) {
      errors.push(`SHA256SUMS must cover required release artifact "${requiredFile}"`);
    }
  }

  if (requireTarballs) {
    const requiredTarballPrefixes = [
      'wa-mcp-gateway-core-contracts-',
      'wa-mcp-gateway-owner-cli-',
      'wa-mcp-gateway-mcp-stdio-',
    ];
    for (const prefix of requiredTarballPrefixes) {
      if (!verifiedFiles.some((f) => f.startsWith(prefix) && f.endsWith('.tgz'))) {
        errors.push(`SHA256SUMS must cover release tarball matching "${prefix}*.tgz"`);
      }
    }
  }

  return { ok: errors.length === 0, errors, verifiedFiles };
}

/**
 * Validates the generated release compose.desktop.yaml statically and via
 * `docker compose config` in an isolated temp directory when Docker Compose is available.
 */
export function verifyReleaseComposeStatic(composePath, manifest, { checkComposeCli = true } = {}) {
  const absPath = resolve(composePath);
  const errors = [];
  if (!existsSync(absPath)) {
    return { ok: false, errors: [`Release compose.desktop.yaml not found at ${absPath}`] };
  }

  const content = readFileSync(absPath, 'utf8');
  const nonCommentContent = content
    .replace(/\r\n/g, '\n')
    .split('\n')
    .filter((l) => !l.trim().startsWith('#'))
    .join('\n');

  if (/^\s+build:\s*$/m.test(nonCommentContent)) {
    errors.push('Release compose.desktop.yaml must not contain any build: block');
  }
  if (nonCommentContent.includes('../..') || nonCommentContent.includes('../sandbox')) {
    errors.push('Release compose.desktop.yaml must not reference parent directories');
  }
  if (nonCommentContent.includes('docker.sock')) {
    errors.push('Release compose.desktop.yaml must not reference docker.sock');
  }
  for (const token of [
    'read_only: true',
    'no-new-privileges:true',
    'enable_ipv6: false',
    'BROKER_OWNER_BRIDGE_ENABLED: "false"',
    '127.0.0.1:',
  ]) {
    if (!content.includes(token)) {
      errors.push(`Release compose.desktop.yaml missing required hardening token: ${token}`);
    }
  }

  for (const role of REQUIRED_IMAGE_ROLES) {
    const expectedRef = manifest?.images?.[role]?.ref;
    if (expectedRef && !content.includes(expectedRef)) {
      errors.push(`Release compose.desktop.yaml missing immutable digest ref ${expectedRef}`);
    }
  }

  if (checkComposeCli) {
    const probe = spawnSync('docker', ['compose', 'version'], { encoding: 'utf8' });
    if (probe.status === 0) {
      const tempDir = mkdtempSync(join(tmpdir(), 'wa-release-compose-'));
      try {
        const isolatedCompose = join(tempDir, 'compose.desktop.yaml');
        copyFileSync(absPath, isolatedCompose);
        const cfg = spawnSync(
          'docker',
          ['compose', '-f', isolatedCompose, '--profile', 'slot-1', 'config'],
          { cwd: tempDir, encoding: 'utf8' },
        );
        if (cfg.status !== 0) {
          errors.push(
            `Zero-clone docker compose config failed: ${(cfg.stderr || cfg.stdout || '').trim()}`,
          );
        } else if ((cfg.stdout || '').includes('docker.sock')) {
          errors.push('Resolved docker compose config references docker.sock');
        }
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Inspects multi-arch OCI manifest lists on GHCR via `docker buildx imagetools inspect --raw`
 * and asserts both `linux/amd64` and `linux/arm64` are published for all four targets.
 */
export function verifyMultiArchManifests(manifest, { execFn = execFileSync } = {}) {
  const errors = [];
  const inspected = {};

  for (const role of REQUIRED_IMAGE_ROLES) {
    const ref = manifest?.images?.[role]?.ref;
    if (!ref) {
      errors.push(`Missing ref for role "${role}" in image-digests.json`);
      continue;
    }

    try {
      const raw = execFn('docker', ['buildx', 'imagetools', 'inspect', '--raw', ref], {
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
      });
      const parsed = JSON.parse(raw);
      const entries = Array.isArray(parsed.manifests) ? parsed.manifests : [];
      const platforms = new Set();
      for (const entry of entries) {
        const os = entry?.platform?.os;
        const arch = entry?.platform?.architecture;
        if (os && arch && os !== 'unknown' && arch !== 'unknown') {
          platforms.add(`${os}/${arch}`);
        }
      }
      inspected[role] = [...platforms].sort();
      for (const reqPlatform of REQUIRED_PLATFORMS) {
        if (!platforms.has(reqPlatform)) {
          errors.push(
            `Image ${ref} is missing required platform "${reqPlatform}" (found: ${[...platforms].join(', ') || 'none'})`,
          );
        }
      }
    } catch (err) {
      errors.push(
        `Failed to inspect multi-arch manifest for ${ref}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return { ok: errors.length === 0, errors, inspected };
}

/**
 * Pulls (optional) and verifies container image hardening & read-only non-root startup
 * for all four targets (`broker`, `transport-worker`, `egress-proxy`, `mcp-server`).
 */
export function verifyContainerImages(imageRefs, { pull = true } = {}) {
  const errors = [];

  for (const role of REQUIRED_IMAGE_ROLES) {
    const ref = imageRefs[role];
    if (!ref) {
      errors.push(`Missing image ref for role "${role}"`);
      continue;
    }

    if (pull) {
      const pullRes = spawnSync('docker', ['pull', ref], { encoding: 'utf8' });
      if (pullRes.status !== 0) {
        errors.push(`docker pull failed for ${ref}: ${(pullRes.stderr || pullRes.stdout).trim()}`);
        continue;
      }
    }

    const inspectRes = spawnSync('docker', ['image', 'inspect', ref], { encoding: 'utf8' });
    if (inspectRes.status !== 0) {
      errors.push(`docker image inspect failed for ${ref}: ${(inspectRes.stderr || '').trim()}`);
      continue;
    }

    let inspectData;
    try {
      const arr = JSON.parse(inspectRes.stdout);
      inspectData = arr[0];
    } catch (err) {
      errors.push(`Unable to parse docker image inspect JSON for ${ref}: ${String(err)}`);
      continue;
    }

    const user = inspectData?.Config?.User;
    if (user !== '10001:10001') {
      errors.push(`Image ${ref} has Config.User="${user ?? ''}", expected "10001:10001"`);
    }

    const configBlob = JSON.stringify(inspectData?.Config ?? {});
    if (configBlob.includes('docker.sock')) {
      errors.push(`Image ${ref} references docker.sock in container config`);
    }

    const spec = ROLE_SMOKE_SPEC[role];
    const probeScript = [
      'const fs = require("node:fs");',
      'if (process.getuid() !== 10001 || process.getgid() !== 10001) { console.error("wrong uid/gid", process.getuid(), process.getgid()); process.exit(2); }',
      'if (fs.existsSync("/var/run/docker.sock")) { console.error("docker.sock present"); process.exit(3); }',
      'let roOk = false; try { fs.writeFileSync("/app/.ro-probe", "x"); } catch { roOk = true; }',
      'if (!roOk) { console.error("rootfs is writable"); process.exit(4); }',
      `if (!fs.existsSync(${JSON.stringify(spec.entrypoint)})) { console.error("missing entrypoint"); process.exit(5); }`,
      `const forbidden = ${JSON.stringify([...spec.forbiddenWorkspaces, 'typescript', 'eslint', 'vitest'])};`,
      'for (const pkg of forbidden) { if (fs.existsSync("/app/node_modules/" + pkg)) { console.error("forbidden package present:", pkg); process.exit(6); } }',
      'console.log("ok");',
    ].join(' ');

    const runRes = spawnSync(
      'docker',
      [
        'run',
        '--rm',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges:true',
        '--tmpfs',
        '/tmp:rw,noexec,nosuid,nodev,size=32m',
        ref,
        'node',
        '-e',
        probeScript,
      ],
      { encoding: 'utf8', timeout: 60_000 },
    );

    if (runRes.status !== 0) {
      errors.push(
        `Container hardening smoke check failed for ${ref} (exit ${runRes.status}): ${(runRes.stderr || runRes.stdout).trim()}`,
      );
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Installs the three packaged `.tgz` tarballs into an isolated temp directory outside
 * the repository and smoke-tests `wa-owner --help`, `wa-owner secrets init`, and
 * `wa-mcp-stdio` loopback URL enforcement.
 */
export function verifyIsolatedCliTarballs(artifactsDir) {
  const dir = resolve(artifactsDir);
  const errors = [];
  if (!existsSync(dir)) {
    return { ok: false, errors: [`Artifacts directory not found: ${dir}`] };
  }

  const entries = readdirSync(dir);
  const findTarball = (prefix) => entries.find((f) => f.startsWith(prefix) && f.endsWith('.tgz'));

  const coreTgz = findTarball('wa-mcp-gateway-core-contracts-');
  const ownerTgz = findTarball('wa-mcp-gateway-owner-cli-');
  const stdioTgz = findTarball('wa-mcp-gateway-mcp-stdio-');

  if (!coreTgz || !ownerTgz || !stdioTgz) {
    return {
      ok: false,
      errors: [
        `Missing one or more required CLI tarballs in ${dir} (found: ${entries.filter((f) => f.endsWith('.tgz')).join(', ') || 'none'})`,
      ],
    };
  }

  const tempDir = mkdtempSync(join(tmpdir(), 'wa-release-cli-smoke-'));
  try {
    writeFileSync(
      join(tempDir, 'package.json'),
      JSON.stringify({ name: 'wa-release-cli-smoke', private: true, type: 'module' }, null, 2),
      'utf8',
    );

    const installRes = spawnSync(
      'npm',
      [
        'install',
        '--ignore-scripts',
        '--no-audit',
        '--no-fund',
        resolve(dir, coreTgz),
        resolve(dir, ownerTgz),
        resolve(dir, stdioTgz),
      ],
      { cwd: tempDir, encoding: 'utf8', timeout: 120_000 },
    );
    if (installRes.status !== 0) {
      errors.push(
        `Isolated tarball npm install failed: ${(installRes.stderr || installRes.stdout).trim()}`,
      );
      return { ok: false, errors };
    }

    const binExt = process.platform === 'win32' ? '.cmd' : '';
    const waOwnerBin = join(tempDir, 'node_modules', '.bin', `wa-owner${binExt}`);
    const waStdioBin = join(tempDir, 'node_modules', '.bin', `wa-mcp-stdio${binExt}`);

    // 1. wa-owner --help
    const helpRes = spawnSync(waOwnerBin, ['--help'], { cwd: tempDir, encoding: 'utf8' });
    if (helpRes.status !== 0 || !helpRes.stdout.includes('wa-owner')) {
      errors.push(
        `wa-owner --help failed (exit ${helpRes.status}): ${(helpRes.stderr || helpRes.stdout).trim()}`,
      );
    }

    // 2. wa-owner secrets init
    const secretsDir = join(tempDir, 'secrets');
    const secretsRes = spawnSync(
      waOwnerBin,
      ['secrets', 'init', '--dir', secretsDir, '--slots', '3', '--json'],
      { cwd: tempDir, encoding: 'utf8' },
    );
    if (secretsRes.status !== 0) {
      errors.push(
        `wa-owner secrets init failed (exit ${secretsRes.status}): ${(secretsRes.stderr || secretsRes.stdout).trim()}`,
      );
    } else {
      for (let slot = 1; slot <= 3; slot += 1) {
        const secretFile = join(secretsDir, `slot-${slot}.secret`);
        if (!existsSync(secretFile)) {
          errors.push(`wa-owner secrets init did not create ${basename(secretFile)}`);
          continue;
        }
        const rawSecret = readFileSync(secretFile, 'utf8').trim();
        if (!/^[0-9a-f]{64}$/.test(rawSecret)) {
          errors.push(`${basename(secretFile)} does not contain 64 lowercase hex characters`);
        }
        if (secretsRes.stdout.includes(rawSecret) || secretsRes.stderr.includes(rawSecret)) {
          errors.push(`wa-owner secrets init leaked secret bytes for ${basename(secretFile)}`);
        }
        if (process.platform !== 'win32') {
          const mode = statSync(secretFile).mode & 0o777;
          if (mode !== 0o400) {
            errors.push(`${basename(secretFile)} expected mode 0400, got 0${mode.toString(8)}`);
          }
        }
      }
    }

    // 3. wa-mcp-stdio rejects non-loopback WA_MCP_URL fail-closed
    const stdioRes = spawnSync(waStdioBin, [], {
      cwd: tempDir,
      encoding: 'utf8',
      env: {
        ...process.env,
        WA_MCP_URL: 'https://evil.example.com/mcp',
        WA_MCP_TOKEN: ['wag', 'loopback', 'smoke', 'check', '0123456789'].join('_'),
      },
      timeout: 15_000,
    });
    if (stdioRes.status === 0) {
      errors.push('wa-mcp-stdio accepted non-loopback WA_MCP_URL instead of failing closed');
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }

  return { ok: errors.length === 0, errors };
}

function parseCliArgs(argv) {
  const args = {
    dockerfile: 'Dockerfile',
    artifactsDir: null,
    skipRegistry: false,
    skipContainers: false,
    skipTarballs: false,
    localImagePrefix: null,
    localImageTag: 'local',
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case '--dockerfile':
        args.dockerfile = argv[++i];
        break;
      case '--artifacts-dir':
        args.artifactsDir = argv[++i];
        break;
      case '--skip-registry':
        args.skipRegistry = true;
        break;
      case '--skip-containers':
        args.skipContainers = true;
        break;
      case '--skip-tarballs':
        args.skipTarballs = true;
        break;
      case '--local-image-prefix':
        args.localImagePrefix = argv[++i];
        break;
      case '--local-image-tag':
        args.localImageTag = argv[++i];
        break;
      case '--json':
        args.json = true;
        break;
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return args;
}

function isDirectExecution() {
  return Boolean(process.argv[1]) && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
}

if (isDirectExecution()) {
  try {
    const args = parseCliArgs(process.argv.slice(2));
    const checks = [];

    const dockerfileResult = verifyDockerfileHardening(args.dockerfile);
    checks.push({ name: 'dockerfile_hardening', ...dockerfileResult });

    let manifest = null;
    if (args.artifactsDir) {
      const digestsPath = resolve(args.artifactsDir, 'image-digests.json');
      if (existsSync(digestsPath)) {
        manifest = JSON.parse(readFileSync(digestsPath, 'utf8'));
      }

      const sumsResult = verifySha256Sums(args.artifactsDir, {
        requireTarballs: !args.skipTarballs,
      });
      checks.push({ name: 'sha256sums', ...sumsResult });

      const composeResult = verifyReleaseComposeStatic(
        resolve(args.artifactsDir, 'compose.desktop.yaml'),
        manifest,
      );
      checks.push({ name: 'release_compose', ...composeResult });

      if (!args.skipRegistry) {
        const multiArchResult = verifyMultiArchManifests(manifest);
        checks.push({ name: 'ghcr_multi_arch_manifests', ...multiArchResult });
      }

      if (!args.skipTarballs) {
        const tarballsResult = verifyIsolatedCliTarballs(args.artifactsDir);
        checks.push({ name: 'isolated_cli_tarballs', ...tarballsResult });
      }
    }

    if (!args.skipContainers) {
      let imageRefs = null;
      let shouldPull = !args.skipRegistry;

      if (args.localImagePrefix) {
        imageRefs = {};
        for (const role of REQUIRED_IMAGE_ROLES) {
          imageRefs[role] = `${args.localImagePrefix}/${role}:${args.localImageTag}`;
        }
        shouldPull = false;
      } else if (manifest?.images) {
        imageRefs = {};
        for (const role of REQUIRED_IMAGE_ROLES) {
          imageRefs[role] = manifest.images[role]?.ref;
        }
      }

      if (imageRefs) {
        const containerResult = verifyContainerImages(imageRefs, { pull: shouldPull });
        checks.push({ name: 'container_hardening_smoke', ...containerResult });
      } else {
        checks.push({
          name: 'container_hardening_smoke',
          ok: false,
          errors: ['No image refs available for container verification (pass --artifacts-dir or --local-image-prefix)'],
        });
      }
    }

    const failed = checks.filter((c) => !c.ok);
    if (args.json) {
      console.log(JSON.stringify({ ok: failed.length === 0, checks }, null, 2));
    } else {
      for (const check of checks) {
        if (check.ok) {
          console.log(`[PASS] ${check.name}`);
        } else {
          console.error(`[FAIL] ${check.name}`);
          for (const err of check.errors) {
            console.error(`  - ${err}`);
          }
        }
      }
    }

    if (failed.length > 0) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(`verify-release-artifacts failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}
