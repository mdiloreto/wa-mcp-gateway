#!/usr/bin/env node
/**
 * CI-verifiable Docker Engine >= 28 hardened sandbox runtime & sbx static verification suite.
 *
 * Verifies:
 *   1. Docker Engine >= 28 and `docker compose config` schema validity
 *   2. Static sbx v0.47+ `schemaVersion: "1"` manifest validation, Dockerfile digest/template checks,
 *      egress allowlist parity with `apps/egress-proxy`, and `sbx-helper.sh` auth/smoke stub tests
 *   3. `deploy/sandbox/generate-slot-secrets.sh` 0400 permissions, entropy, and non-overwrite default
 *   4. Multi-stage builds of all 4 pinned Node 26 slim targets (`broker`, `transport-worker`,
 *      `egress-proxy`, `mcp-server`)
 *   5. Live isolated Docker Compose stack (`broker`, `egress-proxy`, `mcp-server`, `transport-slot-1`):
 *      - Non-root UID, ReadonlyRootfs, CapDrop=["ALL"], no-new-privileges, init, resource limits,
 *        zero `/var/run/docker.sock` mounts, transport `/tmp` tmpfs >= 192 MiB, isolated volumes
 *      - `egress-wan` sole membership (`egress-proxy` only) & `EnableIPv6: false` on ALL networks
 *      - Zero internet egress from `broker` and `mcp-server`, plus `mcp-server` host-gateway isolation
 *      - Blocked direct non-proxy route & failed `node:dns` public domain resolution inside `transport-slot-1`
 *      - Proxy enforcement (`403` for IP literals/private IPs/non-WhatsApp domains, `405` for GET)
 *      - Loopback `mcp-server` `/healthz` (`200`), `Origin` rejection (`403`), `Host` rejection (`403`),
 *        and unauthenticated `/mcp` rejection (`401`)
 *      - Durable SQLite state persistence across `docker compose restart broker`
 *      - Optional network-dependent `CONNECT web.whatsapp.com:443` -> `200` when `WA_LIVE_NETWORK_TEST=1`
 *
 * Always tears down all temporary containers, networks, volumes, and temp directories in `finally`.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const SANDBOX_DIR = path.join(REPO_ROOT, 'deploy', 'sandbox');
const DESKTOP_DIR = path.join(REPO_ROOT, 'deploy', 'desktop');
const COMPOSE_FILE = path.join(SANDBOX_DIR, 'compose.yaml');
const DESKTOP_COMPOSE_FILE = path.join(DESKTOP_DIR, 'compose.desktop.yaml');
const DESKTOP_BUILD_COMPOSE_FILE = path.join(DESKTOP_DIR, 'compose.desktop.build.yaml');
const SECRET_SCRIPT = path.join(SANDBOX_DIR, 'generate-slot-secrets.sh');
const SBX_MANIFEST = path.join(SANDBOX_DIR, 'wa-gateway.sbxenv.yaml');
const SBX_POLICY = path.join(SANDBOX_DIR, 'sbx-egress-policy.yaml');
const SBX_HELPER = path.join(SANDBOX_DIR, 'sbx-helper.sh');
const ROOT_DOCKERFILE = path.join(REPO_ROOT, 'Dockerfile');
const SBX_DOCKERFILE = path.join(SANDBOX_DIR, 'Dockerfile.sandbox');

let passedCount = 0;
let skippedCount = 0;

function runStep(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      passedCount += 1;
      process.stdout.write(`[PASS] ${name}\n`);
    })
    .catch((err) => {
      const detail = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[FAIL] ${name}: ${detail}\n`);
      throw err;
    });
}

function skipStep(name, reason) {
  skippedCount += 1;
  process.stdout.write(`[SKIP] ${name} (${reason})\n`);
}

function execCmd(cmd, args, options = {}) {
  const result = spawnSync(cmd, args, {
    cwd: options.cwd ?? REPO_ROOT,
    env: options.env ? { ...process.env, ...options.env } : process.env,
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 120_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) {
    throw new Error(`Command '${cmd} ${args.join(' ')}' failed to spawn: ${result.error.message}`);
  }
  if (!options.allowNonZero && result.status !== 0) {
    throw new Error(
      `Command '${cmd} ${args.join(' ')}' exited with ${result.status}\nSTDOUT:\n${result.stdout}\nSTDERR:\n${result.stderr}`,
    );
  }
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  };
}

/**
 * Strict, zero-dependency YAML subset parser supporting nested mappings, block sequences,
 * inline arrays, quoted/unquoted scalars, booleans, numbers, and comments while rejecting
 * tabs and malformed indentation.
 */
function parseStrictYaml(text, sourceLabel) {
  const rawLines = text.replace(/\r\n/g, '\n').split('\n');
  const tokens = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    if (raw.includes('\t')) {
      throw new Error(`${sourceLabel}:${i + 1}: tabs are forbidden in YAML indentation`);
    }
    const stripped = stripYamlComment(raw);
    if (stripped.trim() === '' || stripped.trim() === '---') {
      continue;
    }
    const indent = stripped.length - stripped.trimStart().length;
    tokens.push({ line: i + 1, indent, content: stripped.trim() });
  }

  let cursor = 0;

  function parseScalar(raw) {
    const trimmed = raw.trim();
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      const inner = trimmed.slice(1, -1).trim();
      if (inner === '') {
        return [];
      }
      return inner.split(',').map((item) => parseScalar(item));
    }
    if (
      (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'"))
    ) {
      return trimmed.slice(1, -1);
    }
    if (trimmed === 'true') return true;
    if (trimmed === 'false') return false;
    if (trimmed === 'null' || trimmed === '~') return null;
    if (/^-?\d+$/.test(trimmed)) return Number.parseInt(trimmed, 10);
    if (/^-?\d+\.\d+$/.test(trimmed)) return Number.parseFloat(trimmed);
    return trimmed;
  }

  function parseBlock(minIndent) {
    if (cursor >= tokens.length) {
      return null;
    }
    if (tokens[cursor].content.startsWith('- ')) {
      return parseSequence(tokens[cursor].indent);
    }
    return parseMapping(minIndent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (cursor < tokens.length && tokens[cursor].indent === seqIndent) {
      const tok = tokens[cursor];
      if (!tok.content.startsWith('- ') && tok.content !== '-') {
        break;
      }
      cursor += 1;
      const rest = tok.content === '-' ? '' : tok.content.slice(2).trim();
      if (rest === '') {
        if (cursor < tokens.length && tokens[cursor].indent > seqIndent) {
          arr.push(parseBlock(tokens[cursor].indent));
        } else {
          arr.push(null);
        }
        continue;
      }
      const colonIdx = findKeyColon(rest);
      if (colonIdx !== -1) {
        const key = rest.slice(0, colonIdx).trim();
        const valPart = rest.slice(colonIdx + 1).trim();
        const itemObj = {};
        if (valPart === '') {
          itemObj[key] =
            cursor < tokens.length && tokens[cursor].indent > seqIndent
              ? parseBlock(tokens[cursor].indent)
              : null;
        } else {
          itemObj[key] = parseScalar(valPart);
        }
        if (cursor < tokens.length && tokens[cursor].indent > seqIndent) {
          const extra = parseMapping(tokens[cursor].indent);
          Object.assign(itemObj, extra);
        }
        arr.push(itemObj);
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (cursor < tokens.length && tokens[cursor].indent === mapIndent) {
      const tok = tokens[cursor];
      if (tok.content.startsWith('- ')) {
        break;
      }
      const colonIdx = findKeyColon(tok.content);
      if (colonIdx === -1) {
        throw new Error(`${sourceLabel}:${tok.line}: expected 'key: value' mapping entry`);
      }
      const key = tok.content.slice(0, colonIdx).trim();
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new Error(`${sourceLabel}:${tok.line}: duplicate YAML key '${key}'`);
      }
      const valPart = tok.content.slice(colonIdx + 1).trim();
      cursor += 1;

      if (valPart === '') {
        if (cursor < tokens.length && tokens[cursor].indent > mapIndent) {
          obj[key] = parseBlock(tokens[cursor].indent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseScalar(valPart);
      }
    }
    return obj;
  }

  const root = parseBlock(0);
  if (cursor !== tokens.length) {
    throw new Error(`${sourceLabel}:${tokens[cursor].line}: unexpected trailing indentation`);
  }
  return root;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || line[i - 1] === ' ')) {
      return line.slice(0, i);
    }
  }
  return line;
}

function findKeyColon(str) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      if (i === str.length - 1 || str[i + 1] === ' ') {
        return i;
      }
    }
  }
  return -1;
}

async function allocateFreeLoopbackPort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to allocate loopback port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

async function httpRequestRaw({ host, port, socketPath, method = 'GET', reqPath, headers = {}, body }) {
  return await new Promise((resolve, reject) => {
    const req = http.request(
      {
        ...(socketPath ? { socketPath } : { host, port }),
        method,
        path: reqPath,
        headers,
        timeout: 10_000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.once('error', reject);
    req.once('timeout', () => {
      req.destroy(new Error('HTTP request timed out'));
    });
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

async function waitForCondition(label, timeoutMs, checkFn) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const ok = await checkFn();
      if (ok) {
        return;
      }
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(
    `Timed out waiting for ${label}${lastError ? `: ${lastError instanceof Error ? lastError.message : String(lastError)}` : ''}`,
  );
}

function getContainerId(projectName, serviceName) {
  const res = execCmd('docker', [
    'compose',
    '-p',
    projectName,
    '-f',
    COMPOSE_FILE,
    '--profile',
    'slot-1',
    'ps',
    '-q',
    serviceName,
  ]);
  const id = res.stdout.trim();
  assert.ok(id.length > 0, `Expected running container ID for service '${serviceName}'`);
  return id;
}

function inspectJson(dockerArgs) {
  const res = execCmd('docker', dockerArgs);
  return JSON.parse(res.stdout);
}

function parseTmpfsSizeBytes(optsStr) {
  const match = /size=(\d+)([kmg])?/i.exec(optsStr);
  if (!match) return 0;
  const value = Number.parseInt(match[1], 10);
  const unit = (match[2] ?? '').toLowerCase();
  if (unit === 'g') return value * 1024 * 1024 * 1024;
  if (unit === 'm') return value * 1024 * 1024;
  if (unit === 'k') return value * 1024;
  return value;
}

async function main() {
  process.stdout.write('=== wa-mcp-gateway Sandbox Hardening & Verification Suite ===\n');

  if (process.platform === 'darwin') {
    process.stdout.write(
      '[INFO] macOS: owner.sock requests run inside the broker container (host cannot connect to container-created Unix sockets)\n',
    );
  }

  // 1. Docker Engine >= 28 prerequisite
  await runStep('Docker Engine >= 28 prerequisite check', () => {
    const verOut = execCmd('docker', ['info', '--format', '{{.ServerVersion}}']).stdout.trim();
    const major = Number.parseInt(verOut.split('.')[0] ?? '0', 10);
    assert.ok(
      Number.isInteger(major) && major >= 28,
      `Docker Engine >= 28 required (detected: '${verOut}')`,
    );
  });

  // 2. Compose config validation
  await runStep('docker compose -f deploy/sandbox/compose.yaml config validation', () => {
    execCmd('docker', [
      'compose',
      '-f',
      COMPOSE_FILE,
      '--profile',
      'slot-1',
      '--profile',
      'slot-2',
      '--profile',
      'slot-3',
      'config',
      '--quiet',
    ]);
  });

  // 2b. Standalone zero-clone Desktop compose manifest validation & static parity checks
  await runStep('deploy/desktop/compose.desktop.yaml zero-clone standalone config & security parity validation', () => {
    assert.ok(fs.existsSync(DESKTOP_COMPOSE_FILE), 'deploy/desktop/compose.desktop.yaml must exist');
    const rawDesktopYaml = fs.readFileSync(DESKTOP_COMPOSE_FILE, 'utf8');
    const nonCommentLines = rawDesktopYaml
      .split(/\r?\n/)
      .filter((line) => !line.trimStart().startsWith('#'))
      .join('\n');
    assert.ok(
      !nonCommentLines.includes('docker.sock'),
      'deploy/desktop/compose.desktop.yaml must not reference docker.sock in any active configuration',
    );
    assert.ok(
      !/^\s+build:\s*$/m.test(nonCommentLines),
      'deploy/desktop/compose.desktop.yaml must not contain inline build: blocks (zero-clone requirement)',
    );
    assert.ok(
      !nonCommentLines.includes('../..') && !nonCommentLines.includes('../sandbox'),
      'deploy/desktop/compose.desktop.yaml must not reference parent repository paths (../.. or ../sandbox)',
    );

    // Copy ONLY compose.desktop.yaml into an isolated empty directory to prove zero-clone resolution
    const standaloneDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-desktop-standalone-'));
    try {
      const standaloneCompose = path.join(standaloneDir, 'compose.desktop.yaml');
      fs.copyFileSync(DESKTOP_COMPOSE_FILE, standaloneCompose);
      const realStandaloneDir = fs.realpathSync(standaloneDir);

      // Default invocation (no --profile owner-bridge) MUST NOT enable or publish owner-bridge
      const defaultConfigOut = execCmd(
        'docker',
        ['compose', '-f', standaloneCompose, 'config', '--format', 'json'],
        { cwd: standaloneDir },
      ).stdout;
      const defaultCfg = JSON.parse(defaultConfigOut);
      assert.equal(
        defaultCfg.services?.['owner-bridge'],
        undefined,
        'owner-bridge must be disabled by default (profile-gated) in compose.desktop.yaml',
      );
      assert.equal(
        defaultCfg.services?.broker?.environment?.BROKER_OWNER_BRIDGE_ENABLED,
        'false',
        'broker must set BROKER_OWNER_BRIDGE_ENABLED="false" by default in compose.desktop.yaml',
      );
      assert.equal(
        (defaultCfg.services?.broker?.ports ?? []).length,
        0,
        'broker must not publish host ports directly in compose.desktop.yaml',
      );
      for (const [svcName, svc] of Object.entries(defaultCfg.services ?? {})) {
        assert.equal(
          svc.build,
          undefined,
          `Standalone desktop service '${svcName}' must not resolve a build block`,
        );
        for (const port of svc.ports ?? []) {
          assert.equal(
            port.host_ip,
            '127.0.0.1',
            `Default desktop service '${svcName}' published port must bind strictly to 127.0.0.1`,
          );
        }
      }

      // Secrets default to self-contained ./secrets inside standalone directory
      for (const slotIdx of [1, 2, 3]) {
        const secretDef = defaultCfg.secrets?.[`slot_${slotIdx}_secret`];
        assert.ok(secretDef?.file, `Missing slot_${slotIdx}_secret definition in compose.desktop.yaml`);
        const expectedSecretPath = path.join(realStandaloneDir, 'secrets', `slot-${slotIdx}.secret`);
        const actualDir = fs.existsSync(path.dirname(secretDef.file))
          ? fs.realpathSync(path.dirname(secretDef.file))
          : path.resolve(path.dirname(secretDef.file)).replace(/^\/var\//, '/private/var/');
        const actualSecretPath = path.join(
          fs.existsSync(standaloneDir) && realStandaloneDir.startsWith('/private/var/')
            ? actualDir
            : path.resolve(path.dirname(secretDef.file)),
          path.basename(secretDef.file),
        );
        assert.equal(
          actualSecretPath,
          expectedSecretPath,
          `slot_${slotIdx}_secret must default to ./secrets/slot-${slotIdx}.secret`,
        );
      }

      // Full standalone invocation with all slots + opt-in owner-bridge profile
      const fullConfigOut = execCmd(
        'docker',
        [
          'compose',
          '-f',
          standaloneCompose,
          '--profile',
          'slot-1',
          '--profile',
          'slot-2',
          '--profile',
          'slot-3',
          '--profile',
          'owner-bridge',
          'config',
          '--format',
          'json',
        ],
        { cwd: standaloneDir },
      ).stdout;
      const fullCfg = JSON.parse(fullConfigOut);

      const expectedRoleByService = {
        broker: 'broker',
        'owner-bridge': 'broker',
        'egress-proxy': 'egress-proxy',
        'mcp-server': 'mcp-server',
        'transport-slot-1': 'transport-worker',
        'transport-slot-2': 'transport-worker',
        'transport-slot-3': 'transport-worker',
      };
      for (const [svcName, role] of Object.entries(expectedRoleByService)) {
        const svc = fullCfg.services?.[svcName];
        assert.ok(svc, `Missing service '${svcName}' in compose.desktop.yaml`);
        assert.equal(
          svc.build,
          undefined,
          `Standalone desktop service '${svcName}' must not define a build block`,
        );
        assert.match(
          String(svc.image ?? ''),
          new RegExp(`^ghcr\\.io/mdiloreto/wa-mcp-gateway/${role}:[^\\s]+$`),
          `Standalone desktop service '${svcName}' must default to GHCR image for role '${role}' (got '${svc.image}')`,
        );
      }

      // Verify WA_GATEWAY_IMAGE_TAG parameterization across all services
      const customTag = '1.9.0-rc.1';
      const customTagCfg = JSON.parse(
        execCmd(
          'docker',
          [
            'compose',
            '-f',
            standaloneCompose,
            '--profile',
            'slot-1',
            '--profile',
            'slot-2',
            '--profile',
            'slot-3',
            '--profile',
            'owner-bridge',
            'config',
            '--format',
            'json',
          ],
          { cwd: standaloneDir, env: { WA_GATEWAY_IMAGE_TAG: customTag } },
        ).stdout,
      );
      for (const [svcName, role] of Object.entries(expectedRoleByService)) {
        assert.equal(
          customTagCfg.services?.[svcName]?.image,
          `ghcr.io/mdiloreto/wa-mcp-gateway/${role}:${customTag}`,
          `WA_GATEWAY_IMAGE_TAG must parameterize desktop service '${svcName}'`,
        );
      }

      // Verify WA_GATEWAY_IMAGE_REGISTRY and per-service immutable digest override
      const pinnedBrokerDigest = `ghcr.io/mdiloreto/wa-mcp-gateway/broker@sha256:${'a'.repeat(64)}`;
      const customRegCfg = JSON.parse(
        execCmd(
          'docker',
          [
            'compose',
            '-f',
            standaloneCompose,
            '--profile',
            'slot-1',
            '--profile',
            'owner-bridge',
            'config',
            '--format',
            'json',
          ],
          {
            cwd: standaloneDir,
            env: {
              WA_GATEWAY_IMAGE_REGISTRY: 'ghcr.io/example/wa-mcp-gateway',
              WA_GATEWAY_BROKER_IMAGE: pinnedBrokerDigest,
            },
          },
        ).stdout,
      );
      assert.equal(customRegCfg.services?.broker?.image, pinnedBrokerDigest);
      assert.equal(customRegCfg.services?.['owner-bridge']?.image, pinnedBrokerDigest);
      assert.match(
        String(customRegCfg.services?.['egress-proxy']?.image ?? ''),
        /^ghcr\.io\/example\/wa-mcp-gateway\/egress-proxy:/,
      );

      // Container hardening flags on EVERY service
      for (const [svcName, svc] of Object.entries(fullCfg.services ?? {})) {
        const userVal = String(svc.user ?? '').trim();
        assert.ok(
          userVal.length > 0 &&
            userVal !== 'root' &&
            userVal !== '0' &&
            !userVal.startsWith('0:') &&
            !userVal.endsWith(':0'),
          `desktop ${svcName}: must run as non-root UID:GID (got '${userVal}')`,
        );
        assert.equal(svc.read_only, true, `desktop ${svcName}: read_only must be true`);
        assert.ok(
          Array.isArray(svc.cap_drop) && svc.cap_drop.includes('ALL'),
          `desktop ${svcName}: cap_drop must include ALL`,
        );
        assert.ok(
          Array.isArray(svc.security_opt) && svc.security_opt.includes('no-new-privileges:true'),
          `desktop ${svcName}: security_opt must include no-new-privileges:true`,
        );
        assert.equal(svc.init, true, `desktop ${svcName}: init must be true`);
        assert.ok(Number(svc.pids_limit) > 0, `desktop ${svcName}: pids_limit must be > 0`);
        assert.ok(Number(svc.mem_limit) > 0, `desktop ${svcName}: mem_limit must be > 0`);

        for (const vol of svc.volumes ?? []) {
          assert.ok(
            !String(vol.source ?? '').includes('docker.sock') &&
              !String(vol.target ?? '').includes('docker.sock'),
            `desktop ${svcName}: forbidden docker.sock volume mount detected`,
          );
        }
        for (const port of svc.ports ?? []) {
          assert.equal(
            port.host_ip,
            '127.0.0.1',
            `desktop ${svcName}: every published port must bind strictly to 127.0.0.1 (got '${port.host_ip}')`,
          );
        }
      }

      // Transport slot /tmp tmpfs >= 192 MiB with noexec + named auth volumes
      for (const slotIdx of [1, 2, 3]) {
        const slotSvc = fullCfg.services[`transport-slot-${slotIdx}`];
        const tmpEntry = (slotSvc.tmpfs ?? []).find((entry) => String(entry).startsWith('/tmp:'));
        assert.ok(tmpEntry, `desktop transport-slot-${slotIdx} must configure /tmp tmpfs`);
        assert.ok(
          parseTmpfsSizeBytes(tmpEntry) >= 192 * 1024 * 1024,
          `desktop transport-slot-${slotIdx} /tmp tmpfs must be >= 192 MiB (got '${tmpEntry}')`,
        );
        assert.match(tmpEntry, /noexec/, `desktop transport-slot-${slotIdx} /tmp tmpfs must be noexec`);

        assert.ok(
          Array.isArray(slotSvc.volumes) && slotSvc.volumes.length === 1,
          `desktop transport-slot-${slotIdx} must mount exactly auth-slot-${slotIdx}`,
        );
        assert.equal(slotSvc.volumes[0].type, 'volume');
        assert.equal(slotSvc.volumes[0].source, `auth-slot-${slotIdx}`);
        assert.equal(slotSvc.volumes[0].target, '/var/lib/wa-gateway/auth');
      }

      // WAL-safe Docker named volumes on broker (ZERO host bind mounts)
      const brokerVolumes = fullCfg.services.broker.volumes ?? [];
      assert.ok(brokerVolumes.length === 4, 'desktop broker must declare 4 named volume mounts');
      const brokerMountMap = new Map(brokerVolumes.map((v) => [v.target, v]));
      for (const [target, expectedName] of [
        ['/var/lib/wa-gateway/data', 'broker-data'],
        ['/var/lib/wa-gateway/blobs', 'broker-blobs'],
        ['/var/lib/wa-gateway/backups', 'backups'],
        ['/run/wa-gateway', 'owner-runtime'],
      ]) {
        const mount = brokerMountMap.get(target);
        assert.ok(mount, `desktop broker missing volume mount for ${target}`);
        assert.equal(
          mount.type,
          'volume',
          `desktop broker ${target} MUST use a Docker named volume (no host bind mounts)`,
        );
        assert.equal(mount.source, expectedName);
      }
      for (const volName of [
        'broker-data',
        'broker-blobs',
        'backups',
        'owner-runtime',
        'auth-slot-1',
        'auth-slot-2',
        'auth-slot-3',
      ]) {
        assert.ok(
          Object.prototype.hasOwnProperty.call(fullCfg.volumes ?? {}, volName),
          `desktop compose must declare top-level named volume '${volName}'`,
        );
      }

      // owner-bridge profile gate & least-privilege mounts
      const bridgeSvc = fullCfg.services['owner-bridge'];
      assert.ok(
        Array.isArray(bridgeSvc.profiles) && bridgeSvc.profiles.includes('owner-bridge'),
        'owner-bridge must require explicit Compose profile "owner-bridge"',
      );
      assert.equal(bridgeSvc.environment?.BROKER_OWNER_BRIDGE_ENABLED, 'true');
      assert.equal(bridgeSvc.environment?.BROKER_OWNER_BRIDGE_HOST, '127.0.0.1');
      assert.ok(
        Array.isArray(bridgeSvc.ports) &&
          bridgeSvc.ports.length === 1 &&
          bridgeSvc.ports[0].host_ip === '127.0.0.1',
        'owner-bridge must publish exactly one 127.0.0.1 loopback port',
      );
      assert.ok(
        Array.isArray(bridgeSvc.volumes) &&
          bridgeSvc.volumes.length === 1 &&
          bridgeSvc.volumes[0].type === 'volume' &&
          bridgeSvc.volumes[0].source === 'owner-runtime',
        'owner-bridge must mount ONLY the owner-runtime named volume (never broker-data SQLite)',
      );

      // Network isolation: enable_ipv6: false on ALL networks, egress-wan sole member egress-proxy
      const networks = fullCfg.networks ?? {};
      for (const [netName, netDef] of Object.entries(networks)) {
        assert.equal(
          netDef.enable_ipv6,
          false,
          `desktop network '${netName}' MUST set enable_ipv6: false`,
        );
      }
      for (const internalNet of [
        'broker-mcp',
        'rpc-slot-1',
        'rpc-slot-2',
        'rpc-slot-3',
        'egress-slot-1',
        'egress-slot-2',
        'egress-slot-3',
      ]) {
        assert.equal(
          networks[internalNet]?.internal,
          true,
          `desktop network '${internalNet}' MUST set internal: true`,
        );
      }
      for (const ingressNet of ['mcp-ingress', 'owner-ingress']) {
        assert.equal(
          networks[ingressNet]?.driver_opts?.['com.docker.network.bridge.enable_ip_masquerade'],
          'false',
          `desktop network '${ingressNet}' MUST disable IP masquerading`,
        );
      }

      const egressWanMembers = Object.entries(fullCfg.services ?? {})
        .filter(([, svc]) => Object.prototype.hasOwnProperty.call(svc.networks ?? {}, 'egress-wan'))
        .map(([name]) => name);
      assert.deepEqual(
        egressWanMembers,
        ['egress-proxy'],
        'egress-wan in compose.desktop.yaml MUST be joined SOLELY by egress-proxy',
      );
    } finally {
      fs.rmSync(standaloneDir, { recursive: true, force: true });
    }
  });

  // 2c. Combined desktop + contributor local-build override validation
  await runStep('deploy/desktop/compose.desktop.yaml + compose.desktop.build.yaml local-build override validation', () => {
    assert.ok(
      fs.existsSync(DESKTOP_BUILD_COMPOSE_FILE),
      'deploy/desktop/compose.desktop.build.yaml must exist',
    );

    // Default invocation without profiles keeps owner-bridge and transport slots disabled
    const defaultCombinedCfg = JSON.parse(
      execCmd('docker', [
        'compose',
        '-f',
        DESKTOP_COMPOSE_FILE,
        '-f',
        DESKTOP_BUILD_COMPOSE_FILE,
        'config',
        '--format',
        'json',
      ]).stdout,
    );
    assert.equal(
      defaultCombinedCfg.services?.['owner-bridge'],
      undefined,
      'owner-bridge must remain profile-gated when compose.desktop.build.yaml is overlaid',
    );

    // Full invocation resolves local Dockerfile build targets + :local images while preserving hardening
    const combinedCfg = JSON.parse(
      execCmd('docker', [
        'compose',
        '-f',
        DESKTOP_COMPOSE_FILE,
        '-f',
        DESKTOP_BUILD_COMPOSE_FILE,
        '--profile',
        'slot-1',
        '--profile',
        'slot-2',
        '--profile',
        'slot-3',
        '--profile',
        'owner-bridge',
        'config',
        '--format',
        'json',
      ]).stdout,
    );

    const expectedTargets = {
      broker: 'broker',
      'owner-bridge': 'broker',
      'egress-proxy': 'egress-proxy',
      'mcp-server': 'mcp-server',
      'transport-slot-1': 'transport-worker',
      'transport-slot-2': 'transport-worker',
      'transport-slot-3': 'transport-worker',
    };
    const realRepoRoot = fs.realpathSync(REPO_ROOT);

    for (const [svcName, expectedTarget] of Object.entries(expectedTargets)) {
      const svc = combinedCfg.services?.[svcName];
      assert.ok(svc, `Missing service '${svcName}' in combined desktop build config`);
      assert.equal(
        svc.image,
        `wa-mcp-gateway/${expectedTarget}:local`,
        `Combined build service '${svcName}' must use local image wa-mcp-gateway/${expectedTarget}:local`,
      );
      assert.ok(svc.build, `Combined build service '${svcName}' must define a build block`);
      assert.equal(
        fs.realpathSync(svc.build.context),
        realRepoRoot,
        `Combined build service '${svcName}' build context must resolve to repo root`,
      );
      assert.equal(svc.build.dockerfile, 'Dockerfile');
      assert.equal(svc.build.target, expectedTarget);
      assert.equal(svc.read_only, true, `Combined build service '${svcName}' must preserve read_only: true`);
      assert.ok(
        Array.isArray(svc.cap_drop) && svc.cap_drop.includes('ALL'),
        `Combined build service '${svcName}' must preserve cap_drop: [ALL]`,
      );
      assert.ok(
        Array.isArray(svc.security_opt) && svc.security_opt.includes('no-new-privileges:true'),
        `Combined build service '${svcName}' must preserve no-new-privileges:true`,
      );
      for (const port of svc.ports ?? []) {
        assert.equal(port.host_ip, '127.0.0.1');
      }
    }

    for (const [netName, netDef] of Object.entries(combinedCfg.networks ?? {})) {
      assert.equal(
        netDef.enable_ipv6,
        false,
        `Combined desktop network '${netName}' must preserve enable_ipv6: false`,
      );
    }
    const egressWanMembers = Object.entries(combinedCfg.services ?? {})
      .filter(([, svc]) => Object.prototype.hasOwnProperty.call(svc.networks ?? {}, 'egress-wan'))
      .map(([name]) => name);
    assert.deepEqual(
      egressWanMembers,
      ['egress-proxy'],
      'Combined desktop egress-wan must remain joined SOLELY by egress-proxy',
    );
  });

  // 3. Static sbx manifest validation, digest parity, egress-proxy allowlist parity, and unauth error
  await runStep('Static sbx manifests, digest parity, and egress-proxy allowlist parity', async () => {
    const manifestText = fs.readFileSync(SBX_MANIFEST, 'utf8');
    const policyText = fs.readFileSync(SBX_POLICY, 'utf8');
    const manifest = parseStrictYaml(manifestText, SBX_MANIFEST);
    const policy = parseStrictYaml(policyText, SBX_POLICY);

    // Validate real sbx v0.47+ schemaVersion: "1" manifest structure
    assert.equal(manifest.schemaVersion, '1');
    assert.equal(manifest.name, 'wa-mcp-gateway');
    assert.equal(manifest.agent, 'shell');
    assert.equal(manifest.sandboxOptions?.template, 'docker.io/local/wa-mcp-gateway-sandbox:local');
    assert.equal(manifest.sandboxOptions?.pullPolicy, 'never');
    assert.equal(manifest.sandboxOptions?.skills, 'off');
    assert.ok(
      typeof manifest.sandboxOptions?.cpus === 'number' && manifest.sandboxOptions.cpus >= 1,
      'sbx sandboxOptions.cpus must be a number >= 1',
    );
    assert.ok(
      typeof manifest.sandboxOptions?.memory === 'string' && manifest.sandboxOptions.memory.length > 0,
      'sbx sandboxOptions.memory must be a non-empty string',
    );
    assert.equal(
      manifest.workspace,
      undefined,
      'sbx manifest must omit workspace so the host repo is not mounted into the microVM by default',
    );
    assert.ok(
      Array.isArray(manifest.ports) &&
        manifest.ports.length === 1 &&
        manifest.ports[0].hostIP === '127.0.0.1' &&
        manifest.ports[0].sandbox === 8788 &&
        manifest.ports[0].host === 8788,
      'sbx manifest ports must publish exclusively 127.0.0.1:8788 -> 8788',
    );

    // Validate immutable Node 26 digest pinning across all root Dockerfile stages (including --platform=$BUILDPLATFORM)
    const rootDockerfileText = fs.readFileSync(ROOT_DOCKERFILE, 'utf8');
    const rootNodeFromLines = [
      ...rootDockerfileText.matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(node:26-bookworm-slim\S*)/gm),
    ].map((m) => m[1]);
    assert.ok(
      rootNodeFromLines.length >= 2,
      'Root Dockerfile must pin node:26-bookworm-slim by sha256 digest on both target base and $BUILDPLATFORM manifests stages',
    );
    const rootDigests = rootNodeFromLines.map((ref) => {
      const match = /^node:26-bookworm-slim@(sha256:[a-f0-9]{64})$/.exec(ref);
      assert.ok(match, `Root Dockerfile stage must pin immutable sha256 digest (got '${ref}')`);
      return match[1];
    });
    assert.ok(
      rootDigests.every((d) => d === rootDigests[0]),
      'Root Dockerfile must use the exact same node:26-bookworm-slim sha256 digest across all stages',
    );

    // Validate deploy/sandbox/Dockerfile.sandbox DinD shell template digest, labels, and non-root USER
    const sbxDockerfileText = fs.readFileSync(SBX_DOCKERFILE, 'utf8');
    const sbxFromLines = [...sbxDockerfileText.matchAll(/^\s*FROM\s+(\S+)/gm)].map((m) => m[1]);
    assert.ok(sbxFromLines.length >= 1, 'Dockerfile.sandbox must declare a FROM image');
    for (const ref of sbxFromLines) {
      assert.match(
        ref,
        /@sha256:[a-f0-9]{64}$/,
        `Dockerfile.sandbox FROM image must be pinned by immutable sha256 digest (got '${ref}')`,
      );
    }
    assert.match(
      sbxDockerfileText,
      /com\.docker\.sandboxes\.start-docker="true"/,
      'Dockerfile.sandbox must set com.docker.sandboxes.start-docker="true"',
    );
    assert.match(
      sbxDockerfileText,
      /com\.docker\.sandboxes\.flavor="shell"/,
      'Dockerfile.sandbox must set com.docker.sandboxes.flavor="shell"',
    );
    const sbxUserMatches = [...sbxDockerfileText.matchAll(/^\s*USER\s+(\S+)/gm)].map((m) => m[1]);
    assert.ok(sbxUserMatches.length >= 1, 'Dockerfile.sandbox must set a non-root USER');
    const finalSbxUser = sbxUserMatches[sbxUserMatches.length - 1];
    assert.ok(
      finalSbxUser !== 'root' && finalSbxUser !== '0' && finalSbxUser !== '0:0',
      `Dockerfile.sandbox USER must be non-root (got '${finalSbxUser}')`,
    );

    // Exact allowlist parity with compiled apps/egress-proxy
    const egressParserPath = path.join(REPO_ROOT, 'apps', 'egress-proxy', 'dist', 'parser.js');
    assert.ok(
      fs.existsSync(egressParserPath),
      'apps/egress-proxy/dist/parser.js not found — run `npm run build` first',
    );
    const egressParser = await import(pathToFileURL(egressParserPath).href);
    const expectedDomains = [...egressParser.DEFAULT_ALLOWED_DOMAINS].sort();
    const expectedPorts = [...egressParser.DEFAULT_ALLOWED_PORTS].sort((a, b) => a - b);

    assert.equal(policy.apiVersion, 'sbx.wa-mcp-gateway.dev/v1');
    assert.equal(policy.kind, 'EgressPolicy');
    assert.equal(policy.spec?.defaultAction, 'deny');
    assert.equal(policy.spec?.allowIpLiterals, false);
    assert.equal(policy.spec?.allowPrivateNetworks, false);
    assert.equal(policy.spec?.ipv6Enabled, false);
    assert.deepEqual(policy.spec?.allowedMethods, ['CONNECT']);
    assert.deepEqual([...(policy.spec?.allowedDomains ?? [])].sort(), expectedDomains);
    assert.deepEqual([...(policy.spec?.allowedPorts ?? [])].sort((a, b) => a - b), expectedPorts);

    // Unauthenticated sbx-helper.sh smoke must fail fast and instruct `sbx login`
    const missingBinRes = execCmd(SBX_HELPER, ['smoke'], {
      env: { SBX_BIN: '/nonexistent-sbx-cli' },
      allowNonZero: true,
      timeoutMs: 10_000,
    });
    assert.notEqual(missingBinRes.status, 0, 'sbx-helper.sh smoke must fail when sbx is unavailable');
    assert.match(
      missingBinRes.stderr,
      /sbx login/i,
      'sbx-helper.sh failure message must explicitly instruct `sbx login`',
    );

    // Test fake unauthenticated and authenticated sbx stubs (verifying real `ls` and `env plan <manifest>` calls)
    const stubDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-sbx-stub-'));
    try {
      const unauthStubBin = path.join(stubDir, 'sbx-unauth');
      fs.writeFileSync(
        unauthStubBin,
        [
          '#!/usr/bin/env bash',
          'if [[ "${1:-}" == "ls" ]]; then',
          '  echo "Error: not logged in; run sbx login" >&2',
          '  exit 1',
          'fi',
          'echo "Unexpected sbx invocation: $*" >&2',
          'exit 99',
          '',
        ].join('\n'),
        { mode: 0o755 },
      );
      const unauthRes = execCmd(SBX_HELPER, ['smoke'], {
        env: { SBX_BIN: unauthStubBin },
        allowNonZero: true,
        timeoutMs: 10_000,
      });
      assert.notEqual(unauthRes.status, 0, 'sbx-helper.sh smoke must fail when unauthenticated');
      assert.match(unauthRes.stderr, /sbx login/i);

      const authStubBin = path.join(stubDir, 'sbx-auth');
      fs.writeFileSync(
        authStubBin,
        [
          '#!/usr/bin/env bash',
          'if [[ "${1:-}" == "ls" && "$#" -eq 1 ]]; then',
          '  echo "SANDBOX   AGENT   STATUS"',
          '  exit 0',
          'fi',
          'if [[ "${1:-}" == "env" && "${2:-}" == "plan" && "$#" -eq 3 && "${3:-}" == *wa-gateway.sbxenv.yaml ]]; then',
          '  echo "Plan: wa-mcp-gateway (no host changes)"',
          '  exit 0',
          'fi',
          'echo "Unexpected sbx invocation: $*" >&2',
          'exit 99',
          '',
        ].join('\n'),
        { mode: 0o755 },
      );
      const authRes = execCmd(SBX_HELPER, ['smoke'], {
        env: { SBX_BIN: authStubBin },
        allowNonZero: true,
        timeoutMs: 10_000,
      });
      assert.equal(
        authRes.status,
        0,
        `sbx-helper.sh smoke must succeed with authenticated sbx stub (stderr: ${authRes.stderr})`,
      );
      assert.match(authRes.stdout, /Plan: wa-mcp-gateway/);
    } finally {
      fs.rmSync(stubDir, { recursive: true, force: true });
    }
  });

  // 4. Isolated temp directory + slot-secret helper verification
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-sandbox-test-'));
  const secretsDir = path.join(tmpRoot, 'secrets');
  const ownerSockDir = path.join(tmpRoot, 'run');
  fs.mkdirSync(ownerSockDir, { recursive: true, mode: 0o700 });

  const hostUid = typeof process.getuid === 'function' && process.getuid() > 0 ? process.getuid() : 10001;
  const hostGid = typeof process.getgid === 'function' && process.getgid() > 0 ? process.getgid() : 10001;
  const mcpPort = await allocateFreeLoopbackPort();
  const projectName = `wa-sbx-test-${crypto.randomBytes(4).toString('hex')}`;

  const composeEnv = {
    WA_UID: String(hostUid),
    WA_GID: String(hostGid),
    WA_MCP_PORT: String(mcpPort),
    WA_SECRETS_DIR: secretsDir,
    WA_OWNER_SOCK_DIR: ownerSockDir,
    WA_LOG_LEVEL: 'warn',
  };

  const composeArgs = ['-p', projectName, '-f', COMPOSE_FILE, '--profile', 'slot-1'];
  const ownerSockPath = path.join(ownerSockDir, 'owner.sock');
  let hostProbeServer = null;

  const ownerSocketRequest = async ({ method = 'GET', reqPath, headers = {}, body } = {}) => {
    // Docker on macOS runs in a VM: a Unix socket a container creates on a bind mount
    // cannot be connected from the host, so run the request inside the broker container.
    if (process.platform !== 'darwin') {
      return await httpRequestRaw({ socketPath: ownerSockPath, method, reqPath, headers, body });
    }
    const spec = { method, path: reqPath, headers, body };
    const script = `
      const http = require('node:http');
      const spec = JSON.parse(process.argv[1]);
      const req = http.request({
        socketPath: '/run/wa-gateway/owner.sock',
        method: spec.method,
        path: spec.path,
        headers: spec.headers,
        timeout: 10000,
      }, (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          process.stdout.write(JSON.stringify({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }));
        });
      });
      req.once('error', (err) => {
        process.stderr.write(err instanceof Error ? err.message : String(err));
        process.exit(1);
      });
      req.once('timeout', () => req.destroy(new Error('HTTP request timed out')));
      if (spec.body !== undefined) {
        req.write(spec.body);
      }
      req.end();
    `;
    const result = execCmd(
      'docker',
      ['compose', ...composeArgs, 'exec', '-T', 'broker', 'node', '-e', script, JSON.stringify(spec)],
      { env: composeEnv, timeoutMs: 20_000 },
    );
    return JSON.parse(result.stdout.trim());
  };

  try {
    await runStep('generate-slot-secrets.sh creates 0400 unique secrets without overwriting', () => {
      execCmd(SECRET_SCRIPT, ['--dir', secretsDir, '--slots', '3']);
      const seenValues = new Set();
      for (const name of ['slot-1.secret', 'slot-2.secret', 'slot-3.secret']) {
        const fullPath = path.join(secretsDir, name);
        const st = fs.statSync(fullPath);
        assert.equal(st.mode & 0o777, 0o400, `${name} must have mode 0400`);
        const content = fs.readFileSync(fullPath, 'utf8').trim();
        assert.match(content, /^[a-f0-9]{64}$/, `${name} must be a 32-byte hex secret`);
        assert.ok(!seenValues.has(content), `${name} must be unique`);
        seenValues.add(content);
      }
      assert.equal(
        fs.existsSync(path.join(secretsDir, 'bootstrap.secret')),
        false,
        'generate-slot-secrets.sh must not create unused bootstrap.secret',
      );

      const slot1Before = fs.readFileSync(path.join(secretsDir, 'slot-1.secret'), 'utf8');
      execCmd(SECRET_SCRIPT, ['--dir', secretsDir, '--slots', '3']);
      const slot1After = fs.readFileSync(path.join(secretsDir, 'slot-1.secret'), 'utf8');
      assert.equal(slot1After, slot1Before, 'Re-running without --force must preserve existing secrets');
    });

    // 5. Build all 4 Docker targets and verify zero native thumbnail addons (sharp/jimp) in transport-worker
    await runStep('Build all 4 hardened multi-stage Docker targets & verify zero sharp/jimp in transport-worker', () => {
      for (const target of ['broker', 'transport-worker', 'egress-proxy', 'mcp-server']) {
        execCmd(
          'docker',
          ['build', '--target', target, '-t', `wa-mcp-gateway/${target}:local`, '.'],
          { timeoutMs: 300_000 },
        );
      }

      const addonCheck = execCmd(
        'docker',
        [
          'run',
          '--rm',
          'wa-mcp-gateway/transport-worker:local',
          'node',
          '-e',
          "const fs=require('node:fs');if(fs.existsSync('/app/node_modules/sharp')||fs.existsSync('/app/node_modules/jimp')){process.exit(1)}process.exit(0);",
        ],
        { timeoutMs: 30_000 },
      );
      assert.equal(
        addonCheck.status,
        0,
        'wa-mcp-gateway/transport-worker:local MUST NOT contain /app/node_modules/sharp or /app/node_modules/jimp',
      );
    });

    // 6. Launch isolated Compose stack
    await runStep(`Start isolated Compose stack (${projectName}) and wait for healthy services + slot-1 online`, async () => {
      execCmd('docker', ['compose', ...composeArgs, 'up', '-d'], {
        env: composeEnv,
        timeoutMs: 120_000,
      });

      await waitForCondition('broker owner.sock healthy & slot-1 online', 45_000, async () => {
        if (!fs.existsSync(ownerSockPath)) return false;
        const res = await ownerSocketRequest({ reqPath: '/owner/health' });
        if (res.statusCode !== 200) return false;
        const body = JSON.parse(res.body);
        const slot1 = body.slots?.find((s) => s.slotId === 'slot-1');
        return body.status === 'ok' && slot1?.online === true;
      });

      await waitForCondition('mcp-server loopback /healthz ready', 30_000, async () => {
        const res = await httpRequestRaw({
          host: '127.0.0.1',
          port: mcpPort,
          reqPath: '/healthz',
          headers: { Host: `127.0.0.1:${mcpPort}` },
        });
        return res.statusCode === 200;
      });
    });

    const containerIds = {
      broker: getContainerId(projectName, 'broker'),
      egressProxy: getContainerId(projectName, 'egress-proxy'),
      mcpServer: getContainerId(projectName, 'mcp-server'),
      transportSlot1: getContainerId(projectName, 'transport-slot-1'),
    };

    // 7.1 Container hardening inspection
    await runStep('Container hardening flags, tmpfs >= 192 MiB, isolated volumes, zero docker.sock', () => {
      for (const [serviceName, cid] of Object.entries(containerIds)) {
        const info = inspectJson(['inspect', cid])[0];
        assert.ok(info, `Missing docker inspect data for ${serviceName}`);
        assert.equal(info.HostConfig.ReadonlyRootfs, true, `${serviceName}: ReadonlyRootfs must be true`);
        assert.ok(
          Array.isArray(info.HostConfig.CapDrop) && info.HostConfig.CapDrop.includes('ALL'),
          `${serviceName}: CapDrop must include ALL`,
        );
        assert.ok(
          Array.isArray(info.HostConfig.SecurityOpt) &&
            info.HostConfig.SecurityOpt.includes('no-new-privileges:true'),
          `${serviceName}: SecurityOpt must include no-new-privileges:true`,
        );
        assert.equal(info.HostConfig.Init, true, `${serviceName}: init must be true`);
        assert.ok(info.HostConfig.PidsLimit > 0, `${serviceName}: PidsLimit must be set`);
        assert.ok(info.HostConfig.Memory > 0, `${serviceName}: Memory limit must be set`);

        // Non-root UID check
        const uidOut = execCmd('docker', ['exec', cid, 'id', '-u']).stdout.trim();
        const uidNum = Number.parseInt(uidOut, 10);
        assert.ok(Number.isInteger(uidNum) && uidNum > 0, `${serviceName}: must run as non-root UID (got ${uidOut})`);

        // Zero /var/run/docker.sock mounts
        for (const mount of info.Mounts ?? []) {
          assert.ok(
            !String(mount.Source).includes('docker.sock') &&
              !String(mount.Destination).includes('docker.sock'),
            `${serviceName}: forbidden docker.sock mount detected`,
          );
        }
      }

      // Verify transport-slot-1 /tmp tmpfs >= 192 MiB
      const transportInfo = inspectJson(['inspect', containerIds.transportSlot1])[0];
      const tmpfsSpec = transportInfo.HostConfig?.Tmpfs?.['/tmp'];
      assert.ok(typeof tmpfsSpec === 'string', 'transport-slot-1 must define /tmp tmpfs');
      const minBytes = 192 * 1024 * 1024;
      assert.ok(
        parseTmpfsSizeBytes(tmpfsSpec) >= minBytes,
        `transport-slot-1 /tmp tmpfs must be >= 192 MiB (got '${tmpfsSpec}')`,
      );
      assert.match(tmpfsSpec, /noexec/, 'transport-slot-1 /tmp tmpfs must be noexec');

      // Verify broker has separate named volumes for data, blobs, backups
      const brokerInfo = inspectJson(['inspect', containerIds.broker])[0];
      const mountsByDest = new Map((brokerInfo.Mounts ?? []).map((m) => [m.Destination, m]));
      assert.equal(mountsByDest.get('/var/lib/wa-gateway/data')?.Type, 'volume');
      assert.equal(mountsByDest.get('/var/lib/wa-gateway/blobs')?.Type, 'volume');
      assert.equal(mountsByDest.get('/var/lib/wa-gateway/backups')?.Type, 'volume');
      assert.notEqual(
        mountsByDest.get('/var/lib/wa-gateway/data')?.Name,
        mountsByDest.get('/var/lib/wa-gateway/blobs')?.Name,
      );
      assert.notEqual(
        mountsByDest.get('/var/lib/wa-gateway/data')?.Name,
        mountsByDest.get('/var/lib/wa-gateway/backups')?.Name,
      );
    });

    // 7.2 Network topology: egress-wan sole membership & EnableIPv6: false on ALL networks
    await runStep('Network topology: egress-wan sole membership & EnableIPv6: false on all stack networks', () => {
      const netNames = execCmd('docker', [
        'network',
        'ls',
        '--filter',
        `label=com.docker.compose.project=${projectName}`,
        '--format',
        '{{.Name}}',
      ])
        .stdout.trim()
        .split('\n')
        .filter(Boolean);

      assert.ok(netNames.length >= 4, `Expected at least 4 project networks, found ${netNames.length}`);

      let checkedBrokerMcp = false;
      let checkedEgressWan = false;
      let checkedMcpIngress = false;

      for (const netName of netNames) {
        const netInfo = inspectJson(['network', 'inspect', netName])[0];
        assert.equal(netInfo.EnableIPv6, false, `Network '${netName}' MUST have EnableIPv6: false`);

        const shortName = netInfo.Labels?.['com.docker.compose.network'] ?? netName;
        const containerKeys = Object.keys(netInfo.Containers ?? {});

        if (shortName === 'egress-wan') {
          checkedEgressWan = true;
          assert.equal(netInfo.Internal, false, 'egress-wan must be non-internal');
          assert.equal(containerKeys.length, 1, 'egress-wan must have SOLE membership (1 container)');
          assert.equal(
            containerKeys[0],
            containerIds.egressProxy,
            'egress-wan sole member MUST be egress-proxy',
          );
        } else if (shortName === 'mcp-ingress') {
          checkedMcpIngress = true;
          assert.equal(
            netInfo.Options?.['com.docker.network.bridge.enable_ip_masquerade'],
            'false',
            'mcp-ingress must disable IP masquerade',
          );
          assert.equal(containerKeys.length, 1, 'mcp-ingress must contain ONLY mcp-server');
          assert.equal(containerKeys[0], containerIds.mcpServer);
        } else {
          if (shortName === 'broker-mcp') {
            checkedBrokerMcp = true;
          }
          assert.equal(netInfo.Internal, true, `Network '${shortName}' MUST have Internal: true`);
        }
      }

      assert.ok(checkedBrokerMcp, 'broker-mcp network was not found');
      assert.ok(checkedEgressWan, 'egress-wan network was not found');
      assert.ok(checkedMcpIngress, 'mcp-ingress network was not found');

      // Verify mcp-server port binding is strictly 127.0.0.1
      const mcpInfo = inspectJson(['inspect', containerIds.mcpServer])[0];
      const bindings = mcpInfo.NetworkSettings?.Ports?.['8788/tcp'] ?? [];
      assert.equal(bindings.length, 1, 'mcp-server must publish exactly one port binding');
      assert.equal(bindings[0].HostIp, '127.0.0.1', 'mcp-server MUST bind ONLY to 127.0.0.1');
      assert.equal(bindings[0].HostPort, String(mcpPort));
    });

    // 7.3 Zero internet egress from broker and mcp-server + host-gateway listener isolation
    await runStep('Zero internet egress from broker & mcp-server, and host-gateway isolation', async () => {
      const tcpProbeScript = (host, port) =>
        `const net=require('node:net');const s=net.connect({host:${JSON.stringify(host)},port:${port}});s.setTimeout(2000,()=>{s.destroy();process.exit(1)});s.on('connect',()=>{s.destroy();process.exit(0)});s.on('error',()=>process.exit(1));`;

      // broker -> 1.1.1.1:443 must fail
      const brokerWan = execCmd('docker', ['exec', containerIds.broker, 'node', '-e', tcpProbeScript('1.1.1.1', 443)], {
        allowNonZero: true,
        timeoutMs: 15_000,
      });
      assert.notEqual(brokerWan.status, 0, 'broker must NOT have internet egress to 1.1.1.1:443');

      // mcp-server -> 1.1.1.1:443 must fail (enable_ip_masquerade=false)
      const mcpWan = execCmd('docker', ['exec', containerIds.mcpServer, 'node', '-e', tcpProbeScript('1.1.1.1', 443)], {
        allowNonZero: true,
        timeoutMs: 15_000,
      });
      assert.notEqual(mcpWan.status, 0, 'mcp-server must NOT have internet egress to 1.1.1.1:443');

      // Start host-local listener on 127.0.0.1 and verify mcp-server cannot reach it via bridge gateway
      const hostProbePort = await allocateFreeLoopbackPort();
      hostProbeServer = net.createServer((sock) => sock.end('HOST_SECRET'));
      await new Promise((resolve, reject) => {
        hostProbeServer.once('error', reject);
        hostProbeServer.listen(hostProbePort, '127.0.0.1', resolve);
      });

      const mcpNetInfo = inspectJson(['network', 'inspect', `${projectName}_mcp-ingress`])[0];
      const gatewayIp = mcpNetInfo?.IPAM?.Config?.[0]?.Gateway;
      assert.ok(typeof gatewayIp === 'string' && gatewayIp.length > 0, 'Expected mcp-ingress gateway IP');

      const mcpGatewayProbe = execCmd(
        'docker',
        ['exec', containerIds.mcpServer, 'node', '-e', tcpProbeScript(gatewayIp, hostProbePort)],
        { allowNonZero: true, timeoutMs: 15_000 },
      );
      assert.notEqual(
        mcpGatewayProbe.status,
        0,
        `mcp-server must NOT reach host loopback listener via bridge gateway ${gatewayIp}:${hostProbePort}`,
      );
    });

    // 7.4 Direct non-proxy TCP & public DNS resolution must fail inside transport-slot-1
    await runStep('Direct non-proxy route & public DNS resolution (example.com) fail inside transport-slot-1', () => {
      const directTcpScript =
        "const net=require('node:net');const s=net.connect({host:'1.1.1.1',port:443});s.setTimeout(2000,()=>{s.destroy();process.exit(1)});s.on('connect',()=>{s.destroy();process.exit(0)});s.on('error',()=>process.exit(1));";
      const directRes = execCmd(
        'docker',
        ['exec', containerIds.transportSlot1, 'node', '-e', directTcpScript],
        { allowNonZero: true, timeoutMs: 15_000 },
      );
      assert.notEqual(directRes.status, 0, 'Direct non-proxy TCP to 1.1.1.1:443 must fail inside transport-slot-1');

      const dnsScript =
        "require('node:dns').promises.resolve('example.com').then(()=>process.exit(0),()=>process.exit(1));";
      const dnsRes = execCmd(
        'docker',
        ['exec', containerIds.transportSlot1, 'node', '-e', dnsScript],
        { allowNonZero: true, timeoutMs: 15_000 },
      );
      assert.notEqual(
        dnsRes.status,
        0,
        'Real public DNS resolution of example.com must fail inside transport-slot-1 internal namespace',
      );
    });

    // 7.5 Egress proxy rejection checks from transport-slot-1 -> http://egress-proxy:3128
    await runStep('Egress proxy enforces 403 (IP literal, loopback, non-WhatsApp) and 405 (non-CONNECT)', () => {
      const proxyProbe = (rawRequest) => {
        const script = `
          const net = require('node:net');
          const s = net.connect(3128, 'egress-proxy');
          let out = '';
          s.setTimeout(5000, () => { s.destroy(); process.exit(2); });
          s.on('connect', () => { s.write(${JSON.stringify(rawRequest)}); });
          s.on('data', (d) => {
            out += d.toString('utf8');
            if (out.includes('\\r\\n\\r\\n')) {
              process.stdout.write(out.split('\\r\\n')[0]);
              s.destroy();
              process.exit(0);
            }
          });
          s.on('error', (e) => { process.stderr.write(e.message); process.exit(1); });
        `;
        return execCmd('docker', ['exec', containerIds.transportSlot1, 'node', '-e', script], {
          timeoutMs: 15_000,
        }).stdout.trim();
      };

      assert.match(
        proxyProbe('CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n'),
        /^HTTP\/1\.1 403 /,
        'IP-literal CONNECT 1.1.1.1:443 must return 403',
      );
      assert.match(
        proxyProbe('CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n'),
        /^HTTP\/1\.1 403 /,
        'Loopback CONNECT 127.0.0.1:443 must return 403',
      );
      assert.match(
        proxyProbe('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n'),
        /^HTTP\/1\.1 403 /,
        'Non-allowlisted CONNECT example.com:443 must return 403',
      );
      assert.match(
        proxyProbe('GET http://whatsapp.com/ HTTP/1.1\r\nHost: whatsapp.com\r\n\r\n'),
        /^HTTP\/1\.1 405 /,
        'Non-CONNECT GET http://whatsapp.com/ must return 405',
      );
    });

    // 7.6 Loopback MCP reachability, Origin/Host 403, unauthenticated /mcp 401
    await runStep('Loopback mcp-server /healthz (200), Origin/Host (403), unauthenticated /mcp (401)', async () => {
      const health = await httpRequestRaw({
        host: '127.0.0.1',
        port: mcpPort,
        reqPath: '/healthz',
        headers: { Host: `127.0.0.1:${mcpPort}` },
      });
      assert.equal(health.statusCode, 200);
      assert.deepEqual(JSON.parse(health.body), { ok: true });

      const originRejected = await httpRequestRaw({
        host: '127.0.0.1',
        port: mcpPort,
        reqPath: '/healthz',
        headers: {
          Host: `127.0.0.1:${mcpPort}`,
          Origin: 'https://evil.example',
        },
      });
      assert.equal(originRejected.statusCode, 403, 'Origin header MUST be rejected with 403');

      const hostRejected = await httpRequestRaw({
        host: '127.0.0.1',
        port: mcpPort,
        method: 'POST',
        reqPath: '/mcp',
        headers: {
          Host: 'evil.example:8788',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
      });
      assert.equal(hostRejected.statusCode, 403, 'Non-allowlisted Host header MUST return 403');

      const unauthMcp = await httpRequestRaw({
        host: '127.0.0.1',
        port: mcpPort,
        method: 'POST',
        reqPath: '/mcp',
        headers: {
          Host: `127.0.0.1:${mcpPort}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
      });
      assert.equal(unauthMcp.statusCode, 401, 'Unauthenticated /mcp initialize MUST return 401');
    });

    // 7.7 Durable state persistence across broker restart
    await runStep('Durable state persists intact across `docker compose restart broker`', async () => {
      const bootstrapFile = path.join(ownerSockDir, 'bootstrap-secret');
      assert.ok(fs.existsSync(bootstrapFile), 'Expected broker to create one-time bootstrap-secret');
      const bootstrapSecret = fs.readFileSync(bootstrapFile, 'utf8').trim();
      assert.ok(bootstrapSecret.length >= 16, 'Expected non-empty bootstrap secret');

      // Initialize owner step-up factor
      const initRes = await ownerSocketRequest({
        method: 'POST',
        reqPath: '/owner/init',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          bootstrapSecret,
          factor: {
            factorType: 'passphrase',
            label: 'sandbox-test-passphrase',
            passphrase: 'correct-horse-battery-staple-2026!',
          },
        }),
      });
      assert.equal(initRes.statusCode, 200, `POST /owner/init failed: ${initRes.body}`);

      // Bind an account to online slot-1
      const addAcctRes = await ownerSocketRequest({
        method: 'POST',
        reqPath: '/owner/accounts',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: 'acct_persist_check',
          displayName: 'Persistence Check Account',
          slotId: 'slot-1',
        }),
      });
      assert.equal(addAcctRes.statusCode, 201, `POST /owner/accounts failed: ${addAcctRes.body}`);

      // Verify WAL + synchronous=FULL + foreign_keys=ON + mountSafe before restart
      const preHealth = JSON.parse(
        (await ownerSocketRequest({ reqPath: '/owner/health' })).body,
      );
      assert.equal(preHealth.stepUpEnrolled, true);
      assert.equal(preHealth.sqlite.journalMode, 'wal');
      assert.equal(preHealth.sqlite.synchronous, 2);
      assert.equal(preHealth.sqlite.foreignKeys, 1);
      assert.equal(preHealth.sqlite.mountSafe, true);

      // Restart broker container while preserving named volumes
      execCmd('docker', ['compose', ...composeArgs, 'restart', 'broker'], {
        env: composeEnv,
        timeoutMs: 60_000,
      });

      await waitForCondition('broker healthy after restart', 30_000, async () => {
        if (!fs.existsSync(ownerSockPath)) return false;
        const res = await ownerSocketRequest({ reqPath: '/owner/health' });
        return res.statusCode === 200;
      });

      const postHealth = JSON.parse(
        (await ownerSocketRequest({ reqPath: '/owner/health' })).body,
      );
      assert.equal(postHealth.stepUpEnrolled, true, 'Step-up enrollment must persist across restart');

      const postAccounts = JSON.parse(
        (await ownerSocketRequest({ reqPath: '/owner/accounts' })).body,
      );
      const found = postAccounts.accounts?.find((a) => a.id === 'acct_persist_check');
      assert.ok(found, 'Account acct_persist_check must persist across broker restart');
      assert.equal(found.slotId, 'slot-1');
    });

    // 7.8 Network-dependent live WhatsApp CONNECT check (tagged explicitly)
    if (process.env.WA_LIVE_NETWORK_TEST === '1') {
      await runStep('[network-dependent] CONNECT web.whatsapp.com:443 via egress-proxy returns 200', () => {
        const script = `
          const net = require('node:net');
          const s = net.connect(3128, 'egress-proxy');
          let out = '';
          s.setTimeout(10000, () => { s.destroy(); process.exit(2); });
          s.on('connect', () => {
            s.write('CONNECT web.whatsapp.com:443 HTTP/1.1\\r\\nHost: web.whatsapp.com:443\\r\\n\\r\\n');
          });
          s.on('data', (d) => {
            out += d.toString('utf8');
            if (out.includes('\\r\\n\\r\\n')) {
              process.stdout.write(out.split('\\r\\n')[0]);
              s.destroy();
              process.exit(0);
            }
          });
          s.on('error', (e) => { process.stderr.write(e.message); process.exit(1); });
        `;
        const statusLine = execCmd('docker', ['exec', containerIds.transportSlot1, 'node', '-e', script], {
          timeoutMs: 20_000,
        }).stdout.trim();
        assert.match(
          statusLine,
          /^HTTP\/1\.1 200 Connection Established/i,
          `Expected 200 Connection Established, got: '${statusLine}'`,
        );
      });
    } else {
      skipStep(
        '[network-dependent] CONNECT web.whatsapp.com:443 -> 200 Connection Established',
        'set WA_LIVE_NETWORK_TEST=1 to enable live WAN probe',
      );
    }
  } finally {
    if (hostProbeServer !== null) {
      await new Promise((resolve) => hostProbeServer.close(() => resolve()));
    }
    try {
      execCmd('docker', ['compose', ...composeArgs, 'down', '-v', '--remove-orphans'], {
        env: composeEnv,
        allowNonZero: true,
        timeoutMs: 60_000,
      });
    } catch {
      // Best-effort cleanup
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  process.stdout.write(
    `\n=== Sandbox verification complete: ${passedCount} passed, ${skippedCount} skipped ===\n`,
  );
}

main().catch((err) => {
  process.stderr.write(`\nSandbox verification FAILED: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
