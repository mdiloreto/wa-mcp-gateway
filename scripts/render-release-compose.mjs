#!/usr/bin/env node
/**
 * Renders release distribution manifests from multi-arch GHCR image digests:
 * - image-digests.json (structured immutable digest manifest)
 * - image-digests.txt  (canonical newline-separated repo@sha256:... refs)
 * - compose.desktop.yaml (digest-pinned zero-clone Docker Desktop manifest)
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_IMAGE_REGISTRY = 'ghcr.io/mdiloreto/wa-mcp-gateway';

export const REQUIRED_IMAGE_ROLES = [
  'broker',
  'transport-worker',
  'egress-proxy',
  'mcp-server',
];

export const ROLE_ENV_VAR_MAP = {
  broker: 'WA_GATEWAY_BROKER_IMAGE',
  'transport-worker': 'WA_GATEWAY_TRANSPORT_IMAGE',
  'egress-proxy': 'WA_GATEWAY_EGRESS_IMAGE',
  'mcp-server': 'WA_GATEWAY_MCP_IMAGE',
};

const SEMVER_TAG_REGEX =
  /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const SEMVER_VERSION_REGEX =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const DIGEST_REGEX = /^sha256:[0-9a-f]{64}$/;

/**
 * Validates and parses a release tag (`vX.Y.Z` or `vX.Y.Z-rc.1`).
 */
export function parseSemVerTag(rawTag) {
  if (typeof rawTag !== 'string') {
    throw new Error('Release tag must be a string');
  }
  const trimmed = rawTag.trim();
  const match = SEMVER_TAG_REGEX.exec(trimmed);
  if (!match) {
    throw new Error(
      `Invalid SemVer release tag "${rawTag}". Expected vX.Y.Z or vX.Y.Z-prerelease (no build metadata).`,
    );
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  const prerelease = match[4] ?? null;
  const version = prerelease ? `${major}.${minor}.${patch}-${prerelease}` : `${major}.${minor}.${patch}`;
  return {
    tag: trimmed,
    version,
    major,
    minor,
    patch,
    prerelease,
    isPrerelease: prerelease !== null,
  };
}

/**
 * Validates a SemVer version string (`X.Y.Z` or `X.Y.Z-rc.1`).
 */
export function parseSemVerVersion(rawVersion) {
  if (typeof rawVersion !== 'string') {
    throw new Error('Release version must be a string');
  }
  const trimmed = rawVersion.trim().replace(/^v/, '');
  const match = SEMVER_VERSION_REGEX.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid SemVer version "${rawVersion}".`);
  }
  return parseSemVerTag(`v${trimmed}`);
}

/**
 * Normalizes and validates an OCI sha256 digest (`sha256:<64 lowercase hex>` or `repo@sha256:...`).
 */
export function normalizeDigest(rawDigest, roleLabel = 'image') {
  if (typeof rawDigest !== 'string') {
    throw new Error(`Digest for ${roleLabel} must be a string`);
  }
  const trimmed = rawDigest.trim();
  const atIndex = trimmed.lastIndexOf('@');
  const candidate = (atIndex >= 0 ? trimmed.slice(atIndex + 1) : trimmed).toLowerCase();
  if (!DIGEST_REGEX.test(candidate)) {
    throw new Error(
      `Invalid sha256 digest for ${roleLabel}: "${rawDigest}" (expected sha256:<64 hex chars>)`,
    );
  }
  return candidate;
}

/**
 * Normalizes a digests object or manifest JSON into `{ [role]: 'sha256:...' }`.
 */
export function normalizeDigestsMap(rawInput) {
  if (!rawInput || typeof rawInput !== 'object') {
    throw new Error('Digests input must be a JSON object');
  }

  const source =
    rawInput.images && typeof rawInput.images === 'object' ? rawInput.images : rawInput;

  const normalized = {};
  for (const role of REQUIRED_IMAGE_ROLES) {
    const entry = source[role];
    if (entry === undefined || entry === null) {
      throw new Error(`Missing image digest for required role "${role}"`);
    }
    const rawDigest =
      typeof entry === 'string'
        ? entry
        : typeof entry === 'object' && typeof entry.digest === 'string'
          ? entry.digest
          : typeof entry === 'object' && typeof entry.ref === 'string'
            ? entry.ref
            : null;
    if (!rawDigest) {
      throw new Error(`Invalid digest entry for role "${role}"`);
    }
    normalized[role] = normalizeDigest(rawDigest, role);
  }
  return normalized;
}

/**
 * Builds the canonical `image-digests.json` manifest object.
 */
export function buildDigestManifest({
  version,
  tag,
  registry = DEFAULT_IMAGE_REGISTRY,
  digests,
}) {
  const parsed = tag ? parseSemVerTag(tag) : parseSemVerVersion(version);
  if (version && parsed.version !== String(version).trim().replace(/^v/, '')) {
    throw new Error(`Version "${version}" does not match tag "${parsed.tag}"`);
  }
  const cleanRegistry = String(registry || DEFAULT_IMAGE_REGISTRY).trim().replace(/\/+$/, '');
  if (!cleanRegistry) {
    throw new Error('Image registry must be non-empty');
  }

  const digestMap = normalizeDigestsMap(digests);
  const images = {};
  for (const role of REQUIRED_IMAGE_ROLES) {
    const repository = `${cleanRegistry}/${role}`;
    const digest = digestMap[role];
    images[role] = {
      repository,
      digest,
      ref: `${repository}@${digest}`,
    };
  }

  return {
    version: parsed.version,
    tag: parsed.tag,
    prerelease: parsed.isPrerelease,
    registry: cleanRegistry,
    images,
  };
}

/**
 * Renders deterministic `image-digests.txt` lines sorted by role name.
 */
export function renderDigestText(manifest) {
  const roles = [...REQUIRED_IMAGE_ROLES].sort();
  return `${roles.map((role) => manifest.images[role].ref).join('\n')}\n`;
}

function detectRoleForImageLine(line, currentBlock) {
  if (/\bWA_GATEWAY_BROKER_IMAGE\b|\/broker(?:[:@"'\s}]|$)/.test(line)) {
    return 'broker';
  }
  if (/\bWA_GATEWAY_TRANSPORT_IMAGE\b|\/transport-worker(?:[:@"'\s}]|$)/.test(line)) {
    return 'transport-worker';
  }
  if (/\bWA_GATEWAY_EGRESS_IMAGE\b|\/egress-proxy(?:[:@"'\s}]|$)/.test(line)) {
    return 'egress-proxy';
  }
  if (/\bWA_GATEWAY_MCP_IMAGE\b|\/mcp-server(?:[:@"'\s}]|$)/.test(line)) {
    return 'mcp-server';
  }
  if (currentBlock === 'broker' || currentBlock === 'owner-bridge') {
    return 'broker';
  }
  if (currentBlock === 'x-transport-slot-common' || currentBlock.startsWith('transport-slot-')) {
    return 'transport-worker';
  }
  if (currentBlock === 'egress-proxy') {
    return 'egress-proxy';
  }
  if (currentBlock === 'mcp-server') {
    return 'mcp-server';
  }
  return null;
}

/**
 * Transforms `deploy/desktop/compose.desktop.yaml` into a digest-pinned, zero-clone
 * release Compose manifest resolving every service image to `registry/<role>@sha256:...`.
 */
export function renderPinnedDesktopCompose(composeYaml, manifest) {
  if (typeof composeYaml !== 'string' || composeYaml.trim().length === 0) {
    throw new Error('Base compose.desktop.yaml content must be non-empty');
  }

  const lines = composeYaml.replace(/\r\n/g, '\n').split('\n');
  const outputLines = [];
  let inBuildBlock = false;
  let buildIndent = -1;
  let currentBlock = '';
  const pinnedRoles = new Set();

  for (const rawLine of lines) {
    const indentMatch = /^(\s*)/.exec(rawLine);
    const indentLen = indentMatch ? indentMatch[1].length : 0;
    const trimmed = rawLine.trim();

    if (inBuildBlock) {
      if (trimmed.length === 0 || indentLen > buildIndent) {
        continue;
      }
      inBuildBlock = false;
      buildIndent = -1;
    }

    // Track top-level x-transport-slot-common or service block names
    if (/^x-transport-slot-common:/.test(rawLine)) {
      currentBlock = 'x-transport-slot-common';
    } else if (/^ {2}([a-z0-9-]+):(?:\s|$)/.test(rawLine)) {
      const m = /^ {2}([a-z0-9-]+):/.exec(rawLine);
      if (m) {
        currentBlock = m[1];
      }
    } else if (indentLen === 0 && trimmed.length > 0 && !trimmed.startsWith('#')) {
      currentBlock = '';
    }

    // Strip any inline build: blocks so the release compose manifest is strictly zero-clone
    if (/^\s+build:\s*$/.test(rawLine)) {
      inBuildBlock = true;
      buildIndent = indentLen;
      continue;
    }

    // Normalize legacy ../sandbox/secrets fallback to self-contained ./secrets
    let line = rawLine.replace(/\$\{WA_SECRETS_DIR:-\.\.\/sandbox\/secrets\}/g, '${WA_SECRETS_DIR:-./secrets}');

    // Pin image: lines to immutable @sha256: digests while keeping env override capability
    const imageMatch = /^(\s*)image:\s*(.+)$/.exec(line);
    if (imageMatch) {
      const indent = imageMatch[1];
      const role = detectRoleForImageLine(line, currentBlock);
      if (!role || !manifest.images[role]) {
        throw new Error(`Unable to map compose image line to a known gateway role: "${line.trim()}"`);
      }
      const envVar = ROLE_ENV_VAR_MAP[role];
      const pinnedRef = manifest.images[role].ref;
      line = `${indent}image: "\${${envVar}:-${pinnedRef}}"`;
      pinnedRoles.add(role);
    }

    outputLines.push(line);
  }

  for (const role of REQUIRED_IMAGE_ROLES) {
    if (!pinnedRoles.has(role)) {
      throw new Error(`Rendered compose.desktop.yaml did not pin required role "${role}"`);
    }
  }

  const banner = [
    `# Release ${manifest.tag} digest-pinned Docker Desktop Compose manifest (generated by scripts/render-release-compose.mjs).`,
    `# Images are pinned to immutable GHCR @sha256 digests from image-digests.json.`,
  ];

  const body = outputLines.join('\n').replace(/^\n+/, '');
  const rendered = body.startsWith('# Release ') ? `${body.trimEnd()}\n` : `${banner.join('\n')}\n#\n${body.trimEnd()}\n`;

  const nonCommentRendered = rendered
    .split('\n')
    .filter((l) => !l.trim().startsWith('#'))
    .join('\n');

  if (/^\s+build:\s*$/m.test(nonCommentRendered)) {
    throw new Error('Rendered release compose.desktop.yaml still contains a build: block');
  }
  if (nonCommentRendered.includes('../..') || nonCommentRendered.includes('../sandbox')) {
    throw new Error('Rendered release compose.desktop.yaml still contains parent-directory references');
  }
  for (const role of REQUIRED_IMAGE_ROLES) {
    const expectedRef = manifest.images[role].ref;
    if (!rendered.includes(expectedRef)) {
      throw new Error(`Rendered compose.desktop.yaml is missing immutable digest ref ${expectedRef}`);
    }
  }

  return rendered;
}

/**
 * Generates and writes `image-digests.json`, `image-digests.txt`, and digest-pinned
 * `compose.desktop.yaml` into `outDir`.
 */
export function writeReleaseComposeArtifacts({
  composePath,
  digests,
  version,
  tag,
  registry = DEFAULT_IMAGE_REGISTRY,
  outDir,
}) {
  const resolvedOutDir = resolve(outDir);
  mkdirSync(resolvedOutDir, { recursive: true });

  const manifest = buildDigestManifest({ version, tag, registry, digests });
  const baseCompose = readFileSync(resolve(composePath), 'utf8');
  const pinnedCompose = renderPinnedDesktopCompose(baseCompose, manifest);
  const digestText = renderDigestText(manifest);

  const composeOutPath = resolve(resolvedOutDir, 'compose.desktop.yaml');
  const digestsJsonPath = resolve(resolvedOutDir, 'image-digests.json');
  const digestsTxtPath = resolve(resolvedOutDir, 'image-digests.txt');

  writeFileSync(composeOutPath, pinnedCompose, 'utf8');
  writeFileSync(digestsJsonPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  writeFileSync(digestsTxtPath, digestText, 'utf8');

  return {
    manifest,
    composeOutPath,
    digestsJsonPath,
    digestsTxtPath,
  };
}

function parseCliArgs(argv) {
  const args = {
    compose: 'deploy/desktop/compose.desktop.yaml',
    digestsFile: null,
    outDir: null,
    version: null,
    tag: null,
    registry: DEFAULT_IMAGE_REGISTRY,
    roleDigests: {},
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = argv[i + 1];
    switch (arg) {
      case '--compose':
        args.compose = next;
        i += 1;
        break;
      case '--digests':
        args.digestsFile = next;
        i += 1;
        break;
      case '--out-dir':
        args.outDir = next;
        i += 1;
        break;
      case '--version':
        args.version = next;
        i += 1;
        break;
      case '--tag':
        args.tag = next;
        i += 1;
        break;
      case '--registry':
        args.registry = next;
        i += 1;
        break;
      case '--broker-digest':
        args.roleDigests.broker = next;
        i += 1;
        break;
      case '--transport-worker-digest':
        args.roleDigests['transport-worker'] = next;
        i += 1;
        break;
      case '--egress-proxy-digest':
        args.roleDigests['egress-proxy'] = next;
        i += 1;
        break;
      case '--mcp-server-digest':
        args.roleDigests['mcp-server'] = next;
        i += 1;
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
    if (!args.outDir) {
      throw new Error('Missing required --out-dir <path>');
    }
    let digestsInput = args.roleDigests;
    let version = args.version;
    let tag = args.tag;
    let registry = args.registry;

    if (args.digestsFile) {
      const parsed = JSON.parse(readFileSync(resolve(args.digestsFile), 'utf8'));
      digestsInput = parsed;
      if (!version && typeof parsed.version === 'string') {
        version = parsed.version;
      }
      if (!tag && typeof parsed.tag === 'string') {
        tag = parsed.tag;
      }
      if (args.registry === DEFAULT_IMAGE_REGISTRY && typeof parsed.registry === 'string') {
        registry = parsed.registry;
      }
    }

    if (!version && !tag) {
      throw new Error('Missing required --tag <vX.Y.Z> or --version <X.Y.Z>');
    }

    const result = writeReleaseComposeArtifacts({
      composePath: args.compose,
      digests: digestsInput,
      version,
      tag,
      registry,
      outDir: args.outDir,
    });

    console.log(
      `Rendered release compose and digest manifests for ${result.manifest.tag} -> ${resolve(args.outDir)}`,
    );
  } catch (err) {
    console.error(`render-release-compose failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
