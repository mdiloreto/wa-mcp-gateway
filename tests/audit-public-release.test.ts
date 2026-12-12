import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, '..');

interface HistoryFinding {
  readonly commit: string;
  readonly file: string;
  readonly line: number;
  readonly ruleId: string;
  readonly category: string;
  readonly description: string;
}

interface AuditResult {
  readonly ok: boolean;
  readonly repoRoot: string;
  readonly history: {
    readonly ok: boolean;
    readonly commitsScanned: number;
    readonly workingTreeFilesScanned: number;
    readonly findings: readonly HistoryFinding[];
  };
  readonly governance: {
    readonly ok: boolean;
    readonly errors: readonly string[];
  };
  readonly workflows: {
    readonly ok: boolean;
    readonly workflowsChecked: number;
    readonly errors: readonly string[];
  };
  readonly dockerfile: {
    readonly ok: boolean;
    readonly errors: readonly string[];
  };
}

interface AuditPublicReleaseModule {
  readonly runPublicReleaseAudit: (repoRoot: string) => AuditResult;
  readonly auditGovernanceFiles: (repoRoot: string) => {
    readonly ok: boolean;
    readonly errors: readonly string[];
  };
  readonly auditWorkflowPermissions: (repoRoot: string) => {
    readonly ok: boolean;
    readonly workflowsChecked: number;
    readonly errors: readonly string[];
  };
  readonly auditDockerfile: (repoRoot: string) => {
    readonly ok: boolean;
    readonly errors: readonly string[];
  };
}

interface ParsedSemVerTag {
  readonly tag: string;
  readonly version: string;
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prerelease: string | null;
  readonly isPrerelease: boolean;
}

interface DigestManifest {
  readonly version: string;
  readonly tag: string;
  readonly prerelease: boolean;
  readonly registry: string;
  readonly images: Readonly<
    Record<
      string,
      {
        readonly repository: string;
        readonly digest: string;
        readonly ref: string;
      }
    >
  >;
}

interface RenderReleaseComposeModule {
  readonly parseSemVerTag: (rawTag: string) => ParsedSemVerTag;
  readonly buildDigestManifest: (input: {
    readonly version?: string;
    readonly tag?: string;
    readonly registry?: string;
    readonly digests: Record<string, string>;
  }) => DigestManifest;
  readonly renderDigestText: (manifest: DigestManifest) => string;
  readonly renderPinnedDesktopCompose: (composeYaml: string, manifest: DigestManifest) => string;
  readonly writeReleaseComposeArtifacts: (input: {
    readonly composePath: string;
    readonly digests: Record<string, string>;
    readonly version?: string;
    readonly tag?: string;
    readonly registry?: string;
    readonly outDir: string;
  }) => {
    readonly manifest: DigestManifest;
    readonly composeOutPath: string;
    readonly digestsJsonPath: string;
    readonly digestsTxtPath: string;
  };
}

interface VerifyReleaseArtifactsModule {
  readonly verifyDockerfileHardening: (dockerfilePath: string) => {
    readonly ok: boolean;
    readonly errors: readonly string[];
  };
  readonly verifySha256Sums: (
    artifactsDir: string,
    opts?: { readonly requireTarballs?: boolean },
  ) => {
    readonly ok: boolean;
    readonly errors: readonly string[];
    readonly verifiedFiles: readonly string[];
  };
  readonly verifyMultiArchManifests: (
    manifest: DigestManifest,
    opts?: {
      readonly execFn?: (
        file: string,
        args: readonly string[],
        options: { readonly encoding: 'utf8'; readonly maxBuffer: number },
      ) => string;
    },
  ) => {
    readonly ok: boolean;
    readonly errors: readonly string[];
    readonly inspected: Readonly<Record<string, readonly string[]>>;
  };
}

async function loadAuditModule(): Promise<AuditPublicReleaseModule> {
  const url = pathToFileURL(resolve(REPO_ROOT, 'scripts/audit-public-release.mjs')).href;
  return (await import(url)) as AuditPublicReleaseModule;
}

async function loadRenderModule(): Promise<RenderReleaseComposeModule> {
  const url = pathToFileURL(resolve(REPO_ROOT, 'scripts/render-release-compose.mjs')).href;
  return (await import(url)) as RenderReleaseComposeModule;
}

async function loadVerifyModule(): Promise<VerifyReleaseArtifactsModule> {
  const url = pathToFileURL(resolve(REPO_ROOT, 'scripts/verify-release-artifacts.mjs')).href;
  return (await import(url)) as VerifyReleaseArtifactsModule;
}

const VALID_PINNED_DOCKERFILE = [
  'FROM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS base',
  'FROM base AS builder',
  'RUN npm ci --ignore-scripts',
  'FROM base AS broker',
  'USER 10001:10001',
  'FROM base AS transport-worker',
  'USER 10001:10001',
  'FROM base AS egress-proxy',
  'USER 10001:10001',
  'FROM base AS mcp-server',
  'USER 10001:10001',
].join('\n');

const VALID_SECURITY_MD = [
  '# Security Policy',
  '',
  '## Supported Versions',
  '1.3.x is supported.',
  '',
  '## Reporting a Vulnerability',
  'Report privately via GitHub Security Advisories.',
  '',
  '## Threat-Model Boundaries',
  'Comparison of Hardened Linux vs Docker Desktop boundaries.',
  '',
  '## Baileys & WhatsApp Terms of Service Risk Disclosure',
  'Uses unofficial Baileys client; automated use may violate WhatsApp Terms of Service and cause account ban or suspension.',
].join('\n');

const VALID_WORKFLOW_YML = [
  'name: CI',
  'on: [push]',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  test:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - run: echo ok',
].join('\n');

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function git(repoDir: string, args: readonly string[]): string {
  return execFileSync('git', [...args], {
    cwd: repoDir,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@example.invalid',
      GIT_COMMITTER_NAME: 'Test Committer',
      GIT_COMMITTER_EMAIL: 'committer@example.invalid',
    },
  }).trim();
}

function writeRepoFile(repoDir: string, relPath: string, content: string): void {
  const abs = join(repoDir, relPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, 'utf8');
}

function createCleanFixtureRepo(): string {
  const dir = createTempDir('wa-audit-clean-');
  git(dir, ['init', '-b', 'main']);
  writeRepoFile(dir, 'LICENSE', 'MIT License\n');
  writeRepoFile(dir, 'SECURITY.md', VALID_SECURITY_MD);
  writeRepoFile(dir, 'CONTRIBUTING.md', '# Contributing\nRun npm ci --ignore-scripts.\n');
  writeRepoFile(dir, 'CODE_OF_CONDUCT.md', '# Contributor Covenant Code of Conduct\n');
  writeRepoFile(dir, '.github/workflows/ci.yml', VALID_WORKFLOW_YML);
  writeRepoFile(dir, 'Dockerfile', VALID_PINNED_DOCKERFILE);
  writeRepoFile(dir, 'src/index.ts', 'export const syntheticJid = "15550001111@s.whatsapp.net";\n');
  git(dir, ['add', '.']);
  git(dir, ['commit', '-m', 'chore: initial clean repo']);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('audit-public-release', () => {
  it('reports PII locations and rules without logging the matched text', () => {
    const repoDir = createCleanFixtureRepo();
    const personalPath = ['/Users', 'fixture', 'private'].join('/');
    writeRepoFile(repoDir, 'notes.txt', `line one\n${personalPath}\n`);
    const result = spawnSync(process.execPath, [resolve(REPO_ROOT, 'scripts/check-pii.mjs')], {
      cwd: repoDir,
      encoding: 'utf8',
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('notes.txt:2 [personal-home-path]');
    expect(result.stdout + result.stderr).not.toContain('fixture');
  });

  it('flags npm registry credentials without returning their values', async () => {
    const { runPublicReleaseAudit } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();
    const config = ['_authToken', '_password', '_auth']
      .map((key) => `//registry.example.invalid/npm/:${key} = private-value`);
    writeRepoFile(repoDir, '.npmrc', config.join('\n'));
    const { findings } = runPublicReleaseAudit(repoDir).history;
    expect(findings.map((f) => f.ruleId)).toEqual(Array(3).fill('npm-registry-auth'));
    expect(JSON.stringify(findings)).not.toContain('private-value');
  });

  it('requires full SHA pins for external actions and reusable workflows only', async () => {
    const { auditWorkflowPermissions } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();
    const workflow = [
      VALID_WORKFLOW_YML,
      '      - uses: ./local',
      `      - uses: "org/action@${'a'.repeat(40)}" # v1`,
      `      - { uses: org/action@${'b'.repeat(40)} }`,
    ].join('\n');
    writeRepoFile(repoDir, '.github/workflows/ci.yml', workflow);
    expect(auditWorkflowPermissions(repoDir).ok).toBe(true);
    const unpinned = [
      workflow,
      "      - uses: 'org/action@v1'",
      '      - { name: Checkout, uses: org/action@main }',
      '  check:',
      '    uses: org/repo/.github/workflows/check.yml@abcdef0',
    ].join('\n');
    writeRepoFile(repoDir, '.github/workflows/ci.yml', unpinned);
    expect(auditWorkflowPermissions(repoDir).errors).toHaveLength(3);
  });

  it('passes on a clean repository with valid governance, least-privilege workflows, and pinned Dockerfile', async () => {
    const { runPublicReleaseAudit } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    const result = runPublicReleaseAudit(repoDir);
    expect(result.ok).toBe(true);
    expect(result.history.ok).toBe(true);
    expect(result.history.findings).toHaveLength(0);
    expect(result.governance.ok).toBe(true);
    expect(result.workflows.ok).toBe(true);
    expect(result.dockerfile.ok).toBe(true);
  });

  it('fails and reports offending commit SHA, path, and rule ID when a historical commit contains PII even after deletion', async () => {
    const { runPublicReleaseAudit } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    const leakedPhone = ['+', '549', '1155551234'].join('');
    const leakedPath = ['/Users', 'bob', 'private'].join('/');
    writeRepoFile(repoDir, 'notes/leak.txt', `Phone: ${leakedPhone}\nDir: ${leakedPath}/\n`);
    git(repoDir, ['add', 'notes/leak.txt']);
    git(repoDir, ['commit', '-m', 'chore: accidental leak']);
    const offendingSha = git(repoDir, ['rev-parse', 'HEAD']);

    // Delete the leaked file in a later commit — history audit must still catch it
    rmSync(join(repoDir, 'notes/leak.txt'));
    git(repoDir, ['add', '-A']);
    git(repoDir, ['commit', '-m', 'chore: remove leaked file from head']);

    const result = runPublicReleaseAudit(repoDir);
    expect(result.ok).toBe(false);
    expect(result.history.ok).toBe(false);

    const phoneFinding = result.history.findings.find(
      (f) => f.ruleId === 'non-synthetic-phone-number',
    );
    expect(phoneFinding).toBeDefined();
    expect(phoneFinding?.commit).toBe(offendingSha);
    expect(phoneFinding?.file).toBe('notes/leak.txt');

    const pathFinding = result.history.findings.find((f) => f.ruleId === 'personal-home-path');
    expect(pathFinding).toBeDefined();
    expect(pathFinding?.commit).toBe(offendingSha);
    expect(pathFinding?.file).toBe('notes/leak.txt');
  });

  it('fails on real credentials in historical commits (GitHub, npm, PEM private key, non-synthetic gateway token)', async () => {
    const { runPublicReleaseAudit } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    const ghTok = ['ghp', 'K9mP4xQ7vL2nR8tY3wZ6bC1dE5gH0jA9'].join('_');
    const npmTok = ['npm', 'X7kL9pQ2vM4nR8tY3wZ6bC1dE5gH0j'].join('_');
    const gwTok = ['wag', 'R8mN4pQ7vL2xK9tY3wZ6bC1dE5gH0jA9'].join('_');
    const pemHeader = ['-----BEGIN ', 'PRIVATE KEY-----'].join('');
    const pemFooter = ['-----END ', 'PRIVATE KEY-----'].join('');

    writeRepoFile(
      repoDir,
      'config/secrets.env',
      `GH=${ghTok}\nNPM=${npmTok}\nGW=${gwTok}\n${pemHeader}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n${pemFooter}\n`,
    );
    git(repoDir, ['add', 'config/secrets.env']);
    git(repoDir, ['commit', '-m', 'chore: commit credentials']);
    const offendingSha = git(repoDir, ['rev-parse', 'HEAD']);

    const result = runPublicReleaseAudit(repoDir);
    expect(result.ok).toBe(false);

    const ruleIds = new Set(result.history.findings.map((f) => f.ruleId));
    expect(ruleIds.has('github-token')).toBe(true);
    expect(ruleIds.has('npm-token')).toBe(true);
    expect(ruleIds.has('gateway-token')).toBe(true);
    expect(ruleIds.has('pem-private-key')).toBe(true);
    expect(result.history.findings.some((f) => f.commit === offendingSha)).toBe(true);
  });

  it('allows documented synthetic token fixtures in test files while still failing PII in test files', async () => {
    const { runPublicReleaseAudit } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    const syntheticGw = ['wag', 'test', 'synthetic', 'fixture', '0123456789'].join('_');
    const syntheticObp = ['obp', '0123456789abcdef0123456789abcdef'].join('_');
    writeRepoFile(
      repoDir,
      'packages/example/tests/synthetic.test.ts',
      `export const a = "${syntheticGw}";\nexport const b = "${syntheticObp}";\n`,
    );
    git(repoDir, ['add', '.']);
    git(repoDir, ['commit', '-m', 'test: add synthetic fixtures']);

    const cleanResult = runPublicReleaseAudit(repoDir);
    expect(cleanResult.ok).toBe(true);

    const personalEmail = ['person', 'gmail.com'].join('@');
    writeRepoFile(
      repoDir,
      'packages/example/tests/synthetic.test.ts',
      `export const email = "${personalEmail}";\n`,
    );
    const dirtyResult = runPublicReleaseAudit(repoDir);
    expect(dirtyResult.ok).toBe(false);
    expect(dirtyResult.history.findings.some((f) => f.ruleId === 'personal-email')).toBe(true);
  });

  it('fails when SECURITY.md is missing or lacks required sections', async () => {
    const { auditGovernanceFiles } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    rmSync(join(repoDir, 'SECURITY.md'));
    const missingResult = auditGovernanceFiles(repoDir);
    expect(missingResult.ok).toBe(false);
    expect(missingResult.errors.some((e) => e.includes('SECURITY.md'))).toBe(true);

    writeRepoFile(repoDir, 'SECURITY.md', '# Security Policy\n\n## Supported Versions\n1.3.x\n');
    const incompleteResult = auditGovernanceFiles(repoDir);
    expect(incompleteResult.ok).toBe(false);
    expect(incompleteResult.errors.some((e) => e.includes('Baileys'))).toBe(true);
    expect(incompleteResult.errors.some((e) => e.includes('threat-model'))).toBe(true);
  });

  it('fails when workflows use write-all, missing permissions, or root-level write permissions', async () => {
    const { auditWorkflowPermissions } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    writeRepoFile(
      repoDir,
      '.github/workflows/bad-write-all.yml',
      'name: Bad\non: [push]\npermissions: write-all\njobs: {}\n',
    );
    const writeAllResult = auditWorkflowPermissions(repoDir);
    expect(writeAllResult.ok).toBe(false);
    expect(writeAllResult.errors.some((e) => e.includes('write-all'))).toBe(true);

    rmSync(join(repoDir, '.github/workflows/bad-write-all.yml'));
    writeRepoFile(
      repoDir,
      '.github/workflows/root-write.yml',
      'name: BadRoot\non: [push]\npermissions:\n  contents: write\njobs: {}\n',
    );
    const rootWriteResult = auditWorkflowPermissions(repoDir);
    expect(rootWriteResult.ok).toBe(false);
    expect(rootWriteResult.errors.some((e) => e.includes('contents: write'))).toBe(true);

    rmSync(join(repoDir, '.github/workflows/root-write.yml'));
    writeRepoFile(repoDir, '.github/workflows/missing-perms.yml', 'name: NoPerms\non: [push]\njobs: {}\n');
    const missingPermsResult = auditWorkflowPermissions(repoDir);
    expect(missingPermsResult.ok).toBe(false);
    expect(missingPermsResult.errors.some((e) => e.includes('missing top-level'))).toBe(true);
  });

  it('fails when Dockerfile omits @sha256 digest pinning or --ignore-scripts', async () => {
    const { auditDockerfile } = await loadAuditModule();
    const repoDir = createCleanFixtureRepo();

    writeRepoFile(
      repoDir,
      'Dockerfile',
      [
        'FROM node:26-bookworm-slim AS base',
        'FROM base AS builder',
        'RUN npm ci',
        'FROM base AS broker',
        'USER 10001:10001',
        'FROM base AS transport-worker',
        'USER 10001:10001',
        'FROM base AS egress-proxy',
        'USER 10001:10001',
        'FROM base AS mcp-server',
        'USER 10001:10001',
      ].join('\n'),
    );

    const result = auditDockerfile(repoDir);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes('@sha256:'))).toBe(true);
    expect(result.errors.some((e) => e.includes('--ignore-scripts'))).toBe(true);
  });
});

describe('render-release-compose & verify-release-artifacts', () => {
  const sampleDigests = {
    broker: `sha256:${'a'.repeat(64)}`,
    'transport-worker': `sha256:${'b'.repeat(64)}`,
    'egress-proxy': `sha256:${'c'.repeat(64)}`,
    'mcp-server': `sha256:${'d'.repeat(64)}`,
  };

  it('distinguishes stable vs pre-release SemVer tags and rejects malformed tags', async () => {
    const { parseSemVerTag } = await loadRenderModule();

    const stable = parseSemVerTag('v1.3.0');
    expect(stable).toEqual({
      tag: 'v1.3.0',
      version: '1.3.0',
      major: 1,
      minor: 3,
      patch: 0,
      prerelease: null,
      isPrerelease: false,
    });

    const rc = parseSemVerTag('v1.3.0-rc.1');
    expect(rc.isPrerelease).toBe(true);
    expect(rc.version).toBe('1.3.0-rc.1');
    expect(rc.prerelease).toBe('rc.1');

    expect(() => parseSemVerTag('1.3.0')).toThrow();
    expect(() => parseSemVerTag('v1.3')).toThrow();
    expect(() => parseSemVerTag('v01.3.0')).toThrow();
    expect(() => parseSemVerTag('v1.3.0+build.1')).toThrow();
  });

  it('renders digest-pinned zero-clone compose.desktop.yaml, image-digests.json, and image-digests.txt', async () => {
    const { writeReleaseComposeArtifacts } = await loadRenderModule();
    const outDir = createTempDir('wa-render-compose-');

    const result = writeReleaseComposeArtifacts({
      composePath: resolve(REPO_ROOT, 'deploy/desktop/compose.desktop.yaml'),
      digests: sampleDigests,
      tag: 'v1.3.0',
      outDir,
    });

    const renderedCompose = readFileSync(result.composeOutPath, 'utf8');
    const digestsJson = JSON.parse(readFileSync(result.digestsJsonPath, 'utf8')) as DigestManifest;
    const digestsTxt = readFileSync(result.digestsTxtPath, 'utf8');

    expect(digestsJson.version).toBe('1.3.0');
    expect(digestsJson.tag).toBe('v1.3.0');
    expect(digestsJson.prerelease).toBe(false);

    for (const [role, digest] of Object.entries(sampleDigests)) {
      const expectedRef = `ghcr.io/mdiloreto/wa-mcp-gateway/${role}@${digest}`;
      expect(digestsJson.images[role]?.ref).toBe(expectedRef);
      expect(digestsTxt).toContain(`${expectedRef}\n`);
      expect(renderedCompose).toContain(expectedRef);
    }

    expect(renderedCompose).not.toMatch(/^\s+build:\s*$/m);
    expect(renderedCompose).not.toContain('../..');
    expect(renderedCompose).not.toContain('../sandbox');
    expect(renderedCompose).toContain('read_only: true');
    expect(renderedCompose).toContain('enable_ipv6: false');
    expect(renderedCompose).toContain('BROKER_OWNER_BRIDGE_ENABLED: "false"');
  });

  it('also pins prebuilt-image compose.desktop.yaml templates cleanly', async () => {
    const { buildDigestManifest, renderPinnedDesktopCompose } = await loadRenderModule();
    const manifest = buildDigestManifest({ tag: 'v1.3.0-rc.1', digests: sampleDigests });

    const prebuiltTemplate = [
      'x-transport-slot-common: &transport-slot-common',
      '  image: "${WA_GATEWAY_TRANSPORT_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/transport-worker:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}"',
      'services:',
      '  broker:',
      '    image: "${WA_GATEWAY_BROKER_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/broker:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}"',
      '  owner-bridge:',
      '    image: "${WA_GATEWAY_BROKER_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/broker:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}"',
      '  egress-proxy:',
      '    image: "${WA_GATEWAY_EGRESS_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/egress-proxy:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}"',
      '  mcp-server:',
      '    image: "${WA_GATEWAY_MCP_IMAGE:-${WA_GATEWAY_IMAGE_REGISTRY:-ghcr.io/mdiloreto/wa-mcp-gateway}/mcp-server:${WA_GATEWAY_IMAGE_TAG:-1.3.0}}"',
    ].join('\n');

    const rendered = renderPinnedDesktopCompose(prebuiltTemplate, manifest);
    expect(rendered).toContain(
      `image: "\${WA_GATEWAY_BROKER_IMAGE:-ghcr.io/mdiloreto/wa-mcp-gateway/broker@${sampleDigests.broker}}"`,
    );
    expect(rendered).toContain(
      `image: "\${WA_GATEWAY_TRANSPORT_IMAGE:-ghcr.io/mdiloreto/wa-mcp-gateway/transport-worker@${sampleDigests['transport-worker']}}"`,
    );
    expect(rendered).toContain(
      `image: "\${WA_GATEWAY_EGRESS_IMAGE:-ghcr.io/mdiloreto/wa-mcp-gateway/egress-proxy@${sampleDigests['egress-proxy']}}"`,
    );
    expect(rendered).toContain(
      `image: "\${WA_GATEWAY_MCP_IMAGE:-ghcr.io/mdiloreto/wa-mcp-gateway/mcp-server@${sampleDigests['mcp-server']}}"`,
    );
  });

  it('validates SHA256SUMS integrity and detects tampered release artifacts', async () => {
    const { writeReleaseComposeArtifacts } = await loadRenderModule();
    const { verifySha256Sums } = await loadVerifyModule();

    const outDir = createTempDir('wa-sha256-verify-');
    writeReleaseComposeArtifacts({
      composePath: resolve(REPO_ROOT, 'deploy/desktop/compose.desktop.yaml'),
      digests: sampleDigests,
      tag: 'v1.3.0',
      outDir,
    });

    const tarballs = [
      'wa-mcp-gateway-core-contracts-1.3.0.tgz',
      'wa-mcp-gateway-owner-cli-1.3.0.tgz',
      'wa-mcp-gateway-mcp-stdio-1.3.0.tgz',
    ];
    for (const name of tarballs) {
      writeFileSync(join(outDir, name), `dummy-tarball-${name}`, 'utf8');
    }

    const allFiles = [
      ...tarballs,
      'compose.desktop.yaml',
      'image-digests.json',
      'image-digests.txt',
    ];
    const sumLines = allFiles.map((f) => {
      const digest = createHash('sha256').update(readFileSync(join(outDir, f))).digest('hex');
      return `${digest}  ${f}`;
    });
    writeFileSync(join(outDir, 'SHA256SUMS'), `${sumLines.join('\n')}\n`, 'utf8');

    const okResult = verifySha256Sums(outDir, { requireTarballs: true });
    expect(okResult.ok).toBe(true);
    expect(okResult.verifiedFiles).toHaveLength(allFiles.length);

    // Corrupt a tarball and assert verification fails
    writeFileSync(join(outDir, tarballs[0] ?? ''), 'corrupted-bytes', 'utf8');
    const tamperedResult = verifySha256Sums(outDir, { requireTarballs: true });
    expect(tamperedResult.ok).toBe(false);
    expect(tamperedResult.errors.some((e) => e.includes('checksum mismatch'))).toBe(true);
  });

  it('verifies multi-arch OCI manifest lists require both linux/amd64 and linux/arm64', async () => {
    const { buildDigestManifest } = await loadRenderModule();
    const { verifyMultiArchManifests } = await loadVerifyModule();

    const manifest = buildDigestManifest({ tag: 'v1.3.0', digests: sampleDigests });

    const passRes = verifyMultiArchManifests(manifest, {
      execFn: () =>
        JSON.stringify({
          manifests: [
            { platform: { os: 'linux', architecture: 'amd64' } },
            { platform: { os: 'linux', architecture: 'arm64' } },
          ],
        }),
    });
    expect(passRes.ok).toBe(true);
    expect(passRes.inspected.broker).toEqual(['linux/amd64', 'linux/arm64']);

    const missingArmRes = verifyMultiArchManifests(manifest, {
      execFn: () =>
        JSON.stringify({
          manifests: [{ platform: { os: 'linux', architecture: 'amd64' } }],
        }),
    });
    expect(missingArmRes.ok).toBe(false);
    expect(missingArmRes.errors.some((e) => e.includes('linux/arm64'))).toBe(true);
  });
});
