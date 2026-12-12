#!/usr/bin/env node
/**
 * Pre-public repository release audit gate (`npm run audit:public`).
 *
 * Verifies readiness before switching repository visibility from PRIVATE to PUBLIC:
 * 1. Scans ALL reachable commits in git history (`git rev-list --all`) and
 *    working-tree files for non-synthetic PII and credential material.
 * 2. Verifies presence and required sections of root governance documents
 *    (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`).
 * 3. Verifies least-privilege permissions and immutable action pins across GitHub workflows.
 * 4. Verifies `Dockerfile` immutable `@sha256:` base digest pinning and `npm ci --ignore-scripts`.
 */

import { Buffer } from 'node:buffer';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyDockerfileHardening } from './verify-release-artifacts.mjs';

const SELF_EXEMPT_PATHS = new Set([
  'scripts/check-pii.mjs',
  'scripts/audit-public-release.mjs',
]);

const TEST_FILE_REGEX = /(?:^|\/)(?:tests|__tests__)\/.*\.test\.[cm]?[jt]s$|\.test\.[cm]?[jt]s$/;

const PII_RULES = [
  {
    id: 'non-synthetic-phone-jid',
    category: 'pii',
    description: 'Non-synthetic phone JID (only 1555...@s.whatsapp.net is permitted)',
    regex: /\b(?!1555)\d{10,15}(?::\d+)?@s\.whatsapp\.net\b/gi,
  },
  {
    id: 'non-synthetic-phone-number',
    category: 'pii',
    description: 'Non-synthetic E.164 Argentine/Uruguayan phone number',
    regex: /(?:\+549\d{10}|\b54911\d{8}\b|\b5989\d{7}\b)/g,
  },
  {
    id: 'personal-home-path',
    category: 'pii',
    description: 'Personal host home directory path',
    regex: /(?:\/home\/(?!wa-agent\b|agent\b|user\b|runner\b)[a-z0-9._-]+\/|\/Users\/(?!user\b|runner\b)[a-z0-9._-]+\/)/g,
  },
  {
    id: 'personal-email',
    category: 'pii',
    description: 'Personal email address',
    regex: /@(?:gmail|hotmail|outlook|yahoo)\.com\b/gi,
  },
];

const SECRET_RULES = [
  {
    id: 'github-token',
    category: 'secret',
    description: 'GitHub personal access token (ghp_/gho_/ghs_/ghu_/ghr_/github_pat_)',
    regex: /\b(?:(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  },
  {
    id: 'npm-token',
    category: 'secret',
    description: 'npm access token (npm_)',
    regex: /\bnpm_[A-Za-z0-9]{20,}\b/g,
  },
  {
    id: 'npm-registry-auth',
    category: 'secret',
    description: 'npm registry credential assignment',
    regex: /^\s*(?:\/\/[^\s=]+:)?_(?:authToken|password|auth)\s*=\s*\S+/gi,
  },
  {
    id: 'pem-private-key',
    category: 'secret',
    description: 'PEM private key header',
    regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    id: 'gateway-token',
    category: 'secret',
    description: 'Non-synthetic gateway credential token (wag_/obp_/obs_)',
    regex: /\b(?:wag|obp|obs)_[A-Za-z0-9_-]{16,}\b/g,
  },
];

const ALL_CONTENT_RULES = [...PII_RULES, ...SECRET_RULES];

const SYNTHETIC_TOKEN_PATTERNS = [
  /^(?:wag|obp|obs)_(?:test|dummy|fake|example|placeholder|mock)_/i,
  /^(?:wag|obp|obs)_(?:0123456789|1234567890|fedcba9876543210|ABCDEFGHIJKLMNOPQRSTUVWXYZ|1111222233334444)/,
  /^(?:ghp|gho|ghs|ghu|ghr)_1234567890abcdef/i,
  /^github_pat_11ABCDEFG0123456789_abcdef1234567890ABCDEF$/,
  /^npm_(?:0123456789|1234567890|test|dummy|example)/i,
];

function isDocumentedSyntheticFixture(filePath, rule, matchText, lines, lineIndex) {
  // Never exempt PII rules anywhere (including tests).
  if (rule.category !== 'secret') {
    return false;
  }
  if (!TEST_FILE_REGEX.test(filePath)) {
    return false;
  }
  if (rule.id === 'pem-private-key') {
    // Allow single-line header-only tripwire test strings with no key body or END block.
    const nextLine = (lines[lineIndex + 1] ?? '').trim();
    const hasEndBlock = lines
      .slice(lineIndex, Math.min(lines.length, lineIndex + 40))
      .some((l) => /-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/.test(l));
    const looksLikeBase64KeyBody = /^[A-Za-z0-9+/=]{32,}$/.test(nextLine);
    return !hasEndBlock && !looksLikeBase64KeyBody;
  }
  return SYNTHETIC_TOKEN_PATTERNS.some((pattern) => pattern.test(matchText));
}

/**
 * Scans UTF-8 text content for PII and credential findings.
 * Never returns matched secret substrings for credential findings.
 */
export function scanTextForFindings(text, filePath) {
  if (SELF_EXEMPT_PATHS.has(filePath)) {
    return [];
  }
  const lines = text.split(/\r?\n/);
  const findings = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line) {
      continue;
    }
    for (const rule of ALL_CONTENT_RULES) {
      rule.regex.lastIndex = 0;
      let match = rule.regex.exec(line);
      while (match !== null) {
        const matchedText = match[0];
        if (!isDocumentedSyntheticFixture(filePath, rule, matchedText, lines, i)) {
          findings.push({
            file: filePath,
            line: i + 1,
            ruleId: rule.id,
            category: rule.category,
            description: rule.description,
          });
        }
        match = rule.regex.exec(line);
      }
    }
  }

  return findings;
}

function readGitBlobsBatch(repoRoot, blobOids) {
  const uniqueOids = [...new Set(blobOids)];
  const contents = new Map();
  if (uniqueOids.length === 0) {
    return contents;
  }

  const input = `${uniqueOids.join('\n')}\n`;
  const res = spawnSync('git', ['cat-file', '--batch'], {
    cwd: repoRoot,
    input,
    maxBuffer: 512 * 1024 * 1024,
  });
  if (res.status !== 0) {
    throw new Error(`git cat-file --batch failed: ${res.stderr?.toString('utf8') ?? ''}`);
  }

  const buf = res.stdout;
  let offset = 0;
  while (offset < buf.length) {
    const nl = buf.indexOf(0x0a, offset);
    if (nl < 0) {
      break;
    }
    const header = buf.subarray(offset, nl).toString('utf8');
    offset = nl + 1;
    const parts = header.split(' ');
    const oid = parts[0];
    const typeOrMissing = parts[1];
    if (typeOrMissing === 'missing') {
      continue;
    }
    const size = Number(parts[2]);
    const body = buf.subarray(offset, offset + size);
    offset += size + 1; // trailing LF after each object
    if (typeOrMissing === 'blob' && !body.includes(0)) {
      contents.set(oid, body.toString('utf8'));
    }
  }

  return contents;
}

/**
 * Scans ALL reachable commits (`git rev-list --all`) and working-tree files for
 * non-synthetic PII and credential patterns.
 */
export function auditGitHistoryAndWorktree(repoRoot) {
  const root = resolve(repoRoot);
  const findings = [];
  const reportedKey = new Set();

  // 1. Scan all reachable git commits (oldest first so we attribute the introducing commit SHA)
  const revListRaw = execFileSync('git', ['rev-list', '--all', '--reverse'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const commits = revListRaw
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  const commitTrees = [];
  const neededBlobOids = new Set();

  for (const commit of commits) {
    const treeRaw = execFileSync('git', ['ls-tree', '-r', '-z', commit], {
      cwd: root,
      encoding: 'buffer',
      maxBuffer: 64 * 1024 * 1024,
    });
    const entries = [];
    for (const record of treeRaw.toString('utf8').split('\0')) {
      if (!record) {
        continue;
      }
      const tabIdx = record.indexOf('\t');
      if (tabIdx < 0) {
        continue;
      }
      const meta = record.slice(0, tabIdx).split(' ');
      const type = meta[1];
      const oid = meta[2];
      const filePath = record.slice(tabIdx + 1);
      if (type !== 'blob' || !oid || SELF_EXEMPT_PATHS.has(filePath)) {
        continue;
      }
      entries.push({ oid, filePath });
      neededBlobOids.add(oid);
    }
    commitTrees.push({ commit, entries });
  }

  const blobTextMap = readGitBlobsBatch(root, [...neededBlobOids]);
  const blobScanCache = new Map();

  for (const { commit, entries } of commitTrees) {
    for (const { oid, filePath } of entries) {
      const text = blobTextMap.get(oid);
      if (text === undefined) {
        continue;
      }
      const cacheKey = `${oid}:${TEST_FILE_REGEX.test(filePath) ? 'T' : 'N'}`;
      let blobFindings = blobScanCache.get(cacheKey);
      if (blobFindings === undefined) {
        blobFindings = scanTextForFindings(text, filePath);
        blobScanCache.set(cacheKey, blobFindings);
      }
      for (const f of blobFindings) {
        // Deduplicate identical blob/path/line/rule carried forward unchanged by later commits
        const dedupeKey = `${oid}:${filePath}:${f.line}:${f.ruleId}`;
        if (!reportedKey.has(dedupeKey)) {
          reportedKey.add(dedupeKey);
          findings.push({
            commit,
            file: filePath,
            line: f.line,
            ruleId: f.ruleId,
            category: f.category,
            description: f.description,
          });
        }
      }
    }
  }

  // 2. Scan tracked + untracked non-ignored working-tree files
  const wtRaw = execFileSync(
    'git',
    ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    { cwd: root, encoding: 'buffer', maxBuffer: 64 * 1024 * 1024 },
  );
  const wtFiles = [...new Set(wtRaw.toString('utf8').split('\0').filter((s) => s.length > 0))].sort();

  for (const relPath of wtFiles) {
    if (SELF_EXEMPT_PATHS.has(relPath)) {
      continue;
    }
    const absPath = resolve(root, relPath);
    if (!existsSync(absPath)) {
      continue;
    }
    let buf;
    try {
      buf = readFileSync(absPath);
    } catch {
      continue;
    }
    if (!Buffer.isBuffer(buf) || buf.includes(0)) {
      continue;
    }
    const wtFindings = scanTextForFindings(buf.toString('utf8'), relPath);
    for (const f of wtFindings) {
      findings.push({
        commit: 'working-tree',
        file: relPath,
        line: f.line,
        ruleId: f.ruleId,
        category: f.category,
        description: f.description,
      });
    }
  }

  return {
    ok: findings.length === 0,
    commitsScanned: commits.length,
    workingTreeFilesScanned: wtFiles.length,
    findings,
  };
}

/**
 * Verifies required root governance files and mandatory SECURITY.md sections.
 */
export function auditGovernanceFiles(repoRoot) {
  const root = resolve(repoRoot);
  const errors = [];
  const requiredFiles = ['LICENSE', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md'];

  for (const filename of requiredFiles) {
    const absPath = resolve(root, filename);
    if (!existsSync(absPath)) {
      errors.push(`Missing required governance file: ${filename}`);
      continue;
    }
    const content = readFileSync(absPath, 'utf8').trim();
    if (content.length === 0) {
      errors.push(`Governance file is empty: ${filename}`);
    }
  }

  const securityPath = resolve(root, 'SECURITY.md');
  if (existsSync(securityPath)) {
    const text = readFileSync(securityPath, 'utf8');
    const checks = [
      {
        label: 'private vulnerability reporting instructions',
        test: /(?:security advisories|report(?:ing)? a vulnerability|private(?:ly)? report)/i.test(text),
      },
      {
        label: 'supported versions section',
        test: /supported versions/i.test(text),
      },
      {
        label: 'Hardened Linux vs Docker Desktop threat-model boundaries',
        test: /threat[- ]model/i.test(text) && /hardened/i.test(text) && /docker desktop/i.test(text),
      },
      {
        label: 'Baileys / WhatsApp Terms of Service account-ban risk disclosure',
        test:
          /baileys/i.test(text) &&
          /terms of service/i.test(text) &&
          /(?:ban|suspension)/i.test(text),
      },
    ];
    for (const check of checks) {
      if (!check.test) {
        errors.push(`SECURITY.md is missing required content: ${check.label}`);
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Verifies every `.github/workflows/*.{yml,yaml}` file declares explicit least-privilege
 * root `permissions:` with no `write-all`, `read-all`, or root-level `write` scopes.
 */
export function auditWorkflowPermissions(repoRoot) {
  const root = resolve(repoRoot);
  const workflowsDir = resolve(root, '.github', 'workflows');
  const errors = [];

  if (!existsSync(workflowsDir)) {
    return { ok: false, workflowsChecked: 0, errors: ['Missing .github/workflows directory'] };
  }

  const files = readdirSync(workflowsDir)
    .filter((f) => /\.ya?ml$/i.test(f))
    .sort();

  if (files.length === 0) {
    return { ok: false, workflowsChecked: 0, errors: ['No workflow YAML files found in .github/workflows'] };
  }

  for (const file of files) {
    const relPath = `.github/workflows/${file}`;
    const content = readFileSync(resolve(workflowsDir, file), 'utf8');
    const lines = content.replace(/\r\n/g, '\n').split('\n');

    let hasTopLevelPermissions = false;
    let inTopLevelPermissions = false;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        continue;
      }

      const declaration = trimmed.replace(/\s+#.*$/, '');
      const uses = /(?:^(?:-\s+)?|[,{]\s*)["']?uses["']?\s*:\s*([^,}]*)/g;
      for (const [, value] of declaration.matchAll(uses)) {
        const action = value.trim().replace(/^["']|["']$/g, '');
        if (!action.startsWith('./') && !/^[^@\s]+@[a-f0-9]{40}$/.test(action)) {
          errors.push(`${relPath}:${i + 1} external uses: must pin a full 40-character commit SHA`);
        }
      }

      if (/^\s*permissions:\s*(write-all|read-all)\b/i.test(line)) {
        errors.push(`${relPath}:${i + 1} broad "${trimmed}" is forbidden; declare explicit least-privilege scopes`);
      }

      if (/^permissions:/.test(line)) {
        hasTopLevelPermissions = true;
        const inlineVal = line.slice('permissions:'.length).trim();
        if (inlineVal === '{}') {
          inTopLevelPermissions = false;
        } else if (inlineVal.length > 0) {
          if (/\bwrite\b/i.test(inlineVal)) {
            errors.push(`${relPath}:${i + 1} workflow-root permissions must not grant write access ("${trimmed}")`);
          }
          inTopLevelPermissions = false;
        } else {
          inTopLevelPermissions = true;
        }
        continue;
      }

      if (inTopLevelPermissions) {
        if (!/^\s+/.test(line)) {
          inTopLevelPermissions = false;
        } else {
          const scopeMatch = /^\s+([a-z-]+):\s*([a-z-]+)\b/i.exec(line);
          if (scopeMatch) {
            const scopeName = scopeMatch[1];
            const scopeLevel = scopeMatch[2].toLowerCase();
            if (scopeLevel !== 'read' && scopeLevel !== 'none') {
              errors.push(
                `${relPath}:${i + 1} workflow-root permissions grants "${scopeName}: ${scopeLevel}" (only read/none allowed at workflow root; scope write grants per-job)`,
              );
            }
          }
        }
      }
    }

    if (!hasTopLevelPermissions) {
      errors.push(`${relPath} is missing top-level least-privilege "permissions:" block`);
    }
  }

  return { ok: errors.length === 0, workflowsChecked: files.length, errors };
}

/**
 * Verifies Dockerfile digest pinning and `--ignore-scripts`.
 */
export function auditDockerfile(repoRoot) {
  return verifyDockerfileHardening(resolve(repoRoot, 'Dockerfile'));
}

/**
 * Runs all pre-public release audit checks against `repoRoot`.
 */
export function runPublicReleaseAudit(repoRoot = process.cwd()) {
  const root = resolve(repoRoot);
  const history = auditGitHistoryAndWorktree(root);
  const governance = auditGovernanceFiles(root);
  const workflows = auditWorkflowPermissions(root);
  const dockerfile = auditDockerfile(root);

  const ok = history.ok && governance.ok && workflows.ok && dockerfile.ok;
  return {
    ok,
    repoRoot: root,
    history,
    governance,
    workflows,
    dockerfile,
  };
}

function isDirectExecution() {
  return Boolean(process.argv[1]) && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
}

if (isDirectExecution()) {
  const jsonMode = process.argv.includes('--json');
  const rootFlagIndex = process.argv.indexOf('--repo-root');
  const repoRoot =
    rootFlagIndex >= 0 && process.argv[rootFlagIndex + 1]
      ? process.argv[rootFlagIndex + 1]
      : process.cwd();

  try {
    const result = runPublicReleaseAudit(repoRoot);
    if (jsonMode) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `[${result.history.ok ? 'PASS' : 'FAIL'}] git-history-and-worktree (${result.history.commitsScanned} commits, ${result.history.workingTreeFilesScanned} worktree files, ${result.history.findings.length} finding(s))`,
      );
      for (const f of result.history.findings) {
        console.error(`  commit=${f.commit} path=${f.file}:${f.line} rule=${f.ruleId} (${f.description})`);
      }

      console.log(`[${result.governance.ok ? 'PASS' : 'FAIL'}] governance-files`);
      for (const err of result.governance.errors) {
        console.error(`  - ${err}`);
      }

      console.log(
        `[${result.workflows.ok ? 'PASS' : 'FAIL'}] workflow-permissions (${result.workflows.workflowsChecked} workflow(s) checked)`,
      );
      for (const err of result.workflows.errors) {
        console.error(`  - ${err}`);
      }

      console.log(`[${result.dockerfile.ok ? 'PASS' : 'FAIL'}] dockerfile-hardening`);
      for (const err of result.dockerfile.errors) {
        console.error(`  - ${err}`);
      }
    }

    if (!result.ok) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(`audit-public-release failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}
