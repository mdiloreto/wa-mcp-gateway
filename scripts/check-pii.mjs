#!/usr/bin/env node
/**
 * Zero-PII repository hygiene gate.
 *
 * Scans tracked text files (and unstaged non-ignored files locally) for
 * non-synthetic phone JIDs, real phone numbers, personal host home paths,
 * and personal email addresses.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const SELF_PATH = 'scripts/check-pii.mjs';

const RULES = [
  {
    id: 'non-synthetic-phone-jid',
    description: 'Non-synthetic phone JID (only 1555...@s.whatsapp.net is permitted)',
    regex: /\b(?!1555)\d{10,15}(?::\d+)?@s\.whatsapp\.net\b/gi,
  },
  {
    id: 'non-synthetic-phone-number',
    description: 'Non-synthetic E.164 Argentine/Uruguayan phone number',
    regex: /(?:\+549\d{10}|\b54911\d{8}\b|\b5989\d{7}\b)/g,
  },
  {
    id: 'personal-home-path',
    description: 'Personal host home directory path',
    regex: /(?:\/home\/(?!wa-agent\b|agent\b|user\b|runner\b)[a-z0-9._-]+\/|\/Users\/(?!user\b|runner\b)[a-z0-9._-]+\/)/g,
  },
  {
    id: 'personal-email',
    description: 'Personal email address',
    regex: /@(?:gmail|hotmail|outlook|yahoo)\.com\b/gi,
  },
];

function listFiles(repoRoot) {
  const raw = execFileSync(
    'git',
    ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    { cwd: repoRoot, encoding: 'buffer', maxBuffer: 64 * 1024 * 1024 },
  );
  const files = new Set();
  for (const entry of raw.toString('utf8').split('\0')) {
    if (entry.length > 0) {
      files.add(entry);
    }
  }
  return [...files].sort();
}

function scanFile(repoRoot, relPath) {
  const absPath = resolve(repoRoot, relPath);
  if (!existsSync(absPath)) {
    return [];
  }
  const buf = readFileSync(absPath);
  // Skip binary files containing NUL bytes
  if (buf.includes(0)) {
    return [];
  }

  const lines = buf.toString('utf8').split(/\r?\n/);
  const findings = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === undefined) continue;
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let match = rule.regex.exec(line);
      while (match !== null) {
        findings.push({
          file: relPath,
          line: i + 1,
          ruleId: rule.id,
          description: rule.description,
          match: match[0],
        });
        match = rule.regex.exec(line);
      }
    }
  }

  return findings;
}

function main() {
  const repoRoot = process.cwd();
  const files = listFiles(repoRoot);
  const allFindings = [];
  let scannedCount = 0;

  for (const relPath of files) {
    if (relPath === SELF_PATH) {
      continue;
    }
    scannedCount += 1;
    allFindings.push(...scanFile(repoRoot, relPath));
  }

  if (allFindings.length > 0) {
    console.error(`Zero-PII hygiene check FAILED with ${allFindings.length} finding(s):`);
    for (const finding of allFindings) {
      console.error(
        `  ${finding.file}:${finding.line} [${finding.ruleId}] matched "${finding.match}" (${finding.description})`,
      );
    }
    process.exit(1);
  }

  console.log(`Zero-PII hygiene check passed (${scannedCount} files scanned, 0 findings).`);
}

main();
