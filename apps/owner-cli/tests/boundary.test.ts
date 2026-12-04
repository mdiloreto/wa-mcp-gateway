import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const APP_DIR = path.resolve(TEST_DIR, '..');

function collectTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const fullPath = path.join(dir, entry);
    const st = statSync(fullPath);
    if (st.isDirectory()) {
      results.push(...collectTsFiles(fullPath));
    } else if (entry.endsWith('.ts')) {
      results.push(fullPath);
    }
  }
  return results;
}

describe('apps/owner-cli package & import boundary enforcement', () => {
  it('depends ONLY on @wa-mcp-gateway/core-contracts among workspace packages and never on durable-store, policy-guard, transport-baileys, or baileys', () => {
    const pkgRaw = readFileSync(path.join(APP_DIR, 'package.json'), 'utf8');
    const pkg = JSON.parse(pkgRaw) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };

    const allDeps = {
      ...pkg.dependencies,
      ...pkg.devDependencies,
      ...pkg.peerDependencies,
    };
    const depNames = Object.keys(allDeps);

    const workspaceDeps = depNames.filter((d) => d.startsWith('@wa-mcp-gateway/'));
    expect(workspaceDeps).toEqual(['@wa-mcp-gateway/core-contracts']);

    for (const forbidden of [
      '@wa-mcp-gateway/durable-store',
      '@wa-mcp-gateway/policy-guard',
      '@wa-mcp-gateway/transport-baileys',
      '@wa-mcp-gateway/broker',
      'baileys',
    ]) {
      expect(depNames).not.toContain(forbidden);
    }
  });

  it('never imports durable-store, policy-guard, transport-baileys, broker, or baileys in apps/owner-cli/src', () => {
    const srcDir = path.join(APP_DIR, 'src');
    const files = collectTsFiles(srcDir);
    expect(files.length).toBeGreaterThan(0);

    const forbiddenPatterns = [
      /['"]@wa-mcp-gateway\/durable-store(?:\/[^'"]*)?['"]/,
      /['"]@wa-mcp-gateway\/policy-guard(?:\/[^'"]*)?['"]/,
      /['"]@wa-mcp-gateway\/transport-baileys(?:\/[^'"]*)?['"]/,
      /['"]@wa-mcp-gateway\/broker(?:\/[^'"]*)?['"]/,
      /['"]baileys(?:\/[^'"]*)?['"]/,
    ];

    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      for (const pattern of forbiddenPatterns) {
        expect(content, `Forbidden import matching ${pattern} found in ${file}`).not.toMatch(
          pattern,
        );
      }
    }
  });
});
