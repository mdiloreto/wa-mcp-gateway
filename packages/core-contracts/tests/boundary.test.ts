import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AGENT_API_V1_PATHS,
  MCP_TOOL_NAMES,
  TOKEN_SCOPE_TOOL_MAP,
} from '../src/index.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const CORE_CONTRACTS_ROOT = resolve(THIS_DIR, '..');
const REPO_ROOT = resolve(CORE_CONTRACTS_ROOT, '..', '..');

interface PackageJsonShape {
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
}

function readPackageJson(relPath: string): PackageJsonShape {
  return JSON.parse(readFileSync(join(REPO_ROOT, relPath), 'utf8')) as PackageJsonShape;
}

describe('workspace dependency boundary for core-contracts', () => {
  const forbiddenPackages = [
    '@wa-mcp-gateway/durable-store',
    '@wa-mcp-gateway/transport-baileys',
    'durable-store',
    'transport-baileys',
    'baileys',
    '@modelcontextprotocol/sdk',
    'sharp',
    'jimp',
  ];

  it('declares zero dependencies on storage, transport, or MCP runtime packages', () => {
    const pkg = readPackageJson('packages/core-contracts/package.json');
    const declared = new Set([
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
    ]);

    for (const forbidden of forbiddenPackages) {
      expect(declared.has(forbidden)).toBe(false);
    }
    expect(Array.from(declared)).toEqual(['zod']);
  });

  it('imports zero forbidden packages anywhere in packages/core-contracts/src', () => {
    const srcDir = join(CORE_CONTRACTS_ROOT, 'src');
    const files = readdirSync(srcDir).filter((file) => file.endsWith('.ts'));
    expect(files.length).toBeGreaterThan(0);

    for (const file of files) {
      const content = readFileSync(join(srcDir, file), 'utf8');
      for (const forbidden of forbiddenPackages) {
        expect(content).not.toMatch(new RegExp(`from\\s+['"]${forbidden}(?:/|['"])`));
        expect(content).not.toMatch(new RegExp(`import\\(['"]${forbidden}(?:/|['"])`));
      }
    }
  });

  it('enforces decoupled boundaries for owner-cli, mcp-server, and zero sharp/jimp across all workspaces', () => {
    const ownerCliPkg = readPackageJson('apps/owner-cli/package.json');
    const mcpServerPkg = readPackageJson('apps/mcp-server/package.json');
    const transportBaileysPkg = readPackageJson('packages/transport-baileys/package.json');

    for (const pkg of [ownerCliPkg, mcpServerPkg]) {
      const deps = Object.keys(pkg.dependencies ?? {});
      expect(deps).not.toContain('@wa-mcp-gateway/durable-store');
      expect(deps).not.toContain('@wa-mcp-gateway/transport-baileys');
      expect(deps).not.toContain('baileys');
      expect(deps).not.toContain('sharp');
      expect(deps).not.toContain('jimp');
    }

    const transportDeps = Object.keys(transportBaileysPkg.dependencies ?? {});
    expect(transportDeps).not.toContain('sharp');
    expect(transportDeps).not.toContain('jimp');
    expect(transportDeps).not.toContain('link-preview-js');
  });

  it('keeps Agent Plane MCP surface locked to exactly 12 tools with zero owner group-create or chat-discovery exposure', () => {
    expect(MCP_TOOL_NAMES).toHaveLength(12);
    expect(MCP_TOOL_NAMES).not.toContain('wa_group_create');
    expect(MCP_TOOL_NAMES).not.toContain('wa_chats_list');

    const mappedTools = Object.values(TOKEN_SCOPE_TOOL_MAP).flat();
    expect(mappedTools).toHaveLength(12);
    expect(mappedTools).not.toContain('wa_group_create');
    expect(mappedTools).not.toContain('wa_chats_list');

    const agentPaths = Object.values(AGENT_API_V1_PATHS);
    expect(agentPaths.some((p) => p.includes('group'))).toBe(false);
    expect(agentPaths.some((p) => p.includes('chats'))).toBe(false);
  });
});
