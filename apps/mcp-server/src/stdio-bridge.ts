#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runStdioBridge } from '@wa-mcp-gateway/mcp-stdio';

export * from '@wa-mcp-gateway/mcp-stdio';

function resolveCanonicalPath(filePath: string): string {
  const resolved = path.resolve(filePath);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

function isDirectExecution(): boolean {
  const entryArg = process.argv[1];
  if (entryArg === undefined) {
    return false;
  }
  return resolveCanonicalPath(entryArg) === resolveCanonicalPath(fileURLToPath(import.meta.url));
}

if (isDirectExecution()) {
  runStdioBridge(process.env).catch((err: unknown) => {
    const message = err instanceof Error ? err.message : 'Fatal stdio bridge error';
    process.stderr.write(`${JSON.stringify({ event: 'stdio_bridge_fatal', error: message })}\n`);
    process.exit(1);
  });
}
