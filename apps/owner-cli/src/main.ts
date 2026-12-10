#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runOwnerCli } from './cli.js';

async function main(): Promise<void> {
  const result = await runOwnerCli(process.argv.slice(2));
  process.exitCode = result.exitCode;
}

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
  main().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : 'Unexpected wa-owner error';
    process.stderr.write(`Fatal: ${message}\n`);
    process.exit(1);
  });
}
