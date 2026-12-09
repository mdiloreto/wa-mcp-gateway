import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { ErrorEnvelopeSchema, MAX_MCP_RAW_BODY_BYTES } from '@wa-mcp-gateway/core-contracts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createStdioBridge,
  loadBridgeToken,
  runStdioBridge,
  validateLoopbackMcpUrl,
} from '../src/index.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DIST_MAIN = path.resolve(THIS_DIR, '../dist/main.js');

describe('apps/mcp-stdio — unit tests', () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-mcp-stdio-unit-'));
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('loopback WA_MCP_URL validation', () => {
    it('accepts only http://127.0.0.1 and http://localhost URLs', () => {
      expect(validateLoopbackMcpUrl('http://127.0.0.1:8788/mcp')).toBe(
        'http://127.0.0.1:8788/mcp',
      );
      expect(validateLoopbackMcpUrl('http://localhost:8788/mcp')).toBe(
        'http://localhost:8788/mcp',
      );
    });

    it('rejects non-loopback hosts, https, embedded credentials, and malformed URLs', () => {
      for (const badUrl of [
        'https://evil.example/mcp',
        'http://evil.example:8788/mcp',
        'http://10.0.0.5:8788/mcp',
        'http://0.0.0.0:8788/mcp',
        'http://[::1]:8788/mcp',
        'https://127.0.0.1:8788/mcp',
        'http://user:pass@127.0.0.1:8788/mcp',
        'not-a-valid-url',
      ]) {
        expect(() => validateLoopbackMcpUrl(badUrl)).toThrow();
      }
    });

    it('validates WA_MCP_URL before reading WA_MCP_TOKEN_FILE in runStdioBridge', async () => {
      await expect(
        runStdioBridge({
          WA_MCP_URL: 'https://evil.example/mcp',
        }),
      ).rejects.toThrow(/http: scheme targeting local loopback/i);
    });
  });

  describe('WA_MCP_TOKEN_FILE loading', () => {
    it('loads token from mode 0600 file silently, warns without leaking token on broad perms, and rejects missing/empty files', () => {
      const secretToken = 'tok-mcp-stdio-test-secret-value';
      const strictFile = path.join(tmpDir, 'token-0600.txt');
      fs.writeFileSync(strictFile, `${secretToken}\n`, { mode: 0o600 });
      fs.chmodSync(strictFile, 0o600);

      const strictErr = new PassThrough();
      let strictStderr = '';
      strictErr.on('data', (c: Buffer) => {
        strictStderr += c.toString('utf8');
      });
      expect(loadBridgeToken({ WA_MCP_TOKEN_FILE: strictFile }, strictErr)).toBe(secretToken);
      expect(strictStderr).toBe('');

      const looseFile = path.join(tmpDir, 'token-0644.txt');
      fs.writeFileSync(looseFile, `${secretToken}\n`, { mode: 0o644 });
      fs.chmodSync(looseFile, 0o644);

      const looseErr = new PassThrough();
      let looseStderr = '';
      looseErr.on('data', (c: Buffer) => {
        looseStderr += c.toString('utf8');
      });
      expect(loadBridgeToken({ WA_MCP_TOKEN_FILE: looseFile }, looseErr)).toBe(secretToken);
      expect(looseStderr).toContain('0600');
      expect(looseStderr).not.toContain(secretToken);

      const emptyFile = path.join(tmpDir, 'token-empty.txt');
      fs.writeFileSync(emptyFile, '   \n', { mode: 0o600 });
      fs.chmodSync(emptyFile, 0o600);
      expect(() => loadBridgeToken({ WA_MCP_TOKEN_FILE: emptyFile }, strictErr)).toThrow(/empty/i);

      expect(() =>
        loadBridgeToken({ WA_MCP_TOKEN_FILE: path.join(tmpDir, 'missing.txt') }, strictErr),
      ).toThrow(/Failed to stat/i);
    });
  });

  describe('6 MiB framing cap', () => {
    it('rejects lines exceeding 6 MiB with ERR_PAYLOAD_TOO_LARGE and continues forwarding valid lines', async () => {
      const input = new PassThrough();
      const output = new PassThrough();
      const errOut = new PassThrough();
      const lines: string[] = [];
      let remainder = '';
      output.on('data', (chunk: Buffer) => {
        remainder += chunk.toString('utf8');
        let idx = remainder.indexOf('\n');
        while (idx !== -1) {
          lines.push(remainder.slice(0, idx));
          remainder = remainder.slice(idx + 1);
          idx = remainder.indexOf('\n');
        }
      });

      const fakeFetch: typeof fetch = () =>
        Promise.resolve(
          new Response(JSON.stringify({ jsonrpc: '2.0', id: 2, result: { ok: true } }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        );

      const bridge = createStdioBridge({
        mcpUrl: 'http://127.0.0.1:8788/mcp',
        bearerToken: 'tok-framing-test',
        input,
        output,
        errorOutput: errOut,
        fetchImpl: fakeFetch,
      });

      const oversized = JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { blob: 'A'.repeat(MAX_MCP_RAW_BODY_BYTES + 1024) },
      });
      expect(Buffer.byteLength(oversized, 'utf8')).toBeGreaterThan(MAX_MCP_RAW_BODY_BYTES);

      const followUp = JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
        params: {},
      });

      input.write(`${oversized}\n${followUp}\n`);
      input.end();
      await bridge.done;

      expect(lines).toHaveLength(2);
      const errMsg = JSON.parse(lines[0] ?? '{}') as {
        id: number | null;
        error?: { data?: unknown };
      };
      expect(errMsg.id).toBe(1);
      expect(ErrorEnvelopeSchema.parse(errMsg.error?.data).code).toBe('ERR_PAYLOAD_TOO_LARGE');

      const okMsg = JSON.parse(lines[1] ?? '{}') as { id: number; result?: { ok?: boolean } };
      expect(okMsg.id).toBe(2);
      expect(okMsg.result?.ok).toBe(true);
    });
  });

  describe('standalone CLI entrypoint execution', () => {
    it('fails closed with non-zero exit when invoked with a non-loopback WA_MCP_URL', () => {
      if (!fs.existsSync(DIST_MAIN)) {
        // Dist is built by `npm run build` prior to `npm test`; assert existence so stale builds fail clearly.
        expect(fs.existsSync(DIST_MAIN)).toBe(true);
      }

      const res = spawnSync(process.execPath, [DIST_MAIN], {
        env: {
          ...process.env,
          WA_MCP_URL: 'https://evil.example/mcp',
          WA_MCP_TOKEN: 'tok-unused-test',
        },
        encoding: 'utf8',
      });

      expect(res.status).toBe(1);
      expect(res.stderr).toContain('stdio_bridge_fatal');
      expect(res.stderr).not.toContain('tok-unused-test');
    });
  });
});
