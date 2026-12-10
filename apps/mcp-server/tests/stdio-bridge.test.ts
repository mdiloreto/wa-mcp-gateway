import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import {
  ErrorEnvelopeSchema,
  GATEWAY_V1_1_CAPABILITIES,
  MAX_AGENT_MEDIA_BYTES,
  MAX_MCP_RAW_BODY_BYTES,
  MCP_TOOL_NAMES,
  sanitizeUntrustedInboundFields,
} from '@wa-mcp-gateway/core-contracts';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  createMcpHttpServer,
  createStdioBridge,
  loadBridgeToken,
  validateLoopbackMcpUrl,
  type McpHttpServer,
} from '../src/index.js';
import { startFakeBrokerServer, type FakeBrokerServer } from './fake-broker.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DIST_STDIO_BRIDGE = path.resolve(THIS_DIR, '../dist/stdio-bridge.js');

function makePdfBuffer(totalBytes: number): Buffer {
  const header = Buffer.from('%PDF-1.7\n', 'ascii');
  const buf = Buffer.alloc(totalBytes, 0x42);
  header.copy(buf, 0);
  return buf;
}

describe('apps/mcp-server — thin stdio bridge', () => {
  let fakeBroker: FakeBrokerServer;
  let mcpServer: McpHttpServer;
  let mcpUrl: string;
  let tmpDir: string;

  const TOKEN_FULL = 'tok-stdio-full-1111111111111111';
  const TOKEN_READ_ONLY = 'tok-stdio-ro-2222222222222222';

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-mcp-stdio-test-'));
    fakeBroker = await startFakeBrokerServer();
    mcpServer = createMcpHttpServer({
      listenHost: '127.0.0.1',
      listenPort: 0,
      brokerBaseUrl: fakeBroker.baseUrl,
    });
    const started = await mcpServer.start();
    mcpUrl = started.url;
  });

  afterAll(async () => {
    await mcpServer.stop();
    await fakeBroker.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  beforeEach(() => {
    fakeBroker.tokens.clear();
    fakeBroker.tokens.set(TOKEN_FULL, {
      tokenId: 'tok-stdio-full',
      active: true,
      accountIds: ['acct-a'],
      scopes: [
        'read',
        'mandates:read',
        'send:text',
        'send:media',
        'send:menu',
        'media:stage',
        'media:download',
        'outbox:cancel',
      ],
      tainted: false,
      expiresAt: '2027-01-01T00:00:00Z',
    });
    fakeBroker.tokens.set(TOKEN_READ_ONLY, {
      tokenId: 'tok-stdio-ro',
      active: true,
      accountIds: ['acct-a'],
      scopes: ['read'],
      tainted: false,
      expiresAt: null,
      readAliasIds: ['alias-a1'],
      identityAliasIds: ['alias-a1'],
    });
    delete fakeBroker.cursorExpiredOverride.list;
    delete fakeBroker.cursorExpiredOverride.wait;
    fakeBroker.messages.set('acct-a', [
      {
        messageId: 'msg-a1',
        accountId: 'acct-a',
        aliasId: 'alias-a1',
        direction: 'inbound',
        origin: 'device',
        participantAliasId: 'alias-a1',
        quotedMessageId: '3EB0123456',
        timestamp: '2026-12-03T10:00:00Z',
        cursor: 'cur-a1',
        untrusted: true,
        fields: sanitizeUntrustedInboundFields({ text: 'Hello from Alice', pushName: 'Alice' }),
      },
    ]);
  });

  describe('loopback URL and token configuration validation', () => {
    it('allows only 127.0.0.1 and localhost HTTP URLs', () => {
      expect(validateLoopbackMcpUrl('http://127.0.0.1:8788/mcp')).toBe(
        'http://127.0.0.1:8788/mcp',
      );
      expect(validateLoopbackMcpUrl('http://localhost:8788/mcp')).toBe(
        'http://localhost:8788/mcp',
      );

      for (const badUrl of [
        'http://example.com:8788/mcp',
        'http://10.0.0.5:8788/mcp',
        'http://0.0.0.0:8788/mcp',
        'https://127.0.0.1:8788/mcp',
        'http://user:pass@127.0.0.1:8788/mcp',
        'not-a-url',
      ]) {
        expect(() => validateLoopbackMcpUrl(badUrl)).toThrow();
      }
    });

    it('loads token from mode 0600 WA_MCP_TOKEN_FILE, warns without leaking token on broad perms, and falls back to WA_MCP_TOKEN', () => {
      const strictFile = path.join(tmpDir, 'token-0600.txt');
      fs.writeFileSync(strictFile, `${TOKEN_FULL}\n`, { mode: 0o600 });
      fs.chmodSync(strictFile, 0o600);

      const errOutStrict = new PassThrough();
      let strictStderr = '';
      errOutStrict.on('data', (c: Buffer) => {
        strictStderr += c.toString('utf8');
      });
      expect(loadBridgeToken({ WA_MCP_TOKEN_FILE: strictFile }, errOutStrict)).toBe(TOKEN_FULL);
      expect(strictStderr).toBe('');

      const looseFile = path.join(tmpDir, 'token-0644.txt');
      fs.writeFileSync(looseFile, `${TOKEN_FULL}\n`, { mode: 0o644 });
      fs.chmodSync(looseFile, 0o644);

      const errOutLoose = new PassThrough();
      let looseStderr = '';
      errOutLoose.on('data', (c: Buffer) => {
        looseStderr += c.toString('utf8');
      });
      expect(loadBridgeToken({ WA_MCP_TOKEN_FILE: looseFile }, errOutLoose)).toBe(TOKEN_FULL);
      expect(looseStderr).toContain('0600');
      expect(looseStderr).not.toContain(TOKEN_FULL);

      expect(loadBridgeToken({ WA_MCP_TOKEN: TOKEN_READ_ONLY }, errOutStrict)).toBe(
        TOKEN_READ_ONLY,
      );
      expect(() => loadBridgeToken({}, errOutStrict)).toThrow();
    });
  });

  describe('6 MiB framing cap and unauthorized token handling', () => {
    it('rejects oversized (> 6 MiB) JSON-RPC lines with ERR_PAYLOAD_TOO_LARGE and continues serving subsequent lines', async () => {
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

      const bridge = createStdioBridge({
        mcpUrl,
        bearerToken: TOKEN_FULL,
        input,
        output,
        errorOutput: errOut,
      });

      const oversizedLine = JSON.stringify({
        jsonrpc: '2.0',
        id: 404,
        method: 'tools/call',
        params: {
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct-a',
            mimeType: 'application/pdf',
            fileName: 'huge.pdf',
            contentBase64: 'A'.repeat(MAX_MCP_RAW_BODY_BYTES + 2048),
          },
        },
      });
      expect(Buffer.byteLength(oversizedLine, 'utf8')).toBeGreaterThan(MAX_MCP_RAW_BODY_BYTES);

      const validFollowUp = JSON.stringify({
        jsonrpc: '2.0',
        id: 405,
        method: 'tools/list',
        params: {},
      });

      input.write(`${oversizedLine}\n`);
      input.write(`${validFollowUp}\n`);
      input.end();

      await bridge.done;

      expect(lines).toHaveLength(2);
      const errMsg = JSON.parse(lines[0] ?? '{}') as {
        id: number | null;
        error?: { message: string; data?: unknown };
      };
      expect(errMsg.id).toBe(404);
      expect(ErrorEnvelopeSchema.parse(errMsg.error?.data).code).toBe('ERR_PAYLOAD_TOO_LARGE');

      const okMsg = JSON.parse(lines[1] ?? '{}') as {
        id: number;
        result?: { tools: unknown[] };
      };
      expect(okMsg.id).toBe(405);
      expect(okMsg.result?.tools).toHaveLength(12);
    });

    it('surfaces ERR_UNAUTHORIZED on invalid token without ever leaking token material', async () => {
      const badToken = 'tok-invalid-secret-never-log-me';
      const input = new PassThrough();
      const output = new PassThrough();
      const errOut = new PassThrough();

      let stdoutText = '';
      let stderrText = '';
      output.on('data', (c: Buffer) => {
        stdoutText += c.toString('utf8');
      });
      errOut.on('data', (c: Buffer) => {
        stderrText += c.toString('utf8');
      });

      const bridge = createStdioBridge({
        mcpUrl,
        bearerToken: badToken,
        input,
        output,
        errorOutput: errOut,
      });

      input.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })}\n`,
      );
      input.end();
      await bridge.done;

      expect(stdoutText).not.toContain(badToken);
      expect(stderrText).not.toContain(badToken);
      const parsed = JSON.parse(stdoutText.trim()) as { error?: { data?: unknown } };
      expect(ErrorEnvelopeSchema.parse(parsed.error?.data).code).toBe('ERR_UNAUTHORIZED');
    });
  });

  describe('end-to-end StdioClientTransport with real MCP Client', () => {
    it('proxies initialize, tools/list, 4 MiB wa_media_stage, 4 MiB + 1 byte ERR_MEDIA_TOO_LARGE, and scoped denials end-to-end', async () => {
      expect(fs.existsSync(DIST_STDIO_BRIDGE)).toBe(true);

      const fullTokenFile = path.join(tmpDir, 'full.token');
      fs.writeFileSync(fullTokenFile, `${TOKEN_FULL}\n`, { mode: 0o600 });
      fs.chmodSync(fullTokenFile, 0o600);

      const fullTransport = new StdioClientTransport({
        command: process.execPath,
        args: [DIST_STDIO_BRIDGE],
        env: {
          ...process.env,
          WA_MCP_URL: mcpUrl,
          WA_MCP_TOKEN_FILE: fullTokenFile,
        },
      });
      const fullClient = new Client({ name: 'stdio-e2e-full', version: '1.0.0' });
      await fullClient.connect(fullTransport);

      try {
        const listed = await fullClient.listTools();
        expect(listed.tools.map((t) => t.name).sort()).toEqual([...MCP_TOOL_NAMES].sort());

        const accountsRes = await fullClient.callTool({
          name: 'wa_accounts_list',
          arguments: {},
        });
        expect((accountsRes.structuredContent as { accounts: { id: string }[] }).accounts[0]?.id).toBe(
          'acct-a',
        );
        expect(accountsRes.structuredContent).toMatchObject({
          gatewayCapabilities: [...GATEWAY_V1_1_CAPABILITIES],
          readAliasIds: null,
          identityAliasIds: null,
        });

        // V1.1 fields preserved and aliasId+aliasIds conflict rejected over stdio
        const listRes = await fullClient.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a', aliasIds: ['alias-a1'] },
        });
        expect(listRes.isError).not.toBe(true);
        expect(listRes.structuredContent).toMatchObject({
          cursorExpired: false,
          messages: [
            {
              messageId: 'msg-a1',
              origin: 'device',
              participantAliasId: 'alias-a1',
              quotedMessageId: '3EB0123456',
            },
          ],
        });

        const conflictRes = await fullClient.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', aliasId: 'alias-a1', aliasIds: ['alias-a1'] },
        });
        expect(conflictRes.isError).toBe(true);
        const conflictText = (conflictRes.content as { type: string; text?: string }[])[0]?.text ?? '';
        expect(ErrorEnvelopeSchema.parse(JSON.parse(conflictText)).code).toBe('ERR_VALIDATION');

        // Full 4 MiB decoded PDF succeeds over stdio -> loopback Streamable HTTP!
        const pdf4MiB = makePdfBuffer(MAX_AGENT_MEDIA_BYTES);
        const stageOk = await fullClient.callTool({
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct-a',
            mimeType: 'application/pdf',
            fileName: 'stdio-4mib.pdf',
            contentBase64: pdf4MiB.toString('base64'),
          },
        });
        expect(stageOk.isError).not.toBe(true);
        expect((stageOk.structuredContent as { sizeBytes: number }).sizeBytes).toBe(
          MAX_AGENT_MEDIA_BYTES,
        );

        // 4 MiB + 1 byte returns ERR_MEDIA_TOO_LARGE
        const pdfOver = makePdfBuffer(MAX_AGENT_MEDIA_BYTES + 1);
        const stageTooLarge = await fullClient.callTool({
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct-a',
            mimeType: 'application/pdf',
            fileName: 'stdio-over.pdf',
            contentBase64: pdfOver.toString('base64'),
          },
        });
        expect(stageTooLarge.isError).toBe(true);
        const firstText = (stageTooLarge.content as { type: string; text?: string }[])[0]?.text ?? '';
        expect(ErrorEnvelopeSchema.parse(JSON.parse(firstText)).code).toBe('ERR_MEDIA_TOO_LARGE');

        // > 6 MiB payload fails at stdio bridge with ERR_PAYLOAD_TOO_LARGE
        await expect(
          fullClient.callTool({
            name: 'wa_media_stage',
            arguments: {
              accountId: 'acct-a',
              mimeType: 'application/pdf',
              fileName: 'stdio-over-6mib.pdf',
              contentBase64: 'A'.repeat(MAX_MCP_RAW_BODY_BYTES + 4096),
            },
          }),
        ).rejects.toThrow(/ERR_PAYLOAD_TOO_LARGE/);
      } finally {
        await fullClient.close();
      }

      // Scoped read-only token cannot call wa_send_text through the stdio bridge.
      const roTokenFile = path.join(tmpDir, 'ro.token');
      fs.writeFileSync(roTokenFile, `${TOKEN_READ_ONLY}\n`, { mode: 0o600 });
      fs.chmodSync(roTokenFile, 0o600);

      const roTransport = new StdioClientTransport({
        command: process.execPath,
        args: [DIST_STDIO_BRIDGE],
        env: {
          ...process.env,
          WA_MCP_URL: mcpUrl,
          WA_MCP_TOKEN_FILE: roTokenFile,
        },
      });
      const roClient = new Client({ name: 'stdio-e2e-ro', version: '1.0.0' });
      await roClient.connect(roTransport);
      try {
        const deniedRes = await roClient.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            text: 'should fail',
            idempotencyKey: 'idem-ro-1',
          },
        });
        expect(deniedRes.isError).toBe(true);
        const deniedText = (deniedRes.content as { type: string; text?: string }[])[0]?.text ?? '';
        expect(ErrorEnvelopeSchema.parse(JSON.parse(deniedText)).code).toBe('ERR_POLICY_DENIED');

        // Alias-scoped token surfaces ERR_FORBIDDEN cleanly over stdio.
        const forbiddenRes = await roClient.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a', aliasId: 'alias-unauthorized' },
        });
        expect(forbiddenRes.isError).toBe(true);
        const forbiddenText = (forbiddenRes.content as { type: string; text?: string }[])[0]?.text ?? '';
        expect(ErrorEnvelopeSchema.parse(JSON.parse(forbiddenText)).code).toBe('ERR_FORBIDDEN');
      } finally {
        await roClient.close();
      }
    });
  });
});
