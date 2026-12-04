import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  ErrorEnvelopeSchema,
  MAX_AGENT_MEDIA_BYTES,
  MAX_MCP_RAW_BODY_BYTES,
  MCP_TOOL_NAMES,
  type ErrorEnvelope,
} from '@wa-mcp-gateway/core-contracts';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  createBrokerAgentClient,
  createMcpHttpServer,
  type McpHttpServer,
} from '../src/index.js';
import { startFakeBrokerServer, type FakeBrokerServer } from './fake-broker.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(THIS_DIR, '..');

function makePdfBuffer(totalBytes: number): Buffer {
  const header = Buffer.from('%PDF-1.7\n', 'ascii');
  const buf = Buffer.alloc(totalBytes, 0x41); // 'A'
  header.copy(buf, 0);
  return buf;
}

function parseToolErrorEnvelope(result: {
  isError?: boolean;
  content: { type: string; text?: string }[];
}): ErrorEnvelope {
  expect(result.isError).toBe(true);
  const first = result.content[0];
  expect(first?.type).toBe('text');
  const rawText = first?.text ?? '';
  const parsed: unknown = JSON.parse(rawText);
  return ErrorEnvelopeSchema.parse(parsed);
}

async function rawHttpRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: options.port,
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => {
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

async function connectMcpClient(url: string, bearerToken: string): Promise<Client> {
  const client = new Client({ name: 'test-mcp-client', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: {
      headers: {
        Authorization: `Bearer ${bearerToken}`,
      },
    },
  });
  await client.connect(transport);
  return client;
}

describe('apps/mcp-server — hardened stateless Streamable HTTP MCP server', () => {
  let fakeBroker: FakeBrokerServer;
  let mcpServer: McpHttpServer;
  let mcpUrl: string;
  let mcpPort: number;

  const TOKEN_A = 'tok-secret-alpha-1111111111111111';
  const TOKEN_B = 'tok-secret-beta-2222222222222222';
  const TOKEN_READ_ONLY = 'tok-secret-readonly-3333333333333333';
  const TOKEN_REVOKED = 'tok-secret-revoked-4444444444444444';

  beforeAll(async () => {
    fakeBroker = await startFakeBrokerServer();
    mcpServer = createMcpHttpServer({
      listenHost: '127.0.0.1',
      listenPort: 0,
      brokerBaseUrl: fakeBroker.baseUrl,
    });
    const started = await mcpServer.start();
    mcpUrl = started.url;
    mcpPort = started.port;
  });

  afterAll(async () => {
    await mcpServer.stop();
    await fakeBroker.stop();
  });

  beforeEach(() => {
    fakeBroker.stats.introspectCalls = 0;
    fakeBroker.stats.toolApiCalls = [];
    fakeBroker.stats.activeWaiters = 0;
    fakeBroker.stats.abortedWaiters = 0;
    fakeBroker.waitBehavior = 'immediate';
    fakeBroker.returnUnsanitizedMessageOnce = false;
    fakeBroker.simulatedDelayMsByToken.clear();
    fakeBroker.inboundMedia.clear();

    fakeBroker.tokens.clear();
    fakeBroker.tokens.set(TOKEN_A, {
      tokenId: 'tok-a',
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
    fakeBroker.tokens.set(TOKEN_B, {
      tokenId: 'tok-b',
      active: true,
      accountIds: ['acct-b'],
      scopes: ['read', 'send:text'],
      tainted: true,
      expiresAt: '2027-01-01T00:00:00Z',
    });
    fakeBroker.tokens.set(TOKEN_READ_ONLY, {
      tokenId: 'tok-ro',
      active: true,
      accountIds: ['acct-a'],
      scopes: ['read'],
      tainted: false,
      expiresAt: null,
    });
    fakeBroker.tokens.set(TOKEN_REVOKED, {
      tokenId: 'tok-revoked',
      active: false,
      accountIds: ['acct-a'],
      scopes: ['read'],
      tainted: false,
      expiresAt: null,
    });
  });

  describe('strict dependency boundary', () => {
    it('imports zero forbidden storage/policy/transport/baileys packages', () => {
      const pkg = JSON.parse(
        fs.readFileSync(path.join(APP_ROOT, 'package.json'), 'utf8'),
      ) as { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };

      const allDeps = [
        ...Object.keys(pkg.dependencies ?? {}),
        ...Object.keys(pkg.devDependencies ?? {}),
      ];
      const forbidden = [
        '@wa-mcp-gateway/durable-store',
        '@wa-mcp-gateway/policy-guard',
        '@wa-mcp-gateway/transport-baileys',
        'baileys',
      ];
      for (const dep of forbidden) {
        expect(allDeps).not.toContain(dep);
      }

      const srcDir = path.join(APP_ROOT, 'src');
      for (const file of fs.readdirSync(srcDir)) {
        if (!file.endsWith('.ts')) {
          continue;
        }
        const contents = fs.readFileSync(path.join(srcDir, file), 'utf8');
        for (const dep of forbidden) {
          expect(contents).not.toContain(dep);
        }
      }
    });
  });

  describe('custom pre-SDK Host and Origin middleware', () => {
    it('rejects any Origin header with HTTP 403 on /mcp and /healthz even with empty allowedOrigins', async () => {
      const origins = ['http://localhost:3000', 'https://evil.example', 'null', ''];
      for (const origin of origins) {
        const resMcp = await rawHttpRequest({
          port: mcpPort,
          method: 'POST',
          path: '/mcp',
          headers: {
            Host: `127.0.0.1:${mcpPort}`,
            Origin: origin,
            Authorization: `Bearer ${TOKEN_A}`,
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        });
        expect(resMcp.status).toBe(403);
        expect(ErrorEnvelopeSchema.parse(JSON.parse(resMcp.text)).code).toBe('ERR_POLICY_DENIED');

        const resHealth = await rawHttpRequest({
          port: mcpPort,
          method: 'GET',
          path: '/healthz',
          headers: {
            Host: `127.0.0.1:${mcpPort}`,
            Origin: origin,
          },
        });
        expect(resHealth.status).toBe(403);
      }
      // Must fail BEFORE broker introspection is ever called.
      expect(fakeBroker.stats.introspectCalls).toBe(0);
    });

    it('rejects non-allowlisted or missing Host headers with HTTP 403', async () => {
      for (const badHost of ['attacker.example:8788', `127.0.0.1:${mcpPort + 1}`, 'evil.local']) {
        const res = await rawHttpRequest({
          port: mcpPort,
          method: 'POST',
          path: '/mcp',
          headers: {
            Host: badHost,
            Authorization: `Bearer ${TOKEN_A}`,
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        });
        expect(res.status).toBe(403);
        expect(ErrorEnvelopeSchema.parse(JSON.parse(res.text)).code).toBe('ERR_POLICY_DENIED');
      }

      // Raw HTTP/1.0 request without any Host header MUST also fail with 403.
      const rawResponse = await new Promise<string>((resolve, reject) => {
        const socket = net.createConnection({ host: '127.0.0.1', port: mcpPort }, () => {
          socket.write('GET /healthz HTTP/1.0\r\n\r\n');
        });
        const chunks: Buffer[] = [];
        socket.on('data', (d) => chunks.push(d));
        socket.on('end', () => {
          resolve(Buffer.concat(chunks).toString('utf8'));
        });
        socket.on('error', reject);
      });
      expect(rawResponse).toContain('HTTP/1.1 403');
      expect(fakeBroker.stats.introspectCalls).toBe(0);
    });

    it('serves minimal /healthz on allowlisted Host without Origin', async () => {
      for (const host of [`127.0.0.1:${mcpPort}`, `localhost:${mcpPort}`]) {
        const res = await rawHttpRequest({
          port: mcpPort,
          method: 'GET',
          path: '/healthz',
          headers: { Host: host },
        });
        expect(res.status).toBe(200);
        expect(JSON.parse(res.text)).toEqual({ ok: true });
      }
    });
  });

  describe('universal token introspection on every MCP method', () => {
    it('rejects unauthenticated initialize, notifications/initialized, tools/list, and tools/call with HTTP 401 ERR_UNAUTHORIZED', async () => {
      const payloads = [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'unauth', version: '1.0' },
          },
        },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'wa_accounts_list', arguments: {} },
        },
      ];

      for (const body of payloads) {
        const resMissing = await rawHttpRequest({
          port: mcpPort,
          method: 'POST',
          path: '/mcp',
          headers: {
            Host: `127.0.0.1:${mcpPort}`,
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify(body),
        });
        expect(resMissing.status).toBe(401);
        expect(ErrorEnvelopeSchema.parse(JSON.parse(resMissing.text)).code).toBe('ERR_UNAUTHORIZED');
        expect(resMissing.text).not.toContain('wa_send_text');

        const resRevoked = await rawHttpRequest({
          port: mcpPort,
          method: 'POST',
          path: '/mcp',
          headers: {
            Host: `127.0.0.1:${mcpPort}`,
            Authorization: `Bearer ${TOKEN_REVOKED}`,
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify(body),
        });
        expect(resRevoked.status).toBe(401);
        expect(ErrorEnvelopeSchema.parse(JSON.parse(resRevoked.text)).code).toBe('ERR_UNAUTHORIZED');
      }
    });
  });

  describe('exact 12 canonical tools and strict z.strictObject validation', () => {
    it('exposes exactly the 12 canonical tools with additionalProperties: false and zero owner commands', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const listed = await client.listTools();
        const names = listed.tools.map((t) => t.name).sort();
        expect(names).toEqual([...MCP_TOOL_NAMES].sort());
        expect(listed.tools).toHaveLength(12);

        for (const tool of listed.tools) {
          expect(tool.inputSchema.type).toBe('object');
          expect(tool.inputSchema.additionalProperties).toBe(false);
        }

        // Introspect ran for initialize + notifications/initialized + (GET /mcp 405) + tools/list
        expect(fakeBroker.stats.introspectCalls).toBeGreaterThanOrEqual(3);
      } finally {
        await client.close();
      }
    });

    it('scope-filters tools/list to ONLY the 5 read tools for a read-only token and returns ERR_POLICY_DENIED for wa_send_text', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_READ_ONLY);
      try {
        const listed = await client.listTools();
        const names = listed.tools.map((t) => t.name).sort();
        expect(names).toEqual(
          [
            'wa_accounts_list',
            'wa_aliases_list',
            'wa_messages_list',
            'wa_messages_wait',
            'wa_outbox_status',
          ].sort(),
        );
        expect(listed.tools).toHaveLength(5);

        for (const forbidden of [
          'wa_mandates_list',
          'wa_send_text',
          'wa_send_media',
          'wa_menu_reply',
          'wa_media_stage',
          'wa_media_download',
          'wa_outbox_cancel',
        ]) {
          expect(names).not.toContain(forbidden);
        }

        // Calling a valid canonical tool outside the token's scopes MUST fail closed with ERR_POLICY_DENIED
        // without reaching the broker tool routes.
        const deniedRes = await client.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            text: 'blocked by scope',
            idempotencyKey: 'idem-ro-scope-1',
          },
        });
        expect(parseToolErrorEnvelope(deniedRes as never).code).toBe('ERR_POLICY_DENIED');

        // Calling an unknown tool name MUST still return ERR_VALIDATION.
        const unknownRes = await client.callTool({
          name: 'wa_nonexistent_tool',
          arguments: {},
        });
        expect(parseToolErrorEnvelope(unknownRes as never).code).toBe('ERR_VALIDATION');
        expect(fakeBroker.stats.toolApiCalls).toHaveLength(0);
      } finally {
        await client.close();
      }
    });

    it('rejects extra keys like rawJid, invalid timeoutSeconds > 45, missing idempotencyKey, and unknown tools with ERR_VALIDATION', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const rawJidRes = await client.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            text: 'hi',
            idempotencyKey: 'idem-1',
            rawJid: '15551234567@s.whatsapp.net',
          },
        });
        expect(parseToolErrorEnvelope(rawJidRes as never).code).toBe('ERR_VALIDATION');

        const timeoutRes = await client.callTool({
          name: 'wa_messages_wait',
          arguments: {
            accountId: 'acct-a',
            timeoutSeconds: 60,
          },
        });
        expect(parseToolErrorEnvelope(timeoutRes as never).code).toBe('ERR_VALIDATION');

        const missingIdemRes = await client.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            text: 'hi',
          },
        });
        expect(parseToolErrorEnvelope(missingIdemRes as never).code).toBe('ERR_VALIDATION');

        const unknownToolRes = await client.callTool({
          name: 'wa_owner_approve',
          arguments: {},
        });
        expect(parseToolErrorEnvelope(unknownToolRes as never).code).toBe('ERR_VALIDATION');

        // None of these invalid tool invocations may reach the broker tool routes!
        expect(fakeBroker.stats.toolApiCalls).toHaveLength(0);
      } finally {
        await client.close();
      }
    });
  });

  describe('custom 6 MiB body parser and 4 MiB decoded media staging', () => {
    it('accepts 4 MiB decoded PDF, returns ERR_MEDIA_TOO_LARGE for 4 MiB + 1 byte, and HTTP 413 ERR_PAYLOAD_TOO_LARGE for > 6 MiB raw body', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        // 1. Exactly 4 MiB decoded (4,194,304 bytes -> ~5.59 MiB JSON < 6 MiB) succeeds!
        const exact4MiB = makePdfBuffer(MAX_AGENT_MEDIA_BYTES);
        const expectedSha = createHash('sha256').update(exact4MiB).digest('hex');

        const okRes = await client.callTool({
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct-a',
            mimeType: 'application/pdf',
            fileName: 'exact-4mib.pdf',
            contentBase64: exact4MiB.toString('base64'),
          },
        });
        expect(okRes.isError).not.toBe(true);
        const staged = okRes.structuredContent as {
          mediaRef: string;
          sizeBytes: number;
          sha256: string;
        };
        expect(staged.mediaRef).toMatch(/^mref_/);
        expect(staged.sizeBytes).toBe(MAX_AGENT_MEDIA_BYTES);
        expect(staged.sha256).toBe(expectedSha);

        // 2. 4 MiB + 1 byte decoded (4,194,305 bytes) passes 6 MiB body parser (NOT HTTP 413!)
        //    and returns structured ERR_MEDIA_TOO_LARGE from broker HTTP 422.
        const over4MiB = makePdfBuffer(MAX_AGENT_MEDIA_BYTES + 1);
        const tooLargeMediaRes = await client.callTool({
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct-a',
            mimeType: 'application/pdf',
            fileName: 'over-4mib.pdf',
            contentBase64: over4MiB.toString('base64'),
          },
        });
        const mediaErr = parseToolErrorEnvelope(tooLargeMediaRes as never);
        expect(mediaErr.code).toBe('ERR_MEDIA_TOO_LARGE');

        // 3. Raw HTTP body > 6 MiB returns HTTP 413 ERR_PAYLOAD_TOO_LARGE before MCP SDK!
        const oversizedBody = JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: {
            name: 'wa_media_stage',
            arguments: {
              accountId: 'acct-a',
              mimeType: 'application/pdf',
              fileName: 'huge.pdf',
              contentBase64: 'A'.repeat(MAX_MCP_RAW_BODY_BYTES + 1024),
            },
          },
        });
        expect(Buffer.byteLength(oversizedBody, 'utf8')).toBeGreaterThan(MAX_MCP_RAW_BODY_BYTES);

        const res413 = await rawHttpRequest({
          port: mcpPort,
          method: 'POST',
          path: '/mcp',
          headers: {
            Host: `127.0.0.1:${mcpPort}`,
            Authorization: `Bearer ${TOKEN_A}`,
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
          },
          body: oversizedBody,
        });
        expect(res413.status).toBe(413);
        expect(ErrorEnvelopeSchema.parse(JSON.parse(res413.text)).code).toBe(
          'ERR_PAYLOAD_TOO_LARGE',
        );
      } finally {
        await client.close();
      }
    });
  });

  describe('concurrent multi-token per-request isolation', () => {
    it('isolates concurrent requests from distinct tokens with zero state bleed', async () => {
      // Stagger delays so requests interleave in flight on the server.
      fakeBroker.simulatedDelayMsByToken.set('tok-a', 40);
      fakeBroker.simulatedDelayMsByToken.set('tok-b', 10);

      const [clientA, clientB] = await Promise.all([
        connectMcpClient(mcpUrl, TOKEN_A),
        connectMcpClient(mcpUrl, TOKEN_B),
      ]);

      try {
        const calls = await Promise.all([
          clientA.callTool({ name: 'wa_accounts_list', arguments: {} }),
          clientB.callTool({ name: 'wa_accounts_list', arguments: {} }),
          clientA.callTool({ name: 'wa_aliases_list', arguments: { accountId: 'acct-a' } }),
          clientB.callTool({ name: 'wa_aliases_list', arguments: { accountId: 'acct-b' } }),
          clientA.callTool({ name: 'wa_messages_list', arguments: { accountId: 'acct-a' } }),
          clientB.callTool({ name: 'wa_messages_list', arguments: { accountId: 'acct-b' } }),
          clientA.callTool({
            name: 'wa_send_text',
            arguments: {
              accountId: 'acct-a',
              aliasId: 'alias-a1',
              text: 'from A',
              idempotencyKey: 'idem-a-1',
            },
          }),
          clientB.callTool({
            name: 'wa_send_text',
            arguments: {
              accountId: 'acct-b',
              aliasId: 'alias-b1',
              text: 'from B',
              idempotencyKey: 'idem-b-1',
            },
          }),
          // Out-of-scope account access returns oracle-free ERR_NOT_FOUND
          clientB.callTool({ name: 'wa_aliases_list', arguments: { accountId: 'acct-a' } }),
        ]);

        const [accA, accB, aliasA, aliasB, msgA, msgB, sendA, sendB, crossAccB] = calls;
        expect((accA.structuredContent as { accounts: { id: string }[] }).accounts).toHaveLength(1);
        expect((accA.structuredContent as { accounts: { id: string }[] }).accounts[0]?.id).toBe('acct-a');
        expect((accB.structuredContent as { accounts: { id: string }[] }).accounts).toHaveLength(1);
        expect((accB.structuredContent as { accounts: { id: string }[] }).accounts[0]?.id).toBe('acct-b');

        expect((aliasA.structuredContent as { accountId: string }).accountId).toBe('acct-a');
        expect((aliasB.structuredContent as { accountId: string }).accountId).toBe('acct-b');

        expect((msgA.structuredContent as { accountId: string }).accountId).toBe('acct-a');
        expect((msgB.structuredContent as { accountId: string }).accountId).toBe('acct-b');

        expect((sendA.structuredContent as { outboxId: string }).outboxId).toContain('tok-a');
        expect((sendB.structuredContent as { outboxId: string }).outboxId).toContain('tok-b');

        expect(parseToolErrorEnvelope(crossAccB as never).code).toBe('ERR_NOT_FOUND');
      } finally {
        await Promise.all([clientA.close(), clientB.close()]);
      }
    });
  });

  describe('wa_messages_wait cursor, untrusted framing, timeout, and abort propagation', () => {
    it('enforces broker waitTimeoutMs strictly greater than 45s', () => {
      expect(() =>
        createBrokerAgentClient({ baseUrl: fakeBroker.baseUrl, waitTimeoutMs: 45_000 }),
      ).toThrow();
      expect(() =>
        createBrokerAgentClient({ baseUrl: fakeBroker.baseUrl, waitTimeoutMs: 45_001 }),
      ).not.toThrow();
    });

    it('re-sanitizes inbound untrusted fields and preserves untrusted: true', async () => {
      fakeBroker.returnUnsanitizedMessageOnce = true;
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const res = await client.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', cursor: 'cur-0', timeoutSeconds: 5 },
        });
        expect(res.isError).not.toBe(true);
        const data = res.structuredContent as {
          cursor: string;
          timedOut: boolean;
          messages: {
            untrusted: boolean;
            fields: {
              untrusted: boolean;
              text?: { untrusted: boolean; value: string };
              pushName?: { untrusted: boolean; value: string };
            };
          }[];
        };
        expect(data.timedOut).toBe(false);
        expect(data.cursor).toBe('cur-dirty-1');
        expect(data.messages[0]?.untrusted).toBe(true);
        expect(data.messages[0]?.fields.text?.value).toBe('Helloevilworld');
        expect(data.messages[0]?.fields.pushName?.value).toBe('Bob');
      } finally {
        await client.close();
      }
    });

    it('returns unchanged cursor without mutating token taint on empty wait timeout', async () => {
      fakeBroker.waitBehavior = 'timeout_fast';
      const tokenBefore = fakeBroker.tokens.get(TOKEN_READ_ONLY);
      expect(tokenBefore?.tainted).toBe(false);

      const client = await connectMcpClient(mcpUrl, TOKEN_READ_ONLY);
      try {
        const res = await client.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', cursor: 'cur-42', timeoutSeconds: 1 },
        });
        expect(res.isError).not.toBe(true);
        const data = res.structuredContent as {
          messages: unknown[];
          cursor: string;
          timedOut: boolean;
        };
        expect(data.messages).toEqual([]);
        expect(data.cursor).toBe('cur-42');
        expect(data.timedOut).toBe(true);
        expect(fakeBroker.tokens.get(TOKEN_READ_ONLY)?.tainted).toBe(false);
      } finally {
        await client.close();
      }
    });

    it('immediately propagates client HTTP abort to release broker waiter slot', async () => {
      fakeBroker.waitBehavior = 'hang_until_abort';
      const abortController = new AbortController();

      const waitPromise = fetch(mcpUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${TOKEN_A}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 77,
          method: 'tools/call',
          params: {
            name: 'wa_messages_wait',
            arguments: { accountId: 'acct-a', cursor: 'cur-0', timeoutSeconds: 30 },
          },
        }),
        signal: abortController.signal,
      }).catch(() => undefined);

      // Wait until the fake broker registers the active waiter.
      const startTime = Date.now();
      while (fakeBroker.stats.activeWaiters === 0 && Date.now() - startTime < 2000) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(fakeBroker.stats.activeWaiters).toBe(1);

      // Abort the client HTTP request and verify broker waiter is released immediately!
      abortController.abort();
      await waitPromise;

      const releaseStart = Date.now();
      while (fakeBroker.stats.activeWaiters > 0 && Date.now() - releaseStart < 2000) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(fakeBroker.stats.activeWaiters).toBe(0);
      expect(fakeBroker.stats.abortedWaiters).toBe(1);
    });
  });

  describe('wa_media_download and remaining canonical tools', () => {
    it('supports policy-gated wa_media_download with durable taint, denies unauthorized scope, and rejects > 4 MiB', async () => {
      const pdfBytes = makePdfBuffer(1024);
      const pdfSha = createHash('sha256').update(pdfBytes).digest('hex');
      fakeBroker.inboundMedia.set('msg-pdf-ok', {
        messageId: 'msg-pdf-ok',
        accountId: 'acct-a',
        mimeType: 'application/pdf',
        fileName: 'invoice.pdf',
        bytes: pdfBytes,
      });
      fakeBroker.inboundMedia.set('msg-pdf-huge', {
        messageId: 'msg-pdf-huge',
        accountId: 'acct-a',
        mimeType: 'application/pdf',
        fileName: 'huge.pdf',
        bytes: makePdfBuffer(MAX_AGENT_MEDIA_BYTES + 1),
      });

      const [clientA, clientRo] = await Promise.all([
        connectMcpClient(mcpUrl, TOKEN_A),
        connectMcpClient(mcpUrl, TOKEN_READ_ONLY),
      ]);

      try {
        expect(fakeBroker.tokens.get(TOKEN_A)?.tainted).toBe(false);
        const dlOk = await clientA.callTool({
          name: 'wa_media_download',
          arguments: { accountId: 'acct-a', messageId: 'msg-pdf-ok' },
        });
        expect(dlOk.isError).not.toBe(true);
        const dlData = dlOk.structuredContent as {
          mimeType: string;
          sha256: string;
          sizeBytes: number;
          fileName: string;
          contentBase64: string;
        };
        expect(dlData.mimeType).toBe('application/pdf');
        expect(dlData.sha256).toBe(pdfSha);
        expect(dlData.sizeBytes).toBe(1024);
        expect(dlData.fileName).toBe('invoice.pdf');
        expect(Buffer.from(dlData.contentBase64, 'base64').equals(pdfBytes)).toBe(true);
        expect(fakeBroker.tokens.get(TOKEN_A)?.tainted).toBe(true);

        const dlDenied = await clientRo.callTool({
          name: 'wa_media_download',
          arguments: { accountId: 'acct-a', messageId: 'msg-pdf-ok' },
        });
        expect(parseToolErrorEnvelope(dlDenied as never).code).toBe('ERR_POLICY_DENIED');

        const dlTooLarge = await clientA.callTool({
          name: 'wa_media_download',
          arguments: { accountId: 'acct-a', messageId: 'msg-pdf-huge' },
        });
        expect(parseToolErrorEnvelope(dlTooLarge as never).code).toBe('ERR_MEDIA_TOO_LARGE');
      } finally {
        await Promise.all([clientA.close(), clientRo.close()]);
      }
    });

    it('executes wa_mandates_list, wa_send_media, wa_menu_reply, wa_outbox_status, and wa_outbox_cancel', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const mandatesRes = await client.callTool({
          name: 'wa_mandates_list',
          arguments: { accountId: 'acct-a' },
        });
        expect((mandatesRes.structuredContent as { mandates: unknown[] }).mandates).toHaveLength(1);

        const sendMediaRes = await client.callTool({
          name: 'wa_send_media',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            mediaRef: 'mref_1234',
            caption: 'Invoice attached',
            idempotencyKey: 'idem-media-1',
          },
        });
        expect((sendMediaRes.structuredContent as { status: string }).status).toBe(
          'pending_approval',
        );

        const menuRes = await client.callTool({
          name: 'wa_menu_reply',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            targetMessageId: 'msg-menu-1',
            selectedOptionId: 'opt-1',
            idempotencyKey: 'idem-menu-1',
          },
        });
        expect((menuRes.structuredContent as { status: string }).status).toBe('queued');

        const statusRes = await client.callTool({
          name: 'wa_outbox_status',
          arguments: { accountId: 'acct-a', outboxId: 'outbox/123' },
        });
        expect(
          (statusRes.structuredContent as { item: { outboxId: string; status: string } }).item,
        ).toMatchObject({ outboxId: 'outbox/123', status: 'delivered' });

        const cancelRes = await client.callTool({
          name: 'wa_outbox_cancel',
          arguments: { accountId: 'acct-a', outboxId: 'outbox/123' },
        });
        expect(cancelRes.structuredContent).toEqual({
          outboxId: 'outbox/123',
          status: 'cancelled',
          cancelReason: 'agent_cancelled',
        });
      } finally {
        await client.close();
      }
    });
  });
});
