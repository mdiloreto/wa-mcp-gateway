import { createHash } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  AGENT_API_V1_PATHS,
  ErrorEnvelopeSchema,
  GATEWAY_V1_1_CAPABILITIES,
  GatewayError,
  MAX_AGENT_AUDIO_DOWNLOAD_BYTES,
  MAX_AGENT_MEDIA_BYTES,
  MAX_MCP_RAW_BODY_BYTES,
  MCP_TOOL_NAMES,
  sanitizeUntrustedInboundFields,
  type ErrorEnvelope,
} from '@wa-mcp-gateway/core-contracts';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  buildMcpServerOptionsFromEnv,
  createBrokerAgentClient,
  createMcpHttpServer,
  DEFAULT_LISTEN_HOST,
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
    fakeBroker.returnUnsanitizedMenuOptionsOnce = false;
    fakeBroker.returnRawJidInMenuOnce = false;
    fakeBroker.menuReplyUnsupportedError = null;
    fakeBroker.simulatedDelayMsByToken.clear();
    fakeBroker.inboundMedia.clear();
    fakeBroker.outboxItems.clear();
    fakeBroker.sendMessageIdByTool.clear();
    delete fakeBroker.cursorExpiredOverride.list;
    delete fakeBroker.cursorExpiredOverride.wait;
    fakeBroker.gatewayCapabilities = [...GATEWAY_V1_1_CAPABILITIES];

    fakeBroker.aliases.set('acct-a', [
      {
        id: 'alias-a1',
        accountId: 'acct-a',
        alias: 'alice',
        type: 'dm',
        displayName: 'Alice',
        allowlisted: true,
      },
    ]);
    fakeBroker.messages.set('acct-a', [
      {
        messageId: 'msg-a1',
        accountId: 'acct-a',
        aliasId: 'alias-a1',
        direction: 'inbound',
        origin: 'device',
        timestamp: '2026-12-03T10:00:00Z',
        cursor: 'cur-a1',
        untrusted: true,
        fields: sanitizeUntrustedInboundFields({ text: 'Hello from Alice', pushName: 'Alice' }),
      },
    ]);
    fakeBroker.mandates.set('acct-a', [
      {
        id: 'mandate-a1',
        version: 1,
        previousMandateId: null,
        accountId: 'acct-a',
        tokenIds: ['tok-a'],
        aliasIds: ['alias-a1'],
        actions: ['send:text', 'send:media', 'send:menu', 'media:download'],
        budgetTotal: 10,
        budgetRemaining: 8,
        expiresAt: '2026-12-10T00:00:00Z',
        revokedAt: null,
        approvalMode: 'required',
        rateLimit: null,
        rateUsedInWindow: null,
        expiringSoon: false,
        lowBudget: false,
        createdAt: '2026-12-01T00:00:00Z',
      },
    ]);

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

  it('defaults to loopback and 256 connections, allowing an explicit bind override', () => {
    expect(DEFAULT_LISTEN_HOST).toBe('127.0.0.1');
    expect(buildMcpServerOptionsFromEnv({}).listenHost).toBe('127.0.0.1');
    expect(buildMcpServerOptionsFromEnv({ MCP_LISTEN_HOST: '0.0.0.0' }).listenHost).toBe('0.0.0.0');
    expect(mcpServer.server.maxConnections).toBe(256);
  });

  async function sendUnfinishedBody(body: string): Promise<string> {
    const server = createMcpHttpServer({
      listenPort: 0,
      brokerBaseUrl: fakeBroker.baseUrl,
      maxBodyBytes: 4,
      bodyReadTimeoutMs: 50,
    });
    const { port } = await server.start();
    const socket = net.createConnection({ host: '127.0.0.1', port });
    const chunks: Buffer[] = [];
    socket.on('data', (chunk: Buffer) => chunks.push(chunk));
    try {
      socket.write(
        `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n` +
          `Authorization: Bearer ${TOKEN_A}\r\nTransfer-Encoding: chunked\r\n\r\n` +
          `${body.length.toString(16)}\r\n${body}\r\n`,
      );
      await once(socket, 'close', { signal: AbortSignal.timeout(3000) });
      return Buffer.concat(chunks).toString('utf8');
    } finally {
      socket.destroy();
      await server.stop();
    }
  }

  it('disconnects a stalled body after token introspection', async () => {
    expect(await sendUnfinishedBody('{')).toBe('');
    expect(fakeBroker.stats.introspectCalls).toBe(1);
  });

  it('finishes the 413 response and closes an oversized unfinished chunked request', async () => {
    const response = await sendUnfinishedBody('12345');
    expect(response).toMatch(/^HTTP\/1\.1 413 /);
    expect(response).toMatch(/\r\nConnection: close\r\n/i);
    expect(response).toContain('ERR_PAYLOAD_TOO_LARGE');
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
        expect(res413.headers.connection).toBe('close');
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

    it('preserves a valid directText indicator and drops it when re-sanitization changes or truncates text', async () => {
      fakeBroker.messages.set('acct-a', [
        {
          messageId: 'msg-direct-1',
          accountId: 'acct-a',
          aliasId: 'alias-a1',
          direction: 'inbound',
          origin: 'device',
          timestamp: '2026-12-03T11:10:00Z',
          cursor: 'cur-direct-1',
          untrusted: true,
          fields: {
            untrusted: true,
            truncated: false,
            text: { untrusted: true, value: 'Direct hello', truncated: false },
            directText: true,
          },
        },
        {
          messageId: 'msg-direct-changed',
          accountId: 'acct-a',
          aliasId: 'alias-a1',
          direction: 'inbound',
          origin: 'device',
          timestamp: '2026-12-03T11:11:00Z',
          cursor: 'cur-direct-2',
          untrusted: true,
          fields: {
            untrusted: true,
            truncated: false,
            text: { untrusted: true, value: 'Changed\u202Etext', truncated: false },
            directText: true,
          },
        },
        {
          messageId: 'msg-direct-truncated',
          accountId: 'acct-a',
          aliasId: 'alias-a1',
          direction: 'inbound',
          origin: 'device',
          timestamp: '2026-12-03T11:12:00Z',
          cursor: 'cur-direct-3',
          untrusted: true,
          fields: {
            untrusted: true,
            truncated: true,
            text: { untrusted: true, value: 'A'.repeat(4096), truncated: true },
            directText: true,
          },
        },
      ]);
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const res = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a' },
        });
        expect(res.isError).not.toBe(true);
        const data = res.structuredContent as {
          messages: {
            messageId: string;
            fields: {
              directText?: boolean;
              text?: { untrusted: boolean; value: string; truncated: boolean };
            };
          }[];
        };
        const direct = data.messages.find((message) => message.messageId === 'msg-direct-1');
        expect(direct?.fields.text?.value).toBe('Direct hello');
        expect(direct?.fields.directText).toBe(true);
        const changed = data.messages.find((message) => message.messageId === 'msg-direct-changed');
        expect(changed?.fields.text?.value).toBe('Changedtext');
        expect('directText' in (changed?.fields ?? {})).toBe(false);
        const truncated = data.messages.find(
          (message) => message.messageId === 'msg-direct-truncated',
        );
        expect(truncated?.fields.text?.truncated).toBe(true);
        expect('directText' in (truncated?.fields ?? {})).toBe(false);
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
    it('downloads a 16 MiB Ogg note through MCP and rejects one byte over', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      const bytes = Buffer.alloc(MAX_AGENT_AUDIO_DOWNLOAD_BYTES + 1);
      bytes.write('OggS');
      const download = (size: number) => {
        fakeBroker.inboundMedia.set('voice', {
          messageId: 'voice', accountId: 'acct-a', mimeType: 'audio/ogg',
          fileName: 'voice.ogg', bytes: bytes.subarray(0, size),
        });
        return client.callTool({
          name: 'wa_media_download', arguments: { accountId: 'acct-a', messageId: 'voice' },
        });
      };
      try {
        const ok = await download(MAX_AGENT_AUDIO_DOWNLOAD_BYTES);
        expect(ok.isError).not.toBe(true);
        const body = ok.structuredContent as { contentBase64: string };
        expect(Buffer.from(body.contentBase64, 'base64').equals(bytes.subarray(0, -1))).toBe(true);
        const over = await download(MAX_AGENT_AUDIO_DOWNLOAD_BYTES + 1);
        expect(parseToolErrorEnvelope(over as never).code).toBe('ERR_MEDIA_TOO_LARGE');
      } finally {
        await client.close();
      }
    });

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

        const checkedRes = await client.callTool({
          name: 'wa_mandates_list',
          arguments: {
            accountId: 'acct-a',
            check: { aliasId: 'alias-a1', action: 'send:text', mandateId: 'mandate-a1' },
          },
        });
        expect(checkedRes.isError).not.toBe(true);
        expect(checkedRes.structuredContent).toMatchObject({
          check: { decision: 'queued', authPath: 'open' },
        });
        const checkedCall = fakeBroker.stats.toolApiCalls.find(
          (call) =>
            call.path === AGENT_API_V1_PATHS.mandatesList &&
            call.query?.includes('checkAliasId=') === true,
        );
        expect(checkedCall?.query).toContain('checkAliasId=alias-a1');
        expect(checkedCall?.query).toContain('checkAction=send%3Atext');
        expect(checkedCall?.query).toContain('checkMandateId=mandate-a1');

        const callsBeforeInvalid = fakeBroker.stats.toolApiCalls.length;
        for (const invalidCheck of [
          { aliasId: 'alias-a1', action: 'send:text', text: 'payload' },
          { aliasId: 'alias-a1', action: 'media:download' },
          { aliasId: 'alias-a1' },
        ]) {
          const invalidRes = await client.callTool({
            name: 'wa_mandates_list',
            arguments: { accountId: 'acct-a', check: invalidCheck },
          });
          expect(parseToolErrorEnvelope(invalidRes as never).code).toBe('ERR_VALIDATION');
        }
        expect(fakeBroker.stats.toolApiCalls.length).toBe(callsBeforeInvalid);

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

  describe('V1.1 agent mesh readiness contracts', () => {
    it('advertises gatewayCapabilities, readAliasIds, and identityAliasIds on wa_accounts_list while keeping exact 12-tool allowlist', async () => {
      const TOKEN_SCOPED = 'tok-secret-scoped-5555555555555555';
      fakeBroker.tokens.set(TOKEN_SCOPED, {
        tokenId: 'tok-scoped',
        active: true,
        accountIds: ['acct-a'],
        scopes: ['read'],
        tainted: false,
        expiresAt: '2027-01-01T00:00:00Z',
        readAliasIds: ['alias-a1'],
        identityAliasIds: ['alias-a2'],
        principalId: 'prin-scoped',
      });

      const [unscopedClient, scopedClient] = await Promise.all([
        connectMcpClient(mcpUrl, TOKEN_A),
        connectMcpClient(mcpUrl, TOKEN_SCOPED),
      ]);

      try {
        const listed = await unscopedClient.listTools();
        expect(listed.tools).toHaveLength(12);
        expect(listed.tools.map((t) => t.name).sort()).toEqual([...MCP_TOOL_NAMES].sort());

        const unscopedAccounts = await unscopedClient.callTool({
          name: 'wa_accounts_list',
          arguments: {},
        });
        expect(unscopedAccounts.isError).not.toBe(true);
        expect(unscopedAccounts.structuredContent).toMatchObject({
          gatewayCapabilities: [...GATEWAY_V1_1_CAPABILITIES],
          readAliasIds: null,
          identityAliasIds: null,
        });

        const scopedAccounts = await scopedClient.callTool({
          name: 'wa_accounts_list',
          arguments: {},
        });
        expect(scopedAccounts.isError).not.toBe(true);
        expect(scopedAccounts.structuredContent).toMatchObject({
          gatewayCapabilities: [...GATEWAY_V1_1_CAPABILITIES],
          readAliasIds: ['alias-a1'],
          identityAliasIds: ['alias-a2'],
        });
      } finally {
        await Promise.all([unscopedClient.close(), scopedClient.close()]);
      }
    });

    it('rejects simultaneous aliasId and aliasIds and invalid aliasIds bounds with ERR_VALIDATION before contacting broker', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const listBoth = await client.callTool({
          name: 'wa_messages_list',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            aliasIds: ['alias-a1'],
          },
        });
        expect(parseToolErrorEnvelope(listBoth as never).code).toBe('ERR_VALIDATION');

        const waitBoth = await client.callTool({
          name: 'wa_messages_wait',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            aliasIds: ['alias-a1'],
          },
        });
        expect(parseToolErrorEnvelope(waitBoth as never).code).toBe('ERR_VALIDATION');

        const listEmpty = await client.callTool({
          name: 'wa_messages_list',
          arguments: {
            accountId: 'acct-a',
            aliasIds: [],
          },
        });
        expect(parseToolErrorEnvelope(listEmpty as never).code).toBe('ERR_VALIDATION');

        const waitTooMany = await client.callTool({
          name: 'wa_messages_wait',
          arguments: {
            accountId: 'acct-a',
            aliasIds: Array.from({ length: 65 }, (_, idx) => `alias-${idx}`),
          },
        });
        expect(parseToolErrorEnvelope(waitTooMany as never).code).toBe('ERR_VALIDATION');

        expect(fakeBroker.stats.toolApiCalls).toHaveLength(0);
      } finally {
        await client.close();
      }
    });

    it('forwards literal history searches and keeps untrusted names separate from alias display names', async () => {
      fakeBroker.aliases.set('acct-a', [{
        id: 'alias-a1', accountId: 'acct-a', alias: 'alice', type: 'dm',
        displayName: 'Alice', allowlisted: true,
        untrustedName: { value: 'Ali\u202ece', untrusted: true, truncated: false },
      }]);
      fakeBroker.messages.set('acct-a', [{
        messageId: 'old-1', accountId: 'acct-a', aliasId: 'alias-a1',
        direction: 'outbound', origin: 'device', history: true, untrusted: true,
        timestamp: '2026-12-03T10:00:00Z', cursor: 'cur-1',
        fields: sanitizeUntrustedInboundFields({ text: 'Café & tea' }),
      }]);
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const aliases = await client.callTool({
          name: 'wa_aliases_list', arguments: { accountId: 'acct-a' },
        });
        expect(aliases.structuredContent).toMatchObject({
          aliases: [{ displayName: 'Alice', untrustedName: { value: 'Alice', untrusted: true } }],
        });
        const search = 'Café & tea';
        const list = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a', order: 'backward', search, cursor: 'older' },
        });
        expect(list.structuredContent).toMatchObject({
          messages: [{ history: true, messageId: 'old-1', untrusted: true }],
        });
        const query = new URLSearchParams(fakeBroker.stats.toolApiCalls.at(-1)?.query);
        expect(query.get('order')).toBe('backward');
        expect(query.get('search')).toBe(search);
        expect(query.get('cursor')).toBe('older');
      } finally {
        await client.close();
      }
    });

    it('forwards aliasIds as repeated query params on GET /v1/messages and JSON body on POST /v1/messages/wait', async () => {
      fakeBroker.messages.set('acct-a', [
        {
          messageId: 'msg-a1',
          accountId: 'acct-a',
          aliasId: 'alias-a1',
          direction: 'inbound',
          origin: 'device',
          timestamp: '2026-12-03T10:00:00Z',
          cursor: 'cur-1',
          untrusted: true,
          fields: sanitizeUntrustedInboundFields({ text: 'From A1' }),
        },
        {
          messageId: 'msg-a2',
          accountId: 'acct-a',
          aliasId: 'alias-a2',
          direction: 'inbound',
          origin: 'device',
          timestamp: '2026-12-03T10:01:00Z',
          cursor: 'cur-2',
          untrusted: true,
          fields: sanitizeUntrustedInboundFields({ text: 'From A2' }),
        },
        {
          messageId: 'msg-a3',
          accountId: 'acct-a',
          aliasId: 'alias-a3',
          direction: 'outbound',
          origin: 'gateway',
          timestamp: '2026-12-03T10:02:00Z',
          cursor: 'cur-3',
          untrusted: true,
          fields: sanitizeUntrustedInboundFields({ text: 'From A3' }),
        },
      ]);

      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const listRes = await client.callTool({
          name: 'wa_messages_list',
          arguments: {
            accountId: 'acct-a',
            aliasIds: ['alias-a1', 'alias-a3'],
          },
        });
        expect(listRes.isError).not.toBe(true);
        const listData = listRes.structuredContent as {
          messages: { messageId: string; aliasId: string; origin: string }[];
          cursorExpired: boolean;
        };
        expect(listData.cursorExpired).toBe(false);
        expect(listData.messages.map((m) => m.messageId)).toEqual(['msg-a1', 'msg-a3']);

        const listCall = fakeBroker.stats.toolApiCalls.find((c) => c.path === '/v1/messages');
        expect(listCall?.query).toContain('aliasIds=alias-a1');
        expect(listCall?.query).toContain('aliasIds=alias-a3');

        const waitRes = await client.callTool({
          name: 'wa_messages_wait',
          arguments: {
            accountId: 'acct-a',
            aliasIds: ['alias-a1', 'alias-a3'],
            cursor: 'cur-0',
            timeoutSeconds: 5,
          },
        });
        expect(waitRes.isError).not.toBe(true);
        const waitData = waitRes.structuredContent as {
          messages: { messageId: string; aliasId: string; origin: string }[];
          cursorExpired: boolean;
        };
        expect(waitData.cursorExpired).toBe(false);
        expect(waitData.messages.map((m) => m.messageId)).toEqual(['msg-a1', 'msg-a3']);

        const waitCall = fakeBroker.stats.toolApiCalls.find((c) => c.path === '/v1/messages/wait');
        expect(waitCall?.body).toMatchObject({
          accountId: 'acct-a',
          aliasIds: ['alias-a1', 'alias-a3'],
        });
      } finally {
        await client.close();
      }
    });

    it('preserves cursorExpired, advanced cursor, origin, participantAliasId, and quotedMessageId while re-sanitizing untrusted text', async () => {
      fakeBroker.messages.set('acct-a', [
        {
          messageId: 'msg-group-1',
          accountId: 'acct-a',
          aliasId: 'alias-grp',
          direction: 'inbound',
          origin: 'device',
          participantAliasId: 'als_user1',
          quotedMessageId: '3EB0123456',
          timestamp: '2026-12-03T11:00:00Z',
          cursor: 'cur-10',
          untrusted: true,
          fields: {
            untrusted: true,
            truncated: false,
            text: {
              untrusted: true,
              value: 'Hello\u202Ebidi\u200Bworld',
              truncated: false,
            },
          },
        },
        {
          messageId: 'msg-gw-1',
          accountId: 'acct-a',
          aliasId: 'alias-grp',
          direction: 'outbound',
          origin: 'gateway',
          timestamp: '2026-12-03T11:01:00Z',
          cursor: 'cur-11',
          untrusted: true,
          fields: sanitizeUntrustedInboundFields({ text: 'Gateway reply' }),
        },
      ]);
      fakeBroker.cursorExpiredOverride.list = {
        cursorExpired: true,
        nextCursor: 'cur-advanced-list-20',
      };
      fakeBroker.cursorExpiredOverride.wait = {
        cursorExpired: true,
        cursor: 'cur-advanced-wait-21',
      };

      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const listRes = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a', cursor: 'cur-1' },
        });
        expect(listRes.isError).not.toBe(true);
        const listData = listRes.structuredContent as {
          cursorExpired: boolean;
          nextCursor: string | null;
          messages: {
            messageId: string;
            origin: string;
            participantAliasId?: string;
            quotedMessageId?: string;
            fields: { text?: { value: string } };
          }[];
        };
        expect(listData.cursorExpired).toBe(true);
        expect(listData.nextCursor).toBe('cur-advanced-list-20');
        expect(listData.messages[0]).toMatchObject({
          messageId: 'msg-group-1',
          origin: 'device',
          participantAliasId: 'als_user1',
          quotedMessageId: '3EB0123456',
        });
        expect(listData.messages[0]?.fields.text?.value).toBe('Hellobidiworld');
        expect(listData.messages[1]).toMatchObject({
          messageId: 'msg-gw-1',
          origin: 'gateway',
        });

        const waitRes = await client.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', cursor: 'cur-1', timeoutSeconds: 5 },
        });
        expect(waitRes.isError).not.toBe(true);
        const waitData = waitRes.structuredContent as {
          cursorExpired: boolean;
          timedOut: boolean;
          cursor: string | null;
          messages: {
            messageId: string;
            origin: string;
            participantAliasId?: string;
            quotedMessageId?: string;
            fields: { text?: { value: string } };
          }[];
        };
        expect(waitData.cursorExpired).toBe(true);
        expect(waitData.timedOut).toBe(false);
        expect(waitData.cursor).toBe('cur-advanced-wait-21');
        expect(waitData.messages[0]).toMatchObject({
          messageId: 'msg-group-1',
          origin: 'device',
          participantAliasId: 'als_user1',
          quotedMessageId: '3EB0123456',
        });
        expect(waitData.messages[0]?.fields.text?.value).toBe('Hellobidiworld');
      } finally {
        await client.close();
      }
    });

    it('preserves canonical messageId on wa_send_text, wa_send_media, and wa_menu_reply and mandate lifecycle fields on wa_mandates_list', async () => {
      fakeBroker.sendMessageIdByTool.set('wa_send_text', 'WA_TEXT_MSG_001');
      fakeBroker.sendMessageIdByTool.set('wa_send_media', 'WA_MEDIA_MSG_002');
      fakeBroker.sendMessageIdByTool.set('wa_menu_reply', 'WA_MENU_MSG_003');
      fakeBroker.mandates.set('acct-a', [
        {
          id: 'mandate-rate-limited',
          version: 2,
          previousMandateId: 'mandate-rate-limited-v1',
          accountId: 'acct-a',
          tokenIds: ['tok-a'],
          aliasIds: ['alias-a1'],
          actions: ['send:text'],
          budgetTotal: 10,
          budgetRemaining: 1,
          expiresAt: '2026-12-08T00:00:00Z',
          revokedAt: null,
          approvalMode: 'auto',
          rateLimit: { count: 5, periodSeconds: 3600 },
          rateUsedInWindow: 4,
          expiringSoon: true,
          lowBudget: true,
          createdAt: '2026-12-01T00:00:00Z',
        },
        {
          id: 'mandate-unlimited',
          version: 1,
          previousMandateId: null,
          accountId: 'acct-a',
          tokenIds: ['tok-a'],
          aliasIds: ['alias-a1'],
          actions: ['send:media'],
          budgetTotal: 50,
          budgetRemaining: 45,
          expiresAt: '2027-02-01T00:00:00Z',
          revokedAt: null,
          approvalMode: 'required',
          rateLimit: null,
          rateUsedInWindow: null,
          expiringSoon: false,
          lowBudget: false,
          createdAt: '2026-12-01T00:00:00Z',
        },
      ]);

      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const textRes = await client.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            text: 'hello',
            idempotencyKey: 'idem-v11-text',
          },
        });
        expect(textRes.isError).not.toBe(true);
        expect(textRes.structuredContent).toMatchObject({ messageId: 'WA_TEXT_MSG_001' });

        const mediaRes = await client.callTool({
          name: 'wa_send_media',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            mediaRef: 'mref_v11',
            idempotencyKey: 'idem-v11-media',
          },
        });
        expect(mediaRes.isError).not.toBe(true);
        expect(mediaRes.structuredContent).toMatchObject({ messageId: 'WA_MEDIA_MSG_002' });

        const menuRes = await client.callTool({
          name: 'wa_menu_reply',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            targetMessageId: 'msg-menu-v11',
            selectedOptionId: 'opt-1',
            idempotencyKey: 'idem-v11-menu',
          },
        });
        expect(menuRes.isError).not.toBe(true);
        expect(menuRes.structuredContent).toMatchObject({ messageId: 'WA_MENU_MSG_003' });

        const mandatesRes = await client.callTool({
          name: 'wa_mandates_list',
          arguments: { accountId: 'acct-a' },
        });
        expect(mandatesRes.isError).not.toBe(true);
        expect(mandatesRes.structuredContent).toMatchObject({
          accountId: 'acct-a',
          mandates: [
            {
              id: 'mandate-rate-limited',
              rateLimit: { count: 5, periodSeconds: 3600 },
              rateUsedInWindow: 4,
              expiringSoon: true,
              lowBudget: true,
            },
            {
              id: 'mandate-unlimited',
              rateLimit: null,
              rateUsedInWindow: null,
              expiringSoon: false,
              lowBudget: false,
            },
          ],
        });
      } finally {
        await client.close();
      }
    });

    it('surfaces ERR_FORBIDDEN cleanly across alias-scoped tools and broker 403 responses without remapping', async () => {
      const TOKEN_SCOPED_ALL = 'tok-secret-scoped-all-6666666666666666';
      fakeBroker.tokens.set(TOKEN_SCOPED_ALL, {
        tokenId: 'tok-scoped-all',
        active: true,
        accountIds: ['acct-a'],
        scopes: ['read', 'media:download'],
        tainted: false,
        expiresAt: '2027-01-01T00:00:00Z',
        readAliasIds: ['alias-a1'],
        identityAliasIds: ['alias-a1'],
        principalId: 'prin-a',
      });

      fakeBroker.aliases.set('acct-a', [
        {
          id: 'alias-a1',
          accountId: 'acct-a',
          alias: 'alice',
          type: 'dm',
          displayName: 'Alice',
          allowlisted: true,
        },
        {
          id: 'alias-a2',
          accountId: 'acct-a',
          alias: 'secret-dm',
          type: 'dm',
          displayName: 'Secret',
          allowlisted: true,
        },
      ]);

      fakeBroker.inboundMedia.set('msg-media-secret', {
        messageId: 'msg-media-secret',
        accountId: 'acct-a',
        aliasId: 'alias-a2',
        mimeType: 'application/pdf',
        fileName: 'secret.pdf',
        bytes: makePdfBuffer(512),
      });

      fakeBroker.outboxItems.set('outbox-other-principal', {
        outboxId: 'outbox-other-principal',
        accountId: 'acct-a',
        aliasId: 'alias-a2',
        ownerPrincipalId: 'prin-other',
        action: 'send:text',
        status: 'delivered',
        messageId: 'WA_OTHER_1',
        createdAt: '2026-12-03T12:00:00Z',
        updatedAt: '2026-12-03T12:00:01Z',
      });
      fakeBroker.outboxItems.set('outbox-own-principal', {
        outboxId: 'outbox-own-principal',
        accountId: 'acct-a',
        aliasId: 'alias-a1',
        ownerPrincipalId: 'prin-a',
        action: 'send:text',
        status: 'delivered',
        messageId: 'WA_OWN_1',
        createdAt: '2026-12-03T12:00:00Z',
        updatedAt: '2026-12-03T12:00:01Z',
      });

      const client = await connectMcpClient(mcpUrl, TOKEN_SCOPED_ALL);
      try {
        const aliasesRes = await client.callTool({
          name: 'wa_aliases_list',
          arguments: { accountId: 'acct-a' },
        });
        expect(aliasesRes.isError).not.toBe(true);
        expect(
          (aliasesRes.structuredContent as { aliases: { id: string }[] }).aliases.map((a) => a.id),
        ).toEqual(['alias-a1']);

        const listUnauth = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a', aliasId: 'alias-a2' },
        });
        const listMissing = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a', aliasId: 'alias-does-not-exist' },
        });
        expect(parseToolErrorEnvelope(listUnauth as never).code).toBe('ERR_FORBIDDEN');
        expect(parseToolErrorEnvelope(listMissing as never).code).toBe('ERR_FORBIDDEN');

        const waitUnauth = await client.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', aliasIds: ['alias-a1', 'alias-a2'] },
        });
        const waitMissing = await client.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', aliasIds: ['alias-does-not-exist'] },
        });
        expect(parseToolErrorEnvelope(waitUnauth as never).code).toBe('ERR_FORBIDDEN');
        expect(parseToolErrorEnvelope(waitMissing as never).code).toBe('ERR_FORBIDDEN');

        const mediaUnauth = await client.callTool({
          name: 'wa_media_download',
          arguments: { accountId: 'acct-a', messageId: 'msg-media-secret' },
        });
        const mediaMissing = await client.callTool({
          name: 'wa_media_download',
          arguments: { accountId: 'acct-a', messageId: 'msg-nonexistent' },
        });
        expect(parseToolErrorEnvelope(mediaUnauth as never).code).toBe('ERR_FORBIDDEN');
        expect(parseToolErrorEnvelope(mediaMissing as never).code).toBe('ERR_FORBIDDEN');

        const outboxCrossPrincipal = await client.callTool({
          name: 'wa_outbox_status',
          arguments: { accountId: 'acct-a', outboxId: 'outbox-other-principal' },
        });
        const outboxMissing = await client.callTool({
          name: 'wa_outbox_status',
          arguments: { accountId: 'acct-a', outboxId: 'outbox-nonexistent' },
        });
        expect(parseToolErrorEnvelope(outboxCrossPrincipal as never).code).toBe('ERR_FORBIDDEN');
        expect(parseToolErrorEnvelope(outboxMissing as never).code).toBe('ERR_FORBIDDEN');

        const outboxOwn = await client.callTool({
          name: 'wa_outbox_status',
          arguments: { accountId: 'acct-a', outboxId: 'outbox-own-principal' },
        });
        expect(outboxOwn.isError).not.toBe(true);
        expect(outboxOwn.structuredContent).toMatchObject({
          item: { outboxId: 'outbox-own-principal', messageId: 'WA_OWN_1' },
        });
      } finally {
        await client.close();
      }

      // Direct broker-client check: both structured ERR_FORBIDDEN envelope and non-JSON 403 surface ERR_FORBIDDEN.
      const envelopeClient = createBrokerAgentClient({
        baseUrl: 'http://127.0.0.1:8787',
        fetchImpl: () =>
          Promise.resolve(
            new Response(
              JSON.stringify({
                code: 'ERR_FORBIDDEN',
                message: 'Scoped alias denied',
                retryable: false,
              }),
              { status: 403, headers: { 'Content-Type': 'application/json' } },
            ),
          ),
      });
      await expect(
        envelopeClient.listMessages('tok', { accountId: 'acct-a', aliasId: 'alias-a2' }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof GatewayError &&
          err.code === 'ERR_FORBIDDEN' &&
          err.message === 'Scoped alias denied',
      );

      const plain403Client = createBrokerAgentClient({
        baseUrl: 'http://127.0.0.1:8787',
        fetchImpl: () => Promise.resolve(new Response('Forbidden', { status: 403 })),
      });
      await expect(
        plain403Client.listMessages('tok', { accountId: 'acct-a', aliasId: 'alias-a2' }),
      ).rejects.toSatisfy((err: unknown) => err instanceof GatewayError && err.code === 'ERR_FORBIDDEN');
    });
  });

  describe('V1.2 public desktop readiness contracts', () => {
    it('forwards account.role on wa_accounts_list for bot and personal accounts', async () => {
      const [clientA, clientB] = await Promise.all([
        connectMcpClient(mcpUrl, TOKEN_A),
        connectMcpClient(mcpUrl, TOKEN_B),
      ]);
      try {
        const resA = await clientA.callTool({ name: 'wa_accounts_list', arguments: {} });
        expect(resA.isError).not.toBe(true);
        expect(resA.structuredContent).toMatchObject({
          accounts: [
            {
              id: 'acct-a',
              role: 'bot',
            },
          ],
        });

        const resB = await clientB.callTool({ name: 'wa_accounts_list', arguments: {} });
        expect(resB.isError).not.toBe(true);
        expect(resB.structuredContent).toMatchObject({
          accounts: [
            {
              id: 'acct-b',
              role: 'personal',
            },
          ],
        });
      } finally {
        await Promise.all([clientA.close(), clientB.close()]);
      }
    });

    it('forwards and re-sanitizes menuOptions on wa_messages_list and wa_messages_wait, preserving untrusted: true and rejecting raw JIDs', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        // 1. wa_messages_list re-sanitizes menuOptions and drops control-only option IDs
        fakeBroker.returnUnsanitizedMenuOptionsOnce = true;
        const listRes = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a' },
        });
        expect(listRes.isError).not.toBe(true);
        const listData = listRes.structuredContent as {
          messages: {
            messageId: string;
            untrusted: boolean;
            menuOptions?: {
              untrusted: boolean;
              menuKind: string;
              options: {
                id: string;
                label: { untrusted: boolean; value: string; truncated: boolean };
                description?: { untrusted: boolean; value: string; truncated: boolean };
              }[];
              expiresAtHint?: string;
              truncated: boolean;
            };
          }[];
        };
        expect(listData.messages[0]?.untrusted).toBe(true);
        expect(listData.messages[0]?.menuOptions).toEqual({
          untrusted: true,
          menuKind: 'native_flow',
          options: [
            {
              id: 'opt_1',
              label: { untrusted: true, value: 'Check file', truncated: false },
              description: { untrusted: true, value: 'View plan', truncated: false },
            },
          ],
          expiresAtHint: '2026-12-09T00:00:00Z',
          truncated: false,
        });

        // 2. wa_messages_wait re-sanitizes menuOptions cleanly
        fakeBroker.returnUnsanitizedMenuOptionsOnce = true;
        const waitRes = await client.callTool({
          name: 'wa_messages_wait',
          arguments: { accountId: 'acct-a', cursor: 'cur-0', timeoutSeconds: 5 },
        });
        expect(waitRes.isError).not.toBe(true);
        const waitData = waitRes.structuredContent as {
          messages: {
            messageId: string;
            untrusted: boolean;
            menuOptions?: {
              untrusted: boolean;
              menuKind: string;
              options: {
                id: string;
                label: { untrusted: boolean; value: string; truncated: boolean };
                description?: { untrusted: boolean; value: string; truncated: boolean };
              }[];
              truncated: boolean;
            };
          }[];
        };
        expect(waitData.messages[0]?.menuOptions).toEqual({
          untrusted: true,
          menuKind: 'list',
          options: [
            {
              id: 'row_pay',
              label: { untrusted: true, value: 'Pay final', truncated: false },
              description: { untrusted: true, value: 'Instant transfer', truncated: false },
            },
          ],
          truncated: false,
        });

        // 3. When all menu option IDs are stripped to empty during re-sanitization, omit menuOptions cleanly
        fakeBroker.messages.set('acct-a', [
          {
            messageId: 'msg-empty-menu-1',
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            direction: 'inbound',
            origin: 'device',
            timestamp: '2026-12-03T12:00:00Z',
            cursor: 'cur-empty-menu-1',
            untrusted: true,
            fields: sanitizeUntrustedInboundFields({ text: 'Hidden menu' }),
            menuOptions: {
              untrusted: true,
              menuKind: 'buttons',
              options: [
                {
                  id: '\u200B\u202E',
                  label: { untrusted: true, value: 'Invisible ID', truncated: false },
                },
              ],
              truncated: false,
            },
          },
        ]);
        const emptyMenuRes = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a' },
        });
        expect(emptyMenuRes.isError).not.toBe(true);
        const emptyMenuMsg = (
          emptyMenuRes.structuredContent as { messages: { menuOptions?: unknown }[] }
        ).messages[0];
        expect(emptyMenuMsg?.menuOptions).toBeUndefined();

        // 4. Raw JID injected in broker menuOptions fails closed with ERR_VALIDATION and never leaks
        fakeBroker.returnRawJidInMenuOnce = true;
        const rawJidRes = await client.callTool({
          name: 'wa_messages_list',
          arguments: { accountId: 'acct-a' },
        });
        const rawJidErr = parseToolErrorEnvelope(rawJidRes as never);
        expect(rawJidErr.code).toBe('ERR_VALIDATION');
        expect(JSON.stringify(rawJidRes)).not.toContain('@s.whatsapp.net');
      } finally {
        await client.close();
      }
    });

    it('preserves explicit ERR_UNSUPPORTED_OPERATION fallback metadata (wa_send_text) on wa_menu_reply', async () => {
      fakeBroker.menuReplyUnsupportedError = {
        message: 'Native reply not supported for native_flow menu; fall back to wa_send_text',
        details: { fallback: 'wa_send_text', menuKind: 'native_flow' },
      };

      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const res = await client.callTool({
          name: 'wa_menu_reply',
          arguments: {
            accountId: 'acct-a',
            aliasId: 'alias-a1',
            targetMessageId: 'msg-native-flow-1',
            selectedOptionId: 'opt_1',
            idempotencyKey: 'idem-menu-unsupported-1',
          },
        });
        const err = parseToolErrorEnvelope(res as never);
        expect(err.code).toBe('ERR_UNSUPPORTED_OPERATION');
        expect(err.retryable).toBe(false);
        expect(err.details).toMatchObject({
          fallback: 'wa_send_text',
          menuKind: 'native_flow',
        });
      } finally {
        await client.close();
      }
    });

    it('locks curated MCP tool surface strictly at 12 tools with zero wa_group_create or wa_chats_list tools', async () => {
      const client = await connectMcpClient(mcpUrl, TOKEN_A);
      try {
        const listed = await client.listTools();
        const names = listed.tools.map((t) => t.name);
        expect(listed.tools).toHaveLength(12);
        expect(names).not.toContain('wa_group_create');
        expect(names).not.toContain('wa_chats_list');

        const groupCreateRes = await client.callTool({
          name: 'wa_group_create',
          arguments: {
            accountId: 'acct-a',
            subject: 'Forbidden Group',
            alias: 'alias_forbidden',
          },
        });
        expect(parseToolErrorEnvelope(groupCreateRes as never).code).toBe('ERR_VALIDATION');

        const chatsListRes = await client.callTool({
          name: 'wa_chats_list',
          arguments: { accountId: 'acct-a' },
        });
        expect(parseToolErrorEnvelope(chatsListRes as never).code).toBe('ERR_VALIDATION');

        expect(fakeBroker.stats.toolApiCalls).toHaveLength(0);
      } finally {
        await client.close();
      }
    });
  });
});
