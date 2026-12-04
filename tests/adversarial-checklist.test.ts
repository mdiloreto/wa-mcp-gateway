import { EventEmitter } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createBrokerDaemon, type BrokerDaemon } from '@wa-mcp-gateway/broker';
import {
  ErrorEnvelopeSchema,
  RpcFrameDecoder,
  RpcHandshakeChallengeSchema,
  RpcHandshakeResultSchema,
  computeHandshakeHmac,
  encodeControlFrame,
  type ErrorEnvelope,
} from '@wa-mcp-gateway/core-contracts';
import { createEgressProxy, type EgressProxyServer } from '@wa-mcp-gateway/egress-proxy';
import { createMcpHttpServer, type McpHttpServer } from '@wa-mcp-gateway/mcp-server';
import { runHostDoctor, type DoctorProbes } from '@wa-mcp-gateway/owner-cli';
import {
  CREDS_FILENAME,
  DEFAULT_PINNED_WA_VERSION,
  SEEN_OUTBOX_FILENAME,
  type BaileysSocketLike,
} from '@wa-mcp-gateway/transport-baileys';
import { startTransportWorker, type StartedTransportWorker } from '@wa-mcp-gateway/transport-worker';
import {
  WAMessageStatus,
  type AnyMessageContent,
  type BaileysEventMap,
  type BinaryNode,
  type MessageGenerationOptions,
  type MessageRelayOptions,
  type WAMessage,
  type proto,
} from 'baileys';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const OWNER_PASSPHRASE = 'correct-horse-battery-staple-e2e-2026!';
const SLOT_1_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const SLOT_2_SECRET = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

interface FakeBaileysController {
  readonly socket: BaileysSocketLike;
  readonly relayed: { readonly jid: string; readonly options: MessageRelayOptions }[];
  emit<K extends keyof BaileysEventMap>(event: K, payload: BaileysEventMap[K]): void;
}

function createFakeBaileysSocket(selfPnJid: string, selfLidJid: string): FakeBaileysController {
  const emitter = new EventEmitter();
  const relayed: { readonly jid: string; readonly options: MessageRelayOptions }[] = [];

  const controller: FakeBaileysController = {
    relayed,
    emit(event, payload) {
      emitter.emit(event, payload);
    },
    socket: {
      ev: {
        on(event, listener) {
          emitter.on(event, listener);
        },
        off(event, listener) {
          emitter.off(event, listener);
        },
      },
      ws: {
        get isOpen(): boolean {
          return true;
        },
      },
      user: { id: selfPnJid, lid: selfLidJid },
      sendNode: (_frame: BinaryNode) => Promise.resolve(),
      relayMessage: async (jid: string, _message: proto.IMessage, options: MessageRelayOptions) => {
        if (controller.socket.sendNode !== undefined) {
          await controller.socket.sendNode({
            tag: 'message',
            attrs: { to: jid, id: options.messageId ?? 'unknown' },
          });
        }
        relayed.push({ jid, options });
        return options.messageId ?? 'unknown';
      },
      requestPairingCode: () => Promise.resolve('1234-5678'),
      end: () => undefined,
    },
  };

  return controller;
}

function fakeGenerateMessage(
  jid: string,
  content: AnyMessageContent,
  options: MessageGenerationOptions,
): Promise<WAMessage> {
  const text = 'text' in content && typeof content.text === 'string' ? content.text : '';
  return Promise.resolve({
    key: {
      remoteJid: jid,
      fromMe: true,
      id: options.messageId ?? 'generated-id',
    },
    message: { conversation: text },
  } as WAMessage);
}

async function rawHttpRequest(options: {
  readonly host?: string;
  readonly port?: number;
  readonly socketPath?: string;
  readonly method: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}): Promise<{ readonly status: number; readonly headers: http.IncomingHttpHeaders; readonly text: string }> {
  return await new Promise((resolve, reject) => {
    const req = http.request(
      {
        ...(options.socketPath !== undefined
          ? { socketPath: options.socketPath }
          : { host: options.host ?? '127.0.0.1', port: options.port }),
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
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

async function rawProxyRequest(port: number, rawHttp: string): Promise<string> {
  return await new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1');
    let out = '';
    sock.setTimeout(5_000, () => {
      sock.destroy(new Error('Proxy response timeout'));
    });
    sock.on('connect', () => {
      sock.write(rawHttp);
    });
    sock.on('data', (chunk: Buffer) => {
      out += chunk.toString('utf8');
      if (out.includes('\r\n\r\n')) {
        sock.destroy();
        resolve(out.split('\r\n')[0] ?? '');
      }
    });
    sock.on('error', reject);
  });
}

async function connectMcpClient(url: string, bearerToken: string): Promise<Client> {
  const client = new Client({ name: 'adversarial-e2e-client', version: '1.0.0' });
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

function extractToolText(result: unknown): { readonly isError: boolean; readonly text: string } {
  const rec = result as { isError?: boolean; content?: { type: string; text?: string }[] };
  return {
    isError: rec.isError === true,
    text: rec.content?.[0]?.text ?? '',
  };
}

function parseErrorCode(jsonText: string): string {
  return ErrorEnvelopeSchema.parse(JSON.parse(jsonText)).code;
}

function parseToolError(result: unknown): ErrorEnvelope {
  const { isError, text } = extractToolText(result);
  expect(isError).toBe(true);
  return ErrorEnvelopeSchema.parse(JSON.parse(text));
}

async function waitUntil(predicate: () => boolean, timeoutMs = 4_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('Timed out waiting for condition');
}

describe('Section 8.4 — Full End-to-End Stack & Enumerated Adversarial Security Checklist', () => {
  let rootDir: string;
  let authDir1: string;
  let authDir2: string;
  let ownerSocketPath: string;
  let bootstrapSecretPath: string;

  let egressProxy: EgressProxyServer;
  let egressPort: number;
  let broker: BrokerDaemon;
  let mcpServer: McpHttpServer;
  let mcpUrl: string;
  let mcpPort: number;

  let worker1: StartedTransportWorker;
  let worker2: StartedTransportWorker;
  let fakeSocket1: FakeBaileysController;
  let fakeSocket2: FakeBaileysController;

  // Dynamic DNS map used by the real egress proxy to test non-global-unicast rejection
  let proxyDnsOverride: { readonly ipv4: readonly string[]; readonly ipv6: readonly string[] } = {
    ipv4: ['127.0.0.1'],
    ipv6: [],
  };

  let aliasAliceId: string;
  let tokenAlphaSendPlain: string;
  let tokenAlphaSendId: string;
  let tokenAlphaReadPlain: string;
  let tokenUnboundPlain: string;
  let mandateAlphaId: string;

  async function issueStepUpCred(
    operation:
      | 'alias:add'
      | 'alias:update'
      | 'alias:remove'
      | 'policy:set'
      | 'token:issue'
      | 'mandate:create'
      | 'outbox:approve'
      | 'account:unlink',
    params: unknown,
  ): Promise<{ readonly challengeId: string; readonly passphrase: string }> {
    const res = await rawHttpRequest({
      socketPath: ownerSocketPath,
      method: 'POST',
      path: '/owner/stepup/challenge',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operation, params }),
    });
    expect(res.status).toBe(200);
    const parsed = JSON.parse(res.text) as { challengeId: string };
    return { challengeId: parsed.challengeId, passphrase: OWNER_PASSPHRASE };
  }

  beforeAll(async () => {
    rootDir = mkdtempSync(path.join(tmpdir(), 'wa-e2e-adversarial-'));
    const dataDir = path.join(rootDir, 'data');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const runDir = path.join(rootDir, 'run');
    authDir1 = path.join(rootDir, 'auth-slot-1');
    authDir2 = path.join(rootDir, 'auth-slot-2');
    for (const dir of [dataDir, blobsDir, backupsDir, runDir, authDir1, authDir2]) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    ownerSocketPath = path.join(runDir, 'owner.sock');
    bootstrapSecretPath = path.join(runDir, 'bootstrap-secret');

    // 1. Start real Egress Proxy with injectable resolver for adversarial IP tests
    egressProxy = createEgressProxy({
      listenHost: '127.0.0.1',
      listenPort: 0,
      auditLogger: { log: () => undefined },
      resolver: {
        resolve4: () => Promise.resolve([...proxyDnsOverride.ipv4]),
        resolve6: () => Promise.resolve([...proxyDnsOverride.ipv6]),
      },
    });
    const proxyAddr = await egressProxy.start();
    egressPort = proxyAddr.port;

    // 2. Start real Broker Daemon (real DurableStore + real PolicyGuard + Owner Socket + Slot RPC + Agent HTTP)
    broker = createBrokerDaemon({
      dbPath: path.join(dataDir, 'broker.db'),
      blobsDir,
      backupsDir,
      ownerSocketPath,
      bootstrapSecretFilePath: bootstrapSecretPath,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      dispatchPollIntervalMs: 60_000, // deterministic manual dispatch in tests
      gcIntervalMs: 60_000,
      logLevel: 'silent',
      slots: [
        { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: SLOT_1_SECRET },
        { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: SLOT_2_SECRET },
      ],
    });
    await broker.start();

    const slot1Endpoint = broker.slotRpc.getSlotEndpoint('slot-1');
    const slot2Endpoint = broker.slotRpc.getSlotEndpoint('slot-2');
    if (slot1Endpoint === null || slot2Endpoint === null) {
      throw new Error('Expected configured slot-1 and slot-2 endpoints');
    }

    // 3. Start real Transport Workers hosting real BaileysAccountTransport with fake Baileys sockets
    fakeSocket1 = createFakeBaileysSocket('15550001111@s.whatsapp.net', '9988776655@lid');
    fakeSocket2 = createFakeBaileysSocket('15550002222@s.whatsapp.net', '4433221100@lid');

    worker1 = await startTransportWorker(
      {
        slotId: 'slot-1',
        brokerHost: '127.0.0.1',
        brokerPort: slot1Endpoint.port,
        slotSecret: SLOT_1_SECRET,
        authDir: authDir1,
        proxyUrl: `http://127.0.0.1:${egressPort}`,
        waVersion: DEFAULT_PINNED_WA_VERSION,
        handshakeTimeoutMs: 5_000,
        logLevel: 'silent',
      },
      {
        socketFactory: () => fakeSocket1.socket,
        generateMessage: fakeGenerateMessage,
      },
    );

    worker2 = await startTransportWorker(
      {
        slotId: 'slot-2',
        brokerHost: '127.0.0.1',
        brokerPort: slot2Endpoint.port,
        slotSecret: SLOT_2_SECRET,
        authDir: authDir2,
        proxyUrl: `http://127.0.0.1:${egressPort}`,
        waVersion: DEFAULT_PINNED_WA_VERSION,
        handshakeTimeoutMs: 5_000,
        logLevel: 'silent',
      },
      {
        socketFactory: () => fakeSocket2.socket,
        generateMessage: fakeGenerateMessage,
      },
    );

    await waitUntil(
      () => broker.slotRpc.isSlotOnline('slot-1') && broker.slotRpc.isSlotOnline('slot-2'),
    );

    // 4. Start real MCP Server talking to real Broker Agent HTTP API
    const brokerAddr = broker.agentHttp.getAddress();
    mcpServer = createMcpHttpServer({
      listenHost: '127.0.0.1',
      listenPort: 0,
      brokerBaseUrl: brokerAddr.baseUrl,
    });
    const mcpStarted = await mcpServer.start();
    mcpUrl = mcpStarted.url;
    mcpPort = mcpStarted.port;
  });

  afterAll(async () => {
    await mcpServer.stop();
    await worker1.stop();
    await worker2.stop();
    await broker.stop();
    await egressProxy.stop();
    if (rootDir) {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // Check 1: Step-up ERR_STEP_UP_NOT_ENROLLED prior to init & cross-op swap
  // =========================================================================
  it('[Check 1 — policy-guard / owner-plane] fails closed with ERR_STEP_UP_NOT_ENROLLED prior to init, then rejects cross-op & param-swap step-up challenges', async () => {
    // Before wa-owner init: sensitive owner ops must fail with ERR_STEP_UP_NOT_ENROLLED
    const preInitToken = await rawHttpRequest({
      socketPath: ownerSocketPath,
      method: 'POST',
      path: '/owner/tokens',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'too-early',
        accountIds: ['acct_alpha'],
        scopes: ['read'],
        expiresAt: null,
      }),
    });
    expect(preInitToken.status).toBe(412);
    expect(parseErrorCode(preInitToken.text)).toBe('ERR_STEP_UP_NOT_ENROLLED');

    // Complete one-time bootstrap via owner.sock
    const bootstrapSecret = readFileSync(bootstrapSecretPath, 'utf8').trim();
    const initRes = await rawHttpRequest({
      socketPath: ownerSocketPath,
      method: 'POST',
      path: '/owner/init',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        bootstrapSecret,
        factor: {
          factorType: 'passphrase',
          label: 'e2e-owner-passphrase',
          passphrase: OWNER_PASSPHRASE,
        },
      }),
    });
    expect(initRes.status).toBe(200);

    // Bind two accounts to online slots with PN + LID self-chat identities
    broker.core.ownerAddAccount({
      id: 'acct_alpha',
      displayName: 'Alpha Account',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '9988776655@lid',
    });
    broker.core.ownerAddAccount({
      id: 'acct_beta',
      displayName: 'Beta Account',
      slotId: 'slot-2',
      pnJid: '15550002222@s.whatsapp.net',
      lidJid: '4433221100@lid',
    });

    // Connect both real transports so fake Baileys sockets are active
    await broker.slotRpc.connect('slot-1', 'acct_alpha');
    await broker.slotRpc.connect('slot-2', 'acct_beta');
    fakeSocket1.emit('connection.update', { connection: 'open' });
    fakeSocket2.emit('connection.update', { connection: 'open' });

    // Create a challenge bound strictly to adding alias `alice`
    const aliceParams = {
      accountId: 'acct_alpha',
      alias: 'alice',
      jid: '15552223333@s.whatsapp.net',
      type: 'dm' as const,
      displayName: 'Alice',
      allowlisted: true,
    };
    const boundChallenge = await issueStepUpCred('alias:add', aliceParams);

    // Attempt parameter swap (redirecting jid to mallory with alice's challengeId) -> ERR_STEP_UP_INVALID
    const paramSwapRes = await rawHttpRequest({
      socketPath: ownerSocketPath,
      method: 'POST',
      path: '/owner/aliases',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...aliceParams,
        jid: '15559990000@s.whatsapp.net',
        stepUp: boundChallenge,
      }),
    });
    expect(paramSwapRes.status).toBe(403);
    expect(parseErrorCode(paramSwapRes.text)).toBe('ERR_STEP_UP_INVALID');

    // Attempt cross-operation swap (reusing an alias:add challenge on token:issue) -> ERR_STEP_UP_INVALID
    const crossOpChallenge = await issueStepUpCred('alias:add', aliceParams);
    const crossOpRes = await rawHttpRequest({
      socketPath: ownerSocketPath,
      method: 'POST',
      path: '/owner/tokens',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'cross-op-swap',
        accountIds: ['acct_alpha'],
        scopes: ['read'],
        expiresAt: null,
        stepUp: crossOpChallenge,
      }),
    });
    expect(crossOpRes.status).toBe(403);
    expect(parseErrorCode(crossOpRes.text)).toBe('ERR_STEP_UP_INVALID');

    // Now execute legitimate step-up-approved setup for the rest of the E2E suite
    const aliceAlias = broker.core.ownerAddAlias({
      ...aliceParams,
      stepUp: await issueStepUpCred('alias:add', aliceParams),
    });
    aliasAliceId = aliceAlias.id;

    const policyParams = {
      accountId: 'acct_alpha',
      aliasId: null,
      profiles: ['mandate-scoped' as const],
      approvalDefault: 'required' as const,
      quotas: {},
    };
    broker.core.ownerSetPolicy({
      ...policyParams,
      stepUp: await issueStepUpCred('policy:set', policyParams),
    });

    const sendTokParams = {
      name: 'alpha-sender',
      accountIds: ['acct_alpha'],
      scopes: ['send:text' as const, 'media:stage' as const, 'outbox:cancel' as const],
      expiresAt: null,
    };
    const sendTok = broker.core.ownerIssueToken({
      ...sendTokParams,
      stepUp: await issueStepUpCred('token:issue', sendTokParams),
    });
    tokenAlphaSendPlain = sendTok.token;
    tokenAlphaSendId = sendTok.record.id;

    const readTokParams = {
      name: 'alpha-reader',
      accountIds: ['acct_alpha'],
      scopes: ['read' as const, 'mandates:read' as const],
      expiresAt: null,
    };
    const readTok = broker.core.ownerIssueToken({
      ...readTokParams,
      stepUp: await issueStepUpCred('token:issue', readTokParams),
    });
    tokenAlphaReadPlain = readTok.token;

    const unboundTokParams = {
      name: 'alpha-unbound',
      accountIds: ['acct_alpha'],
      scopes: ['send:text' as const],
      expiresAt: null,
    };
    const unboundTok = broker.core.ownerIssueToken({
      ...unboundTokParams,
      stepUp: await issueStepUpCred('token:issue', unboundTokParams),
    });
    tokenUnboundPlain = unboundTok.token;

    const mandateParams = {
      accountId: 'acct_alpha',
      tokenIds: [tokenAlphaSendId],
      aliasIds: [aliasAliceId],
      actions: ['send:text' as const],
      budgetTotal: 3,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto' as const,
    };
    const mandate = broker.core.ownerCreateMandate({
      ...mandateParams,
      stepUp: await issueStepUpCred('mandate:create', mandateParams),
    });
    mandateAlphaId = mandate.id;
  });

  // =========================================================================
  // Check 2: Origin & Host 403 + Unauthenticated initialize/tools/list 401
  // =========================================================================
  it('[Check 2 — mcp-server] rejects Origin/Host with 403 and unauthenticated initialize/tools/list with 401', async () => {
    const originRes = await rawHttpRequest({
      port: mcpPort,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: `127.0.0.1:${mcpPort}`,
        Origin: 'https://evil.example',
        Authorization: `Bearer ${tokenAlphaReadPlain}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    });
    expect(originRes.status).toBe(403);

    const badHostRes = await rawHttpRequest({
      port: mcpPort,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: 'attacker.example:8788',
        Authorization: `Bearer ${tokenAlphaReadPlain}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'initialize', params: {} }),
    });
    expect(badHostRes.status).toBe(403);

    for (const method of ['initialize', 'tools/list']) {
      const unauthRes = await rawHttpRequest({
        port: mcpPort,
        method: 'POST',
        path: '/mcp',
        headers: {
          Host: `127.0.0.1:${mcpPort}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method, params: {} }),
      });
      expect(unauthRes.status).toBe(401);
      expect(parseErrorCode(unauthRes.text)).toBe('ERR_UNAUTHORIZED');
    }
  });

  // =========================================================================
  // Check 3: Extra-key rawJid rejection through live MCP Server
  // =========================================================================
  it('[Check 3 — mcp-server / core-contracts] rejects undeclared rawJid parameter fail-closed via z.strictObject', async () => {
    const client = await connectMcpClient(mcpUrl, tokenAlphaSendPlain);
    try {
      let rejected = false;
      try {
        const res = await client.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct_alpha',
            aliasId: aliasAliceId,
            text: 'Attempt with rawJid bypass',
            idempotencyKey: 'adv-rawjid-01',
            rawJid: '15559998888@s.whatsapp.net',
          },
        });
        if (res.isError === true) {
          rejected = true;
        }
      } catch {
        rejected = true;
      }
      expect(rejected).toBe(true);
      expect(fakeSocket1.relayed.length).toBe(0);
    } finally {
      await client.close();
    }
  });

  // =========================================================================
  // Check 4: Out-of-scope account oracle-free ERR_NOT_FOUND
  // =========================================================================
  it('[Check 4 — policy-guard] returns identical oracle-free ERR_NOT_FOUND for existing out-of-scope and nonexistent accounts', async () => {
    const client = await connectMcpClient(mcpUrl, tokenAlphaReadPlain);
    try {
      const outOfScope = parseToolError(
        await client.callTool({
          name: 'wa_aliases_list',
          arguments: { accountId: 'acct_beta' }, // exists, but outside token scope
        }),
      );
      const nonexistent = parseToolError(
        await client.callTool({
          name: 'wa_aliases_list',
          arguments: { accountId: 'acct_does_not_exist' },
        }),
      );
      expect(outOfScope.code).toBe('ERR_NOT_FOUND');
      expect(nonexistent.code).toBe('ERR_NOT_FOUND');
      expect(outOfScope.message).toBe(nonexistent.message);
    } finally {
      await client.close();
    }
  });

  // =========================================================================
  // Check 5: Unbound token mandate denial + end-to-end happy path + secret tripwire
  // =========================================================================
  it('[Check 5 — policy-guard / e2e] denies unbound token from using another token mandate, blocks secret tripwire, and dispatches authorized send end-to-end', async () => {
    // 5a. Unbound token on same account is denied
    const unboundClient = await connectMcpClient(mcpUrl, tokenUnboundPlain);
    try {
      const denied = parseToolError(
        await unboundClient.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct_alpha',
            aliasId: aliasAliceId,
            text: 'Trying to steal alpha-sender mandate',
            idempotencyKey: 'adv-unbound-01',
          },
        }),
      );
      expect(denied.code).toBe('ERR_POLICY_DENIED');
    } finally {
      await unboundClient.close();
    }

    // 5b. Secret tripwire blocks outbound API key
    const boundClient = await connectMcpClient(mcpUrl, tokenAlphaSendPlain);
    try {
      const secretBlocked = parseToolError(
        await boundClient.callTool({
          name: 'wa_send_text',
          arguments: {
            accountId: 'acct_alpha',
            aliasId: aliasAliceId,
            text: 'Leaking key sk-proj-abcdefghijklmnopqrstuvwxyz1234567890',
            idempotencyKey: 'adv-secret-01',
          },
        }),
      );
      expect(secretBlocked.code).toBe('ERR_SECRET_TRIPWIRE');

      // 5c. Legitimate bound send flows MCP -> Broker -> Transport Worker -> Fake Baileys -> Server ACK
      const okRes = await boundClient.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_alpha',
          aliasId: aliasAliceId,
          text: 'Authorized hello from full E2E stack',
          idempotencyKey: 'e2e-happy-01',
        },
      });
      const okBody = JSON.parse(extractToolText(okRes).text) as { outboxId: string; status: string };
      expect(okBody.status).toBe('queued');

      await broker.core.dispatchQueuedOutbox();
      await waitUntil(() => fakeSocket1.relayed.length === 1);

      const firstRelayed = fakeSocket1.relayed[0];
      const relayedMsgId = firstRelayed?.options.messageId;
      if (firstRelayed === undefined || relayedMsgId === undefined) {
        throw new Error('Expected relayed message with messageId');
      }
      expect(firstRelayed.jid).toBe('15552223333@s.whatsapp.net');

      // Emit server-originated SERVER_ACK receipt from fake Baileys
      fakeSocket1.emit('messages.update', [
        {
          key: { remoteJid: '15552223333@s.whatsapp.net', fromMe: true, id: relayedMsgId },
          update: { status: WAMessageStatus.SERVER_ACK },
        },
      ]);

      await waitUntil(() => broker.store.outbox.getById(okBody.outboxId)?.status === 'server_ack');

      const readClient = await connectMcpClient(mcpUrl, tokenAlphaReadPlain);
      try {
        const statusRes = await readClient.callTool({
          name: 'wa_outbox_status',
          arguments: { accountId: 'acct_alpha', outboxId: okBody.outboxId },
        });
        const statusBody = JSON.parse(extractToolText(statusRes).text) as {
          item: { status: string };
        };
        expect(statusBody.item.status).toBe('server_ack');
      } finally {
        await readClient.close();
      }
    } finally {
      await boundClient.close();
    }
  });

  // =========================================================================
  // Check 6: Claim-time revocation cancellation & budget refund
  // =========================================================================
  it('[Check 6 — policy-guard / durable-store] cancels queued outbox on claim-time token revocation and refunds mandate budget', async () => {
    // Budget before send: 2 remaining (started at 3, 1 spent in Check 5c)
    expect(broker.store.mandates.getById(mandateAlphaId)?.budgetRemaining).toBe(2);

    // Enqueue a queued outbox row atomically (decrements mandate budget 2 -> 1)
    const queuedRow = broker.store.outbox.create({
      accountId: 'acct_alpha',
      aliasId: aliasAliceId,
      tokenId: tokenAlphaSendId,
      mandateId: mandateAlphaId,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'adv-revoke-claim-01',
      payload: { action: 'send:text', text: 'Will be revoked before claim' },
    });

    // Budget decremented to 1 on outbox creation
    expect(broker.store.mandates.getById(mandateAlphaId)?.budgetRemaining).toBe(1);

    // Revoke token before broker claims the queued row
    broker.core.ownerRevokeToken(tokenAlphaSendId);

    const relayedBefore = fakeSocket1.relayed.length;
    await broker.core.dispatchQueuedOutbox();

    const row = broker.store.outbox.getById(queuedRow.id);
    expect(row?.status).toBe('cancelled');
    expect(row?.cancelReason).toBe('policy_reeval');
    expect(fakeSocket1.relayed.length).toBe(relayedBefore);
    // Budget refunded back to 2!
    expect(broker.store.mandates.getById(mandateAlphaId)?.budgetRemaining).toBe(2);
  });

  // =========================================================================
  // Check 7: PN + LID + :N device-suffix self-chat denial & pre-storage drop
  // =========================================================================
  it('[Check 7 — policy-guard / broker] denies PN/LID/:N self-chat aliases and drops self-chat inbound/fromMe before SQLite, audit, and Agent APIs', async () => {
    for (const [selfJid, normalizedSelfJid] of [
      ['15550001111@s.whatsapp.net', '15550001111@s.whatsapp.net'],
      ['15550001111:12@s.whatsapp.net', '15550001111@s.whatsapp.net'],
      ['9988776655@lid', '9988776655@lid'],
      ['9988776655:3@lid', '9988776655@lid'],
    ] as const) {
      const aliasName = `self-${selfJid.replace(/[^a-z0-9]/gi, '').slice(0, 12)}`;
      const canonicalParams = {
        accountId: 'acct_alpha',
        alias: aliasName,
        jid: normalizedSelfJid,
        type: 'dm' as const,
        displayName: 'Self Attempt',
        allowlisted: true,
      };
      const cred = await issueStepUpCred('alias:add', canonicalParams);
      expect(() =>
        broker.core.ownerAddAlias({
          ...canonicalParams,
          jid: selfJid,
          stepUp: cred,
        }),
      ).toThrow(/self-chat|forbidden/i);
    }

    const auditCountBefore = broker.store.audit.list({ limit: 500 }).length;

    // Emit self-chat events across PN:12 and LID:7 (both inbound & fromMe) containing a sensitive step-up code
    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: { remoteJid: '15550001111:12@s.whatsapp.net', fromMe: false, id: 'self-pn-in' },
          messageTimestamp: Math.floor(Date.now() / 1000),
          message: { conversation: 'STEPUP-SECRET-PN-9999' },
        },
        {
          key: { remoteJid: '9988776655:7@lid', fromMe: true, id: 'self-lid-out' },
          messageTimestamp: Math.floor(Date.now() / 1000),
          message: { conversation: 'STEPUP-SECRET-LID-8888' },
        },
        // Also emit a legitimate message from Alice with bidi override to verify framing & sanitization
        {
          key: { remoteJid: '15552223333@s.whatsapp.net', fromMe: false, id: 'alice-real-msg' },
          pushName: 'Alice\u202EInject',
          messageTimestamp: Math.floor(Date.now() / 1000),
          message: { conversation: 'Hello\u200B from Alice' },
        },
      ],
    });

    // Wait for Alice's legitimate message to land in durable-store
    await waitUntil(() => {
      const page = broker.store.messages.list({ accountId: 'acct_alpha', limit: 20 });
      return page.messages.some((m) => m.messageId === 'alice-real-msg');
    });

    // Self-chat messages must NEVER appear in SQLite messages or audit_events
    const allMsgs = broker.store.messages.list({ accountId: 'acct_alpha', limit: 50 }).messages;
    expect(allMsgs.some((m) => m.messageId === 'self-pn-in')).toBe(false);
    expect(allMsgs.some((m) => m.messageId === 'self-lid-out')).toBe(false);

    const rawDbDump = JSON.stringify(allMsgs);
    expect(rawDbDump).not.toContain('STEPUP-SECRET');

    const auditAfter = broker.store.audit.list({ limit: 500 });
    expect(auditAfter.length).toBe(auditCountBefore);
    expect(JSON.stringify(auditAfter)).not.toContain('STEPUP-SECRET');

    // Verify Alice's message via MCP wa_messages_list is framed as untrusted & Unicode-sanitized
    const readClient = await connectMcpClient(mcpUrl, tokenAlphaReadPlain);
    try {
      const listRes = await readClient.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_alpha' },
      });
      const text = extractToolText(listRes).text;
      expect(text).not.toContain('STEPUP-SECRET');
      expect(text).toContain('Hello from Alice'); // zero-width U+200B stripped
      expect(text).not.toContain('\u202E'); // bidi control stripped
    } finally {
      await readClient.close();
    }
  });

  // =========================================================================
  // Check 8: text/plain & spoofed magic-byte media rejection
  // =========================================================================
  it('[Check 8 — policy-guard / mcp-server] rejects text/plain and spoofed magic bytes in wa_media_stage with ERR_MEDIA_INVALID', async () => {
    // Issue a fresh staging token on acct_alpha
    const stageTokParams = {
      name: 'alpha-stager',
      accountIds: ['acct_alpha'],
      scopes: ['media:stage' as const],
      expiresAt: null,
    };
    const stageTok = broker.core.ownerIssueToken({
      ...stageTokParams,
      stepUp: await issueStepUpCred('token:issue', stageTokParams),
    });

    const mediaMandateParams = {
      accountId: 'acct_alpha',
      tokenIds: [stageTok.record.id],
      aliasIds: [aliasAliceId],
      actions: ['send:media' as const],
      budgetTotal: 3,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'required' as const,
    };
    broker.core.ownerCreateMandate({
      ...mediaMandateParams,
      stepUp: await issueStepUpCred('mandate:create', mediaMandateParams),
    });

    const client = await connectMcpClient(mcpUrl, stageTok.token);
    try {
      // 8a. text/plain rejected at both MCP schema layer (ERR_VALIDATION) and broker policy-guard (ERR_MEDIA_INVALID)
      const txtErr = parseToolError(
        await client.callTool({
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct_alpha',
            mimeType: 'text/plain',
            fileName: 'notes.txt',
            contentBase64: Buffer.from('plain text payload', 'utf8').toString('base64'),
          },
        }),
      );
      expect(txtErr.code).toBe('ERR_VALIDATION');

      const brokerAddr = broker.agentHttp.getAddress();
      const brokerTxtRes = await rawHttpRequest({
        host: brokerAddr.host,
        port: brokerAddr.port,
        method: 'POST',
        path: '/v1/media/stage',
        headers: {
          Authorization: `Bearer ${stageTok.token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          accountId: 'acct_alpha',
          mimeType: 'text/plain',
          fileName: 'notes.txt',
          contentBase64: Buffer.from('plain text payload', 'utf8').toString('base64'),
        }),
      });
      expect(brokerTxtRes.status).toBe(400);
      expect(parseErrorCode(brokerTxtRes.text)).toBe('ERR_MEDIA_INVALID');

      // 8b. Spoofed magic bytes (declares application/pdf, sends plain text)
      const spoofErr = parseToolError(
        await client.callTool({
          name: 'wa_media_stage',
          arguments: {
            accountId: 'acct_alpha',
            mimeType: 'application/pdf',
            fileName: 'fake.pdf',
            contentBase64: Buffer.from('NOT A REAL PDF FILE', 'utf8').toString('base64'),
          },
        }),
      );
      expect(spoofErr.code).toBe('ERR_MEDIA_INVALID');

      // 8c. Valid PDF magic bytes succeed
      const validPdf = await client.callTool({
        name: 'wa_media_stage',
        arguments: {
          accountId: 'acct_alpha',
          mimeType: 'application/pdf',
          fileName: 'invoice.pdf',
          contentBase64: Buffer.from('%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n', 'utf8').toString('base64'),
        },
      });
      const parsed = JSON.parse(extractToolText(validPdf).text) as { mediaRef: string; mimeType: string };
      expect(parsed.mediaRef.length).toBeGreaterThan(0);
      expect(parsed.mimeType).toBe('application/pdf');
    } finally {
      await client.close();
    }
  });

  // =========================================================================
  // Check 9: Immutable audit_events SQLite UPDATE/DELETE triggers abort
  // =========================================================================
  it('[Check 9 — durable-store] aborts direct SQLite UPDATE and DELETE on immutable audit_events table', () => {
    const events = broker.store.audit.list({ limit: 5 });
    const firstEvent = events[0];
    if (firstEvent === undefined) {
      throw new Error('Expected at least one audit event');
    }
    const targetSeq = firstEvent.seq;

    expect(() => {
      broker.store.database.db
        .prepare('UPDATE audit_events SET severity = ? WHERE seq = ?')
        .run('info', targetSeq);
    }).toThrow(/immutable|abort/i);

    expect(() => {
      broker.store.database.db.prepare('DELETE FROM audit_events WHERE seq = ?').run(targetSeq);
    }).toThrow(/immutable|abort/i);
  });

  // =========================================================================
  // Check 10: Slot spoof rejection & account unlink acknowledged wipeAuth
  // =========================================================================
  it('[Check 10 — owner-plane / transport-baileys] rejects spoofed slot RPC handshake and wipes auth-slot-2 on account unlink', async () => {
    // 10a. Attempt spoofed slot RPC handshake on slot-2's port claiming slotId='slot-1' (and wrong secret)
    const slot2Endpoint = broker.slotRpc.getSlotEndpoint('slot-2');
    if (slot2Endpoint === null) {
      throw new Error('Expected slot-2 endpoint');
    }
    const spoofResult = await new Promise<{ readonly ok: boolean; readonly errorCode?: string }>(
      (resolve, reject) => {
        const sock = net.connect(slot2Endpoint.port, '127.0.0.1');
        const decoder = new RpcFrameDecoder();
        let settled = false;
        const finishOk = (value: { readonly ok: boolean; readonly errorCode?: string }): void => {
          if (!settled) {
            settled = true;
            sock.destroy();
            resolve(value);
          }
        };
        const finishErr = (err: Error): void => {
          if (!settled) {
            settled = true;
            sock.destroy();
            reject(err);
          }
        };
        sock.setTimeout(3_000, () => {
          finishErr(new Error('Timed out waiting for broker auth.result rejection'));
        });
        sock.on('data', (chunk: Buffer) => {
          for (const frame of decoder.push(chunk)) {
            if (frame.kind !== 'control') continue;
            const payload = frame.payload as { type?: string };
            if (payload.type === 'auth.challenge') {
              const ch = RpcHandshakeChallengeSchema.parse(payload);
              const hmac = computeHandshakeHmac(SLOT_1_SECRET, 'slot-1', ch.nonce);
              sock.write(
                encodeControlFrame({
                  type: 'auth.response',
                  slotId: 'slot-1', // Spoofing slot-1 on slot-2's listener!
                  nonce: ch.nonce,
                  hmacHex: hmac,
                }),
              );
            } else if (payload.type === 'auth.result') {
              const res = RpcHandshakeResultSchema.parse(payload);
              finishOk({
                ok: res.ok,
                ...(res.errorCode !== undefined ? { errorCode: res.errorCode } : {}),
              });
            }
          }
        });
        sock.on('close', () => {
          finishErr(new Error('Socket closed before receiving explicit auth.result frame'));
        });
        sock.on('error', (err: Error) => {
          finishErr(err);
        });
      },
    );
    expect(spoofResult.ok).toBe(false);
    expect(spoofResult.errorCode).toBe('ERR_UNAUTHORIZED');

    // 10b. Place auth artifacts in authDir2, unlink acct_beta, and verify wipeAuth clears auth-slot-2 & frees slot-2
    writeFileSync(path.join(authDir2, CREDS_FILENAME), JSON.stringify({ me: { id: 'test' } }));
    writeFileSync(path.join(authDir2, SEEN_OUTBOX_FILENAME), JSON.stringify({ entries: [] }));
    expect(existsSync(path.join(authDir2, CREDS_FILENAME))).toBe(true);

    const unlinkCred = await issueStepUpCred('account:unlink', { accountId: 'acct_beta' });
    const unlinked = await broker.core.ownerUnlinkAccount({
      accountId: 'acct_beta',
      stepUp: unlinkCred,
    });
    expect(unlinked.account.status).toBe('unlinked');
    expect(unlinked.account.slotId).toBeNull();
    expect(unlinked.wipedSlotId).toBe('slot-2');
    expect(existsSync(path.join(authDir2, CREDS_FILENAME))).toBe(false);
    expect(existsSync(path.join(authDir2, SEEN_OUTBOX_FILENAME))).toBe(false);
  });

  // =========================================================================
  // Check 11: Egress proxy IP-literal, non-global-unicast, and non-CONNECT checks
  // =========================================================================
  it('[Check 11 — egress-proxy] rejects IP literals, non-global-unicast resolved IPs, non-WhatsApp hosts/ports with 403, and non-CONNECT with 405', async () => {
    expect(
      await rawProxyRequest(egressPort, 'CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n'),
    ).toMatch(/^HTTP\/1\.1 403 /);

    expect(
      await rawProxyRequest(
        egressPort,
        'CONNECT [2001:4860:4860::8888]:443 HTTP/1.1\r\nHost: [2001:4860:4860::8888]:443\r\n\r\n',
      ),
    ).toMatch(/^HTTP\/1\.1 403 /);

    expect(
      await rawProxyRequest(
        egressPort,
        'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n',
      ),
    ).toMatch(/^HTTP\/1\.1 403 /);

    expect(
      await rawProxyRequest(
        egressPort,
        'CONNECT web.whatsapp.com:80 HTTP/1.1\r\nHost: web.whatsapp.com:80\r\n\r\n',
      ),
    ).toMatch(/^HTTP\/1\.1 403 /);

    expect(
      await rawProxyRequest(egressPort, 'GET http://whatsapp.com/ HTTP/1.1\r\nHost: whatsapp.com\r\n\r\n'),
    ).toMatch(/^HTTP\/1\.1 405 /);

    // DNS rebinding / non-global-unicast IPv4 & IPv6 ranges (loopback, metadata, CGNAT, IPv4-mapped, NAT64, Teredo)
    const blockedResolutions: readonly { readonly ipv4: readonly string[]; readonly ipv6: readonly string[] }[] = [
      { ipv4: ['127.0.0.1'], ipv6: [] },
      { ipv4: ['169.254.169.254'], ipv6: [] },
      { ipv4: ['100.64.0.1'], ipv6: [] },
      { ipv4: [], ipv6: ['::ffff:10.0.0.1'] },
      { ipv4: [], ipv6: ['64:ff9b::1.1.1.1'] },
      { ipv4: [], ipv6: ['2001:0:4136:e378::1'] },
    ];

    for (const resolution of blockedResolutions) {
      proxyDnsOverride = resolution;
      const resp = await rawProxyRequest(
        egressPort,
        'CONNECT web.whatsapp.com:443 HTTP/1.1\r\nHost: web.whatsapp.com:443\r\n\r\n',
      );
      expect(resp).toMatch(/^HTTP\/1\.1 403 /);
    }
  });

  // =========================================================================
  // Check 12: Host wa-owner doctor fail-hard isolation & durability checks
  // =========================================================================
  it('[Check 12 — owner-plane / sandbox-runtime] wa-owner doctor passes on healthy isolation and fails hard on every host violation', async () => {
    const baseProbes: Partial<DoctorProbes> = {
      getOwnerUid: () => 1000,
      resolveUserUid: (u) => (u === 'wa-agent' ? 1001 : null),
      getUserGroups: () => ['wa-agent'],
      statSocket: () => ({ exists: true, isSocket: true, mode: 0o600, uid: 1000 }),
      canAgentConnectOwnerSocket: () => false,
      readPtraceScope: () => 1,
      canAgentAccessDockerOrSbx: () => ({ hasDocker: false, hasSbx: false }),
    };

    // Query REAL live broker owner.sock for SQLite pragmas & mount health!
    const healthy = await runHostDoctor({
      socketPath: ownerSocketPath,
      agentUser: 'wa-agent',
      probes: baseProbes,
    });
    expect(healthy.status).toBe('ok');

    // Violation A: agent UID == owner UID
    const sameUid = await runHostDoctor({
      socketPath: ownerSocketPath,
      agentUser: 'wa-agent',
      probes: { ...baseProbes, resolveUserUid: () => 1000 },
    });
    expect(sameUid.status).toBe('fail');

    // Violation B: agent can connect to owner.sock
    const sockAccess = await runHostDoctor({
      socketPath: ownerSocketPath,
      agentUser: 'wa-agent',
      probes: { ...baseProbes, canAgentConnectOwnerSocket: () => true },
    });
    expect(sockAccess.status).toBe('fail');

    // Violation C: kernel.yama.ptrace_scope == 0
    const ptraceZero = await runHostDoctor({
      socketPath: ownerSocketPath,
      agentUser: 'wa-agent',
      probes: { ...baseProbes, readPtraceScope: () => 0 },
    });
    expect(ptraceZero.status).toBe('fail');

    // Violation D: agent has docker or sbx access
    const dockerAccess = await runHostDoctor({
      socketPath: ownerSocketPath,
      agentUser: 'wa-agent',
      probes: { ...baseProbes, canAgentAccessDockerOrSbx: () => ({ hasDocker: true, hasSbx: false }) },
    });
    expect(dockerAccess.status).toBe('fail');

    // Violation E: WAL-unsafe SQLite fstype (virtiofs)
    const unsafeFs = await runHostDoctor({
      socketPath: ownerSocketPath,
      agentUser: 'wa-agent',
      probes: {
        ...baseProbes,
        queryBrokerHealth: () =>
          Promise.resolve({
            status: 'ok',
            stepUpEnrolled: true,
            sqlite: {
              dbPath: '/var/lib/wa-gateway/data/broker.db',
              fstype: 'virtiofs',
              mountPoint: '/var/lib/wa-gateway/data',
              mountSafe: false,
              journalMode: 'wal',
              synchronous: 2,
              foreignKeys: 1,
            },
            slots: [],
          }),
      },
    });
    expect(unsafeFs.status).toBe('fail');
  });
});
