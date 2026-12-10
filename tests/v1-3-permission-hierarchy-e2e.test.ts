import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createBrokerDaemon, type BrokerDaemon } from '@wa-mcp-gateway/broker';
import {
  ErrorEnvelopeSchema,
  GATEWAY_CAPABILITIES,
  GATEWAY_V1_3_CAPABILITIES,
  MCP_TOOL_NAMES,
  MCP_TOOL_OUTPUT_SCHEMAS,
  type ErrorEnvelope,
  type WebAuthnAssertion,
} from '@wa-mcp-gateway/core-contracts';
import { createMcpHttpServer, type McpHttpServer } from '@wa-mcp-gateway/mcp-server';
import { OwnerSocketClient, runOwnerCli, type OwnerCliResult } from '@wa-mcp-gateway/owner-cli';
import {
  DEFAULT_PINNED_WA_VERSION,
  type BaileysSocketLike,
} from '@wa-mcp-gateway/transport-baileys';
import { startTransportWorker, type StartedTransportWorker } from '@wa-mcp-gateway/transport-worker';
import type {
  AnyMessageContent,
  BaileysEventMap,
  BinaryNode,
  MessageGenerationOptions,
  MessageRelayOptions,
  WAMessage,
  proto,
} from 'baileys';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const OWNER_PASSPHRASE = 'v13-permission-hierarchy-passphrase-2026!';
const SLOT_1_SECRET = '3333444455556666777788889999aaaabbbbccccddddeeeeffff000011112222';
const PASSKEY_RP_ID = 'localhost';
const PASSKEY_ORIGIN = 'http://localhost:8795';

const VALID_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
  0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
]);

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

interface Es256PasskeyFixture {
  readonly credentialId: string;
  readonly rpId: string;
  readonly origin: string;
  readonly coseAlgorithm: -7;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKey: KeyObject;
  nextSignCount(): number;
  signAssertion(challengeBase64Url: string, signCount?: number): WebAuthnAssertion;
}

function createEs256PasskeyFixture(rpId: string, origin: string): Es256PasskeyFixture {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const publicKeySpkiBase64 = spkiDer.toString('base64');
  const publicKeySpkiSha256 = createHash('sha256').update(spkiDer).digest('hex');
  const credentialId = Buffer.from(`cred-v13-${publicKeySpkiSha256.slice(0, 12)}`, 'utf8').toString(
    'base64url',
  );
  let counterValue = 0;

  return {
    credentialId,
    rpId,
    origin,
    coseAlgorithm: -7,
    publicKeySpkiBase64,
    publicKeySpkiSha256,
    privateKey,
    nextSignCount(): number {
      counterValue += 1;
      return counterValue;
    },
    signAssertion(challengeBase64Url: string, signCount?: number): WebAuthnAssertion {
      const effectiveCount = signCount ?? ++counterValue;
      const clientDataRaw = Buffer.from(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: challengeBase64Url,
          origin,
          crossOrigin: false,
        }),
        'utf8',
      );
      const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
      const flags = Buffer.from([0x05]); // UP=1 | UV=1, AT=0
      const counterBuf = Buffer.alloc(4);
      counterBuf.writeUInt32BE(effectiveCount, 0);
      const authData = Buffer.concat([rpIdHash, flags, counterBuf]);
      const clientDataHash = createHash('sha256').update(clientDataRaw).digest();
      const signature = cryptoSign('sha256', Buffer.concat([authData, clientDataHash]), privateKey);
      return {
        rawId: credentialId,
        clientDataJSON: clientDataRaw.toString('base64url'),
        authenticatorData: authData.toString('base64url'),
        signature: signature.toString('base64url'),
      };
    },
  };
}

interface CliCapture {
  readonly result: OwnerCliResult;
  readonly stdout: string;
  readonly stderr: string;
  readonly json: unknown;
}

async function execOwnerCli(
  socketPath: string,
  args: readonly string[],
  options?: { readonly passkeyPollIntervalMs?: number },
): Promise<CliCapture> {
  const outChunks: string[] = [];
  const errChunks: string[] = [];
  const result = await runOwnerCli(['--socket', socketPath, ...args], {
    stdout: (t) => outChunks.push(t),
    stderr: (t) => errChunks.push(t),
    env: {},
    ...(options?.passkeyPollIntervalMs !== undefined
      ? { passkeyPollIntervalMs: options.passkeyPollIntervalMs }
      : {}),
  });
  const stdout = outChunks.join('');
  const stderr = errChunks.join('');
  const json: unknown =
    args.includes('--json') && stdout.trim().length > 0 ? JSON.parse(stdout.trim()) : undefined;
  return { result, stdout, stderr, json };
}

async function execOwnerCliWithPasskeyWait(
  socketPath: string,
  ownerClient: OwnerSocketClient,
  passkey: Es256PasskeyFixture,
  args: readonly string[],
): Promise<CliCapture> {
  const outChunks: string[] = [];
  const errChunks: string[] = [];

  const cliPromise = runOwnerCli(
    [
      '--socket',
      socketPath,
      ...args,
      '--wait-passkey',
      '--approval-url-base',
      PASSKEY_ORIGIN,
    ],
    {
      stdout: (t) => outChunks.push(t),
      stderr: (t) => errChunks.push(t),
      env: {},
      passkeyPollIntervalMs: 15,
    },
  );

  const deadline = Date.now() + 5_000;
  let challengeId: string | undefined;
  while (Date.now() < deadline) {
    const joined = errChunks.join('');
    const match = /Approval URL:\s+http:\/\/localhost:8795\/approve\/([^\s]+)/.exec(joined);
    if (match?.[1] !== undefined) {
      challengeId = decodeURIComponent(match[1]);
      break;
    }
    await new Promise((r) => setTimeout(r, 15));
  }

  if (challengeId !== undefined) {
    const details = await ownerClient.getStepUpChallenge(challengeId);
    if (details.webAuthnChallenge !== undefined) {
      await ownerClient.assertStepUpChallenge(
        challengeId,
        passkey.signAssertion(details.webAuthnChallenge),
      );
    }
  }

  const result = await cliPromise;
  const stdout = outChunks.join('');
  const stderr = errChunks.join('');
  const json: unknown =
    args.includes('--json') && stdout.trim().length > 0 ? JSON.parse(stdout.trim()) : undefined;
  return { result, stdout, stderr, json };
}

async function connectMcpClient(url: string, bearerToken: string): Promise<Client> {
  const client = new Client({ name: 'v1-3-e2e-client', version: '1.3.0' });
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

function parseToolOk<T>(result: unknown, schema: { readonly parse: (value: unknown) => T }): T {
  const rec = result as { isError?: boolean; content?: { type: string; text?: string }[] };
  expect(rec.isError).not.toBe(true);
  const text = rec.content?.[0]?.text ?? '';
  return schema.parse(JSON.parse(text));
}

function parseToolError(result: unknown): ErrorEnvelope {
  const rec = result as { isError?: boolean; content?: { type: string; text?: string }[] };
  expect(rec.isError).toBe(true);
  const text = rec.content?.[0]?.text ?? '';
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

describe('V1.3 Permission Hierarchy, Blacklists, Tiers (L0-L4), Passkey ACR-3, JIT Elevations & Atomic Batch E2E', () => {
  let rootDir: string | undefined;
  let ownerSocketPath: string;
  let bootstrapSecretPath: string;

  let broker: BrokerDaemon | undefined;
  let mcpServer: McpHttpServer | undefined;
  let mcpUrl: string;
  let worker1: StartedTransportWorker | undefined;
  let fakeSocket1: FakeBaileysController;
  let ownerClient: OwnerSocketClient;
  let passkey: Es256PasskeyFixture;

  const mcpClients: Client[] = [];

  let aliceAliasId: string;
  let bobAliasId: string;

  beforeAll(async () => {
    rootDir = mkdtempSync(path.join(tmpdir(), 'wa-v13-e2e-'));
    const dataDir = path.join(rootDir, 'data');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const runDir = path.join(rootDir, 'run');
    const authDir1 = path.join(rootDir, 'auth-slot-1');
    for (const dir of [dataDir, blobsDir, backupsDir, runDir, authDir1]) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    ownerSocketPath = path.join(runDir, 'owner.sock');
    bootstrapSecretPath = path.join(runDir, 'bootstrap-secret');

    broker = createBrokerDaemon({
      dbPath: path.join(dataDir, 'broker.db'),
      blobsDir,
      backupsDir,
      ownerSocketPath,
      bootstrapSecretFilePath: bootstrapSecretPath,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      passkeyAllowedOrigins: [PASSKEY_ORIGIN],
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: SLOT_1_SECRET }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 30,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const slot1Ep = broker.slotRpc.getSlotEndpoint('slot-1');
    if (slot1Ep === null) {
      throw new Error('slot-1 endpoint missing');
    }

    fakeSocket1 = createFakeBaileysSocket('15550003001@s.whatsapp.net', '3001001@lid');
    worker1 = await startTransportWorker(
      {
        slotId: 'slot-1',
        brokerHost: slot1Ep.host,
        brokerPort: slot1Ep.port,
        slotSecret: SLOT_1_SECRET,
        authDir: authDir1,
        proxyUrl: 'http://127.0.0.1:1',
        waVersion: DEFAULT_PINNED_WA_VERSION,
        handshakeTimeoutMs: 5_000,
        logLevel: 'silent',
      },
      {
        socketFactory: () => fakeSocket1.socket,
        generateMessage: fakeGenerateMessage,
        downloadMediaStream: () => Promise.resolve(Readable.from([VALID_PNG_BYTES])),
      },
    );

    await waitUntil(() => broker?.slotRpc.isSlotOnline('slot-1') === true);

    const agentAddr = broker.agentHttp.getAddress();
    mcpServer = createMcpHttpServer({
      brokerBaseUrl: agentAddr.baseUrl,
      listenHost: '127.0.0.1',
      listenPort: 0,
    });
    const mcpAddr = await mcpServer.start();
    mcpUrl = mcpAddr.url;

    ownerClient = new OwnerSocketClient({ socketPath: ownerSocketPath });

    // Bootstrap passphrase factor via wa-owner init
    const bootstrapSecret = readFileSync(bootstrapSecretPath, 'utf8').trim();
    const initRun = await execOwnerCli(ownerSocketPath, [
      'init',
      '--secret',
      bootstrapSecret,
      '--type',
      'passphrase',
      '--label',
      'v13-bootstrap',
      '--passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    // Add account with known self PN + LID, set policy mandate-scoped, and register 2 owner aliases
    const acctRes = await execOwnerCli(ownerSocketPath, [
      'account',
      'add',
      '--id',
      'acct_v13',
      '--name',
      'V1.3 Work Account',
      '--role',
      'bot',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550003001@s.whatsapp.net',
      '--lid-jid',
      '3001001@lid',
      '--json',
    ]);
    expect(acctRes.result.exitCode).toBe(0);

    const idRes = await execOwnerCli(ownerSocketPath, [
      'account',
      'identity',
      'acct_v13',
      '--status',
      'connected',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(idRes.result.exitCode).toBe(0);

    await broker.slotRpc.connect('slot-1', 'acct_v13');
    fakeSocket1.emit('connection.update', { connection: 'open' });

    const polRes = await execOwnerCli(ownerSocketPath, [
      'policy',
      'set',
      '--account',
      'acct_v13',
      '--profiles',
      'mandate-scoped',
      '--approval-default',
      'required',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(polRes.result.exitCode).toBe(0);

    const aliceRes = await execOwnerCli(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_v13',
      '--alias',
      'alice',
      '--jid',
      '15550103010@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Alice',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(aliceRes.result.exitCode).toBe(0);
    aliceAliasId = (aliceRes.json as { alias: { id: string } }).alias.id;

    const bobRes = await execOwnerCli(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_v13',
      '--alias',
      'bob',
      '--jid',
      '15550103011@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Bob',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(bobRes.result.exitCode).toBe(0);
    bobAliasId = (bobRes.json as { alias: { id: string } }).alias.id;
  }, 30_000);

  afterAll(async () => {
    for (const c of mcpClients) {
      await c.close().catch(() => undefined);
    }
    if (mcpServer !== undefined) {
      await mcpServer.stop().catch(() => undefined);
    }
    if (worker1 !== undefined) {
      await worker1.stop().catch(() => undefined);
    }
    if (broker !== undefined) {
      await broker.stop().catch(() => undefined);
    }
    if (rootDir !== undefined) {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  it('locks MCP surface to strictly 12 tools, advertises all 17 V1.1–V1.3 capabilities, and verifies readMode all_except_blacklist + HMAC auto_ aliases + blacklist hiding + oracle-free parity', async () => {
    // Issue an unscoped L1 observer token and a scoped L1 observer token
    const unscopedRes = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'v13-observer-unscoped',
      '--account',
      'acct_v13',
      '--scope',
      'read,mandates:read',
      '--tier',
      'L1',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(unscopedRes.result.exitCode).toBe(0);
    const unscopedTok = (unscopedRes.json as { token: string }).token;

    const scopedRes = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'v13-observer-scoped',
      '--account',
      'acct_v13',
      '--scope',
      'read',
      '--tier',
      'L1',
      '--read-aliases',
      `${aliceAliasId},${bobAliasId}`,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(scopedRes.result.exitCode).toBe(0);
    const scopedTok = (scopedRes.json as { token: string }).token;

    const fullScopeRes = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'v13-full-scope-check',
      '--account',
      'acct_v13',
      '--scope',
      'read,mandates:read,send:text,send:media,send:menu,media:stage,media:download,outbox:cancel',
      '--tier',
      'L4',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(fullScopeRes.result.exitCode).toBe(0);
    const fullScopeTok = (fullScopeRes.json as { token: string }).token;

    const fullScopeClient = await connectMcpClient(mcpUrl, fullScopeTok);
    const unscopedClient = await connectMcpClient(mcpUrl, unscopedTok);
    const scopedClient = await connectMcpClient(mcpUrl, scopedTok);
    mcpClients.push(fullScopeClient, unscopedClient, scopedClient);

    // 1. Strictly 12 MCP tools on full-scope L4 token, and strictly read-only subset on L1 observer token
    const fullListed = await fullScopeClient.listTools();
    expect(fullListed.tools.map((t) => t.name).sort()).toEqual([...MCP_TOOL_NAMES].sort());
    expect(fullListed.tools).toHaveLength(12);

    const l1Listed = await unscopedClient.listTools();
    expect(l1Listed.tools.map((t) => t.name).sort()).toEqual([
      'wa_accounts_list',
      'wa_aliases_list',
      'wa_mandates_list',
      'wa_messages_list',
      'wa_messages_wait',
      'wa_outbox_status',
    ]);

    // 2. All 17 GATEWAY_CAPABILITIES (including all 6 V1.3 capabilities)
    const accountsOut = parseToolOk(
      await unscopedClient.callTool({ name: 'wa_accounts_list', arguments: {} }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_accounts_list,
    );
    expect(accountsOut.gatewayCapabilities).toEqual([...GATEWAY_CAPABILITIES]);
    for (const cap of GATEWAY_V1_3_CAPABILITIES) {
      expect(accountsOut.gatewayCapabilities).toContain(cap);
    }

    // 3. Widen readMode to all_except_blacklist via wa-owner
    const widenRes = await execOwnerCli(ownerSocketPath, [
      'account',
      'update',
      'acct_v13',
      '--read-mode',
      'all_except_blacklist',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(widenRes.result.exitCode).toBe(0);

    // 4. Emit inbound messages from two unknown contacts -> HMAC auto_ aliases created
    const nowSec = Math.floor(Date.now() / 1000);
    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            remoteJid: '15550103091@s.whatsapp.net',
            fromMe: false,
            id: 'MSG_V13_AUTO_001',
          },
          pushName: 'Untrusted PushName Ignored',
          messageTimestamp: nowSec,
          message: { conversation: 'Hello from unknown contact 1' },
        },
        {
          key: {
            remoteJid: '15550103092@s.whatsapp.net',
            fromMe: false,
            id: 'MSG_V13_AUTO_002',
          },
          pushName: 'Untrusted PushName 2',
          messageTimestamp: nowSec + 1,
          message: { conversation: 'Hello from unknown contact 2' },
        },
      ],
    });

    await waitUntil(() => (broker?.store.aliases.listByAccount('acct_v13').length ?? 0) >= 4);

    // 5. Verify wa_aliases_list returns HMAC auto_ aliases with source='auto', trusted displayName, pagination, zero JIDs
    const page1 = parseToolOk(
      await unscopedClient.callTool({
        name: 'wa_aliases_list',
        arguments: { accountId: 'acct_v13', limit: 2 },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_aliases_list,
    );
    expect(page1.aliases).toHaveLength(2);
    expect(page1.nextCursor).toBeTruthy();

    const page2 = parseToolOk(
      await unscopedClient.callTool({
        name: 'wa_aliases_list',
        arguments: { accountId: 'acct_v13', limit: 10, cursor: page1.nextCursor ?? undefined },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_aliases_list,
    );
    const allAliases = [...page1.aliases, ...page2.aliases];
    const autoAliases = allAliases.filter((a) => a.source === 'auto');
    expect(autoAliases).toHaveLength(2);
    for (const autoAlias of autoAliases) {
      expect(autoAlias.alias).toMatch(/^auto_[0-9a-f]{12}$/);
      // H5: displayName must equal opaque alias, NEVER untrusted pushName
      expect(autoAlias.displayName).toBe(autoAlias.alias);
    }
    expect(JSON.stringify(allAliases)).not.toContain('@s.whatsapp.net');
    expect(JSON.stringify(allAliases)).not.toContain('Untrusted PushName');

    const msgsBeforeBlacklist = parseToolOk(
      await unscopedClient.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_v13' },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    expect(msgsBeforeBlacklist.messages.map((m) => m.messageId)).toContain('MSG_V13_AUTO_001');
    expect(msgsBeforeBlacklist.messages.map((m) => m.messageId)).toContain('MSG_V13_AUTO_002');

    // 6. Ungated blacklist add (tombstone) immediately hides contact 1 + bob (for scoped parity)
    const blkAuto = await execOwnerCli(ownerSocketPath, [
      'blacklist',
      'add',
      '--account',
      'acct_v13',
      '--jid',
      '15550103091@s.whatsapp.net',
      '--scope',
      'both',
      '--reason',
      'hide unknown contact 1',
      '--json',
    ]);
    expect(blkAuto.result.exitCode).toBe(0);

    const msgsAfterBlacklist = parseToolOk(
      await unscopedClient.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_v13' },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    expect(msgsAfterBlacklist.messages.map((m) => m.messageId)).not.toContain('MSG_V13_AUTO_001');
    expect(msgsAfterBlacklist.messages.map((m) => m.messageId)).toContain('MSG_V13_AUTO_002');

    // 7. Oracle-free parity on scoped token: blacklist bob for read and verify byte-identical ERR_FORBIDDEN
    const blkBob = await execOwnerCli(ownerSocketPath, [
      'blacklist',
      'add',
      '--account',
      'acct_v13',
      '--alias',
      bobAliasId,
      '--scope',
      'both',
      '--json',
    ]);
    expect(blkBob.result.exitCode).toBe(0);
    const blkBobId = (blkBob.json as { blacklist: { id: string } }).blacklist.id;

    const blacklistedScopedErr = parseToolError(
      await scopedClient.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_v13', aliasId: bobAliasId },
      }),
    );
    const nonexistentScopedErr = parseToolError(
      await scopedClient.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_v13', aliasId: 'als_does_not_exist_999' },
      }),
    );
    expect(blacklistedScopedErr).toEqual(nonexistentScopedErr);
    expect(blacklistedScopedErr.code).toBe('ERR_FORBIDDEN');

    // 8. Narrowing readMode -> whitelist is UNGATED and immediately hides remaining auto_ aliases
    const narrowRes = await execOwnerCli(ownerSocketPath, [
      'account',
      'update',
      'acct_v13',
      '--read-mode',
      'whitelist',
      '--json',
    ]);
    expect(narrowRes.result.exitCode).toBe(0);

    const aliasesAfterNarrow = parseToolOk(
      await unscopedClient.callTool({
        name: 'wa_aliases_list',
        arguments: { accountId: 'acct_v13' },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_aliases_list,
    );
    expect(aliasesAfterNarrow.aliases.some((a) => a.source === 'auto')).toBe(false);

    // Clean up bob blacklist (step-up gated)
    const blkBobRevoke = await execOwnerCli(ownerSocketPath, [
      'blacklist',
      'remove',
      blkBobId,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(blkBobRevoke.result.exitCode).toBe(0);
  }, 30_000);

  it('enforces L0/L1/L2/L3/L4 permission tiers and send-path blacklist oracle-free parity across MCP', async () => {
    // Contradictory tier+scope rejected at issuance (L1 + send:text -> ERR_VALIDATION)
    const invalidL1 = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'bad-l1',
      '--account',
      'acct_v13',
      '--scope',
      'read,send:text',
      '--tier',
      'L1',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(invalidL1.result.exitCode).toBe(1);
    expect((invalidL1.json as { error: ErrorEnvelope }).error.code).toBe('ERR_VALIDATION');

    // Issue untainted L2 token and untainted L3 token with an approvalMode='auto' mandate
    const l2Res = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'tier-l2-sender',
      '--account',
      'acct_v13',
      '--scope',
      'send:text',
      '--tier',
      'L2',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(l2Res.result.exitCode).toBe(0);
    const l2Token = (l2Res.json as { token: string; record: { id: string } }).token;
    const l2TokenId = (l2Res.json as { record: { id: string } }).record.id;

    const l3Res = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'tier-l3-sender',
      '--account',
      'acct_v13',
      '--scope',
      'send:text',
      '--tier',
      'L3',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(l3Res.result.exitCode).toBe(0);
    const l3Token = (l3Res.json as { token: string; record: { id: string } }).token;
    const l3TokenId = (l3Res.json as { record: { id: string } }).record.id;

    const expiresIso = new Date(Date.now() + 86_400_000).toISOString();
    const mandateRes = await execOwnerCli(ownerSocketPath, [
      'mandate',
      'create',
      '--account',
      'acct_v13',
      '--tokens',
      `${l2TokenId},${l3TokenId}`,
      '--aliases',
      `${aliceAliasId},${bobAliasId}`,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      expiresIso,
      '--approval-mode',
      'auto',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(mandateRes.result.exitCode).toBe(0);

    const l2Client = await connectMcpClient(mcpUrl, l2Token);
    const l3Client = await connectMcpClient(mcpUrl, l3Token);
    mcpClients.push(l2Client, l3Client);

    // L2 clamps auto-mandate send to pending_approval!
    const l2Send = parseToolOk(
      await l2Client.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: aliceAliasId,
          text: 'L2 must stay pending approval',
          idempotencyKey: 'v13-l2-send-1',
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(l2Send.status).toBe('pending_approval');

    // L3 permits auto-mandate send -> queued & relayed
    const relayedBefore = fakeSocket1.relayed.length;
    const l3Send = parseToolOk(
      await l3Client.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: aliceAliasId,
          text: 'L3 auto-queued send',
          idempotencyKey: 'v13-l3-send-1',
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(l3Send.status).toBe('queued');
    await waitUntil(() => fakeSocket1.relayed.length > relayedBefore);

    // Send-path write blacklist oracle-free parity (overrides active mandate!)
    const blkWrite = await execOwnerCli(ownerSocketPath, [
      'blacklist',
      'add',
      '--account',
      'acct_v13',
      '--alias',
      bobAliasId,
      '--scope',
      'write',
      '--json',
    ]);
    expect(blkWrite.result.exitCode).toBe(0);
    const blkWriteId = (blkWrite.json as { blacklist: { id: string } }).blacklist.id;

    const blacklistedSendErr = parseToolError(
      await l3Client.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: bobAliasId,
          text: 'Should be blocked by write blacklist',
          idempotencyKey: 'v13-blk-send-1',
        },
      }),
    );
    const nonexistentSendErr = parseToolError(
      await l3Client.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: 'als_unknown_send_999',
          text: 'Should fail identically',
          idempotencyKey: 'v13-blk-send-2',
        },
      }),
    );
    expect(blacklistedSendErr).toEqual(nonexistentSendErr);
    expect(blacklistedSendErr.code).toBe('ERR_POLICY_DENIED');

    // L0 instant kill-switch (ungated) cancels L2's pending_approval outbox item and blocks all tools
    const lockRes = await execOwnerCli(ownerSocketPath, [
      'token',
      'tier',
      l2TokenId,
      '--tier',
      'L0',
      '--json',
    ]);
    expect(lockRes.result.exitCode).toBe(0);
    expect((lockRes.json as { cancelledOutboxCount: number }).cancelledOutboxCount).toBe(1);

    const lockedErr = parseToolError(
      await l2Client.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: aliceAliasId,
          text: 'Locked token cannot send',
          idempotencyKey: 'v13-l0-send-1',
        },
      }),
    );
    expect(lockedErr.code).toBe('ERR_POLICY_DENIED');

    // Remove bob write blacklist for subsequent tests
    const rmBlk = await execOwnerCli(ownerSocketPath, [
      'blacklist',
      'remove',
      blkWriteId,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(rmBlk.result.exitCode).toBe(0);
  }, 30_000);

  it('enrolls ES256 Passkey with PoP, enforces uniform ACR-3, runs two-phase Passkey CLI + JIT Elevation Grants + Atomic Batch end-to-end', async () => {
    // 1. Enroll ES256 passkey with Proof-of-Possession via OwnerSocketClient
    passkey = createEs256PasskeyFixture(PASSKEY_RP_ID, PASSKEY_ORIGIN);
    const pop = await ownerClient.createPasskeyPopChallenge({
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      coseAlgorithm: passkey.coseAlgorithm,
      rpId: passkey.rpId,
    });
    const popSig = passkey.signAssertion(pop.popChallenge);

    const enrollCh = await ownerClient.createStepUpChallenge({
      operation: 'stepup:enroll',
      params: {
        factorType: 'passkey',
        label: 'e2e-hardware-passkey',
        deactivateExisting: false,
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiSha256: passkey.publicKeySpkiSha256,
        transports: ['usb'],
      },
    });
    const enrolled = await ownerClient.enrollStepUpFactor({
      factor: {
        factorType: 'passkey',
        label: 'e2e-hardware-passkey',
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiBase64: passkey.publicKeySpkiBase64,
        transports: ['usb'],
        popAssertion: {
          popChallengeId: pop.popChallengeId,
          ...popSig,
        },
      },
      deactivateExisting: false,
      stepUp: { challengeId: enrollCh.challengeId, passphrase: OWNER_PASSPHRASE },
    });
    expect(enrolled.factor.factorType).toBe('passkey');

    // 2. Uniform ACR-3 enforcement: passphrase factor is now rejected with ERR_STEP_UP_ASSURANCE_TOO_LOW!
    const factorsData = await ownerClient.listStepUpFactors(false);
    const ppFactor = factorsData.factors.find((f) => f.factorType === 'passphrase');
    expect(ppFactor).toBeDefined();

    const lowAcrRun = await execOwnerCli(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'should-fail-acr2',
      '--account',
      'acct_v13',
      '--scope',
      'read',
      '--tier',
      'L1',
      '--factor-id',
      ppFactor?.id ?? '',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(lowAcrRun.result.exitCode).toBe(1);
    expect((lowAcrRun.json as { error: ErrorEnvelope }).error.code).toBe(
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
    );

    // 3. Atomic Batch Step-Up via wa-owner batch --file ... --wait-passkey (Passkey ACR-3!)
    const batchFile = path.join(rootDir ?? tmpdir(), 'v13-e2e-batch.json');
    writeFileSync(
      batchFile,
      JSON.stringify([
        {
          op: 'alias:add',
          params: {
            id: 'als_v13_batch_target',
            accountId: 'acct_v13',
            alias: 'dave',
            jid: '15550103055@s.whatsapp.net',
            type: 'dm',
            displayName: 'Dave',
            allowlisted: true,
          },
        },
        {
          op: 'token:issue',
          params: {
            id: 'tok_v13_l4_clean',
            name: 'l4-untainted-sender',
            accountIds: ['acct_v13'],
            scopes: ['send:text', 'send:media', 'media:stage'],
            permissionTier: 'L4',
          },
        },
        {
          op: 'token:issue',
          params: {
            id: 'tok_v13_l4_tainted',
            name: 'l4-tainted-reader-sender',
            accountIds: ['acct_v13'],
            scopes: ['read', 'mandates:read', 'send:text'],
            readAliasIds: ['als_v13_batch_target'],
            permissionTier: 'L4',
          },
        },
      ]),
    );

    const batchRes = await execOwnerCliWithPasskeyWait(socketPathOrThrow(ownerSocketPath), ownerClient, passkey, [
      'batch',
      '--file',
      batchFile,
      '--batch-id',
      'batch_v13_e2e_01',
      '--json',
    ]);
    expect(batchRes.result.exitCode).toBe(0);
    const batchJson = batchRes.json as {
      status: string;
      approverAcr: string;
      results: { op: string; result: { token?: string; record?: { id: string } } }[];
    };
    expect(batchJson.status).toBe('completed');
    expect(batchJson.approverAcr).toBe('phishing_resistant');
    expect(batchJson.results).toHaveLength(3);

    const l4CleanToken = batchJson.results[1]?.result.token ?? '';
    const l4TaintedToken = batchJson.results[2]?.result.token ?? '';
    expect(l4CleanToken.startsWith('wag_')).toBe(true);
    expect(l4TaintedToken.startsWith('wag_')).toBe(true);

    // batch status returns sanitized summary without plaintext tokens
    const batchStatusRes = await execOwnerCli(ownerSocketPath, [
      'batch',
      'status',
      'batch_v13_e2e_01',
      '--json',
    ]);
    expect(batchStatusRes.result.exitCode).toBe(0);
    expect(batchStatusRes.stdout).not.toContain(l4CleanToken);
    expect(batchStatusRes.stdout).not.toContain(l4TaintedToken);

    // 4. Grant JIT Elevation (approvalMode='auto') to BOTH L4 tokens via two-phase Passkey CLI
    const cleanGrantRes = await execOwnerCliWithPasskeyWait(ownerSocketPath, ownerClient, passkey, [
      'elevation',
      'grant',
      '--account',
      'acct_v13',
      '--token',
      'tok_v13_l4_clean',
      '--actions',
      'send:text,send:media',
      '--ttl',
      '15m',
      '--budget',
      '5',
      '--reason',
      'E2E clean L4 elevation',
      '--target-mode',
      'whitelist',
      '--aliases',
      'als_v13_batch_target',
      '--approval',
      'auto',
      '--rate-limit',
      '5/60m',
      '--json',
    ]);
    expect(cleanGrantRes.result.exitCode).toBe(0);
    const cleanGrantId = (cleanGrantRes.json as { elevation: { id: string; approverAcr: string } })
      .elevation.id;
    expect(
      (cleanGrantRes.json as { elevation: { approverAcr: string } }).elevation.approverAcr,
    ).toBe('phishing_resistant');

    const taintedGrantRes = await execOwnerCliWithPasskeyWait(ownerSocketPath, ownerClient, passkey, [
      'elevation',
      'grant',
      '--account',
      'acct_v13',
      '--token',
      'tok_v13_l4_tainted',
      '--actions',
      'send:text',
      '--ttl',
      '15m',
      '--budget',
      '5',
      '--reason',
      'E2E tainted L4 elevation',
      '--target-mode',
      'whitelist',
      '--aliases',
      'als_v13_batch_target',
      '--approval',
      'auto',
      '--json',
    ]);
    expect(taintedGrantRes.result.exitCode).toBe(0);
    const taintedGrantId = (taintedGrantRes.json as { elevation: { id: string } }).elevation.id;

    const l4CleanClient = await connectMcpClient(mcpUrl, l4CleanToken);
    const l4TaintedClient = await connectMcpClient(mcpUrl, l4TaintedToken);
    mcpClients.push(l4CleanClient, l4TaintedClient);

    // 5. wa_mandates_list exposes additive elevations[] (zero raw JIDs)
    const mandatesOut = parseToolOk(
      await l4TaintedClient.callTool({
        name: 'wa_mandates_list',
        arguments: { accountId: 'acct_v13' },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_mandates_list,
    );
    expect(mandatesOut.elevations?.map((e) => e.id)).toContain(taintedGrantId);
    expect(JSON.stringify(mandatesOut)).not.toContain('@s.whatsapp.net');

    // 6. Untainted L4 + whitelisted auto elevation -> send:text is queued & dispatched
    const relayedBefore = fakeSocket1.relayed.length;
    const autoSendOut = parseToolOk(
      await l4CleanClient.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: 'als_v13_batch_target',
          text: 'Auto-approved via L4 JIT elevation',
          idempotencyKey: 'v13-elv-clean-text-1',
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(autoSendOut.status).toBe('queued');
    await waitUntil(() => fakeSocket1.relayed.length > relayedBefore);

    // 7. send:media under auto elevation STILL forces pending_approval (approvalReason: 'media_send')
    const stagedMedia = parseToolOk(
      await l4CleanClient.callTool({
        name: 'wa_media_stage',
        arguments: {
          accountId: 'acct_v13',
          mimeType: 'image/png',
          fileName: 'chart.png',
          contentBase64: VALID_PNG_BYTES.toString('base64'),
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_media_stage,
    );
    const mediaSendOut = parseToolOk(
      await l4CleanClient.callTool({
        name: 'wa_send_media',
        arguments: {
          accountId: 'acct_v13',
          aliasId: 'als_v13_batch_target',
          mediaRef: stagedMedia.mediaRef,
          caption: 'Monthly chart',
          idempotencyKey: 'v13-elv-clean-media-1',
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_media,
    );
    expect(mediaSendOut.status).toBe('pending_approval');
    expect(mediaSendOut.approvalReason).toBe('media_send');

    // 8. Tainted L4 + auto elevation STILL forces pending_approval (approvalReason: 'lethal_trifecta')
    const taintedSendOut = parseToolOk(
      await l4TaintedClient.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: 'als_v13_batch_target',
          text: 'Tainted L4 send must require approval',
          idempotencyKey: 'v13-elv-tainted-text-1',
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(taintedSendOut.status).toBe('pending_approval');
    expect(taintedSendOut.approvalReason).toBe('lethal_trifecta');

    // 9. Non-blind outbox approve via two-phase Passkey CLI displays target alias, action & sanitized payloadPreview
    const approveRes = await execOwnerCliWithPasskeyWait(ownerSocketPath, ownerClient, passkey, [
      'outbox',
      'approve',
      taintedSendOut.outboxId,
      '--json',
    ]);
    expect(approveRes.result.exitCode).toBe(0);
    expect(approveRes.stderr).toContain('Target alias: als_v13_batch_target');
    expect(approveRes.stderr).toContain('Action: send:text');
    expect(approveRes.stderr).toContain('Tainted L4 send must require approval');
    expect((approveRes.json as { item: { status: string } }).item.status).toBe('queued');

    // 10. Ungated elevation revoke kill-switch immediately revokes grant
    const revokeRes = await execOwnerCli(ownerSocketPath, [
      'elevation',
      'revoke',
      cleanGrantId,
      '--json',
    ]);
    expect(revokeRes.result.exitCode).toBe(0);

    const postRevokeErr = parseToolError(
      await l4CleanClient.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_v13',
          aliasId: 'als_v13_batch_target',
          text: 'Should fail after elevation revoke',
          idempotencyKey: 'v13-elv-post-revoke-1',
        },
      }),
    );
    expect(postRevokeErr.code).toBe('ERR_ELEVATION_REVOKED');
  }, 30_000);
});

function socketPathOrThrow(p: string): string {
  if (p.length === 0) {
    throw new Error('ownerSocketPath not initialized');
  }
  return p;
}
