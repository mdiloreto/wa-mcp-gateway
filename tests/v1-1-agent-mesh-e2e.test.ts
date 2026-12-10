import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createBrokerDaemon, type BrokerDaemon } from '@wa-mcp-gateway/broker';
import {
  ErrorEnvelopeSchema,
  GATEWAY_CAPABILITIES,
  MCP_TOOL_NAMES,
  MCP_TOOL_OUTPUT_SCHEMAS,
  type ErrorEnvelope,
} from '@wa-mcp-gateway/core-contracts';
import { createMcpHttpServer, type McpHttpServer } from '@wa-mcp-gateway/mcp-server';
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

const execFileAsync = promisify(execFile);

const OWNER_CLI_BIN = fileURLToPath(new URL('../apps/owner-cli/dist/main.js', import.meta.url));
const OWNER_PASSPHRASE = 'v11-agent-mesh-e2e-passphrase-2026!';
const SLOT_1_SECRET = '111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001';
const SLOT_2_SECRET = '111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0002';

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

interface CliExecResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly json: unknown;
}

async function runOwnerCliSubprocess(
  socketPath: string,
  args: readonly string[],
): Promise<CliExecResult> {
  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [OWNER_CLI_BIN, '--socket', socketPath, ...args],
      {
        env: { PATH: process.env.PATH ?? '' },
        maxBuffer: 4 * 1024 * 1024,
      },
    );
    const json: unknown =
      args.includes('--json') && stdout.trim().length > 0 ? JSON.parse(stdout.trim()) : undefined;
    return { exitCode: 0, stdout, stderr, json };
  } catch (error) {
    const err = error as { code?: number; stdout?: string; stderr?: string };
    const stdout = typeof err.stdout === 'string' ? err.stdout : '';
    const stderr = typeof err.stderr === 'string' ? err.stderr : '';
    let json: unknown = undefined;
    if (args.includes('--json') && stdout.trim().length > 0) {
      json = JSON.parse(stdout.trim());
    }
    return {
      exitCode: typeof err.code === 'number' ? err.code : 1,
      stdout,
      stderr,
      json,
    };
  }
}

async function connectMcpClient(url: string, bearerToken: string): Promise<Client> {
  const client = new Client({ name: 'v1-1-mesh-e2e-client', version: '1.1.0' });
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
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error('Timed out waiting for condition');
}

describe('V1.1 Agent-Mesh Readiness — Cross-Workspace E2E (broker + mcp-server + owner-cli + transport-baileys + durable-store)', () => {
  let rootDir: string;
  let ownerSocketPath: string;
  let bootstrapSecretPath: string;

  let broker: BrokerDaemon;
  let mcpServer: McpHttpServer;
  let mcpUrl: string;

  let worker1: StartedTransportWorker;
  let worker2: StartedTransportWorker;
  let fakeSocket1: FakeBaileysController;
  let fakeSocket2: FakeBaileysController;

  const mcpClients: Client[] = [];

  let expensesGroupId: string;
  let alertsGroupId: string;
  let aliceDmId: string;
  let bobDmId: string;
  let peerExpensesGroupId: string;

  let meshAgentV1Token: string;
  let meshAgentV1Id: string;
  let meshAgentPrincipalId: string;
  let meshAgentV2Token: string;
  let meshAgentV2Id: string;
  let otherPrincipalToken: string;
  let otherPrincipalId: string;
  let bobSenderToken: string;
  let bobSenderTokenId: string;
  let peerObserverToken: string;

  let rateLimitedMandateId: string;
  let bobMandateId: string;

  beforeAll(async () => {
    rootDir = mkdtempSync(path.join(tmpdir(), 'wa-v11-mesh-e2e-'));
    const dataDir = path.join(rootDir, 'data');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const runDir = path.join(rootDir, 'run');
    const authDir1 = path.join(rootDir, 'auth-slot-1');
    const authDir2 = path.join(rootDir, 'auth-slot-2');
    for (const dir of [dataDir, blobsDir, backupsDir, runDir, authDir1, authDir2]) {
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
      dispatchPollIntervalMs: 60_000,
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
      throw new Error('Expected slot-1 and slot-2 endpoints');
    }

    fakeSocket1 = createFakeBaileysSocket('15550001111@s.whatsapp.net', '9988776655@lid');
    fakeSocket2 = createFakeBaileysSocket('15550002222@s.whatsapp.net', '4433221100@lid');

    worker1 = await startTransportWorker(
      {
        slotId: 'slot-1',
        brokerHost: '127.0.0.1',
        brokerPort: slot1Endpoint.port,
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

    worker2 = await startTransportWorker(
      {
        slotId: 'slot-2',
        brokerHost: '127.0.0.1',
        brokerPort: slot2Endpoint.port,
        slotSecret: SLOT_2_SECRET,
        authDir: authDir2,
        proxyUrl: 'http://127.0.0.1:1',
        waVersion: DEFAULT_PINNED_WA_VERSION,
        handshakeTimeoutMs: 5_000,
        logLevel: 'silent',
      },
      {
        socketFactory: () => fakeSocket2.socket,
        generateMessage: fakeGenerateMessage,
        downloadMediaStream: () => Promise.resolve(Readable.from([VALID_PNG_BYTES])),
      },
    );

    await waitUntil(
      () => broker.slotRpc.isSlotOnline('slot-1') && broker.slotRpc.isSlotOnline('slot-2'),
    );

    const brokerAddr = broker.agentHttp.getAddress();
    mcpServer = createMcpHttpServer({
      listenHost: '127.0.0.1',
      listenPort: 0,
      brokerBaseUrl: brokerAddr.baseUrl,
    });
    const started = await mcpServer.start();
    mcpUrl = started.url;
  });

  afterAll(async () => {
    for (const client of mcpClients) {
      await client.close();
    }
    await mcpServer.stop();
    await worker1.stop();
    await worker2.stop();
    await broker.stop();
    if (rootDir) {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  it('provisions accounts, DM --alt-jid aliases, scoped/rotated tokens, and rolling-rate mandates via real wa-owner CLI subprocesses', async () => {
    // 1. wa-owner init
    const initRes = await runOwnerCliSubprocess(ownerSocketPath, [
      'init',
      '--secret-file',
      bootstrapSecretPath,
      '--type',
      'passphrase',
      '--label',
      'v11-e2e-passphrase',
      '--passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(initRes.exitCode).toBe(0);

    // 2. wa-owner account add (two accounts on slot-1 and slot-2)
    const addBot = await runOwnerCliSubprocess(ownerSocketPath, [
      'account',
      'add',
      '--id',
      'acct_bot',
      '--name',
      'Bot Account',
      '--slot',
      'slot-1',
      '--json',
    ]);
    expect(addBot.exitCode).toBe(0);

    const addPeer = await runOwnerCliSubprocess(ownerSocketPath, [
      'account',
      'add',
      '--id',
      'acct_peer',
      '--name',
      'Peer Account',
      '--slot',
      'slot-2',
      '--json',
    ]);
    expect(addPeer.exitCode).toBe(0);

    // Populate linked account self-identities (PN + LID) and open both transport workers
    broker.store.accounts.update('acct_bot', {
      status: 'connected',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '9988776655@lid',
    });
    broker.store.accounts.update('acct_peer', {
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      lidJid: '4433221100@lid',
    });

    await broker.slotRpc.connect('slot-1', 'acct_bot');
    await broker.slotRpc.connect('slot-2', 'acct_peer');
    fakeSocket1.emit('connection.update', { connection: 'open' });
    fakeSocket2.emit('connection.update', { connection: 'open' });

    // 3. wa-owner alias add: groups + DMs with --alt-jid (including device-suffix normalization)
    const addExpenses = await runOwnerCliSubprocess(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'expenses',
      '--type',
      'group',
      '--name',
      'Expenses Group',
      '--jid',
      '120363999111@g.us',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(addExpenses.exitCode).toBe(0);
    expensesGroupId = (addExpenses.json as { alias: { id: string } }).alias.id;

    const addAlerts = await runOwnerCliSubprocess(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'alerts',
      '--type',
      'group',
      '--name',
      'Alerts Group',
      '--jid',
      '120363999222@g.us',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(addAlerts.exitCode).toBe(0);
    alertsGroupId = (addAlerts.json as { alias: { id: string } }).alias.id;

    const addAlice = await runOwnerCliSubprocess(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'alice',
      '--type',
      'dm',
      '--name',
      'Alice',
      '--jid',
      '15552223333:1@s.whatsapp.net',
      '--alt-jid',
      '111222333:4@lid',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(addAlice.exitCode).toBe(0);
    const aliceAlias = (addAlice.json as { alias: { id: string; jid: string; altJids: string[] } })
      .alias;
    expect(aliceAlias.jid).toBe('15552223333@s.whatsapp.net');
    expect(aliceAlias.altJids).toEqual(['111222333@lid']);
    aliceDmId = aliceAlias.id;

    const addBob = await runOwnerCliSubprocess(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'bob',
      '--type',
      'dm',
      '--name',
      'Bob',
      '--jid',
      '15553334444@s.whatsapp.net',
      '--alt-jid',
      '444555666@lid',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(addBob.exitCode).toBe(0);
    bobDmId = (addBob.json as { alias: { id: string } }).alias.id;

    const addPeerExpenses = await runOwnerCliSubprocess(ownerSocketPath, [
      'alias',
      'add',
      '--account',
      'acct_peer',
      '--alias',
      'expenses-peer',
      '--type',
      'group',
      '--name',
      'Expenses Peer View',
      '--jid',
      '120363999111@g.us',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(addPeerExpenses.exitCode).toBe(0);
    peerExpensesGroupId = (addPeerExpenses.json as { alias: { id: string } }).alias.id;

    // 4. Configure policies (mandate-scoped)
    const setBotPolicy = await runOwnerCliSubprocess(ownerSocketPath, [
      'policy',
      'set',
      '--account',
      'acct_bot',
      '--profiles',
      'mandate-scoped',
      '--approval-default',
      'required',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(setBotPolicy.exitCode).toBe(0);

    // 5. wa-owner token issue: unscoped read emits explicit warning; scoped + rotated tokens preserve principalId
    const unscopedRead = await runOwnerCliSubprocess(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'unscoped-warning-check',
      '--account',
      'acct_bot',
      '--scope',
      'read',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(unscopedRead.exitCode).toBe(0);
    expect(unscopedRead.stderr).toContain('Warning:');
    expect(unscopedRead.stderr).toContain('--read-aliases');
    expect((unscopedRead.json as { warnings: string[] }).warnings).toHaveLength(1);

    const issueV1 = await runOwnerCliSubprocess(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'mesh-agent-v1',
      '--account',
      'acct_bot,acct_peer',
      '--scope',
      'read,mandates:read,send:text,media:download',
      '--read-aliases',
      `${expensesGroupId},${alertsGroupId}`,
      '--identity-aliases',
      aliceDmId,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(issueV1.exitCode).toBe(0);
    expect(issueV1.stderr).toBe('');
    const v1Json = issueV1.json as {
      token: string;
      record: {
        id: string;
        principalId: string;
        readAliasIds: string[];
        identityAliasIds: string[];
      };
      warnings: string[];
    };
    expect(v1Json.warnings).toEqual([]);
    expect(v1Json.record.readAliasIds).toEqual([expensesGroupId, alertsGroupId]);
    expect(v1Json.record.identityAliasIds).toEqual([aliceDmId]);
    meshAgentV1Token = v1Json.token;
    meshAgentV1Id = v1Json.record.id;
    meshAgentPrincipalId = v1Json.record.principalId;

    // Rotate mesh-agent-v1 -> mesh-agent-v2 via --replaces (preserves principalId lineage)
    const issueV2 = await runOwnerCliSubprocess(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'mesh-agent-v2',
      '--account',
      'acct_bot,acct_peer',
      '--scope',
      'read,mandates:read,send:text,media:download',
      '--read-aliases',
      `${expensesGroupId},${alertsGroupId}`,
      '--identity-aliases',
      aliceDmId,
      '--replaces',
      meshAgentV1Id,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(issueV2.exitCode).toBe(0);
    const v2Json = issueV2.json as {
      token: string;
      record: { id: string; principalId: string };
    };
    expect(v2Json.record.id).not.toBe(meshAgentV1Id);
    expect(v2Json.record.principalId).toBe(meshAgentPrincipalId);
    meshAgentV2Token = v2Json.token;
    meshAgentV2Id = v2Json.record.id;

    // Distinct principal sharing the same expenses group
    const issueOther = await runOwnerCliSubprocess(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'other-principal-agent',
      '--account',
      'acct_bot',
      '--scope',
      'read,mandates:read,send:text',
      '--read-aliases',
      expensesGroupId,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(issueOther.exitCode).toBe(0);
    const otherJson = issueOther.json as {
      token: string;
      record: { id: string; principalId: string };
    };
    expect(otherJson.record.principalId).not.toBe(meshAgentPrincipalId);
    otherPrincipalToken = otherJson.token;
    otherPrincipalId = otherJson.record.id;

    // Separate token permitted to send to Bob DM (for oracle-free outbox access check)
    const issueBobSender = await runOwnerCliSubprocess(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'bob-dm-sender',
      '--account',
      'acct_bot',
      '--scope',
      'send:text',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(issueBobSender.exitCode).toBe(0);
    const bobSenderJson = issueBobSender.json as { token: string; record: { id: string } };
    bobSenderToken = bobSenderJson.token;
    bobSenderTokenId = bobSenderJson.record.id;

    // Peer observer token on acct_peer (for cross-account gateway origin verification)
    const issuePeerObs = await runOwnerCliSubprocess(ownerSocketPath, [
      'token',
      'issue',
      '--name',
      'peer-observer',
      '--account',
      'acct_peer',
      '--scope',
      'read',
      '--read-aliases',
      peerExpensesGroupId,
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(issuePeerObs.exitCode).toBe(0);
    peerObserverToken = (issuePeerObs.json as { token: string }).token;

    // 6. wa-owner mandate create/renew with --rate-count, --rate-period-seconds, --clear-rate-limit, and mandate list --expiring-within-days
    const in2Days = new Date(Date.now() + 2 * 86_400_000).toISOString();
    const createRateMandate = await runOwnerCliSubprocess(ownerSocketPath, [
      'mandate',
      'create',
      '--account',
      'acct_bot',
      '--tokens',
      `${meshAgentV1Id},${meshAgentV2Id},${otherPrincipalId}`,
      '--aliases',
      expensesGroupId,
      '--actions',
      'send:text,media:download',
      '--budget',
      '10',
      '--expires',
      in2Days,
      '--approval-mode',
      'auto',
      '--rate-count',
      '2',
      '--rate-period-seconds',
      '300',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(createRateMandate.exitCode).toBe(0);
    const createdMandate = (
      createRateMandate.json as {
        mandate: {
          id: string;
          rateLimit: { count: number; periodSeconds: number } | null;
          rateUsedInWindow: number | null;
          expiringSoon: boolean;
          lowBudget: boolean;
        };
      }
    ).mandate;
    expect(createdMandate.rateLimit).toEqual({ count: 2, periodSeconds: 300 });
    expect(createdMandate.rateUsedInWindow).toBe(0);
    expect(createdMandate.expiringSoon).toBe(true);
    expect(createdMandate.lowBudget).toBe(false);
    rateLimitedMandateId = createdMandate.id;

    // Create a second mandate (30-day expiry) to test renew + --clear-rate-limit and verify --expiring-within-days excludes it
    const in30Days = new Date(Date.now() + 30 * 86_400_000).toISOString();
    const createBobMandate = await runOwnerCliSubprocess(ownerSocketPath, [
      'mandate',
      'create',
      '--account',
      'acct_bot',
      '--tokens',
      bobSenderTokenId,
      '--aliases',
      bobDmId,
      '--actions',
      'send:text',
      '--budget',
      '5',
      '--expires',
      in30Days,
      '--approval-mode',
      'required',
      '--rate-count',
      '3',
      '--rate-period-seconds',
      '600',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(createBobMandate.exitCode).toBe(0);
    const bobMandateV1Id = (createBobMandate.json as { mandate: { id: string } }).mandate.id;

    // Renew with --clear-rate-limit -> rateLimit becomes null
    const in40Days = new Date(Date.now() + 40 * 86_400_000).toISOString();
    const renewCleared = await runOwnerCliSubprocess(ownerSocketPath, [
      'mandate',
      'renew',
      '--id',
      bobMandateV1Id,
      '--expires',
      in40Days,
      '--clear-rate-limit',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(renewCleared.exitCode).toBe(0);
    const bobMandateV2 = (
      renewCleared.json as {
        mandate: {
          id: string;
          version: number;
          rateLimit: unknown;
          rateUsedInWindow: unknown;
        };
      }
    ).mandate;
    expect(bobMandateV2.version).toBe(2);
    expect(bobMandateV2.rateLimit).toBeNull();
    expect(bobMandateV2.rateUsedInWindow).toBeNull();
    bobMandateId = bobMandateV2.id;

    // mandate list --expiring-within-days 7 returns ONLY the 2-day mandate
    const expiringList = await runOwnerCliSubprocess(ownerSocketPath, [
      'mandate',
      'list',
      '--account',
      'acct_bot',
      '--expiring-within-days',
      '7',
      '--json',
    ]);
    expect(expiringList.exitCode).toBe(0);
    const expiringIds = (expiringList.json as { mandates: { id: string }[] }).mandates.map(
      (m) => m.id,
    );
    expect(expiringIds).toEqual([rateLimitedMandateId]);
  }, 30_000);

  it('verifies MCP wa_accounts_list capabilities, fail-closed readAliasIds, identityAliasIds, aliasIds wait/list, media download, same-chat quotes, and per-alias cursorExpired', async () => {
    const meshV1 = await connectMcpClient(mcpUrl, meshAgentV1Token);
    mcpClients.push(meshV1);

    // Verify MCP server exposes only the curated subset matching caller token scopes (within the 12-tool allowlist)
    const toolList = await meshV1.listTools();
    const expectedScopedTools = [
      'wa_accounts_list',
      'wa_aliases_list',
      'wa_mandates_list',
      'wa_media_download',
      'wa_messages_list',
      'wa_messages_wait',
      'wa_outbox_status',
      'wa_send_text',
    ];
    expect(toolList.tools.map((t) => t.name).sort()).toEqual(expectedScopedTools);
    for (const tool of toolList.tools) {
      expect(MCP_TOOL_NAMES).toContain(tool.name);
    }

    // 1. wa_accounts_list returns all 11 V1.1 + V1.2 gatewayCapabilities + readAliasIds + identityAliasIds
    const accountsOut = parseToolOk(
      await meshV1.callTool({ name: 'wa_accounts_list', arguments: {} }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_accounts_list,
    );
    expect(accountsOut.accounts.map((a) => a.id).sort()).toEqual(['acct_bot', 'acct_peer']);
    expect(accountsOut.gatewayCapabilities).toEqual([...GATEWAY_CAPABILITIES]);
    expect(accountsOut.readAliasIds).toEqual([expensesGroupId, alertsGroupId]);
    expect(accountsOut.identityAliasIds).toEqual([aliceDmId]);

    // 2. wa_aliases_list: fail-closed readAliasIds on acct_bot, zero-read [] on acct_peer
    const botAliases = parseToolOk(
      await meshV1.callTool({ name: 'wa_aliases_list', arguments: { accountId: 'acct_bot' } }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_aliases_list,
    );
    expect(botAliases.aliases.map((a) => a.id).sort()).toEqual(
      [expensesGroupId, alertsGroupId].sort(),
    );
    expect(JSON.stringify(botAliases)).not.toContain('@s.whatsapp.net');
    expect(JSON.stringify(botAliases)).not.toContain('@lid');

    const peerAliases = parseToolOk(
      await meshV1.callTool({ name: 'wa_aliases_list', arguments: { accountId: 'acct_peer' } }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_aliases_list,
    );
    expect(peerAliases.aliases).toEqual([]);

    // 3. Emit real Baileys inbound events through worker1 -> broker -> durable-store:
    //    (a) Alice sends to expenses using her LID --alt-jid (with device suffix)
    //    (b) Bob sends to expenses quoting Alice's message (same-chat quote)
    //    (c) Bob sends a private DM (unauthorized for meshV1) + media
    //    (d) Bob sends to expenses quoting his private DM (cross-chat quote -> stripped!)
    //    (e) Alice sends inbound PNG media in expenses (authorized)
    //    (f) Inbound alert in alerts group
    const nowSec = Math.floor(Date.now() / 1000);
    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            id: 'msg-exp-alice-1',
            remoteJid: '120363999111@g.us',
            participant: '111222333:5@lid',
            fromMe: false,
          },
          messageTimestamp: nowSec,
          message: { conversation: 'Paid $42 for coffee' },
        },
        {
          key: {
            id: 'msg-bob-private-1',
            remoteJid: '15553334444@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 1,
          message: { conversation: 'Secret DM from Bob' },
        },
        {
          key: {
            id: 'msg-exp-bob-quote-1',
            remoteJid: '120363999111@g.us',
            participant: '15553334444@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 2,
          message: {
            extendedTextMessage: {
              text: 'Got it, thanks!',
              contextInfo: { stanzaId: 'msg-exp-alice-1' },
            },
          },
        },
        {
          key: {
            id: 'msg-exp-cross-quote-1',
            remoteJid: '120363999111@g.us',
            participant: '15553334444@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 3,
          message: {
            extendedTextMessage: {
              text: 'Cross-chat quote attempt',
              contextInfo: { stanzaId: 'msg-bob-private-1' },
            },
          },
        },
        {
          key: {
            id: 'msg-bob-media-1',
            remoteJid: '15553334444@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 4,
          message: {
            imageMessage: {
              mimetype: 'image/png',
              caption: 'Bob private receipt',
              fileLength: VALID_PNG_BYTES.byteLength,
            },
          },
        },
        {
          key: {
            id: 'msg-exp-media-1',
            remoteJid: '120363999111@g.us',
            participant: '111222333@lid',
            fromMe: false,
          },
          messageTimestamp: nowSec + 5,
          message: {
            imageMessage: {
              mimetype: 'image/png',
              caption: 'Group receipt photo',
              fileLength: VALID_PNG_BYTES.byteLength,
            },
          },
        },
        {
          key: {
            id: 'msg-alert-init-1',
            remoteJid: '120363999222@g.us',
            participant: '111222333@lid',
            fromMe: false,
          },
          messageTimestamp: nowSec + 6,
          message: { conversation: 'Initial alert' },
        },
      ],
    });

    await waitUntil(() => broker.store.messages.getByMessageId('acct_bot', 'msg-alert-init-1') !== null);

    // 4. wa_messages_list with aliasIds filter + participantAliasId via identityAliasIds + same-chat quotedMessageId
    const expList = parseToolOk(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasIds: [expensesGroupId] },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    expect(expList.cursorExpired).toBe(false);
    expect(expList.messages.map((m) => m.messageId)).toEqual([
      'msg-exp-alice-1',
      'msg-exp-bob-quote-1',
      'msg-exp-cross-quote-1',
      'msg-exp-media-1',
    ]);
    // Alice resolved via --alt-jid LID and projected via identityAliasIds (even though aliceDmId is NOT in readAliasIds!)
    expect(expList.messages[0]?.participantAliasId).toBe(aliceDmId);
    expect(expList.messages[0]?.origin).toBe('device');
    // Bob is NOT in identityAliasIds or readAliasIds -> participantAliasId omitted; same-chat quote preserved!
    expect(expList.messages[1]?.participantAliasId).toBeUndefined();
    expect(expList.messages[1]?.quotedMessageId).toBe('msg-exp-alice-1');
    // Cross-chat quote to Bob's private DM is stripped!
    expect(expList.messages[2]?.quotedMessageId).toBeUndefined();

    // 5. Oracle-free ERR_FORBIDDEN when reading Alice DM (in identityAliasIds, NOT readAliasIds) vs nonexistent alias
    const unauthAliasErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasId: aliceDmId },
      }),
    );
    const missingAliasErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasId: 'als_does_not_exist' },
      }),
    );
    expect(unauthAliasErr.code).toBe('ERR_FORBIDDEN');
    expect(unauthAliasErr).toEqual(missingAliasErr);

    // Defense-in-depth mutual exclusivity of aliasId and aliasIds -> ERR_VALIDATION
    const mutualExclErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasId: expensesGroupId, aliasIds: [alertsGroupId] },
      }),
    );
    expect(mutualExclErr.code).toBe('ERR_VALIDATION');

    // 6. wa_media_download: succeeds for authorized group media; oracle-free ERR_FORBIDDEN for unauthorized DM media vs nonexistent
    const dlOk = parseToolOk(
      await meshV1.callTool({
        name: 'wa_media_download',
        arguments: { accountId: 'acct_bot', messageId: 'msg-exp-media-1' },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_media_download,
    );
    expect(dlOk.messageId).toBe('msg-exp-media-1');
    expect(dlOk.mimeType).toBe('image/png');
    expect(dlOk.sha256).toBe(createHash('sha256').update(VALID_PNG_BYTES).digest('hex'));
    expect(Buffer.from(dlOk.contentBase64, 'base64').equals(VALID_PNG_BYTES)).toBe(true);

    const dlUnauthErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_media_download',
        arguments: { accountId: 'acct_bot', messageId: 'msg-bob-media-1' },
      }),
    );
    const dlMissingErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_media_download',
        arguments: { accountId: 'acct_bot', messageId: 'msg-nonexistent-media' },
      }),
    );
    expect(dlUnauthErr.code).toBe('ERR_FORBIDDEN');
    expect(dlUnauthErr).toEqual(dlMissingErr);

    // 7. wa_messages_wait with aliasIds filter wakes ONLY on matching alias
    const alertList = parseToolOk(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasIds: [alertsGroupId] },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    expect(alertList.nextCursor).not.toBeNull();

    const waitPromise = meshV1.callTool({
      name: 'wa_messages_wait',
      arguments: {
        accountId: 'acct_bot',
        aliasIds: [alertsGroupId],
        cursor: alertList.nextCursor ?? undefined,
        timeoutSeconds: 5,
      },
    });

    await waitUntil(() => broker.store.waitBus.getActiveWaiterCounts().global === 1);

    // Emit to expenses first (must NOT wake alerts-only waiter), then emit to alerts
    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            id: 'msg-exp-ignored-by-wait',
            remoteJid: '120363999111@g.us',
            participant: '111222333@lid',
            fromMe: false,
          },
          messageTimestamp: nowSec + 10,
          message: { conversation: 'Ignored by alerts waiter' },
        },
      ],
    });
    await waitUntil(
      () => broker.store.messages.getByMessageId('acct_bot', 'msg-exp-ignored-by-wait') !== null,
    );
    expect(broker.store.waitBus.getActiveWaiterCounts().global).toBe(1);

    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            id: 'msg-alert-live-2',
            remoteJid: '120363999222@g.us',
            participant: '111222333@lid',
            fromMe: false,
          },
          messageTimestamp: nowSec + 11,
          message: { conversation: 'Live alert' },
        },
      ],
    });

    const waitOut = parseToolOk(await waitPromise, MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_wait);
    expect(waitOut.timedOut).toBe(false);
    expect(waitOut.cursorExpired).toBe(false);
    expect(waitOut.messages.map((m) => m.messageId)).toEqual(['msg-alert-live-2']);
    expect(waitOut.messages[0]?.aliasId).toBe(alertsGroupId);
    expect(waitOut.messages[0]?.participantAliasId).toBe(aliceDmId);

    // 8. Per-alias cursorExpired with advanced non-hot-looping cursor
    const prePruneExp = parseToolOk(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasIds: [expensesGroupId], limit: 1 },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    const staleCursor = prePruneExp.nextCursor;
    expect(staleCursor).not.toBeNull();

    // Purge all currently stored messages on acct_bot (advances per-alias prune watermarks), then add one new expenses message
    const futureIso = new Date(Date.now() + 60_000).toISOString();
    const purgedCount = broker.store.messages.purgeOlderThan(futureIso, 'acct_bot');
    expect(purgedCount).toBeGreaterThan(0);

    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            id: 'msg-exp-after-prune-1',
            remoteJid: '120363999111@g.us',
            participant: '111222333@lid',
            fromMe: false,
          },
          messageTimestamp: nowSec + 20,
          message: { conversation: 'Fresh after prune' },
        },
      ],
    });
    await waitUntil(
      () => broker.store.messages.getByMessageId('acct_bot', 'msg-exp-after-prune-1') !== null,
    );

    const expiredList = parseToolOk(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: {
          accountId: 'acct_bot',
          aliasIds: [expensesGroupId],
          cursor: staleCursor ?? undefined,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    expect(expiredList.cursorExpired).toBe(true);
    expect(expiredList.nextCursor).not.toBeNull();
    expect(expiredList.nextCursor).not.toBe(staleCursor);
    expect(expiredList.messages.map((m) => m.messageId)).toEqual(['msg-exp-after-prune-1']);

    // Reusing the advanced cursor MUST NOT hot-loop cursorExpired: true
    const followUpList = parseToolOk(
      await meshV1.callTool({
        name: 'wa_messages_list',
        arguments: {
          accountId: 'acct_bot',
          aliasIds: [expensesGroupId],
          cursor: expiredList.nextCursor ?? undefined,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    expect(followUpList.cursorExpired).toBe(false);
    expect(followUpList.messages).toEqual([]);

    // Same non-hot-loop guarantee on wa_messages_wait
    const expiredWait = parseToolOk(
      await meshV1.callTool({
        name: 'wa_messages_wait',
        arguments: {
          accountId: 'acct_bot',
          aliasIds: [expensesGroupId],
          cursor: staleCursor ?? undefined,
          timeoutSeconds: 2,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_wait,
    );
    expect(expiredWait.cursorExpired).toBe(true);
    expect(expiredWait.timedOut).toBe(false);
    expect(expiredWait.cursor).not.toBeNull();
    expect(expiredWait.cursor).not.toBe(staleCursor);
  });

  it('verifies wa_send_text canonical messageId, principal-scoped idempotency across --replaces rotation, distinct-principal isolation, rolling rate limits, oracle-free wa_outbox_status, and anti-forgery gateway origin', async () => {
    const meshV1 = await connectMcpClient(mcpUrl, meshAgentV1Token);
    const meshV2 = await connectMcpClient(mcpUrl, meshAgentV2Token);
    const otherClient = await connectMcpClient(mcpUrl, otherPrincipalToken);
    const bobSenderClient = await connectMcpClient(mcpUrl, bobSenderToken);
    const peerObserverClient = await connectMcpClient(mcpUrl, peerObserverToken);
    mcpClients.push(meshV1, meshV2, otherClient, bobSenderClient, peerObserverClient);

    // 1. mesh-agent-v1 sends text -> returns canonical messageId, queued (auto mandate)
    const send1 = parseToolOk(
      await meshV1.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_bot',
          aliasId: expensesGroupId,
          text: 'Expense logged: $42',
          idempotencyKey: 'mesh-idem-shared-1',
          mandateId: rateLimitedMandateId,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(send1.status).toBe('queued');
    expect(send1.replayed).toBe(false);
    expect(send1.messageId).toMatch(/^3EB0[A-Fa-f0-9]{32}$/);

    await broker.core.dispatchQueuedOutbox();
    await waitUntil(() =>
      fakeSocket1.relayed.some((r) => r.options.messageId === send1.messageId),
    );

    // 2. mesh-agent-v2 (rotated via --replaces) replays the SAME idempotencyKey -> returns same outboxId + messageId + replayed: true!
    const send1ReplayRotated = parseToolOk(
      await meshV2.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_bot',
          aliasId: expensesGroupId,
          text: 'Expense logged: $42',
          idempotencyKey: 'mesh-idem-shared-1',
          mandateId: rateLimitedMandateId,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(send1ReplayRotated.replayed).toBe(true);
    expect(send1ReplayRotated.outboxId).toBe(send1.outboxId);
    expect(send1ReplayRotated.messageId).toBe(send1.messageId);

    // 3. other-principal uses the EXACT SAME idempotencyKey -> isolated (NOT a replay, fresh outboxId + messageId)
    const sendOtherPrincipal = parseToolOk(
      await otherClient.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_bot',
          aliasId: expensesGroupId,
          text: 'Expense logged: $42',
          idempotencyKey: 'mesh-idem-shared-1',
          mandateId: rateLimitedMandateId,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );
    expect(sendOtherPrincipal.replayed).toBe(false);
    expect(sendOtherPrincipal.outboxId).not.toBe(send1.outboxId);
    expect(sendOtherPrincipal.messageId).toMatch(/^3EB0[A-Fa-f0-9]{32}$/);
    expect(sendOtherPrincipal.messageId).not.toBe(send1.messageId);

    await broker.core.dispatchQueuedOutbox();
    await waitUntil(() =>
      fakeSocket1.relayed.some((r) => r.options.messageId === sendOtherPrincipal.messageId),
    );

    // 4. Rolling rate limit (2 sends / 300s) is now exhausted -> 3rd send fails with ERR_RATE_LIMITED
    const rateLimitedErr = parseToolError(
      await meshV2.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_bot',
          aliasId: expensesGroupId,
          text: 'Third message should hit rolling rate limit',
          idempotencyKey: 'mesh-idem-third-3',
          mandateId: rateLimitedMandateId,
        },
      }),
    );
    expect(rateLimitedErr.code).toBe('ERR_RATE_LIMITED');
    expect(rateLimitedErr.retryable).toBe(true);

    // wa_mandates_list exposes rateLimit, rateUsedInWindow === 2, expiringSoon === true
    const mandatesOut = parseToolOk(
      await meshV2.callTool({
        name: 'wa_mandates_list',
        arguments: { accountId: 'acct_bot' },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_mandates_list,
    );
    expect(mandatesOut.mandates).toHaveLength(1);
    expect(mandatesOut.mandates[0]).toMatchObject({
      id: rateLimitedMandateId,
      rateLimit: { count: 2, periodSeconds: 300 },
      rateUsedInWindow: 2,
      expiringSoon: true,
      lowBudget: false,
    });

    // 5. wa_outbox_status: meshV2 can inspect meshV1's outbox item (same principal + readable alias),
    //    but unauthorized Bob DM outbox item vs nonexistent outbox ID returns oracle-free ERR_FORBIDDEN
    const ownStatus = parseToolOk(
      await meshV2.callTool({
        name: 'wa_outbox_status',
        arguments: { accountId: 'acct_bot', outboxId: send1.outboxId },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_outbox_status,
    );
    expect(ownStatus.item.outboxId).toBe(send1.outboxId);
    expect(ownStatus.item.status).toBe('dispatched');
    expect(ownStatus.item.messageId).toBe(send1.messageId);

    const bobSend = parseToolOk(
      await bobSenderClient.callTool({
        name: 'wa_send_text',
        arguments: {
          accountId: 'acct_bot',
          aliasId: bobDmId,
          text: 'Private note to Bob',
          idempotencyKey: 'bob-dm-idem-1',
          mandateId: bobMandateId,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_send_text,
    );

    const unauthOutboxErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_outbox_status',
        arguments: { accountId: 'acct_bot', outboxId: bobSend.outboxId },
      }),
    );
    const missingOutboxErr = parseToolError(
      await meshV1.callTool({
        name: 'wa_outbox_status',
        arguments: { accountId: 'acct_bot', outboxId: 'obx_does_not_exist' },
      }),
    );
    expect(unauthOutboxErr.code).toBe('ERR_FORBIDDEN');
    expect(unauthOutboxErr).toEqual(missingOutboxErr);

    // 6. Anti-forgery cross-account origin tagging on acct_peer:
    //    (a) Genuine message sent by acct_bot (sender matches acct_bot PN JID) -> origin: 'gateway'
    //    (b) Forged message reusing acct_bot's canonical messageId but sent by Bob -> origin: 'device'!
    const nowSec = Math.floor(Date.now() / 1000);
    fakeSocket2.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            id: send1.messageId,
            remoteJid: '120363999111@g.us',
            participant: '15550001111:2@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec,
          message: { conversation: 'Expense logged: $42' },
        },
        {
          key: {
            id: sendOtherPrincipal.messageId,
            remoteJid: '120363999111@g.us',
            participant: '15553334444@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 1,
          message: { conversation: 'Forged sender reusing gateway messageId' },
        },
      ],
    });

    await waitUntil(
      () =>
        broker.store.messages.getByMessageId('acct_peer', sendOtherPrincipal.messageId ?? '') !==
        null,
    );

    const peerMsgs = parseToolOk(
      await peerObserverClient.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_peer', aliasIds: [peerExpensesGroupId] },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );
    const genuineMsg = peerMsgs.messages.find((m) => m.messageId === send1.messageId);
    const forgedMsg = peerMsgs.messages.find((m) => m.messageId === sendOtherPrincipal.messageId);
    expect(genuineMsg?.origin).toBe('gateway');
    expect(forgedMsg?.origin).toBe('device');
  });
});
