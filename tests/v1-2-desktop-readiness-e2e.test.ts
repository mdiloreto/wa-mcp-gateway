import { execFile } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  createBrokerDaemon,
  loadEgressHealthFromEnv,
  type BrokerDaemon,
} from '@wa-mcp-gateway/broker';
import {
  GATEWAY_CAPABILITIES,
  GATEWAY_V1_2_CAPABILITIES,
  MCP_TOOL_NAMES,
  MCP_TOOL_OUTPUT_SCHEMAS,
  PERSONAL_DEFAULT_MANDATE_RATE_LIMIT,
  type ErrorEnvelope,
} from '@wa-mcp-gateway/core-contracts';
import { createMcpHttpServer, type McpHttpServer } from '@wa-mcp-gateway/mcp-server';
import { OwnerSocketClient, runHostDoctor } from '@wa-mcp-gateway/owner-cli';
import {
  DEFAULT_PINNED_WA_VERSION,
  type BaileysSocketLike,
} from '@wa-mcp-gateway/transport-baileys';
import { startTransportWorker, type StartedTransportWorker } from '@wa-mcp-gateway/transport-worker';
import type {
  AnyMessageContent,
  BaileysEventMap,
  BinaryNode,
  GroupMetadata,
  MessageGenerationOptions,
  MessageRelayOptions,
  WAMessage,
  proto,
} from 'baileys';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const OWNER_CLI_BIN = fileURLToPath(new URL('../apps/owner-cli/dist/main.js', import.meta.url));
const DESKTOP_COMPOSE_PATH = path.join(REPO_ROOT, 'deploy', 'desktop', 'compose.desktop.yaml');

const OWNER_PASSPHRASE = 'v12-desktop-readiness-passphrase-2026!';
const SLOT_1_SECRET = '22223333444455556666777788889999aaaabbbbccccddddeeeeffff00001111';
const SLOT_2_SECRET = '22223333444455556666777788889999aaaabbbbccccddddeeeeffff00002222';
const ALLOWED_CONTROL_CENTER_ORIGIN = 'http://127.0.0.1:3000';

const VALID_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
  0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
]);

interface CreatedGroupCall {
  readonly subject: string;
  readonly participants: readonly string[];
}

interface FakeBaileysController {
  readonly socket: BaileysSocketLike;
  readonly relayed: { readonly jid: string; readonly options: MessageRelayOptions }[];
  readonly createdGroups: CreatedGroupCall[];
  emit<K extends keyof BaileysEventMap>(event: K, payload: BaileysEventMap[K]): void;
}

function createFakeBaileysSocket(
  selfPnJid: string,
  selfLidJid: string,
  groupJidSeed: string,
): FakeBaileysController {
  const emitter = new EventEmitter();
  const relayed: { readonly jid: string; readonly options: MessageRelayOptions }[] = [];
  const createdGroups: CreatedGroupCall[] = [];
  let groupCounter = 0;

  const controller: FakeBaileysController = {
    relayed,
    createdGroups,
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
      groupCreate: (subject: string, participants: string[]): Promise<GroupMetadata> => {
        groupCounter += 1;
        createdGroups.push({ subject, participants: [...participants] });
        const groupId = `${groupJidSeed}${String(groupCounter).padStart(4, '0')}@g.us`;
        return Promise.resolve({
          id: groupId,
          subject,
          creation: Math.floor(Date.now() / 1000),
          participants: participants.map((id) => ({ id, admin: null })),
        } as GroupMetadata);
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

async function runOwnerCli(
  transportArgs: readonly string[],
  commandArgs: readonly string[],
): Promise<CliExecResult> {
  const args = [...transportArgs, ...commandArgs];
  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [OWNER_CLI_BIN, ...args],
      {
        env: { PATH: process.env.PATH ?? '' },
        maxBuffer: 4 * 1024 * 1024,
      },
    );
    const json: unknown =
      commandArgs.includes('--json') && stdout.trim().length > 0
        ? JSON.parse(stdout.trim())
        : undefined;
    return { exitCode: 0, stdout, stderr, json };
  } catch (error) {
    const err = error as { code?: number; stdout?: string; stderr?: string };
    const stdout = typeof err.stdout === 'string' ? err.stdout : '';
    const stderr = typeof err.stderr === 'string' ? err.stderr : '';
    let json: unknown = undefined;
    if (commandArgs.includes('--json') && stdout.trim().length > 0) {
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

interface RawHttpResult {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly text: string;
  readonly body: unknown;
}

function rawLoopbackRequest(options: {
  readonly port: number;
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
  readonly reqPath: string;
  readonly headers?: Record<string, string>;
  readonly body?: unknown;
}): Promise<RawHttpResult> {
  const encoded =
    options.body !== undefined ? Buffer.from(JSON.stringify(options.body), 'utf8') : undefined;
  const reqHeaders: Record<string, string | number> = {
    ...(options.headers ?? {}),
  };
  if (encoded !== undefined) {
    reqHeaders['content-type'] = 'application/json; charset=utf-8';
    reqHeaders['content-length'] = encoded.byteLength;
  }

  return new Promise<RawHttpResult>((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: options.port,
        path: options.reqPath,
        method: options.method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let body: unknown = {};
          if (text.trim().length > 0) {
            try {
              body = JSON.parse(text);
            } catch {
              body = text;
            }
          }
          resolve({
            status: res.statusCode ?? 500,
            headers: res.headers,
            text,
            body,
          });
        });
      },
    );
    req.on('error', reject);
    if (encoded !== undefined) {
      req.write(encoded);
    }
    req.end();
  });
}

async function connectMcpClient(url: string, bearerToken: string): Promise<Client> {
  const client = new Client({ name: 'v1-2-desktop-e2e-client', version: '1.2.0' });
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

/**
 * Pure-Node Compose YAML parser with anchor/merge (`&anchor`, `<<: *anchor`) support
 * for static parity testing of `deploy/desktop/compose.desktop.yaml` without requiring Docker.
 */
function parseComposeYamlWithAnchors(yamlText: string): Record<string, unknown> {
  interface YamlLine {
    readonly line: number;
    readonly indent: number;
    readonly content: string;
  }

  function stripComment(raw: string): string {
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < raw.length; i += 1) {
      const ch = raw[i];
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
      } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || raw[i - 1] === ' ')) {
        return raw.slice(0, i);
      }
    }
    return raw;
  }

  function findColon(str: string): number {
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < str.length; i += 1) {
      const ch = str[i];
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === ':' && !inSingle && !inDouble) {
        if (i === str.length - 1 || str[i + 1] === ' ') {
          return i;
        }
      }
    }
    return -1;
  }

  const lines: YamlLine[] = [];
  const rawLines = yamlText.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i] ?? '';
    if (raw.includes('\t')) {
      throw new Error(`YAML line ${i + 1}: tabs are forbidden`);
    }
    const stripped = stripComment(raw);
    if (stripped.trim() === '' || stripped.trim() === '---') {
      continue;
    }
    lines.push({
      line: i + 1,
      indent: stripped.length - stripped.trimStart().length,
      content: stripped.trim(),
    });
  }

  const anchors = new Map<string, unknown>();
  let cursor = 0;

  function parseScalar(raw: string): unknown {
    const trimmed = raw.trim();
    if (trimmed.startsWith('*')) {
      const name = trimmed.slice(1).trim();
      if (!anchors.has(name)) {
        throw new Error(`Unknown YAML alias '*${name}'`);
      }
      return structuredClone(anchors.get(name));
    }
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      const inner = trimmed.slice(1, -1).trim();
      if (inner === '') return [];
      return inner.split(',').map((item) => parseScalar(item));
    }
    if (
      (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'"))
    ) {
      return trimmed.slice(1, -1);
    }
    if (trimmed === 'true') return true;
    if (trimmed === 'false') return false;
    if (trimmed === 'null' || trimmed === '~') return null;
    if (/^-?\d+$/.test(trimmed)) return Number.parseInt(trimmed, 10);
    if (/^-?\d+\.\d+$/.test(trimmed)) return Number.parseFloat(trimmed);
    return trimmed;
  }

  function parseFlowArray(startIndent: number): unknown[] {
    const parts: string[] = [];
    while (cursor < lines.length) {
      const tok = lines[cursor];
      if (tok === undefined) break;
      cursor += 1;
      parts.push(tok.content);
      if (tok.content.endsWith(']') && tok.indent >= startIndent) {
        break;
      }
    }
    const joined = parts.join(' ').trim();
    if (!joined.startsWith('[') || !joined.endsWith(']')) {
      throw new Error('Malformed multi-line flow array in YAML');
    }
    return [joined];
  }

  function parseBlock(minIndent: number): unknown {
    const tok = lines[cursor];
    if (tok === undefined) return null;
    if (tok.content === '[') {
      return parseFlowArray(tok.indent);
    }
    if (tok.content.startsWith('- ') || tok.content === '-') {
      return parseSequence(tok.indent);
    }
    return parseMapping(minIndent);
  }

  function parseSequence(seqIndent: number): unknown[] {
    const arr: unknown[] = [];
    while (cursor < lines.length) {
      const tok = lines[cursor];
      if (tok?.indent !== seqIndent) break;
      if (!tok.content.startsWith('- ') && tok.content !== '-') break;
      cursor += 1;
      const rest = tok.content === '-' ? '' : tok.content.slice(2).trim();
      if (rest === '') {
        const next = lines[cursor];
        arr.push(next !== undefined && next.indent > seqIndent ? parseBlock(next.indent) : null);
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent: number): Record<string, unknown> {
    const obj: Record<string, unknown> = {};
    while (cursor < lines.length) {
      const tok = lines[cursor];
      if (tok?.indent !== mapIndent) break;
      if (tok.content.startsWith('- ')) break;
      const colonIdx = findColon(tok.content);
      if (colonIdx === -1) {
        throw new Error(`YAML line ${tok.line}: expected 'key: value'`);
      }
      const key = tok.content.slice(0, colonIdx).trim();
      let valPart = tok.content.slice(colonIdx + 1).trim();
      cursor += 1;

      let anchorName: string | null = null;
      if (valPart.startsWith('&')) {
        const spaceIdx = valPart.indexOf(' ');
        if (spaceIdx === -1) {
          anchorName = valPart.slice(1).trim();
          valPart = '';
        } else {
          anchorName = valPart.slice(1, spaceIdx).trim();
          valPart = valPart.slice(spaceIdx + 1).trim();
        }
      }

      let value: unknown;
      if (valPart === '') {
        const next = lines[cursor];
        value = next !== undefined && next.indent > mapIndent ? parseBlock(next.indent) : null;
      } else {
        value = parseScalar(valPart);
      }

      if (anchorName !== null) {
        anchors.set(anchorName, structuredClone(value));
      }

      if (key === '<<' && typeof value === 'object' && value !== null && !Array.isArray(value)) {
        for (const [mk, mv] of Object.entries(value as Record<string, unknown>)) {
          if (!Object.prototype.hasOwnProperty.call(obj, mk)) {
            obj[mk] = structuredClone(mv);
          }
        }
      } else {
        obj[key] = value;
      }
    }
    return obj;
  }

  return parseMapping(0);
}

describe('V1.2 Public Desktop Readiness — Cross-Workspace E2E & Static Desktop Compose Parity', () => {
  let rootDir: string;
  let ownerSocketPath: string;
  let bootstrapSecretPath: string;
  let bridgePairingFilePath: string;

  let broker: BrokerDaemon;
  let bridgeUrl: string;
  let bridgePort: number;
  let mcpServer: McpHttpServer;
  let mcpUrl: string;

  let worker1: StartedTransportWorker;
  let worker2: StartedTransportWorker;
  let fakeSocket1: FakeBaileysController;
  let fakeSocket2: FakeBaileysController;

  const mcpClients: Client[] = [];

  let fullAgentToken: string;
  let personalAgentTokenId: string;
  let createdGroupAliasId: string;
  let telecomAliasId: string;
  let personalDm1AliasId: string;
  let personalDm2AliasId: string;

  beforeAll(async () => {
    rootDir = mkdtempSync(path.join(tmpdir(), 'wa-v12-desktop-e2e-'));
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
    bridgePairingFilePath = path.join(runDir, 'owner-bridge-pairing-secret');

    broker = createBrokerDaemon({
      dbPath: path.join(dataDir, 'broker.db'),
      blobsDir,
      backupsDir,
      ownerSocketPath,
      bootstrapSecretFilePath: bootstrapSecretPath,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      ownerHttpBridge: {
        enabled: true,
        host: '127.0.0.1',
        port: 0,
        allowedOrigins: [ALLOWED_CONTROL_CENTER_ORIGIN],
        pairingSecretFilePath: bridgePairingFilePath,
        pairingSecretTtlMs: 300_000,
        sessionTtlMs: 300_000,
      },
      dispatchPollIntervalMs: 60_000,
      gcIntervalMs: 60_000,
      logLevel: 'silent',
      slots: [
        { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: SLOT_1_SECRET },
        { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: SLOT_2_SECRET },
      ],
    });
    await broker.start();

    if (broker.ownerHttpBridge === null) {
      throw new Error('Expected OwnerHttpBridge to be initialized');
    }
    const bridgeAddr = broker.ownerHttpBridge.getAddress();
    bridgeUrl = bridgeAddr.baseUrl;
    bridgePort = bridgeAddr.port;

    const slot1Endpoint = broker.slotRpc.getSlotEndpoint('slot-1');
    const slot2Endpoint = broker.slotRpc.getSlotEndpoint('slot-2');
    if (slot1Endpoint === null || slot2Endpoint === null) {
      throw new Error('Expected slot-1 and slot-2 endpoints');
    }

    fakeSocket1 = createFakeBaileysSocket(
      '15550001111@s.whatsapp.net',
      '9988776655@lid',
      '12036300000000',
    );
    fakeSocket2 = createFakeBaileysSocket(
      '15550002222@s.whatsapp.net',
      '4433221100@lid',
      '12036300000099',
    );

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

  it('provisions bot & personal accounts, advertises all 11 V1.1+V1.2 gatewayCapabilities and account.role while locking MCP tools/list to 12 tools', async () => {
    const sockArgs = ['--socket', ownerSocketPath];

    const initRes = await runOwnerCli(sockArgs, [
      'init',
      '--secret-file',
      bootstrapSecretPath,
      '--type',
      'passphrase',
      '--label',
      'v12-e2e-passphrase',
      '--passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(initRes.exitCode).toBe(0);

    // Add bot account (default role: bot) and personal account (--role personal)
    const addBot = await runOwnerCli(sockArgs, [
      'account',
      'add',
      '--id',
      'acct_bot',
      '--name',
      'Assistant Bot',
      '--slot',
      'slot-1',
      '--json',
    ]);
    expect(addBot.exitCode).toBe(0);
    expect((addBot.json as { account: { role: string } }).account.role).toBe('bot');

    const addPersonal = await runOwnerCli(sockArgs, [
      'account',
      'add',
      '--id',
      'acct_personal',
      '--name',
      'Personal Phone',
      '--role',
      'personal',
      '--slot',
      'slot-2',
      '--json',
    ]);
    expect(addPersonal.exitCode).toBe(0);
    expect((addPersonal.json as { account: { role: string } }).account.role).toBe('personal');

    broker.store.accounts.update('acct_bot', {
      status: 'connected',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '9988776655@lid',
    });
    broker.store.accounts.update('acct_personal', {
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      lidJid: '4433221100@lid',
    });

    await broker.slotRpc.connect('slot-1', 'acct_bot');
    await broker.slotRpc.connect('slot-2', 'acct_personal');
    fakeSocket1.emit('connection.update', { connection: 'open' });
    fakeSocket2.emit('connection.update', { connection: 'open' });

    // Issue a full-scope Agent Plane token covering all 8 scopes across both accounts
    const tokRes = await runOwnerCli(sockArgs, [
      'token',
      'issue',
      '--name',
      'desktop-agent-full',
      '--account',
      'acct_bot,acct_personal',
      '--scope',
      'read,mandates:read,send:text,send:media,send:menu,media:stage,media:download,outbox:cancel',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(tokRes.exitCode).toBe(0);
    const tokJson = tokRes.json as { token: string; record: { id: string } };
    fullAgentToken = tokJson.token;
    personalAgentTokenId = tokJson.record.id;

    // Connect MCP client and verify tools/list is locked to EXACTLY 12 tools
    const client = await connectMcpClient(mcpUrl, fullAgentToken);
    mcpClients.push(client);

    const listed = await client.listTools();
    const toolNames = listed.tools.map((t) => t.name).sort();
    expect(toolNames).toHaveLength(12);
    expect(toolNames).toEqual([...MCP_TOOL_NAMES].sort());
    expect(toolNames).not.toContain('wa_group_create');
    expect(toolNames).not.toContain('wa_chats_list');

    // Verify wa_accounts_list advertises all GATEWAY_CAPABILITIES (V1.1 + V1.2 + V1.3) + account.role
    const accountsOut = parseToolOk(
      await client.callTool({ name: 'wa_accounts_list', arguments: {} }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_accounts_list,
    );
    expect(accountsOut.gatewayCapabilities).toHaveLength(GATEWAY_CAPABILITIES.length);
    expect(accountsOut.gatewayCapabilities).toEqual([...GATEWAY_CAPABILITIES]);
    for (const v12Flag of GATEWAY_V1_2_CAPABILITIES) {
      expect(accountsOut.gatewayCapabilities).toContain(v12Flag);
    }

    const botSummary = accountsOut.accounts.find((a) => a.id === 'acct_bot');
    const personalSummary = accountsOut.accounts.find((a) => a.id === 'acct_personal');
    expect(botSummary?.role).toBe('bot');
    expect(personalSummary?.role).toBe('personal');
    expect(JSON.stringify(accountsOut)).not.toContain('@s.whatsapp.net');
    expect(JSON.stringify(accountsOut)).not.toContain('@lid');
  }, 30_000);

  it('enforces step-up on wa-owner group create, atomically registers group alias + known_chats + audit, and keeps wa-owner chats list owner-only & self-chat-free', async () => {
    const sockArgs = ['--socket', ownerSocketPath];

    // 1. Missing step-up on `wa-owner group create` fails closed with ERR_STEP_UP_REQUIRED
    const noStepUp = await runOwnerCli(sockArgs, [
      'group',
      'create',
      '--account',
      'acct_bot',
      '--subject',
      'Household Savings',
      '--participants',
      '+15550101001,+15550101002',
      '--alias',
      'alias_savings_group',
      '--json',
    ]);
    expect(noStepUp.exitCode).not.toBe(0);
    expect((noStepUp.json as { error: ErrorEnvelope }).error.code).toBe('ERR_STEP_UP_REQUIRED');
    expect(fakeSocket1.createdGroups).toHaveLength(0);

    // 2. Step-up-verified `wa-owner group create` invokes transport RPC and atomically registers alias + known_chats + audit
    const created = await runOwnerCli(sockArgs, [
      'group',
      'create',
      '--account',
      'acct_bot',
      '--subject',
      'Household Savings',
      '--participants',
      '+15550101001,+15550101002',
      '--alias',
      'alias_savings_group',
      '--display-name',
      'Household Savings',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(created.exitCode).toBe(0);
    const createdBody = created.json as {
      group: { groupJid: string; subject: string; participantJids: string[] };
      alias: { id: string; alias: string; type: string; jid: string };
    };
    expect(createdBody.group.groupJid).toMatch(/@g\.us$/);
    expect(createdBody.group.subject).toBe('Household Savings');
    expect(createdBody.group.participantJids).toEqual([
      '15550101001@s.whatsapp.net',
      '15550101002@s.whatsapp.net',
    ]);
    expect(createdBody.alias.alias).toBe('alias_savings_group');
    expect(createdBody.alias.type).toBe('group');
    expect(createdBody.alias.jid).toBe(createdBody.group.groupJid);
    createdGroupAliasId = createdBody.alias.id;

    expect(fakeSocket1.createdGroups).toHaveLength(1);
    expect(fakeSocket1.createdGroups[0]).toEqual({
      subject: 'Household Savings',
      participants: ['15550101001@s.whatsapp.net', '15550101002@s.whatsapp.net'],
    });

    const groupAudits = broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'group_created',
    });
    expect(groupAudits).toHaveLength(1);
    expect(groupAudits[0]?.aliasId).toBe(createdGroupAliasId);
    expect(groupAudits[0]?.metadata).toMatchObject({
      alias: 'alias_savings_group',
      groupJid: createdBody.group.groupJid,
      participantCount: 2,
      allowlisted: true,
    });

    // 3. Emit synced known chats from transport including regular DM + self-chat PN & LID (which MUST be excluded!)
    fakeSocket1.emit('chats.upsert', [
      {
        id: '15550109999@s.whatsapp.net',
        name: 'Telecom Bot',
        conversationTimestamp: Math.floor(Date.now() / 1000),
      },
      {
        id: '15550001111@s.whatsapp.net',
        name: 'Self PN Chat',
        conversationTimestamp: Math.floor(Date.now() / 1000),
      },
      {
        id: '9988776655@lid',
        name: 'Self LID Chat',
        conversationTimestamp: Math.floor(Date.now() / 1000),
      },
    ]);

    await waitUntil(() =>
      broker.store.knownChats
        .listByAccount('acct_bot')
        .some((c) => c.jid === '15550109999@s.whatsapp.net'),
    );

    const chatsRes = await runOwnerCli(sockArgs, [
      'chats',
      'list',
      '--account',
      'acct_bot',
      '--json',
    ]);
    expect(chatsRes.exitCode).toBe(0);
    const chatsBody = chatsRes.json as {
      accountId: string;
      chats: { jid: string; type: string; displayName: string; registeredAliasId: string | null }[];
    };
    const groupEntry = chatsBody.chats.find((c) => c.jid === createdBody.group.groupJid);
    const telecomEntry = chatsBody.chats.find((c) => c.jid === '15550109999@s.whatsapp.net');
    expect(groupEntry?.type).toBe('group');
    expect(groupEntry?.registeredAliasId).toBe(createdGroupAliasId);
    expect(telecomEntry?.type).toBe('dm');
    expect(telecomEntry?.registeredAliasId).toBeNull();
    expect(telecomEntry?.displayName).toBe('Telecom Bot');
    // Self-chat PN and LID MUST be excluded
    expect(chatsBody.chats.some((c) => c.jid === '15550001111@s.whatsapp.net')).toBe(false);
    expect(chatsBody.chats.some((c) => c.jid === '9988776655@lid')).toBe(false);

    // 4. Agent Plane exposes NO known-chat endpoint and ZERO raw JIDs
    const brokerAddr = broker.agentHttp.getAddress();
    for (const forbiddenPath of [
      '/v1/chats?accountId=acct_bot',
      '/v1/accounts/acct_bot/chats',
      '/owner/accounts/acct_bot/chats',
    ]) {
      const denied = await fetch(`${brokerAddr.baseUrl}${forbiddenPath}`, {
        headers: { authorization: `Bearer ${fullAgentToken}` },
      });
      expect(denied.status).toBe(404);
      const bodyText = await denied.text();
      expect(bodyText).not.toContain('15550109999');
      expect(bodyText).not.toContain('@g.us');
    }

    const client = await connectMcpClient(mcpUrl, fullAgentToken);
    mcpClients.push(client);
    const agentAliases = parseToolOk(
      await client.callTool({ name: 'wa_aliases_list', arguments: { accountId: 'acct_bot' } }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_aliases_list,
    );
    expect(agentAliases.aliases.some((a) => a.id === createdGroupAliasId)).toBe(true);
    expect(JSON.stringify(agentAliases)).not.toContain('@g.us');
    expect(JSON.stringify(agentAliases)).not.toContain('@s.whatsapp.net');
  });

  it('enforces personal-account mandate guardrails (single-alias default, default 5/3600 rolling limit, step-up overrides, risk warnings in response & audit)', async () => {
    const sockArgs = ['--socket', ownerSocketPath];

    // Add two DM aliases on acct_personal
    const dm1Res = await runOwnerCli(sockArgs, [
      'alias',
      'add',
      '--account',
      'acct_personal',
      '--alias',
      'personal_dm_1',
      '--type',
      'dm',
      '--name',
      'Contact One',
      '--jid',
      '15550102001@s.whatsapp.net',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(dm1Res.exitCode).toBe(0);
    personalDm1AliasId = (dm1Res.json as { alias: { id: string } }).alias.id;

    const dm2Res = await runOwnerCli(sockArgs, [
      'alias',
      'add',
      '--account',
      'acct_personal',
      '--alias',
      'personal_dm_2',
      '--type',
      'dm',
      '--name',
      'Contact Two',
      '--jid',
      '15550102002@s.whatsapp.net',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(dm2Res.exitCode).toBe(0);
    personalDm2AliasId = (dm2Res.json as { alias: { id: string } }).alias.id;

    const expiresIso = new Date(Date.now() + 10 * 86_400_000).toISOString();

    // 1. Multi-alias mandate on personal account without override fails with ERR_VALIDATION
    const multiDenied = await runOwnerCli(sockArgs, [
      'mandate',
      'create',
      '--account',
      'acct_personal',
      '--tokens',
      personalAgentTokenId,
      '--aliases',
      `${personalDm1AliasId},${personalDm2AliasId}`,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      expiresIso,
      '--approval-mode',
      'required',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(multiDenied.exitCode).not.toBe(0);
    expect((multiDenied.json as { error: ErrorEnvelope }).error.code).toBe('ERR_VALIDATION');

    // 2. Single-alias mandate omitting rate limit applies default 5/3600 + returns & audits risk warnings
    const singleCreated = await runOwnerCli(sockArgs, [
      'mandate',
      'create',
      '--account',
      'acct_personal',
      '--tokens',
      personalAgentTokenId,
      '--aliases',
      personalDm1AliasId,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      expiresIso,
      '--approval-mode',
      'required',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(singleCreated.exitCode).toBe(0);
    const singleBody = singleCreated.json as {
      mandate: {
        id: string;
        rateLimit: { count: number; periodSeconds: number } | null;
      };
      warnings: string[];
    };
    expect(singleBody.mandate.rateLimit).toEqual(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT);
    expect(singleBody.warnings.length).toBeGreaterThanOrEqual(1);
    expect(singleCreated.stderr).toContain('Warning');

    const createAudits = broker.store.audit.list({
      accountId: 'acct_personal',
      eventType: 'mandate_created',
    });
    expect(createAudits.length).toBeGreaterThanOrEqual(1);
    const latestCreateAudit = createAudits[createAudits.length - 1];
    expect(latestCreateAudit?.metadata.accountRole).toBe('personal');
    expect(Array.isArray(latestCreateAudit?.metadata.warnings)).toBe(true);
    expect((latestCreateAudit?.metadata.warnings as string[]).length).toBeGreaterThanOrEqual(1);

    // 3. Renew with --clear-rate-limit without --allow-unthrottled-personal fails closed
    const renewedIso = new Date(Date.now() + 20 * 86_400_000).toISOString();
    const clearDenied = await runOwnerCli(sockArgs, [
      'mandate',
      'renew',
      '--id',
      singleBody.mandate.id,
      '--expires',
      renewedIso,
      '--clear-rate-limit',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(clearDenied.exitCode).not.toBe(0);
    expect((clearDenied.json as { error: ErrorEnvelope }).error.code).toBe('ERR_VALIDATION');

    // 4. Renew WITH --allow-unthrottled-personal succeeds under step-up and records risk warnings
    const clearAllowed = await runOwnerCli(sockArgs, [
      'mandate',
      'renew',
      '--id',
      singleBody.mandate.id,
      '--expires',
      renewedIso,
      '--clear-rate-limit',
      '--allow-unthrottled-personal',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(clearAllowed.exitCode).toBe(0);
    const clearAllowedBody = clearAllowed.json as {
      mandate: { id: string; rateLimit: unknown };
      warnings: string[];
    };
    expect(clearAllowedBody.mandate.rateLimit).toBeNull();
    expect(clearAllowedBody.warnings.some((w) => w.includes('unthrottled'))).toBe(true);

    // 5. Multi-alias + auto-approval WITH --allow-multi-alias-personal succeeds with elevated risk warnings
    const multiAllowed = await runOwnerCli(sockArgs, [
      'mandate',
      'create',
      '--account',
      'acct_personal',
      '--tokens',
      personalAgentTokenId,
      '--aliases',
      `${personalDm1AliasId},${personalDm2AliasId}`,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      expiresIso,
      '--approval-mode',
      'auto',
      '--allow-multi-alias-personal',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(multiAllowed.exitCode).toBe(0);
    const multiAllowedBody = multiAllowed.json as {
      warnings: string[];
    };
    const warnCodes = multiAllowedBody.warnings;
    expect(warnCodes.some((c) => c.includes('multi_alias'))).toBe(true);
    expect(warnCodes.some((c) => c.includes('auto'))).toBe(true);
  });

  it('extracts buttons, list, and native_flow menuOptions end-to-end with untrusted: true and zero raw JIDs, and fails unsupported wa_menu_reply with ERR_UNSUPPORTED_OPERATION + fallback: wa_send_text', async () => {
    const sockArgs = ['--socket', ownerSocketPath];

    // Register alias for Telecom Bot & enable mandate-scoped auto send:menu + send:text
    const addTelecom = await runOwnerCli(sockArgs, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'alias_telecom_bot',
      '--type',
      'dm',
      '--name',
      'Telecom Bot',
      '--jid',
      '15550109999@s.whatsapp.net',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(addTelecom.exitCode).toBe(0);
    telecomAliasId = (addTelecom.json as { alias: { id: string } }).alias.id;

    const setPolicy = await runOwnerCli(sockArgs, [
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
    expect(setPolicy.exitCode).toBe(0);

    const mandateRes = await runOwnerCli(sockArgs, [
      'mandate',
      'create',
      '--account',
      'acct_bot',
      '--tokens',
      personalAgentTokenId,
      '--aliases',
      telecomAliasId,
      '--actions',
      'send:menu,send:text',
      '--budget',
      '5',
      '--expires',
      new Date(Date.now() + 7 * 86_400_000).toISOString(),
      '--approval-mode',
      'auto',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(mandateRes.exitCode).toBe(0);
    const menuMandateId = (mandateRes.json as { mandate: { id: string } }).mandate.id;

    // Emit 3 interactive menu messages (buttons, list, native_flow) + 1 non-replyable cta_url interactive message
    const nowSec = Math.floor(Date.now() / 1000);
    fakeSocket1.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: {
            id: 'msg-menu-buttons-1',
            remoteJid: '15550109999@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec,
          message: {
            buttonsMessage: {
              contentText: 'Choose an action',
              buttons: [
                {
                  buttonId: 'btn_yes',
                  buttonText: { displayText: 'Confirm\u202E\u200B Now' },
                },
                {
                  buttonId: 'btn_no',
                  buttonText: { displayText: 'Cancel' },
                },
              ],
            },
          },
        },
        {
          key: {
            id: 'msg-menu-list-2',
            remoteJid: '15550109999@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 1,
          message: {
            listMessage: {
              description: 'Select plan',
              sections: [
                {
                  title: 'Plans',
                  rows: [
                    {
                      rowId: 'row_basic',
                      title: 'Basic Plan',
                      description: '10 GB monthly\u200D',
                    },
                    {
                      rowId: 'row_pro',
                      title: 'Pro Plan',
                      description: '50 GB monthly',
                    },
                  ],
                },
              ],
            },
          },
        },
        {
          key: {
            id: 'msg-menu-native-3',
            remoteJid: '15550109999@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 2,
          message: {
            interactiveMessage: {
              body: { text: 'Account options' },
              nativeFlowMessage: {
                messageParamsJson: JSON.stringify({ expires_at: '2026-12-31T00:00:00Z' }),
                buttons: [
                  {
                    name: 'quick_reply',
                    buttonParamsJson: JSON.stringify({
                      id: 'opt_balance',
                      display_text: 'Check Balance\u202E',
                      description: 'View current plan',
                    }),
                  },
                ],
              },
            },
          },
        },
        {
          key: {
            id: 'msg-menu-unsupported-4',
            remoteJid: '15550109999@s.whatsapp.net',
            fromMe: false,
          },
          messageTimestamp: nowSec + 3,
          message: {
            interactiveMessage: {
              body: { text: 'External link only' },
              nativeFlowMessage: {
                buttons: [
                  {
                    name: 'cta_url',
                    buttonParamsJson: JSON.stringify({
                      display_text: 'Open Portal',
                      url: 'https://example.com',
                    }),
                  },
                ],
              },
            },
          },
        },
      ],
    });

    await waitUntil(
      () => broker.store.messages.getByMessageId('acct_bot', 'msg-menu-unsupported-4') !== null,
    );

    const client = await connectMcpClient(mcpUrl, fullAgentToken);
    mcpClients.push(client);

    const listOut = parseToolOk(
      await client.callTool({
        name: 'wa_messages_list',
        arguments: { accountId: 'acct_bot', aliasId: telecomAliasId },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_messages_list,
    );

    expect(JSON.stringify(listOut)).not.toContain('15550109999@s.whatsapp.net');
    expect(JSON.stringify(listOut)).not.toContain('\u202E');
    expect(JSON.stringify(listOut)).not.toContain('\u200B');

    const buttonsMsg = listOut.messages.find((m) => m.messageId === 'msg-menu-buttons-1');
    expect(buttonsMsg?.menuOptions).toEqual({
      untrusted: true,
      menuKind: 'buttons',
      truncated: false,
      options: [
        {
          id: 'btn_yes',
          label: { untrusted: true, value: 'Confirm Now', truncated: false },
        },
        {
          id: 'btn_no',
          label: { untrusted: true, value: 'Cancel', truncated: false },
        },
      ],
    });

    const listMsg = listOut.messages.find((m) => m.messageId === 'msg-menu-list-2');
    expect(listMsg?.menuOptions).toEqual({
      untrusted: true,
      menuKind: 'list',
      truncated: false,
      options: [
        {
          id: 'row_basic',
          label: { untrusted: true, value: 'Basic Plan', truncated: false },
          description: { untrusted: true, value: '10 GB monthly', truncated: false },
        },
        {
          id: 'row_pro',
          label: { untrusted: true, value: 'Pro Plan', truncated: false },
          description: { untrusted: true, value: '50 GB monthly', truncated: false },
        },
      ],
    });

    const nativeMsg = listOut.messages.find((m) => m.messageId === 'msg-menu-native-3');
    expect(nativeMsg?.menuOptions).toEqual({
      untrusted: true,
      menuKind: 'native_flow',
      truncated: false,
      expiresAtHint: '2026-12-31T00:00:00Z',
      options: [
        {
          id: 'opt_balance',
          label: { untrusted: true, value: 'Check Balance', truncated: false },
          description: { untrusted: true, value: 'View current plan', truncated: false },
        },
      ],
    });

    // Unsupported wa_menu_reply -> failed_prewrite with ERR_UNSUPPORTED_OPERATION + fallback: 'wa_send_text' + zero silent sendText + budget refunded
    const relayedBefore = fakeSocket1.relayed.length;
    const menuReplyOut = parseToolOk(
      await client.callTool({
        name: 'wa_menu_reply',
        arguments: {
          accountId: 'acct_bot',
          aliasId: telecomAliasId,
          targetMessageId: 'msg-menu-unsupported-4',
          selectedOptionId: 'opt_open',
          selectedText: 'Open Portal',
          idempotencyKey: 'v12-menu-fallback-1',
          mandateId: menuMandateId,
        },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_menu_reply,
    );
    expect(menuReplyOut.status).toBe('queued');

    await broker.core.dispatchQueuedOutbox();
    await waitUntil(
      () => broker.store.outbox.getById(menuReplyOut.outboxId)?.status === 'failed_prewrite',
    );

    const outboxStatus = parseToolOk(
      await client.callTool({
        name: 'wa_outbox_status',
        arguments: { accountId: 'acct_bot', outboxId: menuReplyOut.outboxId },
      }),
      MCP_TOOL_OUTPUT_SCHEMAS.wa_outbox_status,
    );
    expect(outboxStatus.item.status).toBe('failed_prewrite');
    expect(outboxStatus.item.errorCode).toBe('ERR_UNSUPPORTED_OPERATION');

    // No silent downgrade to sendText and full budget refund
    expect(fakeSocket1.relayed.length).toBe(relayedBefore);
    expect(broker.store.mandates.getById(menuMandateId)?.budgetRemaining).toBe(5);

    const failedAudits = broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'outbox_failed_prewrite',
    });
    expect(failedAudits.some((a) => a.metadata.fallback === 'wa_send_text' && a.metadata.errorCode === 'ERR_UNSUPPORTED_OPERATION')).toBe(true);
  });

  it('enforces OwnerHttpBridge security (Host 403, Origin 403, Agent token 401), allows paired wa-owner --bridge-url step-up flows, and runs wa-owner doctor --profile desktop vs hardened', async () => {
    const pairingSecret = readFileSync(bridgePairingFilePath, 'utf8').trim();
    expect(pairingSecret.startsWith('obp_')).toBe(true);

    // 1. Pair with allowlisted local Control Center origin -> receive short-lived obs_* session secret
    const pairRes = await rawLoopbackRequest({
      port: bridgePort,
      method: 'POST',
      reqPath: '/owner-bridge/pair',
      headers: {
        host: `127.0.0.1:${bridgePort}`,
        origin: ALLOWED_CONTROL_CENTER_ORIGIN,
      },
      body: { pairingSecret },
    });
    expect(pairRes.status).toBe(200);
    expect(pairRes.headers['access-control-allow-origin']).toBe(ALLOWED_CONTROL_CENTER_ORIGIN);
    const sessionSecret = (pairRes.body as { sessionSecret: string }).sessionSecret;
    expect(sessionSecret.startsWith('obs_')).toBe(true);

    // 2. Non-loopback Host header -> HTTP 403 even with valid session secret
    const badHost = await rawLoopbackRequest({
      port: bridgePort,
      method: 'GET',
      reqPath: '/owner/health',
      headers: {
        host: `attacker.example:${bridgePort}`,
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(badHost.status).toBe(403);

    // 3. Disallowed Origin header -> HTTP 403 even with valid session secret
    const badOrigin = await rawLoopbackRequest({
      port: bridgePort,
      method: 'GET',
      reqPath: '/owner/health',
      headers: {
        host: `127.0.0.1:${bridgePort}`,
        origin: 'https://evil.example',
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(badOrigin.status).toBe(403);

    // 4. Agent Plane capability token (wag_*) -> HTTP 401 ERR_UNAUTHORIZED
    const agentTokenRejected = await rawLoopbackRequest({
      port: bridgePort,
      method: 'GET',
      reqPath: '/owner/health',
      headers: {
        host: `127.0.0.1:${bridgePort}`,
        authorization: `Bearer ${fullAgentToken}`,
      },
    });
    expect(agentTokenRejected.status).toBe(401);
    expect((agentTokenRejected.body as ErrorEnvelope).code).toBe('ERR_UNAUTHORIZED');

    // 5. Paired OwnerSocketClient & real `wa-owner --bridge-url` CLI drive Owner workflows with step-up enforcement
    const bridgeClient = new OwnerSocketClient({
      bridgeUrl,
      bridgeSecret: sessionSecret,
    });
    const health = await bridgeClient.get<{ status: string; stepUpEnrolled: boolean }>('/owner/health');
    expect(health.status).toBe('ok');
    expect(health.stepUpEnrolled).toBe(true);

    const bridgeArgs = ['--bridge-url', bridgeUrl, '--bridge-secret', sessionSecret];

    const bridgeChats = await runOwnerCli(bridgeArgs, [
      'chats',
      'list',
      '--account',
      'acct_bot',
      '--json',
    ]);
    expect(bridgeChats.exitCode).toBe(0);
    expect(
      (bridgeChats.json as { chats: { jid: string }[] }).chats.some(
        (c) => c.jid === '15550109999@s.whatsapp.net',
      ),
    ).toBe(true);

    // Sensitive mutation over bridge without step-up -> ERR_STEP_UP_REQUIRED
    const bridgeNoStepUp = await runOwnerCli(bridgeArgs, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'bridge_contact',
      '--type',
      'dm',
      '--name',
      'Bridge Contact',
      '--jid',
      '15550103333@s.whatsapp.net',
      '--allowlisted',
      'true',
      '--json',
    ]);
    expect(bridgeNoStepUp.exitCode).not.toBe(0);
    expect((bridgeNoStepUp.json as { error: ErrorEnvelope }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    // Sensitive mutation over bridge WITH step-up -> succeeds
    const bridgeWithStepUp = await runOwnerCli(bridgeArgs, [
      'alias',
      'add',
      '--account',
      'acct_bot',
      '--alias',
      'bridge_contact',
      '--type',
      'dm',
      '--name',
      'Bridge Contact',
      '--jid',
      '15550103333@s.whatsapp.net',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      OWNER_PASSPHRASE,
      '--json',
    ]);
    expect(bridgeWithStepUp.exitCode).toBe(0);
    expect((bridgeWithStepUp.json as { alias: { alias: string } }).alias.alias).toBe('bridge_contact');

    // 6. `wa-owner doctor --profile desktop --json` over bridge passes with explicit tradeoff warnings
    const desktopDoctor = await runOwnerCli(bridgeArgs, [
      'doctor',
      '--profile',
      'desktop',
      '--json',
    ]);
    expect(desktopDoctor.exitCode).toBe(0);
    const desktopReport = desktopDoctor.json as {
      status: string;
      profile: string;
      checks: { id: string; status: string }[];
      warnings: { code: string; message: string }[];
    };
    expect(desktopReport.status).toBe('ok');
    expect(desktopReport.profile).toBe('desktop');
    expect(desktopReport.checks.every((c) => c.status === 'pass')).toBe(true);
    expect(desktopReport.warnings.map((w) => w.code)).toEqual(
      expect.arrayContaining(['shared_desktop_os_user', 'ptrace_scope_unverified_on_desktop']),
    );

    // 7. `--profile hardened` keeps fail-hard Linux host-isolation checks completely intact
    const hardenedReport = await runHostDoctor({
      profile: 'hardened',
      platform: 'linux',
      agentUser: 'shared-desktop-user',
      socketPath: ownerSocketPath,
      probes: {
        getOwnerUid: () => 1000,
        resolveUserUid: () => 1000, // Same UID as owner -> MUST fail hard in hardened profile!
        getUserGroups: () => ['users'],
        statSocket: () => ({ exists: true, isSocket: true, mode: 0o600, uid: 1000 }),
        canAgentConnectOwnerSocket: () => true,
        readPtraceScope: () => 0, // Weak ptrace_scope -> MUST fail hard in hardened profile!
        canAgentAccessDockerOrSbx: () => ({ hasDocker: false, hasSbx: false }),
        queryBrokerHealth: () =>
          Promise.resolve({
            status: 'ok',
            stepUpEnrolled: true,
            sqlite: {
              dbPath: '/var/lib/wa-gateway/data/broker.db',
              fstype: 'ext4',
              mountPoint: '/var/lib/wa-gateway/data',
              mountSafe: true,
              journalMode: 'wal',
              synchronous: 2,
              foreignKeys: 1,
            },
            slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 9101, online: true, accountId: 'acct_bot' }],
          }),
      },
    });
    expect(hardenedReport.status).toBe('fail');
    expect(hardenedReport.profile).toBe('hardened');
    expect(hardenedReport.checks.find((c) => c.id === 'agent_user_separation')?.status).toBe(
      'fail',
    );
    expect(hardenedReport.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe('fail');
  });

  it('passes real wa-owner doctor --profile desktop --json on exact compose.desktop.yaml --profile slot-1 broker health shape (0.0.0.0 slots, slot-1 online & bound, slot-2..3 unbound & offline, BROKER_EGRESS_ISOLATED=true) and fails hard on negative invariants', async () => {
    const slot3Secret = '22223333444455556666777788889999aaaabbbbccccddddeeeeffff00003333';
    const desktopRoot = mkdtempSync(path.join(tmpdir(), 'wa-v12-desktop-shape-'));
    const dataDir = path.join(desktopRoot, 'data');
    const blobsDir = path.join(desktopRoot, 'blobs');
    const backupsDir = path.join(desktopRoot, 'backups');
    const runDir = path.join(desktopRoot, 'run');
    const authDir1 = path.join(desktopRoot, 'auth-slot-1');
    for (const dir of [dataDir, blobsDir, backupsDir, runDir, authDir1]) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    const desktopPairingSecret = 'obp_111122223333444455556666777788889999aaaabbbbccccddddeeeeffff';
    const egress = loadEgressHealthFromEnv({ BROKER_EGRESS_ISOLATED: 'true' });
    expect(egress?.isolated).toBe(true);

    const desktopBroker = createBrokerDaemon({
      dbPath: path.join(dataDir, 'broker.db'),
      blobsDir,
      backupsDir,
      ownerSocketPath: path.join(runDir, 'owner.sock'),
      bootstrapSecretFilePath: path.join(runDir, 'bootstrap-secret'),
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      ownerHttpBridge: {
        enabled: true,
        host: '127.0.0.1',
        port: 0,
        pairingSecret: desktopPairingSecret,
      },
      egress,
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
      slots: [
        { slotId: 'slot-1', host: '0.0.0.0', port: 0, secret: SLOT_1_SECRET },
        { slotId: 'slot-2', host: '0.0.0.0', port: 0, secret: SLOT_2_SECRET },
        { slotId: 'slot-3', host: '0.0.0.0', port: 0, secret: slot3Secret },
      ],
    });

    let desktopWorker1: StartedTransportWorker | null = null;
    try {
      await desktopBroker.start();
      const desktopBridgeAddr = desktopBroker.ownerHttpBridge?.getAddress() ?? null;
      if (desktopBridgeAddr === null) {
        throw new Error('Expected desktop OwnerHttpBridge address');
      }

      const paired = await new OwnerSocketClient({
        bridgeUrl: desktopBridgeAddr.baseUrl,
      }).pairWithBridge(desktopPairingSecret);
      const desktopBridgeArgs = [
        '--bridge-url',
        desktopBridgeAddr.baseUrl,
        '--bridge-secret',
        paired.sessionSecret,
      ];

      // Negative check 1: before any transport-worker connects, all 3 slots are offline -> MUST fail hard
      const allOfflineRes = await runOwnerCli(desktopBridgeArgs, [
        'doctor',
        '--profile',
        'desktop',
        '--json',
      ]);
      expect(allOfflineRes.exitCode).not.toBe(0);
      const allOfflineReport = allOfflineRes.json as {
        status: string;
        checks: { id: string; status: string }[];
      };
      expect(allOfflineReport.status).toBe('fail');
      expect(allOfflineReport.checks.find((c) => c.id === 'broker_slots_health')?.status).toBe(
        'fail',
      );

      // Connect ONLY slot-1 (matching `--profile slot-1`), bind acct_bot to slot-1, leave slot-2 & slot-3 unbound/offline
      const slot1Ep = desktopBroker.slotRpc.getSlotEndpoint('slot-1');
      if (slot1Ep === null) {
        throw new Error('Expected slot-1 endpoint');
      }
      const fakeSlot1Sock = createFakeBaileysSocket(
        '15550004444@s.whatsapp.net',
        '1122334455@lid',
        '12036300000044',
      );
      desktopWorker1 = await startTransportWorker(
        {
          slotId: 'slot-1',
          brokerHost: '127.0.0.1',
          brokerPort: slot1Ep.port,
          slotSecret: SLOT_1_SECRET,
          authDir: authDir1,
          proxyUrl: 'http://127.0.0.1:1',
          waVersion: DEFAULT_PINNED_WA_VERSION,
          handshakeTimeoutMs: 5_000,
          logLevel: 'silent',
        },
        {
          socketFactory: () => fakeSlot1Sock.socket,
          generateMessage: fakeGenerateMessage,
          downloadMediaStream: () => Promise.resolve(Readable.from([VALID_PNG_BYTES])),
        },
      );
      await waitUntil(() => desktopBroker.slotRpc.isSlotOnline('slot-1'));

      desktopBroker.core.ownerAddAccount({
        id: 'acct_bot',
        displayName: 'Desktop Bot',
        slotId: 'slot-1',
      });

      const liveHealth = desktopBroker.core.getHealth();
      expect(liveHealth.slots.map((s) => ({ slotId: s.slotId, host: s.host, online: s.online, accountId: s.accountId }))).toEqual([
        { slotId: 'slot-1', host: '0.0.0.0', online: true, accountId: 'acct_bot' },
        { slotId: 'slot-2', host: '0.0.0.0', online: false, accountId: null },
        { slotId: 'slot-3', host: '0.0.0.0', online: false, accountId: null },
      ]);
      expect(liveHealth.egress?.isolated).toBe(true);

      // Positive check: real `wa-owner doctor --profile desktop --json` exits 0 with tradeoff warnings
      const okRes = await runOwnerCli(desktopBridgeArgs, [
        'doctor',
        '--profile',
        'desktop',
        '--json',
      ]);
      expect(okRes.exitCode).toBe(0);
      const okReport = okRes.json as {
        status: string;
        profile: string;
        checks: { id: string; status: string; message: string }[];
        warnings: { code: string; message: string }[];
      };
      expect(okReport.status).toBe('ok');
      expect(okReport.profile).toBe('desktop');
      expect(okReport.checks.every((c) => c.status === 'pass')).toBe(true);
      expect(okReport.checks.find((c) => c.id === 'broker_slots_health')?.message).toContain(
        'slot-2, slot-3',
      );
      expect(okReport.checks.find((c) => c.id === 'egress_isolation')?.status).toBe('pass');
      expect(okReport.warnings.map((w) => w.code)).toEqual(
        expect.arrayContaining(['shared_desktop_os_user', 'ptrace_scope_unverified_on_desktop']),
      );

      // Negative check 2: bound slot goes offline -> MUST fail hard
      await desktopWorker1.stop();
      desktopWorker1 = null;
      await waitUntil(() => !desktopBroker.slotRpc.isSlotOnline('slot-1'));

      const boundOfflineRes = await runOwnerCli(desktopBridgeArgs, [
        'doctor',
        '--profile',
        'desktop',
        '--json',
      ]);
      expect(boundOfflineRes.exitCode).not.toBe(0);
      const boundOfflineReport = boundOfflineRes.json as {
        status: string;
        checks: { id: string; status: string }[];
      };
      expect(boundOfflineReport.status).toBe('fail');
      expect(boundOfflineReport.checks.find((c) => c.id === 'broker_slots_health')?.status).toBe(
        'fail',
      );

      // Negative check 3: egress.isolated=false fails hard even when slots are healthy
      const brokenEgressReport = await runHostDoctor({
        profile: 'desktop',
        probes: {
          queryBrokerHealth: () =>
            Promise.resolve({
              ...liveHealth,
              egress: { isolated: false, detail: 'BROKER_EGRESS_ISOLATED=false' },
            }),
        },
      });
      expect(brokenEgressReport.status).toBe('fail');
      expect(brokenEgressReport.checks.find((c) => c.id === 'egress_isolation')?.status).toBe(
        'fail',
      );
    } finally {
      if (desktopWorker1 !== null) {
        await desktopWorker1.stop();
      }
      await desktopBroker.stop();
      rmSync(desktopRoot, { recursive: true, force: true });
    }
  });

  it('validates static security & volume parity of deploy/desktop/compose.desktop.yaml', () => {
    const rawYaml = readFileSync(DESKTOP_COMPOSE_PATH, 'utf8');
    const nonCommentLines = rawYaml
      .split(/\r?\n/)
      .filter((line) => !line.trimStart().startsWith('#'))
      .join('\n');
    expect(nonCommentLines).not.toContain('docker.sock');

    const doc = parseComposeYamlWithAnchors(rawYaml);
    const services = doc.services as Record<string, Record<string, unknown>>;
    const volumes = doc.volumes as Record<string, unknown>;
    const networks = doc.networks as Record<string, Record<string, unknown>>;

    const expectedServices = [
      'broker',
      'owner-bridge',
      'egress-proxy',
      'mcp-server',
      'transport-slot-1',
      'transport-slot-2',
      'transport-slot-3',
    ];
    expect(Object.keys(services).sort()).toEqual([...expectedServices].sort());

    for (const [svcName, svc] of Object.entries(services)) {
      const userVal = typeof svc.user === 'string' ? svc.user : '';
      expect(userVal, `${svcName} must specify non-root user`).not.toBe('');
      expect(userVal).not.toMatch(/^(root|0|0:0)$/);
      expect(svc.read_only, `${svcName} must set read_only: true`).toBe(true);
      expect(svc.cap_drop, `${svcName} must drop ALL capabilities`).toEqual(['ALL']);
      expect(svc.security_opt, `${svcName} must set no-new-privileges:true`).toEqual([
        'no-new-privileges:true',
      ]);
      expect(svc.init, `${svcName} must set init: true`).toBe(true);

      const ports = (svc.ports as string[] | undefined) ?? [];
      for (const portSpec of ports) {
        expect(portSpec.startsWith('127.0.0.1:'), `${svcName} port must bind 127.0.0.1`).toBe(true);
      }
    }

    // Broker disables Owner HTTP Bridge by default, declares egress isolation, and uses ONLY Docker named volumes
    const brokerSvc = services.broker;
    expect(brokerSvc).toBeDefined();
    expect((brokerSvc?.environment as Record<string, unknown>).BROKER_OWNER_BRIDGE_ENABLED).toBe(
      'false',
    );
    expect((brokerSvc?.environment as Record<string, unknown>).BROKER_EGRESS_ISOLATED).toBe('true');
    expect(brokerSvc?.ports).toBeUndefined();
    expect(brokerSvc?.volumes).toEqual([
      'broker-data:/var/lib/wa-gateway/data',
      'broker-blobs:/var/lib/wa-gateway/blobs',
      'backups:/var/lib/wa-gateway/backups',
      'owner-runtime:/run/wa-gateway',
    ]);

    // owner-bridge is strictly opt-in behind profile `owner-bridge`, loopback-only, and mounts ONLY owner-runtime
    const bridgeSvc = services['owner-bridge'];
    expect(bridgeSvc?.profiles).toEqual(['owner-bridge']);
    const bridgeEnv = bridgeSvc?.environment as Record<string, unknown>;
    expect(bridgeEnv.BROKER_OWNER_BRIDGE_ENABLED).toBe('true');
    expect(bridgeEnv.BROKER_OWNER_BRIDGE_ALLOWED_ORIGINS).toBe(
      '${WA_OWNER_BRIDGE_ALLOWED_ORIGINS:-}',
    );
    expect(bridgeEnv.BROKER_OWNER_BRIDGE_PAIRING_TTL_MS).toBe(
      '${WA_OWNER_BRIDGE_PAIRING_TTL_MS:-900000}',
    );
    expect(bridgeEnv.BROKER_OWNER_BRIDGE_SESSION_TTL_MS).toBe(
      '${WA_OWNER_BRIDGE_SESSION_TTL_MS:-900000}',
    );
    expect(bridgeSvc?.ports).toEqual(['127.0.0.1:${WA_OWNER_BRIDGE_PORT:-8790}:8790']);
    expect(bridgeSvc?.volumes).toEqual(['owner-runtime:/run/wa-gateway']);

    // Transport slots enforce /tmp tmpfs >= 192m with noexec and named auth-slot-k volumes
    for (const slotIdx of [1, 2, 3]) {
      const slotSvc = services[`transport-slot-${slotIdx}`];
      const tmpfsList = (slotSvc?.tmpfs as string[] | undefined) ?? [];
      const tmpEntry = tmpfsList.find((t) => t.startsWith('/tmp:'));
      expect(tmpEntry).toBeDefined();
      expect(tmpEntry).toContain('size=192m');
      expect(tmpEntry).toContain('noexec');
      expect(slotSvc?.volumes).toEqual([`auth-slot-${slotIdx}:/var/lib/wa-gateway/auth`]);
    }

    // Named volumes declared for all persistent storage (zero host SQLite bind mounts)
    for (const volName of [
      'broker-data',
      'broker-blobs',
      'backups',
      'owner-runtime',
      'auth-slot-1',
      'auth-slot-2',
      'auth-slot-3',
    ]) {
      expect(Object.prototype.hasOwnProperty.call(volumes, volName)).toBe(true);
    }

    // Network isolation: enable_ipv6: false on ALL networks, egress-wan joined SOLELY by egress-proxy
    for (const [netName, netDef] of Object.entries(networks)) {
      expect(netDef.enable_ipv6, `${netName} must disable IPv6`).toBe(false);
    }
    for (const internalNet of [
      'broker-mcp',
      'rpc-slot-1',
      'rpc-slot-2',
      'rpc-slot-3',
      'egress-slot-1',
      'egress-slot-2',
      'egress-slot-3',
    ]) {
      expect(networks[internalNet]?.internal, `${internalNet} must be internal: true`).toBe(true);
    }

    const egressWanMembers = Object.entries(services)
      .filter(([, svc]) => ((svc.networks as string[] | undefined) ?? []).includes('egress-wan'))
      .map(([name]) => name);
    expect(egressWanMembers).toEqual(['egress-proxy']);
  });
});
