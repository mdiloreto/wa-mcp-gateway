import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { chmod, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createNetServer, type AddressInfo, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  RPC_BLOB_CHUNK_BYTES,
  RpcCommandResponseSchema,
  RpcFrameDecoder,
  RpcHandshakeResponseSchema,
  RpcPushEventSchema,
  encodeBlobChunkFrame,
  encodeControlFrame,
  verifyHandshakeHmac,
  type RpcCommandRequest,
  type RpcCommandResponse,
  type RpcPushEvent,
} from '@wa-mcp-gateway/core-contracts';
import {
  WAMessageStatus,
  proto,
  type AnyMessageContent,
  type BaileysEventMap,
  type BinaryNode,
  type MessageGenerationOptions,
  type MessageRelayOptions,
  type WAMessage,
} from 'baileys';
import { afterEach, describe, expect, it } from 'vitest';
import type { BaileysSocketLike } from '@wa-mcp-gateway/transport-baileys';
import {
  loadSlotSecretFromFile,
  loadWorkerConfigFromEnv,
  startTransportWorker,
  type StartedTransportWorker,
} from '../src/index.js';

interface FakeSocketCtrl {
  readonly socket: BaileysSocketLike;
  readonly groupCreateCalls: { subject: string; participants: string[] }[];
  readonly fetchMessageHistoryCalls: {
    count: number;
    key: { remoteJid?: string | null; id?: string | null; fromMe?: boolean | null };
    timestampMs: number;
  }[];
  emit<K extends keyof BaileysEventMap>(event: K, payload: BaileysEventMap[K]): void;
}

function createFakeBaileysSocket(): FakeSocketCtrl {
  const emitter = new EventEmitter();
  const groupCreateCalls: { subject: string; participants: string[] }[] = [];
  const fetchMessageHistoryCalls: FakeSocketCtrl['fetchMessageHistoryCalls'] = [];
  const socket: BaileysSocketLike = {
    ev: {
      on(event, listener) {
        emitter.on(event, listener);
      },
      off(event, listener) {
        emitter.off(event, listener);
      },
    },
    ws: { isOpen: true },
    user: { id: '15550009999@s.whatsapp.net' },
    sendNode: (_frame: BinaryNode) => Promise.resolve(),
    relayMessage: async (jid: string, _msg: proto.IMessage, options: MessageRelayOptions) => {
      if (socket.sendNode !== undefined) {
        await socket.sendNode({
          tag: 'message',
          attrs: { to: jid, id: options.messageId ?? 'msg' },
        });
      }
      return options.messageId ?? 'msg';
    },
    requestPairingCode: (digits: string) => Promise.resolve(`PAIR-${digits.slice(-4)}`),
    groupCreate: (subject: string, participants: string[]) => {
      groupCreateCalls.push({ subject, participants: [...participants] });
      return Promise.resolve({
        id: '120363000000000001@g.us',
        owner: '15550009999@s.whatsapp.net',
        subject,
        creation: 1700002500,
        participants: participants.map((id) => ({ id })),
      });
    },
    fetchMessageHistory: (count, oldestMsgKey, oldestMsgTimestamp) => {
      fetchMessageHistoryCalls.push({
        count,
        key: {
          remoteJid: oldestMsgKey.remoteJid,
          id: oldestMsgKey.id,
          fromMe: oldestMsgKey.fromMe,
        },
        timestampMs: oldestMsgTimestamp,
      });
      return Promise.resolve('pdo-history-request-id');
    },
    end: () => undefined,
  };
  return {
    socket,
    groupCreateCalls,
    fetchMessageHistoryCalls,
    emit(event, payload) {
      emitter.emit(event, payload);
    },
  };
}

function fakeGenerateMessage(
  jid: string,
  content: AnyMessageContent,
  options: MessageGenerationOptions,
): Promise<WAMessage> {
  const message: proto.IMessage =
    'text' in content
      ? { conversation: content.text }
      : 'document' in content
        ? { documentMessage: { mimetype: content.mimetype, fileName: content.fileName ?? 'a.pdf' } }
        : { imageMessage: { mimetype: 'image/png' } };
  return Promise.resolve({
    key: { id: options.messageId ?? 'gen', remoteJid: jid, fromMe: true },
    message,
  });
}

interface FakeBrokerServer {
  readonly port: number;
  readonly events: RpcPushEvent[];
  readonly downloadedBlobs: Map<string, Buffer[]>;
  readonly authFailures: number[];
  sendCommand(request: RpcCommandRequest): Promise<RpcCommandResponse>;
  sendBlobStream(streamId: string, data: Buffer): void;
  close(): Promise<void>;
}

async function createFakeBrokerRpcServer(
  expectedSlotId: string,
  expectedSecret: string,
): Promise<FakeBrokerServer> {
  const events: RpcPushEvent[] = [];
  const downloadedBlobs = new Map<string, Buffer[]>();
  const authFailures: number[] = [];
  const pendingResponses = new Map<string, (resp: RpcCommandResponse) => void>();
  let activeSocket: Socket | null = null;

  const server = createNetServer((socket) => {
    const decoder = new RpcFrameDecoder();
    const nonce = randomBytes(24).toString('hex');
    let authed = false;

    socket.write(
      encodeControlFrame({
        type: 'auth.challenge',
        slotId: expectedSlotId,
        nonce,
        issuedAt: new Date().toISOString(),
      }),
    );

    socket.on('data', (chunk: Buffer) => {
      const frames = decoder.push(chunk);
      for (const frame of frames) {
        if (frame.kind === 'blobChunk') {
          const sid = frame.chunk.header.streamId;
          const list = downloadedBlobs.get(sid) ?? [];
          list.push(Buffer.from(frame.chunk.data));
          downloadedBlobs.set(sid, list);
          continue;
        }

        if (!authed) {
          const parsed = RpcHandshakeResponseSchema.safeParse(frame.payload);
          const ok =
            parsed.success &&
            parsed.data.slotId === expectedSlotId &&
            parsed.data.nonce === nonce &&
            verifyHandshakeHmac(expectedSecret, expectedSlotId, nonce, parsed.data.hmacHex);
          if (!ok) {
            authFailures.push(Date.now());
            socket.write(
              encodeControlFrame({
                type: 'auth.result',
                ok: false,
                slotId: expectedSlotId,
                errorCode: 'ERR_UNAUTHORIZED',
              }),
            );
            socket.end();
            return;
          }
          authed = true;
          activeSocket = socket;
          socket.write(
            encodeControlFrame({
              type: 'auth.result',
              ok: true,
              slotId: expectedSlotId,
            }),
          );
          continue;
        }

        const resp = RpcCommandResponseSchema.safeParse(frame.payload);
        if (resp.success) {
          const waiter = pendingResponses.get(resp.data.requestId);
          if (waiter !== undefined) {
            pendingResponses.delete(resp.data.requestId);
            waiter(resp.data);
          }
          continue;
        }

        const evt = RpcPushEventSchema.safeParse(frame.payload);
        if (evt.success) {
          events.push(evt.data);
        }
      }
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address() as AddressInfo;

  return {
    port: addr.port,
    events,
    downloadedBlobs,
    authFailures,
    sendCommand(request: RpcCommandRequest): Promise<RpcCommandResponse> {
      return new Promise<RpcCommandResponse>((resolve, reject) => {
        if (activeSocket === null) {
          reject(new Error('No authenticated worker connected'));
          return;
        }
        pendingResponses.set(request.requestId, resolve);
        activeSocket.write(encodeControlFrame(request));
      });
    },
    sendBlobStream(streamId: string, data: Buffer): void {
      if (activeSocket === null) {
        throw new Error('No authenticated worker connected');
      }
      let seq = 0;
      for (let offset = 0; offset < data.byteLength; offset += RPC_BLOB_CHUNK_BYTES) {
        const end = Math.min(offset + RPC_BLOB_CHUNK_BYTES, data.byteLength);
        const slice = data.subarray(offset, end);
        activeSocket.write(
          encodeBlobChunkFrame({
            header: {
              streamId,
              seq,
              final: end >= data.byteLength,
              byteLength: slice.byteLength,
            },
            data: slice,
          }),
        );
        seq += 1;
      }
    },
    close(): Promise<void> {
      return new Promise<void>((resolve) => {
        activeSocket?.destroy();
        server.close(() => {
          resolve();
        });
      });
    },
  };
}

interface FakeProxyAndUpstream {
  readonly proxyUrl: string;
  readonly mediaUrl: string;
  readonly proxiedUrls: string[];
  readonly payload: Buffer;
  close(): Promise<void>;
}

async function createFakeProxyAndMediaUpstream(): Promise<FakeProxyAndUpstream> {
  // > 64 KiB payload to verify multi-chunk blobStream framing
  const payload = Buffer.alloc(RPC_BLOB_CHUNK_BYTES + 12_345, 0x5a);
  const proxiedUrls: string[] = [];

  const upstream = createHttpServer((_req: IncomingMessage, res: ServerResponse) => {
    res.writeHead(200, { 'content-type': 'application/pdf' });
    res.end(payload);
  });
  await new Promise<void>((resolve) => {
    upstream.listen(0, '127.0.0.1', resolve);
  });
  const upstreamPort = (upstream.address() as AddressInfo).port;
  const mediaUrl = `http://127.0.0.1:${upstreamPort}/media/blob.pdf`;

  const proxy = createHttpServer((req: IncomingMessage, res: ServerResponse) => {
    const targetUrl = req.url ?? '';
    proxiedUrls.push(targetUrl);
    void fetch(targetUrl)
      .then(async (upstreamRes) => {
        const buf = Buffer.from(await upstreamRes.arrayBuffer());
        res.writeHead(upstreamRes.status, { 'content-type': 'application/pdf' });
        res.end(buf);
      })
      .catch((err: unknown) => {
        res.writeHead(502);
        res.end(err instanceof Error ? err.message : 'proxy error');
      });
  });
  await new Promise<void>((resolve) => {
    proxy.listen(0, '127.0.0.1', resolve);
  });
  const proxyPort = (proxy.address() as AddressInfo).port;

  return {
    proxyUrl: `http://127.0.0.1:${proxyPort}`,
    mediaUrl,
    proxiedUrls,
    payload,
    async close(): Promise<void> {
      await Promise.all([
        new Promise<void>((resolve) => {
          proxy.close(() => {
            resolve();
          });
        }),
        new Promise<void>((resolve) => {
          upstream.close(() => {
            resolve();
          });
        }),
      ]);
    },
  };
}

describe('transport-worker authenticated slot RPC integration', () => {
  const cleanups: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('rejects bad HMAC handshake and refuses mismatched slot secrets', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-bad-hmac-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));

    const secretFile = join(dir, 'slot-1.secret');
    await writeFile(secretFile, 'wrong-secret-material\n', { mode: 0o400 });
    await chmod(secretFile, 0o400);

    const broker = await createFakeBrokerRpcServer('slot-1', 'real-slot-1-secret');
    cleanups.push(() => broker.close());

    const config = await loadWorkerConfigFromEnv({
      env: {
        SLOT_ID: 'slot-1',
        BROKER_RPC_HOST: '127.0.0.1',
        BROKER_RPC_PORT: String(broker.port),
        SLOT_SECRET_FILE: secretFile,
        AUTH_DIR: join(dir, 'auth'),
        EGRESS_PROXY_URL: 'http://127.0.0.1:3128',
      },
    });

    await expect(
      startTransportWorker(config, {
        socketFactory: () => createFakeBaileysSocket().socket,
      }),
    ).rejects.toMatchObject({ code: 'ERR_UNAUTHORIZED' });
    expect(broker.authFailures.length).toBe(1);
  });

  it('accepts a 0444 regular slot secret and rejects non-regular files', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-secret-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    const file = join(dir, 'slot.secret');
    await writeFile(file, 'test-value\n');
    await chmod(file, 0o444);
    await expect(loadSlotSecretFromFile(file)).resolves.toBe('test-value');
    await expect(loadSlotSecretFromFile(dir)).rejects.toThrow(/regular file/);
  });

  it.skipIf(process.platform === 'win32')('rejects a symlink without revealing the slot secret', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-symlink-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    const file = join(dir, 'slot.secret');
    await writeFile(file, 'test-value\n');
    const link = join(dir, 'link');
    await symlink(file, link);
    await expect(loadSlotSecretFromFile(link)).rejects.toMatchObject({
      code: 'ERR_VALIDATION',
      message: 'SLOT_SECRET_FILE must be a regular file, not a symlink',
    });
  });

  it('leaves waVersion undefined unless WA_VERSION is set, so the transport resolves it live', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-cfg-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    const secretFile = join(dir, 'slot-1.secret');
    await writeFile(secretFile, 'slot-1-secret-0123456789abcdef0123456789abcdef\n', { mode: 0o400 });
    const baseEnv = {
      SLOT_ID: 'slot-1',
      BROKER_RPC_HOST: '127.0.0.1',
      BROKER_RPC_PORT: '9',
      SLOT_SECRET_FILE: secretFile,
      AUTH_DIR: join(dir, 'auth'),
      EGRESS_PROXY_URL: 'http://127.0.0.1:3128',
    };

    const unset = await loadWorkerConfigFromEnv({ env: baseEnv });
    expect(unset.waVersion).toBeUndefined();
    const blank = await loadWorkerConfigFromEnv({ env: { ...baseEnv, WA_VERSION: '  ' } });
    expect(blank.waVersion).toBeUndefined();
    const pinned = await loadWorkerConfigFromEnv({
      env: { ...baseEnv, WA_VERSION: '2.3000.1020000000' },
    });
    expect(pinned.waVersion).toEqual([2, 3000, 1020000000]);
  });

  it('authenticates via HMAC-SHA256, dispatches all 12 RPC commands, verifies blobStream SHA-256, routes downloads through proxy, and pushes all 7 events', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-e2e-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));

    const slotSecret = 'slot-1-secret-0123456789abcdef0123456789abcdef';
    const secretFile = join(dir, 'slot-1.secret');
    await writeFile(secretFile, `${slotSecret}\n`, { mode: 0o400 });
    await chmod(secretFile, 0o400);

    const broker = await createFakeBrokerRpcServer('slot-1', slotSecret);
    cleanups.push(() => broker.close());

    const proxyAndUpstream = await createFakeProxyAndMediaUpstream();
    cleanups.push(() => proxyAndUpstream.close());

    const config = await loadWorkerConfigFromEnv({
      env: {
        SLOT_ID: 'slot-1',
        BROKER_RPC_HOST: '127.0.0.1',
        BROKER_RPC_PORT: String(broker.port),
        SLOT_SECRET_FILE: secretFile,
        AUTH_DIR: join(dir, 'auth'),
        EGRESS_PROXY_URL: proxyAndUpstream.proxyUrl,
        WA_VERSION: '2.3000.1020000000',
      },
    });

    const sockets: FakeSocketCtrl[] = [];
    const worker: StartedTransportWorker = await startTransportWorker(config, {
      socketFactory: () => {
        const fake = createFakeBaileysSocket();
        sockets.push(fake);
        return fake.socket;
      },
      generateMessage: fakeGenerateMessage,
      historyFetchSettleMs: 10,
      downloadMediaStream: async (_msg, options) => {
        const res = await fetch(proxyAndUpstream.mediaUrl, options.options);
        if (!res.ok || res.body === null) {
          throw new Error(`HTTP ${res.status}`);
        }
        return res.body as AsyncIterable<Uint8Array>;
      },
    });
    cleanups.push(() => worker.stop());

    // Unbound slot stays idle after RPC authentication and rejects createGroup before any socket creation
    expect(worker.rpcWorker.isAuthenticated()).toBe(true);
    expect(sockets).toHaveLength(0);
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-create-group-offline',
        command: 'createGroup',
        params: {
          subject: 'Household Savings',
          participants: ['+15550101001'],
        },
      }),
    ).toMatchObject({
      type: 'response',
      requestId: 'req-create-group-offline',
      ok: false,
      error: { code: 'ERR_TRANSPORT_DISCONNECTED' },
    });
    expect(sockets).toHaveLength(0);

    // Unbound slot rejects fetchHistory before any socket creation as well.
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-fetch-history-offline',
        command: 'fetchHistory',
        params: {
          remoteJid: '15550101001@s.whatsapp.net',
          count: 10,
          anchor: { messageId: 'ANCHOR-OFFLINE', fromMe: false, timestampMs: 1_700_000_000_000 },
        },
      }),
    ).toMatchObject({
      type: 'response',
      requestId: 'req-fetch-history-offline',
      ok: false,
      error: { code: 'ERR_TRANSPORT_DISCONNECTED' },
    });
    expect(sockets).toHaveLength(0);

    // 1. linkQr -> opens connecting socket and pushes QR event
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-link-qr',
        command: 'linkQr',
        params: { accountId: 'acct-1' },
      }),
    ).toEqual({ type: 'response', requestId: 'req-link-qr', ok: true, result: { ok: true } });
    expect(sockets).toHaveLength(1);
    sockets[0]?.emit('connection.update', { qr: '2@ROTATING_QR_TOKEN' });

    // 2. linkPairingCode while connecting -> returns and pushes pairingCode
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-pair',
        command: 'linkPairingCode',
        params: { accountId: 'acct-1', phoneNumberE164: '+15551234567' },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-pair',
      ok: true,
      result: { pairingCode: 'PAIR-4567' },
    });

    // Transition socket to open
    sockets[0]?.emit('connection.update', { connection: 'open' });

    // 3. connect (idempotent when already open)
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-connect',
        command: 'connect',
        params: { accountId: 'acct-1' },
      }),
    ).toEqual({ type: 'response', requestId: 'req-connect', ok: true, result: { ok: true } });

    // 4. sendText
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-text',
        command: 'sendText',
        params: {
          outboxId: 'out-rpc-1',
          messageId: 'MSG-RPC-1',
          recipientJid: '15559998888@s.whatsapp.net',
          text: 'hello over rpc',
        },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-text',
      ok: true,
      result: { outcome: 'written' },
    });

    // 5. queryOutboxSeen & 6. tombstoneOutbox
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-seen',
        command: 'queryOutboxSeen',
        params: { outboxId: 'out-rpc-1' },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-seen',
      ok: true,
      result: { seen: true, tombstoned: false },
    });

    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-tomb',
        command: 'tombstoneOutbox',
        params: { outboxId: 'out-rpc-tomb' },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-tomb',
      ok: true,
      result: { tombstoned: true },
    });

    // 7a. sendMedia with valid multi-chunk (> 64 KiB) blobStream and matching SHA-256
    const uploadBytes = Buffer.alloc(RPC_BLOB_CHUNK_BYTES + 4096, 0x33);
    const uploadSha = createHash('sha256').update(uploadBytes).digest('hex');
    const mediaOkPromise = broker.sendCommand({
      type: 'command',
      requestId: 'req-media-ok',
      command: 'sendMedia',
      params: {
        streamId: 'up-stream-1',
        metadata: {
          outboxId: 'out-media-1',
          messageId: 'MSG-MEDIA-1',
          recipientJid: '15559998888@s.whatsapp.net',
          sha256: uploadSha,
          mimeType: 'application/pdf',
          fileName: 'doc.pdf',
          sizeBytes: uploadBytes.byteLength,
        },
      },
    });
    broker.sendBlobStream('up-stream-1', uploadBytes);
    expect(await mediaOkPromise).toEqual({
      type: 'response',
      requestId: 'req-media-ok',
      ok: true,
      result: { outcome: 'written' },
    });

    // 7b. sendMedia with bad SHA-256 aborts with ERR_MEDIA_INVALID
    const mediaBadPromise = broker.sendCommand({
      type: 'command',
      requestId: 'req-media-bad',
      command: 'sendMedia',
      params: {
        streamId: 'up-stream-bad',
        metadata: {
          outboxId: 'out-media-bad',
          messageId: 'MSG-MEDIA-BAD',
          recipientJid: '15559998888@s.whatsapp.net',
          sha256: 'f'.repeat(64),
          mimeType: 'application/pdf',
          fileName: 'bad.pdf',
          sizeBytes: 12,
        },
      },
    });
    broker.sendBlobStream('up-stream-bad', Buffer.from('corrupt-data'));
    expect(await mediaBadPromise).toEqual({
      type: 'response',
      requestId: 'req-media-bad',
      ok: true,
      result: { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_INVALID' },
    });

    // Emit inbound media + menu message so we can exercise downloadMedia & sendMenuReply & inboundMessage event
    sockets[0]?.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: { id: 'IN-DOC-1', remoteJid: '15559998888@s.whatsapp.net', fromMe: false },
          pushName: 'Bob',
          messageTimestamp: 1700000500,
          message: {
            documentMessage: {
              mimetype: 'application/pdf',
              fileName: 'statement.pdf',
              fileLength: proxyAndUpstream.payload.byteLength,
            },
          },
        },
        {
          key: { id: 'IN-BTN-1', remoteJid: '15559998888@s.whatsapp.net', fromMe: false },
          message: { buttonsMessage: { contentText: 'Confirm?' } },
        },
      ],
    });

    // 8. sendMenuReply
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-menu',
        command: 'sendMenuReply',
        params: {
          outboxId: 'out-menu-1',
          messageId: 'MSG-MENU-1',
          recipientJid: '15559998888@s.whatsapp.net',
          targetMessageId: 'IN-BTN-1',
          selectedOptionId: 'yes',
        },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-menu',
      ok: true,
      result: { outcome: 'written' },
    });

    // 9. downloadMedia routed through local HTTP proxy via Undici fetchDispatcher and streamed back in 64 KiB chunks
    const dlResp = await broker.sendCommand({
      type: 'command',
      requestId: 'req-dl',
      command: 'downloadMedia',
      params: {
        streamId: 'dl-stream-1',
        request: {
          messageId: 'IN-DOC-1',
          remoteJid: '15559998888@s.whatsapp.net',
          maxBytes: 1024 * 1024,
        },
      },
    });
    const expectedDlSha = createHash('sha256').update(proxyAndUpstream.payload).digest('hex');
    expect(dlResp).toEqual({
      type: 'response',
      requestId: 'req-dl',
      ok: true,
      result: {
        streamId: 'dl-stream-1',
        sha256: expectedDlSha,
        mimeType: 'application/pdf',
        sizeBytes: proxyAndUpstream.payload.byteLength,
        fileName: 'statement.pdf',
      },
    });
    // Verify traffic actually traversed the local proxy via Undici fetchDispatcher
    expect(proxyAndUpstream.proxiedUrls).toContain(proxyAndUpstream.mediaUrl);
    const reassembled = Buffer.concat(broker.downloadedBlobs.get('dl-stream-1') ?? []);
    expect(reassembled.equals(proxyAndUpstream.payload)).toBe(true);

    // 10. createGroup over authenticated slot RPC normalizes E.164/PN participants and returns canonical @g.us JID
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-create-group',
        command: 'createGroup',
        params: {
          subject: 'Household Savings',
          participants: ['+15550101001', '15550101002:3@s.whatsapp.net'],
        },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-create-group',
      ok: true,
      result: {
        groupJid: '120363000000000001@g.us',
        subject: 'Household Savings',
        participantJids: ['15550101001@s.whatsapp.net', '15550101002@s.whatsapp.net'],
        createdAt: new Date(1700002500 * 1000).toISOString(),
      },
    });
    expect(sockets[0]?.groupCreateCalls).toEqual([
      {
        subject: 'Household Savings',
        participants: ['15550101001@s.whatsapp.net', '15550101002@s.whatsapp.net'],
      },
    ]);

    // 10b. fetchHistory requests on-demand history and forwards the ON_DEMAND batch as inbound events
    const fetchHistoryPromise = broker.sendCommand({
      type: 'command',
      requestId: 'req-fetch-history',
      command: 'fetchHistory',
      params: {
        remoteJid: '15550101001@s.whatsapp.net',
        count: 20,
        anchor: { messageId: 'ANCHOR-1', fromMe: false, timestampMs: 1_700_000_000_000 },
      },
    });
    while ((sockets[0]?.fetchMessageHistoryCalls.length ?? 0) === 0) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    expect(sockets[0]?.fetchMessageHistoryCalls).toEqual([
      {
        count: 20,
        key: { remoteJid: '15550101001@s.whatsapp.net', id: 'ANCHOR-1', fromMe: false },
        timestampMs: 1_700_000_000_000,
      },
    ]);
    sockets[0]?.emit('messaging-history.set', {
      chats: [],
      contacts: [],
      messages: [
        {
          key: { id: 'HIST-RPC-1', remoteJid: '15550101001@s.whatsapp.net', fromMe: false },
          message: { conversation: 'older message' },
          messageTimestamp: 1690000000,
        },
      ],
      syncType: proto.HistorySync.HistorySyncType.ON_DEMAND,
    });
    expect(await fetchHistoryPromise).toEqual({
      type: 'response',
      requestId: 'req-fetch-history',
      ok: true,
      result: { received: 1, timedOut: false },
    });

    // Unsupported fetchHistory returns explicit ERR_UNSUPPORTED_OPERATION when the transport lacks it
    delete (sockets[0]?.socket as { fetchMessageHistory?: unknown }).fetchMessageHistory;
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-fetch-history-unsup',
        command: 'fetchHistory',
        params: {
          remoteJid: '15550101001@s.whatsapp.net',
          count: 5,
          anchor: { messageId: 'ANCHOR-2', fromMe: true, timestampMs: 0 },
        },
      }),
    ).toMatchObject({
      type: 'response',
      requestId: 'req-fetch-history-unsup',
      ok: false,
      error: { code: 'ERR_UNSUPPORTED_OPERATION' },
    });

    // Unsupported sendMenuReply returns explicit ERR_UNSUPPORTED_OPERATION + fallback: 'wa_send_text' over RPC
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-menu-unsup',
        command: 'sendMenuReply',
        params: {
          outboxId: 'out-menu-unsup-1',
          messageId: 'MSG-MENU-UNSUP-1',
          recipientJid: '15559998888@s.whatsapp.net',
          targetMessageId: 'NO-SUCH-MENU',
          selectedOptionId: 'opt_1',
        },
      }),
    ).toEqual({
      type: 'response',
      requestId: 'req-menu-unsup',
      ok: true,
      result: {
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_send_text',
      },
    });

    // Emit synced group & contact metadata, receipt, and disconnect events to verify all 7 push event types
    sockets[0]?.emit('groups.upsert', [
      {
        id: '120363000000000001@g.us',
        owner: '15550009999@s.whatsapp.net',
        subject: 'Household Savings',
        creation: 1700002500,
        participants: [],
      },
    ]);
    sockets[0]?.emit('messages.update', [
      {
        key: { id: 'MSG-RPC-1', remoteJid: '15559998888@s.whatsapp.net', fromMe: true },
        update: { status: WAMessageStatus.SERVER_ACK },
      },
    ]);
    const err440 = new Error('replaced') as Error & { output?: { statusCode: number } };
    err440.output = { statusCode: 440 };
    sockets[0]?.emit('connection.update', {
      connection: 'close',
      lastDisconnect: { error: err440 },
    });

    // Wait deterministically for push events to flush over TCP
    const expectedEvents = new Set([
      'qr',
      'pairingCode',
      'connected',
      'inboundMessage',
      'receipt',
      'disconnect',
      'knownChats',
    ]);
    for (let i = 0; i < 50; i += 1) {
      const seen = new Set(broker.events.map((e) => e.event));
      if ([...expectedEvents].every((k) => seen.has(k))) break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }

    const pushedEventTypes = new Set(broker.events.map((e) => e.event));
    expect(pushedEventTypes).toEqual(expectedEvents);
    const knownChatsEvent = broker.events.find(
      (e) =>
        e.event === 'knownChats' &&
        e.payload.chats.some((c) => c.jid === '120363000000000001@g.us'),
    );
    expect(knownChatsEvent).toBeDefined();

    // 11. disconnect & 12. wipeAuth
    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-disc',
        command: 'disconnect',
        params: {},
      }),
    ).toEqual({ type: 'response', requestId: 'req-disc', ok: true, result: { ok: true } });

    expect(
      await broker.sendCommand({
        type: 'command',
        requestId: 'req-wipe',
        command: 'wipeAuth',
        params: {},
      }),
    ).toEqual({ type: 'response', requestId: 'req-wipe', ok: true, result: { wiped: true } });
  });

  it('reports a lost broker session so the process can exit and be restarted', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-rpc-restart-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));

    const slotSecret = 'slot-1-secret-0123456789abcdef0123456789abcdef';
    const secretFile = join(dir, 'slot-1.secret');
    await writeFile(secretFile, `${slotSecret}\n`, { mode: 0o400 });
    await chmod(secretFile, 0o400);

    const firstBroker = await createFakeBrokerRpcServer('slot-1', slotSecret);
    cleanups.push(() => firstBroker.close());

    const config = await loadWorkerConfigFromEnv({
      env: {
        SLOT_ID: 'slot-1',
        BROKER_RPC_HOST: '127.0.0.1',
        BROKER_RPC_PORT: String(firstBroker.port),
        SLOT_SECRET_FILE: secretFile,
        AUTH_DIR: join(dir, 'auth'),
        EGRESS_PROXY_URL: 'http://127.0.0.1:3128',
        WA_VERSION: '2.3000.1020000000',
      },
    });

    const worker: StartedTransportWorker = await startTransportWorker(config, {
      socketFactory: () => createFakeBaileysSocket().socket,
    });
    cleanups.push(() => worker.stop());

    expect(worker.rpcWorker.isAuthenticated()).toBe(true);

    await firstBroker.close();
    const lost = await Promise.race([
      worker.brokerLost.then(() => true),
      new Promise<boolean>((resolve) =>
        setTimeout(() => {
          resolve(false);
        }, 3000),
      ),
    ]);
    expect(lost).toBe(true);
  });

  it('does not report a lost broker when the worker is stopped', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-worker-rpc-stop-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));

    const slotSecret = 'slot-1-secret-0123456789abcdef0123456789abcdef';
    const secretFile = join(dir, 'slot-1.secret');
    await writeFile(secretFile, `${slotSecret}\n`, { mode: 0o400 });
    await chmod(secretFile, 0o400);

    const broker = await createFakeBrokerRpcServer('slot-1', slotSecret);
    cleanups.push(() => broker.close());

    const config = await loadWorkerConfigFromEnv({
      env: {
        SLOT_ID: 'slot-1',
        BROKER_RPC_HOST: '127.0.0.1',
        BROKER_RPC_PORT: String(broker.port),
        SLOT_SECRET_FILE: secretFile,
        AUTH_DIR: join(dir, 'auth'),
        EGRESS_PROXY_URL: 'http://127.0.0.1:3128',
        WA_VERSION: '2.3000.1020000000',
      },
    });

    const worker: StartedTransportWorker = await startTransportWorker(config, {
      socketFactory: () => createFakeBaileysSocket().socket,
    });
    expect(worker.rpcWorker.isAuthenticated()).toBe(true);

    await worker.stop();
    const lost = await Promise.race([
      worker.brokerLost.then(() => true),
      new Promise<boolean>((resolve) =>
        setTimeout(() => {
          resolve(false);
        }, 500),
      ),
    ]);
    expect(lost).toBe(false);
  });
});
