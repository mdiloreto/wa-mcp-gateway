import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import {
  GatewayError,
  type TransportPushEvent,
  type TransportSendMediaInput,
} from '@wa-mcp-gateway/core-contracts';
import {
  WAMessageStatus,
  type AnyMessageContent,
  type BaileysEventMap,
  type BinaryNode,
  type MediaDownloadOptions,
  type MessageGenerationOptions,
  type MessageRelayOptions,
  type UserFacingSocketConfig,
  type WAMessage,
  type proto,
} from 'baileys';
import { HttpsProxyAgent } from 'https-proxy-agent';
import pino from 'pino';
import { ProxyAgent } from 'undici';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  BaileysAccountTransport,
  CREDS_FILENAME,
  DEFAULT_PINNED_WA_VERSION,
  QUARANTINE_DIRNAME,
  REDACTED_LOG_PATHS,
  SEEN_OUTBOX_FILENAME,
  type BaileysSocketLike,
  type TimerHandle,
} from '../src/index.js';

interface FakeSocketController {
  readonly socket: BaileysSocketLike;
  readonly relayed: { jid: string; message: proto.IMessage; options: MessageRelayOptions }[];
  readonly pairingRequests: string[];
  readonly sentNodes: BinaryNode[];
  ended: boolean;
  isOpen: boolean;
  emit<K extends keyof BaileysEventMap>(event: K, payload: BaileysEventMap[K]): void;
  setRelayHandler(
    handler: (
      jid: string,
      message: proto.IMessage,
      options: MessageRelayOptions,
      sendNode: (frame: BinaryNode) => Promise<void>,
    ) => Promise<string>,
  ): void;
}

function createFakeSocket(): FakeSocketController {
  const emitter = new EventEmitter();
  const relayed: FakeSocketController['relayed'] = [];
  const pairingRequests: string[] = [];
  const sentNodes: BinaryNode[] = [];

  let relayHandler:
    | ((
        jid: string,
        message: proto.IMessage,
        options: MessageRelayOptions,
        sendNode: (frame: BinaryNode) => Promise<void>,
      ) => Promise<string>)
    | null = null;

  const controller: FakeSocketController = {
    relayed,
    pairingRequests,
    sentNodes,
    ended: false,
    isOpen: true,
    emit(event, payload) {
      emitter.emit(event, payload);
    },
    setRelayHandler(handler) {
      relayHandler = handler;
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
          return controller.isOpen;
        },
      },
      user: { id: '15550009999@s.whatsapp.net' },
      sendNode: (frame: BinaryNode) => {
        sentNodes.push(frame);
        return Promise.resolve();
      },
      relayMessage: async (jid, message, options) => {
        const sendNodeFn = (frame: BinaryNode): Promise<void> =>
          controller.socket.sendNode !== undefined
            ? controller.socket.sendNode(frame)
            : Promise.resolve();
        if (relayHandler !== null) {
          return relayHandler(jid, message, options, sendNodeFn);
        }
        await sendNodeFn({
          tag: 'message',
          attrs: { to: jid, id: options.messageId ?? 'unknown' },
        });
        relayed.push({ jid, message, options });
        return options.messageId ?? 'unknown';
      },
      requestPairingCode: (phoneNumber) => {
        pairingRequests.push(phoneNumber);
        return Promise.resolve('ABCD-EFGH');
      },
      end: () => {
        controller.ended = true;
        controller.isOpen = false;
      },
    },
  };

  return controller;
}

function makeFakeGenerateMessage() {
  const calls: { jid: string; content: AnyMessageContent; options: MessageGenerationOptions }[] = [];
  const fn = (
    jid: string,
    content: AnyMessageContent,
    options: MessageGenerationOptions,
  ): Promise<WAMessage> => {
    calls.push({ jid, content, options });
    const message: proto.IMessage =
      'text' in content
        ? { conversation: content.text }
        : 'image' in content
          ? { imageMessage: { mimetype: content.mimetype ?? 'image/png' } }
          : 'document' in content
            ? {
                documentMessage: {
                  mimetype: content.mimetype,
                  fileName: content.fileName ?? 'doc.pdf',
                },
              }
            : { conversation: '' };

    return Promise.resolve({
      key: {
        id: options.messageId ?? 'generated-id',
        remoteJid: jid,
        fromMe: true,
      },
      message,
    });
  };
  return { fn, calls };
}

function sha256Hex(data: Uint8Array | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

async function waitFor(
  predicate: () => boolean | Promise<boolean>,
  description: string,
  timeoutMs = 2_000,
  intervalMs = 10,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() <= deadline) {
    if (await predicate()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${description}`);
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await stat(filePath);
    return true;
  } catch {
    return false;
  }
}

async function* streamFromChunks(chunks: readonly Uint8Array[]): AsyncIterable<Uint8Array> {
  await Promise.resolve();
  for (const chunk of chunks) {
    yield chunk;
  }
}

describe('BaileysAccountTransport', () => {
  const tempDirs: string[] = [];
  const transports: BaileysAccountTransport[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), 'wa-baileys-transport-test-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (transports.length > 0) {
      const transport = transports.pop();
      if (transport !== undefined) {
        await transport.close();
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir !== undefined) {
        await rm(dir, { recursive: true, force: true });
      }
    }
  });

  it('stays idle when unbound and configures hardened flags, dual proxy agents, and pinned WA version on connect', async () => {
    const authDir = await makeTempDir();
    const createdConfigs: UserFacingSocketConfig[] = [];
    const fakeSocket = createFakeSocket();
    const fakeGen = makeFakeGenerateMessage();

    const transport = await BaileysAccountTransport.create({
      authDir,
      proxyUrl: 'http://egress-proxy:3128',
      waVersion: [2, 3000, 1020000000],
      socketFactory: (cfg) => {
        createdConfigs.push(cfg);
        return fakeSocket.socket;
      },
      generateMessage: fakeGen.fn,
    });
    transports.push(transport);

    // Unbound slot idle mode: zero WhatsApp socket creations
    expect(transport.getState()).toBe('idle');
    expect(createdConfigs).toHaveLength(0);

    await transport.connect();
    expect(transport.getState()).toBe('connecting');
    expect(createdConfigs).toHaveLength(1);

    const cfg = createdConfigs[0];
    expect(cfg).toBeDefined();
    expect(cfg?.version).toEqual([2, 3000, 1020000000]);
    expect(cfg?.agent).toBeInstanceOf(HttpsProxyAgent);
    expect(cfg?.fetchAgent).toBeInstanceOf(ProxyAgent);
    expect(typeof (cfg?.fetchAgent as unknown as { dispatch?: unknown }).dispatch).toBe('function');
    expect(cfg?.generateHighQualityLinkPreview).toBe(false);
    expect(cfg?.syncFullHistory).toBe(false);
    expect(cfg?.markOnlineOnConnect).toBe(false);
    expect(cfg?.emitOwnEvents).toBe(false);
    expect(cfg?.shouldSyncHistoryMessage?.({})).toBe(false);

    // Confirm default pinned version exists when waVersion omitted
    expect(DEFAULT_PINNED_WA_VERSION).toHaveLength(3);

    // Open socket and send text with external URL -> zero link-preview fetches
    fakeSocket.emit('connection.update', { connection: 'open' });
    expect(transport.getState()).toBe('open');

    const res = await transport.sendText({
      outboxId: 'out-url-1',
      messageId: 'MSG-URL-1',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'Check https://example.com/secret-url please',
    });
    expect(res).toEqual({ outcome: 'written' });
    expect(fakeGen.calls[0]?.options.getUrlInfo).toBeUndefined();
    expect(fakeGen.calls[0]?.content).toMatchObject({ linkPreview: null });
  });

  it('enforces durable seenOutboxIds deduplication, pre-write vs post-write classification, and server-only receipts', async () => {
    const authDir = await makeTempDir();
    const fakeSocket = createFakeSocket();
    const fakeGen = makeFakeGenerateMessage();
    const events: TransportPushEvent[] = [];

    const transport = await BaileysAccountTransport.create({
      authDir,
      proxyUrl: 'http://127.0.0.1:3128',
      relayTimeoutMs: 60,
      socketFactory: () => fakeSocket.socket,
      generateMessage: fakeGen.fn,
    });
    transports.push(transport);
    transport.onEvent((ev) => events.push(ev));

    // Disconnected send fails prewrite without touching relay
    const disconnectedRes = await transport.sendText({
      outboxId: 'out-disc',
      messageId: 'MSG-DISC',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'hello',
    });
    expect(disconnectedRes).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_TRANSPORT_DISCONNECTED',
    });

    await transport.connect();
    fakeSocket.emit('connection.update', { connection: 'open' });

    // Successful send returns written and emits ZERO local server_ack events
    const written = await transport.sendText({
      outboxId: 'out-1',
      messageId: 'MSG-1',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'hello world',
    });
    expect(written).toEqual({ outcome: 'written' });
    expect(events).toHaveLength(0);
    expect(fakeSocket.relayed).toHaveLength(1);

    // Duplicate outboxId rejected before relay
    const dupOutbox = await transport.sendText({
      outboxId: 'out-1',
      messageId: 'MSG-NEW',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'dup outbox',
    });
    expect(dupOutbox).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_OUTBOX_DUPLICATE',
    });
    expect(fakeSocket.relayed).toHaveLength(1);

    // Duplicate messageId rejected before relay
    const dupMsg = await transport.sendText({
      outboxId: 'out-2',
      messageId: 'MSG-1',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'dup messageId',
    });
    expect(dupMsg).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_OUTBOX_DUPLICATE',
    });
    expect(fakeSocket.relayed).toHaveLength(1);

    // queryOutboxSeen and tombstoneOutbox RPCs
    expect(await transport.queryOutboxSeen('out-1')).toEqual({ seen: true, tombstoned: false });
    expect(await transport.queryOutboxSeen('out-tomb')).toEqual({ seen: false, tombstoned: false });
    expect(await transport.tombstoneOutbox('out-tomb')).toEqual({ tombstoned: true });
    expect(await transport.queryOutboxSeen('out-tomb')).toEqual({ seen: true, tombstoned: true });
    expect(
      await transport.sendText({
        outboxId: 'out-tomb',
        messageId: 'MSG-TOMB-1',
        recipientJid: '15551234567@s.whatsapp.net',
        text: 'should be rejected',
      }),
    ).toEqual({ outcome: 'failed_prewrite', errorCode: 'ERR_OUTBOX_DUPLICATE' });

    // Error thrown BEFORE sendNode stanza write -> failed_prewrite
    fakeSocket.setRelayHandler(() => Promise.reject(new Error('USync lookup failed before sendNode')));
    const preWriteErr = await transport.sendText({
      outboxId: 'out-pre-err',
      messageId: 'MSG-PRE-ERR',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'fail before write',
    });
    expect(preWriteErr).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_TRANSPORT_DISCONNECTED',
    });

    // Error thrown AFTER sendNode stanza write -> uncertain
    fakeSocket.setRelayHandler(async (jid, _msg, options, sendNode) => {
      await sendNode({ tag: 'message', attrs: { to: jid, id: options.messageId ?? '' } });
      throw new Error('Socket reset after stanza write');
    });
    const postWriteErr = await transport.sendText({
      outboxId: 'out-post-err',
      messageId: 'MSG-POST-ERR',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'fail after write',
    });
    expect(postWriteErr).toEqual({
      outcome: 'uncertain',
      errorCode: 'ERR_TRANSPORT_DISCONNECTED',
    });

    // Timeout during relay -> uncertain
    fakeSocket.setRelayHandler(
      () =>
        new Promise<string>(() => {
          // Intentionally never resolves to trigger relayTimeoutMs
        }),
    );
    const timeoutRes = await transport.sendText({
      outboxId: 'out-timeout',
      messageId: 'MSG-TIMEOUT',
      recipientJid: '15551234567@s.whatsapp.net',
      text: 'hang',
    });
    expect(timeoutRes).toEqual({
      outcome: 'uncertain',
      errorCode: 'ERR_TRANSPORT_DISCONNECTED',
    });

    // Server-originated receipt updates ONLY (PENDING is ignored)
    fakeSocket.emit('messages.update', [
      {
        key: { id: 'MSG-1', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        update: { status: WAMessageStatus.PENDING },
      },
      {
        key: { id: 'MSG-1', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        update: { status: WAMessageStatus.SERVER_ACK },
      },
      {
        key: { id: 'MSG-1', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        update: { status: WAMessageStatus.DELIVERY_ACK },
      },
      {
        key: { id: 'MSG-1', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        update: { status: WAMessageStatus.READ },
      },
      {
        key: { id: 'MSG-2', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        update: { status: WAMessageStatus.ERROR, messageStubParameters: ['475'] },
      },
    ]);
    fakeSocket.emit('message-receipt.update', [
      {
        key: { id: 'MSG-3', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        receipt: { userJid: '15551234567@s.whatsapp.net', receiptTimestamp: 1700000010 },
      },
      {
        key: { id: 'MSG-3', remoteJid: '15551234567@s.whatsapp.net', fromMe: true },
        receipt: { userJid: '15551234567@s.whatsapp.net', readTimestamp: 1700000020 },
      },
    ]);

    const receiptEvents = events.filter((e) => e.event === 'receipt');
    expect(receiptEvents.map((e) => ({ id: e.payload.messageId, status: e.payload.status, err: e.payload.serverErrorCode }))).toEqual([
      { id: 'MSG-1', status: 'server_ack', err: undefined },
      { id: 'MSG-1', status: 'delivered', err: undefined },
      { id: 'MSG-1', status: 'read', err: undefined },
      { id: 'MSG-2', status: 'failed', err: 475 },
      { id: 'MSG-3', status: 'delivered', err: undefined },
      { id: 'MSG-3', status: 'read', err: undefined },
    ]);
  });

  it('implements the complete disconnect taxonomy including backoff, halt alerts, and 401 quarantine', async () => {
    const authDir = await makeTempDir();
    const sockets: FakeSocketController[] = [];
    const scheduled: { delayMs: number; fn: () => void }[] = [];
    const events: TransportPushEvent[] = [];

    const transport = await BaileysAccountTransport.create({
      authDir,
      proxyUrl: 'http://127.0.0.1:3128',
      initialBackoffMs: 1000,
      maxBackoffMs: 4000,
      socketFactory: () => {
        const ctrl = createFakeSocket();
        sockets.push(ctrl);
        return ctrl.socket;
      },
      scheduleReconnect: (fn, delayMs) => {
        scheduled.push({ delayMs, fn });
        return scheduled.length as unknown as TimerHandle;
      },
      cancelReconnect: () => {
        // no-op for manual scheduler
      },
    });
    transports.push(transport);
    transport.onEvent((ev) => events.push(ev));

    const makeBoomError = (code?: number): Error => {
      const err = new Error(`close-${code ?? 'none'}`) as Error & { output?: { statusCode: number } };
      if (code !== undefined) {
        err.output = { statusCode: code };
      }
      return err;
    };

    const emitClose = async (code?: number): Promise<void> => {
      const active = sockets.at(-1);
      expect(active).toBeDefined();
      const eventsBefore = events.length;
      active?.emit('connection.update', {
        connection: 'close',
        lastDisconnect: { error: makeBoomError(code) },
      });
      // Wait deterministically for the async close handler (including fsync/quarantine) to emit
      await waitFor(() => events.length > eventsBefore, `disconnect event for close code ${code ?? 'none'}`);
    };

    await transport.connect();

    // 515 -> clean auto-reconnect with delay 0
    await emitClose(515);
    expect(events.at(-1)).toMatchObject({
      event: 'disconnect',
      payload: {
        disconnect: { code: 515, reason: 'restart_required', action: 'reconnect_clean', ownerAlert: false },
        quarantined: false,
      },
    });
    expect(scheduled.at(-1)?.delayMs).toBe(0);
    const socketsBefore515Reconnect = sockets.length;
    scheduled.at(-1)?.fn();
    await waitFor(() => sockets.length > socketsBefore515Reconnect, '515 reconnect socket created');

    // 408, 428, 503 -> bounded exponential backoff (1000 -> 2000 -> 4000 -> 4000)
    for (const [code, expectedDelay] of [
      [408, 1000],
      [428, 2000],
      [503, 4000],
      [503, 4000],
    ] as const) {
      await emitClose(code);
      expect(events.at(-1)).toMatchObject({
        event: 'disconnect',
        payload: {
          disconnect: { code, action: 'reconnect_backoff', ownerAlert: false },
          quarantined: false,
        },
      });
      expect(scheduled.at(-1)?.delayMs).toBe(expectedDelay);
      const socketsBeforeReconnect = sockets.length;
      scheduled.at(-1)?.fn();
      await waitFor(() => sockets.length > socketsBeforeReconnect, `${code} reconnect socket created`);
    }

    // Halt codes: 440, 403, 411, 500, and unknown 499 -> halt_alert + zero reconnect
    for (const code of [440, 403, 411, 500, 499]) {
      const scheduledBefore = scheduled.length;
      await emitClose(code);
      expect(transport.getState()).toBe('halted');
      expect(scheduled.length).toBe(scheduledBefore);
      expect(events.at(-1)).toMatchObject({
        event: 'disconnect',
        payload: {
          disconnect: {
            code: code === 499 ? 'unknown' : code,
            rawCode: code,
            action: 'halt_alert',
            ownerAlert: true,
          },
          quarantined: false,
        },
      });
      // Reconnect manually for next code test
      await transport.connect();
    }

    // 401 -> halt_quarantine_unlink + moves creds.json to quarantine/
    const activeBefore401 = sockets.at(-1);
    activeBefore401?.emit('creds.update', { registered: true });
    await waitFor(
      () => fileExists(join(authDir, CREDS_FILENAME)),
      'creds.json persisted before 401 quarantine',
    );
    await expect(stat(join(authDir, CREDS_FILENAME))).resolves.toBeDefined();

    const scheduledBefore401 = scheduled.length;
    await emitClose(401);
    expect(transport.getState()).toBe('halted');
    expect(scheduled.length).toBe(scheduledBefore401);
    expect(events.at(-1)).toMatchObject({
      event: 'disconnect',
      payload: {
        disconnect: {
          code: 401,
          reason: 'logged_out',
          action: 'halt_quarantine_unlink',
          ownerAlert: true,
        },
        quarantined: true,
      },
    });
    await expect(stat(join(authDir, CREDS_FILENAME))).rejects.toThrow();
    const quarantinedEntries = await readdir(join(authDir, QUARANTINE_DIRNAME));
    expect(quarantinedEntries.length).toBe(1);
  });

  it('streams QR without logging/persisting, normalizes E.164 pairing codes only while connecting, and wipes auth on unlink', async () => {
    const authDir = await makeTempDir();
    const logLines: string[] = [];
    const logSink = new Writable({
      write(chunk: Buffer, _encoding, cb) {
        logLines.push(chunk.toString('utf8'));
        cb();
      },
    });
    const logger = pino(
      {
        level: 'trace',
        redact: [...REDACTED_LOG_PATHS],
      },
      logSink,
    );

    const fakeSocket = createFakeSocket();
    const events: TransportPushEvent[] = [];

    const transport = await BaileysAccountTransport.create({
      authDir,
      proxyUrl: 'http://127.0.0.1:3128',
      logger,
      socketFactory: () => fakeSocket.socket,
    });
    transports.push(transport);
    transport.onEvent((ev) => events.push(ev));

    // Pairing code rejected while idle
    await expect(transport.linkPairingCode('+15551234567')).rejects.toThrow(GatewayError);
    expect(fakeSocket.pairingRequests).toHaveLength(0);

    // Invalid E.164 rejected
    await transport.linkQr();
    await expect(transport.linkPairingCode('+123')).rejects.toThrow(GatewayError);
    await expect(transport.linkPairingCode('not-a-number')).rejects.toThrow(GatewayError);

    // QR streaming works and never logs or writes QR to disk
    const secretQr = '2@SUPER_SECRET_QR_TOKEN_DO_NOT_LOG_987654321';
    fakeSocket.emit('connection.update', { qr: secretQr });
    expect(events.at(-1)).toMatchObject({
      event: 'qr',
      payload: { qr: secretQr },
    });

    // Pairing code works while connecting, strips leading '+', emits event, never logs
    const pairingCode = await transport.linkPairingCode('+15551234567');
    expect(pairingCode).toBe('ABCD-EFGH');
    expect(fakeSocket.pairingRequests).toEqual(['15551234567']);
    expect(events.at(-1)).toMatchObject({
      event: 'pairingCode',
      payload: { pairingCode: 'ABCD-EFGH' },
    });

    // Once open, pairing code is rejected
    fakeSocket.emit('connection.update', { connection: 'open' });
    await expect(transport.linkPairingCode('+15551234567')).rejects.toThrow(GatewayError);

    // Verify zero QR or pairingCode leaked into logs or authDir
    const allLogs = logLines.join('\n');
    expect(allLogs).not.toContain(secretQr);
    expect(allLogs).not.toContain('ABCD-EFGH');

    // Persist creds + seenOutboxIds, then wipeAuth
    fakeSocket.emit('creds.update', { registered: true });
    await waitFor(
      () => fileExists(join(authDir, CREDS_FILENAME)),
      'creds.json persisted before wipeAuth',
    );
    await transport.tombstoneOutbox('out-wipe-1');
    await expect(stat(join(authDir, SEEN_OUTBOX_FILENAME))).resolves.toBeDefined();

    const wipeRes = await transport.wipeAuth();
    expect(wipeRes).toEqual({ wiped: true });
    expect(transport.getState()).toBe('idle');
    expect(fakeSocket.ended).toBe(true);
    await expect(stat(join(authDir, CREDS_FILENAME))).rejects.toThrow();
    await expect(stat(join(authDir, SEEN_OUTBOX_FILENAME))).rejects.toThrow();
    expect(await transport.queryOutboxSeen('out-wipe-1')).toEqual({ seen: false, tombstoned: false });
  });

  it('verifies SHA-256 on blobStream upload, downloads media on demand via fetchAgent, and handles best-effort menu replies', async () => {
    const authDir = await makeTempDir();
    const fakeSocket = createFakeSocket();
    const fakeGen = makeFakeGenerateMessage();
    const downloadCalls: { msgId: string; options: MediaDownloadOptions }[] = [];
    const events: TransportPushEvent[] = [];

    const transport = await BaileysAccountTransport.create({
      authDir,
      proxyUrl: 'http://127.0.0.1:3128',
      socketFactory: () => fakeSocket.socket,
      generateMessage: fakeGen.fn,
      downloadMediaStream: (msg, options) => {
        downloadCalls.push({ msgId: msg.key.id ?? '', options });
        return Promise.resolve(
          streamFromChunks([Buffer.from('hello '), Buffer.from('downloaded-media')]),
        );
      },
    });
    transports.push(transport);
    transport.onEvent((ev) => events.push(ev));

    await transport.connect();
    fakeSocket.emit('connection.update', { connection: 'open' });

    // 1. Valid SHA-256 media upload succeeds and omits native thumbnails
    const imageBytes = Buffer.from('fake-png-payload-bytes-1234567890');
    const validUpload = await transport.sendMedia({
      outboxId: 'out-media-ok',
      messageId: 'MSG-MEDIA-OK',
      recipientJid: '15551234567@s.whatsapp.net',
      blobStream: streamFromChunks([imageBytes.subarray(0, 10), imageBytes.subarray(10)]),
      sha256: sha256Hex(imageBytes),
      mimeType: 'image/png',
      fileName: 'photo.png',
      sizeBytes: imageBytes.byteLength,
      caption: 'nice photo',
    });
    expect(validUpload).toEqual({ outcome: 'written' });
    expect(fakeGen.calls[0]?.content).toMatchObject({
      mimetype: 'image/png',
      caption: 'nice photo',
      jpegThumbnail: '',
    });

    // 2. Mismatched SHA-256 aborts BEFORE generateWAMessage / CDN upload / relayMessage
    const genCountBefore = fakeGen.calls.length;
    const relayCountBefore = fakeSocket.relayed.length;
    const badDigestUpload = await transport.sendMedia({
      outboxId: 'out-media-bad-sha',
      messageId: 'MSG-MEDIA-BAD',
      recipientJid: '15551234567@s.whatsapp.net',
      blobStream: streamFromChunks([Buffer.from('tampered-bytes')]),
      sha256: '0'.repeat(64),
      mimeType: 'application/pdf',
      fileName: 'invoice.pdf',
      sizeBytes: 14,
    });
    expect(badDigestUpload).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_MEDIA_INVALID',
    });
    expect(fakeGen.calls.length).toBe(genCountBefore);
    expect(fakeSocket.relayed.length).toBe(relayCountBefore);

    // 3. Undeclared filePath rejected by strict schema
    const badPathUpload = await transport.sendMedia({
      outboxId: 'out-media-path',
      messageId: 'MSG-MEDIA-PATH',
      recipientJid: '15551234567@s.whatsapp.net',
      blobStream: streamFromChunks([imageBytes]),
      sha256: sha256Hex(imageBytes),
      mimeType: 'image/png',
      fileName: 'photo.png',
      sizeBytes: imageBytes.byteLength,
      filePath: '/etc/passwd',
    } as unknown as TransportSendMediaInput);
    expect(badPathUpload).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_VALIDATION',
    });

    // 4. Inbound media triggers ZERO automatic downloads and sanitizes untrusted fields
    fakeSocket.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: { id: 'IN-MEDIA-1', remoteJid: '15551234567@s.whatsapp.net', fromMe: false },
          pushName: 'Alice\u202Eevil',
          messageTimestamp: 1700000100,
          message: {
            documentMessage: {
              mimetype: 'application/pdf',
              fileName: 'report\u200B.pdf',
              caption: 'See attached',
              fileLength: 22,
            },
          },
        },
      ],
    });
    expect(downloadCalls).toHaveLength(0);
    const inboundEv = events.find((e) => e.event === 'inboundMessage');
    expect(inboundEv).toBeDefined();
    if (inboundEv?.event === 'inboundMessage') {
      expect(inboundEv.payload.hasMedia).toBe(true);
      expect(inboundEv.payload.mediaMimeType).toBe('application/pdf');
      expect(inboundEv.payload.fields.pushName?.value).toBe('Aliceevil');
      expect(inboundEv.payload.fields.fileName?.value).toBe('report.pdf');
      expect(inboundEv.payload.fields.untrusted).toBe(true);
    }

    // 5. On-demand downloadMedia enforces maxBytes and uses fetchAgent dispatcher
    await expect(
      transport.downloadMedia({
        messageId: 'IN-MEDIA-1',
        remoteJid: '15551234567@s.whatsapp.net',
        maxBytes: 10,
      }),
    ).rejects.toMatchObject({ code: 'ERR_MEDIA_TOO_LARGE' });
    expect(downloadCalls).toHaveLength(0);

    const downloaded = await transport.downloadMedia({
      messageId: 'IN-MEDIA-1',
      remoteJid: '15551234567@s.whatsapp.net',
      maxBytes: 1024,
    });
    expect(downloadCalls).toHaveLength(1);
    expect(
      (downloadCalls[0]?.options.options as unknown as { dispatcher?: unknown }).dispatcher,
    ).toBe(transport.getProxyAgents().fetchAgent);
    expect(downloaded.mimeType).toBe('application/pdf');
    expect(downloaded.fileName).toBe('report\u200B.pdf');
    expect(downloaded.sizeBytes).toBe(22);
    expect(downloaded.sha256).toBe(sha256Hex(Buffer.from('hello downloaded-media')));

    const downloadedChunks: Uint8Array[] = [];
    for await (const chunk of downloaded.blobStream) {
      downloadedChunks.push(chunk);
    }
    expect(Buffer.concat(downloadedChunks).toString('utf8')).toBe('hello downloaded-media');

    // 6. Best-effort menu replies: buttons, list, native_flow, and unsupported fallback
    fakeSocket.emit('messages.upsert', {
      type: 'notify',
      messages: [
        {
          key: { id: 'MENU-BTN', remoteJid: '15551234567@s.whatsapp.net', fromMe: false },
          message: { buttonsMessage: { contentText: 'Pick a button' } },
        },
        {
          key: { id: 'MENU-LIST', remoteJid: '15551234567@s.whatsapp.net', fromMe: false },
          message: { listMessage: { description: 'Pick from list' } },
        },
        {
          key: { id: 'MENU-FLOW', remoteJid: '15551234567@s.whatsapp.net', fromMe: false },
          message: { interactiveMessage: { body: { text: 'Native flow' } } },
        },
        {
          key: { id: 'PLAIN-TEXT', remoteJid: '15551234567@s.whatsapp.net', fromMe: false },
          message: { conversation: 'Not a menu' },
        },
      ],
    });

    expect(
      await transport.sendMenuReply({
        outboxId: 'out-menu-btn',
        messageId: 'MSG-MENU-BTN',
        recipientJid: '15551234567@s.whatsapp.net',
        targetMessageId: 'MENU-BTN',
        selectedOptionId: 'btn-1',
        selectedText: 'Yes',
      }),
    ).toEqual({ outcome: 'written' });
    expect(fakeSocket.relayed.at(-1)?.message.buttonsResponseMessage?.selectedButtonId).toBe('btn-1');

    expect(
      await transport.sendMenuReply({
        outboxId: 'out-menu-list',
        messageId: 'MSG-MENU-LIST',
        recipientJid: '15551234567@s.whatsapp.net',
        targetMessageId: 'MENU-LIST',
        selectedOptionId: 'row-2',
        selectedText: 'Option Two',
      }),
    ).toEqual({ outcome: 'written' });
    expect(fakeSocket.relayed.at(-1)?.message.listResponseMessage?.singleSelectReply?.selectedRowId).toBe(
      'row-2',
    );

    expect(
      await transport.sendMenuReply({
        outboxId: 'out-menu-flow',
        messageId: 'MSG-MENU-FLOW',
        recipientJid: '15551234567@s.whatsapp.net',
        targetMessageId: 'MENU-FLOW',
        selectedOptionId: 'flow-opt-3',
      }),
    ).toEqual({ outcome: 'written' });
    expect(
      fakeSocket.relayed.at(-1)?.message.interactiveResponseMessage?.nativeFlowResponseMessage
        ?.paramsJson,
    ).toBe(JSON.stringify({ id: 'flow-opt-3' }));

    // Plain text or unknown target cleanly falls back to ERR_UNSUPPORTED_OPERATION
    const unsupportedPlain = await transport.sendMenuReply({
      outboxId: 'out-menu-unsupported',
      messageId: 'MSG-MENU-UNSUP',
      recipientJid: '15551234567@s.whatsapp.net',
      targetMessageId: 'PLAIN-TEXT',
      selectedOptionId: 'x',
    });
    expect(unsupportedPlain).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_UNSUPPORTED_OPERATION',
    });
    const unsupportedMissing = await transport.sendMenuReply({
      outboxId: 'out-menu-missing',
      messageId: 'MSG-MENU-MISS',
      recipientJid: '15551234567@s.whatsapp.net',
      targetMessageId: 'DOES-NOT-EXIST',
      selectedOptionId: 'x',
    });
    expect(unsupportedMissing).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_UNSUPPORTED_OPERATION',
    });
  });

  it('rejects invalid proxy URLs during create()', async () => {
    const authDir = await makeTempDir();
    const spy = vi.fn();
    await expect(
      BaileysAccountTransport.create({
        authDir,
        proxyUrl: 'ftp://not-allowed:21',
        socketFactory: spy,
      }),
    ).rejects.toMatchObject({ code: 'ERR_VALIDATION' });
    expect(spy).not.toHaveBeenCalled();
  });
});
