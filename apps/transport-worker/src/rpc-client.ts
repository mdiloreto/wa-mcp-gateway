import { createConnection, type Socket } from 'node:net';
import {
  GatewayError,
  RpcCommandRequestSchema,
  RpcCommandResponseSchema,
  RpcFrameDecoder,
  RpcHandshakeChallengeSchema,
  RpcHandshakeResponseSchema,
  RpcHandshakeResultSchema,
  RpcPushEventSchema,
  computeHandshakeHmac,
  encodeControlFrame,
  isGatewayError,
  type AccountTransport,
  type ErrorEnvelope,
  type RpcCommandRequest,
  type RpcCommandResponse,
  type RpcPushEvent,
  type TransportPushEvent,
} from '@wa-mcp-gateway/core-contracts';
import { createRedactedTransportLogger } from '@wa-mcp-gateway/transport-baileys';
import type { Logger } from 'pino';
import { InboundBlobStreamChannel, writeBlobStreamChunks } from './blob-stream-channel.js';

export interface TransportRpcWorkerOptions {
  readonly slotId: string;
  readonly brokerHost: string;
  readonly brokerPort: number;
  readonly slotSecret: string;
  readonly transport: AccountTransport;
  readonly logger?: Logger;
  readonly handshakeTimeoutMs?: number;
  readonly onConnectionLost?: () => void;
}

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_CONCURRENT_BLOB_STREAMS = 16;

function toSafeErrorEnvelope(error: unknown): ErrorEnvelope {
  if (isGatewayError(error)) {
    return error.toEnvelope();
  }
  return {
    code: 'ERR_TRANSPORT_DISCONNECTED',
    message: 'Transport command failed',
    retryable: true,
  };
}

/**
 * Authenticated per-slot Transport RPC Worker client.
 *
 * Connects to the Broker's slot RPC TCP endpoint using `core-contracts` binary framing,
 * completes the HMAC-SHA256 challenge-response handshake using the slot secret,
 * dispatches all 12 RPC commands to `AccountTransport`, streams `blobStream` chunks
 * bidirectionally, and pushes all 7 `TransportPushEvent` types to the broker.
 */
export class TransportRpcWorker {
  private readonly slotId: string;
  private readonly brokerHost: string;
  private readonly brokerPort: number;
  private readonly slotSecret: string;
  private readonly transport: AccountTransport;
  private readonly logger: Logger;
  private readonly handshakeTimeoutMs: number;
  private readonly onConnectionLost: (() => void) | undefined;

  private readonly decoder = new RpcFrameDecoder();
  private readonly inboundStreams = new Map<string, InboundBlobStreamChannel>();
  private socket: Socket | null = null;
  private authenticated = false;
  private stopped = false;
  private unsubscribeTransportEvents: (() => void) | null = null;
  private writeChain: Promise<void> = Promise.resolve();

  private handshakeResolve: (() => void) | null = null;
  private handshakeReject: ((error: Error) => void) | null = null;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;

  public constructor(options: TransportRpcWorkerOptions) {
    this.slotId = options.slotId;
    this.brokerHost = options.brokerHost;
    this.brokerPort = options.brokerPort;
    this.slotSecret = options.slotSecret;
    this.transport = options.transport;
    this.logger = options.logger ?? createRedactedTransportLogger();
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    this.onConnectionLost = options.onConnectionLost;
  }

  public isAuthenticated(): boolean {
    return this.authenticated;
  }

  public async start(): Promise<void> {
    if (this.socket !== null) {
      return;
    }
    this.stopped = false;
    this.authenticated = false;
    this.decoder.reset();

    await new Promise<void>((resolve, reject) => {
      this.handshakeResolve = resolve;
      this.handshakeReject = reject;

      const sock = createConnection({ host: this.brokerHost, port: this.brokerPort });
      this.socket = sock;

      this.handshakeTimer = setTimeout(() => {
        const timeoutErr = new GatewayError(
          'ERR_UNAUTHORIZED',
          'Timed out waiting for broker RPC handshake',
        );
        this.failHandshake(timeoutErr);
        sock.destroy(timeoutErr);
      }, this.handshakeTimeoutMs);

      sock.on('data', (chunk: Buffer) => {
        this.handleIncomingBytes(chunk);
      });

      sock.on('error', (err: Error) => {
        this.logger.error({ slotId: this.slotId, err: err.message }, 'Slot RPC socket error');
        this.failHandshake(err);
        this.abortAllInboundStreams(err);
      });

      sock.on('close', () => {
        const wasAuthenticated = this.authenticated;
        this.authenticated = false;
        this.detachTransportEvents();
        const closeErr = new GatewayError('ERR_SLOT_OFFLINE', 'Broker RPC connection closed');
        this.failHandshake(closeErr);
        this.abortAllInboundStreams(closeErr);
        if (this.socket === sock) {
          this.socket = null;
        }
        if (wasAuthenticated && !this.stopped) {
          this.onConnectionLost?.();
        }
      });
    });
  }

  public async stop(): Promise<void> {
    this.stopped = true;
    this.authenticated = false;
    this.clearHandshakeTimer();
    this.detachTransportEvents();
    this.abortAllInboundStreams(new GatewayError('ERR_SLOT_OFFLINE', 'Transport worker stopping'));

    const sock = this.socket;
    this.socket = null;
    if (sock !== null && !sock.destroyed) {
      await new Promise<void>((resolve) => {
        sock.once('close', resolve);
        sock.end();
        sock.destroy();
      });
    }
  }

  private handleIncomingBytes(data: Buffer): void {
    let frames;
    try {
      frames = this.decoder.push(data);
    } catch (error) {
      const err = error instanceof Error ? error : new Error('RPC frame decode failed');
      this.failHandshake(err);
      this.abortAllInboundStreams(err);
      this.socket?.destroy(err);
      return;
    }

    for (const frame of frames) {
      if (frame.kind === 'control') {
        this.handleControlPayload(frame.payload);
      } else {
        if (!this.authenticated) {
          const err = new GatewayError(
            'ERR_UNAUTHORIZED',
            'Received blobChunk before completing HMAC handshake',
          );
          this.failHandshake(err);
          this.socket?.destroy(err);
          return;
        }
        const channel = this.getOrCreateInboundStream(frame.chunk.header.streamId);
        if (channel === null) {
          this.socket?.destroy(
            new GatewayError('ERR_RATE_LIMITED', 'Too many concurrent inbound blob streams'),
          );
          return;
        }
        channel.pushChunk(frame.chunk.header, frame.chunk.data);
      }
    }
  }

  private handleControlPayload(payload: unknown): void {
    if (!this.authenticated) {
      this.handleHandshakeMessage(payload);
      return;
    }

    const parsedCommand = RpcCommandRequestSchema.safeParse(payload);
    if (!parsedCommand.success) {
      const requestId =
        typeof payload === 'object' &&
        payload !== null &&
        'requestId' in payload &&
        typeof (payload as { requestId?: unknown }).requestId === 'string'
          ? (payload as { requestId: string }).requestId
          : undefined;
      if (requestId !== undefined) {
        void this.sendControlMessage(
          RpcCommandResponseSchema.parse({
            type: 'response',
            requestId,
            ok: false,
            error: new GatewayError('ERR_VALIDATION', 'Invalid RPC command payload').toEnvelope(),
          }),
        );
      }
      return;
    }

    void this.dispatchCommand(parsedCommand.data);
  }

  private handleHandshakeMessage(payload: unknown): void {
    const challenge = RpcHandshakeChallengeSchema.safeParse(payload);
    if (challenge.success) {
      if (challenge.data.slotId !== this.slotId) {
        const mismatchErr = new GatewayError(
          'ERR_UNAUTHORIZED',
          `Broker challenge slotId '${challenge.data.slotId}' does not match worker slotId '${this.slotId}'`,
        );
        this.failHandshake(mismatchErr);
        this.socket?.destroy(mismatchErr);
        return;
      }

      const hmacHex = computeHandshakeHmac(
        this.slotSecret,
        challenge.data.slotId,
        challenge.data.nonce,
      );
      const response = RpcHandshakeResponseSchema.parse({
        type: 'auth.response',
        slotId: this.slotId,
        nonce: challenge.data.nonce,
        hmacHex,
      });
      void this.sendControlMessage(response);
      return;
    }

    const result = RpcHandshakeResultSchema.safeParse(payload);
    if (result.success) {
      if (!result.data.ok || result.data.slotId !== this.slotId) {
        const authErr = new GatewayError(
          result.data.errorCode ?? 'ERR_UNAUTHORIZED',
          'Broker rejected slot RPC HMAC handshake',
        );
        this.failHandshake(authErr);
        this.socket?.destroy(authErr);
        return;
      }

      this.authenticated = true;
      this.clearHandshakeTimer();
      this.attachTransportEvents();
      const resolve = this.handshakeResolve;
      this.handshakeResolve = null;
      this.handshakeReject = null;
      resolve?.();
      return;
    }

    const protoErr = new GatewayError(
      'ERR_UNAUTHORIZED',
      'Unexpected control frame received during RPC handshake',
    );
    this.failHandshake(protoErr);
    this.socket?.destroy(protoErr);
  }

  private async dispatchCommand(req: RpcCommandRequest): Promise<void> {
    try {
      const response = await this.executeCommand(req);
      await this.sendControlMessage(RpcCommandResponseSchema.parse(response));
    } catch (error) {
      const errResponse: RpcCommandResponse = {
        type: 'response',
        requestId: req.requestId,
        ok: false,
        error: toSafeErrorEnvelope(error),
      };
      await this.sendControlMessage(RpcCommandResponseSchema.parse(errResponse));
    }
  }

  private async executeCommand(req: RpcCommandRequest): Promise<RpcCommandResponse> {
    switch (req.command) {
      case 'connect': {
        await this.transport.connect();
        return { type: 'response', requestId: req.requestId, ok: true, result: { ok: true } };
      }
      case 'disconnect': {
        await this.transport.disconnect();
        return { type: 'response', requestId: req.requestId, ok: true, result: { ok: true } };
      }
      case 'linkQr': {
        await this.transport.linkQr();
        return { type: 'response', requestId: req.requestId, ok: true, result: { ok: true } };
      }
      case 'linkPairingCode': {
        const pairingCode = await this.transport.linkPairingCode(req.params.phoneNumberE164);
        return {
          type: 'response',
          requestId: req.requestId,
          ok: true,
          result: { pairingCode },
        };
      }
      case 'sendText': {
        const result = await this.transport.sendText(req.params);
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
      case 'sendMedia': {
        const streamId = req.params.streamId;
        const channel = this.getOrCreateInboundStream(streamId);
        if (channel === null) {
          return {
            type: 'response',
            requestId: req.requestId,
            ok: true,
            result: { outcome: 'failed_prewrite', errorCode: 'ERR_RATE_LIMITED' },
          };
        }
        try {
          const result = await this.transport.sendMedia({
            ...req.params.metadata,
            blobStream: channel,
          });
          return { type: 'response', requestId: req.requestId, ok: true, result };
        } finally {
          this.inboundStreams.delete(streamId);
        }
      }
      case 'sendMenuReply': {
        const result = await this.transport.sendMenuReply(req.params);
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
      case 'downloadMedia': {
        const downloaded = await this.transport.downloadMedia(req.params.request);
        await this.enqueueWrite(async (sock) => {
          await writeBlobStreamChunks(sock, req.params.streamId, downloaded.blobStream);
        });
        return {
          type: 'response',
          requestId: req.requestId,
          ok: true,
          result: {
            streamId: req.params.streamId,
            sha256: downloaded.sha256,
            mimeType: downloaded.mimeType,
            sizeBytes: downloaded.sizeBytes,
            fileName: downloaded.fileName,
          },
        };
      }
      case 'queryOutboxSeen': {
        const result = await this.transport.queryOutboxSeen(req.params.outboxId);
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
      case 'tombstoneOutbox': {
        const result = await this.transport.tombstoneOutbox(req.params.outboxId);
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
      case 'wipeAuth': {
        const result = await this.transport.wipeAuth();
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
      case 'createGroup': {
        if (typeof this.transport.createGroup !== 'function') {
          throw new GatewayError(
            'ERR_UNSUPPORTED_OPERATION',
            'Active transport does not support createGroup',
          );
        }
        const result = await this.transport.createGroup(req.params);
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
      case 'fetchHistory': {
        if (typeof this.transport.fetchHistory !== 'function') {
          throw new GatewayError(
            'ERR_UNSUPPORTED_OPERATION',
            'Active transport does not support fetchHistory',
          );
        }
        const result = await this.transport.fetchHistory(req.params);
        return { type: 'response', requestId: req.requestId, ok: true, result };
      }
    }
  }

  private attachTransportEvents(): void {
    this.detachTransportEvents();
    this.unsubscribeTransportEvents = this.transport.onEvent((event: TransportPushEvent) => {
      if (!this.authenticated || this.stopped) {
        return;
      }
      const rpcEvent: RpcPushEvent = RpcPushEventSchema.parse({
        type: 'event',
        slotId: this.slotId,
        event: event.event,
        payload: event.payload,
        timestamp: event.timestamp,
      });
      void this.sendControlMessage(rpcEvent).catch((error: unknown) => {
        this.logger.error(
          { slotId: this.slotId, event: event.event, err: error instanceof Error ? error.message : 'unknown' },
          'Failed to push transport event to broker',
        );
      });
    });
  }

  private detachTransportEvents(): void {
    if (this.unsubscribeTransportEvents !== null) {
      this.unsubscribeTransportEvents();
      this.unsubscribeTransportEvents = null;
    }
  }

  private getOrCreateInboundStream(streamId: string): InboundBlobStreamChannel | null {
    const existing = this.inboundStreams.get(streamId);
    if (existing !== undefined) {
      return existing;
    }
    if (this.inboundStreams.size >= MAX_CONCURRENT_BLOB_STREAMS) {
      return null;
    }
    const created = new InboundBlobStreamChannel(streamId);
    this.inboundStreams.set(streamId, created);
    return created;
  }

  private abortAllInboundStreams(error: Error): void {
    for (const channel of this.inboundStreams.values()) {
      channel.abort(error);
    }
    this.inboundStreams.clear();
  }

  private sendControlMessage(message: unknown): Promise<void> {
    const frame = encodeControlFrame(message);
    return this.enqueueWrite(async (sock) => {
      if (!sock.write(frame)) {
        await new Promise<void>((resolve) => {
          sock.once('drain', resolve);
        });
      }
    });
  }

  private enqueueWrite(work: (sock: Socket) => Promise<void>): Promise<void> {
    const next = this.writeChain.then(async () => {
      const sock = this.socket;
      if (sock === null || sock.destroyed) {
        return;
      }
      await work(sock);
    });
    this.writeChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private clearHandshakeTimer(): void {
    if (this.handshakeTimer !== null) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
  }

  private failHandshake(error: Error): void {
    this.clearHandshakeTimer();
    const reject = this.handshakeReject;
    this.handshakeResolve = null;
    this.handshakeReject = null;
    reject?.(error);
  }
}
