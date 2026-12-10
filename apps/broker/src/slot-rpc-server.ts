import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import {
  GatewayError,
  RpcCommandRequestSchema,
  RpcCommandResponseSchema,
  RpcDownloadMediaResponseResultSchema,
  RpcFrameDecoder,
  RpcHandshakeChallengeSchema,
  RpcHandshakeResponseSchema,
  RpcHandshakeResultSchema,
  RpcPushEventSchema,
  TransportCreateGroupInputSchema,
  TransportCreateGroupResultSchema,
  TransportFetchHistoryInputSchema,
  TransportFetchHistoryResultSchema,
  TransportOutboxSeenResultSchema,
  TransportSendResultSchema,
  TransportTombstoneResultSchema,
  TransportWipeAuthResultSchema,
  encodeControlFrame,
  verifyHandshakeHmac,
  type RpcCommandRequest,
  type RpcCommandResponse,
  type RpcPushEvent,
  type TransportCreateGroupInput,
  type TransportCreateGroupResult,
  type TransportDownloadMediaInput,
  type TransportFetchHistoryInput,
  type TransportFetchHistoryResult,
  type TransportMediaMetadata,
  type TransportOutboxSeenResult,
  type TransportSendMenuReplyInput,
  type TransportSendResult,
  type TransportSendTextInput,
  type TransportTombstoneResult,
  type TransportWipeAuthResult,
} from '@wa-mcp-gateway/core-contracts';
import type { Logger } from 'pino';
import { InboundBlobStreamChannel, writeBlobStreamChunks } from './blob-stream.js';

export interface SlotListenerConfig {
  readonly slotId: string;
  readonly host?: string;
  readonly port: number;
  readonly secret: string;
}

export interface SlotEndpointInfo {
  readonly slotId: string;
  readonly host: string;
  readonly port: number;
  readonly online: boolean;
}

export interface SlotSecurityViolation {
  readonly slotId: string;
  readonly kind: 'handshake_failed' | 'slot_spoof' | 'unauthenticated_frame' | 'invalid_frame';
  readonly reason: string;
}

export interface SlotRpcServerOptions {
  readonly slots: readonly SlotListenerConfig[];
  readonly logger: Logger;
  readonly handshakeTimeoutMs?: number;
  readonly commandTimeoutMs?: number;
  readonly onEvent?: (slotId: string, event: RpcPushEvent) => void;
  readonly onSlotOnline?: (slotId: string) => void;
  readonly onSlotOffline?: (slotId: string) => void;
  readonly onSecurityViolation?: (violation: SlotSecurityViolation) => void;
}

export interface DownloadedMediaBuffer {
  readonly bytes: Buffer;
  readonly sha256: string;
  readonly mimeType: string;
  readonly sizeBytes: number;
  readonly fileName: string;
}

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const DEFAULT_COMMAND_TIMEOUT_MS = 30_000;
// Must outlast the transport's overall ON_DEMAND history wait (30s) plus RPC overhead.
const FETCH_HISTORY_COMMAND_TIMEOUT_MS = 45_000;
const MAX_CONCURRENT_INBOUND_STREAMS = 16;

interface PendingCommand {
  readonly resolve: (response: RpcCommandResponse) => void;
  readonly reject: (error: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

class AuthenticatedSlotSession {
  public readonly slotId: string;
  private readonly socket: Socket;
  private readonly logger: Logger;
  private readonly pendingCommands = new Map<string, PendingCommand>();
  private readonly inboundStreams = new Map<string, InboundBlobStreamChannel>();
  private writeChain: Promise<void> = Promise.resolve();
  private closed = false;

  public constructor(slotId: string, socket: Socket, logger: Logger) {
    this.slotId = slotId;
    this.socket = socket;
    this.logger = logger;
  }

  public isOpen(): boolean {
    return !this.closed && !this.socket.destroyed;
  }

  public registerInboundStream(streamId: string, maxBytes: number): InboundBlobStreamChannel {
    if (this.inboundStreams.size >= MAX_CONCURRENT_INBOUND_STREAMS) {
      throw new GatewayError('ERR_RATE_LIMITED', 'Too many concurrent inbound media streams');
    }
    const channel = new InboundBlobStreamChannel(streamId, maxBytes);
    this.inboundStreams.set(streamId, channel);
    return channel;
  }

  public deleteInboundStream(streamId: string): void {
    this.inboundStreams.delete(streamId);
  }

  public handleBlobChunk(
    header: { readonly streamId: string; readonly seq: number; readonly final: boolean; readonly byteLength: number },
    data: Uint8Array,
  ): void {
    const channel = this.inboundStreams.get(header.streamId);
    if (channel === undefined) {
      this.logger.warn(
        { slotId: this.slotId, streamId: header.streamId },
        'Dropping blobChunk for unknown inbound stream',
      );
      return;
    }
    channel.pushChunk(header, data);
  }

  public handleResponse(response: RpcCommandResponse): void {
    const pending = this.pendingCommands.get(response.requestId);
    if (pending === undefined) {
      return;
    }
    this.pendingCommands.delete(response.requestId);
    clearTimeout(pending.timer);
    pending.resolve(response);
  }

  public sendCommand(
    request: RpcCommandRequest,
    timeoutMs: number,
    blobUpload?: { readonly streamId: string; readonly stream: AsyncIterable<Uint8Array> },
  ): Promise<RpcCommandResponse> {
    if (!this.isOpen()) {
      return Promise.reject(new GatewayError('ERR_SLOT_OFFLINE', `Slot '${this.slotId}' is offline`));
    }

    const validated = RpcCommandRequestSchema.parse(request);
    const frame = encodeControlFrame(validated);

    return new Promise<RpcCommandResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingCommands.delete(validated.requestId);
        reject(
          new GatewayError(
            'ERR_TRANSPORT_DISCONNECTED',
            `Timed out waiting for slot '${this.slotId}' RPC response to '${validated.command}'`,
          ),
        );
      }, timeoutMs);

      this.pendingCommands.set(validated.requestId, { resolve, reject, timer });

      void this.enqueueWrite(async (sock) => {
        if (!sock.write(frame)) {
          await new Promise<void>((res) => {
            sock.once('drain', res);
          });
        }
        if (blobUpload !== undefined) {
          await writeBlobStreamChunks(sock, blobUpload.streamId, blobUpload.stream);
        }
      }).catch((err: unknown) => {
        const pending = this.pendingCommands.get(validated.requestId);
        if (pending !== undefined) {
          this.pendingCommands.delete(validated.requestId);
          clearTimeout(pending.timer);
          pending.reject(
            err instanceof Error
              ? err
              : new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'Failed to write RPC command'),
          );
        }
      });
    });
  }

  public close(reason: Error): void {
    if (this.closed) {
      return;
    }
    this.closed = true;

    for (const [reqId, pending] of this.pendingCommands) {
      clearTimeout(pending.timer);
      pending.reject(reason);
      this.pendingCommands.delete(reqId);
    }

    for (const channel of this.inboundStreams.values()) {
      channel.abort(reason);
    }
    this.inboundStreams.clear();

    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
  }

  private enqueueWrite(work: (sock: Socket) => Promise<void>): Promise<void> {
    const next = this.writeChain.then(async () => {
      if (this.closed || this.socket.destroyed) {
        throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${this.slotId}' socket closed`);
      }
      await work(this.socket);
    });
    this.writeChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
}

interface ManagedSlot {
  readonly config: SlotListenerConfig;
  readonly server: Server;
  readonly sockets: Set<Socket>;
  boundHost: string;
  boundPort: number;
  activeSession: AuthenticatedSlotSession | null;
}

/**
 * Per-slot authenticated Transport RPC server.
 *
 * Opens one dedicated TCP listener per pre-provisioned slot (`slot-1..N`),
 * executes HMAC-SHA256 challenge-response bound strictly to that slot's secret,
 * rejects spoofed `slotId` or undeclared `accountId` fields on push events,
 * and exposes typed RPC methods + 64 KiB `blobStream` transfers.
 */
export class SlotRpcServer {
  private readonly slots = new Map<string, ManagedSlot>();
  private readonly logger: Logger;
  private readonly handshakeTimeoutMs: number;
  private readonly commandTimeoutMs: number;
  private readonly onEvent?: (slotId: string, event: RpcPushEvent) => void;
  private readonly onSlotOnline?: (slotId: string) => void;
  private readonly onSlotOffline?: (slotId: string) => void;
  private readonly onSecurityViolation?: (violation: SlotSecurityViolation) => void;
  private started = false;

  public constructor(options: SlotRpcServerOptions) {
    this.logger = options.logger;
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    this.commandTimeoutMs = options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
    if (options.onEvent !== undefined) {
      this.onEvent = options.onEvent;
    }
    if (options.onSlotOnline !== undefined) {
      this.onSlotOnline = options.onSlotOnline;
    }
    if (options.onSlotOffline !== undefined) {
      this.onSlotOffline = options.onSlotOffline;
    }
    if (options.onSecurityViolation !== undefined) {
      this.onSecurityViolation = options.onSecurityViolation;
    }

    for (const cfg of options.slots) {
      if (this.slots.has(cfg.slotId)) {
        throw new GatewayError('ERR_VALIDATION', `Duplicate slot RPC configuration '${cfg.slotId}'`);
      }
      if (cfg.secret.trim().length === 0) {
        throw new GatewayError('ERR_VALIDATION', `Empty RPC secret for slot '${cfg.slotId}'`);
      }
      const server = createServer((socket) => {
        this.handleConnection(cfg.slotId, socket);
      });
      this.slots.set(cfg.slotId, {
        config: cfg,
        server,
        sockets: new Set<Socket>(),
        boundHost: cfg.host ?? '127.0.0.1',
        boundPort: cfg.port,
        activeSession: null,
      });
    }
  }

  public async start(): Promise<void> {
    if (this.started) {
      return;
    }
    this.started = true;

    for (const managed of this.slots.values()) {
      const host = managed.config.host ?? '127.0.0.1';
      await new Promise<void>((resolve, reject) => {
        managed.server.once('error', reject);
        managed.server.listen({ host, port: managed.config.port }, () => {
          managed.server.off('error', reject);
          const addr = managed.server.address() as AddressInfo | null;
          if (addr !== null) {
            managed.boundHost = addr.address;
            managed.boundPort = addr.port;
          }
          resolve();
        });
      });
    }
  }

  public async stop(): Promise<void> {
    this.started = false;
    const shutdownErr = new GatewayError('ERR_SLOT_OFFLINE', 'Broker slot RPC server stopping');

    const closePromises: Promise<void>[] = [];
    for (const managed of this.slots.values()) {
      if (managed.activeSession !== null) {
        managed.activeSession.close(shutdownErr);
        managed.activeSession = null;
      }
      for (const sock of managed.sockets) {
        if (!sock.destroyed) {
          sock.destroy();
        }
      }
      managed.sockets.clear();

      if (managed.server.listening) {
        closePromises.push(
          new Promise<void>((resolve) => {
            managed.server.close(() => {
              resolve();
            });
          }),
        );
      }
    }
    await Promise.all(closePromises);
  }

  public hasSlot(slotId: string): boolean {
    return this.slots.has(slotId);
  }

  public isSlotOnline(slotId: string): boolean {
    const managed = this.slots.get(slotId);
    return managed?.activeSession?.isOpen() === true;
  }

  public listConfiguredSlotIds(): string[] {
    return Array.from(this.slots.keys()).sort();
  }

  public listSlotEndpoints(): SlotEndpointInfo[] {
    return Array.from(this.slots.values())
      .map((m) => ({
        slotId: m.config.slotId,
        host: m.boundHost,
        port: m.boundPort,
        online: m.activeSession?.isOpen() === true,
      }))
      .sort((a, b) => a.slotId.localeCompare(b.slotId));
  }

  public getSlotEndpoint(slotId: string): SlotEndpointInfo | null {
    const m = this.slots.get(slotId);
    if (m === undefined) {
      return null;
    }
    return {
      slotId: m.config.slotId,
      host: m.boundHost,
      port: m.boundPort,
      online: m.activeSession?.isOpen() === true,
    };
  }

  // ==========================================================================
  // Typed Slot RPC Commands
  // ==========================================================================

  public async connect(slotId: string, accountId: string): Promise<void> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'connect',
      params: { accountId },
    });
    this.unwrapOkResponse(res);
  }

  public async disconnect(slotId: string): Promise<void> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'disconnect',
      params: {},
    });
    this.unwrapOkResponse(res);
  }

  public async linkQr(slotId: string, accountId: string): Promise<void> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'linkQr',
      params: { accountId },
    });
    this.unwrapOkResponse(res);
  }

  public async linkPairingCode(
    slotId: string,
    accountId: string,
    phoneNumberE164: string,
  ): Promise<string> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'linkPairingCode',
      params: { accountId, phoneNumberE164 },
    });
    const result = this.unwrapOkResponse(res);
    if (
      typeof result === 'object' &&
      result !== null &&
      'pairingCode' in result &&
      typeof (result as { pairingCode?: unknown }).pairingCode === 'string'
    ) {
      return (result as { pairingCode: string }).pairingCode;
    }
    throw new GatewayError('ERR_VALIDATION', 'Unexpected linkPairingCode RPC response');
  }

  public async sendText(slotId: string, input: TransportSendTextInput): Promise<TransportSendResult> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'sendText',
      params: input,
    });
    return TransportSendResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async sendMedia(
    slotId: string,
    metadata: TransportMediaMetadata,
    blobStream: AsyncIterable<Uint8Array>,
  ): Promise<TransportSendResult> {
    const streamId = `str_${randomUUID()}`;
    const res = await this.invoke(
      slotId,
      {
        type: 'command',
        requestId: `req_${randomUUID()}`,
        command: 'sendMedia',
        params: { streamId, metadata },
      },
      { streamId, stream: blobStream },
    );
    return TransportSendResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async sendMenuReply(
    slotId: string,
    input: TransportSendMenuReplyInput,
  ): Promise<TransportSendResult> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'sendMenuReply',
      params: input,
    });
    return TransportSendResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async downloadMedia(
    slotId: string,
    request: TransportDownloadMediaInput,
  ): Promise<DownloadedMediaBuffer> {
    const session = this.requireOnlineSession(slotId);
    const streamId = `dl_${randomUUID()}`;
    const channel = session.registerInboundStream(streamId, request.maxBytes);

    // Drain chunks concurrently while awaiting the RPC response frame.
    const collectPromise = (async (): Promise<Buffer> => {
      const parts: Buffer[] = [];
      let total = 0;
      for await (const chunk of channel) {
        total += chunk.byteLength;
        if (total > request.maxBytes) {
          throw new GatewayError('ERR_MEDIA_TOO_LARGE', 'Downloaded media exceeds allowed size');
        }
        parts.push(Buffer.from(chunk));
      }
      return Buffer.concat(parts, total);
    })();
    // Prevent unhandled rejection if command fails before collectPromise is awaited.
    collectPromise.catch(() => undefined);

    try {
      const response = await session.sendCommand(
        {
          type: 'command',
          requestId: `req_${randomUUID()}`,
          command: 'downloadMedia',
          params: { streamId, request },
        },
        this.commandTimeoutMs,
      );
      const result = RpcDownloadMediaResponseResultSchema.parse(this.unwrapOkResponse(response));
      const bytes = await collectPromise;

      const actualSha256 = createHash('sha256').update(bytes).digest('hex');
      if (actualSha256 !== result.sha256) {
        throw new GatewayError(
          'ERR_MEDIA_INVALID',
          'Downloaded media SHA-256 digest does not match transport metadata',
        );
      }

      return {
        bytes,
        sha256: actualSha256,
        mimeType: result.mimeType,
        sizeBytes: bytes.byteLength,
        fileName: result.fileName,
      };
    } catch (err) {
      channel.abort(err instanceof Error ? err : new Error('Media download failed'));
      throw err;
    } finally {
      session.deleteInboundStream(streamId);
    }
  }

  public async queryOutboxSeen(
    slotId: string,
    outboxId: string,
  ): Promise<TransportOutboxSeenResult> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'queryOutboxSeen',
      params: { outboxId },
    });
    return TransportOutboxSeenResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async tombstoneOutbox(
    slotId: string,
    outboxId: string,
  ): Promise<TransportTombstoneResult> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'tombstoneOutbox',
      params: { outboxId },
    });
    return TransportTombstoneResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async wipeAuth(slotId: string): Promise<TransportWipeAuthResult> {
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'wipeAuth',
      params: {},
    });
    return TransportWipeAuthResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async createGroup(
    slotId: string,
    input: TransportCreateGroupInput,
  ): Promise<TransportCreateGroupResult> {
    const params = TransportCreateGroupInputSchema.parse(input);
    const res = await this.invoke(slotId, {
      type: 'command',
      requestId: `req_${randomUUID()}`,
      command: 'createGroup',
      params,
    });
    return TransportCreateGroupResultSchema.parse(this.unwrapOkResponse(res));
  }

  public async fetchHistory(
    slotId: string,
    input: TransportFetchHistoryInput,
  ): Promise<TransportFetchHistoryResult> {
    const params = TransportFetchHistoryInputSchema.parse(input);
    const res = await this.invoke(
      slotId,
      {
        type: 'command',
        requestId: `req_${randomUUID()}`,
        command: 'fetchHistory',
        params,
      },
      undefined,
      Math.max(this.commandTimeoutMs, FETCH_HISTORY_COMMAND_TIMEOUT_MS),
    );
    return TransportFetchHistoryResultSchema.parse(this.unwrapOkResponse(res));
  }

  // ==========================================================================
  // Internal Connection & Handshake State Machine
  // ==========================================================================

  private requireOnlineSession(slotId: string): AuthenticatedSlotSession {
    const managed = this.slots.get(slotId);
    if (managed === undefined) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${slotId}' is not configured`);
    }
    const session = managed.activeSession;
    if (!session?.isOpen()) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${slotId}' is offline`);
    }
    return session;
  }

  private invoke(
    slotId: string,
    request: RpcCommandRequest,
    blobUpload?: { readonly streamId: string; readonly stream: AsyncIterable<Uint8Array> },
    timeoutMs: number = this.commandTimeoutMs,
  ): Promise<RpcCommandResponse> {
    const session = this.requireOnlineSession(slotId);
    return session.sendCommand(request, timeoutMs, blobUpload);
  }

  private unwrapOkResponse(response: RpcCommandResponse): unknown {
    if (!response.ok) {
      throw new GatewayError(response.error.code, response.error.message, response.error.details);
    }
    return response.result;
  }

  private handleConnection(slotId: string, socket: Socket): void {
    const managed = this.slots.get(slotId);
    if (managed === undefined) {
      socket.destroy();
      return;
    }

    managed.sockets.add(socket);
    socket.setNoDelay(true);

    const decoder = new RpcFrameDecoder();
    const nonce = randomBytes(32).toString('hex');
    let authenticatedSession: AuthenticatedSlotSession | null = null;

    const handshakeTimer = setTimeout(() => {
      if (authenticatedSession === null) {
        this.emitViolation({
          slotId,
          kind: 'handshake_failed',
          reason: 'Handshake timed out',
        });
        this.sendAuthFailureAndClose(socket, slotId);
      }
    }, this.handshakeTimeoutMs);

    // Send HMAC-SHA256 challenge immediately upon TCP accept.
    const challenge = RpcHandshakeChallengeSchema.parse({
      type: 'auth.challenge',
      slotId,
      nonce,
      issuedAt: new Date().toISOString(),
    });
    socket.write(encodeControlFrame(challenge));

    socket.on('data', (chunk: Buffer) => {
      let frames;
      try {
        frames = decoder.push(chunk);
      } catch (err) {
        this.emitViolation({
          slotId,
          kind: 'invalid_frame',
          reason: err instanceof Error ? err.message : 'Frame decode failed',
        });
        socket.destroy();
        return;
      }

      for (const frame of frames) {
        if (authenticatedSession === null) {
          if (frame.kind !== 'control') {
            this.emitViolation({
              slotId,
              kind: 'unauthenticated_frame',
              reason: 'Received binary blobChunk before HMAC handshake completion',
            });
            this.sendAuthFailureAndClose(socket, slotId);
            return;
          }

          const parsedResp = RpcHandshakeResponseSchema.safeParse(frame.payload);
          if (!parsedResp.success) {
            this.emitViolation({
              slotId,
              kind: 'handshake_failed',
              reason: 'Malformed auth.response frame',
            });
            this.sendAuthFailureAndClose(socket, slotId);
            return;
          }

          const resp = parsedResp.data;
          // Strictly bind slot identity to this listener's configured slotId + secret.
          const valid =
            resp.slotId === slotId &&
            resp.nonce === nonce &&
            verifyHandshakeHmac(managed.config.secret, slotId, nonce, resp.hmacHex);

          if (!valid) {
            this.emitViolation({
              slotId,
              kind: 'handshake_failed',
              reason:
                resp.slotId !== slotId
                  ? `Handshake claimed wrong slotId '${resp.slotId}' on '${slotId}' listener`
                  : 'Invalid slot HMAC-SHA256 digest or nonce',
            });
            this.sendAuthFailureAndClose(socket, slotId);
            return;
          }

          clearTimeout(handshakeTimer);

          if (managed.activeSession !== null) {
            managed.activeSession.close(
              new GatewayError('ERR_SLOT_OFFLINE', `Slot '${slotId}' replaced by new connection`),
            );
          }

          const session = new AuthenticatedSlotSession(slotId, socket, this.logger);
          authenticatedSession = session;
          managed.activeSession = session;

          const okResult = RpcHandshakeResultSchema.parse({
            type: 'auth.result',
            ok: true,
            slotId,
          });
          socket.write(encodeControlFrame(okResult));

          this.logger.info({ slotId }, 'Transport slot authenticated');
          this.onSlotOnline?.(slotId);
          continue;
        }

        // Authenticated frame handling:
        if (frame.kind === 'blobChunk') {
          authenticatedSession.handleBlobChunk(frame.chunk.header, frame.chunk.data);
          continue;
        }

        const respCheck = RpcCommandResponseSchema.safeParse(frame.payload);
        if (respCheck.success) {
          authenticatedSession.handleResponse(respCheck.data);
          continue;
        }

        const eventCheck = RpcPushEventSchema.safeParse(frame.payload);
        if (eventCheck.success) {
          // Strict slot-identity binding: transport CANNOT spoof another slotId!
          if (eventCheck.data.slotId !== slotId) {
            this.emitViolation({
              slotId,
              kind: 'slot_spoof',
              reason: `Authenticated slot '${slotId}' attempted to emit event claiming slotId '${eventCheck.data.slotId}'`,
            });
            continue;
          }
          this.onEvent?.(slotId, eventCheck.data);
          continue;
        }

        // Check if payload was a push event attempting to inject undeclared fields (e.g. accountId).
        const maybeEventType =
          typeof frame.payload === 'object' &&
          frame.payload !== null &&
          'type' in frame.payload &&
          (frame.payload as { type?: unknown }).type === 'event';
        if (maybeEventType) {
          this.emitViolation({
            slotId,
            kind: 'slot_spoof',
            reason: 'Rejected malformed or spoofed RPC push event frame',
          });
          continue;
        }

        this.emitViolation({
          slotId,
          kind: 'invalid_frame',
          reason: 'Rejected unrecognized RPC control frame from slot',
        });
      }
    });

    socket.on('error', (err) => {
      this.logger.warn({ slotId, err: err.message }, 'Slot RPC socket error');
    });

    socket.on('close', () => {
      clearTimeout(handshakeTimer);
      managed.sockets.delete(socket);
      if (authenticatedSession !== null) {
        const closedErr = new GatewayError('ERR_SLOT_OFFLINE', `Slot '${slotId}' disconnected`);
        authenticatedSession.close(closedErr);
        if (managed.activeSession === authenticatedSession) {
          managed.activeSession = null;
          this.logger.info({ slotId }, 'Transport slot offline');
          this.onSlotOffline?.(slotId);
        }
      }
    });
  }

  private sendAuthFailureAndClose(socket: Socket, slotId: string): void {
    if (!socket.destroyed) {
      const failResult = RpcHandshakeResultSchema.parse({
        type: 'auth.result',
        ok: false,
        slotId,
        errorCode: 'ERR_UNAUTHORIZED',
      });
      socket.end(encodeControlFrame(failResult), () => {
        if (!socket.destroyed) {
          socket.destroy();
        }
      });
    }
  }

  private emitViolation(violation: SlotSecurityViolation): void {
    this.logger.warn(
      { slotId: violation.slotId, kind: violation.kind, reason: violation.reason },
      'Slot RPC security violation',
    );
    this.onSecurityViolation?.(violation);
  }
}
