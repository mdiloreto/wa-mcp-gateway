import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createConnection, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import {
  RPC_BLOB_CHUNK_BYTES,
  RpcCommandRequestSchema,
  RpcFrameDecoder,
  RpcHandshakeChallengeSchema,
  RpcHandshakeResultSchema,
  computeHandshakeHmac,
  encodeBlobChunkFrame,
  encodeControlFrame,
  isGatewayError,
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
import {
  BrokerDaemon,
  type BrokerDaemonOptions,
  type SlotListenerConfig,
} from '../src/index.js';

export async function waitUntil(
  predicate: () => boolean,
  timeoutMs = 2_000,
  intervalMs = 10,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
}

export const TEST_PASSPHRASE = 'correct-horse-battery-staple-42';

/**
 * Minimal valid 1x1 PNG buffer (passes magic-byte & size validation).
 */
export function createValidPngBytes(extraPaddingBytes = 0, fillByte = 0x41): Buffer {
  const header = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, // PNG signature
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, // IHDR length + type
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, // bit depth/color + CRC
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82, // IEND
  ]);
  if (extraPaddingBytes <= 0) {
    return header;
  }
  return Buffer.concat([header, Buffer.alloc(extraPaddingBytes, fillByte)]);
}

/**
 * Minimal valid PDF buffer (passes magic-byte validation).
 */
export function createValidPdfBytes(extraPaddingBytes = 0): Buffer {
  const base = Buffer.from('%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n', 'utf8');
  if (extraPaddingBytes <= 0) {
    return base;
  }
  return Buffer.concat([base, Buffer.alloc(extraPaddingBytes, 0x20)]);
}

export interface CapturedMediaUpload {
  readonly streamId: string;
  readonly metadata: TransportMediaMetadata;
  readonly bytes: Buffer;
  readonly sha256: string;
  readonly chunkCount: number;
}

export interface FakeSlotHandlers {
  onConnect?: (accountId: string) => Promise<void> | void;
  onDisconnect?: () => Promise<void> | void;
  onLinkQr?: (accountId: string) => Promise<void> | void;
  onLinkPairingCode?: (accountId: string, phoneNumberE164: string) => Promise<string> | string;
  onSendText?: (input: TransportSendTextInput) => Promise<TransportSendResult> | TransportSendResult;
  onSendMedia?: (upload: CapturedMediaUpload) => Promise<TransportSendResult> | TransportSendResult;
  onSendMenuReply?: (
    input: TransportSendMenuReplyInput,
  ) => Promise<TransportSendResult> | TransportSendResult;
  onDownloadMedia?: (
    input: TransportDownloadMediaInput,
  ) =>
    | Promise<{
        readonly bytes: Buffer;
        readonly mimeType: string;
        readonly fileName: string;
        readonly overrideSha256?: string;
      }>
    | {
        readonly bytes: Buffer;
        readonly mimeType: string;
        readonly fileName: string;
        readonly overrideSha256?: string;
      };
  onQueryOutboxSeen?: (
    outboxId: string,
  ) => Promise<TransportOutboxSeenResult> | TransportOutboxSeenResult;
  onTombstoneOutbox?: (
    outboxId: string,
  ) => Promise<TransportTombstoneResult> | TransportTombstoneResult;
  onWipeAuth?: () => Promise<TransportWipeAuthResult> | TransportWipeAuthResult;
  onCreateGroup?: (
    input: TransportCreateGroupInput,
  ) => Promise<TransportCreateGroupResult> | TransportCreateGroupResult;
  onFetchHistory?: (
    input: TransportFetchHistoryInput,
  ) => Promise<TransportFetchHistoryResult> | TransportFetchHistoryResult;
}

/**
 * Real TCP Transport RPC client simulating a pre-provisioned `transport-slot-k` container.
 */
export class FakeSlotRpcClient {
  public readonly slotId: string;
  public readonly commands: RpcCommandRequest[] = [];
  public readonly sentTexts: TransportSendTextInput[] = [];
  public readonly sentMedias: CapturedMediaUpload[] = [];
  public readonly sentMenuReplies: TransportSendMenuReplyInput[] = [];
  public readonly createdGroups: TransportCreateGroupInput[] = [];
  public readonly fetchedHistories: TransportFetchHistoryInput[] = [];
  public readonly handlers: FakeSlotHandlers;

  private readonly socket: Socket;
  private readonly decoder = new RpcFrameDecoder();
  private readonly pendingUploads = new Map<
    string,
    {
      readonly requestId: string;
      readonly metadata: TransportMediaMetadata;
      readonly chunks: Buffer[];
      chunkCount: number;
    }
  >();

  private constructor(slotId: string, socket: Socket, handlers: FakeSlotHandlers) {
    this.slotId = slotId;
    this.socket = socket;
    this.handlers = handlers;
  }

  public static async connect(options: {
    readonly host: string;
    readonly port: number;
    readonly slotId: string;
    readonly secret: string;
    readonly claimedSlotId?: string;
    readonly handlers?: FakeSlotHandlers;
  }): Promise<FakeSlotRpcClient> {
    const socket = createConnection({ host: options.host, port: options.port });
    socket.setNoDelay(true);
    const client = new FakeSlotRpcClient(options.slotId, socket, options.handlers ?? {});

    await new Promise<void>((resolve, reject) => {
      let handshakeDone = false;

      const onError = (err: Error): void => {
        if (!handshakeDone) {
          reject(err);
        }
      };

      const onClose = (): void => {
        if (!handshakeDone) {
          reject(new Error('Slot RPC socket closed before handshake completed'));
        }
      };

      socket.on('error', onError);
      socket.on('close', onClose);

      socket.on('data', (chunk: Buffer) => {
        const frames = client.decoder.push(chunk);
        for (const frame of frames) {
          if (!handshakeDone) {
            if (frame.kind !== 'control') {
              continue;
            }
            const challengeCheck = RpcHandshakeChallengeSchema.safeParse(frame.payload);
            if (challengeCheck.success) {
              const claimSlot = options.claimedSlotId ?? options.slotId;
              const hmacHex = computeHandshakeHmac(
                options.secret,
                claimSlot,
                challengeCheck.data.nonce,
              );
              socket.write(
                encodeControlFrame({
                  type: 'auth.response',
                  slotId: claimSlot,
                  nonce: challengeCheck.data.nonce,
                  hmacHex,
                }),
              );
              continue;
            }

            const resultCheck = RpcHandshakeResultSchema.safeParse(frame.payload);
            if (resultCheck.success) {
              handshakeDone = true;
              socket.off('error', onError);
              socket.off('close', onClose);
              if (resultCheck.data.ok) {
                resolve();
              } else {
                reject(
                  new Error(
                    `Slot handshake rejected: ${resultCheck.data.errorCode ?? 'ERR_UNAUTHORIZED'}`,
                  ),
                );
              }
              continue;
            }
            continue;
          }

          if (frame.kind === 'blobChunk') {
            void client.handleInboundUploadChunk(frame.chunk.header, frame.chunk.data);
            continue;
          }

          const cmdCheck = RpcCommandRequestSchema.safeParse(frame.payload);
          if (cmdCheck.success) {
            void client.handleCommand(cmdCheck.data);
          }
        }
      });
    });

    return client;
  }

  public emitEvent(event: RpcPushEvent): void {
    this.socket.write(encodeControlFrame(event));
  }

  public sendRawControlFrame(payload: unknown): void {
    this.socket.write(encodeControlFrame(payload));
  }

  public close(): Promise<void> {
    if (this.socket.destroyed) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      this.socket.once('close', () => {
        resolve();
      });
      this.socket.destroy();
    });
  }

  private async handleInboundUploadChunk(
    header: { readonly streamId: string; readonly seq: number; readonly final: boolean },
    data: Uint8Array,
  ): Promise<void> {
    const upload = this.pendingUploads.get(header.streamId);
    if (upload === undefined) {
      return;
    }
    upload.chunkCount += 1;
    if (data.byteLength > 0) {
      upload.chunks.push(Buffer.from(data));
    }
    if (!header.final) {
      return;
    }

    this.pendingUploads.delete(header.streamId);
    const bytes = Buffer.concat(upload.chunks);
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const captured: CapturedMediaUpload = {
      streamId: header.streamId,
      metadata: upload.metadata,
      bytes,
      sha256,
      chunkCount: upload.chunkCount,
    };
    this.sentMedias.push(captured);

    try {
      const result: TransportSendResult =
        this.handlers.onSendMedia !== undefined
          ? await this.handlers.onSendMedia(captured)
          : { outcome: 'written' };
      this.sendOk(upload.requestId, result);
    } catch (err) {
      this.sendErr(upload.requestId, err);
    }
  }

  private async handleCommand(cmd: RpcCommandRequest): Promise<void> {
    this.commands.push(cmd);
    try {
      switch (cmd.command) {
        case 'connect': {
          await this.handlers.onConnect?.(cmd.params.accountId);
          this.sendOk(cmd.requestId, { ok: true });
          return;
        }
        case 'disconnect': {
          await this.handlers.onDisconnect?.();
          this.sendOk(cmd.requestId, { ok: true });
          return;
        }
        case 'linkQr': {
          await this.handlers.onLinkQr?.(cmd.params.accountId);
          this.sendOk(cmd.requestId, { ok: true });
          return;
        }
        case 'linkPairingCode': {
          const pairingCode =
            this.handlers.onLinkPairingCode !== undefined
              ? await this.handlers.onLinkPairingCode(
                  cmd.params.accountId,
                  cmd.params.phoneNumberE164,
                )
              : 'ABCD-1234';
          this.sendOk(cmd.requestId, { pairingCode });
          return;
        }
        case 'sendText': {
          this.sentTexts.push(cmd.params);
          const res: TransportSendResult =
            this.handlers.onSendText !== undefined
              ? await this.handlers.onSendText(cmd.params)
              : { outcome: 'written' };
          this.sendOk(cmd.requestId, res);
          return;
        }
        case 'sendMedia': {
          this.pendingUploads.set(cmd.params.streamId, {
            requestId: cmd.requestId,
            metadata: cmd.params.metadata,
            chunks: [],
            chunkCount: 0,
          });
          return;
        }
        case 'sendMenuReply': {
          this.sentMenuReplies.push(cmd.params);
          const res: TransportSendResult =
            this.handlers.onSendMenuReply !== undefined
              ? await this.handlers.onSendMenuReply(cmd.params)
              : { outcome: 'written' };
          this.sendOk(cmd.requestId, res);
          return;
        }
        case 'downloadMedia': {
          const media =
            this.handlers.onDownloadMedia !== undefined
              ? await this.handlers.onDownloadMedia(cmd.params.request)
              : {
                  bytes: createValidPngBytes(),
                  mimeType: 'image/png',
                  fileName: 'downloaded.png',
                };
          const sha256 =
            media.overrideSha256 ?? createHash('sha256').update(media.bytes).digest('hex');

          // Stream binary blobChunk frames <= 64 KiB back to broker before sending response.
          let seq = 0;
          if (media.bytes.byteLength === 0) {
            this.socket.write(
              encodeBlobChunkFrame({
                header: { streamId: cmd.params.streamId, seq: 0, final: true, byteLength: 0 },
                data: new Uint8Array(0),
              }),
            );
          } else {
            for (let offset = 0; offset < media.bytes.byteLength; offset += RPC_BLOB_CHUNK_BYTES) {
              const end = Math.min(offset + RPC_BLOB_CHUNK_BYTES, media.bytes.byteLength);
              const slice = media.bytes.subarray(offset, end);
              const isFinal = end >= media.bytes.byteLength;
              this.socket.write(
                encodeBlobChunkFrame({
                  header: {
                    streamId: cmd.params.streamId,
                    seq,
                    final: isFinal,
                    byteLength: slice.byteLength,
                  },
                  data: slice,
                }),
              );
              seq += 1;
            }
          }

          this.sendOk(cmd.requestId, {
            streamId: cmd.params.streamId,
            sha256,
            mimeType: media.mimeType,
            sizeBytes: media.bytes.byteLength,
            fileName: media.fileName,
          });
          return;
        }
        case 'queryOutboxSeen': {
          const res: TransportOutboxSeenResult =
            this.handlers.onQueryOutboxSeen !== undefined
              ? await this.handlers.onQueryOutboxSeen(cmd.params.outboxId)
              : { seen: false, tombstoned: false };
          this.sendOk(cmd.requestId, res);
          return;
        }
        case 'tombstoneOutbox': {
          const res: TransportTombstoneResult =
            this.handlers.onTombstoneOutbox !== undefined
              ? await this.handlers.onTombstoneOutbox(cmd.params.outboxId)
              : { tombstoned: true };
          this.sendOk(cmd.requestId, res);
          return;
        }
        case 'wipeAuth': {
          const res: TransportWipeAuthResult =
            this.handlers.onWipeAuth !== undefined
              ? await this.handlers.onWipeAuth()
              : { wiped: true };
          this.sendOk(cmd.requestId, res);
          return;
        }
        case 'createGroup': {
          this.createdGroups.push(cmd.params);
          const res: TransportCreateGroupResult =
            this.handlers.onCreateGroup !== undefined
              ? await this.handlers.onCreateGroup(cmd.params)
              : {
                  groupJid: `120363${Math.floor(100_000_000 + Math.random() * 899_999_999)}@g.us`,
                  subject: cmd.params.subject,
                  participantJids: [...(cmd.params.participants ?? [])],
                  createdAt: new Date().toISOString(),
                };
          this.sendOk(cmd.requestId, res);
          return;
        }
        case 'fetchHistory': {
          this.fetchedHistories.push(cmd.params);
          const res: TransportFetchHistoryResult =
            this.handlers.onFetchHistory !== undefined
              ? await this.handlers.onFetchHistory(cmd.params)
              : { received: 0, timedOut: false };
          this.sendOk(cmd.requestId, res);
          return;
        }
      }
    } catch (err) {
      this.sendErr(cmd.requestId, err);
    }
  }

  private sendOk(requestId: string, result: unknown): void {
    const resp: RpcCommandResponse = {
      type: 'response',
      requestId,
      ok: true,
      result,
    };
    this.socket.write(encodeControlFrame(resp));
  }

  private sendErr(requestId: string, err: unknown): void {
    const resp: RpcCommandResponse = {
      type: 'response',
      requestId,
      ok: false,
      error: isGatewayError(err) ? err.toEnvelope() : {
        code: 'ERR_TRANSPORT_DISCONNECTED',
        message: err instanceof Error ? err.message : 'Fake slot error',
        retryable: true,
      },
    };
    this.socket.write(encodeControlFrame(resp));
  }
}

export interface HttpJsonResult {
  readonly status: number;
  readonly body: unknown;
}

export async function agentHttpRequest(
  baseUrl: string,
  method: 'GET' | 'POST',
  reqPath: string,
  bearerToken: string,
  body?: unknown,
): Promise<HttpJsonResult> {
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${bearerToken}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  return { status: res.status, body: text.trim().length > 0 ? (JSON.parse(text) as unknown) : {} };
}

export function ownerUnixRequest(
  socketPath: string,
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  reqPath: string,
  body?: unknown,
): Promise<HttpJsonResult> {
  const encoded = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : undefined;
  return new Promise<HttpJsonResult>((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath,
        // One connection per request: tests restart the broker on the same socket path, and a pooled
        // keep-alive connection to the stopped broker fails the next request with EPIPE.
        agent: false,
        path: reqPath,
        method,
        headers:
          encoded !== undefined
            ? {
                'content-type': 'application/json; charset=utf-8',
                'content-length': encoded.byteLength,
              }
            : {},
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer | string) => {
          chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const parsed: unknown = text.trim().length > 0 ? JSON.parse(text) : {};
          resolve({ status: res.statusCode ?? 500, body: parsed });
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

export function ownerUnixNdjsonStream(
  socketPath: string,
  reqPath: string,
  body: unknown,
): Promise<{ readonly status: number; readonly events: unknown[] }> {
  const encoded = Buffer.from(JSON.stringify(body), 'utf8');
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath,
        path: reqPath,
        method: 'POST',
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'content-length': encoded.byteLength,
        },
      },
      (res) => {
        const events: unknown[] = [];
        let buf = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          buf += chunk;
          let idx = buf.indexOf('\n');
          while (idx !== -1) {
            const line = buf.slice(0, idx).trim();
            buf = buf.slice(idx + 1);
            if (line.length > 0) {
              events.push(JSON.parse(line) as unknown);
            }
            idx = buf.indexOf('\n');
          }
        });
        res.on('end', () => {
          if (buf.trim().length > 0) {
            events.push(JSON.parse(buf.trim()) as unknown);
          }
          resolve({ status: res.statusCode ?? 500, events });
        });
      },
    );
    req.on('error', reject);
    req.write(encoded);
    req.end();
  });
}

export async function createStepUpCred(
  socketPath: string,
  operation: string,
  params: unknown,
  credential: { readonly passphrase?: string; readonly code?: string } = {
    passphrase: TEST_PASSPHRASE,
  },
): Promise<{ readonly challengeId: string; readonly passphrase?: string; readonly code?: string }> {
  const res = await ownerUnixRequest(socketPath, 'POST', '/owner/stepup/challenge', {
    operation,
    params,
    mode: 'factor',
  });
  if (res.status !== 200) {
    throw new Error(`Failed to create step-up challenge (${res.status}): ${JSON.stringify(res.body)}`);
  }
  const challengeId = (res.body as { challengeId: string }).challengeId;
  return {
    challengeId,
    ...(credential.passphrase !== undefined ? { passphrase: credential.passphrase } : {}),
    ...(credential.code !== undefined ? { code: credential.code } : {}),
  };
}

export interface TestBrokerHarness {
  readonly rootDir: string;
  readonly dbPath: string;
  readonly blobsDir: string;
  readonly backupsDir: string;
  readonly socketPath: string;
  readonly bootstrapSecretFile: string;
  readonly baseUrl: string;
  readonly broker: BrokerDaemon;
  readonly logLines: string[];
  readonly slots: readonly SlotListenerConfig[];
  connectSlot(slotId: string, handlers?: FakeSlotHandlers): Promise<FakeSlotRpcClient>;
  initPassphrase(passphrase?: string): Promise<void>;
  cleanup(): Promise<void>;
}

export async function createTestBroker(
  overrides?: Partial<
    Pick<
      BrokerDaemonOptions,
      | 'slots'
      | 'mediaQuotas'
      | 'rateLimiter'
      | 'dispatchPollIntervalMs'
      | 'gcIntervalMs'
      | 'accountDownAlert'
      | 'runStartupRecovery'
      | 'ownerHttpBridge'
      | 'allowAcrFallback'
      | 'requireDeviceBoundPasskey'
      | 'passkeyAllowedOrigins'
      | 'passkeyAllowedRpIds'
      | 'factorChallengeRateLimitMax'
      | 'factorChallengeRateLimitWindowMs'
      | 'egress'
      | 'totpMasterKeyFile'
    >
  >,
): Promise<TestBrokerHarness> {
  // Keep temp directory path short so Unix socket path stays well below 108 bytes.
  const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-brk-'));
  const dbPath = path.join(rootDir, 'broker.db');
  const blobsDir = path.join(rootDir, 'blobs');
  const backupsDir = path.join(rootDir, 'backups');
  const socketPath = path.join(rootDir, 'owner.sock');
  const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');

  const logLines: string[] = [];
  const logDestination = new Writable({
    write(chunk: Buffer | string, _enc, cb) {
      const str = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      for (const line of str.split('\n')) {
        if (line.trim().length > 0) {
          logLines.push(line);
        }
      }
      cb();
    },
  });

  const slots: readonly SlotListenerConfig[] = overrides?.slots ?? [
    { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: 'secret-slot-1-hex-0123456789abcdef' },
    { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: 'secret-slot-2-hex-fedcba9876543210' },
  ];

  const broker = new BrokerDaemon({
    dbPath,
    blobsDir,
    backupsDir,
    ownerSocketPath: socketPath,
    bootstrapSecretFilePath: bootstrapSecretFile,
    agentHttpHost: '127.0.0.1',
    agentHttpPort: 0,
    slots,
    mountGuard: { allowUnsafeMount: true },
    dispatchPollIntervalMs: overrides?.dispatchPollIntervalMs ?? 0,
    gcIntervalMs: overrides?.gcIntervalMs ?? 0,
    runStartupRecovery: overrides?.runStartupRecovery ?? false,
    ...(overrides?.accountDownAlert !== undefined
      ? { accountDownAlert: overrides.accountDownAlert }
      : {}),
    ...(overrides?.mediaQuotas !== undefined ? { mediaQuotas: overrides.mediaQuotas } : {}),
    ...(overrides?.rateLimiter !== undefined ? { rateLimiter: overrides.rateLimiter } : {}),
    ...(overrides?.ownerHttpBridge !== undefined
      ? { ownerHttpBridge: overrides.ownerHttpBridge }
      : {}),
    ...(overrides?.allowAcrFallback !== undefined
      ? { allowAcrFallback: overrides.allowAcrFallback }
      : {}),
    ...(overrides?.requireDeviceBoundPasskey !== undefined
      ? { requireDeviceBoundPasskey: overrides.requireDeviceBoundPasskey }
      : {}),
    ...(overrides?.passkeyAllowedOrigins !== undefined
      ? { passkeyAllowedOrigins: overrides.passkeyAllowedOrigins }
      : {}),
    ...(overrides?.passkeyAllowedRpIds !== undefined
      ? { passkeyAllowedRpIds: overrides.passkeyAllowedRpIds }
      : {}),
    ...(overrides?.factorChallengeRateLimitMax !== undefined
      ? { factorChallengeRateLimitMax: overrides.factorChallengeRateLimitMax }
      : {}),
    ...(overrides?.factorChallengeRateLimitWindowMs !== undefined
      ? { factorChallengeRateLimitWindowMs: overrides.factorChallengeRateLimitWindowMs }
      : {}),
    ...(overrides?.egress !== undefined ? { egress: overrides.egress } : {}),
    ...(overrides?.totpMasterKeyFile !== undefined
      ? { totpMasterKeyFile: overrides.totpMasterKeyFile }
      : {}),
    logLevel: 'debug',
    logDestination,
  });

  await broker.start();

  const connectedClients: FakeSlotRpcClient[] = [];

  return {
    rootDir,
    dbPath,
    blobsDir,
    backupsDir,
    socketPath,
    bootstrapSecretFile,
    baseUrl: broker.agentHttp.getAddress().baseUrl,
    broker,
    logLines,
    slots,
    async connectSlot(slotId: string, handlers?: FakeSlotHandlers): Promise<FakeSlotRpcClient> {
      const ep = broker.slotRpc.getSlotEndpoint(slotId);
      const cfg = slots.find((s) => s.slotId === slotId);
      if (ep === null || cfg === undefined) {
        throw new Error(`Unknown slot '${slotId}'`);
      }
      const client = await FakeSlotRpcClient.connect({
        host: ep.host,
        port: ep.port,
        slotId,
        secret: cfg.secret,
        ...(handlers !== undefined ? { handlers } : {}),
      });
      connectedClients.push(client);
      return client;
    },
    async initPassphrase(passphrase = TEST_PASSPHRASE): Promise<void> {
      const secret = readFileSync(bootstrapSecretFile, 'utf8').trim();
      const res = await ownerUnixRequest(socketPath, 'POST', '/owner/init', {
        bootstrapSecret: secret,
        factor: {
          factorType: 'passphrase',
          label: 'primary',
          passphrase,
        },
      });
      if (res.status !== 200) {
        throw new Error(`Failed to bootstrap init (${res.status}): ${JSON.stringify(res.body)}`);
      }
    },
    async cleanup(): Promise<void> {
      for (const c of connectedClients) {
        await c.close();
      }
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}
