import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { ErrorCodeSchema, ErrorEnvelopeSchema, GatewayError } from './errors.js';
import { TransportSendResultSchema } from './outbox.js';
import {
  E164Schema,
  SHA256_HEX_REGEX,
  TokenIntrospectResponseSchema,
  WaAccountsListOutputSchema,
  WaAliasesListInputSchema,
  WaAliasesListOutputSchema,
  WaMandatesListInputSchema,
  WaMandatesListOutputSchema,
  WaMediaDownloadInputSchema,
  WaMediaDownloadOutputSchema,
  WaMediaStageInputSchema,
  WaMediaStageOutputSchema,
  WaMenuReplyInputSchema,
  WaMenuReplyOutputSchema,
  WaMessagesListInputSchema,
  WaMessagesListOutputSchema,
  WaMessagesWaitInputSchema,
  WaMessagesWaitOutputSchema,
  WaOutboxCancelOutputSchema,
  WaOutboxStatusOutputSchema,
  WaSendMediaInputSchema,
  WaSendMediaOutputSchema,
  WaSendTextInputSchema,
  WaSendTextOutputSchema,
} from './schemas.js';
import {
  TransportConnectedEventPayloadSchema,
  TransportCreateGroupInputSchema,
  TransportCreateGroupResultSchema,
  TransportDisconnectEventPayloadSchema,
  TransportDownloadMediaInputSchema,
  TransportFetchHistoryInputSchema,
  TransportFetchHistoryResultSchema,
  TransportInboundMessageEventPayloadSchema,
  TransportKnownChatsEventPayloadSchema,
  TransportMediaMetadataSchema,
  TransportOutboxSeenResultSchema,
  TransportPairingCodeEventPayloadSchema,
  TransportQrEventPayloadSchema,
  TransportReceiptEventPayloadSchema,
  TransportSendMenuReplyInputSchema,
  TransportSendTextInputSchema,
  TransportTombstoneResultSchema,
  TransportWipeAuthResultSchema,
} from './transport.js';

// ============================================================================
// Transport RPC Binary Framing (5-byte header: [uint8 frameType][uint32BE len])
// Control frames: UTF-8 JSON capped at 1 MiB
// Blob stream chunks: binary chunks capped at 64 KiB
// ============================================================================

export const RPC_MAX_CONTROL_FRAME_BYTES = 1024 * 1024; // 1 MiB
export const RPC_BLOB_CHUNK_BYTES = 64 * 1024; // 64 KiB
export const RPC_MAX_BLOB_HEADER_BYTES = 4 * 1024; // 4 KiB metadata header for chunk
export const RPC_FRAME_HEADER_BYTES = 5;

export const RPC_FRAME_TYPE_CONTROL = 0x01;
export const RPC_FRAME_TYPE_BLOB_CHUNK = 0x02;

export const RpcBlobChunkHeaderSchema = z.strictObject({
  streamId: z.string().min(1).max(128),
  seq: z.number().int().min(0),
  final: z.boolean(),
  byteLength: z.number().int().min(0).max(RPC_BLOB_CHUNK_BYTES),
});

export type RpcBlobChunkHeader = z.infer<typeof RpcBlobChunkHeaderSchema>;

export interface RpcBlobStreamChunk {
  readonly header: RpcBlobChunkHeader;
  readonly data: Uint8Array;
}

export type DecodedRpcFrame =
  | { readonly kind: 'control'; readonly payload: unknown }
  | { readonly kind: 'blobChunk'; readonly chunk: RpcBlobStreamChunk };

export function encodeControlFrame(message: unknown): Buffer {
  const jsonBytes = Buffer.from(JSON.stringify(message), 'utf8');
  if (jsonBytes.byteLength > RPC_MAX_CONTROL_FRAME_BYTES) {
    throw new GatewayError(
      'ERR_PAYLOAD_TOO_LARGE',
      `RPC control frame size ${jsonBytes.byteLength} exceeds ${RPC_MAX_CONTROL_FRAME_BYTES} bytes`,
      { byteLength: jsonBytes.byteLength, maxBytes: RPC_MAX_CONTROL_FRAME_BYTES },
    );
  }
  const frame = Buffer.allocUnsafe(RPC_FRAME_HEADER_BYTES + jsonBytes.byteLength);
  frame.writeUInt8(RPC_FRAME_TYPE_CONTROL, 0);
  frame.writeUInt32BE(jsonBytes.byteLength, 1);
  jsonBytes.copy(frame, RPC_FRAME_HEADER_BYTES);
  return frame;
}

export function encodeBlobChunkFrame(chunk: RpcBlobStreamChunk): Buffer {
  if (chunk.data.byteLength > RPC_BLOB_CHUNK_BYTES) {
    throw new GatewayError(
      'ERR_PAYLOAD_TOO_LARGE',
      `RPC blobStream chunk size ${chunk.data.byteLength} exceeds ${RPC_BLOB_CHUNK_BYTES} bytes`,
      { byteLength: chunk.data.byteLength, maxBytes: RPC_BLOB_CHUNK_BYTES },
    );
  }
  const parsedHeader = RpcBlobChunkHeaderSchema.safeParse({
    ...chunk.header,
    byteLength: chunk.data.byteLength,
  });
  if (!parsedHeader.success) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid RPC blobStream chunk header');
  }
  const headerJson = Buffer.from(JSON.stringify(parsedHeader.data), 'utf8');
  if (headerJson.byteLength > RPC_MAX_BLOB_HEADER_BYTES) {
    throw new GatewayError('ERR_PAYLOAD_TOO_LARGE', 'RPC blobStream chunk header too large');
  }
  const payloadLength = 4 + headerJson.byteLength + chunk.data.byteLength;
  const frame = Buffer.allocUnsafe(RPC_FRAME_HEADER_BYTES + payloadLength);
  frame.writeUInt8(RPC_FRAME_TYPE_BLOB_CHUNK, 0);
  frame.writeUInt32BE(payloadLength, 1);
  frame.writeUInt32BE(headerJson.byteLength, RPC_FRAME_HEADER_BYTES);
  headerJson.copy(frame, RPC_FRAME_HEADER_BYTES + 4);
  Buffer.from(chunk.data.buffer, chunk.data.byteOffset, chunk.data.byteLength).copy(
    frame,
    RPC_FRAME_HEADER_BYTES + 4 + headerJson.byteLength,
  );
  return frame;
}

const MAX_BLOB_FRAME_PAYLOAD_BYTES = 4 + RPC_MAX_BLOB_HEADER_BYTES + RPC_BLOB_CHUNK_BYTES;

/**
 * Incremental length-prefixed RPC frame decoder.
 * Inspects frame headers before allocating payload buffers so oversized frames fail closed immediately.
 */
export class RpcFrameDecoder {
  private readonly chunks: Buffer[] = [];
  private bufferedBytes = 0;

  public push(incoming: Uint8Array): DecodedRpcFrame[] {
    if (incoming.byteLength > 0) {
      const buf = Buffer.isBuffer(incoming) ? incoming : Buffer.from(incoming);
      this.chunks.push(buf);
      this.bufferedBytes += buf.byteLength;
    }

    const frames: DecodedRpcFrame[] = [];

    while (this.bufferedBytes >= RPC_FRAME_HEADER_BYTES) {
      const header = this.peekHeader();
      const frameType = header.readUInt8(0);
      const payloadLength = header.readUInt32BE(1);

      if (frameType === RPC_FRAME_TYPE_CONTROL) {
        if (payloadLength > RPC_MAX_CONTROL_FRAME_BYTES) {
          this.reset();
          throw new GatewayError(
            'ERR_PAYLOAD_TOO_LARGE',
            `RPC control frame declares ${payloadLength} bytes, exceeding ${RPC_MAX_CONTROL_FRAME_BYTES} byte limit`,
            { declaredBytes: payloadLength, maxBytes: RPC_MAX_CONTROL_FRAME_BYTES },
          );
        }
      } else if (frameType === RPC_FRAME_TYPE_BLOB_CHUNK) {
        if (payloadLength > MAX_BLOB_FRAME_PAYLOAD_BYTES || payloadLength < 4) {
          this.reset();
          throw new GatewayError(
            'ERR_PAYLOAD_TOO_LARGE',
            `RPC blobStream frame declares invalid length ${payloadLength}`,
            { declaredBytes: payloadLength, maxBytes: MAX_BLOB_FRAME_PAYLOAD_BYTES },
          );
        }
      } else {
        this.reset();
        throw new GatewayError('ERR_VALIDATION', `Unknown RPC frame type: 0x${frameType.toString(16)}`);
      }

      const totalFrameBytes = RPC_FRAME_HEADER_BYTES + payloadLength;
      if (this.bufferedBytes < totalFrameBytes) {
        break;
      }

      const rawFrame = this.consumeBytes(totalFrameBytes);
      const payload = rawFrame.subarray(RPC_FRAME_HEADER_BYTES);

      if (frameType === RPC_FRAME_TYPE_CONTROL) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(payload.toString('utf8'));
        } catch {
          throw new GatewayError('ERR_VALIDATION', 'Invalid JSON in RPC control frame');
        }
        frames.push({ kind: 'control', payload: parsed });
      } else {
        const metaLen = payload.readUInt32BE(0);
        if (metaLen > RPC_MAX_BLOB_HEADER_BYTES || 4 + metaLen > payload.byteLength) {
          throw new GatewayError('ERR_VALIDATION', 'Malformed RPC blobStream frame header length');
        }
        let metaObj: unknown;
        try {
          metaObj = JSON.parse(payload.subarray(4, 4 + metaLen).toString('utf8'));
        } catch {
          throw new GatewayError('ERR_VALIDATION', 'Malformed JSON in RPC blobStream header');
        }
        const parsedMeta = RpcBlobChunkHeaderSchema.safeParse(metaObj);
        if (!parsedMeta.success) {
          throw new GatewayError('ERR_VALIDATION', 'Invalid RPC blobStream chunk metadata');
        }
        const dataSlice = payload.subarray(4 + metaLen);
        if (dataSlice.byteLength !== parsedMeta.data.byteLength) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'RPC blobStream chunk byteLength does not match actual payload length',
          );
        }
        frames.push({
          kind: 'blobChunk',
          chunk: {
            header: parsedMeta.data,
            data: new Uint8Array(dataSlice),
          },
        });
      }
    }

    return frames;
  }

  public reset(): void {
    this.chunks.length = 0;
    this.bufferedBytes = 0;
  }

  private peekHeader(): Buffer {
    const first = this.chunks[0];
    if (first !== undefined && first.byteLength >= RPC_FRAME_HEADER_BYTES) {
      return first.subarray(0, RPC_FRAME_HEADER_BYTES);
    }
    const header = Buffer.allocUnsafe(RPC_FRAME_HEADER_BYTES);
    let copied = 0;
    for (const chunk of this.chunks) {
      const needed = RPC_FRAME_HEADER_BYTES - copied;
      const toCopy = Math.min(needed, chunk.byteLength);
      chunk.copy(header, copied, 0, toCopy);
      copied += toCopy;
      if (copied === RPC_FRAME_HEADER_BYTES) {
        break;
      }
    }
    return header;
  }

  private consumeBytes(count: number): Buffer {
    const out = Buffer.allocUnsafe(count);
    let written = 0;
    while (written < count) {
      const head = this.chunks[0];
      if (head === undefined) {
        break;
      }
      const remaining = count - written;
      if (head.byteLength <= remaining) {
        head.copy(out, written);
        written += head.byteLength;
        this.chunks.shift();
      } else {
        head.copy(out, written, 0, remaining);
        this.chunks[0] = head.subarray(remaining);
        written += remaining;
      }
    }
    this.bufferedBytes -= count;
    return out;
  }
}

// ============================================================================
// HMAC-SHA256 Per-Slot Challenge-Response Handshake
// ============================================================================

export const RpcHandshakeChallengeSchema = z.strictObject({
  type: z.literal('auth.challenge'),
  slotId: z.string().min(1),
  nonce: z.string().min(32),
  issuedAt: z.string().min(1),
});
export type RpcHandshakeChallenge = z.infer<typeof RpcHandshakeChallengeSchema>;

export const RpcHandshakeResponseSchema = z.strictObject({
  type: z.literal('auth.response'),
  slotId: z.string().min(1),
  nonce: z.string().min(32),
  hmacHex: z.string().regex(SHA256_HEX_REGEX),
});
export type RpcHandshakeResponse = z.infer<typeof RpcHandshakeResponseSchema>;

export const RpcHandshakeResultSchema = z.strictObject({
  type: z.literal('auth.result'),
  ok: z.boolean(),
  slotId: z.string().min(1),
  errorCode: ErrorCodeSchema.optional(),
});
export type RpcHandshakeResult = z.infer<typeof RpcHandshakeResultSchema>;

export function computeHandshakeHmac(
  slotSecret: string | Buffer,
  slotId: string,
  nonce: string,
): string {
  return createHmac('sha256', slotSecret).update(`${slotId}:${nonce}`, 'utf8').digest('hex');
}

export function verifyHandshakeHmac(
  slotSecret: string | Buffer,
  slotId: string,
  nonce: string,
  providedHmacHex: string,
): boolean {
  if (!SHA256_HEX_REGEX.test(providedHmacHex)) {
    return false;
  }
  const expectedHex = computeHandshakeHmac(slotSecret, slotId, nonce);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const providedBuf = Buffer.from(providedHmacHex, 'hex');
  if (expectedBuf.byteLength !== providedBuf.byteLength) {
    return false;
  }
  return timingSafeEqual(expectedBuf, providedBuf);
}

// ============================================================================
// Transport RPC Commands (13) & Server-Push Events (7)
// ============================================================================

export const RPC_COMMAND_NAMES = [
  'connect',
  'disconnect',
  'linkQr',
  'linkPairingCode',
  'sendText',
  'sendMedia',
  'sendMenuReply',
  'downloadMedia',
  'queryOutboxSeen',
  'tombstoneOutbox',
  'wipeAuth',
  'createGroup',
  'fetchHistory',
] as const;

export const RpcCommandNameSchema = z.enum(RPC_COMMAND_NAMES);
export type RpcCommandName = z.infer<typeof RpcCommandNameSchema>;

export const RPC_EVENT_NAMES = [
  'qr',
  'pairingCode',
  'inboundMessage',
  'receipt',
  'disconnect',
  'connected',
  'knownChats',
] as const;

export const RpcEventNameSchema = z.enum(RPC_EVENT_NAMES);
export type RpcEventName = z.infer<typeof RpcEventNameSchema>;

export const RpcSendMediaParamsSchema = z.strictObject({
  streamId: z.string().min(1).max(128),
  metadata: TransportMediaMetadataSchema,
});
export type RpcSendMediaParams = z.infer<typeof RpcSendMediaParamsSchema>;

export const RpcCommandRequestSchema = z.discriminatedUnion('command', [
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('connect'),
    params: z.strictObject({ accountId: z.string().min(1) }),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('disconnect'),
    params: z.strictObject({}),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('linkQr'),
    params: z.strictObject({ accountId: z.string().min(1) }),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('linkPairingCode'),
    params: z.strictObject({
      accountId: z.string().min(1),
      phoneNumberE164: E164Schema,
    }),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('sendText'),
    params: TransportSendTextInputSchema,
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('sendMedia'),
    params: RpcSendMediaParamsSchema,
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('sendMenuReply'),
    params: TransportSendMenuReplyInputSchema,
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('downloadMedia'),
    params: z.strictObject({
      streamId: z.string().min(1).max(128),
      request: TransportDownloadMediaInputSchema,
    }),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('queryOutboxSeen'),
    params: z.strictObject({ outboxId: z.string().min(1) }),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('tombstoneOutbox'),
    params: z.strictObject({ outboxId: z.string().min(1) }),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('wipeAuth'),
    params: z.strictObject({}),
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('createGroup'),
    params: TransportCreateGroupInputSchema,
  }),
  z.strictObject({
    type: z.literal('command'),
    requestId: z.string().min(1),
    command: z.literal('fetchHistory'),
    params: TransportFetchHistoryInputSchema,
  }),
]);
export type RpcCommandRequest = z.infer<typeof RpcCommandRequestSchema>;

export const RpcDownloadMediaResponseResultSchema = z.strictObject({
  streamId: z.string().min(1).max(128),
  sha256: z.string().regex(SHA256_HEX_REGEX),
  mimeType: z.string().min(1),
  sizeBytes: z.number().int().min(1),
  fileName: z.string().min(1).max(255),
});

export const RpcCommandResultPayloadSchema = z.union([
  z.strictObject({ ok: z.literal(true) }),
  z.strictObject({ pairingCode: z.string().min(1) }),
  TransportSendResultSchema,
  TransportOutboxSeenResultSchema,
  TransportTombstoneResultSchema,
  TransportWipeAuthResultSchema,
  TransportCreateGroupResultSchema,
  TransportFetchHistoryResultSchema,
  RpcDownloadMediaResponseResultSchema,
]);

export const RpcCommandResponseSchema = z.discriminatedUnion('ok', [
  z.strictObject({
    type: z.literal('response'),
    requestId: z.string().min(1),
    ok: z.literal(true),
    result: RpcCommandResultPayloadSchema,
  }),
  z.strictObject({
    type: z.literal('response'),
    requestId: z.string().min(1),
    ok: z.literal(false),
    error: ErrorEnvelopeSchema,
  }),
]);
export type RpcCommandResponse = z.infer<typeof RpcCommandResponseSchema>;

export const RpcPushEventSchema = z.discriminatedUnion('event', [
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('qr'),
    payload: TransportQrEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('pairingCode'),
    payload: TransportPairingCodeEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('inboundMessage'),
    payload: TransportInboundMessageEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('receipt'),
    payload: TransportReceiptEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('disconnect'),
    payload: TransportDisconnectEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('connected'),
    payload: TransportConnectedEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    type: z.literal('event'),
    slotId: z.string().min(1),
    event: z.literal('knownChats'),
    payload: TransportKnownChatsEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
]);
export type RpcPushEvent = z.infer<typeof RpcPushEventSchema>;

export const RpcControlMessageSchema = z.union([
  RpcHandshakeChallengeSchema,
  RpcHandshakeResponseSchema,
  RpcHandshakeResultSchema,
  RpcCommandRequestSchema,
  RpcCommandResponseSchema,
  RpcPushEventSchema,
]);
export type RpcControlMessage = z.infer<typeof RpcControlMessageSchema>;

// ============================================================================
// Broker Agent HTTP API v1 Path Contracts & Request/Response DTOs
// ============================================================================

export const AGENT_API_V1_PATHS = Object.freeze({
  tokenIntrospect: '/v1/token/introspect',
  accountsList: '/v1/accounts',
  aliasesList: '/v1/aliases',
  messagesList: '/v1/messages',
  messagesWait: '/v1/messages/wait',
  sendText: '/v1/send/text',
  sendMedia: '/v1/send/media',
  sendMenuReply: '/v1/send/menu-reply',
  outboxStatus: '/v1/outbox/:id',
  outboxCancel: '/v1/outbox/:id/cancel',
  mandatesList: '/v1/mandates',
  mediaStage: '/v1/media/stage',
  mediaDownload: '/v1/media/download',
} as const);

export type AgentApiRouteKey = keyof typeof AGENT_API_V1_PATHS;

export interface AgentApiRouteSpec {
  readonly method: 'GET' | 'POST';
  readonly path: string;
}

export const AGENT_API_V1_ROUTES: Readonly<Record<AgentApiRouteKey, AgentApiRouteSpec>> =
  Object.freeze({
    tokenIntrospect: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.tokenIntrospect }),
    accountsList: Object.freeze({ method: 'GET', path: AGENT_API_V1_PATHS.accountsList }),
    aliasesList: Object.freeze({ method: 'GET', path: AGENT_API_V1_PATHS.aliasesList }),
    messagesList: Object.freeze({ method: 'GET', path: AGENT_API_V1_PATHS.messagesList }),
    messagesWait: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.messagesWait }),
    sendText: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.sendText }),
    sendMedia: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.sendMedia }),
    sendMenuReply: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.sendMenuReply }),
    outboxStatus: Object.freeze({ method: 'GET', path: AGENT_API_V1_PATHS.outboxStatus }),
    outboxCancel: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.outboxCancel }),
    mandatesList: Object.freeze({ method: 'GET', path: AGENT_API_V1_PATHS.mandatesList }),
    mediaStage: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.mediaStage }),
    mediaDownload: Object.freeze({ method: 'POST', path: AGENT_API_V1_PATHS.mediaDownload }),
  });

export function buildOutboxStatusPath(outboxId: string): string {
  return `/v1/outbox/${encodeURIComponent(outboxId)}`;
}

export function buildOutboxCancelPath(outboxId: string): string {
  return `/v1/outbox/${encodeURIComponent(outboxId)}/cancel`;
}

export const AgentTokenIntrospectRequestSchema = z.strictObject({});
export const AgentTokenIntrospectResponseSchema = TokenIntrospectResponseSchema;

export const AgentOutboxAccountQuerySchema = z.strictObject({
  accountId: z.string().min(1),
});

export const AGENT_API_V1_SCHEMAS = Object.freeze({
  tokenIntrospect: Object.freeze({
    request: AgentTokenIntrospectRequestSchema,
    response: AgentTokenIntrospectResponseSchema,
  }),
  accountsList: Object.freeze({
    request: z.strictObject({}),
    response: WaAccountsListOutputSchema,
  }),
  aliasesList: Object.freeze({
    request: WaAliasesListInputSchema,
    response: WaAliasesListOutputSchema,
  }),
  messagesList: Object.freeze({
    request: WaMessagesListInputSchema,
    response: WaMessagesListOutputSchema,
  }),
  messagesWait: Object.freeze({
    request: WaMessagesWaitInputSchema,
    response: WaMessagesWaitOutputSchema,
  }),
  sendText: Object.freeze({
    request: WaSendTextInputSchema,
    response: WaSendTextOutputSchema,
  }),
  sendMedia: Object.freeze({
    request: WaSendMediaInputSchema,
    response: WaSendMediaOutputSchema,
  }),
  sendMenuReply: Object.freeze({
    request: WaMenuReplyInputSchema,
    response: WaMenuReplyOutputSchema,
  }),
  outboxStatus: Object.freeze({
    request: AgentOutboxAccountQuerySchema,
    response: WaOutboxStatusOutputSchema,
  }),
  outboxCancel: Object.freeze({
    request: AgentOutboxAccountQuerySchema,
    response: WaOutboxCancelOutputSchema,
  }),
  mandatesList: Object.freeze({
    request: WaMandatesListInputSchema,
    response: WaMandatesListOutputSchema,
  }),
  mediaStage: Object.freeze({
    request: WaMediaStageInputSchema,
    response: WaMediaStageOutputSchema,
  }),
  mediaDownload: Object.freeze({
    request: WaMediaDownloadInputSchema,
    response: WaMediaDownloadOutputSchema,
  }),
} as const);
