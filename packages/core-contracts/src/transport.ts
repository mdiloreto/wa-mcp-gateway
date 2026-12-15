import { z } from 'zod';
import { type TransportSendResult } from './outbox.js';
import {
  AliasTypeSchema,
  AllowedMediaMimeTypeSchema,
  MAX_CHAT_BACKFILL_COUNT,
  MAX_GROUP_PARTICIPANTS_COUNT,
  MAX_GROUP_SUBJECT_LENGTH,
  SHA256_HEX_REGEX,
} from './schemas.js';
import {
  UntrustedInboundFieldsSchema,
  UntrustedMenuOptionsSchema,
} from './untrusted.js';

export const KNOWN_DISCONNECT_CODES = [515, 408, 428, 503, 440, 403, 411, 500, 401] as const;

export const DisconnectActionSchema = z.enum([
  'reconnect_clean',
  'reconnect_backoff',
  'halt_alert',
  'halt_quarantine_unlink',
]);
export type DisconnectAction = z.infer<typeof DisconnectActionSchema>;

export const DisconnectCodeSchema = z.union([
  z.literal(515),
  z.literal(408),
  z.literal(428),
  z.literal(503),
  z.literal(440),
  z.literal(403),
  z.literal(411),
  z.literal(500),
  z.literal(401),
  z.literal('unknown'),
]);
export type DisconnectCode = z.infer<typeof DisconnectCodeSchema>;

export const DisconnectReasonSchema = z.strictObject({
  code: DisconnectCodeSchema,
  rawCode: z.number().int().optional(),
  reason: z.string().min(1),
  action: DisconnectActionSchema,
  ownerAlert: z.boolean(),
});

export type DisconnectReason = z.infer<typeof DisconnectReasonSchema>;

export function classifyDisconnectCode(code: number | null | undefined): DisconnectReason {
  switch (code) {
    case 515:
      return {
        code: 515,
        rawCode: 515,
        reason: 'restart_required',
        action: 'reconnect_clean',
        ownerAlert: false,
      };
    case 408:
      return {
        code: 408,
        rawCode: 408,
        reason: 'timed_out',
        action: 'reconnect_backoff',
        ownerAlert: false,
      };
    case 428:
      return {
        code: 428,
        rawCode: 428,
        reason: 'connection_closed',
        action: 'reconnect_backoff',
        ownerAlert: false,
      };
    case 503:
      return {
        code: 503,
        rawCode: 503,
        reason: 'service_unavailable',
        action: 'reconnect_backoff',
        ownerAlert: false,
      };
    case 440:
      return {
        code: 440,
        rawCode: 440,
        reason: 'connection_replaced',
        action: 'halt_alert',
        ownerAlert: true,
      };
    case 403:
      return {
        code: 403,
        rawCode: 403,
        reason: 'forbidden',
        action: 'halt_alert',
        ownerAlert: true,
      };
    case 411:
      return {
        code: 411,
        rawCode: 411,
        reason: 'multidevice_mismatch',
        action: 'halt_alert',
        ownerAlert: true,
      };
    case 500:
      return {
        code: 500,
        rawCode: 500,
        reason: 'bad_session',
        action: 'halt_alert',
        ownerAlert: true,
      };
    case 401:
      return {
        code: 401,
        rawCode: 401,
        reason: 'logged_out',
        action: 'halt_quarantine_unlink',
        ownerAlert: true,
      };
    default: {
      const base: DisconnectReason = {
        code: 'unknown',
        reason: 'unknown',
        action: 'halt_alert',
        ownerAlert: true,
      };
      if (typeof code === 'number' && Number.isInteger(code)) {
        return { ...base, rawCode: code };
      }
      return base;
    }
  }
}

export const TransportSendTextInputSchema = z.strictObject({
  outboxId: z.string().min(1),
  messageId: z.string().min(1),
  recipientJid: z.string().min(1),
  text: z.string().min(1).max(4096),
  quotedMessageId: z.string().min(1).optional(),
});
export type TransportSendTextInput = z.infer<typeof TransportSendTextInputSchema>;

/**
 * Transport media send metadata contract (strictly excludes any shared host filePath).
 */
export const TransportMediaMetadataSchema = z.strictObject({
  outboxId: z.string().min(1),
  messageId: z.string().min(1),
  recipientJid: z.string().min(1),
  sha256: z.string().regex(SHA256_HEX_REGEX),
  mimeType: AllowedMediaMimeTypeSchema,
  fileName: z.string().min(1).max(255),
  sizeBytes: z.number().int().min(1),
  caption: z.string().max(2048).optional(),
  jpegThumbnailBase64: z.string().min(1).optional(),
});
export type TransportMediaMetadata = z.infer<typeof TransportMediaMetadataSchema>;

/**
 * Runtime payload schema for AccountTransport.sendMedia validation.
 * Explicitly accepts blobStream + sha256 + mimeType + fileName and rejects undeclared keys such as filePath.
 */
export const TransportSendMediaPayloadSchema = z.strictObject({
  outboxId: z.string().min(1),
  messageId: z.string().min(1),
  recipientJid: z.string().min(1),
  blobStream: z.unknown(),
  sha256: z.string().regex(SHA256_HEX_REGEX),
  mimeType: AllowedMediaMimeTypeSchema,
  fileName: z.string().min(1).max(255),
  sizeBytes: z.number().int().min(1),
  caption: z.string().max(2048).optional(),
  jpegThumbnailBase64: z.string().min(1).optional(),
});

export interface TransportSendMediaInput extends TransportMediaMetadata {
  readonly blobStream: AsyncIterable<Uint8Array>;
}

export const TransportSendMenuReplyInputSchema = z.strictObject({
  outboxId: z.string().min(1),
  messageId: z.string().min(1),
  recipientJid: z.string().min(1),
  targetMessageId: z.string().min(1),
  selectedOptionId: z.string().min(1).max(256),
  selectedText: z.string().min(1).max(256).optional(),
});
export type TransportSendMenuReplyInput = z.infer<typeof TransportSendMenuReplyInputSchema>;

export const TransportDownloadMediaInputSchema = z.strictObject({
  messageId: z.string().min(1),
  remoteJid: z.string().min(1),
  altJids: z.array(z.string().min(1)).max(16).optional(),
  fromMe: z.boolean().optional(),
  maxBytes: z.number().int().min(1),
});
export type TransportDownloadMediaInput = z.infer<typeof TransportDownloadMediaInputSchema>;

export interface TransportDownloadedMedia {
  readonly blobStream: AsyncIterable<Uint8Array>;
  readonly sha256: string;
  readonly mimeType: string;
  readonly sizeBytes: number;
  readonly fileName: string;
}

export const TransportOutboxSeenResultSchema = z.strictObject({
  seen: z.boolean(),
  tombstoned: z.boolean(),
});
export type TransportOutboxSeenResult = z.infer<typeof TransportOutboxSeenResultSchema>;

export const TransportTombstoneResultSchema = z.strictObject({
  tombstoned: z.literal(true),
});
export type TransportTombstoneResult = z.infer<typeof TransportTombstoneResultSchema>;

export const TransportWipeAuthResultSchema = z.strictObject({
  wiped: z.literal(true),
});
export type TransportWipeAuthResult = z.infer<typeof TransportWipeAuthResultSchema>;

export const TransportCreateGroupInputSchema = z.strictObject({
  subject: z.string().min(1).max(MAX_GROUP_SUBJECT_LENGTH),
  participants: z.array(z.string().min(1)).max(MAX_GROUP_PARTICIPANTS_COUNT).optional(),
});
export type TransportCreateGroupInput = z.infer<typeof TransportCreateGroupInputSchema>;

export const TransportCreateGroupResultSchema = z.strictObject({
  groupJid: z.string().min(1),
  subject: z.string().min(1).max(MAX_GROUP_SUBJECT_LENGTH),
  participantJids: z.array(z.string().min(1)),
  createdAt: z.string().min(1),
});
export type TransportCreateGroupResult = z.infer<typeof TransportCreateGroupResultSchema>;

export const TransportFetchHistoryAnchorSchema = z.strictObject({
  messageId: z.string().min(1),
  fromMe: z.boolean(),
  timestampMs: z.number().int().min(0),
});
export type TransportFetchHistoryAnchor = z.infer<typeof TransportFetchHistoryAnchorSchema>;

export const TransportFetchHistoryInputSchema = z.strictObject({
  remoteJid: z.string().min(1),
  count: z.number().int().min(1).max(MAX_CHAT_BACKFILL_COUNT),
  anchor: TransportFetchHistoryAnchorSchema,
  includeOldest: z.boolean().optional(),
  altJids: z.array(z.string().min(1)).max(16).optional(),
});
export type TransportFetchHistoryInput = z.infer<typeof TransportFetchHistoryInputSchema>;

export const TransportFetchHistoryResultSchema = z.strictObject({
  oldest: TransportFetchHistoryAnchorSchema.optional(),
  incomplete: z.boolean().optional(),
  received: z.number().int().min(0),
  timedOut: z.boolean(),
});
export type TransportFetchHistoryResult = z.infer<typeof TransportFetchHistoryResultSchema>;

export const MAX_KNOWN_CHATS_EVENT_BATCH = 500;

export const TransportKnownChatItemSchema = z.strictObject({
  jid: z.string().min(1),
  chatType: AliasTypeSchema,
  displayName: z.string().min(1).max(256),
  lastActivityAt: z.string().min(1).nullable().optional(),
});
export type TransportKnownChatItem = z.infer<typeof TransportKnownChatItemSchema>;

export const TransportKnownChatsEventPayloadSchema = z.strictObject({
  chats: z.array(TransportKnownChatItemSchema).min(1).max(MAX_KNOWN_CHATS_EVENT_BATCH),
});
export type TransportKnownChatsEventPayload = z.infer<
  typeof TransportKnownChatsEventPayloadSchema
>;

export const TransportQrEventPayloadSchema = z.strictObject({
  qr: z.string().min(1),
  expiresAt: z.string().min(1).optional(),
});
export type TransportQrEventPayload = z.infer<typeof TransportQrEventPayloadSchema>;

export const TransportPairingCodeEventPayloadSchema = z.strictObject({
  pairingCode: z.string().min(1),
});
export type TransportPairingCodeEventPayload = z.infer<
  typeof TransportPairingCodeEventPayloadSchema
>;

export const TransportInboundMessageEventPayloadSchema = z.strictObject({
  history: z.boolean().optional(),
  messageId: z.string().min(1),
  remoteJid: z.string().min(1),
  remoteJidAlt: z.string().min(1).optional(),
  participantJid: z.string().min(1).optional(),
  participantAltJid: z.string().min(1).optional(),
  quotedMessageId: z.string().min(1).optional(),
  fromMe: z.boolean(),
  timestamp: z.string().min(1),
  fields: UntrustedInboundFieldsSchema,
  hasMedia: z.boolean(),
  mediaMimeType: z.string().min(1).optional(),
  mediaSizeBytes: z.number().int().min(0).optional(),
  menuOptions: UntrustedMenuOptionsSchema.optional(),
});
export type TransportInboundMessageEventPayload = z.infer<
  typeof TransportInboundMessageEventPayloadSchema
>;

export const TransportReceiptStatusSchema = z.enum([
  'server_ack',
  'delivered',
  'read',
  'failed',
]);
export type TransportReceiptStatus = z.infer<typeof TransportReceiptStatusSchema>;

export const TransportReceiptEventPayloadSchema = z.strictObject({
  messageId: z.string().min(1),
  remoteJid: z.string().min(1),
  status: TransportReceiptStatusSchema,
  timestamp: z.string().min(1),
  serverErrorCode: z.number().int().optional(),
});
export type TransportReceiptEventPayload = z.infer<typeof TransportReceiptEventPayloadSchema>;

export const TransportDisconnectEventPayloadSchema = z.strictObject({
  disconnect: DisconnectReasonSchema,
  quarantined: z.boolean(),
});
export type TransportDisconnectEventPayload = z.infer<typeof TransportDisconnectEventPayloadSchema>;

export const TransportConnectedEventPayloadSchema = z.strictObject({
  pnJid: z.string().min(1).optional(),
  lidJid: z.string().min(1).optional(),
});
export type TransportConnectedEventPayload = z.infer<typeof TransportConnectedEventPayloadSchema>;

export const TransportPushEventSchema = z.discriminatedUnion('event', [
  z.strictObject({
    event: z.literal('qr'),
    payload: TransportQrEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    event: z.literal('pairingCode'),
    payload: TransportPairingCodeEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    event: z.literal('inboundMessage'),
    payload: TransportInboundMessageEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    event: z.literal('receipt'),
    payload: TransportReceiptEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    event: z.literal('disconnect'),
    payload: TransportDisconnectEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    event: z.literal('connected'),
    payload: TransportConnectedEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
  z.strictObject({
    event: z.literal('knownChats'),
    payload: TransportKnownChatsEventPayloadSchema,
    timestamp: z.string().min(1),
  }),
]);
export type TransportPushEvent = z.infer<typeof TransportPushEventSchema>;

export interface AccountTransport {
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  linkQr(): Promise<void>;
  linkPairingCode(phoneNumberE164: string): Promise<string>;
  sendText(input: TransportSendTextInput): Promise<TransportSendResult>;
  sendMedia(input: TransportSendMediaInput): Promise<TransportSendResult>;
  sendMenuReply(input: TransportSendMenuReplyInput): Promise<TransportSendResult>;
  downloadMedia(input: TransportDownloadMediaInput): Promise<TransportDownloadedMedia>;
  queryOutboxSeen(outboxId: string): Promise<TransportOutboxSeenResult>;
  tombstoneOutbox(outboxId: string): Promise<TransportTombstoneResult>;
  wipeAuth(): Promise<TransportWipeAuthResult>;
  createGroup?(input: TransportCreateGroupInput): Promise<TransportCreateGroupResult>;
  fetchHistory?(input: TransportFetchHistoryInput): Promise<TransportFetchHistoryResult>;
  onEvent(listener: (event: TransportPushEvent) => void): () => void;
}
