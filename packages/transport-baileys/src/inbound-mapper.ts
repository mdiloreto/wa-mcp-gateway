import {
  QUOTED_MESSAGE_ID_REGEX,
  normalizeJid,
  sanitizeUntrustedInboundFields,
  type RawInboundFields,
  type TransportInboundMessageEventPayload,
  type TransportReceiptEventPayload,
  type TransportReceiptStatus,
} from '@wa-mcp-gateway/core-contracts';
import {
  WAMessageStatus,
  normalizeMessageContent,
  type MessageUserReceiptUpdate,
  type WAMessage,
  type WAMessageContent,
  type WAMessageUpdate,
} from 'baileys';

const HIDDEN_CONTROL_REGEX =
  /[\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;

function hasDisallowedControlOrWhitespace(value: string): boolean {
  if (/\s/.test(value) || HIDDEN_CONTROL_REGEX.test(value)) {
    return true;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function parseOptionalAltJid(value: unknown): string | undefined {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    hasDisallowedControlOrWhitespace(value)
  ) {
    return undefined;
  }
  try {
    return normalizeJid(value);
  } catch {
    return undefined;
  }
}

function parseOptionalQuotedMessageId(value: unknown): string | undefined {
  if (typeof value !== 'string' || !QUOTED_MESSAGE_ID_REGEX.test(value)) {
    return undefined;
  }
  return value;
}

function toNumericTimestamp(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'bigint') {
    return Number(value);
  }
  if (
    typeof value === 'object' &&
    value !== null &&
    'toNumber' in value &&
    typeof (value as { toNumber?: unknown }).toNumber === 'function'
  ) {
    const converted = (value as { toNumber(): number }).toNumber();
    return Number.isFinite(converted) ? converted : undefined;
  }
  return undefined;
}

function secondsToIsoTimestamp(seconds: number | undefined, fallbackNowMs: number): string {
  if (seconds !== undefined && seconds > 0) {
    // WhatsApp messageTimestamp is unix seconds; guard against already-ms values
    const ms = seconds > 1e12 ? seconds : seconds * 1000;
    return new Date(ms).toISOString();
  }
  return new Date(fallbackNowMs).toISOString();
}

function extractQuotedText(quoted: WAMessageContent | null | undefined): string | undefined {
  const normalized = normalizeMessageContent(quoted);
  if (normalized === undefined) {
    return undefined;
  }
  if (typeof normalized.conversation === 'string' && normalized.conversation.length > 0) {
    return normalized.conversation;
  }
  if (typeof normalized.extendedTextMessage?.text === 'string') {
    return normalized.extendedTextMessage.text;
  }
  if (typeof normalized.imageMessage?.caption === 'string') {
    return normalized.imageMessage.caption;
  }
  if (typeof normalized.videoMessage?.caption === 'string') {
    return normalized.videoMessage.caption;
  }
  if (typeof normalized.documentMessage?.caption === 'string') {
    return normalized.documentMessage.caption;
  }
  if (typeof normalized.documentMessage?.fileName === 'string') {
    return normalized.documentMessage.fileName;
  }
  return undefined;
}

export interface MediaDescriptor {
  readonly hasMedia: boolean;
  readonly mimeType?: string;
  readonly sizeBytes?: number;
  readonly fileName?: string;
}

export function extractMediaDescriptor(content: WAMessageContent | undefined): MediaDescriptor {
  if (content === undefined) {
    return { hasMedia: false };
  }
  const mediaMsg =
    content.imageMessage ??
    content.videoMessage ??
    content.audioMessage ??
    content.documentMessage ??
    content.stickerMessage;

  if (mediaMsg === null || mediaMsg === undefined) {
    return { hasMedia: false };
  }

  const mimeType =
    typeof mediaMsg.mimetype === 'string' && mediaMsg.mimetype.length > 0
      ? mediaMsg.mimetype
      : undefined;
  const sizeBytes = toNumericTimestamp(mediaMsg.fileLength);
  const docFileName =
    content.documentMessage?.fileName !== null &&
    content.documentMessage?.fileName !== undefined &&
    content.documentMessage.fileName.length > 0
      ? content.documentMessage.fileName
      : undefined;

  return {
    hasMedia: true,
    ...(mimeType !== undefined ? { mimeType } : {}),
    ...(sizeBytes !== undefined && sizeBytes >= 0 ? { sizeBytes: Math.trunc(sizeBytes) } : {}),
    ...(docFileName !== undefined ? { fileName: docFileName } : {}),
  };
}

export function mapInboundWAMessage(
  msg: WAMessage,
  nowMs: number = Date.now(),
): TransportInboundMessageEventPayload | null {
  const messageId = msg.key.id;
  const remoteJid = msg.key.remoteJid;
  if (
    typeof messageId !== 'string' ||
    messageId.length === 0 ||
    typeof remoteJid !== 'string' ||
    remoteJid.length === 0
  ) {
    return null;
  }

  const content = normalizeMessageContent(msg.message);
  const media = extractMediaDescriptor(content);

  let text: string | undefined;
  if (typeof content?.conversation === 'string') {
    text = content.conversation;
  } else if (typeof content?.extendedTextMessage?.text === 'string') {
    text = content.extendedTextMessage.text;
  } else if (typeof content?.buttonsMessage?.contentText === 'string') {
    text = content.buttonsMessage.contentText;
  } else if (typeof content?.listMessage?.description === 'string') {
    text = content.listMessage.description;
  } else if (typeof content?.interactiveMessage?.body?.text === 'string') {
    text = content.interactiveMessage.body.text;
  }

  const caption =
    content?.imageMessage?.caption ??
    content?.videoMessage?.caption ??
    content?.documentMessage?.caption ??
    undefined;

  const contextInfo =
    content?.extendedTextMessage?.contextInfo ??
    content?.imageMessage?.contextInfo ??
    content?.videoMessage?.contextInfo ??
    content?.documentMessage?.contextInfo ??
    content?.audioMessage?.contextInfo ??
    content?.stickerMessage?.contextInfo ??
    content?.buttonsResponseMessage?.contextInfo ??
    content?.listResponseMessage?.contextInfo ??
    content?.interactiveResponseMessage?.contextInfo;

  const quotedMessage = extractQuotedText(contextInfo?.quotedMessage);

  const pollCreation =
    content?.pollCreationMessage ??
    content?.pollCreationMessageV2 ??
    content?.pollCreationMessageV3;
  const pollOptions =
    pollCreation?.options !== undefined && pollCreation.options !== null
      ? pollCreation.options
          .map((opt) => opt.optionName)
          .filter((name): name is string => typeof name === 'string' && name.length > 0)
      : undefined;

  let vcard: string | undefined;
  if (typeof content?.contactMessage?.vcard === 'string') {
    vcard = content.contactMessage.vcard;
  } else if (
    content?.contactsArrayMessage?.contacts !== undefined &&
    content.contactsArrayMessage.contacts !== null &&
    content.contactsArrayMessage.contacts.length > 0
  ) {
    const cards = content.contactsArrayMessage.contacts
      .map((contact) => contact.vcard)
      .filter((entry): entry is string => typeof entry === 'string' && entry.length > 0);
    if (cards.length > 0) {
      vcard = cards.join('\n');
    }
  }

  const locationParts = [
    content?.locationMessage?.name,
    content?.locationMessage?.address,
  ].filter((part): part is string => typeof part === 'string' && part.length > 0);
  const locationName = locationParts.length > 0 ? locationParts.join(' - ') : undefined;

  const reaction =
    typeof content?.reactionMessage?.text === 'string' && content.reactionMessage.text.length > 0
      ? content.reactionMessage.text
      : undefined;

  const rawFields: RawInboundFields = {
    ...(text !== undefined ? { text } : {}),
    ...(caption !== undefined ? { caption } : {}),
    ...(typeof msg.pushName === 'string' && msg.pushName.length > 0
      ? { pushName: msg.pushName }
      : {}),
    ...(media.fileName !== undefined ? { fileName: media.fileName } : {}),
    ...(quotedMessage !== undefined ? { quotedMessage } : {}),
    ...(pollOptions !== undefined && pollOptions.length > 0 ? { pollOptions } : {}),
    ...(vcard !== undefined ? { vcard } : {}),
    ...(locationName !== undefined ? { locationName } : {}),
    ...(reaction !== undefined ? { reaction } : {}),
  };

  const fields = sanitizeUntrustedInboundFields(rawFields);
  const participantJid =
    typeof msg.key.participant === 'string' && msg.key.participant.length > 0
      ? msg.key.participant
      : undefined;
  const remoteJidAlt = parseOptionalAltJid(msg.key.remoteJidAlt);
  const participantAltJid = parseOptionalAltJid(msg.key.participantAlt);
  const quotedMessageId = parseOptionalQuotedMessageId(contextInfo?.stanzaId);

  return {
    messageId,
    remoteJid,
    ...(remoteJidAlt !== undefined ? { remoteJidAlt } : {}),
    ...(participantJid !== undefined ? { participantJid } : {}),
    ...(participantAltJid !== undefined ? { participantAltJid } : {}),
    ...(quotedMessageId !== undefined ? { quotedMessageId } : {}),
    fromMe: Boolean(msg.key.fromMe),
    timestamp: secondsToIsoTimestamp(toNumericTimestamp(msg.messageTimestamp), nowMs),
    fields,
    hasMedia: media.hasMedia,
    ...(media.mimeType !== undefined ? { mediaMimeType: media.mimeType } : {}),
    ...(media.sizeBytes !== undefined ? { mediaSizeBytes: media.sizeBytes } : {}),
  };
}

const SERVER_STATUS_TO_RECEIPT = new Map<number, TransportReceiptStatus>([
  [WAMessageStatus.ERROR, 'failed'],
  [WAMessageStatus.SERVER_ACK, 'server_ack'],
  [WAMessageStatus.DELIVERY_ACK, 'delivered'],
  [WAMessageStatus.READ, 'read'],
  [WAMessageStatus.PLAYED, 'read'],
]);

/**
 * Maps ONLY server-originated delivery status updates from `messages.update`.
 * Local `PENDING` (status === 1) is strictly ignored and never emitted as server ack.
 */
export function mapMessageStatusToReceiptStatus(
  status: number | null | undefined,
): TransportReceiptStatus | null {
  if (status === null || status === undefined) {
    return null;
  }
  return SERVER_STATUS_TO_RECEIPT.get(status) ?? null;
}

export function mapMessageUpdateToReceipt(
  update: WAMessageUpdate,
  nowMs: number = Date.now(),
): TransportReceiptEventPayload | null {
  const messageId = update.key.id;
  const remoteJid = update.key.remoteJid;
  if (
    typeof messageId !== 'string' ||
    messageId.length === 0 ||
    typeof remoteJid !== 'string' ||
    remoteJid.length === 0
  ) {
    return null;
  }

  const receiptStatus = mapMessageStatusToReceiptStatus(update.update.status);
  if (receiptStatus === null) {
    return null;
  }

  let serverErrorCode: number | undefined;
  if (receiptStatus === 'failed') {
    const stubParams = update.update.messageStubParameters as unknown;
    if (Array.isArray(stubParams) && stubParams.length > 0) {
      const parsedCode = Number(stubParams[0]);
      if (Number.isInteger(parsedCode)) {
        serverErrorCode = parsedCode;
      }
    }
  }

  return {
    messageId,
    remoteJid,
    status: receiptStatus,
    timestamp: secondsToIsoTimestamp(toNumericTimestamp(update.update.messageTimestamp), nowMs),
    ...(serverErrorCode !== undefined ? { serverErrorCode } : {}),
  };
}

export function mapUserReceiptUpdateToReceipt(
  item: MessageUserReceiptUpdate,
  nowMs: number = Date.now(),
): TransportReceiptEventPayload | null {
  const messageId = item.key.id;
  const remoteJid = item.key.remoteJid;
  if (
    typeof messageId !== 'string' ||
    messageId.length === 0 ||
    typeof remoteJid !== 'string' ||
    remoteJid.length === 0
  ) {
    return null;
  }

  const readTs =
    toNumericTimestamp(item.receipt.readTimestamp) ??
    toNumericTimestamp(item.receipt.playedTimestamp);
  if (readTs !== undefined && readTs > 0) {
    return {
      messageId,
      remoteJid,
      status: 'read',
      timestamp: secondsToIsoTimestamp(readTs, nowMs),
    };
  }

  const deliveredTs = toNumericTimestamp(item.receipt.receiptTimestamp);
  if (deliveredTs !== undefined && deliveredTs > 0) {
    return {
      messageId,
      remoteJid,
      status: 'delivered',
      timestamp: secondsToIsoTimestamp(deliveredTs, nowMs),
    };
  }

  return null;
}
