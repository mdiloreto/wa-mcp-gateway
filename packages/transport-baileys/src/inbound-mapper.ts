import {
  QUOTED_MESSAGE_ID_REGEX,
  getJidKind,
  normalizeJid,
  sanitizeMenuOptions,
  sanitizeUntrustedInboundFields,
  sanitizeUntrustedText,
  type RawInboundFields,
  type RawMenuOptionInput,
  type TransportInboundMessageEventPayload,
  type TransportKnownChatItem,
  type TransportReceiptEventPayload,
  type TransportReceiptStatus,
  type UntrustedMenuOptions,
} from '@wa-mcp-gateway/core-contracts';
import {
  WAMessageStatus,
  normalizeMessageContent,
  type Chat,
  type ChatUpdate,
  type Contact,
  type GroupMetadata,
  type MessageUserReceiptUpdate,
  type WAMessage,
  type WAMessageContent,
  type WAMessageUpdate,
} from 'baileys';

export const MAX_MENU_PARAMS_JSON_BYTES = 64 * 1024;
export const MAX_MENU_JSON_DEPTH = 12;
const MAX_RAW_MENU_OPTIONS_SCAN = 500;
const MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH = 256;

const HIDDEN_CONTROL_REGEX =
  /[\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;

function stripAsciiControls(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += input[i] ?? '';
    }
  }
  return out;
}

function truncateUtf16Safe(input: string, maxUtf16Length: number): string {
  if (input.length <= maxUtf16Length) {
    return input;
  }
  let out = '';
  for (const cp of input) {
    if (out.length + cp.length > maxUtf16Length) {
      break;
    }
    out += cp;
  }
  return out;
}

function firstNonEmptyString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === 'string' && value.length > 0) {
      return value;
    }
  }
  return undefined;
}

function safeParseMenuJson(raw: string): Record<string, unknown> | null {
  if (Buffer.byteLength(raw, 'utf8') > MAX_MENU_PARAMS_JSON_BYTES) {
    return null;
  }

  let depth = 0;
  let inString = false;
  let escaped = false;
  for (const ch of raw) {
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === '{' || ch === '[') {
      depth += 1;
      if (depth > MAX_MENU_JSON_DEPTH) {
        return null;
      }
    } else if (ch === '}' || ch === ']') {
      depth -= 1;
      if (depth < 0) {
        return null;
      }
    }
  }
  if (inString || depth !== 0) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  return parsed as Record<string, unknown>;
}

// The sender controls these numbers. toISOString throws outside Date's range, and a year past 9999
// serializes as "+010000-...", which no longer sorts as text next to four-digit years.
const MAX_FOUR_DIGIT_YEAR_MS = 253_402_300_799_999;

function msToIso(ms: number): string | undefined {
  return ms >= 0 && ms <= MAX_FOUR_DIGIT_YEAR_MS ? new Date(ms).toISOString() : undefined;
}

function extractExpiresAtHint(obj: Record<string, unknown>): string | undefined {
  for (const key of ['expiresAtHint', 'expires_at_hint', 'expiresAt', 'expires_at'] as const) {
    const value = obj[key];
    if (typeof value === 'string' && value.trim().length > 0) {
      return value;
    }
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      const ms = value > 1e12 ? value : value * 1000;
      return msToIso(ms);
    }
  }
  return undefined;
}

export function extractMenuOptions(
  content: WAMessageContent | undefined,
): UntrustedMenuOptions | undefined {
  if (content === undefined) {
    return undefined;
  }

  const buttonsMsg = content.buttonsMessage;
  if (buttonsMsg !== null && buttonsMsg !== undefined) {
    const rawButtons = buttonsMsg.buttons;
    if (!Array.isArray(rawButtons) || rawButtons.length === 0) {
      return undefined;
    }
    const rawOptions: RawMenuOptionInput[] = [];
    let truncated = false;
    for (const button of rawButtons) {
      if (rawOptions.length >= MAX_RAW_MENU_OPTIONS_SCAN) {
        truncated = true;
        break;
      }
      const id = firstNonEmptyString(button.buttonId);
      if (id === undefined) {
        continue;
      }
      const label = firstNonEmptyString(button.buttonText?.displayText) ?? id;
      rawOptions.push({ id, label });
    }
    return sanitizeMenuOptions({
      menuKind: 'buttons',
      options: rawOptions,
      ...(truncated ? { truncated: true } : {}),
    });
  }

  const listMsg = content.listMessage;
  if (listMsg !== null && listMsg !== undefined) {
    const sections = listMsg.sections;
    if (!Array.isArray(sections) || sections.length === 0) {
      return undefined;
    }
    const rawOptions: RawMenuOptionInput[] = [];
    let truncated = false;
    outerList: for (const section of sections) {
      const rows = section.rows;
      if (!Array.isArray(rows)) {
        continue;
      }
      for (const row of rows) {
        if (rawOptions.length >= MAX_RAW_MENU_OPTIONS_SCAN) {
          truncated = true;
          break outerList;
        }
        const id = firstNonEmptyString(row.rowId);
        if (id === undefined) {
          continue;
        }
        const label = firstNonEmptyString(row.title) ?? id;
        const description = firstNonEmptyString(row.description);
        rawOptions.push({
          id,
          label,
          ...(description !== undefined ? { description } : {}),
        });
      }
    }
    return sanitizeMenuOptions({
      menuKind: 'list',
      options: rawOptions,
      ...(truncated ? { truncated: true } : {}),
    });
  }

  const nativeFlow = content.interactiveMessage?.nativeFlowMessage;
  if (nativeFlow !== null && nativeFlow !== undefined) {
    const buttons = nativeFlow.buttons;
    if (!Array.isArray(buttons) || buttons.length === 0) {
      return undefined;
    }

    let expiresAtHint: string | undefined;
    if (
      typeof nativeFlow.messageParamsJson === 'string' &&
      nativeFlow.messageParamsJson.length > 0
    ) {
      const msgParams = safeParseMenuJson(nativeFlow.messageParamsJson);
      if (msgParams !== null) {
        expiresAtHint = extractExpiresAtHint(msgParams);
      }
    }

    const rawOptions: RawMenuOptionInput[] = [];
    let truncated = false;

    outerFlow: for (const button of buttons) {
      const name = button.name;
      if (name !== 'quick_reply' && name !== 'single_select') {
        continue;
      }
      if (typeof button.buttonParamsJson !== 'string' || button.buttonParamsJson.length === 0) {
        continue;
      }
      const params = safeParseMenuJson(button.buttonParamsJson);
      if (params === null) {
        continue;
      }

      expiresAtHint ??= extractExpiresAtHint(params);

      if (name === 'quick_reply') {
        if (rawOptions.length >= MAX_RAW_MENU_OPTIONS_SCAN) {
          truncated = true;
          break;
        }
        const id = firstNonEmptyString(params.id);
        if (id === undefined) {
          continue;
        }
        const label =
          firstNonEmptyString(params.display_text, params.displayText, params.title) ?? id;
        const description = firstNonEmptyString(params.description);
        rawOptions.push({
          id,
          label,
          ...(description !== undefined ? { description } : {}),
        });
      } else {
        const sections = params.sections;
        if (!Array.isArray(sections)) {
          continue;
        }
        for (const sectionEntry of sections) {
          if (
            typeof sectionEntry !== 'object' ||
            sectionEntry === null ||
            Array.isArray(sectionEntry)
          ) {
            continue;
          }
          const rows = (sectionEntry as { rows?: unknown }).rows;
          if (!Array.isArray(rows)) {
            continue;
          }
          for (const rowEntry of rows) {
            if (rawOptions.length >= MAX_RAW_MENU_OPTIONS_SCAN) {
              truncated = true;
              break outerFlow;
            }
            if (typeof rowEntry !== 'object' || rowEntry === null || Array.isArray(rowEntry)) {
              continue;
            }
            const row = rowEntry as Record<string, unknown>;
            const id = firstNonEmptyString(row.id, row.rowId, row.row_id);
            if (id === undefined) {
              continue;
            }
            const label =
              firstNonEmptyString(row.title, row.display_text, row.displayText) ?? id;
            const description = firstNonEmptyString(row.description);
            rawOptions.push({
              id,
              label,
              ...(description !== undefined ? { description } : {}),
            });
          }
        }
      }
    }

    return sanitizeMenuOptions({
      menuKind: 'native_flow',
      options: rawOptions,
      ...(expiresAtHint !== undefined ? { expiresAtHint } : {}),
      ...(truncated ? { truncated: true } : {}),
    });
  }

  return undefined;
}

export interface KnownChatNameCache {
  get(jid: string): string | undefined;
  remember(jid: string, displayName: string): void;
}

export function sanitizeKnownChatDisplayName(raw: string): string {
  const sanitized = sanitizeUntrustedText(raw, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH).value;
  const cleaned = stripAsciiControls(sanitized).trim();
  return truncateUtf16Safe(cleaned, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH).trim();
}

function firstSanitizedDisplayName(...candidates: unknown[]): string | undefined {
  for (const candidate of candidates) {
    if (typeof candidate !== 'string' || candidate.length === 0) {
      continue;
    }
    const cleaned = sanitizeKnownChatDisplayName(candidate);
    if (cleaned.length > 0) {
      return cleaned;
    }
  }
  return undefined;
}

function normalizeDiscoverableChatJid(
  rawJid: unknown,
): { readonly jid: string; readonly chatType: 'dm' | 'group' } | null {
  if (typeof rawJid !== 'string' || rawJid.trim().length === 0) {
    return null;
  }
  let normalized: string;
  try {
    normalized = normalizeJid(rawJid);
  } catch {
    return null;
  }
  const kind = getJidKind(normalized);
  if (kind === 'group') {
    return { jid: normalized, chatType: 'group' };
  }
  if (kind === 'pn' || kind === 'lid') {
    return { jid: normalized, chatType: 'dm' };
  }
  return null;
}

function optionalSecondsToIso(seconds: number | undefined): string | undefined {
  if (seconds === undefined || seconds <= 0) {
    return undefined;
  }
  const ms = seconds > 1e12 ? seconds : seconds * 1000;
  return msToIso(ms);
}

export function mapChatsToKnownChats(
  chats: readonly (Chat | ChatUpdate)[],
  mode: 'upsert' | 'update',
  nameCache: KnownChatNameCache,
): TransportKnownChatItem[] {
  const result: TransportKnownChatItem[] = [];
  for (const chat of chats) {
    const resolved = normalizeDiscoverableChatJid(chat.id);
    if (resolved === null) {
      continue;
    }
    const explicitName = firstSanitizedDisplayName(chat.name, chat.displayName);
    if (explicitName !== undefined) {
      nameCache.remember(resolved.jid, explicitName);
    }
    const updateTs =
      'timestamp' in chat ? toNumericTimestamp(chat.timestamp) : undefined;
    const lastActivityAt = optionalSecondsToIso(
      toNumericTimestamp(chat.conversationTimestamp) ??
        toNumericTimestamp(chat.lastMessageRecvTimestamp) ??
        updateTs,
    );
    if (mode === 'update' && explicitName === undefined && lastActivityAt === undefined) {
      continue;
    }
    const displayName =
      explicitName ??
      nameCache.get(resolved.jid) ??
      truncateUtf16Safe(resolved.jid, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH);
    result.push({
      jid: resolved.jid,
      chatType: resolved.chatType,
      displayName,
      ...(lastActivityAt !== undefined ? { lastActivityAt } : {}),
    });
  }
  return result;
}

export function mapContactsToKnownChats(
  contacts: readonly Partial<Contact>[],
  nameCache: KnownChatNameCache,
): TransportKnownChatItem[] {
  const result: TransportKnownChatItem[] = [];
  for (const contact of contacts) {
    const displayName = firstSanitizedDisplayName(
      contact.name,
      contact.verifiedName,
      contact.notify,
    );
    if (displayName === undefined) {
      continue;
    }
    const candidates = [contact.id, contact.phoneNumber];
    const seenForContact = new Set<string>();
    for (const candidate of candidates) {
      const resolved = normalizeDiscoverableChatJid(candidate);
      if (resolved === null || seenForContact.has(resolved.jid)) {
        continue;
      }
      seenForContact.add(resolved.jid);
      nameCache.remember(resolved.jid, displayName);
      result.push({
        jid: resolved.jid,
        chatType: resolved.chatType,
        displayName,
      });
    }
  }
  return result;
}

export function mapGroupsToKnownChats(
  groups: readonly Partial<GroupMetadata>[],
  mode: 'upsert' | 'update',
  nameCache: KnownChatNameCache,
): TransportKnownChatItem[] {
  const result: TransportKnownChatItem[] = [];
  for (const group of groups) {
    const resolved = normalizeDiscoverableChatJid(group.id);
    if (resolved?.chatType !== 'group') {
      continue;
    }
    const subjectName = firstSanitizedDisplayName(group.subject);
    if (subjectName !== undefined) {
      nameCache.remember(resolved.jid, subjectName);
    }
    const lastActivityAt = optionalSecondsToIso(
      toNumericTimestamp(group.subjectTime) ?? toNumericTimestamp(group.creation),
    );
    if (mode === 'update' && subjectName === undefined && lastActivityAt === undefined) {
      continue;
    }
    const displayName =
      subjectName ??
      nameCache.get(resolved.jid) ??
      truncateUtf16Safe(resolved.jid, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH);
    result.push({
      jid: resolved.jid,
      chatType: 'group',
      displayName,
      ...(lastActivityAt !== undefined ? { lastActivityAt } : {}),
    });
  }
  return result;
}

export function mapInboundMessageToKnownChat(
  mapped: TransportInboundMessageEventPayload,
  nameCache: KnownChatNameCache,
): TransportKnownChatItem | null {
  const resolved = normalizeDiscoverableChatJid(mapped.remoteJid);
  if (resolved === null) {
    return null;
  }
  let explicitName: string | undefined;
  if (resolved.chatType === 'dm' && !mapped.fromMe) {
    explicitName = firstSanitizedDisplayName(mapped.fields.pushName?.value);
    if (explicitName !== undefined) {
      nameCache.remember(resolved.jid, explicitName);
    }
  }
  const displayName =
    explicitName ??
    nameCache.get(resolved.jid) ??
    truncateUtf16Safe(resolved.jid, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH);
  return {
    jid: resolved.jid,
    chatType: resolved.chatType,
    displayName,
    lastActivityAt: mapped.timestamp,
  };
}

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
    return msToIso(ms) ?? new Date(fallbackNowMs).toISOString();
  }
  return new Date(fallbackNowMs).toISOString();
}

/** False when the mapper replaces a message timestamp with the receive time, so it cannot anchor history. */
export function hasUsableMessageTimestamp(value: unknown): boolean {
  return optionalSecondsToIso(toNumericTimestamp(value)) !== undefined;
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

interface ForwardingContextInfo {
  readonly forwardingScore?: number | null;
  readonly isForwarded?: boolean | null;
  readonly forwardOrigin?: number | null;
  readonly forwardedNewsletterMessageInfo?: unknown;
  readonly businessMessageForwardInfo?: unknown;
  readonly forwardedAiBotMessageInfo?: unknown;
}

interface DirectOriginalText {
  readonly text: string;
}

const DIRECT_TEXT_COMPANION_KEYS = new Set([
  'conversation',
  'extendedTextMessage',
  'messageContextInfo',
  'senderKeyDistributionMessage',
  'fastRatchetKeySenderKeyDistributionMessage',
]);

const FORWARDED_CONTEXT_FIELDS = [
  'forwardedNewsletterMessageInfo',
  'businessMessageForwardInfo',
  'forwardedAiBotMessageInfo',
] as const;

function hasForwardingMarker(contextInfo: ForwardingContextInfo | null | undefined): boolean {
  if (contextInfo === null || contextInfo === undefined) {
    return false;
  }
  if (contextInfo.isForwarded === true) {
    return true;
  }
  if (
    contextInfo.forwardingScore !== undefined &&
    contextInfo.forwardingScore !== null &&
    contextInfo.forwardingScore !== 0
  ) {
    return true;
  }
  if (
    contextInfo.forwardOrigin !== undefined &&
    contextInfo.forwardOrigin !== null &&
    contextInfo.forwardOrigin !== 0
  ) {
    return true;
  }
  return FORWARDED_CONTEXT_FIELDS.some((key) => {
    const value = contextInfo[key];
    return value !== undefined && value !== null;
  });
}

function extractDirectOriginalText(
  rawMessage: WAMessageContent | null | undefined,
): DirectOriginalText | undefined {
  if (rawMessage === null || rawMessage === undefined || typeof rawMessage !== 'object') {
    return undefined;
  }
  if (normalizeMessageContent(rawMessage) !== rawMessage) {
    return undefined;
  }
  const rawRecord = rawMessage as unknown as Record<string, unknown>;
  const ownKeys = Object.keys(rawRecord).filter((key) => {
    const value = rawRecord[key];
    return value !== undefined && value !== null;
  });
  if (ownKeys.some((key) => !DIRECT_TEXT_COMPANION_KEYS.has(key))) {
    return undefined;
  }
  const hasConversation = typeof rawRecord.conversation === 'string';
  const extendedRaw = rawRecord.extendedTextMessage;
  const hasExtendedText = extendedRaw !== undefined && extendedRaw !== null;
  if (hasConversation === hasExtendedText) {
    return undefined;
  }
  if (hasConversation) {
    return { text: rawRecord.conversation as string };
  }
  if (typeof extendedRaw !== 'object') {
    return undefined;
  }
  const extended = extendedRaw as {
    readonly text?: unknown;
    readonly viewOnce?: unknown;
    readonly contextInfo?: ForwardingContextInfo | null;
  };
  if (typeof extended.text !== 'string' || extended.viewOnce === true) {
    return undefined;
  }
  if (hasForwardingMarker(extended.contextInfo)) {
    return undefined;
  }
  return { text: extended.text };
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
  const directOriginalText = extractDirectOriginalText(msg.message);
  if (
    directOriginalText !== undefined &&
    fields.text !== undefined &&
    !fields.text.truncated &&
    fields.text.value.length > 0 &&
    fields.text.value === directOriginalText.text
  ) {
    fields.directText = true;
  }
  const menuOptions = extractMenuOptions(content);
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
    ...(menuOptions !== undefined ? { menuOptions } : {}),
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
