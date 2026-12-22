import { createHash, randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { unlink } from 'node:fs/promises';
import type { Agent } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Readable } from 'node:stream';
import {
  DOCX_MIME,
  GatewayError,
  MAX_GROUP_SUBJECT_LENGTH,
  MAX_KNOWN_CHATS_EVENT_BATCH,
  MAX_OWNER_MEDIA_BYTES,
  PN_JID_DOMAIN,
  RPC_BLOB_CHUNK_BYTES,
  TransportCreateGroupInputSchema,
  TransportCreateGroupResultSchema,
  TransportDownloadMediaInputSchema,
  TransportFetchHistoryInputSchema,
  TransportSendMediaPayloadSchema,
  TransportSendMenuReplyInputSchema,
  TransportSendTextInputSchema,
  XLSX_MIME,
  classifyDisconnectCode,
  getJidKind,
  isGatewayError,
  normalizeDownloadMime,
  normalizeE164Digits,
  normalizeJid,
  type AccountTransport,
  type ErrorCode,
  type TransportCreateGroupInput,
  type TransportCreateGroupResult,
  type TransportDownloadMediaInput,
  type TransportDownloadedMedia,
  type TransportFetchHistoryInput,
  type TransportFetchHistoryResult,
  type TransportInboundMessageEventPayload,
  type TransportKnownChatItem,
  type TransportOutboxSeenResult,
  type TransportPushEvent,
  type TransportSendMediaInput,
  type TransportSendMenuReplyInput,
  type TransportSendResult,
  type TransportSendTextInput,
  type TransportTombstoneResult,
  type TransportWipeAuthResult,
} from '@wa-mcp-gateway/core-contracts';
import makeWASocket, {
  downloadMediaMessage,
  fetchLatestWaWebVersion,
  generateWAMessage,
  generateWAMessageFromContent,
  normalizeMessageContent,
  proto,
  type AnyMessageContent,
  type BaileysEventEmitter,
  type BaileysEventMap,
  type BinaryNode,
  type Chat,
  type ChatUpdate,
  type Contact,
  type GroupMetadata,
  type MediaDownloadOptions,
  type MessageGenerationOptions,
  type MessageRelayOptions,
  type UserFacingSocketConfig,
  type WAMediaUploadFunction,
  type WAMessage,
  type WAMessageKey,
  type WAVersion,
} from 'baileys';
import type { Logger } from 'pino';
import { AtomicAuthStore } from './auth-store.js';
import type { AtomicFsOps } from './fs-atomic.js';
import {
  extractMediaDescriptor,
  hasUsableMessageTimestamp,
  mapChatsToKnownChats,
  mapContactsToKnownChats,
  mapGroupsToKnownChats,
  mapInboundMessageToKnownChat,
  mapInboundWAMessage,
  mapMessageUpdateToReceipt,
  mapUserReceiptUpdateToReceipt,
  type KnownChatNameCache,
} from './inbound-mapper.js';
import { MediaCacheStore } from './media-cache-store.js';
import {
  DEFAULT_PINNED_WA_VERSION,
  createDualProxyAgents,
  isValidWaVersionTuple,
  type DualProxyAgents,
} from './proxy-agents.js';
import { createRedactedTransportLogger } from './redacted-logger.js';
import { DEFAULT_SEEN_OUTBOX_TTL_MS, SeenOutboxStore } from './seen-outbox-store.js';

export type TransportConnectionState =
  | 'idle'
  | 'connecting'
  | 'open'
  | 'reconnecting'
  | 'halted'
  | 'closed';

/**
 * Minimal subset of Baileys v7 `WASocket` required by `BaileysAccountTransport`.
 * Supports full offline injection in unit tests while remaining structurally
 * compatible with `makeWASocket`.
 */
export interface BaileysSocketLike {
  readonly ev: Pick<BaileysEventEmitter, 'on' | 'off'>;
  readonly ws?: { readonly isOpen?: boolean };
  readonly user?: { readonly id?: string; readonly lid?: string };
  readonly signalRepository?: {
    readonly lidMapping?: {
      getPNsForLIDs?(lids: string[]): Promise<{ lid: string; pn: string }[] | null>;
      getLIDsForPNs?(pns: string[]): Promise<{ lid: string; pn: string }[] | null>;
    };
  };
  readonly waUploadToServer?: WAMediaUploadFunction;
  relayMessage(
    jid: string,
    message: proto.IMessage,
    options: MessageRelayOptions,
  ): Promise<string>;
  sendNode?(frame: BinaryNode): Promise<void>;
  requestPairingCode(phoneNumber: string, customPairingCode?: string): Promise<string>;
  groupFetchAllParticipating?(): Promise<Record<string, GroupMetadata>>;
  groupCreate?(subject: string, participants: string[]): Promise<GroupMetadata>;
  fetchMessageHistory?(
    count: number,
    oldestMsgKey: WAMessageKey,
    oldestMsgTimestamp: number,
  ): Promise<string>;
  requestPlaceholderResend?(
    messageKey: WAMessageKey,
    msgData?: Partial<WAMessage>,
  ): Promise<string | undefined>;
  updateMediaMessage?(message: WAMessage): Promise<WAMessage>;
  end(error: Error | undefined): Promise<void> | void;
}

export type BaileysSocketFactory = (config: UserFacingSocketConfig) => BaileysSocketLike;

export type GenerateWAMessageFn = (
  jid: string,
  content: AnyMessageContent,
  options: MessageGenerationOptions,
) => Promise<WAMessage>;

export type DownloadMediaStreamFn = (
  message: WAMessage,
  options: MediaDownloadOptions,
  socket: BaileysSocketLike,
) => Promise<AsyncIterable<Uint8Array>>;

export type TimerHandle = ReturnType<typeof setTimeout>;

export interface BaileysTransportConfig {
  readonly authDir: string;
  readonly proxyUrl: string;
  /** Explicit operator pin; when set, live WhatsApp Web version lookup is skipped. */
  readonly waVersion?: WAVersion;
  readonly fetchWaWebVersion?: (
    options?: RequestInit,
  ) => Promise<{ version: WAVersion; isLatest: boolean; error?: unknown }>;
  readonly waVersionFetchTimeoutMs?: number;
  readonly logger?: Logger;
  readonly fsOps?: AtomicFsOps;
  readonly mediaTmpDir?: string;
  readonly socketFactory?: BaileysSocketFactory;
  readonly generateMessage?: GenerateWAMessageFn;
  readonly downloadMediaStream?: DownloadMediaStreamFn;
  readonly initialBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly haltedRetryMs?: number;
  readonly connectTimeoutMs?: number;
  readonly relayTimeoutMs?: number;
  readonly seenOutboxTtlMs?: number;
  readonly maxInboundCacheSize?: number;
  readonly now?: () => number;
  readonly scheduleReconnect?: (fn: () => void, delayMs: number) => TimerHandle;
  readonly cancelReconnect?: (handle: TimerHandle) => void;
  readonly scheduleConnectTimeout?: (fn: () => void, delayMs: number) => TimerHandle;
  readonly cancelConnectTimeout?: (handle: TimerHandle) => void;
  /** Settle window after an ON_DEMAND history batch before resolving a fetch (default 1500ms). */
  readonly historyFetchSettleMs?: number;
  /** Overall cap for one ON_DEMAND history fetch; resolves with what arrived (default 30000ms). */
  readonly historyFetchTimeoutMs?: number;
  /** Per-attempt timeout waiting for a placeholder-resend upsert during downloadMedia (default 11000ms). */
  readonly placeholderResendTimeoutMs?: number;
}

const DEFAULT_INITIAL_BACKOFF_MS = 1_000;
const DEFAULT_MAX_BACKOFF_MS = 30_000;
const DEFAULT_HALTED_RETRY_MS = 300_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 45_000;
const DEFAULT_RELAY_TIMEOUT_MS = 30_000;
const DEFAULT_WA_VERSION_FETCH_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_INBOUND_CACHE_SIZE = 1_000;
const DEFAULT_MAX_KNOWN_CHAT_CACHE_SIZE = 2_000;
const DEFAULT_HISTORY_FETCH_SETTLE_MS = 1_500;
const DEFAULT_HISTORY_FETCH_TIMEOUT_MS = 30_000;
const DEFAULT_PLACEHOLDER_RESEND_TIMEOUT_MS = 11_000;
const PN_USER_DIGITS_REGEX = /^[1-9]\d{6,14}$/;

const TRANSIENT_NETWORK_ERROR_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'ETIMEOUT',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ENETDOWN',
  'ECONNABORTED',
  'EPIPE',
]);

const TRANSIENT_NETWORK_MESSAGE_PATTERNS: readonly RegExp[] = [
  /unexpected server response:\s*(502|503|504)\b/i,
  /proxy.*(502|503|504|closed|ended|timeout)/i,
  /connection was lost/i,
];

function isTransientNetworkError(error: unknown): boolean {
  const queue: unknown[] = [error];
  const visited = new Set<object>();
  let steps = 0;

  while (queue.length > 0 && steps < 8) {
    const current = queue.shift();
    if (typeof current !== 'object' || current === null || visited.has(current)) {
      continue;
    }
    visited.add(current);
    steps += 1;

    const record = current as {
      code?: unknown;
      message?: unknown;
      cause?: unknown;
      data?: unknown;
      errors?: unknown;
    };

    if (
      typeof record.code === 'string' &&
      TRANSIENT_NETWORK_ERROR_CODES.has(record.code.toUpperCase())
    ) {
      return true;
    }

    if (typeof record.message === 'string') {
      for (const pattern of TRANSIENT_NETWORK_MESSAGE_PATTERNS) {
        if (pattern.test(record.message)) {
          return true;
        }
      }
    }

    if (record.cause !== undefined && record.cause !== null) {
      queue.push(record.cause);
    }
    if (record.data !== undefined && record.data !== null) {
      queue.push(record.data);
    }
    if (Array.isArray(record.errors)) {
      for (const nested of record.errors) {
        queue.push(nested);
      }
    }
  }

  return false;
}

function extractDisconnectStatusCode(error: unknown): number | undefined {
  if (typeof error !== 'object' || error === null) {
    return undefined;
  }
  const withOutput = error as { output?: { statusCode?: unknown }; statusCode?: unknown };
  let explicitCode: number | undefined;
  if (
    typeof withOutput.output?.statusCode === 'number' &&
    Number.isInteger(withOutput.output.statusCode)
  ) {
    explicitCode = withOutput.output.statusCode;
  } else if (
    typeof withOutput.statusCode === 'number' &&
    Number.isInteger(withOutput.statusCode)
  ) {
    explicitCode = withOutput.statusCode;
  }

  if (explicitCode !== undefined) {
    if (explicitCode === 502 || explicitCode === 504) {
      return 503;
    }
    if (explicitCode === 500 && isTransientNetworkError(error)) {
      return 503;
    }
    return explicitCode;
  }

  if (isTransientNetworkError(error)) {
    return 503;
  }

  return undefined;
}

function mapSendErrorCode(error: unknown, fallback: ErrorCode): ErrorCode {
  if (isGatewayError(error)) {
    return error.code;
  }
  if (error instanceof Error) {
    const msg = error.message.toLowerCase();
    if (
      msg.includes('unsupported') ||
      msg.includes('not supported') ||
      msg.includes('not-implemented') ||
      msg.includes('feature-not-implemented')
    ) {
      return 'ERR_UNSUPPORTED_OPERATION';
    }
    if (msg.includes('media') && (msg.includes('invalid') || msg.includes('hash') || msg.includes('digest'))) {
      return 'ERR_MEDIA_INVALID';
    }
  }
  return fallback;
}

function hasAsciiControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function normalizeCreateGroupParticipants(rawParticipants: readonly string[]): string[] {
  const seen = new Set<string>();
  const normalizedList: string[] = [];

  for (const rawEntry of rawParticipants) {
    const trimmed = rawEntry.trim();
    if (trimmed.length === 0 || hasAsciiControlChar(trimmed) || /\s/.test(trimmed)) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid group participant identifier', {
        field: 'participants',
      });
    }

    let jid: string;
    if (trimmed.includes('@')) {
      const normalized = normalizeJid(trimmed);
      if (getJidKind(normalized) !== 'pn') {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Group participants must be E.164 phone numbers or @s.whatsapp.net PN JIDs',
          { field: 'participants' },
        );
      }
      const userPart = normalized.slice(0, normalized.indexOf('@'));
      if (!PN_USER_DIGITS_REGEX.test(userPart)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Group participant PN JID must contain a valid E.164 phone number',
          { field: 'participants' },
        );
      }
      jid = normalized;
    } else {
      const digits = normalizeE164Digits(trimmed);
      jid = `${digits}@${PN_JID_DOMAIN}`;
    }

    if (!seen.has(jid)) {
      seen.add(jid);
      normalizedList.push(jid);
    }
  }

  return normalizedList;
}

function defaultExtensionForMime(mimeType: string): string {
  const base = mimeType.split(';')[0]?.trim().toLowerCase();
  switch (base) {
    case 'application/pdf':
      return 'pdf';
    case 'image/png':
      return 'png';
    case 'image/jpeg':
      return 'jpg';
    case 'image/webp':
      return 'webp';
    case 'audio/ogg':
      return 'ogg';
    case 'video/mp4':
      return 'mp4';
    case DOCX_MIME:
      return 'docx';
    case XLSX_MIME:
      return 'xlsx';
    default:
      return 'bin';
  }
}

function makeCacheKey(remoteJid: string, messageId: string): string {
  return `${remoteJid}:${messageId}`;
}

function tryNormalizeJid(raw: string | null | undefined): string | undefined {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return undefined;
  }
  try {
    return normalizeJid(raw);
  } catch {
    return undefined;
  }
}

function addAcceptedJid(acceptedJids: Set<string>, jid: string | null | undefined): void {
  if (typeof jid !== 'string' || jid.length === 0) {
    return;
  }
  acceptedJids.add(jid);
  const normalized = tryNormalizeJid(jid);
  if (normalized !== undefined) {
    acceptedJids.add(normalized);
  }
}

function isAcceptedJid(jid: string | null | undefined, acceptedJids: ReadonlySet<string>): boolean {
  if (typeof jid !== 'string' || jid.length === 0) {
    return false;
  }
  if (acceptedJids.has(jid)) {
    return true;
  }
  const normalized = tryNormalizeJid(jid);
  return normalized !== undefined && acceptedJids.has(normalized);
}

function messageBelongsToJids(msg: WAMessage, acceptedJids: ReadonlySet<string>): boolean {
  if (hasIncompatibleRemoteKinds(msg)) {
    return false;
  }
  return (
    isAcceptedJid(msg.key.remoteJid, acceptedJids) ||
    isAcceptedJid(msg.key.remoteJidAlt, acceptedJids)
  );
}

interface HistorySyncChatIdentity {
  id?: string | null;
  pnJid?: string | null;
  lidJid?: string | null;
}

function readChatIdentityCandidates(chat: Chat): readonly (string | null | undefined)[] {
  const identity = chat as unknown as HistorySyncChatIdentity;
  return [identity.id, identity.pnJid, identity.lidJid];
}

function expandAcceptedJidsFromChats(
  acceptedJids: Set<string>,
  chats: BaileysEventMap['messaging-history.set']['chats'],
): void {
  for (const chat of chats) {
    const candidates = readChatIdentityCandidates(chat);
    const matches = candidates.some((candidate) => isAcceptedJid(candidate, acceptedJids));
    if (!matches) {
      continue;
    }
    for (const candidate of candidates) {
      addAcceptedJid(acceptedJids, candidate);
    }
  }
}

/** PN <-> LID counterparts learned during one fetch, keyed by normalized JID in both directions. */
type JidPairMap = Map<string, string>;

/** Like `tryNormalizeJid`, but also maps hosted identities (`@hosted.lid`, `@hosted`) to their plain form, as live traffic does. */
function normalizeForPairing(jid: string | null | undefined): string | undefined {
  if (!hasText(jid)) {
    return undefined;
  }
  const hosted = /^(\d+)(?::\d+)?@hosted(\.lid)?$/.exec(jid);
  if (hosted !== null) {
    return tryNormalizeJid(`${hosted[1] ?? ''}@${hosted[2] !== undefined ? 'lid' : 's.whatsapp.net'}`);
  }
  return tryNormalizeJid(jid);
}

function learnJidPair(
  pairs: JidPairMap,
  a: string | null | undefined,
  b: string | null | undefined,
): void {
  const na = normalizeForPairing(a);
  const nb = normalizeForPairing(b);
  if (na === undefined || nb === undefined || na === nb) {
    return;
  }
  const kindA = getJidKind(na);
  const kindB = getJidKind(nb);
  if ((kindA === 'pn' && kindB === 'lid') || (kindA === 'lid' && kindB === 'pn')) {
    const pnSide = kindA === 'pn' ? na : nb;
    if (validPnOf(pnSide) === undefined) {
      return;
    }
    pairs.set(na, nb);
    pairs.set(nb, na);
  }
}

function pairedJidOf(pairs: JidPairMap, jid: string | null | undefined): string | undefined {
  const normalized = normalizeForPairing(jid);
  return normalized === undefined ? undefined : pairs.get(normalized);
}

function jidKindOf(jid: string | null | undefined): string | undefined {
  const normalized = normalizeForPairing(jid);
  return normalized === undefined ? undefined : getJidKind(normalized);
}

/** True when `remoteJid` and `remoteJidAlt` disagree on group versus user (PN/LID) kind. */
function hasIncompatibleRemoteKinds(msg: WAMessage): boolean {
  const remoteKind = jidKindOf(msg.key.remoteJid);
  const altKind = jidKindOf(msg.key.remoteJidAlt);
  const isUserKind = (kind: string | undefined): boolean => kind === 'pn' || kind === 'lid';
  return (
    (remoteKind === 'group' && isUserKind(altKind)) ||
    (altKind === 'group' && isUserKind(remoteKind))
  );
}

function hasText(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

/** Learns every PN/LID pairing a history batch carries: chat identities, lidPnMappings and message keys. */
function learnBatchJidPairs(pairs: JidPairMap, payload: BaileysEventMap['messaging-history.set']): void {
  for (const chat of payload.chats) {
    const candidates = readChatIdentityCandidates(chat);
    const pn = candidates.find((jid) => jidKindOf(jid) === 'pn');
    const lid = candidates.find((jid) => jidKindOf(jid) === 'lid');
    learnJidPair(pairs, pn, lid);
  }
  for (const mapping of payload.lidPnMappings ?? []) {
    learnJidPair(pairs, mapping.lid, mapping.pn);
  }
  for (const msg of payload.messages) {
    learnJidPair(pairs, msg.key.remoteJid, msg.key.remoteJidAlt);
    learnJidPair(pairs, msg.key.participant, msg.key.participantAlt);
  }
}

/** The sender of a group message: `key.participant`, falling back to the WAMessage-level `participant`. */
function senderOf(msg: WAMessage): string | undefined {
  if (hasText(msg.key.participant)) {
    return msg.key.participant;
  }
  const top = (msg as { participant?: unknown }).participant;
  return hasText(top) ? top : undefined;
}

function validPnOf(jid: string | null | undefined): string | undefined {
  const normalized = normalizeForPairing(jid);
  if (normalized === undefined || getJidKind(normalized) !== 'pn') {
    return undefined;
  }
  const userPart = normalized.slice(0, normalized.indexOf('@')).split(':')[0] ?? '';
  return PN_USER_DIGITS_REGEX.test(userPart) ? normalized : undefined;
}

/** Identifiers of the given messages that still lack a known counterpart (canonical forms). */
function collectUnpairedJids(
  pairs: JidPairMap,
  messages: readonly WAMessage[],
): { readonly lids: Set<string>; readonly pns: Set<string> } {
  const lids = new Set<string>();
  const pns = new Set<string>();
  for (const msg of messages) {
    const remote = normalizeForPairing(msg.key.remoteJid);
    if (remote !== undefined && !hasText(msg.key.remoteJidAlt) && !pairs.has(remote)) {
      const kind = getJidKind(remote);
      if (kind === 'lid') {
        lids.add(remote);
      } else if (kind === 'pn') {
        pns.add(remote);
      }
    }
    const sender = normalizeForPairing(senderOf(msg));
    if (
      sender !== undefined &&
      getJidKind(sender) === 'lid' &&
      validPnOf(msg.key.participantAlt) === undefined &&
      !pairs.has(sender)
    ) {
      lids.add(sender);
    }
    const validSenderPn = validPnOf(sender);
    if (
      validSenderPn !== undefined &&
      !msg.key.fromMe &&
      jidKindOf(msg.key.remoteJid) === 'group' &&
      !hasText(msg.key.participantAlt) &&
      !pairs.has(validSenderPn)
    ) {
      pns.add(validSenderPn);
    }
  }
  return { lids, pns };
}

/**
 * Fills `remoteJidAlt` / `participantAlt` from the learned pairs. A group message from someone
 * else is emitted only when its sender is, or resolves to, a valid phone-number JID; otherwise it
 * is reported as unresolvable so the caller drops it, because without the phone number a
 * phone-number blacklist cannot be applied to its sender.
 */
function withResolvedAlternates(
  msg: WAMessage,
  pairs: JidPairMap,
): { readonly message: WAMessage; readonly unresolvable: boolean } {
  const key: Record<string, unknown> = { ...msg.key };
  if (!hasText(msg.key.remoteJidAlt)) {
    const remoteAlt = pairedJidOf(pairs, msg.key.remoteJid);
    if (remoteAlt !== undefined) {
      key.remoteJidAlt = remoteAlt;
    }
  }
  if (!msg.key.fromMe && jidKindOf(msg.key.remoteJid) === 'group') {
    const sender = normalizeForPairing(senderOf(msg));
    if (sender === undefined) {
      return { message: msg, unresolvable: true };
    }
    // Missing from the key, or a hosted form that live traffic would have canonicalized.
    if (!hasText(msg.key.participant) || msg.key.participant.includes('@hosted')) {
      key.participant = sender;
    }
    const validSenderPn = validPnOf(sender);
    if (validSenderPn !== undefined) {
      if (!hasText(msg.key.participantAlt)) {
        const lidAlt = pairedJidOf(pairs, validSenderPn);
        if (lidAlt !== undefined && getJidKind(lidAlt) === 'lid') {
          key.participantAlt = lidAlt;
        }
      }
    } else {
      const alt = validPnOf(msg.key.participantAlt) ?? validPnOf(pairs.get(sender));
      if (getJidKind(sender) !== 'lid' || alt === undefined) {
        return { message: msg, unresolvable: true };
      }
      key.participantAlt = alt;
    }
  } else if (hasText(msg.key.participant) && !hasText(msg.key.participantAlt)) {
    const participantAlt = pairedJidOf(pairs, msg.key.participant);
    if (participantAlt !== undefined) {
      key.participantAlt = participantAlt;
    }
  }
  return { message: { ...msg, key }, unresolvable: false };
}

function createChunkedAsyncIterable(
  buffer: Buffer,
  chunkSize: number = RPC_BLOB_CHUNK_BYTES,
): AsyncIterable<Uint8Array> {
  return {
    async *[Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
      await Promise.resolve();
      if (buffer.byteLength === 0) {
        return;
      }
      for (let offset = 0; offset < buffer.byteLength; offset += chunkSize) {
        yield new Uint8Array(buffer.subarray(offset, Math.min(offset + chunkSize, buffer.byteLength)));
      }
    },
  };
}

class RelayTimeoutError extends Error {
  public constructor(timeoutMs: number) {
    super(`Relay stanza write timed out after ${timeoutMs}ms`);
    this.name = 'RelayTimeoutError';
  }
}

interface PendingHistoryFetch {
  readonly acceptedJids: Set<string>;
  readonly pairs: JidPairMap;
  /** Serializes batch processing: resolving mappings is async and batches must stay in order. */
  batchTail: Promise<void>;
  /** Batches queued or being processed; the settle timer only runs while this is zero. */
  inFlightBatches: number;
  /** Whether any batch has matched the requested chat. */
  matched: boolean;
  /** Whether any batch in the current busy period (`inFlightBatches > 0`) matched the requested chat. */
  matchedInCurrentBusyPeriod: boolean;
  /** The settle timer fired while batches were in flight; handled when the queue drains. */
  settleDueWhileBusy: boolean;
  /** Identifiers already sent to the mapping store, so each is looked up once per fetch. */
  readonly lookedUp: Set<string>;
  received: number;
  readonly includeOldest: boolean;
  oldest?: TransportFetchHistoryResult['oldest'];
  incomplete: boolean;
  settleTimer: TimerHandle | null;
  timeoutTimer: TimerHandle | null;
  readonly resolve: (result: TransportFetchHistoryResult) => void;
}

export class BaileysAccountTransport implements AccountTransport {
  private readonly authStore: AtomicAuthStore;
  private readonly seenOutboxStore: SeenOutboxStore;
  private readonly mediaCacheStore: MediaCacheStore;
  private readonly proxyAgents: DualProxyAgents;
  private readonly explicitWaVersion: WAVersion | undefined;
  private readonly fetchWaWebVersion: NonNullable<BaileysTransportConfig['fetchWaWebVersion']>;
  private readonly waVersionFetchTimeoutMs: number;
  private readonly logger: Logger;
  private readonly mediaTmpDir: string;
  private readonly socketFactory: BaileysSocketFactory;
  private readonly generateMessage: GenerateWAMessageFn;
  private readonly downloadMediaStream: DownloadMediaStreamFn;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly haltedRetryMs: number;
  private readonly connectTimeoutMs: number;
  private readonly relayTimeoutMs: number;
  private readonly maxInboundCacheSize: number;
  private readonly now: () => number;
  private readonly historyFetchSettleMs: number;
  private readonly historyFetchTimeoutMs: number;
  private readonly placeholderResendTimeoutMs: number;
  private readonly scheduleReconnect: (fn: () => void, delayMs: number) => TimerHandle;
  private readonly cancelReconnect: (handle: TimerHandle) => void;
  private readonly scheduleConnectTimeout: (fn: () => void, delayMs: number) => TimerHandle;
  private readonly cancelConnectTimeout: (handle: TimerHandle) => void;

  private readonly eventListeners = new Set<(event: TransportPushEvent) => void>();
  private readonly inboundMessageCache = new Map<string, WAMessage>();
  private readonly mediaResendWaiters = new Map<string, Set<(msg: WAMessage) => void>>();
  private readonly knownChatNameMap = new Map<string, string>();
  private readonly stanzaWriteHooks = new Map<string, () => void>();
  private readonly knownChatNameCache: KnownChatNameCache = {
    get: (jid: string): string | undefined => this.knownChatNameMap.get(jid),
    remember: (jid: string, displayName: string): void => {
      if (this.knownChatNameMap.has(jid)) {
        this.knownChatNameMap.delete(jid);
      }
      this.knownChatNameMap.set(jid, displayName);
      while (this.knownChatNameMap.size > DEFAULT_MAX_KNOWN_CHAT_CACHE_SIZE) {
        const oldestKey = this.knownChatNameMap.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        this.knownChatNameMap.delete(oldestKey);
      }
    },
  };

  private state: TransportConnectionState = 'idle';
  private socket: BaileysSocketLike | null = null;
  private detachSocketListeners: (() => void) | null = null;
  private pendingHistoryFetch: PendingHistoryFetch | null = null;
  private reconnectTimer: TimerHandle | null = null;
  private connectWatchdogTimer: TimerHandle | null = null;
  private reconnectAttempt = 0;
  private intentionalDisconnect = false;
  /** Bumped by every openSocket()/disconnect() so a stale in-flight version lookup cannot open a socket. */
  private openGeneration = 0;
  private lastSocketConfig: UserFacingSocketConfig | null = null;

  private constructor(
    authStore: AtomicAuthStore,
    seenOutboxStore: SeenOutboxStore,
    mediaCacheStore: MediaCacheStore,
    proxyAgents: DualProxyAgents,
    config: BaileysTransportConfig,
  ) {
    this.authStore = authStore;
    this.seenOutboxStore = seenOutboxStore;
    this.mediaCacheStore = mediaCacheStore;
    this.proxyAgents = proxyAgents;
    this.explicitWaVersion = config.waVersion;
    this.fetchWaWebVersion = config.fetchWaWebVersion ?? fetchLatestWaWebVersion;
    this.waVersionFetchTimeoutMs =
      config.waVersionFetchTimeoutMs ?? DEFAULT_WA_VERSION_FETCH_TIMEOUT_MS;
    this.logger = config.logger ?? createRedactedTransportLogger();
    this.mediaTmpDir = config.mediaTmpDir ?? tmpdir();
    this.socketFactory = config.socketFactory ?? ((socketConfig) => makeWASocket(socketConfig));
    this.generateMessage = config.generateMessage ?? generateWAMessage;
    this.downloadMediaStream = config.downloadMediaStream ?? this.defaultDownloadMediaStream.bind(this);
    this.initialBackoffMs = config.initialBackoffMs ?? DEFAULT_INITIAL_BACKOFF_MS;
    this.maxBackoffMs = config.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.haltedRetryMs = config.haltedRetryMs ?? DEFAULT_HALTED_RETRY_MS;
    this.connectTimeoutMs = config.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    this.relayTimeoutMs = config.relayTimeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS;
    this.maxInboundCacheSize = config.maxInboundCacheSize ?? DEFAULT_MAX_INBOUND_CACHE_SIZE;
    this.now = config.now ?? (() => Date.now());
    this.historyFetchSettleMs = config.historyFetchSettleMs ?? DEFAULT_HISTORY_FETCH_SETTLE_MS;
    this.historyFetchTimeoutMs = config.historyFetchTimeoutMs ?? DEFAULT_HISTORY_FETCH_TIMEOUT_MS;
    this.placeholderResendTimeoutMs =
      config.placeholderResendTimeoutMs ?? DEFAULT_PLACEHOLDER_RESEND_TIMEOUT_MS;
    this.scheduleReconnect = config.scheduleReconnect ?? ((fn, delayMs) => setTimeout(fn, delayMs));
    this.cancelReconnect = config.cancelReconnect ?? ((handle) => { clearTimeout(handle); });
    this.scheduleConnectTimeout =
      config.scheduleConnectTimeout ?? ((fn, delayMs) => setTimeout(fn, delayMs));
    this.cancelConnectTimeout =
      config.cancelConnectTimeout ?? ((handle) => { clearTimeout(handle); });

    for (const { key, message } of mediaCacheStore.entries()) {
      if (this.inboundMessageCache.has(key)) {
        this.inboundMessageCache.delete(key);
      }
      this.inboundMessageCache.set(key, message);
      while (this.inboundMessageCache.size > this.maxInboundCacheSize) {
        const oldestKey = this.inboundMessageCache.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        this.inboundMessageCache.delete(oldestKey);
      }
    }
  }

  /**
   * Initializes the exclusive SQLite auth lock, atomic auth store, durable `seenOutboxIds`
   * store, durable media cache store, and dual proxy agents. Remains completely idle
   * (zero WhatsApp connections) until `connect()` or `linkQr()` is called.
   */
  public static async create(config: BaileysTransportConfig): Promise<BaileysAccountTransport> {
    const proxyAgents = createDualProxyAgents(config.proxyUrl);
    const logger = config.logger ?? createRedactedTransportLogger();
    let authStore: AtomicAuthStore | null = null;
    try {
      authStore = await AtomicAuthStore.open(config.authDir, {
        ...(config.fsOps !== undefined ? { fsOps: config.fsOps } : {}),
        ...(config.now !== undefined ? { now: config.now } : {}),
      });
      const seenOutboxStore = await SeenOutboxStore.open(config.authDir, {
        ...(config.fsOps !== undefined ? { fsOps: config.fsOps } : {}),
        ttlMs: config.seenOutboxTtlMs ?? DEFAULT_SEEN_OUTBOX_TTL_MS,
        ...(config.now !== undefined ? { now: config.now } : {}),
      });
      const mediaCacheStore = await MediaCacheStore.open(config.authDir, {
        ...(config.fsOps !== undefined ? { fsOps: config.fsOps } : {}),
        maxEntries: config.maxInboundCacheSize ?? DEFAULT_MAX_INBOUND_CACHE_SIZE,
        ...(config.now !== undefined ? { now: config.now } : {}),
        onCorrupt: (err) => {
          logger.warn({ err }, 'Corrupt media message cache; starting with empty cache');
        },
      });
      return new BaileysAccountTransport(authStore, seenOutboxStore, mediaCacheStore, proxyAgents, {
        ...config,
        logger,
      });
    } catch (error) {
      if (authStore !== null) {
        await authStore.close();
      }
      await proxyAgents.close();
      throw error;
    }
  }

  public getState(): TransportConnectionState {
    return this.state;
  }

  public getAuthDir(): string {
    return this.authStore.authDir;
  }

  public getProxyAgents(): DualProxyAgents {
    return this.proxyAgents;
  }

  public getLastSocketConfig(): UserFacingSocketConfig | null {
    return this.lastSocketConfig;
  }

  public gcSeenOutbox(): Promise<number> {
    return this.seenOutboxStore.gc();
  }

  public onEvent(listener: (event: TransportPushEvent) => void): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  public async connect(): Promise<void> {
    this.assertNotClosed();
    if (this.state === 'open') {
      if (this.socket !== null) {
        this.emitConnected(this.socket);
      }
      return;
    }
    if (this.state === 'connecting') {
      return;
    }
    this.clearReconnectTimer();
    this.intentionalDisconnect = false;
    await this.openSocket();
  }

  public async disconnect(): Promise<void> {
    this.clearReconnectTimer();
    this.clearConnectWatchdog();
    this.intentionalDisconnect = true;
    this.openGeneration += 1;
    this.mediaResendWaiters.clear();
    await this.teardownSocket();
    if (this.state !== 'closed') {
      this.state = 'idle';
    }
  }

  public async linkQr(): Promise<void> {
    this.assertNotClosed();
    if (this.state === 'connecting' || this.state === 'open') {
      return;
    }
    this.clearReconnectTimer();
    this.intentionalDisconnect = false;
    await this.openSocket();
  }

  /**
   * Requests a WhatsApp multi-device pairing code.
   * Normalizes E.164 (strips leading `+`, verifies 7–15 digits) and enforces invocation
   * ONLY while the socket is connecting for an unlinked session. Never logs the pairing code.
   */
  public async linkPairingCode(phoneNumberE164: string): Promise<string> {
    this.assertNotClosed();
    const digits = normalizeE164Digits(phoneNumberE164);

    if (this.state !== 'connecting' || this.socket === null || this.authStore.creds.registered) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Pairing code can only be requested while socket is connecting for an unlinked account',
      );
    }

    const pairingCode = await this.socket.requestPairingCode(digits);
    this.emitEvent({
      event: 'pairingCode',
      payload: { pairingCode },
      timestamp: this.isoNow(),
    });
    return pairingCode;
  }

  public async sendText(input: TransportSendTextInput): Promise<TransportSendResult> {
    const parsed = TransportSendTextInputSchema.safeParse(input);
    if (!parsed.success) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_VALIDATION' };
    }
    const req = parsed.data;

    if (this.seenOutboxStore.isDuplicate(req.outboxId, req.messageId) !== null) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_OUTBOX_DUPLICATE' };
    }

    const socket = this.getReadySocketForSend();
    if (socket === null) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_TRANSPORT_DISCONNECTED' };
    }

    let builtMessage: WAMessage;
    try {
      const content: AnyMessageContent = {
        text: req.text,
        linkPreview: null,
        ...(req.quotedMessageId !== undefined
          ? { contextInfo: { stanzaId: req.quotedMessageId } }
          : {}),
      };
      builtMessage = await this.generateMessage(req.recipientJid, content, {
        logger: this.logger.child({ component: 'baileys-msg' }),
        userJid: this.getUserJid(socket),
        upload: this.getUploadFunction(socket),
        messageId: req.messageId,
        // Explicitly omit getUrlInfo so outbound URLs trigger zero link-preview fetches
        options: this.getFetchRequestInit(),
      });
    } catch (error) {
      return {
        outcome: 'failed_prewrite',
        errorCode: mapSendErrorCode(error, 'ERR_TRANSPORT_DISCONNECTED'),
      };
    }

    if (builtMessage.message === null || builtMessage.message === undefined) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_VALIDATION' };
    }

    return this.persistAndRelay(socket, req.outboxId, req.messageId, req.recipientJid, builtMessage.message);
  }

  public async sendMedia(input: TransportSendMediaInput): Promise<TransportSendResult> {
    const parsed = TransportSendMediaPayloadSchema.safeParse(input);
    if (!parsed.success) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_VALIDATION' };
    }

    if (this.seenOutboxStore.isDuplicate(input.outboxId, input.messageId) !== null) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_OUTBOX_DUPLICATE' };
    }

    const socket = this.getReadySocketForSend();
    if (socket === null) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_TRANSPORT_DISCONNECTED' };
    }

    if (input.sizeBytes > MAX_OWNER_MEDIA_BYTES) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_TOO_LARGE' };
    }

    const tmpFilePath = join(
      this.mediaTmpDir,
      `wa-upload-${process.pid}-${randomBytes(8).toString('hex')}.bin`,
    );

    try {
      const verified = await this.stageAndVerifyBlobStream(
        input.blobStream,
        tmpFilePath,
        input.sha256,
        input.sizeBytes,
      );
      if (verified !== null) {
        return verified;
      }

      const content = this.buildMediaMessageContent(input, tmpFilePath);
      let builtMessage: WAMessage;
      try {
        builtMessage = await this.generateMessage(input.recipientJid, content, {
          logger: this.logger.child({ component: 'baileys-media' }),
          userJid: this.getUserJid(socket),
          upload: this.getUploadFunction(socket),
          messageId: input.messageId,
          options: this.getFetchRequestInit(),
        });
      } catch (error) {
        const errorCode = mapSendErrorCode(error, 'ERR_MEDIA_UPLOAD_FAILED');
        this.logger.warn(
          {
            outboxId: input.outboxId,
            errorName: error instanceof Error ? error.name : 'unknown',
            errorMessage: error instanceof Error ? error.message : 'unknown',
          },
          'Media message generation or upload failed',
        );
        return { outcome: 'failed_prewrite', errorCode };
      }

      if (builtMessage.message === null || builtMessage.message === undefined) {
        return { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_INVALID' };
      }

      return await this.persistAndRelay(
        socket,
        input.outboxId,
        input.messageId,
        input.recipientJid,
        builtMessage.message,
      );
    } finally {
      try {
        await unlink(tmpFilePath);
      } catch {
        // Best-effort cleanup of staged media temp file
      }
    }
  }

  /**
   * Best-effort interactive menu reply supporting buttons, list, and native flow messages.
   * Cleanly falls back to `{ outcome: 'failed_prewrite', errorCode: 'ERR_UNSUPPORTED_OPERATION', fallback: 'wa_send_text' }`
   * whenever the target message is absent, unsupported, or rejected by protocol.
   */
  public async sendMenuReply(input: TransportSendMenuReplyInput): Promise<TransportSendResult> {
    const parsed = TransportSendMenuReplyInputSchema.safeParse(input);
    if (!parsed.success) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_VALIDATION' };
    }
    const req = parsed.data;

    if (this.seenOutboxStore.isDuplicate(req.outboxId, req.messageId) !== null) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_OUTBOX_DUPLICATE' };
    }

    const socket = this.getReadySocketForSend();
    if (socket === null) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_TRANSPORT_DISCONNECTED' };
    }

    const targetMessage = this.inboundMessageCache.get(
      makeCacheKey(req.recipientJid, req.targetMessageId),
    );
    const protoMessage = this.buildBestEffortMenuReplyProto(targetMessage, req);
    if (protoMessage === null) {
      return {
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_send_text',
      };
    }

    let wrapped: WAMessage;
    try {
      wrapped = generateWAMessageFromContent(req.recipientJid, protoMessage, {
        userJid: this.getUserJid(socket),
        messageId: req.messageId,
      });
    } catch (error) {
      const errorCode = mapSendErrorCode(error, 'ERR_UNSUPPORTED_OPERATION');
      return {
        outcome: 'failed_prewrite',
        errorCode,
        ...(errorCode === 'ERR_UNSUPPORTED_OPERATION' ? { fallback: 'wa_send_text' as const } : {}),
      };
    }

    if (wrapped.message === null || wrapped.message === undefined) {
      return {
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_send_text',
      };
    }

    const result = await this.persistAndRelay(
      socket,
      req.outboxId,
      req.messageId,
      req.recipientJid,
      wrapped.message,
    );
    if (result.outcome === 'failed_prewrite' && result.errorCode === 'ERR_UNSUPPORTED_OPERATION') {
      return {
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_send_text',
      };
    }
    return result;
  }

  public async downloadMedia(input: TransportDownloadMediaInput): Promise<TransportDownloadedMedia> {
    const parsed = TransportDownloadMediaInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid downloadMedia request');
    }
    const req = parsed.data;

    const socket = this.getReadySocketForSend();
    if (socket === null) {
      throw new GatewayError('ERR_TRANSPORT_DISCONNECTED');
    }

    let cachedMessage = this.findCachedMediaMessage(req);
    if (cachedMessage === undefined && typeof socket.requestPlaceholderResend === 'function') {
      cachedMessage = await this.hydrateMediaViaPlaceholderResend(socket, req);
    }
    if (cachedMessage === undefined) {
      throw new GatewayError('ERR_NOT_FOUND', 'Media message not found in transport cache');
    }

    const content = normalizeMessageContent(cachedMessage.message);
    const descriptor = extractMediaDescriptor(content);
    if (!descriptor.hasMedia) {
      throw new GatewayError('ERR_NOT_FOUND', 'Referenced message does not contain media');
    }

    if (descriptor.sizeBytes !== undefined && descriptor.sizeBytes > req.maxBytes) {
      throw new GatewayError(
        'ERR_MEDIA_TOO_LARGE',
        `Declared media size ${descriptor.sizeBytes} exceeds maxBytes ${req.maxBytes}`,
      );
    }

    const stream = await this.downloadMediaStream(
      cachedMessage,
      { options: this.getFetchRequestInit() },
      socket,
    );

    const chunks: Buffer[] = [];
    const hasher = createHash('sha256');
    let totalBytes = 0;

    for await (const rawChunk of stream) {
      const buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      totalBytes += buf.byteLength;
      if (totalBytes > req.maxBytes) {
        throw new GatewayError(
          'ERR_MEDIA_TOO_LARGE',
          `Downloaded media exceeded maxBytes limit of ${req.maxBytes}`,
        );
      }
      hasher.update(buf);
      chunks.push(buf);
    }

    if (totalBytes === 0) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Downloaded media payload was empty');
    }

    const combined = Buffer.concat(chunks, totalBytes);
    const declared = descriptor.mimeType ?? 'application/octet-stream';
    const mimeType = normalizeDownloadMime(declared);
    const fileName = descriptor.fileName ?? `media.${defaultExtensionForMime(mimeType)}`;

    return {
      blobStream: createChunkedAsyncIterable(combined, RPC_BLOB_CHUNK_BYTES),
      sha256: hasher.digest('hex'),
      mimeType,
      sizeBytes: totalBytes,
      fileName,
    };
  }

  public queryOutboxSeen(outboxId: string): Promise<TransportOutboxSeenResult> {
    if (typeof outboxId !== 'string' || outboxId.length === 0) {
      return Promise.reject(new GatewayError('ERR_VALIDATION', 'outboxId must be a non-empty string'));
    }
    return this.seenOutboxStore.query(outboxId);
  }

  public tombstoneOutbox(outboxId: string, messageId?: string): Promise<TransportTombstoneResult> {
    if (typeof outboxId !== 'string' || outboxId.length === 0) {
      return Promise.reject(new GatewayError('ERR_VALIDATION', 'outboxId must be a non-empty string'));
    }
    return this.seenOutboxStore.tombstone(outboxId, messageId);
  }

  /**
   * Creates a WhatsApp group via Baileys `groupCreate` over the existing egress-proxy-routed socket.
   * Normalizes participant E.164/PN JIDs, validates the returned canonical `@g.us` group JID,
   * and fails closed with `ERR_TRANSPORT_DISCONNECTED` when offline or unlinked.
   */
  public async createGroup(input: TransportCreateGroupInput): Promise<TransportCreateGroupResult> {
    const parsed = TransportCreateGroupInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid createGroup request', {
        field: 'createGroup',
      });
    }

    const subject = parsed.data.subject.trim();
    if (
      subject.length === 0 ||
      subject.length > MAX_GROUP_SUBJECT_LENGTH ||
      hasAsciiControlChar(subject)
    ) {
      throw new GatewayError('ERR_VALIDATION', 'Group subject must be non-empty without control characters', {
        field: 'subject',
      });
    }

    const participantJids = normalizeCreateGroupParticipants(parsed.data.participants ?? []);

    const socket = this.getReadySocketForSend();
    if (socket === null || !this.isSessionLinked(socket)) {
      throw new GatewayError(
        'ERR_TRANSPORT_DISCONNECTED',
        'Account transport must be connected and linked to create a group',
      );
    }

    if (typeof socket.groupCreate !== 'function') {
      throw new GatewayError(
        'ERR_UNSUPPORTED_OPERATION',
        'Active transport socket does not support groupCreate',
      );
    }

    let metadata: GroupMetadata;
    try {
      metadata = await socket.groupCreate(subject, participantJids);
    } catch (error) {
      if (isGatewayError(error)) {
        throw error;
      }
      throw new GatewayError(
        mapSendErrorCode(error, 'ERR_TRANSPORT_DISCONNECTED'),
        error instanceof Error ? error.message : 'Failed to create WhatsApp group',
      );
    }

    const normalizedGroupJid = tryNormalizeJid(metadata.id);
    if (normalizedGroupJid === undefined || getJidKind(normalizedGroupJid) !== 'group') {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Baileys groupCreate did not return a canonical @g.us group JID',
      );
    }

    const rawReturnedSubject = typeof metadata.subject === 'string' ? metadata.subject.trim() : '';
    const resolvedSubject =
      rawReturnedSubject.length > 0 &&
      rawReturnedSubject.length <= MAX_GROUP_SUBJECT_LENGTH &&
      !hasAsciiControlChar(rawReturnedSubject)
        ? rawReturnedSubject
        : subject;

    const returnedParticipants: string[] = [];
    const seenReturned = new Set<string>();
    if (Array.isArray(metadata.participants)) {
      for (const participant of metadata.participants) {
        const normalized = tryNormalizeJid(participant.id);
        if (normalized !== undefined && !seenReturned.has(normalized)) {
          seenReturned.add(normalized);
          returnedParticipants.push(normalized);
        }
      }
    }

    const resolvedParticipants =
      returnedParticipants.length > 0 ? returnedParticipants : participantJids;

    const createdAt =
      typeof metadata.creation === 'number' &&
      Number.isFinite(metadata.creation) &&
      metadata.creation > 0
        ? new Date(metadata.creation > 1e12 ? metadata.creation : metadata.creation * 1000).toISOString()
        : this.isoNow();

    return TransportCreateGroupResultSchema.parse({
      groupJid: normalizedGroupJid,
      subject: resolvedSubject,
      participantJids: resolvedParticipants,
      createdAt,
    });
  }

  /**
   * Requests on-demand history for ONE registered chat via Baileys `fetchMessageHistory`
   * (egress stays on the existing fetchAgent). Resolves with the number of messages that were
   * emitted through the normal `inboundMessage` path; `0` is valid when nothing older exists.
   * Only one fetch may be in flight per transport, and only its ON_DEMAND history is processed.
   */
  public async fetchHistory(
    input: TransportFetchHistoryInput,
  ): Promise<TransportFetchHistoryResult> {
    const parsed = TransportFetchHistoryInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid fetchHistory request', {
        field: 'fetchHistory',
      });
    }

    const socket = this.getReadySocketForSend();
    if (socket === null || !this.isSessionLinked(socket)) {
      throw new GatewayError(
        'ERR_TRANSPORT_DISCONNECTED',
        'Account transport must be connected and linked to fetch chat history',
        { disconnected: true },
      );
    }

    if (typeof socket.fetchMessageHistory !== 'function') {
      throw new GatewayError(
        'ERR_UNSUPPORTED_OPERATION',
        'Active transport socket does not support fetchMessageHistory',
      );
    }

    if (this.pendingHistoryFetch !== null) {
      throw new GatewayError(
        'ERR_SLOT_UNAVAILABLE',
        'A chat history fetch is already in progress on this transport',
      );
    }

    const { remoteJid, count, anchor, altJids } = parsed.data;
    const acceptedJids = new Set<string>();
    addAcceptedJid(acceptedJids, remoteJid);
    for (const altJid of altJids ?? []) {
      addAcceptedJid(acceptedJids, altJid);
    }

    const pairs: JidPairMap = new Map();
    // Seed the pairing from the request itself when it names exactly one PN and one LID.
    const distinct = (kind: string): string[] => [
      ...new Set([...acceptedJids].filter((jid) => jidKindOf(jid) === kind).map((jid) => tryNormalizeJid(jid) ?? jid)),
    ];
    const [requestedPn, ...otherPns] = distinct('pn');
    const [requestedLid, ...otherLids] = distinct('lid');
    if (otherPns.length === 0 && otherLids.length === 0) {
      learnJidPair(pairs, requestedPn, requestedLid);
    }

    let created: PendingHistoryFetch | null = null;
    const resultPromise = new Promise<TransportFetchHistoryResult>((resolve) => {
      created = {
        acceptedJids,
        pairs,
        batchTail: Promise.resolve(),
        inFlightBatches: 0,
        matched: false,
        matchedInCurrentBusyPeriod: false,
        settleDueWhileBusy: false,
        lookedUp: new Set<string>(),
        received: 0,
        includeOldest: parsed.data.includeOldest === true,
        incomplete: false,
        settleTimer: null,
        timeoutTimer: null,
        resolve,
      };
    });
    const pending = created as PendingHistoryFetch | null;
    if (pending === null) {
      throw new GatewayError('ERR_VALIDATION', 'Failed to start chat history fetch');
    }
    this.pendingHistoryFetch = pending;
    pending.timeoutTimer = setTimeout(() => {
      this.finishPendingHistoryFetch(true, pending);
    }, this.historyFetchTimeoutMs);

    try {
      // Race the dispatch against the result so a stalled request cannot hold the caller past
      // the overall timeout; a late dispatch failure is then a no-op for any later fetch.
      await Promise.race([
        socket.fetchMessageHistory(
          count,
          { remoteJid, id: anchor.messageId, fromMe: anchor.fromMe },
          anchor.timestampMs,
        ),
        resultPromise,
      ]);
    } catch (error) {
      this.finishPendingHistoryFetch(true, pending);
      if (pending.includeOldest && this.socket !== socket) {
        throw new GatewayError('ERR_TRANSPORT_DISCONNECTED', undefined, { disconnected: true });
      }
      if (isGatewayError(error)) {
        throw error;
      }
      throw new GatewayError(
        mapSendErrorCode(error, 'ERR_TRANSPORT_DISCONNECTED'),
        error instanceof Error ? error.message : 'Failed to request chat history',
      );
    }

    const result = await resultPromise;
    // Teardown can resolve a pending bulk page before the broker learns of the disconnect.
    if (pending.includeOldest && this.socket !== socket) {
      throw new GatewayError('ERR_TRANSPORT_DISCONNECTED', undefined, { disconnected: true });
    }
    return result;
  }

  /**
   * Resolves the in-flight history fetch (if any) with what has been received so far and
   * clears its settle/overall timers. Called on settle, timeout, RPC error, or socket teardown.
   */
  private finishPendingHistoryFetch(
    timedOut: boolean,
    pending: PendingHistoryFetch | null = this.pendingHistoryFetch,
  ): void {
    // Bound to its own fetch: a stale timer or late dispatch failure must never end a newer one.
    if (pending === null || this.pendingHistoryFetch !== pending) {
      return;
    }
    if (pending.settleTimer !== null) {
      clearTimeout(pending.settleTimer);
    }
    if (pending.timeoutTimer !== null) {
      clearTimeout(pending.timeoutTimer);
    }
    this.pendingHistoryFetch = null;
    pending.resolve({
      received: pending.received,
      timedOut,
      ...(pending.includeOldest && pending.oldest ? { oldest: pending.oldest } : {}),
      ...(pending.includeOldest && pending.incomplete ? { incomplete: true } : {}),
    });
  }

  /**
   * Runs one per-item mapping from a live event handler. One malformed item must not end the
   * account's process or drop the rest of the batch, so a throw is logged without content and
   * returns null.
   */
  private mapOrSkip<T>(map: () => T | null, failureMessage: string): T | null {
    try {
      return map();
    } catch (error: unknown) {
      this.logger.warn({ err: error instanceof Error ? error.message : 'unknown' }, failureMessage);
      return null;
    }
  }

  /**
   * Maps one WAMessage through the shared inbound pipeline and emits it.
   * Returns the mapped payload (or null when the message has no usable key/content).
   */
  private emitMappedInboundMessage(msg: WAMessage, history = false): TransportInboundMessageEventPayload | null {
    this.cacheInboundMessageForLookup(msg);
    const mapped = mapInboundWAMessage(msg, this.now());
    if (mapped !== null) {
      this.emitEvent({
        event: 'inboundMessage',
        payload: history ? { ...mapped, history: true } : mapped,
        timestamp: this.isoNow(),
      });
    }
    return mapped;
  }

  /**
   * Emits the requested chat's messages of one ON_DEMAND batch. LID/PN counterparts come from
   * this fetch's accumulated pairs (chat identities, lidPnMappings, message keys of every batch
   * so far) and then from Baileys' stored LID mapping, because later batches can arrive with
   * empty chat metadata and history keys carry no `participantAlt`.
   */
  private async processOnDemandBatch(
    sock: BaileysSocketLike,
    pending: PendingHistoryFetch,
    payload: BaileysEventMap['messaging-history.set'],
  ): Promise<void> {
    if (this.pendingHistoryFetch !== pending) {
      return;
    }
    expandAcceptedJidsFromChats(pending.acceptedJids, payload.chats);
    learnBatchJidPairs(pending.pairs, payload);
    // The requested chat may be keyed by its PN or its LID: look up the counterparts of what was
    // asked for so messages keyed the other way are still recognized as this chat.
    await this.lookupPairs(
      sock,
      pending,
      collectUnpairedJids(
        pending.pairs,
        [...pending.acceptedJids].map((jid) => ({ key: { remoteJid: jid } })),
      ),
    );
    for (const jid of [...pending.acceptedJids]) {
      const counterpart = pairedJidOf(pending.pairs, jid);
      if (counterpart !== undefined) {
        addAcceptedJid(pending.acceptedJids, counterpart);
      }
    }
    const accepted = payload.messages.filter((msg) => messageBelongsToJids(msg, pending.acceptedJids));
    // Empty history is conclusive only when the envelope identifies the requested chat.
    const emptyRequestedChat = pending.includeOldest && payload.messages.length === 0 &&
      payload.chats.some(chat => readChatIdentityCandidates(chat).some(jid => isAcceptedJid(jid, pending.acceptedJids)));
    if (accepted.length > 0 || emptyRequestedChat) {
      pending.matched = true;
      pending.matchedInCurrentBusyPeriod = true;
    }
    await this.lookupPairs(sock, pending, collectUnpairedJids(pending.pairs, accepted));

    let skipped = 0;
    for (const msg of accepted) {
      // The fetch may have timed out or been torn down while mappings were resolving.
      if (this.pendingHistoryFetch !== pending) {
        return;
      }
      try {
        const resolved = withResolvedAlternates(msg, pending.pairs);
        if (resolved.unresolvable) {
          skipped += 1;
          continue;
        }
        const row = this.emitMappedInboundMessage(resolved.message, true);
        if (row === null) {
          pending.incomplete = true;
          continue;
        }
        pending.received += 1;
        const timestampMs = Date.parse(row.timestamp);
        if (!hasUsableMessageTimestamp(msg.messageTimestamp) || !Number.isFinite(timestampMs) || timestampMs < 0) {
          pending.incomplete = true;
        } else if (pending.oldest === undefined || timestampMs < pending.oldest.timestampMs) {
          pending.oldest = { messageId: row.messageId, fromMe: row.fromMe, timestampMs };
        }
      } catch (error: unknown) {
        pending.incomplete = true;
        this.logger.warn(
          { err: error instanceof Error ? error.message : 'unknown' },
          'Failed to emit on-demand history message',
        );
      }
    }
    if (skipped > 0) {
      pending.incomplete = true;
      this.logger.debug({ skipped }, 'Skipped on-demand history messages with unresolvable sender');
    }
  }

  /**
   * Asks Baileys' stored LID/PN mapping for counterparts of identifiers not yet paired. Each
   * lookup learns as soon as it resolves and fails on its own, so one failure keeps the rest.
   */
  private async lookupPairs(
    sock: BaileysSocketLike,
    pending: PendingHistoryFetch,
    unpaired: { readonly lids: Set<string>; readonly pns: Set<string> },
  ): Promise<void> {
    const lidMapping = sock.signalRepository?.lidMapping;
    if (lidMapping === undefined) {
      return;
    }
    const fresh = (set: Set<string>): string[] => {
      const jids = [...set].filter((jid) => !pending.lookedUp.has(jid));
      for (const jid of jids) {
        pending.lookedUp.add(jid);
      }
      return jids;
    };
    const lids = fresh(unpaired.lids);
    const pns = fresh(unpaired.pns);
    const learn = (rows: { lid: string; pn: string }[] | null): void => {
      for (const mapping of rows ?? []) {
        learnJidPair(pending.pairs, mapping.lid, mapping.pn);
      }
    };
    const warn = (error: unknown): void => {
      this.logger.warn(
        { err: error instanceof Error ? error.message : 'unknown' },
        'Failed to resolve LID mappings for on-demand history batch',
      );
    };
    if (lids.length > 0 && typeof lidMapping.getPNsForLIDs === 'function') {
      try {
        learn(await lidMapping.getPNsForLIDs(lids));
      } catch (error: unknown) {
        warn(error);
      }
    }
    if (pns.length > 0 && typeof lidMapping.getLIDsForPNs === 'function') {
      try {
        learn(await lidMapping.getLIDsForPNs(pns));
      } catch (error: unknown) {
        warn(error);
      }
    }
  }

  /**
   * Disconnects active session, wipes all auth credentials + Signal keys + `seenOutboxIds`
   * on `authDir`, fsyncs the directory, and returns `{ wiped: true }`.
   */
  public async wipeAuth(): Promise<TransportWipeAuthResult> {
    this.assertNotClosed();
    await this.disconnect();
    this.mediaResendWaiters.clear();
    this.inboundMessageCache.clear();
    this.knownChatNameMap.clear();
    await this.authStore.wipeAuth();
    await this.seenOutboxStore.wipe();
    await this.mediaCacheStore.wipe();
    return { wiped: true };
  }

  public async close(): Promise<void> {
    if (this.state === 'closed') {
      return;
    }
    await this.disconnect();
    this.state = 'closed';
    await this.mediaCacheStore.flush();
    this.mediaResendWaiters.clear();
    this.inboundMessageCache.clear();
    this.knownChatNameMap.clear();
    this.eventListeners.clear();
    await this.authStore.close();
    await this.proxyAgents.close();
  }

  /**
   * Exposes inbound cache insertion strictly for testing menu-reply and downloadMedia paths
   * or internal inbound event wiring.
   */
  public cacheInboundMessageForLookup(msg: WAMessage): void {
    const remoteJid = msg.key.remoteJid;
    const messageId = msg.key.id;
    if (typeof remoteJid !== 'string' || typeof messageId !== 'string') {
      return;
    }
    const key = makeCacheKey(remoteJid, messageId);
    const existing = this.inboundMessageCache.get(key);
    // Keep the newest payload (a placeholder must not outlive the decoded message), but a null or
    // undefined replay must not erase a decoded payload, unless it is a revoke or its alternates
    // conflict with the cached key. A replay (for example from backfill) can also lack the
    // alternate JIDs the earlier copy had, and media lookup by the paired JID depends on them:
    // carry over only what the new key lacks, and only when there is no such conflict. Alternates
    // are compared normalized (device suffixes and hosted forms canonicalized) so equivalent
    // identities are not flagged as conflicting.
    const existingRemoteAlt = existing?.key.remoteJidAlt;
    const existingParticipantAlt = existing?.key.participantAlt;
    const altValuesConflict = (
      newAlt: string | null | undefined,
      existingAlt: string | null | undefined,
    ): boolean => {
      if (!hasText(newAlt) || !hasText(existingAlt)) {
        return false;
      }
      const normalizedNew = normalizeForPairing(newAlt);
      const normalizedExisting = normalizeForPairing(existingAlt);
      return normalizedNew !== undefined && normalizedExisting !== undefined
        ? normalizedNew !== normalizedExisting
        : newAlt !== existingAlt;
    };
    const altConflict =
      altValuesConflict(msg.key.remoteJidAlt, existingRemoteAlt) ||
      altValuesConflict(msg.key.participantAlt, existingParticipantAlt);
    const isRevoke =
      msg.messageStubType === proto.WebMessageInfo.StubType.REVOKE ||
      msg.messageStubType === proto.WebMessageInfo.StubType.ADMIN_REVOKE;
    const carryRemoteAlt =
      !altConflict && !hasText(msg.key.remoteJidAlt) && hasText(existingRemoteAlt);
    const carryParticipantAlt =
      !altConflict && !hasText(msg.key.participantAlt) && hasText(existingParticipantAlt);
    const keepExistingMessage =
      existing !== undefined &&
      !altConflict &&
      !isRevoke &&
      (msg.message === null || msg.message === undefined) &&
      existing.message !== null &&
      existing.message !== undefined;
    const toStore =
      existing !== undefined && (carryRemoteAlt || carryParticipantAlt || keepExistingMessage)
        ? ({
            ...msg,
            ...(keepExistingMessage ? { message: existing.message } : {}),
            key: {
              ...msg.key,
              ...(carryRemoteAlt ? { remoteJidAlt: existing.key.remoteJidAlt } : {}),
              ...(carryParticipantAlt ? { participantAlt: existing.key.participantAlt } : {}),
            },
          } as WAMessage)
        : msg;
    if (existing !== undefined) {
      this.inboundMessageCache.delete(key);
    }
    if (isRevoke && hasText(msg.key.remoteJidAlt)) {
      // A revoke may arrive under the other identifier of the pair; drop that entry too.
      this.inboundMessageCache.delete(makeCacheKey(msg.key.remoteJidAlt, messageId));
    }
    this.inboundMessageCache.set(key, toStore);
    while (this.inboundMessageCache.size > this.maxInboundCacheSize) {
      const oldestKey = this.inboundMessageCache.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.inboundMessageCache.delete(oldestKey);
    }

    if (isRevoke) {
      this.scheduleMediaCacheOp(() => this.mediaCacheStore.delete(key));
      if (hasText(msg.key.remoteJidAlt)) {
        const altKey = makeCacheKey(msg.key.remoteJidAlt, messageId);
        this.scheduleMediaCacheOp(() => this.mediaCacheStore.delete(altKey));
      }
    } else if (extractMediaDescriptor(normalizeMessageContent(toStore.message)).hasMedia) {
      this.scheduleMediaCacheOp(() => this.mediaCacheStore.upsert(key, toStore));
    }

    if (!isRevoke && toStore.message !== null && toStore.message !== undefined) {
      const waiters = this.mediaResendWaiters.get(messageId);
      if (waiters !== undefined) {
        for (const notify of [...waiters]) {
          notify(toStore);
        }
      }
    }
  }

  private findCachedMediaMessage(req: TransportDownloadMediaInput): WAMessage | undefined {
    const direct = this.inboundMessageCache.get(makeCacheKey(req.remoteJid, req.messageId));
    if (direct !== undefined) {
      return direct;
    }
    for (const altJid of req.altJids ?? []) {
      const altDirect = this.inboundMessageCache.get(makeCacheKey(altJid, req.messageId));
      if (altDirect !== undefined) {
        return altDirect;
      }
    }
    const byAlt = this.findMediaByAlternateJid(req.remoteJid, req.messageId);
    if (byAlt !== undefined) {
      return byAlt;
    }
    for (const altJid of req.altJids ?? []) {
      const altByAlt = this.findMediaByAlternateJid(altJid, req.messageId);
      if (altByAlt !== undefined) {
        return altByAlt;
      }
    }
    return undefined;
  }

  private async hydrateMediaViaPlaceholderResend(
    socket: BaileysSocketLike,
    req: TransportDownloadMediaInput,
  ): Promise<WAMessage | undefined> {
    if (typeof socket.requestPlaceholderResend !== 'function') {
      return undefined;
    }

    const rawCandidates = [req.remoteJid, ...(req.altJids ?? [])];
    const allowedJids = new Set<string>();
    const allDeduplicatedCandidates: string[] = [];
    const seenNormalized = new Set<string>();
    for (const jid of rawCandidates) {
      addAcceptedJid(allowedJids, jid);
      const dedupeKey = tryNormalizeJid(jid) ?? jid;
      if (!seenNormalized.has(dedupeKey)) {
        seenNormalized.add(dedupeKey);
        allDeduplicatedCandidates.push(jid);
      }
    }

    // Cap at 2 attempts so 2 * 11s <= 22s, well inside the 30s RPC timeout.
    const candidates = allDeduplicatedCandidates.slice(0, 2);

    for (const candidateJid of candidates) {
      const alreadyCached = this.findCachedMediaMessage(req);
      if (alreadyCached !== undefined) {
        return alreadyCached;
      }

      let timer: TimerHandle | undefined;
      let waiterCallback: ((msg: WAMessage) => void) | undefined;

      const waitPromise = new Promise<WAMessage | undefined>((resolve) => {
        let settled = false;
        const finish = (result: WAMessage | undefined): void => {
          if (settled) {
            return;
          }
          settled = true;
          resolve(result);
        };

        waiterCallback = (msg: WAMessage): void => {
          if (!messageBelongsToJids(msg, allowedJids)) {
            return;
          }
          finish(msg);
        };

        let waiterSet = this.mediaResendWaiters.get(req.messageId);
        if (waiterSet === undefined) {
          waiterSet = new Set();
          this.mediaResendWaiters.set(req.messageId, waiterSet);
        }
        waiterSet.add(waiterCallback);

        timer = setTimeout(() => {
          finish(undefined);
        }, this.placeholderResendTimeoutMs);
      });

      const cleanupWaiter = (): void => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        if (waiterCallback !== undefined) {
          const waiterSet = this.mediaResendWaiters.get(req.messageId);
          if (waiterSet !== undefined) {
            waiterSet.delete(waiterCallback);
            if (waiterSet.size === 0) {
              this.mediaResendWaiters.delete(req.messageId);
            }
          }
          waiterCallback = undefined;
        }
      };

      const otherJid = allDeduplicatedCandidates.find((jid) => jid !== candidateJid);
      const messageKey: WAMessageKey = {
        remoteJid: candidateJid,
        id: req.messageId,
        fromMe: req.fromMe ?? false,
      };
      const msgData: Partial<WAMessage> = {
        key: {
          ...messageKey,
          ...(otherJid !== undefined ? { remoteJidAlt: otherJid } : {}),
        },
      };

      try {
        try {
          await socket.requestPlaceholderResend(messageKey, msgData);
        } catch (error: unknown) {
          this.logger.warn(
            {
              messageId: req.messageId,
              err: error instanceof Error ? error.message : 'unknown',
            },
            'Placeholder resend request for media cache miss failed',
          );
          continue;
        }

        const hydrated = await waitPromise;
        if (hydrated !== undefined) {
          return hydrated;
        }
      } finally {
        cleanupWaiter();
      }
    }

    return undefined;
  }

  private scheduleMediaCacheOp(op: () => Promise<void>): void {
    void op().catch((err: unknown) => {
      this.logger.warn({ err }, 'Failed to persist media message cache update');
    });
  }

  private findMediaByAlternateJid(remoteJid: string, messageId: string): WAMessage | undefined {
    // The broker addresses a DM by its registered alias, which may use the other PN/LID.
    const target = tryNormalizeJid(remoteJid);
    if (!target) {
      return undefined;
    }
    const kind = getJidKind(target);
    if (kind !== 'pn' && kind !== 'lid') {
      return undefined;
    }
    const pairedKind = kind === 'pn' ? 'lid' : 'pn';
    let match: WAMessage | undefined;
    for (const msg of this.inboundMessageCache.values()) {
      const { id, fromMe, remoteJidAlt } = msg.key;
      if (id !== messageId || fromMe || typeof remoteJidAlt !== 'string' || /\s/.test(remoteJidAlt)) {
        continue;
      }
      const primary = tryNormalizeJid(msg.key.remoteJid);
      if (!primary || getJidKind(primary) !== pairedKind || tryNormalizeJid(remoteJidAlt) !== target) {
        continue;
      }
      if (match) {
        return undefined;
      }
      match = msg;
    }
    return match;
  }

  private assertNotClosed(): void {
    if (this.state === 'closed') {
      throw new GatewayError('ERR_SLOT_OFFLINE', 'Transport instance has been closed');
    }
  }

  private isoNow(): string {
    return new Date(this.now()).toISOString();
  }

  private emitEvent(event: TransportPushEvent): void {
    for (const listener of this.eventListeners) {
      try {
        listener(event);
      } catch (error) {
        this.logger.error({ err: error instanceof Error ? error.message : 'unknown' }, 'Event listener failed');
      }
    }
  }

  private emitConnected(sock: BaileysSocketLike): void {
    const pnJid =
      tryNormalizeJid(sock.user?.id) ?? tryNormalizeJid(this.authStore.creds.me?.id);
    const lidJid =
      tryNormalizeJid(sock.user?.lid) ?? tryNormalizeJid(this.authStore.creds.me?.lid);
    this.emitEvent({
      event: 'connected',
      payload: {
        ...(pnJid !== undefined ? { pnJid } : {}),
        ...(lidJid !== undefined ? { lidJid } : {}),
      },
      timestamp: this.isoNow(),
    });
  }

  private getFetchRequestInit(): RequestInit {
    // Undici's dispatcher option routes native fetch requests through the egress proxy
    const dispatcher: unknown = this.proxyAgents.fetchDispatcher;
    return {
      dispatcher: dispatcher as NonNullable<RequestInit['dispatcher']>,
    };
  }

  private getReadySocketForSend(): BaileysSocketLike | null {
    if (this.state !== 'open' || this.socket === null) {
      return null;
    }
    if (this.socket.ws?.isOpen === false) {
      return null;
    }
    return this.socket;
  }

  private isSessionLinked(socket: BaileysSocketLike): boolean {
    return (
      this.authStore.creds.registered ||
      (typeof socket.user?.id === 'string' && socket.user.id.length > 0) ||
      (typeof socket.user?.lid === 'string' && socket.user.lid.length > 0) ||
      (typeof this.authStore.creds.me?.id === 'string' && this.authStore.creds.me.id.length > 0) ||
      (typeof this.authStore.creds.me?.lid === 'string' && this.authStore.creds.me.lid.length > 0)
    );
  }

  private emitKnownChats(items: readonly TransportKnownChatItem[]): void {
    if (items.length === 0) {
      return;
    }

    const deduped = new Map<string, TransportKnownChatItem>();
    for (const item of items) {
      const existing = deduped.get(item.jid);
      if (existing === undefined) {
        deduped.set(item.jid, item);
        continue;
      }
      const nextDisplayName =
        item.displayName !== item.jid ? item.displayName : existing.displayName;
      let nextLastActivityAt = existing.lastActivityAt;
      if (typeof item.lastActivityAt === 'string' && item.lastActivityAt.length > 0) {
        if (
          typeof nextLastActivityAt !== 'string' ||
          item.lastActivityAt > nextLastActivityAt
        ) {
          nextLastActivityAt = item.lastActivityAt;
        }
      }
      deduped.set(item.jid, {
        jid: item.jid,
        chatType: item.chatType,
        displayName: nextDisplayName,
        ...(nextLastActivityAt !== undefined ? { lastActivityAt: nextLastActivityAt } : {}),
      });
    }

    const merged = Array.from(deduped.values());
    for (let offset = 0; offset < merged.length; offset += MAX_KNOWN_CHATS_EVENT_BATCH) {
      const batch = merged.slice(offset, offset + MAX_KNOWN_CHATS_EVENT_BATCH);
      if (batch.length > 0) {
        this.emitEvent({
          event: 'knownChats',
          payload: { chats: batch },
          timestamp: this.isoNow(),
        });
      }
    }
  }

  private getUserJid(socket: BaileysSocketLike): string {
    return socket.user?.id ?? this.authStore.creds.me?.id ?? '0@s.whatsapp.net';
  }

  private getUploadFunction(socket: BaileysSocketLike): WAMediaUploadFunction {
    if (socket.waUploadToServer !== undefined) {
      return socket.waUploadToServer;
    }
    return () => {
      throw new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'Socket does not expose waUploadToServer');
    };
  }

  private buildMediaMessageContent(
    input: TransportSendMediaInput,
    tmpFilePath: string,
  ): AnyMessageContent {
    const captionProps = input.caption !== undefined ? { caption: input.caption } : {};
    switch (input.mimeType) {
      case 'image/jpeg':
      case 'image/png':
      case 'image/webp':
        return {
          image: { url: tmpFilePath },
          mimetype: input.mimeType,
          ...captionProps,
          // Pass precomputed jpegThumbnail or empty string to omit native sharp/jimp thumbnailing
          jpegThumbnail: input.jpegThumbnailBase64 ?? '',
        };
      case 'audio/ogg':
        return {
          audio: { url: tmpFilePath },
          mimetype: input.mimeType,
          seconds: 0,
        };
      case 'video/mp4':
        return {
          video: { url: tmpFilePath },
          mimetype: input.mimeType,
          jpegThumbnail: input.jpegThumbnailBase64 ?? '',
          ...captionProps,
        };
      case DOCX_MIME:
      case XLSX_MIME:
      case 'application/pdf':
        return {
          document: { url: tmpFilePath },
          mimetype: input.mimeType,
          fileName: input.fileName,
          ...captionProps,
        };
    }
  }

  private buildBestEffortMenuReplyProto(
    targetMessage: WAMessage | undefined,
    req: TransportSendMenuReplyInput,
  ): proto.IMessage | null {
    if (targetMessage === undefined) {
      return null;
    }
    const content = normalizeMessageContent(targetMessage.message);
    if (content === undefined) {
      return null;
    }

    const displayText = req.selectedText ?? req.selectedOptionId;
    const contextInfo: proto.IContextInfo = {
      stanzaId: req.targetMessageId,
      ...(targetMessage.key.participant !== null && targetMessage.key.participant !== undefined
        ? { participant: targetMessage.key.participant }
        : {}),
    };

    if (
      (content.buttonsMessage !== null && content.buttonsMessage !== undefined) ||
      (content.templateMessage !== null && content.templateMessage !== undefined)
    ) {
      return {
        buttonsResponseMessage: {
          selectedButtonId: req.selectedOptionId,
          selectedDisplayText: displayText,
          type: proto.Message.ButtonsResponseMessage.Type.DISPLAY_TEXT,
          contextInfo,
        },
      };
    }

    if (content.listMessage !== null && content.listMessage !== undefined) {
      return {
        listResponseMessage: {
          title: displayText,
          listType: proto.Message.ListResponseMessage.ListType.SINGLE_SELECT,
          singleSelectReply: {
            selectedRowId: req.selectedOptionId,
          },
          contextInfo,
        },
      };
    }

    if (content.interactiveMessage !== null && content.interactiveMessage !== undefined) {
      const nativeButtons = content.interactiveMessage.nativeFlowMessage?.buttons;
      if (Array.isArray(nativeButtons) && nativeButtons.length > 0) {
        const hasReplyableButton = nativeButtons.some(
          (btn) => btn.name === 'quick_reply' || btn.name === 'single_select',
        );
        if (!hasReplyableButton) {
          return null;
        }
      }
      return {
        interactiveResponseMessage: {
          body: {
            text: displayText,
          },
          nativeFlowResponseMessage: {
            name: 'menu_reply',
            paramsJson: JSON.stringify({ id: req.selectedOptionId }),
          },
          contextInfo,
        },
      };
    }

    return null;
  }

  private async stageAndVerifyBlobStream(
    blobStream: AsyncIterable<Uint8Array>,
    tmpFilePath: string,
    expectedSha256: string,
    expectedSizeBytes: number,
  ): Promise<TransportSendResult | null> {
    const hasher = createHash('sha256');
    let actualBytes = 0;
    const writeStream = createWriteStream(tmpFilePath, { mode: 0o600 });

    const writeChunk = (chunk: Uint8Array): Promise<void> =>
      new Promise((resolve, reject) => {
        const ok = writeStream.write(chunk, (err) => {
          if (err !== null && err !== undefined) {
            reject(err);
          }
        });
        if (ok) {
          resolve();
        } else {
          writeStream.once('drain', resolve);
          writeStream.once('error', reject);
        }
      });

    const closeStream = (): Promise<void> =>
      new Promise((resolve, reject) => {
        writeStream.once('finish', resolve);
        writeStream.once('error', reject);
        writeStream.end();
      });

    try {
      for await (const rawChunk of blobStream) {
        const chunk = rawChunk instanceof Uint8Array ? rawChunk : new Uint8Array(rawChunk);
        actualBytes += chunk.byteLength;
        if (actualBytes > MAX_OWNER_MEDIA_BYTES) {
          writeStream.destroy();
          return { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_TOO_LARGE' };
        }
        hasher.update(chunk);
        await writeChunk(chunk);
      }
      await closeStream();
    } catch {
      writeStream.destroy();
      return { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_INVALID' };
    }

    const actualSha256 = hasher.digest('hex');
    if (actualBytes !== expectedSizeBytes || actualSha256 !== expectedSha256.toLowerCase()) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_INVALID' };
    }

    return null;
  }

  /**
   * Durably records `(outboxId, messageId)` BEFORE `relayMessage` and classifies
   * pre-`sendNode` errors as `failed_prewrite` vs post-write errors/timeouts as `uncertain`.
   */
  private async persistAndRelay(
    socket: BaileysSocketLike,
    outboxId: string,
    messageId: string,
    recipientJid: string,
    message: proto.IMessage,
  ): Promise<TransportSendResult> {
    if (socket.ws?.isOpen === false) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_TRANSPORT_DISCONNECTED' };
    }

    const recorded = await this.seenOutboxStore.recordPreDispatch(outboxId, messageId);
    if (recorded.duplicate) {
      return { outcome: 'failed_prewrite', errorCode: 'ERR_OUTBOX_DUPLICATE' };
    }

    const writeTracker = { started: false };
    this.stanzaWriteHooks.set(messageId, () => {
      writeTracker.started = true;
    });

    let timeoutHandle: TimerHandle | undefined;
    try {
      const relayPromise = socket.relayMessage(recipientJid, message, { messageId });
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timeoutHandle = setTimeout(() => {
          reject(new RelayTimeoutError(this.relayTimeoutMs));
        }, this.relayTimeoutMs);
      });

      await Promise.race([relayPromise, timeoutPromise]);
      return { outcome: 'written' };
    } catch (error) {
      const errorCode = mapSendErrorCode(error, 'ERR_TRANSPORT_DISCONNECTED');
      if (error instanceof RelayTimeoutError || writeTracker.started) {
        return { outcome: 'uncertain', errorCode };
      }
      return { outcome: 'failed_prewrite', errorCode };
    } finally {
      if (timeoutHandle !== undefined) {
        clearTimeout(timeoutHandle);
      }
      this.stanzaWriteHooks.delete(messageId);
    }
  }

  private async defaultDownloadMediaStream(
    message: WAMessage,
    options: MediaDownloadOptions,
    socket: BaileysSocketLike,
  ): Promise<AsyncIterable<Uint8Array>> {
    const ctx =
      socket.updateMediaMessage !== undefined
        ? {
            reuploadRequest: socket.updateMediaMessage.bind(socket),
            logger: this.logger.child({ component: 'baileys-download' }),
          }
        : undefined;
    const stream: Readable = await downloadMediaMessage(message, 'stream', options, ctx);
    return stream as AsyncIterable<Uint8Array>;
  }

  /**
   * Resolves the WhatsApp Web version via `web.whatsapp.com/sw.js` through egress-proxy,
   * falling back to the pinned default. Never uses `fetchLatestBaileysVersion` (GitHub egress).
   */
  private async resolveWaVersion(): Promise<WAVersion> {
    if (this.explicitWaVersion !== undefined) {
      return this.explicitWaVersion;
    }
    try {
      const result = await this.fetchWaWebVersion({
        ...this.getFetchRequestInit(),
        signal: AbortSignal.timeout(this.waVersionFetchTimeoutMs),
      });
      if (result.isLatest && isValidWaVersionTuple(result.version)) {
        this.logger.info({ waVersion: result.version.join('.') }, 'resolved live WhatsApp Web version');
        return result.version;
      }
    } catch {
      // fall through to the pinned fallback
    }
    this.logger.warn(
      { fallbackWaVersion: DEFAULT_PINNED_WA_VERSION.join('.') },
      'live WhatsApp Web version unavailable; using pinned fallback',
    );
    return DEFAULT_PINNED_WA_VERSION;
  }

  /** Method form so TypeScript re-reads mutable state after an `await`. */
  private isShutDown(): boolean {
    return this.intentionalDisconnect || this.state === 'closed';
  }

  private async openSocket(): Promise<void> {
    if (this.isShutDown()) {
      return;
    }
    // Claim the open synchronously so concurrent connect()/linkQr() calls see 'connecting'
    // and a stale in-flight open (superseded generation) never creates a socket.
    this.openGeneration += 1;
    const generation = this.openGeneration;
    this.state = 'connecting';
    await this.teardownSocket();
    if (this.isShutDown() || this.openGeneration !== generation) {
      return;
    }
    const version = await this.resolveWaVersion();
    // disconnect()/close() or a newer openSocket() may have landed during the lookup.
    if (this.isShutDown() || this.openGeneration !== generation) {
      return;
    }

    const wsAgent: unknown = this.proxyAgents.agent;
    const socketConfig: UserFacingSocketConfig = {
      version,
      agent: wsAgent as Agent,
      // Baileys uploads media with `https.request`, which needs a Node agent; the undici dispatcher
      // is not one, so uploads reuse the HttpsProxyAgent. Native fetch calls (downloads, version
      // lookup) use the undici dispatcher via `options`.
      fetchAgent: wsAgent as Agent,
      options: this.getFetchRequestInit(),
      auth: this.authStore.getState(),
      logger: this.logger.child({ component: 'baileys' }),
      generateHighQualityLinkPreview: false,
      syncFullHistory: false,
      markOnlineOnConnect: false,
      emitOwnEvents: false,
      // Only owner-requested ON_DEMAND history is ever processed, and only while a fetch is pending.
      shouldSyncHistoryMessage: (msg: proto.Message.IHistorySyncNotification): boolean =>
        msg.syncType === proto.Message.HistorySyncType.ON_DEMAND && this.pendingHistoryFetch !== null,
    };

    this.lastSocketConfig = socketConfig;
    const sock = this.socketFactory(socketConfig);
    this.instrumentSendNode(sock);
    this.socket = sock;
    this.attachSocketListeners(sock);
    if (this.authStore.creds.registered) {
      this.startConnectWatchdog(sock);
    }
  }

  private instrumentSendNode(sock: BaileysSocketLike): void {
    if (typeof sock.sendNode !== 'function') {
      return;
    }
    const originalSendNode = sock.sendNode.bind(sock);
    sock.sendNode = (frame: BinaryNode): Promise<void> => {
      if (frame.tag === 'message') {
        const stanzaId = frame.attrs.id;
        if (typeof stanzaId === 'string') {
          const hook = this.stanzaWriteHooks.get(stanzaId);
          if (hook !== undefined) {
            hook();
          }
        } else {
          for (const hook of this.stanzaWriteHooks.values()) {
            hook();
          }
        }
      }
      return originalSendNode(frame);
    };
  }

  private attachSocketListeners(sock: BaileysSocketLike): void {
    const onCredsUpdate = (): void => {
      void this.authStore.saveCreds().catch((error: unknown) => {
        this.logger.error(
          { err: error instanceof Error ? error.message : 'unknown' },
          'Failed to persist credentials update',
        );
      });
    };

    // Baileys emits groups.update with the snapshot, handled by the same socket guard as live updates.
    let requestedGroups = false;
    const refreshGroupNames = async (): Promise<void> => {
      try {
        await sock.groupFetchAllParticipating?.();
      } catch {
        if (this.socket === sock) {
          this.logger.warn('Failed to refresh participating group names');
        }
      }
    };

    const onConnectionUpdate = (update: {
      connection?: 'close' | 'connecting' | 'open';
      qr?: string;
      lastDisconnect?: { error?: Error };
    }): void => {
      // Ignore stale events from a previously torn-down socket
      if (this.socket !== sock) {
        return;
      }

      if (typeof update.qr === 'string' && update.qr.length > 0) {
        // NEVER log or persist QR bytes
        this.emitEvent({
          event: 'qr',
          payload: { qr: update.qr },
          timestamp: this.isoNow(),
        });
      }

      if (update.connection === 'open') {
        this.clearConnectWatchdog();
        this.state = 'open';
        this.reconnectAttempt = 0;
        this.emitConnected(sock);
        if (!requestedGroups && this.socket === sock) {
          requestedGroups = true;
          void refreshGroupNames();
        }
        return;
      }

      if (update.connection === 'close') {
        void this.handleSocketClose(sock, update.lastDisconnect?.error);
      }
    };

    const onMessagesUpsert = (payload: { messages: WAMessage[]; type: string }): void => {
      if (this.socket !== sock) {
        return;
      }
      const discoveredChats: TransportKnownChatItem[] = [];
      for (const msg of payload.messages) {
        // The outer history-sync notification is protocol plumbing, not a chat message.
        if (
          normalizeMessageContent(msg.message)?.protocolMessage?.type ===
          proto.Message.ProtocolMessage.Type.HISTORY_SYNC_NOTIFICATION
        ) {
          continue;
        }
        const mapped = this.mapOrSkip(
          () => this.emitMappedInboundMessage(msg),
          'Failed to map inbound message',
        );
        if (mapped !== null) {
          const knownChat = mapInboundMessageToKnownChat(mapped, this.knownChatNameCache);
          if (knownChat !== null) {
            discoveredChats.push(knownChat);
          }
        }
      }
      if (discoveredChats.length > 0) {
        this.emitKnownChats(discoveredChats);
      }
    };

    const onMessagingHistorySet = (
      payload: BaileysEventMap['messaging-history.set'],
    ): void => {
      if (this.socket !== sock) {
        return;
      }
      const pending = this.pendingHistoryFetch;
      if (pending === null) {
        return;
      }
      // Only ON_DEMAND history requested by a pending fetch is ever processed.
      if (payload.syncType !== proto.HistorySync.HistorySyncType.ON_DEMAND) {
        return;
      }

      // Baileys 7.1.1 also carries `peerDataRequestSessionId` on this event, but whether it equals
      // the id `fetchMessageHistory` returns cannot be verified offline, so batches are matched
      // to the single in-flight fetch by chat only.
      // Only a batch that matched the requested chat may arm or reset the settle timer, and that
      // is known only after processing, so arrival does not clear a running timer. The timer
      // callback defers while batches are in flight (`settleDueWhileBusy`) instead.
      if (pending.inFlightBatches === 0) {
        pending.matchedInCurrentBusyPeriod = false;
      }
      pending.inFlightBatches += 1;
      pending.batchTail = pending.batchTail
        .then(() => this.processOnDemandBatch(sock, pending, payload))
        .catch((error: unknown) => {
          pending.incomplete = true;
          this.logger.warn(
            { err: error instanceof Error ? error.message : 'unknown' },
            'Failed to process on-demand history batch',
          );
        })
        .finally(() => {
          pending.inFlightBatches -= 1;
          if (pending.inFlightBatches !== 0 || this.pendingHistoryFetch !== pending) {
            return;
          }
          // The queue has drained. Re-arm only when some batch in this busy period matched;
          // an unrelated batch leaves a running settle timer alone.
          if (pending.matchedInCurrentBusyPeriod) {
            pending.matchedInCurrentBusyPeriod = false;
            pending.settleDueWhileBusy = false;
            if (pending.settleTimer !== null) {
              clearTimeout(pending.settleTimer);
            }
            pending.settleTimer = setTimeout(() => {
              pending.settleTimer = null;
              if (pending.inFlightBatches > 0) {
                pending.settleDueWhileBusy = true;
                return;
              }
              this.finishPendingHistoryFetch(false, pending);
            }, this.historyFetchSettleMs);
          } else if (pending.settleDueWhileBusy) {
            // The settle window elapsed while an unrelated batch was in flight.
            pending.settleDueWhileBusy = false;
            this.finishPendingHistoryFetch(false, pending);
          }
        });
    };

    const onChatsUpsert = (chats: Chat[]): void => {
      if (this.socket !== sock) {
        return;
      }
      this.emitKnownChats(mapChatsToKnownChats(chats, 'upsert', this.knownChatNameCache));
    };

    const onChatsUpdate = (updates: ChatUpdate[]): void => {
      if (this.socket !== sock) {
        return;
      }
      this.emitKnownChats(mapChatsToKnownChats(updates, 'update', this.knownChatNameCache));
    };

    const onContactsUpsert = (contacts: Contact[]): void => {
      if (this.socket !== sock) {
        return;
      }
      this.emitKnownChats(mapContactsToKnownChats(contacts, this.knownChatNameCache));
    };

    const onContactsUpdate = (updates: Partial<Contact>[]): void => {
      if (this.socket !== sock) {
        return;
      }
      this.emitKnownChats(mapContactsToKnownChats(updates, this.knownChatNameCache));
    };

    const onGroupsUpsert = (groups: GroupMetadata[]): void => {
      if (this.socket !== sock) {
        return;
      }
      this.emitKnownChats(mapGroupsToKnownChats(groups, 'upsert', this.knownChatNameCache));
    };

    const onGroupsUpdate = (updates: Partial<GroupMetadata>[]): void => {
      if (this.socket !== sock) {
        return;
      }
      this.emitKnownChats(mapGroupsToKnownChats(updates, 'update', this.knownChatNameCache));
    };

    const onMessagesUpdate = (updates: Parameters<typeof mapMessageUpdateToReceipt>[0][]): void => {
      if (this.socket !== sock) {
        return;
      }
      for (const update of updates) {
        const receipt = this.mapOrSkip(
          () => mapMessageUpdateToReceipt(update, this.now()),
          'Failed to map message update',
        );
        if (receipt !== null) {
          this.emitEvent({
            event: 'receipt',
            payload: receipt,
            timestamp: this.isoNow(),
          });
        }
      }
    };

    const onMessageReceiptUpdate = (
      updates: Parameters<typeof mapUserReceiptUpdateToReceipt>[0][],
    ): void => {
      if (this.socket !== sock) {
        return;
      }
      for (const item of updates) {
        const receipt = this.mapOrSkip(
          () => mapUserReceiptUpdateToReceipt(item, this.now()),
          'Failed to map message receipt',
        );
        if (receipt !== null) {
          this.emitEvent({
            event: 'receipt',
            payload: receipt,
            timestamp: this.isoNow(),
          });
        }
      }
    };

    sock.ev.on('creds.update', onCredsUpdate);
    sock.ev.on('connection.update', onConnectionUpdate);
    sock.ev.on('messages.upsert', onMessagesUpsert);
    sock.ev.on('messaging-history.set', onMessagingHistorySet);
    sock.ev.on('messages.update', onMessagesUpdate);
    sock.ev.on('message-receipt.update', onMessageReceiptUpdate);
    sock.ev.on('chats.upsert', onChatsUpsert);
    sock.ev.on('chats.update', onChatsUpdate);
    sock.ev.on('contacts.upsert', onContactsUpsert);
    sock.ev.on('contacts.update', onContactsUpdate);
    sock.ev.on('groups.upsert', onGroupsUpsert);
    sock.ev.on('groups.update', onGroupsUpdate);

    this.detachSocketListeners = () => {
      sock.ev.off('creds.update', onCredsUpdate);
      sock.ev.off('connection.update', onConnectionUpdate);
      sock.ev.off('messages.upsert', onMessagesUpsert);
      sock.ev.off('messaging-history.set', onMessagingHistorySet);
      sock.ev.off('messages.update', onMessagesUpdate);
      sock.ev.off('message-receipt.update', onMessageReceiptUpdate);
      sock.ev.off('chats.upsert', onChatsUpsert);
      sock.ev.off('chats.update', onChatsUpdate);
      sock.ev.off('contacts.upsert', onContactsUpsert);
      sock.ev.off('contacts.update', onContactsUpdate);
      sock.ev.off('groups.upsert', onGroupsUpsert);
      sock.ev.off('groups.update', onGroupsUpdate);
    };
  }

  private async handleSocketClose(sock: BaileysSocketLike, error?: Error): Promise<void> {
    if (this.socket !== sock) {
      return;
    }

    if (this.intentionalDisconnect || this.state === 'closed') {
      return;
    }

    const rawCode = extractDisconnectStatusCode(error);
    const disconnect = classifyDisconnectCode(rawCode);

    await this.teardownSocket();

    if (this.isSocketTransitionInterrupted()) {
      return;
    }

    switch (disconnect.action) {
      case 'reconnect_clean': {
        this.reconnectAttempt = 0;
        this.state = 'reconnecting';
        this.emitEvent({
          event: 'disconnect',
          payload: { disconnect, quarantined: false },
          timestamp: this.isoNow(),
        });
        this.scheduleReconnectAttempt(0);
        break;
      }
      case 'reconnect_backoff': {
        const delayMs = this.computeNextBackoffDelayMs();
        this.state = 'reconnecting';
        this.emitEvent({
          event: 'disconnect',
          payload: { disconnect, quarantined: false },
          timestamp: this.isoNow(),
        });
        this.scheduleReconnectAttempt(delayMs);
        break;
      }
      case 'halt_alert': {
        this.clearReconnectTimer();
        this.state = 'halted';
        this.emitEvent({
          event: 'disconnect',
          payload: { disconnect, quarantined: false },
          timestamp: this.isoNow(),
        });
        if (disconnect.code !== 440 && this.authStore.creds.registered) {
          this.scheduleReconnectAttempt(this.haltedRetryMs);
        }
        break;
      }
      case 'halt_quarantine_unlink': {
        this.clearReconnectTimer();
        this.state = 'halted';
        await this.authStore.quarantineAuth();
        this.emitEvent({
          event: 'disconnect',
          payload: { disconnect, quarantined: true },
          timestamp: this.isoNow(),
        });
        break;
      }
    }
  }

  private computeNextBackoffDelayMs(): number {
    const exponent = Math.min(this.reconnectAttempt, 30);
    const delayMs = Math.min(this.maxBackoffMs, this.initialBackoffMs * 2 ** exponent);
    this.reconnectAttempt += 1;
    return delayMs;
  }

  private startConnectWatchdog(sock: BaileysSocketLike): void {
    this.clearConnectWatchdog();
    if (this.connectTimeoutMs <= 0) {
      return;
    }
    this.connectWatchdogTimer = this.scheduleConnectTimeout(() => {
      this.connectWatchdogTimer = null;
      void this.handleConnectTimeout(sock);
    }, this.connectTimeoutMs);
  }

  private clearConnectWatchdog(): void {
    if (this.connectWatchdogTimer !== null) {
      this.cancelConnectTimeout(this.connectWatchdogTimer);
      this.connectWatchdogTimer = null;
    }
  }

  private isSocketTransitionInterrupted(expectedState?: TransportConnectionState): boolean {
    if (this.intentionalDisconnect || this.state === 'closed' || this.socket !== null) {
      return true;
    }
    return expectedState !== undefined && this.state !== expectedState;
  }

  private async handleConnectTimeout(sock: BaileysSocketLike): Promise<void> {
    if (this.socket !== sock || this.state !== 'connecting' || this.intentionalDisconnect) {
      return;
    }

    this.logger.warn(
      { connectTimeoutMs: this.connectTimeoutMs, reconnectAttempt: this.reconnectAttempt },
      'WhatsApp socket connect watchdog timed out; tearing down stuck socket and scheduling backoff reconnect',
    );

    await this.teardownSocket();

    if (this.isSocketTransitionInterrupted('connecting')) {
      return;
    }

    const disconnect = classifyDisconnectCode(408);
    const delayMs = this.computeNextBackoffDelayMs();
    this.state = 'reconnecting';
    this.emitEvent({
      event: 'disconnect',
      payload: { disconnect, quarantined: false },
      timestamp: this.isoNow(),
    });
    this.scheduleReconnectAttempt(delayMs);
  }

  private scheduleReconnectAttempt(delayMs: number): void {
    this.clearReconnectTimer();
    this.reconnectTimer = this.scheduleReconnect(() => {
      this.reconnectTimer = null;
      if (this.intentionalDisconnect || this.state === 'closed') {
        return;
      }
      if (this.state === 'reconnecting' || this.state === 'halted') {
        this.state = 'reconnecting';
        void this.openSocket().catch((error: unknown) => {
          this.logger.error(
            { err: error instanceof Error ? error.message : 'unknown' },
            'Scheduled reconnect failed',
          );
          this.clearConnectWatchdog();
          if (!this.intentionalDisconnect && this.state !== 'closed') {
            const nextDelayMs = this.computeNextBackoffDelayMs();
            this.state = 'reconnecting';
            this.scheduleReconnectAttempt(nextDelayMs);
          }
        });
      }
    }, delayMs);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      this.cancelReconnect(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private async teardownSocket(): Promise<void> {
    this.clearConnectWatchdog();
    this.finishPendingHistoryFetch(true);
    const active = this.socket;
    this.socket = null;
    if (this.detachSocketListeners !== null) {
      this.detachSocketListeners();
      this.detachSocketListeners = null;
    }
    if (active !== null) {
      try {
        await active.end(undefined);
      } catch {
        // Ignore close errors during teardown
      }
    }
  }
}
