import { statSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  GATEWAY_CAPABILITIES,
  GatewayError,
  DEFAULT_CHAT_BACKFILL_COUNT,
  MAX_AGENT_MEDIA_BYTES,
  MAX_CHAT_BACKFILL_COUNT,
  MAX_GROUP_PARTICIPANTS_COUNT,
  MAX_GROUP_SUBJECT_LENGTH,
  OwnerChatBackfillResponseSchema,
  OwnerGroupCreateResponseSchema,
  PN_JID_DOMAIN,
  QUOTED_MESSAGE_ID_REGEX,
  computeMandateExpiringSoon,
  computeMandateLowBudget,
  getJidKind,
  normalizeAccountRole,
  normalizeE164Digits,
  normalizeJid,
  resolveRequestedAliasFilter,
  type Account,
  type AccountRole,
  type AgentAccountSummary,
  type AgentAlias,
  type AgentMessage,
  type Alias,
  type AliasType,
  type ErrorCode,
  type Mandate,
  type MandateAction,
  type MandateApprovalMode,
  type MandateRateLimit,
  type MessageOrigin,
  type OutboxApprovalReason,
  type OutboxStatus,
  type OutboxStatusView,
  type OwnerChatBackfillResponse,
  type OwnerChatsListResponse,
  type OwnerGroupCreateResponse,
  type OwnerMandateMutationResponse,
  type PolicyProfile,
  type RpcPushEvent,
  type TokenIntrospectResponse,
  type TokenScope,
  type TransportSendResult,
  type WaAccountsListOutput,
  type WaAliasesListOutput,
  type WaMandatesListOutput,
  type WaMediaDownloadOutput,
  type WaMediaStageOutput,
  type WaMenuReplyInput,
  type WaMenuReplyOutput,
  type WaMessagesListInput,
  type WaMessagesListOutput,
  type WaMessagesWaitInput,
  type WaMessagesWaitOutput,
  type WaOutboxCancelOutput,
  type WaOutboxStatusOutput,
  type WaSendMediaInput,
  type WaSendMediaOutput,
  type WaSendTextInput,
  type WaSendTextOutput,
  isGatewayError,
} from '@wa-mcp-gateway/core-contracts';
import {
  decodeMessageCursor,
  formatSameChatQuoteKey,
  validateBackupFilename,
  type AccountRecord,
  type AuditEventRecord,
  type AuditSeverity,
  type BackupResult,
  type DurableStore,
  type GatewayOriginCandidate,
  type MediaGcResult,
  type OutboxRecord,
  type OutboxRecoveryReport,
  type OutboxReevalResult,
  type PolicyQuotas,
  type PolicyRecord,
  type StoredMessageRecord,
  type TokenRecord,
} from '@wa-mcp-gateway/durable-store';
import {
  assertAliasReadable,
  assertAliasesReadable,
  assertNoOutboundSecrets,
  assertNotSelfChatJids,
  assertOutboxItemAccessible,
  authorizeAgentToolCall,
  canProjectParticipantAlias,
  createOracleFreeForbiddenError,
  decodeAndValidateBase64Media,
  evaluateMediaDownloadPolicy,
  evaluateMediaStagePolicy,
  evaluateSendPolicy,
  generateCapabilityToken,
  hashCapabilityToken,
  introspectCapabilityToken,
  isSelfChatEvent,
  isSelfChatTarget,
  prepareMandateMutationPolicy,
  reevaluateOutboxAuthorization,
  resolveAuthorizedReadAliases,
  resolveTokenPrincipalId,
  shouldTaintOnIssuance,
  shouldTaintOnToolCall,
  validateAndNormalizeAliasJids,
  validateMediaBytes,
  validateTokenAliasGrants,
  verifyCapabilityToken,
  type PersonalAccountWarningCode,
  type StepUpChallengeMode,
  type StepUpFactorEnrollmentInput,
  type StepUpGatedOp,
} from '@wa-mcp-gateway/policy-guard';
import type { Logger } from 'pino';
import type { SlidingWindowRateLimiter } from './rate-limiter.js';
import type { SlotEndpointInfo, SlotRpcServer, SlotSecurityViolation } from './slot-rpc-server.js';
import type {
  BrokerStepUpService,
  StepUpChallengeResponse,
  StepUpCredentialInput,
  StepUpEnrollResponse,
} from './stepup-service.js';

export type AccountLinkStreamEvent =
  | { readonly type: 'qr'; readonly qr: string; readonly expiresAt?: string }
  | { readonly type: 'pairingCode'; readonly pairingCode: string }
  | { readonly type: 'connected'; readonly pnJid?: string; readonly lidJid?: string }
  | { readonly type: 'done' }
  | { readonly type: 'error'; readonly code: ErrorCode; readonly message: string };

export interface BrokerEgressHealth {
  readonly isolated: boolean;
  readonly detail?: string;
}

export interface BrokerHealthReport {
  readonly status: 'ok';
  readonly stepUpEnrolled: boolean;
  readonly sqlite: {
    readonly dbPath: string;
    readonly fstype: string | null;
    readonly mountPoint: string | null;
    readonly mountSafe: boolean;
    readonly journalMode: string;
    readonly synchronous: number;
    readonly foreignKeys: number;
  };
  readonly slots: readonly (SlotEndpointInfo & { readonly accountId: string | null })[];
  readonly egress?: BrokerEgressHealth;
}

export interface RedactedTokenView {
  readonly id: string;
  readonly name: string;
  readonly scopes: readonly TokenScope[];
  readonly accountIds: readonly string[];
  readonly readAliasIds: readonly string[] | null;
  readonly identityAliasIds: readonly string[] | null;
  readonly principalId: string;
  readonly tainted: boolean;
  readonly expiresAt: string | null;
  readonly revokedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface BrokerCoreOptions {
  readonly store: DurableStore;
  readonly slotRpc: SlotRpcServer;
  readonly stepUp: BrokerStepUpService;
  readonly rateLimiter: SlidingWindowRateLimiter;
  readonly logger: Logger;
  readonly backupsDir: string;
  readonly egress?: BrokerEgressHealth;
}

const DEFERRED_DISPATCH_FALLBACK_DELAY_MS = 250;
const DEFERRED_DISPATCH_MIN_DELAY_MS = 50;
const DEFERRED_DISPATCH_MAX_DELAY_MS = 60_000;
const DEFERRED_DISPATCH_WINDOW_CUSHION_MS = 25;

function toRedactedTokenView(record: TokenRecord): RedactedTokenView {
  return {
    id: record.id,
    name: record.name,
    scopes: [...record.scopes],
    accountIds: [...record.accountIds],
    readAliasIds: record.readAliasIds !== null ? [...record.readAliasIds] : null,
    identityAliasIds: record.identityAliasIds !== null ? [...record.identityAliasIds] : null,
    principalId: record.principalId,
    tainted: record.tainted,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

function normalizeAltJidsForCanonicalParams(
  altJids: readonly string[],
  excludePrimaryJid?: string,
): string[] {
  const deduped: string[] = [];
  const seen = new Set<string>(
    excludePrimaryJid !== undefined ? [excludePrimaryJid.toLowerCase()] : [],
  );
  for (const raw of altJids) {
    const normalized = normalizeJid(raw);
    const key = normalized.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(normalized);
    }
  }
  return deduped;
}

function matchesSendingAccountIdentity(
  candidate: GatewayOriginCandidate,
  observingAccountId: string,
  aliasType: AliasType,
  payload: {
    readonly fromMe: boolean;
    readonly remoteJid: string;
    readonly remoteJidAlt?: string;
    readonly participantJid?: string;
    readonly participantAltJid?: string;
  },
): boolean {
  if (payload.fromMe && candidate.accountId === observingAccountId) {
    return true;
  }

  const sendingIdentities = {
    pnJid: candidate.selfPnJid,
    lidJid: candidate.selfLidJid,
  };
  const senderJids =
    aliasType === 'group'
      ? [payload.participantJid, payload.participantAltJid]
      : [payload.remoteJid, payload.remoteJidAlt];

  for (const jid of senderJids) {
    if (typeof jid !== 'string' || jid.trim().length === 0) {
      continue;
    }
    try {
      if (isSelfChatTarget(jid, sendingIdentities)) {
        return true;
      }
    } catch {
      // Ignore malformed JIDs; fail closed to 'device'.
    }
  }

  return false;
}

function toOutboxStatusView(record: OutboxRecord): OutboxStatusView {
  return {
    outboxId: record.id,
    accountId: record.accountId,
    aliasId: record.aliasId,
    action: record.action,
    status: record.status,
    messageId: record.messageId,
    ...(record.approvalReason !== undefined ? { approvalReason: record.approvalReason } : {}),
    ...(record.cancelReason !== undefined ? { cancelReason: record.cancelReason } : {}),
    ...(record.errorCode !== undefined ? { errorCode: record.errorCode } : {}),
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

const PN_USER_DIGITS_REGEX = /^[1-9]\d{6,14}$/;

function hasAsciiControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function normalizeGroupParticipantsForStepUp(rawParticipants: readonly string[]): string[] {
  if (rawParticipants.length > MAX_GROUP_PARTICIPANTS_COUNT) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Group participants count exceeds maximum of ${MAX_GROUP_PARTICIPANTS_COUNT}`,
      { field: 'participants', max: MAX_GROUP_PARTICIPANTS_COUNT },
    );
  }
  const seen = new Set<string>();
  const normalizedList: string[] = [];

  for (const rawEntry of rawParticipants) {
    const trimmed = rawEntry.trim();
    if (trimmed.length === 0 || hasAsciiControlChar(trimmed) || /\s/.test(trimmed)) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid group participant identifier', {
        field: 'participants',
      });
    }
    const jid = trimmed.includes('@')
      ? normalizeJid(trimmed)
      : `${normalizeE164Digits(trimmed)}@${PN_JID_DOMAIN}`;
    if (!seen.has(jid)) {
      seen.add(jid);
      normalizedList.push(jid);
    }
  }
  return normalizedList;
}

function validateGroupParticipantPnJids(participantJids: readonly string[]): void {
  for (const jid of participantJids) {
    if (getJidKind(jid) !== 'pn') {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Group participants must be E.164 phone numbers or @s.whatsapp.net PN JIDs',
        { field: 'participants' },
      );
    }
    const userPart = jid.slice(0, jid.indexOf('@'));
    if (!PN_USER_DIGITS_REGEX.test(userPart)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Group participant PN JID must contain a valid E.164 phone number',
        { field: 'participants' },
      );
    }
  }
}

function isAccountLinkedForGroupCreate(account: AccountRecord): boolean {
  if (account.slotId === null) {
    return false;
  }
  if (account.status === 'unbound' || account.status === 'unlinked') {
    return false;
  }
  return (
    account.status === 'connected' ||
    account.linkedAt !== null ||
    account.pnJid !== null ||
    account.lidJid !== null
  );
}

function toAgentAccountSummary(account: Account): AgentAccountSummary {
  return {
    id: account.id,
    displayName: account.displayName,
    role: normalizeAccountRole(account.role),
    status: account.status,
    policyProfiles: [...account.policyProfiles],
    linkedAt: account.linkedAt,
  };
}

function toAgentAlias(alias: Alias): AgentAlias {
  return {
    id: alias.id,
    accountId: alias.accountId,
    alias: alias.alias,
    type: alias.type,
    displayName: alias.displayName,
    allowlisted: alias.allowlisted,
  };
}

function shouldAutoReconnectAccount(account: AccountRecord): boolean {
  if (
    account.status === 'unlinked' ||
    (account.status === 'halted' && account.disconnectReason === 'connection_replaced') ||
    account.status === 'unbound'
  ) {
    return false;
  }
  return (
    account.status === 'connected' ||
    account.linkedAt !== null ||
    account.disconnectReason === 'restart_required'
  );
}

/**
 * Authoritative broker business logic shared by the Owner Unix Socket API,
 * Broker Agent HTTP API v1, Transport RPC event pipeline, and outbox dispatcher.
 */
export class BrokerCore {
  public readonly store: DurableStore;
  public readonly slotRpc: SlotRpcServer;
  public readonly stepUp: BrokerStepUpService;
  public readonly rateLimiter: SlidingWindowRateLimiter;
  public readonly logger: Logger;
  public readonly backupsDir: string;
  private readonly egress: BrokerEgressHealth | undefined;

  private readonly linkSubscribers = new Map<string, Set<(ev: AccountLinkStreamEvent) => void>>();
  private dispatchRunning = false;
  private dispatchPending = false;
  private deferredDispatchTimer: ReturnType<typeof setTimeout> | null = null;
  private deferredDispatchDueAtMs: number | null = null;
  private stopped = false;

  public constructor(options: BrokerCoreOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.stepUp = options.stepUp;
    this.rateLimiter = options.rateLimiter;
    this.logger = options.logger;
    this.backupsDir = options.backupsDir;
    this.egress = options.egress;
  }

  public stop(): void {
    this.stopped = true;
    this.clearDeferredDispatchTimer();
  }

  private isStopped(): boolean {
    return this.stopped;
  }

  private clearDeferredDispatchTimer(): void {
    if (this.deferredDispatchTimer !== null) {
      clearTimeout(this.deferredDispatchTimer);
      this.deferredDispatchTimer = null;
      this.deferredDispatchDueAtMs = null;
    }
  }

  // ==========================================================================
  // Transport RPC Event Pipeline & Self-Chat Pre-Storage Drop (Tasks 6.1 & 6.4)
  // ==========================================================================

  public handleSlotSecurityViolation(violation: SlotSecurityViolation): void {
    this.store.audit.append({
      severity: 'high',
      eventType: `slot_rpc_${violation.kind}`,
      actorType: 'transport',
      actorId: violation.slotId,
      metadata: {
        slotId: violation.slotId,
        kind: violation.kind,
        reason: violation.reason,
      },
    });
  }

  public handleSlotOnline(slotId: string): void {
    if (this.stopped) {
      return;
    }
    const account = this.store.accounts.getBySlotId(slotId);
    if (account !== null && shouldAutoReconnectAccount(account)) {
      void this.slotRpc.connect(slotId, account.id).catch((err: unknown) => {
        this.logger.warn(
          {
            slotId,
            accountId: account.id,
            err: err instanceof Error ? err.message : 'unknown',
          },
          'Auto-reconnect for bound slot failed',
        );
      });
    }
    this.triggerOutboxDispatch();
  }

  public handleSlotOffline(slotId: string): void {
    if (this.stopped) {
      return;
    }
    // A transport that stops or crashes never reports its own disconnect, so the slot
    // closing is the only signal. Only accounts that read as up change: a halted or
    // unlinked status must survive, because it decides whether auto-reconnect may run.
    const account = this.store.accounts.getBySlotId(slotId);
    if (account === null || (account.status !== 'connected' && account.status !== 'connecting')) {
      return;
    }
    try {
      this.store.accounts.update(account.id, {
        status: 'disconnected',
        disconnectReason: 'slot_offline',
      });
    } catch (err) {
      this.logger.error(
        {
          slotId,
          accountId: account.id,
          err: err instanceof Error ? err.message : 'unknown',
        },
        'Failed to mark account disconnected after its slot went offline',
      );
      return;
    }
    this.store.audit.append({
      severity: 'warn',
      eventType: 'account_disconnected',
      actorType: 'broker',
      actorId: 'broker',
      accountId: account.id,
      metadata: { slotId, reason: 'slot_offline' },
    });
  }

  public handleTransportEvent(authenticatedSlotId: string, event: RpcPushEvent): void {
    // Slot identity is bound strictly to the authenticated slot listener/secret.
    const account = this.store.accounts.getBySlotId(authenticatedSlotId);
    if (account === null) {
      this.logger.warn(
        { slotId: authenticatedSlotId, event: event.event },
        'Dropping transport event from unbound slot',
      );
      return;
    }

    const selfIdentities = {
      pnJid: account.pnJid,
      lidJid: account.lidJid,
    };

    switch (event.event) {
      case 'qr': {
        // NEVER log or persist QR payloads.
        this.emitLinkEvent(account.id, {
          type: 'qr',
          qr: event.payload.qr,
          ...(event.payload.expiresAt !== undefined ? { expiresAt: event.payload.expiresAt } : {}),
        });
        return;
      }
      case 'pairingCode': {
        // NEVER log or persist pairing codes.
        this.emitLinkEvent(account.id, {
          type: 'pairingCode',
          pairingCode: event.payload.pairingCode,
        });
        return;
      }
      case 'inboundMessage': {
        // Drop ALL self-chat inbound and `fromMe` events across PN, LID, remoteJidAlt, and :N device suffixes
        // strictly BEFORE storage, audit, and Agent APIs!
        if (isSelfChatEvent(event.payload, selfIdentities)) {
          return;
        }

        const chatResolution = this.store.aliases.resolveByJids(account.id, [
          event.payload.remoteJid,
          event.payload.remoteJidAlt,
        ]);
        if (chatResolution.status === 'conflict') {
          this.logger.warn(
            {
              accountId: account.id,
              messageId: event.payload.messageId,
              conflictingAliasIds: chatResolution.aliases.map((a) => a.id),
            },
            'Dropping inbound message whose chat JIDs resolved to conflicting aliases',
          );
          return;
        }
        if (chatResolution.status !== 'matched') {
          // Unregistered JIDs are never exposed to agents.
          return;
        }
        const alias = chatResolution.alias;

        let participantAliasId: string | undefined;
        if (alias.type === 'group') {
          const participantResolution = this.store.aliases.resolveByJids(account.id, [
            event.payload.participantJid,
            event.payload.participantAltJid,
          ]);
          if (participantResolution.status === 'matched') {
            participantAliasId = participantResolution.alias.id;
          } else if (participantResolution.status === 'conflict') {
            this.logger.warn(
              {
                accountId: account.id,
                aliasId: alias.id,
                messageId: event.payload.messageId,
                conflictingAliasIds: participantResolution.aliases.map((a) => a.id),
              },
              'Omitting group participantAliasId due to conflicting alias JID resolution',
            );
          }
        }

        // Anti-forgery cross-account origin tagging (H1): tag 'gateway' ONLY when outbox matches
        // a transmitted status AND normalized inbound sender matches sending account PN/LID (or fromMe on same account).
        let origin: MessageOrigin = 'device';
        const originCandidate = this.store.outbox.findGatewayOriginCandidate(
          event.payload.messageId,
        );
        if (
          originCandidate !== null &&
          matchesSendingAccountIdentity(originCandidate, account.id, alias.type, event.payload)
        ) {
          origin = 'gateway';
        }

        const quotedMessageId =
          event.payload.quotedMessageId !== undefined &&
          QUOTED_MESSAGE_ID_REGEX.test(event.payload.quotedMessageId)
            ? event.payload.quotedMessageId
            : undefined;

        this.store.messages.append({
          accountId: account.id,
          aliasId: alias.id,
          messageId: event.payload.messageId,
          direction: event.payload.fromMe ? 'outbound' : 'inbound',
          origin,
          ...(participantAliasId !== undefined ? { participantAliasId } : {}),
          ...(quotedMessageId !== undefined ? { quotedMessageId } : {}),
          timestamp: event.payload.timestamp,
          fields: event.payload.fields,
          ...(event.payload.hasMedia
            ? {
                media: {
                  mimeType: event.payload.mediaMimeType ?? 'application/octet-stream',
                  ...(event.payload.mediaSizeBytes !== undefined
                    ? { sizeBytes: event.payload.mediaSizeBytes }
                    : {}),
                  hasMedia: true,
                },
              }
            : {}),
          ...(event.payload.menuOptions !== undefined
            ? { menuOptions: event.payload.menuOptions }
            : {}),
        });
        return;
      }
      case 'receipt': {
        // Task 6.4: Drop self-chat receipts before reconciliation/audit.
        if (isSelfChatEvent(event.payload, selfIdentities)) {
          return;
        }

        this.store.outbox.reconcileReceipt({
          accountId: account.id,
          messageId: event.payload.messageId,
          status: event.payload.status,
          ...(event.payload.serverErrorCode !== undefined
            ? { serverErrorCode: event.payload.serverErrorCode }
            : {}),
          onMisclassification: (info) => {
            this.logger.error(
              {
                accountId: info.accountId,
                outboxId: info.outboxId,
                messageId: info.messageId,
                previousStatus: info.previousStatus,
                newStatus: info.newStatus,
              },
              'High-severity prewrite_misclassification detected on server receipt',
            );
          },
        });
        return;
      }
      case 'disconnect': {
        const { disconnect, quarantined } = event.payload;
        if (disconnect.action === 'halt_quarantine_unlink') {
          this.store.accounts.update(account.id, {
            status: 'unlinked',
            disconnectReason: disconnect.reason,
          });
          this.store.audit.append({
            severity: 'high',
            eventType: 'account_disconnected_quarantined',
            actorType: 'transport',
            actorId: authenticatedSlotId,
            accountId: account.id,
            metadata: {
              disconnectCode: disconnect.code,
              reason: disconnect.reason,
              quarantined,
            },
          });
        } else if (disconnect.action === 'halt_alert') {
          // The transport retries halted accounts slowly; each retry that halts again
          // is the same episode, so it must not write another status update or audit row.
          if (account.status === 'halted' && account.disconnectReason === disconnect.reason) {
            return;
          }
          this.store.accounts.update(account.id, {
            status: 'halted',
            disconnectReason: disconnect.reason,
          });
          this.store.audit.append({
            severity: 'high',
            eventType: 'account_halted',
            actorType: 'transport',
            actorId: authenticatedSlotId,
            accountId: account.id,
            metadata: {
              disconnectCode: disconnect.code,
              reason: disconnect.reason,
            },
          });
        } else {
          this.store.accounts.update(account.id, {
            status: 'disconnected',
            disconnectReason: disconnect.reason,
          });
          this.store.audit.append({
            severity: 'warn',
            eventType: 'account_disconnected',
            actorType: 'transport',
            actorId: authenticatedSlotId,
            accountId: account.id,
            metadata: {
              disconnectCode: disconnect.code,
              reason: disconnect.reason,
              action: disconnect.action,
            },
          });
        }
        return;
      }
      case 'connected': {
        let updated: AccountRecord;
        try {
          updated = this.store.accounts.update(account.id, {
            status: 'connected',
            disconnectReason: null,
            linkedAt: account.linkedAt ?? event.timestamp,
            ...(event.payload.pnJid !== undefined ? { pnJid: event.payload.pnJid } : {}),
            ...(event.payload.lidJid !== undefined ? { lidJid: event.payload.lidJid } : {}),
          });
        } catch (err) {
          this.logger.error(
            {
              slotId: authenticatedSlotId,
              accountId: account.id,
              err: err instanceof Error ? err.message : 'unknown',
            },
            'Failed to apply transport connected event to account',
          );
          if (isGatewayError(err)) {
            this.emitLinkEvent(account.id, {
              type: 'error',
              code: err.code,
              message: err.message,
            });
          }
          return;
        }
        this.store.audit.append({
          severity: 'info',
          eventType: 'account_connected',
          actorType: 'transport',
          actorId: authenticatedSlotId,
          accountId: updated.id,
          metadata: {
            hasPnJid: updated.pnJid !== null,
            hasLidJid: updated.lidJid !== null,
          },
        });
        this.emitLinkEvent(updated.id, {
          type: 'connected',
          ...(updated.pnJid !== null ? { pnJid: updated.pnJid } : {}),
          ...(updated.lidJid !== null ? { lidJid: updated.lidJid } : {}),
        });
        this.triggerOutboxDispatch();
        return;
      }
      case 'knownChats': {
        try {
          this.store.knownChats.upsertBatch(
            account.id,
            event.payload.chats,
            selfIdentities,
            event.timestamp,
          );
        } catch (err) {
          this.logger.warn(
            {
              slotId: authenticatedSlotId,
              accountId: account.id,
              err: err instanceof Error ? err.message : 'unknown',
            },
            'Failed to ingest knownChats push event batch',
          );
        }
        return;
      }
    }
  }

  public subscribeAccountLinkEvents(
    accountId: string,
    listener: (ev: AccountLinkStreamEvent) => void,
  ): () => void {
    let set = this.linkSubscribers.get(accountId);
    if (set === undefined) {
      set = new Set();
      this.linkSubscribers.set(accountId, set);
    }
    set.add(listener);
    return () => {
      const current = this.linkSubscribers.get(accountId);
      if (current !== undefined) {
        current.delete(listener);
        if (current.size === 0) {
          this.linkSubscribers.delete(accountId);
        }
      }
    };
  }

  private emitLinkEvent(accountId: string, event: AccountLinkStreamEvent): void {
    const set = this.linkSubscribers.get(accountId);
    if (set === undefined || set.size === 0) {
      return;
    }
    for (const listener of [...set]) {
      listener(event);
    }
  }

  // ==========================================================================
  // Outbox Re-Evaluation, Crash Recovery & Single-Shot Dispatch Loop (Task 6.1)
  // ==========================================================================

  public reevaluateOutboxRow(
    phase: 'approve' | 'claim',
    item: OutboxRecord,
    now?: string,
  ): OutboxReevalResult {
    const token = this.store.tokens.getById(item.tokenId);
    const account = this.store.accounts.getById(item.accountId);
    const alias = this.store.aliases.getById(item.aliasId);
    const policy = this.store.policies.getEffectivePolicy(item.accountId, item.aliasId);
    const mandate = item.mandateId !== null ? this.store.mandates.getById(item.mandateId) : null;

    let mandateRateUsedInWindow: number | undefined;
    if (phase === 'claim' && mandate?.rateLimit !== null && mandate?.rateLimit !== undefined) {
      const nowMs = now !== undefined ? Date.parse(now) : Date.now();
      const windowStartIso = new Date(
        nowMs - mandate.rateLimit.periodSeconds * 1000,
      ).toISOString();
      mandateRateUsedInWindow = this.store.outbox.countMandateUsageInWindow(
        mandate.id,
        windowStartIso,
        item.id,
      );
    }

    const result = reevaluateOutboxAuthorization({
      phase,
      outbox: item,
      token,
      account,
      alias,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandate,
      ...(mandateRateUsedInWindow !== undefined ? { mandateRateUsedInWindow } : {}),
      ...(now !== undefined ? { now } : {}),
    });

    if (!result.allowed) {
      if (result.claimAction === 'skip') {
        return {
          allowed: false,
          defer: true,
          errorCode: result.errorCode,
          reason: result.reason,
        };
      }
      return {
        allowed: false,
        errorCode: result.errorCode,
        reason: result.reason,
      };
    }
    return { allowed: true };
  }

  public async recoverInFlightOutbox(): Promise<OutboxRecoveryReport> {
    const report = await this.store.outbox.recoverInFlight({
      queryOutboxSeen: async (accountId, outboxId) => {
        const account = this.store.accounts.getById(accountId);
        if (!account?.slotId || !this.slotRpc.isSlotOnline(account.slotId)) {
          throw new GatewayError('ERR_SLOT_OFFLINE', `Slot for account '${accountId}' is offline`);
        }
        return this.slotRpc.queryOutboxSeen(account.slotId, outboxId);
      },
      tombstoneOutbox: async (accountId, outboxId) => {
        const account = this.store.accounts.getById(accountId);
        if (!account?.slotId || !this.slotRpc.isSlotOnline(account.slotId)) {
          throw new GatewayError('ERR_SLOT_OFFLINE', `Slot for account '${accountId}' is offline`);
        }
        return this.slotRpc.tombstoneOutbox(account.slotId, outboxId);
      },
    });

    if (
      report.tombstonedToFailedPrewrite.length > 0 ||
      report.transitionedToUncertain.length > 0
    ) {
      this.store.audit.append({
        severity: report.transitionedToUncertain.length > 0 ? 'warn' : 'info',
        eventType: 'outbox_startup_recovery',
        actorType: 'broker',
        actorId: 'broker',
        metadata: {
          tombstonedCount: report.tombstonedToFailedPrewrite.length,
          uncertainCount: report.transitionedToUncertain.length,
          tombstonedIds: [...report.tombstonedToFailedPrewrite],
          uncertainIds: [...report.transitionedToUncertain],
        },
      });
    }

    return report;
  }

  public triggerOutboxDispatch(): void {
    if (this.stopped) {
      return;
    }
    void this.dispatchQueuedOutbox().catch((err: unknown) => {
      this.logger.error(
        { err: err instanceof Error ? err.message : 'unknown' },
        'Outbox dispatch cycle failed',
      );
    });
  }

  public async dispatchQueuedOutbox(): Promise<number> {
    if (this.stopped) {
      return 0;
    }
    if (this.dispatchRunning) {
      this.dispatchPending = true;
      return 0;
    }

    this.dispatchRunning = true;
    let processed = 0;

    try {
      do {
        this.dispatchPending = false;
        const queuedItems = this.store.outbox.list({ status: 'queued' });
        const queuedAccountIds = new Set<string>(queuedItems.map((item) => item.accountId));
        const skippedRateLimitedIds = new Set<string>();

        for (const accountId of queuedAccountIds) {
          if (this.isStopped()) {
            break;
          }
          const account = this.store.accounts.getById(accountId);
          if (!account?.slotId || !this.slotRpc.isSlotOnline(account.slotId)) {
            continue;
          }

          while (!this.isStopped()) {
            const claimResult = this.store.outbox.claimNext({
              accountId,
              reevaluate: (row) => this.reevaluateOutboxRow('claim', row),
            });

            for (const cancelled of claimResult.cancelled) {
              processed += 1;
              this.store.audit.append({
                severity: 'warn',
                eventType: 'outbox_cancelled_policy_reeval',
                actorType: 'broker',
                actorId: 'broker',
                accountId: cancelled.accountId,
                aliasId: cancelled.aliasId,
                outboxId: cancelled.id,
                mandateId: cancelled.mandateId,
                metadata: {
                  phase: 'claim',
                  errorCode: cancelled.errorCode ?? 'ERR_POLICY_DENIED',
                },
              });
            }

            for (const skippedId of claimResult.skippedRateLimitedIds) {
              skippedRateLimitedIds.add(skippedId);
            }

            const claimed = claimResult.claimed;
            if (claimed === null) {
              break;
            }

            processed += 1;

            const messageId = claimed.messageId;
            if (messageId === null) {
              throw new Error(`Claimed outbox item '${claimed.id}' is missing persisted messageId`);
            }

            const alias = this.store.aliases.getById(claimed.aliasId);
            if (alias === null) {
              this.store.outbox.recordDispatchOutcome(claimed.id, {
                outcome: 'failed_prewrite',
                errorCode: 'ERR_NOT_FOUND',
              });
              continue;
            }

            // Single-shot dispatch with ZERO retries!
            const outcome = await this.dispatchClaimedOnce(
              account.slotId,
              claimed,
              messageId,
              alias,
            );
            const updated = this.store.outbox.recordDispatchOutcome(claimed.id, outcome);

            this.store.audit.append({
              severity: outcome.outcome === 'uncertain' ? 'warn' : 'info',
              eventType: `outbox_${updated.status}`,
              actorType: 'broker',
              actorId: 'broker',
              accountId: updated.accountId,
              aliasId: updated.aliasId,
              outboxId: updated.id,
              mandateId: updated.mandateId,
              metadata: {
                action: updated.action,
                status: updated.status,
                messageId: updated.messageId,
                ...(updated.errorCode !== undefined ? { errorCode: updated.errorCode } : {}),
                ...(outcome.outcome === 'failed_prewrite' && outcome.fallback !== undefined
                  ? { fallback: outcome.fallback }
                  : {}),
              },
            });
          }
        }

        if (skippedRateLimitedIds.size > 0 && !this.isStopped()) {
          this.scheduleDeferredDispatchForSkipped(skippedRateLimitedIds);
        }
      } while (this.hasPendingDispatch() && !this.isStopped());
    } finally {
      this.dispatchRunning = false;
    }

    return processed;
  }

  private scheduleDeferredDispatchForSkipped(skippedOutboxIds: Iterable<string>): void {
    const nowMs = Date.now();
    let earliestDelayMs: number | null = null;

    for (const outboxId of skippedOutboxIds) {
      const item = this.store.outbox.getById(outboxId);
      if (item?.status !== 'queued' || item.mandateId === null) {
        continue;
      }
      const mandate = this.store.mandates.getById(item.mandateId);
      if (mandate?.rateLimit === null || mandate?.rateLimit === undefined) {
        continue;
      }
      const windowStartIso = new Date(
        nowMs - mandate.rateLimit.periodSeconds * 1000,
      ).toISOString();
      const oldestAt = this.store.outbox.getOldestActiveWindowEntryTime(mandate.id, windowStartIso);
      if (oldestAt === null) {
        earliestDelayMs =
          earliestDelayMs === null
            ? DEFERRED_DISPATCH_FALLBACK_DELAY_MS
            : Math.min(earliestDelayMs, DEFERRED_DISPATCH_FALLBACK_DELAY_MS);
        continue;
      }
      const oldestMs = Date.parse(oldestAt);
      if (!Number.isFinite(oldestMs)) {
        continue;
      }
      const expiresAtMs = oldestMs + mandate.rateLimit.periodSeconds * 1000;
      const candidateDelay = Math.min(
        DEFERRED_DISPATCH_MAX_DELAY_MS,
        Math.max(
          DEFERRED_DISPATCH_MIN_DELAY_MS,
          expiresAtMs - nowMs + DEFERRED_DISPATCH_WINDOW_CUSHION_MS,
        ),
      );
      earliestDelayMs =
        earliestDelayMs === null ? candidateDelay : Math.min(earliestDelayMs, candidateDelay);
    }

    const delayMs = earliestDelayMs ?? DEFERRED_DISPATCH_FALLBACK_DELAY_MS;
    const dueAtMs = nowMs + delayMs;
    if (
      this.deferredDispatchTimer !== null &&
      this.deferredDispatchDueAtMs !== null &&
      this.deferredDispatchDueAtMs <= dueAtMs
    ) {
      return;
    }

    this.clearDeferredDispatchTimer();
    this.deferredDispatchDueAtMs = dueAtMs;
    this.deferredDispatchTimer = setTimeout(() => {
      this.deferredDispatchTimer = null;
      this.deferredDispatchDueAtMs = null;
      this.triggerOutboxDispatch();
    }, delayMs);
    this.deferredDispatchTimer.unref();
  }

  private hasPendingDispatch(): boolean {
    return this.dispatchPending;
  }

  private async dispatchClaimedOnce(
    slotId: string,
    item: OutboxRecord,
    messageId: string,
    alias: Alias,
  ): Promise<TransportSendResult> {
    const payload = item.payload;
    try {
      if (payload.action === 'send:text') {
        return await this.slotRpc.sendText(slotId, {
          outboxId: item.id,
          messageId,
          recipientJid: alias.jid,
          text: payload.text,
          ...(payload.quotedMessageId !== undefined
            ? { quotedMessageId: payload.quotedMessageId }
            : {}),
        });
      }

      if (payload.action === 'send:media') {
        let blobPath: string;
        let sizeBytes: number;
        let blobStream: AsyncIterable<Uint8Array>;
        try {
          blobPath = this.store.mediaBlobs.getBlobPath(payload.mediaSha256);
          sizeBytes = statSync(blobPath).size;
          blobStream = this.store.mediaBlobs.openBlobStream(payload.mediaSha256);
        } catch (err) {
          return {
            outcome: 'failed_prewrite',
            errorCode: isGatewayError(err) ? err.code : 'ERR_NOT_FOUND',
          };
        }

        return await this.slotRpc.sendMedia(
          slotId,
          {
            outboxId: item.id,
            messageId,
            recipientJid: alias.jid,
            sha256: payload.mediaSha256,
            mimeType: payload.mimeType,
            fileName: payload.fileName,
            sizeBytes,
            ...(payload.caption !== undefined ? { caption: payload.caption } : {}),
          },
          blobStream,
        );
      }

      return await this.slotRpc.sendMenuReply(slotId, {
        outboxId: item.id,
        messageId,
        recipientJid: alias.jid,
        targetMessageId: payload.targetMessageId,
        selectedOptionId: payload.selectedOptionId,
        ...(payload.selectedText !== undefined ? { selectedText: payload.selectedText } : {}),
      });
    } catch (err) {
      if (
        payload.action === 'send:menu' &&
        isGatewayError(err) &&
        err.code === 'ERR_UNSUPPORTED_OPERATION'
      ) {
        return {
          outcome: 'failed_prewrite',
          errorCode: 'ERR_UNSUPPORTED_OPERATION',
          fallback: 'wa_send_text',
        };
      }
      // Fail closed to `uncertain` on RPC timeout or socket disconnect during in-flight send.
      return {
        outcome: 'uncertain',
        errorCode: isGatewayError(err) ? err.code : 'ERR_TRANSPORT_DISCONNECTED',
      };
    }
  }

  public runMediaGc(now?: Date): MediaGcResult {
    return this.store.mediaBlobs.runGc(now);
  }

  public purgeExpiredIdempotency(now?: Date): number {
    return this.store.idempotency.purgeExpired(now);
  }

  // ==========================================================================
  // Owner Plane Operations (Tasks 6.1, 6.3, 6.4)
  // ==========================================================================

  public getHealth(): BrokerHealthReport {
    const pragmas = this.store.getPragmaStatus();
    const mountInfo = this.store.database.mountInfo;
    const endpoints = this.slotRpc.listSlotEndpoints();

    return {
      status: 'ok',
      stepUpEnrolled: this.stepUp.isEnrolled(),
      sqlite: {
        dbPath: this.store.database.dbPath,
        fstype: mountInfo.fstype,
        mountPoint: mountInfo.mountPoint,
        mountSafe: true,
        journalMode: pragmas.journalMode,
        synchronous: pragmas.synchronous,
        foreignKeys: pragmas.foreignKeys,
      },
      slots: endpoints.map((ep) => ({
        ...ep,
        accountId: this.store.accounts.getBySlotId(ep.slotId)?.id ?? null,
      })),
      ...(this.egress !== undefined ? { egress: this.egress } : {}),
    };
  }

  public ownerInit(input: {
    readonly bootstrapSecret: string;
    readonly factor: StepUpFactorEnrollmentInput;
  }): StepUpEnrollResponse {
    return this.stepUp.bootstrapInit(input);
  }

  public ownerCreateStepUpChallenge(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly mode?: StepUpChallengeMode;
    readonly factorId?: string;
    readonly accountId?: string;
  }): Promise<StepUpChallengeResponse> {
    return this.stepUp.createChallenge(input);
  }

  public ownerEnrollStepUpFactor(input: {
    readonly factor: StepUpFactorEnrollmentInput;
    readonly deactivateExisting?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): StepUpEnrollResponse {
    return this.stepUp.enrollFactorWithStepUp(input);
  }

  public ownerAddAccount(input: {
    readonly id: string;
    readonly displayName?: string;
    readonly role?: AccountRole;
    readonly slotId?: string;
    readonly pnJid?: string | null;
    readonly lidJid?: string | null;
  }): Account {
    const role = normalizeAccountRole(input.role);
    const configuredSlots = this.slotRpc.listConfiguredSlotIds();
    const boundSlots = new Set(this.store.accounts.listBoundSlotIds());

    let selectedSlotId: string;
    if (input.slotId !== undefined) {
      if (!this.slotRpc.hasSlot(input.slotId)) {
        throw new GatewayError('ERR_SLOT_OFFLINE', `Configured slot '${input.slotId}' not found`);
      }
      if (boundSlots.has(input.slotId)) {
        throw new GatewayError('ERR_SLOT_UNAVAILABLE', `Slot '${input.slotId}' is already bound`);
      }
      if (!this.slotRpc.isSlotOnline(input.slotId)) {
        throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${input.slotId}' is offline`);
      }
      selectedSlotId = input.slotId;
    } else {
      const unboundSlots = configuredSlots.filter((s) => !boundSlots.has(s));
      if (unboundSlots.length === 0) {
        throw new GatewayError('ERR_SLOT_UNAVAILABLE', 'All configured transport slots are bound');
      }
      const onlineUnbound = unboundSlots.find((s) => this.slotRpc.isSlotOnline(s));
      if (onlineUnbound === undefined) {
        throw new GatewayError(
          'ERR_SLOT_OFFLINE',
          'Unbound slots exist, but none of their transport workers are online',
        );
      }
      selectedSlotId = onlineUnbound;
    }

    const account = this.store.accounts.create({
      id: input.id,
      displayName: input.displayName ?? input.id,
      role,
      slotId: selectedSlotId,
      status: 'disconnected',
      policyProfiles: ['read-only'],
      ...(input.pnJid !== undefined ? { pnJid: input.pnJid } : {}),
      ...(input.lidJid !== undefined ? { lidJid: input.lidJid } : {}),
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'account_added',
      actorType: 'owner',
      actorId: 'owner',
      accountId: account.id,
      metadata: { slotId: selectedSlotId, role: account.role },
    });

    return account;
  }

  public ownerUpdateAccount(input: {
    readonly accountId: string;
    readonly displayName?: string;
    readonly role?: AccountRole;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Account {
    const normalizedDisplayName = input.displayName?.trim();
    if (normalizedDisplayName === '') {
      throw new GatewayError('ERR_VALIDATION', 'Account displayName must not be empty', {
        field: 'displayName',
      });
    }
    const normalizedRole = input.role !== undefined ? normalizeAccountRole(input.role) : undefined;
    if (normalizedDisplayName === undefined && normalizedRole === undefined) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Account update requires at least one of displayName or role',
      );
    }

    const canonicalParams: Record<string, unknown> = { accountId: input.accountId };
    if (normalizedDisplayName !== undefined) {
      canonicalParams.displayName = normalizedDisplayName;
    }
    if (normalizedRole !== undefined) {
      canonicalParams.role = normalizedRole;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'account:update',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const existing = this.store.accounts.getById(input.accountId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }

    const updated = this.store.accounts.update(input.accountId, {
      ...(normalizedDisplayName !== undefined ? { displayName: normalizedDisplayName } : {}),
      ...(normalizedRole !== undefined ? { role: normalizedRole } : {}),
    });

    this.store.audit.append({
      severity: existing.role !== updated.role ? 'warn' : 'info',
      eventType: 'account_updated',
      actorType: 'owner',
      actorId: 'owner',
      accountId: updated.id,
      metadata: {
        previousRole: existing.role,
        role: updated.role,
        displayNameChanged: existing.displayName !== updated.displayName,
      },
    });

    return updated;
  }

  public ownerListKnownChats(accountId: string): OwnerChatsListResponse {
    const account = this.store.accounts.getById(accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }
    const chats = this.store.knownChats.listByAccount(accountId, {
      pnJid: account.pnJid,
      lidJid: account.lidJid,
    });
    return { accountId, chats };
  }

  public async ownerCreateGroup(input: {
    readonly accountId: string;
    readonly subject: string;
    readonly participants?: readonly string[];
    readonly alias: string;
    readonly displayName?: string;
    readonly allowlisted?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Promise<OwnerGroupCreateResponse> {
    const subject = input.subject.trim();
    if (
      subject.length === 0 ||
      subject.length > MAX_GROUP_SUBJECT_LENGTH ||
      hasAsciiControlChar(subject)
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Group subject must be non-empty without control characters',
        { field: 'subject' },
      );
    }

    const alias = input.alias.trim();
    if (alias.length === 0 || alias.length > 128 || hasAsciiControlChar(alias)) {
      throw new GatewayError('ERR_VALIDATION', 'Group alias name must be between 1 and 128 characters', {
        field: 'alias',
      });
    }

    const displayName = (input.displayName ?? subject).trim();
    if (displayName.length === 0 || displayName.length > 128 || hasAsciiControlChar(displayName)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Group alias displayName must be between 1 and 128 characters',
        { field: 'displayName' },
      );
    }

    const allowlisted = input.allowlisted ?? false;
    const participantJids = normalizeGroupParticipantsForStepUp(input.participants ?? []);

    const canonicalParams = {
      accountId: input.accountId,
      subject,
      participants: participantJids,
      alias,
      displayName,
      allowlisted,
    };

    this.stepUp.verifyOperationStepUp({
      operation: 'group:create',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    if (!isAccountLinkedForGroupCreate(account) || account.slotId === null) {
      throw new GatewayError(
        'ERR_ACCOUNT_NOT_LINKED',
        `Account '${input.accountId}' must be linked before creating a WhatsApp group`,
      );
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
    }

    // Fail closed on self-chat participants (PN or LID) before PN-kind validation and RPC.
    assertNotSelfChatJids(
      participantJids,
      { pnJid: account.pnJid, lidJid: account.lidJid },
      'group participant',
    );
    validateGroupParticipantPnJids(participantJids);

    // Pre-validate alias uniqueness BEFORE creating the remote WhatsApp group.
    if (this.store.aliases.getByName(account.id, alias) !== null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Alias '${alias}' already exists on account '${account.id}'`,
        { field: 'alias', accountId: account.id },
      );
    }

    const group = await this.slotRpc.createGroup(account.slotId, {
      subject,
      participants: participantJids,
    });

    try {
      const { alias: createdAlias } = this.store.registerCreatedGroupAlias({
        accountId: account.id,
        alias,
        groupJid: group.groupJid,
        subject: group.subject,
        displayName,
        allowlisted,
        participantJids: group.participantJids,
        createdAt: group.createdAt,
      });

      return OwnerGroupCreateResponseSchema.parse({
        group,
        alias: createdAlias,
      });
    } catch (err) {
      this.store.audit.append({
        severity: 'high',
        eventType: 'group_create_alias_registration_failed',
        actorType: 'broker',
        actorId: 'broker',
        accountId: account.id,
        metadata: {
          alias,
          groupJid: group.groupJid,
          reason: err instanceof Error ? err.message : 'unknown',
        },
      });
      if (isGatewayError(err)) {
        throw new GatewayError(err.code, err.message, {
          ...(err.details ?? {}),
          groupJid: group.groupJid,
        });
      }
      throw new GatewayError(
        'ERR_VALIDATION',
        `WhatsApp group was created (${group.groupJid}) but local alias registration failed`,
        { groupJid: group.groupJid },
      );
    }
  }

  /**
   * Owner-gated on-demand history backfill for ONE registered alias chat. The transport
   * emits fetched messages through the normal inbound pipeline, so alias resolution, self-chat
   * drop, and message-id dedupe all stay in force.
   */
  public async backfillChatHistory(input: {
    readonly accountId: string;
    readonly alias: string;
    readonly count?: number;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Promise<OwnerChatBackfillResponse> {
    const alias = input.alias.trim();
    if (alias.length === 0 || alias.length > 128 || hasAsciiControlChar(alias)) {
      throw new GatewayError('ERR_VALIDATION', 'Chat alias name must be between 1 and 128 characters', {
        field: 'alias',
      });
    }

    const count = input.count ?? DEFAULT_CHAT_BACKFILL_COUNT;
    if (!Number.isInteger(count) || count < 1 || count > MAX_CHAT_BACKFILL_COUNT) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Backfill count must be an integer between 1 and ${MAX_CHAT_BACKFILL_COUNT}`,
        { field: 'count' },
      );
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'chat:backfill',
      params: { accountId: input.accountId, alias, count },
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    if (!isAccountLinkedForGroupCreate(account) || account.slotId === null) {
      throw new GatewayError(
        'ERR_ACCOUNT_NOT_LINKED',
        `Account '${input.accountId}' must be linked before fetching chat history`,
      );
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
    }

    const aliasRecord = this.store.aliases.getByName(account.id, alias);
    if (aliasRecord === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Alias '${alias}' not found on account '${account.id}'`);
    }

    const oldest = this.store.messages.getOldestForAlias(account.id, aliasRecord.id);
    let anchor: { messageId: string; fromMe: boolean; timestampMs: number };
    let anchorKind: 'stored' | 'synthetic';
    if (oldest !== null) {
      const parsedTs = Date.parse(oldest.timestamp);
      anchor = {
        messageId: oldest.messageId,
        fromMe: oldest.direction === 'outbound',
        timestampMs: Number.isFinite(parsedTs) && parsedTs >= 0 ? parsedTs : Date.now(),
      };
      anchorKind = 'stored';
    } else {
      // No stored message exists to anchor on. A synthetic key is best-effort: whether the
      // phone honours it is being verified live, so this branch stays deliberately small.
      anchor = {
        messageId: randomBytes(10).toString('hex').toUpperCase(),
        fromMe: true,
        timestampMs: Date.now(),
      };
      anchorKind = 'synthetic';
    }

    const { received, timedOut } = await this.slotRpc.fetchHistory(account.slotId, {
      remoteJid: aliasRecord.jid,
      ...(aliasRecord.altJids && aliasRecord.altJids.length > 0
        ? { altJids: aliasRecord.altJids.slice(0, 16) }
        : {}),
      count,
      anchor,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'chat_history_backfill',
      actorType: 'owner',
      actorId: 'owner',
      accountId: account.id,
      metadata: {
        aliasId: aliasRecord.id,
        alias,
        requested: count,
        received,
        anchor: anchorKind,
        timedOut,
      },
    });

    return OwnerChatBackfillResponseSchema.parse({
      accountId: account.id,
      alias,
      requested: count,
      received,
      anchor: anchorKind,
      timedOut,
    });
  }

  public ownerListAccounts(): {
    readonly accounts: Account[];
    readonly slots: readonly (SlotEndpointInfo & { readonly accountId: string | null })[];
  } {
    return {
      accounts: this.store.accounts.list(),
      slots: this.slotRpc.listSlotEndpoints().map((ep) => ({
        ...ep,
        accountId: this.store.accounts.getBySlotId(ep.slotId)?.id ?? null,
      })),
    };
  }

  public ownerSetAccountIdentity(input: {
    readonly accountId: string;
    readonly pnJid?: string | null;
    readonly lidJid?: string | null;
    readonly status?: Account['status'];
  }): Account {
    return this.store.accounts.update(input.accountId, {
      ...(input.pnJid !== undefined ? { pnJid: input.pnJid } : {}),
      ...(input.lidJid !== undefined ? { lidJid: input.lidJid } : {}),
      ...(input.status !== undefined ? { status: input.status } : {}),
      ...(input.status === 'connected' ? { linkedAt: new Date().toISOString() } : {}),
    });
  }

  public async ownerStartAccountLink(input: {
    readonly accountId: string;
    readonly mode: 'qr' | 'pairing_code';
    readonly phoneNumberE164?: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Promise<{ readonly accountId: string; readonly slotId: string; readonly pairingCode?: string }> {
    const normalizedPhone =
      input.mode === 'pairing_code'
        ? normalizeE164Digits(input.phoneNumberE164 ?? '')
        : undefined;

    const canonicalParams =
      input.mode === 'pairing_code'
        ? { accountId: input.accountId, mode: 'pairing_code', phoneNumberE164: normalizedPhone }
        : { accountId: input.accountId, mode: 'qr' };

    this.stepUp.verifyOperationStepUp({
      operation: 'account:link',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    if (account.slotId === null) {
      throw new GatewayError('ERR_ACCOUNT_NOT_LINKED', `Account '${input.accountId}' has no bound slot`);
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
    }

    this.store.accounts.update(account.id, { status: 'connecting' });
    this.store.audit.append({
      severity: 'info',
      eventType: 'account_link_initiated',
      actorType: 'owner',
      actorId: 'owner',
      accountId: account.id,
      metadata: { mode: input.mode, slotId: account.slotId },
    });

    if (input.mode === 'pairing_code' && normalizedPhone !== undefined) {
      const pairingCode = await this.slotRpc.linkPairingCode(
        account.slotId,
        account.id,
        normalizedPhone,
      );
      return { accountId: account.id, slotId: account.slotId, pairingCode };
    }

    await this.slotRpc.linkQr(account.slotId, account.id);
    return { accountId: account.id, slotId: account.slotId };
  }

  public async ownerUnlinkAccount(input: {
    readonly accountId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Promise<{ readonly account: Account; readonly wipedSlotId: string }> {
    this.stepUp.verifyOperationStepUp({
      operation: 'account:unlink',
      params: { accountId: input.accountId },
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    if (account.slotId === null) {
      throw new GatewayError('ERR_ACCOUNT_NOT_LINKED', `Account '${input.accountId}' is not bound to a slot`);
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError(
        'ERR_SLOT_OFFLINE',
        `Cannot unlink account '${input.accountId}' because slot '${account.slotId}' is offline`,
      );
    }

    const wipedSlotId = account.slotId;
    // MUST complete transport-acknowledged `wipeAuth` RPC BEFORE releasing the slot!
    await this.slotRpc.wipeAuth(wipedSlotId);

    const updated = this.store.accounts.unbindSlot(account.id);
    this.store.audit.append({
      severity: 'info',
      eventType: 'account_unlinked',
      actorType: 'owner',
      actorId: 'owner',
      accountId: account.id,
      metadata: { wipedSlotId },
    });

    return { account: updated, wipedSlotId };
  }

  public ownerAddAlias(input: {
    readonly accountId: string;
    readonly alias: string;
    readonly jid: string;
    readonly altJids?: readonly string[];
    readonly type: AliasType;
    readonly displayName: string;
    readonly allowlisted: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Alias {
    const normalizedJid = normalizeJid(input.jid);
    const normalizedAltJids =
      input.altJids !== undefined
        ? normalizeAltJidsForCanonicalParams(input.altJids, normalizedJid)
        : undefined;
    const canonicalParams: Record<string, unknown> = {
      accountId: input.accountId,
      alias: input.alias,
      jid: normalizedJid,
      type: input.type,
      displayName: input.displayName,
      allowlisted: input.allowlisted,
    };
    if (normalizedAltJids !== undefined) {
      canonicalParams.altJids = normalizedAltJids;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'alias:add',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    const validatedJids = validateAndNormalizeAliasJids({
      type: input.type,
      jid: normalizedJid,
      ...(normalizedAltJids !== undefined ? { altJids: normalizedAltJids } : {}),
      selfIdentities: { pnJid: account.pnJid, lidJid: account.lidJid },
    });

    const created = this.store.aliases.create({
      accountId: input.accountId,
      alias: input.alias,
      jid: validatedJids.jid,
      ...(validatedJids.altJids.length > 0 ? { altJids: validatedJids.altJids } : {}),
      type: input.type,
      displayName: input.displayName,
      allowlisted: input.allowlisted,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'alias_added',
      actorType: 'owner',
      actorId: 'owner',
      accountId: created.accountId,
      aliasId: created.id,
      metadata: {
        alias: created.alias,
        type: created.type,
        allowlisted: created.allowlisted,
        altJidCount: created.altJids?.length ?? 0,
      },
    });

    return created;
  }

  public ownerUpdateAlias(input: {
    readonly aliasId: string;
    readonly alias?: string;
    readonly jid?: string;
    readonly altJids?: readonly string[];
    readonly type?: AliasType;
    readonly displayName?: string;
    readonly allowlisted?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Alias {
    const normalizedJid = input.jid !== undefined ? normalizeJid(input.jid) : undefined;
    const normalizedAltJids =
      input.altJids !== undefined
        ? normalizeAltJidsForCanonicalParams(input.altJids, normalizedJid)
        : undefined;
    const canonicalParams: Record<string, unknown> = { aliasId: input.aliasId };
    if (input.alias !== undefined) {
      canonicalParams.alias = input.alias;
    }
    if (normalizedJid !== undefined) {
      canonicalParams.jid = normalizedJid;
    }
    if (normalizedAltJids !== undefined) {
      canonicalParams.altJids = normalizedAltJids;
    }
    if (input.type !== undefined) {
      canonicalParams.type = input.type;
    }
    if (input.displayName !== undefined) {
      canonicalParams.displayName = input.displayName;
    }
    if (input.allowlisted !== undefined) {
      canonicalParams.allowlisted = input.allowlisted;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'alias:update',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const existing = this.store.aliases.getById(input.aliasId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Alias '${input.aliasId}' not found`);
    }
    const account = this.store.accounts.getById(existing.accountId);
    const effectiveType = input.type ?? existing.type;
    const effectiveJid = normalizedJid ?? existing.jid;
    const effectiveAltJids = normalizedAltJids ?? existing.altJids ?? [];

    let validatedAltJids: readonly string[] | undefined = normalizedAltJids;
    if (account !== null) {
      const validated = validateAndNormalizeAliasJids({
        type: effectiveType,
        jid: effectiveJid,
        altJids: effectiveAltJids,
        selfIdentities: { pnJid: account.pnJid, lidJid: account.lidJid },
      });
      if (normalizedAltJids !== undefined) {
        validatedAltJids = validated.altJids;
      }
    }

    const updated = this.store.aliases.update(input.aliasId, {
      ...(input.alias !== undefined ? { alias: input.alias } : {}),
      ...(normalizedJid !== undefined ? { jid: normalizedJid } : {}),
      ...(validatedAltJids !== undefined ? { altJids: validatedAltJids } : {}),
      ...(input.type !== undefined ? { type: input.type } : {}),
      ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
      ...(input.allowlisted !== undefined ? { allowlisted: input.allowlisted } : {}),
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'alias_updated',
      actorType: 'owner',
      actorId: 'owner',
      accountId: updated.accountId,
      aliasId: updated.id,
      metadata: {
        alias: updated.alias,
        type: updated.type,
        allowlisted: updated.allowlisted,
        altJidCount: updated.altJids?.length ?? 0,
      },
    });

    return updated;
  }

  public ownerRemoveAlias(input: {
    readonly aliasId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly removed: true; readonly aliasId: string } {
    this.stepUp.verifyOperationStepUp({
      operation: 'alias:remove',
      params: { aliasId: input.aliasId },
      stepUp: input.stepUp,
    });

    const existing = this.store.aliases.getById(input.aliasId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Alias '${input.aliasId}' not found`);
    }

    this.store.aliases.remove(input.aliasId);
    this.store.audit.append({
      severity: 'info',
      eventType: 'alias_removed',
      actorType: 'owner',
      actorId: 'owner',
      accountId: existing.accountId,
      aliasId: existing.id,
      metadata: { alias: existing.alias },
    });

    return { removed: true, aliasId: input.aliasId };
  }

  public ownerListAliases(accountId: string): Alias[] {
    const account = this.store.accounts.getById(accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }
    return this.store.aliases.listByAccount(accountId);
  }

  public ownerSetPolicy(input: {
    readonly accountId: string;
    readonly aliasId?: string | null;
    readonly profiles: readonly PolicyProfile[];
    readonly approvalDefault?: MandateApprovalMode;
    readonly quotas?: PolicyQuotas;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): PolicyRecord {
    const canonicalParams = {
      accountId: input.accountId,
      aliasId: input.aliasId ?? null,
      profiles: [...input.profiles],
      approvalDefault: input.approvalDefault ?? 'required',
      quotas: input.quotas ?? {},
    };

    this.stepUp.verifyOperationStepUp({
      operation: 'policy:set',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const record = this.store.policies.upsert({
      accountId: input.accountId,
      aliasId: input.aliasId ?? null,
      profiles: input.profiles,
      approvalDefault: input.approvalDefault ?? 'required',
      quotas: input.quotas ?? {},
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'policy_updated',
      actorType: 'owner',
      actorId: 'owner',
      accountId: record.accountId,
      aliasId: record.aliasId,
      metadata: { profiles: record.profiles, approvalDefault: record.approvalDefault },
    });

    return record;
  }

  public ownerGetPolicy(accountId: string): {
    readonly accountId: string;
    readonly accountPolicy: PolicyRecord | null;
    readonly policies: PolicyRecord[];
  } {
    const account = this.store.accounts.getById(accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }
    return {
      accountId,
      accountPolicy: this.store.policies.getAccountPolicy(accountId),
      policies: this.store.policies.listByAccount(accountId),
    };
  }

  public ownerCreateMandateWithPolicy(input: {
    readonly accountId: string;
    readonly tokenIds: readonly string[];
    readonly aliasIds: readonly string[];
    readonly actions: readonly MandateAction[];
    readonly budgetTotal: number;
    readonly expiresAt: string;
    readonly approvalMode?: MandateApprovalMode;
    readonly rateLimit?: MandateRateLimit | null;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OwnerMandateMutationResponse & { readonly warnings: readonly PersonalAccountWarningCode[] } {
    const approvalMode = input.approvalMode ?? 'required';
    const canonicalParams: Record<string, unknown> = {
      accountId: input.accountId,
      tokenIds: [...input.tokenIds],
      aliasIds: [...input.aliasIds],
      actions: [...input.actions],
      budgetTotal: input.budgetTotal,
      expiresAt: input.expiresAt,
      approvalMode,
    };
    if (input.rateLimit !== undefined) {
      canonicalParams.rateLimit = input.rateLimit;
    }
    if (input.allowMultiAliasPersonal !== undefined) {
      canonicalParams.allowMultiAliasPersonal = input.allowMultiAliasPersonal;
    }
    if (input.allowUnthrottledPersonal !== undefined) {
      canonicalParams.allowUnthrottledPersonal = input.allowUnthrottledPersonal;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'mandate:create',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }

    const prepared = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: account.role,
      aliasIds: input.aliasIds,
      approvalMode,
      expiresAt: input.expiresAt,
      ...(input.rateLimit !== undefined ? { rateLimit: input.rateLimit } : {}),
      ...(input.allowMultiAliasPersonal !== undefined
        ? { allowMultiAliasPersonal: input.allowMultiAliasPersonal }
        : {}),
      ...(input.allowUnthrottledPersonal !== undefined
        ? { allowUnthrottledPersonal: input.allowUnthrottledPersonal }
        : {}),
    });

    for (const aliasId of prepared.aliasIds) {
      const alias = this.store.aliases.getById(aliasId);
      if (alias?.accountId !== account.id) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Alias '${aliasId}' does not exist on account '${account.id}'`,
        );
      }
      assertNotSelfChatJids(
        [alias.jid, ...(alias.altJids ?? [])],
        { pnJid: account.pnJid, lidJid: account.lidJid },
        'mandate target alias',
      );
    }

    const mandate = this.store.mandates.create({
      accountId: input.accountId,
      tokenIds: input.tokenIds,
      aliasIds: prepared.aliasIds,
      actions: input.actions,
      budgetTotal: input.budgetTotal,
      expiresAt: prepared.expiresAt,
      approvalMode: prepared.approvalMode,
      ...(prepared.rateLimit !== undefined ? { rateLimit: prepared.rateLimit } : {}),
    });

    this.store.audit.append({
      severity: prepared.warnings.length > 0 ? 'warn' : 'info',
      eventType: 'mandate_created',
      actorType: 'owner',
      actorId: 'owner',
      accountId: mandate.accountId,
      mandateId: mandate.id,
      metadata: {
        version: mandate.version,
        accountRole: prepared.accountRole,
        budgetTotal: mandate.budgetTotal,
        approvalMode: mandate.approvalMode,
        expiresAt: mandate.expiresAt,
        rateLimit: mandate.rateLimit ?? null,
        defaultRateLimitApplied: prepared.defaultRateLimitApplied,
        overridesUsed: prepared.overridesUsed,
        warnings: [...prepared.warnings],
      },
    });

    return {
      mandate: this.enrichMandateLifecycle(mandate),
      warnings: [...prepared.warnings],
    };
  }

  public ownerCreateMandate(input: {
    readonly accountId: string;
    readonly tokenIds: readonly string[];
    readonly aliasIds: readonly string[];
    readonly actions: readonly MandateAction[];
    readonly budgetTotal: number;
    readonly expiresAt: string;
    readonly approvalMode?: MandateApprovalMode;
    readonly rateLimit?: MandateRateLimit | null;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Mandate {
    return this.ownerCreateMandateWithPolicy(input).mandate;
  }

  public ownerRenewMandateWithPolicy(input: {
    readonly previousMandateId: string;
    readonly tokenIds?: readonly string[];
    readonly aliasIds?: readonly string[];
    readonly actions?: readonly MandateAction[];
    readonly budgetTotal?: number;
    readonly expiresAt: string;
    readonly approvalMode?: MandateApprovalMode;
    readonly rateLimit?: MandateRateLimit | null;
    readonly clearRateLimit?: boolean;
    readonly revokePrevious?: boolean;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OwnerMandateMutationResponse & { readonly warnings: readonly PersonalAccountWarningCode[] } {
    const canonicalParams: Record<string, unknown> = {
      previousMandateId: input.previousMandateId,
      expiresAt: input.expiresAt,
    };
    if (input.tokenIds !== undefined) {
      canonicalParams.tokenIds = [...input.tokenIds];
    }
    if (input.aliasIds !== undefined) {
      canonicalParams.aliasIds = [...input.aliasIds];
    }
    if (input.actions !== undefined) {
      canonicalParams.actions = [...input.actions];
    }
    if (input.budgetTotal !== undefined) {
      canonicalParams.budgetTotal = input.budgetTotal;
    }
    if (input.approvalMode !== undefined) {
      canonicalParams.approvalMode = input.approvalMode;
    }
    if (input.rateLimit !== undefined) {
      canonicalParams.rateLimit = input.rateLimit;
    }
    if (input.clearRateLimit !== undefined) {
      canonicalParams.clearRateLimit = input.clearRateLimit;
    }
    if (input.revokePrevious !== undefined) {
      canonicalParams.revokePrevious = input.revokePrevious;
    }
    if (input.allowMultiAliasPersonal !== undefined) {
      canonicalParams.allowMultiAliasPersonal = input.allowMultiAliasPersonal;
    }
    if (input.allowUnthrottledPersonal !== undefined) {
      canonicalParams.allowUnthrottledPersonal = input.allowUnthrottledPersonal;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'mandate:renew',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    if (input.clearRateLimit === true && input.rateLimit !== undefined) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot specify both rateLimit and clearRateLimit when renewing a mandate',
        { fields: ['rateLimit', 'clearRateLimit'] },
      );
    }

    const previous = this.store.mandates.getById(input.previousMandateId);
    if (previous === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Mandate '${input.previousMandateId}' not found`);
    }
    const account = this.store.accounts.getById(previous.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${previous.accountId}' not found`);
    }

    const effectiveAliasIds = input.aliasIds ?? previous.aliasIds;
    const effectiveApprovalMode = input.approvalMode ?? previous.approvalMode;
    const previousRateLimit = previous.rateLimit ?? null;

    const prepared = prepareMandateMutationPolicy({
      operation: 'renew',
      accountRole: account.role,
      aliasIds: effectiveAliasIds,
      approvalMode: effectiveApprovalMode,
      expiresAt: input.expiresAt,
      ...(input.rateLimit !== undefined ? { rateLimit: input.rateLimit } : {}),
      ...(input.clearRateLimit !== undefined ? { clearRateLimit: input.clearRateLimit } : {}),
      previousRateLimit,
      ...(input.allowMultiAliasPersonal !== undefined
        ? { allowMultiAliasPersonal: input.allowMultiAliasPersonal }
        : {}),
      ...(input.allowUnthrottledPersonal !== undefined
        ? { allowUnthrottledPersonal: input.allowUnthrottledPersonal }
        : {}),
    });

    if (input.aliasIds !== undefined) {
      for (const aliasId of prepared.aliasIds) {
        const alias = this.store.aliases.getById(aliasId);
        if (alias?.accountId !== account.id) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Alias '${aliasId}' does not exist on account '${account.id}'`,
          );
        }
        assertNotSelfChatJids(
          [alias.jid, ...(alias.altJids ?? [])],
          { pnJid: account.pnJid, lidJid: account.lidJid },
          'mandate target alias',
        );
      }
    }

    const mandate = this.store.mandates.renew({
      previousMandateId: input.previousMandateId,
      ...(input.tokenIds !== undefined ? { tokenIds: input.tokenIds } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: prepared.aliasIds } : {}),
      ...(input.actions !== undefined ? { actions: input.actions } : {}),
      ...(input.budgetTotal !== undefined ? { budgetTotal: input.budgetTotal } : {}),
      expiresAt: prepared.expiresAt,
      ...(input.approvalMode !== undefined ? { approvalMode: prepared.approvalMode } : {}),
      ...(prepared.clearRateLimit
        ? { clearRateLimit: true }
        : prepared.rateLimit !== undefined && prepared.rateLimit !== null
          ? { rateLimit: prepared.rateLimit }
          : {}),
      ...(input.revokePrevious !== undefined ? { revokePrevious: input.revokePrevious } : {}),
    });

    this.store.audit.append({
      severity: prepared.warnings.length > 0 ? 'warn' : 'info',
      eventType: 'mandate_renewed',
      actorType: 'owner',
      actorId: 'owner',
      accountId: mandate.accountId,
      mandateId: mandate.id,
      metadata: {
        previousMandateId: input.previousMandateId,
        version: mandate.version,
        accountRole: prepared.accountRole,
        budgetTotal: mandate.budgetTotal,
        approvalMode: mandate.approvalMode,
        rateLimit: mandate.rateLimit ?? null,
        defaultRateLimitApplied: prepared.defaultRateLimitApplied,
        overridesUsed: prepared.overridesUsed,
        warnings: [...prepared.warnings],
      },
    });

    return {
      mandate: this.enrichMandateLifecycle(mandate),
      warnings: [...prepared.warnings],
    };
  }

  public ownerRenewMandate(input: {
    readonly previousMandateId: string;
    readonly tokenIds?: readonly string[];
    readonly aliasIds?: readonly string[];
    readonly actions?: readonly MandateAction[];
    readonly budgetTotal?: number;
    readonly expiresAt: string;
    readonly approvalMode?: MandateApprovalMode;
    readonly rateLimit?: MandateRateLimit | null;
    readonly clearRateLimit?: boolean;
    readonly revokePrevious?: boolean;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Mandate {
    return this.ownerRenewMandateWithPolicy(input).mandate;
  }

  public ownerRevokeMandate(mandateId: string): Mandate {
    const revoked = this.store.mandates.revoke(mandateId);
    this.store.audit.append({
      severity: 'warn',
      eventType: 'mandate_revoked',
      actorType: 'owner',
      actorId: 'owner',
      accountId: revoked.accountId,
      mandateId: revoked.id,
      metadata: { version: revoked.version },
    });
    return this.enrichMandateLifecycle(revoked);
  }

  public ownerListMandates(
    accountId: string,
    options?:
      | boolean
      | {
          readonly includeInactive?: boolean;
          readonly expiringWithinDays?: number;
        },
  ): Mandate[] {
    const account = this.store.accounts.getById(accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }
    const resolved =
      typeof options === 'boolean' ? { includeInactive: options } : (options ?? {});
    const nowMs = Date.now();
    return this.store.mandates
      .listByAccount(accountId, {
        includeInactive: resolved.includeInactive ?? true,
        ...(resolved.expiringWithinDays !== undefined
          ? { expiringWithinDays: resolved.expiringWithinDays }
          : {}),
        now: new Date(nowMs).toISOString(),
      })
      .map((m) => this.enrichMandateLifecycle(m, nowMs));
  }

  public ownerIssueToken(input: {
    readonly name: string;
    readonly accountIds: readonly string[];
    readonly scopes: readonly TokenScope[];
    readonly expiresAt?: string | null;
    readonly readAliasIds?: readonly string[] | null;
    readonly identityAliasIds?: readonly string[] | null;
    readonly replacesTokenId?: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly token: string; readonly record: RedactedTokenView } {
    const grants = validateTokenAliasGrants(input.readAliasIds, input.identityAliasIds);
    const canonicalParams: Record<string, unknown> = {
      name: input.name,
      accountIds: [...input.accountIds],
      scopes: [...input.scopes],
      expiresAt: input.expiresAt ?? null,
    };
    if (input.readAliasIds !== undefined) {
      canonicalParams.readAliasIds =
        grants.readAliasIds !== null ? [...grants.readAliasIds] : null;
    }
    if (input.identityAliasIds !== undefined) {
      canonicalParams.identityAliasIds =
        grants.identityAliasIds !== null ? [...grants.identityAliasIds] : null;
    }
    if (input.replacesTokenId !== undefined) {
      canonicalParams.replacesTokenId = input.replacesTokenId;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'token:issue',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    if (input.replacesTokenId !== undefined) {
      const replaced = this.store.tokens.getById(input.replacesTokenId);
      if (replaced === null) {
        throw new GatewayError(
          'ERR_NOT_FOUND',
          `Replaced token '${input.replacesTokenId}' not found`,
          { field: 'replacesTokenId' },
        );
      }
    }

    const generated = generateCapabilityToken();
    let created = this.store.tokens.create({
      name: input.name,
      tokenHash: generated.tokenHash,
      scopes: input.scopes,
      accountIds: input.accountIds,
      ...(input.readAliasIds !== undefined ? { readAliasIds: grants.readAliasIds } : {}),
      ...(input.identityAliasIds !== undefined
        ? { identityAliasIds: grants.identityAliasIds }
        : {}),
      ...(input.replacesTokenId !== undefined ? { replacesTokenId: input.replacesTokenId } : {}),
      expiresAt: input.expiresAt ?? null,
    });

    // Enforce fail-closed policy-guard taint rule (covers `read`, `mandates:read`, `media:download`).
    if (shouldTaintOnIssuance(created.scopes) && !created.tainted) {
      created = this.store.tokens.markTainted(created.id);
    }

    this.store.audit.append({
      severity: 'info',
      eventType: 'token_issued',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        tokenId: created.id,
        name: created.name,
        scopes: created.scopes,
        accountIds: created.accountIds,
        readAliasIds: created.readAliasIds,
        identityAliasIds: created.identityAliasIds,
        principalId: created.principalId,
        ...(input.replacesTokenId !== undefined ? { replacesTokenId: input.replacesTokenId } : {}),
        tainted: created.tainted,
      },
    });

    return {
      token: generated.plaintextToken,
      record: toRedactedTokenView(created),
    };
  }

  public ownerListTokens(): RedactedTokenView[] {
    return this.store.tokens.list().map(toRedactedTokenView);
  }

  public ownerRevokeToken(tokenId: string): RedactedTokenView {
    const revoked = this.store.tokens.revoke(tokenId);
    this.store.audit.append({
      severity: 'warn',
      eventType: 'token_revoked',
      actorType: 'owner',
      actorId: 'owner',
      metadata: { tokenId: revoked.id, name: revoked.name },
    });
    return toRedactedTokenView(revoked);
  }

  public ownerListOutbox(options?: {
    readonly accountId?: string;
    readonly status?: OutboxStatus;
    readonly limit?: number;
  }): OutboxStatusView[] {
    return this.store.outbox.list(options).map(toOutboxStatusView);
  }

  public ownerApproveOutbox(input: {
    readonly outboxId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OutboxStatusView {
    this.stepUp.verifyOperationStepUp({
      operation: 'outbox:approve',
      params: { outboxId: input.outboxId },
      stepUp: input.stepUp,
    });

    const updated = this.store.outbox.approve(input.outboxId, {
      reevaluate: (row) => this.reevaluateOutboxRow('approve', row),
    });

    this.store.audit.append({
      severity: updated.status === 'cancelled' ? 'warn' : 'info',
      eventType:
        updated.status === 'cancelled' ? 'outbox_cancelled_policy_reeval' : 'outbox_approved',
      actorType: 'owner',
      actorId: 'owner',
      accountId: updated.accountId,
      aliasId: updated.aliasId,
      outboxId: updated.id,
      mandateId: updated.mandateId,
      metadata: {
        status: updated.status,
        ...(updated.cancelReason !== undefined ? { cancelReason: updated.cancelReason } : {}),
        ...(updated.errorCode !== undefined ? { errorCode: updated.errorCode } : {}),
      },
    });

    if (updated.status === 'queued') {
      this.triggerOutboxDispatch();
    }

    return toOutboxStatusView(updated);
  }

  public ownerRejectOutbox(outboxId: string): OutboxStatusView {
    const rejected = this.store.outbox.reject(outboxId);
    this.store.audit.append({
      severity: 'info',
      eventType: 'outbox_rejected',
      actorType: 'owner',
      actorId: 'owner',
      accountId: rejected.accountId,
      aliasId: rejected.aliasId,
      outboxId: rejected.id,
      mandateId: rejected.mandateId,
      metadata: { cancelReason: rejected.cancelReason ?? 'owner_rejected' },
    });
    return toOutboxStatusView(rejected);
  }

  public ownerResolveOutbox(input: {
    readonly outboxId: string;
    readonly status: 'delivered' | 'failed';
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OutboxStatusView {
    this.stepUp.verifyOperationStepUp({
      operation: 'outbox:resolve',
      params: { outboxId: input.outboxId, status: input.status },
      stepUp: input.stepUp,
    });

    const { item } = this.store.outbox.resolveUncertain(input.outboxId, input.status, {
      actorId: 'owner',
    });
    return toOutboxStatusView(item);
  }

  public ownerStageMedia(input: {
    readonly accountId: string;
    readonly mimeType: string;
    readonly fileName: string;
    readonly contentBase64: string;
    readonly tokenId?: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): WaMediaStageOutput {
    // Validate media bytes + MIME allowlist + 64 MiB owner cap BEFORE step-up hash check.
    const validated = decodeAndValidateBase64Media({
      contentBase64: input.contentBase64,
      declaredMimeType: input.mimeType,
      actor: 'owner',
    });

    this.stepUp.verifyOperationStepUp({
      operation: 'media:stage',
      params: {
        accountId: input.accountId,
        mimeType: validated.mimeType,
        fileName: input.fileName,
        sha256: validated.sha256,
      },
      stepUp: input.stepUp,
    });

    assertNoOutboundSecrets({ fileName: input.fileName });

    const staged = this.store.mediaBlobs.stage({
      tokenId: input.tokenId ?? 'owner',
      accountId: input.accountId,
      mimeType: validated.mimeType,
      fileName: input.fileName,
      bytes: validated.bytes,
      skipQuotaCheck: true,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'owner_media_staged',
      actorType: 'owner',
      actorId: 'owner',
      accountId: staged.accountId,
      payloadHash: staged.sha256,
      metadata: {
        mediaRef: staged.mediaRef,
        mimeType: staged.mimeType,
        sizeBytes: staged.sizeBytes,
      },
    });

    return {
      mediaRef: staged.mediaRef,
      mimeType: staged.mimeType,
      sha256: staged.sha256,
      sizeBytes: staged.sizeBytes,
      fileName: staged.fileName,
      expiresAt: staged.expiresAt,
    };
  }

  public ownerListAudit(options?: {
    readonly accountId?: string;
    readonly eventType?: string;
    readonly severity?: AuditSeverity;
    readonly afterSeq?: number;
    readonly limit?: number;
  }): AuditEventRecord[] {
    return this.store.audit.list(options);
  }

  public ownerExportAudit(afterSeq = 0): AuditEventRecord[] {
    return this.store.audit.exportAll(afterSeq);
  }

  public ownerBackup(input: {
    readonly filename: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): BackupResult {
    // Reject path traversal / absolute paths immediately with ERR_VALIDATION.
    const safeFilename = validateBackupFilename(input.filename);

    this.stepUp.verifyOperationStepUp({
      operation: 'backup:create',
      params: { filename: safeFilename },
      stepUp: input.stepUp,
    });

    const result = this.store.backupToDirectory(this.backupsDir, safeFilename);
    this.store.audit.append({
      severity: 'info',
      eventType: 'backup_created',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        filename: result.filename,
        sizeBytes: result.sizeBytes,
        integrityOk: result.integrityOk,
      },
    });
    return result;
  }

  // ==========================================================================
  // Broker Agent HTTP API v1 Operations (Task 6.2)
  // ==========================================================================

  public authenticateAgentBearer(presentedToken: string): TokenRecord {
    const hash = hashCapabilityToken(presentedToken);
    const record = this.store.tokens.getByHash(hash);
    verifyCapabilityToken(presentedToken, record);
    if (record === null) {
      throw new GatewayError('ERR_UNAUTHORIZED');
    }
    this.rateLimiter.consume(`agent:${record.id}`);
    return record;
  }

  public agentIntrospect(presentedToken: string): TokenIntrospectResponse {
    const hash = hashCapabilityToken(presentedToken);
    const record = this.store.tokens.getByHash(hash);
    const response = introspectCapabilityToken(presentedToken, record);
    this.rateLimiter.consume(`agent:${response.tokenId}`);
    return response;
  }

  public agentListAccounts(token: TokenRecord): WaAccountsListOutput {
    authorizeAgentToolCall({ token, toolName: 'wa_accounts_list' });
    const scopedSet = new Set(token.accountIds);
    const accounts = this.store.accounts
      .list()
      .filter((a) => scopedSet.has(a.id))
      .map(toAgentAccountSummary);
    return {
      accounts,
      gatewayCapabilities: [...GATEWAY_CAPABILITIES],
      readAliasIds: token.readAliasIds !== null ? [...token.readAliasIds] : null,
      identityAliasIds: token.identityAliasIds !== null ? [...token.identityAliasIds] : null,
    };
  }

  public agentListAliases(token: TokenRecord, accountId: string): WaAliasesListOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_aliases_list', accountId, account });
    const accountAliases = this.store.aliases.listByAccount(accountId);
    const authorizedAliasIds = resolveAuthorizedReadAliases(
      token,
      accountId,
      accountAliases.map((a) => a.id),
    );
    const filtered =
      authorizedAliasIds === null
        ? accountAliases
        : accountAliases.filter((a) => authorizedAliasIds.includes(a.id));
    return { accountId, aliases: filtered.map(toAgentAlias) };
  }

  public agentListMessages(
    token: TokenRecord,
    input: WaMessagesListInput,
  ): WaMessagesListOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_messages_list',
      accountId: input.accountId,
      account,
    });

    const requestedAliasIds = resolveRequestedAliasFilter(input);
    // Validate every requested alias against token.readAliasIds BEFORE querying aliases or messages!
    if (requestedAliasIds !== undefined) {
      assertAliasesReadable(token, requestedAliasIds);
    }

    let effectiveAllowedAliasIds: readonly string[] | null = null;
    if (token.readAliasIds !== null) {
      const accountAliases = this.store.aliases.listByAccount(input.accountId);
      effectiveAllowedAliasIds = resolveAuthorizedReadAliases(
        token,
        input.accountId,
        accountAliases.map((a) => a.id),
      );
      if (effectiveAllowedAliasIds !== null) {
        if (requestedAliasIds !== undefined) {
          const allowedSet = new Set(effectiveAllowedAliasIds);
          for (const id of requestedAliasIds) {
            if (!allowedSet.has(id)) {
              throw createOracleFreeForbiddenError();
            }
          }
        }
        if (effectiveAllowedAliasIds.length === 0) {
          if (input.cursor !== undefined) {
            decodeMessageCursor(input.cursor, input.accountId);
          }
          if (shouldTaintOnToolCall('wa_messages_list') && !token.tainted) {
            this.store.tokens.markTainted(token.id);
          }
          return {
            accountId: input.accountId,
            messages: [],
            nextCursor: input.cursor ?? null,
            cursorExpired: false,
          };
        }
      }
    }

    if (shouldTaintOnToolCall('wa_messages_list') && !token.tainted) {
      this.store.tokens.markTainted(token.id);
    }

    const result = this.store.messages.list({
      accountId: input.accountId,
      ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
      ...(effectiveAllowedAliasIds !== null ? { allowedAliasIds: effectiveAllowedAliasIds } : {}),
      ...(input.cursor !== undefined ? { cursor: input.cursor } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
    });

    return {
      accountId: input.accountId,
      messages: this.projectAgentMessages(token, input.accountId, result.messages),
      nextCursor: result.nextCursor,
      cursorExpired: result.cursorExpired,
    };
  }

  public async agentWaitMessages(
    token: TokenRecord,
    input: WaMessagesWaitInput,
    signal?: AbortSignal,
  ): Promise<WaMessagesWaitOutput> {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_messages_wait',
      accountId: input.accountId,
      account,
    });

    const requestedAliasIds = resolveRequestedAliasFilter(input);
    // Validate every requested alias against token.readAliasIds BEFORE querying aliases or messages!
    if (requestedAliasIds !== undefined) {
      assertAliasesReadable(token, requestedAliasIds);
    }

    let effectiveAllowedAliasIds: readonly string[] | null = null;
    if (token.readAliasIds !== null) {
      const accountAliases = this.store.aliases.listByAccount(input.accountId);
      effectiveAllowedAliasIds = resolveAuthorizedReadAliases(
        token,
        input.accountId,
        accountAliases.map((a) => a.id),
      );
      if (effectiveAllowedAliasIds !== null) {
        if (requestedAliasIds !== undefined) {
          const allowedSet = new Set(effectiveAllowedAliasIds);
          for (const id of requestedAliasIds) {
            if (!allowedSet.has(id)) {
              throw createOracleFreeForbiddenError();
            }
          }
        }
        if (effectiveAllowedAliasIds.length === 0) {
          if (input.cursor !== undefined) {
            decodeMessageCursor(input.cursor, input.accountId);
          }
          return {
            accountId: input.accountId,
            messages: [],
            cursor: input.cursor ?? null,
            timedOut: false,
            cursorExpired: false,
          };
        }
      }
    }

    const result = await this.store.waitBus.waitForMessages({
      tokenId: token.id,
      accountId: input.accountId,
      ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
      ...(effectiveAllowedAliasIds !== null ? { allowedAliasIds: effectiveAllowedAliasIds } : {}),
      ...(input.cursor !== undefined ? { cursor: input.cursor } : {}),
      ...(input.timeoutSeconds !== undefined ? { timeoutMs: input.timeoutSeconds * 1000 } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
      ...(signal !== undefined ? { signal } : {}),
    });

    const emptyWaitTimeout = result.timedOut && result.messages.length === 0;
    if (shouldTaintOnToolCall('wa_messages_wait', { emptyWaitTimeout }) && !token.tainted) {
      this.store.tokens.markTainted(token.id);
    }

    return {
      accountId: result.accountId,
      messages: this.projectAgentMessages(token, result.accountId, result.messages),
      cursor: result.cursor,
      timedOut: result.timedOut,
      cursorExpired: result.cursorExpired,
    };
  }

  public agentSendText(token: TokenRecord, input: WaSendTextInput): WaSendTextOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_send_text', accountId: input.accountId, account });

    const principalId = resolveTokenPrincipalId(token);
    const idemCheck = this.store.idempotency.check<WaSendTextOutput>({
      principalId,
      accountId: input.accountId,
      aliasId: input.aliasId,
      toolName: 'wa_send_text',
      idempotencyKey: input.idempotencyKey,
      payload: input,
    });
    if (idemCheck.status === 'replay' && idemCheck.record !== undefined) {
      return this.enrichSendResponseWithMessageId(
        idemCheck.record.response,
        idemCheck.record.outboxId,
        true,
      );
    }

    this.checkOutboundSecretsWithAudit({
      tokenId: token.id,
      accountId: input.accountId,
      aliasId: input.aliasId,
      fields: { text: input.text },
    });

    const alias = this.store.aliases.getById(input.aliasId);
    const policy = this.store.policies.getEffectivePolicy(input.accountId, alias?.id ?? null);
    this.enforceSendPolicyRateQuota(token.id, input.accountId, policy);

    const mandates = this.store.mandates.listByAccount(input.accountId);
    const nowMs = Date.now();
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:text',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
      getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
    });

    const executed = this.store.idempotency.execute<WaSendTextOutput>({
      principalId,
      accountId: input.accountId,
      aliasId: input.aliasId,
      tokenId: token.id,
      toolName: 'wa_send_text',
      idempotencyKey: input.idempotencyKey,
      payload: input,
      create: () => {
        const outbox = this.store.outbox.create({
          accountId: input.accountId,
          aliasId: input.aliasId,
          tokenId: token.id,
          mandateId: decision.mandateId,
          action: 'send:text',
          initialStatus: decision.initialStatus,
          idempotencyKey: input.idempotencyKey,
          payload: {
            action: 'send:text',
            text: input.text,
            ...(input.quotedMessageId !== undefined
              ? { quotedMessageId: input.quotedMessageId }
              : {}),
          },
          ...(decision.approvalReason !== undefined
            ? { approvalReason: decision.approvalReason }
            : {}),
        });

        const response: WaSendTextOutput = {
          outboxId: outbox.id,
          status: outbox.status,
          ...(outbox.messageId !== null ? { messageId: outbox.messageId } : {}),
          ...(outbox.approvalReason !== undefined ? { approvalReason: outbox.approvalReason } : {}),
          replayed: false,
        };
        return { response, outboxId: outbox.id };
      },
    });

    if (!executed.replayed) {
      this.store.audit.append({
        severity: 'info',
        eventType: 'outbox_created',
        actorType: 'agent',
        actorId: token.id,
        accountId: input.accountId,
        aliasId: input.aliasId,
        outboxId: executed.response.outboxId,
        mandateId: decision.mandateId,
        metadata: {
          action: 'send:text',
          status: executed.response.status,
          ...(executed.response.approvalReason !== undefined
            ? { approvalReason: executed.response.approvalReason }
            : {}),
        },
      });
      if (executed.response.status === 'queued') {
        this.triggerOutboxDispatch();
      }
    }

    return this.enrichSendResponseWithMessageId(
      executed.response,
      executed.record.outboxId,
      executed.replayed,
    );
  }

  public agentSendMedia(token: TokenRecord, input: WaSendMediaInput): WaSendMediaOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_send_media',
      accountId: input.accountId,
      account,
    });

    const principalId = resolveTokenPrincipalId(token);
    const idemCheck = this.store.idempotency.check<WaSendMediaOutput>({
      principalId,
      accountId: input.accountId,
      aliasId: input.aliasId,
      toolName: 'wa_send_media',
      idempotencyKey: input.idempotencyKey,
      payload: input,
    });
    if (idemCheck.status === 'replay' && idemCheck.record !== undefined) {
      return this.enrichSendResponseWithMessageId(
        idemCheck.record.response,
        idemCheck.record.outboxId,
        true,
      );
    }

    // Resolve mediaRef strictly bound to (tokenId, accountId) or owner origin for this account.
    let mediaRefRecord;
    try {
      mediaRefRecord = this.store.mediaBlobs.getScopedRef(input.mediaRef, {
        tokenId: token.id,
        accountId: input.accountId,
      });
    } catch {
      mediaRefRecord = this.store.mediaBlobs.getScopedRef(input.mediaRef, {
        tokenId: 'owner',
        accountId: input.accountId,
      });
    }

    this.checkOutboundSecretsWithAudit({
      tokenId: token.id,
      accountId: input.accountId,
      aliasId: input.aliasId,
      fields: {
        ...(input.caption !== undefined ? { caption: input.caption } : {}),
        fileName: mediaRefRecord.fileName,
      },
    });

    const alias = this.store.aliases.getById(input.aliasId);
    const policy = this.store.policies.getEffectivePolicy(input.accountId, alias?.id ?? null);
    this.enforceSendPolicyRateQuota(token.id, input.accountId, policy);

    const mandates = this.store.mandates.listByAccount(input.accountId);
    const nowMs = Date.now();
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:media',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
      getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
    });

    const executed = this.store.idempotency.execute<WaSendMediaOutput>({
      principalId,
      accountId: input.accountId,
      aliasId: input.aliasId,
      tokenId: token.id,
      toolName: 'wa_send_media',
      idempotencyKey: input.idempotencyKey,
      payload: input,
      create: () => {
        const outbox = this.store.outbox.create({
          accountId: input.accountId,
          aliasId: input.aliasId,
          tokenId: token.id,
          mandateId: decision.mandateId,
          action: 'send:media',
          initialStatus: decision.initialStatus,
          idempotencyKey: input.idempotencyKey,
          payload: {
            action: 'send:media',
            mediaRef: mediaRefRecord.mediaRef,
            mediaSha256: mediaRefRecord.sha256,
            mimeType: mediaRefRecord.mimeType,
            fileName: mediaRefRecord.fileName,
            ...(input.caption !== undefined ? { caption: input.caption } : {}),
          },
          ...(decision.approvalReason !== undefined
            ? { approvalReason: decision.approvalReason }
            : {}),
        });

        const response: WaSendMediaOutput = {
          outboxId: outbox.id,
          status: outbox.status,
          ...(outbox.messageId !== null ? { messageId: outbox.messageId } : {}),
          ...(outbox.approvalReason !== undefined ? { approvalReason: outbox.approvalReason } : {}),
          replayed: false,
        };
        return { response, outboxId: outbox.id };
      },
    });

    if (!executed.replayed) {
      this.store.audit.append({
        severity: 'info',
        eventType: 'outbox_created',
        actorType: 'agent',
        actorId: token.id,
        accountId: input.accountId,
        aliasId: input.aliasId,
        outboxId: executed.response.outboxId,
        mandateId: decision.mandateId,
        payloadHash: mediaRefRecord.sha256,
        metadata: {
          action: 'send:media',
          mediaRef: mediaRefRecord.mediaRef,
          mimeType: mediaRefRecord.mimeType,
          status: executed.response.status,
        },
      });
      if (executed.response.status === 'queued') {
        this.triggerOutboxDispatch();
      }
    }

    return this.enrichSendResponseWithMessageId(
      executed.response,
      executed.record.outboxId,
      executed.replayed,
    );
  }

  public agentSendMenuReply(token: TokenRecord, input: WaMenuReplyInput): WaMenuReplyOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_menu_reply',
      accountId: input.accountId,
      account,
    });

    const principalId = resolveTokenPrincipalId(token);
    const idemCheck = this.store.idempotency.check<WaMenuReplyOutput>({
      principalId,
      accountId: input.accountId,
      aliasId: input.aliasId,
      toolName: 'wa_menu_reply',
      idempotencyKey: input.idempotencyKey,
      payload: input,
    });
    if (idemCheck.status === 'replay' && idemCheck.record !== undefined) {
      return this.enrichSendResponseWithMessageId(
        idemCheck.record.response,
        idemCheck.record.outboxId,
        true,
      );
    }

    if (input.selectedText !== undefined) {
      this.checkOutboundSecretsWithAudit({
        tokenId: token.id,
        accountId: input.accountId,
        aliasId: input.aliasId,
        fields: { text: input.selectedText },
      });
    }

    const alias = this.store.aliases.getById(input.aliasId);
    const policy = this.store.policies.getEffectivePolicy(input.accountId, alias?.id ?? null);
    this.enforceSendPolicyRateQuota(token.id, input.accountId, policy);

    const mandates = this.store.mandates.listByAccount(input.accountId);
    const nowMs = Date.now();
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:menu',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
      getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
    });

    const executed = this.store.idempotency.execute<WaMenuReplyOutput>({
      principalId,
      accountId: input.accountId,
      aliasId: input.aliasId,
      tokenId: token.id,
      toolName: 'wa_menu_reply',
      idempotencyKey: input.idempotencyKey,
      payload: input,
      create: () => {
        const outbox = this.store.outbox.create({
          accountId: input.accountId,
          aliasId: input.aliasId,
          tokenId: token.id,
          mandateId: decision.mandateId,
          action: 'send:menu',
          initialStatus: decision.initialStatus,
          idempotencyKey: input.idempotencyKey,
          payload: {
            action: 'send:menu',
            targetMessageId: input.targetMessageId,
            selectedOptionId: input.selectedOptionId,
            ...(input.selectedText !== undefined ? { selectedText: input.selectedText } : {}),
          },
          ...(decision.approvalReason !== undefined
            ? { approvalReason: decision.approvalReason }
            : {}),
        });

        const response: WaMenuReplyOutput = {
          outboxId: outbox.id,
          status: outbox.status,
          ...(outbox.messageId !== null ? { messageId: outbox.messageId } : {}),
          ...(outbox.approvalReason !== undefined ? { approvalReason: outbox.approvalReason } : {}),
          replayed: false,
        };
        return { response, outboxId: outbox.id };
      },
    });

    if (!executed.replayed) {
      this.store.audit.append({
        severity: 'info',
        eventType: 'outbox_created',
        actorType: 'agent',
        actorId: token.id,
        accountId: input.accountId,
        aliasId: input.aliasId,
        outboxId: executed.response.outboxId,
        mandateId: decision.mandateId,
        metadata: {
          action: 'send:menu',
          status: executed.response.status,
        },
      });
      if (executed.response.status === 'queued') {
        this.triggerOutboxDispatch();
      }
    }

    return this.enrichSendResponseWithMessageId(
      executed.response,
      executed.record.outboxId,
      executed.replayed,
    );
  }

  public agentGetOutboxStatus(
    token: TokenRecord,
    accountId: string,
    outboxId: string,
  ): WaOutboxStatusOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_outbox_status', accountId, account });
    const item = this.store.outbox.getById(outboxId, accountId);
    if (item === null) {
      assertOutboxItemAccessible(token, null);
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }
    const ownerToken = this.store.tokens.getById(item.tokenId);
    const ownerPrincipalId =
      ownerToken !== null ? resolveTokenPrincipalId(ownerToken) : item.tokenId;
    assertOutboxItemAccessible(token, {
      ownerPrincipalId,
      aliasId: item.aliasId,
    });
    return { item: toOutboxStatusView(item) };
  }

  public agentCancelOutbox(
    token: TokenRecord,
    accountId: string,
    outboxId: string,
  ): WaOutboxCancelOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_outbox_cancel', accountId, account });
    const cancelled = this.store.outbox.cancel(outboxId, {
      accountId,
      cancelReason: 'agent_cancelled',
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'outbox_cancelled_agent',
      actorType: 'agent',
      actorId: token.id,
      accountId,
      aliasId: cancelled.aliasId,
      outboxId: cancelled.id,
      mandateId: cancelled.mandateId,
      metadata: { cancelReason: 'agent_cancelled' },
    });

    return {
      outboxId: cancelled.id,
      status: 'cancelled',
      cancelReason: cancelled.cancelReason ?? 'agent_cancelled',
    };
  }

  public agentListMandates(token: TokenRecord, accountId: string): WaMandatesListOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_mandates_list', accountId, account });
    const nowMs = Date.now();
    const mandates = this.store.mandates
      .listByAccount(accountId)
      .filter((m) => m.tokenIds.includes(token.id))
      .map((m) => this.enrichMandateLifecycle(m, nowMs));
    return { accountId, mandates };
  }

  public agentStageMedia(
    token: TokenRecord,
    input: {
      readonly accountId: string;
      readonly mimeType: string;
      readonly fileName: string;
      readonly contentBase64: string;
    },
  ): WaMediaStageOutput {
    const account = this.store.accounts.getById(input.accountId);
    const policy = this.store.policies.getAccountPolicy(input.accountId);
    const mandates = this.store.mandates.listByAccount(input.accountId);

    evaluateMediaStagePolicy({
      token,
      accountId: input.accountId,
      account,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
    });

    const validated = decodeAndValidateBase64Media({
      contentBase64: input.contentBase64,
      declaredMimeType: input.mimeType,
      actor: 'agent',
    });

    this.checkOutboundSecretsWithAudit({
      tokenId: token.id,
      accountId: input.accountId,
      aliasId: null,
      fields: { fileName: input.fileName },
    });

    const staged = this.store.mediaBlobs.stage({
      tokenId: token.id,
      accountId: input.accountId,
      mimeType: validated.mimeType,
      fileName: input.fileName,
      bytes: validated.bytes,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'agent_media_staged',
      actorType: 'agent',
      actorId: token.id,
      accountId: staged.accountId,
      payloadHash: staged.sha256,
      metadata: {
        mediaRef: staged.mediaRef,
        mimeType: staged.mimeType,
        sizeBytes: staged.sizeBytes,
      },
    });

    return {
      mediaRef: staged.mediaRef,
      mimeType: staged.mimeType,
      sha256: staged.sha256,
      sizeBytes: staged.sizeBytes,
      fileName: staged.fileName,
      expiresAt: staged.expiresAt,
    };
  }

  public async agentDownloadMedia(
    token: TokenRecord,
    input: { readonly accountId: string; readonly messageId: string },
  ): Promise<WaMediaDownloadOutput> {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_media_download',
      accountId: input.accountId,
      account,
    });

    const isScoped = token.readAliasIds !== null;
    const message = this.store.messages.getByMessageId(input.accountId, input.messageId);
    if (!message?.media?.hasMedia) {
      throw isScoped
        ? createOracleFreeForbiddenError()
        : new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    if (isScoped) {
      assertAliasReadable(token, message.aliasId);
    }

    const alias = this.store.aliases.getById(message.aliasId);
    if (alias === null) {
      throw isScoped
        ? createOracleFreeForbiddenError()
        : new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const policy = this.store.policies.getEffectivePolicy(input.accountId, alias.id);
    const mandates = this.store.mandates.listByAccount(input.accountId);

    evaluateMediaDownloadPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      remoteJid: alias.jid,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
    });

    if (!account?.slotId) {
      throw new GatewayError('ERR_ACCOUNT_NOT_LINKED', `Account '${input.accountId}' is not linked`);
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
    }

    const downloaded = await this.slotRpc.downloadMedia(account.slotId, {
      messageId: input.messageId,
      remoteJid: alias.jid,
      maxBytes: MAX_AGENT_MEDIA_BYTES,
    });

    const validated = validateMediaBytes({
      bytes: downloaded.bytes,
      declaredMimeType: downloaded.mimeType,
      actor: 'agent',
    });

    if (!token.tainted) {
      this.store.tokens.markTainted(token.id);
    }

    this.store.audit.append({
      severity: 'info',
      eventType: 'agent_media_downloaded',
      actorType: 'agent',
      actorId: token.id,
      accountId: input.accountId,
      aliasId: alias.id,
      payloadHash: validated.sha256,
      metadata: {
        messageId: input.messageId,
        mimeType: validated.mimeType,
        sizeBytes: validated.sizeBytes,
      },
    });

    return {
      messageId: input.messageId,
      mimeType: validated.mimeType,
      sha256: validated.sha256,
      sizeBytes: validated.sizeBytes,
      fileName: downloaded.fileName,
      contentBase64: downloaded.bytes.toString('base64'),
    };
  }

  private projectAgentMessages(
    token: TokenRecord,
    accountId: string,
    records: readonly StoredMessageRecord[],
  ): AgentMessage[] {
    if (records.length === 0) {
      return [];
    }

    const candidateParticipantIds: string[] = [];
    const quoteRefs: { readonly aliasId: string; readonly quotedMessageId: string }[] = [];

    for (const record of records) {
      if (
        record.participantAliasId !== undefined &&
        canProjectParticipantAlias(token, record.participantAliasId)
      ) {
        candidateParticipantIds.push(record.participantAliasId);
      }
      if (record.quotedMessageId !== undefined) {
        quoteRefs.push({
          aliasId: record.aliasId,
          quotedMessageId: record.quotedMessageId,
        });
      }
    }

    const existingParticipantIds =
      candidateParticipantIds.length > 0
        ? this.store.aliases.getExistingIds(accountId, candidateParticipantIds)
        : new Set<string>();

    const verifiedQuotes =
      quoteRefs.length > 0
        ? this.store.messages.verifySameChatQuotedMessageIds(accountId, quoteRefs)
        : new Set<string>();

    return records.map((record) => {
      const participantAliasId =
        record.participantAliasId !== undefined &&
        canProjectParticipantAlias(token, record.participantAliasId) &&
        existingParticipantIds.has(record.participantAliasId)
          ? record.participantAliasId
          : undefined;

      const quotedMessageId =
        record.quotedMessageId !== undefined &&
        verifiedQuotes.has(formatSameChatQuoteKey(record.aliasId, record.quotedMessageId))
          ? record.quotedMessageId
          : undefined;

      return {
        messageId: record.messageId,
        accountId: record.accountId,
        aliasId: record.aliasId,
        direction: record.direction,
        origin: record.origin,
        ...(participantAliasId !== undefined ? { participantAliasId } : {}),
        ...(quotedMessageId !== undefined ? { quotedMessageId } : {}),
        timestamp: record.timestamp,
        cursor: record.cursor,
        untrusted: true,
        fields: record.fields,
        ...(record.media !== undefined ? { media: record.media } : {}),
        ...(record.menuOptions !== undefined ? { menuOptions: record.menuOptions } : {}),
      };
    });
  }

  private getMandateRateUsedInWindow(mandate: Mandate, nowMs: number): number {
    const rateLimit = mandate.rateLimit ?? null;
    if (rateLimit === null) {
      return 0;
    }
    const windowStartIso = new Date(nowMs - rateLimit.periodSeconds * 1000).toISOString();
    return this.store.outbox.countMandateUsageInWindow(mandate.id, windowStartIso);
  }

  private enrichMandateLifecycle(mandate: Mandate, nowMs: number = Date.now()): Mandate {
    const rateLimit = mandate.rateLimit ?? null;
    const rateUsedInWindow =
      rateLimit !== null ? this.getMandateRateUsedInWindow(mandate, nowMs) : null;
    return {
      ...mandate,
      rateLimit,
      rateUsedInWindow,
      expiringSoon: computeMandateExpiringSoon(mandate, nowMs),
      lowBudget: computeMandateLowBudget(mandate),
    };
  }

  private enrichSendResponseWithMessageId<
    T extends {
      readonly outboxId: string;
      readonly status: OutboxStatus;
      readonly messageId?: string;
      readonly approvalReason?: OutboxApprovalReason;
      readonly replayed: boolean;
    },
  >(response: T, outboxId: string | null, replayed: boolean): T {
    const targetOutboxId = outboxId ?? response.outboxId;
    const latestOutbox = this.store.outbox.getById(targetOutboxId);
    const messageId = latestOutbox?.messageId ?? response.messageId;
    return {
      ...response,
      ...(messageId !== undefined ? { messageId } : {}),
      replayed,
    };
  }

  private checkOutboundSecretsWithAudit(params: {
    readonly tokenId: string;
    readonly accountId: string;
    readonly aliasId: string | null;
    readonly fields: { readonly text?: string; readonly caption?: string; readonly fileName?: string };
  }): void {
    try {
      assertNoOutboundSecrets(params.fields);
    } catch (err) {
      if (isGatewayError(err) && err.code === 'ERR_SECRET_TRIPWIRE') {
        const ruleIds = Array.isArray(err.details?.ruleIds)
          ? (err.details.ruleIds as string[])
          : [];
        this.store.audit.append({
          severity: 'high',
          eventType: 'secret_tripwire_blocked',
          actorType: 'agent',
          actorId: params.tokenId,
          accountId: params.accountId,
          aliasId: params.aliasId,
          ruleId: ruleIds[0] ?? 'secret_tripwire',
          metadata: { ruleIds },
        });
      }
      throw err;
    }
  }

  private enforceSendPolicyRateQuota(
    tokenId: string,
    accountId: string,
    policy: PolicyRecord | null,
  ): void {
    const maxPerMin = policy?.quotas.maxMessagesPerMinute;
    if (maxPerMin !== undefined && maxPerMin > 0) {
      this.rateLimiter.consume(`send:${tokenId}:${accountId}`, {
        maxRequests: maxPerMin,
        windowMs: 60_000,
      });
    }
  }
}
