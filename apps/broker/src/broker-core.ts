import { statSync } from 'node:fs';
import {
  GatewayError,
  MAX_AGENT_MEDIA_BYTES,
  normalizeE164Digits,
  normalizeJid,
  type Account,
  type AgentAccountSummary,
  type AgentAlias,
  type AgentMessage,
  type Alias,
  type AliasType,
  type ErrorCode,
  type Mandate,
  type MandateAction,
  type MandateApprovalMode,
  type OutboxStatus,
  type OutboxStatusView,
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
  validateBackupFilename,
  type AuditEventRecord,
  type AuditSeverity,
  type BackupResult,
  type DurableStore,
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
  assertNoOutboundSecrets,
  assertNotSelfChat,
  authorizeAgentToolCall,
  decodeAndValidateBase64Media,
  evaluateMediaDownloadPolicy,
  evaluateMediaStagePolicy,
  evaluateSendPolicy,
  generateCapabilityToken,
  hashCapabilityToken,
  introspectCapabilityToken,
  isSelfChatEvent,
  reevaluateOutboxAuthorization,
  shouldTaintOnIssuance,
  shouldTaintOnToolCall,
  validateMediaBytes,
  verifyCapabilityToken,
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
  | { readonly type: 'done' }
  | { readonly type: 'error'; readonly code: ErrorCode; readonly message: string };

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
}

export interface RedactedTokenView {
  readonly id: string;
  readonly name: string;
  readonly scopes: readonly TokenScope[];
  readonly accountIds: readonly string[];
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
}

function toRedactedTokenView(record: TokenRecord): RedactedTokenView {
  return {
    id: record.id,
    name: record.name,
    scopes: [...record.scopes],
    accountIds: [...record.accountIds],
    tainted: record.tainted,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

function toAgentMessage(record: StoredMessageRecord): AgentMessage {
  return {
    messageId: record.messageId,
    accountId: record.accountId,
    aliasId: record.aliasId,
    direction: record.direction,
    timestamp: record.timestamp,
    cursor: record.cursor,
    untrusted: true,
    fields: record.fields,
    ...(record.media !== undefined ? { media: record.media } : {}),
  };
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

function toAgentAccountSummary(account: Account): AgentAccountSummary {
  return {
    id: account.id,
    displayName: account.displayName,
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

  private readonly linkSubscribers = new Map<string, Set<(ev: AccountLinkStreamEvent) => void>>();
  private dispatchRunning = false;
  private dispatchPending = false;

  public constructor(options: BrokerCoreOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.stepUp = options.stepUp;
    this.rateLimiter = options.rateLimiter;
    this.logger = options.logger;
    this.backupsDir = options.backupsDir;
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
        // Task 6.4: Drop ALL self-chat inbound and `fromMe` events across PN, LID, and :N device suffixes
        // strictly BEFORE storage, audit, and Agent APIs!
        if (isSelfChatEvent(event.payload, selfIdentities)) {
          return;
        }

        const alias = this.store.aliases.getByJid(account.id, event.payload.remoteJid);
        if (alias === null) {
          // Unregistered JIDs are never exposed to agents.
          return;
        }

        this.store.messages.append({
          accountId: account.id,
          aliasId: alias.id,
          messageId: event.payload.messageId,
          direction: event.payload.fromMe ? 'outbound' : 'inbound',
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

  public reevaluateOutboxRow(phase: 'approve' | 'claim', item: OutboxRecord): OutboxReevalResult {
    const token = this.store.tokens.getById(item.tokenId);
    const account = this.store.accounts.getById(item.accountId);
    const alias = this.store.aliases.getById(item.aliasId);
    const policy = this.store.policies.getEffectivePolicy(item.accountId, item.aliasId);
    const mandate = item.mandateId !== null ? this.store.mandates.getById(item.mandateId) : null;

    const result = reevaluateOutboxAuthorization({
      phase,
      outbox: item,
      token,
      account,
      alias,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandate,
    });

    if (!result.allowed) {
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
    void this.dispatchQueuedOutbox().catch((err: unknown) => {
      this.logger.error(
        { err: err instanceof Error ? err.message : 'unknown' },
        'Outbox dispatch cycle failed',
      );
    });
  }

  public async dispatchQueuedOutbox(): Promise<number> {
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

        for (const item of queuedItems) {
          const account = this.store.accounts.getById(item.accountId);
          if (!account?.slotId || !this.slotRpc.isSlotOnline(account.slotId)) {
            continue;
          }

          let claimed: OutboxRecord;
          try {
            claimed = this.store.outbox.claim(item.id, {
              reevaluate: (row) => this.reevaluateOutboxRow('claim', row),
            });
          } catch (err) {
            // Item may have been concurrently cancelled before claim.
            this.logger.warn(
              { outboxId: item.id, err: err instanceof Error ? err.message : 'unknown' },
              'Skipping outbox item that could not be claimed',
            );
            continue;
          }

          processed += 1;

          if (claimed.status === 'cancelled') {
            this.store.audit.append({
              severity: 'warn',
              eventType: 'outbox_cancelled_policy_reeval',
              actorType: 'broker',
              actorId: 'broker',
              accountId: claimed.accountId,
              aliasId: claimed.aliasId,
              outboxId: claimed.id,
              mandateId: claimed.mandateId,
              metadata: {
                phase: 'claim',
                errorCode: claimed.errorCode ?? 'ERR_POLICY_DENIED',
              },
            });
            continue;
          }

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
          const outcome = await this.dispatchClaimedOnce(account.slotId, claimed, messageId, alias);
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
            },
          });
        }
      } while (this.hasPendingDispatch());
    } finally {
      this.dispatchRunning = false;
    }

    return processed;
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
    readonly slotId?: string;
    readonly pnJid?: string | null;
    readonly lidJid?: string | null;
  }): Account {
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
      metadata: { slotId: selectedSlotId },
    });

    return account;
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
    readonly type: AliasType;
    readonly displayName: string;
    readonly allowlisted: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Alias {
    const normalizedJid = normalizeJid(input.jid);
    const canonicalParams = {
      accountId: input.accountId,
      alias: input.alias,
      jid: normalizedJid,
      type: input.type,
      displayName: input.displayName,
      allowlisted: input.allowlisted,
    };

    this.stepUp.verifyOperationStepUp({
      operation: 'alias:add',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    assertNotSelfChat(
      normalizedJid,
      { pnJid: account.pnJid, lidJid: account.lidJid },
      'owner alias add',
    );

    const created = this.store.aliases.create({
      accountId: input.accountId,
      alias: input.alias,
      jid: normalizedJid,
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
      metadata: { alias: created.alias, type: created.type, allowlisted: created.allowlisted },
    });

    return created;
  }

  public ownerUpdateAlias(input: {
    readonly aliasId: string;
    readonly alias?: string;
    readonly jid?: string;
    readonly type?: AliasType;
    readonly displayName?: string;
    readonly allowlisted?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Alias {
    const normalizedJid = input.jid !== undefined ? normalizeJid(input.jid) : undefined;
    const canonicalParams: Record<string, unknown> = { aliasId: input.aliasId };
    if (input.alias !== undefined) {
      canonicalParams.alias = input.alias;
    }
    if (normalizedJid !== undefined) {
      canonicalParams.jid = normalizedJid;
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
    if (account !== null && normalizedJid !== undefined) {
      assertNotSelfChat(
        normalizedJid,
        { pnJid: account.pnJid, lidJid: account.lidJid },
        'owner alias update',
      );
    }

    const updated = this.store.aliases.update(input.aliasId, {
      ...(input.alias !== undefined ? { alias: input.alias } : {}),
      ...(normalizedJid !== undefined ? { jid: normalizedJid } : {}),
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
      metadata: { alias: updated.alias, type: updated.type, allowlisted: updated.allowlisted },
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

  public ownerCreateMandate(input: {
    readonly accountId: string;
    readonly tokenIds: readonly string[];
    readonly aliasIds: readonly string[];
    readonly actions: readonly MandateAction[];
    readonly budgetTotal: number;
    readonly expiresAt: string;
    readonly approvalMode?: MandateApprovalMode;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Mandate {
    const approvalMode = input.approvalMode ?? 'required';
    const canonicalParams = {
      accountId: input.accountId,
      tokenIds: [...input.tokenIds],
      aliasIds: [...input.aliasIds],
      actions: [...input.actions],
      budgetTotal: input.budgetTotal,
      expiresAt: input.expiresAt,
      approvalMode,
    };

    this.stepUp.verifyOperationStepUp({
      operation: 'mandate:create',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }

    for (const aliasId of input.aliasIds) {
      const alias = this.store.aliases.getById(aliasId);
      if (alias?.accountId !== account.id) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Alias '${aliasId}' does not exist on account '${account.id}'`,
        );
      }
      assertNotSelfChat(
        alias.jid,
        { pnJid: account.pnJid, lidJid: account.lidJid },
        'mandate target alias',
      );
    }

    const mandate = this.store.mandates.create({
      accountId: input.accountId,
      tokenIds: input.tokenIds,
      aliasIds: input.aliasIds,
      actions: input.actions,
      budgetTotal: input.budgetTotal,
      expiresAt: input.expiresAt,
      approvalMode,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'mandate_created',
      actorType: 'owner',
      actorId: 'owner',
      accountId: mandate.accountId,
      mandateId: mandate.id,
      metadata: {
        version: mandate.version,
        budgetTotal: mandate.budgetTotal,
        approvalMode: mandate.approvalMode,
        expiresAt: mandate.expiresAt,
      },
    });

    return mandate;
  }

  public ownerRenewMandate(input: {
    readonly previousMandateId: string;
    readonly tokenIds?: readonly string[];
    readonly aliasIds?: readonly string[];
    readonly actions?: readonly MandateAction[];
    readonly budgetTotal?: number;
    readonly expiresAt: string;
    readonly approvalMode?: MandateApprovalMode;
    readonly revokePrevious?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Mandate {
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
    if (input.revokePrevious !== undefined) {
      canonicalParams.revokePrevious = input.revokePrevious;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'mandate:renew',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const mandate = this.store.mandates.renew({
      previousMandateId: input.previousMandateId,
      ...(input.tokenIds !== undefined ? { tokenIds: input.tokenIds } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
      ...(input.actions !== undefined ? { actions: input.actions } : {}),
      ...(input.budgetTotal !== undefined ? { budgetTotal: input.budgetTotal } : {}),
      expiresAt: input.expiresAt,
      ...(input.approvalMode !== undefined ? { approvalMode: input.approvalMode } : {}),
      ...(input.revokePrevious !== undefined ? { revokePrevious: input.revokePrevious } : {}),
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'mandate_renewed',
      actorType: 'owner',
      actorId: 'owner',
      accountId: mandate.accountId,
      mandateId: mandate.id,
      metadata: {
        previousMandateId: input.previousMandateId,
        version: mandate.version,
        budgetTotal: mandate.budgetTotal,
      },
    });

    return mandate;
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
    return revoked;
  }

  public ownerListMandates(accountId: string, includeInactive = true): Mandate[] {
    const account = this.store.accounts.getById(accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }
    return this.store.mandates.listByAccount(accountId, { includeInactive });
  }

  public ownerIssueToken(input: {
    readonly name: string;
    readonly accountIds: readonly string[];
    readonly scopes: readonly TokenScope[];
    readonly expiresAt?: string | null;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly token: string; readonly record: RedactedTokenView } {
    const canonicalParams = {
      name: input.name,
      accountIds: [...input.accountIds],
      scopes: [...input.scopes],
      expiresAt: input.expiresAt ?? null,
    };

    this.stepUp.verifyOperationStepUp({
      operation: 'token:issue',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const generated = generateCapabilityToken();
    let created = this.store.tokens.create({
      name: input.name,
      tokenHash: generated.tokenHash,
      scopes: input.scopes,
      accountIds: input.accountIds,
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
    return { accounts };
  }

  public agentListAliases(token: TokenRecord, accountId: string): WaAliasesListOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_aliases_list', accountId, account });
    const aliases = this.store.aliases.listByAccount(accountId).map(toAgentAlias);
    return { accountId, aliases };
  }

  public agentListMessages(
    token: TokenRecord,
    input: {
      readonly accountId: string;
      readonly aliasId?: string;
      readonly cursor?: string;
      readonly limit?: number;
    },
  ): WaMessagesListOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_messages_list',
      accountId: input.accountId,
      account,
    });

    if (shouldTaintOnToolCall('wa_messages_list') && !token.tainted) {
      this.store.tokens.markTainted(token.id);
    }

    const result = this.store.messages.list(input);
    return {
      accountId: input.accountId,
      messages: result.messages.map(toAgentMessage),
      nextCursor: result.nextCursor,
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

    const result = await this.store.waitBus.waitForMessages({
      tokenId: token.id,
      accountId: input.accountId,
      ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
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
      messages: result.messages.map(toAgentMessage),
      cursor: result.cursor,
      timedOut: result.timedOut,
    };
  }

  public agentSendText(token: TokenRecord, input: WaSendTextInput): WaSendTextOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_send_text', accountId: input.accountId, account });

    const idemCheck = this.store.idempotency.check<WaSendTextOutput>({
      tokenId: token.id,
      toolName: 'wa_send_text',
      idempotencyKey: input.idempotencyKey,
      payload: input,
    });
    if (idemCheck.status === 'replay' && idemCheck.record !== undefined) {
      return { ...idemCheck.record.response, replayed: true };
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
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:text',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
    });

    const executed = this.store.idempotency.execute<WaSendTextOutput>({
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

    return { ...executed.response, replayed: executed.replayed };
  }

  public agentSendMedia(token: TokenRecord, input: WaSendMediaInput): WaSendMediaOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_send_media',
      accountId: input.accountId,
      account,
    });

    const idemCheck = this.store.idempotency.check<WaSendMediaOutput>({
      tokenId: token.id,
      toolName: 'wa_send_media',
      idempotencyKey: input.idempotencyKey,
      payload: input,
    });
    if (idemCheck.status === 'replay' && idemCheck.record !== undefined) {
      return { ...idemCheck.record.response, replayed: true };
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
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:media',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
    });

    const executed = this.store.idempotency.execute<WaSendMediaOutput>({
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

    return { ...executed.response, replayed: executed.replayed };
  }

  public agentSendMenuReply(token: TokenRecord, input: WaMenuReplyInput): WaMenuReplyOutput {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_menu_reply',
      accountId: input.accountId,
      account,
    });

    const idemCheck = this.store.idempotency.check<WaMenuReplyOutput>({
      tokenId: token.id,
      toolName: 'wa_menu_reply',
      idempotencyKey: input.idempotencyKey,
      payload: input,
    });
    if (idemCheck.status === 'replay' && idemCheck.record !== undefined) {
      return { ...idemCheck.record.response, replayed: true };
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
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:menu',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
    });

    const executed = this.store.idempotency.execute<WaMenuReplyOutput>({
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

    return { ...executed.response, replayed: executed.replayed };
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
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }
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
    const mandates = this.store.mandates
      .listByAccount(accountId)
      .filter((m) => m.tokenIds.includes(token.id));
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

    const message = this.store.messages.getByMessageId(input.accountId, input.messageId);
    if (!message?.media?.hasMedia) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const alias = this.store.aliases.getById(message.aliasId);
    if (alias === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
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
