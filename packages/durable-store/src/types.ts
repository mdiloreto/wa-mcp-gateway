import type {
  Account,
  AccountMediaApproval,
  AccountOpenApproval,
  AccountReadMode,
  AccountRole,
  AccountSendQuota,
  AccountStatus,
  AccountWriteScope,
  AgentMessage,
  AgentMessageMediaMetaSchema,
  Alias,
  AliasSource,
  AliasType,
  AllowedMediaMimeType,
  BlacklistScope,
  ChatBlacklistEntry,
  ElevationAction,
  ElevationGrant,
  ElevationRateLimit,
  ElevationTargetMode,
  ErrorCode,
  Mandate,
  MandateAction,
  MandateApprovalMode,
  MandateRateLimit,
  MessageOrigin,
  OutboxAction,
  OutboxApprovalReason,
  OutboxAuthPath,
  OutboxCancelReason,
  OutboxItem,
  OutboxStatus,
  PermissionTier,
  PolicyProfile,
  SelfChatIdentities,
  StepUpAcr,
  StepUpFactorType,
  TokenScope,
  TokenWriteCeiling,
  TransportOutboxSeenResult,
  TransportReceiptStatus,
  TransportTombstoneResult,
  UntrustedInboundFields,
  UntrustedMenuOptions,
} from '@wa-mcp-gateway/core-contracts';
import type { z } from 'zod';

export type { StepUpFactorType };

export type AgentMessageMediaMeta = z.infer<typeof AgentMessageMediaMetaSchema>;

export interface AccountRecord extends Account {
  readonly role: AccountRole;
  readonly readMode: AccountReadMode;
  readonly writeScope: AccountWriteScope;
  readonly openApproval: AccountOpenApproval;
  readonly mediaApproval: AccountMediaApproval;
  readonly sendQuota: AccountSendQuota;
  readonly allowUnresolvedLidAutoAlias: boolean;
  readonly disconnectReason: string | null;
}

export interface CreateAccountInput {
  readonly id: string;
  readonly displayName: string;
  readonly role?: AccountRole;
  readonly readMode?: AccountReadMode;
  readonly writeScope?: AccountWriteScope;
  readonly openApproval?: AccountOpenApproval;
  readonly mediaApproval?: AccountMediaApproval;
  readonly sendQuota?: AccountSendQuota;
  readonly allowUnresolvedLidAutoAlias?: boolean;
  readonly slotId?: string | null;
  readonly status?: AccountStatus;
  readonly policyProfiles?: readonly PolicyProfile[];
  readonly pnJid?: string | null;
  readonly lidJid?: string | null;
  readonly linkedAt?: string | null;
  readonly now?: string;
}

export interface UpdateAccountInput {
  readonly slotId?: string | null;
  readonly displayName?: string;
  readonly role?: AccountRole;
  readonly readMode?: AccountReadMode;
  readonly writeScope?: AccountWriteScope;
  readonly openApproval?: AccountOpenApproval;
  readonly mediaApproval?: AccountMediaApproval;
  readonly sendQuota?: AccountSendQuota;
  readonly allowUnresolvedLidAutoAlias?: boolean;
  readonly status?: AccountStatus;
  readonly pnJid?: string | null;
  readonly lidJid?: string | null;
  readonly disconnectReason?: string | null;
  readonly linkedAt?: string | null;
  readonly now?: string;
}

export interface PurgedAutoAliasInfo {
  readonly aliasId: string;
  readonly alias: string;
  readonly jid: string;
  readonly purgedMessagesCount: number;
}

export interface UpdateAccountWithPurgeResult {
  readonly account: AccountRecord;
  readonly purgedAutoAliases: readonly PurgedAutoAliasInfo[];
}

export interface CreateAliasInput {
  readonly id?: string;
  readonly accountId: string;
  readonly alias: string;
  readonly jid: string;
  readonly altJids?: readonly string[];
  readonly type: AliasType;
  readonly displayName: string;
  readonly allowlisted?: boolean;
  readonly source?: AliasSource;
  readonly now?: string;
}

export interface UpdateAliasInput {
  readonly alias?: string;
  readonly jid?: string;
  readonly altJids?: readonly string[];
  readonly type?: AliasType;
  readonly displayName?: string;
  readonly allowlisted?: boolean;
  readonly source?: AliasSource;
  readonly promoteToOwner?: boolean;
  readonly now?: string;
}

export type AliasRecord = Alias & { readonly source: AliasSource };

export interface DeleteAutoAliasesResult {
  readonly deletedAliasIds: readonly string[];
  readonly deletedMessagesCount: number;
}

export interface MergeAliasesResult {
  readonly mergedAlias: AliasRecord;
  readonly sourceAliasId: string;
  readonly targetAliasId: string;
}

export type ResolveAliasByJidsResult =
  | { readonly status: 'not_found'; readonly alias: null }
  | { readonly status: 'matched'; readonly alias: AliasRecord; readonly matchedJid: string }
  | {
      readonly status: 'conflict';
      readonly alias: null;
      readonly aliases: readonly AliasRecord[];
      readonly matchedJids: readonly string[];
    };

export interface PolicyQuotas {
  readonly maxMessagesPerMinute?: number;
  readonly maxMediaBytesPerToken?: number;
  readonly maxMediaFilesPerToken?: number;
  readonly maxMediaStagesPerMinute?: number;
}

export interface PolicyRecord {
  readonly id: string;
  readonly accountId: string;
  readonly aliasId: string | null;
  readonly profiles: readonly PolicyProfile[];
  readonly approvalDefault: MandateApprovalMode;
  readonly quotas: PolicyQuotas;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface UpsertPolicyInput {
  readonly accountId: string;
  readonly aliasId?: string | null;
  readonly profiles: readonly PolicyProfile[];
  readonly approvalDefault?: MandateApprovalMode;
  readonly quotas?: PolicyQuotas;
  readonly now?: string;
}

export interface CreateMandateInput {
  readonly id?: string;
  readonly accountId: string;
  readonly tokenIds: readonly string[];
  readonly aliasIds: readonly string[];
  readonly actions: readonly MandateAction[];
  readonly budgetTotal: number;
  readonly expiresAt: string;
  readonly approvalMode?: MandateApprovalMode;
  readonly rateLimit?: MandateRateLimit | null;
  readonly now?: string;
}

export interface RenewMandateInput {
  readonly previousMandateId: string;
  readonly id?: string;
  readonly tokenIds?: readonly string[];
  readonly aliasIds?: readonly string[];
  readonly actions?: readonly MandateAction[];
  readonly budgetTotal?: number;
  readonly expiresAt: string;
  readonly approvalMode?: MandateApprovalMode;
  readonly rateLimit?: MandateRateLimit;
  readonly clearRateLimit?: boolean;
  readonly revokePrevious?: boolean;
  readonly now?: string;
}

export type MandateRecord = Mandate;

export interface TokenRecord {
  readonly id: string;
  readonly name: string;
  readonly tokenHash: string;
  readonly scopes: readonly TokenScope[];
  readonly accountIds: readonly string[];
  readonly readAliasIds: readonly string[] | null;
  readonly identityAliasIds: readonly string[] | null;
  readonly principalId: string;
  readonly permissionTier: PermissionTier | null;
  readonly writeCeiling: TokenWriteCeiling;
  readonly tainted: boolean;
  readonly expiresAt: string | null;
  readonly revokedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CreateTokenInput {
  readonly id?: string;
  readonly name: string;
  readonly tokenHash: string;
  readonly scopes: readonly TokenScope[];
  readonly accountIds: readonly string[];
  readonly readAliasIds?: readonly string[] | null;
  readonly identityAliasIds?: readonly string[] | null;
  readonly principalId?: string;
  readonly replacesTokenId?: string;
  readonly permissionTier?: PermissionTier | null;
  readonly writeCeiling?: TokenWriteCeiling;
  readonly expiresAt?: string | null;
  readonly now?: string;
}

export interface StepUpBootstrapRecord {
  readonly secretHash: string;
  readonly createdAt: string;
  readonly consumedAt: string | null;
}

export interface StepUpFactorRecord {
  readonly id: string;
  readonly factorType: StepUpFactorType;
  readonly label: string;
  readonly metadata: Record<string, unknown>;
  readonly active: boolean;
  readonly createdAt: string;
  readonly revokedAt: string | null;
  readonly failedAttempts: number;
  readonly lockedUntil: string | null;
}

export interface StepUpChallengeRecord {
  readonly id: string;
  readonly factorId: string;
  readonly operation: string;
  readonly opHash: string;
  readonly codeHash: string | null;
  readonly challengeNonce: string | null;
  readonly paramsJson: string | null;
  readonly verifiedAt: string | null;
  readonly verifiedAcr: StepUpAcr | null;
  readonly verifiedExpiresAt: string | null;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
  readonly invalidatedAt: string | null;
  readonly createdAt: string;
  /** Set only on broker-created links: signing this challenge approves that outbox row. */
  readonly autoApproveOutboxId: string | null;
}

export interface StepUpPopChallengeRecord {
  readonly id: string;
  readonly nonce: string;
  readonly publicKeySpkiSha256: string;
  readonly rpId: string;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
  readonly createdAt: string;
}

export interface BatchExecutionRecord {
  readonly batchId: string;
  readonly status: string;
  readonly summary: Record<string, unknown>;
  readonly createdAt: string;
}

export interface JidPairRecord {
  readonly accountId: string;
  readonly pnJid: string;
  readonly lidJid: string;
  readonly updatedAt: string;
}

export type ChatBlacklistRecord = ChatBlacklistEntry;

export interface CreateBlacklistInput {
  readonly id?: string;
  readonly accountId: string;
  readonly tokenId?: string | null;
  readonly aliasId?: string | null;
  readonly jids?: readonly string[];
  readonly scope: BlacklistScope;
  readonly reason?: string;
  readonly now?: string;
}

export type ElevationGrantRecord = ElevationGrant;

export interface CreateElevationGrantInput {
  readonly id?: string;
  readonly accountId: string;
  readonly tokenId: string;
  readonly actions: readonly ElevationAction[];
  readonly targetMode?: ElevationTargetMode;
  readonly aliasIds?: readonly string[];
  readonly budgetTotal: number;
  readonly rateLimit?: ElevationRateLimit | null;
  readonly approvalMode?: MandateApprovalMode;
  readonly approverAcr: StepUpAcr;
  readonly reason: string;
  readonly expiresAt: string;
  readonly ttlReferenceNow?: string;
  readonly now?: string;
}

export type AuditSeverity = 'info' | 'warn' | 'high' | 'critical';
export type AuditActorType = 'owner' | 'agent' | 'broker' | 'transport';

export interface AppendAuditEventInput {
  readonly eventId?: string;
  readonly timestamp?: string;
  readonly severity: AuditSeverity;
  readonly eventType: string;
  readonly actorType: AuditActorType;
  readonly actorId: string;
  readonly accountId?: string | null;
  readonly aliasId?: string | null;
  readonly outboxId?: string | null;
  readonly mandateId?: string | null;
  readonly ruleId?: string | null;
  readonly payloadHash?: string | null;
  readonly metadata?: Record<string, unknown>;
}

export interface AuditEventRecord {
  readonly seq: number;
  readonly eventId: string;
  readonly timestamp: string;
  readonly severity: AuditSeverity;
  readonly eventType: string;
  readonly actorType: AuditActorType;
  readonly actorId: string;
  readonly accountId: string | null;
  readonly aliasId: string | null;
  readonly outboxId: string | null;
  readonly mandateId: string | null;
  readonly ruleId: string | null;
  readonly payloadHash: string | null;
  readonly metadata: Record<string, unknown>;
}

export interface ObservedInteractiveMenuOption {
  readonly optionId: string;
  readonly title: string;
  readonly description?: string;
}

export interface ObservedInteractiveMenu {
  readonly kind: 'buttons' | 'list' | 'poll' | 'unknown';
  readonly options: readonly ObservedInteractiveMenuOption[];
}

export interface StoredMessageRecord extends AgentMessage {
  readonly seq: number;
  readonly interactiveMenu?: ObservedInteractiveMenu;
}

export interface AppendMessageInput {
  readonly history?: boolean;
  readonly fullOnly?: boolean;
  readonly accountId: string;
  readonly aliasId: string;
  readonly messageId: string;
  readonly direction: 'inbound' | 'outbound';
  readonly origin?: MessageOrigin;
  readonly participantAliasId?: string | null;
  readonly participantJid?: string | null;
  readonly quotedMessageId?: string | null;
  readonly timestamp: string;
  readonly fields: UntrustedInboundFields;
  readonly media?: AgentMessageMediaMeta;
  readonly interactiveMenu?: ObservedInteractiveMenu;
  readonly menuOptions?: UntrustedMenuOptions | null;
  readonly now?: string;
}

export type SelfJidsInput =
  | SelfChatIdentities
  | readonly (string | null | undefined)[]
  | null
  | undefined;

export interface UpsertKnownChatsResult {
  readonly upsertedCount: number;
  readonly skippedSelfChatCount: number;
}

export interface RegisterCreatedGroupAliasInput {
  readonly id?: string;
  readonly accountId: string;
  readonly alias: string;
  readonly groupJid: string;
  readonly subject: string;
  readonly displayName?: string;
  readonly allowlisted?: boolean;
  readonly participantJids?: readonly string[];
  readonly createdAt?: string;
  readonly actorType?: AuditActorType;
  readonly actorId?: string;
  readonly auditEventType?: string;
  readonly auditMetadata?: Record<string, unknown>;
  readonly now?: string;
}

export interface RegisterCreatedGroupAliasResult {
  readonly alias: AliasRecord;
  readonly auditEvent: AuditEventRecord;
}

export interface SameChatQuoteRef {
  readonly aliasId: string;
  readonly quotedMessageId: string;
}

export interface MediaQuotaConfig {
  readonly maxBytesPerToken: number;
  readonly maxFilesPerToken: number;
  readonly maxStagesPerWindow: number;
  readonly rateWindowMs: number;
  readonly defaultTtlMs: number;
}

export interface StageMediaInput {
  readonly tokenId: string;
  readonly accountId: string;
  readonly mimeType: AllowedMediaMimeType;
  readonly fileName: string;
  readonly bytes: Uint8Array;
  readonly ttlMs?: number;
  readonly skipQuotaCheck?: boolean;
  readonly now?: Date;
}

export interface MediaRefRecord {
  readonly mediaRef: string;
  readonly sha256: string;
  readonly tokenId: string;
  readonly accountId: string;
  readonly mimeType: AllowedMediaMimeType;
  readonly fileName: string;
  readonly sizeBytes: number;
  readonly expiresAt: string;
  readonly createdAt: string;
}

export interface MediaGcResult {
  readonly expiredRefsRemoved: number;
  readonly expiredRefsPreserved: number;
  readonly blobsRemoved: number;
}

export interface OrphanSweepResult {
  readonly tempFilesRemoved: number;
  readonly orphanBlobsRemoved: number;
}

export type OutboxActionPayload =
  | {
      readonly action: 'send:text';
      readonly text: string;
      readonly quotedMessageId?: string;
    }
  | {
      readonly action: 'send:media';
      readonly mediaRef: string;
      readonly mediaSha256: string;
      readonly mimeType: AllowedMediaMimeType;
      readonly fileName: string;
      readonly caption?: string;
    }
  | {
      readonly action: 'send:menu';
      readonly targetMessageId: string;
      readonly selectedOptionId: string;
      readonly selectedText?: string;
    };

export interface OutboxRecord extends OutboxItem {
  readonly elevationGrantId: string | null;
  readonly authPath: OutboxAuthPath | null;
  readonly ownerApprovedAt: string | null;
  readonly payload: OutboxActionPayload;
  readonly mediaRef: string | null;
  readonly mediaSha256: string | null;
  readonly budgetDebited: boolean;
  readonly budgetRefunded: boolean;
  readonly claimedAt: string | null;
}

export interface GatewayOriginCandidate {
  readonly outboxId: string;
  readonly accountId: string;
  readonly status: OutboxStatus;
  readonly selfPnJid: string | null;
  readonly selfLidJid: string | null;
}

export interface ClaimNextOutboxResult {
  readonly claimed: OutboxRecord | null;
  readonly cancelled: readonly OutboxRecord[];
  readonly skippedRateLimitedIds: readonly string[];
}

export interface CreateOutboxInput {
  readonly id?: string;
  readonly accountId: string;
  readonly aliasId: string;
  readonly tokenId: string;
  readonly mandateId?: string | null;
  readonly elevationGrantId?: string | null;
  readonly authPath?: OutboxAuthPath | null;
  readonly action: OutboxAction;
  readonly initialStatus: 'pending_approval' | 'queued';
  readonly idempotencyKey: string;
  readonly payload: OutboxActionPayload;
  readonly approvalReason?: OutboxApprovalReason;
  readonly now?: string;
}

export interface OutboxRecoveryHooks {
  readonly queryOutboxSeen: (
    accountId: string,
    outboxId: string,
  ) => Promise<TransportOutboxSeenResult>;
  readonly tombstoneOutbox: (
    accountId: string,
    outboxId: string,
  ) => Promise<TransportTombstoneResult>;
}

export interface OutboxRecoveryReport {
  readonly tombstonedToFailedPrewrite: readonly string[];
  readonly transitionedToUncertain: readonly string[];
}

export interface ReconcileReceiptInput {
  readonly accountId?: string;
  readonly messageId: string;
  readonly status: TransportReceiptStatus;
  readonly serverErrorCode?: number;
  readonly now?: string;
  readonly onMisclassification?: (event: {
    readonly outboxId: string;
    readonly accountId: string;
    readonly messageId: string;
    readonly previousStatus: OutboxStatus;
    readonly newStatus: OutboxStatus;
    readonly auditEvent: AuditEventRecord;
  }) => void;
}

export interface ReconcileReceiptResult {
  readonly matched: boolean;
  readonly updated: boolean;
  readonly outboxId?: string;
  readonly previousStatus?: OutboxStatus;
  readonly status?: OutboxStatus;
  readonly misclassified?: boolean;
  readonly auditEvent?: AuditEventRecord;
}

export interface IdempotencyRecord<TResponse = unknown> {
  readonly principalId: string;
  readonly accountId: string;
  readonly aliasId: string;
  readonly tokenId: string;
  readonly toolName: string;
  readonly idempotencyKey: string;
  readonly payloadHash: string;
  readonly response: TResponse;
  readonly outboxId: string | null;
  readonly createdAt: string;
  readonly expiresAt: string;
}

export interface WaitForMessagesOptions {
  readonly tokenId: string;
  readonly accountId: string;
  readonly aliasId?: string;
  readonly aliasIds?: readonly string[];
  readonly allowedAliasIds?: readonly string[];
  readonly excludedAliasIds?: readonly string[];
  readonly excludedParticipantJids?: readonly string[];
  readonly hideAutoAliases?: boolean;
  readonly cursor?: string;
  readonly timeoutMs?: number;
  readonly limit?: number;
  readonly signal?: AbortSignal;
  /**
   * Optional hook invoked strictly AFTER waiter subscription and BEFORE the initial
   * database query. Primarily useful for deterministic race-condition tests.
   */
  readonly onBeforeInitialQuery?: () => void;
}

export interface WaitForMessagesResult {
  readonly accountId: string;
  readonly messages: readonly StoredMessageRecord[];
  readonly cursor: string | null;
  readonly timedOut: boolean;
  readonly cursorExpired: boolean;
}

export interface CountAccountUsageOptions {
  readonly atClaim?: boolean;
  readonly targetAliasId?: string;
  readonly excludeOutboxId?: string;
}

export interface AccountUsageInWindow {
  readonly oldestAt?: string;
  readonly oldestClaimedAt?: string;
  readonly count: number;
  readonly distinctAliases: number;
  readonly targetAliasAlreadyCounted: boolean;
}

export type OutboxReevalResult =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      readonly defer?: boolean;
      readonly retryAtMs?: number;
      readonly errorCode?: ErrorCode;
      readonly reason?: string;
    };

export type CancelReasonInput = OutboxCancelReason;
