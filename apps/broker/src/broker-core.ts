import { statSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  AliasTypeSchema,
  AUTO_ALIAS_PREFIX,
  FULL_SYNC_ALIAS_PREFIX,
  isFullSyncAlias,
  isHistoryAlias,
  OwnerBulkBackfillResponseSchema,
  type OwnerBulkBackfillBody,
  type OwnerBulkBackfillResponse,
  AllowedMediaMimeTypeSchema,
  BATCH_STEP_UP_ALLOWED_OPS,
  BlacklistScopeSchema,
  ElevationActionSchema,
  ElevationRateLimitSchema,
  ElevationTargetModeSchema,
  GATEWAY_CAPABILITIES,
  GatewayError,
  hasHiddenCharacters,
  DEFAULT_CHAT_BACKFILL_COUNT,
  MAX_AGENT_MEDIA_BYTES,
  MAX_AUTO_ALIASES_PER_ACCOUNT,
  MAX_AUTO_ALIASES_PER_HOUR,
  MAX_BATCH_STEP_UP_OPS,
  MAX_CHAT_BACKFILL_COUNT,
  MAX_GROUP_PARTICIPANTS_COUNT,
  MAX_GROUP_SUBJECT_LENGTH,
  MAX_WAIT_TIMEOUT_SECONDS,
  MandateActionSchema,
  MandateApprovalModeSchema,
  MandateRateLimitSchema,
  OwnerChatBackfillResponseSchema,
  OwnerGroupCreateResponseSchema,
  PN_JID_DOMAIN,
  PermissionTierSchema,
  PolicyProfileSchema,
  PERMISSION_TIER_RANK,
  QUOTED_MESSAGE_ID_REGEX,
  TokenScopeSchema,
  WaSendMediaInputSchema,
  WaSendTextInputSchema,
  agentDownloadByteCap,
  normalizeDownloadMime,
  canonicalSha256Hex,
  computeMandateExpiringSoon,
  computeMandateLowBudget,
  getJidKind,
  isGatewayError,
  normalizeAccountMediaApproval,
  normalizeAccountOpenApproval,
  normalizeAccountReadMode,
  normalizeAccountRole,
  normalizeAccountSendQuota,
  normalizeAccountWriteScope,
  normalizeTokenWriteCeiling,
  normalizeE164Digits,
  normalizeJid,
  resolvePermissionTierRank,
  resolveRequestedAliasFilter,
  sanitizeUntrustedText,
  type Account,
  type AccountMediaApproval,
  type AccountOpenApproval,
  type AccountReadMode,
  type AccountRole,
  type AccountSendQuota,
  type AccountWriteScope,
  type AgentAccountSummary,
  type AgentAlias,
  type AgentElevationSummary,
  type AgentMessage,
  type Alias,
  type AliasType,
  type AutoAliasState,
  type BatchStepUpOperation,
  type BlacklistScope,
  type ChatBlacklistEntry,
  type ElevationAction,
  type ElevationGrant,
  type ElevationRateLimit,
  type ElevationTargetMode,
  type ErrorCode,
  type GatewayCapability,
  type Mandate,
  type MandateAction,
  type MandateApprovalMode,
  type MandateRateLimit,
  type MessageOrigin,
  type McpToolName,
  type OutboxAction,
  type OutboxApprovalReason,
  type OutboxStatus,
  type OutboxStatusView,
  type OwnerChatBackfillResponse,
  type OwnerChatsListResponse,
  type OwnerGroupCreateResponse,
  type OwnerMandateMutationResponse,
  type PermissionTier,
  type PolicyProfile,
  type RpcPushEvent,
  type StepUpAcr,
  type TokenIntrospectResponse,
  type TokenScope,
  type TokenWriteCeiling,
  type TransportFetchHistoryAnchor,
  type TransportSendResult,
  type WaAccountsListOutput,
  type WaAliasesListOutput,
  type WaMandatesListCheckInput,
  type WaMandatesListCheckOutput,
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
  type WebAuthnAssertion,
  type WebAuthnCoseAlgorithm,
} from '@wa-mcp-gateway/core-contracts';
import {
  decodeMessageCursor,
  formatSameChatQuoteKey,
  validateBackupFilename,
  type AccountRecord,
  type AliasRecord,
  type AuditEventRecord,
  type AuditSeverity,
  type BackupResult,
  type BatchExecutionRecord,
  type ChatBlacklistRecord,
  type DurableStore,
  type ElevationGrantRecord,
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
  assertBatchAllowedForAcr,
  assertNoOutboundSecrets,
  assertNotSelfChatJids,
  assertOutboxItemAccessible,
  authorizeAgentToolCall,
  canProjectParticipantAlias,
  computeAutoAliasName,
  createOracleFreeForbiddenError,
  decodeAndValidateBase64Media,
  evaluateMediaDownloadPolicy,
  evaluateMediaStagePolicy,
  evaluateSendPolicy,
  generateCapabilityToken,
  hashCapabilityToken,
  introspectCapabilityToken,
  isAccountAutoAliasEligible,
  isAutoAliasAllowedJid,
  isSelfChatEvent,
  isSelfChatTarget,
  isTierUpgrade,
  isToolAuthorizedByToken,
  prepareMandateMutationPolicy,
  reevaluateOutboxAuthorization,
  resolveAuthorizedReadAliases,
  resolveTokenPrincipalId,
  shouldTaintOnIssuance,
  shouldTaintOnToolCall,
  validateAndNormalizeAliasJids,
  validateElevationGrantCreateInput,
  validateMediaBytes,
  validateTokenAliasGrants,
  validateTokenScopesForTier,
  verifyCapabilityToken,
  type AccountUsageWindowGetter,
  type PersonalAccountWarningCode,
  type ResolvedMandateRenewalContext,
  type SendPolicyDecision,
  type StepUpChallengeMode,
  type StepUpGatedOp,
} from '@wa-mcp-gateway/policy-guard';
import type { Logger } from 'pino';
import { z } from 'zod';
import type { ApprovalNotifier } from './approval-notice.js';
import type { SlidingWindowRateLimiter } from './rate-limiter.js';
import type { SlotEndpointInfo, SlotRpcServer, SlotSecurityViolation } from './slot-rpc-server.js';
import type {
  BrokerFactorEnrollmentInput,
  BrokerStepUpService,
  PasskeyPopChallengeResponse,
  StepUpAssertResponse,
  StepUpChallengeDetailsView,
  StepUpChallengeResponse,
  StepUpCredentialInput,
  StepUpEnrollResponse,
  StepUpFactorPublicView,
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

const SEND_PREFLIGHT_ACTION_TO_TOOL: Readonly<Record<OutboxAction, McpToolName>> = Object.freeze({
  'send:text': 'wa_send_text',
  'send:media': 'wa_send_media',
  'send:menu': 'wa_menu_reply',
});

export interface BrokerHealthReport {
  readonly status: 'ok';
  readonly stepUpEnrolled: boolean;
  readonly capabilities: readonly GatewayCapability[];
  readonly autoAliasState: Readonly<Record<string, AutoAliasState>>;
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
  readonly permissionTier: PermissionTier | null;
  readonly writeCeiling: TokenWriteCeiling;
  readonly tainted: boolean;
  readonly expiresAt: string | null;
  readonly revokedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface OwnerOutboxPayloadPreview {
  readonly text?: string;
  readonly caption?: string;
  readonly fileName?: string;
  readonly quotedMessageId?: string;
  readonly targetMessageId?: string;
  readonly mimeType?: string;
  readonly mediaSha256?: string;
  /** True when any previewed field (text, caption, file name, menu target, option id or label) carries characters a reader cannot see. */
  readonly hiddenCharactersRemoved?: boolean;
  /** True when a compatibility form is shown in a simplified form (for example a superscript digit). */
  readonly charactersNormalized?: boolean;
  /** True when the sanitizer's length cap shortened the previewed field. */
  readonly previewTruncated?: boolean;
  readonly selectedText?: string;
  readonly selectedOptionId?: string;
}

export interface OwnerOutboxView extends OutboxStatusView {
  readonly payloadPreview?: OwnerOutboxPayloadPreview;
}

export interface BatchOperationResult {
  readonly index: number;
  readonly op: BatchStepUpOperation['op'];
  readonly result: Record<string, unknown>;
}

export interface OwnerBatchExecutionResult {
  readonly batchId?: string;
  readonly status: 'completed';
  readonly approverAcr: StepUpAcr;
  readonly results: readonly BatchOperationResult[];
}

export interface BrokerCoreOptions {
  readonly store: DurableStore;
  readonly slotRpc: SlotRpcServer;
  readonly stepUp: BrokerStepUpService;
  readonly rateLimiter: SlidingWindowRateLimiter;
  readonly logger: Logger;
  readonly backupsDir: string;
  readonly egress?: BrokerEgressHealth;
  readonly approvalNotifier?: ApprovalNotifier;
  /** Waits before each retry of a send proven not to have been written. Tests only. */
  readonly outboxRetryDelaysMs?: readonly number[];
}

type PrewriteFailure = Extract<TransportSendResult, { outcome: 'failed_prewrite' }>;

interface PendingOutboxRetry {
  attempts: number;
  dueAtMs: number;
  lastOutcome: PrewriteFailure;
  /** Where the first attempt went; a retry never goes anywhere else. */
  recipientJid: string;
}

const OUTBOX_RETRY_DELAYS_MS: readonly number[] = [5_000, 20_000, 60_000];
const OUTBOX_RETRYABLE_ERROR_CODES: ReadonlySet<string> = new Set([
  'ERR_TRANSPORT_DISCONNECTED',
  'ERR_MEDIA_UPLOAD_FAILED',
]);
const DEFERRED_DISPATCH_FALLBACK_DELAY_MS = 250;
const DEFERRED_DISPATCH_MIN_DELAY_MS = 50;
const DEFERRED_DISPATCH_MAX_DELAY_MS = 60_000;
const DEFERRED_DISPATCH_WINDOW_CUSHION_MS = 25;
const BLACKLIST_ADD_RATE_LIMIT_MAX = 30;
const BLACKLIST_ADD_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const AUTO_ALIAS_HMAC_KEY_NAME = 'auto_alias_hmac_v1';
const AUTO_ALIAS_CAP_WARN_WINDOW_MS = 60 * 60 * 1000;
const AUTO_ALIAS_HEX_LENGTH_FALLBACKS = [12, 16, 24] as const;
const EXPLICIT_BATCH_ID_REGEX = /^[A-Za-z0-9_-]{4,128}$/;

function toRedactedTokenView(record: TokenRecord): RedactedTokenView {
  return {
    id: record.id,
    name: record.name,
    scopes: [...record.scopes],
    accountIds: [...record.accountIds],
    readAliasIds: record.readAliasIds !== null ? [...record.readAliasIds] : null,
    identityAliasIds: record.identityAliasIds !== null ? [...record.identityAliasIds] : null,
    principalId: record.principalId,
    permissionTier: record.permissionTier,
    writeCeiling: record.writeCeiling,
    tainted: record.tainted,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

/** `tainted` is recorded only on the open path, where taint no longer forces approval. */
function sendAuthAuditMetadata(decision: SendPolicyDecision): {
  readonly authPath: string;
  readonly tainted?: boolean;
} {
  return {
    authPath: decision.authPath,
    ...(decision.authPath === 'open' ? { tainted: decision.tainted } : {}),
  };
}

// Orders from design.md decision 1; a higher rank is a wider grant of agent write authority.
const WRITE_SCOPE_RANK: Readonly<Record<AccountWriteScope, number>> = {
  none: 0,
  mandate: 1,
  known_chats: 2,
};
const OPEN_APPROVAL_RANK: Readonly<Record<AccountOpenApproval, number>> = {
  required: 0,
  elevation: 1,
  auto: 2,
};
const MEDIA_APPROVAL_RANK: Readonly<Record<AccountMediaApproval, number>> = {
  required: 0,
  auto: 1,
};
const SEND_QUOTA_LIMIT_KEYS = [
  'perMinute',
  'perHour',
  'perDay',
  'distinctRecipientsPerDay',
] as const;

/** A quota is wider when any stored limit is removed or raised; newly set limits are narrower. */
function isSendQuotaWider(previous: AccountSendQuota, next: AccountSendQuota): boolean {
  return SEND_QUOTA_LIMIT_KEYS.some((key) => {
    const before = previous[key];
    const after = next[key];
    return before !== undefined && (after === undefined || after > before);
  });
}

function isWriteCeilingRaised(previous: TokenWriteCeiling, next: TokenWriteCeiling): boolean {
  return previous === 'mandate' && next === 'known_chats';
}

/** A ceiling above `mandate` is allowed only for tokens holding `read` or `media:download`. */
function assertScopesAllowWriteCeiling(
  scopes: readonly TokenScope[],
  writeCeiling: TokenWriteCeiling,
): void {
  if (writeCeiling === 'mandate') {
    return;
  }
  if (!scopes.includes('read') && !scopes.includes('media:download')) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `writeCeiling '${writeCeiling}' requires a token with 'read' or 'media:download' scope`,
      { field: 'writeCeiling' },
    );
  }
}

interface AccountAxes {
  readonly writeScope: AccountWriteScope;
  readonly openApproval: AccountOpenApproval;
  readonly mediaApproval: AccountMediaApproval;
  readonly sendQuota: AccountSendQuota;
}

/**
 * True when moving from `previous` to `next` widens any account write axis. Fields absent
 * from `next` are unchanged and never widen.
 */
function doAccountAxesWiden(previous: AccountAxes, next: Partial<AccountAxes>): boolean {
  return (
    (next.writeScope !== undefined &&
      WRITE_SCOPE_RANK[next.writeScope] > WRITE_SCOPE_RANK[previous.writeScope]) ||
    (next.openApproval !== undefined &&
      OPEN_APPROVAL_RANK[next.openApproval] > OPEN_APPROVAL_RANK[previous.openApproval]) ||
    (next.mediaApproval !== undefined &&
      MEDIA_APPROVAL_RANK[next.mediaApproval] > MEDIA_APPROVAL_RANK[previous.mediaApproval]) ||
    (next.sendQuota !== undefined && isSendQuotaWider(previous.sendQuota, next.sendQuota))
  );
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
    ...(record.elevationGrantId !== null ? { elevationGrantId: record.elevationGrantId } : {}),
    ...(record.ownerApprovedAt !== null ? { ownerApprovedAt: record.ownerApprovedAt } : {}),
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

interface SanitizedPreviewField {
  readonly value: string;
  readonly hiddenRemoved: boolean;
  readonly normalized: boolean;
  readonly truncated: boolean;
}

function sanitizePreviewField(
  raw: string,
  fieldName: 'text' | 'caption' | 'fileName',
): SanitizedPreviewField {
  const sanitized = sanitizeUntrustedText(raw, fieldName);
  return {
    value: sanitized.value,
    hiddenRemoved: hasHiddenCharacters(raw),
    normalized: raw.normalize('NFKC') !== raw.normalize('NFC'),
    truncated: sanitized.truncated,
  };
}

function previewFlags(
  fields: readonly SanitizedPreviewField[],
): Pick<
  OwnerOutboxPayloadPreview,
  'hiddenCharactersRemoved' | 'charactersNormalized' | 'previewTruncated'
> {
  return {
    hiddenCharactersRemoved: fields.some((field) => field.hiddenRemoved),
    charactersNormalized: fields.some((field) => field.normalized),
    ...(fields.some((field) => field.truncated) ? { previewTruncated: true } : {}),
  };
}

function buildOwnerOutboxPayloadPreview(record: OutboxRecord): OwnerOutboxPayloadPreview {
  const payload = record.payload;
  if (payload.action === 'send:text') {
    const text = sanitizePreviewField(payload.text, 'text');
    return {
      text: text.value,
      ...(payload.quotedMessageId !== undefined ? { quotedMessageId: payload.quotedMessageId } : {}),
      ...previewFlags([text]),
    };
  }
  if (payload.action === 'send:media') {
    const caption =
      payload.caption !== undefined ? sanitizePreviewField(payload.caption, 'caption') : undefined;
    const fileName = sanitizePreviewField(payload.fileName, 'fileName');
    return {
      fileName: fileName.value,
      mimeType: payload.mimeType,
      mediaSha256: payload.mediaSha256,
      ...(caption !== undefined ? { caption: caption.value } : {}),
      ...previewFlags(caption !== undefined ? [fileName, caption] : [fileName]),
    };
  }
  const targetMessageId = sanitizePreviewField(payload.targetMessageId, 'text');
  const selectedOptionId = sanitizePreviewField(payload.selectedOptionId, 'text');
  const selectedText =
    payload.selectedText !== undefined ? sanitizePreviewField(payload.selectedText, 'text') : undefined;
  return {
    targetMessageId: targetMessageId.value,
    selectedOptionId: selectedOptionId.value,
    ...(selectedText !== undefined ? { selectedText: selectedText.value } : {}),
    ...previewFlags(
      selectedText !== undefined
        ? [targetMessageId, selectedOptionId, selectedText]
        : [targetMessageId, selectedOptionId],
    ),
  };
}

function toOwnerOutboxView(record: OutboxRecord): OwnerOutboxView {
  return {
    ...toOutboxStatusView(record),
    payloadPreview: buildOwnerOutboxPayloadPreview(record),
  };
}

function encodeAliasCursor(accountId: string, aliasName: string): string {
  return Buffer.from(
    JSON.stringify({ v: 1, accountId, afterAliasName: aliasName }),
    'utf8',
  ).toString('base64url');
}

function decodeAliasCursor(cursor: string, expectedAccountId: string): string {
  if (cursor.length === 0 || cursor.length > 512) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid opaque alias cursor', { field: 'cursor' });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Malformed opaque alias cursor', { field: 'cursor' });
  }
  if (typeof parsed !== 'object' || parsed === null) {
    throw new GatewayError('ERR_VALIDATION', 'Malformed opaque alias cursor', { field: 'cursor' });
  }
  const candidate = parsed as Record<string, unknown>;
  if (
    candidate.v !== 1 ||
    typeof candidate.accountId !== 'string' ||
    typeof candidate.afterAliasName !== 'string' ||
    candidate.afterAliasName.length === 0
  ) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid opaque alias cursor payload', {
      field: 'cursor',
    });
  }
  if (candidate.accountId !== expectedAccountId) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Alias cursor does not belong to the requested account',
      { field: 'cursor' },
    );
  }
  return candidate.afterAliasName;
}

function assertNoRefStep(value: unknown, depth = 0): void {
  if (depth > 16) {
    throw new GatewayError('ERR_VALIDATION', 'Batch operation params exceed maximum nesting depth');
  }
  if (typeof value === 'string') {
    if (value.includes('$refStep')) {
      throw new GatewayError(
        'ERR_VALIDATION',
        '$refStep references are forbidden in stepup:batch; supply explicit unique IDs instead',
        { field: 'operations' },
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoRefStep(item, depth + 1);
    }
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (key === '$refStep' || key.includes('$refStep')) {
        throw new GatewayError(
          'ERR_VALIDATION',
          '$refStep references are forbidden in stepup:batch; supply explicit unique IDs instead',
          { field: 'operations' },
        );
      }
      assertNoRefStep(entry, depth + 1);
    }
  }
}

const BatchExplicitIdSchema = z.string().regex(EXPLICIT_BATCH_ID_REGEX);

const BatchPolicyQuotasSchema = z.strictObject({
  maxMessagesPerMinute: z.number().int().min(1).optional(),
  maxMediaBytesPerToken: z.number().int().min(1).optional(),
  maxMediaFilesPerToken: z.number().int().min(1).optional(),
  maxMediaStagesPerMinute: z.number().int().min(1).optional(),
});

const BatchAliasAddParamsSchema = z.strictObject({
  id: BatchExplicitIdSchema.optional(),
  accountId: z.string().min(1),
  alias: z.string().min(1).max(128),
  jid: z.string().min(1),
  altJids: z.array(z.string().min(1)).optional(),
  type: AliasTypeSchema,
  displayName: z.string().min(1).max(128),
  allowlisted: z.boolean().optional(),
});

const BatchAliasUpdateParamsSchema = z.strictObject({
  aliasId: z.string().min(1),
  alias: z.string().min(1).max(128).optional(),
  jid: z.string().min(1).optional(),
  altJids: z.array(z.string().min(1)).optional(),
  type: AliasTypeSchema.optional(),
  displayName: z.string().min(1).max(128).optional(),
  allowlisted: z.boolean().optional(),
});

const BatchBlacklistAddParamsSchema = z.strictObject({
  id: BatchExplicitIdSchema.optional(),
  accountId: z.string().min(1),
  tokenId: z.string().min(1).nullable().optional(),
  aliasId: z.string().min(1).nullable().optional(),
  jids: z.array(z.string().min(1)).optional(),
  scope: BlacklistScopeSchema,
  reason: z.string().max(256).optional(),
});

const BatchPolicySetParamsSchema = z.strictObject({
  accountId: z.string().min(1),
  aliasId: z.string().min(1).nullable().optional(),
  profiles: z.array(PolicyProfileSchema).min(1),
  approvalDefault: MandateApprovalModeSchema.optional(),
  quotas: BatchPolicyQuotasSchema.optional(),
});

const BatchTokenIssueParamsSchema = z.strictObject({
  id: BatchExplicitIdSchema.optional(),
  name: z.string().min(1).max(128),
  accountIds: z.array(z.string().min(1)),
  scopes: z.array(TokenScopeSchema).min(1),
  expiresAt: z.string().min(1).nullable().optional(),
  readAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  identityAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  replacesTokenId: z.string().min(1).optional(),
  permissionTier: PermissionTierSchema.nullable().optional(),
});

const BatchMandateCreateParamsSchema = z.strictObject({
  id: BatchExplicitIdSchema.optional(),
  accountId: z.string().min(1),
  tokenIds: z.array(z.string().min(1)).min(1),
  aliasIds: z.array(z.string().min(1)).min(1),
  actions: z.array(MandateActionSchema).min(1),
  budgetTotal: z.number().int().min(0),
  expiresAt: z.string().min(1),
  approvalMode: MandateApprovalModeSchema.optional(),
  rateLimit: MandateRateLimitSchema.nullable().optional(),
  allowMultiAliasPersonal: z.boolean().optional(),
  allowUnthrottledPersonal: z.boolean().optional(),
});

const BatchMandateRenewParamsSchema = z.strictObject({
  id: BatchExplicitIdSchema.optional(),
  previousMandateId: z.string().min(1),
  tokenIds: z.array(z.string().min(1)).min(1).optional(),
  aliasIds: z.array(z.string().min(1)).min(1).optional(),
  actions: z.array(MandateActionSchema).min(1).optional(),
  budgetTotal: z.number().int().min(0).optional(),
  expiresAt: z.string().min(1),
  approvalMode: MandateApprovalModeSchema.optional(),
  rateLimit: MandateRateLimitSchema.nullable().optional(),
  clearRateLimit: z.boolean().optional(),
  revokePrevious: z.boolean().optional(),
  allowMultiAliasPersonal: z.boolean().optional(),
  allowUnthrottledPersonal: z.boolean().optional(),
});

const BatchElevationGrantParamsSchema = z.strictObject({
  id: BatchExplicitIdSchema.optional(),
  accountId: z.string().min(1),
  tokenId: z.string().min(1),
  actions: z.array(ElevationActionSchema).min(1),
  targetMode: ElevationTargetModeSchema.optional(),
  aliasIds: z.array(z.string().min(1)).optional(),
  budgetTotal: z.number().int().min(1).max(100),
  rateLimit: ElevationRateLimitSchema.nullable().optional(),
  approvalMode: MandateApprovalModeSchema.optional(),
  reason: z.string().min(1).max(256),
  expiresAt: z.string().min(1),
  allowMultiAliasPersonal: z.boolean().optional(),
  allowUnthrottledPersonal: z.boolean().optional(),
});

const BatchOutboxApproveParamsSchema = z.strictObject({
  outboxId: z.string().min(1),
});

// The signed parameters name the exact recipient and content, so the owner approval
// recorded by `outbox:send` can never cover anything other than what was displayed.
const BatchOutboxSendCommonShape = {
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  recipientJid: z.string().min(1),
  tokenId: z.string().min(1),
  idempotencyKey: WaSendTextInputSchema.shape.idempotencyKey,
};

const BatchOutboxSendParamsSchema = z.discriminatedUnion('action', [
  z.strictObject({
    action: z.literal('send:text'),
    ...BatchOutboxSendCommonShape,
    text: WaSendTextInputSchema.shape.text,
  }),
  z.strictObject({
    action: z.literal('send:media'),
    ...BatchOutboxSendCommonShape,
    mediaRef: WaSendMediaInputSchema.shape.mediaRef,
    mediaSha256: z.string().regex(/^[0-9a-f]{64}$/),
    mimeType: AllowedMediaMimeTypeSchema,
    fileName: z.string().min(1).max(255),
    caption: WaSendMediaInputSchema.shape.caption,
  }),
]);

export const BATCH_OPERATION_PARAM_SCHEMAS = Object.freeze({
  'alias:add': BatchAliasAddParamsSchema,
  'alias:update': BatchAliasUpdateParamsSchema,
  'blacklist:add': BatchBlacklistAddParamsSchema,
  'policy:set': BatchPolicySetParamsSchema,
  'token:issue': BatchTokenIssueParamsSchema,
  'mandate:create': BatchMandateCreateParamsSchema,
  'mandate:renew': BatchMandateRenewParamsSchema,
  'elevation:grant': BatchElevationGrantParamsSchema,
  'outbox:approve': BatchOutboxApproveParamsSchema,
  'outbox:send': BatchOutboxSendParamsSchema,
});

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
    ...(alias.source !== undefined ? { source: alias.source } : {}),
  };
}

function getJidKindSafe(jid: string | null | undefined): 'pn' | 'lid' | 'group' | 'unknown' {
  if (typeof jid !== 'string' || jid.trim().length === 0) {
    return 'unknown';
  }
  try {
    return getJidKind(jid);
  } catch {
    return 'unknown';
  }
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
  private readonly approvalNotifier: ApprovalNotifier | undefined;

  private readonly linkSubscribers = new Map<string, Set<(ev: AccountLinkStreamEvent) => void>>();
  private readonly activeBulkBackfills = new Map<string, {
    account: AccountRecord;
    aliasId?: string;
  }>();
  private readonly lastAutoAliasCapWarnAt = new Map<string, number>();
  private dispatchRunning = false;
  private dispatchPending = false;
  private deferredDispatchTimer: ReturnType<typeof setTimeout> | null = null;
  private deferredDispatchDueAtMs: number | null = null;
  private readonly outboxRetryDelaysMs: readonly number[];
  private readonly pendingOutboxRetries = new Map<string, PendingOutboxRetry>();
  private readonly outboxRetryTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private stopped = false;

  public constructor(options: BrokerCoreOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.stepUp = options.stepUp;
    this.rateLimiter = options.rateLimiter;
    this.logger = options.logger;
    this.backupsDir = options.backupsDir;
    this.egress = options.egress;
    this.approvalNotifier = options.approvalNotifier;
    this.outboxRetryDelaysMs = options.outboxRetryDelaysMs ?? OUTBOX_RETRY_DELAYS_MS;
  }

  public stop(): void {
    this.stopped = true;
    this.clearDeferredDispatchTimer();
    for (const timer of this.outboxRetryTimers.values()) {
      clearTimeout(timer);
    }
    this.outboxRetryTimers.clear();
    // A retry that never started was proven unsent, so close it here instead of leaving
    // the row `claimed` for the next start to mark `uncertain`.
    for (const outboxId of [...this.pendingOutboxRetries.keys()]) {
      this.endPendingOutboxRetry(outboxId);
    }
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
    this.stepUp.notifyAcrFallbackOnFirstOnlineSlot(account);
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
        // Layer 0: Drop ALL self-chat inbound and `fromMe` events across PN, LID, remoteJidAlt, and :N device suffixes
        // strictly BEFORE storage, audit, and Agent APIs!
        if (isSelfChatEvent(event.payload, selfIdentities)) {
          return;
        }

        const history = event.payload.history === true;
        const bulk = history ? this.activeBulkBackfills.get(authenticatedSlotId) : undefined;
        if (bulk) {
          const target = this.store.aliases.resolveByJids(account.id, [
            event.payload.remoteJid, event.payload.remoteJidAlt,
          ]);
          if (account.readMode !== 'full' || account.id !== bulk.account.id ||
              account.pnJid !== bulk.account.pnJid || account.lidJid !== bulk.account.lidJid ||
              target.status !== 'matched' || target.alias.id !== bulk.aliasId) {
            return;
          }
        }

        // R4: Learn any observed PN <-> LID correspondence into global `jid_pairs`.
        this.recordObservedJidPair(
          account.id,
          event.payload.remoteJid,
          event.payload.remoteJidAlt,
          event.timestamp,
        );
        this.recordObservedJidPair(
          account.id,
          event.payload.participantJid,
          event.payload.participantAltJid,
          event.timestamp,
        );

        // C5: Auto-extend active blacklists when a paired PN/LID is observed.
        this.autoExtendBlacklistsForPair(
          account.id,
          event.payload.remoteJid,
          event.payload.remoteJidAlt,
        );
        this.autoExtendBlacklistsForPair(
          account.id,
          event.payload.participantJid,
          event.payload.participantAltJid,
        );

        // Layer 1 (C5, M5, R4, #37): Indexed account-wide read/both blacklist pre-storage DROP.
        const isPreStorageBlacklisted = this.store.blacklists.hasActiveMatchByJids(
          account.id,
          [
            event.payload.remoteJid,
            event.payload.remoteJidAlt,
            event.payload.participantJid,
            event.payload.participantAltJid,
          ],
          'read',
          null,
        );
        if (isPreStorageBlacklisted) {
          return;
        }

        // R4: On personal accounts with any active account-wide read/both blacklist,
        // drop group messages whose participant is an unresolved LID-only JID unless opted in.
        if (
          account.role === 'personal' &&
          !account.allowUnresolvedLidAutoAlias &&
          getJidKindSafe(event.payload.remoteJid) === 'group' &&
          getJidKindSafe(event.payload.participantJid) === 'lid' &&
          getJidKindSafe(event.payload.participantAltJid) !== 'pn'
        ) {
          const hasActiveAccountReadBlacklist =
            this.store.blacklists.hasAnyActiveAccountReadBlacklist(account.id);
          if (hasActiveAccountReadBlacklist) {
            const relatedParticipantJids = this.store.jidPairs.resolveRelatedJids(account.id, [
              event.payload.participantJid,
            ]);
            const hasKnownPn = relatedParticipantJids.some((jid) => getJidKindSafe(jid) === 'pn');
            if (!hasKnownPn) {
              return;
            }
          }
        }

        // Layer 2: Resolve chat alias, deterministically merging auto/owner conflicts (M2/R6)
        // or creating an HMAC auto-alias in an open read mode (C2/C5/H4/M3/R13).
        const alias = this.resolveOrCreateInboundChatAlias(account, event.payload);
        if (alias === null) {
          return;
        }
        const ownerOnAuto = event.payload.fromMe && alias.source === 'auto';
        if ((ownerOnAuto || isFullSyncAlias(alias.alias)) &&
            (account.readMode !== 'full' || !isAccountAutoAliasEligible(account).enabled)) {
          return;
        }

        let participantAliasId: string | undefined;
        let normalizedParticipantJid: string | undefined;
        if (alias.type === 'group') {
          if (
            typeof event.payload.participantJid === 'string' &&
            event.payload.participantJid.trim().length > 0
          ) {
            try {
              normalizedParticipantJid = normalizeJid(event.payload.participantJid);
            } catch {
              normalizedParticipantJid = event.payload.participantJid.trim().toLowerCase();
            }
          }
          const participantResolution = this.store.aliases.resolveByJids(account.id, [
            event.payload.participantJid,
            event.payload.participantAltJid,
          ]);
          if (participantResolution.status === 'matched') {
            participantAliasId = participantResolution.alias.id;
          } else if (participantResolution.status === 'conflict') {
            const resolvedParticipant = this.resolveAliasConflict(
              account.id,
              participantResolution.aliases,
            );
            if (resolvedParticipant !== null) {
              participantAliasId = resolvedParticipant.id;
            } else {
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
          history,
          fullOnly: ownerOnAuto || (history && account.readMode === 'full'),
          origin,
          ...(participantAliasId !== undefined ? { participantAliasId } : {}),
          ...(normalizedParticipantJid !== undefined
            ? { participantJid: normalizedParticipantJid }
            : {}),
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
        let purgedAutoAliases: readonly {
          readonly aliasId: string;
          readonly alias: string;
          readonly jid: string;
          readonly purgedMessagesCount: number;
        }[];
        try {
          const result = this.store.accounts.updateWithSelfChatPurge(account.id, {
            status: 'connected',
            disconnectReason: null,
            linkedAt: account.linkedAt ?? event.timestamp,
            ...(event.payload.pnJid !== undefined ? { pnJid: event.payload.pnJid } : {}),
            ...(event.payload.lidJid !== undefined ? { lidJid: event.payload.lidJid } : {}),
          });
          updated = result.account;
          purgedAutoAliases = result.purgedAutoAliases;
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
        this.auditPurgedSelfChatAutoAliases(updated.id, purgedAutoAliases, 'transport', authenticatedSlotId);
        this.syncKnownChatAliases(updated);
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
        this.stepUp.notifyAcrFallbackOnFirstOnlineSlot(updated);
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
          this.syncKnownChatAliases(account, event.payload.chats);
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

  private recordObservedJidPair(
    accountId: string,
    jidA: string | undefined,
    jidB: string | undefined,
    timestamp: string,
  ): void {
    if (typeof jidA !== 'string' || typeof jidB !== 'string') {
      return;
    }
    const kindA = getJidKindSafe(jidA);
    const kindB = getJidKindSafe(jidB);
    try {
      if (kindA === 'pn' && kindB === 'lid') {
        this.store.jidPairs.recordPair(accountId, jidA, jidB, timestamp);
      } else if (kindA === 'lid' && kindB === 'pn') {
        this.store.jidPairs.recordPair(accountId, jidB, jidA, timestamp);
      }
    } catch {
      // Malformed JIDs are ignored fail-closed.
    }
  }

  private autoExtendBlacklistsForPair(
    accountId: string,
    jidA: string | undefined,
    jidB: string | undefined,
  ): void {
    if (typeof jidA !== 'string' || typeof jidB !== 'string') {
      return;
    }
    let normA: string;
    let normB: string;
    try {
      normA = normalizeJid(jidA);
      normB = normalizeJid(jidB);
    } catch {
      return;
    }
    if (normA === normB) {
      return;
    }
    // #37: Use indexed lookup on `chat_blacklist_jids (account_id, jid)` instead of full scan.
    const matchingIds = this.store.blacklists.findActiveIdsMatchingJids(
      accountId,
      [normA, normB],
      'both',
      null,
    );
    for (const entryId of matchingIds) {
      try {
        this.store.blacklists.addJidsToEntry(entryId, [normA, normB]);
      } catch {
        // Best-effort extension; jid_pairs still expands queries dynamically.
      }
    }
  }

  private resolveAliasConflict(
    accountId: string,
    aliases: readonly AliasRecord[],
  ): AliasRecord | null {
    const ownerAliases = aliases.filter((a) => a.source === 'owner');
    const autoAliases = aliases.filter((a) => a.source === 'auto');

    // Never inherit a different alias's permissions through an observed JID pair.
    if (ownerAliases.length >= 2 || aliases.some((a) => isHistoryAlias(a.alias))) {
      return null;
    }

    if (ownerAliases.length === 1 && ownerAliases[0] !== undefined && autoAliases.length >= 1) {
      let target = ownerAliases[0];
      for (const autoAlias of autoAliases) {
        if (autoAlias.type !== target.type) {
          return null;
        }
        const merged = this.store.aliases.mergeAliases(accountId, autoAlias.id, target.id);
        target = merged.mergedAlias;
        this.store.audit.append({
          severity: 'info',
          eventType: 'alias_merged',
          actorType: 'broker',
          actorId: 'broker',
          accountId,
          aliasId: target.id,
          metadata: {
            mergedFrom: autoAlias.id,
            targetAliasId: target.id,
            reason: 'auto_into_owner',
          },
        });
      }
      return target;
    }

    if (ownerAliases.length === 0 && autoAliases.length >= 2) {
      const sorted = [...autoAliases].sort((a, b) => {
        const cmp = a.createdAt.localeCompare(b.createdAt);
        return cmp !== 0 ? cmp : a.id.localeCompare(b.id);
      });
      let target = sorted[0];
      if (target === undefined) {
        return null;
      }
      for (let i = 1; i < sorted.length; i += 1) {
        const newer = sorted[i];
        if (newer?.type !== target.type) {
          return null;
        }
        const merged = this.store.aliases.mergeAliases(accountId, newer.id, target.id);
        target = merged.mergedAlias;
        this.store.audit.append({
          severity: 'info',
          eventType: 'alias_merged',
          actorType: 'broker',
          actorId: 'broker',
          accountId,
          aliasId: target.id,
          metadata: {
            mergedFrom: newer.id,
            targetAliasId: target.id,
            reason: 'auto_into_auto',
          },
        });
      }
      return target;
    }

    return null;
  }

  private emitAutoAliasCapWarnOnce(
    accountId: string,
    capKind: 'account_cap' | 'hourly_cap',
    metadata: Record<string, unknown>,
  ): void {
    const key = `${accountId}:${capKind}`;
    const nowMs = Date.now();
    const lastWarn = this.lastAutoAliasCapWarnAt.get(key) ?? 0;
    if (nowMs - lastWarn < AUTO_ALIAS_CAP_WARN_WINDOW_MS) {
      return;
    }
    this.lastAutoAliasCapWarnAt.set(key, nowMs);
    this.store.audit.append({
      severity: 'warn',
      eventType:
        capKind === 'account_cap' ? 'auto_alias_cap_reached' : 'auto_alias_hourly_cap_reached',
      actorType: 'broker',
      actorId: 'broker',
      accountId,
      metadata,
    });
  }

  private canCreateAutoAlias(account: AccountRecord): boolean {
    const autoCount = this.store.aliases.countAutoByAccount(account.id);
    if (autoCount >= MAX_AUTO_ALIASES_PER_ACCOUNT) {
      this.emitAutoAliasCapWarnOnce(account.id, 'account_cap', {
        autoAliasCount: autoCount,
        autoAliasCap: MAX_AUTO_ALIASES_PER_ACCOUNT,
      });
      return false;
    }
    const oneHourAgoIso = new Date(Date.now() - 3_600_000).toISOString();
    const hourlyCount = this.store.aliases.countAutoCreatedSince(account.id, oneHourAgoIso);
    if (hourlyCount >= MAX_AUTO_ALIASES_PER_HOUR) {
      this.emitAutoAliasCapWarnOnce(account.id, 'hourly_cap', {
        hourlyAutoAliasCount: hourlyCount,
        hourlyAutoAliasCap: MAX_AUTO_ALIASES_PER_HOUR,
      });
      return false;
    }
    return true;
  }

  private syncKnownChatAliases(
    account: AccountRecord,
    chats?: readonly { readonly jid: string }[],
  ): number {
    if (account.readMode !== 'full' || !isAccountAutoAliasEligible(account).enabled) {
      return 0;
    }
    let skipped = 0;
    for (const chat of chats ?? this.store.knownChats.listByAccount(account.id)) {
      if (!isAutoAliasAllowedJid(chat.jid)) {
        skipped++;
        continue;
      }
      const related = this.store.jidPairs.resolveRelatedJids(account.id, [chat.jid]);
      if (
        related.some(jid => isSelfChatTarget(jid, account)) ||
        this.store.blacklists.hasActiveMatchByJids(account.id, [chat.jid], 'read', null)
      ) {
        skipped++;
        continue;
      }
      const [alt, extra] = related.filter(jid => jid !== normalizeJid(chat.jid));
      if (extra !== undefined) {
        skipped++;
        continue;
      }
      const alias = this.resolveOrCreateInboundChatAlias(account, {
        messageId: 'known-chat',
        remoteJid: chat.jid,
        remoteJidAlt: alt,
        fromMe: false,
      }, true);
      if (alias === null) {
        skipped++;
      }
    }
    return skipped;
  }

  private resolveOrCreateInboundChatAlias(
    account: AccountRecord,
    payload: {
      readonly messageId: string;
      readonly remoteJid: string;
      readonly remoteJidAlt?: string;
      readonly fromMe: boolean;
      readonly history?: boolean;
    },
    knownChat = false,
  ): AliasRecord | null {
    const chatResolution = this.store.aliases.resolveByJids(account.id, [
      payload.remoteJid,
      payload.remoteJidAlt,
    ]);
    if (chatResolution.status === 'matched') {
      if (!isFullSyncAlias(chatResolution.alias.alias) || account.readMode !== 'all_except_blacklist') {
        return chatResolution.alias;
      }
      if (knownChat || payload.history || payload.fromMe ||
          this.store.messages.hasStoredMessage(account.id, payload.messageId) ||
          this.store.blacklists.resolveExcludedAliasIds(account.id, null, 'read').has(chatResolution.alias.id)) {
        return null;
      }
    }
    if (chatResolution.status === 'conflict') {
      if (knownChat) {
        return null;
      }
      const merged = this.resolveAliasConflict(account.id, chatResolution.aliases);
      if (merged !== null) {
        return merged;
      }
      this.logger.warn(
        {
          accountId: account.id,
          messageId: payload.messageId,
          conflictingAliasIds: chatResolution.aliases.map((a) => a.id),
        },
        'Dropping inbound message whose chat JIDs resolved to conflicting aliases',
      );
      return null;
    }

    // Live activation after a downgrade must pass the same guards as new discovery.
    const eligibility = isAccountAutoAliasEligible(account);
    if (!eligibility.enabled) {
      return null;
    }
    if (payload.fromMe && account.readMode !== 'full') {
      return null;
    }
    if (!isAutoAliasAllowedJid(payload.remoteJid)) {
      return null;
    }

    const remoteKind = getJidKindSafe(payload.remoteJid);
    const altValid =
      typeof payload.remoteJidAlt === 'string' &&
      payload.remoteJidAlt.trim().length > 0 &&
      isAutoAliasAllowedJid(payload.remoteJidAlt);
    const altKind = altValid ? getJidKindSafe(payload.remoteJidAlt) : 'unknown';

    // C5 & #25: Unresolved LID quarantine unless account explicitly opted in.
    // A LID+LID pair is still unresolved; require `altKind === 'pn'`.
    if (remoteKind === 'lid' && altKind !== 'pn' && !account.allowUnresolvedLidAutoAlias) {
      return null;
    }

    const syncOnly = knownChat || payload.fromMe;
    if (!knownChat && !this.canCreateAutoAlias(account)) {
      return null;
    }

    if (chatResolution.status === 'matched') {
      try {
        return this.store.aliases.activateFullSyncAlias(chatResolution.alias.id);
      } catch {
        this.logger.warn({ accountId: account.id }, 'Failed to activate history alias for live reads');
        return null;
      }
    }

    const normalizedRemote = normalizeJid(payload.remoteJid);
    const normalizedAlt =
      altValid && typeof payload.remoteJidAlt === 'string'
        ? normalizeJid(payload.remoteJidAlt)
        : undefined;

    const aliasType: AliasType = remoteKind === 'group' ? 'group' : 'dm';
    let primaryJid = normalizedRemote;
    const altJids: string[] = [];
    if (aliasType === 'dm' && normalizedAlt !== undefined && normalizedAlt !== normalizedRemote) {
      if (remoteKind === 'lid' && altKind === 'pn') {
        primaryJid = normalizedAlt;
        altJids.push(normalizedRemote);
      } else {
        altJids.push(normalizedAlt);
      }
    }

    const brokerHmacKey = this.store.brokerKeys.getOrCreateKey(AUTO_ALIAS_HMAC_KEY_NAME);

    // R13: Deterministic HMAC auto-alias naming with 12 -> 16 -> 24 hex collision fallback.
    for (const hexLength of syncOnly ? [12] : AUTO_ALIAS_HEX_LENGTH_FALLBACKS) {
      const autoName = computeAutoAliasName(brokerHmacKey, account.id, primaryJid, hexLength);
      const candidateName = syncOnly
        ? FULL_SYNC_ALIAS_PREFIX + autoName.slice(AUTO_ALIAS_PREFIX.length)
        : autoName;
      if (this.store.aliases.getByName(account.id, candidateName) !== null) {
        continue;
      }
      try {
        return this.store.aliases.create({
          accountId: account.id,
          alias: candidateName,
          jid: primaryJid,
          ...(altJids.length > 0 ? { altJids } : {}),
          type: aliasType,
          // H5: Never set displayName from untrusted WhatsApp pushName.
          displayName: candidateName,
          allowlisted: false,
          source: 'auto',
        });
      } catch (err) {
        this.logger.warn(
          {
            accountId: account.id,
            candidateName,
            err: err instanceof Error ? err.message : 'unknown',
          },
          'Auto-alias creation attempt collided or failed; trying longer HMAC prefix',
        );
      }
    }

    this.store.audit.append({
      severity: 'warn',
      eventType: 'auto_alias_name_collision',
      actorType: 'broker',
      actorId: 'broker',
      accountId: account.id,
      metadata: { reason: 'hmac_collision_exhausted' },
    });
    return null;
  }

  private auditPurgedSelfChatAutoAliases(
    accountId: string,
    purgedAutoAliases: readonly {
      readonly aliasId: string;
      readonly alias: string;
      readonly jid: string;
      readonly purgedMessagesCount: number;
    }[],
    actorType: 'owner' | 'transport' | 'broker',
    actorId: string,
  ): void {
    for (const purged of purgedAutoAliases) {
      this.store.audit.append({
        severity: 'high',
        eventType: 'auto_alias_purged_self_chat',
        actorType,
        actorId,
        accountId,
        aliasId: purged.aliasId,
        metadata: {
          alias: purged.alias,
          purgedMessagesCount: purged.purgedMessagesCount,
        },
      });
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
    const elevationGrant =
      item.elevationGrantId !== null ? this.store.elevations.getById(item.elevationGrantId) : null;

    const nowMs = now !== undefined ? Date.parse(now) : Date.now();
    let mandateRateUsedInWindow: number | undefined;
    if (phase === 'claim' && mandate?.rateLimit !== null && mandate?.rateLimit !== undefined) {
      const windowStartIso = new Date(
        nowMs - mandate.rateLimit.periodSeconds * 1000,
      ).toISOString();
      mandateRateUsedInWindow = this.store.outbox.countMandateUsageInWindow(
        mandate.id,
        windowStartIso,
        item.id,
      );
    }

    let elevationRateUsedInWindow: number | undefined;
    if (
      phase === 'claim' &&
      elevationGrant?.rateLimit !== null &&
      elevationGrant?.rateLimit !== undefined
    ) {
      const windowStartIso = new Date(
        nowMs - elevationGrant.rateLimit.periodSeconds * 1000,
      ).toISOString();
      elevationRateUsedInWindow = this.store.outbox.countElevationUsageInWindow(
        elevationGrant.id,
        windowStartIso,
        item.id,
      );
    }

    const writeBlacklisted = this.isAliasWriteBlacklisted(item.accountId, item.tokenId, alias);

    const result = reevaluateOutboxAuthorization({
      phase,
      outbox: item,
      token,
      account,
      alias,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandate,
      ...(item.authPath === 'open'
        ? {
            openCandidates: {
              mandates: this.store.mandates.listByAccount(item.accountId),
              elevationGrants: token?.permissionTier === 'L4'
                ? this.store.elevations.list({
                    accountId: item.accountId,
                    tokenId: item.tokenId,
                    includeInactive: true,
                  })
                : [],
            },
          }
        : {}),
      ...(mandateRateUsedInWindow !== undefined ? { mandateRateUsedInWindow } : {}),
      elevationGrant,
      ...(elevationRateUsedInWindow !== undefined ? { elevationRateUsedInWindow } : {}),
      writeBlacklisted,
      getAccountUsageInWindow: this.buildAccountUsageGetter(item.accountId, nowMs, item.id),
      ...(now !== undefined ? { now } : {}),
    });

    if (!result.allowed) {
      if (result.claimAction === 'skip') {
        return {
          allowed: false,
          defer: true,
          ...(result.retryAtMs !== undefined ? { retryAtMs: result.retryAtMs } : {}),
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
        const quotaRetries = new Map<string, number>();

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
              reevaluate: (row) => {
                const result = this.reevaluateOutboxRow('claim', row);
                if (!result.allowed && result.retryAtMs !== undefined) {
                  quotaRetries.set(row.id, result.retryAtMs);
                } else {
                  quotaRetries.delete(row.id);
                }
                return result;
              },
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
                  ...(cancelled.authPath !== null ? { authPath: cancelled.authPath } : {}),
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

            // A send is retried only when it is proven that nothing reached WhatsApp:
            // the transport answered `failed_prewrite` with a transient code, and before
            // each new attempt the slot has no record of the outbox id. Every other
            // outcome, including `uncertain` and RPC errors, is final after one attempt.
            const outcome = await this.dispatchClaimedOnce(
              account.slotId,
              claimed,
              messageId,
              alias,
            );
            this.settleDispatchAttempt(claimed, 1, outcome, alias.jid);
          }
        }

        if (skippedRateLimitedIds.size > 0 && !this.isStopped()) {
          this.scheduleDeferredDispatchForSkipped(skippedRateLimitedIds, quotaRetries);
        }

        // Last in the pass: the first claim above must stay synchronous, because the send
        // response reports the messageId that the claim assigns.
        processed += await this.dispatchDueOutboxRetries();
      } while (this.hasPendingDispatch() && !this.isStopped());
    } finally {
      this.dispatchRunning = false;
    }

    return processed;
  }

  private recordOutboxOutcome(
    item: OutboxRecord,
    outcome: TransportSendResult,
    auditErrorCode?: string,
  ): void {
    const updated = this.store.outbox.recordDispatchOutcome(item.id, outcome);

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
        ...(auditErrorCode !== undefined
          ? { errorCode: auditErrorCode }
          : updated.errorCode !== undefined
            ? { errorCode: updated.errorCode }
            : {}),
        ...(outcome.outcome === 'failed_prewrite' && outcome.fallback !== undefined
          ? { fallback: outcome.fallback }
          : {}),
      },
    });
  }

  /**
   * Records the outcome of the `attempts`-th attempt, or keeps the row `claimed` and
   * schedules the next one. The budget is refunded once, when the outcome is recorded.
   */
  private settleDispatchAttempt(
    item: OutboxRecord,
    attempts: number,
    outcome: TransportSendResult,
    recipientJid: string,
  ): void {
    const delayMs = this.outboxRetryDelaysMs[attempts - 1];
    if (
      outcome.outcome !== 'failed_prewrite' ||
      !OUTBOX_RETRYABLE_ERROR_CODES.has(outcome.errorCode) ||
      delayMs === undefined ||
      this.isStopped()
    ) {
      this.pendingOutboxRetries.delete(item.id);
      this.recordOutboxOutcome(item, outcome);
      return;
    }

    const state: PendingOutboxRetry = {
      attempts,
      dueAtMs: Date.now() + delayMs,
      lastOutcome: outcome,
      recipientJid,
    };
    this.pendingOutboxRetries.set(item.id, state);
    this.store.audit.append({
      severity: 'info',
      eventType: 'outbox_retry_scheduled',
      actorType: 'broker',
      actorId: 'broker',
      accountId: item.accountId,
      aliasId: item.aliasId,
      outboxId: item.id,
      mandateId: item.mandateId,
      metadata: {
        action: item.action,
        attempt: attempts,
        delayMs,
        errorCode: outcome.errorCode,
      },
    });

    const timer = setTimeout(() => {
      this.outboxRetryTimers.delete(item.id);
      // Timers can fire a hair before Date.now() reaches the due time.
      state.dueAtMs = Math.min(state.dueAtMs, Date.now());
      this.triggerOutboxDispatch();
    }, delayMs);
    timer.unref();
    this.outboxRetryTimers.set(item.id, timer);
  }

  private forgetOutboxRetry(outboxId: string): void {
    const timer = this.outboxRetryTimers.get(outboxId);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.outboxRetryTimers.delete(outboxId);
    }
    this.pendingOutboxRetries.delete(outboxId);
  }

  /**
   * Drops a waiting retry and records its last outcome as final. Used when the retry
   * must not run any more: an orderly stop, or the owner or agent asking to cancel.
   * A failure is logged so that it never blocks the caller or the other retries.
   */
  private endPendingOutboxRetry(outboxId: string): void {
    const state = this.pendingOutboxRetries.get(outboxId);
    this.forgetOutboxRetry(outboxId);
    if (state === undefined) {
      return;
    }
    try {
      const row = this.store.outbox.getById(outboxId);
      if (row?.status === 'claimed') {
        this.recordOutboxOutcome(row, state.lastOutcome);
      }
    } catch (err) {
      this.logger.error(
        { outboxId, err: err instanceof Error ? err.message : 'unknown' },
        'Closing a pending outbox retry failed',
      );
    }
  }

  private async dispatchDueOutboxRetries(): Promise<number> {
    let handled = 0;
    const nowMs = Date.now();
    const dueIds = [...this.pendingOutboxRetries]
      .filter(([, state]) => state.dueAtMs <= nowMs)
      .map(([outboxId]) => outboxId);

    for (const outboxId of dueIds) {
      if (this.isStopped()) {
        break;
      }
      const state = this.pendingOutboxRetries.get(outboxId);
      if (state === undefined) {
        continue;
      }
      // Own the retry while it runs so that nothing else can pick it up.
      this.forgetOutboxRetry(outboxId);
      handled += 1;
      try {
        await this.runOutboxRetry(outboxId, state);
      } catch (err) {
        // The row stays `claimed`; startup recovery resolves it.
        this.logger.error(
          { outboxId, err: err instanceof Error ? err.message : 'unknown' },
          'Outbox retry failed',
        );
      }
    }
    return handled;
  }

  private async runOutboxRetry(outboxId: string, state: PendingOutboxRetry): Promise<void> {
    // A receipt or a recovery may have moved the row while it waited.
    const row = this.store.outbox.getById(outboxId);
    if (row?.status !== 'claimed' || row.messageId === null) {
      return;
    }
    const messageId = row.messageId;
    const consumeAttempt = (): void => {
      this.settleDispatchAttempt(row, state.attempts + 1, state.lastOutcome, state.recipientJid);
    };

    const slotId = this.store.accounts.getById(row.accountId)?.slotId;
    if (!slotId || !this.slotRpc.isSlotOnline(slotId)) {
      consumeAttempt();
      return;
    }

    let seen: boolean;
    try {
      seen = (await this.slotRpc.queryOutboxSeen(slotId, outboxId)).seen;
    } catch {
      seen = true;
    }
    if (seen) {
      this.recordOutboxOutcome(row, state.lastOutcome);
      return;
    }
    if (this.isStopped()) {
      return;
    }

    // Authorization is judged after the query, with nothing awaited before the send, so
    // that a revocation during the query is seen.
    const current = this.store.outbox.getById(outboxId);
    if (current?.status !== 'claimed' || current.messageId !== messageId) {
      return;
    }
    if (!this.slotRpc.isSlotOnline(slotId)) {
      consumeAttempt();
      return;
    }
    const reeval = this.reevaluateOutboxRow('claim', current);
    if (!reeval.allowed && reeval.defer !== true) {
      this.recordOutboxOutcome(current, state.lastOutcome, reeval.errorCode);
      return;
    }
    if (!reeval.allowed) {
      consumeAttempt();
      return;
    }
    const alias = this.store.aliases.getById(current.aliasId);
    if (alias === null) {
      this.recordOutboxOutcome(current, { outcome: 'failed_prewrite', errorCode: 'ERR_NOT_FOUND' });
      return;
    }
    if (alias.jid !== state.recipientJid) {
      this.recordOutboxOutcome(current, state.lastOutcome, 'ERR_POLICY_DENIED');
      return;
    }

    const outcome = await this.dispatchClaimedOnce(slotId, current, messageId, alias);
    this.settleDispatchAttempt(current, state.attempts + 1, outcome, state.recipientJid);
  }

  private windowRetryDelay(expiresAtMs: number, nowMs: number): number {
    return Math.min(
      DEFERRED_DISPATCH_MAX_DELAY_MS,
      Math.max(
        DEFERRED_DISPATCH_MIN_DELAY_MS,
        expiresAtMs - nowMs + DEFERRED_DISPATCH_WINDOW_CUSHION_MS,
      ),
    );
  }

  private scheduleDeferredDispatchForSkipped(
    skippedOutboxIds: Iterable<string>,
    quotaRetries: ReadonlyMap<string, number>,
  ): void {
    const nowMs = Date.now();
    let earliestDelayMs: number | null = null;

    for (const outboxId of skippedOutboxIds) {
      const item = this.store.outbox.getById(outboxId);
      if (item?.status !== 'queued') {
        continue;
      }
      const quotaRetry = quotaRetries.get(outboxId);
      if (quotaRetry !== undefined) {
        const delay = this.windowRetryDelay(quotaRetry, nowMs);
        earliestDelayMs = Math.min(earliestDelayMs ?? delay, delay);
        continue;
      }
      let periodSeconds: number;
      let oldestAt: string | null;

      if (item.mandateId !== null) {
        const mandate = this.store.mandates.getById(item.mandateId);
        if (mandate?.rateLimit === null || mandate?.rateLimit === undefined) {
          continue;
        }
        periodSeconds = mandate.rateLimit.periodSeconds;
        const windowStartIso = new Date(nowMs - periodSeconds * 1000).toISOString();
        oldestAt = this.store.outbox.getOldestActiveWindowEntryTime(mandate.id, windowStartIso);
      } else if (item.elevationGrantId !== null) {
        const grant = this.store.elevations.getById(item.elevationGrantId);
        if (grant?.rateLimit === null || grant?.rateLimit === undefined) {
          continue;
        }
        periodSeconds = grant.rateLimit.periodSeconds;
        const windowStartIso = new Date(nowMs - periodSeconds * 1000).toISOString();
        oldestAt = this.store.outbox.getOldestActiveElevationWindowEntryTime(
          grant.id,
          windowStartIso,
        );
      } else {
        continue;
      }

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
      const expiresAtMs = oldestMs + periodSeconds * 1000;
      const candidateDelay = this.windowRetryDelay(expiresAtMs, nowMs);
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

  public purgeExpiredStepUpRecords(now?: Date): number {
    return this.store.stepUp.purgeExpiredChallenges((now ?? new Date()).getTime());
  }

  // ==========================================================================
  // Owner Plane Operations (Tasks 6.1, 6.3, 6.4)
  // ==========================================================================

  private computeAutoAliasState(account: AccountRecord): AutoAliasState {
    const autoAliasCount = this.store.aliases.countAutoByAccount(account.id);
    const eligibility = isAccountAutoAliasEligible(account);
    if (account.readMode !== 'all_except_blacklist' && account.readMode !== 'full') {
      return {
        enabled: false,
        disabledReason: null,
        autoAliasCount,
        autoAliasCap: MAX_AUTO_ALIASES_PER_ACCOUNT,
      };
    }
    if (!eligibility.enabled) {
      return {
        enabled: false,
        disabledReason: 'missing_self_identity',
        autoAliasCount,
        autoAliasCap: MAX_AUTO_ALIASES_PER_ACCOUNT,
      };
    }
    if (autoAliasCount >= MAX_AUTO_ALIASES_PER_ACCOUNT) {
      return {
        enabled: false,
        disabledReason: 'cap_reached',
        autoAliasCount,
        autoAliasCap: MAX_AUTO_ALIASES_PER_ACCOUNT,
      };
    }
    return {
      enabled: true,
      disabledReason: null,
      autoAliasCount,
      autoAliasCap: MAX_AUTO_ALIASES_PER_ACCOUNT,
    };
  }

  private withAutoAliasState(account: AccountRecord): Account {
    return {
      ...account,
      autoAliasState: this.computeAutoAliasState(account),
    };
  }

  public getHealth(): BrokerHealthReport {
    const pragmas = this.store.getPragmaStatus();
    const mountInfo = this.store.database.mountInfo;
    const endpoints = this.slotRpc.listSlotEndpoints();
    const accounts = this.store.accounts.list();
    const autoAliasState: Record<string, AutoAliasState> = {};
    for (const account of accounts) {
      autoAliasState[account.id] = this.computeAutoAliasState(account);
    }

    return {
      status: 'ok',
      stepUpEnrolled: this.stepUp.isEnrolled(),
      capabilities: [...GATEWAY_CAPABILITIES],
      autoAliasState,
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
    readonly factor: BrokerFactorEnrollmentInput;
  }): StepUpEnrollResponse {
    return this.stepUp.bootstrapInit(input);
  }

  public async ownerCreateStepUpChallenge(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly mode?: StepUpChallengeMode;
    readonly factorId?: string;
    readonly accountId?: string;
    readonly notifyOwner?: boolean;
  }): Promise<StepUpChallengeResponse> {
    const { notifyOwner, ...challengeInput } = input;
    const challenge = await this.stepUp.createChallenge(challengeInput);
    if (notifyOwner !== true) {
      return challenge;
    }
    // Only a passkey challenge in factor mode carries a link the owner can approve.
    const ownerNotified =
      this.approvalNotifier !== undefined &&
      challenge.mode === 'factor' &&
      challenge.factorType === 'passkey' &&
      (await this.approvalNotifier.notify(challenge));
    return { ...challenge, ownerNotified };
  }

  public ownerGetStepUpChallengeDetails(challengeId: string): StepUpChallengeDetailsView {
    return this.stepUp.getChallengeDetails(challengeId);
  }

  public ownerAssertStepUpChallenge(
    challengeId: string,
    assertion: WebAuthnAssertion,
  ): StepUpAssertResponse {
    const asserted = this.stepUp.assertChallenge(challengeId, assertion);
    const outboxId = this.store.stepUp.getChallengeById(challengeId)?.autoApproveOutboxId ?? null;
    if (outboxId !== null) {
      this.approveOutboxForAutoLink(challengeId, outboxId);
    }
    return asserted;
  }

  // The assertion already succeeded, so a failed approval never fails the response. The shared
  // approval path re-binds the signed challenge to the row's current payload and consumes it.
  private approveOutboxForAutoLink(challengeId: string, outboxId: string): void {
    const row = this.store.outbox.getById(outboxId);
    try {
      const view = this.ownerApproveOutbox({ outboxId, stepUp: { challengeId } });
      if (view.status !== 'cancelled') {
        return;
      }
      this.auditAutoApprovalFailed(row, challengeId, view.errorCode ?? 'ERR_POLICY_DENIED');
    } catch (err) {
      this.auditAutoApprovalFailed(row, challengeId, isGatewayError(err) ? err.code : 'ERR_INTERNAL');
    }
  }

  private auditAutoApprovalFailed(
    row: OutboxRecord | null,
    challengeId: string,
    errorCode: string,
  ): void {
    this.store.audit.append({
      severity: 'warn',
      eventType: 'outbox_auto_approval_failed',
      actorType: 'broker',
      actorId: 'broker',
      ...(row !== null ? { accountId: row.accountId, aliasId: row.aliasId, outboxId: row.id } : {}),
      metadata: { challengeId, errorCode },
    });
  }

  /**
   * For opted-in principals, sends the owner a passkey link for a send that is waiting on approval.
   * Never returns the link or challenge id: the agent only learns that the owner was asked.
   * Delivery runs in the background and must never fail or delay the agent's send.
   */
  private withOwnerApprovalLink<T extends { readonly outboxId: string }>(
    response: T,
    principalId: string,
    options?: { readonly deferDispatch?: boolean },
  ): T | (T & { readonly ownerNotice: 'requested' }) {
    const notifier = this.approvalNotifier;
    if (options?.deferDispatch === true || notifier?.isAutoApprovalPrincipal(principalId) !== true) {
      return response;
    }
    const row = this.store.outbox.getById(response.outboxId);
    if (row?.status !== 'pending_approval' || !this.store.stepUp.hasActivePasskeyFactor()) {
      return response;
    }
    const requested = { ...response, ownerNotice: 'requested' as const };
    if (this.store.stepUp.findLiveAutoApproveChallenge(row.id) !== null) {
      return requested;
    }

    let challenge: StepUpChallengeResponse;
    try {
      // All or nothing: a challenge nobody was told about must not outlive a failed setup.
      challenge = this.store.database.transaction(() => {
        const created = this.stepUp.createAutoApprovalChallenge({ outboxId: row.id, principalId });
        this.store.audit.append({
          severity: 'info',
          eventType: 'outbox_auto_approval_requested',
          actorType: 'broker',
          actorId: 'broker',
          accountId: row.accountId,
          aliasId: row.aliasId,
          outboxId: row.id,
          metadata: { challengeId: created.challengeId },
        });
        return created;
      });
    } catch (err) {
      this.logger.warn(
        { code: isGatewayError(err) ? err.code : 'unknown', outboxId: row.id },
        'Automatic approval link not created',
      );
      return response;
    }

    const invalidate = (): void => {
      this.store.stepUp.invalidateChallenge(challenge.challengeId);
    };
    void notifier
      .notify(challenge)
      .then((delivered) => {
        if (!delivered) {
          invalidate();
        }
      })
      .catch((err: unknown) => {
        this.logger.warn(
          { err: err instanceof Error ? err.message : 'unknown' },
          'Automatic approval link delivery failed',
        );
        try {
          invalidate();
        } catch {
          // The store may already be closed during shutdown.
        }
      });
    return requested;
  }

  public ownerCreatePasskeyPopChallenge(input: {
    readonly publicKeySpkiBase64?: string;
    readonly publicKeySpkiSha256?: string;
    readonly coseAlgorithm?: WebAuthnCoseAlgorithm;
    readonly rpId: string;
  }): PasskeyPopChallengeResponse {
    return this.stepUp.createPasskeyPopChallenge(input);
  }

  public ownerListStepUpFactors(includeRevoked = false): StepUpFactorPublicView[] {
    return this.stepUp.listFactors(includeRevoked);
  }

  public ownerEnrollStepUpFactor(input: {
    readonly factor: BrokerFactorEnrollmentInput;
    readonly deactivateExisting: boolean;
    readonly passphraseSaltHex?: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): StepUpEnrollResponse {
    return this.stepUp.enrollFactorWithStepUp(input);
  }

  public ownerRevokeStepUpFactor(input: {
    readonly factorId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly factor: StepUpFactorPublicView } {
    return this.stepUp.revokeFactorWithStepUp(input);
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
    readonly readMode?: AccountReadMode;
    readonly writeScope?: AccountWriteScope;
    readonly openApproval?: AccountOpenApproval;
    readonly mediaApproval?: AccountMediaApproval;
    readonly sendQuota?: AccountSendQuota;
    readonly allowUnresolvedLidAutoAlias?: boolean;
    readonly purgeAutoAliases?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): Account {
    const normalizedDisplayName = input.displayName?.trim();
    if (normalizedDisplayName === '') {
      throw new GatewayError('ERR_VALIDATION', 'Account displayName must not be empty', {
        field: 'displayName',
      });
    }
    const normalizedRole = input.role !== undefined ? normalizeAccountRole(input.role) : undefined;
    const normalizedReadMode =
      input.readMode !== undefined ? normalizeAccountReadMode(input.readMode) : undefined;
    const normalizedWriteScope =
      input.writeScope !== undefined ? normalizeAccountWriteScope(input.writeScope) : undefined;
    const normalizedOpenApproval =
      input.openApproval !== undefined
        ? normalizeAccountOpenApproval(input.openApproval)
        : undefined;
    const normalizedMediaApproval =
      input.mediaApproval !== undefined
        ? normalizeAccountMediaApproval(input.mediaApproval)
        : undefined;
    const normalizedSendQuota =
      input.sendQuota !== undefined ? normalizeAccountSendQuota(input.sendQuota) : undefined;
    const hasAxisFields =
      normalizedWriteScope !== undefined ||
      normalizedOpenApproval !== undefined ||
      normalizedMediaApproval !== undefined ||
      normalizedSendQuota !== undefined;

    if (
      normalizedDisplayName === undefined &&
      normalizedRole === undefined &&
      normalizedReadMode === undefined &&
      !hasAxisFields &&
      input.allowUnresolvedLidAutoAlias === undefined &&
      input.purgeAutoAliases === undefined
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Account update requires at least one updatable field',
      );
    }

    const existingBeforeStepUp = this.store.accounts.getById(input.accountId);

    const narrowingFromFull =
      existingBeforeStepUp?.readMode === 'full' && normalizedReadMode === 'all_except_blacklist';
    const isWideningOrDestructive =
      normalizedReadMode === 'full' ||
      (normalizedReadMode === 'all_except_blacklist' && !narrowingFromFull) ||
      input.allowUnresolvedLidAutoAlias === true ||
      input.purgeAutoAliases === true ||
      (normalizedRole !== undefined && normalizedRole !== existingBeforeStepUp?.role);

    const isStrictlyNarrowing =
      !isWideningOrDestructive &&
      normalizedDisplayName === undefined &&
      normalizedRole === undefined &&
      (normalizedReadMode === 'whitelist' || narrowingFromFull || input.allowUnresolvedLidAutoAlias === false);

    // Axis fields are compared against the stored account (never the client's claim). With no
    // axis field present the decision is exactly the pre-existing one. With axis fields, the
    // pre-existing fields (if any) must still be strictly narrowing, and an unknown account
    // has nothing to compare against, so it stays gated.
    const hasLegacyFields =
      normalizedDisplayName !== undefined ||
      normalizedRole !== undefined ||
      normalizedReadMode !== undefined ||
      input.allowUnresolvedLidAutoAlias !== undefined ||
      input.purgeAutoAliases !== undefined;
    const axesWiden =
      hasAxisFields &&
      (existingBeforeStepUp === null ||
        doAccountAxesWiden(existingBeforeStepUp, {
          ...(normalizedWriteScope !== undefined ? { writeScope: normalizedWriteScope } : {}),
          ...(normalizedOpenApproval !== undefined ? { openApproval: normalizedOpenApproval } : {}),
          ...(normalizedMediaApproval !== undefined
            ? { mediaApproval: normalizedMediaApproval }
            : {}),
          ...(normalizedSendQuota !== undefined ? { sendQuota: normalizedSendQuota } : {}),
        }));
    const requiresStepUp = hasAxisFields
      ? axesWiden || (hasLegacyFields && !isStrictlyNarrowing)
      : !isStrictlyNarrowing;

    if (requiresStepUp) {
      const canonicalParams: Record<string, unknown> = { accountId: input.accountId };
      if (normalizedDisplayName !== undefined) {
        canonicalParams.displayName = normalizedDisplayName;
      }
      if (normalizedRole !== undefined) {
        canonicalParams.role = normalizedRole;
      }
      if (normalizedReadMode !== undefined) {
        canonicalParams.readMode = normalizedReadMode;
      }
      if (normalizedWriteScope !== undefined) {
        canonicalParams.writeScope = normalizedWriteScope;
      }
      if (normalizedOpenApproval !== undefined) {
        canonicalParams.openApproval = normalizedOpenApproval;
      }
      if (normalizedMediaApproval !== undefined) {
        canonicalParams.mediaApproval = normalizedMediaApproval;
      }
      if (normalizedSendQuota !== undefined) {
        canonicalParams.sendQuota = normalizedSendQuota;
      }
      if (input.allowUnresolvedLidAutoAlias !== undefined) {
        canonicalParams.allowUnresolvedLidAutoAlias = input.allowUnresolvedLidAutoAlias;
      }
      if (input.purgeAutoAliases !== undefined) {
        canonicalParams.purgeAutoAliases = input.purgeAutoAliases;
      }

      this.stepUp.verifyOperationStepUp({
        operation: 'account:update',
        params: canonicalParams,
        stepUp: input.stepUp,
      });
    }

    const existing = this.store.accounts.getById(input.accountId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }

    const { updated, purgedAutoAliasCount, purgedAutoMessagesCount } =
      this.store.database.transaction(() => {
        const nextAccount = this.store.accounts.update(input.accountId, {
          ...(normalizedDisplayName !== undefined ? { displayName: normalizedDisplayName } : {}),
          ...(normalizedRole !== undefined ? { role: normalizedRole } : {}),
          ...(normalizedReadMode !== undefined ? { readMode: normalizedReadMode } : {}),
          ...(normalizedWriteScope !== undefined ? { writeScope: normalizedWriteScope } : {}),
          ...(normalizedOpenApproval !== undefined ? { openApproval: normalizedOpenApproval } : {}),
          ...(normalizedMediaApproval !== undefined
            ? { mediaApproval: normalizedMediaApproval }
            : {}),
          ...(normalizedSendQuota !== undefined ? { sendQuota: normalizedSendQuota } : {}),
          ...(input.allowUnresolvedLidAutoAlias !== undefined
            ? { allowUnresolvedLidAutoAlias: input.allowUnresolvedLidAutoAlias }
            : {}),
        });
        if (!input.purgeAutoAliases && (normalizedReadMode === 'full' || input.allowUnresolvedLidAutoAlias === true)) {
          this.syncKnownChatAliases(nextAccount);
        }
        let deletedAliases = 0;
        let deletedMessages = 0;
        if (input.purgeAutoAliases === true) {
          const purgeResult = this.store.aliases.deleteAutoByAccount(input.accountId);
          deletedAliases = purgeResult.deletedAliasIds.length;
          deletedMessages = purgeResult.deletedMessagesCount;
        }
        return {
          updated: nextAccount,
          purgedAutoAliasCount: deletedAliases,
          purgedAutoMessagesCount: deletedMessages,
        };
      });

    this.store.audit.append({
      severity:
        existing.role !== updated.role ||
        existing.readMode !== updated.readMode ||
        doAccountAxesWiden(existing, updated) ||
        input.purgeAutoAliases === true
          ? 'warn'
          : 'info',
      eventType: 'account_updated',
      actorType: 'owner',
      actorId: 'owner',
      accountId: updated.id,
      metadata: {
        previousRole: existing.role,
        role: updated.role,
        previousReadMode: existing.readMode,
        readMode: updated.readMode,
        previousWriteScope: existing.writeScope,
        writeScope: updated.writeScope,
        previousOpenApproval: existing.openApproval,
        openApproval: updated.openApproval,
        previousMediaApproval: existing.mediaApproval,
        mediaApproval: updated.mediaApproval,
        previousSendQuota: existing.sendQuota,
        sendQuota: updated.sendQuota,
        allowUnresolvedLidAutoAlias: updated.allowUnresolvedLidAutoAlias,
        displayNameChanged: existing.displayName !== updated.displayName,
        ...(input.purgeAutoAliases === true
          ? { purgedAutoAliasCount, purgedAutoMessagesCount }
          : {}),
      },
    });

    return this.withAutoAliasState(updated);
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

    if (this.activeBulkBackfills.has(account.slotId)) {
      throw new GatewayError('ERR_SLOT_UNAVAILABLE', 'History import already running');
    }
    if (isFullSyncAlias(aliasRecord.alias) && account.readMode !== 'full') {
      throw new GatewayError('ERR_POLICY_DENIED', 'History alias requires full read mode');
    }
    const oldest = this.store.messages.getOldestForAlias(account.id, aliasRecord.id);
    const { received, timedOut, anchorKind } =
      await this.fetchHistoryPage(account.slotId, aliasRecord, oldest && this.historyAnchor(oldest), count);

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

  private historyAnchor(record: StoredMessageRecord) {
    const timestampMs = Date.parse(record.timestamp);
    return {
      messageId: record.messageId,
      fromMe: record.direction === 'outbound',
      timestampMs: Number.isFinite(timestampMs) && timestampMs >= 0 ? timestampMs : Date.now(),
    };
  }

  private async fetchHistoryPage(
    slotId: string,
    aliasRecord: AliasRecord,
    anchor: TransportFetchHistoryAnchor | null,
    count: number,
    includeOldest = false,
  ) {
    const result = await this.slotRpc.fetchHistory(slotId, {
      remoteJid: aliasRecord.jid,
      ...(aliasRecord.altJids && aliasRecord.altJids.length > 0
        ? { altJids: aliasRecord.altJids.slice(0, 16) }
        : {}),
      count,
      ...(includeOldest ? { includeOldest: true } : {}),
      anchor: anchor ?? {
        messageId: randomBytes(10).toString('hex').toUpperCase(),
        fromMe: true,
        timestampMs: Date.now(),
      },
    });

    return { ...result, anchorKind: anchor === null ? 'synthetic' : 'stored' };
  }

  private requireFullHistoryAccount(accountId: string, original?: AccountRecord) {
    const account = this.store.accounts.getById(accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'History account not found');
    }
    if (account.readMode !== 'full' || !isAccountAutoAliasEligible(account).enabled ||
        (original && (original.slotId !== account.slotId || original.pnJid !== account.pnJid ||
          original.lidJid !== account.lidJid))) {
      throw new GatewayError('ERR_POLICY_DENIED', 'History import requires the same full-read account and both self identities');
    }
    if (account.slotId === null || !isAccountLinkedForGroupCreate(account)) {
      throw new GatewayError('ERR_ACCOUNT_NOT_LINKED', 'Link the account before importing history');
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError('ERR_SLOT_OFFLINE', 'History transport is offline');
    }
    if (account.status !== 'connected') {
      throw new GatewayError('ERR_TRANSPORT_DISCONNECTED');
    }
    return { ...account, slotId: account.slotId };
  }

  public async backfillAllChats(input: OwnerBulkBackfillBody): Promise<OwnerBulkBackfillResponse> {
    const accountId = input.accountId;
    const countPerChat = input.countPerChat ?? MAX_CHAT_BACKFILL_COUNT;
    const params = input.allAvailable
      ? { accountId, allAvailable: true }
      : { accountId, countPerChat };
    this.stepUp.verifyOperationStepUp({
      operation: 'chat:backfill-all',
      params,
      stepUp: input.stepUp,
    });
    const account = this.requireFullHistoryAccount(accountId);
    if (this.activeBulkBackfills.has(account.slotId)) {
      throw new GatewayError('ERR_SLOT_UNAVAILABLE', 'History import already running');
    }
    this.activeBulkBackfills.set(account.slotId, { account });
    try {
      const skipped = this.syncKnownChatAliases(account);
      const aliases = this.store.aliases.listByAccount(accountId);
      const summary = {
        accountId, chats: aliases.length, received: 0, timedOut: 0, failed: 0, incomplete: 0, skipped,
      };
      this.store.audit.append({
        severity: 'info',
        eventType: 'chat_history_import_started',
        actorType: 'owner',
        actorId: 'owner',
        accountId,
        metadata: { ...params, chats: aliases.length },
      });
      for (const target of aliases) {
        let remaining = input.allAvailable ? Infinity : countPerChat;
        let received = 0;
        let outcome: 'complete' | 'skipped' | 'timedOut' | 'failed' | 'incomplete' = 'complete';
        let initialFailure: 'timedOut' | 'failed' | undefined;
        // A stored cursor alone would skip gaps and owner messages from before full mode.
        const start = input.allAvailable ? null : this.store.messages.getOldestForAlias(accountId, target.id);
        let anchor = start && this.historyAnchor(start);
        const seen = new Set<string>();
        while (remaining > 0) {
          const current = this.requireFullHistoryAccount(accountId, account);
          const alias = this.store.aliases.getById(target.id);
          if (alias?.accountId !== accountId || alias.jid !== target.jid ||
              this.store.blacklists.resolveExcludedAliasIds(accountId, null, 'read').has(alias.id)) {
            outcome = 'skipped';
            break;
          }
          const jids = [alias.jid, ...(alias.altJids ?? [])];
          const related = this.store.jidPairs.resolveRelatedJids(accountId, jids);
          if (jids.some(jid => !isAutoAliasAllowedJid(jid)) ||
              related.some(jid => isSelfChatTarget(jid, current)) ||
              this.store.blacklists.hasActiveMatchByJids(accountId, jids, 'read', null)) {
            outcome = 'skipped';
            break;
          }

          this.activeBulkBackfills.set(account.slotId, { account, aliasId: alias.id });
          let page;
          try {
            page = await this.fetchHistoryPage(
              current.slotId, alias, anchor, Math.min(remaining, MAX_CHAT_BACKFILL_COUNT), true,
            );
          } catch (error) {
            if (!isGatewayError(error) ||
                (error.code === 'ERR_TRANSPORT_DISCONNECTED' && error.details?.disconnected === true)) {
              throw error;
            }
            outcome = 'failed';
          }
          this.requireFullHistoryAccount(accountId, account);
          received += page?.received ?? 0;
          remaining -= page?.received ?? 0;
          if (page?.incomplete) {
            outcome = 'incomplete';
          }
          if (anchor === null && input.allAvailable && !page?.received) {
            // Some phones require a real key. Retry once, reporting the possible gap.
            const [latest] = this.store.messages.list({
              accountId, aliasId: alias.id, order: 'backward', limit: 1,
            }).messages;
            if (latest) {
              initialFailure = page === undefined ? 'failed' : page.timedOut ? 'timedOut' : undefined;
              anchor = this.historyAnchor(latest);
              outcome = 'incomplete';
              continue;
            }
          }
          if (page === undefined) {
            break;
          }
          if (page.timedOut) {
            outcome = 'timedOut';
            break;
          }
          if (page.received === 0 || remaining === 0) {
            break;
          }
          const next = page.oldest;
          if (anchor) {
            seen.add(anchor.messageId);
          }
          if (!next || seen.has(next.messageId) || (anchor && next.timestampMs > anchor.timestampMs)) {
            outcome = 'incomplete';
            break;
          }
          anchor = next;
        }
        outcome = initialFailure ?? outcome;
        if (outcome !== 'complete') {
          summary[outcome]++;
        }
        summary.received += received;
        this.store.audit.append({
          severity: outcome === 'complete' ? 'info' : 'warn',
          eventType: 'chat_history_import_progress',
          actorType: 'owner',
          actorId: 'owner',
          accountId,
          aliasId: target.id,
          metadata: { received, outcome },
        });
      }
      this.store.audit.append({
        severity: 'info',
        eventType: 'chat_history_import_finished',
        actorType: 'owner',
        actorId: 'owner',
        accountId,
        metadata: summary,
      });
      return OwnerBulkBackfillResponseSchema.parse(summary);
    } catch (error) {
      this.store.audit.append({
        severity: 'warn',
        eventType: 'chat_history_import_interrupted',
        actorType: 'owner',
        actorId: 'owner',
        accountId,
        metadata: { reason: isGatewayError(error) ? error.code : 'unexpected' },
      });
      throw error;
    } finally {
      this.activeBulkBackfills.delete(account.slotId);
    }
  }

  public ownerListAccounts(): {
    readonly accounts: Account[];
    readonly slots: readonly (SlotEndpointInfo & { readonly accountId: string | null })[];
  } {
    return {
      accounts: this.store.accounts.list().map((a) => this.withAutoAliasState(a)),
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
    readonly stepUp?: StepUpCredentialInput | undefined;
  }): Account {
    const canonicalParams: Record<string, unknown> = { accountId: input.accountId };
    if (input.pnJid !== undefined) {
      canonicalParams.pnJid = input.pnJid;
    }
    if (input.lidJid !== undefined) {
      canonicalParams.lidJid = input.lidJid;
    }
    if (input.status !== undefined) {
      canonicalParams.status = input.status;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'account:identity',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const { account: updated, purgedAutoAliases } = this.store.accounts.updateWithSelfChatPurge(
      input.accountId,
      {
        ...(input.pnJid !== undefined ? { pnJid: input.pnJid } : {}),
        ...(input.lidJid !== undefined ? { lidJid: input.lidJid } : {}),
        ...(input.status !== undefined ? { status: input.status } : {}),
        ...(input.status === 'connected' ? { linkedAt: new Date().toISOString() } : {}),
      },
    );

    this.auditPurgedSelfChatAutoAliases(updated.id, purgedAutoAliases, 'owner', 'owner');
    this.syncKnownChatAliases(updated);
    this.store.audit.append({
      severity: 'info',
      eventType: 'account_identity_updated',
      actorType: 'owner',
      actorId: 'owner',
      accountId: updated.id,
      metadata: {
        hasPnJid: updated.pnJid !== null,
        hasLidJid: updated.lidJid !== null,
        status: updated.status,
      },
    });

    return this.withAutoAliasState(updated);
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
    readonly id?: string;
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
    if (input.id !== undefined) {
      canonicalParams.id = input.id;
    }
    if (normalizedAltJids !== undefined) {
      canonicalParams.altJids = normalizedAltJids;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'alias:add',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    return this.addAliasNoStepUp({
      ...(input.id !== undefined ? { id: input.id } : {}),
      accountId: input.accountId,
      alias: input.alias,
      normalizedJid,
      ...(normalizedAltJids !== undefined ? { normalizedAltJids } : {}),
      type: input.type,
      displayName: input.displayName,
      allowlisted: input.allowlisted,
    });
  }

  private addAliasNoStepUp(input: {
    readonly id?: string;
    readonly accountId: string;
    readonly alias: string;
    readonly normalizedJid: string;
    readonly normalizedAltJids?: readonly string[];
    readonly type: AliasType;
    readonly displayName: string;
    readonly allowlisted: boolean;
  }): Alias {
    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    const validatedJids = validateAndNormalizeAliasJids({
      type: input.type,
      jid: input.normalizedJid,
      ...(input.normalizedAltJids !== undefined ? { altJids: input.normalizedAltJids } : {}),
      selfIdentities: { pnJid: account.pnJid, lidJid: account.lidJid },
    });

    const created = this.store.aliases.create({
      ...(input.id !== undefined ? { id: input.id } : {}),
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

    return this.updateAliasNoStepUp({
      aliasId: input.aliasId,
      ...(input.alias !== undefined ? { alias: input.alias } : {}),
      ...(normalizedJid !== undefined ? { normalizedJid } : {}),
      ...(normalizedAltJids !== undefined ? { normalizedAltJids } : {}),
      ...(input.type !== undefined ? { type: input.type } : {}),
      ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
      ...(input.allowlisted !== undefined ? { allowlisted: input.allowlisted } : {}),
    });
  }

  private updateAliasNoStepUp(input: {
    readonly aliasId: string;
    readonly alias?: string;
    readonly normalizedJid?: string;
    readonly normalizedAltJids?: readonly string[];
    readonly type?: AliasType;
    readonly displayName?: string;
    readonly allowlisted?: boolean;
  }): Alias {
    const existing = this.store.aliases.getById(input.aliasId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Alias '${input.aliasId}' not found`);
    }
    const account = this.store.accounts.getById(existing.accountId);
    const effectiveType = input.type ?? existing.type;
    const effectiveJid = input.normalizedJid ?? existing.jid;
    const effectiveAltJids = input.normalizedAltJids ?? existing.altJids ?? [];

    let validatedAltJids: readonly string[] | undefined = input.normalizedAltJids;
    if (account !== null) {
      const validated = validateAndNormalizeAliasJids({
        type: effectiveType,
        jid: effectiveJid,
        altJids: effectiveAltJids,
        selfIdentities: { pnJid: account.pnJid, lidJid: account.lidJid },
      });
      if (input.normalizedAltJids !== undefined) {
        validatedAltJids = validated.altJids;
      }
    }

    const promotingAutoToOwner = existing.source === 'auto';

    return this.store.database.transaction(() => {
      const updated = this.store.aliases.update(input.aliasId, {
        ...(input.alias !== undefined ? { alias: input.alias } : {}),
        ...(input.normalizedJid !== undefined ? { jid: input.normalizedJid } : {}),
        ...(validatedAltJids !== undefined ? { altJids: validatedAltJids } : {}),
        ...(input.type !== undefined ? { type: input.type } : {}),
        ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
        ...(input.allowlisted !== undefined ? { allowlisted: input.allowlisted } : {}),
        ...(promotingAutoToOwner ? { source: 'owner', promoteToOwner: true } : {}),
      });

      const prevJids = new Set([existing.jid, ...(existing.altJids ?? [])]);
      const nextJids = new Set([updated.jid, ...(updated.altJids ?? [])]);
      const jidsChanged =
        prevJids.size !== nextJids.size || [...prevJids].some((j) => !nextJids.has(j));

      const revokedAutoMandateIds: string[] = [];
      const revokedElevationGrantIds: string[] = [];

      // H2: If JID or altJids mutated, atomically revoke active auto-approval mandates
      // and active elevation grants referencing this alias.
      if (jidsChanged) {
        const activeMandates = this.store.mandates.listByAccount(existing.accountId, {
          includeInactive: false,
        });
        for (const mandate of activeMandates) {
          if (mandate.approvalMode === 'auto' && mandate.aliasIds.includes(existing.id)) {
            this.store.mandates.revoke(mandate.id);
            revokedAutoMandateIds.push(mandate.id);
          }
        }
        const revokedGrants = this.store.elevations.revokeByAliasId(existing.accountId, existing.id);
        for (const grant of revokedGrants) {
          revokedElevationGrantIds.push(grant.id);
        }
      }

      this.store.audit.append({
        severity:
          revokedAutoMandateIds.length > 0 || revokedElevationGrantIds.length > 0 ? 'high' : 'info',
        eventType: 'alias_updated',
        actorType: 'owner',
        actorId: 'owner',
        accountId: updated.accountId,
        aliasId: updated.id,
        metadata: {
          alias: updated.alias,
          type: updated.type,
          source: updated.source,
          promotedFromAuto: promotingAutoToOwner,
          allowlisted: updated.allowlisted,
          altJidCount: updated.altJids?.length ?? 0,
          jidsChanged,
          ...(revokedAutoMandateIds.length > 0 ? { revokedAutoMandateIds } : {}),
          ...(revokedElevationGrantIds.length > 0 ? { revokedElevationGrantIds } : {}),
        },
      });

      return updated;
    });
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

    return this.setPolicyNoStepUp(input);
  }

  private setPolicyNoStepUp(input: {
    readonly accountId: string;
    readonly aliasId?: string | null;
    readonly profiles: readonly PolicyProfile[];
    readonly approvalDefault?: MandateApprovalMode;
    readonly quotas?: PolicyQuotas;
  }): PolicyRecord {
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
    readonly id?: string;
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
    if (input.id !== undefined) {
      canonicalParams.id = input.id;
    }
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

    return this.createMandateNoStepUp(input);
  }

  private createMandateNoStepUp(input: {
    readonly id?: string;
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
  }): OwnerMandateMutationResponse & { readonly warnings: readonly PersonalAccountWarningCode[] } {
    const approvalMode = input.approvalMode ?? 'required';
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
      ...(input.id !== undefined ? { id: input.id } : {}),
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
    readonly id?: string;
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
    if (input.id !== undefined) {
      canonicalParams.id = input.id;
    }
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

    return this.renewMandateNoStepUp(input);
  }

  private renewMandateNoStepUp(input: {
    readonly id?: string;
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
  }): OwnerMandateMutationResponse & { readonly warnings: readonly PersonalAccountWarningCode[] } {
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
      ...(input.id !== undefined ? { id: input.id } : {}),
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
    readonly id?: string;
    readonly name: string;
    readonly accountIds: readonly string[];
    readonly scopes: readonly TokenScope[];
    readonly expiresAt?: string | null;
    readonly readAliasIds?: readonly string[] | null;
    readonly identityAliasIds?: readonly string[] | null;
    readonly replacesTokenId?: string;
    readonly permissionTier?: PermissionTier | null;
    readonly writeCeiling?: TokenWriteCeiling;
    readonly revealTokens?: boolean;
    readonly viaOwnerHttpBridge?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly token: string | null; readonly tokenRedacted?: boolean; readonly record: RedactedTokenView } {
    validateTokenScopesForTier(input.scopes, input.permissionTier);
    const writeCeiling =
      input.writeCeiling !== undefined ? normalizeTokenWriteCeiling(input.writeCeiling) : undefined;
    if (writeCeiling !== undefined) {
      assertScopesAllowWriteCeiling(input.scopes, writeCeiling);
    }
    const grants = validateTokenAliasGrants(input.readAliasIds, input.identityAliasIds);
    const canonicalParams: Record<string, unknown> = {
      name: input.name,
      accountIds: [...input.accountIds],
      scopes: [...input.scopes],
      expiresAt: input.expiresAt ?? null,
    };
    if (input.id !== undefined) {
      canonicalParams.id = input.id;
    }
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
    if (input.permissionTier !== undefined) {
      canonicalParams.permissionTier = input.permissionTier;
    }
    if (writeCeiling !== undefined) {
      canonicalParams.writeCeiling = writeCeiling;
    }
    if (input.revealTokens !== undefined) {
      canonicalParams.revealTokens = input.revealTokens;
    }

    this.stepUp.verifyOperationStepUp({
      operation: 'token:issue',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const issued = this.issueTokenNoStepUp({
      ...(input.id !== undefined ? { id: input.id } : {}),
      name: input.name,
      accountIds: input.accountIds,
      scopes: input.scopes,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      ...(input.readAliasIds !== undefined ? { readAliasIds: grants.readAliasIds } : {}),
      ...(input.identityAliasIds !== undefined
        ? { identityAliasIds: grants.identityAliasIds }
        : {}),
      ...(input.replacesTokenId !== undefined ? { replacesTokenId: input.replacesTokenId } : {}),
      ...(input.permissionTier !== undefined ? { permissionTier: input.permissionTier } : {}),
      ...(writeCeiling !== undefined ? { writeCeiling } : {}),
    });

    // R10: Redact plaintext tokens over OwnerHttpBridge unless revealTokens === true.
    if (input.viaOwnerHttpBridge === true && input.revealTokens !== true) {
      return {
        token: null,
        tokenRedacted: true,
        record: issued.record,
      };
    }

    return issued;
  }

  private issueTokenNoStepUp(input: {
    readonly id?: string;
    readonly name: string;
    readonly accountIds: readonly string[];
    readonly scopes: readonly TokenScope[];
    readonly expiresAt?: string | null;
    readonly readAliasIds?: readonly string[] | null;
    readonly identityAliasIds?: readonly string[] | null;
    readonly replacesTokenId?: string;
    readonly permissionTier?: PermissionTier | null;
    readonly writeCeiling?: TokenWriteCeiling;
  }): { readonly token: string; readonly record: RedactedTokenView } {
    const grants = validateTokenAliasGrants(input.readAliasIds, input.identityAliasIds);

    let effectivePermissionTier: PermissionTier | null | undefined = input.permissionTier;
    if (input.replacesTokenId !== undefined) {
      const replaced = this.store.tokens.getById(input.replacesTokenId);
      if (replaced === null) {
        throw new GatewayError(
          'ERR_NOT_FOUND',
          `Replaced token '${input.replacesTokenId}' not found`,
          { field: 'replacesTokenId' },
        );
      }
      if (
        effectivePermissionTier === undefined &&
        replaced.permissionTier !== null &&
        resolvePermissionTierRank(replaced.permissionTier) <= PERMISSION_TIER_RANK.L3
      ) {
        effectivePermissionTier = replaced.permissionTier;
      }
    }
    validateTokenScopesForTier(input.scopes, effectivePermissionTier);

    const generated = generateCapabilityToken();
    let created = this.store.tokens.create({
      ...(input.id !== undefined ? { id: input.id } : {}),
      name: input.name,
      tokenHash: generated.tokenHash,
      scopes: input.scopes,
      accountIds: input.accountIds,
      ...(input.readAliasIds !== undefined ? { readAliasIds: grants.readAliasIds } : {}),
      ...(input.identityAliasIds !== undefined
        ? { identityAliasIds: grants.identityAliasIds }
        : {}),
      ...(input.replacesTokenId !== undefined ? { replacesTokenId: input.replacesTokenId } : {}),
      ...(input.permissionTier !== undefined ? { permissionTier: input.permissionTier } : {}),
      ...(input.writeCeiling !== undefined ? { writeCeiling: input.writeCeiling } : {}),
      expiresAt: input.expiresAt ?? null,
    });

    // Enforce fail-closed policy-guard taint rule (covers `read`, `mandates:read`, `media:download`).
    if (shouldTaintOnIssuance(created.scopes) && !created.tainted) {
      created = this.store.tokens.markTainted(created.id);
    }

    // R7: Emit warn audit event when permissionTier is omitted on new token issuance.
    if (created.permissionTier === null) {
      this.store.audit.append({
        severity: 'warn',
        eventType: 'token_issued_without_tier',
        actorType: 'owner',
        actorId: 'owner',
        metadata: {
          tokenId: created.id,
          name: created.name,
          scopes: created.scopes,
        },
      });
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
        permissionTier: created.permissionTier,
        writeCeiling: created.writeCeiling,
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

  public ownerUpdateTokenTier(input: {
    readonly tokenId: string;
    readonly permissionTier: PermissionTier;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): {
    readonly token: RedactedTokenView;
    readonly cancelledOutboxCount: number;
    readonly abortedWaiters: number;
  } {
    const validatedTier = PermissionTierSchema.parse(input.permissionTier);
    const existing = this.store.tokens.getById(input.tokenId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Token '${input.tokenId}' not found`);
    }

    // R7: Legacy null ranks as L3; upgrades are step-up gated, downgrades/same are ungated.
    const upgrade = isTierUpgrade(existing.permissionTier, validatedTier);
    if (upgrade) {
      this.stepUp.verifyOperationStepUp({
        operation: 'token:update_tier',
        params: {
          tokenId: input.tokenId,
          permissionTier: validatedTier,
        },
        stepUp: input.stepUp,
      });
    }

    let cancelledOutboxCount = 0;
    let abortedWaiters = 0;
    const updated = this.store.database.transaction(() => {
      const nextToken = this.store.tokens.updatePermissionTier(input.tokenId, validatedTier);
      if (validatedTier === 'L0') {
        const cancelled = this.store.outbox.cancelPendingAndQueuedByToken(
          input.tokenId,
          'policy_reeval',
        );
        cancelledOutboxCount = cancelled.length;
      }
      return nextToken;
    });

    // L8: Immediately abort active wa_messages_wait waiters when locking to L0.
    if (validatedTier === 'L0') {
      abortedWaiters = this.store.waitBus.abortWaitersForToken(
        input.tokenId,
        new GatewayError('ERR_POLICY_DENIED', 'Token was locked at permission tier L0'),
      );
    }

    this.store.audit.append({
      severity: validatedTier === 'L0' || upgrade ? 'warn' : 'info',
      eventType: 'token_tier_updated',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        tokenId: updated.id,
        previousTier: existing.permissionTier,
        permissionTier: updated.permissionTier,
        upgrade,
        cancelledOutboxCount,
        abortedWaiters,
      },
    });

    return {
      token: toRedactedTokenView(updated),
      cancelledOutboxCount,
      abortedWaiters,
    };
  }

  public ownerUpdateTokenCeiling(input: {
    readonly tokenId: string;
    readonly writeCeiling: TokenWriteCeiling;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly token: RedactedTokenView } {
    const writeCeiling = normalizeTokenWriteCeiling(input.writeCeiling);
    const existing = this.store.tokens.getById(input.tokenId);
    if (existing === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Token '${input.tokenId}' not found`);
    }

    // Only raising is gated; lowering or keeping the ceiling is ungated and never needs a scope check.
    const raising = isWriteCeilingRaised(existing.writeCeiling, writeCeiling);
    if (raising) {
      assertScopesAllowWriteCeiling(existing.scopes, writeCeiling);
      this.stepUp.verifyOperationStepUp({
        operation: 'token:update_ceiling',
        params: { tokenId: input.tokenId, writeCeiling },
        stepUp: input.stepUp,
      });
    }

    const updated = this.store.tokens.updateWriteCeiling(input.tokenId, writeCeiling);

    this.store.audit.append({
      severity: raising ? 'warn' : 'info',
      eventType: 'token_ceiling_updated',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        tokenId: updated.id,
        previousWriteCeiling: existing.writeCeiling,
        writeCeiling: updated.writeCeiling,
        raised: raising,
      },
    });

    return { token: toRedactedTokenView(updated) };
  }

  public ownerRevokeToken(tokenId: string): RedactedTokenView {
    const { revoked, cancelledOutboxCount } = this.store.database.transaction(() => {
      const next = this.store.tokens.revoke(tokenId);
      const cancelled = this.store.outbox.cancelPendingAndQueuedByToken(tokenId, 'policy_reeval');
      return { revoked: next, cancelledOutboxCount: cancelled.length };
    });

    // L8: Immediately abort active wa_messages_wait waiters on token revocation.
    const abortedWaiters = this.store.waitBus.abortWaitersForToken(
      tokenId,
      new GatewayError('ERR_UNAUTHORIZED', 'Capability token was revoked'),
    );

    this.store.audit.append({
      severity: 'warn',
      eventType: 'token_revoked',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        tokenId: revoked.id,
        name: revoked.name,
        cancelledOutboxCount,
        abortedWaiters,
      },
    });
    return toRedactedTokenView(revoked);
  }

  public ownerAddBlacklist(input: {
    readonly id?: string;
    readonly accountId: string;
    readonly tokenId?: string | null;
    readonly aliasId?: string | null;
    readonly jids?: readonly string[];
    readonly scope: BlacklistScope;
    readonly reason?: string;
    readonly purge?: boolean;
    readonly stepUp?: StepUpCredentialInput | undefined;
  }): { readonly blacklist: ChatBlacklistEntry; readonly purgedMessagesCount?: number } {
    const scope = BlacklistScopeSchema.parse(input.scope);

    // #26: Reject account-wide message purge when combined with a token-scoped blacklist.
    if (input.purge === true && input.tokenId !== undefined && input.tokenId !== null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot purge account history for a token-scoped blacklist',
        { fields: ['purge', 'tokenId'] },
      );
    }

    // R3 & #5: Tombstone add is ungated (rate-limited 30/10m per account); explicit hard purge
    // requires dedicated `'blacklist:purge'` step-up confirmation.
    if (input.purge === true) {
      const canonicalParams: Record<string, unknown> = {
        accountId: input.accountId,
        scope,
        purge: true,
      };
      if (input.id !== undefined) {
        canonicalParams.id = input.id;
      }
      if (input.tokenId !== undefined) {
        canonicalParams.tokenId = input.tokenId;
      }
      if (input.aliasId !== undefined) {
        canonicalParams.aliasId = input.aliasId;
      }
      if (input.jids !== undefined) {
        canonicalParams.jids = input.jids.map((j) => normalizeJid(j));
      }
      if (input.reason !== undefined) {
        canonicalParams.reason = input.reason;
      }
      this.stepUp.verifyOperationStepUp({
        operation: 'blacklist:purge',
        params: canonicalParams,
        stepUp: input.stepUp,
      });
    }

    return this.addBlacklistNoStepUp({
      ...(input.id !== undefined ? { id: input.id } : {}),
      accountId: input.accountId,
      ...(input.tokenId !== undefined ? { tokenId: input.tokenId } : {}),
      ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
      ...(input.jids !== undefined ? { jids: input.jids } : {}),
      scope,
      ...(input.reason !== undefined ? { reason: input.reason } : {}),
      ...(input.purge !== undefined ? { purge: input.purge } : {}),
    });
  }

  private addBlacklistNoStepUp(input: {
    readonly id?: string;
    readonly accountId: string;
    readonly tokenId?: string | null;
    readonly aliasId?: string | null;
    readonly jids?: readonly string[];
    readonly scope: BlacklistScope;
    readonly reason?: string;
    readonly purge?: boolean;
  }): { readonly blacklist: ChatBlacklistRecord; readonly purgedMessagesCount?: number } {
    if (input.purge === true && input.tokenId !== undefined && input.tokenId !== null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot purge account history for a token-scoped blacklist',
        { fields: ['purge', 'tokenId'] },
      );
    }

    const windowStartIso = new Date(Date.now() - BLACKLIST_ADD_RATE_LIMIT_WINDOW_MS).toISOString();
    const recentCount = this.store.blacklists.countCreatedSince(input.accountId, windowStartIso);
    if (recentCount >= BLACKLIST_ADD_RATE_LIMIT_MAX) {
      throw new GatewayError(
        'ERR_RATE_LIMITED',
        `Blacklist add rate limit exceeded (max ${BLACKLIST_ADD_RATE_LIMIT_MAX} per 10 minutes per account)`,
        { accountId: input.accountId, limit: BLACKLIST_ADD_RATE_LIMIT_MAX },
      );
    }

    return this.store.database.transaction(() => {
      const blacklist = this.store.blacklists.create({
        ...(input.id !== undefined ? { id: input.id } : {}),
        accountId: input.accountId,
        ...(input.tokenId !== undefined ? { tokenId: input.tokenId } : {}),
        ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
        ...(input.jids !== undefined ? { jids: input.jids } : {}),
        scope: input.scope,
        ...(input.reason !== undefined ? { reason: input.reason } : {}),
      });

      let purgedMessagesCount: number | undefined;
      if (input.purge === true && (blacklist.scope === 'read' || blacklist.scope === 'both')) {
        const matchingAliasIds = new Set<string>();
        const rawTargetJids: string[] = [...blacklist.jids];
        if (blacklist.aliasId !== null) {
          matchingAliasIds.add(blacklist.aliasId);
          const targetAlias = this.store.aliases.getById(blacklist.aliasId);
          if (targetAlias !== null) {
            rawTargetJids.push(targetAlias.jid, ...(targetAlias.altJids ?? []));
          }
        }
        const relatedJids = this.store.jidPairs.resolveRelatedJids(
          blacklist.accountId,
          rawTargetJids,
        );
        for (const jid of relatedJids) {
          const alias = this.store.aliases.getByJid(blacklist.accountId, jid);
          if (alias !== null) {
            matchingAliasIds.add(alias.id);
          }
        }
        // #2, #8, #11: Delete BOTH chat rows AND participant-authored group rows (by aliasId
        // and normalized participant_jid) without NULLing participant_alias_id or advancing min_retained_seq.
        purgedMessagesCount = this.store.messages.purgeForBlacklist(blacklist.accountId, {
          aliasIds: [...matchingAliasIds],
          participantJids: relatedJids,
        });
      }

      this.store.audit.append({
        severity: input.purge === true ? 'warn' : 'info',
        eventType: 'blacklist_added',
        actorType: 'owner',
        actorId: 'owner',
        accountId: blacklist.accountId,
        aliasId: blacklist.aliasId,
        metadata: {
          blacklistId: blacklist.id,
          scope: blacklist.scope,
          tokenId: blacklist.tokenId,
          jidCount: blacklist.jids.length,
          ...(purgedMessagesCount !== undefined ? { purgedMessagesCount } : {}),
        },
      });

      return {
        blacklist,
        ...(purgedMessagesCount !== undefined ? { purgedMessagesCount } : {}),
      };
    });
  }

  public ownerListBlacklists(options?: {
    readonly accountId?: string;
    readonly tokenId?: string | null;
    readonly scope?: BlacklistScope;
    readonly includeRevoked?: boolean;
  }): ChatBlacklistEntry[] {
    return this.store.blacklists.list(options);
  }

  public ownerRevokeBlacklist(input: {
    readonly blacklistId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): ChatBlacklistEntry {
    this.stepUp.verifyOperationStepUp({
      operation: 'blacklist:remove',
      params: { blacklistId: input.blacklistId },
      stepUp: input.stepUp,
    });

    const revoked = this.store.blacklists.revoke(input.blacklistId);
    this.store.audit.append({
      severity: 'warn',
      eventType: 'blacklist_revoked',
      actorType: 'owner',
      actorId: 'owner',
      accountId: revoked.accountId,
      aliasId: revoked.aliasId,
      metadata: {
        blacklistId: revoked.id,
        scope: revoked.scope,
        tokenId: revoked.tokenId,
      },
    });
    return revoked;
  }

  public ownerGrantElevation(input: {
    readonly id?: string;
    readonly accountId: string;
    readonly tokenId: string;
    readonly actions: readonly ElevationAction[];
    readonly targetMode?: ElevationTargetMode;
    readonly aliasIds?: readonly string[];
    readonly budgetTotal: number;
    readonly rateLimit?: ElevationRateLimit | null;
    readonly approvalMode?: MandateApprovalMode;
    readonly reason: string;
    readonly expiresAt: string;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly elevation: ElevationGrant; readonly warnings?: readonly PersonalAccountWarningCode[] } {
    const targetMode = input.targetMode ?? 'whitelist';
    const approvalMode = input.approvalMode ?? 'required';
    const canonicalParams: Record<string, unknown> = {
      accountId: input.accountId,
      tokenId: input.tokenId,
      actions: [...input.actions],
      targetMode,
      aliasIds: [...(input.aliasIds ?? [])],
      budgetTotal: input.budgetTotal,
      approvalMode,
      reason: input.reason,
      expiresAt: input.expiresAt,
    };
    if (input.id !== undefined) {
      canonicalParams.id = input.id;
    }
    if (input.rateLimit !== undefined) {
      canonicalParams.rateLimit = input.rateLimit;
    }
    if (input.allowMultiAliasPersonal !== undefined) {
      canonicalParams.allowMultiAliasPersonal = input.allowMultiAliasPersonal;
    }
    if (input.allowUnthrottledPersonal !== undefined) {
      canonicalParams.allowUnthrottledPersonal = input.allowUnthrottledPersonal;
    }

    if (input.stepUp === undefined || input.stepUp.challengeId.trim().length === 0) {
      throw new GatewayError(
        'ERR_STEP_UP_REQUIRED',
        `Operation 'elevation:grant' requires operation-bound step-up confirmation`,
      );
    }

    // R2-4: Resolve ttlReferenceNow from the bound challenge (read-only) and validate ALL
    // non-step-up preconditions BEFORE consuming the step-up challenge so invalid inputs
    // never burn an approval and `--ttl 5m` succeeds reliably across approval latency.
    const pendingChallenge = this.store.stepUp.getChallengeById(input.stepUp.challengeId);
    const ttlReferenceNow =
      pendingChallenge !== null && pendingChallenge.operation === 'elevation:grant'
        ? pendingChallenge.createdAt
        : undefined;

    this.validateElevationGrantPreconditions({
      accountId: input.accountId,
      tokenId: input.tokenId,
      actions: input.actions,
      ...(input.targetMode !== undefined ? { targetMode: input.targetMode } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
      budgetTotal: input.budgetTotal,
      ...(input.rateLimit !== undefined ? { rateLimit: input.rateLimit } : {}),
      ...(input.approvalMode !== undefined ? { approvalMode: input.approvalMode } : {}),
      reason: input.reason,
      expiresAt: input.expiresAt,
      ...(input.allowMultiAliasPersonal !== undefined
        ? { allowMultiAliasPersonal: input.allowMultiAliasPersonal }
        : {}),
      ...(input.allowUnthrottledPersonal !== undefined
        ? { allowUnthrottledPersonal: input.allowUnthrottledPersonal }
        : {}),
      ...(ttlReferenceNow !== undefined ? { ttlReferenceNow } : {}),
    });

    const verified = this.stepUp.verifyOperationStepUp({
      operation: 'elevation:grant',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    return this.grantElevationNoStepUp({
      ...input,
      approverAcr: verified.achievedAcr,
      ttlReferenceNow: verified.challenge.createdAt,
    });
  }

  private validateElevationGrantPreconditions(input: {
    readonly accountId: string;
    readonly tokenId: string;
    readonly actions: readonly ElevationAction[];
    readonly targetMode?: ElevationTargetMode;
    readonly aliasIds?: readonly string[];
    readonly budgetTotal: number;
    readonly rateLimit?: ElevationRateLimit | null;
    readonly approvalMode?: MandateApprovalMode;
    readonly reason: string;
    readonly expiresAt: string;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly ttlReferenceNow?: string;
  }) {
    const account = this.store.accounts.getById(input.accountId);
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
    }
    const token = this.store.tokens.getById(input.tokenId);
    if (token === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Token '${input.tokenId}' not found`);
    }
    const policy = this.store.policies.getAccountPolicy(input.accountId);

    const validated = validateElevationGrantCreateInput({
      account,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      token,
      actions: input.actions,
      ...(input.targetMode !== undefined ? { targetMode: input.targetMode } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
      budgetTotal: input.budgetTotal,
      ...(input.rateLimit !== undefined ? { rateLimit: input.rateLimit } : {}),
      ...(input.approvalMode !== undefined ? { approvalMode: input.approvalMode } : {}),
      reason: input.reason,
      expiresAt: input.expiresAt,
      ...(input.allowMultiAliasPersonal !== undefined
        ? { allowMultiAliasPersonal: input.allowMultiAliasPersonal }
        : {}),
      ...(input.allowUnthrottledPersonal !== undefined
        ? { allowUnthrottledPersonal: input.allowUnthrottledPersonal }
        : {}),
      ...(input.ttlReferenceNow !== undefined ? { ttlReferenceNow: input.ttlReferenceNow } : {}),
    });

    if (validated.targetMode === 'whitelist') {
      for (const aliasId of validated.aliasIds) {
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
          'elevation grant target alias',
        );
        if (this.isAliasWriteBlacklisted(account.id, token.id, alias)) {
          throw new GatewayError(
            'ERR_POLICY_DENIED',
            `Alias '${aliasId}' is write-blacklisted and cannot be targeted by an elevation grant`,
          );
        }
      }
    }

    return validated;
  }

  private grantElevationNoStepUp(input: {
    readonly id?: string;
    readonly accountId: string;
    readonly tokenId: string;
    readonly actions: readonly ElevationAction[];
    readonly targetMode?: ElevationTargetMode;
    readonly aliasIds?: readonly string[];
    readonly budgetTotal: number;
    readonly rateLimit?: ElevationRateLimit | null;
    readonly approvalMode?: MandateApprovalMode;
    readonly reason: string;
    readonly expiresAt: string;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly approverAcr: StepUpAcr;
    readonly ttlReferenceNow?: string;
  }): { readonly elevation: ElevationGrantRecord; readonly warnings?: readonly PersonalAccountWarningCode[] } {
    const validated = this.validateElevationGrantPreconditions(input);

    const elevation = this.store.elevations.create({
      ...(input.id !== undefined ? { id: input.id } : {}),
      accountId: input.accountId,
      tokenId: input.tokenId,
      actions: validated.actions,
      targetMode: validated.targetMode,
      aliasIds: validated.aliasIds,
      budgetTotal: validated.budgetTotal,
      rateLimit: validated.rateLimit,
      approvalMode: validated.approvalMode,
      approverAcr: input.approverAcr,
      reason: validated.reason,
      expiresAt: validated.expiresAt,
      ...(input.ttlReferenceNow !== undefined ? { ttlReferenceNow: input.ttlReferenceNow } : {}),
    });

    this.store.audit.append({
      severity: 'warn',
      eventType: 'elevation_granted',
      actorType: 'owner',
      actorId: 'owner',
      accountId: elevation.accountId,
      metadata: {
        elevationGrantId: elevation.id,
        tokenId: elevation.tokenId,
        actions: elevation.actions,
        targetMode: elevation.targetMode,
        aliasIds: elevation.aliasIds,
        budgetTotal: elevation.budgetTotal,
        approvalMode: elevation.approvalMode,
        approverAcr: elevation.approverAcr,
        expiresAt: elevation.expiresAt,
        warnings: [...validated.warnings],
      },
    });

    return {
      elevation,
      ...(validated.warnings.length > 0 ? { warnings: [...validated.warnings] } : {}),
    };
  }

  public ownerListElevations(options?: {
    readonly accountId?: string;
    readonly tokenId?: string;
    readonly includeInactive?: boolean;
  }): ElevationGrant[] {
    return this.store.elevations.list(options);
  }

  public ownerRevokeElevation(grantId: string): ElevationGrant {
    const revoked = this.store.elevations.revoke(grantId);
    this.store.audit.append({
      severity: 'warn',
      eventType: 'elevation_revoked',
      actorType: 'owner',
      actorId: 'owner',
      accountId: revoked.accountId,
      metadata: {
        elevationGrantId: revoked.id,
        tokenId: revoked.tokenId,
      },
    });
    return revoked;
  }

  public ownerListOutbox(options?: {
    readonly accountId?: string;
    readonly outboxId?: string;
    readonly status?: OutboxStatus;
    readonly limit?: number;
  }): OwnerOutboxView[] {
    return this.store.outbox.list(options).map(toOwnerOutboxView);
  }

  public ownerApproveOutbox(input: {
    readonly outboxId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OwnerOutboxView {
    const existing = this.store.outbox.getById(input.outboxId);
    const canonicalParams =
      existing !== null
        ? {
            outboxId: existing.id,
            aliasId: existing.aliasId,
            action: existing.action,
            payloadSha256: canonicalSha256Hex(existing.payload),
          }
        : { outboxId: input.outboxId };

    this.stepUp.verifyOperationStepUp({
      operation: 'outbox:approve',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const { view, shouldDispatch } = this.approveOutboxNoStepUp(input.outboxId);
    if (shouldDispatch) {
      this.triggerOutboxDispatch();
    }
    return view;
  }

  private approveOutboxNoStepUp(outboxId: string): {
    readonly view: OwnerOutboxView;
    readonly shouldDispatch: boolean;
  } {
    const updated = this.store.outbox.approve(outboxId, {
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
        ...(updated.authPath !== null ? { authPath: updated.authPath } : {}),
        ...(updated.elevationGrantId !== null ? { elevationGrantId: updated.elevationGrantId } : {}),
        ...(updated.cancelReason !== undefined ? { cancelReason: updated.cancelReason } : {}),
        ...(updated.errorCode !== undefined ? { errorCode: updated.errorCode } : {}),
      },
    });

    return {
      view: toOwnerOutboxView(updated),
      shouldDispatch: updated.status === 'queued',
    };
  }

  /**
   * Batch-only: creates the outbox row through the agent send path (same policy, blacklist,
   * quota, secret scan and grant/mandate checks) and records the owner approval in one step.
   * Dispatch is left to the caller so it can run after the batch transaction commits.
   */
  private sendApprovedOutboxForBatch(
    p: z.infer<typeof BatchOutboxSendParamsSchema>,
  ): { readonly view: OwnerOutboxView; readonly shouldDispatch: boolean } {
    const token = this.store.tokens.getById(p.tokenId);
    if (token === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Token '${p.tokenId}' not found`);
    }
    const alias = this.store.aliases.getById(p.aliasId);
    if (alias?.accountId !== p.accountId || alias.jid !== normalizeJid(p.recipientJid)) {
      throw new GatewayError(
        'ERR_POLICY_DENIED',
        'Alias does not match the signed account and recipient',
        { aliasId: p.aliasId },
      );
    }

    let sent: WaSendTextOutput | WaSendMediaOutput;
    if (p.action === 'send:text') {
      sent = this.agentSendText(
        token,
        {
          accountId: p.accountId,
          aliasId: p.aliasId,
          text: p.text,
          idempotencyKey: p.idempotencyKey,
        },
        { deferDispatch: true },
      );
    } else {
      const staged = this.resolveStagedMediaRef(token.id, p.accountId, p.mediaRef);
      if (
        staged.sha256 !== p.mediaSha256 ||
        staged.mimeType !== p.mimeType ||
        staged.fileName !== p.fileName
      ) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Staged media does not match the signed sha256, mimeType and fileName',
          { field: 'mediaRef' },
        );
      }
      sent = this.agentSendMedia(
        token,
        {
          accountId: p.accountId,
          aliasId: p.aliasId,
          mediaRef: p.mediaRef,
          ...(p.caption !== undefined ? { caption: p.caption } : {}),
          idempotencyKey: p.idempotencyKey,
        },
        { deferDispatch: true },
      );
    }

    // A signature must never approve or resend something that was already handled.
    if (sent.replayed) {
      throw new GatewayError(
        'ERR_IDEMPOTENCY_CONFLICT',
        `Idempotency key '${p.idempotencyKey}' was already used`,
        { outboxId: sent.outboxId },
      );
    }

    const row = this.store.outbox.getById(sent.outboxId);
    if (row === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${sent.outboxId}' not found`);
    }
    if (row.status !== 'pending_approval') {
      return { view: toOwnerOutboxView(row), shouldDispatch: row.status === 'queued' };
    }
    const approved = this.approveOutboxNoStepUp(row.id);
    if (approved.view.status === 'cancelled') {
      throw new GatewayError(
        approved.view.errorCode ?? 'ERR_POLICY_DENIED',
        approved.view.cancelReason ?? 'Outbox approval was cancelled by policy re-evaluation',
        { outboxId: row.id },
      );
    }
    return approved;
  }

  public ownerRejectOutbox(outboxId: string): OwnerOutboxView {
    // A claimed row cannot be rejected, so a send waiting for its retry stops here first.
    this.endPendingOutboxRetry(outboxId);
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
    return toOwnerOutboxView(rejected);
  }

  public ownerResolveOutbox(input: {
    readonly outboxId: string;
    readonly status: 'delivered' | 'failed';
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OwnerOutboxView {
    this.stepUp.verifyOperationStepUp({
      operation: 'outbox:resolve',
      params: { outboxId: input.outboxId, status: input.status },
      stepUp: input.stepUp,
    });

    const { item } = this.store.outbox.resolveUncertain(input.outboxId, input.status, {
      actorId: 'owner',
    });
    return toOwnerOutboxView(item);
  }

  /**
   * Atomic Batch Step-Up (`POST /owner/batch`, H6, M11, R10, R11).
   * 1. Validates operations (1..8, allowed ops, NO `$refStep`, unique explicit IDs).
   * 2. Verifies & consumes step-up in its OWN committed transaction BEFORE the batch transaction!
   * 3. Checks `assertBatchAllowedForAcr` (strict TOTP-only restrictions when `mfa`).
   * 4. Executes all DB mutations inside a single SQLite transaction, rolling back cleanly on error.
   * 5. Invokes post-commit callbacks (e.g. `triggerOutboxDispatch`) ONLY AFTER COMMIT.
   * 6. Redacts plaintext tokens when called over `OwnerHttpBridge` unless `revealTokens === true`.
   */
  public ownerExecuteBatch(input: {
    readonly batchId?: string;
    readonly operations: readonly BatchStepUpOperation[];
    readonly revealTokens?: boolean;
    readonly viaOwnerHttpBridge?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): OwnerBatchExecutionResult {
    if (
      input.operations.length < 1 ||
      input.operations.length > MAX_BATCH_STEP_UP_OPS
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Batch must contain between 1 and ${MAX_BATCH_STEP_UP_OPS} operations`,
        { field: 'operations', min: 1, max: MAX_BATCH_STEP_UP_OPS },
      );
    }

    assertNoRefStep(input.operations);

    const seenExplicitIds = new Set<string>();
    const recordExplicitId = (id: string | undefined, index: number): void => {
      if (id === undefined) {
        return;
      }
      if (seenExplicitIds.has(id)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Duplicate explicit ID '${id}' inside stepup:batch`,
          { field: 'operations', index, id },
        );
      }
      seenExplicitIds.add(id);
    };

    const parsedOps: { readonly op: BatchStepUpOperation['op']; readonly parsedParams: unknown }[] = [];
    for (let i = 0; i < input.operations.length; i += 1) {
      const entry = input.operations[i];
      if (entry === undefined) {
        throw new GatewayError('ERR_VALIDATION', `Missing batch operation at index ${i}`);
      }
      if (!(BATCH_STEP_UP_ALLOWED_OPS as readonly string[]).includes(entry.op)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Operation '${entry.op}' is not permitted inside stepup:batch`,
          { field: 'operations', index: i, op: entry.op },
        );
      }
      switch (entry.op) {
        case 'alias:add': {
          const parsed = BatchAliasAddParamsSchema.parse(entry.params);
          recordExplicitId(parsed.id, i);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'alias:update': {
          const parsed = BatchAliasUpdateParamsSchema.parse(entry.params);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'blacklist:add': {
          const parsed = BatchBlacklistAddParamsSchema.parse(entry.params);
          recordExplicitId(parsed.id, i);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'policy:set': {
          const parsed = BatchPolicySetParamsSchema.parse(entry.params);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'token:issue': {
          const parsed = BatchTokenIssueParamsSchema.parse(entry.params);
          recordExplicitId(parsed.id, i);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'mandate:create': {
          const parsed = BatchMandateCreateParamsSchema.parse(entry.params);
          recordExplicitId(parsed.id, i);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'mandate:renew': {
          const parsed = BatchMandateRenewParamsSchema.parse(entry.params);
          recordExplicitId(parsed.id, i);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'elevation:grant': {
          const parsed = BatchElevationGrantParamsSchema.parse(entry.params);
          recordExplicitId(parsed.id, i);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'outbox:approve': {
          const parsed = BatchOutboxApproveParamsSchema.parse(entry.params);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
        case 'outbox:send': {
          const parsed = BatchOutboxSendParamsSchema.parse(entry.params);
          parsedOps.push({ op: entry.op, parsedParams: parsed });
          break;
        }
      }
    }

    // R1, R10 & #4: Full canonical request body (including revealTokens, batchId, and payload-bound
    // `outbox:approve` fields `{ outboxId, aliasId, action, payloadSha256 }`) bound into opHash!
    const canonicalOperations = input.operations.map((o, idx) => {
      if (o.op === 'outbox:approve') {
        const parsed = parsedOps[idx]?.parsedParams as
          | z.infer<typeof BatchOutboxApproveParamsSchema>
          | undefined;
        if (parsed !== undefined) {
          const existingOutbox = this.store.outbox.getById(parsed.outboxId);
          if (existingOutbox !== null) {
            return {
              op: o.op,
              params: {
                outboxId: existingOutbox.id,
                aliasId: existingOutbox.aliasId,
                action: existingOutbox.action,
                payloadSha256: canonicalSha256Hex(existingOutbox.payload),
              },
            };
          }
        }
      }
      return { op: o.op, params: o.params };
    });

    const canonicalParams: Record<string, unknown> = {
      operations: canonicalOperations,
    };
    if (input.batchId !== undefined) {
      canonicalParams.batchId = input.batchId;
    }
    if (input.revealTokens !== undefined) {
      canonicalParams.revealTokens = input.revealTokens;
    }

    // Step 1 (H6): Verify & consume step-up in its OWN committed transaction BEFORE starting the batch tx!
    const verified = this.stepUp.verifyOperationStepUp({
      operation: 'stepup:batch',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const recordFailedBatchExecution = (err: unknown, failedStepIndex?: number): void => {
      if (input.batchId === undefined) {
        return;
      }
      if (this.store.stepUp.getBatchExecution(input.batchId) !== null) {
        return;
      }
      const errorCode = isGatewayError(err) ? err.code : 'ERR_INTERNAL';
      try {
        this.store.stepUp.recordBatchExecution({
          batchId: input.batchId,
          status: 'failed',
          summary: {
            approverAcr: verified.achievedAcr,
            errorCode,
            ...(failedStepIndex !== undefined ? { failedStepIndex } : {}),
          },
        });
      } catch {
        // Best-effort failure recording outside rolled-back tx; never mask primary error.
      }
    };

    // Step 2 (R11 & #6): Resolve previous mandates for `mandate:renew` effective-value checks
    // and enforce ACR batch constraints (e.g. TOTP-only restrictions).
    const resolvedMandateRenewals: Record<string, ResolvedMandateRenewalContext> = {};
    for (let i = 0; i < parsedOps.length; i += 1) {
      const entry = parsedOps[i];
      if (entry?.op === 'mandate:renew') {
        const p = entry.parsedParams as z.infer<typeof BatchMandateRenewParamsSchema>;
        const prev = this.store.mandates.getById(p.previousMandateId);
        if (prev !== null) {
          const ctx: ResolvedMandateRenewalContext = {
            previousApprovalMode: prev.approvalMode,
            previousAliasIds: prev.aliasIds,
            previousTokenIds: prev.tokenIds,
            previousActions: prev.actions,
            previousBudgetTotal: prev.budgetTotal,
            previousHadRateLimit: prev.rateLimit !== null,
            previousRateLimit: prev.rateLimit,
          };
          resolvedMandateRenewals[String(i)] = ctx;
          resolvedMandateRenewals[prev.id] = ctx;
        }
      }
    }

    try {
      assertBatchAllowedForAcr(input.operations, verified.achievedAcr, {
        resolvedMandateRenewals,
      });
      // The secret scan audit event must outlive a rollback of the batch transaction, so the
      // scan runs here as well as inside the send path.
      for (const entry of parsedOps) {
        if (entry.op !== 'outbox:send') {
          continue;
        }
        const p = entry.parsedParams as z.infer<typeof BatchOutboxSendParamsSchema>;
        this.checkOutboundSecretsWithAudit({
          tokenId: p.tokenId,
          accountId: p.accountId,
          aliasId: p.aliasId,
          fields:
            p.action === 'send:text'
              ? { text: p.text }
              : {
                  ...(p.caption !== undefined ? { caption: p.caption } : {}),
                  fileName: p.fileName,
                },
        });
      }
    } catch (err) {
      recordFailedBatchExecution(err);
      throw err;
    }

    // Step 3: Execute all DB mutations atomically in a single transaction, collecting post-commit side effects.
    const postCommitCallbacks: (() => void)[] = [];
    const shouldRedactTokens = input.viaOwnerHttpBridge === true && input.revealTokens !== true;
    let currentStepIndex: number | undefined;

    let results: BatchOperationResult[];
    try {
      results = this.store.database.transaction((): BatchOperationResult[] => {
        if (
          input.batchId !== undefined &&
          this.store.stepUp.getBatchExecution(input.batchId) !== null
        ) {
          throw new GatewayError(
            'ERR_IDEMPOTENCY_CONFLICT',
            `Batch execution '${input.batchId}' has already been recorded`,
            { batchId: input.batchId },
          );
        }

        const opResults: BatchOperationResult[] = [];
        const sanitizedSummaryItems: {
          readonly index: number;
          readonly op: BatchStepUpOperation['op'];
          readonly resourceId?: string;
        }[] = [];

        for (let i = 0; i < parsedOps.length; i += 1) {
          currentStepIndex = i;
          const entry = parsedOps[i];
          if (entry === undefined) {
            continue;
          }
        switch (entry.op) {
          case 'alias:add': {
            const p = entry.parsedParams as z.infer<typeof BatchAliasAddParamsSchema>;
            const normalizedJid = normalizeJid(p.jid);
            const normalizedAltJids =
              p.altJids !== undefined
                ? normalizeAltJidsForCanonicalParams(p.altJids, normalizedJid)
                : undefined;
            const alias = this.addAliasNoStepUp({
              ...(p.id !== undefined ? { id: p.id } : {}),
              accountId: p.accountId,
              alias: p.alias,
              normalizedJid,
              ...(normalizedAltJids !== undefined ? { normalizedAltJids } : {}),
              type: p.type,
              displayName: p.displayName,
              allowlisted: p.allowlisted ?? false,
            });
            opResults.push({ index: i, op: entry.op, result: { alias } });
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: alias.id });
            break;
          }
          case 'alias:update': {
            const p = entry.parsedParams as z.infer<typeof BatchAliasUpdateParamsSchema>;
            const normalizedJid = p.jid !== undefined ? normalizeJid(p.jid) : undefined;
            const normalizedAltJids =
              p.altJids !== undefined
                ? normalizeAltJidsForCanonicalParams(p.altJids, normalizedJid)
                : undefined;
            const alias = this.updateAliasNoStepUp({
              aliasId: p.aliasId,
              ...(p.alias !== undefined ? { alias: p.alias } : {}),
              ...(normalizedJid !== undefined ? { normalizedJid } : {}),
              ...(normalizedAltJids !== undefined ? { normalizedAltJids } : {}),
              ...(p.type !== undefined ? { type: p.type } : {}),
              ...(p.displayName !== undefined ? { displayName: p.displayName } : {}),
              ...(p.allowlisted !== undefined ? { allowlisted: p.allowlisted } : {}),
            });
            opResults.push({ index: i, op: entry.op, result: { alias } });
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: alias.id });
            break;
          }
          case 'blacklist:add': {
            const p = entry.parsedParams as z.infer<typeof BatchBlacklistAddParamsSchema>;
            const res = this.addBlacklistNoStepUp({
              ...(p.id !== undefined ? { id: p.id } : {}),
              accountId: p.accountId,
              ...(p.tokenId !== undefined ? { tokenId: p.tokenId } : {}),
              ...(p.aliasId !== undefined ? { aliasId: p.aliasId } : {}),
              ...(p.jids !== undefined ? { jids: p.jids } : {}),
              scope: p.scope,
              ...(p.reason !== undefined ? { reason: p.reason } : {}),
            });
            opResults.push({ index: i, op: entry.op, result: { blacklist: res.blacklist } });
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: res.blacklist.id });
            break;
          }
          case 'policy:set': {
            const p = entry.parsedParams as z.infer<typeof BatchPolicySetParamsSchema>;
            const policy = this.setPolicyNoStepUp({
              accountId: p.accountId,
              ...(p.aliasId !== undefined ? { aliasId: p.aliasId } : {}),
              profiles: p.profiles,
              ...(p.approvalDefault !== undefined ? { approvalDefault: p.approvalDefault } : {}),
              ...(p.quotas !== undefined ? { quotas: p.quotas } : {}),
            });
            opResults.push({ index: i, op: entry.op, result: { policy } });
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: policy.id });
            break;
          }
          case 'token:issue': {
            const p = entry.parsedParams as z.infer<typeof BatchTokenIssueParamsSchema>;
            const issued = this.issueTokenNoStepUp({
              ...(p.id !== undefined ? { id: p.id } : {}),
              name: p.name,
              accountIds: p.accountIds,
              scopes: p.scopes,
              ...(p.expiresAt !== undefined ? { expiresAt: p.expiresAt } : {}),
              ...(p.readAliasIds !== undefined ? { readAliasIds: p.readAliasIds } : {}),
              ...(p.identityAliasIds !== undefined
                ? { identityAliasIds: p.identityAliasIds }
                : {}),
              ...(p.replacesTokenId !== undefined ? { replacesTokenId: p.replacesTokenId } : {}),
              ...(p.permissionTier !== undefined ? { permissionTier: p.permissionTier } : {}),
            });
            opResults.push({
              index: i,
              op: entry.op,
              result: shouldRedactTokens
                ? { token: null, tokenRedacted: true, record: issued.record }
                : { token: issued.token, record: issued.record },
            });
            // NEVER store plaintext tokens in `batch_executions` summary!
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: issued.record.id });
            break;
          }
          case 'mandate:create': {
            const p = entry.parsedParams as z.infer<typeof BatchMandateCreateParamsSchema>;
            const created = this.createMandateNoStepUp({
              ...(p.id !== undefined ? { id: p.id } : {}),
              accountId: p.accountId,
              tokenIds: p.tokenIds,
              aliasIds: p.aliasIds,
              actions: p.actions,
              budgetTotal: p.budgetTotal,
              expiresAt: p.expiresAt,
              ...(p.approvalMode !== undefined ? { approvalMode: p.approvalMode } : {}),
              ...(p.rateLimit !== undefined ? { rateLimit: p.rateLimit } : {}),
              ...(p.allowMultiAliasPersonal !== undefined
                ? { allowMultiAliasPersonal: p.allowMultiAliasPersonal }
                : {}),
              ...(p.allowUnthrottledPersonal !== undefined
                ? { allowUnthrottledPersonal: p.allowUnthrottledPersonal }
                : {}),
            });
            opResults.push({
              index: i,
              op: entry.op,
              result: {
                mandate: created.mandate,
                ...(created.warnings.length > 0 ? { warnings: created.warnings } : {}),
              },
            });
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: created.mandate.id });
            break;
          }
          case 'mandate:renew': {
            const p = entry.parsedParams as z.infer<typeof BatchMandateRenewParamsSchema>;
            const renewed = this.renewMandateNoStepUp({
              ...(p.id !== undefined ? { id: p.id } : {}),
              previousMandateId: p.previousMandateId,
              ...(p.tokenIds !== undefined ? { tokenIds: p.tokenIds } : {}),
              ...(p.aliasIds !== undefined ? { aliasIds: p.aliasIds } : {}),
              ...(p.actions !== undefined ? { actions: p.actions } : {}),
              ...(p.budgetTotal !== undefined ? { budgetTotal: p.budgetTotal } : {}),
              expiresAt: p.expiresAt,
              ...(p.approvalMode !== undefined ? { approvalMode: p.approvalMode } : {}),
              ...(p.rateLimit !== undefined ? { rateLimit: p.rateLimit } : {}),
              ...(p.clearRateLimit !== undefined ? { clearRateLimit: p.clearRateLimit } : {}),
              ...(p.revokePrevious !== undefined ? { revokePrevious: p.revokePrevious } : {}),
              ...(p.allowMultiAliasPersonal !== undefined
                ? { allowMultiAliasPersonal: p.allowMultiAliasPersonal }
                : {}),
              ...(p.allowUnthrottledPersonal !== undefined
                ? { allowUnthrottledPersonal: p.allowUnthrottledPersonal }
                : {}),
            });
            opResults.push({
              index: i,
              op: entry.op,
              result: {
                mandate: renewed.mandate,
                ...(renewed.warnings.length > 0 ? { warnings: renewed.warnings } : {}),
              },
            });
            sanitizedSummaryItems.push({ index: i, op: entry.op, resourceId: renewed.mandate.id });
            break;
          }
          case 'elevation:grant': {
            const p = entry.parsedParams as z.infer<typeof BatchElevationGrantParamsSchema>;
            const granted = this.grantElevationNoStepUp({
              ...(p.id !== undefined ? { id: p.id } : {}),
              accountId: p.accountId,
              tokenId: p.tokenId,
              actions: p.actions,
              ...(p.targetMode !== undefined ? { targetMode: p.targetMode } : {}),
              ...(p.aliasIds !== undefined ? { aliasIds: p.aliasIds } : {}),
              budgetTotal: p.budgetTotal,
              ...(p.rateLimit !== undefined ? { rateLimit: p.rateLimit } : {}),
              ...(p.approvalMode !== undefined ? { approvalMode: p.approvalMode } : {}),
              reason: p.reason,
              expiresAt: p.expiresAt,
              ...(p.allowMultiAliasPersonal !== undefined
                ? { allowMultiAliasPersonal: p.allowMultiAliasPersonal }
                : {}),
              ...(p.allowUnthrottledPersonal !== undefined
                ? { allowUnthrottledPersonal: p.allowUnthrottledPersonal }
                : {}),
              approverAcr: verified.achievedAcr,
              ttlReferenceNow: verified.challenge.createdAt,
            });
            opResults.push({
              index: i,
              op: entry.op,
              result: {
                elevation: granted.elevation,
                ...(granted.warnings !== undefined ? { warnings: granted.warnings } : {}),
              },
            });
            sanitizedSummaryItems.push({
              index: i,
              op: entry.op,
              resourceId: granted.elevation.id,
            });
            break;
          }
          case 'outbox:approve': {
            const p = entry.parsedParams as z.infer<typeof BatchOutboxApproveParamsSchema>;
            const approved = this.approveOutboxNoStepUp(p.outboxId);
            if (approved.shouldDispatch) {
              postCommitCallbacks.push(() => {
                this.triggerOutboxDispatch();
              });
            }
            opResults.push({ index: i, op: entry.op, result: { item: approved.view } });
            sanitizedSummaryItems.push({
              index: i,
              op: entry.op,
              resourceId: approved.view.outboxId,
            });
            break;
          }
          case 'outbox:send': {
            const p = entry.parsedParams as z.infer<typeof BatchOutboxSendParamsSchema>;
            const sent = this.sendApprovedOutboxForBatch(p);
            if (sent.shouldDispatch) {
              postCommitCallbacks.push(() => {
                this.triggerOutboxDispatch();
              });
            }
            opResults.push({ index: i, op: entry.op, result: { item: sent.view } });
            sanitizedSummaryItems.push({
              index: i,
              op: entry.op,
              resourceId: sent.view.outboxId,
            });
            break;
          }
        }
      }

      if (input.batchId !== undefined) {
        this.store.stepUp.recordBatchExecution({
          batchId: input.batchId,
          status: 'completed',
          summary: {
            approverAcr: verified.achievedAcr,
            operationCount: opResults.length,
            operations: sanitizedSummaryItems,
          },
        });
      }

      this.store.audit.append({
        severity: 'info',
        eventType: 'stepup_batch_executed',
        actorType: 'owner',
        actorId: 'owner',
        metadata: {
          ...(input.batchId !== undefined ? { batchId: input.batchId } : {}),
          operationCount: opResults.length,
          ops: parsedOps.map((p) => p.op),
          approverAcr: verified.achievedAcr,
          revealTokens: input.revealTokens === true,
          viaOwnerHttpBridge: input.viaOwnerHttpBridge === true,
        },
      });

        return opResults;
      });
    } catch (err) {
      recordFailedBatchExecution(err, currentStepIndex);
      throw err;
    }

    // Step 4: Trigger post-commit side effects ONLY AFTER COMMIT!
    for (const cb of postCommitCallbacks) {
      cb();
    }

    return {
      ...(input.batchId !== undefined ? { batchId: input.batchId } : {}),
      status: 'completed',
      approverAcr: verified.achievedAcr,
      results,
    };
  }

  public ownerGetBatchExecution(batchId: string): BatchExecutionRecord {
    const record = this.store.stepUp.getBatchExecution(batchId);
    if (record === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Batch execution '${batchId}' not found`);
    }
    return record;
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

    const effectiveTokenId = input.tokenId ?? 'owner';

    this.stepUp.verifyOperationStepUp({
      operation: 'media:stage',
      params: {
        accountId: input.accountId,
        tokenId: effectiveTokenId,
        mimeType: validated.mimeType,
        fileName: input.fileName,
        sha256: validated.sha256,
        sizeBytes: validated.sizeBytes,
      },
      stepUp: input.stepUp,
    });

    assertNoOutboundSecrets({ fileName: input.fileName });

    const staged = this.store.mediaBlobs.stage({
      tokenId: effectiveTokenId,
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

  private isAliasWriteBlacklisted(
    accountId: string,
    tokenId: string,
    alias: AliasRecord | null,
  ): boolean {
    if (alias?.accountId !== accountId) {
      return false;
    }
    const excludedWriteAliases = this.store.blacklists.resolveExcludedAliasIds(
      accountId,
      tokenId,
      'write',
    );
    if (excludedWriteAliases.has(alias.id)) {
      return true;
    }
    return this.store.blacklists.hasActiveMatchByJids(
      accountId,
      [alias.jid, ...(alias.altJids ?? [])],
      'write',
      tokenId,
    );
  }

  private getAgentReadExclusionContext(
    account: AccountRecord,
    tokenId: string,
  ): {
    readonly excludedAliasIds: ReadonlySet<string>;
    readonly excludedParticipantJids: ReadonlySet<string>;
    readonly hideAutoAliases: boolean;
  } {
    const excludedAliasIds = this.store.blacklists.resolveExcludedAliasIds(
      account.id,
      tokenId,
      'read',
    );
    const excludedParticipantJids = new Set(
      this.store.blacklists.resolveExcludedJids(account.id, 'read', tokenId),
    );
    return {
      excludedAliasIds,
      excludedParticipantJids,
      hideAutoAliases: account.readMode === 'whitelist',
    };
  }

  private isAliasHiddenFromAgentRead(
    account: AccountRecord,
    excludedAliasIds: ReadonlySet<string>,
    alias: AliasRecord | null,
  ): boolean {
    if (alias?.accountId !== account.id) {
      return true;
    }
    if (excludedAliasIds.has(alias.id)) {
      return true;
    }
    return (account.readMode === 'whitelist' && alias.source === 'auto') ||
      (account.readMode !== 'full' && isFullSyncAlias(alias.alias));
  }

  public agentListAliases(
    token: TokenRecord,
    accountId: string,
    options?: { readonly limit?: number; readonly cursor?: string },
  ): WaAliasesListOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_aliases_list', accountId, account });
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const { excludedAliasIds } = this.getAgentReadExclusionContext(account, token.id);
    const visibleAliases = this.store.aliases
      .listByAccount(accountId)
      .filter((a) => !this.isAliasHiddenFromAgentRead(account, excludedAliasIds, a));

    const authorizedAliasIds = resolveAuthorizedReadAliases(
      token,
      accountId,
      visibleAliases.map((a) => a.id),
    );
    let filtered =
      authorizedAliasIds === null
        ? visibleAliases
        : visibleAliases.filter((a) => authorizedAliasIds.includes(a.id));

    if (options?.cursor !== undefined) {
      const afterAliasName = decodeAliasCursor(options.cursor, accountId);
      filtered = filtered.filter((a) => a.alias > afterAliasName);
    }

    const hasPaginationRequest = options?.limit !== undefined || options?.cursor !== undefined;
    let nextCursor: string | null | undefined;
    if (options?.limit !== undefined) {
      const clampedLimit = Math.min(Math.max(options.limit, 1), MAX_AUTO_ALIASES_PER_ACCOUNT);
      if (filtered.length > clampedLimit) {
        const page = filtered.slice(0, clampedLimit);
        const lastItem = page[page.length - 1];
        nextCursor = lastItem !== undefined ? encodeAliasCursor(accountId, lastItem.alias) : null;
        filtered = page;
      } else {
        nextCursor = null;
      }
    } else if (hasPaginationRequest) {
      nextCursor = null;
    }

    const names = new Map<string, string>();
    if (account.readMode === 'full') {
      for (const chat of this.store.knownChats.listByAccount(accountId)) {
        const name = chat.displayName;
        if (chat.registeredAliasId && !names.has(chat.registeredAliasId) &&
            !name.includes('@') && !/^\+?[\d\s().-]+$/.test(name)) {
          names.set(chat.registeredAliasId, name);
        }
      }
    }
    const aliases = filtered.map(alias => {
      const name = names.get(alias.id);
      return {
        ...toAgentAlias(alias),
        ...(name && canProjectParticipantAlias(token, alias.id)
          ? { untrustedName: sanitizeUntrustedText(name, 256) }
          : {}),
      };
    });
    if (!token.tainted && aliases.some(alias => alias.untrustedName !== undefined)) {
      this.store.tokens.markTainted(token.id);
    }
    return {
      accountId,
      aliases,
      ...(nextCursor !== undefined ? { nextCursor } : {}),
    };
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
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const { excludedAliasIds, excludedParticipantJids, hideAutoAliases } =
      this.getAgentReadExclusionContext(account, token.id);

    if (account.readMode !== 'full' && (input.search !== undefined || input.order === 'backward')) {
      throw createOracleFreeForbiddenError();
    }
    const requestedAliasIds = resolveRequestedAliasFilter(input);
    // Validate every requested alias against token.readAliasIds BEFORE querying aliases or messages!
    if (requestedAliasIds !== undefined) {
      assertAliasesReadable(token, requestedAliasIds);
    }

    let effectiveAllowedAliasIds: readonly string[] | null = null;
    if (token.readAliasIds !== null) {
      const visibleAliases = this.store.aliases
        .listByAccount(input.accountId)
        .filter((a) => !this.isAliasHiddenFromAgentRead(account, excludedAliasIds, a));
      effectiveAllowedAliasIds = resolveAuthorizedReadAliases(
        token,
        input.accountId,
        visibleAliases.map((a) => a.id),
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
      }
    }

    if (shouldTaintOnToolCall('wa_messages_list') && !token.tainted) {
      this.store.tokens.markTainted(token.id);
    }

    const result = this.store.messages.list({
      accountId: input.accountId,
      order: input.order,
      search: input.search,
      ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
      ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
      ...(effectiveAllowedAliasIds !== null ? { allowedAliasIds: effectiveAllowedAliasIds } : {}),
      ...(excludedAliasIds.size > 0 ? { excludedAliasIds: [...excludedAliasIds] } : {}),
      ...(excludedParticipantJids.size > 0
        ? { excludedParticipantJids: [...excludedParticipantJids] }
        : {}),
      hideAutoAliases,
      ...(input.cursor !== undefined ? { cursor: input.cursor } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
    });

    return {
      accountId: input.accountId,
      messages: this.projectAgentMessages(
        token,
        account,
        result.messages,
        excludedAliasIds,
        excludedParticipantJids,
      ),
      nextCursor: result.nextCursor,
      cursorExpired: result.cursorExpired,
    };
  }

  public async agentWaitMessages(
    token: TokenRecord,
    input: WaMessagesWaitInput,
    signal?: AbortSignal,
  ): Promise<WaMessagesWaitOutput> {
    const initialAccount = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_messages_wait',
      accountId: input.accountId,
      account: initialAccount,
    });
    if (initialAccount === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const requestedAliasIds = resolveRequestedAliasFilter(input);
    // Validate every requested alias against token.readAliasIds BEFORE querying aliases or messages!
    if (requestedAliasIds !== undefined) {
      assertAliasesReadable(token, requestedAliasIds);
    }

    const totalTimeoutMs =
      input.timeoutSeconds !== undefined
        ? Math.min(input.timeoutSeconds * 1000, MAX_WAIT_TIMEOUT_SECONDS * 1000)
        : 30_000;
    const deadlineMs = Date.now() + totalTimeoutMs;
    let currentCursor = input.cursor;

    for (;;) {
      const freshToken = this.store.tokens.getById(token.id);
      const freshAccount = this.store.accounts.getById(input.accountId);
      authorizeAgentToolCall({
        token: freshToken,
        toolName: 'wa_messages_wait',
        accountId: input.accountId,
        account: freshAccount,
      });
      if (freshToken === null || freshAccount === null) {
        throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
      }

      const { excludedAliasIds, excludedParticipantJids, hideAutoAliases } =
        this.getAgentReadExclusionContext(freshAccount, freshToken.id);

      let effectiveAllowedAliasIds: readonly string[] | null = null;
      if (freshToken.readAliasIds !== null) {
        const visibleAliases = this.store.aliases
          .listByAccount(input.accountId)
          .filter((a) => !this.isAliasHiddenFromAgentRead(freshAccount, excludedAliasIds, a));
        effectiveAllowedAliasIds = resolveAuthorizedReadAliases(
          freshToken,
          input.accountId,
          visibleAliases.map((a) => a.id),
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
            if (currentCursor !== undefined) {
              decodeMessageCursor(currentCursor, input.accountId);
            }
            return {
              accountId: input.accountId,
              messages: [],
              cursor: currentCursor ?? null,
              timedOut: false,
              cursorExpired: false,
            };
          }
        }
      }

      const remainingTimeoutMs = Math.max(1, deadlineMs - Date.now());
      const result = await this.store.waitBus.waitForMessages({
        tokenId: freshToken.id,
        accountId: input.accountId,
        ...(input.aliasId !== undefined ? { aliasId: input.aliasId } : {}),
        ...(input.aliasIds !== undefined ? { aliasIds: input.aliasIds } : {}),
        ...(effectiveAllowedAliasIds !== null ? { allowedAliasIds: effectiveAllowedAliasIds } : {}),
        ...(excludedAliasIds.size > 0 ? { excludedAliasIds: [...excludedAliasIds] } : {}),
        ...(excludedParticipantJids.size > 0
          ? { excludedParticipantJids: [...excludedParticipantJids] }
          : {}),
        hideAutoAliases,
        ...(currentCursor !== undefined ? { cursor: currentCursor } : {}),
        timeoutMs: Math.min(remainingTimeoutMs, MAX_WAIT_TIMEOUT_SECONDS * 1000),
        ...(input.limit !== undefined ? { limit: input.limit } : {}),
        ...(signal !== undefined ? { signal } : {}),
      });

      // M13 & #8: Re-check token active/L0 + read blacklists (aliases + participant JIDs) + readMode on EVERY live wake delivery!
      const postToken = this.store.tokens.getById(token.id);
      const postAccount = this.store.accounts.getById(input.accountId);
      authorizeAgentToolCall({
        token: postToken,
        toolName: 'wa_messages_wait',
        accountId: input.accountId,
        account: postAccount,
      });
      if (postToken === null || postAccount === null) {
        throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
      }

      const postExclusion = this.getAgentReadExclusionContext(postAccount, postToken.id);
      const autoAliasIds = this.hiddenAutoAliasIds(postAccount);

      const filteredMessages = result.messages.filter((m) => {
        if (m.history || (postToken.readAliasIds !== null && !postToken.readAliasIds.includes(m.aliasId)) ||
            this.store.messages.getByMessageId(input.accountId, m.messageId)?.seq !== m.seq) {
          return false;
        }
        if (postExclusion.excludedAliasIds.has(m.aliasId)) {
          return false;
        }
        if (
          m.participantAliasId !== undefined &&
          postExclusion.excludedAliasIds.has(m.participantAliasId)
        ) {
          return false;
        }
        if (autoAliasIds?.has(m.aliasId)) {
          return false;
        }
        if (postExclusion.excludedParticipantJids.size > 0) {
          const participantJid = this.store.messages.getParticipantJidByMessageId(
            input.accountId,
            m.messageId,
          );
          if (
            participantJid !== null &&
            postExclusion.excludedParticipantJids.has(participantJid)
          ) {
            return false;
          }
        }
        return true;
      });

      if (filteredMessages.length > 0 || result.timedOut || result.cursorExpired) {
        const emptyWaitTimeout = result.timedOut && filteredMessages.length === 0;
        if (shouldTaintOnToolCall('wa_messages_wait', { emptyWaitTimeout }) && !postToken.tainted) {
          this.store.tokens.markTainted(postToken.id);
        }

        return {
          accountId: result.accountId,
          messages: this.projectAgentMessages(
            postToken,
            postAccount,
            filteredMessages,
            postExclusion.excludedAliasIds,
            postExclusion.excludedParticipantJids,
          ),
          cursor: result.cursor,
          timedOut: result.timedOut,
          cursorExpired: result.cursorExpired,
        };
      }

      // All woken messages were filtered by a concurrent blacklist/narrowing update:
      // advance cursor and continue waiting until deadline or next allowed message.
      if (result.cursor !== null) {
        currentCursor = result.cursor;
      }
      if (Date.now() >= deadlineMs) {
        return {
          accountId: result.accountId,
          messages: [],
          cursor: currentCursor ?? null,
          timedOut: true,
          cursorExpired: false,
        };
      }
    }
  }

  public agentSendText(
    token: TokenRecord,
    input: WaSendTextInput,
    options?: { readonly deferDispatch?: boolean },
  ): WaSendTextOutput {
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
      return this.withOwnerApprovalLink(
        this.enrichSendResponseWithMessageId(
          idemCheck.record.response,
          idemCheck.record.outboxId,
          true,
        ),
        principalId,
        options,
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
    const elevationGrants =
      token.permissionTier === 'L4'
        ? this.store.elevations.list({
            accountId: input.accountId,
            tokenId: token.id,
            includeInactive: true,
          })
        : [];
    const writeBlacklisted = this.isAliasWriteBlacklisted(input.accountId, token.id, alias);
    const nowMs = Date.now();
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:text',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      elevationGrants,
      writeBlacklisted,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
      getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
      getElevationRateUsedInWindow: (grant) => this.getElevationRateUsedInWindow(grant, nowMs),
      getAccountUsageInWindow: this.buildAccountUsageGetter(input.accountId, nowMs),
    });

    if (input.quotedMessageId !== undefined) {
      if (account === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }
      const readExclusions = this.getAgentReadExclusionContext(account, token.id);
      const verifiedQuotes = this.verifyReadableSameChatQuotes(
        input.accountId,
        [{ aliasId: input.aliasId, quotedMessageId: input.quotedMessageId }],
        readExclusions.excludedAliasIds,
        readExclusions.excludedParticipantJids,
      );
      if (!verifiedQuotes.has(formatSameChatQuoteKey(input.aliasId, input.quotedMessageId))) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'quotedMessageId does not reference a message in this chat',
          { field: 'quotedMessageId' },
        );
      }
    }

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
          elevationGrantId: decision.elevationGrantId ?? null,
          authPath: decision.authPath,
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
          ...(decision.elevationGrantId !== undefined && decision.elevationGrantId !== null
            ? { elevationGrantId: decision.elevationGrantId }
            : {}),
          ...sendAuthAuditMetadata(decision),
          ...(executed.response.approvalReason !== undefined
            ? { approvalReason: executed.response.approvalReason }
            : {}),
        },
      });
      if (executed.response.status === 'queued' && options?.deferDispatch !== true) {
        this.triggerOutboxDispatch();
      }
    }

    return this.withOwnerApprovalLink(
      this.enrichSendResponseWithMessageId(
        executed.response,
        executed.record.outboxId,
        executed.replayed,
      ),
      principalId,
      options,
    );
  }

  public agentSendMedia(
    token: TokenRecord,
    input: WaSendMediaInput,
    options?: { readonly deferDispatch?: boolean },
  ): WaSendMediaOutput {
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
      return this.withOwnerApprovalLink(
        this.enrichSendResponseWithMessageId(
          idemCheck.record.response,
          idemCheck.record.outboxId,
          true,
        ),
        principalId,
        options,
      );
    }

    const mediaRefRecord = this.resolveStagedMediaRef(token.id, input.accountId, input.mediaRef);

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
    const elevationGrants =
      token.permissionTier === 'L4'
        ? this.store.elevations.list({
            accountId: input.accountId,
            tokenId: token.id,
            includeInactive: true,
          })
        : [];
    const writeBlacklisted = this.isAliasWriteBlacklisted(input.accountId, token.id, alias);
    const nowMs = Date.now();
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:media',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      elevationGrants,
      writeBlacklisted,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
      getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
      getElevationRateUsedInWindow: (grant) => this.getElevationRateUsedInWindow(grant, nowMs),
      getAccountUsageInWindow: this.buildAccountUsageGetter(input.accountId, nowMs),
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
          elevationGrantId: decision.elevationGrantId ?? null,
          authPath: decision.authPath,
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
          ...(decision.elevationGrantId !== undefined && decision.elevationGrantId !== null
            ? { elevationGrantId: decision.elevationGrantId }
            : {}),
          ...sendAuthAuditMetadata(decision),
        },
      });
      if (executed.response.status === 'queued' && options?.deferDispatch !== true) {
        this.triggerOutboxDispatch();
      }
    }

    return this.withOwnerApprovalLink(
      this.enrichSendResponseWithMessageId(
        executed.response,
        executed.record.outboxId,
        executed.replayed,
      ),
      principalId,
      options,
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
      return this.withOwnerApprovalLink(
        this.enrichSendResponseWithMessageId(
          idemCheck.record.response,
          idemCheck.record.outboxId,
          true,
        ),
        principalId,
      );
    }

    // The option id reaches the chat in every reply, and is its visible text when there is no label.
    for (const text of [input.selectedText, input.selectedOptionId]) {
      if (text !== undefined) {
        this.checkOutboundSecretsWithAudit({
          tokenId: token.id,
          accountId: input.accountId,
          aliasId: input.aliasId,
          fields: { text },
        });
      }
    }

    const alias = this.store.aliases.getById(input.aliasId);
    const policy = this.store.policies.getEffectivePolicy(input.accountId, alias?.id ?? null);
    this.enforceSendPolicyRateQuota(token.id, input.accountId, policy);

    const mandates = this.store.mandates.listByAccount(input.accountId);
    const elevationGrants =
      token.permissionTier === 'L4'
        ? this.store.elevations.list({
            accountId: input.accountId,
            tokenId: token.id,
            includeInactive: true,
          })
        : [];
    const writeBlacklisted = this.isAliasWriteBlacklisted(input.accountId, token.id, alias);
    const nowMs = Date.now();
    const decision = evaluateSendPolicy({
      token,
      accountId: input.accountId,
      account,
      alias,
      action: 'send:menu',
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      elevationGrants,
      writeBlacklisted,
      ...(input.mandateId !== undefined ? { requestedMandateId: input.mandateId } : {}),
      getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
      getElevationRateUsedInWindow: (grant) => this.getElevationRateUsedInWindow(grant, nowMs),
      getAccountUsageInWindow: this.buildAccountUsageGetter(input.accountId, nowMs),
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
          elevationGrantId: decision.elevationGrantId ?? null,
          authPath: decision.authPath,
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
          ...(decision.elevationGrantId !== undefined && decision.elevationGrantId !== null
            ? { elevationGrantId: decision.elevationGrantId }
            : {}),
          ...sendAuthAuditMetadata(decision),
        },
      });
      if (executed.response.status === 'queued') {
        this.triggerOutboxDispatch();
      }
    }

    return this.withOwnerApprovalLink(
      this.enrichSendResponseWithMessageId(
        executed.response,
        executed.record.outboxId,
        executed.replayed,
      ),
      principalId,
    );
  }

  private assertAgentOutboxItemAccessible(
    token: TokenRecord,
    account: AccountRecord,
    outboxId: string,
  ): OutboxRecord {
    const { excludedAliasIds } = this.getAgentReadExclusionContext(account, token.id);
    const item = this.store.outbox.getById(outboxId, account.id);
    if (item === null) {
      assertOutboxItemAccessible(token, null);
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }
    const itemAlias = this.store.aliases.getById(item.aliasId);
    if (this.isAliasHiddenFromAgentRead(account, excludedAliasIds, itemAlias)) {
      // M4: Oracle-free parity — identical response as nonexistent outbox item.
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
    return item;
  }

  public agentGetOutboxStatus(
    token: TokenRecord,
    accountId: string,
    outboxId: string,
  ): WaOutboxStatusOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_outbox_status', accountId, account });
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }
    const item = this.assertAgentOutboxItemAccessible(token, account, outboxId);
    return { item: toOutboxStatusView(item) };
  }

  public agentCancelOutbox(
    token: TokenRecord,
    accountId: string,
    outboxId: string,
  ): WaOutboxCancelOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_outbox_cancel', accountId, account });
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }
    // #30: Enforce principal ownership, readAliasIds, blacklist, and hideAutoAliases
    // parity with oracle-free error envelopes (`ERR_FORBIDDEN` for scoped / `ERR_NOT_FOUND` for unscoped).
    const item = this.assertAgentOutboxItemAccessible(token, account, outboxId);
    const ownerToken = this.store.tokens.getById(item.tokenId);
    const ownerPrincipalId =
      ownerToken !== null ? resolveTokenPrincipalId(ownerToken) : item.tokenId;
    if (ownerPrincipalId !== resolveTokenPrincipalId(token)) {
      assertOutboxItemAccessible(token, null);
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    // A claimed row cannot be cancelled, so a send waiting for its retry stops here first.
    this.endPendingOutboxRetry(outboxId);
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

  public agentListMandates(
    token: TokenRecord,
    accountId: string,
    check?: WaMandatesListCheckInput,
  ): WaMandatesListOutput {
    const account = this.store.accounts.getById(accountId);
    authorizeAgentToolCall({ token, toolName: 'wa_mandates_list', accountId, account });
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const { excludedAliasIds } = this.getAgentReadExclusionContext(account, token.id);
    const hiddenAutoAliasIds = this.hiddenAutoAliasIds(account);

    const isVisibleAliasId = (aliasId: string): boolean =>
      !excludedAliasIds.has(aliasId) && !hiddenAutoAliasIds?.has(aliasId);

    const nowMs = Date.now();
    const mandates: Mandate[] = [];
    for (const rawMandate of this.store.mandates.listByAccount(accountId)) {
      if (!rawMandate.tokenIds.includes(token.id)) {
        continue;
      }
      const visibleAliasIds = rawMandate.aliasIds.filter(isVisibleAliasId);
      if (visibleAliasIds.length === 0) {
        continue;
      }
      mandates.push(
        this.enrichMandateLifecycle({ ...rawMandate, aliasIds: visibleAliasIds }, nowMs),
      );
    }

    // M10: Additive opaque `elevations` summary for active token-bound elevation grants.
    const activeGrants = this.store.elevations.list({
      accountId,
      tokenId: token.id,
      includeInactive: false,
      now: new Date(nowMs).toISOString(),
    });
    const elevations: AgentElevationSummary[] = [];
    for (const grant of activeGrants) {
      if (grant.targetMode === 'whitelist') {
        const visibleAliasIds = grant.aliasIds.filter(isVisibleAliasId);
        if (visibleAliasIds.length === 0) {
          continue;
        }
        elevations.push({
          id: grant.id,
          accountId: grant.accountId,
          actions: [...grant.actions],
          targetMode: grant.targetMode,
          aliasIds: visibleAliasIds,
          budgetTotal: grant.budgetTotal,
          budgetRemaining: grant.budgetRemaining,
          rateLimit: grant.rateLimit,
          rateUsedInWindow:
            grant.rateLimit !== null ? this.getElevationRateUsedInWindow(grant, nowMs) : null,
          approvalMode: grant.approvalMode,
          expiresAt: grant.expiresAt,
          createdAt: grant.createdAt,
        });
      } else {
        elevations.push({
          id: grant.id,
          accountId: grant.accountId,
          actions: [...grant.actions],
          targetMode: grant.targetMode,
          aliasIds: [],
          budgetTotal: grant.budgetTotal,
          budgetRemaining: grant.budgetRemaining,
          rateLimit: grant.rateLimit,
          rateUsedInWindow:
            grant.rateLimit !== null ? this.getElevationRateUsedInWindow(grant, nowMs) : null,
          approvalMode: grant.approvalMode,
          expiresAt: grant.expiresAt,
          createdAt: grant.createdAt,
        });
      }
    }

    const checkResult =
      check !== undefined
        ? this.evaluateSendPreflightCheck(token, account, check)
        : undefined;

    return {
      accountId,
      mandates,
      ...(elevations.length > 0 || token.permissionTier === 'L4' ? { elevations } : {}),
      ...(checkResult !== undefined ? { check: checkResult } : {}),
    };
  }

  private evaluateSendPreflightCheck(
    token: TokenRecord,
    account: AccountRecord,
    check: WaMandatesListCheckInput,
  ): WaMandatesListCheckOutput {
    const denied: WaMandatesListCheckOutput = {
      decision: 'denied',
      errorCode: 'ERR_POLICY_DENIED',
    };
    if (!isToolAuthorizedByToken(token, SEND_PREFLIGHT_ACTION_TO_TOOL[check.action])) {
      return denied;
    }

    const alias = this.store.aliases.getById(check.aliasId);
    if (alias?.accountId !== account.id) {
      return denied;
    }
    const { excludedAliasIds } = this.getAgentReadExclusionContext(account, token.id);
    const hiddenAutoAliasIds = this.hiddenAutoAliasIds(account);
    const readAliasRestricted =
      token.readAliasIds !== null && !token.readAliasIds.includes(alias.id);
    if (
      readAliasRestricted ||
      this.isAliasHiddenFromAgentRead(account, excludedAliasIds, alias) ||
      hiddenAutoAliasIds?.has(alias.id) === true
    ) {
      return denied;
    }

    const policy = this.store.policies.getEffectivePolicy(account.id, alias.id);
    const mandates = this.store.mandates.listByAccount(account.id);
    const elevationGrants =
      token.permissionTier === 'L4'
        ? this.store.elevations.list({
            accountId: account.id,
            tokenId: token.id,
            includeInactive: true,
          })
        : [];
    const writeBlacklisted = this.isAliasWriteBlacklisted(account.id, token.id, alias);
    const nowMs = Date.now();
    try {
      const decision = evaluateSendPolicy({
        token,
        accountId: account.id,
        account,
        alias,
        action: check.action,
        policy:
          policy !== null
            ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault }
            : null,
        mandates,
        elevationGrants,
        writeBlacklisted,
        ...(check.mandateId !== undefined ? { requestedMandateId: check.mandateId } : {}),
        getMandateRateUsedInWindow: (mandate) => this.getMandateRateUsedInWindow(mandate, nowMs),
        getElevationRateUsedInWindow: (grant) => this.getElevationRateUsedInWindow(grant, nowMs),
        getAccountUsageInWindow: this.buildAccountUsageGetter(account.id, nowMs),
      });
      if (this.wouldExceedSendPolicyRateQuota(token.id, account.id, policy)) {
        return { decision: 'denied', errorCode: 'ERR_RATE_LIMITED' };
      }
      return {
        decision: decision.initialStatus,
        authPath: decision.authPath,
        ...(decision.approvalReason !== undefined
          ? { approvalReason: decision.approvalReason }
          : {}),
      };
    } catch (err) {
      if (isGatewayError(err)) {
        return { decision: 'denied', errorCode: err.code };
      }
      throw err;
    }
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
    const elevationGrants =
      token.permissionTier === 'L4'
        ? this.store.elevations.list({
            accountId: input.accountId,
            tokenId: token.id,
            includeInactive: true,
          })
        : [];

    evaluateMediaStagePolicy({
      token,
      accountId: input.accountId,
      account,
      policy: policy !== null ? { profiles: policy.profiles, approvalDefault: policy.approvalDefault } : null,
      mandates,
      elevationGrants,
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

  private authorizeMediaRead(
    token: TokenRecord,
    input: { readonly accountId: string; readonly messageId: string },
  ) {
    const account = this.store.accounts.getById(input.accountId);
    authorizeAgentToolCall({
      token,
      toolName: 'wa_media_download',
      accountId: input.accountId,
      account,
    });
    if (account === null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }

    const { excludedAliasIds, excludedParticipantJids } = this.getAgentReadExclusionContext(
      account,
      token.id,
    );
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
    const messageParticipantJid =
      excludedParticipantJids.size > 0
        ? this.store.messages.getParticipantJidByMessageId(input.accountId, message.messageId)
        : null;
    if (
      this.isAliasHiddenFromAgentRead(account, excludedAliasIds, alias) ||
      (message.participantAliasId !== undefined &&
        excludedAliasIds.has(message.participantAliasId)) ||
      (messageParticipantJid !== null && excludedParticipantJids.has(messageParticipantJid))
    ) {
      // M4: Oracle-free parity — identical response as nonexistent media message.
      throw isScoped
        ? createOracleFreeForbiddenError()
        : new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    }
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

    if (!account.slotId) {
      throw new GatewayError('ERR_ACCOUNT_NOT_LINKED', `Account '${input.accountId}' is not linked`);
    }
    if (!this.slotRpc.isSlotOnline(account.slotId)) {
      throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
    }

    const maxBytes = message.direction === 'inbound'
      ? agentDownloadByteCap(message.media.mimeType)
      : MAX_AGENT_MEDIA_BYTES;
    return { slotId: account.slotId, message, alias, maxBytes };
  }

  public async agentDownloadMedia(
    token: TokenRecord,
    input: { readonly accountId: string; readonly messageId: string },
  ): Promise<WaMediaDownloadOutput> {
    const { slotId, message, alias, maxBytes } = this.authorizeMediaRead(token, input);
    const downloaded = await this.slotRpc.downloadMedia(slotId, {
      messageId: input.messageId,
      remoteJid: alias.jid,
      ...(alias.altJids && alias.altJids.length > 0
        ? { altJids: alias.altJids.slice(0, 16) }
        : {}),
      fromMe: message.direction === 'outbound',
      maxBytes,
    });

    const current = this.store.tokens.getById(token.id);
    if (current === null) {
      throw createOracleFreeForbiddenError();
    }
    const post = this.authorizeMediaRead(current, input);
    if (post.slotId !== slotId || post.message.seq !== message.seq || post.alias.id !== alias.id) {
      throw createOracleFreeForbiddenError();
    }

    const validated = validateMediaBytes({
      bytes: downloaded.bytes,
      declaredMimeType: normalizeDownloadMime(downloaded.mimeType),
      maxBytes: Math.min(maxBytes, agentDownloadByteCap(downloaded.mimeType)),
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

  private hiddenAutoAliasIds(account: AccountRecord): ReadonlySet<string> | null {
    if (account.readMode === 'full') {
      return null;
    }
    if (account.readMode === 'all_except_blacklist') {
      return this.store.aliases.listFullSyncAliasIds(account.id);
    }
    return new Set(
      this.store.aliases.listByAccount(account.id).filter((a) => a.source === 'auto').map((a) => a.id),
    );
  }

  /**
   * Keys (`formatSameChatQuoteKey`) of the quoted messages that are stored in the same chat and whose
   * author the token may read. A quote of a message that fails either test looks the same to callers.
   */
  private verifyReadableSameChatQuotes(
    accountId: string,
    quoteRefs: readonly { readonly aliasId: string; readonly quotedMessageId: string }[],
    excludedAliasIds?: ReadonlySet<string>,
    excludedParticipantJids?: ReadonlySet<string>,
  ): Set<string> {
    const verified =
      quoteRefs.length > 0
        ? this.store.messages.verifySameChatQuotedMessageIds(accountId, quoteRefs)
        : new Set<string>();

    if (
      ((excludedAliasIds === undefined || excludedAliasIds.size === 0) &&
        (excludedParticipantJids === undefined || excludedParticipantJids.size === 0)) ||
      verified.size === 0
    ) {
      return verified;
    }

    // A quote of a message authored by a read-blacklisted participant is not verified (#8).
    for (const ref of quoteRefs) {
      const key = formatSameChatQuoteKey(ref.aliasId, ref.quotedMessageId);
      if (!verified.has(key)) {
        continue;
      }
      const quotedMsg = this.store.messages.getByMessageId(accountId, ref.quotedMessageId);
      const quotedParticipantJid =
        excludedParticipantJids !== undefined && excludedParticipantJids.size > 0
          ? this.store.messages.getParticipantJidByMessageId(accountId, ref.quotedMessageId)
          : null;
      if (
        (quotedMsg !== null &&
          (excludedAliasIds?.has(quotedMsg.aliasId) === true ||
            (quotedMsg.participantAliasId !== undefined &&
              excludedAliasIds?.has(quotedMsg.participantAliasId) === true))) ||
        (quotedParticipantJid !== null &&
          excludedParticipantJids?.has(quotedParticipantJid) === true)
      ) {
        verified.delete(key);
      }
    }
    return verified;
  }

  private projectAgentMessages(
    token: TokenRecord,
    account: AccountRecord,
    records: readonly StoredMessageRecord[],
    excludedAliasIds?: ReadonlySet<string>,
    excludedParticipantJids?: ReadonlySet<string>,
  ): AgentMessage[] {
    const accountId = account.id;
    if (records.length === 0) {
      return [];
    }

    const hiddenAutoAliasIds = this.hiddenAutoAliasIds(account);

    const isParticipantHidden = (participantId: string): boolean =>
      Boolean(excludedAliasIds?.has(participantId)) || Boolean(hiddenAutoAliasIds?.has(participantId));

    const candidateParticipantIds: string[] = [];
    const quoteRefs: { readonly aliasId: string; readonly quotedMessageId: string }[] = [];

    for (const record of records) {
      if (
        record.participantAliasId !== undefined &&
        !isParticipantHidden(record.participantAliasId) &&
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

    const verifiedQuotes = this.verifyReadableSameChatQuotes(
      accountId,
      quoteRefs,
      excludedAliasIds,
      excludedParticipantJids,
    );

    return records.map((record) => {
      const participantAliasId =
        record.participantAliasId !== undefined &&
        !isParticipantHidden(record.participantAliasId) &&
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
        ...(record.history ? { history: true } : {}),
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

  private getElevationRateUsedInWindow(grant: ElevationGrant, nowMs: number): number {
    const rateLimit = grant.rateLimit;
    if (rateLimit === null) {
      return 0;
    }
    const windowStartIso = new Date(nowMs - rateLimit.periodSeconds * 1000).toISOString();
    return this.store.outbox.countElevationUsageInWindow(grant.id, windowStartIso);
  }

  /**
   * Usage getter for the account send quota. `evaluateSendPolicy` and the claim re-evaluation
   * own the quota decision; the broker only supplies counts (all tokens, all authorization
   * paths). `defaultExcludeOutboxId` keeps the row being re-evaluated out of its own count.
   */
  private buildAccountUsageGetter(
    accountId: string,
    nowMs: number,
    defaultExcludeOutboxId?: string,
  ): AccountUsageWindowGetter {
    return (windowSeconds, opts) => {
      const excludeOutboxId = opts?.excludeOutboxId ?? defaultExcludeOutboxId;
      return this.store.outbox.countAccountUsageInWindow(
        accountId,
        new Date(nowMs - windowSeconds * 1000).toISOString(),
        {
          ...(opts?.targetAliasId !== undefined ? { targetAliasId: opts.targetAliasId } : {}),
          ...(excludeOutboxId !== undefined ? { excludeOutboxId, atClaim: true } : {}),
        },
      );
    };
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

  // Resolve mediaRef strictly bound to (tokenId, accountId) or owner origin for this account.
  private resolveStagedMediaRef(tokenId: string, accountId: string, mediaRef: string) {
    try {
      return this.store.mediaBlobs.getScopedRef(mediaRef, { tokenId, accountId });
    } catch {
      return this.store.mediaBlobs.getScopedRef(mediaRef, { tokenId: 'owner', accountId });
    }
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

  private wouldExceedSendPolicyRateQuota(
    tokenId: string,
    accountId: string,
    policy: PolicyRecord | null,
  ): boolean {
    const maxPerMin = policy?.quotas.maxMessagesPerMinute;
    if (maxPerMin === undefined || maxPerMin <= 0) {
      return false;
    }
    return this.rateLimiter.wouldExceed(`send:${tokenId}:${accountId}`, {
      maxRequests: maxPerMin,
      windowMs: 60_000,
    });
  }
}
