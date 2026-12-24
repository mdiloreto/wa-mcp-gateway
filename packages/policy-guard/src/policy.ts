import {
  AUTO_ALIAS_PREFIX,
  ElevationActionSchema,
  ElevationRateLimitSchema,
  ElevationTargetModeSchema,
  GatewayError,
  MAX_ELEVATION_BUDGET,
  MAX_ELEVATION_PENDING_APPROVAL_TTL_MS,
  MAX_ELEVATION_RATE_COUNT,
  MAX_ELEVATION_RATE_PERIOD_SECONDS,
  MAX_ELEVATION_TTL_SECONDS,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_MANDATE_TTL_DAYS,
  MIN_ELEVATION_RATE_PERIOD_SECONDS,
  MIN_ELEVATION_TTL_SECONDS,
  MIN_ELEVATION_TTL_SKEW_SECONDS,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  MandateApprovalModeSchema,
  MandateRateLimitSchema,
  PERSONAL_DEFAULT_MANDATE_RATE_LIMIT,
  getJidKind,
  isFullSyncAlias,
  isHistoryAlias,
  normalizeAccountMediaApproval,
  normalizeAccountOpenApproval,
  normalizeAccountRole,
  normalizeAccountSendQuota,
  normalizeAccountWriteScope,
  normalizeJid,
  type AccountMediaApproval,
  type AccountOpenApproval,
  type AccountReadMode,
  type AccountRole,
  type AccountSendQuota,
  type AccountWriteScope,
  type AliasSource,
  type AliasType,
  type ElevationAction,
  type ElevationGrant,
  type ElevationRateLimit,
  type ElevationTargetMode,
  type ErrorCode,
  type Mandate,
  type MandateAction,
  type MandateApprovalMode,
  type MandateRateLimit,
  type McpToolName,
  type OutboxAction,
  type OutboxAuthPath,
  type OutboxApprovalReason,
  type PolicyProfile,
} from '@wa-mcp-gateway/core-contracts';
import { createHmac } from 'node:crypto';
import {
  assertNotSelfChat,
  assertNotSelfChatJids,
  isAnySelfChatTarget,
} from './self-chat.js';
import { isTokenEffectivelyTainted } from './taint.js';
import {
  assertAliasReadable,
  assertTokenActive,
  assertTokenScopeForTool,
  createOracleFreeForbiddenError,
  isToolAuthorizedByToken,
  resolveEffectiveWriteScope,
  type PolicyTokenRecord,
} from './tokens.js';

export interface PolicyAccountRecord {
  readonly id: string;
  readonly role?: AccountRole;
  readonly readMode?: AccountReadMode;
  readonly writeScope?: AccountWriteScope | null;
  readonly openApproval?: AccountOpenApproval | null;
  readonly mediaApproval?: AccountMediaApproval | null;
  readonly sendQuota?: AccountSendQuota | null;
  readonly policyProfiles: readonly PolicyProfile[];
  readonly pnJid: string | null;
  readonly lidJid: string | null;
}

const HMAC_HEX_KEY_REGEX = /^[0-9a-fA-F]{32,}$/;
const DEFAULT_AUTO_ALIAS_HEX_LENGTH = 12;
const MIN_AUTO_ALIAS_HEX_LENGTH = 12;
const MAX_AUTO_ALIAS_HEX_LENGTH = 64;
const ORACLE_FREE_WRITE_DENIED_MESSAGE =
  'Target must be a registered alias belonging to the account (raw JIDs are forbidden)';

/**
 * Computes a deterministic, irreversible auto-alias name bound to the broker's secret HMAC key:
 * `auto_<hex-slice of HMAC-SHA256(brokerHmacKey, accountId + "\0" + normalizedJid)>` (H4/R13).
 */
export function computeAutoAliasName(
  brokerHmacKeyHex: string,
  accountId: string,
  normalizedJid: string,
  hexLength: number = DEFAULT_AUTO_ALIAS_HEX_LENGTH,
): string {
  if (brokerHmacKeyHex.length % 2 !== 0 || !HMAC_HEX_KEY_REGEX.test(brokerHmacKeyHex)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'brokerHmacKeyHex must be a valid even-length hex string of at least 16 bytes',
      { field: 'brokerHmacKeyHex' },
    );
  }
  if (accountId.trim().length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'accountId must be a non-empty string', {
      field: 'accountId',
    });
  }
  if (
    !Number.isInteger(hexLength) ||
    hexLength < MIN_AUTO_ALIAS_HEX_LENGTH ||
    hexLength > MAX_AUTO_ALIAS_HEX_LENGTH
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `hexLength must be an integer between ${MIN_AUTO_ALIAS_HEX_LENGTH} and ${MAX_AUTO_ALIAS_HEX_LENGTH}`,
      { field: 'hexLength', min: MIN_AUTO_ALIAS_HEX_LENGTH, max: MAX_AUTO_ALIAS_HEX_LENGTH },
    );
  }
  const canonicalJid = normalizeJid(normalizedJid);
  const digest = createHmac('sha256', Buffer.from(brokerHmacKeyHex, 'hex'))
    .update(`${accountId}\0${canonicalJid}`, 'utf8')
    .digest('hex');
  return `${AUTO_ALIAS_PREFIX}${digest.slice(0, hexLength)}`;
}

/**
 * Enforces the C5/M3 JID domain allowlist for `all_except_blacklist` auto-alias creation:
 * strictly allows `@s.whatsapp.net`, `@lid`, and `@g.us`, rejecting `@broadcast`,
 * `@newsletter`, `@call`, and any unknown or malformed JID.
 */
export function isAutoAliasAllowedJid(jid: string): boolean {
  try {
    const kind = getJidKind(jid);
    return kind === 'pn' || kind === 'lid' || kind === 'group';
  } catch {
    return false;
  }
}

/**
 * Auto-aliasing needs an open read mode and both
 * `account.pnJid` and `account.lidJid` are known.
 */
export function isAccountAutoAliasEligible(
  account: Pick<PolicyAccountRecord, 'pnJid' | 'lidJid'> & {
    readonly readMode?: AccountReadMode;
  },
): { readonly enabled: boolean; readonly disabledReason: 'missing_self_identity' | null } {
  if (account.readMode !== 'all_except_blacklist' && account.readMode !== 'full') {
    return { enabled: false, disabledReason: null };
  }
  const hasPn = typeof account.pnJid === 'string' && account.pnJid.trim().length > 0;
  const hasLid = typeof account.lidJid === 'string' && account.lidJid.trim().length > 0;
  if (!hasPn || !hasLid) {
    return { enabled: false, disabledReason: 'missing_self_identity' };
  }
  return { enabled: true, disabledReason: null };
}

// Mirrors the broker's agent-read visibility: a history alias the account's
// read mode hides must stay indistinguishable from a missing alias.
function isHistoryAliasShownToAgents(
  aliasName: string,
  readMode: AccountReadMode | undefined,
): boolean {
  return isFullSyncAlias(aliasName)
    ? readMode === 'full'
    : readMode === 'full' || readMode === 'all_except_blacklist';
}

/**
 * Returns the oracle-free `ERR_POLICY_DENIED` error used identically for missing aliases,
 * cross-account aliases, and write-blacklisted aliases (M4).
 */
export function createOracleFreeWriteDeniedError(): GatewayError {
  return new GatewayError('ERR_POLICY_DENIED', ORACLE_FREE_WRITE_DENIED_MESSAGE);
}

export const PERSONAL_ACCOUNT_WARNING_CODES = [
  'personal_account_mandate',
  'personal_account_auto_approval',
  'personal_account_multi_alias_override',
  'personal_account_unthrottled_override',
] as const;

export type PersonalAccountWarningCode = (typeof PERSONAL_ACCOUNT_WARNING_CODES)[number];

export interface EvaluatePersonalMandateGuardrailsInput {
  readonly operation: 'create' | 'renew';
  readonly accountRole?: AccountRole | null;
  readonly aliasIds: readonly string[];
  readonly approvalMode?: MandateApprovalMode;
  readonly rateLimit?: MandateRateLimit | null;
  readonly clearRateLimit?: boolean;
  readonly previousRateLimit?: MandateRateLimit | null;
  readonly allowMultiAliasPersonal?: boolean;
  readonly allowUnthrottledPersonal?: boolean;
}

export interface PersonalMandateGuardrailResult {
  readonly accountRole: AccountRole;
  readonly approvalMode: MandateApprovalMode;
  readonly rateLimit: MandateRateLimit | null | undefined;
  readonly clearRateLimit: boolean;
  readonly defaultRateLimitApplied: boolean;
  readonly overridesUsed: {
    readonly allowMultiAliasPersonal: boolean;
    readonly allowUnthrottledPersonal: boolean;
  };
  readonly warnings: readonly PersonalAccountWarningCode[];
}

export interface PrepareMandateMutationPolicyInput {
  readonly operation: 'create' | 'renew';
  readonly accountRole?: AccountRole | null;
  readonly aliasIds: readonly string[];
  readonly approvalMode?: MandateApprovalMode;
  readonly expiresAt: string;
  readonly rateLimit?: MandateRateLimitInput | null;
  readonly clearRateLimit?: boolean;
  readonly previousRateLimit?: MandateRateLimit | null;
  readonly allowMultiAliasPersonal?: boolean;
  readonly allowUnthrottledPersonal?: boolean;
  readonly now?: Date | string;
}

export interface PreparedMandateMutationPolicy extends PersonalMandateGuardrailResult {
  readonly expiresAt: string;
  readonly aliasIds: readonly string[];
}

export interface PolicyAliasRecord {
  readonly id: string;
  readonly accountId: string;
  readonly alias: string;
  readonly type: AliasType;
  readonly jid: string;
  readonly altJids?: readonly string[];
  readonly allowlisted: boolean;
  readonly source?: AliasSource;
}

export interface MandateRateLimitInput {
  readonly count?: number | null;
  readonly periodSeconds?: number | null;
}

export interface ValidateMandateCreateOrRenewInput {
  readonly expiresAt: string;
  readonly rateLimit?: MandateRateLimitInput | null;
  readonly clearRateLimit?: boolean;
  readonly now?: Date | string;
}

export interface ValidatedMandateCreateOrRenewInput {
  readonly expiresAt: string;
  readonly rateLimit: MandateRateLimit | null | undefined;
}

export interface AccountPolicyConfig {
  readonly profiles: readonly PolicyProfile[];
  readonly approvalDefault?: MandateApprovalMode;
  readonly allowMediaDownload?: boolean;
}

export interface AuthorizeAgentToolInput {
  readonly token: PolicyTokenRecord | null;
  readonly toolName: McpToolName;
  readonly accountId?: string;
  readonly account?: PolicyAccountRecord | null;
  readonly now?: Date | string;
}

export interface AccountUsageInWindow {
  readonly oldestAt?: string;
  readonly oldestClaimedAt?: string;
  readonly count: number;
  readonly distinctAliases: number;
  readonly targetAliasAlreadyCounted: boolean;
}

export type AccountUsageWindowGetter = (
  windowSeconds: number,
  opts?: {
    readonly targetAliasId?: string;
    readonly excludeOutboxId?: string;
  },
) => AccountUsageInWindow;

export interface EvaluateSendPolicyInput {
  readonly token: PolicyTokenRecord | null;
  readonly accountId: string;
  readonly account: PolicyAccountRecord | null;
  readonly alias: PolicyAliasRecord | null;
  readonly action: OutboxAction;
  readonly policy?: AccountPolicyConfig | null;
  readonly mandates: readonly Mandate[];
  readonly requestedMandateId?: string;
  readonly elevationGrants?: readonly ElevationGrant[];
  readonly writeBlacklisted?: boolean;
  readonly senderAlias?: PolicyAliasRecord | null;
  readonly authorizedSenderAliasIds?: readonly string[];
  readonly mandateRateUsedInWindow?: number;
  readonly getMandateRateUsedInWindow?: (mandate: Mandate) => number;
  readonly elevationRateUsedInWindow?: number;
  readonly getElevationRateUsedInWindow?: (grant: ElevationGrant) => number;
  readonly getAccountUsageInWindow?: AccountUsageWindowGetter;
  readonly now?: Date | string;
}

export interface SendPolicyDecision {
  readonly allowed: true;
  readonly initialStatus: 'pending_approval' | 'queued';
  readonly approvalReason?: OutboxApprovalReason;
  readonly mandateId: string | null;
  readonly elevationGrantId?: string | null;
  readonly authPath: OutboxAuthPath;
  readonly tainted: boolean;
}

export interface EvaluateMediaStagePolicyInput {
  readonly token: PolicyTokenRecord | null;
  readonly accountId: string;
  readonly account: PolicyAccountRecord | null;
  readonly policy?: AccountPolicyConfig | null;
  readonly mandates?: readonly Mandate[];
  readonly elevationGrants?: readonly ElevationGrant[];
  readonly now?: Date | string;
}

export interface MediaStagePolicyDecision {
  readonly allowed: true;
}

export interface EvaluateMediaDownloadPolicyInput {
  readonly token: PolicyTokenRecord | null;
  readonly accountId: string;
  readonly account: PolicyAccountRecord | null;
  readonly alias?: PolicyAliasRecord | null;
  readonly remoteJid?: string | null;
  readonly remoteJidAlt?: string | null;
  readonly policy?: AccountPolicyConfig | null;
  readonly mandates?: readonly Mandate[];
  readonly requestedMandateId?: string;
  readonly now?: Date | string;
}

export interface MediaDownloadPolicyDecision {
  readonly allowed: true;
  readonly mustTaintToken: true;
  readonly mandateId: string | null;
}

export interface OutboxReevaluationItem {
  readonly id: string;
  readonly accountId: string;
  readonly aliasId: string;
  readonly tokenId: string;
  readonly mandateId: string | null;
  readonly elevationGrantId?: string | null;
  readonly authPath?: OutboxAuthPath | null;
  readonly ownerApprovedAt?: string | null;
  readonly createdAt?: string;
  readonly action: OutboxAction;
  readonly budgetDebited?: boolean;
}

export interface ReevaluateOutboxAuthorizationInput {
  readonly phase: 'approve' | 'claim';
  readonly outbox: OutboxReevaluationItem;
  readonly token: PolicyTokenRecord | null;
  readonly account: PolicyAccountRecord | null;
  readonly alias: PolicyAliasRecord | null;
  readonly policy?: AccountPolicyConfig | null;
  readonly mandate?: Mandate | null;
  readonly openCandidates?: {
    readonly mandates: readonly Mandate[];
    readonly elevationGrants: readonly ElevationGrant[];
  };
  readonly mandateRateUsedInWindow?: number;
  readonly elevationGrant?: ElevationGrant | null;
  readonly elevationRateUsedInWindow?: number;
  readonly writeBlacklisted?: boolean;
  readonly getAccountUsageInWindow?: AccountUsageWindowGetter;
  readonly now?: Date | string;
}

export type OutboxReevaluationResult =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      readonly claimAction: 'skip';
      readonly retryAtMs?: number;
      readonly retryable: true;
      readonly errorCode: 'ERR_RATE_LIMITED';
      readonly reason: string;
    }
  | {
      readonly allowed: false;
      readonly claimAction: 'cancel';
      readonly retryable: false;
      readonly cancelReason: 'policy_reeval';
      readonly errorCode: ErrorCode;
      readonly reason: string;
    };

const OUTBOX_ACTION_TO_TOOL: Readonly<Record<OutboxAction, McpToolName>> = Object.freeze({
  'send:text': 'wa_send_text',
  'send:media': 'wa_send_media',
  'send:menu': 'wa_menu_reply',
});

function resolveNowMs(now?: Date | string): number {
  if (now === undefined) {
    return Date.now();
  }
  const ms = now instanceof Date ? now.getTime() : Date.parse(now);
  if (!Number.isFinite(ms)) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid evaluation timestamp');
  }
  return ms;
}

function createOracleFreeNotFoundError(): GatewayError {
  return new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
}

/**
 * Oracle-free account scope check: returns the EXACT same `ERR_NOT_FOUND` error
 * (identical message, no details) whether the account does not exist OR exists
 * outside the token's `accountIds[]` scope.
 */
export function assertAccountInTokenScope(
  token: Pick<PolicyTokenRecord, 'accountIds'>,
  accountId: string,
  account: PolicyAccountRecord | null | undefined,
): asserts account is PolicyAccountRecord {
  if (!token.accountIds.includes(accountId)) {
    throw createOracleFreeNotFoundError();
  }
  if (account?.id !== accountId) {
    throw createOracleFreeNotFoundError();
  }
}

/**
 * Authorizes an Agent API tool call against token validity, `TokenScope` -> tool
 * permission (`TOKEN_SCOPE_TOOL_MAP`), and oracle-free account scope.
 */
export function authorizeAgentToolCall(input: AuthorizeAgentToolInput): void {
  assertTokenActive(input.token, input.now);
  assertTokenScopeForTool(input.token, input.toolName);
  if (input.accountId !== undefined) {
    assertAccountInTokenScope(input.token, input.accountId, input.account);
  }
}

function resolveEffectiveProfiles(
  account: PolicyAccountRecord,
  policy?: AccountPolicyConfig | null,
): readonly PolicyProfile[] {
  const profiles = policy?.profiles ?? account.policyProfiles;
  if (profiles.length === 0) {
    return ['read-only'];
  }
  return profiles;
}

function assertProfilesValidAndWritable(profiles: readonly PolicyProfile[]): void {
  if (profiles.length === 0 || profiles.includes('read-only')) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Account policy is read-only and denies all outbound sends and media staging',
    );
  }
  for (const profile of profiles) {
    if (profile !== 'mandate-scoped' && profile !== 'group-allowlist') {
      throw new GatewayError('ERR_POLICY_DENIED', `Unsupported policy profile '${profile}'`);
    }
  }
}

function isMandateExpired(mandate: Mandate, nowMs: number): boolean {
  const expiresMs = Date.parse(mandate.expiresAt);
  return !Number.isFinite(expiresMs) || expiresMs <= nowMs;
}

const MAX_MANDATE_TTL_MS = MAX_MANDATE_TTL_DAYS * 86_400_000;

/**
 * Validates create/renew-only mandate expiry horizon (must be `> now` and `<= 90 days`)
 * and optional rolling `rateLimit` bounds (`count` in `1..10000`, `periodSeconds` in `60..7776000`).
 *
 * NOTE: This validator is intentionally invoked ONLY on mandate creation and renewal so
 * grandfathered V1 mandates with expiry > 90 days remain valid during send-time evaluation.
 */
export function validateMandateCreateOrRenewInput(
  input: ValidateMandateCreateOrRenewInput,
): ValidatedMandateCreateOrRenewInput {
  const nowMs = resolveNowMs(input.now);
  const expiresMs = Date.parse(input.expiresAt);
  if (!Number.isFinite(expiresMs)) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid mandate expiresAt timestamp', {
      field: 'expiresAt',
    });
  }
  if (expiresMs <= nowMs) {
    throw new GatewayError('ERR_VALIDATION', 'Mandate expiresAt must be in the future', {
      field: 'expiresAt',
    });
  }
  if (expiresMs - nowMs > MAX_MANDATE_TTL_MS) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Mandate expiresAt cannot exceed ${MAX_MANDATE_TTL_DAYS} days from now`,
      { field: 'expiresAt', maxTtlDays: MAX_MANDATE_TTL_DAYS },
    );
  }

  if (input.clearRateLimit === true) {
    if (input.rateLimit !== undefined && input.rateLimit !== null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot specify rateLimit together with clearRateLimit',
        { fields: ['rateLimit', 'clearRateLimit'] },
      );
    }
    return {
      expiresAt: input.expiresAt,
      rateLimit: null,
    };
  }

  if (input.rateLimit === undefined) {
    return {
      expiresAt: input.expiresAt,
      rateLimit: undefined,
    };
  }

  if (input.rateLimit === null) {
    return {
      expiresAt: input.expiresAt,
      rateLimit: null,
    };
  }

  const { count, periodSeconds } = input.rateLimit;
  const hasCount = count !== undefined && count !== null;
  const hasPeriod = periodSeconds !== undefined && periodSeconds !== null;
  if (!hasCount || !hasPeriod) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Mandate rateLimit requires both count and periodSeconds',
      { field: 'rateLimit' },
    );
  }

  if (!Number.isInteger(count) || count < 1 || count > MAX_MANDATE_RATE_COUNT) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Mandate rateLimit.count must be an integer between 1 and ${MAX_MANDATE_RATE_COUNT}`,
      { field: 'rateLimit.count', min: 1, max: MAX_MANDATE_RATE_COUNT },
    );
  }

  if (
    !Number.isInteger(periodSeconds) ||
    periodSeconds < MIN_MANDATE_RATE_PERIOD_SECONDS ||
    periodSeconds > MAX_MANDATE_RATE_PERIOD_SECONDS
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Mandate rateLimit.periodSeconds must be an integer between ${MIN_MANDATE_RATE_PERIOD_SECONDS} and ${MAX_MANDATE_RATE_PERIOD_SECONDS}`,
      {
        field: 'rateLimit.periodSeconds',
        min: MIN_MANDATE_RATE_PERIOD_SECONDS,
        max: MAX_MANDATE_RATE_PERIOD_SECONDS,
      },
    );
  }

  const parsed = MandateRateLimitSchema.safeParse({ count, periodSeconds });
  if (!parsed.success) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid mandate rateLimit', {
      field: 'rateLimit',
    });
  }

  return {
    expiresAt: input.expiresAt,
    rateLimit: parsed.data,
  };
}

function normalizeMandateAliasIds(aliasIds: readonly string[]): string[] {
  if (aliasIds.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Mandate must target at least one alias', {
      field: 'aliasIds',
    });
  }
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const id of aliasIds) {
    if (typeof id !== 'string' || id.trim().length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Mandate aliasIds must be non-empty strings', {
        field: 'aliasIds',
      });
    }
    if (!seen.has(id)) {
      seen.add(id);
      deduped.push(id);
    }
  }
  return deduped;
}

/**
 * Evaluates formal `bot` vs `personal` account-role guardrails for mandate creation/renewal:
 * - `bot`: preserves existing V1.1 behavior unchanged (zero extra restrictions or warnings).
 * - `personal`:
 *   - Enforces single-alias scope by default (`ERR_VALIDATION` unless `allowMultiAliasPersonal === true`).
 *   - Applies conservative default human-pacing rolling `rateLimit` (`5/3600s`) when omitted on create
 *     (or when renewing an unthrottled mandate) unless `allowUnthrottledPersonal === true`.
 *   - Rejects clearing `rateLimit` (`clearRateLimit: true` or `rateLimit: null` on renew) with
 *     `ERR_VALIDATION` unless `allowUnthrottledPersonal === true`.
 *   - Emits structured risk warnings suitable for owner responses and immutable `audit_events`.
 */
export function evaluatePersonalMandateGuardrails(
  input: EvaluatePersonalMandateGuardrailsInput,
): PersonalMandateGuardrailResult {
  const accountRole = normalizeAccountRole(input.accountRole);
  const approvalMode: MandateApprovalMode = input.approvalMode ?? 'required';
  const uniqueAliasIds = normalizeMandateAliasIds(input.aliasIds);

  if (accountRole === 'bot') {
    const clearRateLimit = input.clearRateLimit === true || input.rateLimit === null;
    return {
      accountRole,
      approvalMode,
      rateLimit: input.clearRateLimit === true ? null : input.rateLimit,
      clearRateLimit,
      defaultRateLimitApplied: false,
      overridesUsed: {
        allowMultiAliasPersonal: false,
        allowUnthrottledPersonal: false,
      },
      warnings: [],
    };
  }

  const isMultiAlias = uniqueAliasIds.length > 1;
  if (isMultiAlias && input.allowMultiAliasPersonal !== true) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Personal accounts restrict mandates to a single target alias by default; supply allowMultiAliasPersonal=true under step-up confirmation to override',
      {
        field: 'aliasIds',
        accountRole: 'personal',
        aliasCount: uniqueAliasIds.length,
        overrideFlag: 'allowMultiAliasPersonal',
      },
    );
  }
  const multiAliasOverrideUsed = isMultiAlias && input.allowMultiAliasPersonal === true;

  let effectiveRateLimit: MandateRateLimit | null | undefined;
  let effectiveClearRateLimit = false;
  let defaultRateLimitApplied = false;
  let unthrottledOverrideUsed = false;

  if (input.operation === 'create') {
    if (input.clearRateLimit === true) {
      if (input.allowUnthrottledPersonal !== true) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Cannot disable rolling rateLimit on a personal account mandate without allowUnthrottledPersonal=true under step-up confirmation',
          {
            field: 'clearRateLimit',
            accountRole: 'personal',
            overrideFlag: 'allowUnthrottledPersonal',
          },
        );
      }
      effectiveRateLimit = null;
      effectiveClearRateLimit = true;
      unthrottledOverrideUsed = true;
    } else if (input.rateLimit !== undefined && input.rateLimit !== null) {
      effectiveRateLimit = input.rateLimit;
    } else if (input.allowUnthrottledPersonal === true) {
      effectiveRateLimit = null;
      unthrottledOverrideUsed = true;
    } else {
      effectiveRateLimit = { ...PERSONAL_DEFAULT_MANDATE_RATE_LIMIT };
      defaultRateLimitApplied = true;
    }
  } else {
    const requestingClear = input.clearRateLimit === true || input.rateLimit === null;
    if (requestingClear) {
      if (input.allowUnthrottledPersonal !== true) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Cannot clear rolling rateLimit on a personal account mandate without allowUnthrottledPersonal=true under step-up confirmation',
          {
            field: 'clearRateLimit',
            accountRole: 'personal',
            overrideFlag: 'allowUnthrottledPersonal',
          },
        );
      }
      effectiveRateLimit = null;
      effectiveClearRateLimit = true;
      unthrottledOverrideUsed = true;
    } else if (input.rateLimit !== undefined) {
      effectiveRateLimit = input.rateLimit;
    } else if (input.previousRateLimit === null) {
      if (input.allowUnthrottledPersonal === true) {
        effectiveRateLimit = null;
        unthrottledOverrideUsed = true;
      } else {
        effectiveRateLimit = { ...PERSONAL_DEFAULT_MANDATE_RATE_LIMIT };
        defaultRateLimitApplied = true;
      }
    } else {
      effectiveRateLimit = input.previousRateLimit;
    }
  }

  const warnings: PersonalAccountWarningCode[] = ['personal_account_mandate'];
  if (approvalMode === 'auto') {
    warnings.push('personal_account_auto_approval');
  }
  if (multiAliasOverrideUsed) {
    warnings.push('personal_account_multi_alias_override');
  }
  if (unthrottledOverrideUsed) {
    warnings.push('personal_account_unthrottled_override');
  }

  return {
    accountRole,
    approvalMode,
    rateLimit: effectiveRateLimit,
    clearRateLimit: effectiveClearRateLimit,
    defaultRateLimitApplied,
    overridesUsed: {
      allowMultiAliasPersonal: multiAliasOverrideUsed,
      allowUnthrottledPersonal: unthrottledOverrideUsed,
    },
    warnings,
  };
}

/**
 * Combined mandate create/renew validation + `bot` vs `personal` account-role guardrail
 * preparation for broker owner mutation handlers.
 */
export function prepareMandateMutationPolicy(
  input: PrepareMandateMutationPolicyInput,
): PreparedMandateMutationPolicy {
  const uniqueAliasIds = normalizeMandateAliasIds(input.aliasIds);

  const validated = validateMandateCreateOrRenewInput({
    expiresAt: input.expiresAt,
    ...(input.rateLimit !== undefined ? { rateLimit: input.rateLimit } : {}),
    ...(input.clearRateLimit !== undefined ? { clearRateLimit: input.clearRateLimit } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
  });

  const guardrails = evaluatePersonalMandateGuardrails({
    operation: input.operation,
    ...(input.accountRole !== undefined ? { accountRole: input.accountRole } : {}),
    aliasIds: uniqueAliasIds,
    ...(input.approvalMode !== undefined ? { approvalMode: input.approvalMode } : {}),
    ...(validated.rateLimit !== undefined ? { rateLimit: validated.rateLimit } : {}),
    ...(input.clearRateLimit !== undefined ? { clearRateLimit: input.clearRateLimit } : {}),
    ...(input.previousRateLimit !== undefined
      ? { previousRateLimit: input.previousRateLimit }
      : {}),
    ...(input.allowMultiAliasPersonal !== undefined
      ? { allowMultiAliasPersonal: input.allowMultiAliasPersonal }
      : {}),
    ...(input.allowUnthrottledPersonal !== undefined
      ? { allowUnthrottledPersonal: input.allowUnthrottledPersonal }
      : {}),
  });

  return {
    ...guardrails,
    expiresAt: validated.expiresAt,
    aliasIds: uniqueAliasIds,
  };
}

/**
 * Returns `true` when `mandate` carries a rolling `rateLimit` and `rateUsedInWindow`
 * has reached or exceeded `rateLimit.count`. Fails closed if a negative/non-finite
 * usage count is supplied for a rate-limited mandate.
 */
export function isMandateRateLimited(
  mandate: Pick<Mandate, 'rateLimit'>,
  rateUsedInWindow: number | null | undefined,
): boolean {
  const rateLimit = mandate.rateLimit ?? null;
  if (rateLimit === null || rateUsedInWindow === null || rateUsedInWindow === undefined) {
    return false;
  }
  if (!Number.isFinite(rateUsedInWindow) || rateUsedInWindow < 0) {
    return true;
  }
  return rateUsedInWindow >= rateLimit.count;
}

/**
 * Throws retryable `ERR_RATE_LIMITED` (`retryable: true`) when `mandate.rateLimit`
 * is non-null and `rateUsedInWindow >= mandate.rateLimit.count`.
 */
export function assertMandateWithinRateLimit(
  mandate: Pick<Mandate, 'id' | 'rateLimit'>,
  rateUsedInWindow: number | null | undefined,
): void {
  const rateLimit = mandate.rateLimit ?? null;
  if (rateLimit === null || rateUsedInWindow === null || rateUsedInWindow === undefined) {
    return;
  }
  if (!Number.isFinite(rateUsedInWindow) || rateUsedInWindow < 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'mandateRateUsedInWindow must be a non-negative finite number',
      { field: 'mandateRateUsedInWindow' },
    );
  }
  if (rateUsedInWindow >= rateLimit.count) {
    throw new GatewayError('ERR_RATE_LIMITED', 'Mandate rolling rate limit exceeded', {
      mandateId: mandate.id,
      limit: rateLimit.count,
      periodSeconds: rateLimit.periodSeconds,
      usedInWindow: rateUsedInWindow,
    });
  }
}

export interface AssertAccountWithinSendQuotaInput {
  readonly sendQuota?: AccountSendQuota | null;
  readonly getAccountUsageInWindow?: AccountUsageWindowGetter;
  readonly targetAliasId?: string;
  readonly excludeOutboxId?: string;
}

/**
 * Throws retryable `ERR_RATE_LIMITED` when the account-wide send quota would be
 * exceeded. An absent/empty quota imposes no limit (today's behaviour); the
 * distinct-recipient limit rejects only a target alias not already counted.
 * Usage is fetched per needed rolling window (60s/3600s/86400s) via the getter.
 */
export function assertAccountWithinSendQuota(input: AssertAccountWithinSendQuotaInput): void {
  const quota = normalizeAccountSendQuota(input.sendQuota ?? null);
  const limits: readonly { readonly field: string; readonly windowSeconds: number; readonly limit: number }[] =
    [
      ...(quota.perMinute !== undefined
        ? [{ field: 'sendQuota.perMinute', windowSeconds: 60, limit: quota.perMinute }]
        : []),
      ...(quota.perHour !== undefined
        ? [{ field: 'sendQuota.perHour', windowSeconds: 3600, limit: quota.perHour }]
        : []),
      ...(quota.perDay !== undefined
        ? [{ field: 'sendQuota.perDay', windowSeconds: 86400, limit: quota.perDay }]
        : []),
    ];
  const distinctLimit = quota.distinctRecipientsPerDay;
  if (limits.length === 0 && distinctLimit === undefined) {
    return;
  }
  const getter = input.getAccountUsageInWindow;
  if (getter === undefined) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'getAccountUsageInWindow is required when account sendQuota is configured',
      { field: 'getAccountUsageInWindow' },
    );
  }
  const usageByWindow = new Map<number, AccountUsageInWindow>();
  const usageFor = (windowSeconds: number): AccountUsageInWindow => {
    const cached = usageByWindow.get(windowSeconds);
    if (cached !== undefined) {
      return cached;
    }
    const usage = getter(windowSeconds, {
      ...(input.targetAliasId !== undefined ? { targetAliasId: input.targetAliasId } : {}),
      ...(input.excludeOutboxId !== undefined ? { excludeOutboxId: input.excludeOutboxId } : {}),
    });
    if (
      !Number.isFinite(usage.count) ||
      usage.count < 0 ||
      !Number.isFinite(usage.distinctAliases) ||
      usage.distinctAliases < 0 ||
      typeof usage.targetAliasAlreadyCounted !== 'boolean'
    ) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid account usage in window', {
        field: 'getAccountUsageInWindow',
      });
    }
    usageByWindow.set(windowSeconds, usage);
    return usage;
  };
  for (const { field, windowSeconds, limit } of limits) {
    const usage = usageFor(windowSeconds);
    if (usage.count >= limit) {
      throw new GatewayError('ERR_RATE_LIMITED', 'Account send quota exceeded', {
        field,
        limit,
        windowSeconds,
        usedInWindow: usage.count,
        oldestAt: usage.oldestAt,
      });
    }
  }
  if (distinctLimit !== undefined) {
    const usage = usageFor(86400);
    if (!usage.targetAliasAlreadyCounted && usage.distinctAliases >= distinctLimit) {
      throw new GatewayError('ERR_RATE_LIMITED', 'Account send quota exceeded', {
        field: 'sendQuota.distinctRecipientsPerDay',
        limit: distinctLimit,
        windowSeconds: 86400,
        usedInWindow: usage.distinctAliases,
        oldestAt: usage.oldestClaimedAt,
      });
    }
  }
}

export interface EvaluatePersonalElevationGuardrailsInput {
  readonly accountRole?: AccountRole | null;
  readonly targetMode: ElevationTargetMode;
  readonly aliasIds: readonly string[];
  readonly approvalMode?: MandateApprovalMode;
  readonly rateLimit?: ElevationRateLimit | null;
  readonly allowMultiAliasPersonal?: boolean;
  readonly allowUnthrottledPersonal?: boolean;
}

export interface PersonalElevationGuardrailResult {
  readonly accountRole: AccountRole;
  readonly approvalMode: MandateApprovalMode;
  readonly rateLimit: ElevationRateLimit | null;
  readonly defaultRateLimitApplied: boolean;
  readonly overridesUsed: {
    readonly allowMultiAliasPersonal: boolean;
    readonly allowUnthrottledPersonal: boolean;
  };
  readonly warnings: readonly PersonalAccountWarningCode[];
}

export interface ValidateElevationGrantCreateInput {
  readonly account: PolicyAccountRecord;
  readonly policy?: AccountPolicyConfig | null;
  readonly token: PolicyTokenRecord;
  readonly actions: readonly ElevationAction[];
  readonly targetMode?: ElevationTargetMode;
  readonly aliasIds?: readonly string[];
  readonly budgetTotal: number;
  readonly rateLimit?: MandateRateLimitInput | null;
  readonly approvalMode?: MandateApprovalMode;
  readonly reason: string;
  readonly expiresAt: string;
  readonly allowMultiAliasPersonal?: boolean;
  readonly allowUnthrottledPersonal?: boolean;
  readonly ttlReferenceNow?: Date | string;
  readonly now?: Date | string;
}

export interface ValidatedElevationGrantCreatePolicy extends PersonalElevationGuardrailResult {
  readonly actions: readonly ElevationAction[];
  readonly targetMode: ElevationTargetMode;
  readonly aliasIds: readonly string[];
  readonly budgetTotal: number;
  readonly reason: string;
  readonly expiresAt: string;
}

export interface ResolveElevationApprovalDecisionInput {
  readonly action: OutboxAction;
  readonly aliasType: AliasType;
  readonly tainted: boolean;
  readonly targetMode: ElevationTargetMode;
  readonly approvalMode: MandateApprovalMode;
}

const MIN_ELEVATION_TTL_MS = MIN_ELEVATION_TTL_SECONDS * 1000;
const MIN_ELEVATION_TTL_SKEW_MS = MIN_ELEVATION_TTL_SKEW_SECONDS * 1000;
const MAX_ELEVATION_TTL_MS = MAX_ELEVATION_TTL_SECONDS * 1000;

function isElevationExpired(grant: Pick<ElevationGrant, 'expiresAt'>, nowMs: number): boolean {
  const expiresMs = Date.parse(grant.expiresAt);
  return !Number.isFinite(expiresMs) || expiresMs <= nowMs;
}

function isAliasCoveredByElevationGrant(
  grant: Pick<ElevationGrant, 'targetMode' | 'aliasIds'>,
  alias: Pick<PolicyAliasRecord, 'id' | 'source' | 'alias'>,
  accountWriteScope?: AccountWriteScope | null,
): boolean {
  if (grant.targetMode === 'whitelist') {
    return grant.aliasIds.includes(alias.id);
  }
  if (alias.source === 'owner') {
    return true;
  }
  return (
    alias.source === 'auto' &&
    !isHistoryAlias(alias.alias) &&
    normalizeAccountWriteScope(accountWriteScope ?? null) === 'known_chats'
  );
}

/**
 * Evaluates formal `bot` vs `personal` account-role guardrails for JIT Elevation Grants (C1, H7):
 * - Rejects `targetMode === 'all_except_blacklist'` with `approvalMode === 'auto'` unconditionally.
 * - On `personal` accounts:
 *   - Defaults rolling `rateLimit` to `5/3600s` when omitted; rejects explicit `null` unless
 *     `allowUnthrottledPersonal === true`.
 *   - Rejects multi-alias whitelist or `all_except_blacklist` unless `allowMultiAliasPersonal === true`.
 */
export function evaluatePersonalElevationGuardrails(
  input: EvaluatePersonalElevationGuardrailsInput,
): PersonalElevationGuardrailResult {
  const accountRole = normalizeAccountRole(input.accountRole);
  const approvalMode: MandateApprovalMode = input.approvalMode ?? 'required';

  if (input.targetMode === 'all_except_blacklist' && approvalMode === 'auto') {
    throw new GatewayError(
      'ERR_VALIDATION',
      "Elevation grants with targetMode 'all_except_blacklist' cannot use approvalMode 'auto'",
      { fields: ['targetMode', 'approvalMode'] },
    );
  }

  if (accountRole === 'bot') {
    return {
      accountRole,
      approvalMode,
      rateLimit: input.rateLimit ?? null,
      defaultRateLimitApplied: false,
      overridesUsed: {
        allowMultiAliasPersonal: false,
        allowUnthrottledPersonal: false,
      },
      warnings: [],
    };
  }

  const isMultiTarget =
    input.targetMode === 'all_except_blacklist' || input.aliasIds.length > 1;
  if (isMultiTarget && input.allowMultiAliasPersonal !== true) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Personal accounts restrict elevation grants to a single whitelist alias by default; supply allowMultiAliasPersonal=true under step-up confirmation to override',
      {
        field: input.targetMode === 'all_except_blacklist' ? 'targetMode' : 'aliasIds',
        accountRole: 'personal',
        overrideFlag: 'allowMultiAliasPersonal',
      },
    );
  }
  const multiAliasOverrideUsed = isMultiTarget && input.allowMultiAliasPersonal === true;

  let effectiveRateLimit: ElevationRateLimit | null;
  let defaultRateLimitApplied = false;
  let unthrottledOverrideUsed = false;

  if (input.rateLimit === null) {
    if (input.allowUnthrottledPersonal !== true) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot create an unthrottled elevation grant on a personal account without allowUnthrottledPersonal=true under step-up confirmation',
        {
          field: 'rateLimit',
          accountRole: 'personal',
          overrideFlag: 'allowUnthrottledPersonal',
        },
      );
    }
    effectiveRateLimit = null;
    unthrottledOverrideUsed = true;
  } else if (input.rateLimit !== undefined) {
    effectiveRateLimit = input.rateLimit;
  } else if (input.allowUnthrottledPersonal === true) {
    effectiveRateLimit = null;
    unthrottledOverrideUsed = true;
  } else {
    effectiveRateLimit = { ...PERSONAL_DEFAULT_MANDATE_RATE_LIMIT };
    defaultRateLimitApplied = true;
  }

  const warnings: PersonalAccountWarningCode[] = ['personal_account_mandate'];
  if (approvalMode === 'auto') {
    warnings.push('personal_account_auto_approval');
  }
  if (multiAliasOverrideUsed) {
    warnings.push('personal_account_multi_alias_override');
  }
  if (unthrottledOverrideUsed) {
    warnings.push('personal_account_unthrottled_override');
  }

  return {
    accountRole,
    approvalMode,
    rateLimit: effectiveRateLimit,
    defaultRateLimitApplied,
    overridesUsed: {
      allowMultiAliasPersonal: multiAliasOverrideUsed,
      allowUnthrottledPersonal: unthrottledOverrideUsed,
    },
    warnings,
  };
}

/**
 * Validates JIT Elevation Grant creation inputs and enforces account/token/tier/scope/TTL/budget
 * and `personal` account-role guardrails fail-closed (C1, H7).
 */
export function validateElevationGrantCreateInput(
  input: ValidateElevationGrantCreateInput,
): ValidatedElevationGrantCreatePolicy {
  const nowMs = resolveNowMs(input.now);

  const profiles = resolveEffectiveProfiles(input.account, input.policy);
  assertProfilesValidAndWritable(profiles);

  assertTokenActive(input.token, input.now);
  if (!input.token.accountIds.includes(input.account.id)) {
    throw new GatewayError('ERR_POLICY_DENIED', 'Token does not have access to target account');
  }
  if (input.token.permissionTier !== 'L4') {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Elevation grants require a token with permission tier L4',
    );
  }

  if (input.actions.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Elevation grant must specify at least one action', {
      field: 'actions',
    });
  }
  const dedupedActions: ElevationAction[] = [];
  const seenActions = new Set<ElevationAction>();
  for (const rawAction of input.actions) {
    const parsedAction = ElevationActionSchema.safeParse(rawAction);
    if (!parsedAction.success) {
      throw new GatewayError('ERR_VALIDATION', `Unsupported elevation grant action '${rawAction}'`, {
        field: 'actions',
      });
    }
    if (!input.token.scopes.includes(parsedAction.data)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation action '${parsedAction.data}' is not included in token scopes`,
        { field: 'actions', action: parsedAction.data },
      );
    }
    if (!seenActions.has(parsedAction.data)) {
      seenActions.add(parsedAction.data);
      dedupedActions.push(parsedAction.data);
    }
  }

  const parsedTargetMode = ElevationTargetModeSchema.safeParse(input.targetMode ?? 'whitelist');
  if (!parsedTargetMode.success) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid elevation targetMode', {
      field: 'targetMode',
    });
  }
  const targetMode = parsedTargetMode.data;

  const parsedApprovalMode = MandateApprovalModeSchema.safeParse(input.approvalMode ?? 'required');
  if (!parsedApprovalMode.success) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid elevation approvalMode', {
      field: 'approvalMode',
    });
  }
  const approvalMode: MandateApprovalMode = parsedApprovalMode.data;
  if (targetMode === 'all_except_blacklist' && approvalMode === 'auto') {
    throw new GatewayError(
      'ERR_VALIDATION',
      "Elevation grants with targetMode 'all_except_blacklist' cannot use approvalMode 'auto'",
      { fields: ['targetMode', 'approvalMode'] },
    );
  }

  let aliasIds: string[];
  if (targetMode === 'whitelist') {
    if (input.aliasIds === undefined || input.aliasIds.length === 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        "Elevation grants with targetMode 'whitelist' require at least one aliasId",
        { field: 'aliasIds' },
      );
    }
    aliasIds = normalizeMandateAliasIds(input.aliasIds);
  } else {
    if (input.aliasIds !== undefined && input.aliasIds.length > 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        "Elevation grants with targetMode 'all_except_blacklist' must specify an empty aliasIds array",
        { field: 'aliasIds' },
      );
    }
    aliasIds = [];
  }

  if (
    !Number.isInteger(input.budgetTotal) ||
    input.budgetTotal < 1 ||
    input.budgetTotal > MAX_ELEVATION_BUDGET
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Elevation grant budgetTotal must be an integer between 1 and ${MAX_ELEVATION_BUDGET}`,
      { field: 'budgetTotal', min: 1, max: MAX_ELEVATION_BUDGET },
    );
  }

  const trimmedReason = input.reason.trim();
  if (trimmedReason.length === 0 || trimmedReason.length > 256) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Elevation grant reason must be between 1 and 256 characters',
      { field: 'reason' },
    );
  }

  const expiresMs = Date.parse(input.expiresAt);
  if (!Number.isFinite(expiresMs)) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid elevation grant expiresAt timestamp', {
      field: 'expiresAt',
    });
  }
  const refMs =
    input.ttlReferenceNow !== undefined
      ? Math.min(nowMs, resolveNowMs(input.ttlReferenceNow))
      : nowMs;
  const remainingMs = expiresMs - nowMs;
  const ttlFromRefMs = expiresMs - refMs;
  if (
    remainingMs <= 0 ||
    ttlFromRefMs < MIN_ELEVATION_TTL_MS - MIN_ELEVATION_TTL_SKEW_MS ||
    remainingMs > MAX_ELEVATION_TTL_MS
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Elevation grant TTL must be between ${MIN_ELEVATION_TTL_SECONDS} and ${MAX_ELEVATION_TTL_SECONDS} seconds`,
      {
        field: 'expiresAt',
        minTtlSeconds: MIN_ELEVATION_TTL_SECONDS,
        maxTtlSeconds: MAX_ELEVATION_TTL_SECONDS,
      },
    );
  }

  let validatedRateLimit: ElevationRateLimit | null | undefined;
  if (input.rateLimit === undefined) {
    validatedRateLimit = undefined;
  } else if (input.rateLimit === null) {
    validatedRateLimit = null;
  } else {
    const { count, periodSeconds } = input.rateLimit;
    if (count === undefined || count === null || periodSeconds === undefined || periodSeconds === null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Elevation rateLimit requires both count and periodSeconds',
        { field: 'rateLimit' },
      );
    }
    if (!Number.isInteger(count) || count < 1 || count > MAX_ELEVATION_RATE_COUNT) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation rateLimit.count must be an integer between 1 and ${MAX_ELEVATION_RATE_COUNT}`,
        { field: 'rateLimit.count', min: 1, max: MAX_ELEVATION_RATE_COUNT },
      );
    }
    if (
      !Number.isInteger(periodSeconds) ||
      periodSeconds < MIN_ELEVATION_RATE_PERIOD_SECONDS ||
      periodSeconds > MAX_ELEVATION_RATE_PERIOD_SECONDS
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation rateLimit.periodSeconds must be an integer between ${MIN_ELEVATION_RATE_PERIOD_SECONDS} and ${MAX_ELEVATION_RATE_PERIOD_SECONDS}`,
        {
          field: 'rateLimit.periodSeconds',
          min: MIN_ELEVATION_RATE_PERIOD_SECONDS,
          max: MAX_ELEVATION_RATE_PERIOD_SECONDS,
        },
      );
    }
    const parsedRate = ElevationRateLimitSchema.safeParse({ count, periodSeconds });
    if (!parsedRate.success) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid elevation rateLimit', {
        field: 'rateLimit',
      });
    }
    validatedRateLimit = parsedRate.data;
  }

  const guardrails = evaluatePersonalElevationGuardrails({
    ...(input.account.role !== undefined ? { accountRole: input.account.role } : {}),
    targetMode,
    aliasIds,
    approvalMode,
    ...(validatedRateLimit !== undefined ? { rateLimit: validatedRateLimit } : {}),
    ...(input.allowMultiAliasPersonal !== undefined
      ? { allowMultiAliasPersonal: input.allowMultiAliasPersonal }
      : {}),
    ...(input.allowUnthrottledPersonal !== undefined
      ? { allowUnthrottledPersonal: input.allowUnthrottledPersonal }
      : {}),
  });

  return {
    ...guardrails,
    actions: dedupedActions,
    targetMode,
    aliasIds,
    budgetTotal: input.budgetTotal,
    reason: trimmedReason,
    expiresAt: input.expiresAt,
  };
}

/**
 * Returns `true` when `grant` carries a rolling `rateLimit` and `rateUsedInWindow`
 * has reached or exceeded `rateLimit.count`. Fails closed on invalid usage counts.
 */
export function isElevationRateLimited(
  grant: Pick<ElevationGrant, 'rateLimit'>,
  rateUsedInWindow: number | null | undefined,
): boolean {
  const rateLimit = grant.rateLimit;
  if (rateLimit === null || rateUsedInWindow === null || rateUsedInWindow === undefined) {
    return false;
  }
  if (!Number.isFinite(rateUsedInWindow) || rateUsedInWindow < 0) {
    return true;
  }
  return rateUsedInWindow >= rateLimit.count;
}

/**
 * Throws retryable `ERR_RATE_LIMITED` (`retryable: true`) when `grant.rateLimit`
 * is non-null and `rateUsedInWindow >= grant.rateLimit.count`.
 */
export function assertElevationWithinRateLimit(
  grant: Pick<ElevationGrant, 'id' | 'rateLimit'>,
  rateUsedInWindow: number | null | undefined,
): void {
  const rateLimit = grant.rateLimit;
  if (rateLimit === null || rateUsedInWindow === null || rateUsedInWindow === undefined) {
    return;
  }
  if (!Number.isFinite(rateUsedInWindow) || rateUsedInWindow < 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'elevationRateUsedInWindow must be a non-negative finite number',
      { field: 'elevationRateUsedInWindow' },
    );
  }
  if (rateUsedInWindow >= rateLimit.count) {
    throw new GatewayError('ERR_RATE_LIMITED', 'Elevation grant rolling rate limit exceeded', {
      elevationGrantId: grant.id,
      limit: rateLimit.count,
      periodSeconds: rateLimit.periodSeconds,
      usedInWindow: rateUsedInWindow,
    });
  }
}

/**
 * Dedicated fail-closed approval resolver for ElevationGrant-authorized sends (C1):
 * - `send:media` -> ALWAYS `pending_approval` (`media_send`).
 * - `tainted === true` -> ALWAYS `pending_approval` (`lethal_trifecta`).
 * - `targetMode === 'all_except_blacklist'` -> ALWAYS `pending_approval` (`group_send` or `default_policy`).
 * - `approvalMode === 'auto'` -> `queued` ONLY when `targetMode === 'whitelist' && !tainted && action !== 'send:media'`.
 */
export function resolveElevationApprovalDecision(
  params: ResolveElevationApprovalDecisionInput,
): {
  readonly initialStatus: 'pending_approval' | 'queued';
  readonly approvalReason?: OutboxApprovalReason;
} {
  if (params.action === 'send:media') {
    return { initialStatus: 'pending_approval', approvalReason: 'media_send' };
  }
  if (params.tainted) {
    return { initialStatus: 'pending_approval', approvalReason: 'lethal_trifecta' };
  }
  if (params.targetMode === 'all_except_blacklist') {
    return {
      initialStatus: 'pending_approval',
      approvalReason: params.aliasType === 'group' ? 'group_send' : 'default_policy',
    };
  }
  if (params.approvalMode === 'auto') {
    return { initialStatus: 'queued' };
  }
  return {
    initialStatus: 'pending_approval',
    approvalReason: params.aliasType === 'group' ? 'group_send' : 'default_policy',
  };
}

function selectActiveElevationGrant(params: {
  readonly grants: readonly ElevationGrant[];
  readonly accountId: string;
  readonly tokenId: string;
  readonly alias?: Pick<PolicyAliasRecord, 'id' | 'source' | 'alias'>;
  readonly action: ElevationAction;
  readonly nowMs: number;
  readonly accountWriteScope?: AccountWriteScope | null;
}):
  | { readonly found: true; readonly grant: ElevationGrant }
  | { readonly found: false; readonly matchedErrorCode: ErrorCode | null } {
  const { grants, accountId, tokenId, alias, action, nowMs, accountWriteScope } = params;

  const matching = grants.filter(
    (g) =>
      g.accountId === accountId &&
      g.tokenId === tokenId &&
      g.actions.includes(action) &&
      (alias === undefined || isAliasCoveredByElevationGrant(g, alias, accountWriteScope)),
  );

  if (matching.length === 0) {
    return { found: false, matchedErrorCode: null };
  }

  const ordered = [...matching].sort((a, b) => {
    const createdCmp = b.createdAt.localeCompare(a.createdAt);
    if (createdCmp !== 0) {
      return createdCmp;
    }
    return b.expiresAt.localeCompare(a.expiresAt);
  });

  const active = ordered.find(
    (g) => g.revokedAt === null && !isElevationExpired(g, nowMs) && g.budgetRemaining > 0,
  );
  if (active !== undefined) {
    return { found: true, grant: active };
  }

  if (
    ordered.some(
      (g) => g.revokedAt === null && !isElevationExpired(g, nowMs) && g.budgetRemaining <= 0,
    )
  ) {
    return { found: false, matchedErrorCode: 'ERR_ELEVATION_BUDGET_EXCEEDED' };
  }
  if (ordered.some((g) => g.revokedAt === null && isElevationExpired(g, nowMs))) {
    return { found: false, matchedErrorCode: 'ERR_ELEVATION_EXPIRED' };
  }
  if (ordered.some((g) => g.revokedAt !== null)) {
    return { found: false, matchedErrorCode: 'ERR_ELEVATION_REVOKED' };
  }

  return { found: false, matchedErrorCode: null };
}

function coversMandateAction(
  mandate: Mandate,
  accountId: string,
  tokenId: string,
  aliasId: string | undefined,
  action: MandateAction,
): boolean {
  return (
    mandate.accountId === accountId &&
    mandate.tokenIds.includes(tokenId) &&
    (aliasId === undefined || mandate.aliasIds.includes(aliasId)) &&
    mandate.actions.includes(action)
  );
}

function selectActiveMandate(params: {
  readonly mandates: readonly Mandate[];
  readonly accountId: string;
  readonly tokenId: string;
  readonly aliasId?: string;
  readonly action: MandateAction;
  readonly requestedMandateId?: string;
  readonly nowMs: number;
}): Mandate {
  const { mandates, accountId, tokenId, aliasId, action, requestedMandateId, nowMs } = params;

  if (requestedMandateId !== undefined) {
    const candidate = mandates.find((m) => m.id === requestedMandateId);
    if (candidate?.accountId !== accountId) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Requested mandate not found for account');
    }
    if (!candidate.tokenIds.includes(tokenId)) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Token is not bound to requested mandate');
    }
    if (aliasId !== undefined && !candidate.aliasIds.includes(aliasId)) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Target alias is not covered by mandate');
    }
    if (!candidate.actions.includes(action)) {
      throw new GatewayError('ERR_POLICY_DENIED', `Action '${action}' is not permitted by mandate`);
    }
    if (candidate.revokedAt !== null) {
      throw new GatewayError('ERR_MANDATE_REVOKED');
    }
    if (isMandateExpired(candidate, nowMs)) {
      throw new GatewayError('ERR_MANDATE_EXPIRED');
    }
    if (candidate.budgetRemaining <= 0) {
      throw new GatewayError('ERR_MANDATE_BUDGET_EXCEEDED');
    }
    return candidate;
  }

  const matching = mandates.filter((m) =>
    coversMandateAction(m, accountId, tokenId, aliasId, action),
  );

  if (matching.length === 0) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'No matching token-bound mandate authorizes this operation',
    );
  }

  // Deterministic ordering: newest version first, then most recently created.
  const ordered = [...matching].sort((a, b) => {
    if (b.version !== a.version) {
      return b.version - a.version;
    }
    return b.createdAt.localeCompare(a.createdAt);
  });

  const active = ordered.find(
    (m) => m.revokedAt === null && !isMandateExpired(m, nowMs) && m.budgetRemaining > 0,
  );
  if (active !== undefined) {
    return active;
  }

  if (ordered.some((m) => m.revokedAt === null && !isMandateExpired(m, nowMs) && m.budgetRemaining <= 0)) {
    throw new GatewayError('ERR_MANDATE_BUDGET_EXCEEDED');
  }
  if (ordered.some((m) => m.revokedAt === null && isMandateExpired(m, nowMs))) {
    throw new GatewayError('ERR_MANDATE_EXPIRED');
  }
  if (ordered.some((m) => m.revokedAt !== null)) {
    throw new GatewayError('ERR_MANDATE_REVOKED');
  }

  throw new GatewayError('ERR_POLICY_DENIED', 'No active mandate authorizes this operation');
}

function evaluateGroupAllowlistConstraint(input: {
  readonly account: PolicyAccountRecord;
  readonly alias: PolicyAliasRecord;
  readonly senderAlias?: PolicyAliasRecord | null;
  readonly authorizedSenderAliasIds?: readonly string[];
}): void {
  const { account, alias, senderAlias, authorizedSenderAliasIds } = input;
  if (alias.type !== 'group' || !alias.allowlisted) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'group-allowlist profile permits sends only to allowlisted group aliases',
    );
  }

  if (senderAlias !== undefined) {
    if (senderAlias?.accountId !== account.id) {
      throw new GatewayError(
        'ERR_POLICY_DENIED',
        'Sender alias is unknown or does not belong to account',
      );
    }
    assertNotSelfChatJids(
      [senderAlias.jid, ...(senderAlias.altJids ?? [])],
      { pnJid: account.pnJid, lidJid: account.lidJid },
      'sender alias',
    );
    if (!senderAlias.allowlisted) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Sender alias is not allowlisted');
    }
    if (
      authorizedSenderAliasIds !== undefined &&
      !authorizedSenderAliasIds.includes(senderAlias.id)
    ) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Sender alias is not authorized');
    }
  } else if (authorizedSenderAliasIds?.length === 0) {
    throw new GatewayError('ERR_POLICY_DENIED', 'No authorized sender aliases configured');
  }
}

function resolveApprovalDecision(params: {
  readonly action: OutboxAction;
  readonly aliasType: AliasType;
  readonly tainted: boolean;
  readonly approvalMode: MandateApprovalMode;
}): { readonly initialStatus: 'pending_approval' | 'queued'; readonly approvalReason?: OutboxApprovalReason } {
  if (params.approvalMode === 'auto') {
    return { initialStatus: 'queued' };
  }

  if (params.action === 'send:media') {
    return { initialStatus: 'pending_approval', approvalReason: 'media_send' };
  }
  if (params.tainted) {
    return { initialStatus: 'pending_approval', approvalReason: 'lethal_trifecta' };
  }
  if (params.aliasType === 'group') {
    return { initialStatus: 'pending_approval', approvalReason: 'group_send' };
  }
  return { initialStatus: 'pending_approval', approvalReason: 'default_policy' };
}

// Open path: taint is audit-only (never forces pending, never the reason);
// media waits when mediaApproval is required, L2 always clamps to pending.
function resolveOpenApprovalDecision(params: {
  readonly action: OutboxAction;
  readonly aliasType: AliasType;
  readonly permissionTier: PolicyTokenRecord['permissionTier'];
  readonly openApproval: AccountOpenApproval;
  readonly mediaApproval: AccountMediaApproval;
}): { readonly initialStatus: 'pending_approval' | 'queued'; readonly approvalReason?: OutboxApprovalReason } {
  const pendingReason: OutboxApprovalReason =
    params.action === 'send:media'
      ? 'media_send'
      : params.aliasType === 'group'
        ? 'group_send'
        : 'default_policy';
  if (params.action === 'send:media' && params.mediaApproval === 'required') {
    return { initialStatus: 'pending_approval', approvalReason: 'media_send' };
  }
  if (params.permissionTier === 'L2') {
    return { initialStatus: 'pending_approval', approvalReason: pendingReason };
  }
  if (params.openApproval === 'required') {
    return { initialStatus: 'pending_approval', approvalReason: pendingReason };
  }
  return { initialStatus: 'queued' };
}

/**
 * Pure fail-closed send policy evaluation covering `read-only`, `mandate-scoped`,
 * `group-allowlist` (including composition with `mandate-scoped`), `mandate.tokenIds[]`,
 * `TokenScope`, oracle-free `ERR_NOT_FOUND`, PN/LID self-chat denial, durable taint,
 * and default `pending_approval` enforcement.
 */
export function evaluateSendPolicy(input: EvaluateSendPolicyInput): SendPolicyDecision {
  const nowMs = resolveNowMs(input.now);
  const toolName = OUTBOX_ACTION_TO_TOOL[input.action];

  assertTokenActive(input.token, input.now);
  assertTokenScopeForTool(input.token, toolName);
  assertAccountInTokenScope(input.token, input.accountId, input.account);

  if (input.alias?.accountId !== input.account.id) {
    throw createOracleFreeWriteDeniedError();
  }

  assertNotSelfChatJids(
    [input.alias.jid, ...(input.alias.altJids ?? [])],
    { pnJid: input.account.pnJid, lidJid: input.account.lidJid },
    'send target',
  );

  if (input.writeBlacklisted === true) {
    throw createOracleFreeWriteDeniedError();
  }

  const profiles = resolveEffectiveProfiles(input.account, input.policy);
  assertProfilesValidAndWritable(profiles);

  if (profiles.includes('group-allowlist')) {
    evaluateGroupAllowlistConstraint({
      account: input.account,
      alias: input.alias,
      ...(input.senderAlias !== undefined ? { senderAlias: input.senderAlias } : {}),
      ...(input.authorizedSenderAliasIds !== undefined
        ? { authorizedSenderAliasIds: input.authorizedSenderAliasIds }
        : {}),
    });
  }

  const accountWriteScope = normalizeAccountWriteScope(input.account.writeScope);
  if (accountWriteScope === 'none') {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Account write scope is none and denies all outbound sends',
    );
  }
  const effectiveWriteScope = resolveEffectiveWriteScope(input.account, input.token);
  const openApproval = normalizeAccountOpenApproval(input.account.openApproval);
  const mediaApproval = normalizeAccountMediaApproval(input.account.mediaApproval);

  let matchedMandate: Mandate | null = null;
  let matchedElevationGrant: ElevationGrant | null = null;
  let openPath = false;

  if (profiles.includes('mandate-scoped')) {
    if (input.requestedMandateId !== undefined) {
      matchedMandate = selectActiveMandate({
        mandates: input.mandates,
        accountId: input.account.id,
        tokenId: input.token.id,
        aliasId: input.alias.id,
        action: input.action,
        requestedMandateId: input.requestedMandateId,
        nowMs,
      });
      const rateUsed =
        input.mandateRateUsedInWindow ?? input.getMandateRateUsedInWindow?.(matchedMandate);
      assertMandateWithinRateLimit(matchedMandate, rateUsed);
    } else {
      let mandateError: unknown = null;
      try {
        matchedMandate = selectActiveMandate({
          mandates: input.mandates,
          accountId: input.account.id,
          tokenId: input.token.id,
          aliasId: input.alias.id,
          action: input.action,
          nowMs,
        });
      } catch (err) {
        mandateError = err;
      }

      if (matchedMandate !== null) {
        // Rate failure here rethrows and never falls through to grant/open.
        const rateUsed =
          input.mandateRateUsedInWindow ?? input.getMandateRateUsedInWindow?.(matchedMandate);
        assertMandateWithinRateLimit(matchedMandate, rateUsed);
      } else {
        let grantMatchedErrorCode: ErrorCode | null = null;
        if (
          input.token.permissionTier === 'L4' &&
          input.elevationGrants !== undefined &&
          input.elevationGrants.length > 0
        ) {
          const grantSelection = selectActiveElevationGrant({
            grants: input.elevationGrants,
            accountId: input.account.id,
            tokenId: input.token.id,
            alias: input.alias,
            action: input.action,
            nowMs,
            accountWriteScope,
          });
          if (grantSelection.found) {
            matchedElevationGrant = grantSelection.grant;
            const rateUsed =
              input.elevationRateUsedInWindow ??
              input.getElevationRateUsedInWindow?.(matchedElevationGrant);
            assertElevationWithinRateLimit(matchedElevationGrant, rateUsed);
          } else {
            grantMatchedErrorCode = grantSelection.matchedErrorCode;
          }
        }

        if (matchedElevationGrant === null) {
          // Open path (mandate-scoped only): alias ownership and blacklist were
          // already enforced at Layer 0 above. Mandate budget failure blocks
          // fall-through; expired/revoked/no-matching mandates may fall through.
          const mandateBudgetBlocked =
            mandateError instanceof GatewayError &&
            mandateError.code === 'ERR_MANDATE_BUDGET_EXCEEDED';
          const mandateMayFallThrough =
            mandateError instanceof GatewayError &&
            (mandateError.code === 'ERR_POLICY_DENIED' ||
              mandateError.code === 'ERR_MANDATE_EXPIRED' ||
              mandateError.code === 'ERR_MANDATE_REVOKED');
          // A non-null token readAliasIds also bounds the open path; an
          // out-of-scope alias gets the same denial as a no-mandate send.
          const aliasInTokenReadScope =
            input.token.readAliasIds == null || input.token.readAliasIds.includes(input.alias.id);
          if (
            !mandateBudgetBlocked &&
            mandateMayFallThrough &&
            aliasInTokenReadScope &&
            effectiveWriteScope === 'known_chats'
          ) {
            if (openApproval === 'elevation') {
              throw new GatewayError(
                'ERR_POLICY_DENIED',
                'Account openApproval is elevation and no elevation grant authorizes this send',
              );
            }
            openPath = true;
          } else if (
            grantMatchedErrorCode !== null &&
            !(
              mandateError instanceof GatewayError &&
              (mandateError.code === 'ERR_MANDATE_BUDGET_EXCEEDED' ||
                mandateError.code === 'ERR_MANDATE_EXPIRED' ||
                mandateError.code === 'ERR_MANDATE_REVOKED')
            )
          ) {
            throw new GatewayError(grantMatchedErrorCode);
          } else {
            throw mandateError;
          }
        }
      }
    }
  }

  const historyAlias = isHistoryAlias(input.alias.alias);
  if (
    historyAlias &&
    matchedMandate === null &&
    matchedElevationGrant === null &&
    !(openPath && isHistoryAliasShownToAgents(input.alias.alias, input.account.readMode))
  ) {
    throw createOracleFreeWriteDeniedError();
  }

  const tainted = isTokenEffectivelyTainted(input.token);
  // #7: L3/L4 tokens may auto-queue ONLY via a bound mandate (or L4 elevation grant);
  // policy.approvalDefault auto-queueing applies only to legacy (permissionTier === null) tokens.
  const effectiveApprovalMode: MandateApprovalMode =
    input.token.permissionTier === 'L2'
      ? 'required'
      : matchedMandate !== null
        ? matchedMandate.approvalMode
        : input.token.permissionTier === 'L3' || input.token.permissionTier === 'L4'
          ? 'required'
          : (input.policy?.approvalDefault ?? 'required');
  const approval =
    matchedElevationGrant !== null
      ? resolveElevationApprovalDecision({
          action: input.action,
          aliasType: input.alias.type,
          tainted,
          targetMode: matchedElevationGrant.targetMode,
          approvalMode: matchedElevationGrant.approvalMode,
        })
      : openPath
        ? resolveOpenApprovalDecision({
            action: input.action,
            aliasType: input.alias.type,
            permissionTier: input.token.permissionTier,
            // A history alias always waits for the owner, whatever openApproval says.
            openApproval: historyAlias ? 'required' : openApproval,
            mediaApproval,
          })
        : resolveApprovalDecision({
            action: input.action,
            aliasType: input.alias.type,
            tainted,
            approvalMode: effectiveApprovalMode,
          });

  const authPath: OutboxAuthPath =
    matchedMandate !== null
      ? 'mandate'
      : matchedElevationGrant !== null
        ? 'elevation'
        : openPath
          ? 'open'
          : 'policy';

  // Account quota runs only after every authorization-path check above, so a
  // denied send never surfaces ERR_RATE_LIMITED from this quota.
  assertAccountWithinSendQuota({
    sendQuota: input.account.sendQuota,
    getAccountUsageInWindow: input.getAccountUsageInWindow,
    targetAliasId: input.alias.id,
  });

  return {
    allowed: true,
    initialStatus: approval.initialStatus,
    ...(approval.approvalReason !== undefined ? { approvalReason: approval.approvalReason } : {}),
    mandateId: matchedMandate?.id ?? null,
    ...(matchedElevationGrant !== null ? { elevationGrantId: matchedElevationGrant.id } : {}),
    authPath,
    tainted,
  };
}

/**
 * Pure fail-closed evaluation for `wa_media_stage`.
 * Denies `read-only` accounts unconditionally and validates active `send:media`
 * mandate (or L4 elevation grant) binding when `mandate-scoped` is active and mandates are supplied.
 */
export function evaluateMediaStagePolicy(
  input: EvaluateMediaStagePolicyInput,
): MediaStagePolicyDecision {
  const nowMs = resolveNowMs(input.now);

  assertTokenActive(input.token, input.now);
  assertTokenScopeForTool(input.token, 'wa_media_stage');
  assertAccountInTokenScope(input.token, input.accountId, input.account);

  const profiles = resolveEffectiveProfiles(input.account, input.policy);
  assertProfilesValidAndWritable(profiles);

  const accountWriteScope = normalizeAccountWriteScope(input.account.writeScope);
  if (accountWriteScope === 'none') {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Account write scope is none and denies media staging',
    );
  }
  const effectiveWriteScope = resolveEffectiveWriteScope(input.account, input.token);
  const openApproval = normalizeAccountOpenApproval(input.account.openApproval);

  if (profiles.includes('mandate-scoped') && input.mandates !== undefined) {
    try {
      selectActiveMandate({
        mandates: input.mandates,
        accountId: input.account.id,
        tokenId: input.token.id,
        action: 'send:media',
        nowMs,
      });
    } catch (mandateErr) {
      let grantMatchedErrorCode: ErrorCode | null = null;
      if (
        input.token.permissionTier === 'L4' &&
        input.elevationGrants !== undefined &&
        input.elevationGrants.length > 0
      ) {
        const grantSelection = selectActiveElevationGrant({
          grants: input.elevationGrants,
          accountId: input.account.id,
          tokenId: input.token.id,
          action: 'send:media',
          nowMs,
          accountWriteScope,
        });
        if (grantSelection.found) {
          return { allowed: true };
        }
        grantMatchedErrorCode = grantSelection.matchedErrorCode;
      }
      const mandateMayFallThrough =
        mandateErr instanceof GatewayError &&
        (mandateErr.code === 'ERR_POLICY_DENIED' ||
          mandateErr.code === 'ERR_MANDATE_EXPIRED' ||
          mandateErr.code === 'ERR_MANDATE_REVOKED');
      if (
        mandateMayFallThrough &&
        effectiveWriteScope === 'known_chats' &&
        openApproval !== 'elevation'
      ) {
        return { allowed: true };
      }
      if (grantMatchedErrorCode !== null) {
        throw new GatewayError(grantMatchedErrorCode);
      }
      throw mandateErr;
    }
  }

  return { allowed: true };
}

/**
 * Pure fail-closed evaluation for `wa_media_download`.
 * Enforces `media:download` token scope, oracle-free account scope, self-chat denial,
 * explicit account/mandate download permission, and always returns `mustTaintToken: true`.
 */
export function evaluateMediaDownloadPolicy(
  input: EvaluateMediaDownloadPolicyInput,
): MediaDownloadPolicyDecision {
  const nowMs = resolveNowMs(input.now);

  assertTokenActive(input.token, input.now);
  assertTokenScopeForTool(input.token, 'wa_media_download');
  assertAccountInTokenScope(input.token, input.accountId, input.account);

  const tokenReadAliasIds = input.token.readAliasIds ?? null;
  if (tokenReadAliasIds !== null) {
    if (input.alias?.accountId !== input.account.id) {
      throw createOracleFreeForbiddenError();
    }
    assertAliasReadable(input.token, input.alias.id);
  }

  const selfIdentities = { pnJid: input.account.pnJid, lidJid: input.account.lidJid };
  if (input.alias !== undefined && input.alias !== null) {
    if (input.alias.accountId !== input.account.id) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Alias does not belong to account');
    }
    assertNotSelfChatJids(
      [input.alias.jid, ...(input.alias.altJids ?? [])],
      selfIdentities,
      'media download alias',
    );
  }
  if (typeof input.remoteJid === 'string' && input.remoteJid.length > 0) {
    assertNotSelfChat(input.remoteJid, selfIdentities, 'media download target');
  }
  if (typeof input.remoteJidAlt === 'string' && input.remoteJidAlt.length > 0) {
    assertNotSelfChat(input.remoteJidAlt, selfIdentities, 'media download target alt');
  }

  const profiles = resolveEffectiveProfiles(input.account, input.policy);

  if (profiles.includes('group-allowlist')) {
    if (input.alias?.type === 'group' && !input.alias.allowlisted) {
      throw new GatewayError('ERR_POLICY_DENIED', 'Group alias is not allowlisted for media download');
    }
  }

  let matchedMandate: Mandate | null = null;
  if (profiles.includes('mandate-scoped')) {
    try {
      matchedMandate = selectActiveMandate({
        mandates: input.mandates ?? [],
        accountId: input.account.id,
        tokenId: input.token.id,
        ...(input.alias !== undefined && input.alias !== null ? { aliasId: input.alias.id } : {}),
        action: 'media:download',
        ...(input.requestedMandateId !== undefined
          ? { requestedMandateId: input.requestedMandateId }
          : {}),
        nowMs,
      });
    } catch (err) {
      if (input.requestedMandateId !== undefined) {
        throw err;
      }
      if (err instanceof GatewayError && err.code === 'ERR_MANDATE_BUDGET_EXCEEDED') {
        throw err;
      }
      const mandateMayFallThrough =
        err instanceof GatewayError &&
        (err.code === 'ERR_POLICY_DENIED' ||
          err.code === 'ERR_MANDATE_EXPIRED' ||
          err.code === 'ERR_MANDATE_REVOKED');
      if (mandateMayFallThrough &&
          (input.account.readMode === 'all_except_blacklist' || input.account.readMode === 'full')) {
        matchedMandate = null;
      } else {
        throw err;
      }
    }
  } else if (
    profiles.includes('read-only') &&
    input.policy?.allowMediaDownload !== true &&
    input.account.readMode !== 'all_except_blacklist' &&
    input.account.readMode !== 'full'
  ) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Account policy does not explicitly permit media downloads',
    );
  }

  return {
    allowed: true,
    mustTaintToken: true,
    mandateId: matchedMandate?.id ?? null,
  };
}

function failReeval(errorCode: ErrorCode, reason: string): OutboxReevaluationResult {
  return {
    allowed: false,
    claimAction: 'cancel',
    retryable: false,
    cancelReason: 'policy_reeval',
    errorCode,
    reason,
  };
}

function deferReevalRateLimited(reason?: string, retryAtMs?: number): OutboxReevaluationResult {
  return {
    ...(retryAtMs !== undefined && Number.isFinite(retryAtMs) ? { retryAtMs } : {}),
    allowed: false,
    claimAction: 'skip',
    retryable: true,
    errorCode: 'ERR_RATE_LIMITED',
    reason: reason ?? 'Mandate rolling rate limit reached; deferring claim without cancelling',
  };
}

/**
 * Pure approve-time and claim-time re-evaluation helper.
 * Checks token validity/revocation/tier/scope, account existence, alias ownership,
 * PN/LID self-chat denial, Layer 1 write blacklist, current policy profiles, and
 * mandate or elevation-grant validity/binding.
 * On any failure, returns `{ allowed: false, cancelReason: 'policy_reeval', errorCode, reason }`
 * (structurally compatible with `durable-store`'s `OutboxReevalResult`).
 */
export function reevaluateOutboxAuthorization(
  input: ReevaluateOutboxAuthorizationInput,
): OutboxReevaluationResult {
  let nowMs: number;
  try {
    nowMs = resolveNowMs(input.now);
  } catch {
    return failReeval('ERR_VALIDATION', 'Invalid evaluation timestamp');
  }

  const { outbox, token, account, alias, policy, mandate, elevationGrant } = input;
  const requiredTool = OUTBOX_ACTION_TO_TOOL[outbox.action];

  if (token?.id !== outbox.tokenId) {
    return failReeval('ERR_UNAUTHORIZED', 'Capability token no longer exists');
  }
  if (token.revokedAt !== null) {
    return failReeval('ERR_UNAUTHORIZED', 'Capability token was revoked');
  }
  if (token.expiresAt !== null) {
    const expiresMs = Date.parse(token.expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
      return failReeval('ERR_UNAUTHORIZED', 'Capability token expired');
    }
  }
  if (token.permissionTier === 'L0') {
    return failReeval('ERR_POLICY_DENIED', 'Token is locked at permission tier L0');
  }
  if (!isToolAuthorizedByToken(token, requiredTool)) {
    return failReeval(
      'ERR_POLICY_DENIED',
      `Token lacks required scope or permission tier for '${requiredTool}'`,
    );
  }
  const hasOwnerApproval =
    typeof outbox.ownerApprovedAt === 'string' && outbox.ownerApprovedAt.length > 0;
  if (input.phase === 'claim' && token.permissionTier === 'L2' && !hasOwnerApproval) {
    return failReeval(
      'ERR_POLICY_DENIED',
      'Token permission tier L2 requires explicit owner approval before dispatch',
    );
  }
  // Open-path rows follow the open claim rule below; all other rows keep
  // this L3/L4 owner-approval rule exactly (the L2 rule above is unchanged).
  const isOpenPathRow = outbox.authPath === 'open';
  if (
    input.phase === 'claim' &&
    !isOpenPathRow &&
    (token.permissionTier === 'L3' || token.permissionTier === 'L4') &&
    outbox.mandateId === null &&
    (outbox.elevationGrantId ?? null) === null &&
    !hasOwnerApproval
  ) {
    return failReeval(
      'ERR_POLICY_DENIED',
      `Token permission tier ${token.permissionTier} requires explicit owner approval when no mandate or elevation grant is bound`,
    );
  }
  if (!token.accountIds.includes(outbox.accountId)) {
    return failReeval('ERR_NOT_FOUND', 'Account is no longer within token scope');
  }

  if (account?.id !== outbox.accountId) {
    return failReeval('ERR_NOT_FOUND', 'Account no longer exists');
  }

  if (alias?.id !== outbox.aliasId || alias.accountId !== account.id) {
    return failReeval('ERR_POLICY_DENIED', 'Target alias no longer exists on account');
  }

  try {
    if (
      isAnySelfChatTarget([alias.jid, ...(alias.altJids ?? [])], {
        pnJid: account.pnJid,
        lidJid: account.lidJid,
      })
    ) {
      return failReeval(
        'ERR_FORBIDDEN_SELF_CHAT',
        'Target alias resolves to account self-chat (PN or LID)',
      );
    }
  } catch {
    return failReeval('ERR_POLICY_DENIED', 'Target alias JID is invalid');
  }

  if (input.writeBlacklisted === true) {
    return failReeval('ERR_POLICY_DENIED', 'Target alias is write-blacklisted');
  }

  const profiles = resolveEffectiveProfiles(account, policy);
  if (profiles.length === 0 || profiles.includes('read-only')) {
    return failReeval('ERR_POLICY_DENIED', 'Account policy is now read-only');
  }

  let accountWriteScope: AccountWriteScope;
  let openApproval: AccountOpenApproval = 'required';
  let mediaApproval: AccountMediaApproval = 'required';
  try {
    accountWriteScope = normalizeAccountWriteScope(account.writeScope);
    if (isOpenPathRow) {
      openApproval = normalizeAccountOpenApproval(account.openApproval);
      mediaApproval = normalizeAccountMediaApproval(account.mediaApproval);
    }
  } catch {
    return failReeval('ERR_VALIDATION', 'Account write axes are invalid');
  }
  if (accountWriteScope === 'none') {
    return failReeval(
      'ERR_POLICY_DENIED',
      'Account write scope is none and denies all outbound sends',
    );
  }

  if (profiles.includes('group-allowlist')) {
    if (alias.type !== 'group' || !alias.allowlisted) {
      return failReeval('ERR_POLICY_DENIED', 'Target group alias is no longer allowlisted');
    }
  }

  const elevationGrantId = outbox.elevationGrantId ?? null;
  const historyAlias = isHistoryAlias(alias.alias);
  if (
    historyAlias &&
    outbox.mandateId === null &&
    elevationGrantId === null &&
    !(isOpenPathRow && isHistoryAliasShownToAgents(alias.alias, account.readMode))
  ) {
    return failReeval('ERR_POLICY_DENIED', 'History alias requires an explicit mandate or grant');
  }
  if (outbox.mandateId !== null && elevationGrantId !== null) {
    return failReeval(
      'ERR_POLICY_DENIED',
      'Outbox item cannot reference both a mandate and an elevation grant',
    );
  }

  const requiresMandate = profiles.includes('mandate-scoped');
  if (
    requiresMandate &&
    !isOpenPathRow &&
    outbox.mandateId === null &&
    elevationGrantId === null
  ) {
    return failReeval('ERR_POLICY_DENIED', 'Account policy now requires a bound mandate');
  }

  if (outbox.mandateId !== null) {
    if (mandate?.id !== outbox.mandateId) {
      return failReeval('ERR_POLICY_DENIED', 'Bound mandate no longer exists');
    }
    if (mandate.accountId !== account.id) {
      return failReeval('ERR_POLICY_DENIED', 'Mandate account mismatch');
    }
    if (!mandate.tokenIds.includes(token.id)) {
      return failReeval('ERR_POLICY_DENIED', 'Token is not bound to mandate');
    }
    if (!mandate.aliasIds.includes(alias.id)) {
      return failReeval('ERR_POLICY_DENIED', 'Alias is not covered by mandate');
    }
    if (!mandate.actions.includes(outbox.action)) {
      return failReeval('ERR_POLICY_DENIED', 'Action is not covered by mandate');
    }
    if (mandate.revokedAt !== null) {
      return failReeval('ERR_MANDATE_REVOKED', 'Bound mandate was revoked');
    }
    if (isMandateExpired(mandate, nowMs)) {
      return failReeval('ERR_MANDATE_EXPIRED', 'Bound mandate expired');
    }
    // Budget is atomically decremented at outbox creation (`budgetDebited: true`);
    // only require `> 0` if the row was not yet debited.
    if (outbox.budgetDebited === false && mandate.budgetRemaining <= 0) {
      return failReeval('ERR_MANDATE_BUDGET_EXCEEDED', 'Bound mandate budget exhausted');
    }
    if (mandate.budgetRemaining < 0) {
      return failReeval('ERR_MANDATE_BUDGET_EXCEEDED', 'Bound mandate budget invalid');
    }

    // Claim-time rolling rate limit exhaustion is retryable: skip the row and leave it
    // `queued` without cancelling it or refunding budget (`M8`). Non-retryable checks
    // above always run first so revoked/expired/self-chat items still cancel immediately.
    if (input.phase === 'claim' && isMandateRateLimited(mandate, input.mandateRateUsedInWindow)) {
      return deferReevalRateLimited();
    }
  }

  if (elevationGrantId !== null) {
    if (token.permissionTier !== 'L4') {
      return failReeval(
        'ERR_POLICY_DENIED',
        'Elevation-backed outbox item requires token permission tier L4',
      );
    }
    if (elevationGrant?.id !== elevationGrantId) {
      return failReeval('ERR_POLICY_DENIED', 'Bound elevation grant no longer exists');
    }
    if (elevationGrant.accountId !== account.id) {
      return failReeval('ERR_POLICY_DENIED', 'Elevation grant account mismatch');
    }
    if (elevationGrant.tokenId !== token.id) {
      return failReeval('ERR_POLICY_DENIED', 'Token is not bound to elevation grant');
    }
    if (!isAliasCoveredByElevationGrant(elevationGrant, alias, accountWriteScope)) {
      return failReeval('ERR_POLICY_DENIED', 'Alias is not covered by elevation grant');
    }
    if (!elevationGrant.actions.includes(outbox.action)) {
      return failReeval('ERR_POLICY_DENIED', 'Action is not covered by elevation grant');
    }
    if (elevationGrant.revokedAt !== null) {
      return failReeval('ERR_ELEVATION_REVOKED', 'Bound elevation grant was revoked');
    }
    if (outbox.budgetDebited === false && elevationGrant.budgetRemaining <= 0) {
      return failReeval(
        'ERR_ELEVATION_BUDGET_EXCEEDED',
        'Bound elevation grant budget exhausted',
      );
    }
    if (elevationGrant.budgetRemaining < 0) {
      return failReeval('ERR_ELEVATION_BUDGET_EXCEEDED', 'Bound elevation grant budget invalid');
    }

    if (input.phase === 'approve') {
      // M10/R9: Explicit owner approval supersedes grant TTL expiry within the 24-hour pending cap.
      // #36: Fail-closed if createdAt is missing or unparseable.
      if (outbox.createdAt === undefined) {
        return failReeval(
          'ERR_ELEVATION_EXPIRED',
          'Pending elevation approval is missing createdAt timestamp',
        );
      }
      const createdMs = Date.parse(outbox.createdAt);
      if (
        !Number.isFinite(createdMs) ||
        nowMs - createdMs > MAX_ELEVATION_PENDING_APPROVAL_TTL_MS
      ) {
        return failReeval(
          'ERR_ELEVATION_EXPIRED',
          'Pending elevation approval exceeded 24-hour maximum TTL',
        );
      }
    } else {
      // R9: At claim time, auto-queued items (`ownerApprovedAt == null`) enforce grant TTL;
      // owner-approved items skip grant TTL expiry but still respect rolling rate limits.
      const isOwnerApproved =
        typeof outbox.ownerApprovedAt === 'string' && outbox.ownerApprovedAt.length > 0;
      if (!isOwnerApproved && isElevationExpired(elevationGrant, nowMs)) {
        return failReeval('ERR_ELEVATION_EXPIRED', 'Bound elevation grant expired');
      }
      if (isElevationRateLimited(elevationGrant, input.elevationRateUsedInWindow)) {
        return deferReevalRateLimited(
          'Elevation grant rolling rate limit reached; deferring claim without cancelling',
        );
      }
    }
  }

  if (isOpenPathRow) {
    // Repeat the open-path check against current axes, ceiling and profile.
    // Alias ownership/blacklist/self-chat were already re-checked above.
    let effectiveWriteScope: AccountWriteScope;
    try {
      effectiveWriteScope = resolveEffectiveWriteScope(account, token);
    } catch {
      return failReeval('ERR_VALIDATION', 'Account write axes are invalid');
    }
    if (
      !profiles.includes('mandate-scoped') ||
      effectiveWriteScope !== 'known_chats' ||
      alias.accountId !== account.id
    ) {
      return failReeval(
        'ERR_POLICY_DENIED',
        'Open-path row no longer qualifies under current account axes',
      );
    }
    // Open rows never reserved a mandate or grant budget. Rebinding here would skip that debit.
    const candidates = input.openCandidates;
    if (candidates === undefined) {
      return failReeval('ERR_VALIDATION', 'Missing current authorization candidates for open row');
    }
    if (
      candidates.mandates.some(
        (m) =>
          coversMandateAction(m, account.id, token.id, alias.id, outbox.action) &&
          m.revokedAt === null &&
          !isMandateExpired(m, nowMs),
      ) ||
      (token.permissionTier === 'L4' &&
        selectActiveElevationGrant({
          grants: candidates.elevationGrants,
          accountId: account.id,
          tokenId: token.id,
          alias,
          action: outbox.action,
          nowMs,
          accountWriteScope,
        }).found)
    ) {
      return failReeval('ERR_POLICY_DENIED', 'Open row now covered by a mandate or elevation grant');
    }
    if (token.readAliasIds != null && !token.readAliasIds.includes(alias.id)) {
      return failReeval(
        'ERR_POLICY_DENIED',
        'Open-path row alias is no longer within the token read alias scope',
      );
    }
    if (openApproval === 'elevation') {
      return failReeval(
        'ERR_POLICY_DENIED',
        'Open-path row no longer qualifies under current account axes',
      );
    }
    if (input.phase === 'claim' && !hasOwnerApproval) {
      if (openApproval !== 'auto' || historyAlias) {
        return failReeval(
          'ERR_POLICY_DENIED',
          'Open-path row requires owner approval under current openApproval',
        );
      }
      if (outbox.action === 'send:media' && mediaApproval !== 'auto') {
        return failReeval(
          'ERR_POLICY_DENIED',
          'Open-path media row requires owner approval under current mediaApproval',
        );
      }
    }
  }

  // Account quota re-check at claim (all paths): exhausted quota defers the
  // row (skip, stays queued) rather than cancelling it. Denials above win.
  if (input.phase === 'claim') {
    try {
      assertAccountWithinSendQuota({
        sendQuota: account.sendQuota,
        getAccountUsageInWindow: input.getAccountUsageInWindow,
        targetAliasId: alias.id,
        excludeOutboxId: outbox.id,
      });
    } catch (err) {
      if (err instanceof GatewayError && err.code === 'ERR_RATE_LIMITED') {
        const { oldestAt, windowSeconds } = err.details ?? {};
        return deferReevalRateLimited(
          'Account send quota reached; deferring claim without cancelling',
          typeof oldestAt === 'string' && typeof windowSeconds === 'number'
            ? Date.parse(oldestAt) + windowSeconds * 1000
            : undefined,
        );
      }
      if (err instanceof GatewayError) {
        return failReeval(err.code, err.message);
      }
      throw err;
    }
  }

  return { allowed: true };
}
