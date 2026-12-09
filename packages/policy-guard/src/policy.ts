import {
  GatewayError,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_MANDATE_TTL_DAYS,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  MandateRateLimitSchema,
  PERSONAL_DEFAULT_MANDATE_RATE_LIMIT,
  normalizeAccountRole,
  type AccountRole,
  type AliasType,
  type ErrorCode,
  type Mandate,
  type MandateAction,
  type MandateApprovalMode,
  type MandateRateLimit,
  type McpToolName,
  type OutboxAction,
  type OutboxApprovalReason,
  type PolicyProfile,
} from '@wa-mcp-gateway/core-contracts';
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
  isToolAuthorizedByScopes,
  type PolicyTokenRecord,
} from './tokens.js';

export interface PolicyAccountRecord {
  readonly id: string;
  readonly role?: AccountRole;
  readonly policyProfiles: readonly PolicyProfile[];
  readonly pnJid: string | null;
  readonly lidJid: string | null;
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

export interface EvaluateSendPolicyInput {
  readonly token: PolicyTokenRecord | null;
  readonly accountId: string;
  readonly account: PolicyAccountRecord | null;
  readonly alias: PolicyAliasRecord | null;
  readonly action: OutboxAction;
  readonly policy?: AccountPolicyConfig | null;
  readonly mandates: readonly Mandate[];
  readonly requestedMandateId?: string;
  readonly senderAlias?: PolicyAliasRecord | null;
  readonly authorizedSenderAliasIds?: readonly string[];
  readonly mandateRateUsedInWindow?: number;
  readonly getMandateRateUsedInWindow?: (mandate: Mandate) => number;
  readonly now?: Date | string;
}

export interface SendPolicyDecision {
  readonly allowed: true;
  readonly initialStatus: 'pending_approval' | 'queued';
  readonly approvalReason?: OutboxApprovalReason;
  readonly mandateId: string | null;
  readonly tainted: boolean;
}

export interface EvaluateMediaStagePolicyInput {
  readonly token: PolicyTokenRecord | null;
  readonly accountId: string;
  readonly account: PolicyAccountRecord | null;
  readonly policy?: AccountPolicyConfig | null;
  readonly mandates?: readonly Mandate[];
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
  readonly mandateRateUsedInWindow?: number;
  readonly now?: Date | string;
}

export type OutboxReevaluationResult =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      readonly claimAction: 'skip';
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

  const matching = mandates.filter(
    (m) =>
      m.accountId === accountId &&
      m.tokenIds.includes(tokenId) &&
      (aliasId === undefined || m.aliasIds.includes(aliasId)) &&
      m.actions.includes(action),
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
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Target must be a registered alias belonging to the account (raw JIDs are forbidden)',
    );
  }

  assertNotSelfChatJids(
    [input.alias.jid, ...(input.alias.altJids ?? [])],
    { pnJid: input.account.pnJid, lidJid: input.account.lidJid },
    'send target',
  );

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

  let matchedMandate: Mandate | null = null;
  if (profiles.includes('mandate-scoped')) {
    matchedMandate = selectActiveMandate({
      mandates: input.mandates,
      accountId: input.account.id,
      tokenId: input.token.id,
      aliasId: input.alias.id,
      action: input.action,
      ...(input.requestedMandateId !== undefined
        ? { requestedMandateId: input.requestedMandateId }
        : {}),
      nowMs,
    });
    const rateUsed =
      input.mandateRateUsedInWindow ?? input.getMandateRateUsedInWindow?.(matchedMandate);
    assertMandateWithinRateLimit(matchedMandate, rateUsed);
  }

  const tainted = isTokenEffectivelyTainted(input.token);
  const effectiveApprovalMode: MandateApprovalMode =
    matchedMandate !== null
      ? matchedMandate.approvalMode
      : (input.policy?.approvalDefault ?? 'required');

  const approval = resolveApprovalDecision({
    action: input.action,
    aliasType: input.alias.type,
    tainted,
    approvalMode: effectiveApprovalMode,
  });

  return {
    allowed: true,
    initialStatus: approval.initialStatus,
    ...(approval.approvalReason !== undefined ? { approvalReason: approval.approvalReason } : {}),
    mandateId: matchedMandate?.id ?? null,
    tainted,
  };
}

/**
 * Pure fail-closed evaluation for `wa_media_stage`.
 * Denies `read-only` accounts unconditionally and validates active `send:media`
 * mandate binding when `mandate-scoped` is active and mandates are supplied.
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

  if (profiles.includes('mandate-scoped') && input.mandates !== undefined) {
    selectActiveMandate({
      mandates: input.mandates,
      accountId: input.account.id,
      tokenId: input.token.id,
      action: 'send:media',
      nowMs,
    });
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
  } else if (profiles.includes('read-only') && input.policy?.allowMediaDownload !== true) {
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

function deferReevalRateLimited(): OutboxReevaluationResult {
  return {
    allowed: false,
    claimAction: 'skip',
    retryable: true,
    errorCode: 'ERR_RATE_LIMITED',
    reason: 'Mandate rolling rate limit reached; deferring claim without cancelling',
  };
}

/**
 * Pure approve-time and claim-time re-evaluation helper.
 * Checks token validity/revocation/scope, account existence, alias ownership,
 * PN/LID self-chat denial, current policy profiles, and mandate validity/binding.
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

  const { outbox, token, account, alias, policy, mandate } = input;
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
  if (!isToolAuthorizedByScopes(token.scopes, requiredTool)) {
    return failReeval('ERR_POLICY_DENIED', `Token lacks required scope for '${requiredTool}'`);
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

  const profiles = resolveEffectiveProfiles(account, policy);
  if (profiles.length === 0 || profiles.includes('read-only')) {
    return failReeval('ERR_POLICY_DENIED', 'Account policy is now read-only');
  }

  if (profiles.includes('group-allowlist')) {
    if (alias.type !== 'group' || !alias.allowlisted) {
      return failReeval('ERR_POLICY_DENIED', 'Target group alias is no longer allowlisted');
    }
  }

  const requiresMandate = profiles.includes('mandate-scoped');
  if (requiresMandate && outbox.mandateId === null) {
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

  return { allowed: true };
}
