import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  GatewayError,
  SHA256_HEX_REGEX,
  canonicalJson,
  canonicalSha256Hex,
  isGatewayError,
  type Account,
  type StepUpAcr,
  type StepUpFactorType,
  type WebAuthnAssertion,
  type WebAuthnCoseAlgorithm,
  type WebAuthnPopAssertion,
} from '@wa-mcp-gateway/core-contracts';
import {
  DEFAULT_POP_CHALLENGE_TTL_MS,
  DEFAULT_STEPUP_VERIFIED_TTL_MS,
  STEPUP_FACTOR_LOCKOUT_DECAY_MS,
  STEPUP_FACTOR_LOCKOUT_THRESHOLD,
  generateBaileysMessageId,
  type DurableStore,
  type StepUpChallengeRecord,
  type StepUpFactorRecord,
} from '@wa-mcp-gateway/durable-store';
import {
  DEFAULT_TOTP_DIGITS,
  DEFAULT_TOTP_PERIOD_SECONDS,
  DEFAULT_TOTP_WINDOW,
  STEP_UP_CHALLENGE_TTL_MS,
  STEP_UP_MAX_ATTEMPTS,
  assertStepUpAssuranceSatisfied,
  assertStepUpGatedOp,
  buildTotpUri,
  computePasskeyEnrollCanonicalParams,
  computeStepUpOpHash,
  computeWebAuthnPopChallenge,
  computeWebAuthnStepUpChallenge,
  createEnrollPassphraseCommitment,
  decryptTotpSeed,
  derivePassphraseKey,
  deriveStepUpAcr,
  encryptTotpSeed,
  generateBootstrapSecret,
  generateOobStepUpCode,
  generateTotpSecret,
  hashBootstrapSecret,
  loadTotpMasterKey,
  parseAndValidatePasskeySpki,
  validatePasskeyRpId,
  verifyBootstrapSecretHash,
  verifyOobStepUpCode,
  verifyPassphrase,
  verifyTotpCode,
  verifyWebAuthnAssertion,
  type PassphraseKeyMaterial,
  type StepUpChallengeMode,
  type StepUpFactorEnrollmentInput,
  type StepUpGatedOp,
  type StepUpVerificationMethod,
} from '@wa-mcp-gateway/policy-guard';
import type { Logger } from 'pino';
import type { SlotRpcServer } from './slot-rpc-server.js';

export const DEFAULT_PASSKEY_ALLOWED_RP_IDS: readonly string[] = Object.freeze(['localhost']);

const OOB_CHALLENGE_RATE_LIMIT_MAX = 5;
const OOB_CHALLENGE_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
export const DEFAULT_FACTOR_CHALLENGE_RATE_LIMIT_MAX = 15;
export const DEFAULT_FACTOR_CHALLENGE_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
// Broker-created approval links have their own budget so an agent can never use up the
// owner's per-factor challenge limit and lock the owner out of approving by hand.
export const AUTO_APPROVAL_RATE_LIMIT_MAX = 10;
export const AUTO_APPROVAL_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
const MAX_SUMMARY_LENGTH = 512;
const MAX_BATCH_SUMMARY_LENGTH = 1024;
const MAX_OOB_SUMMARY_LENGTH = 1600;
const SUMMARY_STRIP_REGEX =
  /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]|[\uFE0E\uFE0F]/gu;
const SUMMARY_TRUNCATED_MARKER = ' [TRUNCATED — inspect full params]';
const PASSPHRASE_SALT_HEX_REGEX = /^[0-9a-f]{32,128}$/;

export interface StepUpCredentialInput {
  readonly challengeId: string;
  readonly code?: string;
  readonly passphrase?: string;
  readonly webAuthnAssertion?: WebAuthnAssertion;
}

export interface BrokerPasskeyEnrollmentInput {
  readonly factorType: 'passkey';
  readonly label: string;
  readonly credentialId: string;
  readonly rpId: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiBase64: string;
  readonly transports?: readonly string[];
  readonly popAssertion: WebAuthnPopAssertion;
  readonly allowedOrigins?: readonly string[];
}

export type BrokerFactorEnrollmentInput =
  | StepUpFactorEnrollmentInput
  | BrokerPasskeyEnrollmentInput;

export interface StepUpFactorPublicView {
  readonly id: string;
  readonly factorType: StepUpFactorType;
  readonly label: string;
  readonly active: boolean;
  readonly createdAt: string;
  readonly revokedAt: string | null;
  readonly credentialId?: string;
  readonly rpId?: string;
  readonly coseAlgorithm?: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiSha256?: string;
  readonly signCount?: number;
  readonly backupEligible?: boolean;
  readonly backupState?: boolean;
  readonly transports?: readonly string[];
}

export interface StepUpEnrollResponse {
  readonly factor: StepUpFactorPublicView;
  readonly totpProvisioning?: {
    readonly secretBase32: string;
    readonly otpauthUri: string;
  };
}

export interface PasskeyPopChallengeResponse {
  readonly popChallengeId: string;
  readonly popChallenge: string;
  readonly rpId: string;
  readonly expiresAt: string;
}

export interface StepUpChallengeResponse {
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: StepUpFactorType;
  readonly mode: StepUpChallengeMode;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly expiresAt: string;
  readonly maxAttempts: number;
  readonly deliveredViaSelfChat?: boolean;
  readonly webAuthnChallenge?: string;
  readonly rpId?: string;
  readonly credentialId?: string;
  readonly params?: unknown;
  readonly summary?: string;
  readonly verifiedAt?: string | null;
  readonly verifiedAcr?: StepUpAcr | null;
  /** Present only when the caller asked for the owner to be notified. */
  readonly ownerNotified?: boolean;
}

export interface StepUpChallengeDetailsView {
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: StepUpFactorType;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly params: unknown;
  readonly summary: string;
  readonly expiresAt: string;
  readonly verifiedAt: string | null;
  readonly verifiedAcr: StepUpAcr | null;
  readonly consumedAt: string | null;
  readonly invalidatedAt: string | null;
  readonly webAuthnChallenge?: string;
  readonly rpId?: string;
  readonly credentialId?: string;
}

export interface StepUpAssertResponse {
  readonly challengeId: string;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly verifiedAt: string;
  readonly verifiedAcr: StepUpAcr;
  readonly verifiedExpiresAt: string;
}

export interface VerifiedStepUpResult {
  readonly challenge: StepUpChallengeRecord;
  readonly achievedAcr: StepUpAcr;
  readonly factorId: string;
  readonly factorType: StepUpFactorType;
  readonly method: StepUpVerificationMethod;
}

export interface BrokerStepUpServiceOptions {
  readonly store: DurableStore;
  readonly slotRpc: SlotRpcServer;
  readonly logger: Logger;
  readonly bootstrapSecretFilePath: string;
  readonly totpMasterKeyFilePath?: string;
  readonly maxAttempts?: number;
  readonly challengeTtlMs?: number;
  /** Lifetime of passkey challenges in factor mode; defaults to `challengeTtlMs`. */
  readonly passkeyChallengeTtlMs?: number;
  readonly allowAcrFallback?: boolean;
  readonly requireDeviceBoundPasskey?: boolean;
  readonly passkeyAllowedOrigins?: readonly string[];
  readonly passkeyAllowedRpIds?: readonly string[];
  readonly factorChallengeRateLimitMax?: number;
  readonly factorChallengeRateLimitWindowMs?: number;
  readonly resetLocksOnStartup?: boolean;
}

interface TotpStoredMetadata {
  readonly secretBase32: string;
  readonly periodSeconds: number;
  readonly digits: number;
  readonly window: number;
  readonly lastAcceptedStep: number | null;
}

interface PasskeyStoredMetadata {
  readonly credentialId: string;
  readonly rpId: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly signCount: number;
  readonly backupEligible: boolean;
  readonly backupState: boolean;
  readonly transports: readonly string[];
  readonly allowedOrigins: readonly string[];
}

function stripUnsafeSummaryChars(raw: string): string {
  return raw
    .replace(/[\r\n\t]+/g, ' ')
    .replace(SUMMARY_STRIP_REGEX, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function sanitizeSummaryText(raw: string, maxLen: number = MAX_SUMMARY_LENGTH): string {
  const collapsed = stripUnsafeSummaryChars(raw);
  if (collapsed.length <= maxLen) {
    return collapsed;
  }
  if (maxLen > SUMMARY_TRUNCATED_MARKER.length) {
    return `${collapsed.slice(0, maxLen - SUMMARY_TRUNCATED_MARKER.length).trimEnd()}${SUMMARY_TRUNCATED_MARKER}`;
  }
  return `${collapsed.slice(0, Math.max(1, maxLen - 3))}...`;
}

export function sanitizeChallengeParamsForDisplay(
  operation: StepUpGatedOp,
  params: unknown,
): unknown {
  if (
    operation !== 'stepup:enroll' ||
    typeof params !== 'object' ||
    params === null ||
    Array.isArray(params)
  ) {
    return params;
  }
  const rec = params as Record<string, unknown>;
  const sanitized: Record<string, unknown> = {};
  let hasPassphraseSecret = false;
  let hasTotpSecret = false;
  for (const [key, value] of Object.entries(rec)) {
    if (
      key === 'passphrase' ||
      key === 'passphraseSaltHex' ||
      key === 'passphraseCommitmentHex' ||
      key === 'passphraseSha256'
    ) {
      hasPassphraseSecret = true;
      continue;
    }
    if (key === 'secretBase32' || key === 'secretBase32Sha256' || key === 'secretEnc') {
      hasTotpSecret = true;
      continue;
    }
    sanitized[key] = value;
  }
  if (hasPassphraseSecret) {
    sanitized.passphrase = '<bound>';
  }
  if (hasTotpSecret) {
    sanitized.totpSecret = '<bound>';
  }
  return sanitized;
}

function computeArrayDigest12(arr: readonly unknown[]): string {
  return createHash('sha256').update(canonicalJson(arr), 'utf8').digest('hex').slice(0, 12);
}

function formatSummaryStringValue(key: string, val: string): string {
  const clean = stripUnsafeSummaryChars(val);
  if ((key === 'payloadSha256' || key === 'publicKeySpkiSha256') && clean.length > 16) {
    return JSON.stringify(clean.slice(0, 16));
  }
  return JSON.stringify(clean);
}

interface SummaryFormatOptions {
  readonly maxLen?: number;
  readonly expandArrays?: boolean;
}

function formatSummaryScalarOrCompound(
  key: string,
  val: unknown,
  options?: SummaryFormatOptions,
): string | null {
  if (val === undefined) {
    return null;
  }
  if (val === null) {
    return 'null';
  }
  if (typeof val === 'string') {
    if (val.length === 0) {
      return null;
    }
    return formatSummaryStringValue(key, val);
  }
  if (typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  if (Array.isArray(val)) {
    const items = val
      .map((item) => {
        if (typeof item === 'string') {
          return JSON.stringify(stripUnsafeSummaryChars(item));
        }
        if (typeof item === 'number' || typeof item === 'boolean') {
          return String(item);
        }
        if (typeof item === 'object' && item !== null) {
          return formatSummaryScalarOrCompound(key, item, options);
        }
        return null;
      })
      .filter((item): item is string => item !== null);
    if (val.length > 2) {
      const digest = computeArrayDigest12(val);
      if (options?.expandArrays === true) {
        return `[${val.length} items #${digest}: ${items.join(', ')}]`;
      }
      const first = items[0] ?? '...';
      const second = items[1] ?? '...';
      return `[${val.length} items #${digest}: ${first}, ${second}, ...]`;
    }
    return `[${items.join(', ')}]`;
  }
  if (typeof val === 'object') {
    const entries = Object.entries(val as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => {
        const cleanKey = stripUnsafeSummaryChars(k);
        const rendered =
          v === null
            ? 'null'
            : typeof v === 'string'
              ? JSON.stringify(stripUnsafeSummaryChars(v))
              : typeof v === 'number' || typeof v === 'boolean'
                ? String(v)
                : (formatSummaryScalarOrCompound(cleanKey, v, options) ??
                  stripUnsafeSummaryChars(JSON.stringify(v)));
        return `${cleanKey}:${rendered}`;
      });
    return `{${entries.join(',')}}`;
  }
  return null;
}

const OP_SUMMARY_FIELDS: Readonly<Record<string, readonly string[]>> = {
  'elevation:grant': [
    'approvalMode',
    'targetMode',
    'budgetTotal',
    'expiresAt',
    'rateLimit',
    'allowMultiAliasPersonal',
    'allowUnthrottledPersonal',
    'accountId',
    'tokenId',
    'actions',
    'aliasIds',
    'reason',
  ],
  'mandate:create': [
    'approvalMode',
    'budgetTotal',
    'expiresAt',
    'rateLimit',
    'allowMultiAliasPersonal',
    'allowUnthrottledPersonal',
    'accountId',
    'actions',
    'tokenIds',
    'aliasIds',
  ],
  'mandate:renew': [
    'approvalMode',
    'budgetTotal',
    'expiresAt',
    'clearRateLimit',
    'rateLimit',
    'revokePrevious',
    'allowMultiAliasPersonal',
    'allowUnthrottledPersonal',
    'previousMandateId',
    'actions',
    'tokenIds',
    'aliasIds',
  ],
  'token:issue': [
    'permissionTier',
    'writeCeiling',
    'revealTokens',
    'expiresAt',
    'name',
    'replacesTokenId',
    'accountIds',
    'scopes',
    'readAliasIds',
    'identityAliasIds',
  ],
  'token:update_tier': ['permissionTier', 'tokenId'],
  'token:update_ceiling': ['writeCeiling', 'tokenId'],
  'stepup:enroll': [
    'deactivateExisting',
    'factorType',
    'publicKeySpkiSha256',
    'passphrase',
    'totpSecret',
    'label',
    'rpId',
    'coseAlgorithm',
    'credentialId',
    'issuer',
    'accountName',
    'allowedOrigins',
    'transports',
  ],
  'stepup:revoke': ['factorId'],
  'account:update': [
    'role',
    'readMode',
    'writeScope',
    'openApproval',
    'mediaApproval',
    'sendQuota',
    'purgeAutoAliases',
    'allowUnresolvedLidAutoAlias',
    'accountId',
    'displayName',
  ],
  'account:identity': ['status', 'accountId', 'pnJid', 'lidJid'],
  'account:link': ['mode', 'accountId', 'phoneNumberE164'],
  'account:unlink': ['accountId'],
  'policy:set': ['profiles', 'approvalDefault', 'quotas', 'accountId', 'aliasId'],
  'alias:add': ['allowlisted', 'type', 'accountId', 'alias', 'jid', 'altJids', 'displayName'],
  'alias:update': ['allowlisted', 'type', 'aliasId', 'alias', 'jid', 'altJids', 'displayName'],
  'alias:remove': ['aliasId'],
  'group:create': ['allowlisted', 'accountId', 'subject', 'alias', 'participants'],
  'chat:backfill': ['count', 'accountId', 'alias'],
  'chat:backfill-all': ['accountId', 'allAvailable', 'countPerChat'],
  'outbox:approve': ['payloadSha256', 'action', 'outboxId', 'aliasId'],
  // Recipient and content come first so a truncated summary still shows who gets what.
  'outbox:send': [
    'recipientJid',
    'action',
    'fileName',
    'mediaSha256',
    'text',
    'caption',
    'mimeType',
    'accountId',
    'aliasId',
    'tokenId',
    'mediaRef',
    'idempotencyKey',
  ],
  'outbox:resolve': ['status', 'outboxId'],
  'blacklist:add': ['purge', 'scope', 'accountId', 'tokenId', 'aliasId', 'jids', 'reason'],
  'blacklist:purge': ['purge', 'scope', 'accountId', 'tokenId', 'aliasId', 'jids', 'reason'],
  'blacklist:remove': ['purge', 'scope', 'blacklistId', 'accountId', 'aliasId', 'jids'],
  'media:stage': ['sizeBytes', 'mimeType', 'sha256', 'accountId', 'tokenId', 'fileName'],
  'backup:create': ['filename'],
};

function renderOpFields(
  op: string,
  rec: Record<string, unknown>,
  options?: SummaryFormatOptions,
): string[] {
  const fields = OP_SUMMARY_FIELDS[op] ?? Object.keys(rec);
  const parts: string[] = [stripUnsafeSummaryChars(op)];
  for (const key of fields) {
    if (!(key in rec)) {
      continue;
    }
    const formatted = formatSummaryScalarOrCompound(key, rec[key], options);
    if (formatted !== null) {
      parts.push(`${stripUnsafeSummaryChars(key)}=${formatted}`);
    }
  }
  return parts;
}

export function buildChallengeSummary(
  operation: StepUpGatedOp,
  params: unknown,
  options?: SummaryFormatOptions,
): string {
  const safeParams = sanitizeChallengeParamsForDisplay(operation, params);
  if (typeof safeParams !== 'object' || safeParams === null || Array.isArray(safeParams)) {
    return sanitizeSummaryText(operation, options?.maxLen ?? MAX_SUMMARY_LENGTH);
  }
  const rec = safeParams as Record<string, unknown>;
  if (operation === 'stepup:batch') {
    const batchMaxLen = options?.maxLen ?? MAX_BATCH_SUMMARY_LENGTH;
    const parts: string[] = ['stepup:batch'];
    if (typeof rec.revealTokens === 'boolean') {
      parts.push(`revealTokens=${String(rec.revealTokens)}`);
    }
    if (typeof rec.batchId === 'string' && rec.batchId.length > 0) {
      parts.push(`batchId=${formatSummaryStringValue('batchId', rec.batchId)}`);
    }
    let anyTruncated = false;
    if (Array.isArray(rec.operations)) {
      const opsCount = rec.operations.length;
      parts.push(`ops=${opsCount}`);
      const perOpBudget = Math.max(120, Math.floor(batchMaxLen / Math.max(1, opsCount)));
      for (let i = 0; i < opsCount; i += 1) {
        const entry = rec.operations[i] as Record<string, unknown> | null | undefined;
        if (entry && typeof entry.op === 'string') {
          const opRec =
            typeof entry.params === 'object' &&
            entry.params !== null &&
            !Array.isArray(entry.params)
              ? (entry.params as Record<string, unknown>)
              : {};
          const rawOpText = renderOpFields(stripUnsafeSummaryChars(entry.op), opRec, options).join(
            ' ',
          );
          let opText = rawOpText;
          if (rawOpText.length > perOpBudget) {
            opText = `${rawOpText.slice(0, Math.max(1, perOpBudget - 3)).trimEnd()}...`;
            anyTruncated = true;
          }
          parts.push(`[${i}:${opText}]`);
        }
      }
    }
    const assembled = parts.join(' ');
    const finalRaw = anyTruncated ? `${assembled}${SUMMARY_TRUNCATED_MARKER}` : assembled;
    return sanitizeSummaryText(finalRaw, Math.max(batchMaxLen, finalRaw.length));
  }

  return sanitizeSummaryText(
    renderOpFields(operation, rec, options).join(' '),
    options?.maxLen ?? MAX_SUMMARY_LENGTH,
  );
}

/**
 * Builds an OOB self-chat approval summary up to 1600 characters, rendering full arrays when
 * they fit and falling back to `#<12-hex-digest>` compacted arrays when longer so no list
 * item swap can ever produce a byte-identical OOB message (R3-2).
 */
export function buildOobChallengeSummary(operation: StepUpGatedOp, params: unknown): string {
  const expanded = buildChallengeSummary(operation, params, {
    maxLen: MAX_OOB_SUMMARY_LENGTH,
    expandArrays: true,
  });
  if (!expanded.endsWith(SUMMARY_TRUNCATED_MARKER)) {
    return expanded;
  }
  return buildChallengeSummary(operation, params, {
    maxLen: MAX_OOB_SUMMARY_LENGTH,
    expandArrays: false,
  });
}

function parsePasskeyMetadata(metadata: Record<string, unknown>): PasskeyStoredMetadata {
  const credentialId = typeof metadata.credentialId === 'string' ? metadata.credentialId : '';
  const rpId = typeof metadata.rpId === 'string' ? metadata.rpId : '';
  const rawAlg = metadata.coseAlgorithm;
  const coseAlgorithm: WebAuthnCoseAlgorithm | null =
    rawAlg === -7 || rawAlg === -8 || rawAlg === -257 ? rawAlg : null;
  const publicKeySpkiBase64 =
    typeof metadata.publicKeySpkiBase64 === 'string' ? metadata.publicKeySpkiBase64 : '';
  const publicKeySpkiSha256 =
    typeof metadata.publicKeySpkiSha256 === 'string' ? metadata.publicKeySpkiSha256 : '';
  const signCount =
    typeof metadata.signCount === 'number' && Number.isInteger(metadata.signCount)
      ? metadata.signCount
      : 0;
  const backupEligible = metadata.backupEligible === true;
  const backupState = metadata.backupState === true;
  const transports = Array.isArray(metadata.transports)
    ? metadata.transports.filter((v): v is string => typeof v === 'string')
    : [];
  const allowedOrigins = Array.isArray(metadata.allowedOrigins)
    ? metadata.allowedOrigins.filter((v): v is string => typeof v === 'string' && v.length > 0)
    : [];

  if (
    credentialId.length === 0 ||
    rpId.length === 0 ||
    coseAlgorithm === null ||
    publicKeySpkiBase64.length === 0 ||
    !SHA256_HEX_REGEX.test(publicKeySpkiSha256.toLowerCase())
  ) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Corrupted passkey factor metadata');
  }

  return {
    credentialId,
    rpId,
    coseAlgorithm,
    publicKeySpkiBase64,
    publicKeySpkiSha256: publicKeySpkiSha256.toLowerCase(),
    signCount,
    backupEligible,
    backupState,
    transports,
    allowedOrigins,
  };
}

function toPublicFactorView(record: StepUpFactorRecord): StepUpFactorPublicView {
  if (record.factorType === 'passkey') {
    const meta = parsePasskeyMetadata(record.metadata);
    return {
      id: record.id,
      factorType: record.factorType,
      label: record.label,
      active: record.active,
      createdAt: record.createdAt,
      revokedAt: record.revokedAt,
      credentialId: meta.credentialId,
      rpId: meta.rpId,
      coseAlgorithm: meta.coseAlgorithm,
      publicKeySpkiSha256: meta.publicKeySpkiSha256,
      signCount: meta.signCount,
      backupEligible: meta.backupEligible,
      backupState: meta.backupState,
      transports: [...meta.transports],
    };
  }
  return {
    id: record.id,
    factorType: record.factorType,
    label: record.label,
    active: record.active,
    createdAt: record.createdAt,
    revokedAt: record.revokedAt,
  };
}

function parseTotpMetadata(
  metadata: Record<string, unknown>,
  factorId: string,
  totpMasterKey: Buffer | null,
): TotpStoredMetadata {
  const hasSecretEnc =
    Object.prototype.hasOwnProperty.call(metadata, 'secretEnc') &&
    metadata.secretEnc !== undefined;
  const hasLegacyPlaintext =
    Object.prototype.hasOwnProperty.call(metadata, 'secretBase32') &&
    metadata.secretBase32 !== undefined;
  if (hasSecretEnc && hasLegacyPlaintext) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'TOTP seed metadata is ambiguous');
  }

  let secretBase32: string;
  if (hasSecretEnc) {
    if (totpMasterKey === null) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'encrypted TOTP seed cannot be read without the master key',
      );
    }
    if (typeof metadata.secretEnc !== 'string') {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'TOTP seed envelope is invalid', {
        reason: 'seed_envelope_invalid',
      });
    }
    secretBase32 = decryptTotpSeed(totpMasterKey, factorId, metadata.secretEnc);
  } else {
    secretBase32 = typeof metadata.secretBase32 === 'string' ? metadata.secretBase32 : '';
  }

  const periodSeconds =
    typeof metadata.periodSeconds === 'number'
      ? metadata.periodSeconds
      : DEFAULT_TOTP_PERIOD_SECONDS;
  const digits = typeof metadata.digits === 'number' ? metadata.digits : DEFAULT_TOTP_DIGITS;
  const window = typeof metadata.window === 'number' ? metadata.window : DEFAULT_TOTP_WINDOW;
  const lastAcceptedStep =
    typeof metadata.lastAcceptedStep === 'number' ? metadata.lastAcceptedStep : null;
  if (secretBase32.length === 0) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Corrupted TOTP factor metadata');
  }
  return { secretBase32, periodSeconds, digits, window, lastAcceptedStep };
}

function parsePassphraseMetadata(metadata: Record<string, unknown>): PassphraseKeyMaterial {
  const saltHex = typeof metadata.saltHex === 'string' ? metadata.saltHex : '';
  const derivedKeyHex = typeof metadata.derivedKeyHex === 'string' ? metadata.derivedKeyHex : '';
  const params = metadata.params as Partial<PassphraseKeyMaterial['params']> | undefined;
  if (
    saltHex.length === 0 ||
    derivedKeyHex.length === 0 ||
    typeof params?.N !== 'number' ||
    typeof params.r !== 'number' ||
    typeof params.p !== 'number' ||
    typeof params.keyLength !== 'number'
  ) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Corrupted passphrase factor metadata');
  }
  return {
    saltHex,
    derivedKeyHex,
    params: {
      N: params.N,
      r: params.r,
      p: params.p,
      keyLength: params.keyLength,
    },
  };
}

function prepareNonPasskeyEnrollment(
  input: StepUpFactorEnrollmentInput,
  factorId: string,
  totpMasterKey: Buffer | null,
): {
  readonly metadata: Record<string, unknown>;
  readonly totpProvisioning?: { readonly secretBase32: string; readonly otpauthUri: string };
} {
  if (input.label.trim().length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Step-up factor label must not be empty');
  }

  if (input.factorType === 'totp') {
    const secretBase32 = input.secretBase32 ?? generateTotpSecret().secretBase32;
    const periodSeconds = input.periodSeconds ?? DEFAULT_TOTP_PERIOD_SECONDS;
    const digits = input.digits ?? DEFAULT_TOTP_DIGITS;
    const window = input.window ?? DEFAULT_TOTP_WINDOW;

    const otpauthUri = buildTotpUri({
      secretBase32,
      issuer: input.issuer ?? 'wa-mcp-gateway',
      accountName: input.accountName ?? input.label,
      digits,
      periodSeconds,
    });
    // Validate Base32 secret before persisting.
    verifyTotpCode(secretBase32, '0'.repeat(digits), {
      timestampMs: 0,
      periodSeconds,
      digits,
      window: 0,
    });

    const seedField =
      totpMasterKey !== null
        ? { secretEnc: encryptTotpSeed(totpMasterKey, factorId, secretBase32) }
        : { secretBase32 };

    return {
      metadata: {
        ...seedField,
        periodSeconds,
        digits,
        window,
        lastAcceptedStep: null,
      },
      totpProvisioning: {
        secretBase32,
        otpauthUri,
      },
    };
  }

  const keyMaterial = derivePassphraseKey(input.passphrase, {
    ...(input.minLength !== undefined ? { minLength: input.minLength } : {}),
  });
  return {
    metadata: {
      saltHex: keyMaterial.saltHex,
      derivedKeyHex: keyMaterial.derivedKeyHex,
      params: keyMaterial.params,
    },
  };
}

function normalizeExactOriginList(origins: readonly string[]): readonly string[] {
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const raw of origins) {
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      continue;
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      deduped.push(trimmed);
    }
  }
  return Object.freeze(deduped);
}

function normalizeRpIdList(rpIds: readonly string[]): readonly string[] {
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const raw of rpIds) {
    const validated = validatePasskeyRpId(raw);
    if (!seen.has(validated)) {
      seen.add(validated);
      deduped.push(validated);
    }
  }
  return Object.freeze(deduped);
}

function isVerificationFailureError(err: unknown): err is GatewayError {
  return (
    isGatewayError(err) &&
    err.code === 'ERR_STEP_UP_INVALID' &&
    err.details?.reason === 'verification_failed'
  );
}

function isChallengeExpiredError(err: unknown): err is GatewayError {
  return (
    isGatewayError(err) &&
    err.code === 'ERR_STEP_UP_INVALID' &&
    err.details?.reason === 'challenge_expired'
  );
}

/**
 * Coordinates durable step-up bootstrap, factor enrollment/rotation/revocation,
 * pure `node:crypto` WebAuthn passkey PoP + two-phase/inline verification (`ACR-3`),
 * uniform ACR-3 enforcement, TOTP/passphrase verification, and WhatsApp self-chat OOB delivery.
 */
export class BrokerStepUpService {
  private readonly store: DurableStore;
  private readonly slotRpc: SlotRpcServer;
  private readonly logger: Logger;
  private readonly bootstrapSecretFilePath: string;
  private readonly totpMasterKey: Buffer | null;
  private readonly maxAttempts: number;
  private readonly challengeTtlMs: number;
  private readonly passkeyChallengeTtlMs: number;
  private readonly factorChallengeRateLimitMax: number;
  private readonly factorChallengeRateLimitWindowMs: number;
  public readonly allowAcrFallback: boolean;
  public readonly requireDeviceBoundPasskey: boolean;
  public readonly resetLocksOnStartup: boolean;
  public readonly passkeyAllowedOrigins: readonly string[];
  public readonly passkeyAllowedRpIds: readonly string[];
  private readonly totpLastAcceptedStep = new Map<string, number>();
  private readonly oobChallengeTimestamps: number[] = [];
  private readonly factorChallengeTimestamps = new Map<string, number[]>();
  private readonly autoApprovalTimestamps = new Map<string, number[]>();
  private startupFallbackAudited = false;
  private startupFallbackSelfChatNotified = false;
  private startupLocksResetExecuted = false;
  private seedStartupMigrationExecuted = false;

  public constructor(options: BrokerStepUpServiceOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.logger = options.logger;
    this.bootstrapSecretFilePath = path.resolve(options.bootstrapSecretFilePath);
    this.totpMasterKey =
      options.totpMasterKeyFilePath !== undefined
        ? loadTotpMasterKey(options.totpMasterKeyFilePath)
        : null;
    this.maxAttempts = options.maxAttempts ?? STEP_UP_MAX_ATTEMPTS;
    this.challengeTtlMs = options.challengeTtlMs ?? STEP_UP_CHALLENGE_TTL_MS;
    this.passkeyChallengeTtlMs = options.passkeyChallengeTtlMs ?? this.challengeTtlMs;
    this.factorChallengeRateLimitMax =
      options.factorChallengeRateLimitMax ?? DEFAULT_FACTOR_CHALLENGE_RATE_LIMIT_MAX;
    this.factorChallengeRateLimitWindowMs =
      options.factorChallengeRateLimitWindowMs ?? DEFAULT_FACTOR_CHALLENGE_RATE_LIMIT_WINDOW_MS;
    this.allowAcrFallback = options.allowAcrFallback ?? false;
    this.requireDeviceBoundPasskey = options.requireDeviceBoundPasskey ?? false;
    this.resetLocksOnStartup = options.resetLocksOnStartup ?? false;
    // #13: Require explicit passkeyAllowedOrigins configuration — never trust implicit localhost defaults.
    this.passkeyAllowedOrigins =
      options.passkeyAllowedOrigins !== undefined
        ? normalizeExactOriginList(options.passkeyAllowedOrigins)
        : Object.freeze([]);
    this.passkeyAllowedRpIds =
      options.passkeyAllowedRpIds !== undefined
        ? normalizeRpIdList(options.passkeyAllowedRpIds)
        : DEFAULT_PASSKEY_ALLOWED_RP_IDS;
  }

  /**
   * Delivers the startup `WA_ALLOW_ACR_FALLBACK=1` critical OOB self-chat notice
   * on the first online linked account event (once per process boot, #28).
   */
  public notifyAcrFallbackOnFirstOnlineSlot(account: Account | null): void {
    if (!this.allowAcrFallback || this.startupFallbackSelfChatNotified) {
      return;
    }
    if (
      account?.slotId === null ||
      account === null ||
      !this.slotRpc.isSlotOnline(account.slotId) ||
      (account.pnJid === null && account.lidJid === null)
    ) {
      return;
    }
    const selfJid = account.pnJid ?? account.lidJid;
    if (selfJid === null) {
      return;
    }
    this.startupFallbackSelfChatNotified = true;
    void this.slotRpc
      .sendText(account.slotId, {
        outboxId: `oob_notice_${randomBytes(8).toString('hex')}`,
        messageId: generateBaileysMessageId(),
        recipientJid: selfJid,
        text: '[wa-mcp-gateway CRITICAL] WA_ALLOW_ACR_FALLBACK=1 is enabled at broker startup. ACR-2 fallback is active.',
      })
      .then((res) => {
        if (res.outcome !== 'written') {
          this.startupFallbackSelfChatNotified = false;
        }
      })
      .catch((err: unknown) => {
        this.startupFallbackSelfChatNotified = false;
        this.logger.warn(
          { err: err instanceof Error ? err.message : 'unknown' },
          'Best-effort OOB self-chat ACR fallback notice failed',
        );
      });
  }

  private runTotpSeedEncryptionStartupMigration(): void {
    if (this.seedStartupMigrationExecuted) {
      return;
    }
    const key = this.totpMasterKey;
    if (key === null) {
      const totpFactors = this.store.stepUp
        .listAllFactors()
        .filter((factor) => factor.factorType === 'totp');
      const hasEncrypted = totpFactors.some(
        (factor) =>
          Object.prototype.hasOwnProperty.call(factor.metadata, 'secretEnc') &&
          factor.metadata.secretEnc !== undefined,
      );
      if (hasEncrypted) {
        throw new GatewayError(
          'ERR_STEP_UP_INVALID',
          'TOTP seeds are encrypted but WA_TOTP_MASTER_KEY_FILE is not configured',
        );
      }
      const hasLegacyPlaintext = totpFactors.some(
        (factor) =>
          Object.prototype.hasOwnProperty.call(factor.metadata, 'secretBase32') &&
          factor.metadata.secretBase32 !== undefined,
      );
      if (hasLegacyPlaintext) {
        this.logger.warn('TOTP seeds are stored unencrypted; configure WA_TOTP_MASTER_KEY_FILE');
      }
      this.seedStartupMigrationExecuted = true;
      return;
    }

    const result = this.store.database.transaction(() => {
      let migratedCount = 0;
      let validatedCount = 0;
      const totpFactors = this.store.stepUp
        .listAllFactors()
        .filter((factor) => factor.factorType === 'totp');
      for (const factor of totpFactors) {
        const metadata = factor.metadata;
        const hasSecretEnc =
          Object.prototype.hasOwnProperty.call(metadata, 'secretEnc') &&
          metadata.secretEnc !== undefined;
        const hasLegacyPlaintext =
          Object.prototype.hasOwnProperty.call(metadata, 'secretBase32') &&
          metadata.secretBase32 !== undefined;
        if (hasSecretEnc && hasLegacyPlaintext) {
          throw new GatewayError('ERR_STEP_UP_INVALID', 'TOTP seed metadata is ambiguous');
        }
        if (hasSecretEnc) {
          if (typeof metadata.secretEnc !== 'string') {
            throw new GatewayError('ERR_STEP_UP_INVALID', 'TOTP seed envelope is invalid', {
              reason: 'seed_envelope_invalid',
            });
          }
          // Probe-decrypt validates envelope integrity and AAD binding before startup.
          decryptTotpSeed(key, factor.id, metadata.secretEnc);
          validatedCount += 1;
          continue;
        }
        if (
          !hasLegacyPlaintext ||
          typeof metadata.secretBase32 !== 'string' ||
          metadata.secretBase32.length === 0
        ) {
          throw new GatewayError('ERR_STEP_UP_INVALID', 'Corrupted TOTP factor metadata');
        }
        const secretEnc = encryptTotpSeed(key, factor.id, metadata.secretBase32);
        const { secretBase32: _legacyPlaintextSecret, ...restMetadata } = metadata;
        this.store.stepUp.updateFactorMetadata(factor.id, {
          ...restMetadata,
          secretEnc,
        });
        migratedCount += 1;
      }
      return { migratedCount, validatedCount };
    });

    if (result.migratedCount > 0) {
      this.store.audit.append({
        severity: 'info',
        eventType: 'stepup_seed_encryption_migrated',
        actorType: 'broker',
        actorId: 'broker',
        metadata: {
          migratedCount: result.migratedCount,
          validatedCount: result.validatedCount,
        },
      });
    }
    this.seedStartupMigrationExecuted = true;
  }

  /**
   * Initializes a one-time owner-readable bootstrap secret file on first run
   * if step-up has not been bootstrapped or enrolled yet, and audits startup-only
   * `WA_ALLOW_ACR_FALLBACK=1` if enabled.
   */
  public ensureBootstrapInitialized(): { readonly initializedNewSecret: boolean } {
    this.runTotpSeedEncryptionStartupMigration();

    if (this.resetLocksOnStartup && !this.startupLocksResetExecuted) {
      this.startupLocksResetExecuted = true;
      this.resetOobFailures();
      const resetFactorCount = this.store.stepUp.resetAllFactorLocks();
      this.store.audit.append({
        severity: 'high',
        eventType: 'stepup_locks_reset',
        actorType: 'broker',
        actorId: 'broker',
        metadata: {
          resetLocksOnStartup: true,
          resetFactorCount,
        },
      });
      this.logger.warn(
        { event: 'stepup_locks_reset', resetFactorCount },
        'HIGH: WA_STEPUP_RESET_LOCKS=1 reset persisted step-up factor locks at broker startup',
      );
    }

    if (this.allowAcrFallback && !this.startupFallbackAudited) {
      this.startupFallbackAudited = true;
      this.store.audit.append({
        severity: 'critical',
        eventType: 'stepup_acr_fallback_enabled',
        actorType: 'broker',
        actorId: 'broker',
        metadata: {
          allowAcrFallback: true,
        },
      });
      this.logger.warn(
        { event: 'stepup_acr_fallback_enabled' },
        'CRITICAL: WA_ALLOW_ACR_FALLBACK=1 enabled at broker startup (ACR-2 fallback permitted)',
      );
      const alreadyOnlineLinked = this.store.accounts
        .list()
        .find(
          (a) =>
            a.slotId !== null &&
            this.slotRpc.isSlotOnline(a.slotId) &&
            (a.pnJid !== null || a.lidJid !== null),
        );
      if (alreadyOnlineLinked !== undefined) {
        this.notifyAcrFallbackOnFirstOnlineSlot(alreadyOnlineLinked);
      }
    }

    const existing = this.store.stepUp.getBootstrapState();
    if (existing !== null || this.store.stepUp.hasEnrolledFactor()) {
      for (const factor of this.store.stepUp.listActiveFactors()) {
        if (factor.factorType === 'totp' && typeof factor.metadata.lastAcceptedStep === 'number') {
          this.totpLastAcceptedStep.set(factor.id, factor.metadata.lastAcceptedStep);
        }
      }
      return { initializedNewSecret: false };
    }

    const generated = generateBootstrapSecret();
    this.store.stepUp.initBootstrapSecretHash(generated.secretHash);

    const parentDir = path.dirname(this.bootstrapSecretFilePath);
    if (!existsSync(parentDir)) {
      mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    }
    writeFileSync(this.bootstrapSecretFilePath, `${generated.plaintextSecret}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    this.logger.info(
      { bootstrapSecretFile: this.bootstrapSecretFilePath },
      'Generated one-time step-up bootstrap secret for wa-owner init',
    );
    return { initializedNewSecret: true };
  }

  public isEnrolled(): boolean {
    return this.store.stepUp.hasEnrolledFactor();
  }

  public hasActivePasskey(): boolean {
    return this.store.stepUp.hasActivePasskeyFactor();
  }

  public assertEnrolled(): void {
    if (!this.isEnrolled()) {
      throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
    }
  }

  public listFactors(includeRevoked = false): StepUpFactorPublicView[] {
    const records = includeRevoked
      ? this.store.stepUp.listAllFactors()
      : this.store.stepUp.listActiveFactors();
    return records.map(toPublicFactorView);
  }

  /**
   * Creates a single-use 5-minute Proof-of-Possession challenge for WebAuthn passkey enrollment (C3, R12).
   */
  public createPasskeyPopChallenge(input: {
    readonly publicKeySpkiBase64?: string;
    readonly publicKeySpkiSha256?: string;
    readonly coseAlgorithm?: WebAuthnCoseAlgorithm;
    readonly rpId: string;
    readonly now?: Date;
  }): PasskeyPopChallengeResponse {
    const normalizedRpId = validatePasskeyRpId(input.rpId, this.passkeyAllowedRpIds);

    let spkiSha256: string;
    if (input.publicKeySpkiBase64 !== undefined) {
      if (input.coseAlgorithm !== undefined) {
        spkiSha256 = parseAndValidatePasskeySpki(
          input.publicKeySpkiBase64,
          input.coseAlgorithm,
        ).spkiSha256Hex;
      } else {
        const trimmed = input.publicKeySpkiBase64.trim();
        if (trimmed.length === 0 || trimmed.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
          throw new GatewayError('ERR_VALIDATION', 'Invalid base64 encoding for publicKeySpkiBase64', {
            field: 'publicKeySpkiBase64',
          });
        }
        const der = Buffer.from(trimmed, 'base64');
        if (der.byteLength === 0) {
          throw new GatewayError('ERR_VALIDATION', 'publicKeySpkiBase64 must not be empty', {
            field: 'publicKeySpkiBase64',
          });
        }
        spkiSha256 = createHash('sha256').update(der).digest('hex');
      }
      if (
        input.publicKeySpkiSha256 !== undefined &&
        input.publicKeySpkiSha256.toLowerCase() !== spkiSha256
      ) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'publicKeySpkiSha256 does not match publicKeySpkiBase64 digest',
          { fields: ['publicKeySpkiBase64', 'publicKeySpkiSha256'] },
        );
      }
    } else if (input.publicKeySpkiSha256 !== undefined) {
      const normalized = input.publicKeySpkiSha256.toLowerCase();
      if (!SHA256_HEX_REGEX.test(normalized)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'publicKeySpkiSha256 must be a 64-character SHA-256 hex digest',
          { field: 'publicKeySpkiSha256' },
        );
      }
      spkiSha256 = normalized;
    } else {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Either publicKeySpkiBase64 or publicKeySpkiSha256 is required',
        { fields: ['publicKeySpkiBase64', 'publicKeySpkiSha256'] },
      );
    }

    const nonce = randomBytes(16).toString('hex');
    const created = this.store.stepUp.createPopChallenge({
      nonce,
      publicKeySpkiSha256: spkiSha256,
      rpId: normalizedRpId,
      ttlMs: DEFAULT_POP_CHALLENGE_TTL_MS,
      ...(input.now !== undefined ? { now: input.now } : {}),
    });

    const popChallenge = computeWebAuthnPopChallenge(
      created.id,
      created.nonce,
      created.publicKeySpkiSha256,
    );

    return {
      popChallengeId: created.id,
      popChallenge,
      rpId: created.rpId,
      expiresAt: created.expiresAt,
    };
  }

  /**
   * One-time `wa-owner init`: consumes bootstrap secret and enrolls first factor
   * (`totp`, `passphrase`, or PoP-verified `passkey`).
   */
  public bootstrapInit(input: {
    readonly bootstrapSecret: string;
    readonly factor: BrokerFactorEnrollmentInput;
  }): StepUpEnrollResponse {
    if (input.bootstrapSecret.trim().length === 0) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Bootstrap secret is required');
    }

    // Fail fast before any passkey PoP challenge is consumed: the bootstrap secret
    // must be valid and unconsumed before enrollment prerequisites are checked.
    const bootstrapState = this.store.stepUp.getBootstrapState();
    if (bootstrapState === null) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Bootstrap secret is missing or has already been consumed',
      );
    }
    if (bootstrapState.consumedAt !== null) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Bootstrap secret is missing or has already been consumed',
      );
    }
    if (!verifyBootstrapSecretHash(input.bootstrapSecret.trim(), bootstrapState.secretHash)) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Invalid bootstrap secret');
    }

    const factorId = `fac_${randomUUID()}`;
    const prepared =
      input.factor.factorType === 'passkey'
        ? this.prepareAndVerifyPasskeyEnrollment(input.factor)
        : prepareNonPasskeyEnrollment(input.factor, factorId, this.totpMasterKey);

    const presentedSecretHash = hashBootstrapSecret(input.bootstrapSecret.trim());

    const factor = this.store.stepUp.consumeBootstrapAndEnrollFactor({
      id: factorId,
      presentedSecretHash,
      factorType: input.factor.factorType,
      label: input.factor.label.trim(),
      metadata: prepared.metadata,
    });

    if (existsSync(this.bootstrapSecretFilePath)) {
      try {
        unlinkSync(this.bootstrapSecretFilePath);
      } catch {
        // Ignore if already removed by operator.
      }
    }

    const publicView = toPublicFactorView(factor);

    this.store.audit.append({
      severity: 'info',
      eventType: 'stepup_bootstrap_initialized',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        factorId: factor.id,
        factorType: factor.factorType,
        label: factor.label,
        ...(publicView.publicKeySpkiSha256 !== undefined
          ? { publicKeySpkiSha256: publicView.publicKeySpkiSha256 }
          : {}),
      },
    });

    return {
      factor: publicView,
      ...(prepared.totpProvisioning !== undefined
        ? { totpProvisioning: prepared.totpProvisioning }
        : {}),
    };
  }

  /**
   * Creates an operation-bound step-up challenge (`factor` or WhatsApp `oob_self_chat`).
   */
  public async createChallenge(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly mode?: StepUpChallengeMode;
    readonly factorId?: string;
    readonly accountId?: string;
    readonly now?: Date;
  }): Promise<StepUpChallengeResponse> {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    const hasActivePasskey = this.store.stepUp.hasActivePasskeyFactor();
    const mode: StepUpChallengeMode = input.mode ?? 'factor';

    // Uniform ACR-3 enforcement BEFORE creating a challenge (H1, H2, H8).
    if (mode === 'oob_self_chat') {
      assertStepUpAssuranceSatisfied({
        hasActivePasskey,
        achievedAcr: 'mfa',
        allowAcrFallback: this.allowAcrFallback,
      });
    }

    const factor = this.resolveActiveFactor(input.factorId);
    if (mode === 'factor') {
      const expectedAcr: StepUpAcr =
        factor.factorType === 'passkey' ? 'phishing_resistant' : 'mfa';
      assertStepUpAssuranceSatisfied({
        hasActivePasskey,
        achievedAcr: expectedAcr,
        allowAcrFallback: this.allowAcrFallback,
      });
    }

    const resolvedParams = this.resolveCanonicalOperationParams(input.operation, input.params);
    const paramsJson = canonicalJson(resolvedParams);
    const opHash = computeStepUpOpHash(input.operation, resolvedParams);
    const challengeNonce = randomBytes(16).toString('hex');
    const displayParams = sanitizeChallengeParamsForDisplay(input.operation, resolvedParams);
    const summary = buildChallengeSummary(input.operation, displayParams);
    const nowDate = input.now ?? new Date();

    if (mode === 'oob_self_chat') {
      // R4-A: OOB self-chat uses its own failure bucket (never checks or locks the named factor).
      this.assertOobNotLocked(nowDate.getTime(), {
        operation: input.operation,
        stage: 'create_challenge',
      });
      this.consumeOobChallengeRateLimit(nowDate.getTime(), factor.id, input.operation);

      const account = this.resolveOobSelfChatAccount(input.accountId);
      const selfJid = account.pnJid ?? account.lidJid;
      if (selfJid === null || account.slotId === null) {
        throw new GatewayError(
          'ERR_ACCOUNT_NOT_LINKED',
          'Account must be linked with a known self PN or LID JID for self-chat OOB step-up',
        );
      }
      if (!this.slotRpc.isSlotOnline(account.slotId)) {
        throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
      }

      const generated = generateOobStepUpCode(opHash);
      const challenge = this.store.stepUp.createChallenge({
        factorId: factor.id,
        operation: input.operation,
        opHash,
        codeHash: generated.codeHash,
        challengeNonce,
        paramsJson,
        maxAttempts: this.maxAttempts,
        ttlMs: this.challengeTtlMs,
        now: nowDate,
      });

      const oobSummary = buildOobChallengeSummary(input.operation, displayParams);

      // Deliver plaintext confirmation code strictly over WhatsApp self-chat.
      // NEVER write to `outbox`, `messages`, logs, or `audit_events`!
      const oobMessageText = [
        `[wa-mcp-gateway step-up]`,
        `Operation: ${input.operation}`,
        `Summary: ${oobSummary}`,
        `Code: ${generated.plaintextCode}`,
        `Expires: ${challenge.expiresAt}`,
      ].join('\n');

      const sendResult = await this.slotRpc.sendText(account.slotId, {
        outboxId: `oob_stepup_${challenge.id}`,
        messageId: generateBaileysMessageId(),
        recipientJid: selfJid,
        text: oobMessageText,
      });

      if (sendResult.outcome !== 'written') {
        throw new GatewayError(
          sendResult.errorCode,
          'Failed to deliver self-chat OOB step-up code',
        );
      }

      this.store.audit.append({
        severity: 'info',
        eventType: 'stepup_oob_challenge_sent',
        actorType: 'owner',
        actorId: 'owner',
        accountId: account.id,
        payloadHash: opHash,
        metadata: {
          challengeId: challenge.id,
          operation: input.operation,
          deliveryMode: 'oob_self_chat',
        },
      });

      return {
        challengeId: challenge.id,
        factorId: factor.id,
        factorType: factor.factorType,
        mode: 'oob_self_chat',
        operation: input.operation,
        opHash,
        expiresAt: challenge.expiresAt,
        maxAttempts: challenge.maxAttempts,
        deliveredViaSelfChat: true,
        params: displayParams,
        summary: oobSummary,
        verifiedAt: challenge.verifiedAt,
        verifiedAcr: challenge.verifiedAcr,
      };
    }

    // R2-1 / R3-1 / R4-A: Refuse factor-mode challenge creation while the factor is durably locked out (with decay & audit).
    this.assertFactorNotLocked(factor, nowDate.getTime(), {
      operation: input.operation,
      stage: 'create_challenge',
    });

    // R2-1 / R3-1: Rate-limit factor-mode challenge creation per factor (with audit on 429).
    this.consumeFactorChallengeRateLimit(factor.id, nowDate.getTime(), input.operation);

    const challenge = this.store.stepUp.createChallenge({
      factorId: factor.id,
      operation: input.operation,
      opHash,
      codeHash: null,
      challengeNonce,
      paramsJson,
      maxAttempts: this.maxAttempts,
      ttlMs: factor.factorType === 'passkey' ? this.passkeyChallengeTtlMs : this.challengeTtlMs,
      now: nowDate,
    });

    if (factor.factorType === 'passkey') {
      const meta = parsePasskeyMetadata(factor.metadata);
      const webAuthnChallenge = computeWebAuthnStepUpChallenge(
        challenge.id,
        challengeNonce,
        opHash,
      );
      return {
        challengeId: challenge.id,
        factorId: factor.id,
        factorType: factor.factorType,
        mode: 'factor',
        operation: input.operation,
        opHash,
        expiresAt: challenge.expiresAt,
        maxAttempts: challenge.maxAttempts,
        webAuthnChallenge,
        rpId: meta.rpId,
        credentialId: meta.credentialId,
        params: displayParams,
        summary,
        verifiedAt: challenge.verifiedAt,
        verifiedAcr: challenge.verifiedAcr,
      };
    }

    return {
      challengeId: challenge.id,
      factorId: factor.id,
      factorType: factor.factorType,
      mode: 'factor',
      operation: input.operation,
      opHash,
      expiresAt: challenge.expiresAt,
      maxAttempts: challenge.maxAttempts,
      params: displayParams,
      summary,
      verifiedAt: challenge.verifiedAt,
      verifiedAcr: challenge.verifiedAcr,
    };
  }

  /**
   * Synchronous passkey `outbox:approve` challenge bound to one outbox row, for a link the broker
   * sends by itself. Synchronous so the caller learns at once whether a link exists and a
   * concurrent request cannot slip between its live-challenge check and this insert.
   */
  public createAutoApprovalChallenge(input: {
    readonly outboxId: string;
    readonly principalId: string;
    readonly now?: Date;
  }): StepUpChallengeResponse {
    this.assertEnrolled();
    const factor = this.store.stepUp.listActiveFactors().find((f) => f.factorType === 'passkey');
    if (factor === undefined) {
      throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'No active passkey factor enrolled');
    }
    const nowDate = input.now ?? new Date();
    const nowMs = nowDate.getTime();
    this.assertFactorNotLocked(factor, nowMs, {
      operation: 'outbox:approve',
      stage: 'create_challenge',
    });
    this.consumeAutoApprovalRateLimit(input.principalId, nowMs);

    const params = this.resolveCanonicalOperationParams('outbox:approve', {
      outboxId: input.outboxId,
    });
    const opHash = computeStepUpOpHash('outbox:approve', params);
    const challengeNonce = randomBytes(16).toString('hex');
    const challenge = this.store.stepUp.createChallenge({
      factorId: factor.id,
      operation: 'outbox:approve',
      opHash,
      codeHash: null,
      challengeNonce,
      paramsJson: canonicalJson(params),
      maxAttempts: this.maxAttempts,
      ttlMs: this.passkeyChallengeTtlMs,
      autoApproveOutboxId: input.outboxId,
      now: nowDate,
    });
    const displayParams = sanitizeChallengeParamsForDisplay('outbox:approve', params);
    const meta = parsePasskeyMetadata(factor.metadata);
    return {
      challengeId: challenge.id,
      factorId: factor.id,
      factorType: factor.factorType,
      mode: 'factor',
      operation: 'outbox:approve',
      opHash,
      expiresAt: challenge.expiresAt,
      maxAttempts: challenge.maxAttempts,
      webAuthnChallenge: computeWebAuthnStepUpChallenge(challenge.id, challengeNonce, opHash),
      rpId: meta.rpId,
      credentialId: meta.credentialId,
      params: displayParams,
      summary: buildChallengeSummary('outbox:approve', displayParams),
      verifiedAt: challenge.verifiedAt,
      verifiedAcr: challenge.verifiedAcr,
    };
  }

  /**
   * Returns authoritative server-stored challenge parameters and summary from DB `paramsJson` (H5).
   * Never trusts agent-supplied display text and never exposes enrollment secrets or commitments (R3-3, R3-4).
   */
  public getChallengeDetails(challengeId: string): StepUpChallengeDetailsView {
    const challenge = this.store.stepUp.getChallengeById(challengeId);
    if (challenge === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Step-up challenge '${challengeId}' not found`);
    }
    const factor = this.store.stepUp.getFactorById(challenge.factorId);
    if (factor === null) {
      throw new GatewayError('ERR_NOT_FOUND', `Step-up factor '${challenge.factorId}' not found`);
    }
    assertStepUpGatedOp(challenge.operation);

    let rawParams: unknown = null;
    if (challenge.paramsJson !== null) {
      try {
        rawParams = JSON.parse(challenge.paramsJson) as unknown;
      } catch {
        rawParams = null;
      }
    }
    const params = sanitizeChallengeParamsForDisplay(challenge.operation, rawParams);
    const summary = buildChallengeSummary(challenge.operation, params);

    if (factor.factorType === 'passkey' && challenge.challengeNonce !== null) {
      const meta = parsePasskeyMetadata(factor.metadata);
      const webAuthnChallenge = computeWebAuthnStepUpChallenge(
        challenge.id,
        challenge.challengeNonce,
        challenge.opHash,
      );
      return {
        challengeId: challenge.id,
        factorId: factor.id,
        factorType: factor.factorType,
        operation: challenge.operation,
        opHash: challenge.opHash,
        params,
        summary,
        expiresAt: challenge.expiresAt,
        verifiedAt: challenge.verifiedAt,
        verifiedAcr: challenge.verifiedAcr,
        consumedAt: challenge.consumedAt,
        invalidatedAt: challenge.invalidatedAt,
        webAuthnChallenge,
        rpId: meta.rpId,
        credentialId: meta.credentialId,
      };
    }

    return {
      challengeId: challenge.id,
      factorId: factor.id,
      factorType: factor.factorType,
      operation: challenge.operation,
      opHash: challenge.opHash,
      params,
      summary,
      expiresAt: challenge.expiresAt,
      verifiedAt: challenge.verifiedAt,
      verifiedAcr: challenge.verifiedAcr,
      consumedAt: challenge.consumedAt,
      invalidatedAt: challenge.invalidatedAt,
    };
  }

  /**
   * Two-phase passkey assertion (`POST /owner/stepup/challenges/:id/assert`, R2):
   * verifies the WebAuthn assertion against stored `opHash` + `challengeNonce`,
   * atomically commits `attempts++` and `signCount` update, and transitions the
   * challenge to `verifiedAt` / `verifiedAcr: 'phishing_resistant'` / `verifiedExpiresAt = now + 60s`.
   */
  public assertChallenge(
    challengeId: string,
    assertion: WebAuthnAssertion,
    now?: Date,
  ): StepUpAssertResponse {
    this.assertEnrolled();
    const nowDate = now ?? new Date();
    const challenge = this.store.stepUp.getChallengeById(challengeId);
    if (challenge === null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found');
    }
    if (
      challenge.consumedAt !== null ||
      challenge.invalidatedAt !== null ||
      challenge.verifiedAt !== null
    ) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Step-up challenge already verified, consumed, or invalidated',
      );
    }
    if (Date.parse(challenge.expiresAt) <= nowDate.getTime()) {
      const expiredFactor = this.store.stepUp.getFactorById(challenge.factorId);
      try {
        this.store.stepUp.markChallengeVerified({
          challengeId: challenge.id,
          expectedOpHash: challenge.opHash,
          verified: false,
          acr: 'mfa',
          countFactorFailure: false,
          now: nowDate,
        });
      } catch (markErr) {
        if (expiredFactor !== null) {
          if (isGatewayError(markErr) && markErr.code === 'ERR_RATE_LIMITED') {
            this.auditFactorLocked(expiredFactor, {
              challengeId: challenge.id,
              operation: challenge.operation,
              stage: 'assert',
            });
          } else if (isChallengeExpiredError(markErr)) {
            this.auditChallengeExpired({
              challengeId: challenge.id,
              factor: expiredFactor,
              operation: challenge.operation,
              expectedOpHash: challenge.opHash,
            });
          }
        }
        throw markErr;
      }
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge expired', {
        reason: 'challenge_expired',
      });
    }

    const factor = this.store.stepUp.getFactorById(challenge.factorId);
    if (!factor?.active || factor.revokedAt !== null || factor.factorType !== 'passkey') {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Step-up challenge is not bound to an active passkey factor',
      );
    }
    this.assertFactorNotLocked(factor, nowDate.getTime(), {
      challengeId: challenge.id,
      operation: challenge.operation,
      stage: 'assert',
    });
    if (challenge.challengeNonce === null || challenge.challengeNonce.length === 0) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge is missing challengeNonce');
    }

    const meta = parsePasskeyMetadata(factor.metadata);
    const allowedOrigins = this.resolveEffectivePasskeyAllowedOrigins(meta);
    const expectedChallenge = computeWebAuthnStepUpChallenge(
      challenge.id,
      challenge.challengeNonce,
      challenge.opHash,
    );

    let assertionResult;
    try {
      if (allowedOrigins.length === 0) {
        throw new GatewayError(
          'ERR_STEP_UP_INVALID',
          'No passkey allowed origin remains permitted by current broker configuration',
        );
      }
      assertionResult = verifyWebAuthnAssertion({
        assertion,
        expectedCredentialId: meta.credentialId,
        expectedChallenge,
        expectedRpId: meta.rpId,
        allowedOrigins,
        publicKeySpkiBase64: meta.publicKeySpkiBase64,
        coseAlgorithm: meta.coseAlgorithm,
        storedSignCount: meta.signCount,
        requireDeviceBound: this.requireDeviceBoundPasskey,
      });
    } catch (err) {
      // R4-A: Never count WebAuthn failures against passkey factors (per-challenge maxAttempts still applies).
      let rateLimitErr: GatewayError | null = null;
      let expiredErr: GatewayError | null = null;
      try {
        this.store.stepUp.markChallengeVerified({
          challengeId: challenge.id,
          expectedOpHash: challenge.opHash,
          verified: false,
          acr: 'mfa',
          countFactorFailure: false,
          now: nowDate,
        });
      } catch (markErr) {
        if (isGatewayError(markErr) && markErr.code === 'ERR_RATE_LIMITED') {
          rateLimitErr = markErr;
        } else if (isChallengeExpiredError(markErr)) {
          expiredErr = markErr;
        }
        // markChallengeVerified throws ERR_STEP_UP_INVALID after committing attempts++;
        // rethrow original error to preserve ERR_STEP_UP_ASSURANCE_TOO_LOW when applicable.
      }
      if (rateLimitErr !== null) {
        this.auditFactorLocked(factor, {
          challengeId: challenge.id,
          operation: challenge.operation,
          stage: 'assert',
        });
        throw rateLimitErr;
      }
      if (expiredErr !== null) {
        this.auditChallengeExpired({
          challengeId: challenge.id,
          factor,
          operation: challenge.operation,
          expectedOpHash: challenge.opHash,
        });
        throw expiredErr;
      }
      this.auditVerificationFailure({
        challengeId: challenge.id,
        factor,
        operation: challenge.operation,
        expectedOpHash: challenge.opHash,
        countedFactorFailure: false,
        nowMs: nowDate.getTime(),
      });
      throw err;
    }

    const achievedAcr = deriveStepUpAcr('webauthn', { up: true, uv: true });
    assertStepUpAssuranceSatisfied({
      hasActivePasskey: this.store.stepUp.hasActivePasskeyFactor(),
      achievedAcr,
      allowAcrFallback: this.allowAcrFallback,
    });

    const updated = this.store.database.transaction(() => {
      const verifiedChallenge = this.store.stepUp.markChallengeVerified({
        challengeId: challenge.id,
        expectedOpHash: challenge.opHash,
        verified: true,
        acr: achievedAcr,
        verifiedTtlMs: DEFAULT_STEPUP_VERIFIED_TTL_MS,
        now: nowDate,
      });
      this.store.stepUp.updateFactorMetadata(factor.id, {
        ...factor.metadata,
        signCount: assertionResult.newSignCount,
        backupEligible: assertionResult.backupEligible,
        backupState: assertionResult.backupState,
      });
      return verifiedChallenge;
    });

    assertStepUpGatedOp(updated.operation);
    this.store.audit.append({
      severity: 'info',
      eventType: 'stepup_challenge_asserted',
      actorType: 'owner',
      actorId: 'owner',
      payloadHash: updated.opHash,
      metadata: {
        challengeId: updated.id,
        operation: updated.operation,
        factorId: factor.id,
        factorType: factor.factorType,
        method: 'webauthn',
        approverAcr: achievedAcr,
      },
    });

    return {
      challengeId: updated.id,
      operation: updated.operation,
      opHash: updated.opHash,
      verifiedAt: updated.verifiedAt ?? nowDate.toISOString(),
      verifiedAcr: updated.verifiedAcr ?? achievedAcr,
      verifiedExpiresAt:
        updated.verifiedExpiresAt ??
        new Date(nowDate.getTime() + DEFAULT_STEPUP_VERIFIED_TTL_MS).toISOString(),
    };
  }

  /**
   * Verifies operation-bound step-up confirmation on a sensitive Owner Plane operation (H1, H2, R2).
   * Supports BOTH:
   * 1. Pre-verified two-phase passkey challenge (`stepUp: { challengeId }`), and
   * 2. Inline verification (`passkey`, `totp`, `passphrase`, `oob_self_chat`).
   *
   * Always commits attempt/lockout/signCount/consumption in its OWN transaction before returning.
   */
  public verifyOperationStepUp(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly stepUp: StepUpCredentialInput | undefined;
    readonly now?: Date;
  }): VerifiedStepUpResult {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    if (input.stepUp === undefined || input.stepUp.challengeId.trim().length === 0) {
      throw new GatewayError(
        'ERR_STEP_UP_REQUIRED',
        `Operation '${input.operation}' requires operation-bound step-up confirmation`,
      );
    }

    const nowDate = input.now ?? new Date();
    const expectedOpHash = computeStepUpOpHash(input.operation, input.params);
    const challenge = this.store.stepUp.getChallengeById(input.stepUp.challengeId);

    if (challenge === null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found');
    }

    const factor = this.store.stepUp.getFactorById(challenge.factorId);
    if (!factor?.active || factor.revokedAt !== null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up factor is no longer active');
    }
    const isOobChallenge = challenge.codeHash !== null;
    if (isOobChallenge) {
      this.assertOobNotLocked(nowDate.getTime(), {
        challengeId: challenge.id,
        operation: input.operation,
        stage: 'verify',
      });
    } else {
      this.assertFactorNotLocked(factor, nowDate.getTime(), {
        challengeId: challenge.id,
        operation: input.operation,
        stage: 'verify',
      });
    }

    const hasActivePasskey = this.store.stepUp.hasActivePasskeyFactor();

    // Path 1: Pre-verified two-phase challenge (R2)
    const isCredentialOmitted =
      input.stepUp.code === undefined &&
      input.stepUp.passphrase === undefined &&
      input.stepUp.webAuthnAssertion === undefined;

    if (
      challenge.verifiedAt !== null &&
      challenge.consumedAt === null &&
      challenge.invalidatedAt === null &&
      isCredentialOmitted
    ) {
      const achievedAcr = challenge.verifiedAcr;
      if (achievedAcr === null) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge is missing verifiedAcr');
      }
      assertStepUpAssuranceSatisfied({
        hasActivePasskey,
        achievedAcr,
        allowAcrFallback: this.allowAcrFallback,
      });

      let consumed: StepUpChallengeRecord;
      try {
        consumed = this.store.stepUp.consumeVerifiedChallenge({
          challengeId: challenge.id,
          expectedOpHash,
          now: nowDate,
        });
      } catch (err) {
        if (isChallengeExpiredError(err)) {
          this.auditChallengeExpired({
            challengeId: challenge.id,
            factor,
            operation: input.operation,
            expectedOpHash,
          });
        } else if (isGatewayError(err) && err.code === 'ERR_STEP_UP_INVALID') {
          this.auditVerificationFailure({
            challengeId: challenge.id,
            factor,
            operation: input.operation,
            expectedOpHash,
            countedFactorFailure: false,
            nowMs: nowDate.getTime(),
          });
        }
        throw err;
      }

      const method: StepUpVerificationMethod =
        challenge.codeHash !== null
          ? 'oob_self_chat'
          : factor.factorType === 'passkey'
            ? 'webauthn'
            : factor.factorType;

      this.store.audit.append({
        severity: 'info',
        eventType: 'stepup_verified',
        actorType: 'owner',
        actorId: 'owner',
        payloadHash: expectedOpHash,
        metadata: {
          challengeId: consumed.id,
          operation: input.operation,
          factorId: factor.id,
          factorType: factor.factorType,
          method,
          approverAcr: achievedAcr,
          twoPhase: true,
        },
      });

      return {
        challenge: consumed,
        achievedAcr,
        factorId: factor.id,
        factorType: factor.factorType,
        method,
      };
    }

    // Path 2: Inline verification
    const method: StepUpVerificationMethod =
      challenge.codeHash !== null
        ? 'oob_self_chat'
        : factor.factorType === 'passkey'
          ? 'webauthn'
          : factor.factorType;

    assertStepUpAssuranceSatisfied({
      hasActivePasskey,
      achievedAcr: deriveStepUpAcr(method),
      allowAcrFallback: this.allowAcrFallback,
    });

    let verified = false;
    let matchedTotpStep: number | null = null;
    let achievedAcr: StepUpAcr;
    let updatedPasskeyMeta: Record<string, unknown> | null = null;

    if (challenge.codeHash !== null) {
      const presentedCode = input.stepUp.code ?? '';
      verified = verifyOobStepUpCode(presentedCode, expectedOpHash, challenge.codeHash);
      achievedAcr = deriveStepUpAcr('oob_self_chat');
    } else if (factor.factorType === 'passkey') {
      // Check opHash match before cryptographic verify so cross-op replay never advances signCount
      // and never counts as a factor secret failure (R3-1).
      if (challenge.opHash.toLowerCase() !== expectedOpHash.toLowerCase()) {
        this.recordChallengeAttemptWithAudit({
          challengeId: challenge.id,
          factor,
          operation: input.operation,
          expectedOpHash,
          verified: false,
          countFactorFailure: false,
          now: nowDate,
        });
      }
      if (input.stepUp.webAuthnAssertion === undefined) {
        this.recordChallengeAttemptWithAudit({
          challengeId: challenge.id,
          factor,
          operation: input.operation,
          expectedOpHash,
          verified: false,
          countFactorFailure: false,
          now: nowDate,
        });
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Missing WebAuthn assertion for passkey factor');
      }
      if (challenge.challengeNonce === null || challenge.challengeNonce.length === 0) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge is missing challengeNonce');
      }
      const meta = parsePasskeyMetadata(factor.metadata);
      const allowedOrigins = this.resolveEffectivePasskeyAllowedOrigins(meta);
      const expectedWebAuthnChallenge = computeWebAuthnStepUpChallenge(
        challenge.id,
        challenge.challengeNonce,
        challenge.opHash,
      );
      try {
        if (allowedOrigins.length === 0) {
          throw new GatewayError(
            'ERR_STEP_UP_INVALID',
            'No passkey allowed origin remains permitted by current broker configuration',
          );
        }
        const res = verifyWebAuthnAssertion({
          assertion: input.stepUp.webAuthnAssertion,
          expectedCredentialId: meta.credentialId,
          expectedChallenge: expectedWebAuthnChallenge,
          expectedRpId: meta.rpId,
          allowedOrigins,
          publicKeySpkiBase64: meta.publicKeySpkiBase64,
          coseAlgorithm: meta.coseAlgorithm,
          storedSignCount: meta.signCount,
          requireDeviceBound: this.requireDeviceBoundPasskey,
        });
        verified = true;
        achievedAcr = deriveStepUpAcr('webauthn', { up: true, uv: true });
        updatedPasskeyMeta = {
          ...factor.metadata,
          signCount: res.newSignCount,
          backupEligible: res.backupEligible,
          backupState: res.backupState,
        };
      } catch (err) {
        // R4-A: Never count WebAuthn failures against passkey factors (per-challenge maxAttempts still applies).
        let rateLimitErr: GatewayError | null = null;
        try {
          this.recordChallengeAttemptWithAudit({
            challengeId: challenge.id,
            factor,
            operation: input.operation,
            expectedOpHash,
            verified: false,
            countFactorFailure: false,
            now: nowDate,
          });
        } catch (recErr) {
          if (isGatewayError(recErr) && recErr.code === 'ERR_RATE_LIMITED') {
            rateLimitErr = recErr;
          }
          // recordChallengeAttempt commits attempts++ and throws ERR_STEP_UP_INVALID;
          // rethrow original error to preserve ERR_STEP_UP_ASSURANCE_TOO_LOW when applicable.
        }
        if (rateLimitErr !== null) {
          throw rateLimitErr;
        }
        throw err;
      }
    } else if (factor.factorType === 'totp') {
      const meta = parseTotpMetadata(factor.metadata, factor.id, this.totpMasterKey);
      const lastAcceptedStep =
        this.totpLastAcceptedStep.get(factor.id) ?? meta.lastAcceptedStep ?? null;
      const totpRes = verifyTotpCode(meta.secretBase32, input.stepUp.code ?? '', {
        timestampMs: nowDate.getTime(),
        periodSeconds: meta.periodSeconds,
        digits: meta.digits,
        window: meta.window,
        lastAcceptedStep,
      });
      if (totpRes.valid) {
        verified = true;
        matchedTotpStep = totpRes.matchedStep;
      }
      achievedAcr = deriveStepUpAcr('totp');
    } else {
      const keyMaterial = parsePassphraseMetadata(factor.metadata);
      const presented = input.stepUp.passphrase ?? input.stepUp.code ?? '';
      verified = verifyPassphrase(presented, keyMaterial);
      achievedAcr = deriveStepUpAcr('passphrase');
    }

    // #1 CRITICAL: Call `recordChallengeAttempt` strictly at top level (NEVER inside an outer
    // transaction!) so failed attempts (`verified === false` or opHash mismatch) commit
    // `attempts++` / `invalidated_at` / durable factor lockout cleanly BEFORE throwing
    // `ERR_STEP_UP_INVALID`, while `onVerified` atomically persists passkey signCount /
    // TOTP lastAcceptedStep on success.
    const updated = this.recordChallengeAttemptWithAudit({
      challengeId: challenge.id,
      factor,
      operation: input.operation,
      expectedOpHash,
      verified,
      countFactorFailure: !isOobChallenge && factor.factorType !== 'passkey',
      isOobChallenge,
      now: nowDate,
      onVerified: () => {
        if (updatedPasskeyMeta !== null) {
          this.store.stepUp.updateFactorMetadata(factor.id, updatedPasskeyMeta);
        }
        if (matchedTotpStep !== null) {
          const { lastFailedAt: _clearedLastFailedAt, ...restMeta } = factor.metadata;
          const updatedMeta = {
            ...restMeta,
            lastAcceptedStep: matchedTotpStep,
          };
          this.store.stepUp.updateFactorMetadata(factor.id, updatedMeta);
        }
      },
    });

    if (isOobChallenge) {
      this.resetOobFailures();
    }

    if (matchedTotpStep !== null) {
      this.totpLastAcceptedStep.set(factor.id, matchedTotpStep);
    }

    assertStepUpAssuranceSatisfied({
      hasActivePasskey,
      achievedAcr,
      allowAcrFallback: this.allowAcrFallback,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'stepup_verified',
      actorType: 'owner',
      actorId: 'owner',
      payloadHash: expectedOpHash,
      metadata: {
        challengeId: updated.id,
        operation: input.operation,
        factorId: factor.id,
        factorType: factor.factorType,
        method,
        approverAcr: achievedAcr,
        twoPhase: false,
      },
    });

    return {
      challenge: updated,
      achievedAcr,
      factorId: factor.id,
      factorType: factor.factorType,
      method,
    };
  }

  /**
   * Step-up-gated factor enrollment / rotation (`wa-owner stepup enroll`, C3, M9).
   * Requires explicit `deactivateExisting: boolean`.
   */
  public enrollFactorWithStepUp(input: {
    readonly factor: BrokerFactorEnrollmentInput;
    readonly deactivateExisting: boolean;
    readonly passphraseSaltHex?: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): StepUpEnrollResponse {
    if (typeof input.deactivateExisting !== 'boolean') {
      throw new GatewayError(
        'ERR_VALIDATION',
        'deactivateExisting must be explicitly specified as a boolean',
        { field: 'deactivateExisting' },
      );
    }

    const trimmedLabel = input.factor.label.trim();
    if (trimmedLabel.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Step-up factor label must not be empty', {
        field: 'label',
      });
    }

    let canonicalParams: Record<string, unknown>;
    let effectiveFactor: BrokerFactorEnrollmentInput = input.factor;
    if (input.factor.factorType === 'passkey') {
      const parsedSpki = parseAndValidatePasskeySpki(
        input.factor.publicKeySpkiBase64,
        input.factor.coseAlgorithm,
      );
      const normalizedRpId = validatePasskeyRpId(input.factor.rpId, this.passkeyAllowedRpIds);
      canonicalParams = {
        ...computePasskeyEnrollCanonicalParams({
          label: trimmedLabel,
          deactivateExisting: input.deactivateExisting,
          credentialId: input.factor.credentialId,
          rpId: normalizedRpId,
          coseAlgorithm: input.factor.coseAlgorithm,
          publicKeySpkiSha256: parsedSpki.spkiSha256Hex,
        }),
        ...(input.factor.allowedOrigins !== undefined
          ? { allowedOrigins: [...normalizeExactOriginList(input.factor.allowedOrigins)] }
          : {}),
        ...(input.factor.transports !== undefined
          ? { transports: [...input.factor.transports] }
          : {}),
      };
    } else if (input.factor.factorType === 'totp') {
      // R3-4: Require client-supplied TOTP secretBase32 on stepup:enroll and always bind its SHA-256 digest.
      const trimmedSecret = input.factor.secretBase32?.trim() ?? '';
      if (trimmedSecret.length === 0) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'TOTP stepup:enroll requires a client-supplied secretBase32',
          { field: 'secretBase32' },
        );
      }
      effectiveFactor = {
        ...input.factor,
        secretBase32: trimmedSecret,
      };
      canonicalParams = {
        factorType: 'totp',
        label: trimmedLabel,
        deactivateExisting: input.deactivateExisting,
        secretBase32Sha256: createHash('sha256').update(trimmedSecret, 'utf8').digest('hex'),
        ...(input.factor.issuer !== undefined ? { issuer: input.factor.issuer } : {}),
        ...(input.factor.accountName !== undefined
          ? { accountName: input.factor.accountName }
          : {}),
      };
    } else {
      // R3-3: Bind scrypt-salted passphrase commitment into canonical opHash.
      let effectiveSaltHex: string | undefined;
      if (input.passphraseSaltHex !== undefined) {
        effectiveSaltHex = input.passphraseSaltHex.trim().toLowerCase();
      } else if (input.stepUp?.challengeId !== undefined) {
        const storedChallenge = this.store.stepUp.getChallengeById(input.stepUp.challengeId);
        if (storedChallenge?.paramsJson !== null && storedChallenge?.paramsJson !== undefined) {
          try {
            const parsedStored = JSON.parse(storedChallenge.paramsJson) as Record<string, unknown>;
            if (typeof parsedStored.passphraseSaltHex === 'string') {
              effectiveSaltHex = parsedStored.passphraseSaltHex.trim().toLowerCase();
            }
          } catch {
            // Ignore malformed paramsJson; verification will reject cleanly below.
          }
        }
      }

      if (effectiveSaltHex !== undefined) {
        const commitment = createEnrollPassphraseCommitment(
          input.factor.passphrase,
          effectiveSaltHex,
        );
        canonicalParams = {
          factorType: 'passphrase',
          label: trimmedLabel,
          deactivateExisting: input.deactivateExisting,
          passphraseSaltHex: commitment.saltHex,
          passphraseCommitmentHex: commitment.commitmentHex,
        };
      } else {
        canonicalParams = {
          factorType: 'passphrase',
          label: trimmedLabel,
          deactivateExisting: input.deactivateExisting,
        };
      }
    }

    const verified = this.verifyOperationStepUp({
      operation: 'stepup:enroll',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const factorId = `fac_${randomUUID()}`;
    const prepared =
      effectiveFactor.factorType === 'passkey'
        ? this.prepareAndVerifyPasskeyEnrollment(effectiveFactor)
        : prepareNonPasskeyEnrollment(effectiveFactor, factorId, this.totpMasterKey);

    const enrolled = this.store.stepUp.enrollFactor({
      id: factorId,
      factorType: input.factor.factorType,
      label: trimmedLabel,
      metadata: prepared.metadata,
      deactivateExisting: input.deactivateExisting,
    });

    const publicView = toPublicFactorView(enrolled);

    this.store.audit.append({
      severity: 'high',
      eventType: 'stepup_factor_enrolled',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        factorId: enrolled.id,
        factorType: enrolled.factorType,
        label: enrolled.label,
        deactivateExisting: input.deactivateExisting,
        approverAcr: verified.achievedAcr,
        verifierFactorId: verified.factorId,
        verifierFactorType: verified.factorType,
        verifierMethod: verified.method,
        ...(publicView.publicKeySpkiSha256 !== undefined
          ? { publicKeySpkiSha256: publicView.publicKeySpkiSha256 }
          : {}),
      },
    });

    const fingerprintNote =
      publicView.publicKeySpkiSha256 !== undefined
        ? ` fingerprint=${publicView.publicKeySpkiSha256.slice(0, 16)}`
        : '';
    void this.sendBestEffortSelfChatNotice(
      `[wa-mcp-gateway security] Step-up factor enrolled: type=${enrolled.factorType} label="${sanitizeSummaryText(enrolled.label, 64)}"${fingerprintNote} deactivateExisting=${String(input.deactivateExisting)}`,
    );

    return {
      factor: publicView,
      ...(prepared.totpProvisioning !== undefined
        ? { totpProvisioning: prepared.totpProvisioning }
        : {}),
    };
  }

  /**
   * Step-up-gated factor revocation (`POST /owner/stepup/factors/:id/revoke`, M9).
   * Refuses revoking the last active factor with `ERR_VALIDATION`.
   */
  public revokeFactorWithStepUp(input: {
    readonly factorId: string;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): { readonly factor: StepUpFactorPublicView } {
    this.assertEnrolled();

    const verified = this.verifyOperationStepUp({
      operation: 'stepup:revoke',
      params: { factorId: input.factorId },
      stepUp: input.stepUp,
    });

    const revoked = this.store.stepUp.revokeFactor(input.factorId);
    const publicView = toPublicFactorView(revoked);

    this.store.audit.append({
      severity: 'high',
      eventType: 'stepup_factor_revoked',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        factorId: revoked.id,
        factorType: revoked.factorType,
        label: revoked.label,
        approverAcr: verified.achievedAcr,
        verifierFactorId: verified.factorId,
        verifierFactorType: verified.factorType,
        verifierMethod: verified.method,
        ...(publicView.publicKeySpkiSha256 !== undefined
          ? { publicKeySpkiSha256: publicView.publicKeySpkiSha256 }
          : {}),
      },
    });

    const fingerprintNote =
      publicView.publicKeySpkiSha256 !== undefined
        ? ` fingerprint=${publicView.publicKeySpkiSha256.slice(0, 16)}`
        : '';
    void this.sendBestEffortSelfChatNotice(
      `[wa-mcp-gateway security] Step-up factor revoked: type=${revoked.factorType} label="${sanitizeSummaryText(revoked.label, 64)}"${fingerprintNote}`,
    );

    return { factor: publicView };
  }

  private prepareAndVerifyPasskeyEnrollment(input: BrokerPasskeyEnrollmentInput): {
    readonly metadata: Record<string, unknown>;
    readonly totpProvisioning?: undefined;
  } {
    if (input.label.trim().length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Step-up factor label must not be empty', {
        field: 'label',
      });
    }
    if (input.credentialId.trim().length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Passkey credentialId must not be empty', {
        field: 'credentialId',
      });
    }

    const parsedSpki = parseAndValidatePasskeySpki(input.publicKeySpkiBase64, input.coseAlgorithm);
    const normalizedRpId = validatePasskeyRpId(input.rpId, this.passkeyAllowedRpIds);

    if (this.passkeyAllowedOrigins.length === 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Broker passkeyAllowedOrigins is empty; explicitly configure WA_OWNER_BRIDGE_ALLOWED_ORIGINS before enrolling passkeys',
        { field: 'allowedOrigins' },
      );
    }

    let effectiveAllowedOrigins: readonly string[] = this.passkeyAllowedOrigins;
    if (input.allowedOrigins !== undefined && input.allowedOrigins.length > 0) {
      const requested = normalizeExactOriginList(input.allowedOrigins);
      for (const origin of requested) {
        if (!this.passkeyAllowedOrigins.includes(origin)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Passkey allowedOrigin '${origin}' is not permitted by broker passkeyAllowedOrigins`,
            { field: 'allowedOrigins' },
          );
        }
      }
      effectiveAllowedOrigins = requested;
    }

    // Consume single-use PoP challenge and verify assertion with submitted SPKI (C3, R12).
    const pop = this.store.stepUp.consumePopChallenge({
      id: input.popAssertion.popChallengeId,
      expectedPublicKeySpkiSha256: parsedSpki.spkiSha256Hex,
      expectedRpId: normalizedRpId,
    });

    const expectedPopChallenge = computeWebAuthnPopChallenge(
      pop.id,
      pop.nonce,
      pop.publicKeySpkiSha256,
    );

    const popVerified = verifyWebAuthnAssertion({
      assertion: {
        rawId: input.popAssertion.rawId,
        clientDataJSON: input.popAssertion.clientDataJSON,
        authenticatorData: input.popAssertion.authenticatorData,
        signature: input.popAssertion.signature,
        ...(input.popAssertion.userHandle !== undefined
          ? { userHandle: input.popAssertion.userHandle }
          : {}),
      },
      expectedCredentialId: input.credentialId,
      expectedChallenge: expectedPopChallenge,
      expectedRpId: normalizedRpId,
      allowedOrigins: effectiveAllowedOrigins,
      publicKeySpkiBase64: input.publicKeySpkiBase64,
      coseAlgorithm: input.coseAlgorithm,
      storedSignCount: 0,
      requireDeviceBound: this.requireDeviceBoundPasskey,
    });

    return {
      metadata: {
        credentialId: input.credentialId,
        rpId: normalizedRpId,
        coseAlgorithm: input.coseAlgorithm,
        publicKeySpkiBase64: input.publicKeySpkiBase64,
        publicKeySpkiSha256: parsedSpki.spkiSha256Hex,
        signCount: popVerified.newSignCount,
        backupEligible: popVerified.backupEligible,
        backupState: popVerified.backupState,
        transports: input.transports !== undefined ? [...input.transports] : [],
        allowedOrigins: [...effectiveAllowedOrigins],
      },
    };
  }

  private resolveEffectivePasskeyAllowedOrigins(meta: PasskeyStoredMetadata): readonly string[] {
    // #13: Intersect factor-stored allowedOrigins with current broker passkeyAllowedOrigins
    // so removing a compromised origin from broker config immediately revokes it for
    // already-enrolled passkeys.
    const factorOrigins =
      meta.allowedOrigins.length > 0 ? meta.allowedOrigins : this.passkeyAllowedOrigins;
    return factorOrigins.filter((origin) => this.passkeyAllowedOrigins.includes(origin));
  }

  private enrichOutboxApproveParams(rec: Record<string, unknown>): Record<string, unknown> {
    if (
      typeof rec.outboxId === 'string' &&
      rec.outboxId.length > 0 &&
      rec.aliasId === undefined &&
      rec.action === undefined &&
      rec.payloadSha256 === undefined
    ) {
      const outbox = this.store.outbox.getById(rec.outboxId);
      if (outbox !== null) {
        return {
          outboxId: outbox.id,
          aliasId: outbox.aliasId,
          action: outbox.action,
          payloadSha256: canonicalSha256Hex(outbox.payload),
        };
      }
    }
    return rec;
  }

  private resolveCanonicalOperationParams(operation: StepUpGatedOp, params: unknown): unknown {
    if (typeof params !== 'object' || params === null || Array.isArray(params)) {
      return params;
    }
    const rec = params as Record<string, unknown>;

    if (operation === 'outbox:approve') {
      return this.enrichOutboxApproveParams(rec);
    }

    if (operation === 'stepup:batch' && Array.isArray(rec.operations)) {
      // #4: Enrich batch `outbox:approve` entries with `{ outboxId, aliasId, action, payloadSha256 }`
      // before computing opHash and summary so batch approvals are never blind.
      const enrichedOps: unknown[] = rec.operations.map((entry: unknown): unknown => {
        if (
          typeof entry === 'object' &&
          entry !== null &&
          !Array.isArray(entry) &&
          (entry as Record<string, unknown>).op === 'outbox:approve'
        ) {
          const entryRec = entry as Record<string, unknown>;
          const rawOpParams = entryRec.params;
          if (
            typeof rawOpParams === 'object' &&
            rawOpParams !== null &&
            !Array.isArray(rawOpParams)
          ) {
            return {
              ...entryRec,
              params: this.enrichOutboxApproveParams(rawOpParams as Record<string, unknown>),
            };
          }
        }
        return entry;
      });
      return {
        ...rec,
        operations: enrichedOps,
      };
    }

    if (operation === 'stepup:enroll') {
      if (Object.prototype.hasOwnProperty.call(rec, 'secretEnc')) {
        throw new GatewayError('ERR_VALIDATION', 'secretEnc is a storage-internal field', {
          field: 'secretEnc',
        });
      }
      const next: Record<string, unknown> = { ...rec };
      if (typeof next.label === 'string') {
        next.label = next.label.trim();
      }
      // R3-4 / #27: Require client-generated TOTP secretBase32 (or secretBase32Sha256) and never persist plaintext secretBase32.
      if (next.factorType === 'totp') {
        if (typeof next.secretBase32 === 'string') {
          const trimmedSecret = next.secretBase32.trim();
          if (trimmedSecret.length === 0) {
            throw new GatewayError('ERR_VALIDATION', 'secretBase32 must not be empty', {
              field: 'secretBase32',
            });
          }
          const computed = createHash('sha256').update(trimmedSecret, 'utf8').digest('hex');
          if (
            typeof next.secretBase32Sha256 === 'string' &&
            next.secretBase32Sha256.trim().toLowerCase() !== computed
          ) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'secretBase32Sha256 does not match secretBase32 digest',
              { fields: ['secretBase32', 'secretBase32Sha256'] },
            );
          }
          next.secretBase32Sha256 = computed;
          delete next.secretBase32;
        } else if (typeof next.secretBase32Sha256 === 'string') {
          const normalized = next.secretBase32Sha256.trim().toLowerCase();
          if (!SHA256_HEX_REGEX.test(normalized)) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'secretBase32Sha256 must be a 64-character SHA-256 hex digest',
              { field: 'secretBase32Sha256' },
            );
          }
          next.secretBase32Sha256 = normalized;
        } else {
          throw new GatewayError(
            'ERR_VALIDATION',
            'TOTP stepup:enroll challenge requires client-generated secretBase32 or secretBase32Sha256',
            { field: 'secretBase32Sha256' },
          );
        }
      }
      // R3-3: Require and bind scrypt-salted passphrase commitment; never persist plaintext passphrase.
      if (next.factorType === 'passphrase') {
        if (typeof next.passphrase === 'string') {
          if (next.passphrase.length === 0) {
            throw new GatewayError('ERR_VALIDATION', 'passphrase must not be empty', {
              field: 'passphrase',
            });
          }
          const optionalSalt =
            typeof next.passphraseSaltHex === 'string'
              ? next.passphraseSaltHex.trim().toLowerCase()
              : undefined;
          const computed = createEnrollPassphraseCommitment(next.passphrase, optionalSalt);
          if (
            typeof next.passphraseCommitmentHex === 'string' &&
            next.passphraseCommitmentHex.trim().toLowerCase() !== computed.commitmentHex
          ) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'passphraseCommitmentHex does not match passphrase commitment',
              { fields: ['passphrase', 'passphraseCommitmentHex'] },
            );
          }
          next.passphraseSaltHex = computed.saltHex;
          next.passphraseCommitmentHex = computed.commitmentHex;
          delete next.passphrase;
        } else if (
          typeof next.passphraseSaltHex === 'string' &&
          typeof next.passphraseCommitmentHex === 'string'
        ) {
          const normalizedSalt = next.passphraseSaltHex.trim().toLowerCase();
          const normalizedCommitment = next.passphraseCommitmentHex.trim().toLowerCase();
          if (
            normalizedSalt.length % 2 !== 0 ||
            !PASSPHRASE_SALT_HEX_REGEX.test(normalizedSalt)
          ) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'passphraseSaltHex must be an even-length hex string of 16 to 64 bytes',
              { field: 'passphraseSaltHex' },
            );
          }
          if (!SHA256_HEX_REGEX.test(normalizedCommitment)) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'passphraseCommitmentHex must be a 64-character hex digest',
              { field: 'passphraseCommitmentHex' },
            );
          }
          next.passphraseSaltHex = normalizedSalt;
          next.passphraseCommitmentHex = normalizedCommitment;
        } else {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Passphrase stepup:enroll challenge requires scrypt passphraseSaltHex and passphraseCommitmentHex',
            { fields: ['passphraseSaltHex', 'passphraseCommitmentHex'] },
          );
        }
      }
      if (next.factorType === 'passkey' && Array.isArray(next.allowedOrigins)) {
        const stringOrigins = next.allowedOrigins.filter(
          (v): v is string => typeof v === 'string',
        );
        next.allowedOrigins = [...normalizeExactOriginList(stringOrigins)];
      }
      return next;
    }

    return params;
  }

  public getOobFailureState(
    nowMs: number = Date.now(),
  ): { readonly failedAttempts: number; readonly lockedUntil: string | null } {
    this.decayOobFailuresIfQuiet(nowMs);
    const state = this.store.stepUp.getOobLockState();
    return {
      failedAttempts: state.failedAttempts,
      lockedUntil: state.lockedUntil,
    };
  }

  private decayOobFailuresIfQuiet(nowMs: number): void {
    const state = this.store.stepUp.getOobLockState();
    if (state.lockedUntil !== null) {
      const lockedUntilMs = Date.parse(state.lockedUntil);
      if (lockedUntilMs > nowMs) {
        return;
      }
      if (nowMs - lockedUntilMs >= STEPUP_FACTOR_LOCKOUT_DECAY_MS) {
        this.resetOobFailures();
      }
      return;
    }
    if (state.failedAttempts > 0 && state.lastFailedAt !== null) {
      const lastFailedAtMs = Date.parse(state.lastFailedAt);
      if (nowMs - lastFailedAtMs >= STEPUP_FACTOR_LOCKOUT_DECAY_MS) {
        this.resetOobFailures();
      }
    }
  }

  private assertOobNotLocked(
    nowMs: number,
    context?: {
      readonly challengeId?: string;
      readonly operation?: string;
      readonly stage?: 'create_challenge' | 'verify';
    },
  ): void {
    this.decayOobFailuresIfQuiet(nowMs);
    const state = this.store.stepUp.getOobLockState();
    if (state.lockedUntil !== null) {
      const lockedUntilMs = Date.parse(state.lockedUntil);
      if (lockedUntilMs > nowMs) {
        const lockedUntil = state.lockedUntil;
        this.store.audit.append({
          severity: 'warn',
          eventType: 'stepup_oob_locked',
          actorType: 'owner',
          actorId: 'owner',
          metadata: {
            mode: 'oob_self_chat',
            failedAttempts: state.failedAttempts,
            lockedUntil,
            ...(context?.challengeId !== undefined ? { challengeId: context.challengeId } : {}),
            ...(context?.operation !== undefined ? { operation: context.operation } : {}),
            ...(context?.stage !== undefined ? { stage: context.stage } : {}),
          },
        });
        throw new GatewayError(
          'ERR_RATE_LIMITED',
          'Self-chat OOB step-up verification is temporarily locked due to repeated failed attempts',
          { mode: 'oob_self_chat', lockedUntil },
        );
      }
    }
  }

  private recordOobFailure(
    nowMs: number,
  ): { readonly failedAttempts: number; readonly lockedUntil: string | null } {
    this.decayOobFailuresIfQuiet(nowMs);
    return this.store.stepUp.recordOobFailure(nowMs);
  }

  private resetOobFailures(): void {
    this.store.stepUp.resetOobLock();
  }

  private auditOobVerificationFailure(input: {
    readonly challengeId: string;
    readonly factor: StepUpFactorRecord;
    readonly operation: string;
    readonly expectedOpHash: string;
    readonly oobFailedAttempts: number;
    readonly oobLockedUntil: string | null;
    readonly nowMs: number;
  }): void {
    const isActiveLockout =
      input.oobFailedAttempts >= STEPUP_FACTOR_LOCKOUT_THRESHOLD &&
      input.oobLockedUntil !== null &&
      Date.parse(input.oobLockedUntil) > input.nowMs;

    this.store.audit.append({
      severity: isActiveLockout ? 'high' : 'warn',
      eventType: 'stepup_verification_failed',
      actorType: 'owner',
      actorId: 'owner',
      payloadHash: input.expectedOpHash,
      metadata: {
        challengeId: input.challengeId,
        factorId: input.factor.id,
        factorType: input.factor.factorType,
        mode: 'oob_self_chat',
        operation: input.operation,
        oobFailedAttempts: input.oobFailedAttempts,
        oobLockedUntil: input.oobLockedUntil,
      },
    });

    if (isActiveLockout) {
      void this.sendBestEffortSelfChatNotice(
        `[wa-mcp-gateway security] Repeated OOB self-chat step-up verification failures (${input.oobFailedAttempts}) for operation=${input.operation}. oobLockedUntil=${input.oobLockedUntil}`,
      );
    }
  }

  private assertFactorNotLocked(
    factor: StepUpFactorRecord,
    nowMs: number,
    context?: {
      readonly challengeId?: string;
      readonly operation?: string;
      readonly stage?: 'create_challenge' | 'assert' | 'verify';
    },
  ): void {
    // R4-A: Passkey factors are never subject to factor-level lockout.
    if (factor.factorType === 'passkey') {
      return;
    }
    if (factor.lockedUntil !== null) {
      const lockedUntilMs = Date.parse(factor.lockedUntil);
      if (Number.isFinite(lockedUntilMs)) {
        if (lockedUntilMs > nowMs) {
          this.auditFactorLocked(factor, context);
          throw new GatewayError(
            'ERR_RATE_LIMITED',
            'Step-up factor is temporarily locked due to repeated failed attempts',
            { factorId: factor.id, lockedUntil: factor.lockedUntil },
          );
        }
        if (nowMs - lockedUntilMs >= STEPUP_FACTOR_LOCKOUT_DECAY_MS) {
          this.store.stepUp.decayFactorLockIfExpired(factor.id, nowMs);
        }
      }
      return;
    }
    // R4-A: Also decay below-threshold failure counts (1..4 typos) after the 1h quiet window.
    if (factor.failedAttempts > 0) {
      this.store.stepUp.decayFactorLockIfExpired(factor.id, nowMs);
    }
  }

  private auditFactorLocked(
    factor: StepUpFactorRecord,
    context?: {
      readonly challengeId?: string;
      readonly operation?: string;
      readonly stage?: 'create_challenge' | 'assert' | 'verify';
    },
  ): void {
    const lockState = this.store.stepUp.getFactorLockState(factor.id);
    this.store.audit.append({
      severity: 'warn',
      eventType: 'stepup_factor_locked',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        factorId: factor.id,
        factorType: factor.factorType,
        failedAttempts: lockState?.failedAttempts ?? factor.failedAttempts,
        lockedUntil: lockState?.lockedUntil ?? factor.lockedUntil,
        ...(context?.challengeId !== undefined ? { challengeId: context.challengeId } : {}),
        ...(context?.operation !== undefined ? { operation: context.operation } : {}),
        ...(context?.stage !== undefined ? { stage: context.stage } : {}),
      },
    });
  }

  private consumeFactorChallengeRateLimit(
    factorId: string,
    nowMs: number,
    operation: string,
  ): void {
    const cutoff = nowMs - this.factorChallengeRateLimitWindowMs;
    let timestamps = this.factorChallengeTimestamps.get(factorId);
    if (timestamps === undefined) {
      timestamps = [];
      this.factorChallengeTimestamps.set(factorId, timestamps);
    }
    while (timestamps.length > 0 && (timestamps[0] ?? 0) <= cutoff) {
      timestamps.shift();
    }
    if (timestamps.length >= this.factorChallengeRateLimitMax) {
      this.store.audit.append({
        severity: 'warn',
        eventType: 'stepup_challenge_rate_limited',
        actorType: 'owner',
        actorId: 'owner',
        metadata: {
          factorId,
          mode: 'factor',
          operation,
          limit: this.factorChallengeRateLimitMax,
          windowMs: this.factorChallengeRateLimitWindowMs,
        },
      });
      throw new GatewayError(
        'ERR_RATE_LIMITED',
        `Factor step-up challenge rate limit exceeded (max ${this.factorChallengeRateLimitMax} per ${Math.round(this.factorChallengeRateLimitWindowMs / 60_000)} minutes)`,
        { factorId },
      );
    }
    timestamps.push(nowMs);
  }

  private consumeAutoApprovalRateLimit(principalId: string, nowMs: number): void {
    const cutoff = nowMs - AUTO_APPROVAL_RATE_LIMIT_WINDOW_MS;
    const timestamps = (this.autoApprovalTimestamps.get(principalId) ?? []).filter(
      (t) => t > cutoff,
    );
    if (timestamps.length >= AUTO_APPROVAL_RATE_LIMIT_MAX) {
      this.autoApprovalTimestamps.set(principalId, timestamps);
      throw new GatewayError('ERR_RATE_LIMITED', 'Automatic approval link rate limit exceeded', {
        limit: AUTO_APPROVAL_RATE_LIMIT_MAX,
        windowMs: AUTO_APPROVAL_RATE_LIMIT_WINDOW_MS,
      });
    }
    timestamps.push(nowMs);
    this.autoApprovalTimestamps.set(principalId, timestamps);
  }

  private recordChallengeAttemptWithAudit(input: {
    readonly challengeId: string;
    readonly factor: StepUpFactorRecord;
    readonly operation: string;
    readonly expectedOpHash: string;
    readonly verified: boolean;
    readonly countFactorFailure?: boolean;
    readonly isOobChallenge?: boolean;
    readonly now?: Date;
    readonly onVerified?: () => void;
  }): StepUpChallengeRecord {
    const nowMs = (input.now ?? new Date()).getTime();
    try {
      return this.store.stepUp.recordChallengeAttempt({
        challengeId: input.challengeId,
        expectedOpHash: input.expectedOpHash,
        verified: input.verified,
        ...(input.countFactorFailure !== undefined
          ? { countFactorFailure: input.countFactorFailure }
          : {}),
        ...(input.now !== undefined ? { now: input.now } : {}),
        ...(input.onVerified !== undefined ? { onVerified: input.onVerified } : {}),
      });
    } catch (err) {
      if (isGatewayError(err) && err.code === 'ERR_RATE_LIMITED') {
        this.auditFactorLocked(input.factor, {
          challengeId: input.challengeId,
          operation: input.operation,
          stage: 'verify',
        });
      } else if (isChallengeExpiredError(err)) {
        this.auditChallengeExpired({
          challengeId: input.challengeId,
          factor: input.factor,
          operation: input.operation,
          expectedOpHash: input.expectedOpHash,
        });
      } else if (isGatewayError(err) && err.code === 'ERR_STEP_UP_INVALID') {
        if (input.isOobChallenge && isVerificationFailureError(err)) {
          const oobState = this.recordOobFailure(nowMs);
          this.auditOobVerificationFailure({
            challengeId: input.challengeId,
            factor: input.factor,
            operation: input.operation,
            expectedOpHash: input.expectedOpHash,
            oobFailedAttempts: oobState.failedAttempts,
            oobLockedUntil: oobState.lockedUntil,
            nowMs,
          });
        } else {
          this.auditVerificationFailure({
            challengeId: input.challengeId,
            factor: input.factor,
            operation: input.operation,
            expectedOpHash: input.expectedOpHash,
            countedFactorFailure: input.countFactorFailure !== false,
            nowMs,
          });
        }
      }
      throw err;
    }
  }

  private auditChallengeExpired(input: {
    readonly challengeId: string;
    readonly factor: StepUpFactorRecord;
    readonly operation: string;
    readonly expectedOpHash: string;
  }): void {
    this.store.audit.append({
      severity: 'info',
      eventType: 'stepup_challenge_expired',
      actorType: 'owner',
      actorId: 'owner',
      payloadHash: input.expectedOpHash,
      metadata: {
        challengeId: input.challengeId,
        factorId: input.factor.id,
        factorType: input.factor.factorType,
        operation: input.operation,
      },
    });
  }

  private auditVerificationFailure(input: {
    readonly challengeId: string;
    readonly factor: StepUpFactorRecord;
    readonly operation: string;
    readonly expectedOpHash: string;
    readonly countedFactorFailure?: boolean;
    readonly nowMs?: number;
  }): void {
    const lockState = this.store.stepUp.getFactorLockState(input.factor.id);
    const failedAttempts = lockState?.failedAttempts ?? input.factor.failedAttempts;
    const lockedUntil = lockState?.lockedUntil ?? input.factor.lockedUntil;
    const nowMs = input.nowMs ?? Date.now();
    const isActiveLockout =
      input.countedFactorFailure !== false &&
      failedAttempts >= STEPUP_FACTOR_LOCKOUT_THRESHOLD &&
      lockedUntil !== null &&
      Date.parse(lockedUntil) > nowMs;

    this.store.audit.append({
      severity: isActiveLockout ? 'high' : 'warn',
      eventType: 'stepup_verification_failed',
      actorType: 'owner',
      actorId: 'owner',
      payloadHash: input.expectedOpHash,
      metadata: {
        challengeId: input.challengeId,
        factorId: input.factor.id,
        factorType: input.factor.factorType,
        operation: input.operation,
        failedAttempts,
        lockedUntil,
      },
    });

    if (isActiveLockout) {
      const lockSuffix = ` lockedUntil=${lockedUntil}`;
      void this.sendBestEffortSelfChatNotice(
        `[wa-mcp-gateway security] Repeated step-up verification failures (${failedAttempts}) on factor type=${input.factor.factorType} id=${input.factor.id} operation=${input.operation}.${lockSuffix}`,
      );
    }
  }

  private consumeOobChallengeRateLimit(
    nowMs: number,
    factorId: string,
    operation: string,
  ): void {
    const cutoff = nowMs - OOB_CHALLENGE_RATE_LIMIT_WINDOW_MS;
    while (
      this.oobChallengeTimestamps.length > 0 &&
      (this.oobChallengeTimestamps[0] ?? 0) <= cutoff
    ) {
      this.oobChallengeTimestamps.shift();
    }
    if (this.oobChallengeTimestamps.length >= OOB_CHALLENGE_RATE_LIMIT_MAX) {
      this.store.audit.append({
        severity: 'warn',
        eventType: 'stepup_challenge_rate_limited',
        actorType: 'owner',
        actorId: 'owner',
        metadata: {
          factorId,
          mode: 'oob_self_chat',
          operation,
          limit: OOB_CHALLENGE_RATE_LIMIT_MAX,
          windowMs: OOB_CHALLENGE_RATE_LIMIT_WINDOW_MS,
        },
      });
      throw new GatewayError(
        'ERR_RATE_LIMITED',
        `Self-chat OOB step-up challenge rate limit exceeded (max ${OOB_CHALLENGE_RATE_LIMIT_MAX} per 10 minutes)`,
      );
    }
    this.oobChallengeTimestamps.push(nowMs);
  }

  private resolveActiveFactor(factorId?: string): StepUpFactorRecord {
    if (factorId !== undefined) {
      const factor = this.store.stepUp.getFactorById(factorId);
      if (!factor?.active || factor.revokedAt !== null) {
        throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'Requested step-up factor is not active');
      }
      return factor;
    }
    const active = this.store.stepUp.listActiveFactors();
    const passkey = active.find((f) => f.factorType === 'passkey');
    if (passkey !== undefined) {
      return passkey;
    }
    const first = active[0];
    if (first === undefined) {
      throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
    }
    return first;
  }

  private resolveOobSelfChatAccount(accountId?: string): Account {
    if (accountId !== undefined) {
      const account = this.store.accounts.getById(accountId);
      if (account === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
      }
      return account;
    }

    const accounts = this.store.accounts.list();
    const linked = accounts.find(
      (a) =>
        a.slotId !== null &&
        this.slotRpc.isSlotOnline(a.slotId) &&
        (a.pnJid !== null || a.lidJid !== null),
    );
    if (linked === undefined) {
      throw new GatewayError(
        'ERR_ACCOUNT_NOT_LINKED',
        'No online linked account with self PN/LID identity is available for self-chat OOB step-up',
      );
    }
    return linked;
  }

  private async sendBestEffortSelfChatNotice(text: string): Promise<void> {
    try {
      const accounts = this.store.accounts.list();
      const linked = accounts.find(
        (a) =>
          a.slotId !== null &&
          this.slotRpc.isSlotOnline(a.slotId) &&
          (a.pnJid !== null || a.lidJid !== null),
      );
      if (!linked?.slotId) {
        return;
      }
      const selfJid = linked.pnJid ?? linked.lidJid;
      if (selfJid === null) {
        return;
      }
      await this.slotRpc.sendText(linked.slotId, {
        outboxId: `oob_notice_${randomBytes(8).toString('hex')}`,
        messageId: generateBaileysMessageId(),
        recipientJid: selfJid,
        text,
      });
    } catch (err) {
      this.logger.warn(
        { err: err instanceof Error ? err.message : 'unknown' },
        'Best-effort OOB self-chat security notice failed',
      );
    }
  }
}
