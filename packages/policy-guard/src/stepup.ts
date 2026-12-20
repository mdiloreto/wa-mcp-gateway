import {
  BATCH_STEP_UP_ALLOWED_OPS,
  GatewayError,
  MAX_BATCH_STEP_UP_OPS,
  PERMISSION_TIER_RANK,
  PermissionTierSchema,
  SHA256_HEX_REGEX,
  canonicalJson,
  resolvePermissionTierRank,
  type BatchStepUpOperation,
  type StepUpAcr,
  type StepUpFactorType,
  type WebAuthnAssertion,
  type WebAuthnCoseAlgorithm,
} from '@wa-mcp-gateway/core-contracts';
import {
  createHash,
  randomBytes,
  randomUUID,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto';
import {
  DEFAULT_TOTP_DIGITS,
  DEFAULT_TOTP_PERIOD_SECONDS,
  DEFAULT_TOTP_WINDOW,
  buildTotpUri,
  generateTotpSecret,
  verifyTotpCode,
} from './totp.js';
import {
  computeWebAuthnPopChallenge,
  computeWebAuthnStepUpChallenge,
  parseAndValidatePasskeySpki,
  validatePasskeyRpId,
  verifyWebAuthnAssertion,
} from './webauthn.js';

export type { StepUpAcr, StepUpFactorType };

export const STEP_UP_MAX_ATTEMPTS = 5;
export const STEP_UP_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const DEFAULT_MIN_PASSPHRASE_LENGTH = 12;

export const DEFAULT_SCRYPT_PARAMS = Object.freeze({
  N: 16384,
  r: 8,
  p: 1,
  keyLength: 32,
});

/**
 * Full set of sensitive Owner Plane operations gated by operation-bound step-up confirmation.
 */
export const STEP_UP_GATED_OPS = [
  'mandate:create',
  'mandate:renew',
  'policy:set',
  'token:issue',
  'outbox:approve',
  'account:link',
  'alias:add',
  'alias:update',
  'alias:remove',
  'account:unlink',
  'media:stage',
  'backup:create',
  'outbox:resolve',
  'stepup:enroll',
  'group:create',
  'account:update',
  'blacklist:remove',
  'blacklist:purge',
  'elevation:grant',
  'stepup:batch',
  'stepup:revoke',
  'token:update_tier',
  'account:identity',
  'chat:backfill',
  'chat:backfill-all',
  'token:update_ceiling',
] as const;

export type StepUpGatedOp = (typeof STEP_UP_GATED_OPS)[number];

export type StepUpChallengeMode = 'factor' | 'oob_self_chat';
export type StepUpVerificationMethod = 'webauthn' | 'totp' | 'passphrase' | 'oob_self_chat';

export function isStepUpGatedOp(op: string): op is StepUpGatedOp {
  return (STEP_UP_GATED_OPS as readonly string[]).includes(op);
}

export function assertStepUpGatedOp(op: string): asserts op is StepUpGatedOp {
  if (!isStepUpGatedOp(op)) {
    throw new GatewayError('ERR_VALIDATION', `Unknown step-up gated operation '${op}'`);
  }
}

/**
 * Computes the RFC 8785 operation-bound confirmation digest with newline domain separator (R8):
 * `opHash = sha256(op + "\n" + canonicalJson(params))`.
 */
export function computeStepUpOpHash(op: string, params: unknown): string {
  const canonicalParams = canonicalJson(params);
  return createHash('sha256').update(`${op}\n${canonicalParams}`, 'utf8').digest('hex');
}

const ENROLL_PASSPHRASE_SALT_HEX_REGEX = /^[0-9a-f]{32,128}$/;

export interface EnrollPassphraseCommitment {
  readonly saltHex: string;
  readonly commitmentHex: string;
}

/**
 * Computes a scrypt-salted commitment (`N=16384, r=8, p=1`, >=16-byte salt -> 32-byte key)
 * for a passphrase being enrolled via `stepup:enroll` so offline cracking has the exact same
 * scrypt work factor as the stored passphrase factor without persisting plaintext passphrase
 * material in challenge records (R3-3).
 */
export function createEnrollPassphraseCommitment(
  passphrase: string,
  saltHex?: string,
): EnrollPassphraseCommitment {
  if (saltHex !== undefined) {
    const normalizedSalt = saltHex.trim().toLowerCase();
    if (
      normalizedSalt.length % 2 !== 0 ||
      !ENROLL_PASSPHRASE_SALT_HEX_REGEX.test(normalizedSalt)
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'passphraseSaltHex must be an even-length hex string of 16 to 64 bytes',
        { field: 'passphraseSaltHex' },
      );
    }
    const derived = derivePassphraseKey(passphrase, {
      saltHex: normalizedSalt,
      minLength: 1,
    });
    return {
      saltHex: derived.saltHex,
      commitmentHex: derived.derivedKeyHex,
    };
  }
  const derived = derivePassphraseKey(passphrase, { minLength: 1 });
  return {
    saltHex: derived.saltHex,
    commitmentHex: derived.derivedKeyHex,
  };
}

/**
 * Verifies a plaintext passphrase against a scrypt-salted enrollment commitment in constant time (R3-3).
 */
export function verifyEnrollPassphraseCommitment(
  passphrase: string,
  saltHex: string,
  commitmentHex: string,
): boolean {
  const normalizedSalt = saltHex.trim().toLowerCase();
  const normalizedCommitment = commitmentHex.trim().toLowerCase();
  if (
    passphrase.length === 0 ||
    normalizedSalt.length % 2 !== 0 ||
    !ENROLL_PASSPHRASE_SALT_HEX_REGEX.test(normalizedSalt) ||
    !SHA256_HEX_REGEX.test(normalizedCommitment)
  ) {
    return false;
  }
  const computed = createEnrollPassphraseCommitment(passphrase, normalizedSalt);
  return timingSafeSha256HexEqual(computed.commitmentHex, normalizedCommitment);
}

export interface PasskeyEnrollCanonicalParamsInput {
  readonly label: string;
  readonly deactivateExisting: boolean;
  readonly credentialId: string;
  readonly rpId: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiSha256: string;
}

export interface PasskeyEnrollCanonicalParams {
  readonly factorType: 'passkey';
  readonly label: string;
  readonly deactivateExisting: boolean;
  readonly credentialId: string;
  readonly rpId: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiSha256: string;
}

/**
 * Produces the canonical key-bound parameter object for `stepup:enroll` when enrolling
 * a passkey factor (C3), binding the credential ID, RP ID, algorithm, and SPKI SHA-256
 * digest directly into `opHash`.
 */
export function computePasskeyEnrollCanonicalParams(
  input: PasskeyEnrollCanonicalParamsInput,
): PasskeyEnrollCanonicalParams {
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
  const normalizedRpId = validatePasskeyRpId(input.rpId);
  const normalizedSha = input.publicKeySpkiSha256.toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalizedSha)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'publicKeySpkiSha256 must be a 64-character SHA-256 hex digest',
      { field: 'publicKeySpkiSha256' },
    );
  }
  return {
    factorType: 'passkey',
    label: input.label,
    deactivateExisting: input.deactivateExisting,
    credentialId: input.credentialId,
    rpId: normalizedRpId,
    coseAlgorithm: input.coseAlgorithm,
    publicKeySpkiSha256: normalizedSha,
  };
}

/**
 * Derives `StepUpAcr` strictly from the verification method actually executed (H1):
 * - Verified WebAuthn assertion with `UP=1 && UV=1` -> `'phishing_resistant'` (ACR-3).
 * - TOTP, passphrase, OOB self-chat, or WebAuthn without both `UP` and `UV` -> `'mfa'` (ACR-2).
 */
export function deriveStepUpAcr(
  method: StepUpVerificationMethod,
  webAuthnVerified?: { readonly up: boolean; readonly uv: boolean },
): StepUpAcr {
  if (method === 'webauthn') {
    if (webAuthnVerified !== undefined && (!webAuthnVerified.up || !webAuthnVerified.uv)) {
      return 'mfa';
    }
    return 'phishing_resistant';
  }
  return 'mfa';
}

export interface AssertStepUpAssuranceInput {
  readonly hasActivePasskey: boolean;
  readonly achievedAcr: StepUpAcr;
  readonly allowAcrFallback?: boolean;
}

/**
 * Enforces the uniform ACR-3 assurance rule (H2/H3/H8):
 * Once at least one active passkey factor is enrolled, every step-up-gated operation
 * requires `'phishing_resistant'` assurance unless startup-only `allowAcrFallback` is enabled.
 */
export function assertStepUpAssuranceSatisfied(input: AssertStepUpAssuranceInput): void {
  if (
    input.hasActivePasskey &&
    input.allowAcrFallback !== true &&
    input.achievedAcr !== 'phishing_resistant'
  ) {
    throw new GatewayError(
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
      'Active passkey is enrolled; step-up requires phishing-resistant (ACR-3) confirmation',
    );
  }
}

export interface ResolvedMandateRenewalContext {
  readonly previousApprovalMode: 'required' | 'auto';
  readonly previousAliasIds: readonly string[];
  readonly previousTokenIds: readonly string[];
  readonly previousActions?: readonly string[];
  readonly previousBudgetTotal?: number;
  readonly previousHadRateLimit?: boolean;
  readonly previousRateLimit?: { readonly count: number; readonly periodSeconds: number } | null;
}

export interface AssertBatchAllowedForAcrOptions {
  /**
   * Optional map keyed by operation index (`String(index)`) or `previousMandateId`
   * providing the previous mandate's stored attributes so MFA batches reject effective widening.
   */
  readonly resolvedMandateRenewals?: Readonly<Record<string, ResolvedMandateRenewalContext>>;
}

/**
 * Validates batch size, allowed operation types, and strict TOTP-only (`achievedAcr === 'mfa'`)
 * batch safety constraints (R11).
 */
export function assertBatchAllowedForAcr(
  operations: readonly BatchStepUpOperation[],
  achievedAcr: StepUpAcr,
  options?: AssertBatchAllowedForAcrOptions,
): void {
  if (operations.length < 1 || operations.length > MAX_BATCH_STEP_UP_OPS) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Batch must contain between 1 and ${MAX_BATCH_STEP_UP_OPS} operations`,
      { field: 'operations', min: 1, max: MAX_BATCH_STEP_UP_OPS },
    );
  }

  for (let i = 0; i < operations.length; i += 1) {
    const entry = operations[i];
    if (entry === undefined) {
      throw new GatewayError('ERR_VALIDATION', `Invalid batch operation at index ${i}`);
    }
    if (!(BATCH_STEP_UP_ALLOWED_OPS as readonly string[]).includes(entry.op)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Operation '${entry.op}' is not permitted inside stepup:batch`,
        { field: 'operations', index: i, op: entry.op },
      );
    }

    if (achievedAcr !== 'mfa') {
      continue;
    }

    const params = entry.params;
    switch (entry.op) {
      case 'elevation:grant': {
        throw new GatewayError(
          'ERR_STEP_UP_ASSURANCE_TOO_LOW',
          'elevation:grant inside stepup:batch requires phishing-resistant (ACR-3) step-up',
          { index: i, op: entry.op },
        );
      }
      case 'outbox:send': {
        throw new GatewayError(
          'ERR_STEP_UP_ASSURANCE_TOO_LOW',
          'outbox:send inside stepup:batch requires phishing-resistant (ACR-3) step-up',
          { index: i, op: entry.op },
        );
      }
      case 'token:issue': {
        const rawTier = params.permissionTier;
        if (rawTier === undefined || rawTier === null) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'token:issue without an explicit L0/L1/L2 permissionTier inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        const parsedTier = PermissionTierSchema.safeParse(rawTier);
        if (!parsedTier.success) {
          throw new GatewayError('ERR_VALIDATION', 'Invalid permissionTier in batch token:issue', {
            index: i,
            op: entry.op,
          });
        }
        if (resolvePermissionTierRank(parsedTier.data) >= PERMISSION_TIER_RANK.L3) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            `token:issue with permissionTier '${parsedTier.data}' inside stepup:batch requires phishing-resistant (ACR-3) step-up`,
            { index: i, op: entry.op, permissionTier: parsedTier.data },
          );
        }
        break;
      }
      case 'policy:set': {
        if (params.approvalDefault === 'auto') {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            "policy:set with approvalDefault 'auto' inside stepup:batch requires phishing-resistant (ACR-3) step-up",
            { index: i, op: entry.op },
          );
        }
        const profiles = params.profiles;
        if (Array.isArray(profiles) && profiles.some((profile) => profile !== 'read-only')) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'policy:set leaving read-only inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        break;
      }
      case 'mandate:create': {
        if (params.approvalMode === 'auto') {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            `mandate:create with approvalMode 'auto' inside stepup:batch requires phishing-resistant (ACR-3) step-up`,
            { index: i, op: entry.op },
          );
        }
        if (
          params.allowMultiAliasPersonal === true ||
          params.allowUnthrottledPersonal === true
        ) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'mandate:create with personal guardrail overrides inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        break;
      }
      case 'mandate:renew': {
        if (params.approvalMode !== 'required') {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            "mandate:renew inside stepup:batch under MFA requires explicit approvalMode 'required'",
            { index: i, op: entry.op },
          );
        }
        if (params.clearRateLimit === true) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'mandate:renew with clearRateLimit=true inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        if (
          params.allowMultiAliasPersonal === true ||
          params.allowUnthrottledPersonal === true
        ) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'mandate:renew with personal guardrail overrides inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        const prevId =
          typeof params.previousMandateId === 'string' ? params.previousMandateId : undefined;
        const prevCtx =
          options?.resolvedMandateRenewals?.[String(i)] ??
          (prevId !== undefined ? options?.resolvedMandateRenewals?.[prevId] : undefined);
        if (prevCtx !== undefined) {
          if (
            Array.isArray(params.aliasIds) &&
            params.aliasIds.some((id) => !prevCtx.previousAliasIds.includes(String(id)))
          ) {
            throw new GatewayError(
              'ERR_STEP_UP_ASSURANCE_TOO_LOW',
              'mandate:renew widening aliasIds inside stepup:batch requires phishing-resistant (ACR-3) step-up',
              { index: i, op: entry.op },
            );
          }
          if (
            Array.isArray(params.tokenIds) &&
            params.tokenIds.some((id) => !prevCtx.previousTokenIds.includes(String(id)))
          ) {
            throw new GatewayError(
              'ERR_STEP_UP_ASSURANCE_TOO_LOW',
              'mandate:renew widening tokenIds inside stepup:batch requires phishing-resistant (ACR-3) step-up',
              { index: i, op: entry.op },
            );
          }
          const prevActions = prevCtx.previousActions;
          if (
            prevActions !== undefined &&
            Array.isArray(params.actions) &&
            params.actions.some((a) => !prevActions.includes(String(a)))
          ) {
            throw new GatewayError(
              'ERR_STEP_UP_ASSURANCE_TOO_LOW',
              'mandate:renew widening actions inside stepup:batch requires phishing-resistant (ACR-3) step-up',
              { index: i, op: entry.op },
            );
          }
          if (
            prevCtx.previousBudgetTotal !== undefined &&
            typeof params.budgetTotal === 'number' &&
            params.budgetTotal > prevCtx.previousBudgetTotal
          ) {
            throw new GatewayError(
              'ERR_STEP_UP_ASSURANCE_TOO_LOW',
              'mandate:renew increasing budgetTotal inside stepup:batch requires phishing-resistant (ACR-3) step-up',
              { index: i, op: entry.op },
            );
          }
          const prevRateLimit = prevCtx.previousRateLimit ?? null;
          const hadPrevRateLimit = prevCtx.previousHadRateLimit === true || prevRateLimit !== null;
          if (hadPrevRateLimit && params.rateLimit === null) {
            throw new GatewayError(
              'ERR_STEP_UP_ASSURANCE_TOO_LOW',
              'mandate:renew clearing rateLimit inside stepup:batch requires phishing-resistant (ACR-3) step-up',
              { index: i, op: entry.op },
            );
          }
          if (
            prevRateLimit !== null &&
            typeof params.rateLimit === 'object' &&
            params.rateLimit !== null
          ) {
            const nextRate = params.rateLimit as { count?: unknown; periodSeconds?: unknown };
            if (
              typeof nextRate.count === 'number' &&
              typeof nextRate.periodSeconds === 'number' &&
              nextRate.periodSeconds > 0 &&
              prevRateLimit.periodSeconds > 0
            ) {
              const loosened =
                nextRate.count * prevRateLimit.periodSeconds >
                  prevRateLimit.count * nextRate.periodSeconds ||
                (nextRate.count > prevRateLimit.count &&
                  nextRate.periodSeconds <= prevRateLimit.periodSeconds);
              if (loosened) {
                throw new GatewayError(
                  'ERR_STEP_UP_ASSURANCE_TOO_LOW',
                  'mandate:renew loosening rateLimit inside stepup:batch requires phishing-resistant (ACR-3) step-up',
                  { index: i, op: entry.op },
                );
              }
            }
          }
        }
        break;
      }
      case 'alias:add': {
        if (params.allowlisted === true) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'alias:add with allowlisted=true inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        break;
      }
      case 'alias:update': {
        if (
          params.jid !== undefined ||
          params.altJids !== undefined ||
          params.allowlisted !== undefined
        ) {
          throw new GatewayError(
            'ERR_STEP_UP_ASSURANCE_TOO_LOW',
            'alias:update modifying jid, altJids, or allowlisted inside stepup:batch requires phishing-resistant (ACR-3) step-up',
            { index: i, op: entry.op },
          );
        }
        break;
      }
      default:
        break;
    }
  }
}

function timingSafeSha256HexEqual(a: string, b: string): boolean {
  const normA = a.toLowerCase();
  const normB = b.toLowerCase();
  if (!SHA256_HEX_REGEX.test(normA) || !SHA256_HEX_REGEX.test(normB)) {
    return false;
  }
  const bufA = Buffer.from(normA, 'hex');
  const bufB = Buffer.from(normB, 'hex');
  return bufA.byteLength === bufB.byteLength && timingSafeEqual(bufA, bufB);
}

// ============================================================================
// One-Time Bootstrap Secret (`wa-owner init`)
// ============================================================================

export interface GeneratedBootstrapSecret {
  readonly plaintextSecret: string;
  readonly secretHash: string;
}

export function hashBootstrapSecret(plaintextSecret: string): string {
  return createHash('sha256').update(plaintextSecret, 'utf8').digest('hex');
}

export function generateBootstrapSecret(): GeneratedBootstrapSecret {
  const plaintextSecret = randomBytes(32).toString('hex');
  return {
    plaintextSecret,
    secretHash: hashBootstrapSecret(plaintextSecret),
  };
}

export function verifyBootstrapSecretHash(
  presentedSecret: string,
  expectedSecretHash: string,
): boolean {
  if (presentedSecret.length === 0) {
    return false;
  }
  return timingSafeSha256HexEqual(hashBootstrapSecret(presentedSecret), expectedSecretHash);
}

// ============================================================================
// In-Memory Passphrase-Derived Key (`scryptSync` + `timingSafeEqual`)
// ============================================================================

export interface ScryptParams {
  readonly N: number;
  readonly r: number;
  readonly p: number;
  readonly keyLength: number;
}

export interface PassphraseKeyMaterial {
  readonly saltHex: string;
  readonly derivedKeyHex: string;
  readonly params: ScryptParams;
}

export function derivePassphraseKey(
  passphrase: string,
  options?: {
    readonly saltHex?: string;
    readonly params?: Partial<ScryptParams>;
    readonly minLength?: number;
  },
): PassphraseKeyMaterial {
  const minLength = options?.minLength ?? DEFAULT_MIN_PASSPHRASE_LENGTH;
  if (passphrase.length < minLength) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Passphrase must be at least ${minLength} characters long`,
    );
  }

  const N = options?.params?.N ?? DEFAULT_SCRYPT_PARAMS.N;
  const r = options?.params?.r ?? DEFAULT_SCRYPT_PARAMS.r;
  const p = options?.params?.p ?? DEFAULT_SCRYPT_PARAMS.p;
  const keyLength = options?.params?.keyLength ?? DEFAULT_SCRYPT_PARAMS.keyLength;

  const saltBuf =
    options?.saltHex !== undefined
      ? Buffer.from(options.saltHex, 'hex')
      : randomBytes(16);

  if (saltBuf.byteLength < 16) {
    throw new GatewayError('ERR_VALIDATION', 'Passphrase salt must be at least 16 bytes');
  }

  const maxmem = Math.max(64 * 1024 * 1024, 128 * N * r * 2);
  const derived = scryptSync(passphrase, saltBuf, keyLength, { N, r, p, maxmem });

  return {
    saltHex: saltBuf.toString('hex'),
    derivedKeyHex: derived.toString('hex'),
    params: { N, r, p, keyLength },
  };
}

export function verifyPassphrase(
  presentedPassphrase: string,
  expected: PassphraseKeyMaterial,
): boolean {
  if (presentedPassphrase.length === 0) {
    return false;
  }
  const saltBuf = Buffer.from(expected.saltHex, 'hex');
  const expectedBuf = Buffer.from(expected.derivedKeyHex, 'hex');
  const { N, r, p, keyLength } = expected.params;
  if (saltBuf.byteLength < 16 || expectedBuf.byteLength !== keyLength) {
    return false;
  }
  const maxmem = Math.max(64 * 1024 * 1024, 128 * N * r * 2);
  const derived = scryptSync(presentedPassphrase, saltBuf, keyLength, { N, r, p, maxmem });
  return derived.byteLength === expectedBuf.byteLength && timingSafeEqual(derived, expectedBuf);
}

// ============================================================================
// Self-Chat Out-of-Band (OOB) Step-Up Code Helpers (Wired by Broker in Task 6.4)
// ============================================================================

const OOB_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 unambiguous chars (5 bits/char)
const OOB_CODE_CHARS = 8; // 40 bits of entropy, formatted as XXXX-XXXX

export interface GeneratedOobStepUpCode {
  /**
   * Plaintext one-time code delivered strictly out-of-band (e.g. WhatsApp self-chat),
   * never logged or persisted in SQLite.
   */
  readonly plaintextCode: string;
  /**
   * SHA-256 hex digest of normalized code bound to `opHash`.
   */
  readonly codeHash: string;
}

export function normalizeOobStepUpCode(code: string): string {
  return code.replace(/[\s-]+/g, '').toUpperCase();
}

export function hashOobStepUpCode(plaintextCode: string, opHash: string): string {
  const normalized = normalizeOobStepUpCode(plaintextCode);
  return createHash('sha256')
    .update(`oob:${opHash.toLowerCase()}:${normalized}`, 'utf8')
    .digest('hex');
}

export function generateOobStepUpCode(opHash: string): GeneratedOobStepUpCode {
  if (!SHA256_HEX_REGEX.test(opHash.toLowerCase())) {
    throw new GatewayError('ERR_VALIDATION', 'opHash must be a 64-character SHA-256 hex digest');
  }
  const bytes = randomBytes(OOB_CODE_CHARS);
  let raw = '';
  for (const b of bytes) {
    raw += OOB_ALPHABET[b & 0x1f] ?? 'A';
  }
  const plaintextCode = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
  return {
    plaintextCode,
    codeHash: hashOobStepUpCode(plaintextCode, opHash),
  };
}

export function verifyOobStepUpCode(
  presentedCode: string,
  opHash: string,
  expectedCodeHash: string,
): boolean {
  const normalized = normalizeOobStepUpCode(presentedCode);
  if (normalized.length === 0) {
    return false;
  }
  const computed = hashOobStepUpCode(normalized, opHash);
  return timingSafeSha256HexEqual(computed, expectedCodeHash);
}

export interface StepUpOobDeliveryPayload {
  readonly challengeId: string;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly plaintextCode: string;
  readonly expiresAt: string;
}

/**
 * Clean hook interface for `apps/broker` (Task 6.4) to deliver OOB confirmation
 * codes over WhatsApp self-chat without coupling `policy-guard` to transport.
 */
export interface StepUpOobDeliveryHook {
  deliverOobCode(payload: StepUpOobDeliveryPayload): Promise<void> | void;
}

// ============================================================================
// Step-Up Engine (Bootstrap, TOTP, Passphrase, Passkey WebAuthn, Op-Bound Challenges)
// ============================================================================

export interface StepUpPasskeyEnrollmentInput {
  readonly factorType: 'passkey';
  readonly label: string;
  readonly credentialId: string;
  readonly rpId: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiBase64: string;
  readonly popChallengeId: string;
  readonly popAssertion: WebAuthnAssertion;
  readonly allowedOrigins?: readonly string[];
  readonly transports?: readonly string[];
}

export interface StepUpPopChallengeView {
  readonly id: string;
  readonly nonce: string;
  readonly publicKeySpkiSha256: string;
  readonly rpId: string;
  readonly webAuthnChallenge: string;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
  readonly createdAt: string;
}

export type StepUpFactorEnrollmentInput =
  | {
      readonly factorType: 'totp';
      readonly label: string;
      readonly secretBase32?: string;
      readonly issuer?: string;
      readonly accountName?: string;
      readonly periodSeconds?: number;
      readonly digits?: number;
      readonly window?: number;
    }
  | {
      readonly factorType: 'passphrase';
      readonly label: string;
      readonly passphrase: string;
      readonly minLength?: number;
    };

export type StepUpAnyFactorEnrollmentInput =
  | StepUpFactorEnrollmentInput
  | StepUpPasskeyEnrollmentInput;

export interface StepUpFactorSummary {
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

export interface EnrolledFactorResult {
  readonly factor: StepUpFactorSummary;
  /**
   * Returned ONLY once when enrolling a new TOTP factor.
   */
  readonly totpProvisioning?: {
    readonly secretBase32: string;
    readonly otpauthUri: string;
  };
}

export interface StepUpChallengeView {
  readonly id: string;
  readonly factorId: string;
  readonly mode: StepUpChallengeMode;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly challengeNonce: string;
  readonly paramsJson: string;
  readonly webAuthnChallenge?: string;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
  readonly invalidatedAt: string | null;
  readonly createdAt: string;
}

export interface StepUpVerificationResult {
  readonly verified: true;
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: StepUpFactorType;
  readonly method: StepUpVerificationMethod;
  readonly acr: StepUpAcr;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly verifiedAt: string;
}

interface InternalTotpFactor {
  readonly id: string;
  readonly factorType: 'totp';
  readonly label: string;
  readonly secretBase32: string;
  readonly periodSeconds: number;
  readonly digits: number;
  readonly window: number;
  lastAcceptedStep: number | null;
  active: boolean;
  readonly createdAt: string;
  revokedAt: string | null;
}

interface InternalPassphraseFactor {
  readonly id: string;
  readonly factorType: 'passphrase';
  readonly label: string;
  readonly keyMaterial: PassphraseKeyMaterial;
  active: boolean;
  readonly createdAt: string;
  revokedAt: string | null;
}

interface InternalPasskeyFactor {
  readonly id: string;
  readonly factorType: 'passkey';
  readonly label: string;
  readonly credentialId: string;
  readonly rpId: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly transports: readonly string[];
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  active: boolean;
  readonly createdAt: string;
  revokedAt: string | null;
}

type InternalFactor = InternalTotpFactor | InternalPassphraseFactor | InternalPasskeyFactor;

interface InternalChallenge {
  readonly id: string;
  readonly factorId: string;
  readonly mode: StepUpChallengeMode;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly challengeNonce: string;
  readonly paramsJson: string;
  readonly webAuthnChallenge?: string;
  readonly codeHash: string | null;
  attempts: number;
  readonly maxAttempts: number;
  readonly expiresAt: string;
  readonly expiresAtMs: number;
  consumedAt: string | null;
  invalidatedAt: string | null;
  readonly createdAt: string;
}

interface InternalPopChallenge {
  readonly id: string;
  readonly nonce: string;
  readonly publicKeySpkiSha256: string;
  readonly rpId: string;
  readonly webAuthnChallenge: string;
  readonly expiresAt: string;
  readonly expiresAtMs: number;
  consumedAt: string | null;
  readonly createdAt: string;
}

function toFactorSummary(factor: InternalFactor): StepUpFactorSummary {
  if (factor.factorType === 'passkey') {
    return {
      id: factor.id,
      factorType: factor.factorType,
      label: factor.label,
      active: factor.active,
      createdAt: factor.createdAt,
      revokedAt: factor.revokedAt,
      credentialId: factor.credentialId,
      rpId: factor.rpId,
      coseAlgorithm: factor.coseAlgorithm,
      publicKeySpkiSha256: factor.publicKeySpkiSha256,
      signCount: factor.signCount,
      backupEligible: factor.backupEligible,
      backupState: factor.backupState,
      transports: [...factor.transports],
    };
  }
  return {
    id: factor.id,
    factorType: factor.factorType,
    label: factor.label,
    active: factor.active,
    createdAt: factor.createdAt,
    revokedAt: factor.revokedAt,
  };
}

function toChallengeView(challenge: InternalChallenge): StepUpChallengeView {
  return {
    id: challenge.id,
    factorId: challenge.factorId,
    mode: challenge.mode,
    operation: challenge.operation,
    opHash: challenge.opHash,
    challengeNonce: challenge.challengeNonce,
    paramsJson: challenge.paramsJson,
    ...(challenge.webAuthnChallenge !== undefined
      ? { webAuthnChallenge: challenge.webAuthnChallenge }
      : {}),
    attempts: challenge.attempts,
    maxAttempts: challenge.maxAttempts,
    expiresAt: challenge.expiresAt,
    consumedAt: challenge.consumedAt,
    invalidatedAt: challenge.invalidatedAt,
    createdAt: challenge.createdAt,
  };
}

function resolveNowDate(now?: Date | string): Date {
  if (now === undefined) {
    return new Date();
  }
  const date = now instanceof Date ? now : new Date(now);
  if (!Number.isFinite(date.getTime())) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid step-up timestamp');
  }
  return date;
}

export interface StepUpEngineOptions {
  readonly bootstrapSecretHash?: string;
  readonly maxAttempts?: number;
  readonly challengeTtlMs?: number;
  readonly oobDeliveryHook?: StepUpOobDeliveryHook;
  readonly allowAcrFallback?: boolean;
  readonly allowedOrigins?: readonly string[];
  readonly allowedRpIds?: readonly string[];
  readonly requireDeviceBoundPasskeys?: boolean;
}

/**
 * Pure in-memory Owner Step-Up verification engine enforcing:
 * - One-time bootstrap (`wa-owner init`) with `ERR_STEP_UP_NOT_ENROLLED` prior to init
 * - RFC 6238 TOTP (±1 30s window, step replay protection), scrypt passphrase-derived key,
 *   and pure `node:crypto` WebAuthn passkeys (`ACR-3` phishing-resistant)
 * - Operation-bound confirmation codes (`sha256(op + "\n" + RFC 8785 canonical params)`)
 * - Uniform ACR-3 enforcement once any active passkey is enrolled (unless startup fallback is set)
 * - Strict 5-attempt lockout, 5-minute TTL, and immediate cross-op invalidation
 * - Clean self-chat OOB step-up code generation, delivery hook, and verification
 */
export class StepUpEngine {
  private bootstrapSecretHash: string | null;
  private bootstrapConsumedAt: string | null = null;
  private readonly maxAttempts: number;
  private readonly challengeTtlMs: number;
  private readonly oobDeliveryHook?: StepUpOobDeliveryHook;
  private readonly allowAcrFallback: boolean;
  private readonly allowedOrigins?: readonly string[];
  private readonly allowedRpIds?: readonly string[];
  private readonly requireDeviceBoundPasskeys: boolean;
  private readonly factors = new Map<string, InternalFactor>();
  private readonly challenges = new Map<string, InternalChallenge>();
  private readonly popChallenges = new Map<string, InternalPopChallenge>();

  public constructor(options?: StepUpEngineOptions) {
    if (options?.bootstrapSecretHash !== undefined) {
      const normalized = options.bootstrapSecretHash.toLowerCase();
      if (!SHA256_HEX_REGEX.test(normalized)) {
        throw new GatewayError('ERR_VALIDATION', 'bootstrapSecretHash must be a SHA-256 hex digest');
      }
      this.bootstrapSecretHash = normalized;
    } else {
      this.bootstrapSecretHash = null;
    }
    this.maxAttempts = options?.maxAttempts ?? STEP_UP_MAX_ATTEMPTS;
    this.challengeTtlMs = options?.challengeTtlMs ?? STEP_UP_CHALLENGE_TTL_MS;
    if (options?.oobDeliveryHook !== undefined) {
      this.oobDeliveryHook = options.oobDeliveryHook;
    }
    this.allowAcrFallback = options?.allowAcrFallback ?? false;
    if (options?.allowedOrigins !== undefined) {
      this.allowedOrigins = [...options.allowedOrigins];
    }
    if (options?.allowedRpIds !== undefined) {
      this.allowedRpIds = [...options.allowedRpIds];
    }
    this.requireDeviceBoundPasskeys = options?.requireDeviceBoundPasskeys ?? false;
  }

  /**
   * Initializes a one-time bootstrap secret (written owner-only by broker on first startup).
   * Returns the plaintext secret once.
   */
  public initBootstrap(): GeneratedBootstrapSecret {
    if (this.bootstrapSecretHash !== null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Bootstrap secret has already been initialized');
    }
    const generated = generateBootstrapSecret();
    this.bootstrapSecretHash = generated.secretHash;
    return generated;
  }

  public isEnrolled(): boolean {
    for (const factor of this.factors.values()) {
      if (factor.active && factor.revokedAt === null) {
        return true;
      }
    }
    return false;
  }

  public hasActivePasskey(): boolean {
    for (const factor of this.factors.values()) {
      if (factor.active && factor.revokedAt === null && factor.factorType === 'passkey') {
        return true;
      }
    }
    return false;
  }

  /**
   * Enforces that at least one active step-up factor has been enrolled via `wa-owner init`.
   * Any gated operation prior to enrollment fails with `ERR_STEP_UP_NOT_ENROLLED`.
   */
  public assertEnrolled(): void {
    if (!this.isEnrolled()) {
      throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
    }
  }

  public listActiveFactors(): StepUpFactorSummary[] {
    return Array.from(this.factors.values())
      .filter((f) => f.active && f.revokedAt === null)
      .map(toFactorSummary);
  }

  public getChallenge(challengeId: string): StepUpChallengeView | null {
    const challenge = this.challenges.get(challengeId);
    return challenge === undefined ? null : toChallengeView(challenge);
  }

  /**
   * Issues a single-use Proof-of-Possession (PoP) challenge for passkey enrollment (C3/R12).
   * `StepUpEngine` never accepts caller-supplied `initialSignCount`/`backupEligible`/`backupState`;
   * those fields are derived strictly from the verified PoP assertion (#31).
   */
  public createPasskeyPopChallenge(input: {
    readonly publicKeySpkiBase64: string;
    readonly coseAlgorithm: WebAuthnCoseAlgorithm;
    readonly rpId: string;
    readonly now?: Date | string;
  }): StepUpPopChallengeView {
    const parsedSpki = parseAndValidatePasskeySpki(input.publicKeySpkiBase64, input.coseAlgorithm);
    const normalizedRpId = validatePasskeyRpId(input.rpId, this.allowedRpIds);
    const nowDate = resolveNowDate(input.now);
    const id = `pop_${randomUUID()}`;
    const nonce = randomBytes(32).toString('hex');
    const expiresAtMs = nowDate.getTime() + this.challengeTtlMs;
    const expiresAt = new Date(expiresAtMs).toISOString();
    const createdAt = nowDate.toISOString();
    const webAuthnChallenge = computeWebAuthnPopChallenge(id, nonce, parsedSpki.spkiSha256Hex);

    const record: InternalPopChallenge = {
      id,
      nonce,
      publicKeySpkiSha256: parsedSpki.spkiSha256Hex,
      rpId: normalizedRpId,
      webAuthnChallenge,
      expiresAt,
      expiresAtMs,
      consumedAt: null,
      createdAt,
    };
    this.popChallenges.set(id, record);
    return {
      id: record.id,
      nonce: record.nonce,
      publicKeySpkiSha256: record.publicKeySpkiSha256,
      rpId: record.rpId,
      webAuthnChallenge: record.webAuthnChallenge,
      expiresAt: record.expiresAt,
      consumedAt: record.consumedAt,
      createdAt: record.createdAt,
    };
  }

  /**
   * One-time bootstrap (`wa-owner init`): verifies and consumes the one-time bootstrap
   * secret and enrolls the initial TOTP, passphrase, or passkey factor.
   */
  public bootstrapInit(input: {
    readonly bootstrapSecret: string;
    readonly factor: StepUpAnyFactorEnrollmentInput;
    readonly now?: Date | string;
  }): EnrolledFactorResult {
    const nowIso = resolveNowDate(input.now).toISOString();

    if (this.bootstrapSecretHash === null || this.bootstrapConsumedAt !== null) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Bootstrap secret is missing or has already been consumed',
      );
    }
    if (!verifyBootstrapSecretHash(input.bootstrapSecret, this.bootstrapSecretHash)) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Invalid bootstrap secret');
    }

    const result = this.enrollInternalFactor(input.factor, false, nowIso);
    this.bootstrapConsumedAt = nowIso;
    return result;
  }

  /**
   * Creates an operation-bound step-up challenge for a gated owner operation.
   */
  public createChallenge(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly factorId?: string;
    readonly now?: Date | string;
  }): StepUpChallengeView {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    const factor = this.resolveActiveFactor(input.factorId);
    const expectedAcr: StepUpAcr =
      factor.factorType === 'passkey' ? 'phishing_resistant' : 'mfa';
    assertStepUpAssuranceSatisfied({
      hasActivePasskey: this.hasActivePasskey(),
      achievedAcr: expectedAcr,
      allowAcrFallback: this.allowAcrFallback,
    });

    const nowDate = resolveNowDate(input.now);
    const paramsJson = canonicalJson(input.params);
    const opHash = computeStepUpOpHash(input.operation, input.params);
    const challengeId = `chg_${randomUUID()}`;
    const challengeNonce = randomBytes(16).toString('hex');
    const expiresAtMs = nowDate.getTime() + this.challengeTtlMs;
    const webAuthnChallenge =
      factor.factorType === 'passkey'
        ? computeWebAuthnStepUpChallenge(challengeId, challengeNonce, opHash)
        : undefined;

    const challenge: InternalChallenge = {
      id: challengeId,
      factorId: factor.id,
      mode: 'factor',
      operation: input.operation,
      opHash,
      challengeNonce,
      paramsJson,
      ...(webAuthnChallenge !== undefined ? { webAuthnChallenge } : {}),
      codeHash: null,
      attempts: 0,
      maxAttempts: this.maxAttempts,
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
      consumedAt: null,
      invalidatedAt: null,
      createdAt: nowDate.toISOString(),
    };

    this.challenges.set(challenge.id, challenge);
    return toChallengeView(challenge);
  }

  /**
   * Creates an operation-bound self-chat OOB step-up challenge, generates a one-time
   * confirmation code bound to `opHash`, stores only its SHA-256 hash, and optionally
   * invokes the configured `StepUpOobDeliveryHook` (wired by broker in Task 6.4).
   */
  public async createOobChallenge(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly factorId?: string;
    readonly now?: Date | string;
  }): Promise<{ readonly challenge: StepUpChallengeView; readonly oobCode: string }> {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    assertStepUpAssuranceSatisfied({
      hasActivePasskey: this.hasActivePasskey(),
      achievedAcr: 'mfa',
      allowAcrFallback: this.allowAcrFallback,
    });

    const factor = this.resolveActiveFactor(input.factorId);
    const nowDate = resolveNowDate(input.now);
    const paramsJson = canonicalJson(input.params);
    const opHash = computeStepUpOpHash(input.operation, input.params);
    const generated = generateOobStepUpCode(opHash);
    const challengeNonce = randomBytes(16).toString('hex');
    const expiresAtMs = nowDate.getTime() + this.challengeTtlMs;
    const expiresAt = new Date(expiresAtMs).toISOString();

    const challenge: InternalChallenge = {
      id: `chg_${randomUUID()}`,
      factorId: factor.id,
      mode: 'oob_self_chat',
      operation: input.operation,
      opHash,
      challengeNonce,
      paramsJson,
      codeHash: generated.codeHash,
      attempts: 0,
      maxAttempts: this.maxAttempts,
      expiresAt,
      expiresAtMs,
      consumedAt: null,
      invalidatedAt: null,
      createdAt: nowDate.toISOString(),
    };

    this.challenges.set(challenge.id, challenge);

    if (this.oobDeliveryHook !== undefined) {
      await this.oobDeliveryHook.deliverOobCode({
        challengeId: challenge.id,
        operation: challenge.operation,
        opHash: challenge.opHash,
        plaintextCode: generated.plaintextCode,
        expiresAt: challenge.expiresAt,
      });
    }

    return {
      challenge: toChallengeView(challenge),
      oobCode: generated.plaintextCode,
    };
  }

  /**
   * Verifies a step-up challenge for `(operation, params)` enforcing:
   * - Enrollment precondition (`ERR_STEP_UP_NOT_ENROLLED`)
   * - 5-minute TTL and 5-attempt lockout
   * - Exact `opHash` match (cross-op or altered-params swap immediately invalidates challenge)
   * - Uniform ACR-3 rule whenever an active passkey is enrolled
   * - Constant-time verification of WebAuthn passkey, TOTP (with time-step replay protection),
   *   scrypt passphrase, or OOB self-chat confirmation code
   */
  public verifyChallenge(input: {
    readonly challengeId: string;
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly code?: string;
    readonly passphrase?: string;
    readonly webAuthnAssertion?: WebAuthnAssertion;
    readonly allowedOrigins?: readonly string[];
    readonly requireDeviceBound?: boolean;
    readonly now?: Date | string;
  }): StepUpVerificationResult {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    const nowDate = resolveNowDate(input.now);
    const nowMs = nowDate.getTime();
    const nowIso = nowDate.toISOString();

    const challenge = this.challenges.get(input.challengeId);
    if (challenge === undefined) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found');
    }
    if (challenge.consumedAt !== null || challenge.invalidatedAt !== null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge already used or invalidated');
    }
    if (nowMs >= challenge.expiresAtMs) {
      challenge.invalidatedAt = nowIso;
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge expired');
    }
    if (challenge.attempts >= challenge.maxAttempts) {
      challenge.invalidatedAt = nowIso;
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge attempt limit exceeded');
    }

    const expectedOpHash = computeStepUpOpHash(input.operation, input.params);
    if (!timingSafeSha256HexEqual(challenge.opHash, expectedOpHash)) {
      challenge.attempts += 1;
      challenge.invalidatedAt = nowIso;
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Step-up challenge is bound to a different operation or parameters',
      );
    }

    const factor = this.factors.get(challenge.factorId);
    if (!factor?.active || factor.revokedAt !== null) {
      challenge.invalidatedAt = nowIso;
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up factor is no longer active');
    }

    const method: StepUpVerificationMethod =
      challenge.mode === 'oob_self_chat'
        ? 'oob_self_chat'
        : factor.factorType === 'passkey'
          ? 'webauthn'
          : factor.factorType;

    assertStepUpAssuranceSatisfied({
      hasActivePasskey: this.hasActivePasskey(),
      achievedAcr: deriveStepUpAcr(method),
      allowAcrFallback: this.allowAcrFallback,
    });

    let verified = false;
    let totpMatchedStep: number | null = null;
    let acr: StepUpAcr;

    if (challenge.mode === 'oob_self_chat' && challenge.codeHash !== null) {
      const presented = input.code ?? '';
      verified = verifyOobStepUpCode(presented, challenge.opHash, challenge.codeHash);
      acr = deriveStepUpAcr('oob_self_chat');
    } else if (factor.factorType === 'passkey') {
      if (input.webAuthnAssertion === undefined) {
        challenge.attempts += 1;
        if (challenge.attempts >= challenge.maxAttempts) {
          challenge.invalidatedAt = nowIso;
        }
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Missing WebAuthn assertion for passkey factor');
      }
      const allowedOrigins = input.allowedOrigins ?? this.allowedOrigins;
      if (allowedOrigins === undefined || allowedOrigins.length === 0) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'allowedOrigins must be configured to verify WebAuthn assertions',
          { field: 'allowedOrigins' },
        );
      }
      const expectedChallenge = computeWebAuthnStepUpChallenge(
        challenge.id,
        challenge.challengeNonce,
        challenge.opHash,
      );
      try {
        const result = verifyWebAuthnAssertion({
          assertion: input.webAuthnAssertion,
          expectedCredentialId: factor.credentialId,
          expectedChallenge,
          expectedRpId: factor.rpId,
          allowedOrigins,
          publicKeySpkiBase64: factor.publicKeySpkiBase64,
          coseAlgorithm: factor.coseAlgorithm,
          storedSignCount: factor.signCount,
          requireDeviceBound: input.requireDeviceBound ?? this.requireDeviceBoundPasskeys,
        });
        factor.signCount = result.newSignCount;
        factor.backupEligible = result.backupEligible;
        factor.backupState = result.backupState;
        verified = true;
        acr = deriveStepUpAcr('webauthn', { up: true, uv: true });
      } catch (err) {
        challenge.attempts += 1;
        if (challenge.attempts >= challenge.maxAttempts) {
          challenge.invalidatedAt = nowIso;
        }
        throw err;
      }
    } else if (factor.factorType === 'totp') {
      const presented = input.code ?? '';
      const result = verifyTotpCode(factor.secretBase32, presented, {
        timestampMs: nowMs,
        periodSeconds: factor.periodSeconds,
        digits: factor.digits,
        window: factor.window,
        lastAcceptedStep: factor.lastAcceptedStep,
      });
      if (result.valid) {
        verified = true;
        totpMatchedStep = result.matchedStep;
      }
      acr = deriveStepUpAcr('totp');
    } else {
      const presented = input.passphrase ?? input.code ?? '';
      verified = verifyPassphrase(presented, factor.keyMaterial);
      acr = deriveStepUpAcr('passphrase');
    }

    challenge.attempts += 1;

    if (!verified) {
      if (challenge.attempts >= challenge.maxAttempts) {
        challenge.invalidatedAt = nowIso;
      }
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Invalid step-up confirmation credential');
    }

    assertStepUpAssuranceSatisfied({
      hasActivePasskey: this.hasActivePasskey(),
      achievedAcr: acr,
      allowAcrFallback: this.allowAcrFallback,
    });

    if (factor.factorType === 'totp' && totpMatchedStep !== null) {
      factor.lastAcceptedStep = totpMatchedStep;
    }
    challenge.consumedAt = nowIso;

    return {
      verified: true,
      challengeId: challenge.id,
      factorId: factor.id,
      factorType: factor.factorType,
      method,
      acr,
      operation: challenge.operation,
      opHash: challenge.opHash,
      verifiedAt: nowIso,
    };
  }

  /**
   * Factor rotation/enrollment (`stepup:enroll`) after initial bootstrap.
   * Requires explicit `deactivateExisting: boolean` (M9) and existing step-up confirmation
   * bound to the `stepup:enroll` parameters (key-bound via `computePasskeyEnrollCanonicalParams`
   * when enrolling a passkey factor).
   */
  public enrollFactorWithStepUp(input: {
    readonly challengeId: string;
    readonly code?: string;
    readonly passphrase?: string;
    readonly webAuthnAssertion?: WebAuthnAssertion;
    readonly allowedOrigins?: readonly string[];
    readonly newFactor: StepUpAnyFactorEnrollmentInput;
    readonly deactivateExisting: boolean;
    readonly now?: Date | string;
  }): EnrolledFactorResult {
    this.assertEnrolled();

    let enrollParams: Record<string, unknown>;
    if (input.newFactor.factorType === 'passkey') {
      const parsedSpki = parseAndValidatePasskeySpki(
        input.newFactor.publicKeySpkiBase64,
        input.newFactor.coseAlgorithm,
      );
      const normalizedRpId = validatePasskeyRpId(input.newFactor.rpId, this.allowedRpIds);
      enrollParams = {
        ...computePasskeyEnrollCanonicalParams({
          label: input.newFactor.label,
          deactivateExisting: input.deactivateExisting,
          credentialId: input.newFactor.credentialId,
          rpId: normalizedRpId,
          coseAlgorithm: input.newFactor.coseAlgorithm,
          publicKeySpkiSha256: parsedSpki.spkiSha256Hex,
        }),
      };
    } else {
      enrollParams = {
        factorType: input.newFactor.factorType,
        label: input.newFactor.label,
        deactivateExisting: input.deactivateExisting,
      };
    }

    this.verifyChallenge({
      challengeId: input.challengeId,
      operation: 'stepup:enroll',
      params: enrollParams,
      ...(input.code !== undefined ? { code: input.code } : {}),
      ...(input.passphrase !== undefined ? { passphrase: input.passphrase } : {}),
      ...(input.webAuthnAssertion !== undefined
        ? { webAuthnAssertion: input.webAuthnAssertion }
        : {}),
      ...(input.allowedOrigins !== undefined ? { allowedOrigins: input.allowedOrigins } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
    });

    const nowIso = resolveNowDate(input.now).toISOString();
    return this.enrollInternalFactor(input.newFactor, input.deactivateExisting, nowIso);
  }

  /**
   * Revokes an active factor (`stepup:revoke`) under step-up confirmation.
   * Rejects revoking the last remaining active factor with `ERR_VALIDATION` (M9).
   */
  public revokeFactorWithStepUp(input: {
    readonly challengeId: string;
    readonly factorId: string;
    readonly code?: string;
    readonly passphrase?: string;
    readonly webAuthnAssertion?: WebAuthnAssertion;
    readonly allowedOrigins?: readonly string[];
    readonly now?: Date | string;
  }): StepUpFactorSummary {
    this.assertEnrolled();

    const target = this.factors.get(input.factorId);
    if (!target?.active || target.revokedAt !== null) {
      throw new GatewayError('ERR_NOT_FOUND', 'Step-up factor not found or already revoked');
    }

    const activeCount = this.listActiveFactors().length;
    if (activeCount <= 1) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot revoke the last remaining active step-up factor',
        { field: 'factorId' },
      );
    }

    this.verifyChallenge({
      challengeId: input.challengeId,
      operation: 'stepup:revoke',
      params: { factorId: input.factorId },
      ...(input.code !== undefined ? { code: input.code } : {}),
      ...(input.passphrase !== undefined ? { passphrase: input.passphrase } : {}),
      ...(input.webAuthnAssertion !== undefined
        ? { webAuthnAssertion: input.webAuthnAssertion }
        : {}),
      ...(input.allowedOrigins !== undefined ? { allowedOrigins: input.allowedOrigins } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
    });

    const nowIso = resolveNowDate(input.now).toISOString();
    target.active = false;
    target.revokedAt = nowIso;
    return toFactorSummary(target);
  }

  private resolveActiveFactor(factorId?: string): InternalFactor {
    if (factorId !== undefined) {
      const factor = this.factors.get(factorId);
      if (!factor?.active || factor.revokedAt !== null) {
        throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'Requested step-up factor is not active');
      }
      return factor;
    }

    let firstActive: InternalFactor | null = null;
    for (const factor of this.factors.values()) {
      if (factor.active && factor.revokedAt === null) {
        if (factor.factorType === 'passkey') {
          return factor;
        }
        firstActive ??= factor;
      }
    }

    if (firstActive !== null) {
      return firstActive;
    }

    throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
  }

  private enrollInternalFactor(
    input: StepUpAnyFactorEnrollmentInput,
    deactivateExisting: boolean,
    nowIso: string,
  ): EnrolledFactorResult {
    if (input.label.trim().length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Step-up factor label must not be empty');
    }

    let created: InternalFactor;
    let totpProvisioning: { readonly secretBase32: string; readonly otpauthUri: string } | undefined;

    if (input.factorType === 'totp') {
      const secretBase32 = input.secretBase32 ?? generateTotpSecret().secretBase32;
      const periodSeconds = input.periodSeconds ?? DEFAULT_TOTP_PERIOD_SECONDS;
      const digits = input.digits ?? DEFAULT_TOTP_DIGITS;
      const window = input.window ?? DEFAULT_TOTP_WINDOW;

      // Validate Base32 secret before deactivating any existing factor.
      const otpauthUri = buildTotpUri({
        secretBase32,
        issuer: input.issuer ?? 'wa-mcp-gateway',
        accountName: input.accountName ?? input.label,
        digits,
        periodSeconds,
      });
      verifyTotpCode(secretBase32, '0'.repeat(digits), {
        timestampMs: 0,
        periodSeconds,
        digits,
        window: 0,
      });

      created = {
        id: `fac_${randomUUID()}`,
        factorType: 'totp',
        label: input.label,
        secretBase32: secretBase32.toUpperCase(),
        periodSeconds,
        digits,
        window,
        lastAcceptedStep: null,
        active: true,
        createdAt: nowIso,
        revokedAt: null,
      };
      totpProvisioning = {
        secretBase32: created.secretBase32,
        otpauthUri,
      };
    } else if (input.factorType === 'passkey') {
      if (input.credentialId.trim().length === 0) {
        throw new GatewayError('ERR_VALIDATION', 'Passkey credentialId must not be empty', {
          field: 'credentialId',
        });
      }
      const normalizedRpId = validatePasskeyRpId(input.rpId, this.allowedRpIds);
      const parsedSpki = parseAndValidatePasskeySpki(
        input.publicKeySpkiBase64,
        input.coseAlgorithm,
      );
      const allowedOrigins = input.allowedOrigins ?? this.allowedOrigins;
      if (allowedOrigins === undefined || allowedOrigins.length === 0) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'allowedOrigins must be configured to verify passkey PoP assertions',
          { field: 'allowedOrigins' },
        );
      }

      const popChallenge = this.popChallenges.get(input.popChallengeId);
      const nowMs = Date.parse(nowIso);
      if (popChallenge === undefined) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge not found');
      }
      if (popChallenge.consumedAt !== null) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge already consumed');
      }
      if (nowMs >= popChallenge.expiresAtMs) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge expired');
      }
      if (!timingSafeSha256HexEqual(popChallenge.publicKeySpkiSha256, parsedSpki.spkiSha256Hex)) {
        throw new GatewayError(
          'ERR_STEP_UP_INVALID',
          'Passkey PoP challenge public key digest mismatch',
        );
      }
      if (popChallenge.rpId !== normalizedRpId) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge rpId mismatch');
      }

      const popResult = verifyWebAuthnAssertion({
        assertion: input.popAssertion,
        expectedCredentialId: input.credentialId,
        expectedChallenge: popChallenge.webAuthnChallenge,
        expectedRpId: normalizedRpId,
        allowedOrigins,
        publicKeySpkiBase64: input.publicKeySpkiBase64,
        coseAlgorithm: input.coseAlgorithm,
        storedSignCount: 0,
        requireDeviceBound: this.requireDeviceBoundPasskeys,
      });
      popChallenge.consumedAt = nowIso;

      created = {
        id: `fac_${randomUUID()}`,
        factorType: 'passkey',
        label: input.label,
        credentialId: input.credentialId,
        rpId: normalizedRpId,
        coseAlgorithm: input.coseAlgorithm,
        publicKeySpkiBase64: input.publicKeySpkiBase64,
        publicKeySpkiSha256: parsedSpki.spkiSha256Hex,
        transports: input.transports !== undefined ? [...input.transports] : [],
        signCount: popResult.newSignCount,
        backupEligible: popResult.backupEligible,
        backupState: popResult.backupState,
        active: true,
        createdAt: nowIso,
        revokedAt: null,
      };
    } else {
      const keyMaterial = derivePassphraseKey(input.passphrase, {
        ...(input.minLength !== undefined ? { minLength: input.minLength } : {}),
      });
      created = {
        id: `fac_${randomUUID()}`,
        factorType: 'passphrase',
        label: input.label,
        keyMaterial,
        active: true,
        createdAt: nowIso,
        revokedAt: null,
      };
    }

    if (deactivateExisting) {
      for (const existing of this.factors.values()) {
        if (existing.active) {
          existing.active = false;
          existing.revokedAt = nowIso;
        }
      }
    }

    this.factors.set(created.id, created);
    return {
      factor: toFactorSummary(created),
      ...(totpProvisioning !== undefined ? { totpProvisioning } : {}),
    };
  }
}
