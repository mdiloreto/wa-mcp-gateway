import {
  GatewayError,
  SHA256_HEX_REGEX,
  canonicalJson,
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
  'chat:backfill',
] as const;

export type StepUpGatedOp = (typeof STEP_UP_GATED_OPS)[number];

export type StepUpFactorType = 'totp' | 'passphrase';
export type StepUpChallengeMode = 'factor' | 'oob_self_chat';

export function isStepUpGatedOp(op: string): op is StepUpGatedOp {
  return (STEP_UP_GATED_OPS as readonly string[]).includes(op);
}

export function assertStepUpGatedOp(op: string): asserts op is StepUpGatedOp {
  if (!isStepUpGatedOp(op)) {
    throw new GatewayError('ERR_VALIDATION', `Unknown step-up gated operation '${op}'`);
  }
}

/**
 * Computes the RFC 8785 operation-bound confirmation digest:
 * `opHash = sha256(op + canonicalJson(params))`.
 */
export function computeStepUpOpHash(op: string, params: unknown): string {
  const canonicalParams = canonicalJson(params);
  return createHash('sha256').update(`${op}${canonicalParams}`, 'utf8').digest('hex');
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
// Step-Up Engine (Bootstrap, TOTP, In-Memory Passphrase, Operation-Bound Challenges)
// ============================================================================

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

export interface StepUpFactorSummary {
  readonly id: string;
  readonly factorType: StepUpFactorType;
  readonly label: string;
  readonly active: boolean;
  readonly createdAt: string;
  readonly revokedAt: string | null;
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

type InternalFactor = InternalTotpFactor | InternalPassphraseFactor;

interface InternalChallenge {
  readonly id: string;
  readonly factorId: string;
  readonly mode: StepUpChallengeMode;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly codeHash: string | null;
  attempts: number;
  readonly maxAttempts: number;
  readonly expiresAt: string;
  readonly expiresAtMs: number;
  consumedAt: string | null;
  invalidatedAt: string | null;
  readonly createdAt: string;
}

function toFactorSummary(factor: InternalFactor): StepUpFactorSummary {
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
}

/**
 * Pure in-memory Owner Step-Up verification engine enforcing:
 * - One-time bootstrap (`wa-owner init`) with `ERR_STEP_UP_NOT_ENROLLED` prior to init
 * - RFC 6238 TOTP (±1 30s window, step replay protection) and scrypt passphrase-derived key
 * - Operation-bound confirmation codes (`sha256(op + RFC 8785 canonical params)`)
 * - Strict 5-attempt lockout, 5-minute TTL, and immediate cross-op invalidation
 * - Clean self-chat OOB step-up code generation, delivery hook, and verification
 */
export class StepUpEngine {
  private bootstrapSecretHash: string | null;
  private bootstrapConsumedAt: string | null = null;
  private readonly maxAttempts: number;
  private readonly challengeTtlMs: number;
  private readonly oobDeliveryHook?: StepUpOobDeliveryHook;
  private readonly factors = new Map<string, InternalFactor>();
  private readonly challenges = new Map<string, InternalChallenge>();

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
   * One-time bootstrap (`wa-owner init`): verifies and consumes the one-time bootstrap
   * secret and enrolls the initial TOTP or in-memory passphrase-derived key factor.
   */
  public bootstrapInit(input: {
    readonly bootstrapSecret: string;
    readonly factor: StepUpFactorEnrollmentInput;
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

    this.bootstrapConsumedAt = nowIso;
    return this.enrollInternalFactor(input.factor, false, nowIso);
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
    const nowDate = resolveNowDate(input.now);
    const opHash = computeStepUpOpHash(input.operation, input.params);
    const expiresAtMs = nowDate.getTime() + this.challengeTtlMs;

    const challenge: InternalChallenge = {
      id: `chg_${randomUUID()}`,
      factorId: factor.id,
      mode: 'factor',
      operation: input.operation,
      opHash,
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

    const factor = this.resolveActiveFactor(input.factorId);
    const nowDate = resolveNowDate(input.now);
    const opHash = computeStepUpOpHash(input.operation, input.params);
    const generated = generateOobStepUpCode(opHash);
    const expiresAtMs = nowDate.getTime() + this.challengeTtlMs;
    const expiresAt = new Date(expiresAtMs).toISOString();

    const challenge: InternalChallenge = {
      id: `chg_${randomUUID()}`,
      factorId: factor.id,
      mode: 'oob_self_chat',
      operation: input.operation,
      opHash,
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
   * - Constant-time verification of TOTP (with time-step replay protection), scrypt passphrase,
   *   or OOB self-chat confirmation code
   */
  public verifyChallenge(input: {
    readonly challengeId: string;
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly code?: string;
    readonly passphrase?: string;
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

    let verified = false;
    let totpMatchedStep: number | null = null;

    if (challenge.mode === 'oob_self_chat' && challenge.codeHash !== null) {
      const presented = input.code ?? '';
      verified = verifyOobStepUpCode(presented, challenge.opHash, challenge.codeHash);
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
    } else {
      const presented = input.passphrase ?? input.code ?? '';
      verified = verifyPassphrase(presented, factor.keyMaterial);
    }

    challenge.attempts += 1;

    if (!verified) {
      if (challenge.attempts >= challenge.maxAttempts) {
        challenge.invalidatedAt = nowIso;
      }
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Invalid step-up confirmation credential');
    }

    if (factor.factorType === 'totp' && totpMatchedStep !== null) {
      factor.lastAcceptedStep = totpMatchedStep;
    }
    challenge.consumedAt = nowIso;

    return {
      verified: true,
      challengeId: challenge.id,
      factorId: factor.id,
      operation: challenge.operation,
      opHash: challenge.opHash,
      verifiedAt: nowIso,
    };
  }

  /**
   * Factor rotation/enrollment (`stepup:enroll`) after initial bootstrap.
   * Requires existing step-up confirmation bound to the `stepup:enroll` parameters.
   */
  public enrollFactorWithStepUp(input: {
    readonly challengeId: string;
    readonly code?: string;
    readonly passphrase?: string;
    readonly newFactor: StepUpFactorEnrollmentInput;
    readonly deactivateExisting?: boolean;
    readonly now?: Date | string;
  }): EnrolledFactorResult {
    this.assertEnrolled();

    const enrollParams = {
      factorType: input.newFactor.factorType,
      label: input.newFactor.label,
      deactivateExisting: input.deactivateExisting ?? true,
    };

    this.verifyChallenge({
      challengeId: input.challengeId,
      operation: 'stepup:enroll',
      params: enrollParams,
      ...(input.code !== undefined ? { code: input.code } : {}),
      ...(input.passphrase !== undefined ? { passphrase: input.passphrase } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
    });

    const nowIso = resolveNowDate(input.now).toISOString();
    return this.enrollInternalFactor(input.newFactor, input.deactivateExisting ?? true, nowIso);
  }

  private resolveActiveFactor(factorId?: string): InternalFactor {
    if (factorId !== undefined) {
      const factor = this.factors.get(factorId);
      if (!factor?.active || factor.revokedAt !== null) {
        throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'Requested step-up factor is not active');
      }
      return factor;
    }

    for (const factor of this.factors.values()) {
      if (factor.active && factor.revokedAt === null) {
        return factor;
      }
    }

    throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
  }

  private enrollInternalFactor(
    input: StepUpFactorEnrollmentInput,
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
      // Smoke-check decoding via verifyTotpCode call on empty format? Instead, decode via helper:
      // Ensure secret is valid Base32 by generating one code at step 0 (not exposed).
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
