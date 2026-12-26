import {
  GatewayError,
  SHA256_HEX_REGEX,
  StepUpAcrSchema,
  StepUpFactorTypeSchema,
  type StepUpAcr,
  type StepUpFactorType,
} from '@wa-mcp-gateway/core-contracts';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  BatchExecutionRecord,
  StepUpBootstrapRecord,
  StepUpChallengeRecord,
  StepUpFactorRecord,
  StepUpPopChallengeRecord,
} from '../types.js';

export const DEFAULT_STEPUP_MAX_ATTEMPTS = 5;
export const DEFAULT_STEPUP_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const DEFAULT_STEPUP_VERIFIED_TTL_MS = 60 * 1000;
export const DEFAULT_POP_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const STEPUP_FACTOR_LOCKOUT_THRESHOLD = 5;
export const STEPUP_FACTOR_LOCKOUT_BASE_BACKOFF_MS = 30_000;
export const STEPUP_FACTOR_LOCKOUT_MAX_BACKOFF_MS = 1_800_000;
export const STEPUP_FACTOR_LOCKOUT_DECAY_MS = 3_600_000; // 1 hour quiet window after lockout expires

export function computeFactorLockoutBackoffMs(failedAttempts: number): number | null {
  if (failedAttempts < STEPUP_FACTOR_LOCKOUT_THRESHOLD) {
    return null;
  }
  const exponent = Math.min(failedAttempts - STEPUP_FACTOR_LOCKOUT_THRESHOLD, 6);
  return Math.min(
    STEPUP_FACTOR_LOCKOUT_BASE_BACKOFF_MS * 2 ** exponent,
    STEPUP_FACTOR_LOCKOUT_MAX_BACKOFF_MS,
  );
}

interface BootstrapRow {
  readonly id: number;
  readonly secret_hash: string;
  readonly created_at: string;
  readonly consumed_at: string | null;
}

interface FactorRow {
  readonly id: string;
  readonly factor_type: string;
  readonly label: string;
  readonly metadata_json: string;
  readonly active: number;
  readonly created_at: string;
  readonly revoked_at: string | null;
  readonly failed_attempts: number;
  readonly locked_until: string | null;
}

interface ChallengeRow {
  readonly id: string;
  readonly factor_id: string;
  readonly operation: string;
  readonly op_hash: string;
  readonly code_hash: string | null;
  readonly challenge_nonce: string | null;
  readonly params_json: string | null;
  readonly verified_at: string | null;
  readonly verified_acr: string | null;
  readonly verified_expires_at: string | null;
  readonly attempts: number;
  readonly max_attempts: number;
  readonly expires_at: string;
  readonly consumed_at: string | null;
  readonly invalidated_at: string | null;
  readonly created_at: string;
  readonly auto_approve_outbox_id: string | null;
}

interface PopChallengeRow {
  readonly id: string;
  readonly nonce: string;
  readonly public_key_spki_sha256: string;
  readonly rp_id: string;
  readonly expires_at: string;
  readonly consumed_at: string | null;
  readonly created_at: string;
}

interface BatchExecutionRow {
  readonly batch_id: string;
  readonly status: string;
  readonly summary_json: string;
  readonly created_at: string;
}

function mapBootstrapRow(row: BootstrapRow): StepUpBootstrapRecord {
  return {
    secretHash: row.secret_hash,
    createdAt: row.created_at,
    consumedAt: row.consumed_at,
  };
}

function mapFactorRow(row: FactorRow): StepUpFactorRecord {
  const parsed: unknown = JSON.parse(row.metadata_json);
  const metadata =
    typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  const factorType: StepUpFactorType = StepUpFactorTypeSchema.parse(row.factor_type);
  return {
    id: row.id,
    factorType,
    label: row.label,
    metadata,
    active: row.active === 1,
    createdAt: row.created_at,
    revokedAt: row.revoked_at,
    failedAttempts: row.failed_attempts,
    lockedUntil: row.locked_until,
  };
}

function mapChallengeRow(row: ChallengeRow): StepUpChallengeRecord {
  const verifiedAcr: StepUpAcr | null =
    row.verified_acr !== null ? StepUpAcrSchema.parse(row.verified_acr) : null;
  return {
    id: row.id,
    factorId: row.factor_id,
    operation: row.operation,
    opHash: row.op_hash,
    codeHash: row.code_hash,
    challengeNonce: row.challenge_nonce,
    paramsJson: row.params_json,
    verifiedAt: row.verified_at,
    verifiedAcr,
    verifiedExpiresAt: row.verified_expires_at,
    attempts: row.attempts,
    maxAttempts: row.max_attempts,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    invalidatedAt: row.invalidated_at,
    createdAt: row.created_at,
    autoApproveOutboxId: row.auto_approve_outbox_id,
  };
}

function mapPopChallengeRow(row: PopChallengeRow): StepUpPopChallengeRecord {
  return {
    id: row.id,
    nonce: row.nonce,
    publicKeySpkiSha256: row.public_key_spki_sha256,
    rpId: row.rp_id,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapBatchExecutionRow(row: BatchExecutionRow): BatchExecutionRecord {
  const parsed: unknown = JSON.parse(row.summary_json);
  const summary =
    typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  return {
    batchId: row.batch_id,
    status: row.status,
    summary,
    createdAt: row.created_at,
  };
}

function assertSha256Hex(value: string, field: string): string {
  const normalized = value.toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalized)) {
    throw new GatewayError('ERR_VALIDATION', `${field} must be a 64-character SHA-256 hex digest`, {
      field,
    });
  }
  return normalized;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (!SHA256_HEX_REGEX.test(a) || !SHA256_HEX_REGEX.test(b)) {
    return false;
  }
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  return bufA.byteLength === bufB.byteLength && timingSafeEqual(bufA, bufB);
}

export class StepUpRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  public initBootstrapSecretHash(secretHash: string, now?: string): StepUpBootstrapRecord {
    const normalized = assertSha256Hex(secretHash, 'secretHash');
    const createdAt = now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const existing = this.database.db
        .prepare('SELECT * FROM stepup_bootstrap WHERE id = 1')
        .get() as BootstrapRow | undefined;

      if (existing !== undefined) {
        return mapBootstrapRow(existing);
      }

      this.database.db
        .prepare(
          'INSERT INTO stepup_bootstrap (id, secret_hash, created_at, consumed_at) VALUES (1, ?, ?, NULL)',
        )
        .run(normalized, createdAt);

      return {
        secretHash: normalized,
        createdAt,
        consumedAt: null,
      };
    });
  }

  public getBootstrapState(): StepUpBootstrapRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM stepup_bootstrap WHERE id = 1')
      .get() as BootstrapRow | undefined;
    return row === undefined ? null : mapBootstrapRow(row);
  }

  /**
   * Atomically verifies and consumes the one-time bootstrap secret and enrolls
   * the initial owner step-up factor (`wa-owner init`).
   */
  public consumeBootstrapAndEnrollFactor(input: {
    readonly presentedSecretHash: string;
    readonly factorType: StepUpFactorType;
    readonly label: string;
    readonly metadata: Record<string, unknown>;
    readonly id?: string;
    readonly now?: string;
  }): StepUpFactorRecord {
    const now = input.now ?? new Date().toISOString();
    const presented = input.presentedSecretHash.toLowerCase();
    const factorType = StepUpFactorTypeSchema.parse(input.factorType);

    return this.database.transaction(() => {
      const bootstrap = this.database.db
        .prepare('SELECT * FROM stepup_bootstrap WHERE id = 1')
        .get() as BootstrapRow | undefined;

      if (bootstrap?.consumed_at !== null) {
        throw new GatewayError(
          'ERR_STEP_UP_INVALID',
          'Bootstrap secret is missing or has already been consumed',
        );
      }

      if (!timingSafeHexEqual(bootstrap.secret_hash, presented)) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Invalid bootstrap secret');
      }

      this.database.db
        .prepare('UPDATE stepup_bootstrap SET consumed_at = ? WHERE id = 1 AND consumed_at IS NULL')
        .run(now);

      return this.enrollFactor({
        factorType,
        label: input.label,
        metadata: input.metadata,
        ...(input.id !== undefined ? { id: input.id } : {}),
        now,
      });
    });
  }

  public enrollFactor(input: {
    readonly id?: string;
    readonly factorType: StepUpFactorType;
    readonly label: string;
    readonly metadata: Record<string, unknown>;
    readonly deactivateExisting?: boolean;
    readonly now?: string;
  }): StepUpFactorRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `fac_${randomUUID()}`;
    const factorType = StepUpFactorTypeSchema.parse(input.factorType);

    return this.database.transaction(() => {
      if (input.deactivateExisting) {
        this.database.db
          .prepare('UPDATE stepup_factors SET active = 0, revoked_at = ? WHERE active = 1')
          .run(now);
      }

      this.database.db
        .prepare(
          `INSERT INTO stepup_factors (
            id, factor_type, label, metadata_json, active, created_at, revoked_at
          ) VALUES (?, ?, ?, ?, 1, ?, NULL)`,
        )
        .run(id, factorType, input.label, JSON.stringify(input.metadata), now);

      const created = this.getFactorById(id);
      if (created === null) {
        throw new Error(`Failed to reload enrolled step-up factor '${id}'`);
      }
      return created;
    });
  }

  public getFactorById(factorId: string): StepUpFactorRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM stepup_factors WHERE id = ?')
      .get(factorId) as FactorRow | undefined;
    return row === undefined ? null : mapFactorRow(row);
  }

  public getFactorLockState(
    factorId: string,
  ): { readonly failedAttempts: number; readonly lockedUntil: string | null } | null {
    const row = this.database.db
      .prepare('SELECT failed_attempts, locked_until FROM stepup_factors WHERE id = ?')
      .get(factorId) as { failed_attempts: number; locked_until: string | null } | undefined;
    if (row === undefined) {
      return null;
    }
    return {
      failedAttempts: row.failed_attempts,
      lockedUntil: row.locked_until,
    };
  }

  private incrementFactorFailureInTx(
    factor: StepUpFactorRecord,
    nowMs: number,
  ): { readonly failedAttempts: number; readonly lockedUntil: string | null } {
    // R4-A: Passkey assertions cannot be brute-forced; never count failures or lock passkey factors.
    if (factor.factorType === 'passkey') {
      return { failedAttempts: 0, lockedUntil: null };
    }
    const nextFailedAttempts = factor.failedAttempts + 1;
    const backoffMs = computeFactorLockoutBackoffMs(nextFailedAttempts);
    const nextLockedUntil =
      backoffMs !== null ? new Date(nowMs + backoffMs).toISOString() : null;
    const nextMetadata: Record<string, unknown> = {
      ...factor.metadata,
      lastFailedAt: new Date(nowMs).toISOString(),
    };
    this.database.db
      .prepare(
        'UPDATE stepup_factors SET failed_attempts = ?, locked_until = ?, metadata_json = ? WHERE id = ?',
      )
      .run(nextFailedAttempts, nextLockedUntil, JSON.stringify(nextMetadata), factor.id);
    return { failedAttempts: nextFailedAttempts, lockedUntil: nextLockedUntil };
  }

  private resetFactorLockInTx(factor: StepUpFactorRecord): void {
    if ('lastFailedAt' in factor.metadata) {
      const nextMetadata = { ...factor.metadata };
      delete nextMetadata.lastFailedAt;
      this.database.db
        .prepare(
          'UPDATE stepup_factors SET failed_attempts = 0, locked_until = NULL, metadata_json = ? WHERE id = ?',
        )
        .run(JSON.stringify(nextMetadata), factor.id);
      return;
    }
    this.database.db
      .prepare('UPDATE stepup_factors SET failed_attempts = 0, locked_until = NULL WHERE id = ?')
      .run(factor.id);
  }

  private stripLastFailedAt(metadata: Record<string, unknown>): Record<string, unknown> {
    if (!('lastFailedAt' in metadata)) {
      return metadata;
    }
    const nextMetadata = { ...metadata };
    delete nextMetadata.lastFailedAt;
    return nextMetadata;
  }

  private hasQuietWindowDecayed(factor: StepUpFactorRecord, nowMs: number): boolean {
    if (factor.lockedUntil !== null) {
      const lockedUntilMs = Date.parse(factor.lockedUntil);
      return (
        Number.isFinite(lockedUntilMs) &&
        nowMs - lockedUntilMs >= STEPUP_FACTOR_LOCKOUT_DECAY_MS
      );
    }
    if (factor.failedAttempts > 0) {
      const lastFailedAt =
        typeof factor.metadata.lastFailedAt === 'string' ? factor.metadata.lastFailedAt : null;
      if (lastFailedAt !== null) {
        const lastFailedMs = Date.parse(lastFailedAt);
        return (
          Number.isFinite(lastFailedMs) &&
          nowMs - lastFailedMs >= STEPUP_FACTOR_LOCKOUT_DECAY_MS
        );
      }
    }
    return false;
  }

  private evaluateFactorLockInTx(
    factor: StepUpFactorRecord,
    nowMs: number,
  ):
    | { readonly locked: true; readonly error: GatewayError }
    | { readonly locked: false; readonly factor: StepUpFactorRecord } {
    // R4-A: Passkey factors are never subject to factor-level lockout.
    if (factor.factorType === 'passkey') {
      return { locked: false, factor };
    }
    if (factor.lockedUntil !== null) {
      const lockedUntilMs = Date.parse(factor.lockedUntil);
      if (Number.isFinite(lockedUntilMs) && lockedUntilMs > nowMs) {
        return {
          locked: true,
          error: new GatewayError(
            'ERR_RATE_LIMITED',
            'Step-up factor is temporarily locked due to repeated failed attempts',
            { factorId: factor.id, lockedUntil: factor.lockedUntil },
          ),
        };
      }
    }
    if (this.hasQuietWindowDecayed(factor, nowMs)) {
      this.resetFactorLockInTx(factor);
      return {
        locked: false,
        factor: {
          ...factor,
          metadata: this.stripLastFailedAt(factor.metadata),
          failedAttempts: 0,
          lockedUntil: null,
        },
      };
    }
    return { locked: false, factor };
  }

  /**
   * Decays `failed_attempts` / `locked_until` when a factor's lockout window — or below-threshold
   * `lastFailedAt` quiet window — has been in the past by at least `STEPUP_FACTOR_LOCKOUT_DECAY_MS`
   * (1 hour) (R3-1, R4-A).
   */
  public decayFactorLockIfExpired(
    factorId: string,
    nowMs: number = Date.now(),
  ): StepUpFactorRecord | null {
    return this.database.transaction(() => {
      const factor = this.getFactorById(factorId);
      if (factor === null || factor.factorType === 'passkey') {
        return factor;
      }
      if (this.hasQuietWindowDecayed(factor, nowMs)) {
        this.resetFactorLockInTx(factor);
        return {
          ...factor,
          metadata: this.stripLastFailedAt(factor.metadata),
          failedAttempts: 0,
          lockedUntil: null,
        };
      }
      return factor;
    });
  }

  /**
   * Resets `failed_attempts = 0, locked_until = NULL` across all step-up factors (host recovery, R3-1).
   */
  public resetAllFactorLocks(): number {
    return this.database.transaction(() => {
      const rows = this.database.db
        .prepare(
          'SELECT * FROM stepup_factors WHERE failed_attempts > 0 OR locked_until IS NOT NULL',
        )
        .all() as unknown as FactorRow[];
      for (const row of rows) {
        this.resetFactorLockInTx(mapFactorRow(row));
      }
      return rows.length;
    });
  }

  public listActiveFactors(): StepUpFactorRecord[] {
    const rows = this.database.db
      .prepare(
        'SELECT * FROM stepup_factors WHERE active = 1 AND revoked_at IS NULL ORDER BY created_at ASC',
      )
      .all() as unknown as FactorRow[];
    return rows.map(mapFactorRow);
  }

  public listAllFactors(): StepUpFactorRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM stepup_factors ORDER BY created_at ASC')
      .all() as unknown as FactorRow[];
    return rows.map(mapFactorRow);
  }

  public hasEnrolledFactor(): boolean {
    const row = this.database.db
      .prepare(
        'SELECT COUNT(*) AS count FROM stepup_factors WHERE active = 1 AND revoked_at IS NULL',
      )
      .get() as { count: number } | undefined;
    return (row?.count ?? 0) > 0;
  }

  public hasActivePasskeyFactor(): boolean {
    const row = this.database.db
      .prepare(
        "SELECT COUNT(*) AS count FROM stepup_factors WHERE factor_type = 'passkey' AND active = 1 AND revoked_at IS NULL",
      )
      .get() as { count: number } | undefined;
    return (row?.count ?? 0) > 0;
  }

  /**
   * Revokes an active step-up factor. Refuses with `ERR_VALIDATION` if it is the
   * last remaining active factor so the gateway can never be left un-enrolled (M9).
   */
  public revokeFactor(factorId: string, now?: string): StepUpFactorRecord {
    const revokedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getFactorById(factorId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Step-up factor '${factorId}' not found`);
      }
      if (!current.active || current.revokedAt !== null) {
        return current;
      }

      const activeCountRow = this.database.db
        .prepare(
          'SELECT COUNT(*) AS count FROM stepup_factors WHERE active = 1 AND revoked_at IS NULL',
        )
        .get() as { count: number } | undefined;
      if ((activeCountRow?.count ?? 0) <= 1) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Cannot revoke the last remaining active step-up factor',
          { factorId },
        );
      }

      this.database.db
        .prepare('UPDATE stepup_factors SET active = 0, revoked_at = ? WHERE id = ? AND active = 1')
        .run(revokedAt, factorId);

      const updated = this.getFactorById(factorId);
      if (updated === null) {
        throw new Error(`Failed to reload revoked step-up factor '${factorId}'`);
      }
      return updated;
    });
  }

  public updateFactorMetadata(
    factorId: string,
    metadata: Record<string, unknown>,
  ): StepUpFactorRecord {
    return this.database.transaction(() => {
      const result = this.database.db
        .prepare('UPDATE stepup_factors SET metadata_json = ? WHERE id = ?')
        .run(JSON.stringify(metadata), factorId);
      if (Number(result.changes) === 0) {
        throw new GatewayError('ERR_NOT_FOUND', `Step-up factor '${factorId}' not found`);
      }
      const updated = this.getFactorById(factorId);
      if (updated === null) {
        throw new Error(`Failed to reload step-up factor '${factorId}'`);
      }
      return updated;
    });
  }

  public createChallenge(input: {
    readonly id?: string;
    readonly factorId: string;
    readonly operation: string;
    readonly opHash: string;
    readonly codeHash?: string | null;
    readonly challengeNonce?: string | null;
    readonly paramsJson?: string | null;
    readonly maxAttempts?: number;
    readonly ttlMs?: number;
    readonly autoApproveOutboxId?: string;
    readonly now?: Date;
  }): StepUpChallengeRecord {
    const nowDate = input.now ?? new Date();
    const createdAt = nowDate.toISOString();
    const expiresAt = new Date(
      nowDate.getTime() + (input.ttlMs ?? DEFAULT_STEPUP_CHALLENGE_TTL_MS),
    ).toISOString();
    const id = input.id ?? `chg_${randomUUID()}`;
    const opHash = assertSha256Hex(input.opHash, 'opHash');
    const codeHash =
      input.codeHash !== undefined && input.codeHash !== null
        ? assertSha256Hex(input.codeHash, 'codeHash')
        : null;
    const challengeNonce =
      input.challengeNonce !== undefined ? input.challengeNonce : randomBytes(16).toString('hex');
    const paramsJson = input.paramsJson ?? null;
    const maxAttempts = input.maxAttempts ?? DEFAULT_STEPUP_MAX_ATTEMPTS;

    return this.database.transaction(() => {
      const factor = this.getFactorById(input.factorId);
      if (!factor?.active) {
        throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'No active step-up factor enrolled');
      }

      this.database.db
        .prepare(
          `INSERT INTO stepup_challenges (
            id, factor_id, operation, op_hash, code_hash, challenge_nonce, params_json,
            verified_at, verified_acr, verified_expires_at,
            attempts, max_attempts, expires_at, consumed_at, invalidated_at, created_at,
            auto_approve_outbox_id
          ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0, ?, ?, NULL, NULL, ?, ?)`,
        )
        .run(
          id,
          input.factorId,
          input.operation,
          opHash,
          codeHash,
          challengeNonce,
          paramsJson,
          maxAttempts,
          expiresAt,
          createdAt,
          input.autoApproveOutboxId ?? null,
        );

      const created = this.getChallengeById(id);
      if (created === null) {
        throw new Error(`Failed to reload step-up challenge '${id}'`);
      }
      return created;
    });
  }

  public getChallengeById(challengeId: string): StepUpChallengeRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM stepup_challenges WHERE id = ?')
      .get(challengeId) as ChallengeRow | undefined;
    return row === undefined ? null : mapChallengeRow(row);
  }

  /** A broker-created link for this row that can still be signed. */
  public findLiveAutoApproveChallenge(
    outboxId: string,
    now: Date = new Date(),
  ): StepUpChallengeRecord | null {
    const row = this.database.db
      .prepare(
        `SELECT c.* FROM stepup_challenges c
         JOIN stepup_factors f ON f.id = c.factor_id AND f.active = 1
         WHERE c.auto_approve_outbox_id = ?
           AND c.consumed_at IS NULL AND c.invalidated_at IS NULL AND c.verified_at IS NULL
           AND c.expires_at > ?
         ORDER BY c.created_at DESC LIMIT 1`,
      )
      .get(outboxId, now.toISOString()) as ChallengeRow | undefined;
    return row === undefined ? null : mapChallengeRow(row);
  }

  public invalidateChallenge(challengeId: string, now: Date = new Date()): void {
    this.database.db
      .prepare(
        'UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ? AND invalidated_at IS NULL AND consumed_at IS NULL',
      )
      .run(now.toISOString(), challengeId);
  }

  /**
   * Atomically evaluates and updates challenge attempt state (single-phase flow).
   * Rejects expired, consumed, invalidated, exhausted, or mismatched `opHash` challenges
   * with `ERR_STEP_UP_INVALID`, invalidating the challenge on mismatch or max attempts.
   */
  public recordChallengeAttempt(input: {
    readonly challengeId: string;
    readonly expectedOpHash: string;
    readonly verified: boolean;
    readonly countFactorFailure?: boolean;
    readonly now?: Date;
    readonly onVerified?: () => void;
  }): StepUpChallengeRecord {
    if (this.database.db.isTransaction) {
      throw new Error('recordChallengeAttempt must not run inside an outer transaction');
    }

    const nowDate = input.now ?? new Date();
    const nowMs = nowDate.getTime();
    const nowIso = nowDate.toISOString();
    const expectedOpHash = input.expectedOpHash.toLowerCase();

    // Commit state mutations (attempts / invalidated_at / factor lockout) BEFORE throwing on failure,
    // otherwise the transaction rollback would undo lockout & replay invalidation.
    const outcome = this.database.transaction(
      ():
        | { readonly ok: true; readonly challenge: StepUpChallengeRecord }
        | { readonly ok: false; readonly error: GatewayError } => {
        const challenge = this.getChallengeById(input.challengeId);
        if (challenge === null) {
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found'),
          };
        }
        const factor = this.getFactorById(challenge.factorId);
        if (factor === null) {
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up factor not found'),
          };
        }
        // R4-A: OOB self-chat challenges use their own failure bucket and never lock or unlock stepup_factors.
        const isOobChallenge = challenge.codeHash !== null;
        let effectiveFactor = factor;
        if (!isOobChallenge) {
          const lockCheck = this.evaluateFactorLockInTx(factor, nowMs);
          if (lockCheck.locked) {
            return { ok: false, error: lockCheck.error };
          }
          effectiveFactor = lockCheck.factor;
        }
        if (challenge.consumedAt !== null || challenge.invalidatedAt !== null) {
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge already used or invalidated',
            ),
          };
        }
        if (Date.parse(challenge.expiresAt) <= nowMs) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge expired', {
              reason: 'challenge_expired',
            }),
          };
        }
        if (challenge.attempts >= challenge.maxAttempts) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge attempt limit exceeded',
            ),
          };
        }

        // Cross-operation replay immediately invalidates the challenge without incrementing
        // factor failure counters (prevents zero-cost opHash-mismatch lockout DoS, R3-1).
        if (!timingSafeHexEqual(challenge.opHash, expectedOpHash)) {
          this.database.db
            .prepare(
              'UPDATE stepup_challenges SET attempts = attempts + 1, invalidated_at = ? WHERE id = ?',
            )
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge is bound to a different operation or parameters',
            ),
          };
        }

        if (!input.verified) {
          const nextAttempts = challenge.attempts + 1;
          const invalidatedAt = nextAttempts >= challenge.maxAttempts ? nowIso : null;
          this.database.db
            .prepare(
              'UPDATE stepup_challenges SET attempts = ?, invalidated_at = ? WHERE id = ?',
            )
            .run(nextAttempts, invalidatedAt, challenge.id);
          if (
            !isOobChallenge &&
            input.countFactorFailure !== false &&
            effectiveFactor.factorType !== 'passkey'
          ) {
            this.incrementFactorFailureInTx(effectiveFactor, nowMs);
          }
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Invalid step-up confirmation code', {
              reason: 'verification_failed',
            }),
          };
        }

        this.database.db
          .prepare(
            'UPDATE stepup_challenges SET attempts = attempts + 1, consumed_at = ? WHERE id = ?',
          )
          .run(nowIso, challenge.id);
        if (!isOobChallenge && effectiveFactor.factorType !== 'passkey') {
          this.resetFactorLockInTx(effectiveFactor);
        }

        input.onVerified?.();

        const updated = this.getChallengeById(challenge.id);
        if (updated === null) {
          throw new Error(`Failed to reload step-up challenge '${challenge.id}'`);
        }
        return { ok: true, challenge: updated };
      },
    );

    if (!outcome.ok) {
      throw outcome.error;
    }
    return outcome.challenge;
  }

  /**
   * Two-phase passkey approval flow (R2 — Step 1):
   * Records a browser assertion attempt and, on success, transitions the challenge to
   * `verified_at` / `verified_acr` / `verified_expires_at` (default 60s single-use)
   * without consuming it yet. Commits lockout increments even on failure.
   */
  public markChallengeVerified(input: {
    readonly challengeId: string;
    readonly expectedOpHash: string;
    readonly verified: boolean;
    readonly acr: StepUpAcr;
    readonly countFactorFailure?: boolean;
    readonly verifiedTtlMs?: number;
    readonly now?: Date;
  }): StepUpChallengeRecord {
    if (!input.verified && this.database.db.isTransaction) {
      throw new Error('Failed markChallengeVerified must not run inside an outer transaction');
    }

    const nowDate = input.now ?? new Date();
    const nowMs = nowDate.getTime();
    const nowIso = nowDate.toISOString();
    const expectedOpHash = input.expectedOpHash.toLowerCase();
    const validatedAcr = StepUpAcrSchema.parse(input.acr);
    const verifiedExpiresAt = new Date(
      nowMs + (input.verifiedTtlMs ?? DEFAULT_STEPUP_VERIFIED_TTL_MS),
    ).toISOString();

    const outcome = this.database.transaction(
      ():
        | { readonly ok: true; readonly challenge: StepUpChallengeRecord }
        | { readonly ok: false; readonly error: GatewayError } => {
        const challenge = this.getChallengeById(input.challengeId);
        if (challenge === null) {
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found'),
          };
        }
        const factor = this.getFactorById(challenge.factorId);
        if (factor === null) {
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up factor not found'),
          };
        }
        // R4-A: OOB self-chat challenges use their own failure bucket and never lock or unlock stepup_factors.
        const isOobChallenge = challenge.codeHash !== null;
        let effectiveFactor = factor;
        if (!isOobChallenge) {
          const lockCheck = this.evaluateFactorLockInTx(factor, nowMs);
          if (lockCheck.locked) {
            return { ok: false, error: lockCheck.error };
          }
          effectiveFactor = lockCheck.factor;
        }
        if (
          challenge.consumedAt !== null ||
          challenge.invalidatedAt !== null ||
          challenge.verifiedAt !== null
        ) {
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge already verified, consumed, or invalidated',
            ),
          };
        }
        if (Date.parse(challenge.expiresAt) <= nowMs) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge expired', {
              reason: 'challenge_expired',
            }),
          };
        }
        if (challenge.attempts >= challenge.maxAttempts) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge attempt limit exceeded',
            ),
          };
        }
        if (!timingSafeHexEqual(challenge.opHash, expectedOpHash)) {
          this.database.db
            .prepare(
              'UPDATE stepup_challenges SET attempts = attempts + 1, invalidated_at = ? WHERE id = ?',
            )
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge is bound to a different operation or parameters',
            ),
          };
        }
        if (!input.verified) {
          const nextAttempts = challenge.attempts + 1;
          const invalidatedAt = nextAttempts >= challenge.maxAttempts ? nowIso : null;
          this.database.db
            .prepare(
              'UPDATE stepup_challenges SET attempts = ?, invalidated_at = ? WHERE id = ?',
            )
            .run(nextAttempts, invalidatedAt, challenge.id);
          if (
            !isOobChallenge &&
            input.countFactorFailure !== false &&
            effectiveFactor.factorType !== 'passkey'
          ) {
            this.incrementFactorFailureInTx(effectiveFactor, nowMs);
          }
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Invalid step-up assertion', {
              reason: 'verification_failed',
            }),
          };
        }

        this.database.db
          .prepare(
            `UPDATE stepup_challenges
             SET attempts = attempts + 1,
                 verified_at = ?,
                 verified_acr = ?,
                 verified_expires_at = ?
             WHERE id = ? AND verified_at IS NULL AND consumed_at IS NULL AND invalidated_at IS NULL`,
          )
          .run(nowIso, validatedAcr, verifiedExpiresAt, challenge.id);
        if (!isOobChallenge && effectiveFactor.factorType !== 'passkey') {
          this.resetFactorLockInTx(effectiveFactor);
        }

        const updated = this.getChallengeById(challenge.id);
        if (updated === null) {
          throw new Error(`Failed to reload verified step-up challenge '${challenge.id}'`);
        }
        return { ok: true, challenge: updated };
      },
    );

    if (!outcome.ok) {
      throw outcome.error;
    }
    return outcome.challenge;
  }

  /**
   * Two-phase passkey approval flow (R2 — Step 2):
   * Atomically consumes a pre-verified challenge bound to `expectedOpHash` within its
   * `verified_expires_at` window (single-use).
   */
  public consumeVerifiedChallenge(input: {
    readonly challengeId: string;
    readonly expectedOpHash: string;
    readonly now?: Date;
  }): StepUpChallengeRecord {
    const nowDate = input.now ?? new Date();
    const nowIso = nowDate.toISOString();
    const expectedOpHash = input.expectedOpHash.toLowerCase();

    const outcome = this.database.transaction(
      ():
        | { readonly ok: true; readonly challenge: StepUpChallengeRecord }
        | { readonly ok: false; readonly error: GatewayError } => {
        const challenge = this.getChallengeById(input.challengeId);
        if (challenge === null) {
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found'),
          };
        }
        if (challenge.consumedAt !== null || challenge.invalidatedAt !== null) {
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge already used or invalidated',
            ),
          };
        }
        if (
          challenge.verifiedAt === null ||
          challenge.verifiedAcr === null ||
          challenge.verifiedExpiresAt === null
        ) {
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge has not been verified',
            ),
          };
        }
        const outerExpiresMs = Date.parse(challenge.expiresAt);
        if (!Number.isFinite(outerExpiresMs) || outerExpiresMs <= nowDate.getTime()) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge expired', {
              reason: 'challenge_expired',
            }),
          };
        }
        const verifiedExpiresMs = Date.parse(challenge.verifiedExpiresAt);
        if (!Number.isFinite(verifiedExpiresMs) || verifiedExpiresMs <= nowDate.getTime()) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Verified step-up challenge has expired',
              { reason: 'challenge_expired' },
            ),
          };
        }
        if (!timingSafeHexEqual(challenge.opHash, expectedOpHash)) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge is bound to a different operation or parameters',
            ),
          };
        }

        const res = this.database.db
          .prepare(
            `UPDATE stepup_challenges
             SET consumed_at = ?
             WHERE id = ?
               AND verified_at IS NOT NULL
               AND consumed_at IS NULL
               AND invalidated_at IS NULL`,
          )
          .run(nowIso, challenge.id);
        if (Number(res.changes) !== 1) {
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge could not be consumed'),
          };
        }

        const updated = this.getChallengeById(challenge.id);
        if (updated === null) {
          throw new Error(`Failed to reload consumed step-up challenge '${challenge.id}'`);
        }
        return { ok: true, challenge: updated };
      },
    );

    if (!outcome.ok) {
      throw outcome.error;
    }
    return outcome.challenge;
  }

  /**
   * Creates a dedicated Proof-of-Possession challenge for WebAuthn passkey enrollment (R12).
   */
  public createPopChallenge(input: {
    readonly id?: string;
    readonly nonce?: string;
    readonly publicKeySpkiSha256: string;
    readonly rpId: string;
    readonly ttlMs?: number;
    readonly now?: Date;
  }): StepUpPopChallengeRecord {
    const nowDate = input.now ?? new Date();
    const createdAt = nowDate.toISOString();
    const expiresAt = new Date(
      nowDate.getTime() + (input.ttlMs ?? DEFAULT_POP_CHALLENGE_TTL_MS),
    ).toISOString();
    const id = input.id ?? `pop_${randomUUID()}`;
    const nonce = input.nonce ?? randomBytes(32).toString('hex');
    if (nonce.trim().length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'PoP challenge nonce must be non-empty', {
        field: 'nonce',
      });
    }
    const publicKeySpkiSha256 = assertSha256Hex(
      input.publicKeySpkiSha256,
      'publicKeySpkiSha256',
    );
    const rpId = input.rpId.trim();
    if (rpId.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'PoP challenge rpId must be non-empty', {
        field: 'rpId',
      });
    }

    return this.database.transaction(() => {
      this.database.db
        .prepare(
          `INSERT INTO stepup_pop_challenges (
            id, nonce, public_key_spki_sha256, rp_id, expires_at, consumed_at, created_at
          ) VALUES (?, ?, ?, ?, ?, NULL, ?)`,
        )
        .run(id, nonce, publicKeySpkiSha256, rpId, expiresAt, createdAt);

      const created = this.getPopChallengeById(id);
      if (created === null) {
        throw new Error(`Failed to reload PoP challenge '${id}'`);
      }
      return created;
    });
  }

  public getPopChallengeById(id: string): StepUpPopChallengeRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM stepup_pop_challenges WHERE id = ?')
      .get(id) as PopChallengeRow | undefined;
    return row === undefined ? null : mapPopChallengeRow(row);
  }

  public consumePopChallenge(input: {
    readonly id: string;
    readonly expectedPublicKeySpkiSha256?: string;
    readonly expectedRpId?: string;
    readonly now?: Date;
  }): StepUpPopChallengeRecord {
    const nowDate = input.now ?? new Date();
    const nowIso = nowDate.toISOString();

    return this.database.transaction(() => {
      const challenge = this.getPopChallengeById(input.id);
      if (challenge === null) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge not found');
      }
      if (challenge.consumedAt !== null) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge already consumed');
      }
      if (Date.parse(challenge.expiresAt) <= nowDate.getTime()) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge expired');
      }
      if (
        input.expectedPublicKeySpkiSha256 !== undefined &&
        !timingSafeHexEqual(
          challenge.publicKeySpkiSha256,
          input.expectedPublicKeySpkiSha256.toLowerCase(),
        )
      ) {
        throw new GatewayError(
          'ERR_STEP_UP_INVALID',
          'Passkey PoP challenge public key digest mismatch',
        );
      }
      if (input.expectedRpId !== undefined && challenge.rpId !== input.expectedRpId) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge rpId mismatch');
      }

      const res = this.database.db
        .prepare(
          'UPDATE stepup_pop_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
        )
        .run(nowIso, challenge.id);
      if (Number(res.changes) !== 1) {
        throw new GatewayError('ERR_STEP_UP_INVALID', 'Passkey PoP challenge already consumed');
      }

      const updated = this.getPopChallengeById(challenge.id);
      if (updated === null) {
        throw new Error(`Failed to reload consumed PoP challenge '${challenge.id}'`);
      }
      return updated;
    });
  }

  public recordBatchExecution(input: {
    readonly batchId: string;
    readonly status: string;
    readonly summary: Record<string, unknown>;
    readonly now?: string;
  }): BatchExecutionRecord {
    const batchId = input.batchId.trim();
    const status = input.status.trim();
    if (batchId.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'batchId must be a non-empty string', {
        field: 'batchId',
      });
    }
    if (status.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'status must be a non-empty string', {
        field: 'status',
      });
    }
    const createdAt = input.now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const existing = this.getBatchExecution(batchId);
      if (existing !== null) {
        throw new GatewayError(
          'ERR_IDEMPOTENCY_CONFLICT',
          `Batch execution '${batchId}' has already been recorded`,
          { batchId },
        );
      }

      this.database.db
        .prepare(
          `INSERT INTO batch_executions (batch_id, status, summary_json, created_at)
           VALUES (?, ?, ?, ?)`,
        )
        .run(batchId, status, JSON.stringify(input.summary), createdAt);

      const created = this.getBatchExecution(batchId);
      if (created === null) {
        throw new Error(`Failed to reload batch execution '${batchId}'`);
      }
      return created;
    });
  }

  public getOobLockState(): {
    readonly failedAttempts: number;
    readonly lockedUntil: string | null;
    readonly lastFailedAt: string | null;
  } {
    const row = this.database.db
      .prepare('SELECT failed_attempts, locked_until, last_failed_at FROM stepup_oob_lock WHERE id = 1')
      .get() as
      | {
          readonly failed_attempts: number;
          readonly locked_until: string | null;
          readonly last_failed_at: string | null;
        }
      | undefined;
    if (row === undefined) {
      return { failedAttempts: 0, lockedUntil: null, lastFailedAt: null };
    }
    return {
      failedAttempts: row.failed_attempts,
      lockedUntil: row.locked_until,
      lastFailedAt: row.last_failed_at,
    };
  }

  public recordOobFailure(nowMs: number): {
    readonly failedAttempts: number;
    readonly lockedUntil: string | null;
  } {
    return this.database.transaction(() => {
      const current = this.getOobLockState();
      const nextFailedAttempts = current.failedAttempts + 1;
      const backoffMs = computeFactorLockoutBackoffMs(nextFailedAttempts);
      const lockedUntil = backoffMs !== null ? new Date(nowMs + backoffMs).toISOString() : null;
      this.database.db
        .prepare(
          'UPDATE stepup_oob_lock SET failed_attempts = ?, locked_until = ?, last_failed_at = ? WHERE id = 1',
        )
        .run(nextFailedAttempts, lockedUntil, new Date(nowMs).toISOString());
      return { failedAttempts: nextFailedAttempts, lockedUntil };
    });
  }

  public resetOobLock(): void {
    this.database.db
      .prepare(
        'UPDATE stepup_oob_lock SET failed_attempts = 0, locked_until = NULL, last_failed_at = NULL WHERE id = 1',
      )
      .run();
  }

  public purgeExpiredChallenges(nowMs: number): number {
    const challengeCutoff = new Date(nowMs - 24 * 60 * 60 * 1000).toISOString();
    const popCutoff = challengeCutoff;
    const batchCutoff = new Date(nowMs - 30 * 24 * 60 * 60 * 1000).toISOString();
    return this.database.transaction(() => {
      const challenges = this.database.db
        .prepare('DELETE FROM stepup_challenges WHERE expires_at <= ?')
        .run(challengeCutoff);
      const pop = this.database.db
        .prepare('DELETE FROM stepup_pop_challenges WHERE expires_at <= ?')
        .run(popCutoff);
      const batches = this.database.db
        .prepare('DELETE FROM batch_executions WHERE created_at <= ?')
        .run(batchCutoff);
      return Number(challenges.changes) + Number(pop.changes) + Number(batches.changes);
    });
  }

  public getBatchExecution(batchId: string): BatchExecutionRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM batch_executions WHERE batch_id = ?')
      .get(batchId) as BatchExecutionRow | undefined;
    return row === undefined ? null : mapBatchExecutionRow(row);
  }
}
