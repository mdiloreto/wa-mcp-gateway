import { GatewayError, SHA256_HEX_REGEX } from '@wa-mcp-gateway/core-contracts';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  StepUpBootstrapRecord,
  StepUpChallengeRecord,
  StepUpFactorRecord,
  StepUpFactorType,
} from '../types.js';

export const DEFAULT_STEPUP_MAX_ATTEMPTS = 5;
export const DEFAULT_STEPUP_CHALLENGE_TTL_MS = 5 * 60 * 1000;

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
}

interface ChallengeRow {
  readonly id: string;
  readonly factor_id: string;
  readonly operation: string;
  readonly op_hash: string;
  readonly code_hash: string | null;
  readonly attempts: number;
  readonly max_attempts: number;
  readonly expires_at: string;
  readonly consumed_at: string | null;
  readonly invalidated_at: string | null;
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
  const factorType: StepUpFactorType = row.factor_type === 'totp' ? 'totp' : 'passphrase';
  return {
    id: row.id,
    factorType,
    label: row.label,
    metadata,
    active: row.active === 1,
    createdAt: row.created_at,
    revokedAt: row.revoked_at,
  };
}

function mapChallengeRow(row: ChallengeRow): StepUpChallengeRecord {
  return {
    id: row.id,
    factorId: row.factor_id,
    operation: row.operation,
    opHash: row.op_hash,
    codeHash: row.code_hash,
    attempts: row.attempts,
    maxAttempts: row.max_attempts,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    invalidatedAt: row.invalidated_at,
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
        factorType: input.factorType,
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
        .run(id, input.factorType, input.label, JSON.stringify(input.metadata), now);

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

  public listActiveFactors(): StepUpFactorRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM stepup_factors WHERE active = 1 AND revoked_at IS NULL ORDER BY created_at ASC')
      .all() as unknown as FactorRow[];
    return rows.map(mapFactorRow);
  }

  public hasEnrolledFactor(): boolean {
    const row = this.database.db
      .prepare('SELECT COUNT(*) AS count FROM stepup_factors WHERE active = 1 AND revoked_at IS NULL')
      .get() as { count: number } | undefined;
    return (row?.count ?? 0) > 0;
  }

  public createChallenge(input: {
    readonly id?: string;
    readonly factorId: string;
    readonly operation: string;
    readonly opHash: string;
    readonly codeHash?: string | null;
    readonly maxAttempts?: number;
    readonly ttlMs?: number;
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
    const maxAttempts = input.maxAttempts ?? DEFAULT_STEPUP_MAX_ATTEMPTS;

    return this.database.transaction(() => {
      const factor = this.getFactorById(input.factorId);
      if (!factor?.active) {
        throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'No active step-up factor enrolled');
      }

      this.database.db
        .prepare(
          `INSERT INTO stepup_challenges (
            id, factor_id, operation, op_hash, code_hash,
            attempts, max_attempts, expires_at, consumed_at, invalidated_at, created_at
          ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, NULL, NULL, ?)`,
        )
        .run(
          id,
          input.factorId,
          input.operation,
          opHash,
          codeHash,
          maxAttempts,
          expiresAt,
          createdAt,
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

  /**
   * Atomically evaluates and updates challenge attempt state.
   * Rejects expired, consumed, invalidated, exhausted, or mismatched `opHash` challenges
   * with `ERR_STEP_UP_INVALID`, invalidating the challenge on mismatch or max attempts.
   */
  public recordChallengeAttempt(input: {
    readonly challengeId: string;
    readonly expectedOpHash: string;
    readonly verified: boolean;
    readonly now?: Date;
  }): StepUpChallengeRecord {
    const nowIso = (input.now ?? new Date()).toISOString();
    const expectedOpHash = input.expectedOpHash.toLowerCase();

    // Commit state mutations (attempts / invalidated_at) BEFORE throwing on failure,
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
        if (challenge.consumedAt !== null || challenge.invalidatedAt !== null) {
          return {
            ok: false,
            error: new GatewayError(
              'ERR_STEP_UP_INVALID',
              'Step-up challenge already used or invalidated',
            ),
          };
        }
        if (Date.parse(challenge.expiresAt) <= Date.parse(nowIso)) {
          this.database.db
            .prepare('UPDATE stepup_challenges SET invalidated_at = ? WHERE id = ?')
            .run(nowIso, challenge.id);
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge expired'),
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

        // Cross-operation replay immediately invalidates the challenge.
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
          return {
            ok: false,
            error: new GatewayError('ERR_STEP_UP_INVALID', 'Invalid step-up confirmation code'),
          };
        }

        this.database.db
          .prepare(
            'UPDATE stepup_challenges SET attempts = attempts + 1, consumed_at = ? WHERE id = ?',
          )
          .run(nowIso, challenge.id);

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
}
