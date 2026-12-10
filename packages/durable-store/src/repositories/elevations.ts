import {
  ElevationActionSchema,
  ElevationRateLimitSchema,
  ElevationTargetModeSchema,
  GatewayError,
  MAX_ELEVATION_BUDGET,
  MAX_ELEVATION_TTL_SECONDS,
  MIN_ELEVATION_TTL_SECONDS,
  MIN_ELEVATION_TTL_SKEW_SECONDS,
  MandateApprovalModeSchema,
  StepUpAcrSchema,
  type ElevationAction,
  type ElevationRateLimit,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type { CreateElevationGrantInput, ElevationGrantRecord } from '../types.js';

interface ElevationGrantRow {
  readonly id: string;
  readonly account_id: string;
  readonly token_id: string;
  readonly actions_json: string;
  readonly target_mode: string;
  readonly alias_ids_json: string;
  readonly budget_total: number;
  readonly budget_remaining: number;
  readonly rate_limit_count: number | null;
  readonly rate_limit_period_seconds: number | null;
  readonly approval_mode: string;
  readonly approver_acr: string;
  readonly reason: string;
  readonly expires_at: string;
  readonly revoked_at: string | null;
  readonly created_at: string;
}

function parseStringArray(json: string): string[] {
  const parsed: unknown = JSON.parse(json);
  if (!Array.isArray(parsed)) {
    throw new Error('Expected JSON string array');
  }
  return parsed.map((v) => String(v));
}

function mapRowToGrant(row: ElevationGrantRow): ElevationGrantRecord {
  const actions: ElevationAction[] = parseStringArray(row.actions_json).map((a) =>
    ElevationActionSchema.parse(a),
  );
  const rateLimit: ElevationRateLimit | null =
    row.rate_limit_count !== null && row.rate_limit_period_seconds !== null
      ? {
          count: row.rate_limit_count,
          periodSeconds: row.rate_limit_period_seconds,
        }
      : null;

  return {
    id: row.id,
    accountId: row.account_id,
    tokenId: row.token_id,
    actions,
    targetMode: ElevationTargetModeSchema.parse(row.target_mode),
    aliasIds: parseStringArray(row.alias_ids_json),
    budgetTotal: row.budget_total,
    budgetRemaining: row.budget_remaining,
    rateLimit,
    approvalMode: MandateApprovalModeSchema.parse(row.approval_mode),
    approverAcr: StepUpAcrSchema.parse(row.approver_acr),
    reason: row.reason,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
  };
}

function assertValidElevationExpiry(
  expiresAt: string,
  nowIso: string,
  ttlReferenceNowIso?: string,
): void {
  const expiresMs = Date.parse(expiresAt);
  const nowMs = Date.parse(nowIso);
  if (!Number.isFinite(expiresMs) || !Number.isFinite(nowMs)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Elevation grant expiresAt must be a valid ISO-8601 timestamp',
      { field: 'expiresAt' },
    );
  }
  let refMs = nowMs;
  if (ttlReferenceNowIso !== undefined) {
    const parsedRef = Date.parse(ttlReferenceNowIso);
    if (Number.isFinite(parsedRef)) {
      refMs = Math.min(nowMs, parsedRef);
    }
  }
  const remainingMs = expiresMs - nowMs;
  const ttlFromRefMs = expiresMs - refMs;
  const minMs = (MIN_ELEVATION_TTL_SECONDS - MIN_ELEVATION_TTL_SKEW_SECONDS) * 1000;
  const maxMs = MAX_ELEVATION_TTL_SECONDS * 1000;
  if (remainingMs <= 0 || ttlFromRefMs < minMs || remainingMs > maxMs) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Elevation grant TTL must be between ${MIN_ELEVATION_TTL_SECONDS}s and ${MAX_ELEVATION_TTL_SECONDS}s`,
      {
        field: 'expiresAt',
        minSeconds: MIN_ELEVATION_TTL_SECONDS,
        maxSeconds: MAX_ELEVATION_TTL_SECONDS,
      },
    );
  }
}

export class ElevationsRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  public create(input: CreateElevationGrantInput): ElevationGrantRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `elv_${randomUUID()}`;

    const actions: ElevationAction[] = [
      ...new Set(input.actions.map((action) => ElevationActionSchema.parse(action))),
    ];
    if (actions.length === 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Elevation grant must authorize at least one action',
        { field: 'actions' },
      );
    }

    const targetMode = ElevationTargetModeSchema.parse(input.targetMode ?? 'whitelist');
    const approvalMode = MandateApprovalModeSchema.parse(input.approvalMode ?? 'required');
    if (targetMode === 'all_except_blacklist' && approvalMode === 'auto') {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation grant approvalMode 'auto' is forbidden when targetMode is 'all_except_blacklist'`,
        { fields: ['targetMode', 'approvalMode'] },
      );
    }

    const rawAliasIds = input.aliasIds ?? [];
    const aliasIds = [...new Set(rawAliasIds.map((a) => a.trim()).filter((a) => a.length > 0))];
    if (targetMode === 'whitelist' && aliasIds.length === 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation grant with targetMode 'whitelist' requires at least one aliasId`,
        { field: 'aliasIds' },
      );
    }
    if (targetMode === 'all_except_blacklist' && aliasIds.length > 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation grant with targetMode 'all_except_blacklist' must have empty aliasIds`,
        { field: 'aliasIds' },
      );
    }

    if (
      !Number.isInteger(input.budgetTotal) ||
      input.budgetTotal < 1 ||
      input.budgetTotal > MAX_ELEVATION_BUDGET
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Elevation grant budgetTotal must be an integer between 1 and ${MAX_ELEVATION_BUDGET}`,
        { field: 'budgetTotal' },
      );
    }

    let rateLimit: ElevationRateLimit | null = null;
    if (input.rateLimit !== undefined && input.rateLimit !== null) {
      const parsedRate = ElevationRateLimitSchema.safeParse(input.rateLimit);
      if (!parsedRate.success) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Elevation grant rateLimit must specify integer count (1..1000) and periodSeconds (60..3600)',
          { field: 'rateLimit' },
        );
      }
      rateLimit = parsedRate.data;
    }

    const approverAcr = StepUpAcrSchema.parse(input.approverAcr);
    const reason = input.reason.trim();
    if (reason.length === 0 || reason.length > 256) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Elevation grant reason must be between 1 and 256 characters',
        { field: 'reason' },
      );
    }

    assertValidElevationExpiry(input.expiresAt, now, input.ttlReferenceNow);

    return this.database.transaction(() => {
      const account = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      const token = this.database.db
        .prepare('SELECT id FROM tokens WHERE id = ?')
        .get(input.tokenId) as { id: string } | undefined;
      if (token === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Token '${input.tokenId}' not found`);
      }

      this.database.db
        .prepare(
          `INSERT INTO elevation_grants (
            id, account_id, token_id, actions_json, target_mode, alias_ids_json,
            budget_total, budget_remaining, rate_limit_count, rate_limit_period_seconds,
            approval_mode, approver_acr, reason, expires_at, revoked_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
        )
        .run(
          id,
          input.accountId,
          input.tokenId,
          JSON.stringify(actions),
          targetMode,
          JSON.stringify(aliasIds),
          input.budgetTotal,
          input.budgetTotal,
          rateLimit?.count ?? null,
          rateLimit?.periodSeconds ?? null,
          approvalMode,
          approverAcr,
          reason,
          input.expiresAt,
          now,
        );

      const created = this.getById(id);
      if (created === null) {
        throw new Error(`Failed to reload created elevation grant '${id}'`);
      }
      return created;
    });
  }

  public getById(grantId: string): ElevationGrantRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM elevation_grants WHERE id = ?')
      .get(grantId) as ElevationGrantRow | undefined;
    return row === undefined ? null : mapRowToGrant(row);
  }

  public list(options?: {
    readonly accountId?: string;
    readonly tokenId?: string;
    readonly includeInactive?: boolean;
    readonly now?: string;
  }): ElevationGrantRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];

    if (options?.accountId !== undefined) {
      clauses.push('account_id = ?');
      params.push(options.accountId);
    }
    if (options?.tokenId !== undefined) {
      clauses.push('token_id = ?');
      params.push(options.tokenId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.database.db
      .prepare(`SELECT * FROM elevation_grants ${where} ORDER BY created_at ASC, id ASC`)
      .all(...params) as unknown as ElevationGrantRow[];

    let result = rows.map(mapRowToGrant);
    if (!(options?.includeInactive ?? true)) {
      const nowMs = Date.parse(options?.now ?? new Date().toISOString());
      result = result.filter((g) => g.revokedAt === null && Date.parse(g.expiresAt) > nowMs);
    }
    return result;
  }

  public revoke(grantId: string, now?: string): ElevationGrantRecord {
    const revokedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(grantId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Elevation grant '${grantId}' not found`);
      }
      if (current.revokedAt === null) {
        this.database.db
          .prepare('UPDATE elevation_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
          .run(revokedAt, grantId);
      }
      const updated = this.getById(grantId);
      if (updated === null) {
        throw new Error(`Failed to reload revoked elevation grant '${grantId}'`);
      }
      return updated;
    });
  }

  /**
   * Revokes all active elevation grants on `accountId` that explicitly reference `aliasId`
   * (H2: alias JID mutation safety).
   */
  public revokeByAliasId(
    accountId: string,
    aliasId: string,
    now?: string,
  ): ElevationGrantRecord[] {
    const revokedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const rows = this.database.db
        .prepare(
          'SELECT * FROM elevation_grants WHERE account_id = ? AND revoked_at IS NULL ORDER BY created_at ASC',
        )
        .all(accountId) as unknown as ElevationGrantRow[];

      const revoked: ElevationGrantRecord[] = [];
      const updateStmt = this.database.db.prepare(
        'UPDATE elevation_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
      );

      for (const row of rows) {
        const aliasIds = parseStringArray(row.alias_ids_json);
        if (!aliasIds.includes(aliasId)) {
          continue;
        }
        updateStmt.run(revokedAt, row.id);
        const reloaded = this.getById(row.id);
        if (reloaded !== null) {
          revoked.push(reloaded);
        }
      }

      return revoked;
    });
  }

  /**
   * Atomically validates active status and decrements `budget_remaining` by 1.
   */
  public debitBudget(grantId: string, nowIso?: string): ElevationGrantRecord {
    const now = nowIso ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(grantId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Elevation grant '${grantId}' not found`);
      }
      if (current.revokedAt !== null) {
        throw new GatewayError('ERR_ELEVATION_REVOKED', `Elevation grant '${grantId}' is revoked`);
      }
      if (Date.parse(current.expiresAt) <= Date.parse(now)) {
        throw new GatewayError(
          'ERR_ELEVATION_EXPIRED',
          `Elevation grant '${grantId}' has expired`,
        );
      }

      const result = this.database.db
        .prepare(
          `UPDATE elevation_grants
           SET budget_remaining = budget_remaining - 1
           WHERE id = ?
             AND revoked_at IS NULL
             AND budget_remaining >= 1`,
        )
        .run(grantId);

      if (Number(result.changes) !== 1) {
        throw new GatewayError(
          'ERR_ELEVATION_BUDGET_EXCEEDED',
          `Elevation grant '${grantId}' has no remaining budget`,
        );
      }

      const updated = this.getById(grantId);
      if (updated === null) {
        throw new Error(`Failed to reload elevation grant '${grantId}' after budget debit`);
      }
      return updated;
    });
  }

  /**
   * Atomically refunds 1 unit of budget back to `budget_remaining` (capped at `budget_total`).
   */
  public refundBudget(grantId: string): ElevationGrantRecord | null {
    return this.database.transaction(() => {
      this.database.db
        .prepare(
          `UPDATE elevation_grants
           SET budget_remaining = MIN(budget_total, budget_remaining + 1)
           WHERE id = ?`,
        )
        .run(grantId);
      return this.getById(grantId);
    });
  }
}
