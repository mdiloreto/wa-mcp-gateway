import {
  GatewayError,
  MandateActionSchema,
  MandateApprovalModeSchema,
  type MandateAction,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  CreateMandateInput,
  MandateRecord,
  RenewMandateInput,
} from '../types.js';

interface MandateRow {
  readonly id: string;
  readonly version: number;
  readonly previous_mandate_id: string | null;
  readonly account_id: string;
  readonly token_ids_json: string;
  readonly alias_ids_json: string;
  readonly actions_json: string;
  readonly budget_total: number;
  readonly budget_remaining: number;
  readonly expires_at: string;
  readonly revoked_at: string | null;
  readonly approval_mode: string;
  readonly created_at: string;
}

function parseStringArray(json: string): string[] {
  const parsed: unknown = JSON.parse(json);
  if (!Array.isArray(parsed)) {
    throw new Error('Expected JSON string array');
  }
  return parsed.map((v) => String(v));
}

function mapRowToMandate(row: MandateRow): MandateRecord {
  const actions: MandateAction[] = parseStringArray(row.actions_json).map((a) =>
    MandateActionSchema.parse(a),
  );
  return {
    id: row.id,
    version: row.version,
    previousMandateId: row.previous_mandate_id,
    accountId: row.account_id,
    tokenIds: parseStringArray(row.token_ids_json),
    aliasIds: parseStringArray(row.alias_ids_json),
    actions,
    budgetTotal: row.budget_total,
    budgetRemaining: row.budget_remaining,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    approvalMode: MandateApprovalModeSchema.parse(row.approval_mode),
    createdAt: row.created_at,
  };
}

function assertNonEmptyUnique(values: readonly string[], field: string): string[] {
  const unique = [...new Set(values.map((v) => v.trim()).filter((v) => v.length > 0))];
  if (unique.length === 0) {
    throw new GatewayError('ERR_VALIDATION', `Mandate '${field}' must be a non-empty list`, {
      field,
    });
  }
  return unique;
}

export class MandatesRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  public create(input: CreateMandateInput): MandateRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `mnd_${randomUUID()}`;
    const tokenIds = assertNonEmptyUnique(input.tokenIds, 'tokenIds');
    const aliasIds = assertNonEmptyUnique(input.aliasIds, 'aliasIds');
    const actions = [
      ...new Set(input.actions.map((action) => MandateActionSchema.parse(action))),
    ];
    if (actions.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Mandate must authorize at least one action', {
        field: 'actions',
      });
    }
    if (!Number.isInteger(input.budgetTotal) || input.budgetTotal < 0) {
      throw new GatewayError('ERR_VALIDATION', 'Mandate budgetTotal must be a non-negative integer', {
        field: 'budgetTotal',
      });
    }
    const approvalMode = MandateApprovalModeSchema.parse(input.approvalMode ?? 'required');

    return this.database.transaction(() => {
      const account = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      this.database.db
        .prepare(
          `INSERT INTO mandates (
            id, version, previous_mandate_id, account_id,
            token_ids_json, alias_ids_json, actions_json,
            budget_total, budget_remaining, expires_at, revoked_at, approval_mode, created_at
          ) VALUES (?, 1, NULL, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .run(
          id,
          input.accountId,
          JSON.stringify(tokenIds),
          JSON.stringify(aliasIds),
          JSON.stringify(actions),
          input.budgetTotal,
          input.budgetTotal,
          input.expiresAt,
          approvalMode,
          now,
        );

      const created = this.getById(id);
      if (created === null) {
        throw new Error(`Failed to reload created mandate '${id}'`);
      }
      return created;
    });
  }

  /**
   * Renews a mandate by creating a new versioned row linked via `previous_mandate_id`.
   * Prior mandate rows are NEVER deleted, preserving complete version history.
   */
  public renew(input: RenewMandateInput): MandateRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `mnd_${randomUUID()}`;

    return this.database.transaction(() => {
      const prev = this.getById(input.previousMandateId);
      if (prev === null) {
        throw new GatewayError(
          'ERR_NOT_FOUND',
          `Previous mandate '${input.previousMandateId}' not found`,
        );
      }

      const tokenIds = assertNonEmptyUnique(input.tokenIds ?? prev.tokenIds, 'tokenIds');
      const aliasIds = assertNonEmptyUnique(input.aliasIds ?? prev.aliasIds, 'aliasIds');
      const actions = [
        ...new Set((input.actions ?? prev.actions).map((a) => MandateActionSchema.parse(a))),
      ];
      if (actions.length === 0) {
        throw new GatewayError('ERR_VALIDATION', 'Mandate must authorize at least one action', {
          field: 'actions',
        });
      }
      const budgetTotal = input.budgetTotal ?? prev.budgetTotal;
      if (!Number.isInteger(budgetTotal) || budgetTotal < 0) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Mandate budgetTotal must be a non-negative integer',
          { field: 'budgetTotal' },
        );
      }
      const approvalMode = MandateApprovalModeSchema.parse(
        input.approvalMode ?? prev.approvalMode,
      );

      if (input.revokePrevious && prev.revokedAt === null) {
        this.database.db
          .prepare('UPDATE mandates SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
          .run(now, prev.id);
      }

      this.database.db
        .prepare(
          `INSERT INTO mandates (
            id, version, previous_mandate_id, account_id,
            token_ids_json, alias_ids_json, actions_json,
            budget_total, budget_remaining, expires_at, revoked_at, approval_mode, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .run(
          id,
          prev.version + 1,
          prev.id,
          prev.accountId,
          JSON.stringify(tokenIds),
          JSON.stringify(aliasIds),
          JSON.stringify(actions),
          budgetTotal,
          budgetTotal,
          input.expiresAt,
          approvalMode,
          now,
        );

      const created = this.getById(id);
      if (created === null) {
        throw new Error(`Failed to reload renewed mandate '${id}'`);
      }
      return created;
    });
  }

  public revoke(mandateId: string, now?: string): MandateRecord {
    const revokedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(mandateId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Mandate '${mandateId}' not found`);
      }
      if (current.revokedAt === null) {
        this.database.db
          .prepare('UPDATE mandates SET revoked_at = ? WHERE id = ?')
          .run(revokedAt, mandateId);
      }
      const updated = this.getById(mandateId);
      if (updated === null) {
        throw new Error(`Failed to reload revoked mandate '${mandateId}'`);
      }
      return updated;
    });
  }

  public getById(mandateId: string): MandateRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM mandates WHERE id = ?')
      .get(mandateId) as MandateRow | undefined;
    return row === undefined ? null : mapRowToMandate(row);
  }

  public listByAccount(
    accountId: string,
    options?: { readonly includeInactive?: boolean; readonly now?: string },
  ): MandateRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM mandates WHERE account_id = ? ORDER BY created_at ASC, version ASC')
      .all(accountId) as unknown as MandateRow[];
    const all = rows.map(mapRowToMandate);
    if (options?.includeInactive ?? true) {
      return all;
    }
    const nowMs = Date.parse(options?.now ?? new Date().toISOString());
    return all.filter((m) => m.revokedAt === null && Date.parse(m.expiresAt) > nowMs);
  }

  /**
   * Returns the complete version lineage from oldest ancestor (v1) to `mandateId`.
   */
  public getVersionChain(mandateId: string): MandateRecord[] {
    const chain: MandateRecord[] = [];
    const seen = new Set<string>();
    let currentId: string | null = mandateId;

    while (currentId !== null && !seen.has(currentId)) {
      seen.add(currentId);
      const record = this.getById(currentId);
      if (record === null) {
        break;
      }
      chain.unshift(record);
      currentId = record.previousMandateId;
    }

    return chain;
  }

  /**
   * Atomically validates active status and decrements `budget_remaining` by 1.
   * Must be called inside a transaction (or opens one via `database.transaction`).
   */
  public decrementBudgetAtomic(mandateId: string, nowIso?: string): MandateRecord {
    const now = nowIso ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(mandateId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Mandate '${mandateId}' not found`);
      }
      if (current.revokedAt !== null) {
        throw new GatewayError('ERR_MANDATE_REVOKED', `Mandate '${mandateId}' is revoked`);
      }
      if (Date.parse(current.expiresAt) <= Date.parse(now)) {
        throw new GatewayError('ERR_MANDATE_EXPIRED', `Mandate '${mandateId}' has expired`);
      }

      const result = this.database.db
        .prepare(
          `UPDATE mandates
           SET budget_remaining = budget_remaining - 1
           WHERE id = ?
             AND revoked_at IS NULL
             AND budget_remaining >= 1`,
        )
        .run(mandateId);

      if (Number(result.changes) !== 1) {
        throw new GatewayError(
          'ERR_MANDATE_BUDGET_EXCEEDED',
          `Mandate '${mandateId}' has no remaining budget`,
        );
      }

      const updated = this.getById(mandateId);
      if (updated === null) {
        throw new Error(`Failed to reload mandate '${mandateId}' after budget decrement`);
      }
      return updated;
    });
  }

  /**
   * Atomically refunds 1 unit of budget back to `budget_remaining` (capped at `budget_total`).
   */
  public refundBudgetAtomic(mandateId: string): MandateRecord | null {
    return this.database.transaction(() => {
      this.database.db
        .prepare(
          `UPDATE mandates
           SET budget_remaining = MIN(budget_total, budget_remaining + 1)
           WHERE id = ?`,
        )
        .run(mandateId);
      return this.getById(mandateId);
    });
  }
}
