import {
  GatewayError,
  MandateApprovalModeSchema,
  PolicyProfileSchema,
  type PolicyProfile,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type { PolicyQuotas, PolicyRecord, UpsertPolicyInput } from '../types.js';

interface PolicyRow {
  readonly id: string;
  readonly account_id: string;
  readonly alias_id: string | null;
  readonly profiles_json: string;
  readonly approval_default: string;
  readonly quotas_json: string;
  readonly created_at: string;
  readonly updated_at: string;
}

function mapRowToPolicy(row: PolicyRow): PolicyRecord {
  const rawProfiles: unknown = JSON.parse(row.profiles_json);
  const profiles: PolicyProfile[] = Array.isArray(rawProfiles)
    ? rawProfiles.map((p) => PolicyProfileSchema.parse(p))
    : ['read-only'];
  const rawQuotas: unknown = JSON.parse(row.quotas_json);
  const quotas: PolicyQuotas =
    typeof rawQuotas === 'object' && rawQuotas !== null ? rawQuotas : {};

  return {
    id: row.id,
    accountId: row.account_id,
    aliasId: row.alias_id,
    profiles,
    approvalDefault: MandateApprovalModeSchema.parse(row.approval_default),
    quotas,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class PoliciesRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  public upsert(input: UpsertPolicyInput): PolicyRecord {
    const now = input.now ?? new Date().toISOString();
    if (input.profiles.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Policy must specify at least one profile');
    }
    const profiles = [...new Set(input.profiles.map((p) => PolicyProfileSchema.parse(p)))];
    const approvalDefault = MandateApprovalModeSchema.parse(input.approvalDefault ?? 'required');
    const quotasJson = JSON.stringify(input.quotas ?? {});
    const aliasId = input.aliasId ?? null;

    return this.database.transaction(() => {
      const accountExists = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (accountExists === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      const existing = (
        aliasId === null
          ? this.database.db
              .prepare('SELECT * FROM policies WHERE account_id = ? AND alias_id IS NULL')
              .get(input.accountId)
          : this.database.db
              .prepare('SELECT * FROM policies WHERE account_id = ? AND alias_id = ?')
              .get(input.accountId, aliasId)
      ) as PolicyRow | undefined;

      if (existing !== undefined) {
        this.database.db
          .prepare(
            `UPDATE policies SET
              profiles_json = ?,
              approval_default = ?,
              quotas_json = ?,
              updated_at = ?
            WHERE id = ?`,
          )
          .run(JSON.stringify(profiles), approvalDefault, quotasJson, now, existing.id);

        const reloaded = this.database.db
          .prepare('SELECT * FROM policies WHERE id = ?')
          .get(existing.id) as PolicyRow | undefined;
        if (reloaded === undefined) {
          throw new Error(`Failed to reload updated policy '${existing.id}'`);
        }
        return mapRowToPolicy(reloaded);
      }

      const id = `pol_${randomUUID()}`;
      this.database.db
        .prepare(
          `INSERT INTO policies (
            id, account_id, alias_id, profiles_json, approval_default, quotas_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.accountId,
          aliasId,
          JSON.stringify(profiles),
          approvalDefault,
          quotasJson,
          now,
          now,
        );

      const created = this.database.db
        .prepare('SELECT * FROM policies WHERE id = ?')
        .get(id) as PolicyRow | undefined;
      if (created === undefined) {
        throw new Error(`Failed to reload created policy '${id}'`);
      }
      return mapRowToPolicy(created);
    });
  }

  public getAccountPolicy(accountId: string): PolicyRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM policies WHERE account_id = ? AND alias_id IS NULL')
      .get(accountId) as PolicyRow | undefined;
    return row === undefined ? null : mapRowToPolicy(row);
  }

  public getEffectivePolicy(accountId: string, aliasId?: string | null): PolicyRecord | null {
    if (aliasId !== undefined && aliasId !== null) {
      const chatRow = this.database.db
        .prepare('SELECT * FROM policies WHERE account_id = ? AND alias_id = ?')
        .get(accountId, aliasId) as PolicyRow | undefined;
      if (chatRow !== undefined) {
        return mapRowToPolicy(chatRow);
      }
    }
    return this.getAccountPolicy(accountId);
  }

  public listByAccount(accountId: string): PolicyRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM policies WHERE account_id = ? ORDER BY alias_id IS NOT NULL, id ASC')
      .all(accountId) as unknown as PolicyRow[];
    return rows.map(mapRowToPolicy);
  }
}
