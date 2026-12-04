import {
  AliasTypeSchema,
  GatewayError,
  isSelfChatJid,
  normalizeJid,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AliasRecord,
  CreateAliasInput,
  UpdateAliasInput,
} from '../types.js';

interface AliasRow {
  readonly alias_id: string;
  readonly account_id: string;
  readonly alias_name: string;
  readonly jid: string;
  readonly kind: string;
  readonly display_name: string;
  readonly allowlisted: number;
  readonly created_at: string;
  readonly updated_at: string;
}

function mapRowToAlias(row: AliasRow): AliasRecord {
  return {
    id: row.alias_id,
    accountId: row.account_id,
    alias: row.alias_name,
    type: AliasTypeSchema.parse(row.kind),
    displayName: row.display_name,
    jid: row.jid,
    allowlisted: row.allowlisted === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class AliasesRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  private assertNotSelfChat(accountId: string, normalizedJid: string): void {
    const row = this.database.db
      .prepare('SELECT self_pn_jid, self_lid_jid FROM accounts WHERE id = ?')
      .get(accountId) as { self_pn_jid: string | null; self_lid_jid: string | null } | undefined;

    if (row === undefined) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }

    if (
      isSelfChatJid(normalizedJid, {
        pnJid: row.self_pn_jid,
        lidJid: row.self_lid_jid,
      })
    ) {
      throw new GatewayError(
        'ERR_FORBIDDEN_SELF_CHAT',
        'Cannot register an alias pointing to the account self-chat JID',
      );
    }
  }

  public create(input: CreateAliasInput): AliasRecord {
    const now = input.now ?? new Date().toISOString();
    const aliasId = input.id ?? `als_${randomUUID()}`;
    const kind = AliasTypeSchema.parse(input.type);
    const normalizedJid = normalizeJid(input.jid);

    return this.database.transaction(() => {
      this.assertNotSelfChat(input.accountId, normalizedJid);

      const duplicate = this.database.db
        .prepare('SELECT alias_id FROM aliases WHERE account_id = ? AND alias_name = ?')
        .get(input.accountId, input.alias) as { alias_id: string } | undefined;
      if (duplicate !== undefined) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Alias '${input.alias}' already exists for account '${input.accountId}'`,
        );
      }

      this.database.db
        .prepare(
          `INSERT INTO aliases (
            alias_id, account_id, alias_name, jid, kind, display_name, allowlisted, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          aliasId,
          input.accountId,
          input.alias,
          normalizedJid,
          kind,
          input.displayName,
          input.allowlisted ? 1 : 0,
          now,
          now,
        );

      const created = this.getById(aliasId);
      if (created === null) {
        throw new Error(`Failed to reload created alias '${aliasId}'`);
      }
      return created;
    });
  }

  public getById(aliasId: string): AliasRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM aliases WHERE alias_id = ?')
      .get(aliasId) as AliasRow | undefined;
    return row === undefined ? null : mapRowToAlias(row);
  }

  public getByName(accountId: string, aliasName: string): AliasRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM aliases WHERE account_id = ? AND alias_name = ?')
      .get(accountId, aliasName) as AliasRow | undefined;
    return row === undefined ? null : mapRowToAlias(row);
  }

  public getByJid(accountId: string, jid: string): AliasRecord | null {
    const normalized = normalizeJid(jid);
    const row = this.database.db
      .prepare('SELECT * FROM aliases WHERE account_id = ? AND jid = ?')
      .get(accountId, normalized) as AliasRow | undefined;
    return row === undefined ? null : mapRowToAlias(row);
  }

  public listByAccount(accountId: string): AliasRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM aliases WHERE account_id = ? ORDER BY alias_name ASC')
      .all(accountId) as unknown as AliasRow[];
    return rows.map(mapRowToAlias);
  }

  public update(aliasId: string, input: UpdateAliasInput): AliasRecord {
    const now = input.now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(aliasId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Alias '${aliasId}' not found`);
      }

      const nextJid = input.jid !== undefined ? normalizeJid(input.jid) : current.jid;
      this.assertNotSelfChat(current.accountId, nextJid);

      const nextAliasName = input.alias ?? current.alias;
      if (nextAliasName !== current.alias) {
        const duplicate = this.database.db
          .prepare(
            'SELECT alias_id FROM aliases WHERE account_id = ? AND alias_name = ? AND alias_id != ?',
          )
          .get(current.accountId, nextAliasName, aliasId) as { alias_id: string } | undefined;
        if (duplicate !== undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Alias '${nextAliasName}' already exists for account '${current.accountId}'`,
          );
        }
      }

      const nextType = input.type !== undefined ? AliasTypeSchema.parse(input.type) : current.type;
      const nextAllowlisted = input.allowlisted ?? current.allowlisted;

      this.database.db
        .prepare(
          `UPDATE aliases SET
            alias_name = ?,
            jid = ?,
            kind = ?,
            display_name = ?,
            allowlisted = ?,
            updated_at = ?
          WHERE alias_id = ?`,
        )
        .run(
          nextAliasName,
          nextJid,
          nextType,
          input.displayName ?? current.displayName,
          nextAllowlisted ? 1 : 0,
          now,
          aliasId,
        );

      const updated = this.getById(aliasId);
      if (updated === null) {
        throw new Error(`Failed to reload updated alias '${aliasId}'`);
      }
      return updated;
    });
  }

  public remove(aliasId: string): boolean {
    const result = this.database.db
      .prepare('DELETE FROM aliases WHERE alias_id = ?')
      .run(aliasId);
    return Number(result.changes) > 0;
  }
}
