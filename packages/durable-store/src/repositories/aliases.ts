import {
  AliasTypeSchema,
  GatewayError,
  getJidKind,
  isSelfChatJid,
  normalizeJid,
  type AliasType,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AliasRecord,
  CreateAliasInput,
  ResolveAliasByJidsResult,
  UpdateAliasInput,
} from '../types.js';

interface AliasRow {
  readonly alias_id: string;
  readonly account_id: string;
  readonly alias_name: string;
  readonly jid: string;
  readonly alt_jids_json: string;
  readonly kind: string;
  readonly display_name: string;
  readonly allowlisted: number;
  readonly created_at: string;
  readonly updated_at: string;
}

function parseAltJids(json: string): string[] {
  const parsed: unknown = JSON.parse(json);
  if (!Array.isArray(parsed)) {
    return [];
  }
  return parsed.filter((v): v is string => typeof v === 'string' && v.length > 0);
}

function normalizeAndValidateAltJids(
  type: AliasType,
  normalizedPrimaryJid: string,
  rawAltJids: readonly string[] | undefined,
): string[] {
  if (rawAltJids === undefined || rawAltJids.length === 0) {
    return [];
  }
  if (type === 'group') {
    throw new GatewayError(
      'ERR_VALIDATION',
      'altJids is only supported on DM aliases (WhatsApp groups have a single @g.us JID)',
      { field: 'altJids' },
    );
  }
  const deduped: string[] = [];
  const seen = new Set<string>([normalizedPrimaryJid]);
  for (const raw of rawAltJids) {
    const normalized = normalizeJid(raw);
    if (!seen.has(normalized)) {
      seen.add(normalized);
      deduped.push(normalized);
    }
  }
  return deduped;
}

function mapRowToAlias(row: AliasRow): AliasRecord {
  const altJids = parseAltJids(row.alt_jids_json);
  return {
    id: row.alias_id,
    accountId: row.account_id,
    alias: row.alias_name,
    type: AliasTypeSchema.parse(row.kind),
    displayName: row.display_name,
    jid: row.jid,
    altJids,
    allowlisted: row.allowlisted === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class AliasesRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  private assertJidsAllowedForAccount(
    accountId: string,
    normalizedPrimaryJid: string,
    normalizedAltJids: readonly string[],
  ): void {
    const row = this.database.db
      .prepare('SELECT self_pn_jid, self_lid_jid FROM accounts WHERE id = ?')
      .get(accountId) as { self_pn_jid: string | null; self_lid_jid: string | null } | undefined;

    if (row === undefined) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }

    const selfIdentities = {
      pnJid: row.self_pn_jid,
      lidJid: row.self_lid_jid,
    };

    for (const jid of [normalizedPrimaryJid, ...normalizedAltJids]) {
      if (isSelfChatJid(jid, selfIdentities)) {
        throw new GatewayError(
          'ERR_FORBIDDEN_SELF_CHAT',
          'Cannot register an alias pointing to the account self-chat JID',
        );
      }
    }

    // Fail-closed guard (M3): prevent adding an @lid altJid before account.lidJid is known.
    const accountLidUnknown = row.self_lid_jid === null || row.self_lid_jid.length === 0;
    if (accountLidUnknown) {
      for (const altJid of normalizedAltJids) {
        if (getJidKind(altJid) === 'lid') {
          throw new GatewayError(
            'ERR_ACCOUNT_NOT_LINKED',
            'Cannot register an @lid altJid before the account LID identity is linked and known',
            { field: 'altJids', accountId },
          );
        }
      }
    }
  }

  private syncAliasJidIndex(
    accountId: string,
    aliasId: string,
    allNormalizedJids: readonly string[],
  ): void {
    const checkClaimed = this.database.db.prepare(
      'SELECT alias_id FROM alias_jid_index WHERE account_id = ? AND jid = ? AND alias_id != ?',
    );
    for (const jid of allNormalizedJids) {
      const existing = checkClaimed.get(accountId, jid, aliasId) as
        | { alias_id: string }
        | undefined;
      if (existing !== undefined) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `JID '${jid}' is already registered to alias '${existing.alias_id}' on account '${accountId}'`,
          { field: 'jid', jid, existingAliasId: existing.alias_id },
        );
      }
    }

    this.database.db.prepare('DELETE FROM alias_jid_index WHERE alias_id = ?').run(aliasId);
    const insertIdx = this.database.db.prepare(
      'INSERT INTO alias_jid_index (account_id, jid, alias_id) VALUES (?, ?, ?)',
    );
    for (const jid of allNormalizedJids) {
      insertIdx.run(accountId, jid, aliasId);
    }
  }

  public create(input: CreateAliasInput): AliasRecord {
    const now = input.now ?? new Date().toISOString();
    const aliasId = input.id ?? `als_${randomUUID()}`;
    const kind = AliasTypeSchema.parse(input.type);
    const normalizedJid = normalizeJid(input.jid);
    const normalizedAltJids = normalizeAndValidateAltJids(kind, normalizedJid, input.altJids);

    return this.database.transaction(() => {
      this.assertJidsAllowedForAccount(input.accountId, normalizedJid, normalizedAltJids);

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
            alias_id, account_id, alias_name, jid, alt_jids_json, kind, display_name, allowlisted, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          aliasId,
          input.accountId,
          input.alias,
          normalizedJid,
          JSON.stringify(normalizedAltJids),
          kind,
          input.displayName,
          input.allowlisted ? 1 : 0,
          now,
          now,
        );

      this.syncAliasJidIndex(input.accountId, aliasId, [normalizedJid, ...normalizedAltJids]);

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
      .prepare(
        `SELECT a.*
         FROM alias_jid_index i
         JOIN aliases a ON a.alias_id = i.alias_id
         WHERE i.account_id = ? AND i.jid = ?`,
      )
      .get(accountId, normalized) as AliasRow | undefined;
    return row === undefined ? null : mapRowToAlias(row);
  }

  /**
   * Resolves an alias from a candidate list of JIDs (e.g., `[remoteJid, remoteJidAlt]` or
   * `[participantJid, participantAltJid]`) via `alias_jid_index`.
   * Signals `'conflict'` if two candidate JIDs map to distinct aliases on the account.
   */
  public resolveByJids(
    accountId: string,
    jids: readonly (string | null | undefined)[],
  ): ResolveAliasByJidsResult {
    const normalizedJids: string[] = [];
    const seen = new Set<string>();
    for (const raw of jids) {
      if (typeof raw !== 'string' || raw.trim().length === 0) {
        continue;
      }
      let normalized: string;
      try {
        normalized = normalizeJid(raw);
      } catch {
        continue;
      }
      if (!seen.has(normalized)) {
        seen.add(normalized);
        normalizedJids.push(normalized);
      }
    }

    if (normalizedJids.length === 0) {
      return { status: 'not_found', alias: null };
    }

    const placeholders = normalizedJids.map(() => '?').join(', ');
    const rows = this.database.db
      .prepare(
        `SELECT i.jid AS matched_jid, a.*
         FROM alias_jid_index i
         JOIN aliases a ON a.alias_id = i.alias_id
         WHERE i.account_id = ? AND i.jid IN (${placeholders})`,
      )
      .all(accountId, ...normalizedJids) as unknown as (AliasRow & {
      readonly matched_jid: string;
    })[];

    if (rows.length === 0) {
      return { status: 'not_found', alias: null };
    }

    const byMatchedJid = new Map<string, AliasRow>();
    for (const row of rows) {
      byMatchedJid.set(row.matched_jid, row);
    }

    const distinctAliases: AliasRecord[] = [];
    const seenAliasIds = new Set<string>();
    const matchedJids: string[] = [];

    for (const jid of normalizedJids) {
      const match = byMatchedJid.get(jid);
      if (match === undefined) {
        continue;
      }
      matchedJids.push(jid);
      if (!seenAliasIds.has(match.alias_id)) {
        seenAliasIds.add(match.alias_id);
        distinctAliases.push(mapRowToAlias(match));
      }
    }

    if (distinctAliases.length === 0) {
      return { status: 'not_found', alias: null };
    }

    if (distinctAliases.length === 1 && distinctAliases[0] !== undefined && matchedJids[0] !== undefined) {
      return {
        status: 'matched',
        alias: distinctAliases[0],
        matchedJid: matchedJids[0],
      };
    }

    return {
      status: 'conflict',
      alias: null,
      aliases: distinctAliases,
      matchedJids,
    };
  }

  public getExistingIds(accountId: string, aliasIds: readonly string[]): Set<string> {
    const unique = [...new Set(aliasIds.filter((id) => id.length > 0))];
    if (unique.length === 0) {
      return new Set<string>();
    }
    const placeholders = unique.map(() => '?').join(', ');
    const rows = this.database.db
      .prepare(
        `SELECT alias_id FROM aliases WHERE account_id = ? AND alias_id IN (${placeholders})`,
      )
      .all(accountId, ...unique) as { alias_id: string }[];
    return new Set(rows.map((r) => r.alias_id));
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

      const nextType = input.type !== undefined ? AliasTypeSchema.parse(input.type) : current.type;
      const nextJid = input.jid !== undefined ? normalizeJid(input.jid) : current.jid;
      const rawNextAltJids = input.altJids ?? current.altJids ?? [];
      const nextAltJids = normalizeAndValidateAltJids(nextType, nextJid, rawNextAltJids);

      this.assertJidsAllowedForAccount(current.accountId, nextJid, nextAltJids);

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

      const nextAllowlisted = input.allowlisted ?? current.allowlisted;

      this.database.db
        .prepare(
          `UPDATE aliases SET
            alias_name = ?,
            jid = ?,
            alt_jids_json = ?,
            kind = ?,
            display_name = ?,
            allowlisted = ?,
            updated_at = ?
          WHERE alias_id = ?`,
        )
        .run(
          nextAliasName,
          nextJid,
          JSON.stringify(nextAltJids),
          nextType,
          input.displayName ?? current.displayName,
          nextAllowlisted ? 1 : 0,
          now,
          aliasId,
        );

      this.syncAliasJidIndex(current.accountId, aliasId, [nextJid, ...nextAltJids]);

      const updated = this.getById(aliasId);
      if (updated === null) {
        throw new Error(`Failed to reload updated alias '${aliasId}'`);
      }
      return updated;
    });
  }

  public remove(aliasId: string): boolean {
    return this.database.transaction(() => {
      this.database.db
        .prepare('UPDATE messages SET participant_alias_id = NULL WHERE participant_alias_id = ?')
        .run(aliasId);
      this.database.db.prepare('DELETE FROM alias_jid_index WHERE alias_id = ?').run(aliasId);
      const result = this.database.db
        .prepare('DELETE FROM aliases WHERE alias_id = ?')
        .run(aliasId);
      return Number(result.changes) > 0;
    });
  }
}
