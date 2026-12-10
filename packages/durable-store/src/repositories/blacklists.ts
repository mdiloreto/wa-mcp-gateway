import {
  BlacklistScopeSchema,
  GatewayError,
  normalizeJid,
  type BlacklistScope,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type { ChatBlacklistRecord, CreateBlacklistInput } from '../types.js';
import type { JidPairsRepository } from './jid-pairs.js';

interface BlacklistRow {
  readonly id: string;
  readonly account_id: string;
  readonly token_id: string | null;
  readonly alias_id: string | null;
  readonly scope: string;
  readonly reason: string;
  readonly created_at: string;
  readonly revoked_at: string | null;
}

function parseAltJids(json: string): string[] {
  try {
    const parsed: unknown = JSON.parse(json);
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === 'string' && v.length > 0);
    }
  } catch {
    // Ignore malformed JSON.
  }
  return [];
}

function matchingScopesForQuery(scope: BlacklistScope): readonly BlacklistScope[] {
  if (scope === 'read') {
    return ['read', 'both'];
  }
  if (scope === 'write') {
    return ['write', 'both'];
  }
  return ['read', 'write', 'both'];
}

/**
 * Clones all active token-scoped blacklist entries (and their `chat_blacklist_jids`)
 * from `sourceTokenId` to `targetTokenId`. Must be invoked inside an active transaction
 * (or via `BlacklistsRepository.cloneTokenBlacklists`).
 */
export function cloneTokenBlacklistsInTx(
  database: DurableSqliteDatabase,
  sourceTokenId: string,
  targetTokenId: string,
  now?: string,
): number {
  if (sourceTokenId === targetTokenId) {
    return 0;
  }
  const createdAt = now ?? new Date().toISOString();
  const sourceRows = database.db
    .prepare(
      `SELECT *
       FROM chat_blacklists
       WHERE token_id = ? AND revoked_at IS NULL
       ORDER BY created_at ASC, id ASC`,
    )
    .all(sourceTokenId) as unknown as BlacklistRow[];

  if (sourceRows.length === 0) {
    return 0;
  }

  const ids = sourceRows.map((r) => r.id);
  const placeholders = ids.map(() => '?').join(', ');
  const jidRows = database.db
    .prepare(
      `SELECT blacklist_id, jid
       FROM chat_blacklist_jids
       WHERE blacklist_id IN (${placeholders})
       ORDER BY jid ASC`,
    )
    .all(...ids) as { blacklist_id: string; jid: string }[];

  const jidsByBlacklist = new Map<string, string[]>();
  for (const jidRow of jidRows) {
    const list = jidsByBlacklist.get(jidRow.blacklist_id);
    if (list !== undefined) {
      list.push(jidRow.jid);
    } else {
      jidsByBlacklist.set(jidRow.blacklist_id, [jidRow.jid]);
    }
  }

  const insertBlacklist = database.db.prepare(
    `INSERT INTO chat_blacklists (
      id, account_id, token_id, alias_id, scope, reason, created_at, revoked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
  );
  const insertJid = database.db.prepare(
    'INSERT OR IGNORE INTO chat_blacklist_jids (blacklist_id, account_id, jid) VALUES (?, ?, ?)',
  );

  for (const row of sourceRows) {
    const clonedId = `blk_${randomUUID()}`;
    insertBlacklist.run(
      clonedId,
      row.account_id,
      targetTokenId,
      row.alias_id,
      row.scope,
      row.reason,
      createdAt,
    );
    for (const jid of jidsByBlacklist.get(row.id) ?? []) {
      insertJid.run(clonedId, row.account_id, jid);
    }
  }

  return sourceRows.length;
}

export class BlacklistsRepository {
  public constructor(
    private readonly database: DurableSqliteDatabase,
    private readonly jidPairs: JidPairsRepository,
  ) {}

  private hydrateRows(rows: readonly BlacklistRow[]): ChatBlacklistRecord[] {
    if (rows.length === 0) {
      return [];
    }

    const ids = rows.map((r) => r.id);
    const placeholders = ids.map(() => '?').join(', ');
    const jidRows = this.database.db
      .prepare(
        `SELECT blacklist_id, jid
         FROM chat_blacklist_jids
         WHERE blacklist_id IN (${placeholders})
         ORDER BY jid ASC`,
      )
      .all(...ids) as { blacklist_id: string; jid: string }[];

    const jidsByBlacklist = new Map<string, string[]>();
    for (const jidRow of jidRows) {
      const list = jidsByBlacklist.get(jidRow.blacklist_id);
      if (list !== undefined) {
        list.push(jidRow.jid);
      } else {
        jidsByBlacklist.set(jidRow.blacklist_id, [jidRow.jid]);
      }
    }

    return rows.map((row) => ({
      id: row.id,
      accountId: row.account_id,
      tokenId: row.token_id,
      aliasId: row.alias_id,
      jids: jidsByBlacklist.get(row.id) ?? [],
      scope: BlacklistScopeSchema.parse(row.scope),
      reason: row.reason,
      createdAt: row.created_at,
      revokedAt: row.revoked_at,
    }));
  }

  public create(input: CreateBlacklistInput): ChatBlacklistRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `blk_${randomUUID()}`;
    const scope = BlacklistScopeSchema.parse(input.scope);
    const reason = (input.reason ?? '').trim();
    if (reason.length > 256) {
      throw new GatewayError('ERR_VALIDATION', 'Blacklist reason cannot exceed 256 characters', {
        field: 'reason',
      });
    }

    const tokenId = input.tokenId ?? null;
    const explicitAliasId = input.aliasId ?? null;

    return this.database.transaction(() => {
      const account = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      if (tokenId !== null) {
        const token = this.database.db
          .prepare('SELECT id FROM tokens WHERE id = ?')
          .get(tokenId) as { id: string } | undefined;
        if (token === undefined) {
          throw new GatewayError('ERR_NOT_FOUND', `Token '${tokenId}' not found`);
        }
      }

      const collectedJids = new Set<string>();
      for (const rawJid of input.jids ?? []) {
        collectedJids.add(normalizeJid(rawJid));
      }

      let resolvedAliasId: string | null = explicitAliasId;

      if (explicitAliasId !== null) {
        const aliasRow = this.database.db
          .prepare('SELECT alias_id, account_id, jid, alt_jids_json FROM aliases WHERE alias_id = ?')
          .get(explicitAliasId) as
          | { alias_id: string; account_id: string; jid: string; alt_jids_json: string }
          | undefined;
        if (aliasRow?.account_id !== input.accountId) {
          throw new GatewayError(
            'ERR_NOT_FOUND',
            `Alias '${explicitAliasId}' not found on account '${input.accountId}'`,
          );
        }
        collectedJids.add(normalizeJid(aliasRow.jid));
        for (const alt of parseAltJids(aliasRow.alt_jids_json)) {
          collectedJids.add(normalizeJid(alt));
        }
      } else if (collectedJids.size > 0) {
        // Resolve any matching alias on the account and include its primary JID + all altJids.
        const initialList = [...collectedJids];
        const placeholders = initialList.map(() => '?').join(', ');
        const matchedAliases = this.database.db
          .prepare(
            `SELECT DISTINCT a.alias_id, a.jid, a.alt_jids_json
             FROM alias_jid_index i
             JOIN aliases a ON a.alias_id = i.alias_id
             WHERE i.account_id = ? AND i.jid IN (${placeholders})`,
          )
          .all(input.accountId, ...initialList) as {
          alias_id: string;
          jid: string;
          alt_jids_json: string;
        }[];

        if (matchedAliases.length === 1 && matchedAliases[0] !== undefined) {
          resolvedAliasId = matchedAliases[0].alias_id;
        }
        for (const matched of matchedAliases) {
          collectedJids.add(normalizeJid(matched.jid));
          for (const alt of parseAltJids(matched.alt_jids_json)) {
            collectedJids.add(normalizeJid(alt));
          }
        }
      }

      // Expand all collected JIDs via jid_pairs (R4).
      const expandedJids = this.jidPairs.resolveRelatedJids(input.accountId, [...collectedJids]);
      if (expandedJids.length === 0) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Blacklist entry requires at least one valid JID or resolvable aliasId',
          { fields: ['jids', 'aliasId'] },
        );
      }

      this.database.db
        .prepare(
          `INSERT INTO chat_blacklists (
            id, account_id, token_id, alias_id, scope, reason, created_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
        )
        .run(id, input.accountId, tokenId, resolvedAliasId, scope, reason, now);

      const insertJid = this.database.db.prepare(
        'INSERT OR IGNORE INTO chat_blacklist_jids (blacklist_id, account_id, jid) VALUES (?, ?, ?)',
      );
      for (const jid of expandedJids) {
        insertJid.run(id, input.accountId, jid);
      }

      const created = this.getById(id);
      if (created === null) {
        throw new Error(`Failed to reload created blacklist entry '${id}'`);
      }
      return created;
    });
  }

  public getById(blacklistId: string): ChatBlacklistRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM chat_blacklists WHERE id = ?')
      .get(blacklistId) as BlacklistRow | undefined;
    if (row === undefined) {
      return null;
    }
    return this.hydrateRows([row])[0] ?? null;
  }

  public revoke(blacklistId: string, now?: string): ChatBlacklistRecord {
    const revokedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(blacklistId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Blacklist entry '${blacklistId}' not found`);
      }
      if (current.revokedAt === null) {
        this.database.db
          .prepare('UPDATE chat_blacklists SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
          .run(revokedAt, blacklistId);
      }
      const updated = this.getById(blacklistId);
      if (updated === null) {
        throw new Error(`Failed to reload revoked blacklist entry '${blacklistId}'`);
      }
      return updated;
    });
  }

  public list(options?: {
    readonly accountId?: string;
    readonly tokenId?: string | null;
    readonly scope?: BlacklistScope;
    readonly includeRevoked?: boolean;
  }): ChatBlacklistRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];

    if (options?.accountId !== undefined) {
      clauses.push('account_id = ?');
      params.push(options.accountId);
    }
    if (options?.tokenId === null) {
      clauses.push('token_id IS NULL');
    } else if (options?.tokenId !== undefined) {
      clauses.push('token_id = ?');
      params.push(options.tokenId);
    }
    if (options?.scope !== undefined) {
      clauses.push('scope = ?');
      params.push(BlacklistScopeSchema.parse(options.scope));
    }
    if (!(options?.includeRevoked ?? false)) {
      clauses.push('revoked_at IS NULL');
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.database.db
      .prepare(`SELECT * FROM chat_blacklists ${where} ORDER BY created_at ASC, id ASC`)
      .all(...params) as unknown as BlacklistRow[];

    return this.hydrateRows(rows);
  }

  public addJidsToEntry(blacklistId: string, jids: readonly string[]): ChatBlacklistRecord {
    return this.database.transaction(() => {
      const current = this.getById(blacklistId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Blacklist entry '${blacklistId}' not found`);
      }

      const normalizedJids = jids.map((j) => normalizeJid(j));
      const insertJid = this.database.db.prepare(
        'INSERT OR IGNORE INTO chat_blacklist_jids (blacklist_id, account_id, jid) VALUES (?, ?, ?)',
      );
      for (const jid of normalizedJids) {
        insertJid.run(blacklistId, current.accountId, jid);
      }

      const updated = this.getById(blacklistId);
      if (updated === null) {
        throw new Error(`Failed to reload blacklist entry '${blacklistId}'`);
      }
      return updated;
    });
  }

  /**
   * Indexed fast-path (#37): checks whether any active blacklist entry matches `jids`
   * (expanded through `jid_pairs`) using `idx_chat_blacklist_jids_lookup (account_id, jid)`
   * without hydrating all blacklist entries or their full JID sets.
   */
  public hasActiveMatchByJids(
    accountId: string,
    jids: readonly (string | null | undefined)[],
    scope: BlacklistScope,
    tokenId?: string | null,
  ): boolean {
    const validatedScope = BlacklistScopeSchema.parse(scope);
    const expandedJids = this.jidPairs.resolveRelatedJids(accountId, jids);
    if (expandedJids.length === 0) {
      return false;
    }

    const allowedScopes = matchingScopesForQuery(validatedScope);
    const jidPlaceholders = expandedJids.map(() => '?').join(', ');
    const scopePlaceholders = allowedScopes.map(() => '?').join(', ');

    const hasToken = tokenId !== undefined && tokenId !== null && tokenId.length > 0;
    const tokenClause = hasToken ? '(cb.token_id IS NULL OR cb.token_id = ?)' : 'cb.token_id IS NULL';

    const row = this.database.db
      .prepare(
        `SELECT 1 AS matched
         FROM chat_blacklist_jids cbj
         JOIN chat_blacklists cb ON cb.id = cbj.blacklist_id
         WHERE cbj.account_id = ?
           AND cbj.jid IN (${jidPlaceholders})
           AND cb.account_id = ?
           AND cb.revoked_at IS NULL
           AND cb.scope IN (${scopePlaceholders})
           AND ${tokenClause}
         LIMIT 1`,
      )
      .get(
        accountId,
        ...expandedJids,
        accountId,
        ...allowedScopes,
        ...(hasToken ? [tokenId] : []),
      ) as { matched: number } | undefined;

    return row !== undefined;
  }

  /**
   * Indexed fast-path (#37): returns active blacklist entry IDs matching `jids`
   * (expanded through `jid_pairs`) via `idx_chat_blacklist_jids_lookup (account_id, jid)`.
   */
  public findActiveIdsMatchingJids(
    accountId: string,
    jids: readonly (string | null | undefined)[],
    scope: BlacklistScope,
    tokenId?: string | null,
  ): string[] {
    const validatedScope = BlacklistScopeSchema.parse(scope);
    const expandedJids = this.jidPairs.resolveRelatedJids(accountId, jids);
    if (expandedJids.length === 0) {
      return [];
    }

    const allowedScopes = matchingScopesForQuery(validatedScope);
    const jidPlaceholders = expandedJids.map(() => '?').join(', ');
    const scopePlaceholders = allowedScopes.map(() => '?').join(', ');

    const hasToken = tokenId !== undefined && tokenId !== null && tokenId.length > 0;
    const tokenClause = hasToken ? '(cb.token_id IS NULL OR cb.token_id = ?)' : 'cb.token_id IS NULL';

    const rows = this.database.db
      .prepare(
        `SELECT DISTINCT cb.id
         FROM chat_blacklist_jids cbj
         JOIN chat_blacklists cb ON cb.id = cbj.blacklist_id
         WHERE cbj.account_id = ?
           AND cbj.jid IN (${jidPlaceholders})
           AND cb.account_id = ?
           AND cb.revoked_at IS NULL
           AND cb.scope IN (${scopePlaceholders})
           AND ${tokenClause}
         ORDER BY cb.created_at ASC, cb.id ASC`,
      )
      .all(
        accountId,
        ...expandedJids,
        accountId,
        ...allowedScopes,
        ...(hasToken ? [tokenId] : []),
      ) as { id: string }[];

    return rows.map((r) => r.id);
  }

  /**
   * Finds active blacklist entries matching any of `jids` (expanded through `jid_pairs`)
   * for `accountId` and `scope`.
   * - When `tokenId` is omitted/null: matches account-wide (`token_id IS NULL`) entries only.
   * - When `tokenId` is provided: matches BOTH account-wide (`token_id IS NULL`) AND
   *   token-specific (`token_id = ?`) entries.
   */
  public findActiveMatchingJids(
    accountId: string,
    jids: readonly (string | null | undefined)[],
    scope: BlacklistScope,
    tokenId?: string | null,
  ): ChatBlacklistRecord[] {
    const validatedScope = BlacklistScopeSchema.parse(scope);
    const expandedJids = this.jidPairs.resolveRelatedJids(accountId, jids);
    if (expandedJids.length === 0) {
      return [];
    }

    const allowedScopes = matchingScopesForQuery(validatedScope);
    const jidPlaceholders = expandedJids.map(() => '?').join(', ');
    const scopePlaceholders = allowedScopes.map(() => '?').join(', ');

    const hasToken = tokenId !== undefined && tokenId !== null && tokenId.length > 0;
    const tokenClause = hasToken ? '(cb.token_id IS NULL OR cb.token_id = ?)' : 'cb.token_id IS NULL';

    const params: string[] = [
      accountId,
      ...expandedJids,
      accountId,
      ...allowedScopes,
      ...(hasToken ? [tokenId] : []),
    ];

    const rows = this.database.db
      .prepare(
        `SELECT DISTINCT cb.*
         FROM chat_blacklist_jids cbj
         JOIN chat_blacklists cb ON cb.id = cbj.blacklist_id
         WHERE cbj.account_id = ?
           AND cbj.jid IN (${jidPlaceholders})
           AND cb.account_id = ?
           AND cb.revoked_at IS NULL
           AND cb.scope IN (${scopePlaceholders})
           AND ${tokenClause}
         ORDER BY cb.created_at ASC, cb.id ASC`,
      )
      .all(...params) as unknown as BlacklistRow[];

    return this.hydrateRows(rows);
  }

  /**
   * Resolves all normalized JIDs excluded by active blacklist entries on `accountId`
   * for `scope` (and optional `tokenId`), expanded through `jid_pairs` (#8).
   */
  public resolveExcludedJids(
    accountId: string,
    scope: BlacklistScope,
    tokenId?: string | null,
  ): string[] {
    const validatedScope = BlacklistScopeSchema.parse(scope);
    const allowedScopes = matchingScopesForQuery(validatedScope);
    const scopePlaceholders = allowedScopes.map(() => '?').join(', ');
    const hasToken = tokenId !== undefined && tokenId !== null && tokenId.length > 0;
    const tokenClause = hasToken ? '(cb.token_id IS NULL OR cb.token_id = ?)' : 'cb.token_id IS NULL';

    const directRows = this.database.db
      .prepare(
        `SELECT DISTINCT cbj.jid
         FROM chat_blacklists cb
         JOIN chat_blacklist_jids cbj ON cbj.blacklist_id = cb.id
         WHERE cb.account_id = ?
           AND cb.revoked_at IS NULL
           AND cb.scope IN (${scopePlaceholders})
           AND ${tokenClause}`,
      )
      .all(accountId, ...allowedScopes, ...(hasToken ? [tokenId] : [])) as { jid: string }[];

    const aliasJidRows = this.database.db
      .prepare(
        `SELECT DISTINCT aji.jid
         FROM chat_blacklists cb
         JOIN alias_jid_index aji
           ON aji.account_id = cb.account_id AND aji.alias_id = cb.alias_id
         WHERE cb.account_id = ?
           AND cb.revoked_at IS NULL
           AND cb.alias_id IS NOT NULL
           AND cb.scope IN (${scopePlaceholders})
           AND ${tokenClause}`,
      )
      .all(accountId, ...allowedScopes, ...(hasToken ? [tokenId] : [])) as { jid: string }[];

    const rawJids: string[] = [];
    for (const r of directRows) {
      rawJids.push(r.jid);
    }
    for (const r of aliasJidRows) {
      rawJids.push(r.jid);
    }
    if (rawJids.length === 0) {
      return [];
    }

    return this.jidPairs.resolveRelatedJids(accountId, rawJids);
  }

  /**
   * Clones all active token-scoped blacklist entries (and their `chat_blacklist_jids`)
   * from `sourceTokenId` onto `targetTokenId` during token rotation (#10).
   */
  public cloneTokenBlacklists(
    sourceTokenId: string,
    targetTokenId: string,
    now?: string,
  ): number {
    return this.database.transaction(() =>
      cloneTokenBlacklistsInTx(this.database, sourceTokenId, targetTokenId, now),
    );
  }

  /**
   * Resolves all `aliasId`s on `accountId` that are excluded by active blacklist entries
   * (defaulting to `'read'` / `'both'` scope) for either account-wide or account+token view,
   * including PN↔LID expansion via `jid_pairs`.
   */
  public resolveExcludedAliasIds(
    accountId: string,
    tokenId?: string | null,
    scope: BlacklistScope = 'read',
  ): Set<string> {
    const validatedScope = BlacklistScopeSchema.parse(scope);
    const allowedScopes = matchingScopesForQuery(validatedScope);
    const scopePlaceholders = allowedScopes.map(() => '?').join(', ');
    const hasToken = tokenId !== undefined && tokenId !== null && tokenId.length > 0;
    const tokenClause = hasToken ? '(token_id IS NULL OR token_id = ?)' : 'token_id IS NULL';

    const activeRows = this.database.db
      .prepare(
        `SELECT *
         FROM chat_blacklists
         WHERE account_id = ?
           AND revoked_at IS NULL
           AND scope IN (${scopePlaceholders})
           AND ${tokenClause}`,
      )
      .all(accountId, ...allowedScopes, ...(hasToken ? [tokenId] : [])) as unknown as BlacklistRow[];

    if (activeRows.length === 0) {
      return new Set<string>();
    }

    const hydrated = this.hydrateRows(activeRows);
    const excluded = new Set<string>();
    const allJids: string[] = [];

    for (const entry of hydrated) {
      if (entry.aliasId !== null) {
        excluded.add(entry.aliasId);
      }
      for (const jid of entry.jids) {
        allJids.push(jid);
      }
    }

    const expandedJids = this.jidPairs.resolveRelatedJids(accountId, allJids);
    if (expandedJids.length > 0) {
      const placeholders = expandedJids.map(() => '?').join(', ');
      const aliasRows = this.database.db
        .prepare(
          `SELECT DISTINCT alias_id
           FROM alias_jid_index
           WHERE account_id = ? AND jid IN (${placeholders})`,
        )
        .all(accountId, ...expandedJids) as { alias_id: string }[];
      for (const row of aliasRows) {
        excluded.add(row.alias_id);
      }
    }

    return excluded;
  }

  public hasAnyActiveAccountReadBlacklist(accountId: string): boolean {
    const row = this.database.db
      .prepare(
        `SELECT 1 AS matched
         FROM chat_blacklists
         WHERE account_id = ?
           AND token_id IS NULL
           AND revoked_at IS NULL
           AND scope IN ('read', 'both')
         LIMIT 1`,
      )
      .get(accountId) as { matched: number } | undefined;
    return row !== undefined;
  }

  public countCreatedSince(accountId: string, sinceIso: string): number {
    const row = this.database.db
      .prepare(
        `SELECT COUNT(*) AS cnt
         FROM chat_blacklists
         WHERE account_id = ? AND created_at >= ?`,
      )
      .get(accountId, sinceIso) as { cnt: number } | undefined;
    return row?.cnt ?? 0;
  }
}
