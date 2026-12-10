import { GatewayError, getJidKind, normalizeJid } from '@wa-mcp-gateway/core-contracts';
import type { DurableSqliteDatabase } from '../database.js';
import type { JidPairRecord } from '../types.js';

interface JidPairRow {
  readonly account_id: string;
  readonly pn_jid: string;
  readonly lid_jid: string;
  readonly updated_at: string;
}

function mapRow(row: JidPairRow): JidPairRecord {
  return {
    accountId: row.account_id,
    pnJid: row.pn_jid,
    lidJid: row.lid_jid,
    updatedAt: row.updated_at,
  };
}

export class JidPairsRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  /**
   * Records an observed `(pnJid, lidJid)` correspondence for an account (R4).
   * Idempotent: updates `updated_at` on existing pairs.
   */
  public recordPair(accountId: string, pnJid: string, lidJid: string, now?: string): JidPairRecord {
    const normalizedPn = normalizeJid(pnJid);
    const normalizedLid = normalizeJid(lidJid);

    if (getJidKind(normalizedPn) !== 'pn') {
      throw new GatewayError('ERR_VALIDATION', 'pnJid must be a @s.whatsapp.net JID', {
        field: 'pnJid',
      });
    }
    if (getJidKind(normalizedLid) !== 'lid') {
      throw new GatewayError('ERR_VALIDATION', 'lidJid must be a @lid JID', {
        field: 'lidJid',
      });
    }

    const updatedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const account = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(accountId) as { id: string } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
      }

      this.database.db
        .prepare(
          `INSERT INTO jid_pairs (account_id, pn_jid, lid_jid, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(account_id, pn_jid, lid_jid) DO UPDATE SET
             updated_at = excluded.updated_at`,
        )
        .run(accountId, normalizedPn, normalizedLid, updatedAt);

      return {
        accountId,
        pnJid: normalizedPn,
        lidJid: normalizedLid,
        updatedAt,
      };
    });
  }

  /**
   * Expands a set of candidate JIDs through `jid_pairs` on `accountId`, returning all
   * normalized input JIDs plus every transitively associated PN/LID counterpart.
   */
  public resolveRelatedJids(
    accountId: string,
    jids: readonly (string | null | undefined)[],
  ): string[] {
    const resolved = new Set<string>();
    let frontier: string[] = [];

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
      if (!resolved.has(normalized)) {
        resolved.add(normalized);
        frontier.push(normalized);
      }
    }

    if (frontier.length === 0) {
      return [];
    }

    // Bounded transitive expansion (handles PN <-> LID chains without unbounded loops).
    const MAX_HOPS = 4;
    for (let hop = 0; hop < MAX_HOPS && frontier.length > 0; hop += 1) {
      const placeholders = frontier.map(() => '?').join(', ');
      const rows = this.database.db
        .prepare(
          `SELECT pn_jid, lid_jid
           FROM jid_pairs
           WHERE account_id = ?
             AND (pn_jid IN (${placeholders}) OR lid_jid IN (${placeholders}))`,
        )
        .all(accountId, ...frontier, ...frontier) as { pn_jid: string; lid_jid: string }[];

      const nextFrontier: string[] = [];
      for (const row of rows) {
        if (!resolved.has(row.pn_jid)) {
          resolved.add(row.pn_jid);
          nextFrontier.push(row.pn_jid);
        }
        if (!resolved.has(row.lid_jid)) {
          resolved.add(row.lid_jid);
          nextFrontier.push(row.lid_jid);
        }
      }
      frontier = nextFrontier;
    }

    return [...resolved];
  }

  public listByAccount(accountId: string): JidPairRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM jid_pairs WHERE account_id = ? ORDER BY pn_jid ASC, lid_jid ASC')
      .all(accountId) as unknown as JidPairRow[];
    return rows.map(mapRow);
  }
}
