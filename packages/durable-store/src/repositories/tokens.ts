import {
  GatewayError,
  SHA256_HEX_REGEX,
  TokenScopeSchema,
  isTaintingScopeSet,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type { CreateTokenInput, TokenRecord } from '../types.js';

interface TokenRow {
  readonly id: string;
  readonly name: string;
  readonly token_hash: string;
  readonly scopes_json: string;
  readonly account_ids_json: string;
  readonly tainted: number;
  readonly expires_at: string | null;
  readonly revoked_at: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

function mapRowToToken(row: TokenRow): TokenRecord {
  const rawScopes: unknown = JSON.parse(row.scopes_json);
  const scopes: TokenScope[] = Array.isArray(rawScopes)
    ? rawScopes.map((s) => TokenScopeSchema.parse(s))
    : [];
  const rawAccountIds: unknown = JSON.parse(row.account_ids_json);
  const accountIds: string[] = Array.isArray(rawAccountIds)
    ? rawAccountIds.map((id) => String(id))
    : [];

  return {
    id: row.id,
    name: row.name,
    tokenHash: row.token_hash,
    scopes,
    accountIds,
    tainted: row.tainted === 1,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class TokensRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  /**
   * Persists a capability token record storing ONLY its SHA-256 hex digest.
   * Sets durable `tainted = true` at issuance whenever any read scope (`read` or
   * `media:download`) is present (fail-closed lethal-trifecta invariant).
   */
  public create(input: CreateTokenInput): TokenRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `tok_${randomUUID()}`;
    const normalizedHash = input.tokenHash.toLowerCase();

    if (!SHA256_HEX_REGEX.test(normalizedHash)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Token storage requires a 64-character lowercase SHA-256 hex digest (raw tokens must never be stored)',
        { field: 'tokenHash' },
      );
    }

    const scopes = [...new Set(input.scopes.map((s) => TokenScopeSchema.parse(s)))];
    if (scopes.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Token must grant at least one scope', {
        field: 'scopes',
      });
    }

    const accountIds = [
      ...new Set(input.accountIds.map((a) => a.trim()).filter((a) => a.length > 0)),
    ];
    const tainted = isTaintingScopeSet(scopes);

    return this.database.transaction(() => {
      const existing = this.database.db
        .prepare('SELECT id FROM tokens WHERE token_hash = ?')
        .get(normalizedHash) as { id: string } | undefined;
      if (existing !== undefined) {
        throw new GatewayError('ERR_VALIDATION', 'Duplicate token hash');
      }

      this.database.db
        .prepare(
          `INSERT INTO tokens (
            id, name, token_hash, scopes_json, account_ids_json,
            tainted, expires_at, revoked_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .run(
          id,
          input.name,
          normalizedHash,
          JSON.stringify(scopes),
          JSON.stringify(accountIds),
          tainted ? 1 : 0,
          input.expiresAt ?? null,
          now,
          now,
        );

      const created = this.getById(id);
      if (created === null) {
        throw new Error(`Failed to reload created token '${id}'`);
      }
      return created;
    });
  }

  public getById(tokenId: string): TokenRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM tokens WHERE id = ?')
      .get(tokenId) as TokenRow | undefined;
    return row === undefined ? null : mapRowToToken(row);
  }

  public getByHash(tokenHash: string): TokenRecord | null {
    const normalized = tokenHash.toLowerCase();
    if (!SHA256_HEX_REGEX.test(normalized)) {
      return null;
    }
    const row = this.database.db
      .prepare('SELECT * FROM tokens WHERE token_hash = ?')
      .get(normalized) as TokenRow | undefined;
    return row === undefined ? null : mapRowToToken(row);
  }

  public list(): TokenRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM tokens ORDER BY created_at ASC, id ASC')
      .all() as unknown as TokenRow[];
    return rows.map(mapRowToToken);
  }

  /**
   * Durably marks a token as tainted (sticky: taint can never be cleared).
   */
  public markTainted(tokenId: string, now?: string): TokenRecord {
    const updatedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const result = this.database.db
        .prepare('UPDATE tokens SET tainted = 1, updated_at = ? WHERE id = ?')
        .run(updatedAt, tokenId);
      if (Number(result.changes) === 0) {
        throw new GatewayError('ERR_NOT_FOUND', `Token '${tokenId}' not found`);
      }
      const updated = this.getById(tokenId);
      if (updated === null) {
        throw new Error(`Failed to reload tainted token '${tokenId}'`);
      }
      return updated;
    });
  }

  public revoke(tokenId: string, now?: string): TokenRecord {
    const revokedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(tokenId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Token '${tokenId}' not found`);
      }
      if (current.revokedAt === null) {
        this.database.db
          .prepare('UPDATE tokens SET revoked_at = ?, updated_at = ? WHERE id = ?')
          .run(revokedAt, revokedAt, tokenId);
      }
      const updated = this.getById(tokenId);
      if (updated === null) {
        throw new Error(`Failed to reload revoked token '${tokenId}'`);
      }
      return updated;
    });
  }
}
