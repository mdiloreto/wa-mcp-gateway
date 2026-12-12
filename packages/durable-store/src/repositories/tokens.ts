import {
  GatewayError,
  PERMISSION_TIER_RANK,
  PermissionTierSchema,
  SHA256_HEX_REGEX,
  TokenWriteCeilingSchema,
  TokenScopeSchema,
  isTaintingScopeSet,
  normalizeTokenWriteCeiling,
  resolvePermissionTierRank,
  type PermissionTier,
  type TokenScope,
  type TokenWriteCeiling,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type { CreateTokenInput, TokenRecord } from '../types.js';
import { cloneTokenBlacklistsInTx } from './blacklists.js';

interface TokenRow {
  readonly id: string;
  readonly name: string;
  readonly token_hash: string;
  readonly scopes_json: string;
  readonly account_ids_json: string;
  readonly read_alias_ids_json: string | null;
  readonly identity_alias_ids_json: string | null;
  readonly principal_id: string | null;
  readonly permission_tier: string | null;
  readonly write_ceiling: string;
  readonly tainted: number;
  readonly expires_at: string | null;
  readonly revoked_at: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

function parseNullableAliasIds(json: string | null): string[] | null {
  if (json === null) {
    return null;
  }
  const raw: unknown = JSON.parse(json);
  if (!Array.isArray(raw)) {
    return null;
  }
  return raw.map((id) => String(id));
}

function normalizeOptionalAliasScope(
  input: readonly string[] | null | undefined,
  field: 'readAliasIds' | 'identityAliasIds',
): string[] | null {
  if (input === undefined || input === null) {
    return null;
  }
  if (input.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `${field} must be null or a non-empty array of alias IDs`,
      { field },
    );
  }
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const raw of input) {
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      throw new GatewayError('ERR_VALIDATION', `${field} entries must be non-empty strings`, {
        field,
      });
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      deduped.push(trimmed);
    }
  }
  return deduped;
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

  const permissionTier: PermissionTier | null =
    row.permission_tier !== null ? PermissionTierSchema.parse(row.permission_tier) : null;
  const writeCeiling: TokenWriteCeiling = TokenWriteCeilingSchema.parse(row.write_ceiling);

  return {
    id: row.id,
    name: row.name,
    tokenHash: row.token_hash,
    scopes,
    accountIds,
    readAliasIds: parseNullableAliasIds(row.read_alias_ids_json),
    identityAliasIds: parseNullableAliasIds(row.identity_alias_ids_json),
    principalId: row.principal_id ?? row.id,
    permissionTier,
    writeCeiling,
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
    const readAliasIds = normalizeOptionalAliasScope(input.readAliasIds, 'readAliasIds');
    const identityAliasIds = normalizeOptionalAliasScope(
      input.identityAliasIds,
      'identityAliasIds',
    );
    const tainted = isTaintingScopeSet(scopes);
    // Rotation never inherits the replaced token's ceiling: without an explicit
    // input.writeCeiling the new token gets the narrow 'mandate' default.
    const writeCeiling: TokenWriteCeiling = normalizeTokenWriteCeiling(input.writeCeiling);
    let permissionTier: PermissionTier | null =
      input.permissionTier !== undefined && input.permissionTier !== null
        ? PermissionTierSchema.parse(input.permissionTier)
        : null;

    if (input.replacesTokenId !== undefined && input.principalId !== undefined) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Cannot specify both replacesTokenId and principalId when issuing a token',
        { fields: ['replacesTokenId', 'principalId'] },
      );
    }

    return this.database.transaction(() => {
      const existing = this.database.db
        .prepare('SELECT id FROM tokens WHERE token_hash = ?')
        .get(normalizedHash) as { id: string } | undefined;
      if (existing !== undefined) {
        throw new GatewayError('ERR_VALIDATION', 'Duplicate token hash');
      }

      let principalId = id;
      let replacedTokenId: string | null = null;
      if (input.replacesTokenId !== undefined) {
        const replaced = this.database.db
          .prepare('SELECT id, principal_id, permission_tier FROM tokens WHERE id = ?')
          .get(input.replacesTokenId) as
          | { id: string; principal_id: string | null; permission_tier: string | null }
          | undefined;
        if (replaced === undefined) {
          throw new GatewayError(
            'ERR_NOT_FOUND',
            `Replaced token '${input.replacesTokenId}' not found`,
            { field: 'replacesTokenId' },
          );
        }
        principalId = replaced.principal_id ?? replaced.id;
        replacedTokenId = replaced.id;
        // #22: When rotating without an explicit permissionTier, inherit a narrowing/equal
        // tier (L0..L3) so an L0/L1/L2 token is never silently widened to legacy null,
        // while still never implicitly carrying over elevated L4 widening state.
        if (input.permissionTier === undefined && replaced.permission_tier !== null) {
          const replacedTier = PermissionTierSchema.parse(replaced.permission_tier);
          if (resolvePermissionTierRank(replacedTier) <= PERMISSION_TIER_RANK.L3) {
            permissionTier = replacedTier;
          }
        }
      } else if (input.principalId !== undefined) {
        const trimmedPrincipal = input.principalId.trim();
        if (trimmedPrincipal.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'principalId must be a non-empty string', {
            field: 'principalId',
          });
        }
        principalId = trimmedPrincipal;
      }

      this.database.db
        .prepare(
          `INSERT INTO tokens (
            id, name, token_hash, scopes_json, account_ids_json,
            read_alias_ids_json, identity_alias_ids_json, principal_id, permission_tier, write_ceiling,
            tainted, expires_at, revoked_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .run(
          id,
          input.name,
          normalizedHash,
          JSON.stringify(scopes),
          JSON.stringify(accountIds),
          readAliasIds !== null ? JSON.stringify(readAliasIds) : null,
          identityAliasIds !== null ? JSON.stringify(identityAliasIds) : null,
          principalId,
          permissionTier,
          writeCeiling,
          tainted ? 1 : 0,
          input.expiresAt ?? null,
          now,
          now,
        );

      // #10: Clone active token-scoped blacklists onto the replacement token atomically.
      if (replacedTokenId !== null) {
        cloneTokenBlacklistsInTx(this.database, replacedTokenId, id, now);
      }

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

  public updatePermissionTier(
    tokenId: string,
    tier: PermissionTier | null,
    now?: string,
  ): TokenRecord {
    const validatedTier: PermissionTier | null =
      tier !== null ? PermissionTierSchema.parse(tier) : null;
    const updatedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const result = this.database.db
        .prepare('UPDATE tokens SET permission_tier = ?, updated_at = ? WHERE id = ?')
        .run(validatedTier, updatedAt, tokenId);
      if (Number(result.changes) === 0) {
        throw new GatewayError('ERR_NOT_FOUND', `Token '${tokenId}' not found`);
      }
      const updated = this.getById(tokenId);
      if (updated === null) {
        throw new Error(`Failed to reload token '${tokenId}' after permissionTier update`);
      }
      return updated;
    });
  }

  public updateWriteCeiling(
    tokenId: string,
    ceiling: TokenWriteCeiling,
    now?: string,
  ): TokenRecord {
    const validatedCeiling: TokenWriteCeiling = TokenWriteCeilingSchema.parse(ceiling);
    const updatedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const result = this.database.db
        .prepare('UPDATE tokens SET write_ceiling = ?, updated_at = ? WHERE id = ?')
        .run(validatedCeiling, updatedAt, tokenId);
      if (Number(result.changes) === 0) {
        throw new GatewayError('ERR_NOT_FOUND', `Token '${tokenId}' not found`);
      }
      const updated = this.getById(tokenId);
      if (updated === null) {
        throw new Error(`Failed to reload token '${tokenId}' after writeCeiling update`);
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
