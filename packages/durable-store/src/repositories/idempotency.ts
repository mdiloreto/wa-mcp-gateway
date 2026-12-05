import { canonicalSha256Hex, GatewayError } from '@wa-mcp-gateway/core-contracts';
import type { DurableSqliteDatabase } from '../database.js';
import type { IdempotencyRecord } from '../types.js';

export const DEFAULT_IDEMPOTENCY_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

const ALIAS_REQUIRED_TOOLS = new Set<string>([
  'wa_send_text',
  'wa_send_media',
  'wa_menu_reply',
]);

interface IdempotencyRow {
  readonly principal_id: string;
  readonly account_id: string;
  readonly alias_id: string;
  readonly tool_name: string;
  readonly idempotency_key: string;
  readonly token_id: string;
  readonly payload_hash: string;
  readonly response_json: string;
  readonly outbox_id: string | null;
  readonly created_at: string;
  readonly expires_at: string;
}

function mapRow<T>(row: IdempotencyRow): IdempotencyRecord<T> {
  return {
    principalId: row.principal_id,
    accountId: row.account_id,
    aliasId: row.alias_id,
    tokenId: row.token_id,
    toolName: row.tool_name,
    idempotencyKey: row.idempotency_key,
    payloadHash: row.payload_hash,
    response: JSON.parse(row.response_json) as T,
    outboxId: row.outbox_id,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

function normalizeIdempotencyAliasId(toolName: string, aliasId: string | undefined): string {
  const resolved = aliasId ?? '';
  if (ALIAS_REQUIRED_TOOLS.has(toolName) && resolved.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Idempotency key for send tool '${toolName}' requires a non-empty aliasId`,
      { field: 'aliasId', toolName },
    );
  }
  return resolved;
}

export interface IdempotencyCheckResult<T> {
  readonly status: 'miss' | 'replay';
  readonly payloadHash: string;
  readonly record?: IdempotencyRecord<T>;
}

export class IdempotencyRepository {
  public constructor(
    private readonly database: DurableSqliteDatabase,
    private readonly defaultTtlMs: number = DEFAULT_IDEMPOTENCY_TTL_MS,
  ) {}

  /**
   * Computes RFC 8785 canonical JSON SHA-256 hash and checks for an active (non-expired)
   * record scoped strictly to `(principalId, accountId, aliasId, toolName, idempotencyKey)`.
   * Lookups from a different `principalId` are ALWAYS a cache miss.
   * Throws `ERR_IDEMPOTENCY_CONFLICT` if the key exists under the SAME principal with a
   * different canonical payload hash.
   */
  public check<T = unknown>(input: {
    readonly principalId: string;
    readonly accountId: string;
    readonly aliasId?: string;
    readonly toolName: string;
    readonly idempotencyKey: string;
    readonly payload: unknown;
    readonly now?: Date;
  }): IdempotencyCheckResult<T> {
    const nowIso = (input.now ?? new Date()).toISOString();
    const aliasId = normalizeIdempotencyAliasId(input.toolName, input.aliasId);
    const payloadHash = canonicalSha256Hex(input.payload);

    const row = this.database.db
      .prepare(
        `SELECT * FROM idempotency_records
         WHERE principal_id = ?
           AND account_id = ?
           AND alias_id = ?
           AND tool_name = ?
           AND idempotency_key = ?`,
      )
      .get(
        input.principalId,
        input.accountId,
        aliasId,
        input.toolName,
        input.idempotencyKey,
      ) as IdempotencyRow | undefined;

    if (row === undefined) {
      return { status: 'miss', payloadHash };
    }

    if (Date.parse(row.expires_at) <= Date.parse(nowIso)) {
      return { status: 'miss', payloadHash };
    }

    if (row.payload_hash !== payloadHash) {
      throw new GatewayError(
        'ERR_IDEMPOTENCY_CONFLICT',
        `Idempotency key '${input.idempotencyKey}' was already used for '${input.toolName}' with a different canonical payload`,
        { toolName: input.toolName, idempotencyKey: input.idempotencyKey },
      );
    }

    return {
      status: 'replay',
      payloadHash,
      record: mapRow<T>(row),
    };
  }

  /**
   * Atomically executes `create` on a cache miss and persists the principal-scoped
   * idempotency record (`tokenId` kept as audit metadata) in the same SQLite transaction,
   * or returns the original response on a matching replay (including across rotated tokens
   * sharing the same `principalId`).
   */
  public execute<T>(input: {
    readonly principalId: string;
    readonly accountId: string;
    readonly aliasId?: string;
    readonly tokenId: string;
    readonly toolName: string;
    readonly idempotencyKey: string;
    readonly payload: unknown;
    readonly ttlMs?: number;
    readonly now?: Date;
    readonly create: () => { readonly response: T; readonly outboxId?: string | null };
  }): { readonly response: T; readonly replayed: boolean; readonly record: IdempotencyRecord<T> } {
    const nowDate = input.now ?? new Date();
    const nowIso = nowDate.toISOString();
    const expiresAt = new Date(nowDate.getTime() + (input.ttlMs ?? this.defaultTtlMs)).toISOString();
    const aliasId = normalizeIdempotencyAliasId(input.toolName, input.aliasId);

    return this.database.transaction(() => {
      const checked = this.check<T>({
        principalId: input.principalId,
        accountId: input.accountId,
        aliasId,
        toolName: input.toolName,
        idempotencyKey: input.idempotencyKey,
        payload: input.payload,
        now: nowDate,
      });

      if (checked.status === 'replay' && checked.record !== undefined) {
        return {
          response: checked.record.response,
          replayed: true,
          record: checked.record,
        };
      }

      const created = input.create();
      const outboxId = created.outboxId ?? null;

      this.database.db
        .prepare(
          `INSERT INTO idempotency_records (
            principal_id, account_id, alias_id, tool_name, idempotency_key,
            token_id, payload_hash, response_json, outbox_id, created_at, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(principal_id, account_id, alias_id, tool_name, idempotency_key) DO UPDATE SET
            token_id = excluded.token_id,
            payload_hash = excluded.payload_hash,
            response_json = excluded.response_json,
            outbox_id = excluded.outbox_id,
            created_at = excluded.created_at,
            expires_at = excluded.expires_at`,
        )
        .run(
          input.principalId,
          input.accountId,
          aliasId,
          input.toolName,
          input.idempotencyKey,
          input.tokenId,
          checked.payloadHash,
          JSON.stringify(created.response),
          outboxId,
          nowIso,
          expiresAt,
        );

      return {
        response: created.response,
        replayed: false,
        record: {
          principalId: input.principalId,
          accountId: input.accountId,
          aliasId,
          tokenId: input.tokenId,
          toolName: input.toolName,
          idempotencyKey: input.idempotencyKey,
          payloadHash: checked.payloadHash,
          response: created.response,
          outboxId,
          createdAt: nowIso,
          expiresAt,
        },
      };
    });
  }

  public purgeExpired(now?: Date): number {
    const nowIso = (now ?? new Date()).toISOString();
    const result = this.database.db
      .prepare('DELETE FROM idempotency_records WHERE expires_at <= ?')
      .run(nowIso);
    return Number(result.changes);
  }
}
