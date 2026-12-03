import { canonicalSha256Hex, GatewayError } from '@wa-mcp-gateway/core-contracts';
import type { DurableSqliteDatabase } from '../database.js';
import type { IdempotencyRecord } from '../types.js';

export const DEFAULT_IDEMPOTENCY_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

interface IdempotencyRow {
  readonly token_id: string;
  readonly tool_name: string;
  readonly idempotency_key: string;
  readonly payload_hash: string;
  readonly response_json: string;
  readonly outbox_id: string | null;
  readonly created_at: string;
  readonly expires_at: string;
}

function mapRow<T>(row: IdempotencyRow): IdempotencyRecord<T> {
  return {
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
   * record scoped strictly to `(tokenId, toolName, idempotencyKey)`.
   * Throws `ERR_IDEMPOTENCY_CONFLICT` if the key exists with a different canonical payload hash.
   */
  public check<T = unknown>(input: {
    readonly tokenId: string;
    readonly toolName: string;
    readonly idempotencyKey: string;
    readonly payload: unknown;
    readonly now?: Date;
  }): IdempotencyCheckResult<T> {
    const nowIso = (input.now ?? new Date()).toISOString();
    const payloadHash = canonicalSha256Hex(input.payload);

    const row = this.database.db
      .prepare(
        `SELECT * FROM idempotency_records
         WHERE token_id = ? AND tool_name = ? AND idempotency_key = ?`,
      )
      .get(input.tokenId, input.toolName, input.idempotencyKey) as IdempotencyRow | undefined;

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
   * Atomically executes `createFn` on a cache miss and persists the idempotency record
   * in the same SQLite transaction, or returns the original response on a matching replay.
   */
  public execute<T>(input: {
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

    return this.database.transaction(() => {
      const checked = this.check<T>({
        tokenId: input.tokenId,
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
            token_id, tool_name, idempotency_key, payload_hash,
            response_json, outbox_id, created_at, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(token_id, tool_name, idempotency_key) DO UPDATE SET
            payload_hash = excluded.payload_hash,
            response_json = excluded.response_json,
            outbox_id = excluded.outbox_id,
            created_at = excluded.created_at,
            expires_at = excluded.expires_at`,
        )
        .run(
          input.tokenId,
          input.toolName,
          input.idempotencyKey,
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
