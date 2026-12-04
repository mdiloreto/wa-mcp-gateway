import {
  AgentMessageMediaMetaSchema,
  GatewayError,
  MAX_WAIT_MESSAGES,
  UntrustedInboundFieldsSchema,
  type UntrustedInboundFields,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AgentMessageMediaMeta,
  AppendMessageInput,
  ObservedInteractiveMenu,
  StoredMessageRecord,
} from '../types.js';

export const DEFAULT_MAX_MESSAGES_PER_CHAT = 500;

interface DecodedCursorPayload {
  readonly v: 1;
  readonly accountId: string;
  readonly seq: number;
}

export function encodeMessageCursor(accountId: string, seq: number): string {
  if (!Number.isInteger(seq) || seq < 0) {
    throw new GatewayError('ERR_VALIDATION', 'Cursor sequence must be a non-negative integer');
  }
  const payload: DecodedCursorPayload = { v: 1, accountId, seq };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function decodeMessageCursor(cursor: string, expectedAccountId: string): number {
  if (cursor.length === 0 || cursor.length > 512) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid opaque message cursor', { field: 'cursor' });
  }

  let parsed: unknown;
  try {
    const raw = Buffer.from(cursor, 'base64url').toString('utf8');
    parsed = JSON.parse(raw);
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Malformed opaque message cursor', {
      field: 'cursor',
    });
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new GatewayError('ERR_VALIDATION', 'Malformed opaque message cursor', {
      field: 'cursor',
    });
  }

  const candidate = parsed as Record<string, unknown>;
  if (
    candidate.v !== 1 ||
    typeof candidate.accountId !== 'string' ||
    typeof candidate.seq !== 'number' ||
    !Number.isInteger(candidate.seq) ||
    candidate.seq < 0
  ) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid opaque message cursor payload', {
      field: 'cursor',
    });
  }

  if (candidate.accountId !== expectedAccountId) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Message cursor does not belong to the requested account',
      { field: 'cursor' },
    );
  }

  return candidate.seq;
}

interface MessageRow {
  readonly id: string;
  readonly account_id: string;
  readonly alias_id: string;
  readonly message_id: string;
  readonly account_seq: number;
  readonly direction: string;
  readonly timestamp: string;
  readonly fields_json: string;
  readonly media_meta_json: string | null;
  readonly interactive_menu_json: string | null;
  readonly created_at: string;
}

function mapRowToMessage(row: MessageRow): StoredMessageRecord {
  const fields: UntrustedInboundFields = UntrustedInboundFieldsSchema.parse(
    JSON.parse(row.fields_json),
  );
  const media: AgentMessageMediaMeta | undefined =
    row.media_meta_json !== null
      ? AgentMessageMediaMetaSchema.parse(JSON.parse(row.media_meta_json))
      : undefined;
  const interactiveMenu: ObservedInteractiveMenu | undefined =
    row.interactive_menu_json !== null
      ? (JSON.parse(row.interactive_menu_json) as ObservedInteractiveMenu)
      : undefined;

  const base: StoredMessageRecord = {
    seq: row.account_seq,
    messageId: row.message_id,
    accountId: row.account_id,
    aliasId: row.alias_id,
    direction: row.direction === 'outbound' ? 'outbound' : 'inbound',
    timestamp: row.timestamp,
    cursor: encodeMessageCursor(row.account_id, row.account_seq),
    untrusted: true,
    fields,
    ...(media !== undefined ? { media } : {}),
    ...(interactiveMenu !== undefined ? { interactiveMenu } : {}),
  };

  return base;
}

export interface MessagesRepositoryOptions {
  readonly maxMessagesPerChat?: number;
  readonly onMessageCommitted?: (record: StoredMessageRecord) => void;
}

export class MessagesRepository {
  private readonly maxMessagesPerChat: number;
  private onMessageCommitted?: (record: StoredMessageRecord) => void;

  public constructor(
    private readonly database: DurableSqliteDatabase,
    options?: MessagesRepositoryOptions,
  ) {
    this.maxMessagesPerChat = options?.maxMessagesPerChat ?? DEFAULT_MAX_MESSAGES_PER_CHAT;
    if (options?.onMessageCommitted !== undefined) {
      this.onMessageCommitted = options.onMessageCommitted;
    }
  }

  public setCommitNotifier(listener: (record: StoredMessageRecord) => void): void {
    this.onMessageCommitted = listener;
  }

  /**
   * Appends a sanitized message with a strictly monotonic per-account sequence number,
   * enforces the bounded per-chat retention cap, and notifies reactive waiters AFTER commit.
   */
  public append(input: AppendMessageInput): {
    readonly record: StoredMessageRecord;
    readonly inserted: boolean;
  } {
    const validatedFields = UntrustedInboundFieldsSchema.parse(input.fields);
    const validatedMedia =
      input.media !== undefined ? AgentMessageMediaMetaSchema.parse(input.media) : null;
    const now = input.now ?? new Date().toISOString();

    const outcome = this.database.transaction(() => {
      const existing = this.database.db
        .prepare('SELECT * FROM messages WHERE account_id = ? AND message_id = ?')
        .get(input.accountId, input.messageId) as MessageRow | undefined;

      if (existing !== undefined) {
        return {
          record: mapRowToMessage(existing),
          inserted: false,
        };
      }

      const accountExists = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (accountExists === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      this.database.db
        .prepare(
          `INSERT INTO account_message_counters (account_id, last_seq)
           VALUES (?, 1)
           ON CONFLICT(account_id) DO UPDATE SET last_seq = last_seq + 1`,
        )
        .run(input.accountId);

      const counterRow = this.database.db
        .prepare('SELECT last_seq FROM account_message_counters WHERE account_id = ?')
        .get(input.accountId) as { last_seq: number } | undefined;

      if (counterRow === undefined) {
        throw new Error(`Failed to allocate message sequence for account '${input.accountId}'`);
      }

      const nextSeq = counterRow.last_seq;
      const rowId = `msg_${randomUUID()}`;

      this.database.db
        .prepare(
          `INSERT INTO messages (
            id, account_id, alias_id, message_id, account_seq, direction,
            timestamp, fields_json, media_meta_json, interactive_menu_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          rowId,
          input.accountId,
          input.aliasId,
          input.messageId,
          nextSeq,
          input.direction,
          input.timestamp,
          JSON.stringify(validatedFields),
          validatedMedia !== null ? JSON.stringify(validatedMedia) : null,
          input.interactiveMenu !== undefined ? JSON.stringify(input.interactiveMenu) : null,
          now,
        );

      // Enforce bounded per-chat message retention while keeping account_seq strictly monotonic.
      this.database.db
        .prepare(
          `DELETE FROM messages
           WHERE account_id = ?
             AND alias_id = ?
             AND id NOT IN (
               SELECT id FROM messages
               WHERE account_id = ? AND alias_id = ?
               ORDER BY account_seq DESC
               LIMIT ?
             )`,
        )
        .run(
          input.accountId,
          input.aliasId,
          input.accountId,
          input.aliasId,
          this.maxMessagesPerChat,
        );

      const created = this.database.db
        .prepare('SELECT * FROM messages WHERE id = ?')
        .get(rowId) as MessageRow | undefined;

      if (created === undefined) {
        throw new Error(`Failed to reload appended message '${rowId}'`);
      }

      return {
        record: mapRowToMessage(created),
        inserted: true,
      };
    });

    if (outcome.inserted && this.onMessageCommitted !== undefined) {
      this.onMessageCommitted(outcome.record);
    }

    return outcome;
  }

  public getLastSeq(accountId: string): number {
    const row = this.database.db
      .prepare('SELECT last_seq FROM account_message_counters WHERE account_id = ?')
      .get(accountId) as { last_seq: number } | undefined;
    return row?.last_seq ?? 0;
  }

  public getCurrentCursor(accountId: string): string {
    return encodeMessageCursor(accountId, this.getLastSeq(accountId));
  }

  public getByMessageId(accountId: string, messageId: string): StoredMessageRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM messages WHERE account_id = ? AND message_id = ?')
      .get(accountId, messageId) as MessageRow | undefined;
    return row === undefined ? null : mapRowToMessage(row);
  }

  public listAfterSeq(
    accountId: string,
    afterSeq: number,
    options?: { readonly aliasId?: string; readonly limit?: number },
  ): StoredMessageRecord[] {
    const limit = Math.min(Math.max(options?.limit ?? MAX_WAIT_MESSAGES, 1), MAX_WAIT_MESSAGES);

    const rows = (
      options?.aliasId !== undefined
        ? this.database.db
            .prepare(
              `SELECT * FROM messages
               WHERE account_id = ? AND alias_id = ? AND account_seq > ?
               ORDER BY account_seq ASC
               LIMIT ?`,
            )
            .all(accountId, options.aliasId, afterSeq, limit)
        : this.database.db
            .prepare(
              `SELECT * FROM messages
               WHERE account_id = ? AND account_seq > ?
               ORDER BY account_seq ASC
               LIMIT ?`,
            )
            .all(accountId, afterSeq, limit)
    ) as unknown as MessageRow[];

    return rows.map(mapRowToMessage);
  }

  public list(options: {
    readonly accountId: string;
    readonly aliasId?: string;
    readonly cursor?: string;
    readonly limit?: number;
  }): { readonly messages: StoredMessageRecord[]; readonly nextCursor: string | null } {
    const afterSeq =
      options.cursor !== undefined ? decodeMessageCursor(options.cursor, options.accountId) : 0;

    const messages = this.listAfterSeq(options.accountId, afterSeq, {
      ...(options.aliasId !== undefined ? { aliasId: options.aliasId } : {}),
      ...(options.limit !== undefined ? { limit: options.limit } : {}),
    });

    const lastMessage = messages[messages.length - 1];
    const nextCursor =
      lastMessage !== undefined
        ? lastMessage.cursor
        : options.cursor ?? (this.getLastSeq(options.accountId) > 0 ? this.getCurrentCursor(options.accountId) : null);

    return {
      messages,
      nextCursor,
    };
  }
}
