import {
  AgentMessageMediaMetaSchema,
  GatewayError,
  MAX_MESSAGE_SEARCH_LENGTH,
  MAX_WAIT_MESSAGES,
  MessageOriginSchema,
  UntrustedInboundFieldsSchema,
  UntrustedMenuOptionsSchema,
  isFullSyncAlias,
  normalizeJid,
  sanitizeMenuOptions,
  type UntrustedInboundFields,
  type UntrustedMenuOptions,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AgentMessageMediaMeta,
  AppendMessageInput,
  ObservedInteractiveMenu,
  SameChatQuoteRef,
  StoredMessageRecord,
} from '../types.js';

export const DEFAULT_MAX_MESSAGES_PER_CHAT = 500;

const VISIBLE_MESSAGE = `(m.full_only = 0 OR
  EXISTS (SELECT 1 FROM accounts a WHERE a.id = m.account_id AND a.read_mode = 'full'))`;

export function formatSameChatQuoteKey(aliasId: string, quotedMessageId: string): string {
  return `${aliasId}\0${quotedMessageId}`;
}

export interface AliasScopeFilterOptions {
  readonly aliasId?: string;
  readonly aliasIds?: readonly string[];
  readonly allowedAliasIds?: readonly string[];
  readonly excludedAliasIds?: readonly string[];
  readonly excludedParticipantJids?: readonly string[];
  readonly hideAutoAliases?: boolean;
}

export interface MessageCommitInternalMeta {
  readonly participantJid?: string | null;
}

function normalizeOptionalParticipantJid(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  try {
    return normalizeJid(trimmed);
  } catch {
    return trimmed.toLowerCase();
  }
}

function normalizeParticipantJidList(jids: readonly string[] | undefined): string[] {
  if (jids === undefined || jids.length === 0) {
    return [];
  }
  const result: string[] = [];
  const seen = new Set<string>();
  for (const raw of jids) {
    const normalized = normalizeOptionalParticipantJid(raw);
    if (normalized !== null && !seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

/**
 * Combines explicit `aliasId` / `aliasIds` filters with an optional caller `allowedAliasIds`
 * scope. Does NOT strip `excludedAliasIds` so unscoped queries for a blacklisted alias preserve
 * cursor/afterSeq parity with nonexistent aliases (M4); `excludedAliasIds` is enforced strictly
 * in SQL `WHERE` clauses and watermark filtering.
 * Returns `null` only when both explicit filter and caller scope are unscoped.
 * Returns an empty array `[]` when the caller has zero authorized aliases (fail-closed).
 */
export function resolveEffectiveAliasIds(
  options?: AliasScopeFilterOptions,
): readonly string[] | null {
  if (options?.aliasId !== undefined && options.aliasIds !== undefined) {
    throw new GatewayError('ERR_VALIDATION', 'Cannot specify both aliasId and aliasIds', {
      fields: ['aliasId', 'aliasIds'],
    });
  }

  let requested: string[] | null = null;
  if (options?.aliasId !== undefined) {
    requested = [options.aliasId];
  } else if (options?.aliasIds !== undefined) {
    requested = [...new Set(options.aliasIds)];
  }

  const allowed =
    options?.allowedAliasIds !== undefined ? new Set(options.allowedAliasIds) : null;

  if (requested === null) {
    return allowed === null ? null : [...allowed];
  }
  if (allowed === null) {
    return requested;
  }
  return requested.filter((id) => allowed.has(id));
}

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

function parseCursor(cursor: string, expectedAccountId: string): Record<string, unknown> {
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
  if (candidate.accountId !== expectedAccountId) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Message cursor does not belong to the requested account',
      { field: 'cursor' },
    );
  }

  return candidate;
}

export function decodeMessageCursor(cursor: string, expectedAccountId: string): number {
  const candidate = parseCursor(cursor, expectedAccountId);
  if (
    candidate.v !== 1 ||
    typeof candidate.seq !== 'number' ||
    !Number.isSafeInteger(candidate.seq) ||
    candidate.seq < 0
  ) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid opaque message cursor payload', {
      field: 'cursor',
    });
  }
  return candidate.seq;
}

function decodeHistoryCursor(cursor: string, accountId: string): { timestamp: string; seq: number } {
  const { v, timestamp, seq } = parseCursor(cursor, accountId);
  if (
    v !== 2 ||
    typeof timestamp !== 'string' ||
    !timestamp ||
    typeof seq !== 'number' ||
    !Number.isSafeInteger(seq) ||
    seq < 1
  ) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid history cursor', { field: 'cursor' });
  }
  return { timestamp, seq };
}

interface MessageRow {
  readonly id: string;
  readonly account_id: string;
  readonly alias_id: string;
  readonly message_id: string;
  readonly account_seq: number;
  readonly history: number;
  readonly direction: string;
  readonly origin: string;
  readonly participant_alias_id: string | null;
  readonly participant_jid: string | null;
  readonly quoted_message_id: string | null;
  readonly timestamp: string;
  readonly fields_json: string;
  readonly media_meta_json: string | null;
  readonly interactive_menu_json: string | null;
  readonly menu_options_json: string | null;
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
  const menuOptions: UntrustedMenuOptions | undefined =
    row.menu_options_json !== null
      ? UntrustedMenuOptionsSchema.parse(JSON.parse(row.menu_options_json))
      : undefined;

  const base: StoredMessageRecord = {
    seq: row.account_seq,
    ...(row.history === 1 ? { history: true } : {}),
    messageId: row.message_id,
    accountId: row.account_id,
    aliasId: row.alias_id,
    direction: row.direction === 'outbound' ? 'outbound' : 'inbound',
    origin: MessageOriginSchema.parse(row.origin),
    ...(row.participant_alias_id !== null ? { participantAliasId: row.participant_alias_id } : {}),
    ...(row.quoted_message_id !== null ? { quotedMessageId: row.quoted_message_id } : {}),
    timestamp: row.timestamp,
    cursor: encodeMessageCursor(row.account_id, row.account_seq),
    untrusted: true,
    fields,
    ...(media !== undefined ? { media } : {}),
    ...(menuOptions !== undefined ? { menuOptions } : {}),
    ...(interactiveMenu !== undefined ? { interactiveMenu } : {}),
  };

  return base;
}

interface AppendResult {
  readonly record: StoredMessageRecord;
  readonly inserted: boolean;
}

type HistoryAppendResult = AppendResult | { readonly record: null; readonly inserted: false };

export interface MessagesRepositoryOptions {
  readonly maxMessagesPerChat?: number;
  readonly onMessageCommitted?: (
    record: StoredMessageRecord,
    internalMeta?: MessageCommitInternalMeta,
  ) => void;
}

export interface CursorExpirationEvaluation {
  readonly cursorExpired: boolean;
  readonly effectiveMaxPrunedSeq: number;
}

export class MessagesRepository {
  private readonly maxMessagesPerChat: number;
  private onMessageCommitted?: (
    record: StoredMessageRecord,
    internalMeta?: MessageCommitInternalMeta,
  ) => void;

  public constructor(
    private readonly database: DurableSqliteDatabase,
    options?: MessagesRepositoryOptions,
  ) {
    this.maxMessagesPerChat = options?.maxMessagesPerChat ?? DEFAULT_MAX_MESSAGES_PER_CHAT;
    if (options?.onMessageCommitted !== undefined) {
      this.onMessageCommitted = options.onMessageCommitted;
    }
  }

  public setCommitNotifier(
    listener: (record: StoredMessageRecord, internalMeta?: MessageCommitInternalMeta) => void,
  ): void {
    this.onMessageCommitted = listener;
  }

  /**
   * Advances per-alias prune watermarks (`alias_prune_watermarks`) and optionally
   * account-level `min_retained_seq` inside the active SQLite transaction.
   */
  private recordPrunedWatermarks(
    prunedGroups: readonly {
      readonly accountId: string;
      readonly aliasId: string;
      readonly maxSeq: number;
    }[],
    options?: { readonly advanceMinRetainedSeq?: boolean },
  ): void {
    if (prunedGroups.length === 0) {
      return;
    }

    const advanceMinRetainedSeq = options?.advanceMinRetainedSeq ?? true;

    const upsertWatermark = this.database.db.prepare(
      `INSERT INTO alias_prune_watermarks (account_id, alias_id, max_pruned_seq)
       VALUES (?, ?, ?)
       ON CONFLICT(account_id, alias_id) DO UPDATE SET
         max_pruned_seq = MAX(max_pruned_seq, excluded.max_pruned_seq)`,
    );
    const updateMinRetained = this.database.db.prepare(
      `UPDATE account_message_counters
       SET min_retained_seq = MAX(min_retained_seq, ?)
       WHERE account_id = ?`,
    );

    const maxByAccount = new Map<string, number>();
    for (const group of prunedGroups) {
      if (group.maxSeq < 1) {
        continue;
      }
      upsertWatermark.run(group.accountId, group.aliasId, group.maxSeq);
      const prev = maxByAccount.get(group.accountId) ?? 0;
      if (group.maxSeq > prev) {
        maxByAccount.set(group.accountId, group.maxSeq);
      }
    }

    if (advanceMinRetainedSeq) {
      for (const [accountId, maxSeq] of maxByAccount.entries()) {
        updateMinRetained.run(maxSeq + 1, accountId);
      }
    }
  }

  /**
   * Appends a sanitized message with a strictly monotonic per-account sequence number,
   * limits the rolling buffer separately from owner-authorized full history,
   * and notifies reactive waiters AFTER commit.
   */
  public append(input: AppendMessageInput & { readonly history?: false }): AppendResult;
  public append(input: AppendMessageInput): HistoryAppendResult;
  public append(input: AppendMessageInput): HistoryAppendResult {
    const validatedFields = UntrustedInboundFieldsSchema.parse(input.fields);
    const validatedMedia =
      input.media !== undefined ? AgentMessageMediaMetaSchema.parse(input.media) : null;
    let validatedMenuOptions: UntrustedMenuOptions | null = null;
    if (input.menuOptions !== undefined && input.menuOptions !== null) {
      const parsedMenuOptions = UntrustedMenuOptionsSchema.parse(input.menuOptions);
      const sanitizedMenuOptions = sanitizeMenuOptions(parsedMenuOptions);
      validatedMenuOptions =
        sanitizedMenuOptions !== undefined
          ? UntrustedMenuOptionsSchema.parse(sanitizedMenuOptions)
          : null;
    }
    const validatedOrigin = MessageOriginSchema.parse(input.origin ?? 'device');
    const participantAliasId = input.participantAliasId ?? null;
    const participantJid = normalizeOptionalParticipantJid(input.participantJid);
    const quotedMessageId = input.quotedMessageId ?? null;
    const now = input.now ?? new Date().toISOString();

    const outcome = this.database.transaction<HistoryAppendResult>(() => {
      const account = this.database.db
        .prepare(
          `SELECT a.read_mode, al.alias_name FROM accounts a
           LEFT JOIN aliases al ON al.account_id = a.id AND al.alias_id = ? AND al.source = 'auto'
           WHERE a.id = ?`,
        )
        .get(input.aliasId, input.accountId) as {
        read_mode: string;
        alias_name: string | null;
      } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      const fullOnly = input.fullOnly === true ||
        (account.alias_name !== null && isFullSyncAlias(account.alias_name));
      if (fullOnly && account.read_mode !== 'full') {
        throw new GatewayError('ERR_POLICY_DENIED', 'Message requires full read mode');
      }

      const existing = this.database.db
        .prepare('SELECT * FROM messages WHERE account_id = ? AND message_id = ?')
        .get(input.accountId, input.messageId) as MessageRow | undefined;

      if (existing !== undefined) {
        return {
          record: mapRowToMessage(existing),
          inserted: false,
        };
      }

      // Only full-mode imports have a separate archive. Legacy history uses free rolling slots.
      if (input.history && !fullOnly) {
        const full = this.database.db
          .prepare(
            `SELECT 1 FROM messages
             WHERE account_id = ? AND alias_id = ? AND (history = 0 OR full_only = 0)
             LIMIT 1 OFFSET ?`,
          )
          .get(input.accountId, input.aliasId, this.maxMessagesPerChat - 1);
        if (full !== undefined) {
          return { inserted: false, record: null };
        }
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
            origin, participant_alias_id, participant_jid, quoted_message_id,
            timestamp, fields_json, media_meta_json, interactive_menu_json, menu_options_json, created_at,
            history, full_only
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          rowId,
          input.accountId,
          input.aliasId,
          input.messageId,
          nextSeq,
          input.direction,
          validatedOrigin,
          participantAliasId,
          participantJid,
          quotedMessageId,
          input.timestamp,
          JSON.stringify(validatedFields),
          validatedMedia !== null ? JSON.stringify(validatedMedia) : null,
          input.interactiveMenu !== undefined ? JSON.stringify(input.interactiveMenu) : null,
          validatedMenuOptions !== null ? JSON.stringify(validatedMenuOptions) : null,
          now,
          input.history ? 1 : 0,
          fullOnly ? 1 : 0,
        );

      // Only live appends enforce the existing cap. Preserve live sequence order and
      // release imported slots oldest timestamp first, without changing live watermarks.
      if (!input.history) {
        const excess = this.database.db
          .prepare(
            `SELECT id, account_seq, history FROM messages
             WHERE account_id = ? AND alias_id = ? AND (history = 0 OR full_only = 0)
             ORDER BY history ASC, CASE WHEN history = 1 THEN timestamp END DESC, account_seq DESC
             LIMIT -1 OFFSET ?`,
          )
          .all(input.accountId, input.aliasId, this.maxMessagesPerChat) as {
          id: string;
          account_seq: number;
          history: number;
        }[];
        if (excess.length > 0) {
          const remove = this.database.db.prepare(
            'DELETE FROM messages WHERE account_id = ? AND alias_id = ? AND id = ?',
          );
          let maxSeq = 0;
          for (const row of excess) {
            remove.run(input.accountId, input.aliasId, row.id);
            if (row.history === 0) {
              maxSeq = Math.max(maxSeq, row.account_seq);
            }
          }
          this.recordPrunedWatermarks([
            { accountId: input.accountId, aliasId: input.aliasId, maxSeq },
          ]);
        }
      }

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

    if (outcome.inserted && !outcome.record.history && this.onMessageCommitted !== undefined) {
      this.onMessageCommitted(outcome.record, { participantJid });
    }

    return outcome;
  }

  /**
   * TTL purge path: deletes stored messages with `created_at < beforeIso` (optionally scoped
   * to a single account) and atomically advances `alias_prune_watermarks` + `min_retained_seq`.
   */
  public purgeOlderThan(beforeIso: string, accountId?: string): number {
    return this.database.transaction(() => {
      const grouped = this.database.db
        .prepare(
          `SELECT account_id, alias_id, MAX(CASE WHEN history = 0 THEN account_seq ELSE 0 END) AS max_seq
           FROM messages
           WHERE created_at < ?
             AND (? IS NULL OR account_id = ?)
           GROUP BY account_id, alias_id`,
        )
        .all(beforeIso, accountId ?? null, accountId ?? null) as {
        account_id: string;
        alias_id: string;
        max_seq: number;
      }[];

      if (grouped.length === 0) {
        return 0;
      }

      const result = this.database.db
        .prepare(
          `DELETE FROM messages
           WHERE created_at < ?
             AND (? IS NULL OR account_id = ?)`,
        )
        .run(beforeIso, accountId ?? null, accountId ?? null);

      this.recordPrunedWatermarks(
        grouped.map((g) => ({
          accountId: g.account_id,
          aliasId: g.alias_id,
          maxSeq: g.max_seq,
        })),
      );

      return Number(result.changes);
    });
  }

  /**
   * Blacklist hard purge (#2, #8, #11): atomically deletes all messages on `accountId`
   * matching any purged chat `aliasIds`, `participant_alias_id IN (aliasIds)`, or
   * `participant_jid IN (participantJids)` (including inline media metadata).
   * Records ONLY `alias_prune_watermarks` for the purged chat aliases — never advances
   * `account_message_counters.min_retained_seq` and never NULLs `participant_alias_id`.
   */
  public purgeForBlacklist(
    accountId: string,
    input: {
      readonly aliasIds?: readonly string[];
      readonly participantJids?: readonly string[];
    },
  ): number {
    const uniqueAliasIds = [
      ...new Set((input.aliasIds ?? []).filter((id) => id.length > 0)),
    ];
    const uniqueParticipantJids = normalizeParticipantJidList(input.participantJids);
    if (uniqueAliasIds.length === 0 && uniqueParticipantJids.length === 0) {
      return 0;
    }

    return this.database.transaction(() => {
      let grouped: { account_id: string; alias_id: string; max_seq: number }[] = [];
      if (uniqueAliasIds.length > 0) {
        const aliasPlaceholders = uniqueAliasIds.map(() => '?').join(', ');
        grouped = this.database.db
          .prepare(
            `SELECT account_id, alias_id, MAX(CASE WHEN history = 0 THEN account_seq ELSE 0 END) AS max_seq
             FROM messages
             WHERE account_id = ? AND alias_id IN (${aliasPlaceholders})
             GROUP BY account_id, alias_id`,
          )
          .all(accountId, ...uniqueAliasIds) as {
          account_id: string;
          alias_id: string;
          max_seq: number;
        }[];
      }

      const matchClauses: string[] = [];
      const params: string[] = [accountId];
      if (uniqueAliasIds.length > 0) {
        const aliasPlaceholders = uniqueAliasIds.map(() => '?').join(', ');
        matchClauses.push(`alias_id IN (${aliasPlaceholders})`);
        params.push(...uniqueAliasIds);
        matchClauses.push(`participant_alias_id IN (${aliasPlaceholders})`);
        params.push(...uniqueAliasIds);
      }
      if (uniqueParticipantJids.length > 0) {
        const jidPlaceholders = uniqueParticipantJids.map(() => '?').join(', ');
        matchClauses.push(`participant_jid IN (${jidPlaceholders})`);
        params.push(...uniqueParticipantJids);
      }

      const result = this.database.db
        .prepare(
          `DELETE FROM messages
           WHERE account_id = ? AND (${matchClauses.join(' OR ')})`,
        )
        .run(...params);

      if (grouped.length > 0) {
        this.recordPrunedWatermarks(
          grouped.map((g) => ({
            accountId: g.account_id,
            aliasId: g.alias_id,
            maxSeq: g.max_seq,
          })),
          { advanceMinRetainedSeq: false },
        );
      }

      return Number(result.changes);
    });
  }

  /**
   * Atomically deletes stored messages for `aliasIds` on `accountId`.
   * - `mode: 'blacklist_purge'` (default): delegates to `purgeForBlacklist`, deleting
   *   direct chat rows AND participant-authored group rows (by `participant_alias_id` and
   *   optional `participantJids`) without advancing `min_retained_seq`.
   * - `mode: 'alias_cleanup'`: deletes chat rows `WHERE alias_id IN (...)` while keeping
   *   opaque `participant_alias_id`/`participant_jid` intact on group messages.
   */
  public deleteByAliasIds(
    accountId: string,
    aliasIds: readonly string[],
    options?: {
      readonly mode?: 'blacklist_purge' | 'alias_cleanup';
      readonly participantJids?: readonly string[];
    },
  ): number {
    const mode = options?.mode ?? 'blacklist_purge';
    if (mode === 'blacklist_purge') {
      return this.purgeForBlacklist(accountId, {
        aliasIds,
        ...(options?.participantJids !== undefined
          ? { participantJids: options.participantJids }
          : {}),
      });
    }

    const unique = [...new Set(aliasIds.filter((id) => id.length > 0))];
    if (unique.length === 0) {
      return 0;
    }

    return this.database.transaction(() => {
      const placeholders = unique.map(() => '?').join(', ');

      const grouped = this.database.db
        .prepare(
          `SELECT account_id, alias_id, MAX(CASE WHEN history = 0 THEN account_seq ELSE 0 END) AS max_seq
           FROM messages
           WHERE account_id = ? AND alias_id IN (${placeholders})
           GROUP BY account_id, alias_id`,
        )
        .all(accountId, ...unique) as {
        account_id: string;
        alias_id: string;
        max_seq: number;
      }[];

      if (grouped.length === 0) {
        return 0;
      }

      const result = this.database.db
        .prepare(
          `DELETE FROM messages
           WHERE account_id = ? AND alias_id IN (${placeholders})`,
        )
        .run(accountId, ...unique);

      this.recordPrunedWatermarks(
        grouped.map((g) => ({
          accountId: g.account_id,
          aliasId: g.alias_id,
          maxSeq: g.max_seq,
        })),
      );

      return Number(result.changes);
    });
  }

  public getLastSeq(accountId: string): number {
    const row = this.database.db
      .prepare('SELECT last_seq FROM account_message_counters WHERE account_id = ?')
      .get(accountId) as { last_seq: number } | undefined;
    return row?.last_seq ?? 0;
  }

  public getMinRetainedSeq(accountId: string): number {
    const row = this.database.db
      .prepare('SELECT min_retained_seq FROM account_message_counters WHERE account_id = ?')
      .get(accountId) as { min_retained_seq: number } | undefined;
    return row?.min_retained_seq ?? 1;
  }

  public getAliasPruneWatermark(accountId: string, aliasId: string): number {
    const row = this.database.db
      .prepare(
        'SELECT max_pruned_seq FROM alias_prune_watermarks WHERE account_id = ? AND alias_id = ?',
      )
      .get(accountId, aliasId) as { max_pruned_seq: number } | undefined;
    return row?.max_pruned_seq ?? 0;
  }

  public getCurrentCursor(accountId: string): string {
    return encodeMessageCursor(accountId, this.getLastSeq(accountId));
  }

  // Ingest deduplication must also catch hidden history after a downgrade.
  public hasStoredMessage(accountId: string, messageId: string): boolean {
    return this.database.db
      .prepare('SELECT 1 FROM messages WHERE account_id = ? AND message_id = ?')
      .get(accountId, messageId) !== undefined;
  }

  public getByMessageId(accountId: string, messageId: string): StoredMessageRecord | null {
    const row = this.database.db
      .prepare(`SELECT * FROM messages m WHERE account_id = ? AND message_id = ? AND ${VISIBLE_MESSAGE}`)
      .get(accountId, messageId) as MessageRow | undefined;
    return row === undefined ? null : mapRowToMessage(row);
  }

  /**
   * Returns the oldest stored message for one alias chat ordered by the WhatsApp
   * message timestamp (account sequence breaks ties), used as the history backfill anchor.
   */
  public getOldestForAlias(accountId: string, aliasId: string): StoredMessageRecord | null {
    const row = this.database.db
      .prepare(
        `SELECT * FROM messages m
         WHERE account_id = ? AND alias_id = ? AND ${VISIBLE_MESSAGE}
         ORDER BY timestamp ASC, account_seq ASC
         LIMIT 1`,
      )
      .get(accountId, aliasId) as MessageRow | undefined;
    return row === undefined ? null : mapRowToMessage(row);
  }

  /**
   * Internal store/broker helper returning the stored normalized `participant_jid`
   * for a message (never exposed in agent-facing DTOs).
   */
  public getParticipantJidByMessageId(accountId: string, messageId: string): string | null {
    const row = this.database.db
      .prepare(`SELECT participant_jid FROM messages m WHERE account_id = ? AND message_id = ? AND ${VISIBLE_MESSAGE}`)
      .get(accountId, messageId) as { participant_jid: string | null } | undefined;
    return row?.participant_jid ?? null;
  }

  /**
   * Evaluates whether a caller's cursor sequence has fallen behind retention/TTL pruning.
   * - Scoped/filtered queries (`effectiveAliasIds !== null`) inspect ONLY `alias_prune_watermarks`
   *   for non-excluded aliases in the effective alias set (zero cross-alias or blacklist-purge oracle).
   * - Legacy unscoped queries (`effectiveAliasIds === null`) inspect `min_retained_seq`.
   */
  public evaluateCursorExpiration(
    accountId: string,
    afterSeq: number,
    effectiveAliasIds: readonly string[] | null,
    excludedAliasIds?: readonly string[],
  ): CursorExpirationEvaluation {
    if (effectiveAliasIds !== null) {
      const excludedSet =
        excludedAliasIds !== undefined && excludedAliasIds.length > 0
          ? new Set(excludedAliasIds)
          : null;
      const watermarkAliasIds =
        excludedSet !== null
          ? effectiveAliasIds.filter((id) => !excludedSet.has(id))
          : effectiveAliasIds;
      if (watermarkAliasIds.length === 0) {
        return { cursorExpired: false, effectiveMaxPrunedSeq: 0 };
      }
      const placeholders = watermarkAliasIds.map(() => '?').join(', ');
      const row = this.database.db
        .prepare(
          `SELECT MAX(max_pruned_seq) AS max_pruned
           FROM alias_prune_watermarks
           WHERE account_id = ? AND alias_id IN (${placeholders})`,
        )
        .get(accountId, ...watermarkAliasIds) as { max_pruned: number | null } | undefined;
      const effectiveMaxPrunedSeq = row?.max_pruned ?? 0;
      return {
        cursorExpired: afterSeq > 0 && effectiveMaxPrunedSeq > afterSeq,
        effectiveMaxPrunedSeq,
      };
    }

    const minRetainedSeq = this.getMinRetainedSeq(accountId);
    const effectiveMaxPrunedSeq = Math.max(0, minRetainedSeq - 1);
    return {
      cursorExpired: afterSeq > 0 && minRetainedSeq > afterSeq + 1,
      effectiveMaxPrunedSeq,
    };
  }

  public listAfterSeq(
    accountId: string,
    afterSeq: number,
    options?: AliasScopeFilterOptions & { readonly limit?: number; readonly liveOnly?: boolean },
  ): StoredMessageRecord[] {
    const limit = Math.min(Math.max(options?.limit ?? MAX_WAIT_MESSAGES, 1), MAX_WAIT_MESSAGES);
    return this.readPage(accountId, { afterSeq, liveOnly: options?.liveOnly }, limit, options);
  }

  private readPage(
    accountId: string,
    page:
      | { afterSeq: number; liveOnly?: boolean }
      | { before?: { timestamp: string; seq: number }; search?: string },
    limit: number,
    options?: AliasScopeFilterOptions,
  ): StoredMessageRecord[] {
    const effectiveAliasIds = resolveEffectiveAliasIds(options);

    if (effectiveAliasIds !== null && effectiveAliasIds.length === 0) {
      return [];
    }

    const excludedAliasIds =
      options?.excludedAliasIds !== undefined
        ? [...new Set(options.excludedAliasIds.filter((id) => id.length > 0))]
        : [];
    const excludedParticipantJids = normalizeParticipantJidList(options?.excludedParticipantJids);
    const hideAutoAliases = options?.hideAutoAliases === true;

    const clauses: string[] = ['m.account_id = ?', VISIBLE_MESSAGE];
    const params: (string | number)[] = [accountId];
    if ('afterSeq' in page) {
      clauses.push('m.account_seq > ?');
      params.push(page.afterSeq);
      if (page.liveOnly) {
        clauses.push('m.history = 0');
      }
    } else {
      if (page.before !== undefined) {
        clauses.push('(m.timestamp, m.account_seq) < (?, ?)');
        params.push(page.before.timestamp, page.before.seq);
      }
      if (page.search !== undefined) {
        clauses.push(`m.id IN (
          SELECT k.message_id FROM message_search_keys k
          JOIN message_search ON message_search.rowid = k.id
          WHERE message_search MATCH ?
        )`);
        // Quote user input as a single FTS literal, never an expression.
        params.push(`"${page.search.replaceAll('"', '""')}"`);
      }
    }

    if (effectiveAliasIds !== null) {
      clauses.push(`m.alias_id IN (${effectiveAliasIds.map(() => '?').join(', ')})`);
      params.push(...effectiveAliasIds);
    }

    if (excludedAliasIds.length > 0) {
      const exclPlaceholders = excludedAliasIds.map(() => '?').join(', ');
      clauses.push(`m.alias_id NOT IN (${exclPlaceholders})`);
      params.push(...excludedAliasIds);
      clauses.push(
        `(m.participant_alias_id IS NULL OR m.participant_alias_id NOT IN (${exclPlaceholders}))`,
      );
      params.push(...excludedAliasIds);
    }

    if (excludedParticipantJids.length > 0) {
      const exclJidPlaceholders = excludedParticipantJids.map(() => '?').join(', ');
      clauses.push(
        `(m.participant_jid IS NULL OR m.participant_jid NOT IN (${exclJidPlaceholders}))`,
      );
      params.push(...excludedParticipantJids);
    }

    if (hideAutoAliases) {
      clauses.push(
        `NOT EXISTS (SELECT 1 FROM aliases al WHERE al.alias_id = m.alias_id AND al.source = 'auto')`,
      );
    }

    params.push(limit);

    const rows = this.database.db
      .prepare(
        `SELECT m.*
         FROM messages m
         WHERE ${clauses.join(' AND ')}
         ORDER BY ${'afterSeq' in page ? 'm.account_seq ASC' : 'm.timestamp DESC, m.account_seq DESC'}
         LIMIT ?`,
      )
      .all(...params) as unknown as MessageRow[];

    return rows.map(mapRowToMessage);
  }

  public list(
    options: AliasScopeFilterOptions & {
      readonly accountId: string;
      readonly order?: 'forward' | 'backward';
      readonly search?: string;
      readonly cursor?: string;
      readonly limit?: number;
    },
  ): {
    readonly messages: StoredMessageRecord[];
    readonly nextCursor: string | null;
    readonly cursorExpired: boolean;
  } {
    if (options.order === 'backward' || options.search !== undefined) {
      const { accountId, cursor, search, limit = MAX_WAIT_MESSAGES } = options;
      if (
        options.order === 'forward' ||
        !Number.isInteger(limit) ||
        limit < 1 ||
        limit > MAX_WAIT_MESSAGES ||
        (search !== undefined &&
          (search.length > MAX_MESSAGE_SEARCH_LENGTH ||
            search.includes('\0') ||
            !/[\p{L}\p{N}]/u.test(search)))
      ) {
        throw new GatewayError('ERR_VALIDATION', 'Invalid history search or page size');
      }
      const before = cursor === undefined ? undefined : decodeHistoryCursor(cursor, accountId);
      const messages = this.readPage(accountId, { before, search }, limit + 1, options);
      let nextCursor: string | null = null;
      const last = messages[limit - 1];
      if (messages.length > limit && last !== undefined) {
        messages.pop();
        nextCursor = Buffer.from(JSON.stringify({
          v: 2, accountId, timestamp: last.timestamp, seq: last.seq,
        })).toString('base64url');
      }
      return { messages, nextCursor, cursorExpired: false };
    }

    const effectiveAliasIds = resolveEffectiveAliasIds(options);
    const afterSeq =
      options.cursor !== undefined ? decodeMessageCursor(options.cursor, options.accountId) : 0;

    const { cursorExpired, effectiveMaxPrunedSeq } = this.evaluateCursorExpiration(
      options.accountId,
      afterSeq,
      effectiveAliasIds,
      options.excludedAliasIds,
    );

    const messages = this.listAfterSeq(options.accountId, afterSeq, options);

    const lastMessage = messages[messages.length - 1];
    let nextCursor: string | null;
    if (cursorExpired && lastMessage === undefined) {
      const advancedSeq = Math.max(afterSeq, effectiveMaxPrunedSeq);
      nextCursor = encodeMessageCursor(options.accountId, advancedSeq);
    } else if (lastMessage !== undefined) {
      nextCursor = lastMessage.cursor;
    } else if (effectiveAliasIds !== null && effectiveAliasIds.length === 0) {
      nextCursor = options.cursor ?? null;
    } else {
      nextCursor =
        options.cursor ??
        (this.getLastSeq(options.accountId) > 0 ? this.getCurrentCursor(options.accountId) : null);
    }

    return {
      messages,
      nextCursor,
      cursorExpired,
    };
  }

  /**
   * Batched same-chat quote verification across both `messages` and `outbox` on
   * `(account_id, alias_id, message_id)`. Returns a `Set<string>` of verified keys
   * formatted via `formatSameChatQuoteKey(aliasId, quotedMessageId)`.
   */
  public verifySameChatQuotedMessageIds(
    accountId: string,
    pairs: readonly SameChatQuoteRef[],
  ): Set<string> {
    const verified = new Set<string>();
    if (pairs.length === 0) {
      return verified;
    }

    const dedupedPairs: SameChatQuoteRef[] = [];
    const seen = new Set<string>();
    for (const pair of pairs) {
      if (pair.aliasId.length === 0 || pair.quotedMessageId.length === 0) {
        continue;
      }
      const key = formatSameChatQuoteKey(pair.aliasId, pair.quotedMessageId);
      if (!seen.has(key)) {
        seen.add(key);
        dedupedPairs.push(pair);
      }
    }

    if (dedupedPairs.length === 0) {
      return verified;
    }

    // Chunk at 200 pairs per query so parameter count stays well below SQLite's bind limit.
    const CHUNK_SIZE = 200;
    for (let offset = 0; offset < dedupedPairs.length; offset += CHUNK_SIZE) {
      const chunk = dedupedPairs.slice(offset, offset + CHUNK_SIZE);
      const byAlias = new Map<string, string[]>();
      for (const pair of chunk) {
        const list = byAlias.get(pair.aliasId);
        if (list !== undefined) {
          list.push(pair.quotedMessageId);
        } else {
          byAlias.set(pair.aliasId, [pair.quotedMessageId]);
        }
      }

      const aliasPredicates: string[] = [];
      const predicateParams: string[] = [];
      for (const [aliasId, messageIds] of byAlias.entries()) {
        const placeholders = messageIds.map(() => '?').join(', ');
        aliasPredicates.push(`(alias_id = ? AND message_id IN (${placeholders}))`);
        predicateParams.push(aliasId, ...messageIds);
      }

      const conditionSql = aliasPredicates.join(' OR ');
      const sql = `
        SELECT alias_id, message_id FROM messages m
        WHERE account_id = ? AND ${VISIBLE_MESSAGE} AND (${conditionSql})
        UNION
        SELECT alias_id, message_id FROM outbox
        WHERE account_id = ? AND (${conditionSql})
      `;

      const rows = this.database.db
        .prepare(sql)
        .all(accountId, ...predicateParams, accountId, ...predicateParams) as {
        alias_id: string;
        message_id: string;
      }[];

      for (const row of rows) {
        verified.add(formatSameChatQuoteKey(row.alias_id, row.message_id));
      }
    }

    return verified;
  }
}
