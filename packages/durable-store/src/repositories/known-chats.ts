import {
  AliasTypeSchema,
  GatewayError,
  normalizeJid,
  sanitizeUntrustedText,
  type OwnerKnownChat,
  type SelfChatIdentities,
  type TransportKnownChatItem,
} from '@wa-mcp-gateway/core-contracts';
import type { DurableSqliteDatabase } from '../database.js';
import type { SelfJidsInput, UpsertKnownChatsResult } from '../types.js';

const MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH = 256;

interface AccountSelfRow {
  readonly self_pn_jid: string | null;
  readonly self_lid_jid: string | null;
}

interface KnownChatJoinedRow {
  readonly jid: string;
  readonly chat_type: string;
  readonly display_name: string;
  readonly last_activity_at: string | null;
  readonly updated_at: string;
  readonly registered_alias_id: string | null;
}

function truncateUtf16Safe(input: string, maxUtf16Length: number): string {
  if (input.length <= maxUtf16Length) {
    return input;
  }
  let out = '';
  for (const cp of input) {
    if (out.length + cp.length > maxUtf16Length) {
      break;
    }
    out += cp;
  }
  return out;
}

function sanitizeKnownChatDisplayName(rawDisplayName: string, fallbackJid: string): string {
  const sanitized = sanitizeUntrustedText(
    rawDisplayName,
    MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH,
  ).value.trim();
  const bounded = truncateUtf16Safe(sanitized, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH).trim();
  if (bounded.length > 0) {
    return bounded;
  }
  return truncateUtf16Safe(fallbackJid, MAX_KNOWN_CHAT_DISPLAY_NAME_LENGTH);
}

function collectNormalizedSelfJids(
  accountRow: AccountSelfRow,
  extraSelfJids?: SelfJidsInput,
): Set<string> {
  const selfSet = new Set<string>();
  const addCandidate = (raw: string | null | undefined): void => {
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      return;
    }
    try {
      selfSet.add(normalizeJid(raw));
    } catch {
      // Ignore malformed self JID entries defensively.
    }
  };

  addCandidate(accountRow.self_pn_jid);
  addCandidate(accountRow.self_lid_jid);

  if (extraSelfJids !== undefined && extraSelfJids !== null) {
    if (Array.isArray(extraSelfJids)) {
      const list = extraSelfJids as readonly (string | null | undefined)[];
      for (const jid of list) {
        addCandidate(jid);
      }
    } else {
      const identities = extraSelfJids as SelfChatIdentities;
      addCandidate(identities.pnJid);
      addCandidate(identities.lidJid);
    }
  }

  return selfSet;
}

function normalizeLastActivityAt(value: string | null | undefined): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export class KnownChatsRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  private getAccountSelfRowOrThrow(accountId: string): AccountSelfRow {
    const row = this.database.db
      .prepare('SELECT self_pn_jid, self_lid_jid FROM accounts WHERE id = ?')
      .get(accountId) as AccountSelfRow | undefined;
    if (row === undefined) {
      throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
    }
    return row;
  }

  /**
   * Normalizes JIDs, drops self-chat PN/LID JIDs before storage, and upserts
   * lightweight owner-only chat/group discovery metadata in a single transaction.
   */
  public upsertBatch(
    accountId: string,
    chats: readonly TransportKnownChatItem[],
    selfJids?: SelfJidsInput,
    now?: string,
  ): UpsertKnownChatsResult {
    const updatedAt = now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const accountRow = this.getAccountSelfRowOrThrow(accountId);
      const selfJidSet = collectNormalizedSelfJids(accountRow, selfJids);

      if (chats.length === 0) {
        return { upsertedCount: 0, skippedSelfChatCount: 0 };
      }

      const upsertStmt = this.database.db.prepare(
        `INSERT INTO known_chats (
          account_id, jid, chat_type, display_name, last_activity_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(account_id, jid) DO UPDATE SET
          chat_type = excluded.chat_type,
          display_name = CASE
            WHEN excluded.chat_type = 'group' AND excluded.display_name = excluded.jid
              THEN known_chats.display_name
            ELSE excluded.display_name
          END,
          last_activity_at = CASE
            WHEN excluded.last_activity_at IS NULL THEN known_chats.last_activity_at
            WHEN known_chats.last_activity_at IS NULL THEN excluded.last_activity_at
            WHEN excluded.last_activity_at > known_chats.last_activity_at THEN excluded.last_activity_at
            ELSE known_chats.last_activity_at
          END,
          updated_at = excluded.updated_at`,
      );

      let upsertedCount = 0;
      let skippedSelfChatCount = 0;

      for (const chat of chats) {
        const chatType = AliasTypeSchema.parse(chat.chatType);
        const normalizedJid = normalizeJid(chat.jid);

        if (selfJidSet.has(normalizedJid)) {
          skippedSelfChatCount += 1;
          continue;
        }

        const displayName = sanitizeKnownChatDisplayName(chat.displayName, normalizedJid);
        const lastActivityAt = normalizeLastActivityAt(chat.lastActivityAt);

        upsertStmt.run(
          accountId,
          normalizedJid,
          chatType,
          displayName,
          lastActivityAt,
          updatedAt,
        );
        upsertedCount += 1;
      }

      return { upsertedCount, skippedSelfChatCount };
    });
  }

  /**
   * Lists owner-only known chats for `accountId` ordered by
   * `last_activity_at DESC NULLS LAST, updated_at DESC`, joined with `alias_jid_index`
   * to populate `registeredAliasId`, strictly excluding self-chat PN/LID JIDs.
   */
  public listByAccount(accountId: string, selfJids?: SelfJidsInput): OwnerKnownChat[] {
    const accountRow = this.getAccountSelfRowOrThrow(accountId);
    const selfJidSet = collectNormalizedSelfJids(accountRow, selfJids);

    const rows = this.database.db
      .prepare(
        `SELECT
          k.jid,
          k.chat_type,
          k.display_name,
          k.last_activity_at,
          k.updated_at,
          i.alias_id AS registered_alias_id
         FROM known_chats k
         LEFT JOIN alias_jid_index i
           ON i.account_id = k.account_id AND i.jid = k.jid
         WHERE k.account_id = ?
         ORDER BY k.last_activity_at DESC NULLS LAST, k.updated_at DESC, k.jid ASC`,
      )
      .all(accountId) as unknown as KnownChatJoinedRow[];

    const result: OwnerKnownChat[] = [];
    for (const row of rows) {
      let normalizedJid: string;
      try {
        normalizedJid = normalizeJid(row.jid);
      } catch {
        continue;
      }
      if (selfJidSet.has(normalizedJid)) {
        continue;
      }
      result.push({
        jid: normalizedJid,
        type: AliasTypeSchema.parse(row.chat_type),
        displayName: row.display_name,
        lastActivityAt: row.last_activity_at,
        updatedAt: row.updated_at,
        registeredAliasId: row.registered_alias_id,
      });
    }

    return result;
  }
}
