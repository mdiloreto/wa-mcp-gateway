import {
  AUTO_ALIAS_PREFIX,
  AliasSourceSchema,
  AliasTypeSchema,
  DEFAULT_ALIAS_SOURCE,
  FULL_LIVE_ALIAS_PREFIX,
  FULL_SYNC_ALIAS_PREFIX,
  GatewayError,
  MAX_AUTO_ALIASES_PER_ACCOUNT,
  MAX_AUTO_ALIASES_PER_HOUR,
  MandateApprovalModeSchema,
  PolicyProfileSchema,
  getJidKind,
  isFullSyncAlias,
  isHistoryAlias,
  isSelfChatJid,
  normalizeJid,
  type AliasSource,
  type AliasType,
  type PolicyProfile,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AliasRecord,
  CreateAliasInput,
  DeleteAutoAliasesResult,
  MergeAliasesResult,
  ResolveAliasByJidsResult,
  UpdateAliasInput,
} from '../types.js';

const FULL_SYNC_ALIAS_GLOB = FULL_SYNC_ALIAS_PREFIX + '[0-9a-f]'.repeat(12);

function isReservedHistoryName(alias: string): boolean {
  const name = alias.trim().toLowerCase();
  return name.startsWith(FULL_SYNC_ALIAS_PREFIX) || name.startsWith(FULL_LIVE_ALIAS_PREFIX);
}

interface AliasRow {
  readonly alias_id: string;
  readonly account_id: string;
  readonly alias_name: string;
  readonly jid: string;
  readonly alt_jids_json: string;
  readonly kind: string;
  readonly display_name: string;
  readonly allowlisted: number;
  readonly source: string;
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
    source: AliasSourceSchema.parse(row.source),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function replaceAliasIdInJsonArray(
  json: string,
  sourceAliasId: string,
  targetAliasId: string,
): { readonly changed: boolean; readonly nextJson: string } {
  const parsed: unknown = JSON.parse(json);
  if (!Array.isArray(parsed)) {
    return { changed: false, nextJson: json };
  }
  let changed = false;
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const item of parsed) {
    const raw = String(item);
    const next = raw === sourceAliasId ? targetAliasId : raw;
    if (raw === sourceAliasId) {
      changed = true;
    }
    if (!seen.has(next)) {
      seen.add(next);
      deduped.push(next);
    }
  }
  return { changed, nextJson: changed ? JSON.stringify(deduped) : json };
}

function parsePolicyProfilesForMerge(json: string): PolicyProfile[] {
  try {
    const parsed: unknown = JSON.parse(json);
    if (Array.isArray(parsed)) {
      return parsed.map((p) => PolicyProfileSchema.parse(p));
    }
  } catch {
    // Fail-closed to read-only if malformed.
  }
  return ['read-only'];
}

function parsePolicyQuotasForMerge(json: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(json);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Ignore malformed JSON.
  }
  return {};
}

function mergeStricterPolicyRows(
  target: { readonly profiles_json: string; readonly approval_default: string; readonly quotas_json: string },
  source: { readonly profiles_json: string; readonly approval_default: string; readonly quotas_json: string },
): {
  readonly profilesJson: string;
  readonly approvalDefault: 'required' | 'auto';
  readonly quotasJson: string;
} {
  const targetProfiles = parsePolicyProfilesForMerge(target.profiles_json);
  const sourceProfiles = parsePolicyProfilesForMerge(source.profiles_json);

  // 'read-only' always wins over writable profiles; otherwise union writable profiles
  // because profiles compose via logical AND (strictest intersection).
  let mergedProfiles: PolicyProfile[];
  if (
    targetProfiles.length === 0 ||
    sourceProfiles.length === 0 ||
    targetProfiles.includes('read-only') ||
    sourceProfiles.includes('read-only')
  ) {
    mergedProfiles = ['read-only'];
  } else {
    mergedProfiles = [...new Set([...targetProfiles, ...sourceProfiles])];
  }

  const targetApproval = MandateApprovalModeSchema.parse(target.approval_default);
  const sourceApproval = MandateApprovalModeSchema.parse(source.approval_default);
  const approvalDefault: 'required' | 'auto' =
    targetApproval === 'required' || sourceApproval === 'required' ? 'required' : 'auto';

  const targetQuotas = parsePolicyQuotasForMerge(target.quotas_json);
  const sourceQuotas = parsePolicyQuotasForMerge(source.quotas_json);
  const mergedQuotas: Record<string, unknown> = {};
  const allQuotaKeys = new Set([...Object.keys(targetQuotas), ...Object.keys(sourceQuotas)]);
  for (const key of allQuotaKeys) {
    const a = targetQuotas[key];
    const b = sourceQuotas[key];
    if (typeof a === 'number' && typeof b === 'number') {
      mergedQuotas[key] = Math.min(a, b);
    } else if (typeof a === 'number') {
      mergedQuotas[key] = a;
    } else if (typeof b === 'number') {
      mergedQuotas[key] = b;
    } else if (a !== undefined) {
      mergedQuotas[key] = a;
    } else if (b !== undefined) {
      mergedQuotas[key] = b;
    }
  }

  return {
    profilesJson: JSON.stringify(mergedProfiles),
    approvalDefault,
    quotasJson: JSON.stringify(mergedQuotas),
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

  /**
   * Automatically extends `chat_blacklist_jids` for any active blacklist entries tied
   * to `aliasId` so pre-storage DROP never misses newly added `altJids` or merged JIDs (#18).
   */
  private extendActiveBlacklistsForAlias(
    accountId: string,
    aliasId: string,
    allNormalizedJids: readonly string[],
  ): void {
    if (allNormalizedJids.length === 0) {
      return;
    }
    const activeBlacklists = this.database.db
      .prepare(
        `SELECT id
         FROM chat_blacklists
         WHERE account_id = ? AND alias_id = ? AND revoked_at IS NULL`,
      )
      .all(accountId, aliasId) as { id: string }[];
    if (activeBlacklists.length === 0) {
      return;
    }
    const insertJid = this.database.db.prepare(
      'INSERT OR IGNORE INTO chat_blacklist_jids (blacklist_id, account_id, jid) VALUES (?, ?, ?)',
    );
    for (const entry of activeBlacklists) {
      for (const jid of allNormalizedJids) {
        insertJid.run(entry.id, accountId, jid);
      }
    }
  }

  public create(input: CreateAliasInput): AliasRecord {
    const now = input.now ?? new Date().toISOString();
    const aliasId = input.id ?? `als_${randomUUID()}`;
    const kind = AliasTypeSchema.parse(input.type);
    const source: AliasSource = AliasSourceSchema.parse(input.source ?? DEFAULT_ALIAS_SOURCE);
    if (source === 'owner' && input.alias.trim().toLowerCase().startsWith(AUTO_ALIAS_PREFIX)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Alias names starting with '${AUTO_ALIAS_PREFIX}' are reserved for broker-managed auto-aliases`,
        { field: 'alias' },
      );
    }
    const normalizedJid = normalizeJid(input.jid);
    const normalizedAltJids = normalizeAndValidateAltJids(kind, normalizedJid, input.altJids);

    return this.database.transaction(() => {
      this.assertJidsAllowedForAccount(input.accountId, normalizedJid, normalizedAltJids);
      if (isReservedHistoryName(input.alias)) {
        if (!isFullSyncAlias(input.alias) || input.allowlisted) {
          throw new GatewayError('ERR_VALIDATION', 'Invalid full-sync alias');
        }
        const account = this.database.db
          .prepare("SELECT 1 FROM accounts WHERE id = ? AND read_mode = 'full'")
          .get(input.accountId);
        if (account === undefined) {
          throw new GatewayError('ERR_POLICY_DENIED', 'Sync aliases require full read mode');
        }
      }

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
            alias_id, account_id, alias_name, jid, alt_jids_json, kind, display_name, allowlisted, source, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
          source,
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

  // The broker checks the inbound sender and blacklist before activation. Keep the
  // history namespace for write policy and leave all prior full_only rows untouched.
  public activateFullSyncAlias(aliasId: string): AliasRecord {
    return this.database.transaction(() => {
      const current = this.getById(aliasId);
      if (current?.source !== 'auto' || !isFullSyncAlias(current.alias) || current.allowlisted) {
        throw new GatewayError('ERR_POLICY_DENIED', 'Alias is not eligible for live activation');
      }
      const accountId = current.accountId;
      const eligible = this.database.db
        .prepare(
          `SELECT 1 FROM accounts WHERE id = ? AND read_mode = 'all_except_blacklist'
           AND length(trim(self_pn_jid)) > 0 AND length(trim(self_lid_jid)) > 0`,
        )
        .get(accountId);
      if (eligible === undefined) {
        throw new GatewayError('ERR_POLICY_DENIED', 'Account is not eligible for live activation');
      }
      this.assertJidsAllowedForAccount(accountId, current.jid, current.altJids ?? []);

      const now = new Date();
      const since = new Date(now.getTime() - 3_600_000).toISOString();
      if (
        this.countAutoByAccount(accountId) >= MAX_AUTO_ALIASES_PER_ACCOUNT ||
        this.countAutoCreatedSince(accountId, since) >= MAX_AUTO_ALIASES_PER_HOUR
      ) {
        throw new GatewayError('ERR_RATE_LIMITED', 'Automatic alias limit reached');
      }
      const name = current.alias.replace(FULL_SYNC_ALIAS_PREFIX, FULL_LIVE_ALIAS_PREFIX);
      const row = this.database.db
        .prepare(
          `UPDATE aliases SET alias_name = ?, display_name = ?, created_at = ?, updated_at = ?
           WHERE alias_id = ? RETURNING *`,
        )
        .get(name, name, now.toISOString(), now.toISOString(), aliasId) as AliasRow | undefined;
      if (row === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', 'Alias not found');
      }
      return mapRowToAlias(row);
    });
  }

  public listFullSyncAliasIds(accountId: string): Set<string> {
    const rows = this.database.db
      .prepare(
        "SELECT alias_id FROM aliases WHERE account_id = ? AND source = 'auto' AND alias_name GLOB ?",
      )
      .all(accountId, FULL_SYNC_ALIAS_GLOB) as { alias_id: string }[];
    return new Set(rows.map(row => row.alias_id));
  }

  public countAutoByAccount(accountId: string): number {
    const row = this.database.db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM aliases WHERE account_id = ? AND source = 'auto' AND alias_name NOT GLOB ?",
      )
      .get(accountId, FULL_SYNC_ALIAS_GLOB) as { cnt: number } | undefined;
    return row?.cnt ?? 0;
  }

  public countAutoCreatedSince(accountId: string, sinceIso: string): number {
    const row = this.database.db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM aliases WHERE account_id = ? AND source = 'auto' AND created_at >= ? AND alias_name NOT GLOB ?",
      )
      .get(accountId, sinceIso, FULL_SYNC_ALIAS_GLOB) as { cnt: number } | undefined;
    return row?.cnt ?? 0;
  }

  public deleteAutoByAccount(accountId: string): DeleteAutoAliasesResult {
    return this.database.transaction(() => {
      const rows = this.database.db
        .prepare(
          "SELECT alias_id FROM aliases WHERE account_id = ? AND source = 'auto' ORDER BY alias_id ASC",
        )
        .all(accountId) as { alias_id: string }[];
      const deletedAliasIds = rows.map((r) => r.alias_id);
      if (deletedAliasIds.length === 0) {
        return { deletedAliasIds: [], deletedMessagesCount: 0 };
      }

      const placeholders = deletedAliasIds.map(() => '?').join(', ');

      // Keep opaque `participant_alias_id` and `participant_jid` intact on group messages
      // so read blacklists continue hiding historical group rows (#2).
      const delMsgs = this.database.db
        .prepare(
          `DELETE FROM messages
           WHERE account_id = ? AND alias_id IN (${placeholders})`,
        )
        .run(accountId, ...deletedAliasIds);

      this.database.db
        .prepare(
          `DELETE FROM alias_prune_watermarks
           WHERE account_id = ? AND alias_id IN (${placeholders})`,
        )
        .run(accountId, ...deletedAliasIds);

      this.database.db
        .prepare(`DELETE FROM alias_jid_index WHERE alias_id IN (${placeholders})`)
        .run(...deletedAliasIds);

      this.database.db
        .prepare("DELETE FROM aliases WHERE account_id = ? AND source = 'auto'")
        .run(accountId);

      return {
        deletedAliasIds,
        deletedMessagesCount: Number(delMsgs.changes),
      };
    });
  }

  public update(aliasId: string, input: UpdateAliasInput): AliasRecord {
    const now = input.now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(aliasId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Alias '${aliasId}' not found`);
      }

      const nextSource: AliasSource =
        input.promoteToOwner === true
          ? 'owner'
          : input.source !== undefined
            ? AliasSourceSchema.parse(input.source)
            : current.source;

      const nextType = input.type !== undefined ? AliasTypeSchema.parse(input.type) : current.type;
      const nextJid = input.jid !== undefined ? normalizeJid(input.jid) : current.jid;
      const rawNextAltJids = input.altJids ?? current.altJids ?? [];
      const nextAltJids = normalizeAndValidateAltJids(nextType, nextJid, rawNextAltJids);

      this.assertJidsAllowedForAccount(current.accountId, nextJid, nextAltJids);

      const nextAliasName = input.alias ?? current.alias;
      if (
        nextSource === 'auto' &&
        (isHistoryAlias(current.alias) || isReservedHistoryName(nextAliasName)) &&
        (nextAliasName !== current.alias || input.allowlisted)
      ) {
        throw new GatewayError('ERR_VALIDATION', 'Sync aliases cannot be renamed or allowlisted without promotion');
      }
      if (nextSource === 'owner' && nextAliasName.trim().toLowerCase().startsWith(AUTO_ALIAS_PREFIX)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Owner alias names cannot start with reserved prefix '${AUTO_ALIAS_PREFIX}'`,
          { field: 'alias' },
        );
      }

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
            source = ?,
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
          nextSource,
          now,
          aliasId,
        );

      this.syncAliasJidIndex(current.accountId, aliasId, [nextJid, ...nextAltJids]);
      if (input.jid !== undefined || input.altJids !== undefined) {
        this.extendActiveBlacklistsForAlias(current.accountId, aliasId, [nextJid, ...nextAltJids]);
      }

      const updated = this.getById(aliasId);
      if (updated === null) {
        throw new Error(`Failed to reload updated alias '${aliasId}'`);
      }
      return updated;
    });
  }

  public promoteAutoToOwner(
    aliasId: string,
    input: {
      readonly alias: string;
      readonly displayName?: string;
      readonly allowlisted?: boolean;
      readonly now?: string;
    },
  ): AliasRecord {
    return this.update(aliasId, {
      alias: input.alias,
      ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
      ...(input.allowlisted !== undefined ? { allowlisted: input.allowlisted } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      source: 'owner',
      promoteToOwner: true,
    });
  }

  /**
   * Atomically merges `sourceAliasId` into `targetAliasId` on `accountId` (R6),
   * re-pointing ALL 12 persisted references (including per-alias `policies.alias_id`)
   * and deleting `sourceAliasId`.
   */
  public mergeAliases(
    accountId: string,
    sourceAliasId: string,
    targetAliasId: string,
    now?: string,
  ): MergeAliasesResult {
    if (sourceAliasId === targetAliasId) {
      throw new GatewayError('ERR_VALIDATION', 'Cannot merge an alias into itself', {
        fields: ['sourceAliasId', 'targetAliasId'],
      });
    }
    const updatedAt = now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const source = this.getById(sourceAliasId);
      if (source?.accountId !== accountId) {
        throw new GatewayError(
          'ERR_NOT_FOUND',
          `Source alias '${sourceAliasId}' not found on account '${accountId}'`,
        );
      }
      const target = this.getById(targetAliasId);
      if (target?.accountId !== accountId) {
        throw new GatewayError(
          'ERR_NOT_FOUND',
          `Target alias '${targetAliasId}' not found on account '${accountId}'`,
        );
      }
      if (source.type !== target.type) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Cannot merge alias of type '${source.type}' into '${target.type}'`,
        );
      }

      const mergedAllJids: string[] = [target.jid];
      const seenJids = new Set<string>([target.jid]);
      for (const candidate of [...(target.altJids ?? []), source.jid, ...(source.altJids ?? [])]) {
        const normalized = normalizeJid(candidate);
        if (!seenJids.has(normalized)) {
          seenJids.add(normalized);
          mergedAllJids.push(normalized);
        }
      }
      const mergedAltJids = target.type === 'dm' ? mergedAllJids.slice(1) : [];

      // 1 & 2. Re-point messages.alias_id and messages.participant_alias_id
      this.database.db
        .prepare('UPDATE messages SET alias_id = ? WHERE account_id = ? AND alias_id = ?')
        .run(targetAliasId, accountId, sourceAliasId);
      this.database.db
        .prepare(
          'UPDATE messages SET participant_alias_id = ? WHERE account_id = ? AND participant_alias_id = ?',
        )
        .run(targetAliasId, accountId, sourceAliasId);

      // 3. Re-point alias_jid_index + target alt_jids_json
      this.database.db.prepare('DELETE FROM alias_jid_index WHERE alias_id = ?').run(sourceAliasId);
      this.database.db
        .prepare('UPDATE aliases SET alt_jids_json = ?, updated_at = ? WHERE alias_id = ?')
        .run(JSON.stringify(mergedAltJids), updatedAt, targetAliasId);
      this.syncAliasJidIndex(accountId, targetAliasId, [target.jid, ...mergedAltJids]);

      // 4. Re-point outbox.alias_id
      this.database.db
        .prepare('UPDATE outbox SET alias_id = ? WHERE account_id = ? AND alias_id = ?')
        .run(targetAliasId, accountId, sourceAliasId);

      // 5. Re-point mandates.alias_ids_json
      const mandateRows = this.database.db
        .prepare('SELECT id, alias_ids_json FROM mandates WHERE account_id = ?')
        .all(accountId) as { id: string; alias_ids_json: string }[];
      const updateMandate = this.database.db.prepare(
        'UPDATE mandates SET alias_ids_json = ? WHERE id = ?',
      );
      for (const row of mandateRows) {
        const res = replaceAliasIdInJsonArray(row.alias_ids_json, sourceAliasId, targetAliasId);
        if (res.changed) {
          updateMandate.run(res.nextJson, row.id);
        }
      }

      // 6. Re-point elevation_grants.alias_ids_json
      const grantRows = this.database.db
        .prepare('SELECT id, alias_ids_json FROM elevation_grants WHERE account_id = ?')
        .all(accountId) as { id: string; alias_ids_json: string }[];
      const updateGrant = this.database.db.prepare(
        'UPDATE elevation_grants SET alias_ids_json = ? WHERE id = ?',
      );
      for (const row of grantRows) {
        const res = replaceAliasIdInJsonArray(row.alias_ids_json, sourceAliasId, targetAliasId);
        if (res.changed) {
          updateGrant.run(res.nextJson, row.id);
        }
      }

      // 7 & 8. Re-point tokens.read_alias_ids_json and tokens.identity_alias_ids_json
      const tokenRows = this.database.db
        .prepare(
          `SELECT id, read_alias_ids_json, identity_alias_ids_json
           FROM tokens
           WHERE read_alias_ids_json IS NOT NULL OR identity_alias_ids_json IS NOT NULL`,
        )
        .all() as {
        id: string;
        read_alias_ids_json: string | null;
        identity_alias_ids_json: string | null;
      }[];
      const updateToken = this.database.db.prepare(
        'UPDATE tokens SET read_alias_ids_json = ?, identity_alias_ids_json = ?, updated_at = ? WHERE id = ?',
      );
      for (const row of tokenRows) {
        const readRes =
          row.read_alias_ids_json !== null
            ? replaceAliasIdInJsonArray(row.read_alias_ids_json, sourceAliasId, targetAliasId)
            : { changed: false, nextJson: null };
        const idRes =
          row.identity_alias_ids_json !== null
            ? replaceAliasIdInJsonArray(row.identity_alias_ids_json, sourceAliasId, targetAliasId)
            : { changed: false, nextJson: null };
        if (readRes.changed || idRes.changed) {
          updateToken.run(readRes.nextJson, idRes.nextJson, updatedAt, row.id);
        }
      }

      // 9. Re-point alias_prune_watermarks (keep MAX(max_pruned_seq))
      const sourceWatermark = this.database.db
        .prepare(
          'SELECT max_pruned_seq FROM alias_prune_watermarks WHERE account_id = ? AND alias_id = ?',
        )
        .get(accountId, sourceAliasId) as { max_pruned_seq: number } | undefined;
      if (sourceWatermark !== undefined) {
        this.database.db
          .prepare(
            `INSERT INTO alias_prune_watermarks (account_id, alias_id, max_pruned_seq)
             VALUES (?, ?, ?)
             ON CONFLICT(account_id, alias_id) DO UPDATE SET
               max_pruned_seq = MAX(max_pruned_seq, excluded.max_pruned_seq)`,
          )
          .run(accountId, targetAliasId, sourceWatermark.max_pruned_seq);
        this.database.db
          .prepare('DELETE FROM alias_prune_watermarks WHERE account_id = ? AND alias_id = ?')
          .run(accountId, sourceAliasId);
      }

      // 10. Re-point chat_blacklists.alias_id and extend chat_blacklist_jids with merged JIDs (#18)
      this.database.db
        .prepare('UPDATE chat_blacklists SET alias_id = ? WHERE account_id = ? AND alias_id = ?')
        .run(targetAliasId, accountId, sourceAliasId);
      this.extendActiveBlacklistsForAlias(accountId, targetAliasId, [target.jid, ...mergedAltJids]);

      // 11. Re-point idempotency_records.alias_id (PK-conflict safe)
      this.database.db
        .prepare(
          'UPDATE OR IGNORE idempotency_records SET alias_id = ? WHERE account_id = ? AND alias_id = ?',
        )
        .run(targetAliasId, accountId, sourceAliasId);
      this.database.db
        .prepare('DELETE FROM idempotency_records WHERE account_id = ? AND alias_id = ?')
        .run(accountId, sourceAliasId);

      // 12. Re-point or merge per-alias policies.alias_id keeping the stricter policy (#12)
      const sourcePolicy = this.database.db
        .prepare(
          'SELECT id, profiles_json, approval_default, quotas_json FROM policies WHERE account_id = ? AND alias_id = ?',
        )
        .get(accountId, sourceAliasId) as
        | { id: string; profiles_json: string; approval_default: string; quotas_json: string }
        | undefined;
      if (sourcePolicy !== undefined) {
        const targetPolicy = this.database.db
          .prepare(
            'SELECT id, profiles_json, approval_default, quotas_json FROM policies WHERE account_id = ? AND alias_id = ?',
          )
          .get(accountId, targetAliasId) as
          | { id: string; profiles_json: string; approval_default: string; quotas_json: string }
          | undefined;
        if (targetPolicy === undefined) {
          this.database.db
            .prepare('UPDATE policies SET alias_id = ?, updated_at = ? WHERE id = ?')
            .run(targetAliasId, updatedAt, sourcePolicy.id);
        } else {
          const merged = mergeStricterPolicyRows(targetPolicy, sourcePolicy);
          this.database.db
            .prepare(
              `UPDATE policies
               SET profiles_json = ?, approval_default = ?, quotas_json = ?, updated_at = ?
               WHERE id = ?`,
            )
            .run(
              merged.profilesJson,
              merged.approvalDefault,
              merged.quotasJson,
              updatedAt,
              targetPolicy.id,
            );
          this.database.db.prepare('DELETE FROM policies WHERE id = ?').run(sourcePolicy.id);
        }
      }

      // Delete source alias
      this.database.db.prepare('DELETE FROM aliases WHERE alias_id = ?').run(sourceAliasId);

      const mergedAlias = this.getById(targetAliasId);
      if (mergedAlias === null) {
        throw new Error(`Failed to reload merged target alias '${targetAliasId}'`);
      }

      return {
        mergedAlias,
        sourceAliasId,
        targetAliasId,
      };
    });
  }

  public remove(aliasId: string): boolean {
    return this.database.transaction(() => {
      // Keep opaque `participant_alias_id` and `participant_jid` intact on group messages
      // so read blacklists continue hiding historical group rows (#2).
      this.database.db.prepare('DELETE FROM alias_jid_index WHERE alias_id = ?').run(aliasId);
      const result = this.database.db
        .prepare('DELETE FROM aliases WHERE alias_id = ?')
        .run(aliasId);
      return Number(result.changes) > 0;
    });
  }
}
