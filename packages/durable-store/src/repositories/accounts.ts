import {
  AccountMediaApprovalSchema,
  AccountOpenApprovalSchema,
  AccountReadModeSchema,
  AccountRoleSchema,
  AccountSendQuotaSchema,
  AccountStatusSchema,
  AccountWriteScopeSchema,
  GatewayError,
  PolicyProfileSchema,
  normalizeAccountMediaApproval,
  normalizeAccountOpenApproval,
  normalizeAccountReadMode,
  normalizeAccountRole,
  normalizeAccountSendQuota,
  normalizeAccountWriteScope,
  normalizeJid,
  type AccountMediaApproval,
  type AccountOpenApproval,
  type AccountReadMode,
  type AccountRole,
  type AccountSendQuota,
  type AccountStatus,
  type AccountWriteScope,
  type PolicyProfile,
} from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AccountRecord,
  CreateAccountInput,
  PurgedAutoAliasInfo,
  UpdateAccountInput,
  UpdateAccountWithPurgeResult,
} from '../types.js';

interface AccountRow {
  readonly id: string;
  readonly slot_id: string | null;
  readonly display_name: string;
  readonly role: string;
  readonly read_mode: string;
  readonly write_scope: string;
  readonly open_approval: string;
  readonly media_approval: string;
  readonly send_quota_json: string;
  readonly allow_unresolved_lid_auto_alias: number;
  readonly status: string;
  readonly self_pn_jid: string | null;
  readonly self_lid_jid: string | null;
  readonly disconnect_reason: string | null;
  readonly linked_at: string | null;
  readonly created_at: string;
  readonly updated_at: string;
  readonly profiles_json: string | null;
}

function parsePolicyProfiles(profilesJson: string | null): PolicyProfile[] {
  if (profilesJson === null) {
    return ['read-only'];
  }
  const parsed: unknown = JSON.parse(profilesJson);
  if (!Array.isArray(parsed) || parsed.length === 0) {
    return ['read-only'];
  }
  return parsed.map((entry) => PolicyProfileSchema.parse(entry));
}

function mapRowToAccount(row: AccountRow): AccountRecord {
  const status: AccountStatus = AccountStatusSchema.parse(row.status);
  const role: AccountRole = AccountRoleSchema.parse(row.role);
  const readMode: AccountReadMode = AccountReadModeSchema.parse(row.read_mode);
  const writeScope: AccountWriteScope = AccountWriteScopeSchema.parse(row.write_scope);
  const openApproval: AccountOpenApproval = AccountOpenApprovalSchema.parse(row.open_approval);
  const mediaApproval: AccountMediaApproval = AccountMediaApprovalSchema.parse(
    row.media_approval,
  );
  const sendQuota: AccountSendQuota = AccountSendQuotaSchema.parse(
    JSON.parse(row.send_quota_json) as unknown,
  );
  return {
    id: row.id,
    slotId: row.slot_id,
    displayName: row.display_name,
    role,
    readMode,
    writeScope,
    openApproval,
    mediaApproval,
    sendQuota,
    allowUnresolvedLidAutoAlias: row.allow_unresolved_lid_auto_alias === 1,
    status,
    policyProfiles: parsePolicyProfiles(row.profiles_json),
    pnJid: row.self_pn_jid,
    lidJid: row.self_lid_jid,
    disconnectReason: row.disconnect_reason,
    linkedAt: row.linked_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const SELECT_ACCOUNT_BASE = `
  SELECT
    a.id,
    a.slot_id,
    a.display_name,
    a.role,
    a.read_mode,
    a.write_scope,
    a.open_approval,
    a.media_approval,
    a.send_quota_json,
    a.allow_unresolved_lid_auto_alias,
    a.status,
    a.self_pn_jid,
    a.self_lid_jid,
    a.disconnect_reason,
    a.linked_at,
    a.created_at,
    a.updated_at,
    p.profiles_json
  FROM accounts a
  LEFT JOIN policies p
    ON p.account_id = a.id AND p.alias_id IS NULL
`;

export class AccountsRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  public create(input: CreateAccountInput): AccountRecord {
    const now = input.now ?? new Date().toISOString();
    const role: AccountRole = normalizeAccountRole(input.role);
    const readMode: AccountReadMode = normalizeAccountReadMode(input.readMode);
    const writeScope: AccountWriteScope = normalizeAccountWriteScope(input.writeScope);
    const openApproval: AccountOpenApproval = normalizeAccountOpenApproval(input.openApproval);
    const mediaApproval: AccountMediaApproval = normalizeAccountMediaApproval(
      input.mediaApproval,
    );
    const sendQuota: AccountSendQuota = normalizeAccountSendQuota(input.sendQuota);
    const allowUnresolvedLidAutoAlias = input.allowUnresolvedLidAutoAlias === true ? 1 : 0;
    const status: AccountStatus = AccountStatusSchema.parse(
      input.status ?? (input.slotId ? 'disconnected' : 'unbound'),
    );
    const profiles: PolicyProfile[] = (input.policyProfiles ?? ['read-only']).map((p) =>
      PolicyProfileSchema.parse(p),
    );
    if (profiles.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Account must have at least one policy profile');
    }

    const pnJid = input.pnJid ? normalizeJid(input.pnJid) : null;
    const lidJid = input.lidJid ? normalizeJid(input.lidJid) : null;
    const slotId = input.slotId ?? null;

    return this.database.transaction(() => {
      if (slotId !== null) {
        const existingSlot = this.database.db
          .prepare('SELECT id FROM accounts WHERE slot_id = ?')
          .get(slotId) as { id: string } | undefined;
        if (existingSlot !== undefined) {
          throw new GatewayError(
            'ERR_SLOT_UNAVAILABLE',
            `Slot '${slotId}' is already bound to account '${existingSlot.id}'`,
          );
        }
      }

      const existingId = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.id) as { id: string } | undefined;
      if (existingId !== undefined) {
        throw new GatewayError('ERR_VALIDATION', `Account '${input.id}' already exists`);
      }

      this.database.db
        .prepare(
          `INSERT INTO accounts (
            id, slot_id, display_name, role, read_mode, write_scope, open_approval, media_approval, send_quota_json, allow_unresolved_lid_auto_alias,
            status, self_pn_jid, self_lid_jid,
            disconnect_reason, linked_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`,
        )
        .run(
          input.id,
          slotId,
          input.displayName,
          role,
          readMode,
          writeScope,
          openApproval,
          mediaApproval,
          JSON.stringify(sendQuota),
          allowUnresolvedLidAutoAlias,
          status,
          pnJid,
          lidJid,
          input.linkedAt ?? null,
          now,
          now,
        );

      this.database.db
        .prepare(
          `INSERT INTO policies (
            id, account_id, alias_id, profiles_json, approval_default, quotas_json, created_at, updated_at
          ) VALUES (?, ?, NULL, ?, 'required', '{}', ?, ?)`,
        )
        .run(`pol_${randomUUID()}`, input.id, JSON.stringify(profiles), now, now);

      const created = this.getById(input.id);
      if (created === null) {
        throw new Error(`Failed to reload created account '${input.id}'`);
      }
      return created;
    });
  }

  public getById(accountId: string): AccountRecord | null {
    const row = this.database.db
      .prepare(`${SELECT_ACCOUNT_BASE} WHERE a.id = ?`)
      .get(accountId) as AccountRow | undefined;
    return row === undefined ? null : mapRowToAccount(row);
  }

  public getBySlotId(slotId: string): AccountRecord | null {
    const row = this.database.db
      .prepare(`${SELECT_ACCOUNT_BASE} WHERE a.slot_id = ?`)
      .get(slotId) as AccountRow | undefined;
    return row === undefined ? null : mapRowToAccount(row);
  }

  public list(): AccountRecord[] {
    const rows = this.database.db
      .prepare(`${SELECT_ACCOUNT_BASE} ORDER BY a.created_at ASC, a.id ASC`)
      .all() as unknown as AccountRow[];
    return rows.map(mapRowToAccount);
  }

  public listBoundSlotIds(): string[] {
    const rows = this.database.db
      .prepare('SELECT slot_id FROM accounts WHERE slot_id IS NOT NULL ORDER BY slot_id ASC')
      .all() as { slot_id: string }[];
    return rows.map((r) => r.slot_id);
  }

  /**
   * Atomically resolves self-chat collisions against `alias_jid_index` (C2):
   * - If any colliding alias has `source === 'owner'`, throws `ERR_FORBIDDEN_SELF_CHAT`.
   * - If colliding aliases have `source === 'auto'`, deletes those auto-aliases and purges
   *   their stored messages + watermarks + index rows so self-identity learning never blocks.
   */
  public purgeAutoAliasForSelfChat(
    accountId: string,
    selfJids: readonly string[],
  ): PurgedAutoAliasInfo[] {
    const normalizedSelfJids = [...new Set(selfJids.filter((j) => j.length > 0).map(normalizeJid))];
    if (normalizedSelfJids.length === 0) {
      return [];
    }

    return this.database.transaction(() => {
      const placeholders = normalizedSelfJids.map(() => '?').join(', ');
      const conflicts = this.database.db
        .prepare(
          `SELECT i.alias_id, i.jid, a.alias_name, a.source
           FROM alias_jid_index i
           JOIN aliases a ON a.alias_id = i.alias_id
           WHERE i.account_id = ? AND i.jid IN (${placeholders})`,
        )
        .all(accountId, ...normalizedSelfJids) as {
        alias_id: string;
        jid: string;
        alias_name: string;
        source: string;
      }[];

      for (const conflict of conflicts) {
        if (conflict.source !== 'auto') {
          throw new GatewayError(
            'ERR_FORBIDDEN_SELF_CHAT',
            `Account self JID '${conflict.jid}' conflicts with registered alias '${conflict.alias_id}'`,
            { accountId, aliasId: conflict.alias_id, jid: conflict.jid },
          );
        }
      }

      const purged: PurgedAutoAliasInfo[] = [];
      const seenAliasIds = new Set<string>();
      for (const conflict of conflicts) {
        if (seenAliasIds.has(conflict.alias_id)) {
          continue;
        }
        seenAliasIds.add(conflict.alias_id);

        this.database.db
          .prepare(
            'UPDATE messages SET participant_alias_id = NULL WHERE account_id = ? AND participant_alias_id = ?',
          )
          .run(accountId, conflict.alias_id);
        const delMsgs = this.database.db
          .prepare('DELETE FROM messages WHERE account_id = ? AND alias_id = ?')
          .run(accountId, conflict.alias_id);
        this.database.db
          .prepare('DELETE FROM alias_prune_watermarks WHERE account_id = ? AND alias_id = ?')
          .run(accountId, conflict.alias_id);
        this.database.db
          .prepare('DELETE FROM alias_jid_index WHERE alias_id = ?')
          .run(conflict.alias_id);
        this.database.db
          .prepare('DELETE FROM aliases WHERE alias_id = ?')
          .run(conflict.alias_id);

        purged.push({
          aliasId: conflict.alias_id,
          alias: conflict.alias_name,
          jid: conflict.jid,
          purgedMessagesCount: Number(delMsgs.changes),
        });
      }

      return purged;
    });
  }

  public updateWithSelfChatPurge(
    accountId: string,
    input: UpdateAccountInput,
  ): UpdateAccountWithPurgeResult {
    const now = input.now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(accountId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
      }

      const nextSlotId = input.slotId !== undefined ? input.slotId : current.slotId;
      if (nextSlotId !== null && nextSlotId !== current.slotId) {
        const occupied = this.database.db
          .prepare('SELECT id FROM accounts WHERE slot_id = ? AND id != ?')
          .get(nextSlotId, accountId) as { id: string } | undefined;
        if (occupied !== undefined) {
          throw new GatewayError(
            'ERR_SLOT_UNAVAILABLE',
            `Slot '${nextSlotId}' is already bound to account '${occupied.id}'`,
          );
        }
      }

      const nextRole =
        input.role !== undefined ? normalizeAccountRole(input.role) : current.role;
      const nextReadMode =
        input.readMode !== undefined ? normalizeAccountReadMode(input.readMode) : current.readMode;
      const nextWriteScope =
        input.writeScope !== undefined
          ? normalizeAccountWriteScope(input.writeScope)
          : current.writeScope;
      const nextOpenApproval =
        input.openApproval !== undefined
          ? normalizeAccountOpenApproval(input.openApproval)
          : current.openApproval;
      const nextMediaApproval =
        input.mediaApproval !== undefined
          ? normalizeAccountMediaApproval(input.mediaApproval)
          : current.mediaApproval;
      const nextSendQuota =
        input.sendQuota !== undefined
          ? normalizeAccountSendQuota(input.sendQuota)
          : current.sendQuota;
      const nextAllowUnresolvedLidAutoAlias =
        input.allowUnresolvedLidAutoAlias ?? current.allowUnresolvedLidAutoAlias;
      const nextStatus =
        input.status !== undefined ? AccountStatusSchema.parse(input.status) : current.status;
      const nextPnJid =
        input.pnJid !== undefined
          ? input.pnJid
            ? normalizeJid(input.pnJid)
            : null
          : current.pnJid;
      const nextLidJid =
        input.lidJid !== undefined
          ? input.lidJid
            ? normalizeJid(input.lidJid)
            : null
          : current.lidJid;

      // Re-verify alias_jid_index whenever account self PN/LID identities are set/updated (M3 + C2).
      const selfJidsToCheck = [nextPnJid, nextLidJid].filter(
        (jid): jid is string => jid !== null && jid.length > 0,
      );
      let purgedAutoAliases: PurgedAutoAliasInfo[] = [];
      if (selfJidsToCheck.length > 0) {
        purgedAutoAliases = this.purgeAutoAliasForSelfChat(accountId, selfJidsToCheck);

        // Purge any previously cached self-chat entries from owner discovery cache.
        const placeholders = selfJidsToCheck.map(() => '?').join(', ');
        this.database.db
          .prepare(
            `DELETE FROM known_chats
             WHERE account_id = ? AND jid IN (${placeholders})`,
          )
          .run(accountId, ...selfJidsToCheck);
      }

      this.database.db
        .prepare(
          `UPDATE accounts SET
            slot_id = ?,
            display_name = ?,
            role = ?,
            read_mode = ?,
            write_scope = ?,
            open_approval = ?,
            media_approval = ?,
            send_quota_json = ?,
            allow_unresolved_lid_auto_alias = ?,
            status = ?,
            self_pn_jid = ?,
            self_lid_jid = ?,
            disconnect_reason = ?,
            linked_at = ?,
            updated_at = ?
          WHERE id = ?`,
        )
        .run(
          nextSlotId,
          input.displayName ?? current.displayName,
          nextRole,
          nextReadMode,
          nextWriteScope,
          nextOpenApproval,
          nextMediaApproval,
          JSON.stringify(nextSendQuota),
          nextAllowUnresolvedLidAutoAlias ? 1 : 0,
          nextStatus,
          nextPnJid,
          nextLidJid,
          input.disconnectReason !== undefined ? input.disconnectReason : current.disconnectReason,
          input.linkedAt !== undefined ? input.linkedAt : current.linkedAt,
          now,
          accountId,
        );

      const updated = this.getById(accountId);
      if (updated === null) {
        throw new Error(`Failed to reload updated account '${accountId}'`);
      }
      return { account: updated, purgedAutoAliases };
    });
  }

  public update(accountId: string, input: UpdateAccountInput): AccountRecord {
    return this.updateWithSelfChatPurge(accountId, input).account;
  }

  public updateRole(accountId: string, role: AccountRole, now?: string): AccountRecord {
    return this.update(accountId, {
      role: normalizeAccountRole(role),
      ...(now !== undefined ? { now } : {}),
    });
  }

  public bindSlot(accountId: string, slotId: string, now?: string): AccountRecord {
    return this.update(accountId, {
      slotId,
      status: 'disconnected',
      ...(now !== undefined ? { now } : {}),
    });
  }

  public unbindSlot(accountId: string, now?: string): AccountRecord {
    return this.update(accountId, {
      slotId: null,
      status: 'unlinked',
      pnJid: null,
      lidJid: null,
      linkedAt: null,
      ...(now !== undefined ? { now } : {}),
    });
  }
}
