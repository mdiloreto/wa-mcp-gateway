import {
  ErrorCodeSchema,
  GatewayError,
  OutboxActionSchema,
  OutboxApprovalReasonSchema,
  OutboxAuthPathSchema,
  OutboxCancelReasonSchema,
  OutboxStatusSchema,
  RECEIPT_STATUS_RANK,
  assertOutboxTransition,
  canTransitionOutboxStatus,
  isPrewriteMisclassificationTransition,
  type ErrorCode,
  type OutboxCancelReason,
  type OutboxStatus,
  type ReceiptProgressStatus,
  type TransportSendResult,
} from '@wa-mcp-gateway/core-contracts';
import { randomBytes, randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AccountUsageInWindow,
  AuditEventRecord,
  ClaimNextOutboxResult,
  CountAccountUsageOptions,
  CreateOutboxInput,
  GatewayOriginCandidate,
  OutboxActionPayload,
  OutboxRecord,
  OutboxRecoveryHooks,
  OutboxRecoveryReport,
  OutboxReevalResult,
  ReconcileReceiptInput,
  ReconcileReceiptResult,
} from '../types.js';
import type { AuditRepository } from './audit.js';
import { ElevationsRepository } from './elevations.js';
import type { MandatesRepository } from './mandates.js';

interface OutboxRow {
  readonly id: string;
  readonly account_id: string;
  readonly alias_id: string;
  readonly token_id: string;
  readonly mandate_id: string | null;
  readonly elevation_grant_id: string | null;
  readonly auth_path: string | null;
  readonly owner_approved_at: string | null;
  readonly action: string;
  readonly status: string;
  readonly message_id: string | null;
  readonly idempotency_key: string;
  readonly payload_json: string;
  readonly media_ref: string | null;
  readonly media_sha256: string | null;
  readonly approval_reason: string | null;
  readonly cancel_reason: string | null;
  readonly error_code: string | null;
  readonly budget_debited: number;
  readonly budget_refunded: number;
  readonly created_at: string;
  readonly updated_at: string;
  readonly dispatched_at: string | null;
  readonly claimed_at: string | null;
}

/**
 * Generates a cryptographically random 128-bit Baileys-compatible message ID
 * (`3EB0` prefix + 32 uppercase hex chars = full 128 bits of entropy).
 */
export function generateBaileysMessageId(): string {
  return `3EB0${randomBytes(16).toString('hex').toUpperCase()}`;
}

function isReceiptProgressStatus(status: OutboxStatus): status is ReceiptProgressStatus {
  return status === 'server_ack' || status === 'delivered' || status === 'read';
}

function mapOutboxRow(row: OutboxRow): OutboxRecord {
  const approvalReason =
    row.approval_reason !== null ? OutboxApprovalReasonSchema.parse(row.approval_reason) : undefined;
  const cancelReason =
    row.cancel_reason !== null ? OutboxCancelReasonSchema.parse(row.cancel_reason) : undefined;
  const errorCode =
    row.error_code !== null ? ErrorCodeSchema.parse(row.error_code) : undefined;

  return {
    id: row.id,
    accountId: row.account_id,
    aliasId: row.alias_id,
    tokenId: row.token_id,
    mandateId: row.mandate_id,
    elevationGrantId: row.elevation_grant_id,
    authPath: row.auth_path !== null ? OutboxAuthPathSchema.parse(row.auth_path) : null,
    ownerApprovedAt: row.owner_approved_at,
    action: OutboxActionSchema.parse(row.action),
    status: OutboxStatusSchema.parse(row.status),
    messageId: row.message_id,
    idempotencyKey: row.idempotency_key,
    payload: JSON.parse(row.payload_json) as OutboxActionPayload,
    mediaRef: row.media_ref,
    mediaSha256: row.media_sha256,
    ...(approvalReason !== undefined ? { approvalReason } : {}),
    ...(cancelReason !== undefined ? { cancelReason } : {}),
    ...(errorCode !== undefined ? { errorCode } : {}),
    budgetDebited: row.budget_debited === 1,
    budgetRefunded: row.budget_refunded === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    dispatchedAt: row.dispatched_at,
    claimedAt: row.claimed_at,
  };
}

export class OutboxRepository {
  private readonly elevations: ElevationsRepository;

  public constructor(
    private readonly database: DurableSqliteDatabase,
    private readonly mandates: MandatesRepository,
    private readonly audit: AuditRepository,
    elevations?: ElevationsRepository,
  ) {
    this.elevations = elevations ?? new ElevationsRepository(database);
  }

  private refundAuthBudgetIfNeeded(
    outboxId: string,
    mandateId: string | null,
    elevationGrantId: string | null,
  ): void {
    if (mandateId === null && elevationGrantId === null) {
      return;
    }
    const result = this.database.db
      .prepare(
        `UPDATE outbox
         SET budget_refunded = 1
         WHERE id = ? AND budget_debited = 1 AND budget_refunded = 0`,
      )
      .run(outboxId);

    if (Number(result.changes) === 1) {
      if (mandateId !== null) {
        this.mandates.refundBudgetAtomic(mandateId);
      } else if (elevationGrantId !== null) {
        this.elevations.refundBudget(elevationGrantId);
      }
    }
  }

  /**
   * Counts non-refunded outbox rows for a mandate within the trailing rolling window
   * anchored on `COALESCE(claimed_at, created_at) > windowStartIso`, excluding terminal
   * pre-send statuses `('cancelled', 'failed_prewrite')` and optional `excludeOutboxId`.
   */
  public countMandateUsageInWindow(
    mandateId: string,
    windowStartIso: string,
    excludeOutboxId?: string,
  ): number {
    const exclude = excludeOutboxId ?? null;
    const row = this.database.db
      .prepare(
        `SELECT COUNT(*) AS used
         FROM outbox
         WHERE mandate_id = ?
           AND COALESCE(claimed_at, created_at) > ?
           AND budget_refunded = 0
           AND status NOT IN ('cancelled', 'failed_prewrite')
           AND (? IS NULL OR id != ?)`,
      )
      .get(mandateId, windowStartIso, exclude, exclude) as { used: number } | undefined;
    return row?.used ?? 0;
  }

  /**
   * Returns the earliest `COALESCE(claimed_at, created_at)` timestamp among rows currently
   * counting toward a mandate's trailing rolling window (useful for scheduling deferred claims).
   */
  public getOldestActiveWindowEntryTime(
    mandateId: string,
    windowStartIso: string,
  ): string | null {
    const row = this.database.db
      .prepare(
        `SELECT MIN(COALESCE(claimed_at, created_at)) AS oldest_at
         FROM outbox
         WHERE mandate_id = ?
           AND COALESCE(claimed_at, created_at) > ?
           AND budget_refunded = 0
           AND status NOT IN ('cancelled', 'failed_prewrite')`,
      )
      .get(mandateId, windowStartIso) as { oldest_at: string | null } | undefined;
    return row?.oldest_at ?? null;
  }

  /**
   * Counts non-refunded outbox rows for an elevation grant within the trailing rolling window
   * anchored on `COALESCE(claimed_at, created_at) > windowStartIso`, excluding terminal
   * pre-send statuses `('cancelled', 'failed_prewrite')` and optional `excludeOutboxId`.
   */
  public countElevationUsageInWindow(
    elevationGrantId: string,
    windowStartIso: string,
    excludeOutboxId?: string,
  ): number {
    const exclude = excludeOutboxId ?? null;
    const row = this.database.db
      .prepare(
        `SELECT COUNT(*) AS used
         FROM outbox
         WHERE elevation_grant_id = ?
           AND COALESCE(claimed_at, created_at) > ?
           AND budget_refunded = 0
           AND status NOT IN ('cancelled', 'failed_prewrite')
           AND (? IS NULL OR id != ?)`,
      )
      .get(elevationGrantId, windowStartIso, exclude, exclude) as { used: number } | undefined;
    return row?.used ?? 0;
  }

  /**
   * Counts outbox rows for an account (all tokens, all authorization paths) within the
   * trailing rolling window anchored on `COALESCE(claimed_at, created_at) > windowStartIso`,
   * excluding refunded rows, terminal pre-send statuses `('cancelled', 'failed_prewrite')`,
   * and optional `excludeOutboxId` — the same rule as `countMandateUsageInWindow`.
   * Also returns the distinct destination alias count and whether `opts.targetAliasId`
   * is already among those aliases.
   */
  public countAccountUsageInWindow(
    accountId: string,
    windowStartIso: string,
    opts?: CountAccountUsageOptions,
  ): AccountUsageInWindow {
    const exclude = opts?.excludeOutboxId ?? null;
    const targetAliasId = opts?.targetAliasId ?? null;
    // Queued reservations count at acceptance. At claim only a claimed row proves prior contact.
    const atClaim = opts?.atClaim === true ? 1 : 0;
    const row = this.database.db
      .prepare(
        `SELECT
           COUNT(*) AS cnt,
           MIN(COALESCE(claimed_at, created_at)) AS oldest_at,
           MIN(claimed_at) AS oldest_claimed_at,
           COUNT(DISTINCT alias_id) FILTER (WHERE ? = 0 OR claimed_at IS NOT NULL) AS distinct_aliases,
           COUNT(*) FILTER (WHERE alias_id = ? AND (? = 0 OR claimed_at IS NOT NULL)) AS target_count
         FROM outbox
         WHERE account_id = ?
           AND COALESCE(claimed_at, created_at) > ?
           AND budget_refunded = 0
           AND status NOT IN ('cancelled', 'failed_prewrite')
           AND (? IS NULL OR id != ?)`,
      )
      .get(atClaim, targetAliasId, atClaim, accountId, windowStartIso, exclude, exclude) as
      | {
          cnt: number;
          oldest_at: string | null;
          oldest_claimed_at: string | null;
          distinct_aliases: number;
          target_count: number;
        }
      | undefined;
    return {
      ...(atClaim && row?.oldest_at != null ? { oldestAt: row.oldest_at } : {}),
      ...(atClaim && row?.oldest_claimed_at != null ? { oldestClaimedAt: row.oldest_claimed_at } : {}),
      count: row?.cnt ?? 0,
      distinctAliases: row?.distinct_aliases ?? 0,
      targetAliasAlreadyCounted: (row?.target_count ?? 0) > 0,
    };
  }

  public getOldestActiveElevationWindowEntryTime(
    elevationGrantId: string,
    windowStartIso: string,
  ): string | null {
    const row = this.database.db
      .prepare(
        `SELECT MIN(COALESCE(claimed_at, created_at)) AS oldest_at
         FROM outbox
         WHERE elevation_grant_id = ?
           AND COALESCE(claimed_at, created_at) > ?
           AND budget_refunded = 0
           AND status NOT IN ('cancelled', 'failed_prewrite')`,
      )
      .get(elevationGrantId, windowStartIso) as { oldest_at: string | null } | undefined;
    return row?.oldest_at ?? null;
  }

  /**
   * Cross-account anti-forgery lookup for gateway-originated messages.
   * Returns matching outbox status and sending account identities ONLY for rows in
   * `('claimed', 'dispatched', 'server_ack', 'delivered', 'read', 'uncertain')`.
   */
  public findGatewayOriginCandidate(messageId: string): GatewayOriginCandidate | null {
    const row = this.database.db
      .prepare(
        `SELECT
           o.id AS outbox_id,
           o.account_id AS account_id,
           o.status AS status,
           a.self_pn_jid AS self_pn_jid,
           a.self_lid_jid AS self_lid_jid
         FROM outbox o
         JOIN accounts a ON a.id = o.account_id
         WHERE o.message_id = ?
           AND o.status IN ('claimed', 'dispatched', 'server_ack', 'delivered', 'read', 'uncertain')
         LIMIT 1`,
      )
      .get(messageId) as
      | {
          outbox_id: string;
          account_id: string;
          status: string;
          self_pn_jid: string | null;
          self_lid_jid: string | null;
        }
      | undefined;

    if (row === undefined) {
      return null;
    }

    return {
      outboxId: row.outbox_id,
      accountId: row.account_id,
      status: OutboxStatusSchema.parse(row.status),
      selfPnJid: row.self_pn_jid,
      selfLidJid: row.self_lid_jid,
    };
  }

  /**
   * Creates an outbox row in `pending_approval` or `queued`, atomically enforcing any
   * mandate rolling rate limit (`ERR_RATE_LIMITED`) and decrementing `budget_remaining` by 1
   * in the same SQLite transaction.
   */
  public create(input: CreateOutboxInput): OutboxRecord {
    const now = input.now ?? new Date().toISOString();
    const id = input.id ?? `obx_${randomUUID()}`;
    const action = OutboxActionSchema.parse(input.action);
    const mandateId = input.mandateId ?? null;
    const elevationGrantId = input.elevationGrantId ?? null;
    const authPath =
      input.authPath !== undefined && input.authPath !== null
        ? OutboxAuthPathSchema.parse(input.authPath)
        : null;
    const mediaRef = input.payload.action === 'send:media' ? input.payload.mediaRef : null;
    const mediaSha256 = input.payload.action === 'send:media' ? input.payload.mediaSha256 : null;

    if (mandateId !== null && elevationGrantId !== null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Outbox item cannot reference both mandateId and elevationGrantId',
        { fields: ['mandateId', 'elevationGrantId'] },
      );
    }

    if (input.payload.action !== action) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Outbox action '${action}' does not match payload action '${input.payload.action}'`,
      );
    }

    return this.database.transaction(() => {
      const account = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      let budgetDebited = 0;
      if (mandateId !== null) {
        const mandate = this.mandates.getById(mandateId);
        if (
          mandate !== null &&
          mandate.revokedAt === null &&
          Date.parse(mandate.expiresAt) > Date.parse(now) &&
          mandate.rateLimit !== null &&
          mandate.rateLimit !== undefined
        ) {
          const windowStartIso = new Date(
            Date.parse(now) - mandate.rateLimit.periodSeconds * 1000,
          ).toISOString();
          const used = this.countMandateUsageInWindow(mandateId, windowStartIso);
          if (used >= mandate.rateLimit.count) {
            throw new GatewayError(
              'ERR_RATE_LIMITED',
              `Mandate '${mandateId}' rolling rate limit (${mandate.rateLimit.count} per ${mandate.rateLimit.periodSeconds}s) exceeded`,
              {
                mandateId,
                used,
                limit: mandate.rateLimit.count,
                periodSeconds: mandate.rateLimit.periodSeconds,
              },
            );
          }
        }

        this.mandates.decrementBudgetAtomic(mandateId, now);
        budgetDebited = 1;
      } else if (elevationGrantId !== null) {
        const grant = this.elevations.getById(elevationGrantId);
        if (
          grant !== null &&
          grant.revokedAt === null &&
          Date.parse(grant.expiresAt) > Date.parse(now) &&
          grant.rateLimit !== null
        ) {
          const windowStartIso = new Date(
            Date.parse(now) - grant.rateLimit.periodSeconds * 1000,
          ).toISOString();
          const used = this.countElevationUsageInWindow(elevationGrantId, windowStartIso);
          if (used >= grant.rateLimit.count) {
            throw new GatewayError(
              'ERR_RATE_LIMITED',
              `Elevation grant '${elevationGrantId}' rolling rate limit (${grant.rateLimit.count} per ${grant.rateLimit.periodSeconds}s) exceeded`,
              {
                elevationGrantId,
                used,
                limit: grant.rateLimit.count,
                periodSeconds: grant.rateLimit.periodSeconds,
              },
            );
          }
        }

        this.elevations.debitBudget(elevationGrantId, now);
        budgetDebited = 1;
      }

      this.database.db
        .prepare(
          `INSERT INTO outbox (
            id, account_id, alias_id, token_id, mandate_id, elevation_grant_id, auth_path, owner_approved_at,
            action, status,
            message_id, idempotency_key, payload_json, media_ref, media_sha256,
            approval_reason, cancel_reason, error_code,
            budget_debited, budget_refunded, created_at, updated_at, dispatched_at, claimed_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?, ?, NULL, NULL)`,
        )
        .run(
          id,
          input.accountId,
          input.aliasId,
          input.tokenId,
          mandateId,
          elevationGrantId,
          authPath,
          action,
          input.initialStatus,
          input.idempotencyKey,
          JSON.stringify(input.payload),
          mediaRef,
          mediaSha256,
          input.approvalReason ?? null,
          budgetDebited,
          now,
          now,
        );

      const created = this.getById(id);
      if (created === null) {
        throw new Error(`Failed to reload created outbox item '${id}'`);
      }
      return created;
    });
  }

  public getById(outboxId: string, accountId?: string): OutboxRecord | null {
    const row = (
      accountId !== undefined
        ? this.database.db
            .prepare('SELECT * FROM outbox WHERE id = ? AND account_id = ?')
            .get(outboxId, accountId)
        : this.database.db.prepare('SELECT * FROM outbox WHERE id = ?').get(outboxId)
    ) as OutboxRow | undefined;
    return row === undefined ? null : mapOutboxRow(row);
  }

  public getByMessageId(messageId: string, accountId?: string): OutboxRecord | null {
    const row = (
      accountId !== undefined
        ? this.database.db
            .prepare('SELECT * FROM outbox WHERE message_id = ? AND account_id = ?')
            .get(messageId, accountId)
        : this.database.db.prepare('SELECT * FROM outbox WHERE message_id = ?').get(messageId)
    ) as OutboxRow | undefined;
    return row === undefined ? null : mapOutboxRow(row);
  }

  public list(options?: {
    readonly accountId?: string;
    readonly outboxId?: string;
    readonly status?: OutboxStatus;
    readonly limit?: number;
  }): OutboxRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (options?.accountId !== undefined) {
      clauses.push('account_id = ?');
      params.push(options.accountId);
    }
    if (options?.outboxId !== undefined) {
      clauses.push('id = ?');
      params.push(options.outboxId);
    }
    if (options?.status !== undefined) {
      clauses.push('status = ?');
      params.push(OutboxStatusSchema.parse(options.status));
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(options?.limit ?? 100, 1), 1000);
    params.push(limit);

    const rows = this.database.db
      .prepare(`SELECT * FROM outbox ${where} ORDER BY created_at ASC, id ASC LIMIT ?`)
      .all(...params) as unknown as OutboxRow[];

    return rows.map(mapOutboxRow);
  }

  /**
   * Owner approval (`pending_approval -> queued`), with optional policy/mandate/self-chat
   * re-evaluation transitioning denied rows to `cancelled` (`policy_reeval`) and refunding budget.
   */
  public approve(
    outboxId: string,
    options?: {
      readonly reevaluate?: (item: OutboxRecord) => OutboxReevalResult;
      readonly now?: string;
    },
  ): OutboxRecord {
    const now = options?.now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const current = this.getById(outboxId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${outboxId}' not found`);
      }
      assertOutboxTransition(current.status, 'queued');

      if (options?.reevaluate !== undefined) {
        const reeval = options.reevaluate(current);
        if (!reeval.allowed) {
          this.database.db
            .prepare(
              `UPDATE outbox
               SET status = 'cancelled', cancel_reason = 'policy_reeval', error_code = ?, updated_at = ?
               WHERE id = ? AND status = 'pending_approval'`,
            )
            .run(reeval.errorCode ?? null, now, outboxId);
          this.refundAuthBudgetIfNeeded(outboxId, current.mandateId, current.elevationGrantId);
          const cancelled = this.getById(outboxId);
          if (cancelled === null) {
            throw new Error(`Failed to reload cancelled outbox item '${outboxId}'`);
          }
          return cancelled;
        }
      }

      const result = this.database.db
        .prepare(
          `UPDATE outbox
           SET status = 'queued', owner_approved_at = ?, updated_at = ?
           WHERE id = ? AND status = 'pending_approval'`,
        )
        .run(now, now, outboxId);

      if (Number(result.changes) !== 1) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Outbox item '${outboxId}' could not transition from 'pending_approval' to 'queued'`,
        );
      }

      const updated = this.getById(outboxId);
      if (updated === null) {
        throw new Error(`Failed to reload approved outbox item '${outboxId}'`);
      }
      return updated;
    });
  }

  /**
   * Owner rejection (`pending_approval -> cancelled`, `cancelReason: 'owner_rejected'`)
   * with atomic mandate budget refund.
   */
  public reject(outboxId: string, now?: string): OutboxRecord {
    const updatedAt = now ?? new Date().toISOString();
    return this.database.transaction(() => {
      const current = this.getById(outboxId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${outboxId}' not found`);
      }
      if (current.status !== 'pending_approval') {
        throw new GatewayError(
          'ERR_OUTBOX_NOT_CANCELLABLE',
          `Outbox item '${outboxId}' is in status '${current.status}' and cannot be rejected`,
        );
      }

      this.database.db
        .prepare(
          `UPDATE outbox
           SET status = 'cancelled', cancel_reason = 'owner_rejected', updated_at = ?
           WHERE id = ? AND status = 'pending_approval'`,
        )
        .run(updatedAt, outboxId);

      this.refundAuthBudgetIfNeeded(outboxId, current.mandateId, current.elevationGrantId);

      const updated = this.getById(outboxId);
      if (updated === null) {
        throw new Error(`Failed to reload rejected outbox item '${outboxId}'`);
      }
      return updated;
    });
  }

  /**
   * Atomic conditional cancellation (`WHERE status IN ('pending_approval','queued')`).
   * Throws `ERR_OUTBOX_NOT_CANCELLABLE` if the row already moved past `queued` (e.g. `claimed`).
   * Refunds bound mandate budget atomically in the same transaction.
   */
  public cancel(
    outboxId: string,
    options?: {
      readonly accountId?: string;
      readonly cancelReason?: OutboxCancelReason;
      readonly now?: string;
    },
  ): OutboxRecord {
    const cancelReason = OutboxCancelReasonSchema.parse(
      options?.cancelReason ?? 'agent_cancelled',
    );
    const now = options?.now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const existing = this.getById(outboxId, options?.accountId);
      if (existing === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${outboxId}' not found`);
      }

      const result = (
        options?.accountId !== undefined
          ? this.database.db
              .prepare(
                `UPDATE outbox
                 SET status = 'cancelled', cancel_reason = ?, updated_at = ?
                 WHERE id = ?
                   AND account_id = ?
                   AND status IN ('pending_approval', 'queued')`,
              )
              .run(cancelReason, now, outboxId, options.accountId)
          : this.database.db
              .prepare(
                `UPDATE outbox
                 SET status = 'cancelled', cancel_reason = ?, updated_at = ?
                 WHERE id = ?
                   AND status IN ('pending_approval', 'queued')`,
              )
              .run(cancelReason, now, outboxId)
      );

      if (Number(result.changes) !== 1) {
        throw new GatewayError(
          'ERR_OUTBOX_NOT_CANCELLABLE',
          `Outbox item '${outboxId}' in status '${existing.status}' cannot be cancelled`,
          { outboxId, status: existing.status },
        );
      }

      this.refundAuthBudgetIfNeeded(outboxId, existing.mandateId, existing.elevationGrantId);

      const updated = this.getById(outboxId);
      if (updated === null) {
        throw new Error(`Failed to reload cancelled outbox item '${outboxId}'`);
      }
      return updated;
    });
  }

  /**
   * Atomically cancels all `pending_approval` and `queued` outbox rows for `tokenId`
   * (used by L0 kill-switch and token revocation), refunding any debited mandate or
   * elevation grant budgets in the same transaction (L8).
   */
  public cancelPendingAndQueuedByToken(
    tokenId: string,
    cancelReason: OutboxCancelReason = 'policy_reeval',
    now?: string,
  ): OutboxRecord[] {
    const validatedReason = OutboxCancelReasonSchema.parse(cancelReason);
    const updatedAt = now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const rows = this.database.db
        .prepare(
          `SELECT id, mandate_id, elevation_grant_id
           FROM outbox
           WHERE token_id = ? AND status IN ('pending_approval', 'queued')
           ORDER BY created_at ASC, id ASC`,
        )
        .all(tokenId) as {
        id: string;
        mandate_id: string | null;
        elevation_grant_id: string | null;
      }[];

      const cancelled: OutboxRecord[] = [];
      const updateStmt = this.database.db.prepare(
        `UPDATE outbox
         SET status = 'cancelled', cancel_reason = ?, updated_at = ?
         WHERE id = ? AND status IN ('pending_approval', 'queued')`,
      );

      for (const row of rows) {
        const res = updateStmt.run(validatedReason, updatedAt, row.id);
        if (Number(res.changes) === 1) {
          this.refundAuthBudgetIfNeeded(row.id, row.mandate_id, row.elevation_grant_id);
          const reloaded = this.getById(row.id);
          if (reloaded !== null) {
            cancelled.push(reloaded);
          }
        }
      }

      return cancelled;
    });
  }

  /**
   * Atomically claims a `queued` outbox row for transport dispatch:
   * - Runs optional policy/mandate/self-chat re-evaluation; on non-deferred denial cancels with
   *   `cancelReason: 'policy_reeval'` and refunds mandate budget; on `{ allowed: false, defer: true }`
   *   skips cleanly leaving the row `queued`.
   * - Checks bound mandate rolling rate limit (`COALESCE(claimed_at, created_at) > windowStart`,
   *   excluding `outboxId`); if exceeded, skips cleanly leaving the row `queued` (NEVER cancelling).
   * - Generates a random 128-bit Baileys-format `messageId` once and persists
   *   `message_id = COALESCE(message_id, ?)` and `claimed_at = COALESCE(claimed_at, ?)` atomically
   *   (`synchronous=FULL`) BEFORE any transport RPC begins.
   */
  public claim(
    outboxId: string,
    options?: {
      readonly reevaluate?: (item: OutboxRecord) => OutboxReevalResult;
      readonly messageIdGenerator?: () => string;
      readonly now?: string;
    },
  ): OutboxRecord {
    const now = options?.now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const current = this.getById(outboxId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${outboxId}' not found`);
      }
      assertOutboxTransition(current.status, 'claimed');

      if (options?.reevaluate !== undefined) {
        const reeval = options.reevaluate(current);
        if (!reeval.allowed) {
          if (reeval.defer === true) {
            return current;
          }
          this.database.db
            .prepare(
              `UPDATE outbox
               SET status = 'cancelled', cancel_reason = 'policy_reeval', error_code = ?, updated_at = ?
               WHERE id = ? AND status = 'queued'`,
            )
            .run(reeval.errorCode ?? null, now, outboxId);
          this.refundAuthBudgetIfNeeded(outboxId, current.mandateId, current.elevationGrantId);
          const cancelled = this.getById(outboxId);
          if (cancelled === null) {
            throw new Error(`Failed to reload policy-cancelled outbox item '${outboxId}'`);
          }
          return cancelled;
        }
      }

      if (current.mandateId !== null) {
        const mandate = this.mandates.getById(current.mandateId);
        if (mandate?.rateLimit !== null && mandate?.rateLimit !== undefined) {
          const windowStartIso = new Date(
            Date.parse(now) - mandate.rateLimit.periodSeconds * 1000,
          ).toISOString();
          const used = this.countMandateUsageInWindow(
            current.mandateId,
            windowStartIso,
            current.id,
          );
          if (used >= mandate.rateLimit.count) {
            // Skip cleanly without cancelling or refunding budget — leaves row queued for later dispatch.
            return current;
          }
        }
      } else if (current.elevationGrantId !== null) {
        const grant = this.elevations.getById(current.elevationGrantId);
        if (grant?.rateLimit !== null && grant?.rateLimit !== undefined) {
          const windowStartIso = new Date(
            Date.parse(now) - grant.rateLimit.periodSeconds * 1000,
          ).toISOString();
          const used = this.countElevationUsageInWindow(
            current.elevationGrantId,
            windowStartIso,
            current.id,
          );
          if (used >= grant.rateLimit.count) {
            return current;
          }
        }
      }

      const generatedMessageId = (options?.messageIdGenerator ?? generateBaileysMessageId)();

      const result = this.database.db
        .prepare(
          `UPDATE outbox
           SET status = 'claimed',
               message_id = COALESCE(message_id, ?),
               claimed_at = COALESCE(claimed_at, ?),
               updated_at = ?
           WHERE id = ? AND status = 'queued'`,
        )
        .run(generatedMessageId, now, now, outboxId);

      if (Number(result.changes) !== 1) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Outbox item '${outboxId}' could not be claimed from status '${current.status}'`,
        );
      }

      const claimed = this.getById(outboxId);
      if (claimed === null) {
        throw new Error(`Failed to reload claimed outbox item '${outboxId}'`);
      }
      return claimed;
    });
  }

  /**
   * Finds and atomically claims the next claimable `queued` outbox row (FIFO), skipping
   * rolling-rate-limited rows cleanly without cancelling them or head-of-line blocking other rows.
   */
  public claimNext(options?: {
    readonly accountId?: string;
    readonly reevaluate?: (item: OutboxRecord) => OutboxReevalResult;
    readonly messageIdGenerator?: () => string;
    readonly now?: string;
  }): ClaimNextOutboxResult {
    return this.database.transaction(() => {
      const queuedRows = this.list({
        ...(options?.accountId !== undefined ? { accountId: options.accountId } : {}),
        status: 'queued',
        limit: 1000,
      });

      const cancelled: OutboxRecord[] = [];
      const skippedRateLimitedIds: string[] = [];

      for (const candidate of queuedRows) {
        const result = this.claim(candidate.id, {
          ...(options?.reevaluate !== undefined ? { reevaluate: options.reevaluate } : {}),
          ...(options?.messageIdGenerator !== undefined
            ? { messageIdGenerator: options.messageIdGenerator }
            : {}),
          ...(options?.now !== undefined ? { now: options.now } : {}),
        });

        if (result.status === 'claimed') {
          return { claimed: result, cancelled, skippedRateLimitedIds };
        }
        if (result.status === 'cancelled') {
          cancelled.push(result);
          continue;
        }
        // Still 'queued' -> skipped due to rolling rate limit (never cancelled).
        skippedRateLimitedIds.push(result.id);
      }

      return { claimed: null, cancelled, skippedRateLimitedIds };
    });
  }

  /**
   * Records the outcome of a transport send RPC (`written | failed_prewrite | uncertain`).
   * Refunds mandate budget atomically on `failed_prewrite`.
   */
  public recordDispatchOutcome(
    outboxId: string,
    outcome: TransportSendResult,
    now?: string,
  ): OutboxRecord {
    const updatedAt = now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const current = this.getById(outboxId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${outboxId}' not found`);
      }

      if (outcome.outcome === 'written') {
        // A fast server receipt may already have advanced a claimed row to server_ack/delivered/read.
        if (isReceiptProgressStatus(current.status)) {
          return current;
        }
        assertOutboxTransition(current.status, 'dispatched');
        this.database.db
          .prepare(
            `UPDATE outbox
             SET status = 'dispatched', dispatched_at = ?, updated_at = ?
             WHERE id = ? AND status = 'claimed'`,
          )
          .run(updatedAt, updatedAt, outboxId);
      } else if (outcome.outcome === 'failed_prewrite') {
        assertOutboxTransition(current.status, 'failed_prewrite');
        this.database.db
          .prepare(
            `UPDATE outbox
             SET status = 'failed_prewrite', error_code = ?, updated_at = ?
             WHERE id = ? AND status = 'claimed'`,
          )
          .run(outcome.errorCode, updatedAt, outboxId);
        this.refundAuthBudgetIfNeeded(outboxId, current.mandateId, current.elevationGrantId);
      } else {
        assertOutboxTransition(current.status, 'uncertain');
        this.database.db
          .prepare(
            `UPDATE outbox
             SET status = 'uncertain', error_code = ?, updated_at = ?
             WHERE id = ? AND status = 'claimed'`,
          )
          .run(outcome.errorCode, updatedAt, outboxId);
      }

      const updated = this.getById(outboxId);
      if (updated === null) {
        throw new Error(`Failed to reload outbox item '${outboxId}' after dispatch outcome`);
      }
      return updated;
    });
  }

  /**
   * Broker startup crash recovery:
   * - `dispatched` rows always move to `uncertain` (never auto-retried).
   * - `claimed` rows query `hooks.queryOutboxSeen`:
   *   - If confirmed `seen: false`, calls `hooks.tombstoneOutbox` and atomically transitions
   *     to `failed_prewrite` (refunding mandate budget).
   *   - If `seen: true` or the slot is offline/throws, fails closed to `uncertain`.
   */
  public async recoverInFlight(
    hooks: OutboxRecoveryHooks,
    now?: string,
  ): Promise<OutboxRecoveryReport> {
    const updatedAt = now ?? new Date().toISOString();
    const rows = this.database.db
      .prepare(
        `SELECT * FROM outbox
         WHERE status IN ('claimed', 'dispatched')
         ORDER BY created_at ASC, id ASC`,
      )
      .all() as unknown as OutboxRow[];

    const tombstonedToFailedPrewrite: string[] = [];
    const transitionedToUncertain: string[] = [];

    for (const row of rows) {
      if (row.status === 'dispatched') {
        this.database.transaction(() => {
          const res = this.database.db
            .prepare(
              `UPDATE outbox
               SET status = 'uncertain', updated_at = ?
               WHERE id = ? AND status = 'dispatched'`,
            )
            .run(updatedAt, row.id);
          if (Number(res.changes) === 1) {
            transitionedToUncertain.push(row.id);
          }
        });
        continue;
      }

      // row.status === 'claimed'
      let unseen: boolean;
      try {
        const seenRes = await hooks.queryOutboxSeen(row.account_id, row.id);
        unseen = !seenRes.seen;
      } catch {
        unseen = false;
      }

      if (unseen) {
        let tombstoned: boolean;
        try {
          const tombRes = await hooks.tombstoneOutbox(row.account_id, row.id);
          tombstoned = tombRes.tombstoned;
        } catch {
          tombstoned = false;
        }

        if (tombstoned) {
          this.database.transaction(() => {
            const res = this.database.db
              .prepare(
                `UPDATE outbox
                 SET status = 'failed_prewrite', updated_at = ?
                 WHERE id = ? AND status = 'claimed'`,
              )
              .run(updatedAt, row.id);
            if (Number(res.changes) === 1) {
              this.refundAuthBudgetIfNeeded(row.id, row.mandate_id, row.elevation_grant_id);
              tombstonedToFailedPrewrite.push(row.id);
            }
          });
          continue;
        }
      }

      this.database.transaction(() => {
        const res = this.database.db
          .prepare(
            `UPDATE outbox
             SET status = 'uncertain', updated_at = ?
             WHERE id = ? AND status = 'claimed'`,
          )
          .run(updatedAt, row.id);
        if (Number(res.changes) === 1) {
          transitionedToUncertain.push(row.id);
        }
      });
    }

    return {
      tombstonedToFailedPrewrite,
      transitionedToUncertain,
    };
  }

  /**
   * Monotonic server-evidence receipt reconciliation:
   * - Accepts server-originated evidence (`server_ack`, `delivered`, `read`, `failed`).
   * - Accepts receipts from `claimed`, `dispatched`, `uncertain`, `failed_prewrite`,
   *   `server_ack`, and `delivered`.
   * - Enforces monotonic progression (`server_ack < delivered < read`) without downgrade.
   * - On `failed_prewrite -> server_ack|delivered|read`, transitions and appends a
   *   high-severity `prewrite_misclassification` audit alert in the same transaction.
   */
  public reconcileReceipt(input: ReconcileReceiptInput): ReconcileReceiptResult {
    const now = input.now ?? new Date().toISOString();

    const txOutcome = this.database.transaction(() => {
      const current = this.getByMessageId(input.messageId, input.accountId);
      if (current === null) {
        return { matched: false as const, updated: false as const };
      }

      const targetStatus: OutboxStatus = input.status;

      if (isReceiptProgressStatus(targetStatus) && isReceiptProgressStatus(current.status)) {
        if (RECEIPT_STATUS_RANK[targetStatus] <= RECEIPT_STATUS_RANK[current.status]) {
          return {
            matched: true as const,
            updated: false as const,
            outboxId: current.id,
            accountId: current.accountId,
            previousStatus: current.status,
            status: current.status,
            misclassified: false,
          };
        }
      }

      if (!canTransitionOutboxStatus(current.status, targetStatus)) {
        return {
          matched: true as const,
          updated: false as const,
          outboxId: current.id,
          accountId: current.accountId,
          previousStatus: current.status,
          status: current.status,
          misclassified: false,
        };
      }

      const misclassified = isPrewriteMisclassificationTransition(current.status, targetStatus);

      this.database.db
        .prepare(
          `UPDATE outbox
           SET status = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(targetStatus, now, current.id);

      let auditEvent: AuditEventRecord | undefined;
      if (misclassified) {
        auditEvent = this.audit.append({
          timestamp: now,
          severity: 'high',
          eventType: 'prewrite_misclassification',
          actorType: 'broker',
          actorId: 'broker',
          accountId: current.accountId,
          aliasId: current.aliasId,
          outboxId: current.id,
          mandateId: current.mandateId,
          metadata: {
            messageId: input.messageId,
            previousStatus: current.status,
            newStatus: targetStatus,
            ...(input.serverErrorCode !== undefined
              ? { serverErrorCode: input.serverErrorCode }
              : {}),
          },
        });
      }

      return {
        matched: true as const,
        updated: true as const,
        outboxId: current.id,
        accountId: current.accountId,
        previousStatus: current.status,
        status: targetStatus,
        misclassified,
        ...(auditEvent !== undefined ? { auditEvent } : {}),
      };
    });

    if (!txOutcome.matched) {
      return { matched: false, updated: false };
    }

    if (
      txOutcome.updated &&
      txOutcome.misclassified &&
      txOutcome.auditEvent !== undefined &&
      input.onMisclassification !== undefined
    ) {
      input.onMisclassification({
        outboxId: txOutcome.outboxId,
        accountId: txOutcome.accountId,
        messageId: input.messageId,
        previousStatus: txOutcome.previousStatus,
        newStatus: txOutcome.status,
        auditEvent: txOutcome.auditEvent,
      });
    }

    const maybeAuditEvent = txOutcome.updated ? txOutcome.auditEvent : undefined;
    return {
      matched: true,
      updated: txOutcome.updated,
      outboxId: txOutcome.outboxId,
      previousStatus: txOutcome.previousStatus,
      status: txOutcome.status,
      misclassified: txOutcome.misclassified,
      ...(maybeAuditEvent !== undefined ? { auditEvent: maybeAuditEvent } : {}),
    };
  }

  /**
   * Owner manual resolution of an `uncertain` outbox row to `delivered` or `failed`.
   * Appends an immutable audit event in the same transaction.
   */
  public resolveUncertain(
    outboxId: string,
    targetStatus: 'delivered' | 'failed',
    options?: { readonly actorId?: string; readonly errorCode?: ErrorCode; readonly now?: string },
  ): { readonly item: OutboxRecord; readonly auditEvent: AuditEventRecord } {
    const now = options?.now ?? new Date().toISOString();
    const actorId = options?.actorId ?? 'owner';

    return this.database.transaction(() => {
      const current = this.getById(outboxId);
      if (current === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Outbox item '${outboxId}' not found`);
      }
      if (current.status !== 'uncertain') {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Only 'uncertain' outbox items can be manually resolved (current status: '${current.status}')`,
        );
      }

      assertOutboxTransition('uncertain', targetStatus);

      this.database.db
        .prepare(
          `UPDATE outbox
           SET status = ?, error_code = ?, updated_at = ?
           WHERE id = ? AND status = 'uncertain'`,
        )
        .run(targetStatus, options?.errorCode ?? current.errorCode ?? null, now, outboxId);

      const auditEvent = this.audit.append({
        timestamp: now,
        severity: 'info',
        eventType: 'outbox_uncertain_resolved',
        actorType: 'owner',
        actorId,
        accountId: current.accountId,
        aliasId: current.aliasId,
        outboxId: current.id,
        mandateId: current.mandateId,
        metadata: {
          previousStatus: 'uncertain',
          resolvedStatus: targetStatus,
        },
      });

      const updated = this.getById(outboxId);
      if (updated === null) {
        throw new Error(`Failed to reload resolved outbox item '${outboxId}'`);
      }

      return { item: updated, auditEvent };
    });
  }
}
