import {
  GatewayError,
  MAX_WAIT_MESSAGES,
  MAX_WAIT_TIMEOUT_SECONDS,
  normalizeJid,
} from '@wa-mcp-gateway/core-contracts';
import {
  decodeMessageCursor,
  encodeMessageCursor,
  resolveEffectiveAliasIds,
  type MessageCommitInternalMeta,
  type MessagesRepository,
} from './repositories/messages.js';
import type {
  StoredMessageRecord,
  WaitForMessagesOptions,
  WaitForMessagesResult,
} from './types.js';

export const DEFAULT_MAX_WAITERS_PER_TOKEN = 4;
export const DEFAULT_MAX_GLOBAL_WAITERS = 64;
export const DEFAULT_WAIT_TIMEOUT_MS = 30_000;

export interface MessageWaitBusOptions {
  readonly maxWaitersPerToken?: number;
  readonly maxGlobalWaiters?: number;
}

interface ActiveWaiter {
  readonly tokenId: string;
  readonly accountId: string;
  readonly allowedAliasIds?: ReadonlySet<string>;
  readonly excludedAliasIds?: ReadonlySet<string>;
  readonly excludedParticipantJids?: ReadonlySet<string>;
  readonly afterSeq: number;
  readonly limit: number;
  readonly onNotify: (record: StoredMessageRecord) => void;
  readonly cancel: (reason: Error) => void;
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

export class MessageWaitBus {
  private readonly maxWaitersPerToken: number;
  private readonly maxGlobalWaiters: number;
  private readonly waitersByAccount = new Map<string, Set<ActiveWaiter>>();
  private readonly activeByToken = new Map<string, number>();
  private activeGlobal = 0;

  public constructor(
    private readonly messages: MessagesRepository,
    options?: MessageWaitBusOptions,
  ) {
    this.maxWaitersPerToken = options?.maxWaitersPerToken ?? DEFAULT_MAX_WAITERS_PER_TOKEN;
    this.maxGlobalWaiters = options?.maxGlobalWaiters ?? DEFAULT_MAX_GLOBAL_WAITERS;
  }

  public getActiveWaiterCounts(tokenId?: string): {
    readonly global: number;
    readonly token: number;
  } {
    return {
      global: this.activeGlobal,
      token: tokenId !== undefined ? (this.activeByToken.get(tokenId) ?? 0) : 0,
    };
  }

  /**
   * Called strictly AFTER a message row commits to SQLite.
   * Filters wakeups server-side by each waiter's `allowedAliasIds` set so unrelated consumers
   * on the same account experience zero spurious wakeups.
   */
  public notify(record: StoredMessageRecord, internalMeta?: MessageCommitInternalMeta): void {
    const waiters = this.waitersByAccount.get(record.accountId);
    if (waiters === undefined || waiters.size === 0) {
      return;
    }

    const participantJid = normalizeOptionalParticipantJid(internalMeta?.participantJid);

    // Snapshot iteration because handlers remove themselves synchronously when waking.
    for (const waiter of [...waiters]) {
      if (waiter.allowedAliasIds !== undefined && !waiter.allowedAliasIds.has(record.aliasId)) {
        continue;
      }
      if (
        waiter.excludedAliasIds !== undefined &&
        (waiter.excludedAliasIds.has(record.aliasId) ||
          (record.participantAliasId !== undefined &&
            waiter.excludedAliasIds.has(record.participantAliasId)))
      ) {
        continue;
      }
      if (
        participantJid !== null &&
        waiter.excludedParticipantJids?.has(participantJid) === true
      ) {
        continue;
      }
      if (record.seq <= waiter.afterSeq) {
        continue;
      }
      waiter.onNotify(record);
    }
  }

  /**
   * Immediately aborts all active waiters owned by `tokenId` (used by L0 kill-switch
   * and token revocation). Returns the number of waiters aborted.
   */
  public abortWaitersForToken(tokenId: string, reason?: Error): number {
    const err =
      reason ??
      new GatewayError('ERR_FORBIDDEN', `Token '${tokenId}' is no longer authorized to wait`);
    let aborted = 0;
    for (const accountSet of [...this.waitersByAccount.values()]) {
      for (const waiter of [...accountSet]) {
        if (waiter.tokenId === tokenId) {
          waiter.cancel(err);
          aborted += 1;
        }
      }
    }
    return aborted;
  }

  /**
   * Waits for new messages past an opaque monotonic cursor using strict
   * subscribe-BEFORE-query ordering so concurrent commits are never lost or duplicated.
   */
  public waitForMessages(options: WaitForMessagesOptions): Promise<WaitForMessagesResult> {
    const maxTimeoutMs = MAX_WAIT_TIMEOUT_SECONDS * 1000;
    const timeoutMs = options.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > maxTimeoutMs) {
      return Promise.reject(
        new GatewayError(
          'ERR_VALIDATION',
          `wait timeoutMs must be between 1 and ${maxTimeoutMs} ms`,
          { field: 'timeoutMs' },
        ),
      );
    }

    const limit = Math.min(Math.max(options.limit ?? MAX_WAIT_MESSAGES, 1), MAX_WAIT_MESSAGES);

    let effectiveAliasIds: readonly string[] | null;
    let afterSeq: number;
    try {
      effectiveAliasIds = resolveEffectiveAliasIds(options);
      afterSeq =
        options.cursor !== undefined
          ? decodeMessageCursor(options.cursor, options.accountId)
          : effectiveAliasIds !== null && effectiveAliasIds.length === 0
            ? 0
            : this.messages.getLastSeq(options.accountId);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }

    const allowedAliasSet: ReadonlySet<string> | undefined =
      effectiveAliasIds !== null ? new Set(effectiveAliasIds) : undefined;
    const excludedAliasSet: ReadonlySet<string> | undefined =
      options.excludedAliasIds !== undefined && options.excludedAliasIds.length > 0
        ? new Set(options.excludedAliasIds)
        : undefined;
    const normalizedExcludedParticipantJids: string[] = [];
    if (options.excludedParticipantJids !== undefined) {
      for (const raw of options.excludedParticipantJids) {
        const norm = normalizeOptionalParticipantJid(raw);
        if (norm !== null) {
          normalizedExcludedParticipantJids.push(norm);
        }
      }
    }
    const excludedParticipantJidSet: ReadonlySet<string> | undefined =
      normalizedExcludedParticipantJids.length > 0
        ? new Set(normalizedExcludedParticipantJids)
        : undefined;

    if (options.signal?.aborted) {
      const abortReason: unknown = options.signal.reason;
      const err =
        abortReason instanceof Error
          ? abortReason
          : new DOMException('The wait operation was aborted', 'AbortError');
      return Promise.reject(err);
    }

    const tokenCount = this.activeByToken.get(options.tokenId) ?? 0;
    if (this.activeGlobal >= this.maxGlobalWaiters || tokenCount >= this.maxWaitersPerToken) {
      return Promise.reject(
        new GatewayError('ERR_RATE_LIMITED', 'Maximum active message waiters cap exceeded', {
          activeGlobal: this.activeGlobal,
          maxGlobalWaiters: this.maxGlobalWaiters,
          activeForToken: tokenCount,
          maxWaitersPerToken: this.maxWaitersPerToken,
        }),
      );
    }

    return new Promise<WaitForMessagesResult>((resolve, reject) => {
      const state = {
        settled: false,
        initialQueryDone: false,
        wakePendingDuringInitialQuery: false,
      };
      let timer: ReturnType<typeof setTimeout> | null = null;

      const cleanup = (): void => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        if (options.signal !== undefined) {
          options.signal.removeEventListener('abort', handleAbort);
        }
        const accountSet = this.waitersByAccount.get(options.accountId);
        if (accountSet?.delete(waiter)) {
          if (accountSet.size === 0) {
            this.waitersByAccount.delete(options.accountId);
          }
          this.activeGlobal = Math.max(0, this.activeGlobal - 1);
          const current = this.activeByToken.get(options.tokenId) ?? 0;
          if (current <= 1) {
            this.activeByToken.delete(options.tokenId);
          } else {
            this.activeByToken.set(options.tokenId, current - 1);
          }
        }
      };

      const finishResolve = (result: WaitForMessagesResult): void => {
        if (state.settled) {
          return;
        }
        state.settled = true;
        cleanup();
        resolve(result);
      };

      const finishReject = (error: Error): void => {
        if (state.settled) {
          return;
        }
        state.settled = true;
        cleanup();
        reject(error);
      };

      const queryAndResolveIfAvailable = (): boolean => {
        const { cursorExpired, effectiveMaxPrunedSeq } = this.messages.evaluateCursorExpiration(
          options.accountId,
          afterSeq,
          effectiveAliasIds,
          options.excludedAliasIds,
        );

        const rows = this.messages.listAfterSeq(options.accountId, afterSeq, {
          ...(options.aliasId !== undefined ? { aliasId: options.aliasId } : {}),
          ...(options.aliasIds !== undefined ? { aliasIds: options.aliasIds } : {}),
          ...(options.allowedAliasIds !== undefined
            ? { allowedAliasIds: options.allowedAliasIds }
            : {}),
          ...(options.excludedAliasIds !== undefined
            ? { excludedAliasIds: options.excludedAliasIds }
            : {}),
          ...(options.excludedParticipantJids !== undefined
            ? { excludedParticipantJids: options.excludedParticipantJids }
            : {}),
          ...(options.hideAutoAliases !== undefined
            ? { hideAutoAliases: options.hideAutoAliases }
            : {}),
          limit,
        });

        if (cursorExpired || rows.length > 0) {
          const lastReturnedSeq = rows[rows.length - 1]?.seq ?? 0;
          const nextSeq = cursorExpired
            ? Math.max(afterSeq, effectiveMaxPrunedSeq, lastReturnedSeq)
            : Math.max(afterSeq, lastReturnedSeq);
          finishResolve({
            accountId: options.accountId,
            messages: rows,
            cursor: encodeMessageCursor(options.accountId, nextSeq),
            timedOut: false,
            cursorExpired,
          });
          return true;
        }
        return false;
      };

      const handleAbort = (): void => {
        const abortReason: unknown = options.signal?.reason;
        const err =
          abortReason instanceof Error
            ? abortReason
            : new DOMException('The wait operation was aborted', 'AbortError');
        finishReject(err);
      };

      const waiter: ActiveWaiter = {
        tokenId: options.tokenId,
        accountId: options.accountId,
        ...(allowedAliasSet !== undefined ? { allowedAliasIds: allowedAliasSet } : {}),
        ...(excludedAliasSet !== undefined ? { excludedAliasIds: excludedAliasSet } : {}),
        ...(excludedParticipantJidSet !== undefined
          ? { excludedParticipantJids: excludedParticipantJidSet }
          : {}),
        afterSeq,
        limit,
        onNotify: () => {
          if (state.settled) {
            return;
          }
          if (!state.initialQueryDone) {
            // A commit arrived between subscription and the initial query; let the initial query drain it.
            state.wakePendingDuringInitialQuery = true;
            return;
          }
          queryAndResolveIfAvailable();
        },
        cancel: (reason: Error) => {
          finishReject(reason);
        },
      };

      // Step 1: Subscribe BEFORE querying SQLite (closes commit race).
      let accountSet = this.waitersByAccount.get(options.accountId);
      if (accountSet === undefined) {
        accountSet = new Set<ActiveWaiter>();
        this.waitersByAccount.set(options.accountId, accountSet);
      }
      accountSet.add(waiter);
      this.activeGlobal += 1;
      this.activeByToken.set(options.tokenId, tokenCount + 1);

      if (options.signal !== undefined) {
        options.signal.addEventListener('abort', handleAbort, { once: true });
      }

      // Step 2: Optional deterministic hook (after subscribe, before initial query) + initial query.
      try {
        options.onBeforeInitialQuery?.();
        const resolvedImmediately = queryAndResolveIfAvailable();
        state.initialQueryDone = true;
        if (resolvedImmediately || state.settled) {
          return;
        }
        if (state.wakePendingDuringInitialQuery && queryAndResolveIfAvailable()) {
          return;
        }
      } catch (err) {
        finishReject(err instanceof Error ? err : new Error(String(err)));
        return;
      }

      // Step 3: Arm timeout only if still waiting.
      timer = setTimeout(() => {
        const cursor =
          options.cursor ??
          (afterSeq > 0 ? encodeMessageCursor(options.accountId, afterSeq) : null);
        finishResolve({
          accountId: options.accountId,
          messages: [],
          cursor,
          timedOut: true,
          cursorExpired: false,
        });
      }, timeoutMs);
    });
  }

  public close(): void {
    const shutdownError = new Error('MessageWaitBus closed');
    for (const accountSet of [...this.waitersByAccount.values()]) {
      for (const waiter of [...accountSet]) {
        waiter.cancel(shutdownError);
      }
    }
  }
}
