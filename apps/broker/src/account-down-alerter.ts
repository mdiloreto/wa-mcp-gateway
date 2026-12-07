import { randomUUID } from 'node:crypto';
import { generateBaileysMessageId, type DurableStore } from '@wa-mcp-gateway/durable-store';
import type { Logger } from 'pino';

export interface AccountDownAlerterSlotRpc {
  isSlotOnline(slotId: string): boolean;
  sendText(
    slotId: string,
    input: {
      readonly outboxId: string;
      readonly messageId: string;
      readonly recipientJid: string;
      readonly text: string;
    },
  ): Promise<{ readonly outcome: string; readonly errorCode?: string }>;
}

export interface AccountDownAlerterOptions {
  readonly store: DurableStore;
  readonly slotRpc: AccountDownAlerterSlotRpc;
  readonly logger: Logger;
  readonly alertAccountId: string;
  readonly thresholdMs: number;
  readonly now?: () => number;
}

interface TrackedDownAccount {
  downSinceMs: number;
  alerted: boolean;
}

type AccountRecord = ReturnType<DurableStore['accounts']['list']>[number];

const DOWN_STATUSES = new Set(['disconnected', 'connecting', 'halted', 'unlinked']);

function isDownStatus(status: string): boolean {
  return DOWN_STATUSES.has(status);
}

function minutesSince(downSinceMs: number, nowMs: number): number {
  return Math.max(0, Math.floor((nowMs - downSinceMs) / 60_000));
}

function buildDownMessage(input: {
  readonly displayName: string;
  readonly accountId: string;
  readonly downSinceIso: string;
  readonly minutesDown: number;
  readonly status: string;
  readonly disconnectReason: string | null;
}): string {
  const reason = input.disconnectReason ?? 'desconocido';
  const base = `[wa-mcp-gateway] La cuenta "${input.displayName}" (${input.accountId}) está caída desde ${input.downSinceIso} (${input.minutesDown} min). Estado: ${input.status}, motivo: ${reason}.`;
  if (input.status === 'unlinked') {
    return `${base} Hay que volver a vincularla (wa-owner account link).`;
  }
  if (input.status === 'halted' && input.disconnectReason === 'connection_replaced') {
    return `${base} Otra sesión tomó el vínculo; no se reintenta solo.`;
  }
  return `${base} El gateway sigue reintentando.`;
}

function buildRecoveryMessage(input: {
  readonly displayName: string;
  readonly accountId: string;
  readonly minutesDown: number;
}): string {
  return `[wa-mcp-gateway] La cuenta "${input.displayName}" (${input.accountId}) volvió a conectarse después de ${input.minutesDown} min.`;
}

export class AccountDownAlerter {
  private readonly store: DurableStore;
  private readonly slotRpc: AccountDownAlerterSlotRpc;
  private readonly logger: Logger;
  private readonly alertAccountId: string;
  private readonly thresholdMs: number;
  private readonly now: () => number;
  private readonly tracked = new Map<string, TrackedDownAccount>();
  private disabled = false;

  public constructor(options: AccountDownAlerterOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.logger = options.logger;
    this.alertAccountId = options.alertAccountId;
    this.thresholdMs = options.thresholdMs;
    this.now = options.now ?? (() => Date.now());

    const alertAccount = this.store.accounts.getById(this.alertAccountId);
    if (alertAccount === null) {
      this.disabled = true;
      this.logger.warn(
        { alertAccountId: this.alertAccountId },
        'Account-down alert account not found; feature disabled',
      );
    }
  }

  public async check(): Promise<void> {
    if (this.disabled) {
      return;
    }

    const nowMs = this.now();
    const nowIso = new Date(nowMs).toISOString();
    const accounts = this.store.accounts.list();
    const alertAccount = accounts.find((a) => a.id === this.alertAccountId);

    if (alertAccount === undefined) {
      // Deleted after startup; the constructor already warned for the missing-at-start case.
      return;
    }

    const currentIds = new Set(accounts.map((a) => a.id));
    for (const trackedId of this.tracked.keys()) {
      if (!currentIds.has(trackedId)) {
        this.tracked.delete(trackedId);
      }
    }

    for (const account of accounts) {
      if (account.id === this.alertAccountId) {
        // The alert account cannot deliver alerts about itself.
        this.tracked.delete(account.id);
        continue;
      }

      if (!isDownStatus(account.status)) {
        const tracked = this.tracked.get(account.id);
        if (tracked?.alerted && account.status === 'connected') {
          // sendRecovery forgets the account only once the text is delivered, so a failure retries.
          await this.sendRecovery(alertAccount, account, tracked, nowMs, nowIso);
          continue;
        }
        this.tracked.delete(account.id);
        continue;
      }

      let tracked = this.tracked.get(account.id);
      if (tracked === undefined) {
        const updatedAtMs = Date.parse(account.updatedAt);
        const downSinceMs = Number.isFinite(updatedAtMs) ? Math.min(nowMs, updatedAtMs) : nowMs;
        tracked = { downSinceMs, alerted: false };
        this.tracked.set(account.id, tracked);
      }

      if (tracked.alerted) {
        continue;
      }

      if (nowMs - tracked.downSinceMs < this.thresholdMs) {
        continue;
      }

      await this.sendDownAlert(alertAccount, account, tracked, nowMs);
    }
  }

  private async deliver(
    alertAccount: AccountRecord,
    aboutAccountId: string,
    text: string,
  ): Promise<boolean> {
    const recipientJid = alertAccount.pnJid ?? alertAccount.lidJid;
    if (alertAccount.slotId === null || recipientJid === null || alertAccount.status !== 'connected') {
      this.logger.warn(
        { alertAccountId: this.alertAccountId, downAccountId: aboutAccountId },
        'Owner alert delivery unavailable; will retry',
      );
      return false;
    }
    if (!this.slotRpc.isSlotOnline(alertAccount.slotId)) {
      this.logger.warn(
        { alertAccountId: this.alertAccountId, downAccountId: aboutAccountId },
        'Owner alert slot offline; will retry',
      );
      return false;
    }

    try {
      const result = await this.slotRpc.sendText(alertAccount.slotId, {
        outboxId: `owner_alert_${randomUUID()}`,
        messageId: generateBaileysMessageId(),
        recipientJid,
        text,
      });
      if (result.outcome !== 'written') {
        this.logger.warn(
          {
            alertAccountId: this.alertAccountId,
            downAccountId: aboutAccountId,
            outcome: result.outcome,
            errorCode: result.errorCode,
          },
          'Owner alert send not written; will retry',
        );
        return false;
      }
    } catch (err) {
      this.logger.warn(
        {
          alertAccountId: this.alertAccountId,
          downAccountId: aboutAccountId,
          err: err instanceof Error ? err.message : 'unknown',
        },
        'Owner alert send failed; will retry',
      );
      return false;
    }
    return true;
  }

  private async sendDownAlert(
    alertAccount: AccountRecord,
    downAccount: AccountRecord,
    tracked: TrackedDownAccount,
    nowMs: number,
  ): Promise<void> {
    const downSinceIso = new Date(tracked.downSinceMs).toISOString();
    const text = buildDownMessage({
      displayName: downAccount.displayName,
      accountId: downAccount.id,
      downSinceIso,
      minutesDown: minutesSince(tracked.downSinceMs, nowMs),
      status: downAccount.status,
      disconnectReason: downAccount.disconnectReason,
    });

    if (!(await this.deliver(alertAccount, downAccount.id, text))) {
      return;
    }

    tracked.alerted = true;
    this.store.audit.append({
      severity: 'info',
      eventType: 'owner_alert_sent',
      actorType: 'broker',
      actorId: 'broker',
      accountId: downAccount.id,
      metadata: {
        kind: 'account_down',
        downSinceIso,
        status: downAccount.status,
        disconnectReason: downAccount.disconnectReason,
      },
    });
  }

  private async sendRecovery(
    alertAccount: AccountRecord,
    recoveredAccount: AccountRecord,
    tracked: TrackedDownAccount,
    nowMs: number,
    nowIso: string,
  ): Promise<void> {
    const text = buildRecoveryMessage({
      displayName: recoveredAccount.displayName,
      accountId: recoveredAccount.id,
      minutesDown: minutesSince(tracked.downSinceMs, nowMs),
    });

    if (!(await this.deliver(alertAccount, recoveredAccount.id, text))) {
      return;
    }

    this.tracked.delete(recoveredAccount.id);
    this.store.audit.append({
      severity: 'info',
      eventType: 'owner_alert_sent',
      actorType: 'broker',
      actorId: 'broker',
      accountId: recoveredAccount.id,
      metadata: {
        kind: 'account_recovered',
        downSinceIso: new Date(tracked.downSinceMs).toISOString(),
        recoveredAtIso: nowIso,
        status: recoveredAccount.status,
      },
    });
  }
}
