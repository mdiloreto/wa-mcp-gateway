import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { generateBaileysMessageId, type DurableStore } from '@wa-mcp-gateway/durable-store';
import type { Logger } from 'pino';
import type { AccountDownAlerterSlotRpc } from './account-down-alerter.js';
import { buildOobChallengeSummary, type StepUpChallengeResponse } from './stepup-service.js';

export interface ApprovalNoticeConfig {
  readonly urlBase: string;
  readonly fromAccountId: string;
  readonly toAccountId: string;
  /** Principals whose pending approvals get a link without the owner running anything. */
  readonly autoApprovalPrincipals?: readonly string[];
}

export interface ApprovalNoticeOptions extends ApprovalNoticeConfig {
  readonly store: DurableStore;
  readonly slotRpc: AccountDownAlerterSlotRpc;
  readonly logger: Logger;
}

/**
 * Validates the only source of approval links: an https base with no query, fragment or
 * credentials. Returns it without trailing slashes.
 */
export function parseApprovalUrlBase(raw: string, name: string): string {
  const invalid = (): GatewayError =>
    new GatewayError(
      'ERR_VALIDATION',
      `${name} must be an https URL without query, fragment or credentials`,
    );
  if (raw.includes('?') || raw.includes('#')) {
    throw invalid();
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw invalid();
  }
  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '') {
    throw invalid();
  }
  return url.href.replace(/\/+$/, '');
}

/**
 * Sends a passkey approval link to the owner's own WhatsApp chat. The link comes only from
 * broker configuration and the recipient is always the configured owner account's own JID.
 * Delivery is best effort: the text is never written to the outbox, messages or audit log.
 */
export class ApprovalNotifier {
  private readonly store: DurableStore;
  private readonly slotRpc: AccountDownAlerterSlotRpc;
  private readonly logger: Logger;
  private readonly config: ApprovalNoticeConfig;
  private readonly autoApprovalPrincipals: ReadonlySet<string>;

  public constructor(options: ApprovalNoticeOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.logger = options.logger;
    this.config = {
      urlBase: options.urlBase,
      fromAccountId: options.fromAccountId,
      toAccountId: options.toAccountId,
    };
    this.autoApprovalPrincipals = new Set(options.autoApprovalPrincipals ?? []);
  }

  public isAutoApprovalPrincipal(principalId: string): boolean {
    return this.autoApprovalPrincipals.has(principalId);
  }

  /** Returns true only when the slot confirmed the message was written. */
  public async notify(challenge: StepUpChallengeResponse): Promise<boolean> {
    try {
      const from = this.store.accounts.getById(this.config.fromAccountId);
      const to = this.store.accounts.getById(this.config.toAccountId);
      const recipientJid = to?.pnJid ?? to?.lidJid ?? null;
      const slotId = from?.slotId ?? null;
      if (
        from?.status !== 'connected' ||
        slotId === null ||
        !this.slotRpc.isSlotOnline(slotId) ||
        recipientJid === null
      ) {
        this.logger.warn('Approval notice delivery unavailable');
        return false;
      }

      const result = await this.slotRpc.sendText(slotId, {
        outboxId: `approval_notice_${challenge.challengeId}`,
        messageId: generateBaileysMessageId(),
        recipientJid,
        text: this.buildText(challenge),
      });
      if (result.outcome !== 'written') {
        this.logger.warn(
          { outcome: result.outcome, errorCode: result.errorCode },
          'Approval notice send not written',
        );
        return false;
      }

      this.store.audit.append({
        severity: 'info',
        eventType: 'approval_notice_sent',
        actorType: 'broker',
        actorId: 'broker',
        accountId: from.id,
        metadata: { challengeId: challenge.challengeId, operation: challenge.operation },
      });
      return true;
    } catch (err) {
      this.logger.warn(
        { err: err instanceof Error ? err.message : 'unknown' },
        'Approval notice send failed',
      );
      return false;
    }
  }

  private buildText(challenge: StepUpChallengeResponse): string {
    const link = `${this.config.urlBase}/approve/${encodeURIComponent(challenge.challengeId)}`;
    // Params are caller-controlled, so the summary is forced onto a single line.
    const detail = buildOobChallengeSummary(challenge.operation, challenge.params)
      .replace(/\s+/g, ' ')
      .trim();
    return [
      '[wa-mcp-gateway] Una sesión pide tu aprobación con passkey.',
      `Operación: ${challenge.operation}`,
      // The real link comes before any caller-controlled text, which may contain links of its own.
      `Aprobar: ${link}`,
      `Vence: ${challenge.expiresAt}`,
      `Detalle: ${detail}`,
      'El detalle puede estar recortado: leé el destinatario y el contenido completos en la página antes de aprobar. Si no lo pediste, no lo apruebes.',
    ].join('\n');
  }
}
