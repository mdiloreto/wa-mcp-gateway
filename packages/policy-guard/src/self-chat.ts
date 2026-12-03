import {
  GatewayError,
  isSelfChatJid,
  normalizeJid,
  type SelfChatIdentities,
} from '@wa-mcp-gateway/core-contracts';

export type { SelfChatIdentities };

/**
 * Minimal event shape accepted by `isSelfChatEvent` for pre-storage dropping
 * of self-chat inbound, `fromMe`, and receipt events.
 */
export interface SelfChatEventLike {
  readonly remoteJid?: string | null;
  readonly chatJid?: string | null;
  readonly participantJid?: string | null;
  readonly fromMe?: boolean;
}

/**
 * Normalizes a WhatsApp JID across PN (`<pn>@s.whatsapp.net`), LID (`<lid>@lid`),
 * and device-suffixed forms (`<pn>:12@s.whatsapp.net`, `<lid>:3@lid`), lowercasing
 * both user and domain parts for case-insensitive self-chat comparison.
 */
export function normalizeSelfChatJid(jid: string): string {
  return normalizeJid(jid).toLowerCase();
}

function tryNormalizeSelfChatJid(jid: string | null | undefined): string | null {
  if (typeof jid !== 'string' || jid.trim().length === 0) {
    return null;
  }
  try {
    return normalizeSelfChatJid(jid);
  } catch {
    return null;
  }
}

/**
 * Checks whether a candidate JID resolves to the account's own PN or LID identity
 * after stripping `:N` device suffixes and normalizing casing.
 */
export function isSelfChatTarget(
  candidateJid: string,
  selfIdentities: SelfChatIdentities,
): boolean {
  if (isSelfChatJid(candidateJid, selfIdentities)) {
    return true;
  }

  const normalizedCandidate = normalizeSelfChatJid(candidateJid);
  const normalizedPn = tryNormalizeSelfChatJid(selfIdentities.pnJid);
  if (normalizedPn !== null && normalizedCandidate === normalizedPn) {
    return true;
  }

  const normalizedLid = tryNormalizeSelfChatJid(selfIdentities.lidJid);
  if (normalizedLid !== null && normalizedCandidate === normalizedLid) {
    return true;
  }

  return false;
}

/**
 * Unconditionally rejects any alias, mandate, allowlist entry, or send request
 * targeting the account's own PN or LID self-chat (with or without `:N` device suffix).
 */
export function assertNotSelfChat(
  candidateJid: string,
  selfIdentities: SelfChatIdentities,
  context?: string,
): void {
  if (isSelfChatTarget(candidateJid, selfIdentities)) {
    throw new GatewayError(
      'ERR_FORBIDDEN_SELF_CHAT',
      context !== undefined
        ? `Self-chat is unconditionally forbidden (${context})`
        : 'Self-chat is unconditionally forbidden for agents, aliases, mandates, and allowlists',
    );
  }
}

/**
 * Determines whether an inbound, `fromMe`, or receipt transport event belongs to
 * the linked account's self-chat (PN or LID, with or without `:N` device suffix)
 * so the broker can drop it strictly BEFORE storage, audit, and Agent APIs.
 */
export function isSelfChatEvent(
  event: SelfChatEventLike,
  selfIdentities: SelfChatIdentities,
): boolean {
  const targetJid = event.remoteJid ?? event.chatJid;
  const normalizedTarget = tryNormalizeSelfChatJid(targetJid);
  if (normalizedTarget === null) {
    return false;
  }

  const normalizedPn = tryNormalizeSelfChatJid(selfIdentities.pnJid);
  if (normalizedPn !== null && normalizedTarget === normalizedPn) {
    return true;
  }

  const normalizedLid = tryNormalizeSelfChatJid(selfIdentities.lidJid);
  if (normalizedLid !== null && normalizedTarget === normalizedLid) {
    return true;
  }

  return false;
}
