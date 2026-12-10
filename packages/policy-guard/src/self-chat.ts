import {
  GatewayError,
  getJidKind,
  isSelfChatJid,
  normalizeJid,
  type AliasType,
  type SelfChatIdentities,
} from '@wa-mcp-gateway/core-contracts';

export type { SelfChatIdentities };

/**
 * Minimal event shape accepted by `isSelfChatEvent` for pre-storage dropping
 * of self-chat inbound, `fromMe`, and receipt events.
 */
export interface SelfChatEventLike {
  readonly remoteJid?: string | null;
  readonly remoteJidAlt?: string | null;
  readonly chatJid?: string | null;
  readonly participantJid?: string | null;
  readonly participantAltJid?: string | null;
  readonly fromMe?: boolean;
}

export interface ValidateAliasJidsInput {
  readonly type: AliasType;
  readonly jid: string;
  readonly altJids?: readonly string[] | null;
  readonly selfIdentities: SelfChatIdentities;
}

export interface ValidatedAliasJids {
  readonly jid: string;
  readonly altJids: readonly string[];
  readonly allJids: readonly string[];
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
 * Checks whether any candidate JID in `candidateJids` resolves to the account's own
 * PN or LID identity after stripping `:N` device suffixes and normalizing casing.
 * Null/undefined entries are skipped; non-null strings are validated via `normalizeJid`.
 */
export function isAnySelfChatTarget(
  candidateJids: readonly (string | null | undefined)[],
  selfIdentities: SelfChatIdentities,
): boolean {
  for (const jid of candidateJids) {
    if (jid === null || jid === undefined) {
      continue;
    }
    if (isSelfChatTarget(jid, selfIdentities)) {
      return true;
    }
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
 * Validates and normalizes every JID in `candidateJids` (`primary + altJids`,
 * `remoteJid + remoteJidAlt`) and rejects any self-chat match with `ERR_FORBIDDEN_SELF_CHAT`.
 */
export function assertNotSelfChatJids(
  candidateJids: readonly string[],
  selfIdentities: SelfChatIdentities,
  context?: string,
): void {
  for (const jid of candidateJids) {
    assertNotSelfChat(jid, selfIdentities, context);
  }
}

/**
 * Enforces the DM-only `altJids` rule (`M3`): WhatsApp groups have a single `@g.us` JID,
 * so non-empty `altJids` on `type === 'group'` aliases is rejected with `ERR_VALIDATION`.
 */
export function assertAltJidsAllowedForAliasType(
  aliasType: AliasType,
  altJids: readonly string[] | null | undefined,
): void {
  if (aliasType === 'group' && altJids !== undefined && altJids !== null && altJids.length > 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Group aliases cannot specify altJids (only DM aliases support alternate JIDs)',
      { field: 'altJids' },
    );
  }
}

/**
 * Enforces the M3 unknown-self-LID guard: adding or updating an `@lid` `altJid` while
 * `account.lidJid` is null/unknown fails closed with `ERR_ACCOUNT_NOT_LINKED` so an owner
 * cannot inadvertently register the account's own LID before linking.
 */
export function assertNoUnknownSelfLidAltJids(
  altJids: readonly string[] | null | undefined,
  selfIdentities: SelfChatIdentities,
): void {
  if (altJids === undefined || altJids === null || altJids.length === 0) {
    return;
  }
  const hasKnownSelfLid = tryNormalizeSelfChatJid(selfIdentities.lidJid) !== null;
  for (const altJid of altJids) {
    const normalized = normalizeJid(altJid);
    if (getJidKind(normalized) === 'lid' && !hasKnownSelfLid) {
      throw new GatewayError(
        'ERR_ACCOUNT_NOT_LINKED',
        'Cannot register an @lid altJid while account self-LID is unknown; link the account first',
        { field: 'altJids' },
      );
    }
  }
}

/**
 * Validates and normalizes primary `jid` and optional DM `altJids` for alias add/update:
 * 1. Rejects non-empty `altJids` on `type === 'group'` (`ERR_VALIDATION`).
 * 2. Normalizes primary and alt JIDs via `normalizeJid` (stripping `:N` device suffixes).
 * 3. Rejects self-chat across primary and all `altJids` (`ERR_FORBIDDEN_SELF_CHAT`).
 * 4. Rejects `@lid` `altJids` when `selfIdentities.lidJid` is unknown (`ERR_ACCOUNT_NOT_LINKED`).
 * 5. Deduplicates normalized `altJids` (excluding duplicates of primary).
 */
export function validateAndNormalizeAliasJids(input: ValidateAliasJidsInput): ValidatedAliasJids {
  assertAltJidsAllowedForAliasType(input.type, input.altJids);

  const normalizedPrimary = normalizeJid(input.jid);
  assertNotSelfChat(normalizedPrimary, input.selfIdentities, 'alias primary JID');

  const rawAltJids = input.altJids ?? [];
  const normalizedAlts: string[] = [];
  for (const altJid of rawAltJids) {
    const normalizedAlt = normalizeJid(altJid);
    assertNotSelfChat(normalizedAlt, input.selfIdentities, 'alias altJid');
    normalizedAlts.push(normalizedAlt);
  }

  assertNoUnknownSelfLidAltJids(normalizedAlts, input.selfIdentities);

  const dedupedAltJids: string[] = [];
  const seen = new Set<string>([normalizedPrimary.toLowerCase()]);
  for (const normalizedAlt of normalizedAlts) {
    const key = normalizedAlt.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      dedupedAltJids.push(normalizedAlt);
    }
  }

  return {
    jid: normalizedPrimary,
    altJids: dedupedAltJids,
    allJids: [normalizedPrimary, ...dedupedAltJids],
  };
}

/**
 * Determines whether an inbound, `fromMe`, or receipt transport event belongs to
 * the linked account's self-chat (PN or LID, with or without `:N` device suffix)
 * across `remoteJid`, `remoteJidAlt`, and `chatJid` so the broker can drop it
 * strictly BEFORE storage, audit, and Agent APIs.
 */
export function isSelfChatEvent(
  event: SelfChatEventLike,
  selfIdentities: SelfChatIdentities,
): boolean {
  const normalizedPn = tryNormalizeSelfChatJid(selfIdentities.pnJid);
  const normalizedLid = tryNormalizeSelfChatJid(selfIdentities.lidJid);
  if (normalizedPn === null && normalizedLid === null) {
    return false;
  }

  const candidateChatJids = [event.remoteJid, event.remoteJidAlt, event.chatJid];
  for (const candidate of candidateChatJids) {
    const normalizedTarget = tryNormalizeSelfChatJid(candidate);
    if (normalizedTarget === null) {
      continue;
    }
    if (normalizedPn !== null && normalizedTarget === normalizedPn) {
      return true;
    }
    if (normalizedLid !== null && normalizedTarget === normalizedLid) {
      return true;
    }
  }

  return false;
}
