import {
  GatewayError,
  PermissionTierSchema,
  SHA256_HEX_REGEX,
  TOKEN_SCOPE_TOOL_MAP,
  TOOL_REQUIRED_SCOPE_MAP,
  normalizeAccountWriteScope,
  normalizeTokenWriteCeiling,
  resolvePermissionTierRank,
  type AccountWriteScope,
  type McpToolName,
  type PermissionTier,
  type TokenIntrospectResponse,
  type TokenScope,
  type TokenWriteCeiling,
} from '@wa-mcp-gateway/core-contracts';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { isTokenEffectivelyTainted, shouldTaintOnIssuance } from './taint.js';

export const CAPABILITY_TOKEN_BYTES = 32; // 256 bits of entropy
export const CAPABILITY_TOKEN_ENTROPY_BITS = 256;

export type CapabilityTokenFormat = 'base64url' | 'hex';

export interface GenerateCapabilityTokenOptions {
  readonly format?: CapabilityTokenFormat;
  readonly prefix?: string;
}

export interface GeneratedCapabilityToken {
  /**
   * Plaintext bearer token shown ONCE on issuance and never stored by the broker.
   */
  readonly plaintextToken: string;
  /**
   * Lowercase 64-character SHA-256 hex digest persisted in `durable-store`.
   */
  readonly tokenHash: string;
  readonly entropyBits: 256;
}

export interface PolicyTokenRecord {
  readonly id: string;
  readonly tokenHash: string;
  readonly scopes: readonly TokenScope[];
  readonly accountIds: readonly string[];
  readonly tainted: boolean;
  readonly expiresAt: string | null;
  readonly revokedAt: string | null;
  readonly readAliasIds?: readonly string[] | null;
  readonly identityAliasIds?: readonly string[] | null;
  readonly principalId?: string | null;
  readonly permissionTier?: PermissionTier | null;
  readonly writeCeiling?: TokenWriteCeiling | null;
}

const WRITE_SCOPE_RANK: Readonly<Record<AccountWriteScope, number>> = Object.freeze({
  none: 0,
  mandate: 1,
  known_chats: 2,
});
const WRITE_SCOPE_BY_RANK: readonly AccountWriteScope[] = Object.freeze([
  'none',
  'mandate',
  'known_chats',
]);

/**
 * Effective write scope is the narrower of account `writeScope` and token
 * `writeCeiling` (`none < mandate < known_chats`); absent values use the narrow
 * defaults (`mandate`), so `none` on the account always wins.
 */
export function resolveEffectiveWriteScope(
  account: { readonly writeScope?: AccountWriteScope | null } | null | undefined,
  token: Pick<PolicyTokenRecord, 'writeCeiling'> | null | undefined,
): AccountWriteScope {
  const accountScope = normalizeAccountWriteScope(account?.writeScope ?? null);
  const ceiling = normalizeTokenWriteCeiling(token?.writeCeiling ?? null);
  const rank = Math.min(WRITE_SCOPE_RANK[accountScope], WRITE_SCOPE_RANK[ceiling]);
  return WRITE_SCOPE_BY_RANK[rank] ?? 'mandate';
}

const FULL_TOKEN_SCOPES = Object.freeze([
  'read',
  'mandates:read',
  'media:download',
  'send:text',
  'send:media',
  'send:menu',
  'media:stage',
  'outbox:cancel',
] as const);

export const TIER_ALLOWED_SCOPES: Readonly<Record<PermissionTier, readonly TokenScope[]>> =
  Object.freeze({
    L0: Object.freeze([] as const),
    L1: Object.freeze(['read', 'mandates:read', 'media:download'] as const),
    L2: FULL_TOKEN_SCOPES,
    L3: FULL_TOKEN_SCOPES,
    L4: FULL_TOKEN_SCOPES,
  });

/**
 * Validates that every requested token scope is permitted under `tier` (`L0`–`L4`).
 * Legacy unscoped tokens (`tier === null | undefined`) bypass tier ceiling checks.
 */
export function validateTokenScopesForTier(
  scopes: readonly TokenScope[],
  tier?: PermissionTier | null,
): void {
  if (tier === undefined || tier === null) {
    return;
  }
  const parsed = PermissionTierSchema.safeParse(tier);
  if (!parsed.success) {
    throw new GatewayError('ERR_VALIDATION', `Invalid permission tier '${tier}'`, {
      field: 'permissionTier',
    });
  }
  const allowed = TIER_ALLOWED_SCOPES[parsed.data];
  for (const scope of scopes) {
    if (!allowed.includes(scope)) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Token scope '${scope}' is not permitted for permission tier '${parsed.data}'`,
        { field: 'scopes', scope, permissionTier: parsed.data },
      );
    }
  }
}

/**
 * Determines whether transitioning from `currentTier` to `nextTier` is a privilege upgrade (R7).
 * Legacy tokens (`currentTier === null | undefined`) rank as `L3`, so `null -> L4` is an upgrade
 * while `null -> L0 | L1 | L2 | L3` is not.
 */
export function isTierUpgrade(
  currentTier: PermissionTier | null | undefined,
  nextTier: PermissionTier,
): boolean {
  const parsedNext = PermissionTierSchema.safeParse(nextTier);
  if (!parsedNext.success) {
    throw new GatewayError('ERR_VALIDATION', `Invalid permission tier '${nextTier}'`, {
      field: 'permissionTier',
    });
  }
  if (currentTier !== undefined && currentTier !== null) {
    const parsedCurrent = PermissionTierSchema.safeParse(currentTier);
    if (!parsedCurrent.success) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Invalid current permission tier '${currentTier}'`,
        { field: 'permissionTier' },
      );
    }
  }
  return resolvePermissionTierRank(parsedNext.data) > resolvePermissionTierRank(currentTier);
}

export type TokenPrincipalRef =
  | Pick<PolicyTokenRecord, 'id' | 'principalId'>
  | Pick<TokenIntrospectResponse, 'tokenId' | 'principalId'>;

export interface ValidatedTokenAliasGrants {
  readonly readAliasIds: readonly string[] | null;
  readonly identityAliasIds: readonly string[] | null;
}

/**
 * Computes the canonical lowercase SHA-256 hex digest of a plaintext capability token.
 */
export function hashCapabilityToken(plaintextToken: string): string {
  return createHash('sha256').update(plaintextToken, 'utf8').digest('hex');
}

/**
 * Generates a 256-bit cryptographically random capability token and its SHA-256 hash.
 */
export function generateCapabilityToken(
  options?: GenerateCapabilityTokenOptions,
): GeneratedCapabilityToken {
  const format = options?.format ?? 'base64url';
  const prefix = options?.prefix ?? 'wag_';
  const randomPart = randomBytes(CAPABILITY_TOKEN_BYTES).toString(format);
  const plaintextToken = `${prefix}${randomPart}`;
  return {
    plaintextToken,
    tokenHash: hashCapabilityToken(plaintextToken),
    entropyBits: CAPABILITY_TOKEN_ENTROPY_BITS,
  };
}

/**
 * Constant-time verification of a presented plaintext capability token against
 * a persisted lowercase/uppercase SHA-256 hex digest.
 */
export function verifyCapabilityTokenHash(
  presentedToken: string,
  storedTokenHash: string,
): boolean {
  if (presentedToken.length === 0) {
    return false;
  }
  const normalizedStored = storedTokenHash.toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalizedStored)) {
    return false;
  }
  const presentedDigest = createHash('sha256').update(presentedToken, 'utf8').digest();
  const storedDigest = Buffer.from(normalizedStored, 'hex');
  return (
    presentedDigest.byteLength === storedDigest.byteLength &&
    timingSafeEqual(presentedDigest, storedDigest)
  );
}

/**
 * Computes the initial durable taint flag for a newly issued capability token.
 */
export function computeInitialTokenTaint(scopes: readonly TokenScope[]): boolean {
  return shouldTaintOnIssuance(scopes);
}

function resolveNowMs(now?: Date | string): number {
  if (now === undefined) {
    return Date.now();
  }
  const ms = now instanceof Date ? now.getTime() : Date.parse(now);
  if (!Number.isFinite(ms)) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid evaluation timestamp');
  }
  return ms;
}

/**
 * Verifies that a token record is active (not null, not revoked, not expired).
 * Throws `ERR_UNAUTHORIZED` fail-closed on any inactive or malformed expiry state.
 */
export function assertTokenActive(
  token: PolicyTokenRecord | null | undefined,
  now?: Date | string,
): asserts token is PolicyTokenRecord {
  if (token === null || token === undefined) {
    throw new GatewayError('ERR_UNAUTHORIZED');
  }
  if (token.revokedAt !== null) {
    throw new GatewayError('ERR_UNAUTHORIZED');
  }
  if (token.expiresAt !== null) {
    const expiresMs = Date.parse(token.expiresAt);
    const nowMs = resolveNowMs(now);
    if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
      throw new GatewayError('ERR_UNAUTHORIZED');
    }
  }
}

/**
 * Verifies a presented bearer token in constant time against a persisted token
 * record, checking digest equality, revocation, and expiration.
 */
export function verifyCapabilityToken(
  presentedToken: string,
  record: PolicyTokenRecord | null | undefined,
  now?: Date | string,
): PolicyTokenRecord {
  if (record === null || record === undefined) {
    // Still run hash work so missing-record path avoids trivial timing shortcut.
    hashCapabilityToken(presentedToken);
    throw new GatewayError('ERR_UNAUTHORIZED');
  }
  const hashMatches = verifyCapabilityTokenHash(presentedToken, record.tokenHash);
  if (!hashMatches) {
    throw new GatewayError('ERR_UNAUTHORIZED');
  }
  assertTokenActive(record, now);
  return record;
}

/**
 * Returns true if `scopes` authorizes `toolName` using `TOKEN_SCOPE_TOOL_MAP`
 * from `@wa-mcp-gateway/core-contracts`.
 */
export function isToolAuthorizedByScopes(
  scopes: readonly TokenScope[],
  toolName: McpToolName,
): boolean {
  for (const scope of scopes) {
    const grantedTools = TOKEN_SCOPE_TOOL_MAP[scope];
    if (grantedTools.includes(toolName)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true if `token` is authorized to invoke `toolName` under BOTH its
 * `permissionTier` ceiling (`L0` denies all tools; `L1` denies all send/stage/cancel tools)
 * and its `scopes` list (`effectiveScopes = scopes ∩ TIER_ALLOWED_SCOPES[tier]`).
 */
export function isToolAuthorizedByToken(
  token: Pick<PolicyTokenRecord, 'scopes' | 'permissionTier'>,
  toolName: McpToolName,
): boolean {
  const tier = token.permissionTier ?? null;
  if (tier !== null) {
    const requiredScope = TOOL_REQUIRED_SCOPE_MAP[toolName];
    if (!TIER_ALLOWED_SCOPES[tier].includes(requiredScope)) {
      return false;
    }
  }
  return isToolAuthorizedByScopes(token.scopes, toolName);
}

/**
 * Verifies that `token` satisfies both its `permissionTier` ceiling and the `TokenScope`
 * required to invoke `toolName`. Throws `ERR_POLICY_DENIED` otherwise.
 */
export function assertTokenScopeForTool(
  token: Pick<PolicyTokenRecord, 'scopes' | 'permissionTier'>,
  toolName: McpToolName,
): void {
  const tier = token.permissionTier ?? null;
  if (tier === 'L0') {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'Token is locked at permission tier L0 and denies all tools',
    );
  }
  if (tier !== null) {
    const requiredScope = TOOL_REQUIRED_SCOPE_MAP[toolName];
    if (!TIER_ALLOWED_SCOPES[tier].includes(requiredScope)) {
      throw new GatewayError(
        'ERR_POLICY_DENIED',
        `Token permission tier '${tier}' does not permit tool '${toolName}'`,
      );
    }
  }
  if (!isToolAuthorizedByScopes(token.scopes, toolName)) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      `Token lacks required scope for tool '${toolName}'`,
    );
  }
}

/**
 * Resolves the effective principal identifier for a token: `COALESCE(principalId, tokenId)`.
 */
export function resolveTokenPrincipalId(token: TokenPrincipalRef): string {
  if (typeof token.principalId === 'string' && token.principalId.length > 0) {
    return token.principalId;
  }
  return 'id' in token ? token.id : token.tokenId;
}

/**
 * Returns an oracle-free `ERR_FORBIDDEN` error with an identical message and no details
 * so nonexistent and unauthorized aliases, media, and outbox items are indistinguishable.
 */
export function createOracleFreeForbiddenError(): GatewayError {
  return new GatewayError('ERR_FORBIDDEN', 'Access to the requested resource is forbidden');
}

function normalizeOptionalAliasGrantList(
  value: readonly string[] | null | undefined,
  field: 'readAliasIds' | 'identityAliasIds',
): readonly string[] | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (value.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `${field} must contain at least one alias ID when provided (use null for unscoped)`,
      { field },
    );
  }
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const id of value) {
    if (id.trim().length === 0) {
      throw new GatewayError('ERR_VALIDATION', `${field} entries must be non-empty strings`, {
        field,
      });
    }
    if (!seen.has(id)) {
      seen.add(id);
      deduped.push(id);
    }
  }
  return deduped;
}

/**
 * Validates optional `readAliasIds` and `identityAliasIds` token grants fail-closed.
 * Rejects empty arrays `[]` and blank entries with `ERR_VALIDATION`.
 */
export function validateTokenAliasGrants(
  readAliasIds?: readonly string[] | null,
  identityAliasIds?: readonly string[] | null,
): ValidatedTokenAliasGrants {
  return {
    readAliasIds: normalizeOptionalAliasGrantList(readAliasIds, 'readAliasIds'),
    identityAliasIds: normalizeOptionalAliasGrantList(identityAliasIds, 'identityAliasIds'),
  };
}

/**
 * Computes the per-account authorized read alias set implementing the H8 multi-account
 * fail-closed rule:
 * - If `accountId` is not in `token.accountIds`, returns `[]` (zero read access).
 * - If `token.readAliasIds` is `null` or `undefined`, returns `null` (legacy account-wide).
 * - Otherwise returns the intersection of `token.readAliasIds` with `accountAliasIds`
 *   (empty `[]` means zero read access on that account, NEVER falling back to account-wide).
 */
export function resolveAuthorizedReadAliases(
  token: Pick<PolicyTokenRecord, 'accountIds' | 'readAliasIds'>,
  accountId: string,
  accountAliasIds: Iterable<string>,
): readonly string[] | null {
  if (!token.accountIds.includes(accountId)) {
    return [];
  }
  const readAliasIds = token.readAliasIds ?? null;
  if (readAliasIds === null) {
    return null;
  }
  const accountAliasSet = new Set(accountAliasIds);
  const authorized: string[] = [];
  const seen = new Set<string>();
  for (const aliasId of readAliasIds) {
    if (accountAliasSet.has(aliasId) && !seen.has(aliasId)) {
      seen.add(aliasId);
      authorized.push(aliasId);
    }
  }
  return authorized;
}

/**
 * Enforces fail-closed alias read authorization (`H8`).
 * Throws an identical oracle-free `ERR_FORBIDDEN` whenever `token.readAliasIds !== null`
 * and `aliasId` is not included in `token.readAliasIds`.
 */
export function assertAliasReadable(
  token: Pick<PolicyTokenRecord, 'readAliasIds'>,
  aliasId: string,
): void {
  const readAliasIds = token.readAliasIds ?? null;
  if (readAliasIds !== null && !readAliasIds.includes(aliasId)) {
    throw createOracleFreeForbiddenError();
  }
}

/**
 * Enforces fail-closed alias read authorization across an array of requested alias IDs
 * (`wa_messages_list` / `wa_messages_wait` `aliasIds[]`) BEFORE querying storage.
 */
export function assertAliasesReadable(
  token: Pick<PolicyTokenRecord, 'readAliasIds'>,
  aliasIds: readonly string[],
): void {
  for (const aliasId of aliasIds) {
    assertAliasReadable(token, aliasId);
  }
}

/**
 * Determines whether a token may view `participantAliasId` on group messages (`H5`):
 * - If `token.identityAliasIds !== null`: allow iff `participantAliasId ∈ identityAliasIds`.
 * - Else if `token.readAliasIds !== null`: allow iff `participantAliasId ∈ readAliasIds`.
 * - Else: allow (legacy unscoped token).
 */
export function canProjectParticipantAlias(
  token: Pick<PolicyTokenRecord, 'readAliasIds' | 'identityAliasIds'>,
  participantAliasId: string | null | undefined,
): boolean {
  if (
    participantAliasId === null ||
    participantAliasId === undefined ||
    participantAliasId.length === 0
  ) {
    return false;
  }
  const identityAliasIds = token.identityAliasIds ?? null;
  if (identityAliasIds !== null) {
    return identityAliasIds.includes(participantAliasId);
  }
  const readAliasIds = token.readAliasIds ?? null;
  if (readAliasIds !== null) {
    return readAliasIds.includes(participantAliasId);
  }
  return true;
}

/**
 * Determines whether a caller token may inspect an outbox item (`H4`):
 * permitted iff `itemOwnerPrincipalId === callerPrincipalId` OR `token.readAliasIds === null`
 * OR `itemAliasId ∈ token.readAliasIds`.
 */
export function canAccessOutboxItem(
  token: Pick<PolicyTokenRecord, 'id' | 'principalId' | 'readAliasIds'>,
  itemOwnerPrincipalId: string,
  itemAliasId: string,
): boolean {
  const callerPrincipalId = resolveTokenPrincipalId(token);
  if (itemOwnerPrincipalId === callerPrincipalId) {
    return true;
  }
  const readAliasIds = token.readAliasIds ?? null;
  if (readAliasIds === null) {
    return true;
  }
  return readAliasIds.includes(itemAliasId);
}

/**
 * Enforces oracle-free outbox status authorization (`H4`):
 * - For scoped tokens (`readAliasIds !== null`): throws identical `ERR_FORBIDDEN` whether the
 *   outbox item does not exist OR is unauthorized.
 * - For legacy unscoped tokens (`readAliasIds === null`): throws `ERR_NOT_FOUND` when missing.
 */
export function assertOutboxItemAccessible(
  token: Pick<PolicyTokenRecord, 'id' | 'principalId' | 'readAliasIds'>,
  item: { readonly ownerPrincipalId: string; readonly aliasId: string } | null | undefined,
): void {
  const isScoped = (token.readAliasIds ?? null) !== null;
  if (item === null || item === undefined) {
    throw isScoped
      ? createOracleFreeForbiddenError()
      : new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
  }
  if (!canAccessOutboxItem(token, item.ownerPrincipalId, item.aliasId)) {
    throw createOracleFreeForbiddenError();
  }
}

/**
 * Produces the Broker `/v1/token/introspect` payload after constant-time verification.
 */
export function introspectCapabilityToken(
  presentedToken: string,
  record: PolicyTokenRecord | null | undefined,
  now?: Date | string,
): TokenIntrospectResponse {
  const verified = verifyCapabilityToken(presentedToken, record, now);
  const grants = validateTokenAliasGrants(verified.readAliasIds, verified.identityAliasIds);
  return {
    active: true,
    tokenId: verified.id,
    accountIds: [...verified.accountIds],
    scopes: [...verified.scopes],
    tainted: isTokenEffectivelyTainted(verified),
    expiresAt: verified.expiresAt,
    readAliasIds: grants.readAliasIds !== null ? [...grants.readAliasIds] : null,
    identityAliasIds: grants.identityAliasIds !== null ? [...grants.identityAliasIds] : null,
    principalId: resolveTokenPrincipalId(verified),
    ...(verified.permissionTier !== undefined ? { permissionTier: verified.permissionTier } : {}),
  };
}
