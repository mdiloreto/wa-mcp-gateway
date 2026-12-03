import {
  GatewayError,
  SHA256_HEX_REGEX,
  TOKEN_SCOPE_TOOL_MAP,
  type McpToolName,
  type TokenIntrospectResponse,
  type TokenScope,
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
 * Verifies that `token` carries the `TokenScope` required to invoke `toolName`.
 * Throws `ERR_POLICY_DENIED` otherwise.
 */
export function assertTokenScopeForTool(
  token: Pick<PolicyTokenRecord, 'scopes'>,
  toolName: McpToolName,
): void {
  if (!isToolAuthorizedByScopes(token.scopes, toolName)) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      `Token lacks required scope for tool '${toolName}'`,
    );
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
  return {
    active: true,
    tokenId: verified.id,
    accountIds: [...verified.accountIds],
    scopes: [...verified.scopes],
    tainted: isTokenEffectivelyTainted(verified),
    expiresAt: verified.expiresAt,
  };
}
