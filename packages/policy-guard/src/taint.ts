import {
  isTaintingScopeSet,
  type McpToolName,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';

/**
 * Fail-closed read-side scopes that taint a capability token at issuance.
 * Includes `core-contracts`' `READ_TAINTING_SCOPES` (`read`, `media:download`)
 * plus `mandates:read` so any read-capable token starts durably `tainted: true`.
 */
export const POLICY_TAINTING_SCOPES: readonly TokenScope[] = Object.freeze([
  'read',
  'mandates:read',
  'media:download',
]);

/**
 * Returns true if a capability token issued with `scopes` MUST start durably
 * tainted (`tainted: true`) at issuance (fail-closed lethal-trifecta invariant).
 */
export function shouldTaintOnIssuance(scopes: readonly TokenScope[]): boolean {
  return isTaintingScopeSet(scopes) || scopes.some((scope) => POLICY_TAINTING_SCOPES.includes(scope));
}

export interface TaintCheckTokenLike {
  readonly scopes: readonly TokenScope[];
  readonly tainted: boolean;
}

/**
 * Computes effective taint status fail-closed: a token is tainted if its durable
 * `tainted` flag is already true OR if its scope set includes any read-tainting scope.
 */
export function isTokenEffectivelyTainted(token: TaintCheckTokenLike): boolean {
  return token.tainted || shouldTaintOnIssuance(token.scopes);
}

export interface ToolTaintContext {
  /**
   * True when `wa_messages_wait` returned with zero messages after timing out.
   * Per spec, an empty `wa_messages_wait` timeout adds no new taint.
   */
  readonly emptyWaitTimeout?: boolean;
}

/**
 * Determines whether invoking `toolName` marks/enforces durable taint on the caller token.
 * Note: taint is sticky and never cleared once set.
 */
export function shouldTaintOnToolCall(
  toolName: McpToolName,
  context?: ToolTaintContext,
): boolean {
  if (toolName === 'wa_media_download') {
    return true;
  }
  if (toolName === 'wa_messages_list') {
    return true;
  }
  if (toolName === 'wa_messages_wait') {
    return context?.emptyWaitTimeout !== true;
  }
  return false;
}
