import { GatewayError } from '@wa-mcp-gateway/core-contracts';

export const SECRET_TRIPWIRE_RULE_IDS = [
  'anthropic_api_key',
  'openai_api_key',
  'github_token',
  'aws_access_key_id',
  'google_api_key',
  'slack_token',
  'jwt_token',
  'pem_private_key',
  'bearer_token',
  'secret_assignment',
  'payment_card_luhn',
] as const;

export type SecretTripwireRuleId = (typeof SECRET_TRIPWIRE_RULE_IDS)[number];

export interface SecretScanResult {
  readonly blocked: boolean;
  /**
   * Matched rule identifiers ONLY. Matched secret values are NEVER returned or logged.
   */
  readonly ruleIds: readonly SecretTripwireRuleId[];
}

export interface OutboundSecretFields {
  readonly text?: string | null;
  readonly caption?: string | null;
  readonly fileName?: string | null;
}

const ANTHROPIC_KEY_REGEX = /\bsk-ant-[A-Za-z0-9_-]{16,}\b/;
const OPENAI_KEY_REGEX = /\bsk-(?!ant-)(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}\b/;
const GITHUB_TOKEN_REGEX =
  /\b(?:(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/;
const AWS_ACCESS_KEY_REGEX = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/;
const GOOGLE_API_KEY_REGEX = /\bAIza[0-9A-Za-z_-]{30,}\b/;
const SLACK_TOKEN_REGEX = /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/;
const JWT_REGEX = /\b(eyJ[A-Za-z0-9_-]{6,})\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const PEM_PRIVATE_KEY_REGEX =
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/;
const BEARER_REGEX = /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b/gi;
const SECRET_ASSIGNMENT_REGEX =
  /\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key|client_secret)\s*[:=]\s*(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s"'`,;]{4,}))/gi;
const PAYMENT_CARD_CANDIDATE_REGEX = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;

function shannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isHighEntropyBearerToken(token: string): boolean {
  const entropy = shannonEntropy(token);
  const hasUpper = /[A-Z]/.test(token);
  const hasLower = /[a-z]/.test(token);
  const hasDigit = /\d/.test(token);
  const hasSymbol = /[._~+/=-]/.test(token);
  const charClasses = Number(hasUpper) + Number(hasLower) + Number(hasDigit) + Number(hasSymbol);

  if (token.length >= 32 && entropy >= 3.2 && charClasses >= 2) {
    return true;
  }
  return entropy >= 3.5 && charClasses >= 2;
}

function isValidJwtHeader(headerSegment: string): boolean {
  try {
    const decoded = Buffer.from(headerSegment, 'base64url').toString('utf8');
    return decoded.startsWith('{');
  } catch {
    return false;
  }
}

/**
 * Validates a 13–19 digit payment card number using the Luhn algorithm,
 * rejecting degenerate all-identical-digit sequences (e.g. `0000000000000000`).
 */
export function isValidLuhnCardNumber(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) {
    return false;
  }
  // Reject all-identical digits (e.g. 0000000000000000 passes raw Luhn mod 10).
  if (/^(\d)\1+$/.test(digitsOnly)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    const digit = digitsOnly.charCodeAt(i) - 48;
    if (shouldDouble) {
      const doubled = digit * 2;
      sum += doubled > 9 ? doubled - 9 : doubled;
    } else {
      sum += digit;
    }
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function containsLuhnPaymentCard(text: string): boolean {
  PAYMENT_CARD_CANDIDATE_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null = PAYMENT_CARD_CANDIDATE_REGEX.exec(text);
  while (match !== null) {
    const candidate = match[0];
    const digits = candidate.replace(/[ -]/g, '');
    if (digits.length >= 13 && digits.length <= 19 && isValidLuhnCardNumber(digits)) {
      return true;
    }
    match = PAYMENT_CARD_CANDIDATE_REGEX.exec(text);
  }
  return false;
}

function containsJwt(text: string): boolean {
  JWT_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null = JWT_REGEX.exec(text);
  while (match !== null) {
    const headerSegment = match[1];
    if (headerSegment !== undefined && isValidJwtHeader(headerSegment)) {
      return true;
    }
    match = JWT_REGEX.exec(text);
  }
  return false;
}

function containsHighEntropyBearer(text: string): boolean {
  BEARER_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null = BEARER_REGEX.exec(text);
  while (match !== null) {
    const token = match[1];
    if (token !== undefined && isHighEntropyBearerToken(token)) {
      return true;
    }
    match = BEARER_REGEX.exec(text);
  }
  return false;
}

function containsSecretAssignment(text: string): boolean {
  SECRET_ASSIGNMENT_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null = SECRET_ASSIGNMENT_REGEX.exec(text);
  while (match !== null) {
    const assignedValue = match[1] ?? match[2] ?? match[3] ?? '';
    if (assignedValue.length >= 4 && !/^\*+$/.test(assignedValue)) {
      return true;
    }
    match = SECRET_ASSIGNMENT_REGEX.exec(text);
  }
  return false;
}

/**
 * Scans outbound text, caption, or filename for high-signal secret/PII patterns.
 * Returns `{ blocked, ruleIds }` and NEVER includes matched secret substrings.
 *
 * NOTE: This is a high-signal tripwire, NOT full DLP (PDFs, images, and custom
 * encodings rely on media allowlists and `pending_approval` defaults).
 */
export function scanOutboundText(text: string): SecretScanResult {
  if (text.length === 0) {
    return { blocked: false, ruleIds: [] };
  }

  const matched: SecretTripwireRuleId[] = [];

  if (ANTHROPIC_KEY_REGEX.test(text)) {
    matched.push('anthropic_api_key');
  }
  if (OPENAI_KEY_REGEX.test(text)) {
    matched.push('openai_api_key');
  }
  if (GITHUB_TOKEN_REGEX.test(text)) {
    matched.push('github_token');
  }
  if (AWS_ACCESS_KEY_REGEX.test(text)) {
    matched.push('aws_access_key_id');
  }
  if (GOOGLE_API_KEY_REGEX.test(text)) {
    matched.push('google_api_key');
  }
  if (SLACK_TOKEN_REGEX.test(text)) {
    matched.push('slack_token');
  }
  if (containsJwt(text)) {
    matched.push('jwt_token');
  }
  if (PEM_PRIVATE_KEY_REGEX.test(text)) {
    matched.push('pem_private_key');
  }
  if (containsHighEntropyBearer(text)) {
    matched.push('bearer_token');
  }
  if (containsSecretAssignment(text)) {
    matched.push('secret_assignment');
  }
  if (containsLuhnPaymentCard(text)) {
    matched.push('payment_card_luhn');
  }

  return {
    blocked: matched.length > 0,
    ruleIds: matched,
  };
}

/**
 * Scans one or more outbound fields (`text`, `caption`, `fileName`) and throws
 * `ERR_SECRET_TRIPWIRE` carrying ONLY the matched `ruleIds` (never secret values).
 */
export function assertNoOutboundSecrets(input: string | OutboundSecretFields): void {
  const fields: readonly string[] =
    typeof input === 'string'
      ? [input]
      : [input.text ?? '', input.caption ?? '', input.fileName ?? ''];

  const ruleSet = new Set<SecretTripwireRuleId>();
  for (const value of fields) {
    if (value.length === 0) {
      continue;
    }
    const result = scanOutboundText(value);
    for (const ruleId of result.ruleIds) {
      ruleSet.add(ruleId);
    }
  }

  if (ruleSet.size > 0) {
    const ruleIds = Array.from(ruleSet);
    throw new GatewayError(
      'ERR_SECRET_TRIPWIRE',
      'Outbound content matched secret or PII tripwire rule',
      { ruleIds },
    );
  }
}
