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
// Lowercase words in a link path can fit the key pattern, such as sk-hynix-earmarks-10b. Known key prefixes,
// long parts and more than two parts with digits stay scanned, and so do queries and fragments.
const LINK_SLUG_REGEX =
  /\bsk(?<=(?<![^\s(])https?:\/\/[a-z0-9.-]+\/[^\s?#]*)(?!-(?:proj|svcacct|admin|live|test|or|lf)-)(?!(?:[a-z-]*-[a-z]*\d[a-z\d]*){3})(?:-(?:[a-z]{1,15}|[a-z]{3}\d|\d{1,4}[a-z]{0,2}))+(?![\w-])/g;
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
  /\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key|client_secret)(\s*[:=]\s*)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s"'`,;]{4,}))/gi;
const EXPLICIT_SECRET_MASK_LITERALS = new Set([
  '[REDACTED]',
  '«redacted-secret»',
  '«redacted»',
]);
// Prose after a mask must open with one of these words and stay plain words up to the end of the clause.
// Words that can introduce a value, such as "is" or "por", are left out.
const PROSE_AFTER_MASK_REGEX =
  /^[^\S\r\n]+(?:como|as|en|in|cuando|when|porque|because|pero|but|que|that|sin|without)(?:[^\S\r\n]+\p{L}\p{Ll}{0,19}){2,}(?:[.,;:!?)]+(?:\s|$)|[^\S\r\n]*(?:$|[\r\n]))/u;
const PAYMENT_CARD_CANDIDATE_REGEX = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
// The lookahead lets overlapping candidates match; the digit guards keep them from slicing a longer number.
// Four groups of four only count at the start of a series, or lists of years and amounts would match.
const CARD_SHAPED_GROUPS_REGEX =
  /(?<!\d)(?=(\d{13,19}|(?<!\b\d{4}[ -])\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}|\d{4}[ -]\d{6}[ -]\d{5})(?!\d))/g;
const ISO_DATE_REGEX = /^20\d\d-\d\d-\d\d$/;
const DATE_RUN_TRAILING_PUNCTUATION = '.,;!?';
// Post IDs are 19-digit snowflakes, longer than the 16 digits of the common card brands, so the
// exemption requires that exact shape and leaves shorter numbers in the same URL scanned.
const X_POST_LINK_REGEX =
  /(?<![^\s(])(https:\/\/x\.com\/[A-Za-z0-9_]{1,15}\/status\/)[12]\d{18}(?=[.,;:!?)]*(?:\s|$))/g;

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

function isValidUtcIsoDate(value: string): boolean {
  if (!ISO_DATE_REGEX.test(value)) {
    return false;
  }
  const iso = `${value}T00:00:00.000Z`;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === iso;
}

function isDateRunBoundaryAllowed(text: string, start: number, end: number): boolean {
  if (start > 0 && !/\s/.test(text.charAt(start - 1))) {
    return false;
  }
  if (end === text.length || /\s/.test(text.charAt(end))) {
    return true;
  }
  const after = text.charAt(end);
  if (!DATE_RUN_TRAILING_PUNCTUATION.includes(after)) {
    return false;
  }
  return end + 1 === text.length || /\s/.test(text.charAt(end + 1));
}

function isStandaloneIsoDateRun(text: string, start: number, end: number): boolean {
  if (!isDateRunBoundaryAllowed(text, start, end)) {
    return false;
  }
  const dates = text.slice(start, end).split(' ');
  return dates.length >= 2 && dates.every((date) => isValidUtcIsoDate(date));
}

function removeStandaloneIsoDateRuns(text: string): string {
  return text.replace(/\d+(?:[ -]\d+)*/g, (run: string, offset: number) =>
    isStandaloneIsoDateRun(text, offset, offset + run.length) ? '' : run,
  );
}

function containsLuhnPaymentCard(rawText: string): boolean {
  const text = removeStandaloneIsoDateRuns(rawText.replace(X_POST_LINK_REGEX, '$1'));
  const candidates = [
    ...text.matchAll(PAYMENT_CARD_CANDIDATE_REGEX),
    ...text.matchAll(CARD_SHAPED_GROUPS_REGEX),
  ];
  return candidates.some((match) =>
    isValidLuhnCardNumber((match[1] ?? match[0]).replace(/[ -]/g, '')),
  );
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

function isAllowedAssignmentMask(separator: string, value: string, isQuoted: boolean): boolean {
  if (EXPLICIT_SECRET_MASK_LITERALS.has(value)) {
    return true;
  }
  if (isQuoted || !/^\s*: +$/.test(separator) || !/[.!?]$/.test(value)) {
    return false;
  }
  const unpunctated = value.slice(0, -1);
  return EXPLICIT_SECRET_MASK_LITERALS.has(unpunctated) || /^\*{3,}$/.test(unpunctated);
}

function isDelimitedAfterAssignment(text: string, end: number): boolean {
  const delimiter = /[^\S\r\n]*(?:$|[\r\n]|[,;](?:\s|$))/y;
  delimiter.lastIndex = end;
  return delimiter.test(text);
}

function containsSecretAssignment(text: string): boolean {
  SECRET_ASSIGNMENT_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null = SECRET_ASSIGNMENT_REGEX.exec(text);
  while (match !== null) {
    const separator = match[1] ?? '';
    const isQuoted = match[2] !== undefined || match[3] !== undefined;
    const assignedValue = match[2] ?? match[3] ?? match[4] ?? '';
    const matchEnd = match.index + match[0].length;
    const isCodeSpan = text[match.index - 1] === '`' && text[matchEnd] === '`';
    const end = isCodeSpan ? matchEnd + 1 : matchEnd;
    const canPrecedeProse = isCodeSpan || (!isQuoted && /^\s*: +$/.test(separator));
    const isMasked =
      /^\*+$/.test(assignedValue) ||
      (isAllowedAssignmentMask(separator, assignedValue, isQuoted) &&
        (isDelimitedAfterAssignment(text, end) ||
          (canPrecedeProse && PROSE_AFTER_MASK_REGEX.test(text.slice(end)))));
    if (!isMasked) {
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
  if (OPENAI_KEY_REGEX.test(text.replace(LINK_SLUG_REGEX, ' '))) {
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
