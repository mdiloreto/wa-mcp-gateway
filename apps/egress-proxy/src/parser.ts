import crypto from 'node:crypto';
import { isIpLiteralHostname } from './ip.js';

export const DEFAULT_MAX_HEADER_BYTES = 8192;
export const DEFAULT_MAX_EARLY_DATA_BYTES = 8192;
export const DEFAULT_ALLOWED_DOMAINS: readonly string[] = Object.freeze([
  'whatsapp.com',
  'whatsapp.net',
]);
export const DEFAULT_ALLOWED_PORTS: readonly number[] = Object.freeze([443]);

export interface ParserOptions {
  readonly allowedDomains?: readonly string[];
  readonly allowedPorts?: readonly number[];
  readonly maxEarlyDataBytes?: number;
  readonly slotCredentials?: Readonly<Record<string, string>>;
}

export interface ParsedConnectRequest {
  readonly ok: true;
  readonly host: string;
  readonly port: number;
  readonly slot: string | null;
  readonly earlyData: Buffer;
}

export interface RejectedConnectRequest {
  readonly ok: false;
  readonly status: 403 | 405;
  readonly reason: string;
  readonly domain: string | null;
  readonly port: number | null;
  readonly slot: string | null;
}

export type ParseRequestResult = ParsedConnectRequest | RejectedConnectRequest;

const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PORT_RE = /^[1-9]\d{0,4}$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SAFE_SLOT_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PIPELINED_METHOD_RE = /^(?:CONNECT|GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE)(?:[\t ]|\r?\n)/i;
const PIPELINED_HTTP_LINE_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+ \S+ HTTP\/\d\.\d/;

export function normalizeAllowedDomains(domains: readonly string[]): readonly string[] {
  const normalized: string[] = [];
  for (const raw of domains) {
    let domain = raw.trim().toLowerCase();
    if (domain.endsWith('.')) {
      domain = domain.slice(0, -1);
    }
    if (domain.length > 0 && !normalized.includes(domain)) {
      normalized.push(domain);
    }
  }
  return Object.freeze(normalized);
}

/**
 * Checks if buffered bytes arriving immediately after the CONNECT header block look like
 * a pipelined or duplicate HTTP request rather than opaque tunnel payload (e.g., TLS ClientHello).
 */
export function looksLikePipelinedHttpRequest(data: Buffer): boolean {
  if (data.length === 0) {
    return false;
  }
  const sample = data.subarray(0, Math.min(data.length, 128)).toString('latin1');
  return PIPELINED_METHOD_RE.test(sample) || PIPELINED_HTTP_LINE_RE.test(sample);
}

function hasInvalidLineEndings(buf: Buffer): boolean {
  for (let i = 0; i < buf.length; i += 1) {
    const byte = buf[i];
    if (byte === 0x0a) {
      if (i === 0 || buf[i - 1] !== 0x0d) {
        return true;
      }
    } else if (byte === 0x0d) {
      if (i + 1 >= buf.length || buf[i + 1] !== 0x0a) {
        return true;
      }
    }
  }
  return false;
}

function hasControlOrNonAscii(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code >= 0x7f) {
      return true;
    }
  }
  return false;
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

interface DecodedBasicAuth {
  readonly username: string;
  readonly password: string;
}

function parseBasicProxyAuth(headerValue: string): DecodedBasicAuth | null {
  const trimmed = headerValue.trim();
  const spaceIdx = trimmed.indexOf(' ');
  if (spaceIdx <= 0) {
    return null;
  }
  const scheme = trimmed.slice(0, spaceIdx);
  if (scheme.toLowerCase() !== 'basic') {
    return null;
  }
  const token = trimmed.slice(spaceIdx + 1).trim();
  if (token.length === 0 || token.length > 1024 || !BASE64_RE.test(token)) {
    return null;
  }

  const decoded = Buffer.from(token, 'base64').toString('utf8');
  const colonIdx = decoded.indexOf(':');
  const username = colonIdx === -1 ? decoded : decoded.slice(0, colonIdx);
  const password = colonIdx === -1 ? '' : decoded.slice(colonIdx + 1);

  if (!SAFE_SLOT_ID_RE.test(username)) {
    return null;
  }

  return { username, password };
}

interface ParsedHeaders {
  readonly ok: true;
  readonly slot: string | null;
}

interface RejectedHeaders {
  readonly ok: false;
  readonly reason: string;
  readonly slot: string | null;
}

function parseHeaders(
  headerLines: readonly string[],
  slotCredentials?: Readonly<Record<string, string>>,
): ParsedHeaders | RejectedHeaders {
  let seenContentLength = false;
  let seenProxyAuth = false;
  let authResult: DecodedBasicAuth | null = null;
  let firstPolicyError: string | null = null;

  for (const line of headerLines) {
    if (line.length === 0) {
      return { ok: false, reason: 'malformed_header', slot: null };
    }
    // Reject obs-fold (header continuation lines starting with SP or HTAB).
    if (line.startsWith(' ') || line.startsWith('\t')) {
      return { ok: false, reason: 'malformed_header_obs_fold', slot: null };
    }
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) {
      return { ok: false, reason: 'malformed_header', slot: null };
    }

    const name = line.slice(0, colonIdx);
    if (!HTTP_TOKEN_RE.test(name)) {
      return { ok: false, reason: 'malformed_header_name', slot: null };
    }

    const lowerName = name.toLowerCase();
    const rawValue = line.slice(colonIdx + 1).trim();

    if (lowerName === 'host') {
      // Explicitly ignored for routing and allowlist decisions per spec.
      continue;
    }

    if (lowerName === 'transfer-encoding') {
      firstPolicyError ??= 'forbidden_transfer_encoding';
      continue;
    }

    if (lowerName === 'content-length') {
      if (seenContentLength || rawValue !== '0') {
        firstPolicyError ??= 'forbidden_content_length';
      }
      seenContentLength = true;
      continue;
    }

    if (lowerName === 'proxy-authorization') {
      if (seenProxyAuth) {
        return { ok: false, reason: 'duplicate_proxy_authorization', slot: null };
      }
      seenProxyAuth = true;
      authResult = parseBasicProxyAuth(rawValue);
    }
  }

  let verifiedSlot: string | null;
  if (slotCredentials !== undefined) {
    if (authResult === null) {
      return { ok: false, reason: firstPolicyError ?? 'proxy_auth_required', slot: null };
    }
    const expected = Object.prototype.hasOwnProperty.call(slotCredentials, authResult.username)
      ? slotCredentials[authResult.username]
      : undefined;
    if (expected === undefined || !timingSafeStringEqual(authResult.password, expected)) {
      return { ok: false, reason: firstPolicyError ?? 'proxy_auth_invalid', slot: null };
    }
    verifiedSlot = authResult.username;
  } else {
    verifiedSlot = authResult?.username ?? null;
  }

  if (firstPolicyError !== null) {
    return { ok: false, reason: firstPolicyError, slot: verifiedSlot };
  }

  return { ok: true, slot: verifiedSlot };
}

export function isDomainAllowed(normalizedHost: string, allowedDomains: readonly string[]): boolean {
  for (const allowed of allowedDomains) {
    if (normalizedHost === allowed || normalizedHost.endsWith(`.${allowed}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Strictly parses and validates an HTTP CONNECT request header block (including trailing CRLFCRLF)
 * and optional bounded early-data buffer.
 */
export function parseConnectRequest(
  headerBuffer: Buffer,
  earlyData: Buffer,
  options: ParserOptions = {},
): ParseRequestResult {
  const allowedDomains = normalizeAllowedDomains(options.allowedDomains ?? DEFAULT_ALLOWED_DOMAINS);
  const allowedPorts = options.allowedPorts ?? DEFAULT_ALLOWED_PORTS;
  const maxEarlyDataBytes = options.maxEarlyDataBytes ?? DEFAULT_MAX_EARLY_DATA_BYTES;

  if (hasInvalidLineEndings(headerBuffer)) {
    return {
      ok: false,
      status: 403,
      reason: 'malformed_line_ending',
      domain: null,
      port: null,
      slot: null,
    };
  }

  const rawText = headerBuffer.toString('latin1');
  if (!rawText.endsWith('\r\n\r\n')) {
    return {
      ok: false,
      status: 403,
      reason: 'malformed_header_framing',
      domain: null,
      port: null,
      slot: null,
    };
  }

  const lines = rawText.slice(0, -4).split('\r\n');
  const requestLine = lines[0];
  if (requestLine === undefined || requestLine.length === 0) {
    return {
      ok: false,
      status: 403,
      reason: 'empty_request_line',
      domain: null,
      port: null,
      slot: null,
    };
  }

  // Extract optional slot attribution from headers safely (never leaking credentials)
  // even when the request is rejected, unless header syntax itself is invalid.
  const headerLines = lines.slice(1);
  const parsedHeaders = parseHeaders(headerLines, options.slotCredentials);
  const headerSlot = parsedHeaders.slot;

  if (hasControlOrNonAscii(requestLine)) {
    return {
      ok: false,
      status: 403,
      reason: 'invalid_request_line_chars',
      domain: null,
      port: null,
      slot: headerSlot,
    };
  }

  const firstSpaceIdx = requestLine.indexOf(' ');
  if (firstSpaceIdx <= 0) {
    return {
      ok: false,
      status: 403,
      reason: 'malformed_request_line',
      domain: null,
      port: null,
      slot: headerSlot,
    };
  }

  const method = requestLine.slice(0, firstSpaceIdx);
  if (!HTTP_TOKEN_RE.test(method)) {
    return {
      ok: false,
      status: 403,
      reason: 'malformed_method',
      domain: null,
      port: null,
      slot: headerSlot,
    };
  }

  if (method !== 'CONNECT') {
    return {
      ok: false,
      status: 405,
      reason: 'method_not_allowed',
      domain: null,
      port: null,
      slot: headerSlot,
    };
  }

  if (!parsedHeaders.ok) {
    return {
      ok: false,
      status: 403,
      reason: parsedHeaders.reason,
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (earlyData.length > maxEarlyDataBytes) {
    return {
      ok: false,
      status: 403,
      reason: 'early_data_too_large',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (looksLikePipelinedHttpRequest(earlyData)) {
    return {
      ok: false,
      status: 403,
      reason: 'pipelined_request',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  const parts = requestLine.split(' ');
  if (parts.length !== 3) {
    return {
      ok: false,
      status: 403,
      reason: parts.length > 3 ? 'whitespace_in_target' : 'malformed_request_line',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  const rawTarget = parts[1] ?? '';
  const httpVersion = parts[2] ?? '';

  if (httpVersion !== 'HTTP/1.1' && httpVersion !== 'HTTP/1.0') {
    return {
      ok: false,
      status: 403,
      reason: 'unsupported_http_version',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (rawTarget.length === 0) {
    return {
      ok: false,
      status: 403,
      reason: 'empty_target',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (/\s/.test(rawTarget)) {
    return {
      ok: false,
      status: 403,
      reason: 'whitespace_in_target',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (
    rawTarget.includes('://') ||
    rawTarget.includes('/') ||
    rawTarget.includes('?') ||
    rawTarget.includes('#') ||
    rawTarget.includes('\\')
  ) {
    return {
      ok: false,
      status: 403,
      reason: 'absolute_form_uri',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (rawTarget.includes('@')) {
    return {
      ok: false,
      status: 403,
      reason: 'userinfo_not_allowed',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (rawTarget.includes('%')) {
    return {
      ok: false,
      status: 403,
      reason: 'percent_encoding_not_allowed',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (rawTarget.includes('[') || rawTarget.includes(']')) {
    return {
      ok: false,
      status: 403,
      reason: 'ip_literal',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  const colonIdx = rawTarget.indexOf(':');
  if (colonIdx === -1) {
    return {
      ok: false,
      status: 403,
      reason: 'missing_port',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (rawTarget.includes(':', colonIdx + 1)) {
    return {
      ok: false,
      status: 403,
      reason: 'ip_literal',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  const rawHost = rawTarget.slice(0, colonIdx);
  const rawPort = rawTarget.slice(colonIdx + 1);

  if (!PORT_RE.test(rawPort)) {
    return {
      ok: false,
      status: 403,
      reason: 'invalid_port',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  const port = Number(rawPort);
  if (port < 1 || port > 65535) {
    return {
      ok: false,
      status: 403,
      reason: 'invalid_port',
      domain: null,
      port: null,
      slot: parsedHeaders.slot,
    };
  }

  if (rawHost.length === 0) {
    return {
      ok: false,
      status: 403,
      reason: 'empty_host',
      domain: null,
      port,
      slot: parsedHeaders.slot,
    };
  }

  // Normalize: lowercase and strip at most one trailing dot.
  let host = rawHost.toLowerCase();
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }

  if (
    host.length === 0 ||
    host.length > 253 ||
    host.startsWith('.') ||
    host.endsWith('.') ||
    host.includes('..')
  ) {
    return {
      ok: false,
      status: 403,
      reason: 'malformed_hostname',
      domain: null,
      port,
      slot: parsedHeaders.slot,
    };
  }

  if (isIpLiteralHostname(host)) {
    return {
      ok: false,
      status: 403,
      reason: 'ip_literal',
      domain: null,
      port,
      slot: parsedHeaders.slot,
    };
  }

  const labels = host.split('.');
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      return {
        ok: false,
        status: 403,
        reason: 'malformed_hostname',
        domain: null,
        port,
        slot: parsedHeaders.slot,
      };
    }
    if (label.startsWith('xn--')) {
      return {
        ok: false,
        status: 403,
        reason: 'punycode_not_allowed',
        domain: host,
        port,
        slot: parsedHeaders.slot,
      };
    }
  }

  if (!allowedPorts.includes(port)) {
    return {
      ok: false,
      status: 403,
      reason: 'port_not_allowed',
      domain: host,
      port,
      slot: parsedHeaders.slot,
    };
  }

  if (!isDomainAllowed(host, allowedDomains)) {
    return {
      ok: false,
      status: 403,
      reason: 'domain_not_allowed',
      domain: host,
      port,
      slot: parsedHeaders.slot,
    };
  }

  return {
    ok: true,
    host,
    port,
    slot: parsedHeaders.slot,
    earlyData,
  };
}
