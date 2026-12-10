import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const DEFAULT_TOTP_PERIOD_SECONDS = 30;
export const DEFAULT_TOTP_DIGITS = 6;
export const DEFAULT_TOTP_WINDOW = 1;
export const DEFAULT_TOTP_SECRET_BYTES = 20; // 160-bit RFC 4226 / RFC 6238 secret

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP: ReadonlyMap<string, number> = new Map(
  Array.from(BASE32_ALPHABET).map((ch, index) => [ch, index]),
);

/**
 * Encodes raw bytes as RFC 4648 Base32 (uppercase, unpadded).
 */
export function encodeBase32(bytes: Uint8Array): string {
  let output = '';
  let bits = 0;
  let value = 0;

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f] ?? '';
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f] ?? '';
  }

  return output;
}

/**
 * Decodes an RFC 4648 Base32 string (case-insensitive, optional whitespace and `=` padding).
 */
export function decodeBase32(input: string): Buffer {
  const cleaned = input.replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/g, '');
  if (cleaned.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP Base32 secret cannot be empty');
  }

  const out: number[] = [];
  let bits = 0;
  let value = 0;

  for (const ch of cleaned) {
    const idx = BASE32_LOOKUP.get(ch);
    if (idx === undefined) {
      throw new GatewayError('ERR_VALIDATION', `Invalid Base32 character in TOTP secret`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(out);
}

export interface GeneratedTotpSecret {
  readonly secretBase32: string;
  readonly secretBytes: Buffer;
}

export function generateTotpSecret(byteLength = DEFAULT_TOTP_SECRET_BYTES): GeneratedTotpSecret {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 64) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP secret byte length must be between 16 and 64');
  }
  const secretBytes = randomBytes(byteLength);
  return {
    secretBase32: encodeBase32(secretBytes),
    secretBytes,
  };
}

export function buildTotpUri(input: {
  readonly secretBase32: string;
  readonly issuer: string;
  readonly accountName: string;
  readonly digits?: number;
  readonly periodSeconds?: number;
}): string {
  const digits = input.digits ?? DEFAULT_TOTP_DIGITS;
  const period = input.periodSeconds ?? DEFAULT_TOTP_PERIOD_SECONDS;
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.accountName)}`;
  const query = new URLSearchParams({
    secret: input.secretBase32.toUpperCase(),
    issuer: input.issuer,
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}

export function computeTotpStep(
  timestampMs: number,
  periodSeconds = DEFAULT_TOTP_PERIOD_SECONDS,
): number {
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP timestamp must be a non-negative finite number');
  }
  if (!Number.isInteger(periodSeconds) || periodSeconds <= 0) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP periodSeconds must be a positive integer');
  }
  return Math.floor(timestampMs / 1000 / periodSeconds);
}

function resolveSecretBytes(secret: string | Uint8Array): Buffer {
  if (typeof secret === 'string') {
    return decodeBase32(secret);
  }
  if (secret.byteLength === 0) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP secret bytes cannot be empty');
  }
  return Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength);
}

export interface GenerateTotpCodeOptions {
  readonly timestampMs?: number;
  readonly periodSeconds?: number;
  readonly digits?: number;
  readonly step?: number;
}

/**
 * Generates an RFC 6238 TOTP code using HMAC-SHA1 and RFC 4226 dynamic truncation.
 */
export function generateTotpCode(
  secret: string | Uint8Array,
  options?: GenerateTotpCodeOptions,
): string {
  const digits = options?.digits ?? DEFAULT_TOTP_DIGITS;
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP digits must be an integer between 6 and 10');
  }

  const periodSeconds = options?.periodSeconds ?? DEFAULT_TOTP_PERIOD_SECONDS;
  const step =
    options?.step ?? computeTotpStep(options?.timestampMs ?? Date.now(), periodSeconds);

  if (!Number.isInteger(step) || step < 0) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP step must be a non-negative integer');
  }

  const secretBytes = resolveSecretBytes(secret);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(step), 0);

  const hmac = createHmac('sha1', secretBytes).update(counterBuf).digest();
  const lastByte = hmac[hmac.length - 1];
  if (lastByte === undefined) {
    throw new Error('Unexpected empty HMAC-SHA1 digest');
  }
  const offset = lastByte & 0x0f;

  const b0 = hmac[offset];
  const b1 = hmac[offset + 1];
  const b2 = hmac[offset + 2];
  const b3 = hmac[offset + 3];
  if (b0 === undefined || b1 === undefined || b2 === undefined || b3 === undefined) {
    throw new Error('Unexpected truncated HMAC-SHA1 digest');
  }

  const binaryCode = ((b0 & 0x7f) << 24) | ((b1 & 0xff) << 16) | ((b2 & 0xff) << 8) | (b3 & 0xff);
  const modulo = 10 ** digits;
  const otp = binaryCode % modulo;
  return String(otp).padStart(digits, '0');
}

export interface VerifyTotpCodeOptions {
  readonly timestampMs?: number;
  readonly periodSeconds?: number;
  readonly digits?: number;
  readonly window?: number;
  /**
   * Highest TOTP time-step already accepted for this factor.
   * Any code matching a step `<= lastAcceptedStep` is rejected to prevent replay.
   */
  readonly lastAcceptedStep?: number | null;
}

export type VerifyTotpCodeResult =
  | { readonly valid: true; readonly matchedStep: number }
  | { readonly valid: false; readonly reason: 'invalid_format' | 'mismatch' | 'replayed_step' };

/**
 * Verifies an RFC 6238 TOTP code in constant time across `±window` 30-second steps
 * (default `±1`) with strict single-use time-step replay protection.
 */
export function verifyTotpCode(
  secret: string | Uint8Array,
  code: string,
  options?: VerifyTotpCodeOptions,
): VerifyTotpCodeResult {
  const digits = options?.digits ?? DEFAULT_TOTP_DIGITS;
  const periodSeconds = options?.periodSeconds ?? DEFAULT_TOTP_PERIOD_SECONDS;
  const window = options?.window ?? DEFAULT_TOTP_WINDOW;
  const normalizedCode = code.trim();

  if (!new RegExp(`^\\d{${digits}}$`).test(normalizedCode)) {
    return { valid: false, reason: 'invalid_format' };
  }

  const currentStep = computeTotpStep(options?.timestampMs ?? Date.now(), periodSeconds);
  const presentedBuf = Buffer.from(normalizedCode, 'utf8');

  let matchedStep: number | null = null;
  for (let delta = -window; delta <= window; delta += 1) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) {
      continue;
    }
    const expectedCode = generateTotpCode(secret, {
      step: candidateStep,
      digits,
      periodSeconds,
    });
    const expectedBuf = Buffer.from(expectedCode, 'utf8');
    if (
      presentedBuf.byteLength === expectedBuf.byteLength &&
      timingSafeEqual(presentedBuf, expectedBuf)
    ) {
      matchedStep = candidateStep;
    }
  }

  if (matchedStep === null) {
    return { valid: false, reason: 'mismatch' };
  }

  if (
    options?.lastAcceptedStep !== undefined &&
    options.lastAcceptedStep !== null &&
    matchedStep <= options.lastAcceptedStep
  ) {
    return { valid: false, reason: 'replayed_step' };
  }

  return { valid: true, matchedStep };
}
