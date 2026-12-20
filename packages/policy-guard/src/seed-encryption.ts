import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';

const ENVELOPE_PREFIX = 'enc:v1:';
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const MASTER_KEY_HEX_REGEX = /^[0-9a-fA-F]{64}$/;
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;

function aadForFactor(factorId: string): Buffer {
  return Buffer.from(`totp-seed:v1:${factorId}`, 'utf8');
}

function invalidEnvelope(): GatewayError {
  return new GatewayError('ERR_STEP_UP_INVALID', 'TOTP seed envelope is invalid', {
    reason: 'seed_envelope_invalid',
  });
}

export function encryptTotpSeed(key: Buffer, factorId: string, seedBase32: string): string {
  if (!Buffer.isBuffer(key) || key.byteLength !== KEY_BYTES) {
    throw new GatewayError('ERR_VALIDATION', 'TOTP master key must be 32 bytes', {
      field: 'totpMasterKey',
    });
  }
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(aadForFactor(factorId));
  const ciphertext = Buffer.concat([cipher.update(seedBase32, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENVELOPE_PREFIX}${nonce.toString('base64')}:${ciphertext.toString('base64')}:${tag.toString('base64')}`;
}

export function decryptTotpSeed(key: Buffer, factorId: string, envelope: string): string {
  try {
    if (!Buffer.isBuffer(key) || key.byteLength !== KEY_BYTES) {
      throw invalidEnvelope();
    }
    if (typeof envelope !== 'string' || !envelope.startsWith(ENVELOPE_PREFIX)) {
      throw invalidEnvelope();
    }
    const parts = envelope.slice(ENVELOPE_PREFIX.length).split(':');
    if (parts.length !== 3) {
      throw invalidEnvelope();
    }
    const [nonceB64, ciphertextB64, tagB64] = parts;
    if (nonceB64 === undefined || ciphertextB64 === undefined || tagB64 === undefined) {
      throw invalidEnvelope();
    }
    if (
      !BASE64_REGEX.test(nonceB64) ||
      !BASE64_REGEX.test(ciphertextB64) ||
      !BASE64_REGEX.test(tagB64)
    ) {
      throw invalidEnvelope();
    }
    const nonce = Buffer.from(nonceB64, 'base64');
    const ciphertext = Buffer.from(ciphertextB64, 'base64');
    const tag = Buffer.from(tagB64, 'base64');
    if (nonce.byteLength !== NONCE_BYTES || tag.byteLength !== TAG_BYTES) {
      throw invalidEnvelope();
    }
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(aadForFactor(factorId));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw invalidEnvelope();
  }
}

export function looksLikeTotpSeedEnvelope(value: unknown): boolean {
  if (typeof value !== 'string' || !value.startsWith(ENVELOPE_PREFIX)) {
    return false;
  }
  const parts = value.slice(ENVELOPE_PREFIX.length).split(':');
  return parts.length === 3 && parts.every((part) => part.length > 0);
}

export function loadTotpMasterKey(filePath: string): Buffer {
  const failure = (): GatewayError =>
    new GatewayError(
      'ERR_VALIDATION',
      'TOTP master key file is missing, unreadable, or not a 64-hex-character key',
    );
  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch {
    throw failure();
  }
  const normalized = raw.replace(/\s+$/u, '');
  if (!MASTER_KEY_HEX_REGEX.test(normalized)) {
    throw failure();
  }
  const key = Buffer.from(normalized, 'hex');
  if (key.byteLength !== KEY_BYTES) {
    throw failure();
  }
  return key;
}
