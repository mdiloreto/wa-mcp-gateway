import {
  ALLOWED_MEDIA_MIME_TYPES,
  GatewayError,
  MAX_AGENT_MEDIA_BYTES,
  MAX_OWNER_MEDIA_BYTES,
  type AllowedMediaMimeType,
} from '@wa-mcp-gateway/core-contracts';
import { createHash } from 'node:crypto';
import { detectOfficeMime, isMp4Video } from './media-containers.js';

export { ALLOWED_MEDIA_MIME_TYPES, MAX_AGENT_MEDIA_BYTES, MAX_OWNER_MEDIA_BYTES };

export type MediaStagingActor = 'agent' | 'owner';

export interface ValidateMediaBytesInput {
  readonly bytes: Uint8Array;
  readonly declaredMimeType: string;
  readonly actor: MediaStagingActor;
  readonly maxBytes?: number;
}

export interface ValidatedMediaResult {
  readonly valid: true;
  readonly mimeType: AllowedMediaMimeType;
  readonly sizeBytes: number;
  readonly sha256: string;
}

const PDF_MAGIC = [0x25, 0x50, 0x44, 0x46, 0x2d] as const; // %PDF-
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const JPEG_MAGIC = [0xff, 0xd8, 0xff] as const;
const RIFF_MAGIC = [0x52, 0x49, 0x46, 0x46] as const; // RIFF
const WEBP_MAGIC = [0x57, 0x45, 0x42, 0x50] as const; // WEBP at offset 8
const OGG_MAGIC = [0x4f, 0x67, 0x67, 0x53] as const; // OggS

const BASE64_ALPHABET = /^[A-Za-z0-9+/]+={0,2}$/;

function matchesBytesAt(bytes: Uint8Array, offset: number, signature: readonly number[]): boolean {
  if (bytes.byteLength < offset + signature.length) {
    return false;
  }
  for (let i = 0; i < signature.length; i += 1) {
    if (bytes[offset + i] !== signature[i]) {
      return false;
    }
  }
  return true;
}

export function isAllowedMediaMimeType(mimeType: string): mimeType is AllowedMediaMimeType {
  return (ALLOWED_MEDIA_MIME_TYPES as readonly string[]).includes(mimeType);
}

/**
 * Inspects file magic bytes and returns the matching allowlisted MIME type,
 * or `null` if the bytes do not match any allowed V1 media signature.
 */
export function detectMediaMimeFromBytes(bytes: Uint8Array): AllowedMediaMimeType | null {
  if (matchesBytesAt(bytes, 0, PDF_MAGIC)) {
    return 'application/pdf';
  }
  if (matchesBytesAt(bytes, 0, PNG_MAGIC)) {
    return 'image/png';
  }
  if (matchesBytesAt(bytes, 0, JPEG_MAGIC)) {
    return 'image/jpeg';
  }
  if (
    bytes.byteLength >= 12 &&
    matchesBytesAt(bytes, 0, RIFF_MAGIC) &&
    matchesBytesAt(bytes, 8, WEBP_MAGIC)
  ) {
    return 'image/webp';
  }
  if (matchesBytesAt(bytes, 0, OGG_MAGIC)) {
    return 'audio/ogg';
  }
  const data = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (data.toString('latin1', 4, 8) === 'ftyp' && isMp4Video(data)) {
    return 'video/mp4';
  }
  if (data.toString('latin1', 0, 4) === 'PK\x03\x04') {
    return detectOfficeMime(data);
  }
  return null;
}

export function getMediaByteCapForActor(actor: MediaStagingActor): number {
  return actor === 'owner' ? MAX_OWNER_MEDIA_BYTES : MAX_AGENT_MEDIA_BYTES;
}

/**
 * Strictly validates media bytes against the MIME allowlist,
 * decoded size caps (4 MiB agent / 64 MiB owner -> `ERR_MEDIA_TOO_LARGE`),
 * and exact magic-byte matching (rejecting `text/plain` and spoofed headers
 * with `ERR_MEDIA_INVALID`).
 */
export function validateMediaBytes(input: ValidateMediaBytesInput): ValidatedMediaResult {
  const normalizedMime = input.declaredMimeType.trim().toLowerCase();

  if (!isAllowedMediaMimeType(normalizedMime)) {
    throw new GatewayError(
      'ERR_MEDIA_INVALID',
      `MIME type '${normalizedMime}' is not permitted in V1 media allowlist`,
      { declaredMimeType: normalizedMime },
    );
  }

  const maxBytes = input.maxBytes ?? getMediaByteCapForActor(input.actor);
  if (input.bytes.byteLength === 0) {
    throw new GatewayError('ERR_MEDIA_INVALID', 'Media payload must not be empty');
  }
  if (input.bytes.byteLength > maxBytes) {
    throw new GatewayError(
      'ERR_MEDIA_TOO_LARGE',
      `Decoded media size ${input.bytes.byteLength} exceeds ${maxBytes} byte limit for ${input.actor}`,
      { sizeBytes: input.bytes.byteLength, maxBytes, actor: input.actor },
    );
  }

  const detectedMime = detectMediaMimeFromBytes(input.bytes);
  if (detectedMime === null || detectedMime !== normalizedMime) {
    throw new GatewayError(
      'ERR_MEDIA_INVALID',
      'Media magic bytes do not match declared allowlisted MIME type',
      {
        declaredMimeType: normalizedMime,
        detectedMimeType: detectedMime ?? 'unknown',
      },
    );
  }

  const sha256 = createHash('sha256').update(input.bytes).digest('hex');
  return {
    valid: true,
    mimeType: detectedMime,
    sizeBytes: input.bytes.byteLength,
    sha256,
  };
}

/**
 * Strictly decodes base64 media content and runs `validateMediaBytes`.
 */
export function decodeAndValidateBase64Media(input: {
  readonly contentBase64: string;
  readonly declaredMimeType: string;
  readonly actor: MediaStagingActor;
  readonly maxBytes?: number;
}): ValidatedMediaResult & { readonly bytes: Buffer } {
  const normalizedMime = input.declaredMimeType.trim().toLowerCase();
  if (!isAllowedMediaMimeType(normalizedMime)) {
    throw new GatewayError(
      'ERR_MEDIA_INVALID',
      `MIME type '${normalizedMime}' is not permitted in V1 media allowlist`,
      { declaredMimeType: normalizedMime },
    );
  }

  const cleaned = input.contentBase64.replace(/\s+/g, '');
  if (cleaned.length % 4 !== 0 || !BASE64_ALPHABET.test(cleaned)) {
    throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid base64 media encoding');
  }

  const bytes = Buffer.from(cleaned, 'base64');
  const validated = validateMediaBytes({
    bytes,
    declaredMimeType: normalizedMime,
    actor: input.actor,
    ...(input.maxBytes !== undefined ? { maxBytes: input.maxBytes } : {}),
  });

  return {
    ...validated,
    bytes,
  };
}
