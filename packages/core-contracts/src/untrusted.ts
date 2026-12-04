import { z } from 'zod';
import { GatewayError } from './errors.js';

/**
 * Regex stripping:
 * - Bidi controls: U+202A..U+202E, U+2066..U+2069, U+200E..U+200F, U+061C
 * - Zero-width characters: U+200B..U+200D, U+FEFF, U+2060
 * - Unicode Tag characters: U+E0000..U+E007F
 */
const HIDDEN_CONTROL_REGEX =
  /[\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

export const UNTRUSTED_FIELD_LIMITS = Object.freeze({
  text: 4096,
  caption: 2048,
  pushName: 128,
  groupSubject: 256,
  groupDescription: 2048,
  fileName: 255,
  quotedMessage: 1024,
  pollOptions: 256,
  vcard: 2048,
  locationName: 256,
  reaction: 32,
} as const);

export const UNTRUSTED_FIELD_NAMES = [
  'text',
  'caption',
  'pushName',
  'groupSubject',
  'groupDescription',
  'fileName',
  'quotedMessage',
  'pollOptions',
  'vcard',
  'locationName',
  'reaction',
] as const;

export const UntrustedFieldNameSchema = z.enum(UNTRUSTED_FIELD_NAMES);
export type UntrustedFieldName = z.infer<typeof UntrustedFieldNameSchema>;

export const MAX_POLL_OPTIONS_COUNT = 20;

export const UntrustedTextSchema = z.strictObject({
  untrusted: z.literal(true),
  value: z.string(),
  truncated: z.boolean(),
});

export type UntrustedText = z.infer<typeof UntrustedTextSchema>;

export const UntrustedEnvelopeSchema = z.strictObject({
  untrusted: z.literal(true),
  data: z.unknown(),
  truncated: z.boolean(),
});

export interface UntrustedEnvelope<T = unknown> {
  readonly untrusted: true;
  readonly data: T;
  readonly truncated: boolean;
}

export function createUntrustedEnvelopeSchema<T extends z.ZodType>(dataSchema: T) {
  return z.strictObject({
    untrusted: z.literal(true),
    data: dataSchema,
    truncated: z.boolean(),
  });
}

export const UntrustedInboundFieldsSchema = z.strictObject({
  untrusted: z.literal(true),
  text: UntrustedTextSchema.optional(),
  caption: UntrustedTextSchema.optional(),
  pushName: UntrustedTextSchema.optional(),
  groupSubject: UntrustedTextSchema.optional(),
  groupDescription: UntrustedTextSchema.optional(),
  fileName: UntrustedTextSchema.optional(),
  quotedMessage: UntrustedTextSchema.optional(),
  pollOptions: z.array(UntrustedTextSchema).max(MAX_POLL_OPTIONS_COUNT).optional(),
  vcard: UntrustedTextSchema.optional(),
  locationName: UntrustedTextSchema.optional(),
  reaction: UntrustedTextSchema.optional(),
  truncated: z.boolean(),
});

export type UntrustedInboundFields = z.infer<typeof UntrustedInboundFieldsSchema>;

export interface RawInboundFields {
  readonly text?: string | null;
  readonly caption?: string | null;
  readonly pushName?: string | null;
  readonly groupSubject?: string | null;
  readonly groupDescription?: string | null;
  readonly fileName?: string | null;
  readonly quotedMessage?: string | null;
  readonly pollOptions?: readonly string[] | null;
  readonly vcard?: string | null;
  readonly locationName?: string | null;
  readonly reaction?: string | null;
}

export function sanitizeUntrustedText(
  input: string,
  fieldOrMaxLength: UntrustedFieldName | number,
): UntrustedText {
  const maxLength =
    typeof fieldOrMaxLength === 'number'
      ? fieldOrMaxLength
      : UNTRUSTED_FIELD_LIMITS[fieldOrMaxLength];

  if (!Number.isInteger(maxLength) || maxLength < 1) {
    throw new GatewayError('ERR_VALIDATION', 'Untrusted field maxLength must be a positive integer');
  }

  // Strip before and after NFKC normalization so no disallowed controls survive compatibility decomposition.
  const normalized = input
    .replace(HIDDEN_CONTROL_REGEX, '')
    .normalize('NFKC')
    .replace(HIDDEN_CONTROL_REGEX, '');

  const codePoints = Array.from(normalized);
  if (codePoints.length > maxLength) {
    return {
      untrusted: true,
      value: codePoints.slice(0, maxLength).join(''),
      truncated: true,
    };
  }

  return {
    untrusted: true,
    value: normalized,
    truncated: false,
  };
}

export function wrapUntrustedData<T>(data: T, truncated = false): UntrustedEnvelope<T> {
  return {
    untrusted: true,
    data,
    truncated,
  };
}

export function sanitizeUntrustedInboundFields(raw: RawInboundFields): UntrustedInboundFields {
  let anyTruncated = false;
  const result: UntrustedInboundFields = {
    untrusted: true,
    truncated: false,
  };

  const singleFields = [
    'text',
    'caption',
    'pushName',
    'groupSubject',
    'groupDescription',
    'fileName',
    'quotedMessage',
    'vcard',
    'locationName',
    'reaction',
  ] as const;

  for (const field of singleFields) {
    const value = raw[field];
    if (typeof value === 'string') {
      const sanitized = sanitizeUntrustedText(value, field);
      result[field] = sanitized;
      if (sanitized.truncated) {
        anyTruncated = true;
      }
    }
  }

  if (raw.pollOptions !== undefined && raw.pollOptions !== null) {
    if (raw.pollOptions.length > MAX_POLL_OPTIONS_COUNT) {
      anyTruncated = true;
    }
    const cappedOptions = raw.pollOptions.slice(0, MAX_POLL_OPTIONS_COUNT).map((opt) => {
      const sanitized = sanitizeUntrustedText(opt, 'pollOptions');
      if (sanitized.truncated) {
        anyTruncated = true;
      }
      return sanitized;
    });
    result.pollOptions = cappedOptions;
  }

  result.truncated = anyTruncated;
  return result;
}
