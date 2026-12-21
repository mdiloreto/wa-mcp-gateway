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

function stripAsciiControls(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += input[i] ?? '';
    }
  }
  return out;
}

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

export const MENU_KINDS = ['buttons', 'list', 'native_flow'] as const;
export const MenuKindSchema = z.enum(MENU_KINDS);
export type MenuKind = z.infer<typeof MenuKindSchema>;

export const MAX_MENU_OPTIONS_COUNT = 50;
export const MAX_MENU_OPTION_ID_LENGTH = 256;
export const MAX_MENU_OPTION_LABEL_LENGTH = 256;
export const MAX_MENU_OPTION_DESCRIPTION_LENGTH = 512;
export const MAX_MENU_EXPIRES_AT_HINT_LENGTH = 64;

export const UntrustedTextSchema = z.strictObject({
  untrusted: z.literal(true),
  value: z.string(),
  truncated: z.boolean(),
});

export type UntrustedText = z.infer<typeof UntrustedTextSchema>;

export const UntrustedMenuOptionSchema = z.strictObject({
  id: z.string().min(1).max(MAX_MENU_OPTION_ID_LENGTH),
  label: UntrustedTextSchema,
  description: UntrustedTextSchema.optional(),
});

export type UntrustedMenuOption = z.infer<typeof UntrustedMenuOptionSchema>;

export const UntrustedMenuOptionsSchema = z.strictObject({
  untrusted: z.literal(true),
  menuKind: MenuKindSchema,
  options: z.array(UntrustedMenuOptionSchema).min(1).max(MAX_MENU_OPTIONS_COUNT),
  expiresAtHint: z.string().min(1).max(MAX_MENU_EXPIRES_AT_HINT_LENGTH).optional(),
  truncated: z.boolean(),
});

export type UntrustedMenuOptions = z.infer<typeof UntrustedMenuOptionsSchema>;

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
  directText: z.literal(true).optional(),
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

/**
 * Characters a reader cannot see: a superset of HIDDEN_CONTROL_REGEX. Tabs and line breaks are
 * ordinary in messages, and emoji and text presentation selectors are ordinary only after an emoji
 * (see STRAY_SELECTOR_REGEX), so those are left out.
 */
const INVISIBLE_CHARACTER_REGEX =
  /(?![\uFE0E\uFE0F])[\p{Default_Ignorable_Code_Point}\p{Cf}]|(?![\t\n\r])\p{Cc}|\u2800/u;

/** A presentation selector that follows neither an emoji nor a keycap base. */
const STRAY_SELECTOR_REGEX = /(?<!\p{Extended_Pictographic}|[0-9#*](?=\uFE0F\u20E3))[\uFE0E\uFE0F]/u;

/**
 * True when `input` carries characters a reader cannot see. Invisible characters are checked before
 * and after NFKC normalization; stray selectors only on the raw text, because NFKC turns some
 * emoji into plain letters and would leave their selector looking stray.
 */
export function hasHiddenCharacters(input: string): boolean {
  return (
    STRAY_SELECTOR_REGEX.test(input) ||
    INVISIBLE_CHARACTER_REGEX.test(input) ||
    INVISIBLE_CHARACTER_REGEX.test(input.normalize('NFKC'))
  );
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

export interface RawMenuOptionInput {
  readonly id: string;
  readonly label: string | UntrustedText;
  readonly description?: string | UntrustedText | null;
}

export interface RawMenuOptionsInput {
  readonly menuKind: MenuKind;
  readonly options: readonly RawMenuOptionInput[];
  readonly expiresAtHint?: string | null;
  readonly truncated?: boolean;
}

function sanitizeBoundedIdentifier(
  input: string,
  maxUtf16Length: number,
): { readonly value: string; readonly truncated: boolean } {
  const cleaned = stripAsciiControls(
    stripAsciiControls(input.replace(HIDDEN_CONTROL_REGEX, ''))
      .normalize('NFKC')
      .replace(HIDDEN_CONTROL_REGEX, ''),
  ).trim();

  if (cleaned.length <= maxUtf16Length) {
    return { value: cleaned, truncated: false };
  }

  // Truncate on Unicode code-point boundaries so surrogate pairs are never split
  // while guaranteeing UTF-16 length stays within Zod `.max(maxUtf16Length)`.
  let out = '';
  for (const cp of cleaned) {
    if (out.length + cp.length > maxUtf16Length) {
      break;
    }
    out += cp;
  }
  return { value: out, truncated: true };
}

function sanitizeMenuTextValue(
  input: string | UntrustedText,
  maxLength: number,
): UntrustedText {
  if (typeof input === 'string') {
    return sanitizeUntrustedText(input, maxLength);
  }
  const resanitized = sanitizeUntrustedText(input.value, maxLength);
  return {
    untrusted: true,
    value: resanitized.value,
    truncated: resanitized.truncated || input.truncated,
  };
}

export function sanitizeMenuOptions(
  raw: RawMenuOptionsInput,
): UntrustedMenuOptions | undefined {
  const parsedKind = MenuKindSchema.safeParse(raw.menuKind);
  if (!parsedKind.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid menuKind: expected 'buttons', 'list', or 'native_flow'`,
      { field: 'menuKind' },
    );
  }

  let anyTruncated = raw.truncated === true;
  const sanitizedOptions: UntrustedMenuOption[] = [];

  for (const option of raw.options) {
    const cleanId = sanitizeBoundedIdentifier(option.id, MAX_MENU_OPTION_ID_LENGTH);
    if (cleanId.value.length === 0) {
      continue;
    }
    if (sanitizedOptions.length >= MAX_MENU_OPTIONS_COUNT) {
      anyTruncated = true;
      break;
    }

    if (cleanId.truncated) {
      anyTruncated = true;
    }

    const label = sanitizeMenuTextValue(option.label, MAX_MENU_OPTION_LABEL_LENGTH);
    if (label.truncated) {
      anyTruncated = true;
    }

    const sanitizedOption: UntrustedMenuOption = {
      id: cleanId.value,
      label,
    };

    if (option.description !== undefined && option.description !== null) {
      const description = sanitizeMenuTextValue(
        option.description,
        MAX_MENU_OPTION_DESCRIPTION_LENGTH,
      );
      if (description.truncated) {
        anyTruncated = true;
      }
      sanitizedOption.description = description;
    }

    sanitizedOptions.push(sanitizedOption);
  }

  if (sanitizedOptions.length === 0) {
    return undefined;
  }

  const output: UntrustedMenuOptions = {
    untrusted: true,
    menuKind: parsedKind.data,
    options: sanitizedOptions,
    truncated: anyTruncated,
  };

  if (typeof raw.expiresAtHint === 'string') {
    const cleanHint = sanitizeBoundedIdentifier(
      raw.expiresAtHint,
      MAX_MENU_EXPIRES_AT_HINT_LENGTH,
    );
    if (cleanHint.value.length > 0) {
      output.expiresAtHint = cleanHint.value;
      if (cleanHint.truncated) {
        output.truncated = true;
      }
    }
  }

  return output;
}
