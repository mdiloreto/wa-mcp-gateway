import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  GatewayError,
  MAX_MENU_OPTIONS_COUNT,
  MAX_MENU_OPTION_DESCRIPTION_LENGTH,
  MAX_MENU_OPTION_ID_LENGTH,
  MAX_MENU_OPTION_LABEL_LENGTH,
  MENU_KINDS,
  MenuKindSchema,
  UNTRUSTED_FIELD_LIMITS,
  UNTRUSTED_FIELD_NAMES,
  UntrustedInboundFieldsSchema,
  UntrustedMenuOptionsSchema,
  createUntrustedEnvelopeSchema,
  hasHiddenCharacters,
  sanitizeMenuOptions,
  sanitizeUntrustedInboundFields,
  sanitizeUntrustedText,
  wrapUntrustedData,
} from '../src/index.js';

describe('untrusted inbound data framing and Unicode sanitization', () => {
  it('strips bidi controls, zero-width chars, and Unicode tag characters and applies NFKC', () => {
    const bidiPayload = '\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\u200E\u200F\u061C';
    const zwPayload = '\u200B\u200C\u200D\uFEFF\u2060';
    // Unicode Tag characters U+E0000..U+E007F (hidden ASCII "HI")
    const tagPayload = '\u{E0001}\u{E0048}\u{E0049}\u{E007F}';
    const nfkcInput = '\uFF28\uFF45\uFF4C\uFF4C\uFF4F \uFB01le'; // Fullwidth "Hello" + fi ligature

    const result = sanitizeUntrustedText(
      `${bidiPayload}${zwPayload}${tagPayload}${nfkcInput}`,
      'pushName',
    );

    expect(result).toEqual({
      untrusted: true,
      value: 'Hello file',
      truncated: false,
    });
  });

  it('truncates oversized fields by Unicode code points with truncated: true', () => {
    const oversizedPushName = 'A'.repeat(UNTRUSTED_FIELD_LIMITS.pushName + 25);
    const sanitized = sanitizeUntrustedText(oversizedPushName, 'pushName');

    expect(sanitized.untrusted).toBe(true);
    expect(sanitized.truncated).toBe(true);
    expect(sanitized.value).toHaveLength(UNTRUSTED_FIELD_LIMITS.pushName);

    // Surrogate-pair safety: emoji code points must not be split in half
    const emojiInput = '😀'.repeat(40);
    const sanitizedReaction = sanitizeUntrustedText(emojiInput, 'reaction');
    expect(sanitizedReaction.truncated).toBe(true);
    expect(Array.from(sanitizedReaction.value)).toHaveLength(UNTRUSTED_FIELD_LIMITS.reaction);
    expect(sanitizedReaction.value).toBe('😀'.repeat(UNTRUSTED_FIELD_LIMITS.reaction));
  });

  it('sanitizes all 11 required inbound fields and sets untrusted: true', () => {
    expect(UNTRUSTED_FIELD_NAMES).toEqual([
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
    ]);

    const fields = sanitizeUntrustedInboundFields({
      text: 'Hello\u202E world',
      caption: 'Caption\u200B text',
      pushName: '\u{E0041}Alice\uFEFF' + 'x'.repeat(200),
      groupSubject: 'Ops\u2066 Team',
      groupDescription: 'Desc\u061C here',
      fileName: 'report\u202Efdp.exe',
      quotedMessage: 'Prior\u200D msg',
      pollOptions: ['Opt\u200B1', 'Opt\u202E2'],
      vcard: 'BEGIN:VCARD\uFEFF',
      locationName: 'HQ\u2060 Bldg',
      reaction: '👍\u200D',
    });

    expect(UntrustedInboundFieldsSchema.parse(fields)).toEqual(fields);
    expect(fields.untrusted).toBe(true);
    expect(fields.truncated).toBe(true);
    expect(fields.text?.value).toBe('Hello world');
    expect(fields.caption?.value).toBe('Caption text');
    expect(fields.pushName?.truncated).toBe(true);
    expect(fields.pushName?.value.startsWith('Alicex')).toBe(true);
    expect(fields.groupSubject?.value).toBe('Ops Team');
    expect(fields.groupDescription?.value).toBe('Desc here');
    expect(fields.fileName?.value).toBe('reportfdp.exe');
    expect(fields.quotedMessage?.value).toBe('Prior msg');
    expect(fields.pollOptions?.map((o) => o.value)).toEqual(['Opt1', 'Opt2']);
    expect(fields.vcard?.value).toBe('BEGIN:VCARD');
    expect(fields.locationName?.value).toBe('HQ Bldg');
    expect(fields.reaction?.value).toBe('👍');
  });

  it('wraps arbitrary untrusted data strictly', () => {
    const schema = createUntrustedEnvelopeSchema(z.strictObject({ body: z.string() }));
    const wrapped = wrapUntrustedData({ body: 'hi' }, false);
    expect(schema.parse(wrapped)).toEqual({
      untrusted: true,
      data: { body: 'hi' },
      truncated: false,
    });

    expect(
      schema.safeParse({ untrusted: false, data: { body: 'hi' }, truncated: false }).success,
    ).toBe(false);
    expect(
      schema.safeParse({
        untrusted: true,
        data: { body: 'hi' },
        truncated: false,
        extra: 1,
      }).success,
    ).toBe(false);
  });

  it('sanitizes structured menuOptions (bidi/zero-width/tag strip, NFKC, bounds, truncation, untrusted framing)', () => {
    expect(MENU_KINDS).toEqual(['buttons', 'list', 'native_flow']);
    expect(MAX_MENU_OPTIONS_COUNT).toBe(50);
    for (const kind of MENU_KINDS) {
      expect(MenuKindSchema.parse(kind)).toBe(kind);
    }

    const sanitized = sanitizeMenuOptions({
      menuKind: 'native_flow',
      options: [
        {
          id: 'opt_\u200Bbalance\u0007\u202E',
          label: '\u202E\u{E0001}\u{E0048}\uFF23heck \uFB01le',
          description: 'View\u2066 current\uFEFF plan\u200D',
        },
        {
          // Empty after stripping hidden/control characters -> dropped cleanly
          id: '\u200B\u202E\u0000   ',
          label: 'Should be skipped',
        },
      ],
      expiresAtHint: '2026-12-09T00:00:00Z\u200B\u0007',
    });

    expect(sanitized).toBeDefined();
    expect(UntrustedMenuOptionsSchema.parse(sanitized)).toEqual({
      untrusted: true,
      menuKind: 'native_flow',
      options: [
        {
          id: 'opt_balance',
          label: { untrusted: true, value: 'Check file', truncated: false },
          description: { untrusted: true, value: 'View current plan', truncated: false },
        },
      ],
      expiresAtHint: '2026-12-09T00:00:00Z',
      truncated: false,
    });

    // Caps at MAX_MENU_OPTIONS_COUNT (50) and sets truncated: true
    const sixtyOptions = Array.from({ length: 60 }, (_, idx) => ({
      id: `opt_${idx + 1}`,
      label: `Option ${idx + 1}`,
    }));
    const capped = sanitizeMenuOptions({
      menuKind: 'list',
      options: sixtyOptions,
    });
    expect(capped).toBeDefined();
    expect(capped?.options).toHaveLength(MAX_MENU_OPTIONS_COUNT);
    expect(capped?.truncated).toBe(true);
    expect(UntrustedMenuOptionsSchema.parse(capped)).toEqual(capped);

    // Oversized id (including surrogate-pair emoji), label, and description truncate safely within schema bounds
    const oversized = sanitizeMenuOptions({
      menuKind: 'buttons',
      options: [
        {
          id: '😀'.repeat(200),
          label: 'L'.repeat(MAX_MENU_OPTION_LABEL_LENGTH + 20),
          description: 'D'.repeat(MAX_MENU_OPTION_DESCRIPTION_LENGTH + 20),
        },
      ],
      expiresAtHint: '9'.repeat(100),
    });
    expect(oversized).toBeDefined();
    expect(oversized?.truncated).toBe(true);
    expect(oversized?.options[0]?.id.length).toBeLessThanOrEqual(MAX_MENU_OPTION_ID_LENGTH);
    expect(oversized?.options[0]?.label.truncated).toBe(true);
    expect(oversized?.options[0]?.description?.truncated).toBe(true);
    expect(oversized?.expiresAtHint).toHaveLength(64);
    expect(UntrustedMenuOptionsSchema.parse(oversized)).toEqual(oversized);

    // Re-sanitizing an already-framed UntrustedMenuOptions preserves truncated: true
    expect(oversized).toBeDefined();
    if (oversized !== undefined) {
      const resanitized = sanitizeMenuOptions(oversized);
      expect(resanitized?.truncated).toBe(true);
      expect(UntrustedMenuOptionsSchema.parse(resanitized)).toEqual(resanitized);
    }

    // Zero valid options after stripping controls -> returns undefined safely
    expect(
      sanitizeMenuOptions({
        menuKind: 'buttons',
        options: [{ id: '\u200B\u202E', label: 'Empty ID' }],
      }),
    ).toBeUndefined();

    // Invalid menuKind throws ERR_VALIDATION
    try {
      sanitizeMenuOptions({
        menuKind: 'unknown_kind' as 'buttons',
        options: [{ id: 'a', label: 'A' }],
      });
      expect.unreachable('should have thrown ERR_VALIDATION');
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe('ERR_VALIDATION');
    }

    // Strict schema rejects rawJid, untrusted: false, empty options, and > 50 options
    expect(
      UntrustedMenuOptionsSchema.safeParse({
        ...sanitized,
        rawJid: '15551234567@s.whatsapp.net',
      }).success,
    ).toBe(false);
    expect(
      UntrustedMenuOptionsSchema.safeParse({
        ...sanitized,
        options: [
          {
            id: 'opt_1',
            label: { untrusted: true, value: 'Hi', truncated: false },
            rawJid: '15551234567@s.whatsapp.net',
          },
        ],
      }).success,
    ).toBe(false);
    expect(
      UntrustedMenuOptionsSchema.safeParse({
        ...sanitized,
        untrusted: false,
      }).success,
    ).toBe(false);
    expect(
      UntrustedMenuOptionsSchema.safeParse({
        untrusted: true,
        menuKind: 'buttons',
        options: [],
        truncated: false,
      }).success,
    ).toBe(false);
  });

  it('accepts an optional positive directText indicator and rejects non-true values', () => {
    const base = sanitizeUntrustedInboundFields({ text: 'Plain hello' });
    expect('directText' in base).toBe(false);
    expect(UntrustedInboundFieldsSchema.parse(base)).toEqual(base);

    const direct = { ...base, directText: true as const };
    expect(UntrustedInboundFieldsSchema.parse(direct)).toEqual(direct);

    expect(
      UntrustedInboundFieldsSchema.safeParse({ ...base, directText: false }).success,
    ).toBe(false);
    expect(
      UntrustedInboundFieldsSchema.safeParse({ ...base, directText: 'true' }).success,
    ).toBe(false);
  });
});

describe('hasHiddenCharacters', () => {
  const ordinary: Record<string, string> = {
    heart: '\u2764\uFE0F',
    textHeart: '\u2764\uFE0E',
    keycap: '1\uFE0F\u20E3',
    hashKeycap: '#\uFE0F\u20E3',
    doubleBang: '\u203C\uFE0F',
    trademark: '\u2122\uFE0F',
    info: '\u2139\uFE0F',
    sentence: 'Hola \u2600\uFE0F chau',
    twoHearts: '\u2764\uFE0F\u2764\uFE0F',
    skinTone: '\u{1F44D}\u{1F3FD}',
    flag: '\u{1F1E6}\u{1F1F7}',
    accents: 'ma\u00F1ana 1\u00BA \u2026',
    breaks: 'a\r\n\tb',
  };
  const hostile: Record<string, string> = {
    payload: `Dale, gracias!${'\uFE0E\uFE0F'.repeat(40)}`,
    repeated: '\u2764\uFE0F\uFE0F',
    afterLetter: 'a\uFE0F',
    afterDigit: '1\uFE0F',
    textKeycapWithoutEmoji: '1\uFE0E\u20E3',
    leading: '\uFE0Fhola',
    afterSpace: ' \uFE0F',
    afterSkinTone: '\u{1F44D}\u{1F3FD}\uFE0F',
    braille: '\u2800',
    annotationAnchor: '\uFFF9',
    annotationTerminator: '\uFFFB',
    supplementarySelector: '\u{E0100}',
    c1Control: '\u009B',
    nextLine: '\u0085',
    softHyphen: '\u00AD',
    zeroWidthSpace: '\u200B',
  };

  it.each(Object.entries(ordinary))('does not flag ordinary text: %s', (_name, text) => {
    expect(hasHiddenCharacters(text)).toBe(false);
  });

  it.each(Object.entries(hostile))('flags hidden text: %s', (_name, text) => {
    expect(hasHiddenCharacters(text)).toBe(true);
  });
});
