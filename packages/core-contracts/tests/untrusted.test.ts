import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  UNTRUSTED_FIELD_LIMITS,
  UNTRUSTED_FIELD_NAMES,
  UntrustedInboundFieldsSchema,
  createUntrustedEnvelopeSchema,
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
});
