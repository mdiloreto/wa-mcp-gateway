import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  E164Schema,
  GatewayError,
  MCP_TOOL_INPUT_SCHEMAS,
  MCP_TOOL_NAMES,
  MCP_TOOL_OUTPUT_SCHEMAS,
  MandateSchema,
  TOKEN_SCOPES,
  TOKEN_SCOPE_TOOL_MAP,
  TOOL_REQUIRED_SCOPE_MAP,
  WaMessagesWaitInputSchema,
  WaSendTextInputSchema,
  canonicalJson,
  canonicalSha256Hex,
  getJidKind,
  hasScopeForTool,
  isSelfChatJid,
  isTaintingScopeSet,
  normalizeE164Digits,
  normalizeJid,
} from '../src/index.js';

describe('pure strict Zod v4 schemas, JSON Schema export, and E.164/JID helpers', () => {
  it('exports all 12 MCP tool input schemas to JSON Schema with additionalProperties: false', () => {
    expect(MCP_TOOL_NAMES).toHaveLength(12);
    expect(Object.keys(MCP_TOOL_INPUT_SCHEMAS)).toHaveLength(12);
    expect(Object.keys(MCP_TOOL_OUTPUT_SCHEMAS)).toHaveLength(12);

    for (const toolName of MCP_TOOL_NAMES) {
      const schema = MCP_TOOL_INPUT_SCHEMAS[toolName];
      const jsonSchema = z.toJSONSchema(schema) as Record<string, unknown>;
      expect(jsonSchema.type).toBe('object');
      expect(jsonSchema.additionalProperties).toBe(false);
    }
  });

  it('rejects undeclared extra properties like rawJid instead of stripping them', () => {
    const res = WaSendTextInputSchema.safeParse({
      accountId: 'personal',
      aliasId: 'alice',
      text: 'Hello',
      idempotencyKey: 'idem-1',
      rawJid: '15551234567@s.whatsapp.net',
    });
    expect(res.success).toBe(false);

    const waitOverflow = WaMessagesWaitInputSchema.safeParse({
      accountId: 'personal',
      timeoutSeconds: 60,
    });
    expect(waitOverflow.success).toBe(false);

    const waitValid = WaMessagesWaitInputSchema.safeParse({
      accountId: 'personal',
      timeoutSeconds: 45,
      limit: 100,
    });
    expect(waitValid.success).toBe(true);
  });

  it('normalizes E.164 phone numbers and rejects invalid lengths or formats', () => {
    expect(E164Schema.parse('+15551234567')).toBe('+15551234567');
    expect(normalizeE164Digits('+15551234567')).toBe('15551234567');
    expect(normalizeE164Digits('15551234567')).toBe('15551234567');
    expect(normalizeE164Digits('+1234567')).toBe('1234567'); // 7 digits min
    expect(normalizeE164Digits('+123456789012345')).toBe('123456789012345'); // 15 digits max

    const invalidInputs = [
      '+123456', // 6 digits
      '1234567890123456', // 16 digits
      '+0123456789', // leading zero
      '++15551234567',
      '+1-555-123-4567',
      'abc1234567',
      '',
    ];

    for (const invalid of invalidInputs) {
      expect(E164Schema.safeParse(invalid).success).toBe(false);
      expect(() => normalizeE164Digits(invalid)).toThrow(GatewayError);
      try {
        normalizeE164Digits(invalid);
      } catch (err) {
        expect((err as GatewayError).code).toBe('ERR_VALIDATION');
      }
    }
  });

  it('normalizes PN, LID, and group JIDs while stripping :N device suffixes', () => {
    expect(normalizeJid('15551234567:12@s.whatsapp.net')).toBe('15551234567@s.whatsapp.net');
    expect(normalizeJid('987654321:4@LID')).toBe('987654321@lid');
    expect(normalizeJid('120363012345678901@g.us')).toBe('120363012345678901@g.us');

    expect(getJidKind('15551234567:1@s.whatsapp.net')).toBe('pn');
    expect(getJidKind('987654321:4@lid')).toBe('lid');
    expect(getJidKind('120363012345678901@g.us')).toBe('group');

    const selfIdentities = {
      pnJid: '15551234567:0@s.whatsapp.net',
      lidJid: '987654321:1@lid',
    };
    expect(isSelfChatJid('15551234567:12@s.whatsapp.net', selfIdentities)).toBe(true);
    expect(isSelfChatJid('987654321:4@lid', selfIdentities)).toBe(true);
    expect(isSelfChatJid('15559999999@s.whatsapp.net', selfIdentities)).toBe(false);

    expect(() => normalizeJid('not-a-jid')).toThrow(GatewayError);
    expect(() => normalizeJid('15551234567:abc@s.whatsapp.net')).toThrow(GatewayError);
  });

  it('maps every TokenScope deterministically across all 12 MCP tools', () => {
    expect(TOKEN_SCOPES).toHaveLength(8);
    const mappedTools = Object.values(TOKEN_SCOPE_TOOL_MAP).flat();
    expect(mappedTools).toHaveLength(12);
    expect(new Set(mappedTools)).toEqual(new Set(MCP_TOOL_NAMES));

    expect(TOKEN_SCOPE_TOOL_MAP.read).toEqual([
      'wa_accounts_list',
      'wa_aliases_list',
      'wa_messages_list',
      'wa_messages_wait',
      'wa_outbox_status',
    ]);
    expect(TOKEN_SCOPE_TOOL_MAP['mandates:read']).toEqual(['wa_mandates_list']);
    expect(TOKEN_SCOPE_TOOL_MAP['send:text']).toEqual(['wa_send_text']);
    expect(TOKEN_SCOPE_TOOL_MAP['send:media']).toEqual(['wa_send_media']);
    expect(TOKEN_SCOPE_TOOL_MAP['send:menu']).toEqual(['wa_menu_reply']);
    expect(TOKEN_SCOPE_TOOL_MAP['media:stage']).toEqual(['wa_media_stage']);
    expect(TOKEN_SCOPE_TOOL_MAP['media:download']).toEqual(['wa_media_download']);
    expect(TOKEN_SCOPE_TOOL_MAP['outbox:cancel']).toEqual(['wa_outbox_cancel']);

    for (const tool of MCP_TOOL_NAMES) {
      const requiredScope = TOOL_REQUIRED_SCOPE_MAP[tool];
      expect(hasScopeForTool([requiredScope], tool)).toBe(true);
      expect(hasScopeForTool([], tool)).toBe(false);
    }

    expect(isTaintingScopeSet(['read'])).toBe(true);
    expect(isTaintingScopeSet(['media:download'])).toBe(true);
    expect(isTaintingScopeSet(['send:text', 'media:stage'])).toBe(false);
  });

  it('validates MandateSchema strictly', () => {
    const mandate = {
      id: 'mnd-1',
      version: 1,
      previousMandateId: null,
      accountId: 'personal',
      tokenIds: ['tok-1'],
      aliasIds: ['alias-alice'],
      actions: ['send:text'],
      budgetTotal: 10,
      budgetRemaining: 10,
      expiresAt: '2026-12-31T00:00:00.000Z',
      revokedAt: null,
      approvalMode: 'required',
      createdAt: '2026-12-01T00:00:00.000Z',
    };

    expect(MandateSchema.parse(mandate)).toEqual(mandate);
    expect(MandateSchema.safeParse({ ...mandate, extra: 1 }).success).toBe(false);
  });

  it('serializes RFC 8785 canonical JSON deterministically', () => {
    const a = { z: 1, a: { d: true, b: -0, c: undefined }, m: [3, 1, 2] };
    const b = { m: [3, 1, 2], a: { b: 0, d: true }, z: 1 };

    expect(canonicalJson(a)).toBe('{"a":{"b":0,"d":true},"m":[3,1,2],"z":1}');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(canonicalSha256Hex(a)).toBe(canonicalSha256Hex(b));
    expect(canonicalSha256Hex(a)).toMatch(/^[0-9a-f]{64}$/);

    // Reject non-finite numbers and circular references
    expect(() => canonicalJson({ x: Number.NaN })).toThrow(GatewayError);
    expect(() => canonicalJson({ x: Number.POSITIVE_INFINITY })).toThrow(GatewayError);

    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(() => canonicalJson(circular)).toThrow(GatewayError);
  });
});
