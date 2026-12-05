import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  AgentAliasSchema,
  AgentMessageSchema,
  AliasSchema,
  E164Schema,
  GATEWAY_V1_1_CAPABILITIES,
  GatewayError,
  MANDATE_EXPIRING_SOON_DAYS,
  MANDATE_LOW_BUDGET_RATIO,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_MANDATE_TTL_DAYS,
  MAX_MESSAGE_FILTER_ALIAS_IDS,
  MCP_TOOL_INPUT_SCHEMAS,
  MCP_TOOL_NAMES,
  MCP_TOOL_OUTPUT_SCHEMAS,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  MandateRateLimitSchema,
  MandateSchema,
  QUOTED_MESSAGE_ID_REGEX,
  TOKEN_SCOPES,
  TOKEN_SCOPE_TOOL_MAP,
  TOOL_REQUIRED_SCOPE_MAP,
  TokenIntrospectResponseSchema,
  WaAccountsListOutputSchema,
  WaMenuReplyOutputSchema,
  WaMessagesListInputSchema,
  WaMessagesListOutputSchema,
  WaMessagesWaitInputSchema,
  WaMessagesWaitOutputSchema,
  WaSendMediaOutputSchema,
  WaSendTextInputSchema,
  WaSendTextOutputSchema,
  canonicalJson,
  canonicalSha256Hex,
  computeMandateExpiringSoon,
  computeMandateLowBudget,
  getJidKind,
  hasScopeForTool,
  isSelfChatJid,
  isTaintingScopeSet,
  normalizeE164Digits,
  normalizeJid,
  resolveRequestedAliasFilter,
  sanitizeUntrustedInboundFields,
} from '../src/index.js';

describe('pure strict Zod v4 schemas, JSON Schema export, and E.164/JID helpers', () => {
  it('exports all 12 MCP tool input and output schemas to JSON Schema with additionalProperties: false', () => {
    expect(MCP_TOOL_NAMES).toHaveLength(12);
    expect(Object.keys(MCP_TOOL_INPUT_SCHEMAS)).toHaveLength(12);
    expect(Object.keys(MCP_TOOL_OUTPUT_SCHEMAS)).toHaveLength(12);

    for (const toolName of MCP_TOOL_NAMES) {
      const inputJsonSchema = z.toJSONSchema(MCP_TOOL_INPUT_SCHEMAS[toolName]) as Record<
        string,
        unknown
      >;
      expect(inputJsonSchema.type).toBe('object');
      expect(inputJsonSchema.additionalProperties).toBe(false);

      const outputJsonSchema = z.toJSONSchema(MCP_TOOL_OUTPUT_SCHEMAS[toolName]) as Record<
        string,
        unknown
      >;
      expect(outputJsonSchema.type).toBe('object');
      expect(outputJsonSchema.additionalProperties).toBe(false);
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

  it('defines V1.1 constants, capability flags, and quoted message ID regex', () => {
    expect(GATEWAY_V1_1_CAPABILITIES).toEqual([
      'read_alias_scoping',
      'participant_alias_id',
      'message_origin',
      'quoted_message_id',
      'wait_alias_filter',
      'cursor_gap_signal',
      'rolling_rate_mandates',
      'account_alias_idempotency',
    ]);
    expect(MAX_MANDATE_TTL_DAYS).toBe(90);
    expect(MIN_MANDATE_RATE_PERIOD_SECONDS).toBe(60);
    expect(MAX_MANDATE_RATE_PERIOD_SECONDS).toBe(7_776_000);
    expect(MAX_MANDATE_RATE_COUNT).toBe(10_000);
    expect(MANDATE_EXPIRING_SOON_DAYS).toBe(7);
    expect(MANDATE_LOW_BUDGET_RATIO).toBe(0.1);
    expect(MAX_MESSAGE_FILTER_ALIAS_IDS).toBe(64);

    expect(QUOTED_MESSAGE_ID_REGEX.test('3EB0AABBCC')).toBe(true);
    expect(QUOTED_MESSAGE_ID_REGEX.test('a_b-c123')).toBe(true);
    expect(QUOTED_MESSAGE_ID_REGEX.test('A'.repeat(64))).toBe(true);
    expect(QUOTED_MESSAGE_ID_REGEX.test('short7')).toBe(false);
    expect(QUOTED_MESSAGE_ID_REGEX.test('A'.repeat(65))).toBe(false);
    expect(QUOTED_MESSAGE_ID_REGEX.test('invalid space1')).toBe(false);
    expect(QUOTED_MESSAGE_ID_REGEX.test('bad/char123')).toBe(false);
  });

  it('enforces MandateRateLimitSchema bounds and MandateSchema lifecycle fields', () => {
    expect(MandateRateLimitSchema.parse({ count: 1, periodSeconds: 60 })).toEqual({
      count: 1,
      periodSeconds: 60,
    });
    expect(MandateRateLimitSchema.parse({ count: 10_000, periodSeconds: 7_776_000 })).toEqual({
      count: 10_000,
      periodSeconds: 7_776_000,
    });

    expect(MandateRateLimitSchema.safeParse({ count: 0, periodSeconds: 60 }).success).toBe(false);
    expect(MandateRateLimitSchema.safeParse({ count: 10_001, periodSeconds: 60 }).success).toBe(
      false,
    );
    expect(MandateRateLimitSchema.safeParse({ count: 1, periodSeconds: 59 }).success).toBe(false);
    expect(MandateRateLimitSchema.safeParse({ count: 1, periodSeconds: 7_776_001 }).success).toBe(
      false,
    );
    expect(
      MandateRateLimitSchema.safeParse({ count: 1, periodSeconds: 60, extra: true }).success,
    ).toBe(false);

    const enrichedMandate = {
      id: 'mnd-2',
      version: 2,
      previousMandateId: 'mnd-1',
      accountId: 'personal',
      tokenIds: ['tok-1'],
      aliasIds: ['als-1'],
      actions: ['send:text'],
      budgetTotal: 100,
      budgetRemaining: 10,
      expiresAt: '2026-12-10T00:00:00.000Z',
      revokedAt: null,
      approvalMode: 'auto',
      rateLimit: { count: 5, periodSeconds: 3600 },
      rateUsedInWindow: 2,
      expiringSoon: true,
      lowBudget: true,
      createdAt: '2026-12-01T00:00:00.000Z',
    };
    expect(MandateSchema.parse(enrichedMandate)).toEqual(enrichedMandate);

    const nullRateMandate = {
      ...enrichedMandate,
      rateLimit: null,
      rateUsedInWindow: null,
      expiringSoon: false,
      lowBudget: false,
    };
    expect(MandateSchema.parse(nullRateMandate)).toEqual(nullRateMandate);

    expect(
      MandateSchema.safeParse({
        ...enrichedMandate,
        rateLimit: { count: 5, periodSeconds: 30 },
      }).success,
    ).toBe(false);
  });

  it('computes edge-safe mandate lifecycle indicators (expiringSoon and lowBudget)', () => {
    const nowMs = Date.parse('2026-12-04T12:00:00.000Z');
    const dayMs = 86_400_000;

    // Already expired -> false
    expect(
      computeMandateExpiringSoon(
        { expiresAt: new Date(nowMs - 1000).toISOString(), revokedAt: null },
        nowMs,
      ),
    ).toBe(false);
    // Expiring at exact now -> false
    expect(
      computeMandateExpiringSoon(
        { expiresAt: new Date(nowMs).toISOString(), revokedAt: null },
        nowMs,
      ),
    ).toBe(false);
    // Revoked even if within 7 days -> false
    expect(
      computeMandateExpiringSoon(
        {
          expiresAt: new Date(nowMs + 2 * dayMs).toISOString(),
          revokedAt: new Date(nowMs - 1000).toISOString(),
        },
        nowMs,
      ),
    ).toBe(false);
    // Exactly 7 days remaining -> true
    expect(
      computeMandateExpiringSoon(
        { expiresAt: new Date(nowMs + 7 * dayMs).toISOString(), revokedAt: null },
        nowMs,
      ),
    ).toBe(true);
    // 7 days + 1ms remaining -> false
    expect(
      computeMandateExpiringSoon(
        { expiresAt: new Date(nowMs + 7 * dayMs + 1).toISOString(), revokedAt: null },
        nowMs,
      ),
    ).toBe(false);
    // Invalid date -> false
    expect(
      computeMandateExpiringSoon({ expiresAt: 'not-a-date', revokedAt: null }, nowMs),
    ).toBe(false);

    // lowBudget edge cases
    expect(computeMandateLowBudget({ budgetTotal: null, budgetRemaining: 0 })).toBe(false);
    expect(computeMandateLowBudget({ budgetTotal: 100, budgetRemaining: 10 })).toBe(true);
    expect(computeMandateLowBudget({ budgetTotal: 100, budgetRemaining: 11 })).toBe(false);
    expect(computeMandateLowBudget({ budgetTotal: 5, budgetRemaining: 1 })).toBe(true);
    expect(computeMandateLowBudget({ budgetTotal: 5, budgetRemaining: 2 })).toBe(false);
    expect(computeMandateLowBudget({ budgetTotal: 0, budgetRemaining: 0 })).toBe(true);
  });

  it('rejects empty readAliasIds/identityAliasIds arrays while allowing null or non-empty arrays', () => {
    const baseIntrospect = {
      active: true,
      tokenId: 'tok_1',
      accountIds: ['acct_1'],
      scopes: ['read'],
      tainted: true,
      expiresAt: null,
      principalId: 'tok_1',
    };

    expect(
      TokenIntrospectResponseSchema.parse({
        ...baseIntrospect,
        readAliasIds: ['als_group1'],
        identityAliasIds: ['als_user1'],
      }),
    ).toEqual({
      ...baseIntrospect,
      readAliasIds: ['als_group1'],
      identityAliasIds: ['als_user1'],
    });
    expect(
      TokenIntrospectResponseSchema.parse({
        ...baseIntrospect,
        readAliasIds: null,
        identityAliasIds: null,
      }),
    ).toEqual({
      ...baseIntrospect,
      readAliasIds: null,
      identityAliasIds: null,
    });
    expect(
      TokenIntrospectResponseSchema.safeParse({ ...baseIntrospect, readAliasIds: [] }).success,
    ).toBe(false);
    expect(
      TokenIntrospectResponseSchema.safeParse({ ...baseIntrospect, identityAliasIds: [] }).success,
    ).toBe(false);

    const baseAccounts = {
      accounts: [
        {
          id: 'acct_1',
          displayName: 'Personal',
          status: 'connected',
          policyProfiles: ['mandate-scoped'],
          linkedAt: '2026-12-01T00:00:00.000Z',
        },
      ],
      gatewayCapabilities: [...GATEWAY_V1_1_CAPABILITIES],
      readAliasIds: ['als_group1'],
      identityAliasIds: ['als_user1'],
    };
    expect(WaAccountsListOutputSchema.parse(baseAccounts)).toEqual(baseAccounts);
    expect(
      WaAccountsListOutputSchema.parse({
        ...baseAccounts,
        gatewayCapabilities: [],
        readAliasIds: null,
        identityAliasIds: null,
      }),
    ).toMatchObject({
      gatewayCapabilities: [],
      readAliasIds: null,
      identityAliasIds: null,
    });
    expect(
      WaAccountsListOutputSchema.safeParse({ ...baseAccounts, readAliasIds: [] }).success,
    ).toBe(false);
    expect(
      WaAccountsListOutputSchema.safeParse({ ...baseAccounts, identityAliasIds: [] }).success,
    ).toBe(false);
  });

  it('supports AliasSchema.altJids while keeping AgentAliasSchema and AgentMessageSchema free of raw JIDs', () => {
    const ownerAlias = {
      id: 'als_1',
      accountId: 'acct_1',
      alias: 'alice',
      type: 'dm',
      displayName: 'Alice',
      jid: '15551234567@s.whatsapp.net',
      altJids: ['987654321@lid'],
      allowlisted: true,
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:00:00.000Z',
    };
    expect(AliasSchema.parse(ownerAlias)).toEqual(ownerAlias);

    const agentAlias = {
      id: 'als_1',
      accountId: 'acct_1',
      alias: 'alice',
      type: 'dm',
      displayName: 'Alice',
      allowlisted: true,
    };
    expect(AgentAliasSchema.parse(agentAlias)).toEqual(agentAlias);
    expect(AgentAliasSchema.safeParse({ ...agentAlias, altJids: ['987654321@lid'] }).success).toBe(
      false,
    );
    expect(
      AgentAliasSchema.safeParse({ ...agentAlias, jid: '15551234567@s.whatsapp.net' }).success,
    ).toBe(false);

    const groupMsg = {
      messageId: '3EB011223344',
      accountId: 'acct_1',
      aliasId: 'als_group1',
      direction: 'inbound',
      origin: 'device',
      participantAliasId: 'als_member1',
      quotedMessageId: '3EB0AABBCC',
      timestamp: '2026-12-04T12:00:00.000Z',
      cursor: 'cur_1',
      untrusted: true,
      fields: sanitizeUntrustedInboundFields({ text: 'hi group' }),
    };
    expect(AgentMessageSchema.parse(groupMsg)).toEqual(groupMsg);
    expect(
      AgentMessageSchema.safeParse({ ...groupMsg, origin: 'gateway' }).success,
    ).toBe(true);
    expect(
      AgentMessageSchema.safeParse({ ...groupMsg, origin: 'unknown' }).success,
    ).toBe(false);
    expect(
      AgentMessageSchema.safeParse({
        ...groupMsg,
        participantJid: '15551234567@s.whatsapp.net',
      }).success,
    ).toBe(false);
    expect(
      AgentMessageSchema.safeParse({
        ...groupMsg,
        remoteJid: '120363012345678901@g.us',
      }).success,
    ).toBe(false);
  });

  it('validates multi-alias filters, mutual exclusivity helper, cursorExpired, and optional send messageId', () => {
    expect(
      WaMessagesListInputSchema.parse({
        accountId: 'acct_1',
        aliasIds: ['als_1', 'als_2'],
      }),
    ).toEqual({
      accountId: 'acct_1',
      aliasIds: ['als_1', 'als_2'],
    });
    expect(
      WaMessagesWaitInputSchema.parse({
        accountId: 'acct_1',
        aliasIds: ['als_1'],
        timeoutSeconds: 10,
      }),
    ).toEqual({
      accountId: 'acct_1',
      aliasIds: ['als_1'],
      timeoutSeconds: 10,
    });
    expect(
      WaMessagesListInputSchema.safeParse({ accountId: 'acct_1', aliasIds: [] }).success,
    ).toBe(false);
    expect(
      WaMessagesWaitInputSchema.safeParse({
        accountId: 'acct_1',
        aliasIds: Array.from({ length: 65 }, (_, i) => `als_${i}`),
      }).success,
    ).toBe(false);

    // resolveRequestedAliasFilter helper
    expect(resolveRequestedAliasFilter({})).toBeUndefined();
    expect(resolveRequestedAliasFilter({ aliasId: 'als_1' })).toEqual(['als_1']);
    expect(resolveRequestedAliasFilter({ aliasIds: ['als_1', 'als_2', 'als_1'] })).toEqual([
      'als_1',
      'als_2',
    ]);
    expect(() =>
      resolveRequestedAliasFilter({ aliasId: 'als_1', aliasIds: ['als_2'] }),
    ).toThrow(GatewayError);
    try {
      resolveRequestedAliasFilter({ aliasId: 'als_1', aliasIds: ['als_2'] });
    } catch (err) {
      expect((err as GatewayError).code).toBe('ERR_VALIDATION');
    }
    expect(() => resolveRequestedAliasFilter({ aliasIds: [] })).toThrow(GatewayError);

    // cursorExpired on list and wait outputs
    expect(
      WaMessagesListOutputSchema.parse({
        accountId: 'acct_1',
        messages: [],
        nextCursor: 'cur_50',
        cursorExpired: true,
      }),
    ).toEqual({
      accountId: 'acct_1',
      messages: [],
      nextCursor: 'cur_50',
      cursorExpired: true,
    });
    expect(
      WaMessagesWaitOutputSchema.parse({
        accountId: 'acct_1',
        messages: [],
        cursor: 'cur_50',
        timedOut: false,
        cursorExpired: true,
      }),
    ).toEqual({
      accountId: 'acct_1',
      messages: [],
      cursor: 'cur_50',
      timedOut: false,
      cursorExpired: true,
    });
    expect(
      WaMessagesListOutputSchema.safeParse({
        accountId: 'acct_1',
        messages: [],
        nextCursor: null,
      }).success,
    ).toBe(false);
    expect(
      WaMessagesWaitOutputSchema.safeParse({
        accountId: 'acct_1',
        messages: [],
        cursor: null,
        timedOut: true,
      }).success,
    ).toBe(false);

    // Optional messageId on send outputs
    for (const schema of [
      WaSendTextOutputSchema,
      WaSendMediaOutputSchema,
      WaMenuReplyOutputSchema,
    ]) {
      expect(
        schema.parse({
          outboxId: 'out_1',
          status: 'dispatched',
          messageId: '3EB012345678',
          replayed: false,
        }),
      ).toEqual({
        outboxId: 'out_1',
        status: 'dispatched',
        messageId: '3EB012345678',
        replayed: false,
      });
      expect(
        schema.parse({
          outboxId: 'out_1',
          status: 'pending_approval',
          approvalReason: 'default_policy',
          replayed: false,
        }),
      ).toEqual({
        outboxId: 'out_1',
        status: 'pending_approval',
        approvalReason: 'default_policy',
        replayed: false,
      });
    }
  });
});
