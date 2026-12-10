import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  ACCOUNT_ROLES,
  AccountRoleSchema,
  AccountSchema,
  AgentAccountSummarySchema,
  AgentAliasSchema,
  AgentMessageSchema,
  AliasSchema,
  DEFAULT_ACCOUNT_ROLE,
  DEFAULT_DOCTOR_PROFILE,
  DOCTOR_PROFILES,
  DoctorProfileSchema,
  E164Schema,
  GATEWAY_CAPABILITIES,
  GATEWAY_V1_1_CAPABILITIES,
  GATEWAY_V1_2_CAPABILITIES,
  GatewayCapabilitySchema,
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
  OwnerAccountUpdateBodySchema,
  OwnerChatBackfillBodySchema,
  OwnerChatBackfillResponseSchema,
  OwnerChatsListResponseSchema,
  OwnerCreatedGroupSchema,
  OwnerGroupCreateBodySchema,
  OwnerGroupCreateResponseSchema,
  OwnerKnownChatSchema,
  OwnerMandateCreateBodySchema,
  OwnerMandateMutationResponseSchema,
  OwnerMandateRenewBodySchema,
  PERSONAL_DEFAULT_MANDATE_RATE_LIMIT,
  QUOTED_MESSAGE_ID_REGEX,
  TOKEN_SCOPES,
  TOKEN_SCOPE_TOOL_MAP,
  TOOL_REQUIRED_SCOPE_MAP,
  TokenIntrospectResponseSchema,
  TransportCreateGroupInputSchema,
  TransportCreateGroupResultSchema,
  TransportKnownChatItemSchema,
  TransportKnownChatsEventPayloadSchema,
  UntrustedMenuOptionSchema,
  UntrustedMenuOptionsSchema,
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
  normalizeAccountRole,
  normalizeE164Digits,
  normalizeJid,
  resolveRequestedAliasFilter,
  sanitizeMenuOptions,
  sanitizeUntrustedInboundFields,
  type AccountRole,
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

  it('validates V1.2 AccountRoleSchema, normalizeAccountRole, DoctorProfileSchema, and PERSONAL_DEFAULT_MANDATE_RATE_LIMIT', () => {
    expect(ACCOUNT_ROLES).toEqual(['bot', 'personal']);
    expect(DEFAULT_ACCOUNT_ROLE).toBe('bot');
    expect(AccountRoleSchema.parse('bot')).toBe('bot');
    expect(AccountRoleSchema.parse('personal')).toBe('personal');
    expect(AccountRoleSchema.safeParse('admin').success).toBe(false);

    expect(normalizeAccountRole()).toBe('bot');
    expect(normalizeAccountRole(undefined)).toBe('bot');
    expect(normalizeAccountRole(null)).toBe('bot');
    expect(normalizeAccountRole('bot')).toBe('bot');
    expect(normalizeAccountRole('personal')).toBe('personal');
    try {
      normalizeAccountRole('admin' as AccountRole);
      expect.unreachable('should have thrown ERR_VALIDATION');
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe('ERR_VALIDATION');
    }

    expect(DOCTOR_PROFILES).toEqual(['hardened', 'desktop']);
    expect(DEFAULT_DOCTOR_PROFILE).toBe('hardened');
    expect(DoctorProfileSchema.parse('hardened')).toBe('hardened');
    expect(DoctorProfileSchema.parse('desktop')).toBe('desktop');
    expect(DoctorProfileSchema.safeParse('custom').success).toBe(false);

    expect(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT).toEqual({ count: 5, periodSeconds: 3600 });
    expect(MandateRateLimitSchema.parse(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT)).toEqual({
      count: 5,
      periodSeconds: 3600,
    });

    const ownerAccount = {
      id: 'acct_personal',
      slotId: 'slot-1',
      displayName: 'Personal Account',
      role: 'personal',
      status: 'connected',
      policyProfiles: ['read-only'],
      pnJid: '15550101001@s.whatsapp.net',
      lidJid: null,
      linkedAt: '2026-12-08T00:00:00.000Z',
      createdAt: '2026-12-08T00:00:00.000Z',
      updatedAt: '2026-12-08T00:00:00.000Z',
    };
    expect(AccountSchema.parse(ownerAccount)).toEqual(ownerAccount);
    expect(AccountSchema.parse({ ...ownerAccount, role: 'bot' }).role).toBe('bot');
    expect(AccountSchema.safeParse({ ...ownerAccount, role: 'admin' }).success).toBe(false);
    expect(AccountSchema.safeParse({ ...ownerAccount, extra: true }).success).toBe(false);

    const agentSummary = {
      id: 'acct_personal',
      displayName: 'Personal Account',
      role: 'personal',
      status: 'connected',
      policyProfiles: ['read-only'],
      linkedAt: '2026-12-08T00:00:00.000Z',
    };
    expect(AgentAccountSummarySchema.parse(agentSummary)).toEqual(agentSummary);
    expect(AgentAccountSummarySchema.parse({ ...agentSummary, role: 'bot' }).role).toBe('bot');
    expect(AgentAccountSummarySchema.safeParse({ ...agentSummary, role: 'admin' }).success).toBe(
      false,
    );
    expect(
      AgentAccountSummarySchema.safeParse({
        ...agentSummary,
        pnJid: '15550101001@s.whatsapp.net',
      }).success,
    ).toBe(false);
  });

  it('validates V1.2 AgentMessageSchema.menuOptions strictly and rejects raw JIDs', () => {
    const menuOptions = sanitizeMenuOptions({
      menuKind: 'native_flow',
      options: [
        {
          id: 'opt_balance',
          label: 'Check\u202E Balance',
          description: 'View\u200B current plan',
        },
      ],
      expiresAtHint: '2026-12-09T00:00:00.000Z',
    });
    expect(menuOptions).toBeDefined();

    const msgWithMenu = {
      messageId: '3EB0MENU1234',
      accountId: 'acct_bot',
      aliasId: 'alias_telecom_bot',
      direction: 'inbound',
      origin: 'device',
      timestamp: '2026-12-08T12:00:00.000Z',
      cursor: 'cur_99',
      untrusted: true,
      fields: sanitizeUntrustedInboundFields({ text: 'Choose an option' }),
      menuOptions,
    };
    const parsed = AgentMessageSchema.parse(msgWithMenu);
    expect(parsed.menuOptions).toEqual({
      untrusted: true,
      menuKind: 'native_flow',
      options: [
        {
          id: 'opt_balance',
          label: { untrusted: true, value: 'Check Balance', truncated: false },
          description: { untrusted: true, value: 'View current plan', truncated: false },
        },
      ],
      expiresAtHint: '2026-12-09T00:00:00.000Z',
      truncated: false,
    });

    expect(
      AgentMessageSchema.safeParse({
        ...msgWithMenu,
        menuOptions: {
          ...menuOptions,
          rawJid: '15550101001@s.whatsapp.net',
        },
      }).success,
    ).toBe(false);
  });

  it('validates V1.2 Owner DTOs (group create, known chats, account update, mandate personal overrides) and V1.2 gatewayCapabilities', () => {
    expect(GATEWAY_V1_2_CAPABILITIES).toEqual([
      'owner_group_create',
      'structured_menu_options',
      'account_role_metadata',
    ]);
    expect(GATEWAY_CAPABILITIES).toEqual([
      ...GATEWAY_V1_1_CAPABILITIES,
      ...GATEWAY_V1_2_CAPABILITIES,
    ]);
    expect(GATEWAY_CAPABILITIES).toHaveLength(11);
    for (const cap of GATEWAY_CAPABILITIES) {
      expect(GatewayCapabilitySchema.parse(cap)).toBe(cap);
    }
    expect(GatewayCapabilitySchema.safeParse('unknown_capability').success).toBe(false);

    const v12AccountsOutput = {
      accounts: [
        {
          id: 'acct_bot',
          displayName: 'Bot Account',
          role: 'bot',
          status: 'connected',
          policyProfiles: ['read-only'],
          linkedAt: '2026-12-08T00:00:00.000Z',
        },
      ],
      gatewayCapabilities: [...GATEWAY_CAPABILITIES],
      readAliasIds: null,
      identityAliasIds: null,
    };
    expect(WaAccountsListOutputSchema.parse(v12AccountsOutput)).toEqual(v12AccountsOutput);
    expect(
      WaAccountsListOutputSchema.safeParse({
        ...v12AccountsOutput,
        gatewayCapabilities: ['not_a_real_capability'],
      }).success,
    ).toBe(false);

    const groupCreateBody = {
      accountId: 'acct_bot',
      subject: 'Household Savings',
      participants: ['+15550101001'],
      alias: 'alias_savings_group',
      displayName: 'Household Savings',
      allowlisted: true,
    };
    expect(OwnerGroupCreateBodySchema.parse(groupCreateBody)).toEqual(groupCreateBody);
    expect(OwnerGroupCreateBodySchema.safeParse({ ...groupCreateBody, extra: 1 }).success).toBe(
      false,
    );

    const groupCreateResp = {
      group: {
        groupJid: '120363000000000001@g.us',
        subject: 'Household Savings',
        participantJids: ['15550101001@s.whatsapp.net'],
        createdAt: '2026-12-08T12:00:00.000Z',
      },
      alias: {
        id: 'als_savings',
        accountId: 'acct_bot',
        alias: 'alias_savings_group',
        type: 'group',
        displayName: 'Household Savings',
        jid: '120363000000000001@g.us',
        allowlisted: true,
        createdAt: '2026-12-08T12:00:00.000Z',
        updatedAt: '2026-12-08T12:00:00.000Z',
      },
    };
    expect(OwnerGroupCreateResponseSchema.parse(groupCreateResp)).toEqual(groupCreateResp);
    expect(
      OwnerGroupCreateResponseSchema.safeParse({ ...groupCreateResp, extra: true }).success,
    ).toBe(false);

    const chatsList = {
      accountId: 'acct_bot',
      chats: [
        {
          jid: '15550101001@s.whatsapp.net',
          type: 'dm',
          displayName: 'Telecom Bot',
          lastActivityAt: '2026-12-08T11:00:00.000Z',
          registeredAliasId: 'alias_telecom_bot',
        },
        {
          jid: '120363000000000001@g.us',
          type: 'group',
          displayName: 'Household Savings',
          lastActivityAt: null,
          registeredAliasId: null,
        },
      ],
    };
    expect(OwnerChatsListResponseSchema.parse(chatsList)).toEqual(chatsList);
    expect(
      OwnerKnownChatSchema.safeParse({
        jid: '15550101001@s.whatsapp.net',
        type: 'dm',
        displayName: 'Telecom Bot',
        extra: 'nope',
      }).success,
    ).toBe(false);

    const backfillBody = {
      accountId: 'acct_bot',
      alias: 'alias_telecom_bot',
      count: 50,
    };
    expect(OwnerChatBackfillBodySchema.parse(backfillBody)).toEqual(backfillBody);
    expect(OwnerChatBackfillBodySchema.parse({ accountId: 'acct_bot', alias: 'a' })).toEqual({
      accountId: 'acct_bot',
      alias: 'a',
    });
    expect(
      OwnerChatBackfillBodySchema.safeParse({ ...backfillBody, count: 0 }).success,
    ).toBe(false);
    expect(
      OwnerChatBackfillBodySchema.safeParse({ ...backfillBody, count: 201 }).success,
    ).toBe(false);
    expect(OwnerChatBackfillBodySchema.safeParse({ ...backfillBody, extra: 1 }).success).toBe(
      false,
    );

    const backfillResp = {
      accountId: 'acct_bot',
      alias: 'alias_telecom_bot',
      requested: 50,
      received: 12,
      anchor: 'stored',
      timedOut: false,
    };
    expect(OwnerChatBackfillResponseSchema.parse(backfillResp)).toEqual(backfillResp);
    expect(
      OwnerChatBackfillResponseSchema.safeParse({ ...backfillResp, anchor: 'guessed' }).success,
    ).toBe(false);
    expect(
      OwnerChatBackfillResponseSchema.safeParse({ ...backfillResp, received: -1 }).success,
    ).toBe(false);
    expect(OwnerChatBackfillResponseSchema.safeParse({ ...backfillResp, timedOut: 'no' }).success).toBe(
      false,
    );
    expect(
      OwnerChatBackfillResponseSchema.safeParse({
        accountId: 'acct_bot',
        alias: 'alias_telecom_bot',
        requested: 50,
        received: 12,
        anchor: 'stored',
      }).success,
    ).toBe(false);
    expect(
      OwnerChatBackfillResponseSchema.safeParse({ ...backfillResp, extra: true }).success,
    ).toBe(false);

    expect(OwnerAccountUpdateBodySchema.parse({ role: 'personal' })).toEqual({ role: 'personal' });
    expect(OwnerAccountUpdateBodySchema.safeParse({ role: 'admin' }).success).toBe(false);

    const mandateCreate = {
      accountId: 'acct_personal',
      tokenIds: ['tok_1'],
      aliasIds: ['alias_savings_group', 'alias_telecom_bot'],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt: '2026-12-31T00:00:00.000Z',
      allowMultiAliasPersonal: true,
      allowUnthrottledPersonal: false,
    };
    expect(OwnerMandateCreateBodySchema.parse(mandateCreate)).toEqual(mandateCreate);

    const mandateRenew = {
      expiresAt: '2027-01-31T00:00:00.000Z',
      clearRateLimit: true,
      allowUnthrottledPersonal: true,
    };
    expect(OwnerMandateRenewBodySchema.parse(mandateRenew)).toEqual(mandateRenew);

    const mandateResp = {
      mandate: {
        id: 'mnd_personal_1',
        version: 1,
        previousMandateId: null,
        accountId: 'acct_personal',
        tokenIds: ['tok_1'],
        aliasIds: ['alias_telecom_bot'],
        actions: ['send:text'],
        budgetTotal: 10,
        budgetRemaining: 10,
        expiresAt: '2026-12-31T00:00:00.000Z',
        revokedAt: null,
        approvalMode: 'auto',
        rateLimit: { count: 5, periodSeconds: 3600 },
        createdAt: '2026-12-08T00:00:00.000Z',
      },
      warnings: ['personal_account_mandate_risk', 'personal_account_auto_approval'],
    };
    expect(OwnerMandateMutationResponseSchema.parse(mandateResp)).toEqual(mandateResp);

    // Every new V1.2 schema exports pure JSON Schema with additionalProperties: false
    const v12StrictSchemas = [
      AccountSchema,
      AgentAccountSummarySchema,
      AgentMessageSchema,
      WaAccountsListOutputSchema,
      UntrustedMenuOptionSchema,
      UntrustedMenuOptionsSchema,
      OwnerAccountUpdateBodySchema,
      OwnerMandateCreateBodySchema,
      OwnerMandateRenewBodySchema,
      OwnerMandateMutationResponseSchema,
      OwnerGroupCreateBodySchema,
      OwnerCreatedGroupSchema,
      OwnerGroupCreateResponseSchema,
      OwnerKnownChatSchema,
      OwnerChatsListResponseSchema,
      OwnerChatBackfillBodySchema,
      OwnerChatBackfillResponseSchema,
      TransportCreateGroupInputSchema,
      TransportCreateGroupResultSchema,
      TransportKnownChatItemSchema,
      TransportKnownChatsEventPayloadSchema,
    ];
    for (const schema of v12StrictSchemas) {
      const jsonSchema = z.toJSONSchema(schema) as Record<string, unknown>;
      expect(jsonSchema.type).toBe('object');
      expect(jsonSchema.additionalProperties).toBe(false);
    }
  });
});
