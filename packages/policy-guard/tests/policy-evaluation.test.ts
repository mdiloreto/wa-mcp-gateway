import {
  GatewayError,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_MANDATE_TTL_DAYS,
  MCP_TOOL_NAMES,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  TOKEN_SCOPE_TOOL_MAP,
  type Mandate,
  type McpToolName,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';
import { describe, expect, it } from 'vitest';
import {
  assertAccountInTokenScope,
  assertAltJidsAllowedForAliasType,
  assertMandateWithinRateLimit,
  assertNoUnknownSelfLidAltJids,
  assertNotSelfChat,
  assertNotSelfChatJids,
  assertTokenScopeForTool,
  authorizeAgentToolCall,
  computeInitialTokenTaint,
  evaluateMediaDownloadPolicy,
  evaluateMediaStagePolicy,
  evaluateSendPolicy,
  hashCapabilityToken,
  isAnySelfChatTarget,
  isMandateRateLimited,
  isSelfChatEvent,
  isSelfChatTarget,
  isTokenEffectivelyTainted,
  reevaluateOutboxAuthorization,
  shouldTaintOnIssuance,
  shouldTaintOnToolCall,
  validateAndNormalizeAliasJids,
  validateMandateCreateOrRenewInput,
  type PolicyAccountRecord,
  type PolicyAliasRecord,
  type PolicyTokenRecord,
} from '../src/index.js';

const NOW = '2026-06-01T12:00:00.000Z';
const FUTURE = '2026-06-02T12:00:00.000Z';
const PAST = '2026-05-31T12:00:00.000Z';

function makeAccount(overrides?: Partial<PolicyAccountRecord>): PolicyAccountRecord {
  return {
    id: 'acc_1',
    policyProfiles: ['mandate-scoped'],
    pnJid: '15550001111@s.whatsapp.net',
    lidJid: '998877665544@lid',
    ...overrides,
  };
}

function makeAlias(overrides?: Partial<PolicyAliasRecord>): PolicyAliasRecord {
  return {
    id: 'al_dm',
    accountId: 'acc_1',
    alias: 'alice',
    type: 'dm',
    jid: '15552223333@s.whatsapp.net',
    allowlisted: true,
    ...overrides,
  };
}

function makeGroupAlias(overrides?: Partial<PolicyAliasRecord>): PolicyAliasRecord {
  return {
    id: 'al_grp',
    accountId: 'acc_1',
    alias: 'ops-group',
    type: 'group',
    jid: '120363000111222333@g.us',
    allowlisted: true,
    ...overrides,
  };
}

function makeToken(overrides?: Partial<PolicyTokenRecord>): PolicyTokenRecord {
  const scopes: readonly TokenScope[] = overrides?.scopes ?? ['send:text', 'send:media', 'send:menu'];
  return {
    id: 'tok_a',
    tokenHash: hashCapabilityToken('token-a-secret'),
    scopes,
    accountIds: ['acc_1'],
    tainted: shouldTaintOnIssuance(scopes),
    expiresAt: FUTURE,
    revokedAt: null,
    ...overrides,
  };
}

function makeMandate(overrides?: Partial<Mandate>): Mandate {
  return {
    id: 'mnd_1',
    version: 1,
    previousMandateId: null,
    accountId: 'acc_1',
    tokenIds: ['tok_a'],
    aliasIds: ['al_dm', 'al_grp'],
    actions: ['send:text', 'send:media', 'send:menu', 'media:download'],
    budgetTotal: 10,
    budgetRemaining: 5,
    expiresAt: FUTURE,
    revokedAt: null,
    approvalMode: 'required',
    createdAt: '2026-06-01T00:00:00.000Z',
    ...overrides,
  };
}

function expectGatewayError(fn: () => unknown, code: string): GatewayError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(GatewayError);
    const gw = err as GatewayError;
    expect(gw.code).toBe(code);
    return gw;
  }
  throw new Error(`Expected GatewayError('${code}') but no error was thrown`);
}

describe('Policy Guard: Policy Profiles & Composition', () => {
  it('denies all sends and media staging under read-only profile', () => {
    const account = makeAccount({ policyProfiles: ['read-only'] });
    const alias = makeAlias();
    const token = makeToken({ scopes: ['send:text', 'send:media', 'send:menu', 'media:stage'] });
    const mandate = makeMandate();

    for (const action of ['send:text', 'send:media', 'send:menu'] as const) {
      expectGatewayError(
        () =>
          evaluateSendPolicy({
            token,
            accountId: account.id,
            account,
            alias,
            action,
            mandates: [mandate],
            now: NOW,
          }),
        'ERR_POLICY_DENIED',
      );
    }

    expectGatewayError(
      () =>
        evaluateMediaStagePolicy({
          token,
          accountId: account.id,
          account,
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('fails closed when account has empty policy profiles or read-only mixed with mandate-scoped', () => {
    const token = makeToken();
    const alias = makeAlias();
    const mandate = makeMandate();

    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: 'acc_1',
          account: makeAccount({ policyProfiles: [] }),
          alias,
          action: 'send:text',
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: 'acc_1',
          account: makeAccount({ policyProfiles: ['read-only', 'mandate-scoped'] }),
          alias,
          action: 'send:text',
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('enforces mandate.tokenIds[] binding, expiry, revocation, budget, alias, and action', () => {
    const account = makeAccount({ policyProfiles: ['mandate-scoped'] });
    const alias = makeAlias();
    const tokenA = makeToken({ id: 'tok_a' });
    const tokenB = makeToken({ id: 'tok_b' });

    // Unbound Token B cannot inherit Token A's mandate
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: tokenB,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [makeMandate({ tokenIds: ['tok_a'] })],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Explicit requestedMandateId belonging to Token A is also denied for Token B
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: tokenB,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [makeMandate({ id: 'mnd_a', tokenIds: ['tok_a'] })],
          requestedMandateId: 'mnd_a',
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Expired mandate
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: tokenA,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [makeMandate({ expiresAt: PAST })],
          now: NOW,
        }),
      'ERR_MANDATE_EXPIRED',
    );

    // Revoked mandate
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: tokenA,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [makeMandate({ revokedAt: PAST })],
          now: NOW,
        }),
      'ERR_MANDATE_REVOKED',
    );

    // Exhausted budget
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: tokenA,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [makeMandate({ budgetRemaining: 0 })],
          now: NOW,
        }),
      'ERR_MANDATE_BUDGET_EXCEEDED',
    );

    // Unknown alias / raw JID attempt (alias is null)
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: tokenA,
          accountId: account.id,
          account,
          alias: null,
          action: 'send:text',
          mandates: [makeMandate()],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Valid bound mandate passes and enters pending_approval by default
    const decision = evaluateSendPolicy({
      token: tokenA,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [makeMandate()],
      now: NOW,
    });
    expect(decision).toEqual({
      allowed: true,
      initialStatus: 'pending_approval',
      approvalReason: 'default_policy',
      mandateId: 'mnd_1',
      tainted: false,
    });
  });

  it('enforces group-allowlist and explicit composition with mandate-scoped', () => {
    const token = makeToken();
    const allowlistedGroup = makeGroupAlias({ allowlisted: true });
    const unallowlistedGroup = makeGroupAlias({ id: 'al_grp_bad', allowlisted: false });
    const dmAlias = makeAlias();
    const senderOk = makeAlias({ id: 'al_sender_ok', allowlisted: true });
    const senderDenied = makeAlias({ id: 'al_sender_no', allowlisted: false });

    // Pure group-allowlist allows allowlisted group + authorized sender alias
    const pureAccount = makeAccount({ policyProfiles: ['group-allowlist'] });
    const allowedDecision = evaluateSendPolicy({
      token,
      accountId: pureAccount.id,
      account: pureAccount,
      alias: allowlistedGroup,
      action: 'send:text',
      mandates: [],
      senderAlias: senderOk,
      authorizedSenderAliasIds: ['al_sender_ok'],
      now: NOW,
    });
    expect(allowedDecision.initialStatus).toBe('pending_approval');
    expect(allowedDecision.approvalReason).toBe('group_send');

    // Non-allowlisted group rejected
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: pureAccount.id,
          account: pureAccount,
          alias: unallowlistedGroup,
          action: 'send:text',
          mandates: [],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // DM rejected under group-allowlist
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: pureAccount.id,
          account: pureAccount,
          alias: dmAlias,
          action: 'send:text',
          mandates: [],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Unauthorized sender alias rejected
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: pureAccount.id,
          account: pureAccount,
          alias: allowlistedGroup,
          action: 'send:text',
          mandates: [],
          senderAlias: senderDenied,
          authorizedSenderAliasIds: ['al_sender_ok'],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Composed group-allowlist + mandate-scoped requires BOTH
    const composedAccount = makeAccount({
      policyProfiles: ['group-allowlist', 'mandate-scoped'],
    });

    // Allowlisted group WITHOUT active mandate -> DENIED
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: composedAccount.id,
          account: composedAccount,
          alias: allowlistedGroup,
          action: 'send:text',
          mandates: [],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Active mandate on NON-allowlisted group -> DENIED
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: composedAccount.id,
          account: composedAccount,
          alias: unallowlistedGroup,
          action: 'send:text',
          mandates: [makeMandate({ aliasIds: ['al_grp_bad'] })],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // BOTH allowlisted group AND active bound mandate -> ALLOWED
    const composedDecision = evaluateSendPolicy({
      token,
      accountId: composedAccount.id,
      account: composedAccount,
      alias: allowlistedGroup,
      action: 'send:text',
      mandates: [makeMandate({ aliasIds: ['al_grp'] })],
      now: NOW,
    });
    expect(composedDecision.allowed).toBe(true);
    expect(composedDecision.mandateId).toBe('mnd_1');
    expect(composedDecision.initialStatus).toBe('pending_approval');
    expect(composedDecision.approvalReason).toBe('group_send');
  });

  it('enforces approval defaults and explicit owner approvalMode: auto override', () => {
    const account = makeAccount({ policyProfiles: ['mandate-scoped'] });
    const dmAlias = makeAlias();
    const grpAlias = makeGroupAlias();
    const untaintedToken = makeToken({ scopes: ['send:text', 'send:media'] });
    const taintedToken = makeToken({ scopes: ['read', 'send:text', 'send:media'] });

    // Tainted token forces lethal_trifecta pending_approval under default mandate
    const taintedDecision = evaluateSendPolicy({
      token: taintedToken,
      accountId: account.id,
      account,
      alias: dmAlias,
      action: 'send:text',
      mandates: [makeMandate({ approvalMode: 'required' })],
      now: NOW,
    });
    expect(taintedDecision.initialStatus).toBe('pending_approval');
    expect(taintedDecision.approvalReason).toBe('lethal_trifecta');
    expect(taintedDecision.tainted).toBe(true);

    // Media send defaults to pending_approval with media_send even for untainted token
    const mediaDecision = evaluateSendPolicy({
      token: untaintedToken,
      accountId: account.id,
      account,
      alias: dmAlias,
      action: 'send:media',
      mandates: [makeMandate({ approvalMode: 'required' })],
      now: NOW,
    });
    expect(mediaDecision.initialStatus).toBe('pending_approval');
    expect(mediaDecision.approvalReason).toBe('media_send');

    // Group send defaults to pending_approval with group_send
    const groupDecision = evaluateSendPolicy({
      token: untaintedToken,
      accountId: account.id,
      account,
      alias: grpAlias,
      action: 'send:text',
      mandates: [makeMandate({ approvalMode: 'required' })],
      now: NOW,
    });
    expect(groupDecision.initialStatus).toBe('pending_approval');
    expect(groupDecision.approvalReason).toBe('group_send');

    // Explicit owner approvalMode: 'auto' queues directly
    const autoDecision = evaluateSendPolicy({
      token: untaintedToken,
      accountId: account.id,
      account,
      alias: dmAlias,
      action: 'send:text',
      mandates: [makeMandate({ approvalMode: 'auto' })],
      now: NOW,
    });
    expect(autoDecision.initialStatus).toBe('queued');
    expect(autoDecision.approvalReason).toBeUndefined();
  });
});

describe('Policy Guard: TokenScope -> 12 Tools, Taint & Oracle-Free Account Scoping', () => {
  it('enforces exact TokenScope -> 12-tool mapping via TOKEN_SCOPE_TOOL_MAP', () => {
    const allScopes = Object.keys(TOKEN_SCOPE_TOOL_MAP) as TokenScope[];

    for (const scope of allScopes) {
      const grantedTools = TOKEN_SCOPE_TOOL_MAP[scope];
      const token = makeToken({ scopes: [scope] });

      for (const tool of MCP_TOOL_NAMES) {
        if (grantedTools.includes(tool)) {
          expect(() => {
            assertTokenScopeForTool(token, tool);
          }).not.toThrow();
        } else {
          expectGatewayError(() => {
            assertTokenScopeForTool(token, tool);
          }, 'ERR_POLICY_DENIED');
        }
      }
    }
  });

  it('returns identical oracle-free ERR_NOT_FOUND for out-of-scope existing account vs nonexistent account', () => {
    const token = makeToken({ scopes: ['read'], accountIds: ['acc_1'] });
    const existingOtherAccount = makeAccount({ id: 'acc_2' });

    const outOfScopeErr = expectGatewayError(
      () => {
        assertAccountInTokenScope(token, 'acc_2', existingOtherAccount);
      },
      'ERR_NOT_FOUND',
    );

    const nonexistentErr = expectGatewayError(
      () => {
        assertAccountInTokenScope(token, 'acc_nonexistent', null);
      },
      'ERR_NOT_FOUND',
    );

    expect(outOfScopeErr.toEnvelope()).toEqual(nonexistentErr.toEnvelope());
    expect(outOfScopeErr.details).toBeUndefined();

    // Also via authorizeAgentToolCall
    const toolOutOfScopeErr = expectGatewayError(
      () => {
        authorizeAgentToolCall({
          token,
          toolName: 'wa_messages_list',
          accountId: 'acc_2',
          account: existingOtherAccount,
          now: NOW,
        });
      },
      'ERR_NOT_FOUND',
    );
    const toolNonexistentErr = expectGatewayError(
      () => {
        authorizeAgentToolCall({
          token,
          toolName: 'wa_messages_list',
          accountId: 'acc_nonexistent',
          account: null,
          now: NOW,
        });
      },
      'ERR_NOT_FOUND',
    );
    expect(toolOutOfScopeErr.toEnvelope()).toEqual(toolNonexistentErr.toEnvelope());
  });

  it('taints tokens with read, mandates:read, or media:download at issuance and enforces taint on wa_media_download', () => {
    expect(computeInitialTokenTaint(['read'])).toBe(true);
    expect(computeInitialTokenTaint(['mandates:read'])).toBe(true);
    expect(computeInitialTokenTaint(['media:download'])).toBe(true);
    expect(computeInitialTokenTaint(['send:text', 'send:media', 'media:stage', 'outbox:cancel'])).toBe(false);

    // Even if a stored token mistakenly had tainted=false, fail-closed evaluation treats read-scoped token as tainted
    expect(isTokenEffectivelyTainted({ scopes: ['mandates:read', 'send:text'], tainted: false })).toBe(true);
    expect(isTokenEffectivelyTainted({ scopes: ['send:text'], tainted: true })).toBe(true);

    // Empty wa_messages_wait timeout adds no taint; non-empty wait and wa_media_download do
    expect(shouldTaintOnToolCall('wa_messages_wait', { emptyWaitTimeout: true })).toBe(false);
    expect(shouldTaintOnToolCall('wa_messages_wait', { emptyWaitTimeout: false })).toBe(true);
    expect(shouldTaintOnToolCall('wa_media_download')).toBe(true);
    expect(shouldTaintOnToolCall('wa_send_text')).toBe(false);

    const downloadToken = makeToken({ scopes: ['media:download'] });
    const account = makeAccount({ policyProfiles: ['mandate-scoped'] });
    const alias = makeAlias();
    const dlDecision = evaluateMediaDownloadPolicy({
      token: downloadToken,
      accountId: account.id,
      account,
      alias,
      mandates: [makeMandate({ actions: ['media:download'] })],
      now: NOW,
    });
    expect(dlDecision).toEqual({
      allowed: true,
      mustTaintToken: true,
      mandateId: 'mnd_1',
    });

    // Ensure every toolName check validates properly
    const toolWithoutScope: McpToolName = 'wa_media_stage';
    expectGatewayError(
      () => {
        authorizeAgentToolCall({
          token: downloadToken,
          toolName: toolWithoutScope,
          accountId: account.id,
          account,
          now: NOW,
        });
      },
      'ERR_POLICY_DENIED',
    );
  });
});

describe('Policy Guard: Approve/Claim Re-Evaluation', () => {
  it('allows valid already-debited outbox item even when budgetRemaining is 0', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const token = makeToken();
    const mandate = makeMandate({ budgetTotal: 1, budgetRemaining: 0 });

    const res = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_1',
        accountId: account.id,
        aliasId: alias.id,
        tokenId: token.id,
        mandateId: mandate.id,
        action: 'send:text',
        budgetDebited: true,
      },
      token,
      account,
      alias,
      mandate,
      now: NOW,
    });
    expect(res).toEqual({ allowed: true });
  });

  it('cancels with cancelReason: policy_reeval on token revocation, mandate expiry/revocation, policy change, or self-chat', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const token = makeToken();
    const mandate = makeMandate();
    const outbox = {
      id: 'obx_1',
      accountId: account.id,
      aliasId: alias.id,
      tokenId: token.id,
      mandateId: mandate.id,
      action: 'send:text' as const,
      budgetDebited: true,
    };

    // Revoked token at approve
    const revokedTokenRes = reevaluateOutboxAuthorization({
      phase: 'approve',
      outbox,
      token: makeToken({ revokedAt: PAST }),
      account,
      alias,
      mandate,
      now: NOW,
    });
    expect(revokedTokenRes).toMatchObject({
      allowed: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_UNAUTHORIZED',
    });

    // Expired mandate at claim
    const expiredMandateRes = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox,
      token,
      account,
      alias,
      mandate: makeMandate({ expiresAt: PAST }),
      now: NOW,
    });
    expect(expiredMandateRes).toMatchObject({
      allowed: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_MANDATE_EXPIRED',
    });

    // Revoked mandate at claim
    const revokedMandateRes = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox,
      token,
      account,
      alias,
      mandate: makeMandate({ revokedAt: PAST }),
      now: NOW,
    });
    expect(revokedMandateRes).toMatchObject({
      allowed: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_MANDATE_REVOKED',
    });

    // Account downgraded to read-only between enqueue and claim
    const policyDowngradeRes = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox,
      token,
      account: makeAccount({ policyProfiles: ['read-only'] }),
      alias,
      mandate,
      now: NOW,
    });
    expect(policyDowngradeRes).toMatchObject({
      allowed: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_POLICY_DENIED',
    });

    // Alias remapped to account's LID self-chat with device suffix
    const selfChatRes = reevaluateOutboxAuthorization({
      phase: 'approve',
      outbox,
      token,
      account,
      alias: makeAlias({ jid: '998877665544:4@lid' }),
      mandate,
      now: NOW,
    });
    expect(selfChatRes).toMatchObject({
      allowed: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_FORBIDDEN_SELF_CHAT',
    });
  });
});

describe('Policy Guard: Absolute PN + LID + Device-Suffix Self-Chat Denial', () => {
  const selfIds = {
    pnJid: '15550001111:0@s.whatsapp.net',
    lidJid: '998877665544:2@lid',
  };

  it('rejects all self-chat forms (PN, LID, :N device suffixes, mixed case) with ERR_FORBIDDEN_SELF_CHAT', () => {
    const selfVariants = [
      '15550001111@s.whatsapp.net',
      '15550001111:12@s.whatsapp.net',
      '15550001111:99@S.WHATSAPP.NET',
      '998877665544@lid',
      '998877665544:3@lid',
      '998877665544:15@LID',
    ];

    for (const jid of selfVariants) {
      expect(isSelfChatTarget(jid, selfIds)).toBe(true);
      expectGatewayError(() => {
        assertNotSelfChat(jid, selfIds);
      }, 'ERR_FORBIDDEN_SELF_CHAT');

      // Also blocked inside evaluateSendPolicy even with valid mandate
      expectGatewayError(
        () =>
          evaluateSendPolicy({
            token: makeToken(),
            accountId: 'acc_1',
            account: makeAccount(selfIds),
            alias: makeAlias({ jid }),
            action: 'send:text',
            mandates: [makeMandate()],
            now: NOW,
          }),
        'ERR_FORBIDDEN_SELF_CHAT',
      );
    }

    // Non-self JIDs are permitted
    expect(isSelfChatTarget('15552223333@s.whatsapp.net', selfIds)).toBe(false);
    expect(isSelfChatTarget('15552223333:5@s.whatsapp.net', selfIds)).toBe(false);
    expect(isSelfChatTarget('112233445566@lid', selfIds)).toBe(false);
    expect(isSelfChatTarget('120363000111222333@g.us', selfIds)).toBe(false);
  });

  it('identifies self-chat inbound and fromMe events for pre-storage drop without dropping non-self events', () => {
    expect(
      isSelfChatEvent({ remoteJid: '15550001111@s.whatsapp.net', fromMe: false }, selfIds),
    ).toBe(true);
    expect(
      isSelfChatEvent({ remoteJid: '15550001111:12@s.whatsapp.net', fromMe: true }, selfIds),
    ).toBe(true);
    expect(
      isSelfChatEvent({ remoteJid: '998877665544@lid', fromMe: true }, selfIds),
    ).toBe(true);
    expect(
      isSelfChatEvent({ chatJid: '998877665544:7@lid', fromMe: false }, selfIds),
    ).toBe(true);

    // Outbound fromMe to another contact or group is NOT self-chat
    expect(
      isSelfChatEvent({ remoteJid: '15552223333@s.whatsapp.net', fromMe: true }, selfIds),
    ).toBe(false);
    expect(
      isSelfChatEvent(
        {
          remoteJid: '120363000111222333@g.us',
          participantJid: '15550001111:12@s.whatsapp.net',
          fromMe: true,
        },
        selfIds,
      ),
    ).toBe(false);
  });
});

describe('Policy Guard V1.1: altJids, Array Self-Chat Denial, M3 Unknown-Self-LID Guard & Scoped Media Download', () => {
  const selfIds = {
    pnJid: '15550001111:0@s.whatsapp.net',
    lidJid: '998877665544:2@lid',
  };

  it('rejects self-chat across candidate JID arrays and remoteJidAlt without falsely dropping group participant fromMe events', () => {
    expect(
      isAnySelfChatTarget(['15552223333@s.whatsapp.net', '998877665544:9@lid'], selfIds),
    ).toBe(true);
    expect(
      isAnySelfChatTarget(['15552223333@s.whatsapp.net', '112233445566@lid', null], selfIds),
    ).toBe(false);

    expectGatewayError(() => {
      assertNotSelfChatJids(['15552223333@s.whatsapp.net', '15550001111:4@s.whatsapp.net'], selfIds);
    }, 'ERR_FORBIDDEN_SELF_CHAT');
    expectGatewayError(() => {
      assertNotSelfChatJids(['15552223333@s.whatsapp.net', '998877665544:4@LID'], selfIds);
    }, 'ERR_FORBIDDEN_SELF_CHAT');
    expectGatewayError(() => {
      assertNotSelfChatJids(['15552223333@s.whatsapp.net', 'not-a-valid-jid'], selfIds);
    }, 'ERR_VALIDATION');

    // remoteJidAlt triggers pre-storage self-chat drop even if remoteJid is non-self
    expect(
      isSelfChatEvent(
        {
          remoteJid: '112233445566@lid',
          remoteJidAlt: '15550001111:7@s.whatsapp.net',
          fromMe: false,
        },
        selfIds,
      ),
    ).toBe(true);
    expect(
      isSelfChatEvent(
        {
          remoteJid: '15552223333@s.whatsapp.net',
          remoteJidAlt: '998877665544:5@lid',
          fromMe: true,
        },
        selfIds,
      ),
    ).toBe(true);

    // Group chat with self in participantAltJid is NOT self-chat
    expect(
      isSelfChatEvent(
        {
          remoteJid: '120363000111222333@g.us',
          participantJid: '15550001111:12@s.whatsapp.net',
          participantAltJid: '998877665544:2@lid',
          fromMe: true,
        },
        selfIds,
      ),
    ).toBe(false);
  });

  it('enforces DM-only altJids and M3 unknown-self-LID guard (ERR_ACCOUNT_NOT_LINKED) fail-closed', () => {
    // Group alias with non-empty altJids rejected with ERR_VALIDATION
    expectGatewayError(() => {
      assertAltJidsAllowedForAliasType('group', ['15552223333@s.whatsapp.net']);
    }, 'ERR_VALIDATION');
    expectGatewayError(
      () =>
        validateAndNormalizeAliasJids({
          type: 'group',
          jid: '120363000111222333@g.us',
          altJids: ['15552223333@s.whatsapp.net'],
          selfIdentities: selfIds,
        }),
      'ERR_VALIDATION',
    );
    // Group alias with empty/omitted altJids is allowed
    expect(
      validateAndNormalizeAliasJids({
        type: 'group',
        jid: '120363000111222333@g.us',
        altJids: [],
        selfIdentities: selfIds,
      }),
    ).toEqual({
      jid: '120363000111222333@g.us',
      altJids: [],
      allJids: ['120363000111222333@g.us'],
    });

    // M3 unknown-self-LID guard: adding an @lid altJid while account.lidJid is null throws ERR_ACCOUNT_NOT_LINKED
    const unlinkedLidSelf = { pnJid: '15550001111@s.whatsapp.net', lidJid: null };
    expectGatewayError(() => {
      assertNoUnknownSelfLidAltJids(['112233445566:4@lid'], unlinkedLidSelf);
    }, 'ERR_ACCOUNT_NOT_LINKED');
    expectGatewayError(
      () =>
        validateAndNormalizeAliasJids({
          type: 'dm',
          jid: '15552223333@s.whatsapp.net',
          altJids: ['112233445566@lid'],
          selfIdentities: unlinkedLidSelf,
        }),
      'ERR_ACCOUNT_NOT_LINKED',
    );

    // Non-self PN altJid is allowed even if lidJid is null
    expect(
      validateAndNormalizeAliasJids({
        type: 'dm',
        jid: '15552223333:2@s.whatsapp.net',
        altJids: ['15554445555:8@s.whatsapp.net'],
        selfIdentities: unlinkedLidSelf,
      }),
    ).toEqual({
      jid: '15552223333@s.whatsapp.net',
      altJids: ['15554445555@s.whatsapp.net'],
      allJids: ['15552223333@s.whatsapp.net', '15554445555@s.whatsapp.net'],
    });

    // Once self-LID is known: self-LID in altJids throws ERR_FORBIDDEN_SELF_CHAT; non-self LID normalizes & deduplicates
    expectGatewayError(
      () =>
        validateAndNormalizeAliasJids({
          type: 'dm',
          jid: '15552223333@s.whatsapp.net',
          altJids: ['998877665544:4@lid'],
          selfIdentities: selfIds,
        }),
      'ERR_FORBIDDEN_SELF_CHAT',
    );
    expect(
      validateAndNormalizeAliasJids({
        type: 'dm',
        jid: '15552223333:1@s.whatsapp.net',
        altJids: ['112233445566:3@lid', '15552223333:9@s.whatsapp.net', '112233445566:7@lid'],
        selfIdentities: selfIds,
      }),
    ).toEqual({
      jid: '15552223333@s.whatsapp.net',
      altJids: ['112233445566@lid'],
      allJids: ['15552223333@s.whatsapp.net', '112233445566@lid'],
    });
  });

  it('blocks self-chat in alias.altJids during send, media download, and outbox re-evaluation, and enforces oracle-free ERR_FORBIDDEN on scoped media download', () => {
    const account = makeAccount(selfIds);
    const aliasWithSelfAlt = makeAlias({ altJids: ['998877665544:6@lid'] });
    const token = makeToken({ scopes: ['send:text', 'media:download'] });
    const mandate = makeMandate();

    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias: aliasWithSelfAlt,
          action: 'send:text',
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_FORBIDDEN_SELF_CHAT',
    );

    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token,
          accountId: account.id,
          account,
          alias: aliasWithSelfAlt,
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_FORBIDDEN_SELF_CHAT',
    );

    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token,
          accountId: account.id,
          account,
          alias: makeAlias(),
          remoteJid: '15552223333@s.whatsapp.net',
          remoteJidAlt: '998877665544:3@lid',
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_FORBIDDEN_SELF_CHAT',
    );

    const reevalSelfAlt = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_alt',
        accountId: account.id,
        aliasId: aliasWithSelfAlt.id,
        tokenId: token.id,
        mandateId: mandate.id,
        action: 'send:text',
        budgetDebited: true,
      },
      token,
      account,
      alias: aliasWithSelfAlt,
      mandate,
      now: NOW,
    });
    expect(reevalSelfAlt).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      retryable: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_FORBIDDEN_SELF_CHAT',
    });

    // Scoped token media download: unauthorized alias vs missing alias return identical ERR_FORBIDDEN
    const scopedDlToken = makeToken({
      scopes: ['media:download'],
      readAliasIds: ['al_allowed'],
    });
    const unauthErr = expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: scopedDlToken,
          accountId: account.id,
          account,
          alias: makeAlias({ id: 'al_other' }),
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_FORBIDDEN',
    );
    const missingErr = expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: scopedDlToken,
          accountId: account.id,
          account,
          alias: null,
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_FORBIDDEN',
    );
    expect(unauthErr.toEnvelope()).toEqual(missingErr.toEnvelope());
    expect(unauthErr.details).toBeUndefined();
  });
});

describe('Policy Guard V1.1: Create/Renew 90-Day Mandate Cap, Bounded rateLimit & Rolling-Rate Enforcement', () => {
  const nowMs = Date.parse(NOW);
  const isoOffsetMs = (deltaMs: number): string => new Date(nowMs + deltaMs).toISOString();

  it('validates create/renew 90-day expiry cap, bounded rateLimit, unpaired fields, and clearRateLimit', () => {
    const exact90d = isoOffsetMs(MAX_MANDATE_TTL_DAYS * 86_400_000);
    const over90dBy1ms = isoOffsetMs(MAX_MANDATE_TTL_DAYS * 86_400_000 + 1);
    const days91 = isoOffsetMs(91 * 86_400_000);

    // Exact 90 days + boundary rateLimit passes
    expect(
      validateMandateCreateOrRenewInput({
        expiresAt: exact90d,
        rateLimit: { count: 1, periodSeconds: MIN_MANDATE_RATE_PERIOD_SECONDS },
        now: NOW,
      }),
    ).toEqual({
      expiresAt: exact90d,
      rateLimit: { count: 1, periodSeconds: 60 },
    });

    expect(
      validateMandateCreateOrRenewInput({
        expiresAt: exact90d,
        rateLimit: {
          count: MAX_MANDATE_RATE_COUNT,
          periodSeconds: MAX_MANDATE_RATE_PERIOD_SECONDS,
        },
        now: NOW,
      }),
    ).toEqual({
      expiresAt: exact90d,
      rateLimit: { count: 10_000, periodSeconds: 7_776_000 },
    });

    // Omitted rateLimit preserves undefined (renew preserves previous); clearRateLimit yields null
    expect(validateMandateCreateOrRenewInput({ expiresAt: FUTURE, now: NOW })).toEqual({
      expiresAt: FUTURE,
      rateLimit: undefined,
    });
    expect(
      validateMandateCreateOrRenewInput({
        expiresAt: FUTURE,
        clearRateLimit: true,
        now: NOW,
      }),
    ).toEqual({
      expiresAt: FUTURE,
      rateLimit: null,
    });

    // Expiry <= now or > 90 days rejected with ERR_VALIDATION
    expectGatewayError(
      () => validateMandateCreateOrRenewInput({ expiresAt: NOW, now: NOW }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () => validateMandateCreateOrRenewInput({ expiresAt: PAST, now: NOW }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () => validateMandateCreateOrRenewInput({ expiresAt: over90dBy1ms, now: NOW }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () => validateMandateCreateOrRenewInput({ expiresAt: days91, now: NOW }),
      'ERR_VALIDATION',
    );

    // Invalid or unpaired rateLimit or conflicting clearRateLimit rejected with ERR_VALIDATION
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { count: 0, periodSeconds: 3600 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { count: 10_001, periodSeconds: 3600 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { count: 5, periodSeconds: 30 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { count: 5, periodSeconds: 8_000_000 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { count: 5 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { periodSeconds: 3600 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateMandateCreateOrRenewInput({
          expiresAt: FUTURE,
          rateLimit: { count: 5, periodSeconds: 3600 },
          clearRateLimit: true,
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
  });

  it('grandfathers existing V1 mandates with expiry > 90 days during send evaluation and re-evaluation while rejecting > 90 days on create/renew', () => {
    const grandfatheredExpiry = isoOffsetMs(365 * 86_400_000);
    const grandfatheredMandate = makeMandate({ expiresAt: grandfatheredExpiry });
    const account = makeAccount();
    const alias = makeAlias();
    const token = makeToken();

    // Create/renew fails > 90d
    expectGatewayError(
      () => validateMandateCreateOrRenewInput({ expiresAt: grandfatheredExpiry, now: NOW }),
      'ERR_VALIDATION',
    );

    // Send evaluation passes grandfathered V1 mandate
    const sendDecision = evaluateSendPolicy({
      token,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [grandfatheredMandate],
      now: NOW,
    });
    expect(sendDecision.allowed).toBe(true);
    expect(sendDecision.mandateId).toBe(grandfatheredMandate.id);

    // Claim re-evaluation passes grandfathered V1 mandate
    const reeval = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_gf',
        accountId: account.id,
        aliasId: alias.id,
        tokenId: token.id,
        mandateId: grandfatheredMandate.id,
        action: 'send:text',
        budgetDebited: true,
      },
      token,
      account,
      alias,
      mandate: grandfatheredMandate,
      now: NOW,
    });
    expect(reeval).toEqual({ allowed: true });
  });

  it('rejects sends exceeding rolling rate limit with retryable ERR_RATE_LIMITED while budget remains', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const token = makeToken();
    const rateLimitedMandate = makeMandate({
      budgetTotal: 100,
      budgetRemaining: 50,
      rateLimit: { count: 3, periodSeconds: 3600 },
    });

    expect(isMandateRateLimited(rateLimitedMandate, 2)).toBe(false);
    expect(isMandateRateLimited(rateLimitedMandate, 3)).toBe(true);
    expect(isMandateRateLimited(makeMandate({ rateLimit: null }), 999)).toBe(false);

    // Below rolling cap -> allowed
    const allowed = evaluateSendPolicy({
      token,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [rateLimitedMandate],
      mandateRateUsedInWindow: 2,
      now: NOW,
    });
    expect(allowed.allowed).toBe(true);

    // At rolling cap (3 of 3) with budgetRemaining: 50 -> ERR_RATE_LIMITED (retryable: true, HTTP 429)
    const rateErr = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [rateLimitedMandate],
          mandateRateUsedInWindow: 3,
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
    expect(rateErr.retryable).toBe(true);
    expect(rateErr.httpStatus).toBe(429);

    // Also works via lazy lookup callback `getMandateRateUsedInWindow`
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [rateLimitedMandate],
          getMandateRateUsedInWindow: (m) => (m.id === rateLimitedMandate.id ? 4 : 0),
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );

    // Direct helper check
    expectGatewayError(() => {
      assertMandateWithinRateLimit(rateLimitedMandate, 3);
    }, 'ERR_RATE_LIMITED');

    // Exhausted budget takes precedence over rolling rate limit (non-retryable)
    const exhaustedErr = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [makeMandate({ budgetRemaining: 0, rateLimit: { count: 3, periodSeconds: 3600 } })],
          mandateRateUsedInWindow: 3,
          now: NOW,
        }),
      'ERR_MANDATE_BUDGET_EXCEEDED',
    );
    expect(exhaustedErr.retryable).toBe(false);
  });

  it('distinguishes claim-time retryable rate-limit skip from approve-time allow and non-retryable policy_reeval cancellation', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const token = makeToken();
    const rateLimitedMandate = makeMandate({
      budgetTotal: 100,
      budgetRemaining: 50,
      rateLimit: { count: 3, periodSeconds: 3600 },
    });
    const outbox = {
      id: 'obx_rate',
      accountId: account.id,
      aliasId: alias.id,
      tokenId: token.id,
      mandateId: rateLimitedMandate.id,
      action: 'send:text' as const,
      budgetDebited: true,
    };

    // At claim time, rolling rate exhaustion skips the row WITHOUT cancelling (no policy_reeval)
    const claimSkipped = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox,
      token,
      account,
      alias,
      mandate: rateLimitedMandate,
      mandateRateUsedInWindow: 3,
      now: NOW,
    });
    expect(claimSkipped).toEqual({
      allowed: false,
      claimAction: 'skip',
      retryable: true,
      errorCode: 'ERR_RATE_LIMITED',
      reason: 'Mandate rolling rate limit reached; deferring claim without cancelling',
    });
    expect('cancelReason' in claimSkipped).toBe(false);

    // At approve time, approval moves pending_approval -> queued so claim can pace it later
    const approveAllowed = reevaluateOutboxAuthorization({
      phase: 'approve',
      outbox,
      token,
      account,
      alias,
      mandate: rateLimitedMandate,
      mandateRateUsedInWindow: 3,
      now: NOW,
    });
    expect(approveAllowed).toEqual({ allowed: true });

    // Non-retryable failures (revoked mandate, expired mandate, revoked token, read-only policy)
    // ALWAYS take precedence over rate-limit skip and cancel with policy_reeval
    const claimRevokedAndRateLimited = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox,
      token,
      account,
      alias,
      mandate: { ...rateLimitedMandate, revokedAt: PAST },
      mandateRateUsedInWindow: 5,
      now: NOW,
    });
    expect(claimRevokedAndRateLimited).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      retryable: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_MANDATE_REVOKED',
    });

    const claimExpiredAndRateLimited = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox,
      token,
      account,
      alias,
      mandate: { ...rateLimitedMandate, expiresAt: PAST },
      mandateRateUsedInWindow: 5,
      now: NOW,
    });
    expect(claimExpiredAndRateLimited).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      retryable: false,
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_MANDATE_EXPIRED',
    });
  });
});
