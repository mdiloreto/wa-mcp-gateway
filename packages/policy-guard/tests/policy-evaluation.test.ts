import {
  GatewayError,
  MCP_TOOL_NAMES,
  TOKEN_SCOPE_TOOL_MAP,
  type Mandate,
  type McpToolName,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';
import { describe, expect, it } from 'vitest';
import {
  assertAccountInTokenScope,
  assertNotSelfChat,
  assertTokenScopeForTool,
  authorizeAgentToolCall,
  computeInitialTokenTaint,
  evaluateMediaDownloadPolicy,
  evaluateMediaStagePolicy,
  evaluateSendPolicy,
  hashCapabilityToken,
  isSelfChatEvent,
  isSelfChatTarget,
  isTokenEffectivelyTainted,
  reevaluateOutboxAuthorization,
  shouldTaintOnIssuance,
  shouldTaintOnToolCall,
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
