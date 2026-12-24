import {
  GatewayError,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_MANDATE_TTL_DAYS,
  MCP_TOOL_NAMES,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  PERSONAL_DEFAULT_MANDATE_RATE_LIMIT,
  TOKEN_SCOPE_TOOL_MAP,
  type AccountRole,
  type Mandate,
  type ElevationGrant,
  type McpToolName,
  type PermissionTier,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';
import { describe, expect, it } from 'vitest';
import {
  assertAccountInTokenScope,
  assertAccountWithinSendQuota,
  assertAltJidsAllowedForAliasType,
  assertMandateWithinRateLimit,
  assertNoOutboundSecrets,
  assertNoUnknownSelfLidAltJids,
  assertNotSelfChat,
  assertNotSelfChatJids,
  assertTokenScopeForTool,
  authorizeAgentToolCall,
  computeInitialTokenTaint,
  createOracleFreeWriteDeniedError,
  evaluateMediaDownloadPolicy,
  evaluateMediaStagePolicy,
  evaluatePersonalMandateGuardrails,
  evaluateSendPolicy,
  hashCapabilityToken,
  isAnySelfChatTarget,
  isMandateRateLimited,
  isSelfChatEvent,
  isSelfChatTarget,
  isTokenEffectivelyTainted,
  prepareMandateMutationPolicy,
  reevaluateOutboxAuthorization,
  resolveEffectiveWriteScope,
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
      authPath: 'mandate',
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

describe('Policy Guard V1.2: bot vs personal account-role mandate guardrails & preserved invariants', () => {
  it('preserves existing V1.1 bot account behavior unchanged (multi-alias, optional rateLimit, clearRateLimit, zero warnings)', () => {
    const botCreate = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'bot',
      aliasIds: ['alias_savings_group', 'alias_telecom_bot'],
      approvalMode: 'auto',
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(botCreate).toEqual({
      accountRole: 'bot',
      expiresAt: FUTURE,
      aliasIds: ['alias_savings_group', 'alias_telecom_bot'],
      approvalMode: 'auto',
      rateLimit: undefined,
      clearRateLimit: false,
      defaultRateLimitApplied: false,
      overridesUsed: {
        allowMultiAliasPersonal: false,
        allowUnthrottledPersonal: false,
      },
      warnings: [],
    });

    // Omitted accountRole defaults cleanly to 'bot'.
    const defaultRoleCreate = prepareMandateMutationPolicy({
      operation: 'create',
      aliasIds: ['al_1', 'al_2'],
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(defaultRoleCreate.accountRole).toBe('bot');
    expect(defaultRoleCreate.rateLimit).toBeUndefined();
    expect(defaultRoleCreate.warnings).toEqual([]);

    // Bot renew allows clearRateLimit: true with zero warnings.
    const botRenew = prepareMandateMutationPolicy({
      operation: 'renew',
      accountRole: 'bot',
      aliasIds: ['al_1', 'al_2'],
      approvalMode: 'auto',
      expiresAt: FUTURE,
      clearRateLimit: true,
      now: NOW,
    });
    expect(botRenew.rateLimit).toBeNull();
    expect(botRenew.clearRateLimit).toBe(true);
    expect(botRenew.warnings).toEqual([]);
  });

  it('enforces single-alias default on personal accounts and requires explicit override on create and renew', () => {
    // Multi-alias create on personal fails closed without allowMultiAliasPersonal
    expectGatewayError(
      () =>
        prepareMandateMutationPolicy({
          operation: 'create',
          accountRole: 'personal',
          aliasIds: ['alias_savings_group', 'alias_telecom_bot'],
          expiresAt: FUTURE,
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Multi-alias renew on personal also fails closed without allowMultiAliasPersonal
    expectGatewayError(
      () =>
        prepareMandateMutationPolicy({
          operation: 'renew',
          accountRole: 'personal',
          aliasIds: ['alias_savings_group', 'alias_telecom_bot'],
          expiresAt: FUTURE,
          previousRateLimit: { count: 5, periodSeconds: 3600 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Duplicate entries of the SAME single alias collapse to 1 alias and succeed without override.
    const dedupedSingle = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot', 'alias_telecom_bot'],
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(dedupedSingle.aliasIds).toEqual(['alias_telecom_bot']);
    expect(dedupedSingle.overridesUsed.allowMultiAliasPersonal).toBe(false);
    expect(dedupedSingle.warnings).toEqual(['personal_account_mandate']);

    // Explicit allowMultiAliasPersonal=true succeeds and records override + structured risk warning.
    const overridden = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['alias_savings_group', 'alias_telecom_bot'],
      expiresAt: FUTURE,
      allowMultiAliasPersonal: true,
      now: NOW,
    });
    expect(overridden.overridesUsed.allowMultiAliasPersonal).toBe(true);
    expect(overridden.warnings).toEqual([
      'personal_account_mandate',
      'personal_account_multi_alias_override',
    ]);
  });

  it('applies conservative default human-pacing rateLimit on personal create and rejects clearRateLimit without override', () => {
    // Omitted rateLimit on personal create applies PERSONAL_DEFAULT_MANDATE_RATE_LIMIT (5/3600s)
    const createdDefault = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot'],
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(createdDefault.rateLimit).toEqual(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT);
    expect(createdDefault.rateLimit).toEqual({ count: 5, periodSeconds: 3600 });
    expect(createdDefault.defaultRateLimitApplied).toBe(true);
    expect(createdDefault.warnings).toEqual(['personal_account_mandate']);

    // Explicit null rateLimit without allowUnthrottledPersonal also receives conservative default on create.
    const createdNull = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot'],
      rateLimit: null,
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(createdNull.rateLimit).toEqual(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT);
    expect(createdNull.defaultRateLimitApplied).toBe(true);

    // Explicit rateLimit on personal create is honored verbatim.
    const createdCustom = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot'],
      rateLimit: { count: 3, periodSeconds: 1800 },
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(createdCustom.rateLimit).toEqual({ count: 3, periodSeconds: 1800 });
    expect(createdCustom.defaultRateLimitApplied).toBe(false);

    // Explicit allowUnthrottledPersonal=true allows unthrottled create with warning.
    const createdUnthrottled = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot'],
      allowUnthrottledPersonal: true,
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(createdUnthrottled.rateLimit).toBeNull();
    expect(createdUnthrottled.defaultRateLimitApplied).toBe(false);
    expect(createdUnthrottled.overridesUsed.allowUnthrottledPersonal).toBe(true);
    expect(createdUnthrottled.warnings).toEqual([
      'personal_account_mandate',
      'personal_account_unthrottled_override',
    ]);

    // Renew with clearRateLimit: true fails closed without allowUnthrottledPersonal.
    expectGatewayError(
      () =>
        prepareMandateMutationPolicy({
          operation: 'renew',
          accountRole: 'personal',
          aliasIds: ['alias_telecom_bot'],
          expiresAt: FUTURE,
          clearRateLimit: true,
          previousRateLimit: { count: 5, periodSeconds: 3600 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Renew with rateLimit: null also fails closed without allowUnthrottledPersonal.
    expectGatewayError(
      () =>
        prepareMandateMutationPolicy({
          operation: 'renew',
          accountRole: 'personal',
          aliasIds: ['alias_telecom_bot'],
          expiresAt: FUTURE,
          rateLimit: null,
          previousRateLimit: { count: 5, periodSeconds: 3600 },
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Renew with clearRateLimit: true + allowUnthrottledPersonal: true succeeds with warning.
    const renewedUnthrottled = prepareMandateMutationPolicy({
      operation: 'renew',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot'],
      expiresAt: FUTURE,
      clearRateLimit: true,
      allowUnthrottledPersonal: true,
      previousRateLimit: { count: 5, periodSeconds: 3600 },
      now: NOW,
    });
    expect(renewedUnthrottled.rateLimit).toBeNull();
    expect(renewedUnthrottled.clearRateLimit).toBe(true);
    expect(renewedUnthrottled.overridesUsed.allowUnthrottledPersonal).toBe(true);
    expect(renewedUnthrottled.warnings).toEqual([
      'personal_account_mandate',
      'personal_account_unthrottled_override',
    ]);

    // Renewing a previously unthrottled mandate (e.g. account switched bot -> personal) without override
    // applies the conservative default human-pacing rateLimit automatically.
    const renewedFromUnthrottled = prepareMandateMutationPolicy({
      operation: 'renew',
      accountRole: 'personal',
      aliasIds: ['alias_telecom_bot'],
      expiresAt: FUTURE,
      previousRateLimit: null,
      now: NOW,
    });
    expect(renewedFromUnthrottled.rateLimit).toEqual(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT);
    expect(renewedFromUnthrottled.defaultRateLimitApplied).toBe(true);

    // Rejects invalid account role and empty aliasIds fail-closed.
    expectGatewayError(
      () =>
        evaluatePersonalMandateGuardrails({
          operation: 'create',
          accountRole: 'invalid' as unknown as AccountRole,
          aliasIds: ['alias_telecom_bot'],
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        evaluatePersonalMandateGuardrails({
          operation: 'create',
          accountRole: 'personal',
          aliasIds: [],
        }),
      'ERR_VALIDATION',
    );
  });

  it('emits elevated warnings for personal auto-approval and unconditionally preserves read-only, self-chat denial, lethal-trifecta tainting, rolling rate limits, and ERR_SECRET_TRIPWIRE', () => {
    // Auto-approval + multi-alias + unthrottled on personal emits all structured risk warnings.
    const risky = prepareMandateMutationPolicy({
      operation: 'create',
      accountRole: 'personal',
      aliasIds: ['al_dm', 'al_grp'],
      approvalMode: 'auto',
      allowMultiAliasPersonal: true,
      allowUnthrottledPersonal: true,
      expiresAt: FUTURE,
      now: NOW,
    });
    expect(risky.warnings).toEqual([
      'personal_account_mandate',
      'personal_account_auto_approval',
      'personal_account_multi_alias_override',
      'personal_account_unthrottled_override',
    ]);

    const personalReadOnly = makeAccount({ role: 'personal', policyProfiles: ['read-only'] });
    const personalWritable = makeAccount({ role: 'personal', policyProfiles: ['mandate-scoped'] });
    const dmAlias = makeAlias();
    const selfAlias = makeAlias({ id: 'al_self', jid: personalWritable.lidJid ?? '998877665544@lid' });
    const taintedToken = makeToken({ scopes: ['read', 'send:text', 'media:stage'] });
    const personalMandate = makeMandate({
      aliasIds: [dmAlias.id],
      approvalMode: 'required',
      rateLimit: { ...PERSONAL_DEFAULT_MANDATE_RATE_LIMIT },
    });

    // 1. read-only default still denies sends and media staging on personal accounts.
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: taintedToken,
          accountId: personalReadOnly.id,
          account: personalReadOnly,
          alias: dmAlias,
          action: 'send:text',
          mandates: [personalMandate],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
    expectGatewayError(
      () =>
        evaluateMediaStagePolicy({
          token: taintedToken,
          accountId: personalReadOnly.id,
          account: personalReadOnly,
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // 2. PN/LID self-chat denial holds unconditionally on personal accounts.
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: taintedToken,
          accountId: personalWritable.id,
          account: personalWritable,
          alias: selfAlias,
          action: 'send:text',
          mandates: [makeMandate({ aliasIds: [selfAlias.id] })],
          now: NOW,
        }),
      'ERR_FORBIDDEN_SELF_CHAT',
    );

    // 3. Lethal-trifecta tainting still forces pending_approval with approvalReason: 'lethal_trifecta'.
    const sendDecision = evaluateSendPolicy({
      token: taintedToken,
      accountId: personalWritable.id,
      account: personalWritable,
      alias: dmAlias,
      action: 'send:text',
      mandates: [personalMandate],
      mandateRateUsedInWindow: 4,
      now: NOW,
    });
    expect(sendDecision).toEqual({
      allowed: true,
      initialStatus: 'pending_approval',
      approvalReason: 'lethal_trifecta',
      mandateId: personalMandate.id,
      authPath: 'mandate',
      tainted: true,
    });

    // 4. Default human-pacing rate limit (5/3600s) is enforced across send and claim paths.
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: taintedToken,
          accountId: personalWritable.id,
          account: personalWritable,
          alias: dmAlias,
          action: 'send:text',
          mandates: [personalMandate],
          mandateRateUsedInWindow: 5,
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
    const claimRateLimited = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_personal_rate',
        accountId: personalWritable.id,
        aliasId: dmAlias.id,
        tokenId: taintedToken.id,
        mandateId: personalMandate.id,
        action: 'send:text',
        budgetDebited: true,
      },
      token: taintedToken,
      account: personalWritable,
      alias: dmAlias,
      mandate: personalMandate,
      mandateRateUsedInWindow: 5,
      now: NOW,
    });
    expect(claimRateLimited).toMatchObject({
      allowed: false,
      claimAction: 'skip',
      retryable: true,
      errorCode: 'ERR_RATE_LIMITED',
    });

    // 5. Outbound secret tripwire (ERR_SECRET_TRIPWIRE) remains unconditionally active.
    expectGatewayError(() => {
      assertNoOutboundSecrets('Here is my AWS key AKIAIOSFODNN7EXAMPLE');
    }, 'ERR_SECRET_TRIPWIRE');
  });
});

describe('Policy Guard open-permission-axes: default-axes decision matrix (task 3.11)', () => {
  function makeMatrixGrant(overrides?: Partial<ElevationGrant>): ElevationGrant {
    return {
      id: 'elv_1',
      accountId: 'acc_1',
      tokenId: 'tok_a',
      actions: ['send:text', 'send:media', 'send:menu'],
      targetMode: 'whitelist',
      aliasIds: ['al_dm'],
      budgetTotal: 10,
      budgetRemaining: 5,
      rateLimit: { count: 5, periodSeconds: 3600 },
      approvalMode: 'required',
      approverAcr: 'phishing_resistant',
      reason: 'matrix',
      expiresAt: FUTURE,
      revokedAt: null,
      createdAt: '2026-06-01T11:55:00.000Z',
      ...overrides,
    };
  }

  interface MatrixCase {
    readonly name: string;
    readonly tier: PermissionTier | null;
    readonly tainted: boolean;
    readonly action: 'send:text' | 'send:media';
    readonly aliasKind: 'dm' | 'group' | 'auto';
    readonly mandateMode: 'none' | 'required' | 'auto';
    readonly mandateExpired?: boolean;
    readonly mandateBudgetExhausted?: boolean;
    readonly grantMode: 'none' | 'required' | 'auto' | 'all_except_required';
    readonly blacklisted?: boolean;
    readonly expected:
      | { readonly error: string }
      | {
          readonly initialStatus: 'pending_approval' | 'queued';
          readonly approvalReason: string | null;
          readonly mandateId: string | null;
          readonly elevationGrantId: string | null;
          readonly tainted: boolean;
        };
  }

  // Literal expected table captured from behaviour at HEAD with every axis absent
  // (narrow defaults). Written and verified before any policy.ts change.
  const MATRIX: readonly MatrixCase[] = [
    { name: 'legacy clean text mandate-required', tier: null, tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'default_policy', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'legacy clean text mandate-auto', tier: null, tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'legacy tainted text mandate-required', tier: null, tainted: true, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'lethal_trifecta', mandateId: 'mnd_1', elevationGrantId: null, tainted: true } },
    { name: 'legacy tainted text mandate-auto', tier: null, tainted: true, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: true } },
    { name: 'legacy clean media mandate-auto', tier: null, tainted: false, action: 'send:media', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'legacy clean media mandate-required', tier: null, tainted: false, action: 'send:media', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'media_send', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'legacy clean text no mandate no grant', tier: null, tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'none', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'legacy clean text no mandate grant-auto ignored', tier: null, tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'auto', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L0 clean text mandate-required', tier: 'L0', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L1 clean text mandate-required', tier: 'L1', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L2 clean text mandate-auto clamped', tier: 'L2', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'default_policy', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L2 clean text mandate-required', tier: 'L2', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'default_policy', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L2 tainted text mandate-auto clamped lethal', tier: 'L2', tainted: true, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'lethal_trifecta', mandateId: 'mnd_1', elevationGrantId: null, tainted: true } },
    { name: 'L2 clean media mandate-auto clamped', tier: 'L2', tainted: false, action: 'send:media', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'media_send', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L2 clean text no mandate grant-auto ignored', tier: 'L2', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'auto', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L3 clean text mandate-required', tier: 'L3', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'default_policy', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L3 clean text mandate-auto', tier: 'L3', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L3 tainted text mandate-auto', tier: 'L3', tainted: true, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: true } },
    { name: 'L3 tainted media mandate-required', tier: 'L3', tainted: true, action: 'send:media', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'media_send', mandateId: 'mnd_1', elevationGrantId: null, tainted: true } },
    { name: 'L3 clean text no mandate', tier: 'L3', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'none', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L4 clean text mandate-required wins over grant-auto', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'auto', expected: { initialStatus: 'pending_approval', approvalReason: 'default_policy', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L4 clean text mandate-auto wins over grant-required', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'required', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L4 clean text no mandate grant-required', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'required', expected: { initialStatus: 'pending_approval', approvalReason: 'default_policy', mandateId: null, elevationGrantId: 'elv_1', tainted: false } },
    { name: 'L4 clean text no mandate grant-auto', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'auto', expected: { initialStatus: 'queued', approvalReason: null, mandateId: null, elevationGrantId: 'elv_1', tainted: false } },
    { name: 'L4 tainted text no mandate grant-auto lethal', tier: 'L4', tainted: true, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'auto', expected: { initialStatus: 'pending_approval', approvalReason: 'lethal_trifecta', mandateId: null, elevationGrantId: 'elv_1', tainted: true } },
    { name: 'L4 clean media no mandate grant-auto media', tier: 'L4', tainted: false, action: 'send:media', aliasKind: 'dm', mandateMode: 'none', grantMode: 'auto', expected: { initialStatus: 'pending_approval', approvalReason: 'media_send', mandateId: null, elevationGrantId: 'elv_1', tainted: false } },
    { name: 'L4 clean text no mandate no grant', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'none', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L4 clean text expired mandate grant-auto wins', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', mandateExpired: true, grantMode: 'auto', expected: { initialStatus: 'queued', approvalReason: null, mandateId: null, elevationGrantId: 'elv_1', tainted: false } },
    { name: 'L4 clean text budget mandate grant-auto wins', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', mandateBudgetExhausted: true, grantMode: 'auto', expected: { initialStatus: 'queued', approvalReason: null, mandateId: null, elevationGrantId: 'elv_1', tainted: false } },
    { name: 'L4 clean text budget mandate no grant', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', mandateBudgetExhausted: true, grantMode: 'none', expected: { error: 'ERR_MANDATE_BUDGET_EXCEEDED' } },
    { name: 'L3 clean text group mandate-required', tier: 'L3', tainted: false, action: 'send:text', aliasKind: 'group', mandateMode: 'required', grantMode: 'none', expected: { initialStatus: 'pending_approval', approvalReason: 'group_send', mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L3 clean text group mandate-auto', tier: 'L3', tainted: false, action: 'send:text', aliasKind: 'group', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: false } },
    { name: 'L4 clean text group no mandate grant-auto whitelist', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'group', mandateMode: 'none', grantMode: 'auto', expected: { initialStatus: 'queued', approvalReason: null, mandateId: null, elevationGrantId: 'elv_1', tainted: false } },
    { name: 'L4 clean text auto alias all-except grant denied', tier: 'L4', tainted: false, action: 'send:text', aliasKind: 'auto', mandateMode: 'none', grantMode: 'all_except_required', expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L3 clean text mandate-required blacklisted', tier: 'L3', tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'required', grantMode: 'none', blacklisted: true, expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'legacy clean text no mandate blacklisted', tier: null, tainted: false, action: 'send:text', aliasKind: 'dm', mandateMode: 'none', grantMode: 'none', blacklisted: true, expected: { error: 'ERR_POLICY_DENIED' } },
    { name: 'L4 tainted media mandate-auto taint ignored under auto', tier: 'L4', tainted: true, action: 'send:media', aliasKind: 'dm', mandateMode: 'auto', grantMode: 'none', expected: { initialStatus: 'queued', approvalReason: null, mandateId: 'mnd_1', elevationGrantId: null, tainted: true } },
  ];

  it('replays the literal default-axes decision matrix (every tier, mandate/grant, text/media, tainted/clean, blacklisted/not)', () => {
    const account = makeAccount({ policyProfiles: ['mandate-scoped'] });
    for (const c of MATRIX) {
      const alias =
        c.aliasKind === 'group'
          ? makeGroupAlias()
          : c.aliasKind === 'auto'
            ? makeAlias({ id: 'al_auto', alias: 'auto_deadbeef1234', source: 'auto' })
            : makeAlias();
      const token = makeToken({
        scopes: ['send:text', 'send:media', 'send:menu'],
        permissionTier: c.tier,
        tainted: c.tainted,
      });
      const mandates =
        c.mandateMode === 'none'
          ? []
          : [
              makeMandate({
                aliasIds: [alias.id],
                approvalMode: c.mandateMode,
                ...(c.mandateExpired === true ? { expiresAt: PAST } : {}),
                ...(c.mandateBudgetExhausted === true ? { budgetRemaining: 0 } : {}),
              }),
            ];
      const grants =
        c.grantMode === 'none'
          ? []
          : [
              makeMatrixGrant(
                c.grantMode === 'all_except_required'
                  ? { targetMode: 'all_except_blacklist', aliasIds: [], approvalMode: 'required' }
                  : { aliasIds: [alias.id], approvalMode: c.grantMode },
              ),
            ];
      let actual: unknown;
      try {
        const decision = evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias,
          action: c.action,
          mandates,
          elevationGrants: grants,
          writeBlacklisted: c.blacklisted ?? false,
          now: NOW,
        });
        actual = {
          initialStatus: decision.initialStatus,
          approvalReason: decision.approvalReason ?? null,
          mandateId: decision.mandateId,
          elevationGrantId: decision.elevationGrantId ?? null,
          tainted: decision.tainted,
        };
      } catch (err) {
        expect(err).toBeInstanceOf(GatewayError);
        actual = { error: (err as GatewayError).code };
      }
      expect(actual, c.name).toEqual(c.expected);
    }
  });
});

describe('Policy Guard open-permission-axes: effective scope and open send path', () => {
  function makeOpenAccount(overrides?: Partial<PolicyAccountRecord>): PolicyAccountRecord {
    return makeAccount({
      policyProfiles: ['mandate-scoped'],
      writeScope: 'known_chats',
      openApproval: 'auto',
      mediaApproval: 'required',
      ...overrides,
    });
  }

  function makeOpenToken(overrides?: Partial<PolicyTokenRecord>): PolicyTokenRecord {
    return makeToken({
      scopes: ['send:text', 'send:media', 'send:menu', 'media:stage'],
      permissionTier: 'L4',
      writeCeiling: 'known_chats',
      tainted: false,
      ...overrides,
    });
  }

  function makeOpenGrant(overrides?: Partial<ElevationGrant>): ElevationGrant {
    return {
      id: 'elv_1',
      accountId: 'acc_1',
      tokenId: 'tok_a',
      actions: ['send:text', 'send:media', 'send:menu'],
      targetMode: 'whitelist',
      aliasIds: ['al_dm'],
      budgetTotal: 10,
      budgetRemaining: 5,
      rateLimit: null,
      approvalMode: 'required',
      approverAcr: 'phishing_resistant',
      reason: 'open test',
      expiresAt: FUTURE,
      revokedAt: null,
      createdAt: '2026-06-01T11:55:00.000Z',
      ...overrides,
    };
  }

  describe.each(['auto_sync_abcdef012345', 'auto_live_abcdef012345'])('open sends to history alias %s', (name) => {
    const shownMode = name.startsWith('auto_live_') ? 'all_except_blacklist' : 'full';
    const openInput = (accountOverrides?: Partial<PolicyAccountRecord>, aliasOverrides?: Partial<PolicyAliasRecord>) => {
      const account = makeOpenAccount({ readMode: shownMode, mediaApproval: 'auto', ...accountOverrides });
      return {
        token: makeOpenToken(), accountId: account.id, account, mandates: [], now: NOW,
        alias: makeAlias({ alias: name, source: 'auto', ...aliasOverrides }),
      };
    };

    it('always waits for owner approval, even with openApproval and mediaApproval auto', () => {
      expect(evaluateSendPolicy({ ...openInput(), action: 'send:text' })).toMatchObject({
        allowed: true, initialStatus: 'pending_approval', approvalReason: 'default_policy', authPath: 'open',
      });
      expect(evaluateSendPolicy({ ...openInput(), action: 'send:media' })).toMatchObject({
        initialStatus: 'pending_approval', approvalReason: 'media_send', authPath: 'open',
      });
      expect(evaluateSendPolicy({
        ...openInput(undefined, { type: 'group', jid: '120363000111222333@g.us' }), action: 'send:text',
      })).toMatchObject({ initialStatus: 'pending_approval', approvalReason: 'group_send', authPath: 'open' });
    });

    it('keeps the oracle-free denial when the alias is write-blacklisted or hidden by the read mode', () => {
      const denied = createOracleFreeWriteDeniedError();
      expect(() => evaluateSendPolicy({ ...openInput(), action: 'send:text', writeBlacklisted: true })).toThrow(denied);
      expect(() => evaluateSendPolicy({ ...openInput({ readMode: 'whitelist' }), action: 'send:text' })).toThrow(denied);
      expect(() => evaluateSendPolicy({ ...openInput({ readMode: undefined }), action: 'send:text' })).toThrow(denied);
      if (name.startsWith('auto_sync_')) {
        expect(() => evaluateSendPolicy({
          ...openInput({ readMode: 'all_except_blacklist' }), action: 'send:text',
        })).toThrow(denied);
      }
    });

    it('stays denied when the open path itself does not apply', () => {
      expect(() => evaluateSendPolicy({
        ...openInput(), token: makeOpenToken({ writeCeiling: 'mandate' }), action: 'send:text',
      })).toThrow(expect.objectContaining({ code: 'ERR_POLICY_DENIED' }));
      expect(() => evaluateSendPolicy({
        ...openInput({ writeScope: 'none' }), action: 'send:text',
      })).toThrow();
      expect(() => evaluateSendPolicy({
        ...openInput({ openApproval: 'elevation' }), action: 'send:text',
      })).toThrow(/openApproval is elevation/);
      expect(() => evaluateSendPolicy({
        ...openInput(), token: makeOpenToken({ readAliasIds: ['al_other'] }), action: 'send:text',
      })).toThrow(expect.objectContaining({ code: 'ERR_POLICY_DENIED' }));
    });

    it('does not let a wildcard grant cover it, but honours a whitelist grant and a mandate', () => {
      for (const action of ['send:text', 'send:media'] as const) {
        // The non-covering grant falls through to the open path: still owner approval.
        expect(evaluateSendPolicy({
          ...openInput(), action,
          elevationGrants: [makeOpenGrant({ targetMode: 'all_except_blacklist', aliasIds: [] })],
        })).toMatchObject({ initialStatus: 'pending_approval', authPath: 'open' });
      }
      expect(evaluateSendPolicy({
        ...openInput(), action: 'send:text', elevationGrants: [makeOpenGrant()],
      })).toMatchObject({ authPath: 'elevation', initialStatus: 'pending_approval' });
      expect(evaluateSendPolicy({
        ...openInput(), action: 'send:text', mandates: [makeMandate()],
      })).toMatchObject({ authPath: 'mandate' });
    });
  });

  it('an ordinary auto alias still queues automatically on the open path', () => {
    const account = makeOpenAccount({ readMode: 'full' });
    expect(evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, mandates: [], now: NOW,
      alias: makeAlias({ alias: 'auto_abcdef012345', source: 'auto' }), action: 'send:text',
    })).toMatchObject({ initialStatus: 'queued', authPath: 'open' });
  });

  it('resolveEffectiveWriteScope is the narrower of account and ceiling with narrow defaults', () => {
    expect(resolveEffectiveWriteScope({}, {})).toBe('mandate');
    expect(resolveEffectiveWriteScope(null, null)).toBe('mandate');
    expect(resolveEffectiveWriteScope({ writeScope: 'known_chats' }, {})).toBe('mandate');
    expect(resolveEffectiveWriteScope({ writeScope: 'known_chats' }, { writeCeiling: 'known_chats' })).toBe('known_chats');
    expect(resolveEffectiveWriteScope({ writeScope: 'known_chats' }, { writeCeiling: 'mandate' })).toBe('mandate');
    expect(resolveEffectiveWriteScope({ writeScope: 'mandate' }, { writeCeiling: 'known_chats' })).toBe('mandate');
    expect(resolveEffectiveWriteScope({ writeScope: 'none' }, { writeCeiling: 'known_chats' })).toBe('none');
    expect(resolveEffectiveWriteScope({ writeScope: 'none' }, {})).toBe('none');
    expect(resolveEffectiveWriteScope({ writeScope: null }, { writeCeiling: null })).toBe('mandate');
  });

  it('open account does not widen a token left at the default ceiling', () => {
    const account = makeOpenAccount();
    const alias = makeAlias();
    for (const token of [
      makeOpenToken({ writeCeiling: undefined }),
      makeOpenToken({ writeCeiling: 'mandate' }),
    ]) {
      expectGatewayError(
        () =>
          evaluateSendPolicy({
            token, accountId: account.id, account, alias, action: 'send:text', mandates: [], now: NOW,
          }),
        'ERR_POLICY_DENIED',
      );
    }
  });

  it('write scope none denies a send that has a mandate', () => {
    const account = makeOpenAccount({ writeScope: 'none' });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [makeMandate()], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('open account with read-only profile still denies', () => {
    const account = makeOpenAccount({ policyProfiles: ['read-only'] });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('open path applies only with the mandate-scoped profile (authPath policy otherwise)', () => {
    const account = makeOpenAccount({ policyProfiles: ['group-allowlist'] });
    const decision = evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, alias: makeGroupAlias(),
      action: 'send:text', mandates: [], now: NOW,
    });
    expect(decision.authPath).toBe('policy');
    expect(decision.initialStatus).toBe('pending_approval');
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('open path queues a send with no mandate', () => {
    const account = makeOpenAccount();
    const decision = evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [], now: NOW,
    });
    expect(decision).toEqual({
      allowed: true, initialStatus: 'queued', mandateId: null, authPath: 'open', tainted: false,
    });
    // The open path is not L4-only: an L3 opted-in token queues the same way.
    const l3Decision = evaluateSendPolicy({
      token: makeOpenToken({ permissionTier: 'L3' }), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [], now: NOW,
    });
    expect(l3Decision.initialStatus).toBe('queued');
    expect(l3Decision.authPath).toBe('open');
  });

  it('open path respects the token readAliasIds scope; a mandate for another alias still works', () => {
    const account = makeOpenAccount();
    const aliasA = makeAlias({ id: 'al_a' });
    const aliasB = makeAlias({ id: 'al_b' });
    const token = makeOpenToken({ readAliasIds: ['al_a'] });

    const inScope = evaluateSendPolicy({
      token, accountId: account.id, account, alias: aliasA, action: 'send:text', mandates: [], now: NOW,
    });
    expect(inScope.initialStatus).toBe('queued');
    expect(inScope.authPath).toBe('open');

    const outOfScope = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token, accountId: account.id, account, alias: aliasB, action: 'send:text', mandates: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
    const noMandateClosed = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token, accountId: 'acc_1', account: makeOpenAccount({ writeScope: 'mandate' }),
          alias: aliasB, action: 'send:text', mandates: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
    expect(outOfScope.code).toBe(noMandateClosed.code);

    const viaMandate = evaluateSendPolicy({
      token, accountId: account.id, account, alias: aliasB, action: 'send:text',
      mandates: [makeMandate({ aliasIds: ['al_b'] })], now: NOW,
    });
    expect(viaMandate.authPath).toBe('mandate');
  });

  it('open path with required approval creates pending_approval', () => {
    const account = makeOpenAccount({ openApproval: 'required' });
    const decision = evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [], now: NOW,
    });
    expect(decision).toEqual({
      allowed: true,
      initialStatus: 'pending_approval',
      approvalReason: 'default_policy',
      mandateId: null,
      authPath: 'open',
      tainted: false,
    });
  });

  it('a required mandate is not turned into auto by an open account', () => {
    const account = makeOpenAccount();
    const decision = evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text',
      mandates: [makeMandate({ approvalMode: 'required', aliasIds: ['al_dm'] })],
      now: NOW,
    });
    expect(decision.initialStatus).toBe('pending_approval');
    expect(decision.authPath).toBe('mandate');
    expect(decision.mandateId).toBe('mnd_1');
    // The mandate's own rolling rate limit still applies on an open account.
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text',
          mandates: [
            makeMandate({
              aliasIds: ['al_dm'], approvalMode: 'required',
              rateLimit: { count: 1, periodSeconds: 3600 },
            }),
          ],
          mandateRateUsedInWindow: 1,
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
  });

  it('exhausted mandate does not fall through to the open path', () => {
    const account = makeOpenAccount();
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text',
          mandates: [makeMandate({ aliasIds: ['al_dm'], budgetRemaining: 0 })],
          now: NOW,
        }),
      'ERR_MANDATE_BUDGET_EXCEEDED',
    );
  });

  it('rate-limited mandate does not fall through to the open path', () => {
    const account = makeOpenAccount();
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text',
          mandates: [
            makeMandate({ aliasIds: ['al_dm'], rateLimit: { count: 1, periodSeconds: 3600 } }),
          ],
          mandateRateUsedInWindow: 1,
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
  });

  it('revoked or expired mandate does not block the open path', () => {
    const account = makeOpenAccount();
    for (const mandate of [
      makeMandate({ aliasIds: ['al_dm'], revokedAt: PAST }),
      makeMandate({ aliasIds: ['al_dm'], expiresAt: PAST }),
    ]) {
      const decision = evaluateSendPolicy({
        token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
        action: 'send:text', mandates: [mandate], now: NOW,
      });
      expect(decision.initialStatus).toBe('queued');
      expect(decision.authPath).toBe('open');
      expect(decision.mandateId).toBeNull();
    }
  });

  it('blacklisted alias stays denied on the open path', () => {
    const account = makeOpenAccount();
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [], writeBlacklisted: true, now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('open approval elevation leaves grants as the only route', () => {
    const account = makeOpenAccount({ openApproval: 'elevation' });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [], elevationGrants: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
    const granted = evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [], elevationGrants: [makeOpenGrant()], now: NOW,
    });
    expect(granted.authPath).toBe('elevation');
    expect(granted.initialStatus).toBe('pending_approval');
  });

  it('media on the open path waits for approval by default and queues when mediaApproval is auto', () => {
    const account = makeOpenAccount({ mediaApproval: 'required' });
    const pending = evaluateSendPolicy({
      token: makeOpenToken(), accountId: account.id, account, alias: makeAlias(),
      action: 'send:media', mandates: [], now: NOW,
    });
    expect(pending.initialStatus).toBe('pending_approval');
    expect(pending.approvalReason).toBe('media_send');
    expect(pending.authPath).toBe('open');

    const autoAccount = makeOpenAccount({ mediaApproval: 'auto' });
    const queued = evaluateSendPolicy({
      token: makeOpenToken(), accountId: autoAccount.id, account: autoAccount, alias: makeAlias(),
      action: 'send:media', mandates: [], now: NOW,
    });
    expect(queued.initialStatus).toBe('queued');
    expect(queued.authPath).toBe('open');
  });

  it('tainted token queues on the auto open path and is audited (tainted + authPath open)', () => {
    const account = makeOpenAccount();
    const decision = evaluateSendPolicy({
      token: makeOpenToken({ tainted: true }), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [], now: NOW,
    });
    expect(decision.initialStatus).toBe('queued');
    expect(decision.tainted).toBe(true);
    expect(decision.authPath).toBe('open');
  });

  it('L2 clamp keeps an auto open-path send pending', () => {
    const account = makeOpenAccount();
    const decision = evaluateSendPolicy({
      token: makeOpenToken({ permissionTier: 'L2', scopes: ['send:text', 'send:media'] }),
      accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [], now: NOW,
    });
    expect(decision.initialStatus).toBe('pending_approval');
    expect(decision.approvalReason).toBe('default_policy');
    expect(decision.authPath).toBe('open');
  });

  it('staging denied when write scope is none', () => {
    const account = makeOpenAccount({ writeScope: 'none' });
    expectGatewayError(
      () =>
        evaluateMediaStagePolicy({
          token: makeOpenToken(), accountId: account.id, account, mandates: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('staging allowed on an open account without a mandate and denied under elevation openApproval', () => {
    const requiredAccount = makeOpenAccount({ openApproval: 'required' });
    expect(
      evaluateMediaStagePolicy({
        token: makeOpenToken(), accountId: requiredAccount.id, account: requiredAccount,
        mandates: [], elevationGrants: [], now: NOW,
      }),
    ).toEqual({ allowed: true });

    const elevationAccount = makeOpenAccount({ openApproval: 'elevation' });
    expectGatewayError(
      () =>
        evaluateMediaStagePolicy({
          token: makeOpenToken(), accountId: elevationAccount.id, account: elevationAccount,
          mandates: [], elevationGrants: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('staging follows existing mandate rules (active mandate allows, no open scope denies)', () => {
    const account = makeAccount({ policyProfiles: ['mandate-scoped'] });
    const token = makeOpenToken({ writeCeiling: 'mandate' });
    expect(
      evaluateMediaStagePolicy({
        token, accountId: account.id, account,
        mandates: [makeMandate({ actions: ['send:media'] })], now: NOW,
      }),
    ).toEqual({ allowed: true });
    expectGatewayError(
      () =>
        evaluateMediaStagePolicy({
          token, accountId: account.id, account, mandates: [], now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });
});

describe('Policy Guard open-permission-axes: account send quota', () => {
  function usageGetter(
    byWindow: Readonly<Record<number, { count: number; distinctAliases: number; targetAliasAlreadyCounted: boolean }>>,
  ) {
    return (windowSeconds: number) =>
      byWindow[windowSeconds] ?? { count: 0, distinctAliases: 0, targetAliasAlreadyCounted: false };
  }

  function quotaAccount(quota: PolicyAccountRecord['sendQuota']): PolicyAccountRecord {
    return makeAccount({
      policyProfiles: ['mandate-scoped'],
      writeScope: 'known_chats',
      openApproval: 'auto',
      sendQuota: quota,
    });
  }

  function quotaToken(overrides?: Partial<PolicyTokenRecord>): PolicyTokenRecord {
    return makeToken({
      scopes: ['send:text', 'send:media'],
      permissionTier: 'L4',
      writeCeiling: 'known_chats',
      tainted: false,
      ...overrides,
    });
  }

  it('denied send is not reported as rate limited (quota runs after authorization)', () => {
    const account = quotaAccount({ perHour: 1 });
    const hotGetter = usageGetter({ 3600: { count: 99, distinctAliases: 1, targetAliasAlreadyCounted: true } });
    // Blacklisted: Layer 0 denial wins over quota.
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: quotaToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [], writeBlacklisted: true,
          getAccountUsageInWindow: hotGetter, now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
    // Exhausted mandate budget wins over quota (and blocks open fall-through).
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: quotaToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text',
          mandates: [makeMandate({ aliasIds: ['al_dm'], budgetRemaining: 0 })],
          getAccountUsageInWindow: hotGetter, now: NOW,
        }),
      'ERR_MANDATE_BUDGET_EXCEEDED',
    );
    // writeScope none wins over quota.
    const noneAccount = quotaAccount({ perHour: 1 });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: quotaToken(), accountId: noneAccount.id,
          account: { ...noneAccount, writeScope: 'none' }, alias: makeAlias(),
          action: 'send:text', mandates: [makeMandate({ aliasIds: ['al_dm'] })],
          getAccountUsageInWindow: hotGetter, now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('two tokens share the account quota', () => {
    const account = quotaAccount({ perHour: 2 });
    // Getter reflects account-wide usage (token A already sent two).
    const err = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: quotaToken({ id: 'tok_b' }), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [],
          getAccountUsageInWindow: usageGetter({
            3600: { count: 2, distinctAliases: 1, targetAliasAlreadyCounted: true },
          }),
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
    expect(err.retryable).toBe(true);
    const allowed = evaluateSendPolicy({
      token: quotaToken({ id: 'tok_b' }), accountId: account.id, account, alias: makeAlias(),
      action: 'send:text', mandates: [],
      getAccountUsageInWindow: usageGetter({
        3600: { count: 1, distinctAliases: 1, targetAliasAlreadyCounted: true },
      }),
      now: NOW,
    });
    expect(allowed.initialStatus).toBe('queued');
    expect(allowed.authPath).toBe('open');
  });

  it('distinct recipient limit rejects only a new alias', () => {
    const account = quotaAccount({ distinctRecipientsPerDay: 1 });
    const mandateToken = makeToken({ scopes: ['send:text'] });
    const base = {
      token: mandateToken, accountId: account.id, account: { ...account, writeScope: 'mandate' },
      alias: makeAlias(), action: 'send:text' as const,
      mandates: [makeMandate({ aliasIds: ['al_dm'] })], now: NOW,
    };
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          ...base,
          getAccountUsageInWindow: usageGetter({
            86400: { count: 1, distinctAliases: 1, targetAliasAlreadyCounted: false },
          }),
        }),
      'ERR_RATE_LIMITED',
    );
    const allowed = evaluateSendPolicy({
      ...base,
      getAccountUsageInWindow: usageGetter({
        86400: { count: 1, distinctAliases: 1, targetAliasAlreadyCounted: true },
      }),
    });
    expect(allowed.allowed).toBe(true);
    expect(allowed.authPath).toBe('mandate');
  });

  it('assertAccountWithinSendQuota: empty quota is unlimited, configured quota needs a getter', () => {
    expect(() => {
      assertAccountWithinSendQuota({ sendQuota: {} });
    }).not.toThrow();
    expect(() => {
      assertAccountWithinSendQuota({});
    }).not.toThrow();
    expect(() => {
      assertAccountWithinSendQuota({ sendQuota: null });
    }).not.toThrow();
    expectGatewayError(() => {
      assertAccountWithinSendQuota({ sendQuota: { perMinute: 1 } });
    }, 'ERR_VALIDATION');
    expectGatewayError(() => {
      assertAccountWithinSendQuota({
        sendQuota: { perMinute: 1 },
        getAccountUsageInWindow: usageGetter({
          60: { count: 1, distinctAliases: 1, targetAliasAlreadyCounted: true },
        }),
        targetAliasId: 'al_dm',
      });
    }, 'ERR_RATE_LIMITED');
  });

  it('perMinute and perDay windows are enforced through the getter', () => {
    const account = quotaAccount({ perMinute: 1, perDay: 3 });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: quotaToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [],
          getAccountUsageInWindow: usageGetter({
            60: { count: 1, distinctAliases: 1, targetAliasAlreadyCounted: true },
            86400: { count: 0, distinctAliases: 0, targetAliasAlreadyCounted: false },
          }),
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: quotaToken(), accountId: account.id, account, alias: makeAlias(),
          action: 'send:text', mandates: [],
          getAccountUsageInWindow: usageGetter({
            60: { count: 0, distinctAliases: 0, targetAliasAlreadyCounted: false },
            86400: { count: 3, distinctAliases: 1, targetAliasAlreadyCounted: true },
          }),
          now: NOW,
        }),
      'ERR_RATE_LIMITED',
    );
  });
});

describe('Policy Guard open-permission-axes: approve/claim re-evaluation', () => {
  function reevalAccount(overrides?: Partial<PolicyAccountRecord>): PolicyAccountRecord {
    return makeAccount({
      policyProfiles: ['mandate-scoped'],
      writeScope: 'known_chats',
      openApproval: 'auto',
      mediaApproval: 'auto',
      ...overrides,
    });
  }

  function reevalToken(overrides?: Partial<PolicyTokenRecord>): PolicyTokenRecord {
    return makeToken({
      scopes: ['send:text', 'send:media'],
      permissionTier: 'L4',
      writeCeiling: 'known_chats',
      tainted: false,
      ...overrides,
    });
  }

  function openOutbox(overrides?: Partial<Parameters<typeof reevaluateOutboxAuthorization>[0]['outbox']>) {
    return {
      id: 'obx_open',
      accountId: 'acc_1',
      aliasId: 'al_dm',
      tokenId: 'tok_a',
      mandateId: null,
      elevationGrantId: null,
      authPath: 'open' as const,
      ownerApprovedAt: null,
      action: 'send:text' as const,
      budgetDebited: false,
      ...overrides,
    };
  }

  const noCandidates = { mandates: [], elevationGrants: [] };

  it('fails closed when the open-path authorization snapshot is missing', () => {
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim', outbox: openOutbox(), token: reevalToken(),
        account: reevalAccount(), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_VALIDATION' });
  });

  it('checks mandate coverage even when its budget is exhausted and ignores revoked mandates', () => {
    const mandate = makeMandate({ aliasIds: ['al_dm'], budgetRemaining: 0 });
    for (const phase of ['approve', 'claim'] as const) {
      const input = {
        phase, outbox: openOutbox({ ownerApprovedAt: NOW }), token: reevalToken(),
        account: reevalAccount(), alias: makeAlias(), now: NOW,
      };
      expect(reevaluateOutboxAuthorization({
        ...input,
        openCandidates: { mandates: [mandate], elevationGrants: [] },
      })).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
      expect(reevaluateOutboxAuthorization({
        ...input,
        openCandidates: { mandates: [{ ...mandate, revokedAt: NOW }], elevationGrants: [] },
      })).toEqual({ allowed: true });
    }
  });

  describe.each(['auto_sync_abcdef012345', 'auto_live_abcdef012345'])('queued open rows for history alias %s', (name) => {
    const shownMode = name.startsWith('auto_live_') ? 'all_except_blacklist' : 'full';
    const reeval = (
      phase: 'approve' | 'claim',
      outboxOverrides?: Parameters<typeof openOutbox>[0],
      accountOverrides?: Partial<PolicyAccountRecord>,
    ) => reevaluateOutboxAuthorization({
      openCandidates: noCandidates,
      phase, outbox: openOutbox(outboxOverrides), token: reevalToken(),
      account: reevalAccount({ readMode: shownMode, ...accountOverrides }),
      alias: makeAlias({ alias: name, source: 'auto' }), now: NOW,
    });
    const denied = { allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' };

    it('is denied at claim without owner approval even under openApproval auto', () => {
      expect(reeval('claim')).toMatchObject(denied);
    });

    it('is allowed at approve, and at claim once the owner approved', () => {
      expect(reeval('approve')).toEqual({ allowed: true });
      expect(reeval('claim', { ownerApprovedAt: NOW })).toEqual({ allowed: true });
    });

    it('is denied again once the read mode hides the alias', () => {
      for (const phase of ['approve', 'claim'] as const) {
        expect(reeval(phase, { ownerApprovedAt: NOW }, { readMode: 'whitelist' })).toMatchObject(denied);
      }
    });

    it('is denied when the row is not on the open path', () => {
      for (const phase of ['approve', 'claim'] as const) {
        expect(reeval(phase, { authPath: 'policy', ownerApprovedAt: NOW })).toMatchObject(denied);
      }
    });
  });

  it('auto open-path row passes claim without owner approval', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox(), token: reevalToken(),
        account: reevalAccount(), alias: makeAlias(), now: NOW,
      }),
    ).toEqual({ allowed: true });
  });

  it('moving from auto to required denies an unapproved queued row', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox(), token: reevalToken(),
        account: reevalAccount({ openApproval: 'required' }), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', cancelReason: 'policy_reeval', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('open-path row created under required passes claim once owner-approved', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox({ ownerApprovedAt: NOW }), token: reevalToken(),
        account: reevalAccount({ openApproval: 'required' }), alias: makeAlias(), now: NOW,
      }),
    ).toEqual({ allowed: true });
  });

  it('narrowing media approval denies an unapproved queued media row', () => {
    const outbox = openOutbox({ action: 'send:media' });
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox, token: reevalToken(),
        account: reevalAccount({ mediaApproval: 'auto' }), alias: makeAlias(), now: NOW,
      }),
    ).toEqual({ allowed: true });
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox, token: reevalToken(),
        account: reevalAccount({ mediaApproval: 'required' }), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('legacy token open-path row follows the same approval rule', () => {
    const legacy = reevalToken({ permissionTier: null });
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox(), token: legacy,
        account: reevalAccount({ openApproval: 'required' }), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox(), token: legacy,
        account: reevalAccount({ openApproval: 'auto' }), alias: makeAlias(), now: NOW,
      }),
    ).toEqual({ allowed: true });
  });

  it('narrowing the account stops a queued open-path row (writeScope mandate at claim)', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox(), token: reevalToken(),
        account: reevalAccount({ writeScope: 'mandate' }), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', cancelReason: 'policy_reeval', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('moving to openApproval elevation stops open-path rows at approve and at claim, even owner-approved', () => {
    const account = reevalAccount({ openApproval: 'elevation' });
    for (const [phase, outbox] of [
      ['approve', openOutbox()],
      ['claim', openOutbox({ ownerApprovedAt: NOW })],
    ] as const) {
      expect(
        reevaluateOutboxAuthorization({
          openCandidates: noCandidates,
          phase, outbox, token: reevalToken(), account, alias: makeAlias(), now: NOW,
        }),
      ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
    }
  });

  it('lowering the token ceiling stops a pending open-path row at approve', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'approve', outbox: openOutbox(), token: reevalToken({ writeCeiling: 'mandate' }),
        account: reevalAccount(), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('token readAliasIds that excludes the row alias denies an open-path row at approve and claim', () => {
    for (const phase of ['approve', 'claim'] as const) {
      expect(
        reevaluateOutboxAuthorization({
          openCandidates: noCandidates,
          phase, outbox: openOutbox({ aliasId: 'al_b', ownerApprovedAt: NOW }),
          token: reevalToken({ readAliasIds: ['al_a'] }),
          account: reevalAccount(), alias: makeAlias({ id: 'al_b' }), now: NOW,
        }),
      ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
    }
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox({ aliasId: 'al_a' }),
        token: reevalToken({ readAliasIds: ['al_a'] }),
        account: reevalAccount(), alias: makeAlias({ id: 'al_a' }), now: NOW,
      }),
    ).toEqual({ allowed: true });
  });

  it('write scope none denies a queued mandate-backed row at claim', () => {
    const mandate = makeMandate({ aliasIds: ['al_dm'] });
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: 'obx_m', accountId: 'acc_1', aliasId: 'al_dm', tokenId: 'tok_a',
          mandateId: mandate.id, authPath: 'mandate', action: 'send:text', budgetDebited: true,
        },
        token: reevalToken(), account: reevalAccount({ writeScope: 'none' }),
        alias: makeAlias(), mandate, now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
    // ... and every other path, including open rows under required approval.
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'approve', outbox: openOutbox({ ownerApprovedAt: NOW }), token: reevalToken(),
        account: reevalAccount({ writeScope: 'none', openApproval: 'required' }),
        alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('new blacklist denies an open-path row at re-evaluation', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox(), token: reevalToken(),
        account: reevalAccount(), alias: makeAlias(), writeBlacklisted: true, now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('open-path row no longer qualifies when the profile loses mandate-scoped', () => {
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'claim', outbox: openOutbox({ aliasId: 'al_grp' }), token: reevalToken(),
        account: reevalAccount({ policyProfiles: ['group-allowlist'] }),
        alias: makeGroupAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('group-allowlist row without a mandate keeps working and needs approval (authPath policy)', () => {
    const account = makeAccount({ policyProfiles: ['group-allowlist'] });
    const token = makeToken({ scopes: ['send:text'], permissionTier: 'L3' });
    const row = {
      id: 'obx_grp', accountId: account.id, aliasId: 'al_grp', tokenId: token.id,
      mandateId: null, elevationGrantId: null, authPath: 'policy' as const,
      ownerApprovedAt: null, action: 'send:text' as const, budgetDebited: false,
    };
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim', outbox: row, token, account, alias: makeGroupAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim', outbox: { ...row, ownerApprovedAt: NOW }, token, account,
        alias: makeGroupAlias(), now: NOW,
      }),
    ).toEqual({ allowed: true });
  });

  it('legacy rows with null authPath keep existing re-evaluation logic', () => {
    const mandate = makeMandate({ aliasIds: ['al_dm'] });
    // Mandate-backed legacy row passes at claim.
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: 'obx_leg', accountId: 'acc_1', aliasId: 'al_dm', tokenId: 'tok_a',
          mandateId: mandate.id, authPath: null, action: 'send:text', budgetDebited: true,
        },
        token: makeToken({ scopes: ['send:text'] }), account: makeAccount(),
        alias: makeAlias(), mandate, now: NOW,
      }),
    ).toEqual({ allowed: true });
    // L3 row with null ids and null authPath is NOT treated as open.
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: 'obx_leg2', accountId: 'acc_1', aliasId: 'al_dm', tokenId: 'tok_a',
          mandateId: null, elevationGrantId: null, authPath: null,
          ownerApprovedAt: null, action: 'send:text', budgetDebited: false,
        },
        token: makeToken({ scopes: ['send:text'], permissionTier: 'L3' }),
        account: makeAccount(), alias: makeAlias(), now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });

  it('quota exhausted at claim defers the row (skip, stays queued) for open and mandate rows', () => {
    const account = reevalAccount({ sendQuota: { perHour: 1 } });
    const exhausted = () => ({ count: 1, distinctAliases: 1, targetAliasAlreadyCounted: true });
    const deferred = reevaluateOutboxAuthorization({
      openCandidates: noCandidates,
      phase: 'claim', outbox: openOutbox(), token: reevalToken(), account,
      alias: makeAlias(), getAccountUsageInWindow: exhausted, now: NOW,
    });
    expect(deferred).toMatchObject({
      allowed: false, claimAction: 'skip', retryable: true, errorCode: 'ERR_RATE_LIMITED',
    });
    expect('cancelReason' in deferred).toBe(false);

    const mandate = makeMandate({ aliasIds: ['al_dm'] });
    const mandateDeferred = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_mq', accountId: 'acc_1', aliasId: 'al_dm', tokenId: 'tok_a',
        mandateId: mandate.id, authPath: 'mandate', action: 'send:text', budgetDebited: true,
      },
      token: reevalToken(), account, alias: makeAlias(), mandate,
      getAccountUsageInWindow: exhausted, now: NOW,
    });
    expect(mandateDeferred).toMatchObject({
      allowed: false, claimAction: 'skip', retryable: true, errorCode: 'ERR_RATE_LIMITED',
    });

    // Approve phase does not defer on quota; it moves the row to queued.
    expect(
      reevaluateOutboxAuthorization({
        openCandidates: noCandidates,
        phase: 'approve', outbox: openOutbox({ ownerApprovedAt: NOW }), token: reevalToken(),
        account, alias: makeAlias(), getAccountUsageInWindow: exhausted, now: NOW,
      }),
    ).toEqual({ allowed: true });
  });

  it('claim quota getter is called excluding the row being claimed', () => {
    const seen: string[] = [];
    const res = reevaluateOutboxAuthorization({
      openCandidates: noCandidates,
      phase: 'claim', outbox: openOutbox(), token: reevalToken(),
      account: reevalAccount({ sendQuota: { perHour: 5 } }), alias: makeAlias(),
      getAccountUsageInWindow: (windowSeconds, opts) => {
        seen.push(`${windowSeconds}:${opts?.excludeOutboxId ?? ''}:${opts?.targetAliasId ?? ''}`);
        return { count: 0, distinctAliases: 0, targetAliasAlreadyCounted: false };
      },
      now: NOW,
    });
    expect(res).toEqual({ allowed: true });
    expect(seen).toEqual(['3600:obx_open:al_dm']);
  });
});

describe('Policy Guard: evaluateMediaDownloadPolicy open-read fallback', () => {
  const dlToken = () => makeToken({ scopes: ['media:download'], permissionTier: 'L1' });

  it('mandate-scoped + readMode all_except_blacklist allows download without mandate', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    const decision = evaluateMediaDownloadPolicy({
      token: dlToken(),
      accountId: account.id,
      account,
      alias: makeAlias(),
      mandates: [],
      now: NOW,
    });
    expect(decision).toEqual({
      allowed: true,
      mustTaintToken: true,
      mandateId: null,
    });
  });

  it('mandate-scoped + readMode whitelist or omitted still denies without mandate', () => {
    for (const readMode of ['whitelist', undefined] as const) {
      const account = makeAccount({
        policyProfiles: ['mandate-scoped'],
        ...(readMode !== undefined ? { readMode } : {}),
      });
      expectGatewayError(
        () =>
          evaluateMediaDownloadPolicy({
            token: dlToken(),
            accountId: account.id,
            account,
            alias: makeAlias(),
            mandates: [],
            now: NOW,
          }),
        'ERR_POLICY_DENIED',
      );
    }
  });

  it('mandate-scoped + all_except_blacklist does not fall through when requestedMandateId is explicitly pinned', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: dlToken(),
          accountId: account.id,
          account,
          alias: makeAlias(),
          mandates: [],
          requestedMandateId: 'mnd_missing',
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('mandate-scoped + all_except_blacklist does not fall through when matching mandate budget is exhausted', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    const exhaustedMandate = makeMandate({
      actions: ['media:download'],
      budgetTotal: 1,
      budgetRemaining: 0,
    });
    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: dlToken(),
          accountId: account.id,
          account,
          alias: makeAlias(),
          mandates: [exhaustedMandate],
          now: NOW,
        }),
      'ERR_MANDATE_BUDGET_EXCEEDED',
    );
  });

  it('mandate-scoped + all_except_blacklist falls through on expired or revoked mandate', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    const expiredMandate = makeMandate({
      id: 'mnd_expired',
      actions: ['media:download'],
      expiresAt: PAST,
    });
    const revokedMandate = makeMandate({
      id: 'mnd_revoked',
      actions: ['media:download'],
      revokedAt: PAST,
    });

    for (const mandate of [expiredMandate, revokedMandate]) {
      const decision = evaluateMediaDownloadPolicy({
        token: dlToken(),
        accountId: account.id,
        account,
        alias: makeAlias(),
        mandates: [mandate],
        now: NOW,
      });
      expect(decision).toEqual({
        allowed: true,
        mustTaintToken: true,
        mandateId: null,
      });
    }
  });

  it('mandate-scoped + all_except_blacklist returns mandateId when an active matching mandate exists', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    const activeMandate = makeMandate({
      id: 'mnd_active_dl',
      actions: ['media:download'],
    });
    const decision = evaluateMediaDownloadPolicy({
      token: dlToken(),
      accountId: account.id,
      account,
      alias: makeAlias(),
      mandates: [activeMandate],
      now: NOW,
    });
    expect(decision).toEqual({
      allowed: true,
      mustTaintToken: true,
      mandateId: 'mnd_active_dl',
    });
  });

  it('readAliasIds scoping still returns oracle-free ERR_FORBIDDEN under all_except_blacklist', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    const scopedToken = makeToken({
      scopes: ['media:download'],
      permissionTier: 'L1',
      readAliasIds: ['al_allowed'],
    });
    const unauthErr = expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: scopedToken,
          accountId: account.id,
          account,
          alias: makeAlias({ id: 'al_other' }),
          mandates: [],
          now: NOW,
        }),
      'ERR_FORBIDDEN',
    );
    const missingErr = expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: scopedToken,
          accountId: account.id,
          account,
          alias: null,
          mandates: [],
          now: NOW,
        }),
      'ERR_FORBIDDEN',
    );
    expect(unauthErr.toEnvelope()).toEqual(missingErr.toEnvelope());
    expect(unauthErr.details).toBeUndefined();
  });

  it('self-chat still throws ERR_FORBIDDEN_SELF_CHAT under all_except_blacklist', () => {
    const account = makeAccount({
      policyProfiles: ['mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: dlToken(),
          accountId: account.id,
          account,
          alias: makeAlias({ jid: '15550001111@s.whatsapp.net' }),
          mandates: [],
          now: NOW,
        }),
      'ERR_FORBIDDEN_SELF_CHAT',
    );
  });

  it('group-allowlist still denies non-allowlisted group under all_except_blacklist', () => {
    const account = makeAccount({
      policyProfiles: ['group-allowlist', 'mandate-scoped'],
      readMode: 'all_except_blacklist',
    });
    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: dlToken(),
          accountId: account.id,
          account,
          alias: makeGroupAlias({ allowlisted: false }),
          mandates: [],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });

  it('read-only + all_except_blacklist allows download without allowMediaDownload, while whitelist still denies', () => {
    const openReadOnlyAccount = makeAccount({
      policyProfiles: ['read-only'],
      readMode: 'all_except_blacklist',
    });
    expect(
      evaluateMediaDownloadPolicy({
        token: dlToken(),
        accountId: openReadOnlyAccount.id,
        account: openReadOnlyAccount,
        alias: makeAlias(),
        mandates: [],
        now: NOW,
      }),
    ).toEqual({
      allowed: true,
      mustTaintToken: true,
      mandateId: null,
    });

    const whitelistReadOnlyAccount = makeAccount({
      policyProfiles: ['read-only'],
      readMode: 'whitelist',
    });
    expectGatewayError(
      () =>
        evaluateMediaDownloadPolicy({
          token: dlToken(),
          accountId: whitelistReadOnlyAccount.id,
          account: whitelistReadOnlyAccount,
          alias: makeAlias(),
          mandates: [],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
  });
});
