import {
  GatewayError,
  MAX_BATCH_STEP_UP_OPS,
  MAX_ELEVATION_PENDING_APPROVAL_TTL_MS,
  MCP_TOOL_NAMES,
  PERSONAL_DEFAULT_MANDATE_RATE_LIMIT,
  type BatchStepUpOperation,
  type ElevationGrant,
  type Mandate,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  StepUpEngine,
  TIER_ALLOWED_SCOPES,
  assertBatchAllowedForAcr,
  assertStepUpAssuranceSatisfied,
  assertTokenScopeForTool,
  computeAutoAliasName,
  computeStepUpOpHash,
  createOracleFreeWriteDeniedError,
  deriveStepUpAcr,
  evaluatePersonalElevationGuardrails,
  evaluateSendPolicy,
  generateTotpCode,
  hashCapabilityToken,
  introspectCapabilityToken,
  isAccountAutoAliasEligible,
  isAutoAliasAllowedJid,
  isTierUpgrade,
  isToolAuthorizedByToken,
  reevaluateOutboxAuthorization,
  resolveElevationApprovalDecision,
  shouldTaintOnIssuance,
  validateElevationGrantCreateInput,
  validateTokenScopesForTier,
  type PolicyAccountRecord,
  type PolicyAliasRecord,
  type PolicyTokenRecord,
} from '../src/index.js';

const NOW = '2026-06-01T12:00:00.000Z';
const NOW_MS = Date.parse(NOW);
const PLUS_30M = new Date(NOW_MS + 30 * 60 * 1000).toISOString();
const FUTURE = '2026-06-02T12:00:00.000Z';
const PAST = '2026-05-31T12:00:00.000Z';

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

function makeAccount(overrides?: Partial<PolicyAccountRecord>): PolicyAccountRecord {
  return {
    id: 'acc_1',
    role: 'bot',
    readMode: 'whitelist',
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
    source: 'owner',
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
    tainted: overrides?.tainted ?? shouldTaintOnIssuance(scopes),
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
    aliasIds: ['al_dm'],
    actions: ['send:text', 'send:media', 'send:menu'],
    budgetTotal: 10,
    budgetRemaining: 5,
    expiresAt: FUTURE,
    revokedAt: null,
    approvalMode: 'required',
    createdAt: '2026-06-01T00:00:00.000Z',
    ...overrides,
  };
}

function makeElevationGrant(overrides?: Partial<ElevationGrant>): ElevationGrant {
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
    reason: 'Temporary customer follow-up',
    expiresAt: PLUS_30M,
    revokedAt: null,
    createdAt: '2026-06-01T11:55:00.000Z',
    ...overrides,
  };
}

describe('V1.3 C1: Lethal Trifecta Prevention on Elevation Grants & Auto-Aliases', () => {
  it('forces pending_approval for tainted tokens and send:media even under approvalMode=auto whitelist grants', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const taintedL4 = makeToken({
      scopes: ['read', 'send:text', 'send:media'],
      permissionTier: 'L4',
    });
    const untaintedL4 = makeToken({
      scopes: ['send:text', 'send:media'],
      permissionTier: 'L4',
    });
    const autoGrant = makeElevationGrant({
      targetMode: 'whitelist',
      aliasIds: ['al_dm'],
      approvalMode: 'auto',
    });

    // Tainted token + auto elevation grant -> MUST land in pending_approval (lethal_trifecta)
    const taintedDecision = evaluateSendPolicy({
      token: taintedL4,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [],
      elevationGrants: [autoGrant],
      now: NOW,
    });
    expect(taintedDecision).toEqual({
      allowed: true,
      initialStatus: 'pending_approval',
      approvalReason: 'lethal_trifecta',
      mandateId: null,
      elevationGrantId: 'elv_1',
      authPath: 'elevation',
      tainted: true,
    });

    // Untainted token + send:media + auto elevation grant -> MUST land in pending_approval (media_send)
    const mediaDecision = evaluateSendPolicy({
      token: untaintedL4,
      accountId: account.id,
      account,
      alias,
      action: 'send:media',
      mandates: [],
      elevationGrants: [autoGrant],
      now: NOW,
    });
    expect(mediaDecision).toEqual({
      allowed: true,
      initialStatus: 'pending_approval',
      approvalReason: 'media_send',
      mandateId: null,
      elevationGrantId: 'elv_1',
      authPath: 'elevation',
      tainted: false,
    });

    // Untainted token + send:text + whitelist + auto -> queued
    const autoTextDecision = evaluateSendPolicy({
      token: untaintedL4,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [],
      elevationGrants: [autoGrant],
      now: NOW,
    });
    expect(autoTextDecision).toEqual({
      allowed: true,
      initialStatus: 'queued',
      mandateId: null,
      elevationGrantId: 'elv_1',
      authPath: 'elevation',
      tainted: false,
    });

    // all_except_blacklist grant NEVER covers source='auto' aliases -> DENIED
    const allExceptGrant = makeElevationGrant({
      targetMode: 'all_except_blacklist',
      aliasIds: [],
      approvalMode: 'required',
    });
    const autoAlias = makeAlias({ id: 'al_auto_1', alias: 'auto_deadbeef1234', source: 'auto' });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: taintedL4,
          accountId: account.id,
          account,
          alias: autoAlias,
          action: 'send:text',
          mandates: [],
          elevationGrants: [allExceptGrant],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Direct helper check: all_except_blacklist always forces pending_approval even if approvalMode='auto'
    expect(
      resolveElevationApprovalDecision({
        action: 'send:text',
        aliasType: 'dm',
        tainted: false,
        targetMode: 'all_except_blacklist',
        approvalMode: 'auto',
      }),
    ).toEqual({
      initialStatus: 'pending_approval',
      approvalReason: 'default_policy',
    });
    expect(
      resolveElevationApprovalDecision({
        action: 'send:text',
        aliasType: 'group',
        tainted: false,
        targetMode: 'all_except_blacklist',
        approvalMode: 'auto',
      }),
    ).toEqual({
      initialStatus: 'pending_approval',
      approvalReason: 'group_send',
    });
  });
});

describe('V1.3 C2 / C5 / H4 / R13: Auto-Alias Eligibility, JID Domain Allowlist & HMAC Naming', () => {
  it('disables auto-aliasing when readMode is whitelist or when pnJid/lidJid is missing (C2)', () => {
    expect(
      isAccountAutoAliasEligible({
        readMode: 'whitelist',
        pnJid: '15550001111@s.whatsapp.net',
        lidJid: '998877665544@lid',
      }),
    ).toEqual({ enabled: false, disabledReason: null });

    expect(
      isAccountAutoAliasEligible({
        readMode: 'all_except_blacklist',
        pnJid: null,
        lidJid: '998877665544@lid',
      }),
    ).toEqual({ enabled: false, disabledReason: 'missing_self_identity' });

    expect(
      isAccountAutoAliasEligible({
        readMode: 'all_except_blacklist',
        pnJid: '15550001111@s.whatsapp.net',
        lidJid: null,
      }),
    ).toEqual({ enabled: false, disabledReason: 'missing_self_identity' });

    expect(
      isAccountAutoAliasEligible({
        readMode: 'all_except_blacklist',
        pnJid: '15550001111@s.whatsapp.net',
        lidJid: '998877665544@lid',
      }),
    ).toEqual({ enabled: true, disabledReason: null });
  });

  it('enforces strict JID domain allowlist (C5/M3) and deterministic HMAC auto-alias naming with fallback lengths (H4/R13)', () => {
    expect(isAutoAliasAllowedJid('15552223333@s.whatsapp.net')).toBe(true);
    expect(isAutoAliasAllowedJid('15552223333:4@s.whatsapp.net')).toBe(true);
    expect(isAutoAliasAllowedJid('112233445566@lid')).toBe(true);
    expect(isAutoAliasAllowedJid('120363000111222333@g.us')).toBe(true);

    expect(isAutoAliasAllowedJid('status@broadcast')).toBe(false);
    expect(isAutoAliasAllowedJid('120363000111@newsletter')).toBe(false);
    expect(isAutoAliasAllowedJid('12345@call')).toBe(false);
    expect(isAutoAliasAllowedJid('not-a-jid')).toBe(false);

    const keyHex = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
    const name12 = computeAutoAliasName(keyHex, 'acc_1', '15552223333:5@s.whatsapp.net');
    const name12Canon = computeAutoAliasName(keyHex, 'acc_1', '15552223333@s.whatsapp.net');
    const name16 = computeAutoAliasName(keyHex, 'acc_1', '15552223333@s.whatsapp.net', 16);
    const name24 = computeAutoAliasName(keyHex, 'acc_1', '15552223333@s.whatsapp.net', 24);
    const otherAcc = computeAutoAliasName(keyHex, 'acc_2', '15552223333@s.whatsapp.net');

    expect(name12).toBe(name12Canon);
    expect(name12).toMatch(/^auto_[0-9a-f]{12}$/);
    expect(name16).toMatch(/^auto_[0-9a-f]{16}$/);
    expect(name24).toMatch(/^auto_[0-9a-f]{24}$/);
    expect(name16.startsWith(name12)).toBe(true);
    expect(name24.startsWith(name16)).toBe(true);
    expect(otherAcc).not.toBe(name12);
  });
});

describe('V1.3 H1 / H2 / H3 / H8 / R8: Step-Up ACR Derivation, Uniform ACR-3 Rule & Newline OpHash', () => {
  it('uses newline domain separator in computeStepUpOpHash (R8)', () => {
    const hash = computeStepUpOpHash('token:issue', { a: 1, b: 2 });
    const expected = createHash('sha256')
      .update('token:issue\n{"a":1,"b":2}', 'utf8')
      .digest('hex');
    const oldConcat = createHash('sha256')
      .update('token:issue{"a":1,"b":2}', 'utf8')
      .digest('hex');
    expect(hash).toBe(expected);
    expect(hash).not.toBe(oldConcat);
  });

  it('derives ACR strictly from verification method (H1) and enforces uniform ACR-3 once passkey enrolled (H2/H3/H8)', () => {
    expect(deriveStepUpAcr('webauthn', { up: true, uv: true })).toBe('phishing_resistant');
    expect(deriveStepUpAcr('webauthn', { up: true, uv: false })).toBe('mfa');
    expect(deriveStepUpAcr('webauthn', { up: false, uv: true })).toBe('mfa');
    expect(deriveStepUpAcr('totp')).toBe('mfa');
    expect(deriveStepUpAcr('passphrase')).toBe('mfa');
    expect(deriveStepUpAcr('oob_self_chat')).toBe('mfa');
    expect(deriveStepUpAcr('totp', { up: true, uv: true })).toBe('mfa');

    // Without active passkey: mfa is accepted
    expect(() => {
      assertStepUpAssuranceSatisfied({
        hasActivePasskey: false,
        achievedAcr: 'mfa',
        allowAcrFallback: false,
      });
    }).not.toThrow();

    // With active passkey and no fallback: mfa rejected with ERR_STEP_UP_ASSURANCE_TOO_LOW
    const err = expectGatewayError(() => {
      assertStepUpAssuranceSatisfied({
        hasActivePasskey: true,
        achievedAcr: 'mfa',
        allowAcrFallback: false,
      });
    }, 'ERR_STEP_UP_ASSURANCE_TOO_LOW');
    expect(err.httpStatus).toBe(403);

    // With active passkey and phishing_resistant: accepted
    expect(() => {
      assertStepUpAssuranceSatisfied({
        hasActivePasskey: true,
        achievedAcr: 'phishing_resistant',
        allowAcrFallback: false,
      });
    }).not.toThrow();

    // With active passkey and startup-only allowAcrFallback=true: mfa permitted
    expect(() => {
      assertStepUpAssuranceSatisfied({
        hasActivePasskey: true,
        achievedAcr: 'mfa',
        allowAcrFallback: true,
      });
    }).not.toThrow();
  });

  it('enforces allowAcrFallback inside StepUpEngine when passkey is active', () => {
    const engineWithFallback = new StepUpEngine({ allowAcrFallback: true });
    const boot = engineWithFallback.initBootstrap();
    const t0 = new Date('2026-06-01T12:00:00.000Z');
    const totp = engineWithFallback.bootstrapInit({
      bootstrapSecret: boot.plaintextSecret,
      factor: { factorType: 'totp', label: 'backup-totp' },
      now: t0,
    });
    const secret = totp.totpProvisioning?.secretBase32 ?? '';
    const ch = engineWithFallback.createChallenge({
      operation: 'blacklist:remove',
      params: { blacklistId: 'blk_1' },
      factorId: totp.factor.id,
      now: t0,
    });
    const code = generateTotpCode(secret, { timestampMs: t0.getTime() });
    const res = engineWithFallback.verifyChallenge({
      challengeId: ch.id,
      operation: 'blacklist:remove',
      params: { blacklistId: 'blk_1' },
      code,
      now: t0,
    });
    expect(res.acr).toBe('mfa');
    expect(res.method).toBe('totp');
  });
});

describe('V1.3 M4 / M7 / R7: Permission Tiers (L0-L4), Null Tier Rank & Oracle-Free Write Blacklist', () => {
  it('ranks legacy permissionTier=null as L3 for tier-upgrade gating (R7)', () => {
    expect(isTierUpgrade(null, 'L4')).toBe(true);
    expect(isTierUpgrade(undefined, 'L4')).toBe(true);
    expect(isTierUpgrade(null, 'L3')).toBe(false);
    expect(isTierUpgrade(null, 'L2')).toBe(false);
    expect(isTierUpgrade(null, 'L1')).toBe(false);
    expect(isTierUpgrade(null, 'L0')).toBe(false);

    expect(isTierUpgrade('L0', 'L1')).toBe(true);
    expect(isTierUpgrade('L1', 'L2')).toBe(true);
    expect(isTierUpgrade('L2', 'L3')).toBe(true);
    expect(isTierUpgrade('L3', 'L4')).toBe(true);
    expect(isTierUpgrade('L4', 'L3')).toBe(false);
    expect(isTierUpgrade('L3', 'L2')).toBe(false);
    expect(isTierUpgrade('L2', 'L2')).toBe(false);
  });

  it('validates token scopes against tier ceiling and enforces L0/L1/L2/L3/L4 ceilings at runtime (M7)', () => {
    expect(TIER_ALLOWED_SCOPES.L0).toEqual([]);
    expect(TIER_ALLOWED_SCOPES.L1).toEqual(['read', 'mandates:read', 'media:download']);

    // L1 with send/stage/cancel rejected at issuance
    expect(() => {
      validateTokenScopesForTier(['read', 'mandates:read', 'media:download'], 'L1');
    }).not.toThrow();
    for (const forbidden of [
      'send:text',
      'send:media',
      'send:menu',
      'media:stage',
      'outbox:cancel',
    ] as const) {
      expectGatewayError(() => {
        validateTokenScopesForTier(['read', forbidden], 'L1');
      }, 'ERR_VALIDATION');
    }

    // L0 denies ALL 12 tools even if stored scopes remain non-empty (e.g. after downgrade)
    const l0Token = makeToken({
      scopes: ['read', 'mandates:read', 'send:text', 'send:media', 'media:stage', 'outbox:cancel'],
      permissionTier: 'L0',
    });
    for (const tool of MCP_TOOL_NAMES) {
      expect(isToolAuthorizedByToken(l0Token, tool)).toBe(false);
      expectGatewayError(() => {
        assertTokenScopeForTool(l0Token, tool);
      }, 'ERR_POLICY_DENIED');
    }

    // L1 denies all send/stage/cancel tools even if stored scopes still contain send:text
    const l1Downgraded = makeToken({
      scopes: ['read', 'mandates:read', 'media:download', 'send:text', 'media:stage', 'outbox:cancel'],
      permissionTier: 'L1',
    });
    expect(isToolAuthorizedByToken(l1Downgraded, 'wa_messages_list')).toBe(true);
    expect(isToolAuthorizedByToken(l1Downgraded, 'wa_mandates_list')).toBe(true);
    expect(isToolAuthorizedByToken(l1Downgraded, 'wa_media_download')).toBe(true);
    for (const writeTool of [
      'wa_send_text',
      'wa_send_media',
      'wa_menu_reply',
      'wa_media_stage',
      'wa_outbox_cancel',
    ] as const) {
      expect(isToolAuthorizedByToken(l1Downgraded, writeTool)).toBe(false);
      expectGatewayError(() => {
        assertTokenScopeForTool(l1Downgraded, writeTool);
      }, 'ERR_POLICY_DENIED');
    }

    // L2 clamps auto-approval mandates to pending_approval (reusing default_policy if no more specific reason)
    const account = makeAccount();
    const alias = makeAlias();
    const untaintedL2 = makeToken({ scopes: ['send:text'], permissionTier: 'L2' });
    const l2Decision = evaluateSendPolicy({
      token: untaintedL2,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [makeMandate({ approvalMode: 'auto' })],
      now: NOW,
    });
    expect(l2Decision).toEqual({
      allowed: true,
      initialStatus: 'pending_approval',
      approvalReason: 'default_policy',
      mandateId: 'mnd_1',
      authPath: 'mandate',
      tainted: false,
    });

    // Introspection includes permissionTier when set
    const introspected = introspectCapabilityToken('token-a-secret', untaintedL2, NOW);
    expect(introspected.permissionTier).toBe('L2');

    // Claim-time re-eval after downgrade L3 -> L2 cancels unapproved rows (ownerApprovedAt: null),
    // while allowing explicitly owner-approved rows
    const mandate = makeMandate({ approvalMode: 'auto' });
    const claimUnapprovedL2 = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_l2_auto',
        accountId: account.id,
        aliasId: alias.id,
        tokenId: untaintedL2.id,
        mandateId: mandate.id,
        ownerApprovedAt: null,
        action: 'send:text',
        budgetDebited: true,
      },
      token: untaintedL2,
      account,
      alias,
      mandate,
      now: NOW,
    });
    expect(claimUnapprovedL2).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_POLICY_DENIED',
    });

    const claimApprovedL2 = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_l2_ok',
        accountId: account.id,
        aliasId: alias.id,
        tokenId: untaintedL2.id,
        mandateId: mandate.id,
        ownerApprovedAt: NOW,
        action: 'send:text',
        budgetDebited: true,
      },
      token: untaintedL2,
      account,
      alias,
      mandate,
      now: NOW,
    });
    expect(claimApprovedL2).toEqual({ allowed: true });
  });

  it('returns byte-identical oracle-free ERR_POLICY_DENIED envelope for write-blacklisted vs nonexistent alias (M4)', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const token = makeToken({ permissionTier: 'L3' });
    const mandate = makeMandate();

    const blacklistedErr = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [mandate],
          writeBlacklisted: true,
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );
    const missingAliasErr = expectGatewayError(
      () =>
        evaluateSendPolicy({
          token,
          accountId: account.id,
          account,
          alias: null,
          action: 'send:text',
          mandates: [mandate],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    expect(blacklistedErr.toEnvelope()).toEqual(missingAliasErr.toEnvelope());
    expect(blacklistedErr.toEnvelope()).toEqual(createOracleFreeWriteDeniedError().toEnvelope());
    expect(blacklistedErr.message).toBe(
      'Target must be a registered alias belonging to the account (raw JIDs are forbidden)',
    );
    expect(blacklistedErr.details).toBeUndefined();

    // Re-evaluation also cancels write-blacklisted items with policy_reeval
    const reevalBlacklisted = reevaluateOutboxAuthorization({
      phase: 'claim',
      outbox: {
        id: 'obx_blk',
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
      writeBlacklisted: true,
      now: NOW,
    });
    expect(reevalBlacklisted).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_POLICY_DENIED',
    });
  });
});

describe('V1.3 H7 / M10 / R9: Elevation Grant Creation Guardrails, Precedence & Re-Evaluation Semantics', () => {
  it('enforces read-only rejection, L4 requirement, scope subset, TTL/budget bounds, and personal guardrails on grant creation (H7)', () => {
    const botAccount = makeAccount({ role: 'bot' });
    const personalAccount = makeAccount({ role: 'personal' });
    const readOnlyAccount = makeAccount({ policyProfiles: ['read-only'] });
    const l4Token = makeToken({ scopes: ['send:text', 'send:menu'], permissionTier: 'L4' });
    const l3Token = makeToken({ scopes: ['send:text'], permissionTier: 'L3' });

    // read-only account rejected
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: readOnlyAccount,
          token: l4Token,
          actions: ['send:text'],
          aliasIds: ['al_dm'],
          budgetTotal: 5,
          reason: 'Urgent reply',
          expiresAt: PLUS_30M,
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Non-L4 token rejected
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: botAccount,
          token: l3Token,
          actions: ['send:text'],
          aliasIds: ['al_dm'],
          budgetTotal: 5,
          reason: 'Urgent reply',
          expiresAt: PLUS_30M,
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Action outside token.scopes rejected
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: botAccount,
          token: l4Token,
          actions: ['send:media'],
          aliasIds: ['al_dm'],
          budgetTotal: 5,
          reason: 'Send file',
          expiresAt: PLUS_30M,
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // #15: Lower TTL allows 5s clock/transit skew (295s accepted), while < 295s (294s) or > 3600s rejected
    expect(
      validateElevationGrantCreateInput({
        account: botAccount,
        token: l4Token,
        actions: ['send:text'],
        aliasIds: ['al_dm'],
        budgetTotal: 5,
        reason: 'Within 5s skew at 5m boundary',
        expiresAt: new Date(NOW_MS + 295 * 1000).toISOString(),
        now: NOW,
      }).budgetTotal,
    ).toBe(5);
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: botAccount,
          token: l4Token,
          actions: ['send:text'],
          aliasIds: ['al_dm'],
          budgetTotal: 5,
          reason: 'Too short',
          expiresAt: new Date(NOW_MS + 294 * 1000).toISOString(),
          now: NOW,
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: botAccount,
          token: l4Token,
          actions: ['send:text'],
          aliasIds: ['al_dm'],
          budgetTotal: 5,
          reason: 'Too long',
          expiresAt: new Date(NOW_MS + 3601 * 1000).toISOString(),
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Budget > 100 or < 1 rejected
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: botAccount,
          token: l4Token,
          actions: ['send:text'],
          aliasIds: ['al_dm'],
          budgetTotal: 101,
          reason: 'Too many',
          expiresAt: PLUS_30M,
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // all_except_blacklist + approvalMode: 'auto' ALWAYS rejected
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: botAccount,
          token: l4Token,
          actions: ['send:text'],
          targetMode: 'all_except_blacklist',
          aliasIds: [],
          approvalMode: 'auto',
          budgetTotal: 5,
          reason: 'Broad auto',
          expiresAt: PLUS_30M,
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Personal guardrails: default 5/3600s applied when omitted
    const personalDefault = validateElevationGrantCreateInput({
      account: personalAccount,
      token: l4Token,
      actions: ['send:text'],
      aliasIds: ['al_dm'],
      budgetTotal: 5,
      reason: 'Personal reply',
      expiresAt: PLUS_30M,
      now: NOW,
    });
    expect(personalDefault.rateLimit).toEqual(PERSONAL_DEFAULT_MANDATE_RATE_LIMIT);
    expect(personalDefault.defaultRateLimitApplied).toBe(true);

    // Personal guardrails: explicit null rateLimit rejected without allowUnthrottledPersonal
    expectGatewayError(
      () =>
        validateElevationGrantCreateInput({
          account: personalAccount,
          token: l4Token,
          actions: ['send:text'],
          aliasIds: ['al_dm'],
          rateLimit: null,
          budgetTotal: 5,
          reason: 'Unthrottled',
          expiresAt: PLUS_30M,
          now: NOW,
        }),
      'ERR_VALIDATION',
    );

    // Personal guardrails: multi-alias or all_except_blacklist rejected without allowMultiAliasPersonal
    expectGatewayError(
      () =>
        evaluatePersonalElevationGuardrails({
          accountRole: 'personal',
          targetMode: 'whitelist',
          aliasIds: ['al_1', 'al_2'],
        }),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        evaluatePersonalElevationGuardrails({
          accountRole: 'personal',
          targetMode: 'all_except_blacklist',
          aliasIds: [],
        }),
      'ERR_VALIDATION',
    );
  });

  it('enforces mandate-over-grant precedence and elevation error codes (H7)', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const l4Token = makeToken({ permissionTier: 'L4' });
    const l3Token = makeToken({ permissionTier: 'L3' });
    const mandate = makeMandate();
    const grant = makeElevationGrant();

    // Active bound Mandate wins over ElevationGrant when both match
    const mandateWins = evaluateSendPolicy({
      token: l4Token,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [mandate],
      elevationGrants: [grant],
      now: NOW,
    });
    expect(mandateWins.mandateId).toBe('mnd_1');
    expect(mandateWins.elevationGrantId).toBeUndefined();

    // When no active mandate matches and token is L4, active ElevationGrant authorizes
    const grantFallback = evaluateSendPolicy({
      token: l4Token,
      accountId: account.id,
      account,
      alias,
      action: 'send:text',
      mandates: [],
      elevationGrants: [grant],
      now: NOW,
    });
    expect(grantFallback.mandateId).toBeNull();
    expect(grantFallback.elevationGrantId).toBe('elv_1');

    // L3 token cannot use ElevationGrant
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: l3Token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [],
          elevationGrants: [grant],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Exhausted / expired / revoked elevation grants return specific error codes
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: l4Token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [],
          elevationGrants: [makeElevationGrant({ budgetRemaining: 0 })],
          now: NOW,
        }),
      'ERR_ELEVATION_BUDGET_EXCEEDED',
    );
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: l4Token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [],
          elevationGrants: [makeElevationGrant({ expiresAt: PAST })],
          now: NOW,
        }),
      'ERR_ELEVATION_EXPIRED',
    );
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: l4Token,
          accountId: account.id,
          account,
          alias,
          action: 'send:text',
          mandates: [],
          elevationGrants: [makeElevationGrant({ revokedAt: PAST })],
          now: NOW,
        }),
      'ERR_ELEVATION_REVOKED',
    );
  });

  it('distinguishes approve-time 24h cap vs claim-time expiry and retryable rate-limit skip (M10/R9)', () => {
    const account = makeAccount();
    const alias = makeAlias();
    const l4Token = makeToken({ permissionTier: 'L4' });
    const expiredGrant = makeElevationGrant({ expiresAt: PAST });
    const createdWithin24h = new Date(NOW_MS - 2 * 60 * 60 * 1000).toISOString();
    const createdOver24hAgo = new Date(
      NOW_MS - MAX_ELEVATION_PENDING_APPROVAL_TTL_MS - 1000,
    ).toISOString();

    // Approve phase: owner approval supersedes grant.expiresAt when created within 24h
    expect(
      reevaluateOutboxAuthorization({
        phase: 'approve',
        outbox: {
          id: 'obx_elv_1',
          accountId: account.id,
          aliasId: alias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: expiredGrant.id,
          createdAt: createdWithin24h,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account,
        alias,
        elevationGrant: expiredGrant,
        now: NOW,
      }),
    ).toEqual({ allowed: true });

    // Approve phase: pending > 24h fails with ERR_ELEVATION_EXPIRED
    expect(
      reevaluateOutboxAuthorization({
        phase: 'approve',
        outbox: {
          id: 'obx_elv_old',
          accountId: account.id,
          aliasId: alias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: expiredGrant.id,
          createdAt: createdOver24hAgo,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account,
        alias,
        elevationGrant: expiredGrant,
        now: NOW,
      }),
    ).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_ELEVATION_EXPIRED',
    });

    // Approve phase: revoked grant ALWAYS fails with ERR_ELEVATION_REVOKED
    expect(
      reevaluateOutboxAuthorization({
        phase: 'approve',
        outbox: {
          id: 'obx_elv_rev',
          accountId: account.id,
          aliasId: alias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: expiredGrant.id,
          createdAt: createdWithin24h,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account,
        alias,
        elevationGrant: makeElevationGrant({ revokedAt: PAST }),
        now: NOW,
      }),
    ).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_ELEVATION_REVOKED',
    });

    // Claim phase: auto-queued (ownerApprovedAt: null) fails on expired grant
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: 'obx_elv_auto',
          accountId: account.id,
          aliasId: alias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: expiredGrant.id,
          ownerApprovedAt: null,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account,
        alias,
        elevationGrant: expiredGrant,
        now: NOW,
      }),
    ).toMatchObject({
      allowed: false,
      claimAction: 'cancel',
      cancelReason: 'policy_reeval',
      errorCode: 'ERR_ELEVATION_EXPIRED',
    });

    // Claim phase: owner-approved (ownerApprovedAt non-null) passes expired grant,
    // and defers (skip without cancel) when rolling rate limit is reached
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: 'obx_elv_approved',
          accountId: account.id,
          aliasId: alias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: expiredGrant.id,
          ownerApprovedAt: NOW,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account,
        alias,
        elevationGrant: expiredGrant,
        elevationRateUsedInWindow: 2,
        now: NOW,
      }),
    ).toEqual({ allowed: true });

    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: 'obx_elv_rate',
          accountId: account.id,
          aliasId: alias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: expiredGrant.id,
          ownerApprovedAt: NOW,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account,
        alias,
        elevationGrant: expiredGrant,
        elevationRateUsedInWindow: 5,
        now: NOW,
      }),
    ).toMatchObject({
      allowed: false,
      claimAction: 'skip',
      retryable: true,
      errorCode: 'ERR_RATE_LIMITED',
    });
  });
});

describe('V1.3 R11: Batch Step-Up ACR Constraints', () => {
  it('enforces batch size bounds and strict TOTP-only (mfa) widening restrictions while permitting full batch under phishing_resistant', () => {
    // Empty or > MAX_BATCH_STEP_UP_OPS rejected with ERR_VALIDATION
    expectGatewayError(() => {
      assertBatchAllowedForAcr([], 'phishing_resistant');
    }, 'ERR_VALIDATION');

    const tooMany: BatchStepUpOperation[] = Array.from(
      { length: MAX_BATCH_STEP_UP_OPS + 1 },
      (_, idx) => ({
        op: 'alias:add',
        params: { alias: `a${idx}` },
      }),
    );
    expectGatewayError(() => {
      assertBatchAllowedForAcr(tooMany, 'phishing_resistant');
    }, 'ERR_VALIDATION');

    // Safe non-widening batch allowed under mfa
    const safeMfaBatch: BatchStepUpOperation[] = [
      { op: 'alias:add', params: { alias: 'alice', jid: '15551112222@s.whatsapp.net' } },
      { op: 'alias:update', params: { aliasId: 'al_1', displayName: 'Alice Smith' } },
      { op: 'policy:set', params: { accountId: 'acc_1', profiles: ['read-only'] } },
      { op: 'token:issue', params: { name: 'reader', permissionTier: 'L1', scopes: ['read'] } },
      {
        op: 'mandate:create',
        params: { accountId: 'acc_1', approvalMode: 'required', aliasIds: ['al_1'] },
      },
      { op: 'outbox:approve', params: { outboxId: 'obx_1' } },
    ];
    expect(() => {
      assertBatchAllowedForAcr(safeMfaBatch, 'mfa');
    }).not.toThrow();

    // Every R11 restricted operation rejected under mfa, allowed under phishing_resistant
    const restrictedOps: readonly BatchStepUpOperation[] = [
      { op: 'elevation:grant', params: { accountId: 'acc_1', tokenId: 'tok_1' } },
      { op: 'outbox:send', params: { action: 'send:text', accountId: 'acc_1', aliasId: 'al_1' } },
      { op: 'token:issue', params: { name: 't3', permissionTier: 'L3' } },
      { op: 'token:issue', params: { name: 't4', permissionTier: 'L4' } },
      { op: 'token:issue', params: { name: 't_legacy' } },
      { op: 'policy:set', params: { accountId: 'acc_1', profiles: ['mandate-scoped'] } },
      {
        op: 'policy:set',
        params: { accountId: 'acc_1', profiles: ['read-only'], approvalDefault: 'auto' },
      },
      { op: 'mandate:create', params: { accountId: 'acc_1', approvalMode: 'auto' } },
      {
        op: 'mandate:renew',
        params: { previousMandateId: 'mnd_1', approvalMode: 'required', allowMultiAliasPersonal: true },
      },
      { op: 'mandate:renew', params: { previousMandateId: 'mnd_1' } },
      { op: 'mandate:renew', params: { previousMandateId: 'mnd_1', approvalMode: 'auto' } },
      {
        op: 'mandate:renew',
        params: { previousMandateId: 'mnd_1', approvalMode: 'required', clearRateLimit: true },
      },
      { op: 'mandate:create', params: { accountId: 'acc_1', allowUnthrottledPersonal: true } },
      { op: 'alias:add', params: { alias: 'grp_allowed', jid: '1203630001@g.us', allowlisted: true } },
      { op: 'alias:update', params: { aliasId: 'al_1', jid: '15559998888@s.whatsapp.net' } },
      { op: 'alias:update', params: { aliasId: 'al_1', altJids: ['123@lid'] } },
      { op: 'alias:update', params: { aliasId: 'al_1', allowlisted: true } },
    ];

    for (const op of restrictedOps) {
      expectGatewayError(() => {
        assertBatchAllowedForAcr([op], 'mfa');
      }, 'ERR_STEP_UP_ASSURANCE_TOO_LOW');

      expect(() => {
        assertBatchAllowedForAcr([op], 'phishing_resistant');
      }).not.toThrow();
    }

    // #6: Explicit approvalMode: 'required' on mandate:renew passes MFA when non-widening,
    // and fails MFA when resolvedMandateRenewals detects alias/token/budget widening.
    const nonWideningRenew: BatchStepUpOperation = {
      op: 'mandate:renew',
      params: {
        previousMandateId: 'mnd_1',
        approvalMode: 'required',
        aliasIds: ['al_1'],
        tokenIds: ['tok_1'],
        budgetTotal: 5,
      },
    };
    const prevContext = {
      mnd_1: {
        previousApprovalMode: 'auto' as const,
        previousAliasIds: ['al_1'],
        previousTokenIds: ['tok_1'],
        previousBudgetTotal: 10,
        previousHadRateLimit: true,
      },
    };
    expect(() => {
      assertBatchAllowedForAcr([nonWideningRenew], 'mfa', {
        resolvedMandateRenewals: prevContext,
      });
    }).not.toThrow();

    expectGatewayError(() => {
      assertBatchAllowedForAcr(
        [
          {
            op: 'mandate:renew',
            params: {
              previousMandateId: 'mnd_1',
              approvalMode: 'required',
              aliasIds: ['al_1', 'al_2'],
            },
          },
        ],
        'mfa',
        { resolvedMandateRenewals: prevContext },
      );
    }, 'ERR_STEP_UP_ASSURANCE_TOO_LOW');

    expectGatewayError(() => {
      assertBatchAllowedForAcr(
        [
          {
            op: 'mandate:renew',
            params: {
              previousMandateId: 'mnd_1',
              approvalMode: 'required',
              tokenIds: ['tok_1', 'tok_2'],
            },
          },
        ],
        'mfa',
        { resolvedMandateRenewals: prevContext },
      );
    }, 'ERR_STEP_UP_ASSURANCE_TOO_LOW');
  });

  it('enforces L3/L4 auto-approval ceiling (#7) and fail-closed pure helper defaults (#36)', () => {
    const groupAccount = makeAccount({ policyProfiles: ['group-allowlist'] });
    const groupAlias = makeAlias({
      id: 'al_grp',
      alias: 'ops_group',
      type: 'group',
      jid: '120363000111222@g.us',
      allowlisted: true,
      source: 'owner',
    });
    const autoGroupPolicy = {
      profiles: ['group-allowlist'] as const,
      approvalDefault: 'auto' as const,
    };

    // #7: L3 and L4 with group-allowlist + approvalDefault:'auto' and NO mandate/grant MUST force pending_approval
    for (const tier of ['L3', 'L4'] as const) {
      const untaintedTierToken = makeToken({
        permissionTier: tier,
        scopes: ['send:text'],
        tainted: false,
      });
      const decision = evaluateSendPolicy({
        token: untaintedTierToken,
        accountId: groupAccount.id,
        account: groupAccount,
        policy: autoGroupPolicy,
        alias: groupAlias,
        action: 'send:text',
        mandates: [],
        now: NOW,
      });
      expect(decision.initialStatus).toBe('pending_approval');
      expect(decision.approvalReason).toBe('group_send');

      // Claim-phase re-evaluation rejects L3/L4 rows with no mandate, no elevation grant, and no ownerApprovedAt
      const claimReeval = reevaluateOutboxAuthorization({
        phase: 'claim',
        outbox: {
          id: `obx_${tier}_unapproved`,
          accountId: groupAccount.id,
          aliasId: groupAlias.id,
          tokenId: untaintedTierToken.id,
          mandateId: null,
          elevationGrantId: null,
          ownerApprovedAt: null,
          action: 'send:text',
          budgetDebited: false,
        },
        token: untaintedTierToken,
        account: groupAccount,
        policy: autoGroupPolicy,
        alias: groupAlias,
        now: NOW,
      });
      expect(claimReeval).toMatchObject({
        allowed: false,
        errorCode: 'ERR_POLICY_DENIED',
      });

      // With explicit ownerApprovedAt, claim-phase succeeds
      expect(
        reevaluateOutboxAuthorization({
          phase: 'claim',
          outbox: {
            id: `obx_${tier}_approved`,
            accountId: groupAccount.id,
            aliasId: groupAlias.id,
            tokenId: untaintedTierToken.id,
            mandateId: null,
            elevationGrantId: null,
            ownerApprovedAt: NOW,
            action: 'send:text',
            budgetDebited: false,
          },
          token: untaintedTierToken,
          account: groupAccount,
          policy: autoGroupPolicy,
          alias: groupAlias,
          now: NOW,
        }),
      ).toEqual({ allowed: true });
    }

    // Legacy null-tier token still honors policy.approvalDefault: 'auto'
    const legacyToken = makeToken({ permissionTier: null, scopes: ['send:text'], tainted: false });
    expect(
      evaluateSendPolicy({
        token: legacyToken,
        accountId: groupAccount.id,
        account: groupAccount,
        policy: autoGroupPolicy,
        alias: groupAlias,
        action: 'send:text',
        mandates: [],
        now: NOW,
      }).initialStatus,
    ).toBe('queued');

    // #36: all_except_blacklist grant fails closed when alias.source is omitted (undefined)
    const mandateAccount = makeAccount({ policyProfiles: ['mandate-scoped'] });
    const l4Token = makeToken({ permissionTier: 'L4', scopes: ['send:text'], tainted: false });
    const allExceptGrant = makeElevationGrant({
      targetMode: 'all_except_blacklist',
      aliasIds: [],
      approvalMode: 'required',
    });
    const aliasWithoutSource = {
      id: 'al_no_src',
      accountId: mandateAccount.id,
      type: 'dm' as const,
      jid: '15554443333@s.whatsapp.net',
      allowlisted: false,
    };
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: l4Token,
          accountId: mandateAccount.id,
          account: mandateAccount,
          alias: aliasWithoutSource,
          action: 'send:text',
          mandates: [],
          elevationGrants: [allExceptGrant],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // #36: Approve-phase elevation re-evaluation fails closed with ERR_ELEVATION_EXPIRED when outbox.createdAt is omitted
    const ownerAlias = makeAlias({ source: 'owner' });
    expect(
      reevaluateOutboxAuthorization({
        phase: 'approve',
        outbox: {
          id: 'obx_missing_created_at',
          accountId: mandateAccount.id,
          aliasId: ownerAlias.id,
          tokenId: l4Token.id,
          mandateId: null,
          elevationGrantId: allExceptGrant.id,
          action: 'send:text',
          budgetDebited: true,
        },
        token: l4Token,
        account: mandateAccount,
        alias: ownerAlias,
        elevationGrant: allExceptGrant,
        now: NOW,
      }),
    ).toMatchObject({
      allowed: false,
      errorCode: 'ERR_ELEVATION_EXPIRED',
    });
  });
});

describe('open-permission-axes: elevation grants covering auto aliases', () => {
  it('grant covers an auto alias only when the account allows known chats', () => {
    const autoAlias = makeAlias({ id: 'al_auto_1', alias: 'auto_deadbeef1234', source: 'auto' });
    const l4Token = makeToken({ permissionTier: 'L4', scopes: ['send:text'], tainted: false });
    const allExceptGrant = makeElevationGrant({
      targetMode: 'all_except_blacklist',
      aliasIds: [],
      approvalMode: 'required',
    });

    const knownAccount = makeAccount({ writeScope: 'known_chats' });
    const decision = evaluateSendPolicy({
      token: l4Token,
      accountId: knownAccount.id,
      account: knownAccount,
      alias: autoAlias,
      action: 'send:text',
      mandates: [],
      elevationGrants: [allExceptGrant],
      now: NOW,
    });
    expect(decision.allowed).toBe(true);
    expect(decision.authPath).toBe('elevation');
    expect(decision.elevationGrantId).toBe('elv_1');
    expect(decision.initialStatus).toBe('pending_approval');

    const mandateAccount = makeAccount({ writeScope: 'mandate' });
    expectGatewayError(
      () =>
        evaluateSendPolicy({
          token: l4Token,
          accountId: mandateAccount.id,
          account: mandateAccount,
          alias: autoAlias,
          action: 'send:text',
          mandates: [],
          elevationGrants: [allExceptGrant],
          now: NOW,
        }),
      'ERR_POLICY_DENIED',
    );

    // Re-evaluation follows the same coverage rule.
    const row = {
      id: 'obx_auto_grant',
      accountId: 'acc_1',
      aliasId: autoAlias.id,
      tokenId: l4Token.id,
      mandateId: null,
      elevationGrantId: allExceptGrant.id,
      authPath: 'elevation' as const,
      ownerApprovedAt: NOW,
      action: 'send:text' as const,
      budgetDebited: true,
    };
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim', outbox: row, token: l4Token, account: knownAccount,
        alias: autoAlias, elevationGrant: allExceptGrant, now: NOW,
      }),
    ).toEqual({ allowed: true });
    expect(
      reevaluateOutboxAuthorization({
        phase: 'claim', outbox: row, token: l4Token, account: mandateAccount,
        alias: autoAlias, elevationGrant: allExceptGrant, now: NOW,
      }),
    ).toMatchObject({ allowed: false, claimAction: 'cancel', errorCode: 'ERR_POLICY_DENIED' });
  });
});
