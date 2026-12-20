import {
  AGENT_API_V1_PATHS,
  type ElevationAction,
  type Mandate,
  type MandateAction,
  type PermissionTier,
  type TokenScope,
  type TokenWriteCeiling,
  type WaMandatesListCheckInput,
} from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  agentHttpRequest,
  createStepUpCred,
  createTestBroker,
  type HttpJsonResult,
  type TestBrokerHarness,
} from './helpers.js';

function expectCheck(result: HttpJsonResult, expected: Record<string, unknown>): void {
  expect(result.status).toBe(200);
  expect((result.body as { check?: unknown }).check).toEqual(expected);
}

async function preflight(
  h: TestBrokerHarness,
  token: string,
  check: WaMandatesListCheckInput,
): Promise<HttpJsonResult> {
  const qs = new URLSearchParams({
    accountId: 'acct-1',
    checkAliasId: check.aliasId,
    checkAction: check.action,
  });
  if (check.mandateId !== undefined) {
    qs.set('checkMandateId', check.mandateId);
  }
  return agentHttpRequest(h.baseUrl, 'GET', `${AGENT_API_V1_PATHS.mandatesList}?${qs.toString()}`, token);
}

async function expectPreflight(
  h: TestBrokerHarness,
  token: string,
  check: WaMandatesListCheckInput,
  expected: Record<string, unknown>,
): Promise<void> {
  expectCheck(await preflight(h, token, check), expected);
}

function sendText(
  h: TestBrokerHarness,
  token: string,
  aliasId: string,
  text: string,
  idempotencyKey: string,
): Promise<HttpJsonResult> {
  return agentHttpRequest(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, token, {
    accountId: 'acct-1',
    aliasId,
    text,
    idempotencyKey,
  });
}

describe('wa_mandates_list advisory send preflight', () => {
  const harnesses: TestBrokerHarness[] = [];
  const OPEN_L4_SCOPES = ['read', 'mandates:read', 'send:text', 'send:media', 'send:menu'] as const;

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  async function setupWorld(
    options: {
      readonly writeScope?: 'none' | 'mandate' | 'known_chats';
      readonly openApproval?: 'required' | 'elevation' | 'auto';
      readonly mediaApproval?: 'required' | 'auto';
      readonly sendQuota?: { readonly perHour?: number };
      readonly policyQuotas?: { readonly maxMessagesPerMinute?: number };
    } = {},
  ) {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      displayName: 'Account One',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
    });
    h.broker.store.accounts.update('acct-1', {
      writeScope: options.writeScope ?? 'known_chats',
      openApproval: options.openApproval ?? 'auto',
      mediaApproval: options.mediaApproval ?? 'required',
      ...(options.sendQuota !== undefined ? { sendQuota: options.sendQuota } : {}),
    });

    const aliases = {} as Record<'alice' | 'bob' | 'carol', { readonly id: string }>;
    for (const [name, jid] of [
      ['alice', '15552223333@s.whatsapp.net'],
      ['bob', '15552224444@s.whatsapp.net'],
      ['carol', '15552225555@s.whatsapp.net'],
    ] as const) {
      const params = {
        accountId: 'acct-1',
        alias: name,
        jid,
        type: 'dm' as const,
        displayName: name,
        allowlisted: true,
      };
      aliases[name] = h.broker.core.ownerAddAlias({
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'alias:add', params),
      });
    }

    const policyParams = {
      accountId: 'acct-1',
      aliasId: null,
      profiles: ['mandate-scoped' as const],
      approvalDefault: 'required' as const,
      quotas: options.policyQuotas ?? {},
    };
    h.broker.core.ownerSetPolicy({
      ...policyParams,
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', policyParams),
    });

    const issueToken = async (input: {
      readonly name: string;
      readonly scopes: readonly TokenScope[];
      readonly permissionTier?: PermissionTier | null;
      readonly writeCeiling?: TokenWriteCeiling;
      readonly readAliasIds?: readonly string[];
    }) => {
      const params = {
        name: input.name,
        accountIds: ['acct-1'],
        scopes: [...input.scopes],
        expiresAt: null,
        ...(input.permissionTier !== undefined ? { permissionTier: input.permissionTier } : {}),
        ...(input.writeCeiling !== undefined ? { writeCeiling: input.writeCeiling } : {}),
        ...(input.readAliasIds !== undefined ? { readAliasIds: [...input.readAliasIds] } : {}),
      };
      const issued = h.broker.core.ownerIssueToken({
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', params),
      });
      if (issued.token === null) {
        throw new Error('Expected owner token issuance to reveal the plaintext token');
      }
      return { token: issued.token, id: issued.record.id };
    };

    const issueOpenToken = (
      name: string,
      permissionTier: PermissionTier = 'L4',
      scopes: readonly TokenScope[] = OPEN_L4_SCOPES,
      readAliasIds?: readonly string[],
    ) =>
      issueToken({
        name,
        scopes,
        permissionTier,
        writeCeiling: 'known_chats',
        ...(readAliasIds !== undefined ? { readAliasIds } : {}),
      });

    const createMandate = async (
      tokenId: string,
      aliasId: string,
      actions: readonly MandateAction[],
      budgetTotal: number,
      approvalMode: 'required' | 'auto' = 'required',
    ): Promise<Mandate> => {
      const params = {
        accountId: 'acct-1',
        tokenIds: [tokenId],
        aliasIds: [aliasId],
        actions: [...actions],
        budgetTotal,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        approvalMode,
      };
      return h.broker.core.ownerCreateMandate({
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:create', params),
      });
    };

    const grantElevation = async (
      tokenId: string,
      aliasId: string,
      actions: readonly ElevationAction[],
      budgetTotal: number,
      approvalMode: 'required' | 'auto' = 'required',
    ) => {
      const params = {
        accountId: 'acct-1',
        tokenId,
        actions: [...actions],
        targetMode: 'whitelist' as const,
        aliasIds: [aliasId],
        budgetTotal,
        approvalMode,
        reason: 'preflight test grant',
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
      };
      return h.broker.core.ownerGrantElevation({
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'elevation:grant', params),
      }).elevation;
    };

    return { h, aliases, issueToken, issueOpenToken, createMandate, grantElevation };
  }

  it('reports open, media, L2, and menu decisions without side effects', async () => {
    const { h, aliases, issueOpenToken } = await setupWorld({
      writeScope: 'known_chats',
      openApproval: 'auto',
      mediaApproval: 'required',
    });
    const token = await issueOpenToken('open-l4');
    const l2Token = await issueOpenToken('open-l2', 'L2', [
      'read',
      'mandates:read',
      'send:text',
      'send:menu',
    ]);
    const auditBefore = h.broker.store.audit.list({}).length;
    const alice = aliases.alice.id;

    const text = await preflight(h, token.token, { aliasId: alice, action: 'send:text' });
    expectCheck(text, { decision: 'queued', authPath: 'open' });
    expect(JSON.stringify(text.body)).not.toContain('15552223333');
    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:menu' }, {
      decision: 'queued',
      authPath: 'open',
    });
    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:media' }, {
      decision: 'pending_approval',
      authPath: 'open',
      approvalReason: 'media_send',
    });
    for (const action of ['send:text', 'send:menu'] as const) {
      await expectPreflight(
        h,
        l2Token.token,
        { aliasId: alice, action },
        { decision: 'pending_approval', authPath: 'open', approvalReason: 'default_policy' },
      );
    }

    expect(h.broker.store.outbox.list({})).toHaveLength(0);
    expect(h.broker.store.audit.list({}).length).toBe(auditBefore);

    const plain = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.mandatesList}?accountId=acct-1`,
      token.token,
    );
    expect(plain.status).toBe(200);
    expect(plain.body).not.toHaveProperty('check');
  });

  it('evaluates mandate approval decisions without consuming budget, audit, or outbox rows', async () => {
    const { h, aliases, issueToken, createMandate } = await setupWorld();
    const token = await issueToken({
      name: 'mandate-agent',
      scopes: ['mandates:read', 'send:text', 'send:media'],
    });
    const alice = aliases.alice.id;
    const mandate = await createMandate(token.id, alice, ['send:text', 'send:media'], 1);
    const auditBefore = h.broker.store.audit.list({}).length;
    const pendingText = {
      decision: 'pending_approval',
      authPath: 'mandate',
      approvalReason: 'lethal_trifecta',
    };

    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:text' }, pendingText);
    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:media' }, {
      decision: 'pending_approval',
      authPath: 'mandate',
      approvalReason: 'media_send',
    });
    await expectPreflight(
      h,
      token.token,
      { aliasId: alice, action: 'send:text', mandateId: mandate.id },
      pendingText,
    );
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(1);
    expect(h.broker.store.outbox.list({})).toHaveLength(0);
    expect(h.broker.store.audit.list({}).length).toBe(auditBefore);

    const send = await sendText(h, token.token, alice, 'still has budget', 'preflight-budget-1');
    expect(send.status).toBe(200);
    expect((send.body as { status: string }).status).toBe('pending_approval');
  });

  it('distinguishes mandate and elevation grant paths and keeps requested mandate binding', async () => {
    const { h, aliases, issueToken, createMandate, grantElevation } = await setupWorld();
    const token = await issueToken({
      name: 'l4-grant-agent',
      scopes: ['mandates:read', 'send:text', 'send:media'],
      permissionTier: 'L4',
    });
    const alice = aliases.alice.id;
    const grant = await grantElevation(token.id, alice, ['send:text', 'send:media'], 2);

    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:text' }, {
      decision: 'pending_approval',
      authPath: 'elevation',
      approvalReason: 'lethal_trifecta',
    });
    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:media' }, {
      decision: 'pending_approval',
      authPath: 'elevation',
      approvalReason: 'media_send',
    });
    expect(h.broker.store.elevations.getById(grant.id)?.budgetRemaining).toBe(2);

    const mandate = await createMandate(token.id, alice, ['send:text'], 3, 'auto');
    await expectPreflight(h, token.token, { aliasId: alice, action: 'send:text' }, {
      decision: 'queued',
      authPath: 'mandate',
    });
    await expectPreflight(
      h,
      token.token,
      { aliasId: alice, action: 'send:text', mandateId: mandate.id },
      { decision: 'queued', authPath: 'mandate' },
    );
    await expectPreflight(
      h,
      token.token,
      { aliasId: alice, action: 'send:text', mandateId: 'mandate-does-not-exist' },
      { decision: 'denied', errorCode: 'ERR_POLICY_DENIED' },
    );

    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);
    expect(h.broker.store.elevations.getById(grant.id)?.budgetRemaining).toBe(2);
    expect(h.broker.store.outbox.list({})).toHaveLength(0);
  });

  it('denies inaccessible aliases and missing send scope identically when send policy would otherwise allow', async () => {
    const { h, aliases, issueToken, issueOpenToken, createMandate } = await setupWorld({
      writeScope: 'known_chats',
      openApproval: 'auto',
    });
    const openToken = await issueOpenToken('open-text', 'L4', [
      'read',
      'mandates:read',
      'send:text',
    ]);
    const scopedToken = await issueOpenToken(
      'scoped-text',
      'L4',
      ['read', 'mandates:read', 'send:text'],
      [aliases.alice.id],
    );
    const mandatesOnlyToken = await issueToken({
      name: 'mandates-only',
      scopes: ['mandates:read'],
    });
    const alice = aliases.alice.id;
    const bob = aliases.bob.id;
    const denied = { decision: 'denied', errorCode: 'ERR_POLICY_DENIED' };

    for (const aliasId of [alice, bob, aliases.carol.id]) {
      await expectPreflight(h, openToken.token, { aliasId, action: 'send:text' }, {
        decision: 'queued',
        authPath: 'open',
      });
    }
    await expectPreflight(h, scopedToken.token, { aliasId: alice, action: 'send:text' }, {
      decision: 'queued',
      authPath: 'open',
    });
    const bobMandate = await createMandate(scopedToken.id, bob, ['send:text'], 5, 'auto');
    await expectPreflight(h, scopedToken.token, { aliasId: bob, action: 'send:text' }, denied);
    expect(h.broker.store.mandates.getById(bobMandate.id)?.budgetRemaining).toBe(5);

    h.broker.core.ownerAddBlacklist({
      accountId: 'acct-1',
      aliasId: aliases.carol.id,
      scope: 'read',
      reason: 'hidden alias',
    });
    h.broker.core.ownerAddBlacklist({
      accountId: 'acct-1',
      aliasId: bob,
      scope: 'write',
      reason: 'blocked alias',
    });
    await expectPreflight(h, openToken.token, { aliasId: aliases.carol.id, action: 'send:text' }, denied);
    await expectPreflight(h, openToken.token, { aliasId: bob, action: 'send:text' }, denied);
    await expectPreflight(h, openToken.token, { aliasId: 'alias-does-not-exist', action: 'send:text' }, denied);
    await expectPreflight(h, mandatesOnlyToken.token, { aliasId: alice, action: 'send:text' }, denied);

    for (const query of [
      `accountId=acct-1&checkAliasId=${encodeURIComponent(alice)}&checkAction=media%3Adownload`,
      `accountId=acct-1&checkAliasId=${encodeURIComponent(alice)}`,
    ]) {
      const invalid = await agentHttpRequest(
        h.baseUrl,
        'GET',
        `${AGENT_API_V1_PATHS.mandatesList}?${query}`,
        openToken.token,
      );
      expect(invalid.status).toBe(400);
      expect((invalid.body as { code: string }).code).toBe('ERR_VALIDATION');
    }

    const readOnlyParams = {
      accountId: 'acct-1',
      aliasId: null,
      profiles: ['read-only' as const],
      approvalDefault: 'required' as const,
      quotas: {},
    };
    h.broker.core.ownerSetPolicy({
      ...readOnlyParams,
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', readOnlyParams),
    });
    await expectPreflight(h, openToken.token, { aliasId: alice, action: 'send:text' }, denied);
  });

  it('reflects account send quota and rolling policy quota without consuming either', async () => {
    const first = await setupWorld({
      writeScope: 'known_chats',
      openApproval: 'auto',
      sendQuota: { perHour: 1 },
    });
    const tokA = await first.issueOpenToken('quota-a', 'L4', ['read', 'mandates:read', 'send:text']);
    const tokB = await first.issueOpenToken('quota-b', 'L4', ['read', 'mandates:read', 'send:text']);
    const allowed = { decision: 'queued', authPath: 'open' };
    for (let i = 0; i < 3; i += 1) {
      await expectPreflight(
        first.h,
        tokA.token,
        { aliasId: first.aliases.alice.id, action: 'send:text' },
        allowed,
      );
    }
    const sendOne = await sendText(
      first.h,
      tokA.token,
      first.aliases.alice.id,
      'quota one',
      'quota-one',
    );
    expect(sendOne.status).toBe(200);
    await expectPreflight(
      first.h,
      tokB.token,
      { aliasId: first.aliases.alice.id, action: 'send:text' },
      { decision: 'denied', errorCode: 'ERR_RATE_LIMITED' },
    );
    expect(first.h.broker.store.outbox.list({})).toHaveLength(1);

    const second = await setupWorld({
      writeScope: 'known_chats',
      openApproval: 'auto',
      policyQuotas: { maxMessagesPerMinute: 1 },
    });
    const rateToken = await second.issueOpenToken('rate-agent', 'L4', [
      'read',
      'mandates:read',
      'send:text',
    ]);
    for (let i = 0; i < 3; i += 1) {
      await expectPreflight(
        second.h,
        rateToken.token,
        { aliasId: second.aliases.alice.id, action: 'send:text' },
        allowed,
      );
    }
    const firstSend = await sendText(
      second.h,
      rateToken.token,
      second.aliases.alice.id,
      'rate one',
      'rate-one',
    );
    expect(firstSend.status).toBe(200);
    await expectPreflight(
      second.h,
      rateToken.token,
      { aliasId: second.aliases.alice.id, action: 'send:text' },
      { decision: 'denied', errorCode: 'ERR_RATE_LIMITED' },
    );
    const secondSend = await sendText(
      second.h,
      rateToken.token,
      second.aliases.alice.id,
      'rate two',
      'rate-two',
    );
    expect(secondSend.status).toBe(429);
    expect((secondSend.body as { code: string }).code).toBe('ERR_RATE_LIMITED');
    expect(second.h.broker.store.outbox.list({})).toHaveLength(1);
  });
});
