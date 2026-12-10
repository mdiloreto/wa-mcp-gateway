import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  STEP_UP_GATED_OPS,
  computePasskeyEnrollCanonicalParams,
  generateTotpCode,
  hashEnrollPassphraseCommitment,
  type StepUpGatedOp,
} from '@wa-mcp-gateway/policy-guard';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  OwnerHttpBridge,
  buildChallengeSummary,
  createBrokerLogger,
  sanitizeSummaryText,
} from '../src/index.js';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  createValidPdfBytes,
  createValidPngBytes,
  ownerUnixRequest,
  waitUntil,
  type TestBrokerHarness,
} from './helpers.js';
import { MIGRATIONS, applyMigrations, openDurableStore } from '@wa-mcp-gateway/durable-store';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

interface TestEs256PasskeyFixture {
  readonly credentialId: string;
  readonly rpId: string;
  readonly origin: string;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKeyPem: string;
  signCount: number;
}

function createEs256Passkey(options?: {
  readonly credentialId?: string;
  readonly rpId?: string;
  readonly origin?: string;
}): TestEs256PasskeyFixture {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  return {
    credentialId: options?.credentialId ?? `cred_${randomBytes(6).toString('hex')}`,
    rpId: options?.rpId ?? 'localhost',
    origin: options?.origin ?? 'http://localhost:8790',
    publicKeySpkiBase64: spkiDer.toString('base64'),
    publicKeySpkiSha256: createHash('sha256').update(spkiDer).digest('hex'),
    privateKeyPem,
    signCount: 0,
  };
}

function signWebAuthnAssertion(
  fixture: TestEs256PasskeyFixture,
  challengeBase64Url: string,
  nextSignCount?: number,
) {
  const rpIdHash = createHash('sha256').update(fixture.rpId, 'utf8').digest();
  const flags = Buffer.from([0x05]); // UP=1 | UV=1
  const signCount = nextSignCount ?? fixture.signCount + 1;
  fixture.signCount = signCount;
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(signCount, 0);
  const authData = Buffer.concat([rpIdHash, flags, signCountBuf]);

  const clientDataObj = {
    type: 'webauthn.get',
    challenge: challengeBase64Url,
    origin: fixture.origin,
    crossOrigin: false,
  };
  const clientDataBuf = Buffer.from(JSON.stringify(clientDataObj), 'utf8');
  const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
  const signedBytes = Buffer.concat([authData, clientDataHash]);
  const signature = cryptoSign('sha256', signedBytes, fixture.privateKeyPem);

  return {
    rawId: fixture.credentialId,
    clientDataJSON: clientDataBuf.toString('base64url'),
    authenticatorData: authData.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

describe('V1.3 Round C: Real Route-Level 23-Op R1 Per-Field Tamper Suite & Regressions (R2-1..R2-16)', () => {
  const harnesses: TestBrokerHarness[] = [];
  const tempDirs: string[] = [];

  async function setup(
    overrides?: Parameters<typeof createTestBroker>[0],
  ): Promise<TestBrokerHarness> {
    const h = await createTestBroker(overrides);
    harnesses.push(h);
    return h;
  }

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
    while (tempDirs.length > 0) {
      const d = tempDirs.pop();
      if (d !== undefined) {
        rmSync(d, { recursive: true, force: true });
      }
    }
  });

  // ==========================================================================
  // R2-5: Real Route-Level 23-Op R1 Per-Field Tamper Suite
  // ==========================================================================
  it('R2-5: rejects single-field tampering across ALL 23 STEP_UP_GATED_OPS over real OwnerSocketServer routes', async () => {
    const h = await setup({
      factorChallengeRateLimitMax: 500,
      passkeyAllowedOrigins: ['http://localhost:8790', 'http://localhost:8795'],
      passkeyAllowedRpIds: ['localhost', 'example.com'],
    });
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    await h.connectSlot('slot-2');

    const resetFactorLock = (): void => {
      h.broker.store.database.db
        .prepare('UPDATE stepup_factors SET failed_attempts = 0, locked_until = NULL')
        .run();
    };

    const testedOps = new Set<StepUpGatedOp>();

    async function assertRouteTamperRejected(input: {
      readonly op: StepUpGatedOp;
      readonly challengeParams: unknown;
      readonly method: 'POST' | 'PATCH' | 'PUT' | 'DELETE';
      readonly routePath: string;
      readonly tamperedBody: Record<string, unknown>;
      readonly label: string;
    }): Promise<void> {
      testedOps.add(input.op);
      resetFactorLock();
      const stepUp = await createStepUpCred(h.socketPath, input.op, input.challengeParams);
      const res = await ownerUnixRequest(h.socketPath, input.method, input.routePath, {
        ...input.tamperedBody,
        stepUp,
      });
      expect(
        res.status,
        `[${input.op} :: ${input.label}] expected HTTP 403, got ${res.status}: ${JSON.stringify(res.body)}`,
      ).toBe(403);
      expect(
        (res.body as { code?: string }).code,
        `[${input.op} :: ${input.label}] expected ERR_STEP_UP_INVALID`,
      ).toBe('ERR_STEP_UP_INVALID');
    }

    // Seed real accounts, aliases, tokens, policies, mandates, blacklists, outbox items, and a secondary factor.
    for (const acctId of ['acct-1', 'acct-2']) {
      const slotId = acctId === 'acct-1' ? 'slot-1' : 'slot-2';
      const num = acctId === 'acct-1' ? '15550001001' : '15550001002';
      const lid = acctId === 'acct-1' ? '1001001001@lid' : '1002002002@lid';
      const res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
        id: acctId,
        displayName: `Account ${acctId}`,
        slotId,
        pnJid: `${num}@s.whatsapp.net`,
        lidJid: lid,
      });
      expect(res.status).toBe(201);
      h.broker.store.accounts.update(acctId, { status: 'connected' });
    }

    // Set writable policy on both accounts so elevation:grant precondition passes on valid accounts.
    for (const acctId of ['acct-1', 'acct-2']) {
      const polParams = {
        accountId: acctId,
        aliasId: null,
        profiles: ['mandate-scoped'],
        approvalDefault: 'required',
        quotas: {},
      };
      const polRes = await ownerUnixRequest(h.socketPath, 'PUT', `/owner/policies/${acctId}`, {
        aliasId: null,
        profiles: ['mandate-scoped'],
        approvalDefault: 'required',
        quotas: {},
        stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
      });
      expect(polRes.status).toBe(200);
    }

    // Create aliases on acct-1 and acct-2.
    const a1Params = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15551110001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Alice',
      allowlisted: true,
    };
    const a1Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...a1Params,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', a1Params),
    });
    expect(a1Res.status).toBe(201);
    const alias1Id = (a1Res.body as { alias: { id: string } }).alias.id;

    const a2Params = {
      accountId: 'acct-1',
      alias: 'bob',
      jid: '15551110002@s.whatsapp.net',
      type: 'dm',
      displayName: 'Bob',
      allowlisted: true,
    };
    const a2Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...a2Params,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', a2Params),
    });
    expect(a2Res.status).toBe(201);
    const alias2Id = (a2Res.body as { alias: { id: string } }).alias.id;

    const a3Params = {
      accountId: 'acct-2',
      alias: 'carol',
      jid: '15551110003@s.whatsapp.net',
      type: 'dm',
      displayName: 'Carol',
      allowlisted: true,
    };
    const a3Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...a3Params,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', a3Params),
    });
    expect(a3Res.status).toBe(201);
    const alias3Id = (a3Res.body as { alias: { id: string } }).alias.id;

    // Issue two L4 tokens (tok1, tok2) spanning acct-1 & acct-2.
    const tok1Params = {
      name: 'tok-1',
      accountIds: ['acct-1', 'acct-2'],
      scopes: ['read', 'send:text', 'send:media', 'send:menu', 'media:stage'],
      permissionTier: 'L4',
      expiresAt: null,
    };
    const tok1Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tok1Params,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tok1Params),
    });
    expect(tok1Res.status).toBe(201);
    const tok1Id = (tok1Res.body as { record: { id: string } }).record.id;

    const tok2Params = {
      name: 'tok-2',
      accountIds: ['acct-1', 'acct-2'],
      scopes: ['read', 'send:text', 'send:media', 'send:menu', 'media:stage'],
      permissionTier: 'L4',
      expiresAt: null,
    };
    const tok2Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tok2Params,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tok2Params),
    });
    expect(tok2Res.status).toBe(201);
    const tok2Id = (tok2Res.body as { record: { id: string } }).record.id;

    // Issue two L1 tokens so token:update_tier tests real step-up-gated upgrades (L1 -> L2 / L3).
    const tokLow1Params = {
      name: 'tok-low-1',
      accountIds: ['acct-1'],
      scopes: ['read'],
      permissionTier: 'L1',
      expiresAt: null,
    };
    const tokLow1Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokLow1Params,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokLow1Params),
    });
    expect(tokLow1Res.status).toBe(201);
    const tokLow1Id = (tokLow1Res.body as { record: { id: string } }).record.id;

    const tokLow2Params = {
      name: 'tok-low-2',
      accountIds: ['acct-1'],
      scopes: ['read'],
      permissionTier: 'L1',
      expiresAt: null,
    };
    const tokLow2Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokLow2Params,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokLow2Params),
    });
    expect(tokLow2Res.status).toBe(201);
    const tokLow2Id = (tokLow2Res.body as { record: { id: string } }).record.id;

    // Create mandate for mandate:renew.
    const mandateExp = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    const mBaseParams = {
      accountId: 'acct-1',
      tokenIds: [tok1Id],
      aliasIds: [alias1Id],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt: mandateExp,
      approvalMode: 'required',
    };
    const mRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...mBaseParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mBaseParams),
    });
    expect(mRes.status).toBe(201);
    const mandate1Id = (mRes.body as { mandate: { id: string } }).mandate.id;

    // Create a blacklist entry for blacklist:remove.
    const blkRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: 'acct-1',
      jids: ['15559990001@s.whatsapp.net'],
      scope: 'read',
      reason: 'seed-blk',
    });
    expect(blkRes.status).toBe(201);
    const blk1Id = (blkRes.body as { blacklist: { id: string } }).blacklist.id;

    // Create two outbox items for outbox:approve & outbox:resolve.
    const outbox1 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias1Id,
      tokenId: tok1Id,
      mandateId: mandate1Id,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'idem-tamper-1',
      payload: { action: 'send:text', text: 'hello world' },
    });
    const outbox2 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias2Id,
      tokenId: tok1Id,
      mandateId: mandate1Id,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'idem-tamper-2',
      payload: { action: 'send:text', text: 'different text' },
    });

    // Enroll a secondary TOTP factor so stepup:revoke has a real second factor ID.
    const secTotpParams = {
      factorType: 'totp',
      label: 'sec-totp',
      deactivateExisting: false,
    };
    const secTotpRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'sec-totp' },
      deactivateExisting: false,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:enroll', secTotpParams),
    });
    expect(secTotpRes.status).toBe(200);
    const secFactorId = (secTotpRes.body as { factor: { id: string } }).factor.id;

    // ------------------------------------------------------------------------
    // 1. stepup:enroll (passphrase, TOTP, passkey)
    // ------------------------------------------------------------------------
    const pwA = 'passphrase-alpha-123456';
    const pwB = 'passphrase-bravo-654321';
    const pwChallengeParams = {
      factorType: 'passphrase',
      label: 'pw-rot',
      deactivateExisting: false,
      passphraseSha256: hashEnrollPassphraseCommitment(pwA),
    };
    await assertRouteTamperRejected({
      op: 'stepup:enroll',
      challengeParams: pwChallengeParams,
      method: 'POST',
      routePath: '/owner/stepup/enroll',
      tamperedBody: {
        factor: { factorType: 'passphrase', label: 'pw-rot', passphrase: pwB },
        deactivateExisting: false,
      },
      label: 'passphrase A vs B (R2-3)',
    });
    await assertRouteTamperRejected({
      op: 'stepup:enroll',
      challengeParams: pwChallengeParams,
      method: 'POST',
      routePath: '/owner/stepup/enroll',
      tamperedBody: {
        factor: { factorType: 'passphrase', label: 'pw-rot-other', passphrase: pwA },
        deactivateExisting: false,
      },
      label: 'passphrase label',
    });
    await assertRouteTamperRejected({
      op: 'stepup:enroll',
      challengeParams: pwChallengeParams,
      method: 'POST',
      routePath: '/owner/stepup/enroll',
      tamperedBody: {
        factor: { factorType: 'passphrase', label: 'pw-rot', passphrase: pwA },
        deactivateExisting: true,
      },
      label: 'passphrase deactivateExisting',
    });

    const totpBaseSecret = 'JBSWY3DPEHPK3PXP';
    const totpAltSecret = 'MFRGGZDFMZTWQ2LK';
    const totpChParams = {
      factorType: 'totp',
      label: 'totp-rot',
      deactivateExisting: false,
      secretBase32: totpBaseSecret,
      issuer: 'wa-gateway',
      accountName: 'owner@local',
    };
    for (const [label, mutatedFactor] of [
      ['totp secretBase32', { factorType: 'totp', label: 'totp-rot', secretBase32: totpAltSecret, issuer: 'wa-gateway', accountName: 'owner@local' }],
      ['totp issuer', { factorType: 'totp', label: 'totp-rot', secretBase32: totpBaseSecret, issuer: 'evil-issuer', accountName: 'owner@local' }],
      ['totp accountName', { factorType: 'totp', label: 'totp-rot', secretBase32: totpBaseSecret, issuer: 'wa-gateway', accountName: 'attacker@evil' }],
      ['totp label', { factorType: 'totp', label: 'totp-other', secretBase32: totpBaseSecret, issuer: 'wa-gateway', accountName: 'owner@local' }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'stepup:enroll',
        challengeParams: totpChParams,
        method: 'POST',
        routePath: '/owner/stepup/enroll',
        tamperedBody: { factor: mutatedFactor, deactivateExisting: false },
        label,
      });
    }

    const pk1 = createEs256Passkey({ credentialId: 'cred_pk1', rpId: 'localhost', origin: 'http://localhost:8790' });
    const pk2 = createEs256Passkey({ credentialId: 'cred_pk2', rpId: 'localhost', origin: 'http://localhost:8790' });
    const pkPopRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/passkey/enroll-challenge', {
      publicKeySpkiBase64: pk1.publicKeySpkiBase64,
      coseAlgorithm: -7,
      rpId: pk1.rpId,
    });
    const pkPop = pkPopRes.body as { popChallengeId: string; popChallenge: string };
    const dummyPopAssertion = {
      popChallengeId: pkPop.popChallengeId,
      ...signWebAuthnAssertion(pk1, pkPop.popChallenge, 1),
    };
    const pkBaseCanon = {
      ...computePasskeyEnrollCanonicalParams({
        label: 'pk-rot',
        deactivateExisting: false,
        credentialId: pk1.credentialId,
        rpId: pk1.rpId,
        coseAlgorithm: -7,
        publicKeySpkiSha256: pk1.publicKeySpkiSha256,
      }),
      transports: ['usb'],
      allowedOrigins: ['http://localhost:8790'],
    };
    const pkBaseFactor = {
      factorType: 'passkey' as const,
      label: 'pk-rot',
      credentialId: pk1.credentialId,
      rpId: pk1.rpId,
      coseAlgorithm: -7 as const,
      publicKeySpkiBase64: pk1.publicKeySpkiBase64,
      transports: ['usb'],
      allowedOrigins: ['http://localhost:8790'],
      popAssertion: dummyPopAssertion,
    };
    for (const [label, body] of [
      ['passkey credentialId', { factor: { ...pkBaseFactor, credentialId: 'cred_tampered' }, deactivateExisting: false }],
      ['passkey rpId', { factor: { ...pkBaseFactor, rpId: 'example.com' }, deactivateExisting: false }],
      ['passkey publicKeySpkiBase64', { factor: { ...pkBaseFactor, publicKeySpkiBase64: pk2.publicKeySpkiBase64 }, deactivateExisting: false }],
      ['passkey transports', { factor: { ...pkBaseFactor, transports: ['internal'] }, deactivateExisting: false }],
      ['passkey allowedOrigins', { factor: { ...pkBaseFactor, allowedOrigins: ['http://localhost:8795'] }, deactivateExisting: false }],
      ['passkey deactivateExisting', { factor: pkBaseFactor, deactivateExisting: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'stepup:enroll',
        challengeParams: pkBaseCanon,
        method: 'POST',
        routePath: '/owner/stepup/enroll',
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 2. stepup:revoke
    // ------------------------------------------------------------------------
    await assertRouteTamperRejected({
      op: 'stepup:revoke',
      challengeParams: { factorId: secFactorId },
      method: 'POST',
      routePath: '/owner/stepup/factors/fac_other/revoke',
      tamperedBody: {},
      label: 'factorId path',
    });

    // ------------------------------------------------------------------------
    // 3. account:update
    // ------------------------------------------------------------------------
    const acctUpdateBase = {
      accountId: 'acct-1',
      displayName: 'New Name',
      role: 'personal',
      readMode: 'all_except_blacklist',
      allowUnresolvedLidAutoAlias: false,
      purgeAutoAliases: false,
    };
    for (const [label, routePath, body] of [
      ['accountId path', '/owner/accounts/acct-2', { displayName: 'New Name', role: 'personal', readMode: 'all_except_blacklist', allowUnresolvedLidAutoAlias: false, purgeAutoAliases: false }],
      ['displayName', '/owner/accounts/acct-1', { displayName: 'Evil Name', role: 'personal', readMode: 'all_except_blacklist', allowUnresolvedLidAutoAlias: false, purgeAutoAliases: false }],
      ['role', '/owner/accounts/acct-1', { displayName: 'New Name', role: 'bot', readMode: 'all_except_blacklist', allowUnresolvedLidAutoAlias: false, purgeAutoAliases: false }],
      ['readMode', '/owner/accounts/acct-1', { displayName: 'New Name', role: 'personal', readMode: 'whitelist', allowUnresolvedLidAutoAlias: false, purgeAutoAliases: false }],
      ['allowUnresolvedLidAutoAlias', '/owner/accounts/acct-1', { displayName: 'New Name', role: 'personal', readMode: 'all_except_blacklist', allowUnresolvedLidAutoAlias: true, purgeAutoAliases: false }],
      ['purgeAutoAliases', '/owner/accounts/acct-1', { displayName: 'New Name', role: 'personal', readMode: 'all_except_blacklist', allowUnresolvedLidAutoAlias: false, purgeAutoAliases: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'account:update',
        challengeParams: acctUpdateBase,
        method: 'PATCH',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 4. account:identity
    // ------------------------------------------------------------------------
    const idBase = {
      accountId: 'acct-1',
      pnJid: '15550001001@s.whatsapp.net',
      lidJid: '1001001001@lid',
      status: 'connected',
    };
    for (const [label, routePath, body] of [
      ['accountId path', '/owner/accounts/acct-2/identity', { pnJid: idBase.pnJid, lidJid: idBase.lidJid, status: 'connected' }],
      ['pnJid', '/owner/accounts/acct-1/identity', { pnJid: '15559998888@s.whatsapp.net', lidJid: idBase.lidJid, status: 'connected' }],
      ['lidJid', '/owner/accounts/acct-1/identity', { pnJid: idBase.pnJid, lidJid: '999888777@lid', status: 'connected' }],
      ['status', '/owner/accounts/acct-1/identity', { pnJid: idBase.pnJid, lidJid: idBase.lidJid, status: 'disconnected' }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'account:identity',
        challengeParams: idBase,
        method: 'PATCH',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 5. account:link
    // ------------------------------------------------------------------------
    const linkBase = { accountId: 'acct-1', mode: 'pairing_code', phoneNumberE164: '+15550001001' };
    for (const [label, routePath, body] of [
      ['accountId path', '/owner/accounts/acct-2/link', { mode: 'pairing_code', phoneNumberE164: '+15550001001' }],
      ['mode', '/owner/accounts/acct-1/link', { mode: 'qr' }],
      ['phoneNumberE164', '/owner/accounts/acct-1/link', { mode: 'pairing_code', phoneNumberE164: '+15550009999' }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'account:link',
        challengeParams: linkBase,
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 6. account:unlink
    // ------------------------------------------------------------------------
    await assertRouteTamperRejected({
      op: 'account:unlink',
      challengeParams: { accountId: 'acct-1' },
      method: 'POST',
      routePath: '/owner/accounts/acct-2/unlink',
      tamperedBody: {},
      label: 'accountId path',
    });

    // ------------------------------------------------------------------------
    // 7. alias:add
    // ------------------------------------------------------------------------
    const aliasAddBase = {
      accountId: 'acct-1',
      alias: 'dave',
      jid: '15551110004@s.whatsapp.net',
      altJids: ['4000001@lid'],
      type: 'dm',
      displayName: 'Dave',
      allowlisted: false,
    };
    for (const [label, patch] of [
      ['accountId', { accountId: 'acct-2' }],
      ['alias', { alias: 'evil-dave' }],
      ['jid', { jid: '15551119999@s.whatsapp.net' }],
      ['altJids', { altJids: ['9999999@lid'] }],
      ['type', { type: 'group', jid: '120363000000000099@g.us', altJids: undefined }],
      ['displayName', { displayName: 'Evil Dave' }],
      ['allowlisted', { allowlisted: true }],
    ] as const) {
      const tampered: Record<string, unknown> = { ...aliasAddBase, ...patch };
      if (tampered.altJids === undefined) {
        delete tampered.altJids;
      }
      await assertRouteTamperRejected({
        op: 'alias:add',
        challengeParams: aliasAddBase,
        method: 'POST',
        routePath: '/owner/aliases',
        tamperedBody: tampered,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 8. alias:update
    // ------------------------------------------------------------------------
    const aliasUpdBase = {
      aliasId: alias1Id,
      alias: 'alice-v2',
      jid: '15551110001@s.whatsapp.net',
      altJids: ['1110001@lid'],
      type: 'dm',
      displayName: 'Alice V2',
      allowlisted: true,
    };
    const { aliasId: _aId, ...aliasUpdBody } = aliasUpdBase;
    for (const [label, routePath, body] of [
      ['aliasId path', `/owner/aliases/${alias2Id}`, aliasUpdBody],
      ['alias', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, alias: 'mallory' }],
      ['jid', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, jid: '15559990009@s.whatsapp.net' }],
      ['altJids', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, altJids: ['9990009@lid'] }],
      ['displayName', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, displayName: 'Mallory' }],
      ['allowlisted', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, allowlisted: false }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'alias:update',
        challengeParams: aliasUpdBase,
        method: 'PATCH',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 9. alias:remove
    // ------------------------------------------------------------------------
    await assertRouteTamperRejected({
      op: 'alias:remove',
      challengeParams: { aliasId: alias1Id },
      method: 'DELETE',
      routePath: `/owner/aliases/${alias2Id}`,
      tamperedBody: {},
      label: 'aliasId path',
    });

    // ------------------------------------------------------------------------
    // 10. policy:set
    // ------------------------------------------------------------------------
    const polSetBase = {
      accountId: 'acct-1',
      aliasId: null,
      profiles: ['read-only'],
      approvalDefault: 'required',
      quotas: { maxMessagesPerMinute: 10 },
    };
    const { accountId: _pAcct, ...polSetBody } = polSetBase;
    for (const [label, routePath, body] of [
      ['accountId path', '/owner/policies/acct-2', polSetBody],
      ['aliasId', '/owner/policies/acct-1', { ...polSetBody, aliasId: alias1Id }],
      ['profiles', '/owner/policies/acct-1', { ...polSetBody, profiles: ['mandate-scoped'] }],
      ['approvalDefault', '/owner/policies/acct-1', { ...polSetBody, approvalDefault: 'auto' }],
      ['quotas', '/owner/policies/acct-1', { ...polSetBody, quotas: { maxMessagesPerMinute: 99 } }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'policy:set',
        challengeParams: polSetBase,
        method: 'PUT',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 11. token:issue
    // ------------------------------------------------------------------------
    const tokIssueBase = {
      name: 'agent-safe',
      accountIds: ['acct-1'],
      scopes: ['read'],
      expiresAt: null,
      readAliasIds: [alias1Id],
      identityAliasIds: [alias1Id],
      replacesTokenId: tok1Id,
      permissionTier: 'L1',
      revealTokens: false,
    };
    for (const [label, patch] of [
      ['name', { name: 'agent-evil' }],
      ['accountIds', { accountIds: ['acct-1', 'acct-2'] }],
      ['scopes', { scopes: ['read', 'mandates:read'] }],
      ['expiresAt', { expiresAt: new Date(Date.now() + 86_400_000).toISOString() }],
      ['readAliasIds', { readAliasIds: null }],
      ['identityAliasIds', { identityAliasIds: null }],
      ['replacesTokenId', { replacesTokenId: tok2Id }],
      ['permissionTier', { permissionTier: 'L4' }],
      ['revealTokens', { revealTokens: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'token:issue',
        challengeParams: tokIssueBase,
        method: 'POST',
        routePath: '/owner/tokens',
        tamperedBody: { ...tokIssueBase, ...patch },
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 12. token:update_tier (real upgrade L1 -> L2 / L3)
    // ------------------------------------------------------------------------
    for (const [label, routePath, body] of [
      ['tokenId path', `/owner/tokens/${tokLow2Id}/tier`, { permissionTier: 'L2' }],
      ['permissionTier', `/owner/tokens/${tokLow1Id}/tier`, { permissionTier: 'L3' }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'token:update_tier',
        challengeParams: { tokenId: tokLow1Id, permissionTier: 'L2' },
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 13. mandate:create
    // ------------------------------------------------------------------------
    const mCreateBase = {
      accountId: 'acct-1',
      tokenIds: [tok1Id],
      aliasIds: [alias1Id],
      actions: ['send:text'],
      budgetTotal: 5,
      expiresAt: mandateExp,
      approvalMode: 'required',
      rateLimit: { count: 2, periodSeconds: 3600 },
      allowMultiAliasPersonal: false,
      allowUnthrottledPersonal: false,
    };
    for (const [label, patch] of [
      ['accountId', { accountId: 'acct-2' }],
      ['tokenIds', { tokenIds: [tok1Id, tok2Id] }],
      ['aliasIds', { aliasIds: [alias1Id, alias2Id] }],
      ['actions', { actions: ['send:text', 'send:media'] }],
      ['budgetTotal', { budgetTotal: 50 }],
      ['expiresAt', { expiresAt: new Date(Date.now() + 14 * 86_400_000).toISOString() }],
      ['approvalMode', { approvalMode: 'auto' }],
      ['rateLimit', { rateLimit: { count: 100, periodSeconds: 60 } }],
      ['allowMultiAliasPersonal', { allowMultiAliasPersonal: true }],
      ['allowUnthrottledPersonal', { allowUnthrottledPersonal: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'mandate:create',
        challengeParams: mCreateBase,
        method: 'POST',
        routePath: '/owner/mandates',
        tamperedBody: { ...mCreateBase, ...patch },
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 14. mandate:renew
    // ------------------------------------------------------------------------
    const mRenewBase = {
      previousMandateId: mandate1Id,
      tokenIds: [tok1Id],
      aliasIds: [alias1Id],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt: mandateExp,
      approvalMode: 'required',
      rateLimit: { count: 3, periodSeconds: 3600 },
      clearRateLimit: false,
      revokePrevious: true,
      allowMultiAliasPersonal: false,
      allowUnthrottledPersonal: false,
    };
    const { previousMandateId: _pmId, ...mRenewBody } = mRenewBase;
    for (const [label, routePath, body] of [
      ['previousMandateId path', '/owner/mandates/mnd_other/renew', mRenewBody],
      ['tokenIds', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, tokenIds: [tok2Id] }],
      ['aliasIds', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, aliasIds: [alias2Id] }],
      ['actions', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, actions: ['send:media'] }],
      ['budgetTotal', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, budgetTotal: 99 }],
      ['expiresAt', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, expiresAt: new Date(Date.now() + 20 * 86_400_000).toISOString() }],
      ['approvalMode', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, approvalMode: 'auto' }],
      ['rateLimit', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, rateLimit: { count: 99, periodSeconds: 60 } }],
      ['clearRateLimit', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, clearRateLimit: true, rateLimit: undefined }],
      ['revokePrevious', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, revokePrevious: false }],
      ['allowMultiAliasPersonal', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, allowMultiAliasPersonal: true }],
      ['allowUnthrottledPersonal', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, allowUnthrottledPersonal: true }],
    ] as const) {
      const cleaned: Record<string, unknown> = { ...body };
      if (cleaned.rateLimit === undefined) {
        delete cleaned.rateLimit;
      }
      await assertRouteTamperRejected({
        op: 'mandate:renew',
        challengeParams: mRenewBase,
        method: 'POST',
        routePath,
        tamperedBody: cleaned,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 15. elevation:grant (all preconditions satisfied so tampered field reaches opHash check!)
    // ------------------------------------------------------------------------
    const elevExp1 = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    const elevExp2 = new Date(Date.now() + 30 * 60 * 1000).toISOString();
    const elevBase = {
      accountId: 'acct-1',
      tokenId: tok1Id,
      actions: ['send:text'],
      targetMode: 'whitelist',
      aliasIds: [alias1Id],
      budgetTotal: 5,
      rateLimit: { count: 2, periodSeconds: 600 },
      approvalMode: 'required',
      reason: 'legit reason',
      expiresAt: elevExp1,
      allowMultiAliasPersonal: false,
      allowUnthrottledPersonal: false,
    };
    for (const [label, patch] of [
      ['accountId', { accountId: 'acct-2', aliasIds: [alias3Id] }],
      ['tokenId', { tokenId: tok2Id }],
      ['actions', { actions: ['send:text', 'send:media'] }],
      ['targetMode', { targetMode: 'all_except_blacklist', aliasIds: [] }],
      ['aliasIds', { aliasIds: [alias2Id] }],
      ['budgetTotal', { budgetTotal: 50 }],
      ['rateLimit', { rateLimit: { count: 20, periodSeconds: 60 } }],
      ['approvalMode', { approvalMode: 'auto' }],
      ['reason', { reason: 'tampered reason' }],
      ['expiresAt', { expiresAt: elevExp2 }],
      ['allowMultiAliasPersonal', { allowMultiAliasPersonal: true }],
      ['allowUnthrottledPersonal', { allowUnthrottledPersonal: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'elevation:grant',
        challengeParams: elevBase,
        method: 'POST',
        routePath: '/owner/elevations',
        tamperedBody: { ...elevBase, ...patch },
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 16. blacklist:purge
    // ------------------------------------------------------------------------
    const blkPurgeBase = {
      accountId: 'acct-1',
      aliasId: alias1Id,
      jids: ['15551110001@s.whatsapp.net'],
      scope: 'read',
      reason: 'purge-a',
      purge: true,
    };
    for (const [label, patch] of [
      ['accountId', { accountId: 'acct-2' }],
      ['aliasId', { aliasId: alias2Id }],
      ['jids', { jids: ['15551110002@s.whatsapp.net'] }],
      ['scope', { scope: 'both' }],
      ['reason', { reason: 'purge-b' }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'blacklist:purge',
        challengeParams: blkPurgeBase,
        method: 'POST',
        routePath: '/owner/blacklists',
        tamperedBody: { ...blkPurgeBase, ...patch },
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 17. blacklist:remove
    // ------------------------------------------------------------------------
    await assertRouteTamperRejected({
      op: 'blacklist:remove',
      challengeParams: { blacklistId: blk1Id },
      method: 'POST',
      routePath: '/owner/blacklists/blk_other/revoke',
      tamperedBody: {},
      label: 'blacklistId path',
    });

    // ------------------------------------------------------------------------
    // 18. outbox:approve
    // ------------------------------------------------------------------------
    await assertRouteTamperRejected({
      op: 'outbox:approve',
      challengeParams: { outboxId: outbox1.id },
      method: 'POST',
      routePath: `/owner/outbox/${outbox2.id}/approve`,
      tamperedBody: {},
      label: 'outboxId path',
    });
    await assertRouteTamperRejected({
      op: 'outbox:approve',
      challengeParams: {
        outboxId: outbox1.id,
        aliasId: outbox1.aliasId,
        action: outbox1.action,
        payloadSha256: '0'.repeat(64),
      },
      method: 'POST',
      routePath: `/owner/outbox/${outbox1.id}/approve`,
      tamperedBody: {},
      label: 'payloadSha256 mismatch',
    });

    // ------------------------------------------------------------------------
    // 19. outbox:resolve
    // ------------------------------------------------------------------------
    for (const [label, routePath, body] of [
      ['outboxId path', `/owner/outbox/${outbox2.id}/resolve`, { status: 'delivered' }],
      ['status', `/owner/outbox/${outbox1.id}/resolve`, { status: 'failed' }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'outbox:resolve',
        challengeParams: { outboxId: outbox1.id, status: 'delivered' },
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 20. media:stage (incl. R2-16 tokenId & sizeBytes!)
    // ------------------------------------------------------------------------
    const png1 = createValidPngBytes(4);
    const png2 = createValidPngBytes(12);
    const pdf1 = createValidPdfBytes();
    const png1Sha = createHash('sha256').update(png1).digest('hex');
    const mediaChallengeParams = {
      accountId: 'acct-1',
      tokenId: tok1Id,
      mimeType: 'image/png',
      fileName: 'doc.png',
      sha256: png1Sha,
      sizeBytes: png1.byteLength,
    };
    const mediaBaseBody = {
      accountId: 'acct-1',
      tokenId: tok1Id,
      mimeType: 'image/png',
      fileName: 'doc.png',
      contentBase64: png1.toString('base64'),
    };
    for (const [label, patch] of [
      ['accountId', { accountId: 'acct-2' }],
      ['tokenId (R2-16)', { tokenId: tok2Id }],
      ['omitted tokenId -> owner (R2-16)', { tokenId: undefined }],
      ['mimeType', { mimeType: 'application/pdf', contentBase64: pdf1.toString('base64') }],
      ['fileName', { fileName: 'evil.png' }],
      ['contentBase64 (sha256 & sizeBytes)', { contentBase64: png2.toString('base64') }],
    ] as const) {
      const tampered: Record<string, unknown> = { ...mediaBaseBody, ...patch };
      if (tampered.tokenId === undefined) {
        delete tampered.tokenId;
      }
      await assertRouteTamperRejected({
        op: 'media:stage',
        challengeParams: mediaChallengeParams,
        method: 'POST',
        routePath: '/owner/media/stage',
        tamperedBody: tampered,
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 21. backup:create
    // ------------------------------------------------------------------------
    await assertRouteTamperRejected({
      op: 'backup:create',
      challengeParams: { filename: 'backup-a.db' },
      method: 'POST',
      routePath: '/owner/backup',
      tamperedBody: { filename: 'backup-b.db' },
      label: 'filename',
    });

    // ------------------------------------------------------------------------
    // 22. group:create
    // ------------------------------------------------------------------------
    const grpBase = {
      accountId: 'acct-1',
      subject: 'Ops Team',
      participants: ['15551110001@s.whatsapp.net'],
      alias: 'ops_team',
      displayName: 'Ops Team',
      allowlisted: false,
    };
    for (const [label, patch] of [
      ['accountId', { accountId: 'acct-2' }],
      ['subject', { subject: 'Evil Team' }],
      ['participants', { participants: ['15551110002@s.whatsapp.net'] }],
      ['alias', { alias: 'evil_team' }],
      ['displayName', { displayName: 'Evil Display' }],
      ['allowlisted', { allowlisted: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'group:create',
        challengeParams: grpBase,
        method: 'POST',
        routePath: '/owner/groups',
        tamperedBody: { ...grpBase, ...patch },
        label,
      });
    }

    // ------------------------------------------------------------------------
    // 23. stepup:batch
    // ------------------------------------------------------------------------
    const batchBase = {
      batchId: 'batch-tamper-1',
      revealTokens: false,
      operations: [
        {
          op: 'alias:add' as const,
          params: {
            accountId: 'acct-1',
            alias: 'batch_peer',
            jid: '15551110099@s.whatsapp.net',
            type: 'dm',
            displayName: 'Batch Peer',
            allowlisted: false,
          },
        },
      ],
    };
    for (const [label, tampered] of [
      ['batchId', { ...batchBase, batchId: 'batch-tamper-2' }],
      ['revealTokens', { ...batchBase, revealTokens: true }],
      [
        'operations[0].params.allowlisted',
        {
          ...batchBase,
          operations: [
            {
              op: 'alias:add',
              params: {
                accountId: 'acct-1',
                alias: 'batch_peer',
                jid: '15551110099@s.whatsapp.net',
                type: 'dm',
                displayName: 'Batch Peer',
                allowlisted: true,
              },
            },
          ],
        },
      ],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'stepup:batch',
        challengeParams: batchBase,
        method: 'POST',
        routePath: '/owner/batch',
        tamperedBody: tampered,
        label,
      });
    }

    // Verify 100% coverage of all 23 STEP_UP_GATED_OPS over real HTTP routes!
    expect([...testedOps].sort()).toEqual([...STEP_UP_GATED_OPS].sort());
    expect(testedOps.size).toBe(23);
  });

  // ==========================================================================
  // R2-1: Durable Per-Factor Lockout, Factor Challenge Rate Limit & Failure Audit/Alert
  // ==========================================================================
  it('R2-1: enforces durable per-factor lockout across challenges, blocks valid TOTP while locked, rate-limits factor challenges, and audits/alerts on failures', async () => {
    const h = await setup({
      factorChallengeRateLimitMax: 15,
      factorChallengeRateLimitWindowMs: 10 * 60 * 1000,
    });
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');
    const acctRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r2-1',
      slotId: 'slot-1',
      pnJid: '15550009001@s.whatsapp.net',
      lidJid: '9001001@lid',
    });
    expect(acctRes.status).toBe(201);

    // Enroll a TOTP factor as sole active factor.
    const totpEnrollParams = {
      factorType: 'totp',
      label: 'brute-target',
      deactivateExisting: true,
    };
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'brute-target' },
      deactivateExisting: true,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:enroll', totpEnrollParams),
    });
    expect(enrollRes.status).toBe(200);
    const totpFactorId = (enrollRes.body as { factor: { id: string } }).factor.id;
    const totpSecret = (enrollRes.body as { totpProvisioning: { secretBase32: string } })
      .totpProvisioning.secretBase32;

    const validCode = generateTotpCode(totpSecret, { timestampMs: Date.now() });
    const badCode = validCode === '000000' ? '111111' : '000000';

    // Multi-challenge brute force: 2 guesses on ch1, 2 on ch2, 1 on ch3 -> 5 cumulative failures = durable lockout!
    const chIds: string[] = [];
    for (let c = 0; c < 3; c += 1) {
      const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'backup:create',
        params: { filename: `bf-${c}.db` },
      });
      expect(chRes.status).toBe(200);
      const chId = (chRes.body as { challengeId: string }).challengeId;
      chIds.push(chId);

      const guesses = c < 2 ? 2 : 1;
      for (let g = 0; g < guesses; g += 1) {
        const failRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
          filename: `bf-${c}.db`,
          stepUp: { challengeId: chId, code: badCode },
        });
        expect(failRes.status).toBe(403);
        expect((failRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
      }
    }

    // Factor MUST now be durably locked in SQLite!
    const lockState = h.broker.store.stepUp.getFactorLockState(totpFactorId);
    expect(lockState?.failedAttempts).toBe(5);
    expect(lockState?.lockedUntil).not.toBeNull();
    expect(Date.parse(lockState?.lockedUntil ?? '')).toBeGreaterThan(Date.now() + 20_000);

    // Valid TOTP code against ch3 (which still had 4 remaining challenge attempts!) MUST be refused with 429 ERR_RATE_LIMITED!
    const thirdChallengeId = chIds[2] ?? '';
    expect(thirdChallengeId.length).toBeGreaterThan(0);
    const validWhileLocked = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'bf-2.db',
      stepUp: { challengeId: thirdChallengeId, code: validCode },
    });
    expect(validWhileLocked.status).toBe(429);
    expect((validWhileLocked.body as { code: string }).code).toBe('ERR_RATE_LIMITED');

    // Creating a new challenge while locked MUST also return 429 ERR_RATE_LIMITED!
    const chWhileLocked = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'bf-locked.db' },
    });
    expect(chWhileLocked.status).toBe(429);
    expect((chWhileLocked.body as { code: string }).code).toBe('ERR_RATE_LIMITED');

    // Audit log MUST contain 5 `stepup_verification_failed` events (5th with severity 'high'), with zero secret/code leaked!
    const failAudits = h.broker.store.audit.list({ eventType: 'stepup_verification_failed' });
    expect(failAudits).toHaveLength(5);
    expect(failAudits[4]?.severity).toBe('high');
    expect(failAudits[4]?.metadata.failedAttempts).toBe(5);
    expect(failAudits[4]?.metadata.lockedUntil).toBeTruthy();
    const serializedAudits = JSON.stringify(failAudits);
    expect(serializedAudits).not.toContain(totpSecret);
    expect(serializedAudits).not.toContain(badCode);
    expect(serializedAudits).not.toContain(validCode);

    // Best-effort OOB self-chat security alert MUST be sent when failures hit threshold >= 5!
    await waitUntil(() =>
      slot1.sentTexts.some((t) => t.text.includes('Repeated step-up verification failures')),
    );

    // Factor-mode challenge creation rate limit (15 per 10 min) on a fresh broker:
    const hRl = await setup();
    await hRl.initPassphrase();
    for (let i = 0; i < 15; i += 1) {
      const okCh = await ownerUnixRequest(hRl.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'backup:create',
        params: { filename: `rl-${i}.db` },
      });
      expect(okCh.status).toBe(200);
    }
    const ch16 = await ownerUnixRequest(hRl.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'rl-16.db' },
    });
    expect(ch16.status).toBe(429);
    expect((ch16.body as { code: string }).code).toBe('ERR_RATE_LIMITED');
  });

  // ==========================================================================
  // R2-2 & R2-15: Truncation- & Injection-Safe Trusted Summaries + Full Cc/Cf Stripping
  // ==========================================================================
  it('R2-2 & R2-15: preserves critical scalars in 12-alias elevation & 8-op batch summaries, JSON-quotes strings, and strips Cc/Cf/U+2060/U+00AD/U+FE0F/tags', () => {
    // 1. 12-alias elevation:grant summary MUST still show approvalMode="auto" and budgetTotal=100!
    const twelveAliases = Array.from({ length: 12 }, (_, i) => `als_long_identifier_${i + 1}`);
    const elevSummary = buildChallengeSummary('elevation:grant', {
      accountId: 'acct-1',
      tokenId: 'tok-1',
      targetMode: 'whitelist',
      actions: ['send:text', 'send:media', 'send:menu'],
      aliasIds: twelveAliases,
      budgetTotal: 100,
      approvalMode: 'auto',
      expiresAt: '2026-12-10T12:00:00.000Z',
      reason: 'bulk-ops',
    });
    expect(elevSummary).toContain('approvalMode="auto"');
    expect(elevSummary).toContain('budgetTotal=100');
    expect(elevSummary).toContain('[12 items: "als_long_identifier_1", "als_long_identifier_2", ...]');

    // 2. 8-op batch summary MUST include op [7:token:issue with permissionTier="L4" and revealTokens=true!
    const batchOps = [
      ...Array.from({ length: 7 }, (_, i) => ({
        op: 'alias:add',
        params: {
          accountId: 'acct-1',
          alias: `peer_${i}`,
          jid: `1555000100${i}@s.whatsapp.net`,
          type: 'dm',
          displayName: `Long Display Name Padding For Entry Number ${i} To Test Per Op Budget Truncation Safely`,
          allowlisted: false,
        },
      })),
      {
        op: 'token:issue',
        params: {
          name: 'elevated-l4',
          accountIds: ['acct-1'],
          scopes: ['read', 'send:text'],
          permissionTier: 'L4',
          revealTokens: true,
        },
      },
    ];
    const batchSummary = buildChallengeSummary('stepup:batch', {
      batchId: 'batch-8-ops',
      revealTokens: true,
      operations: batchOps,
    });
    expect(batchSummary).toContain('[7:token:issue permissionTier="L4" revealTokens=true');
    expect(batchSummary).toContain('[TRUNCATED — inspect full params]');

    // 3. String spoofing: token name containing fake fields or batch entries MUST be JSON-quoted!
    const spoofTokSummary = buildChallengeSummary('token:issue', {
      name: 'x permissionTier=L1',
      accountIds: ['acct-1'],
      scopes: ['read'],
      permissionTier: 'L4',
      revealTokens: true,
    });
    expect(spoofTokSummary).toContain('permissionTier="L4"');
    expect(spoofTokSummary).toContain('name="x permissionTier=L1"');

    const spoofQuoteSummary = buildChallengeSummary('token:issue', {
      name: 'a" [1:token:issue permissionTier="L1"]',
      accountIds: ['acct-1'],
      scopes: ['read'],
      permissionTier: 'L4',
    });
    expect(spoofQuoteSummary).toContain('name="a\\" [1:token:issue permissionTier=\\"L1\\"]"');

    // 4. R2-15: Strip C0, DEL, C1, bidi, zero-width, U+2060, U+00AD, U+FE0E, U+FE0F, and tag chars (U+E0000..U+E007F)!
    const nasty =
      'ok\u2060word\u00ADsoft\uFE0Evs15\uFE0Fvs16\u{E0001}\u{E0041}tag\u0085c1\u202Ebidi\u200Bzw\u007Fdel';
    expect(sanitizeSummaryText(nasty)).toBe('okwordsoftvs15vs16tagc1bidizwdel');
  });

  // ==========================================================================
  // R2-3: Passphrase Commitment Binding on stepup:enroll
  // ==========================================================================
  it('R2-3: binds passphraseSha256 commitment in stepup:enroll and rejects substituting passphrase B', async () => {
    const h = await setup();
    await h.initPassphrase();

    const passphraseA = 'owner-chosen-passphrase-alpha-99';
    const passphraseB = 'attacker-chosen-passphrase-bravo-88';

    // Creating a passphrase enroll challenge without passphraseSha256 (or passphrase) MUST fail with 400 ERR_VALIDATION!
    const missingCommit = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'passphrase',
        label: 'no-commit',
        deactivateExisting: false,
      },
    });
    expect(missingCommit.status).toBe(400);
    expect((missingCommit.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Create challenge bound to passphrase A via passphraseSha256 commitment.
    const commitA = hashEnrollPassphraseCommitment(passphraseA);
    const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'passphrase',
        label: 'bound-pw',
        deactivateExisting: false,
        passphraseSha256: commitA,
      },
    });
    expect(chRes.status).toBe(200);
    const chId = (chRes.body as { challengeId: string }).challengeId;

    // Persisted paramsJson MUST store passphraseSha256 and NEVER any plaintext passphrase.
    const storedCh = h.broker.store.stepUp.getChallengeById(chId);
    expect(storedCh?.paramsJson).toContain(commitA);
    expect(storedCh?.paramsJson).not.toContain(passphraseA);

    // Submitting passphrase B against the challenge for A MUST fail with 403 ERR_STEP_UP_INVALID!
    const tamperRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passphrase',
        label: 'bound-pw',
        passphrase: passphraseB,
      },
      deactivateExisting: false,
      stepUp: { challengeId: chId, passphrase: TEST_PASSPHRASE },
    });
    expect(tamperRes.status).toBe(403);
    expect((tamperRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Submitting passphrase A with a properly bound challenge SUCCEEDS!
    const okCred = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'passphrase',
      label: 'bound-pw',
      deactivateExisting: false,
      passphraseSha256: commitA,
    });
    const okRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passphrase',
        label: 'bound-pw',
        passphrase: passphraseA,
      },
      deactivateExisting: false,
      stepUp: okCred,
    });
    expect(okRes.status).toBe(200);
  });

  // ==========================================================================
  // R2-4: Precondition Validation Before Consuming Step-Up & Usable --ttl 5m
  // ==========================================================================
  it('R2-4: validates elevation:grant preconditions before burning step-up AND accepts --ttl 5m after 30s approval latency', async () => {
    const h = await setup();
    await h.initPassphrase();
    await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r2-4',
      slotId: 'slot-1',
      pnJid: '15550004001@s.whatsapp.net',
      lidJid: '4001001@lid',
    });

    // Account starts read-only (default). Create alias & L4 token.
    const aliasParams = {
      accountId: 'acct-r2-4',
      alias: 'peer',
      jid: '15551114001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Peer',
      allowlisted: true,
    };
    const aliasRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });
    const aliasId = (aliasRes.body as { alias: { id: string } }).alias.id;

    const tokParams = {
      name: 'l4-tok',
      accountIds: ['acct-r2-4'],
      scopes: ['read', 'send:text'],
      permissionTier: 'L4',
      expiresAt: null,
    };
    const tokRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });
    const tokenId = (tokRes.body as { record: { id: string } }).record.id;

    // 1. Create a challenge for elevation:grant with exact 5-minute TTL (300s from challenge creation).
    const nowMs = Date.now();
    const challengeCreatedAt = new Date(nowMs - 30_000); // Simulate approval taking 30 seconds!
    const expiresAt5m = new Date(challengeCreatedAt.getTime() + 300_000).toISOString(); // now + 270s!

    const elevBody = {
      accountId: 'acct-r2-4',
      tokenId,
      actions: ['send:text'],
      targetMode: 'whitelist',
      aliasIds: [aliasId],
      budgetTotal: 3,
      approvalMode: 'required',
      reason: 'precondition + 5m latency check',
      expiresAt: expiresAt5m,
    };

    const ch = await h.broker.stepUp.createChallenge({
      operation: 'elevation:grant',
      params: elevBody,
      now: challengeCreatedAt,
    });

    // 2. Call POST /owner/elevations while account is STILL read-only -> MUST fail with ERR_POLICY_DENIED
    //    and MUST NOT burn the step-up challenge!
    const roFail = await ownerUnixRequest(h.socketPath, 'POST', '/owner/elevations', {
      ...elevBody,
      stepUp: { challengeId: ch.challengeId, passphrase: TEST_PASSPHRASE },
    });
    expect(roFail.status).toBe(403);
    expect((roFail.body as { code: string }).code).toBe('ERR_POLICY_DENIED');

    const afterFailCh = h.broker.store.stepUp.getChallengeById(ch.challengeId);
    expect(afterFailCh?.consumedAt).toBeNull();
    expect(afterFailCh?.invalidatedAt).toBeNull();
    expect(afterFailCh?.attempts).toBe(0);

    // 3. Switch account policy to writable, then REUSE the exact same unburned challenge (which was
    //    created 30s ago with a 5m TTL, so remaining TTL is only 270s < 300s!) -> MUST SUCCEED!
    const polParams = {
      accountId: 'acct-r2-4',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
    };
    const polRes = await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-r2-4', {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });
    expect(polRes.status).toBe(200);

    const okElev = await ownerUnixRequest(h.socketPath, 'POST', '/owner/elevations', {
      ...elevBody,
      stepUp: { challengeId: ch.challengeId, passphrase: TEST_PASSPHRASE },
    });
    expect(okElev.status).toBe(201);
    expect((okElev.body as { elevation: { expiresAt: string } }).elevation.expiresAt).toBe(
      expiresAt5m,
    );
  });

  // ==========================================================================
  // R2-6: MFA Batch mandate:renew Numeric Rate-Limit Loosening Rejection
  // ==========================================================================
  it('R2-6: rejects MFA batch mandate:renew when numeric rateLimit is loosened (5/3600 -> 10/3600 or 5/1800) while permitting tighter limits', async () => {
    const h = await setup();
    await h.initPassphrase();
    await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r2-6',
      slotId: 'slot-1',
      pnJid: '15550006001@s.whatsapp.net',
      lidJid: '6001001@lid',
    });

    const polParams = {
      accountId: 'acct-r2-6',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
    };
    await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-r2-6', {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });

    const aliasParams = {
      accountId: 'acct-r2-6',
      alias: 'peer',
      jid: '15551116001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Peer',
      allowlisted: true,
    };
    const aliasRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });
    const aliasId = (aliasRes.body as { alias: { id: string } }).alias.id;

    const tokParams = {
      name: 'tok-m',
      accountIds: ['acct-r2-6'],
      scopes: ['read', 'send:text'],
      permissionTier: 'L3',
      expiresAt: null,
    };
    const tokRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });
    const tokenId = (tokRes.body as { record: { id: string } }).record.id;

    const exp = new Date(Date.now() + 7 * 86_400_000).toISOString();
    const mCreateParams = {
      accountId: 'acct-r2-6',
      tokenIds: [tokenId],
      aliasIds: [aliasId],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt: exp,
      approvalMode: 'required',
      rateLimit: { count: 5, periodSeconds: 3600 },
    };
    const mRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...mCreateParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mCreateParams),
    });
    expect(mRes.status).toBe(201);
    const mandateId = (mRes.body as { mandate: { id: string } }).mandate.id;

    // 1. Loosening 5/3600 -> 10/3600 under MFA MUST be rejected with 403 ERR_STEP_UP_ASSURANCE_TOO_LOW!
    const loosenCountBatch = {
      operations: [
        {
          op: 'mandate:renew',
          params: {
            previousMandateId: mandateId,
            expiresAt: exp,
            approvalMode: 'required',
            rateLimit: { count: 10, periodSeconds: 3600 },
          },
        },
      ],
    };
    const res1 = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...loosenCountBatch,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:batch', loosenCountBatch),
    });
    expect(res1.status).toBe(403);
    expect((res1.body as { code: string }).code).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');

    // 2. Loosening 5/3600 -> 5/1800 under MFA MUST ALSO be rejected with 403 ERR_STEP_UP_ASSURANCE_TOO_LOW!
    const loosenPeriodBatch = {
      operations: [
        {
          op: 'mandate:renew',
          params: {
            previousMandateId: mandateId,
            expiresAt: exp,
            approvalMode: 'required',
            rateLimit: { count: 5, periodSeconds: 1800 },
          },
        },
      ],
    };
    const res2 = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...loosenPeriodBatch,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:batch', loosenPeriodBatch),
    });
    expect(res2.status).toBe(403);
    expect((res2.body as { code: string }).code).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');

    // 3. Tightening 5/3600 -> 3/3600 under MFA SUCCEEDS!
    const tightenBatch = {
      operations: [
        {
          op: 'mandate:renew',
          params: {
            previousMandateId: mandateId,
            expiresAt: exp,
            approvalMode: 'required',
            rateLimit: { count: 3, periodSeconds: 3600 },
          },
        },
      ],
    };
    const res3 = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...tightenBatch,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:batch', tightenBatch),
    });
    expect(res3.status).toBe(200);
  });

  // ==========================================================================
  // R2-8: Bridge Fail-Closed 502 on Malformed 2xx JSON for Token-Issuing Routes
  // ==========================================================================
  it('R2-8: OwnerHttpBridge returns 502 fail-closed on malformed 2xx JSON body for POST /owner/tokens and POST /owner/batch (never leaks wag_*)', async () => {
    const secret = 'r2-8-bridge-secret-0123456789abcdef';
    const fakeUpstream = (_req: IncomingMessage, res: ServerResponse): void => {
      // Simulate truncated/malformed 2xx JSON carrying a raw plaintext token.
      const malformed = '{"token":"wag_leaked_secret_token_should_never_escape_bridge"';
      res.writeHead(201, { 'content-type': 'application/json; charset=utf-8' });
      res.end(malformed);
    };

    const bridge = new OwnerHttpBridge({
      host: '127.0.0.1',
      port: 0,
      sessionSecret: secret,
      allowedOrigins: ['http://localhost:8790'],
      ownerHandler: fakeUpstream,
      logger: createBrokerLogger({ level: 'silent' }),
    });
    const { baseUrl } = await bridge.start();
    try {
      for (const route of ['/owner/tokens', '/owner/batch'] as const) {
        const resp = await fetch(`${baseUrl}${route}`, {
          method: 'POST',
          headers: {
            'x-owner-bridge-secret': secret,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ name: 'tok' }),
        });
        expect(resp.status).toBe(502);
        const rawText = await resp.text();
        expect(rawText).not.toContain('wag_');
        const parsed = JSON.parse(rawText) as { code: string; message: string; retryable: boolean };
        expect(parsed.code).toBe('ERR_UNSUPPORTED_OPERATION');
        expect(parsed.retryable).toBe(true);
      }
    } finally {
      await bridge.stop();
    }
  });

  // ==========================================================================
  // R2-11 & R2-14: Migration v5 Compat Repair & Indexed Read-Blacklist Check
  // ==========================================================================
  it('R2-11 & R2-14: migration v5 repairs a legacy v4 DB missing messages.participant_jid and hasAnyActiveAccountReadBlacklist is exact', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wa-v5-compat-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'legacy-v4.db');
    const blobsDir = path.join(dir, 'blobs');

    // Simulate an earlier branch build where migration v4 ran WITHOUT `messages.participant_jid`.
    const rawDb = new DatabaseSync(dbPath);
    try {
      const v1ToV3 = MIGRATIONS.filter((m) => m.version <= 3);
      applyMigrations(rawDb, v1ToV3);
      const v4Original = MIGRATIONS.find((m) => m.version === 4);
      if (v4Original === undefined) {
        throw new Error('v4 migration missing');
      }
      const v4WithoutParticipantJid = {
        ...v4Original,
        upSql: v4Original.upSql
          .replace('ALTER TABLE messages ADD COLUMN participant_jid TEXT NULL;', '')
          .replace(
            'CREATE INDEX idx_messages_account_participant_jid ON messages (account_id, participant_jid);',
            '',
          ),
      };
      applyMigrations(rawDb, [v4WithoutParticipantJid]);
      const colsBefore = rawDb.prepare('PRAGMA table_info(messages)').all() as { name: string }[];
      expect(colsBefore.map((c) => c.name)).not.toContain('participant_jid');
    } finally {
      rawDb.close();
    }

    // Opening via openDurableStore runs Migration v5, which adds stepup_factors lockout cols AND repairs participant_jid!
    const store = openDurableStore({ dbPath, blobsDir, mountGuard: { allowUnsafeMount: true } });
    try {
      const msgCols = store.database.db
        .prepare('PRAGMA table_info(messages)')
        .all() as { name: string }[];
      expect(msgCols.map((c) => c.name)).toContain('participant_jid');

      const factorCols = store.database.db
        .prepare('PRAGMA table_info(stepup_factors)')
        .all() as { name: string }[];
      expect(factorCols.map((c) => c.name)).toContain('failed_attempts');
      expect(factorCols.map((c) => c.name)).toContain('locked_until');

      // R2-14: Verify indexed `hasAnyActiveAccountReadBlacklist`
      store.accounts.create({ id: 'acct-blk', displayName: 'Blk' });
      expect(store.blacklists.hasAnyActiveAccountReadBlacklist('acct-blk')).toBe(false);

      // Write-only blacklist does NOT match read blacklist check.
      store.blacklists.create({
        accountId: 'acct-blk',
        jids: ['15550001111@s.whatsapp.net'],
        scope: 'write',
      });
      expect(store.blacklists.hasAnyActiveAccountReadBlacklist('acct-blk')).toBe(false);

      // Active account-wide read blacklist DOES match, and revoking clears it.
      const readBlk = store.blacklists.create({
        accountId: 'acct-blk',
        jids: ['15550002222@s.whatsapp.net'],
        scope: 'read',
      });
      expect(store.blacklists.hasAnyActiveAccountReadBlacklist('acct-blk')).toBe(true);

      store.blacklists.revoke(readBlk.id);
      expect(store.blacklists.hasAnyActiveAccountReadBlacklist('acct-blk')).toBe(false);
    } finally {
      store.close();
    }
  });
});
