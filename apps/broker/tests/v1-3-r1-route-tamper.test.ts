import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { BATCH_STEP_UP_ALLOWED_OPS } from '@wa-mcp-gateway/core-contracts';
import {
  STEP_UP_GATED_OPS,
  computePasskeyEnrollCanonicalParams,
  computeStepUpOpHash,
  createEnrollPassphraseCommitment,
  generateTotpCode,
  generateTotpSecret,
  verifyEnrollPassphraseCommitment,
  type StepUpGatedOp,
} from '@wa-mcp-gateway/policy-guard';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  BATCH_OPERATION_PARAM_SCHEMAS,
  OWNER_GATED_ROUTE_BODY_SCHEMAS,
  OwnerHttpBridge,
  StepUpPasskeyFactorEnrollSchema,
  StepUpPassphraseFactorEnrollSchema,
  StepUpTotpFactorEnrollSchema,
  buildBrokerOptionsFromEnv,
  buildChallengeSummary,
  buildOobChallengeSummary,
  createBrokerDaemon,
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

describe('V1.3 Round C: Real Route-Level 26-Op R1 Per-Field Tamper Suite & Regressions (R2-1..R2-16)', () => {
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
  // R2-5 / R3-5: Non-Vacuous Schema-Driven 26-Op Route-Level Tamper Suite
  // ==========================================================================
  it('R3-5: verifies positive control + opHash delta + schema-driven per-field tamper rejection across ALL 26 STEP_UP_GATED_OPS and ALL 9 batchable ops', async () => {
    const h = await setup({
      allowAcrFallback: true,
      factorChallengeRateLimitMax: 1000,
      passkeyAllowedOrigins: ['http://localhost:8790', 'http://localhost:8795'],
      passkeyAllowedRpIds: ['localhost', 'example.com'],
    });
    await h.initPassphrase();
    const ppFactorId = h.broker.store.stepUp.listActiveFactors()[0]?.id ?? '';
    expect(ppFactorId.length).toBeGreaterThan(0);
    let createdGroupSeq = 0;
    await h.connectSlot('slot-1', {
      onLinkPairingCode: () => 'PAIR-1234',
      onCreateGroup: (inp) => {
        createdGroupSeq += 1;
        return {
          groupJid: `12036300000000090${createdGroupSeq}@g.us`,
          subject: inp.subject,
          participantJids: [...(inp.participants ?? [])],
          createdAt: new Date().toISOString(),
        };
      },
    });
    await h.connectSlot('slot-2', {
      onLinkPairingCode: () => 'PAIR-5678',
      onCreateGroup: (inp) => {
        createdGroupSeq += 1;
        return {
          groupJid: `12036300000000099${createdGroupSeq}@g.us`,
          subject: inp.subject,
          participantJids: [...(inp.participants ?? [])],
          createdAt: new Date().toISOString(),
        };
      },
    });

    // Schema completeness sanity: OWNER_GATED_ROUTE_BODY_SCHEMAS MUST match all 26 STEP_UP_GATED_OPS!
    expect(Object.keys(OWNER_GATED_ROUTE_BODY_SCHEMAS).sort()).toEqual([...STEP_UP_GATED_OPS].sort());
    expect(Object.keys(BATCH_OPERATION_PARAM_SCHEMAS).sort()).toEqual(
      [...BATCH_STEP_UP_ALLOWED_OPS].sort(),
    );

    const verifySpy = vi.spyOn(h.broker.stepUp, 'verifyOperationStepUp');

    const testedOps = new Set<StepUpGatedOp>();
    const positiveControlOps = new Set<StepUpGatedOp>();
    const testedSchemaKeysByOp = new Map<StepUpGatedOp, Set<string>>();
    const testedEnrollArmKeys = {
      passphrase: new Set<string>(),
      totp: new Set<string>(),
      passkey: new Set<string>(),
    };
    const testedBatchOps = new Set<string>();

    function recordSchemaKeys(op: StepUpGatedOp, keys: readonly string[]): void {
      let set = testedSchemaKeysByOp.get(op);
      if (set === undefined) {
        set = new Set<string>();
        testedSchemaKeysByOp.set(op, set);
      }
      for (const k of keys) {
        set.add(k);
      }
    }

    function lastCapturedRouteOpHash(expectedOp: StepUpGatedOp): string {
      const matching = verifySpy.mock.calls.filter(([arg]) => arg.operation === expectedOp);
      const lastCall = matching[matching.length - 1];
      expect(
        lastCall,
        `[${expectedOp}] expected route to invoke verifyOperationStepUp('${expectedOp}')`,
      ).toBeDefined();
      const firstArg = lastCall?.[0];
      return computeStepUpOpHash(expectedOp, firstArg?.params);
    }

    async function assertPositiveControl(input: {
      readonly op: StepUpGatedOp;
      readonly challengeParams: unknown;
      readonly method: 'POST' | 'PATCH' | 'PUT' | 'DELETE';
      readonly routePath: string;
      readonly body: Record<string, unknown>;
      readonly label?: string;
    }): Promise<{ readonly baseRouteOpHash: string; readonly resBody: unknown }> {
      testedOps.add(input.op);
      verifySpy.mockClear();
      const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: input.op,
        params: input.challengeParams,
        factorId: ppFactorId,
      });
      expect(
        chRes.status,
        `[${input.op} positive${input.label ? ` :: ${input.label}` : ''}] challenge create failed: ${JSON.stringify(chRes.body)}`,
      ).toBe(200);
      const chBody = chRes.body as { challengeId: string; opHash: string };
      const res = await ownerUnixRequest(h.socketPath, input.method, input.routePath, {
        ...input.body,
        stepUp: { challengeId: chBody.challengeId, passphrase: TEST_PASSPHRASE },
      });
      expect(
        res.status >= 200 && res.status < 300,
        `[${input.op} positive${input.label ? ` :: ${input.label}` : ''}] expected 2xx, got ${res.status}: ${JSON.stringify(res.body)}`,
      ).toBe(true);
      const baseRouteOpHash = lastCapturedRouteOpHash(input.op);
      expect(
        baseRouteOpHash,
        `[${input.op} positive] route opHash must equal challenge opHash`,
      ).toBe(chBody.opHash);
      positiveControlOps.add(input.op);
      return { baseRouteOpHash, resBody: res.body };
    }

    async function assertRouteTamperRejected(input: {
      readonly op: StepUpGatedOp;
      readonly baseRouteOpHash: string;
      readonly challengeParams: unknown;
      readonly method: 'POST' | 'PATCH' | 'PUT' | 'DELETE';
      readonly routePath: string;
      readonly tamperedBody: Record<string, unknown>;
      readonly label: string;
      readonly schemaKeys?: readonly string[];
    }): Promise<void> {
      testedOps.add(input.op);
      if (input.schemaKeys !== undefined) {
        recordSchemaKeys(input.op, input.schemaKeys);
      }
      verifySpy.mockClear();
      const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: input.op,
        params: input.challengeParams,
        factorId: ppFactorId,
      });
      expect(
        chRes.status,
        `[${input.op} :: ${input.label}] challenge create failed: ${JSON.stringify(chRes.body)}`,
      ).toBe(200);
      const stepUp = {
        challengeId: (chRes.body as { challengeId: string }).challengeId,
        passphrase: TEST_PASSPHRASE,
      };
      const res = await ownerUnixRequest(h.socketPath, input.method, input.routePath, {
        ...input.tamperedBody,
        stepUp,
      });
      const mutatedRouteOpHash = lastCapturedRouteOpHash(input.op);
      expect(
        mutatedRouteOpHash,
        `[${input.op} :: ${input.label}] route opHash DID NOT CHANGE when field mutated (vacuous binding!)`,
      ).not.toBe(input.baseRouteOpHash);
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

    const aRemoveParams = {
      accountId: 'acct-1',
      alias: 'temp_remove',
      jid: '15551110077@s.whatsapp.net',
      type: 'dm',
      displayName: 'Temp Remove',
      allowlisted: false,
    };
    const aRemoveRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...aRemoveParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aRemoveParams),
    });
    expect(aRemoveRes.status).toBe(201);
    const aliasRemoveId = (aRemoveRes.body as { alias: { id: string } }).alias.id;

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

    // Create outbox items for outbox:approve, outbox:resolve, and batch outbox:approve.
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
    const outboxUncertain = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias1Id,
      tokenId: tok1Id,
      mandateId: mandate1Id,
      action: 'send:text',
      initialStatus: 'uncertain',
      idempotencyKey: 'idem-tamper-uncertain',
      payload: { action: 'send:text', text: 'uncertain delivery' },
    });

    // Enroll a secondary TOTP factor (with client-generated secretBase32, R3-4) so stepup:revoke has a real second factor ID.
    const secTotpSecret = generateTotpSecret().secretBase32;
    const secTotpParams = {
      factorType: 'totp',
      label: 'sec-totp',
      deactivateExisting: false,
      secretBase32: secTotpSecret,
    };
    const secTotpRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'sec-totp', secretBase32: secTotpSecret },
      deactivateExisting: false,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:enroll', secTotpParams),
    });
    expect(secTotpRes.status).toBe(200);
    const secFactorId = (secTotpRes.body as { factor: { id: string } }).factor.id;

    // ------------------------------------------------------------------------
    // 1. stepup:enroll (passphrase, TOTP, passkey — positive control + ALL fields!)
    // ------------------------------------------------------------------------
    // 1a. Passphrase enroll
    const pwA = 'passphrase-alpha-123456';
    const pwB = 'passphrase-bravo-654321';
    const pwCommitA = createEnrollPassphraseCommitment(pwA);
    const pwAltSalt = randomBytes(16).toString('hex');
    const pwChallengeParams = {
      factorType: 'passphrase',
      label: 'pw-rot',
      deactivateExisting: false,
      passphraseSaltHex: pwCommitA.saltHex,
      passphraseCommitmentHex: pwCommitA.commitmentHex,
    };
    const pwBaseBody = {
      factor: { factorType: 'passphrase', label: 'pw-rot', passphrase: pwA },
      deactivateExisting: false,
      passphraseSaltHex: pwCommitA.saltHex,
    };
    const { baseRouteOpHash: pwBaseHash } = await assertPositiveControl({
      op: 'stepup:enroll',
      challengeParams: pwChallengeParams,
      method: 'POST',
      routePath: '/owner/stepup/enroll',
      body: pwBaseBody,
      label: 'passphrase',
    });
    for (const [label, body, armKey, topKeys] of [
      [
        'passphrase A vs B (R3-3)',
        {
          factor: { factorType: 'passphrase', label: 'pw-rot', passphrase: pwB },
          deactivateExisting: false,
          passphraseSaltHex: pwCommitA.saltHex,
        },
        'passphrase',
        [] as const,
      ],
      [
        'passphrase label',
        {
          factor: { factorType: 'passphrase', label: 'pw-rot-other', passphrase: pwA },
          deactivateExisting: false,
          passphraseSaltHex: pwCommitA.saltHex,
        },
        'label',
        [] as const,
      ],
      [
        'passphrase deactivateExisting',
        {
          factor: { factorType: 'passphrase', label: 'pw-rot', passphrase: pwA },
          deactivateExisting: true,
          passphraseSaltHex: pwCommitA.saltHex,
        },
        null,
        ['deactivateExisting'] as const,
      ],
      [
        'passphraseSaltHex',
        {
          factor: { factorType: 'passphrase', label: 'pw-rot', passphrase: pwA },
          deactivateExisting: false,
          passphraseSaltHex: pwAltSalt,
        },
        null,
        ['passphraseSaltHex'] as const,
      ],
    ] as const) {
      if (armKey !== null) {
        testedEnrollArmKeys.passphrase.add(armKey);
      }
      await assertRouteTamperRejected({
        op: 'stepup:enroll',
        baseRouteOpHash: pwBaseHash,
        challengeParams: pwChallengeParams,
        method: 'POST',
        routePath: '/owner/stepup/enroll',
        tamperedBody: body,
        label,
        schemaKeys: topKeys,
      });
    }

    // 1b. TOTP enroll (client-supplied secretBase32 required, R3-4)
    const totpBaseSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const totpAltSecret = 'MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK';
    const totpChParams = {
      factorType: 'totp',
      label: 'totp-rot',
      deactivateExisting: false,
      secretBase32: totpBaseSecret,
      issuer: 'wa-gateway',
      accountName: 'owner@local',
    };
    const totpBaseFactor = {
      factorType: 'totp' as const,
      label: 'totp-rot',
      secretBase32: totpBaseSecret,
      issuer: 'wa-gateway',
      accountName: 'owner@local',
    };
    const { baseRouteOpHash: totpBaseHash } = await assertPositiveControl({
      op: 'stepup:enroll',
      challengeParams: totpChParams,
      method: 'POST',
      routePath: '/owner/stepup/enroll',
      body: { factor: totpBaseFactor, deactivateExisting: false },
      label: 'totp',
    });
    for (const [label, body, armKey] of [
      ['totp secretBase32', { factor: { ...totpBaseFactor, secretBase32: totpAltSecret }, deactivateExisting: false }, 'secretBase32'],
      ['totp issuer', { factor: { ...totpBaseFactor, issuer: 'evil-issuer' }, deactivateExisting: false }, 'issuer'],
      ['totp accountName', { factor: { ...totpBaseFactor, accountName: 'attacker@evil' }, deactivateExisting: false }, 'accountName'],
      ['totp label', { factor: { ...totpBaseFactor, label: 'totp-other' }, deactivateExisting: false }, 'label'],
      ['totp deactivateExisting', { factor: totpBaseFactor, deactivateExisting: true }, null],
    ] as const) {
      if (armKey !== null) {
        testedEnrollArmKeys.totp.add(armKey);
      }
      await assertRouteTamperRejected({
        op: 'stepup:enroll',
        baseRouteOpHash: totpBaseHash,
        challengeParams: totpChParams,
        method: 'POST',
        routePath: '/owner/stepup/enroll',
        tamperedBody: body,
        label,
      });
    }

    // 1c. Passkey enroll (including coseAlgorithm & label!)
    const pk1 = createEs256Passkey({ credentialId: 'cred_pk1', rpId: 'localhost', origin: 'http://localhost:8790' });
    const pk2 = createEs256Passkey({ credentialId: 'cred_pk2', rpId: 'localhost', origin: 'http://localhost:8790' });
    const edKeyPair = generateKeyPairSync('ed25519');
    const edSpkiBase64 = (
      edKeyPair.publicKey.export({ type: 'spki', format: 'der' }) as Buffer
    ).toString('base64');
    const pkPopRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/passkey/enroll-challenge', {
      publicKeySpkiBase64: pk1.publicKeySpkiBase64,
      coseAlgorithm: -7,
      rpId: pk1.rpId,
    });
    const pkPop = pkPopRes.body as { popChallengeId: string; popChallenge: string };
    const validPopAssertion = {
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
      popAssertion: validPopAssertion,
    };
    const { baseRouteOpHash: pkBaseHash } = await assertPositiveControl({
      op: 'stepup:enroll',
      challengeParams: pkBaseCanon,
      method: 'POST',
      routePath: '/owner/stepup/enroll',
      body: { factor: pkBaseFactor, deactivateExisting: false },
      label: 'passkey',
    });
    for (const [label, body, armKey] of [
      ['passkey label', { factor: { ...pkBaseFactor, label: 'pk-tampered' }, deactivateExisting: false }, 'label'],
      ['passkey credentialId', { factor: { ...pkBaseFactor, credentialId: 'cred_tampered' }, deactivateExisting: false }, 'credentialId'],
      ['passkey rpId', { factor: { ...pkBaseFactor, rpId: 'example.com' }, deactivateExisting: false }, 'rpId'],
      ['passkey coseAlgorithm', { factor: { ...pkBaseFactor, coseAlgorithm: -8, publicKeySpkiBase64: edSpkiBase64 }, deactivateExisting: false }, 'coseAlgorithm'],
      ['passkey publicKeySpkiBase64', { factor: { ...pkBaseFactor, publicKeySpkiBase64: pk2.publicKeySpkiBase64 }, deactivateExisting: false }, 'publicKeySpkiBase64'],
      ['passkey transports', { factor: { ...pkBaseFactor, transports: ['internal'] }, deactivateExisting: false }, 'transports'],
      ['passkey allowedOrigins', { factor: { ...pkBaseFactor, allowedOrigins: ['http://localhost:8795'] }, deactivateExisting: false }, 'allowedOrigins'],
      ['passkey deactivateExisting', { factor: pkBaseFactor, deactivateExisting: true }, null],
    ] as const) {
      if (armKey !== null) {
        testedEnrollArmKeys.passkey.add(armKey);
      }
      await assertRouteTamperRejected({
        op: 'stepup:enroll',
        baseRouteOpHash: pkBaseHash,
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
    const { baseRouteOpHash: revokeBaseHash } = await assertPositiveControl({
      op: 'stepup:revoke',
      challengeParams: { factorId: secFactorId },
      method: 'POST',
      routePath: `/owner/stepup/factors/${secFactorId}/revoke`,
      body: {},
    });
    await assertRouteTamperRejected({
      op: 'stepup:revoke',
      baseRouteOpHash: revokeBaseHash,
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
      writeScope: 'known_chats',
      openApproval: 'elevation',
      mediaApproval: 'auto',
      sendQuota: { perHour: 30 },
      allowUnresolvedLidAutoAlias: false,
      purgeAutoAliases: false,
    };
    const { accountId: _auId, ...acctUpdateBody } = acctUpdateBase;
    const { baseRouteOpHash: acctUpdBaseHash } = await assertPositiveControl({
      op: 'account:update',
      challengeParams: acctUpdateBase,
      method: 'PATCH',
      routePath: '/owner/accounts/acct-1',
      body: acctUpdateBody,
    });
    for (const [label, routePath, body, keys] of [
      ['accountId path', '/owner/accounts/acct-2', acctUpdateBody, [] as const],
      ['displayName', '/owner/accounts/acct-1', { ...acctUpdateBody, displayName: 'Evil Name' }, ['displayName'] as const],
      ['role', '/owner/accounts/acct-1', { ...acctUpdateBody, role: 'bot' }, ['role'] as const],
      ['readMode', '/owner/accounts/acct-1', { ...acctUpdateBody, readMode: 'whitelist' }, ['readMode'] as const],
      ['writeScope', '/owner/accounts/acct-1', { ...acctUpdateBody, writeScope: 'mandate' }, ['writeScope'] as const],
      ['openApproval', '/owner/accounts/acct-1', { ...acctUpdateBody, openApproval: 'auto' }, ['openApproval'] as const],
      ['mediaApproval', '/owner/accounts/acct-1', { ...acctUpdateBody, mediaApproval: 'required' }, ['mediaApproval'] as const],
      ['sendQuota', '/owner/accounts/acct-1', { ...acctUpdateBody, sendQuota: { perHour: 31 } }, ['sendQuota'] as const],
      ['allowUnresolvedLidAutoAlias', '/owner/accounts/acct-1', { ...acctUpdateBody, allowUnresolvedLidAutoAlias: true }, ['allowUnresolvedLidAutoAlias'] as const],
      ['purgeAutoAliases', '/owner/accounts/acct-1', { ...acctUpdateBody, purgeAutoAliases: true }, ['purgeAutoAliases'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'account:update',
        baseRouteOpHash: acctUpdBaseHash,
        challengeParams: acctUpdateBase,
        method: 'PATCH',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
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
    const { accountId: _aiId, ...idBaseBody } = idBase;
    const { baseRouteOpHash: idBaseHash } = await assertPositiveControl({
      op: 'account:identity',
      challengeParams: idBase,
      method: 'PATCH',
      routePath: '/owner/accounts/acct-1/identity',
      body: idBaseBody,
    });
    for (const [label, routePath, body, keys] of [
      ['accountId path', '/owner/accounts/acct-2/identity', idBaseBody, [] as const],
      ['pnJid', '/owner/accounts/acct-1/identity', { ...idBaseBody, pnJid: '15559998888@s.whatsapp.net' }, ['pnJid'] as const],
      ['lidJid', '/owner/accounts/acct-1/identity', { ...idBaseBody, lidJid: '999888777@lid' }, ['lidJid'] as const],
      ['status', '/owner/accounts/acct-1/identity', { ...idBaseBody, status: 'disconnected' }, ['status'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'account:identity',
        baseRouteOpHash: idBaseHash,
        challengeParams: idBase,
        method: 'PATCH',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 5. account:link
    // ------------------------------------------------------------------------
    const linkBase = { accountId: 'acct-1', mode: 'pairing_code', phoneNumberE164: '15550001001' };
    const { baseRouteOpHash: linkBaseHash } = await assertPositiveControl({
      op: 'account:link',
      challengeParams: linkBase,
      method: 'POST',
      routePath: '/owner/accounts/acct-1/link',
      body: { mode: 'pairing_code', phoneNumberE164: '15550001001', stream: false },
    });
    for (const [label, routePath, body, keys] of [
      ['accountId path', '/owner/accounts/acct-2/link', { mode: 'pairing_code', phoneNumberE164: '15550001001', stream: false }, [] as const],
      ['mode', '/owner/accounts/acct-1/link', { mode: 'qr', stream: false }, ['mode'] as const],
      ['phoneNumberE164', '/owner/accounts/acct-1/link', { mode: 'pairing_code', phoneNumberE164: '15550009999', stream: false }, ['phoneNumberE164'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'account:link',
        baseRouteOpHash: linkBaseHash,
        challengeParams: linkBase,
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 6. alias:add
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
    const { baseRouteOpHash: aliasAddBaseHash } = await assertPositiveControl({
      op: 'alias:add',
      challengeParams: aliasAddBase,
      method: 'POST',
      routePath: '/owner/aliases',
      body: aliasAddBase,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2' }, ['accountId'] as const],
      ['alias', { alias: 'evil-dave' }, ['alias'] as const],
      ['jid', { jid: '15551119999@s.whatsapp.net' }, ['jid'] as const],
      ['altJids', { altJids: ['9999999@lid'] }, ['altJids'] as const],
      ['type', { type: 'group', jid: '120363000000000099@g.us', altJids: undefined }, ['type'] as const],
      ['displayName', { displayName: 'Evil Dave' }, ['displayName'] as const],
      ['allowlisted', { allowlisted: true }, ['allowlisted'] as const],
    ] as const) {
      const tampered: Record<string, unknown> = { ...aliasAddBase, ...patch };
      if (tampered.altJids === undefined) {
        delete tampered.altJids;
      }
      await assertRouteTamperRejected({
        op: 'alias:add',
        baseRouteOpHash: aliasAddBaseHash,
        challengeParams: aliasAddBase,
        method: 'POST',
        routePath: '/owner/aliases',
        tamperedBody: tampered,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 7. alias:update (including type! R3-5)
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
    const { baseRouteOpHash: aliasUpdBaseHash } = await assertPositiveControl({
      op: 'alias:update',
      challengeParams: aliasUpdBase,
      method: 'PATCH',
      routePath: `/owner/aliases/${alias1Id}`,
      body: aliasUpdBody,
    });
    for (const [label, routePath, body, keys] of [
      ['aliasId path', `/owner/aliases/${alias2Id}`, aliasUpdBody, [] as const],
      ['alias', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, alias: 'mallory' }, ['alias'] as const],
      ['jid', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, jid: '15559990009@s.whatsapp.net' }, ['jid'] as const],
      ['altJids', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, altJids: ['9990009@lid'] }, ['altJids'] as const],
      ['type (R3-5)', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, type: 'group' }, ['type'] as const],
      ['displayName', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, displayName: 'Mallory' }, ['displayName'] as const],
      ['allowlisted', `/owner/aliases/${alias1Id}`, { ...aliasUpdBody, allowlisted: false }, ['allowlisted'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'alias:update',
        baseRouteOpHash: aliasUpdBaseHash,
        challengeParams: aliasUpdBase,
        method: 'PATCH',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 8. alias:remove
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: aliasRemBaseHash } = await assertPositiveControl({
      op: 'alias:remove',
      challengeParams: { aliasId: aliasRemoveId },
      method: 'DELETE',
      routePath: `/owner/aliases/${aliasRemoveId}`,
      body: {},
    });
    await assertRouteTamperRejected({
      op: 'alias:remove',
      baseRouteOpHash: aliasRemBaseHash,
      challengeParams: { aliasId: aliasRemoveId },
      method: 'DELETE',
      routePath: `/owner/aliases/${alias2Id}`,
      tamperedBody: {},
      label: 'aliasId path',
    });

    // ------------------------------------------------------------------------
    // 9. policy:set
    // ------------------------------------------------------------------------
    const polSetBase = {
      accountId: 'acct-1',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: { maxMessagesPerMinute: 10 },
    };
    const { accountId: _pAcct, ...polSetBody } = polSetBase;
    const { baseRouteOpHash: polSetBaseHash } = await assertPositiveControl({
      op: 'policy:set',
      challengeParams: polSetBase,
      method: 'PUT',
      routePath: '/owner/policies/acct-1',
      body: polSetBody,
    });
    for (const [label, routePath, body, keys] of [
      ['accountId path', '/owner/policies/acct-2', polSetBody, [] as const],
      ['aliasId', '/owner/policies/acct-1', { ...polSetBody, aliasId: alias1Id }, ['aliasId'] as const],
      ['profiles', '/owner/policies/acct-1', { ...polSetBody, profiles: ['read-only'] }, ['profiles'] as const],
      ['approvalDefault', '/owner/policies/acct-1', { ...polSetBody, approvalDefault: 'auto' }, ['approvalDefault'] as const],
      ['quotas', '/owner/policies/acct-1', { ...polSetBody, quotas: { maxMessagesPerMinute: 99 } }, ['quotas'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'policy:set',
        baseRouteOpHash: polSetBaseHash,
        challengeParams: polSetBase,
        method: 'PUT',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 10. token:issue
    // ------------------------------------------------------------------------
    // Create a replaceable token so positive control with replacesTokenId succeeds without revoking tok1!
    const replaceableTokParams = {
      name: 'tok-replaceable',
      accountIds: ['acct-1'],
      scopes: ['read'],
      permissionTier: 'L1',
      expiresAt: null,
    };
    const replaceableTokCh = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'token:issue',
      params: replaceableTokParams,
      factorId: ppFactorId,
    });
    expect(replaceableTokCh.status).toBe(200);
    const replaceableTokRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...replaceableTokParams,
      stepUp: {
        challengeId: (replaceableTokCh.body as { challengeId: string }).challengeId,
        passphrase: TEST_PASSPHRASE,
      },
    });
    expect(replaceableTokRes.status).toBe(201);
    const replaceableTokId = (replaceableTokRes.body as { record: { id: string } }).record.id;

    const tokIssueBase = {
      name: 'agent-safe',
      accountIds: ['acct-1'],
      scopes: ['read'],
      expiresAt: null,
      readAliasIds: [alias1Id],
      identityAliasIds: [alias1Id],
      replacesTokenId: replaceableTokId,
      permissionTier: 'L1',
      writeCeiling: 'mandate',
      revealTokens: false,
    };
    const { baseRouteOpHash: tokIssueBaseHash } = await assertPositiveControl({
      op: 'token:issue',
      challengeParams: tokIssueBase,
      method: 'POST',
      routePath: '/owner/tokens',
      body: tokIssueBase,
    });
    for (const [label, patch, keys] of [
      ['name', { name: 'agent-evil' }, ['name'] as const],
      ['accountIds', { accountIds: ['acct-1', 'acct-2'] }, ['accountIds'] as const],
      ['scopes', { scopes: ['read', 'mandates:read'] }, ['scopes'] as const],
      ['expiresAt', { expiresAt: new Date(Date.now() + 86_400_000).toISOString() }, ['expiresAt'] as const],
      ['readAliasIds', { readAliasIds: null }, ['readAliasIds'] as const],
      ['identityAliasIds', { identityAliasIds: null }, ['identityAliasIds'] as const],
      ['replacesTokenId', { replacesTokenId: tok2Id }, ['replacesTokenId'] as const],
      ['permissionTier', { permissionTier: 'L4' }, ['permissionTier'] as const],
      ['writeCeiling', { writeCeiling: 'known_chats' }, ['writeCeiling'] as const],
      ['revealTokens', { revealTokens: true }, ['revealTokens'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'token:issue',
        baseRouteOpHash: tokIssueBaseHash,
        challengeParams: tokIssueBase,
        method: 'POST',
        routePath: '/owner/tokens',
        tamperedBody: { ...tokIssueBase, ...patch },
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 11. token:update_tier (real upgrade L1 -> L2 / L3)
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: tierBaseHash } = await assertPositiveControl({
      op: 'token:update_tier',
      challengeParams: { tokenId: tokLow1Id, permissionTier: 'L2' },
      method: 'POST',
      routePath: `/owner/tokens/${tokLow1Id}/tier`,
      body: { permissionTier: 'L2' },
    });
    for (const [label, routePath, body, keys] of [
      ['tokenId path', `/owner/tokens/${tokLow2Id}/tier`, { permissionTier: 'L2' }, [] as const],
      ['permissionTier', `/owner/tokens/${tokLow1Id}/tier`, { permissionTier: 'L3' }, ['permissionTier'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'token:update_tier',
        baseRouteOpHash: tierBaseHash,
        challengeParams: { tokenId: tokLow1Id, permissionTier: 'L2' },
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 11b. token:update_ceiling (real raise mandate -> known_chats on a token with `read`)
    // ------------------------------------------------------------------------
    const ceilingBaseParams = { tokenId: tokLow1Id, writeCeiling: 'known_chats' };
    const { baseRouteOpHash: ceilingBaseHash } = await assertPositiveControl({
      op: 'token:update_ceiling',
      challengeParams: ceilingBaseParams,
      method: 'POST',
      routePath: `/owner/tokens/${tokLow1Id}/ceiling`,
      body: { writeCeiling: 'known_chats' },
    });
    // Lowering is ungated, so the field tamper is the real attack: a credential approved for
    // lowering (mandate) must not authorize a raise (known_chats) on a token still at mandate.
    for (const [label, challengeParams, routePath, body, keys] of [
      ['tokenId path', ceilingBaseParams, `/owner/tokens/${tokLow2Id}/ceiling`, { writeCeiling: 'known_chats' }, [] as const],
      [
        'writeCeiling',
        { tokenId: tokLow2Id, writeCeiling: 'mandate' },
        `/owner/tokens/${tokLow2Id}/ceiling`,
        { writeCeiling: 'known_chats' },
        ['writeCeiling'] as const,
      ],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'token:update_ceiling',
        baseRouteOpHash: ceilingBaseHash,
        challengeParams,
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 12. mandate:create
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
    const { baseRouteOpHash: mCreateBaseHash } = await assertPositiveControl({
      op: 'mandate:create',
      challengeParams: mCreateBase,
      method: 'POST',
      routePath: '/owner/mandates',
      body: mCreateBase,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2' }, ['accountId'] as const],
      ['tokenIds', { tokenIds: [tok1Id, tok2Id] }, ['tokenIds'] as const],
      ['aliasIds', { aliasIds: [alias1Id, alias2Id] }, ['aliasIds'] as const],
      ['actions', { actions: ['send:text', 'send:media'] }, ['actions'] as const],
      ['budgetTotal', { budgetTotal: 50 }, ['budgetTotal'] as const],
      ['expiresAt', { expiresAt: new Date(Date.now() + 14 * 86_400_000).toISOString() }, ['expiresAt'] as const],
      ['approvalMode', { approvalMode: 'auto' }, ['approvalMode'] as const],
      ['rateLimit', { rateLimit: { count: 100, periodSeconds: 60 } }, ['rateLimit'] as const],
      ['allowMultiAliasPersonal', { allowMultiAliasPersonal: true }, ['allowMultiAliasPersonal'] as const],
      ['allowUnthrottledPersonal', { allowUnthrottledPersonal: true }, ['allowUnthrottledPersonal'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'mandate:create',
        baseRouteOpHash: mCreateBaseHash,
        challengeParams: mCreateBase,
        method: 'POST',
        routePath: '/owner/mandates',
        tamperedBody: { ...mCreateBase, ...patch },
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 13. mandate:renew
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
      revokePrevious: false,
      allowMultiAliasPersonal: false,
      allowUnthrottledPersonal: false,
    };
    const { previousMandateId: _pmId, ...mRenewBody } = mRenewBase;
    const { baseRouteOpHash: mRenewBaseHash } = await assertPositiveControl({
      op: 'mandate:renew',
      challengeParams: mRenewBase,
      method: 'POST',
      routePath: `/owner/mandates/${mandate1Id}/renew`,
      body: mRenewBody,
    });
    for (const [label, routePath, body, keys] of [
      ['previousMandateId path', '/owner/mandates/mnd_other/renew', mRenewBody, [] as const],
      ['tokenIds', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, tokenIds: [tok2Id] }, ['tokenIds'] as const],
      ['aliasIds', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, aliasIds: [alias2Id] }, ['aliasIds'] as const],
      ['actions', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, actions: ['send:media'] }, ['actions'] as const],
      ['budgetTotal', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, budgetTotal: 99 }, ['budgetTotal'] as const],
      ['expiresAt', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, expiresAt: new Date(Date.now() + 20 * 86_400_000).toISOString() }, ['expiresAt'] as const],
      ['approvalMode', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, approvalMode: 'auto' }, ['approvalMode'] as const],
      ['rateLimit', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, rateLimit: { count: 99, periodSeconds: 60 } }, ['rateLimit'] as const],
      ['clearRateLimit', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, clearRateLimit: true, rateLimit: undefined }, ['clearRateLimit'] as const],
      ['revokePrevious', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, revokePrevious: true }, ['revokePrevious'] as const],
      ['allowMultiAliasPersonal', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, allowMultiAliasPersonal: true }, ['allowMultiAliasPersonal'] as const],
      ['allowUnthrottledPersonal', `/owner/mandates/${mandate1Id}/renew`, { ...mRenewBody, allowUnthrottledPersonal: true }, ['allowUnthrottledPersonal'] as const],
    ] as const) {
      const cleaned: Record<string, unknown> = { ...body };
      if (cleaned.rateLimit === undefined) {
        delete cleaned.rateLimit;
      }
      await assertRouteTamperRejected({
        op: 'mandate:renew',
        baseRouteOpHash: mRenewBaseHash,
        challengeParams: mRenewBase,
        method: 'POST',
        routePath,
        tamperedBody: cleaned,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 14. elevation:grant (positive control + ALL schema fields!)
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
    const { baseRouteOpHash: elevBaseHash } = await assertPositiveControl({
      op: 'elevation:grant',
      challengeParams: elevBase,
      method: 'POST',
      routePath: '/owner/elevations',
      body: elevBase,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2', aliasIds: [alias3Id] }, ['accountId'] as const],
      ['tokenId', { tokenId: tok2Id }, ['tokenId'] as const],
      ['actions', { actions: ['send:text', 'send:media'] }, ['actions'] as const],
      ['targetMode', { targetMode: 'all_except_blacklist', aliasIds: [], allowMultiAliasPersonal: true }, ['targetMode'] as const],
      ['aliasIds', { aliasIds: [alias2Id] }, ['aliasIds'] as const],
      ['budgetTotal', { budgetTotal: 50 }, ['budgetTotal'] as const],
      ['rateLimit', { rateLimit: { count: 20, periodSeconds: 60 } }, ['rateLimit'] as const],
      ['approvalMode', { approvalMode: 'auto' }, ['approvalMode'] as const],
      ['reason', { reason: 'tampered reason' }, ['reason'] as const],
      ['expiresAt', { expiresAt: elevExp2 }, ['expiresAt'] as const],
      ['allowMultiAliasPersonal', { allowMultiAliasPersonal: true }, ['allowMultiAliasPersonal'] as const],
      ['allowUnthrottledPersonal', { allowUnthrottledPersonal: true }, ['allowUnthrottledPersonal'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'elevation:grant',
        baseRouteOpHash: elevBaseHash,
        challengeParams: elevBase,
        method: 'POST',
        routePath: '/owner/elevations',
        tamperedBody: { ...elevBase, ...patch },
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 15. blacklist:purge
    // ------------------------------------------------------------------------
    const blkPurgeBase = {
      accountId: 'acct-1',
      tokenId: null,
      aliasId: alias1Id,
      jids: ['15551110001@s.whatsapp.net'],
      scope: 'read',
      reason: 'purge-a',
      purge: true,
    };
    const { baseRouteOpHash: blkPurgeBaseHash } = await assertPositiveControl({
      op: 'blacklist:purge',
      challengeParams: blkPurgeBase,
      method: 'POST',
      routePath: '/owner/blacklists',
      body: blkPurgeBase,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2' }, ['accountId'] as const],
      ['tokenId omitted vs null', { tokenId: undefined }, ['tokenId'] as const],
      ['aliasId', { aliasId: alias2Id }, ['aliasId'] as const],
      ['jids', { jids: ['15551110002@s.whatsapp.net'] }, ['jids'] as const],
      ['scope', { scope: 'both' }, ['scope'] as const],
      ['reason', { reason: 'purge-b' }, ['reason'] as const],
    ] as const) {
      const tampered: Record<string, unknown> = { ...blkPurgeBase, ...patch };
      if (tampered.tokenId === undefined) {
        delete tampered.tokenId;
      }
      await assertRouteTamperRejected({
        op: 'blacklist:purge',
        baseRouteOpHash: blkPurgeBaseHash,
        challengeParams: blkPurgeBase,
        method: 'POST',
        routePath: '/owner/blacklists',
        tamperedBody: tampered,
        label,
        schemaKeys: keys,
      });
    }
    // `purge` boolean gates entering `blacklist:purge` itself (purge: true is required to hit this op).
    recordSchemaKeys('blacklist:purge', ['purge']);

    // ------------------------------------------------------------------------
    // 16. blacklist:remove
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: blkRemBaseHash } = await assertPositiveControl({
      op: 'blacklist:remove',
      challengeParams: { blacklistId: blk1Id },
      method: 'POST',
      routePath: `/owner/blacklists/${blk1Id}/revoke`,
      body: {},
    });
    await assertRouteTamperRejected({
      op: 'blacklist:remove',
      baseRouteOpHash: blkRemBaseHash,
      challengeParams: { blacklistId: blk1Id },
      method: 'POST',
      routePath: '/owner/blacklists/blk_other/revoke',
      tamperedBody: {},
      label: 'blacklistId path',
    });

    // ------------------------------------------------------------------------
    // 17. outbox:approve
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: outAppBaseHash } = await assertPositiveControl({
      op: 'outbox:approve',
      challengeParams: { outboxId: outbox1.id },
      method: 'POST',
      routePath: `/owner/outbox/${outbox1.id}/approve`,
      body: {},
    });
    await assertRouteTamperRejected({
      op: 'outbox:approve',
      baseRouteOpHash: outAppBaseHash,
      challengeParams: { outboxId: outbox1.id },
      method: 'POST',
      routePath: `/owner/outbox/${outbox2.id}/approve`,
      tamperedBody: {},
      label: 'outboxId path',
    });

    // ------------------------------------------------------------------------
    // 18. outbox:resolve
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: outResBaseHash } = await assertPositiveControl({
      op: 'outbox:resolve',
      challengeParams: { outboxId: outboxUncertain.id, status: 'delivered' },
      method: 'POST',
      routePath: `/owner/outbox/${outboxUncertain.id}/resolve`,
      body: { status: 'delivered' },
    });
    for (const [label, routePath, body, keys] of [
      ['outboxId path', `/owner/outbox/${outbox2.id}/resolve`, { status: 'delivered' }, [] as const],
      ['status', `/owner/outbox/${outboxUncertain.id}/resolve`, { status: 'failed' }, ['status'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'outbox:resolve',
        baseRouteOpHash: outResBaseHash,
        challengeParams: { outboxId: outboxUncertain.id, status: 'delivered' },
        method: 'POST',
        routePath,
        tamperedBody: body,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 19. media:stage (incl. R2-16 tokenId & sizeBytes!)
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
    const { baseRouteOpHash: mediaBaseHash } = await assertPositiveControl({
      op: 'media:stage',
      challengeParams: mediaChallengeParams,
      method: 'POST',
      routePath: '/owner/media/stage',
      body: mediaBaseBody,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2' }, ['accountId'] as const],
      ['tokenId (R2-16)', { tokenId: tok2Id }, ['tokenId'] as const],
      ['omitted tokenId -> owner (R2-16)', { tokenId: undefined }, ['tokenId'] as const],
      ['mimeType', { mimeType: 'application/pdf', contentBase64: pdf1.toString('base64') }, ['mimeType'] as const],
      ['fileName', { fileName: 'evil.png' }, ['fileName'] as const],
      ['contentBase64 (sha256 & sizeBytes)', { contentBase64: png2.toString('base64') }, ['contentBase64'] as const],
    ] as const) {
      const tampered: Record<string, unknown> = { ...mediaBaseBody, ...patch };
      if (tampered.tokenId === undefined) {
        delete tampered.tokenId;
      }
      await assertRouteTamperRejected({
        op: 'media:stage',
        baseRouteOpHash: mediaBaseHash,
        challengeParams: mediaChallengeParams,
        method: 'POST',
        routePath: '/owner/media/stage',
        tamperedBody: tampered,
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 20. backup:create
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: backupBaseHash } = await assertPositiveControl({
      op: 'backup:create',
      challengeParams: { filename: 'backup-a.db' },
      method: 'POST',
      routePath: '/owner/backup',
      body: { filename: 'backup-a.db' },
    });
    await assertRouteTamperRejected({
      op: 'backup:create',
      baseRouteOpHash: backupBaseHash,
      challengeParams: { filename: 'backup-a.db' },
      method: 'POST',
      routePath: '/owner/backup',
      tamperedBody: { filename: 'backup-b.db' },
      label: 'filename',
      schemaKeys: ['filename'],
    });

    // ------------------------------------------------------------------------
    // 21. group:create
    // ------------------------------------------------------------------------
    const grpBase = {
      accountId: 'acct-1',
      subject: 'Ops Team',
      participants: ['15551110001@s.whatsapp.net'],
      alias: 'ops_team',
      displayName: 'Ops Team',
      allowlisted: false,
    };
    const { baseRouteOpHash: grpBaseHash } = await assertPositiveControl({
      op: 'group:create',
      challengeParams: grpBase,
      method: 'POST',
      routePath: '/owner/groups',
      body: grpBase,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2' }, ['accountId'] as const],
      ['subject', { subject: 'Evil Team' }, ['subject'] as const],
      ['participants', { participants: ['15551110002@s.whatsapp.net'] }, ['participants'] as const],
      ['alias', { alias: 'evil_team' }, ['alias'] as const],
      ['displayName', { displayName: 'Evil Display' }, ['displayName'] as const],
      ['allowlisted', { allowlisted: true }, ['allowlisted'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'group:create',
        baseRouteOpHash: grpBaseHash,
        challengeParams: grpBase,
        method: 'POST',
        routePath: '/owner/groups',
        tamperedBody: { ...grpBase, ...patch },
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    // 21b. chat:backfill
    // ------------------------------------------------------------------------
    const backfillBase = { accountId: 'acct-1', alias: 'alice-v2', count: 5 };
    const { baseRouteOpHash: backfillBaseHash } = await assertPositiveControl({
      op: 'chat:backfill',
      challengeParams: backfillBase,
      method: 'POST',
      routePath: '/owner/chats/backfill',
      body: backfillBase,
    });
    for (const [label, patch, keys] of [
      ['accountId', { accountId: 'acct-2' }, ['accountId'] as const],
      ['alias', { alias: 'bob' }, ['alias'] as const],
      ['count', { count: 6 }, ['count'] as const],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'chat:backfill',
        baseRouteOpHash: backfillBaseHash,
        challengeParams: backfillBase,
        method: 'POST',
        routePath: '/owner/chats/backfill',
        tamperedBody: { ...backfillBase, ...patch },
        label,
        schemaKeys: keys,
      });
    }

    // ------------------------------------------------------------------------
    const beforeBulk = h.broker.store.accounts.getById('acct-1');
    h.broker.store.accounts.update('acct-1', { readMode: 'full', status: 'connected' });
    const bulkBase = { accountId: 'acct-1', countPerChat: 5 };
    const { baseRouteOpHash: bulkHash } = await assertPositiveControl({
      op: 'chat:backfill-all',
      challengeParams: bulkBase,
      method: 'POST',
      routePath: '/owner/chats/backfill-all',
      body: bulkBase,
    });
    for (const [label, tamperedBody] of [
      ['accountId', { ...bulkBase, accountId: 'acct-2' }],
      ['countPerChat', { ...bulkBase, countPerChat: 6 }],
      ['allAvailable', { accountId: 'acct-1', allAvailable: true }],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'chat:backfill-all',
        baseRouteOpHash: bulkHash,
        challengeParams: bulkBase,
        method: 'POST',
        routePath: '/owner/chats/backfill-all',
        tamperedBody,
        label,
        schemaKeys: [label],
      });
    }
    h.broker.store.accounts.update('acct-1', { readMode: beforeBulk?.readMode, status: beforeBulk?.status });

    // 22. stepup:batch (positive control + top-level fields + ALL 9 batchable ops! R3-5)
    // ------------------------------------------------------------------------
    const batchBase = {
      batchId: 'batch-pos-1',
      revealTokens: false,
      operations: [
        {
          op: 'alias:add' as const,
          params: {
            accountId: 'acct-1',
            alias: 'batch_peer_pos',
            jid: '15551110099@s.whatsapp.net',
            type: 'dm',
            displayName: 'Batch Peer',
            allowlisted: false,
          },
        },
      ],
    };
    const { baseRouteOpHash: batchBaseHash } = await assertPositiveControl({
      op: 'stepup:batch',
      challengeParams: batchBase,
      method: 'POST',
      routePath: '/owner/batch',
      body: batchBase,
    });
    for (const [label, tampered, keys] of [
      ['batchId', { ...batchBase, batchId: 'batch-pos-2' }, ['batchId'] as const],
      ['revealTokens', { ...batchBase, revealTokens: true }, ['revealTokens'] as const],
      [
        'operations',
        {
          ...batchBase,
          operations: [
            {
              op: 'alias:add',
              params: {
                ...batchBase.operations[0].params,
                allowlisted: true,
              },
            },
          ],
        },
        ['operations'] as const,
      ],
    ] as const) {
      await assertRouteTamperRejected({
        op: 'stepup:batch',
        baseRouteOpHash: batchBaseHash,
        challengeParams: batchBase,
        method: 'POST',
        routePath: '/owner/batch',
        tamperedBody: tampered,
        label,
        schemaKeys: keys,
      });
    }

    // Per-op tamper verification for ALL BATCH_STEP_UP_ALLOWED_OPS inside stepup:batch!
    const outboxBatch2 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias2Id,
      tokenId: tok1Id,
      mandateId: mandate1Id,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'idem-tamper-batch-ob2',
      payload: { action: 'send:text', text: 'batch outbox 2' },
    });
    const batchPerOpCases: readonly {
      readonly op: (typeof BATCH_STEP_UP_ALLOWED_OPS)[number];
      readonly baseOpParams: Record<string, unknown>;
      readonly mutatedOpParams: Record<string, unknown>;
    }[] = [
      {
        op: 'alias:add',
        baseOpParams: {
          accountId: 'acct-1',
          alias: 'b_alias_1',
          jid: '15551110111@s.whatsapp.net',
          type: 'dm',
          displayName: 'B Alias',
          allowlisted: false,
        },
        mutatedOpParams: {
          accountId: 'acct-1',
          alias: 'b_alias_1',
          jid: '15551110111@s.whatsapp.net',
          type: 'dm',
          displayName: 'B Alias',
          allowlisted: true,
        },
      },
      {
        op: 'alias:update',
        baseOpParams: {
          aliasId: alias1Id,
          displayName: 'Batch Alice',
          type: 'dm',
        },
        mutatedOpParams: {
          aliasId: alias1Id,
          displayName: 'Batch Alice Evil',
          type: 'group',
        },
      },
      {
        op: 'blacklist:add',
        baseOpParams: {
          accountId: 'acct-1',
          jids: ['15557770001@s.whatsapp.net'],
          scope: 'read',
          reason: 'batch-blk-a',
        },
        mutatedOpParams: {
          accountId: 'acct-1',
          jids: ['15557770002@s.whatsapp.net'],
          scope: 'both',
          reason: 'batch-blk-b',
        },
      },
      {
        op: 'policy:set',
        baseOpParams: {
          accountId: 'acct-1',
          aliasId: null,
          profiles: ['mandate-scoped'],
          approvalDefault: 'required',
        },
        mutatedOpParams: {
          accountId: 'acct-1',
          aliasId: null,
          profiles: ['mandate-scoped'],
          approvalDefault: 'auto',
        },
      },
      {
        op: 'token:issue',
        baseOpParams: {
          name: 'batch-tok-a',
          accountIds: ['acct-1'],
          scopes: ['read'],
          permissionTier: 'L1',
        },
        mutatedOpParams: {
          name: 'batch-tok-a',
          accountIds: ['acct-1'],
          scopes: ['read'],
          permissionTier: 'L4',
        },
      },
      {
        op: 'mandate:create',
        baseOpParams: {
          accountId: 'acct-1',
          tokenIds: [tok1Id],
          aliasIds: [alias1Id],
          actions: ['send:text'],
          budgetTotal: 3,
          expiresAt: mandateExp,
          approvalMode: 'required',
        },
        mutatedOpParams: {
          accountId: 'acct-1',
          tokenIds: [tok1Id],
          aliasIds: [alias1Id],
          actions: ['send:text'],
          budgetTotal: 30,
          expiresAt: mandateExp,
          approvalMode: 'auto',
        },
      },
      {
        op: 'mandate:renew',
        baseOpParams: {
          previousMandateId: mandate1Id,
          expiresAt: mandateExp,
          approvalMode: 'required',
          budgetTotal: 5,
        },
        mutatedOpParams: {
          previousMandateId: mandate1Id,
          expiresAt: mandateExp,
          approvalMode: 'auto',
          budgetTotal: 50,
        },
      },
      {
        op: 'elevation:grant',
        baseOpParams: {
          accountId: 'acct-1',
          tokenId: tok1Id,
          actions: ['send:text'],
          targetMode: 'whitelist',
          aliasIds: [alias1Id],
          budgetTotal: 2,
          approvalMode: 'required',
          reason: 'batch-elev-a',
          expiresAt: elevExp1,
        },
        mutatedOpParams: {
          accountId: 'acct-1',
          tokenId: tok1Id,
          actions: ['send:text'],
          targetMode: 'whitelist',
          aliasIds: [alias1Id],
          budgetTotal: 20,
          approvalMode: 'auto',
          reason: 'batch-elev-b',
          expiresAt: elevExp2,
        },
      },
      {
        op: 'outbox:approve',
        baseOpParams: { outboxId: outbox2.id },
        mutatedOpParams: { outboxId: outboxBatch2.id },
      },
      {
        op: 'outbox:send',
        baseOpParams: {
          action: 'send:text',
          accountId: 'acct-1',
          aliasId: alias1Id,
          recipientJid: '15551110001@s.whatsapp.net',
          tokenId: tok1Id,
          idempotencyKey: 'idem-tamper-send',
          text: 'batch send a',
        },
        mutatedOpParams: {
          action: 'send:text',
          accountId: 'acct-1',
          aliasId: alias1Id,
          recipientJid: '15551110001@s.whatsapp.net',
          tokenId: tok1Id,
          idempotencyKey: 'idem-tamper-send',
          text: 'batch send b',
        },
      },
    ];

    for (const bCase of batchPerOpCases) {
      testedBatchOps.add(bCase.op);
      const baseBatchPayload = {
        batchId: `batch-op-${bCase.op}`,
        operations: [{ op: bCase.op, params: bCase.baseOpParams }],
      };
      const mutatedBatchPayload = {
        batchId: `batch-op-${bCase.op}`,
        operations: [{ op: bCase.op, params: bCase.mutatedOpParams }],
      };
      // Compute expected route opHash via createChallenge (which enriches outbox:approve identically to route)
      const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'stepup:batch',
        params: baseBatchPayload,
        factorId: ppFactorId,
      });
      expect(chRes.status).toBe(200);
      const baseOpHashForSubOp = (chRes.body as { opHash: string }).opHash;
      await assertRouteTamperRejected({
        op: 'stepup:batch',
        baseRouteOpHash: baseOpHashForSubOp,
        challengeParams: baseBatchPayload,
        method: 'POST',
        routePath: '/owner/batch',
        tamperedBody: mutatedBatchPayload,
        label: `batch sub-op ${bCase.op}`,
      });
    }

    // ------------------------------------------------------------------------
    // 23. account:unlink (run last so acct-2 stays available for earlier checks!)
    // ------------------------------------------------------------------------
    const { baseRouteOpHash: unlinkBaseHash } = await assertPositiveControl({
      op: 'account:unlink',
      challengeParams: { accountId: 'acct-2' },
      method: 'POST',
      routePath: '/owner/accounts/acct-2/unlink',
      body: {},
    });
    await assertRouteTamperRejected({
      op: 'account:unlink',
      baseRouteOpHash: unlinkBaseHash,
      challengeParams: { accountId: 'acct-2' },
      method: 'POST',
      routePath: '/owner/accounts/acct-1/unlink',
      tamperedBody: {},
      label: 'accountId path',
    });

    // Verify 100% coverage of all 26 STEP_UP_GATED_OPS (both positive control AND tamper)!
    expect([...testedOps].sort()).toEqual([...STEP_UP_GATED_OPS].sort());
    expect([...positiveControlOps].sort()).toEqual([...STEP_UP_GATED_OPS].sort());
    expect(testedOps.size).toBe(26);
    expect([...testedBatchOps].sort()).toEqual([...BATCH_STEP_UP_ALLOWED_OPS].sort());

    // Schema-driven completeness check: assert EVERY security-relevant body key in every
    // OwnerSocketServer Zod schema was actually mutated & verified for opHash delta!
    const NON_OPHASH_SCHEMA_KEYS: Readonly<Record<string, readonly string[]>> = {
      'account:link': ['stepUp', 'stream', 'maxEvents', 'timeoutMs'],
      'stepup:enroll': ['stepUp', 'factor'],
    };
    for (const op of STEP_UP_GATED_OPS) {
      const schema = OWNER_GATED_ROUTE_BODY_SCHEMAS[op];
      const ignored = new Set(NON_OPHASH_SCHEMA_KEYS[op] ?? ['stepUp']);
      const expectedKeys = Object.keys(schema.shape)
        .filter((k) => !ignored.has(k))
        .sort();
      const actualKeys = [...(testedSchemaKeysByOp.get(op) ?? new Set<string>())].sort();
      expect(
        actualKeys,
        `[${op}] schema-driven tamper coverage mismatch against OwnerSocketServer Zod schema`,
      ).toEqual(expectedKeys);
    }

    // Also assert 100% key coverage across all 3 discriminated arms of StepUpFactorEnrollSchema!
    expect([...testedEnrollArmKeys.passphrase].sort()).toEqual(
      Object.keys(StepUpPassphraseFactorEnrollSchema.shape)
        .filter((k) => k !== 'factorType')
        .sort(),
    );
    expect([...testedEnrollArmKeys.totp].sort()).toEqual(
      Object.keys(StepUpTotpFactorEnrollSchema.shape)
        .filter((k) => k !== 'factorType')
        .sort(),
    );
    expect([...testedEnrollArmKeys.passkey].sort()).toEqual(
      Object.keys(StepUpPasskeyFactorEnrollSchema.shape)
        .filter((k) => k !== 'factorType' && k !== 'popAssertion')
        .sort(),
    );
  }, 240_000);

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

    // Enroll a TOTP factor as sole active factor (client-generated secretBase32, R3-4).
    const clientTotpSecret = generateTotpSecret().secretBase32;
    const totpEnrollParams = {
      factorType: 'totp',
      label: 'brute-target',
      deactivateExisting: true,
      secretBase32: clientTotpSecret,
    };
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'brute-target', secretBase32: clientTotpSecret },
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
    expect(elevSummary).toMatch(
      /\[12 items #[0-9a-f]{12}: "als_long_identifier_1", "als_long_identifier_2", \.\.\.\]/,
    );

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
  // R2-3 / R3-3: Scrypt-Salted Passphrase Commitment Binding & Never Expose Commitment
  // ==========================================================================
  it('R3-3: binds scrypt-salted passphrase commitment in stepup:enroll, rejects substituting passphrase B, and NEVER exposes commitment or passphrase', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r3-3',
      slotId: 'slot-1',
      pnJid: '15550003301@s.whatsapp.net',
      lidJid: '3301001@lid',
    });

    const passphraseA = 'owner-chosen-passphrase-alpha-99';
    const passphraseB = 'attacker-chosen-passphrase-bravo-88';

    // Creating a passphrase enroll challenge without scrypt commitment (or passphrase) MUST fail with 400 ERR_VALIDATION!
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

    // Compute scrypt-salted commitment and verify helper behavior.
    const commitA = createEnrollPassphraseCommitment(passphraseA);
    expect(commitA.saltHex).toMatch(/^[0-9a-f]{32}$/);
    expect(commitA.commitmentHex).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyEnrollPassphraseCommitment(passphraseA, commitA.saltHex, commitA.commitmentHex)).toBe(true);
    expect(verifyEnrollPassphraseCommitment(passphraseB, commitA.saltHex, commitA.commitmentHex)).toBe(false);

    // Create OOB challenge bound to passphrase A via scrypt commitment.
    const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      mode: 'oob_self_chat',
      accountId: 'acct-r3-3',
      params: {
        factorType: 'passphrase',
        label: 'bound-pw',
        deactivateExisting: false,
        passphraseSaltHex: commitA.saltHex,
        passphraseCommitmentHex: commitA.commitmentHex,
      },
    });
    expect(chRes.status).toBe(200);
    const chBody = chRes.body as { challengeId: string; params: Record<string, unknown>; summary: string };
    const chId = chBody.challengeId;

    // Persisted paramsJson MUST store scrypt salt/commitment and NEVER plaintext passphrase.
    const storedCh = h.broker.store.stepUp.getChallengeById(chId);
    expect(storedCh?.paramsJson).toContain(commitA.commitmentHex);
    expect(storedCh?.paramsJson).toContain(commitA.saltHex);
    expect(storedCh?.paramsJson).not.toContain(passphraseA);

    // POST /owner/stepup/challenges response, GET /owner/stepup/challenges/:id, summary, AND OOB text
    // MUST NEVER expose commitment, salt, or raw passphrase — MUST show `<bound>`!
    const getRes = await ownerUnixRequest(h.socketPath, 'GET', `/owner/stepup/challenges/${chId}`);
    expect(getRes.status).toBe(200);
    const getBody = getRes.body as { params: Record<string, unknown>; summary: string };

    const oobMsg = slot1.sentTexts[slot1.sentTexts.length - 1]?.text ?? '';
    for (const surface of [JSON.stringify(chBody), JSON.stringify(getBody), chBody.summary, getBody.summary, oobMsg]) {
      expect(surface).not.toContain(commitA.commitmentHex);
      expect(surface).not.toContain(commitA.commitmentHex.slice(0, 16));
      expect(surface).not.toContain(commitA.saltHex);
      expect(surface).not.toContain(passphraseA);
    }
    expect(chBody.params.passphrase).toBe('<bound>');
    expect(getBody.params.passphrase).toBe('<bound>');
    expect(getBody.summary).toContain('passphrase="<bound>"');
    expect(oobMsg).toContain('passphrase="<bound>"');

    // Submitting passphrase B against a challenge for A MUST fail with 403 ERR_STEP_UP_INVALID!
    const chFactorRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'passphrase',
        label: 'bound-pw',
        deactivateExisting: false,
        passphraseSaltHex: commitA.saltHex,
        passphraseCommitmentHex: commitA.commitmentHex,
      },
    });
    expect(chFactorRes.status).toBe(200);
    const chFactorId = (chFactorRes.body as { challengeId: string }).challengeId;

    const tamperRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passphrase',
        label: 'bound-pw',
        passphrase: passphraseB,
      },
      deactivateExisting: false,
      passphraseSaltHex: commitA.saltHex,
      stepUp: { challengeId: chFactorId, passphrase: TEST_PASSPHRASE },
    });
    expect(tamperRes.status).toBe(403);
    expect((tamperRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Submitting passphrase A with a properly bound challenge SUCCEEDS (both with explicit passphraseSaltHex and stored fallback)!
    const okCred = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'passphrase',
      label: 'bound-pw',
      deactivateExisting: false,
      passphraseSaltHex: commitA.saltHex,
      passphraseCommitmentHex: commitA.commitmentHex,
    });
    const okRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passphrase',
        label: 'bound-pw',
        passphrase: passphraseA,
      },
      deactivateExisting: false,
      passphraseSaltHex: commitA.saltHex,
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
      const syntheticLeakedToken = ['wag', 'leaked_secret_token_should_never_escape_bridge'].join('_');
      const malformed = `{"token":"${syntheticLeakedToken}"`;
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

  // ==========================================================================
  // R3-1 + R4-A: Lockout DoS Prevention, Passkey/OOB Isolation, Below-Threshold Decay, Recovery & Audits
  // ==========================================================================
  it('R3-1 & R4-A: 5 opHash mismatches, malformed WebAuthn, and 5 wrong WebAuthn signatures do NOT lock passkey factor; 5 wrong passphrases DO lock; WA_STEPUP_RESET_LOCKS=1 unlocks with high audit; 429 & expiry are audited distinctly', async () => {
    // Env parser check for WA_STEPUP_RESET_LOCKS=1
    const envOpts = buildBrokerOptionsFromEnv({ WA_STEPUP_RESET_LOCKS: '1' });
    expect(envOpts.resetLocksOnStartup).toBe(true);
    expect(buildBrokerOptionsFromEnv({}).resetLocksOnStartup).toBe(false);

    const h = await setup({
      factorChallengeRateLimitMax: 50,
      passkeyAllowedOrigins: ['http://localhost:8790'],
      passkeyAllowedRpIds: ['localhost'],
    });
    await h.initPassphrase();
    const initialFactor = h.broker.store.stepUp.listActiveFactors()[0];
    expect(initialFactor).toBeDefined();
    const ppFactorId = initialFactor?.id ?? '';

    // 1. 5 opHash mismatches MUST invalidate each challenge but NEVER increment factor failed_attempts or lock!
    for (let i = 0; i < 5; i += 1) {
      const ch = await createStepUpCred(h.socketPath, 'backup:create', {
        filename: `orig-${i}.db`,
      });
      const mismatchRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
        filename: `tampered-${i}.db`,
        stepUp: ch,
      });
      expect(mismatchRes.status).toBe(403);
      expect((mismatchRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    }
    expect(h.broker.store.stepUp.getFactorLockState(ppFactorId)?.failedAttempts).toBe(0);
    expect(h.broker.store.stepUp.getFactorLockState(ppFactorId)?.lockedUntil).toBeNull();

    // Valid op still succeeds cleanly after 5 opHash mismatches!
    const okAfterMismatch = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'still-works.db',
      stepUp: await createStepUpCred(h.socketPath, 'backup:create', { filename: 'still-works.db' }),
    });
    expect(okAfterMismatch.status).toBe(201);

    // 2. Expired challenge MUST emit `stepup_challenge_expired` (severity 'info') and NOT `stepup_verification_failed`!
    const failCountBeforeExpiry = h.broker.store.audit.list({
      eventType: 'stepup_verification_failed',
    }).length;
    const pastTime = new Date(Date.now() - 10 * 60 * 1000);
    const expiredCh = await h.broker.stepUp.createChallenge({
      operation: 'backup:create',
      params: { filename: 'expired.db' },
      now: pastTime,
    });
    const expRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'expired.db',
      stepUp: { challengeId: expiredCh.challengeId, passphrase: TEST_PASSPHRASE },
    });
    expect(expRes.status).toBe(403);
    expect((expRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    const expAudits = h.broker.store.audit.list({ eventType: 'stepup_challenge_expired' });
    expect(expAudits).toHaveLength(1);
    expect(expAudits[0]?.severity).toBe('info');
    expect(
      h.broker.store.audit.list({ eventType: 'stepup_verification_failed' }).length,
    ).toBe(failCountBeforeExpiry);

    // 3. Passkey (R4-A): 5 malformed payloads AND 5 wrong crypto signatures do NOT lock the passkey factor!
    // Per-challenge maxAttempts (5) still invalidates the challenge, and a fresh challenge succeeds with the real passkey.
    const pk = createEs256Passkey({ credentialId: 'cred_r3_1', origin: 'http://localhost:8790' });
    const wrongPk = createEs256Passkey({ credentialId: 'cred_r3_1', origin: 'http://localhost:8790' });
    const popRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      '/owner/stepup/passkey/enroll-challenge',
      {
        publicKeySpkiBase64: pk.publicKeySpkiBase64,
        coseAlgorithm: -7,
        rpId: pk.rpId,
      },
    );
    const pop = popRes.body as { popChallengeId: string; popChallenge: string };
    const pkParams = computePasskeyEnrollCanonicalParams({
      label: 'r3-1-pk',
      deactivateExisting: false,
      credentialId: pk.credentialId,
      rpId: pk.rpId,
      coseAlgorithm: -7,
      publicKeySpkiSha256: pk.publicKeySpkiSha256,
    });
    const pkEnrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passkey',
        label: 'r3-1-pk',
        credentialId: pk.credentialId,
        rpId: pk.rpId,
        coseAlgorithm: -7,
        publicKeySpkiBase64: pk.publicKeySpkiBase64,
        popAssertion: {
          popChallengeId: pop.popChallengeId,
          ...signWebAuthnAssertion(pk, pop.popChallenge, 1),
        },
      },
      deactivateExisting: false,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:enroll', pkParams),
    });
    expect(pkEnrollRes.status).toBe(200);
    const pkFactorId = (pkEnrollRes.body as { factor: { id: string } }).factor.id;

    // 5 malformed assertions (garbage base64url / wrong rawId) against passkey challenges MUST NOT lock!
    for (let i = 0; i < 5; i += 1) {
      const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'backup:create',
        params: { filename: `malformed-${i}.db` },
        factorId: pkFactorId,
      });
      expect(chRes.status).toBe(200);
      const chId = (chRes.body as { challengeId: string }).challengeId;
      const malRes = await ownerUnixRequest(
        h.socketPath,
        'POST',
        `/owner/stepup/challenges/${chId}/assert`,
        {
          rawId: 'wrong-credential-id',
          clientDataJSON: 'not-valid-json',
          authenticatorData: 'AAAA',
          signature: 'BBBB',
        },
      );
      expect(malRes.status).toBe(403);
    }
    expect(h.broker.store.stepUp.getFactorLockState(pkFactorId)?.failedAttempts).toBe(0);
    expect(h.broker.store.stepUp.getFactorLockState(pkFactorId)?.lockedUntil).toBeNull();

    // 5 wrong cryptographic signatures on a single passkey challenge exhaust maxAttempts (5) WITHOUT locking the passkey factor!
    const badSigChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'badsig-single.db' },
      factorId: pkFactorId,
    });
    expect(badSigChRes.status).toBe(200);
    const badSigCh = badSigChRes.body as { challengeId: string; webAuthnChallenge: string };
    for (let i = 0; i < 5; i += 1) {
      const badCryptoAssertion = signWebAuthnAssertion(wrongPk, badSigCh.webAuthnChallenge, i + 10);
      const failRes = await ownerUnixRequest(
        h.socketPath,
        'POST',
        `/owner/stepup/challenges/${badSigCh.challengeId}/assert`,
        badCryptoAssertion,
      );
      expect(failRes.status).toBe(403);
    }
    const exhaustedPkChallenge = h.broker.store.stepUp.getChallengeById(badSigCh.challengeId);
    expect(exhaustedPkChallenge?.attempts).toBe(5);
    expect(exhaustedPkChallenge?.invalidatedAt).not.toBeNull();
    expect(h.broker.store.stepUp.getFactorLockState(pkFactorId)?.failedAttempts).toBe(0);
    expect(h.broker.store.stepUp.getFactorLockState(pkFactorId)?.lockedUntil).toBeNull();

    // A new passkey challenge succeeds cleanly with the real passkey right away!
    const realPkChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'pk-still-works.db' },
      factorId: pkFactorId,
    });
    expect(realPkChRes.status).toBe(200);
    const realPkCh = realPkChRes.body as { challengeId: string; webAuthnChallenge: string };
    const realPkAssert = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/stepup/challenges/${realPkCh.challengeId}/assert`,
      signWebAuthnAssertion(pk, realPkCh.webAuthnChallenge, 2),
    );
    expect(realPkAssert.status).toBe(200);
    const realPkBackup = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'pk-still-works.db',
      stepUp: { challengeId: realPkCh.challengeId },
    });
    expect(realPkBackup.status).toBe(201);

    // 4. Lock a passphrase factor with 5 wrong passphrases -> 429 audited as `stepup_factor_locked` -> WA_STEPUP_RESET_LOCKS=1 unlocks!
    const hLock = await setup({ factorChallengeRateLimitMax: 50 });
    await hLock.initPassphrase();
    const lockFactorId = hLock.broker.store.stepUp.listActiveFactors()[0]?.id ?? '';
    const ppLockChRes = await ownerUnixRequest(hLock.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'pp-lock.db' },
      factorId: lockFactorId,
    });
    expect(ppLockChRes.status).toBe(200);
    const ppLockChId = (ppLockChRes.body as { challengeId: string }).challengeId;
    for (let i = 0; i < 5; i += 1) {
      const badPpRes = await ownerUnixRequest(hLock.socketPath, 'POST', '/owner/backup', {
        filename: 'pp-lock.db',
        stepUp: { challengeId: ppLockChId, passphrase: `wrong-passphrase-${i}` },
      });
      expect(badPpRes.status).toBe(403);
    }
    expect(hLock.broker.store.stepUp.getFactorLockState(lockFactorId)?.failedAttempts).toBe(5);
    expect(hLock.broker.store.stepUp.getFactorLockState(lockFactorId)?.lockedUntil).not.toBeNull();

    // 429 factor-lock hit MUST be audited as `stepup_factor_locked` (severity 'warn')!
    const lockedChRes = await ownerUnixRequest(
      hLock.socketPath,
      'POST',
      '/owner/stepup/challenges',
      {
        operation: 'backup:create',
        params: { filename: 'locked.db' },
        factorId: lockFactorId,
      },
    );
    expect(lockedChRes.status).toBe(429);
    const lockAudits = hLock.broker.store.audit.list({ eventType: 'stepup_factor_locked' });
    expect(lockAudits.length).toBeGreaterThanOrEqual(1);
    expect(lockAudits[0]?.severity).toBe('warn');

    // Restart broker on the SAME SQLite DB with resetLocksOnStartup=true (WA_STEPUP_RESET_LOCKS=1)!
    const dbPath = hLock.dbPath;
    const blobsDir = hLock.blobsDir;
    const backupsDir = hLock.backupsDir;
    const socketPath = path.join(hLock.rootDir, 'owner-recovered.sock');
    await hLock.broker.stop();

    const recoveredBroker = createBrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      agentHttpPort: 0,
      slots: [],
      mountGuard: { allowUnsafeMount: true },
      runStartupRecovery: false,
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      resetLocksOnStartup: true,
      logger: createBrokerLogger({ level: 'silent' }),
    });
    await recoveredBroker.start();
    try {
      expect(recoveredBroker.store.stepUp.getFactorLockState(lockFactorId)?.failedAttempts).toBe(0);
      expect(recoveredBroker.store.stepUp.getFactorLockState(lockFactorId)?.lockedUntil).toBeNull();
      const resetAudits = recoveredBroker.store.audit.list({ eventType: 'stepup_locks_reset' });
      expect(resetAudits).toHaveLength(1);
      expect(resetAudits[0]?.severity).toBe('high');
      expect(resetAudits[0]?.metadata.resetFactorCount).toBe(1);
    } finally {
      await recoveredBroker.stop();
    }

    // 5. Challenge creation rate limit hit MUST be audited as `stepup_challenge_rate_limited` (severity 'warn')!
    const hRl = await setup({ factorChallengeRateLimitMax: 2 });
    await hRl.initPassphrase();
    for (let i = 0; i < 2; i += 1) {
      const okRes = await ownerUnixRequest(hRl.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'backup:create',
        params: { filename: `rl-audit-${i}.db` },
      });
      expect(okRes.status).toBe(200);
    }
    const rlHit = await ownerUnixRequest(hRl.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'rl-audit-hit.db' },
    });
    expect(rlHit.status).toBe(429);
    const rlAudits = hRl.broker.store.audit.list({ eventType: 'stepup_challenge_rate_limited' });
    expect(rlAudits).toHaveLength(1);
    expect(rlAudits[0]?.severity).toBe('warn');
  });

  it('R4-A: 5 wrong OOB codes do NOT lock the referenced TOTP factor (OOB bucket rate-limits independently), and below-threshold TOTP typos (4) decay to 0 after 1h quiet window', async () => {
    const h = await setup({ factorChallengeRateLimitMax: 50 });
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r4a',
      slotId: 'slot-1',
      pnJid: '15550004101@s.whatsapp.net',
      lidJid: '4101001@lid',
    });

    // Enroll a TOTP factor so we can verify OOB failures never lock it AND test below-threshold TOTP decay.
    const totpSecret = generateTotpSecret().secretBase32;
    const totpSecretSha256 = createHash('sha256').update(totpSecret, 'utf8').digest('hex');
    const enrollTotpRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'totp',
        label: 'r4a-totp',
        secretBase32: totpSecret,
      },
      deactivateExisting: false,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:enroll', {
        factorType: 'totp',
        label: 'r4a-totp',
        deactivateExisting: false,
        secretBase32Sha256: totpSecretSha256,
      }),
    });
    expect(enrollTotpRes.status).toBe(200);
    const totpFactorId = (enrollTotpRes.body as { factor: { id: string } }).factor.id;

    // 1. Create an OOB challenge explicitly referencing `factorId: totpFactorId`, then submit 5 wrong OOB codes.
    const oobChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'oob-fail-target.db' },
      mode: 'oob_self_chat',
      accountId: 'acct-r4a',
      factorId: totpFactorId,
    });
    expect(oobChRes.status).toBe(200);
    const oobChId = (oobChRes.body as { challengeId: string }).challengeId;

    for (let i = 0; i < 5; i += 1) {
      const badOobRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
        filename: 'oob-fail-target.db',
        stepUp: { challengeId: oobChId, code: `WRONG-${i}` },
      });
      expect(badOobRes.status).toBe(403);
      expect((badOobRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    }

    // The referenced TOTP factor MUST remain completely unlocked (failedAttempts === 0, lockedUntil === null)!
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.failedAttempts).toBe(0);
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.lockedUntil).toBeNull();

    // Meanwhile the dedicated OOB bucket IS locked and rate-limits new OOB challenges with 429!
    expect(h.broker.stepUp.getOobFailureState().failedAttempts).toBe(5);
    expect(h.broker.stepUp.getOobFailureState().lockedUntil).not.toBeNull();
    const oobLockedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'oob-blocked.db' },
      mode: 'oob_self_chat',
      accountId: 'acct-r4a',
      factorId: totpFactorId,
    });
    expect(oobLockedRes.status).toBe(429);
    expect((oobLockedRes.body as { code: string }).code).toBe('ERR_RATE_LIMITED');
    const oobLockAudits = h.broker.store.audit.list({ eventType: 'stepup_oob_locked' });
    expect(oobLockAudits.length).toBeGreaterThanOrEqual(1);
    expect(oobLockAudits[0]?.severity).toBe('warn');

    // AND TOTP verification on that exact same `totpFactorId` STILL succeeds immediately!
    const totpChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'totp-still-works.db' },
      factorId: totpFactorId,
    });
    expect(totpChRes.status).toBe(200);
    const totpChId = (totpChRes.body as { challengeId: string }).challengeId;
    const validTotpCode = generateTotpCode(totpSecret, { timestampMs: Date.now() });
    const totpOkRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'totp-still-works.db',
      stepUp: { challengeId: totpChId, code: validTotpCode },
    });
    expect(totpOkRes.status).toBe(201);

    // 2. Below-threshold TOTP typos (`failedAttempts === 4`, `lockedUntil === null`) decay to `0` after 1h quiet window!
    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const typoCh = await h.broker.stepUp.createChallenge({
      operation: 'backup:create',
      params: { filename: 'typo-decay.db' },
      factorId: totpFactorId,
      now: t0,
    });
    for (let i = 0; i < 4; i += 1) {
      expect(() =>
        h.broker.stepUp.verifyOperationStepUp({
          operation: 'backup:create',
          params: { filename: 'typo-decay.db' },
          stepUp: { challengeId: typoCh.challengeId, code: '000000' },
          now: t0,
        }),
      ).toThrow(/Invalid step-up confirmation code/);
    }
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.failedAttempts).toBe(4);
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.lockedUntil).toBeNull();

    // After 1h + 1s quiet window, creating a new challenge decays failedAttempts back to 0 (and one typo yields 1, NOT a lock)!
    const afterOneHour = new Date(t0.getTime() + 3_600_000 + 1000);
    const postDecayCh = await h.broker.stepUp.createChallenge({
      operation: 'backup:create',
      params: { filename: 'post-decay.db' },
      factorId: totpFactorId,
      now: afterOneHour,
    });
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.failedAttempts).toBe(0);
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.lockedUntil).toBeNull();

    expect(() =>
      h.broker.stepUp.verifyOperationStepUp({
        operation: 'backup:create',
        params: { filename: 'post-decay.db' },
        stepUp: { challengeId: postDecayCh.challengeId, code: '000000' },
        now: afterOneHour,
      }),
    ).toThrow(/Invalid step-up confirmation code/);
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.failedAttempts).toBe(1);
    expect(h.broker.store.stepUp.getFactorLockState(totpFactorId)?.lockedUntil).toBeNull();
  });

  // ==========================================================================
  // R3-2: No Silent List Elision in Summaries or OOB Self-Chat Messages
  // ==========================================================================
  it('R3-2: swapping item #3 in a 5-item aliasIds list changes the #digest in BOTH summary and OOB self-chat text (and compacts huge lists with #digest)', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r3-2',
      slotId: 'slot-1',
      pnJid: '15550003201@s.whatsapp.net',
      lidJid: '3201001@lid',
    });

    const paramsA = {
      accountId: 'acct-r3-2',
      tokenId: 'tok_1',
      targetMode: 'whitelist',
      actions: ['send:text'],
      aliasIds: ['als_1', 'als_2', 'als_3_legit', 'als_4', 'als_5'],
      budgetTotal: 5,
      approvalMode: 'required',
      expiresAt: '2026-12-10T12:00:00.000Z',
      reason: 'audit-list-a',
    };
    const paramsB = {
      ...paramsA,
      aliasIds: ['als_1', 'als_2', 'als_3_EVIL', 'als_4', 'als_5'],
    };

    // 1. Standard summary MUST contain 12-hex #digest and change when item #3 is swapped!
    const sumA = buildChallengeSummary('elevation:grant', paramsA);
    const sumB = buildChallengeSummary('elevation:grant', paramsB);
    const digestRegex = /\[5 items #([0-9a-f]{12}):/;
    const matchA = digestRegex.exec(sumA);
    const matchB = digestRegex.exec(sumB);
    expect(matchA?.[1]).toBeDefined();
    expect(matchB?.[1]).toBeDefined();
    expect(matchA?.[1]).not.toBe(matchB?.[1]);
    expect(sumA).not.toBe(sumB);

    // 2. OOB self-chat message renders full 5-item list AND #digest, and changes when item #3 is swapped!
    const oobResA = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'elevation:grant',
      mode: 'oob_self_chat',
      accountId: 'acct-r3-2',
      params: paramsA,
    });
    expect(oobResA.status).toBe(200);
    const oobTextA = slot1.sentTexts[slot1.sentTexts.length - 1]?.text ?? '';

    const oobResB = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'elevation:grant',
      mode: 'oob_self_chat',
      accountId: 'acct-r3-2',
      params: paramsB,
    });
    expect(oobResB.status).toBe(200);
    const oobTextB = slot1.sentTexts[slot1.sentTexts.length - 1]?.text ?? '';

    expect(oobTextA).toContain('"als_3_legit"');
    expect(oobTextA).toContain('"als_5"');
    expect(oobTextB).toContain('"als_3_EVIL"');
    expect(oobTextA).toContain(`#${matchA?.[1] ?? ''}`);
    expect(oobTextB).toContain(`#${matchB?.[1] ?? ''}`);
    expect(oobTextA).not.toBe(oobTextB);

    // 3. Huge list exceeding 1600 chars falls back to compacted array WITH #digest that still changes on middle-item swap!
    const hugeListA = Array.from({ length: 80 }, (_, i) => `als_very_long_identifier_${i}`);
    const hugeListB = [...hugeListA];
    hugeListB[40] = 'als_very_long_identifier_SWAPPED';
    const hugeOobA = buildOobChallengeSummary('elevation:grant', { ...paramsA, aliasIds: hugeListA });
    const hugeOobB = buildOobChallengeSummary('elevation:grant', { ...paramsA, aliasIds: hugeListB });
    expect(hugeOobA.length).toBeLessThanOrEqual(1600);
    expect(hugeOobB.length).toBeLessThanOrEqual(1600);
    const hugeMatchA = /\[80 items #([0-9a-f]{12}):/.exec(hugeOobA);
    const hugeMatchB = /\[80 items #([0-9a-f]{12}):/.exec(hugeOobB);
    expect(hugeMatchA?.[1]).toBeDefined();
    expect(hugeMatchB?.[1]).toBeDefined();
    expect(hugeMatchA?.[1]).not.toBe(hugeMatchB?.[1]);
  });

  // ==========================================================================
  // R3-4: Require Client-Generated TOTP Secret on stepup:enroll
  // ==========================================================================
  it('R3-4: rejects TOTP stepup:enroll without secretBase32 (ERR_VALIDATION), binds secretBase32Sha256, hides secret on GET, and rejects substituted secretBase32', async () => {
    const h = await setup();
    await h.initPassphrase();

    // 1. Challenge creation for TOTP stepup:enroll without secretBase32 / secretBase32Sha256 MUST fail with 400 ERR_VALIDATION!
    const missingCh = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'totp',
        label: 'no-secret',
        deactivateExisting: false,
      },
    });
    expect(missingCh.status).toBe(400);
    expect((missingCh.body as { code: string }).code).toBe('ERR_VALIDATION');

    // 2. POST /owner/stepup/enroll for TOTP without secretBase32 MUST fail with 400 ERR_VALIDATION!
    const missingEnroll = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'totp',
        label: 'no-secret',
      },
      deactivateExisting: false,
      stepUp: { challengeId: 'chg_dummy', passphrase: TEST_PASSPHRASE },
    });
    expect(missingEnroll.status).toBe(400);
    expect((missingEnroll.body as { code: string }).code).toBe('ERR_VALIDATION');

    // 3. Challenge with client-generated secretA strips raw secretA from DB & GET response and binds secretBase32Sha256!
    const secretA = generateTotpSecret().secretBase32;
    const secretB = generateTotpSecret().secretBase32;
    const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'totp',
        label: 'client-totp',
        deactivateExisting: false,
        secretBase32: secretA,
      },
    });
    expect(chRes.status).toBe(200);
    const chId = (chRes.body as { challengeId: string }).challengeId;

    const stored = h.broker.store.stepUp.getChallengeById(chId);
    expect(stored?.paramsJson).not.toContain(secretA);
    expect(stored?.paramsJson).toContain('secretBase32Sha256');

    const getRes = await ownerUnixRequest(h.socketPath, 'GET', `/owner/stepup/challenges/${chId}`);
    expect(getRes.status).toBe(200);
    const getBody = getRes.body as { params: Record<string, unknown>; summary: string };
    expect(JSON.stringify(getBody)).not.toContain(secretA);
    expect(getBody.params.totpSecret).toBe('<bound>');
    expect(getBody.summary).toContain('totpSecret="<bound>"');

    // Submitting secretB against challenge bound to secretA MUST fail with 403 ERR_STEP_UP_INVALID!
    const swapRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'totp',
        label: 'client-totp',
        secretBase32: secretB,
      },
      deactivateExisting: false,
      stepUp: { challengeId: chId, passphrase: TEST_PASSPHRASE },
    });
    expect(swapRes.status).toBe(403);
    expect((swapRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Submitting secretA with a fresh bound challenge SUCCEEDS!
    const okStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'totp',
      label: 'client-totp',
      deactivateExisting: false,
      secretBase32: secretA,
    });
    const okRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'totp',
        label: 'client-totp',
        secretBase32: secretA,
      },
      deactivateExisting: false,
      stepUp: okStepUp,
    });
    expect(okRes.status).toBe(200);
    expect(
      (okRes.body as { totpProvisioning: { secretBase32: string } }).totpProvisioning.secretBase32,
    ).toBe(secretA);
  });

  // ==========================================================================
  // R3-7: Complete Summary Sanitizer (Default_Ignorable_Code_Point + U+2028/U+2029 + Nested Batch Keys)
  // ==========================================================================
  it('R3-7: strips U+3164, U+115F, U+034F, U+202E, U+2028, and U+2029 inside nested batch keys and values from the final summary', () => {
    const raw = 'a\u3164b\u115Fc\u034Fd\u202Ee\u2028f\u2029g';
    expect(sanitizeSummaryText(raw)).toBe('abcdefg');

    const nastyBatchSummary = buildChallengeSummary('stepup:batch', {
      batchId: 'b\u31641\u2028',
      operations: [
        {
          op: 'policy:set',
          params: {
            accountId: 'acct\u115F1',
            profiles: ['read-only'],
            quotas: {
              ['max\u202EMessages\u034F\u2028Key']: 10,
              ['nested\u3164Obj']: { ['inner\u202EKey\u2029']: 'val\u115F\u034F\u202E' },
            },
          },
        },
      ],
    });

    for (const forbidden of ['\u3164', '\u115F', '\u034F', '\u202E', '\u2028', '\u2029']) {
      expect(nastyBatchSummary).not.toContain(forbidden);
    }
    expect(nastyBatchSummary).toContain('maxMessagesKey:10');
    expect(nastyBatchSummary).toContain('innerKey:"val"');
  });
});
