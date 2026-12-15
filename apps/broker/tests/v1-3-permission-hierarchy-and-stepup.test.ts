import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import {
  GATEWAY_V1_3_CAPABILITIES,
  canonicalSha256Hex,
  type WebAuthnAssertion,
} from '@wa-mcp-gateway/core-contracts';
import {
  STEP_UP_GATED_OPS,
  WEBAUTHN_FLAG_BE,
  WEBAUTHN_FLAG_UP,
  WEBAUTHN_FLAG_UV,
  computePasskeyEnrollCanonicalParams,
  computeStepUpOpHash,
  generateTotpCode,
  type StepUpGatedOp,
} from '@wa-mcp-gateway/policy-guard';
import { afterEach, describe, expect, it } from 'vitest';
import {
  OwnerHttpBridge,
  buildBrokerOptionsFromEnv,
  buildChallengeSummary,
  createBrokerDaemon,
  createBrokerLogger,
  sanitizeSummaryText,
} from '../src/index.js';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixRequest,
  waitUntil,
  type HttpJsonResult,
  type TestBrokerHarness,
} from './helpers.js';

async function agentHttpRequest(
  baseUrl: string,
  method: 'GET' | 'POST',
  reqPath: string,
  bearerToken: string,
  body?: unknown,
): Promise<HttpJsonResult> {
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${bearerToken}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let parsed: unknown = {};
  if (text.trim().length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  return { status: res.status, body: parsed };
}

interface TestPasskey {
  readonly credentialId: string;
  readonly rpId: string;
  readonly origin: string;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKey: KeyObject;
  signCount: number;
}

function createTestEs256Passkey(options?: {
  readonly credentialId?: string;
  readonly rpId?: string;
  readonly origin?: string;
}): TestPasskey {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const publicKeySpkiBase64 = spkiDer.toString('base64');
  const publicKeySpkiSha256 = createHash('sha256').update(spkiDer).digest('hex');
  return {
    credentialId: options?.credentialId ?? 'cred_test_es256_001',
    rpId: options?.rpId ?? 'localhost',
    origin: options?.origin ?? 'http://localhost:8790',
    publicKeySpkiBase64,
    publicKeySpkiSha256,
    privateKey,
    signCount: 0,
  };
}

function signTestWebAuthnAssertion(
  passkey: TestPasskey,
  challenge: string,
  options?: {
    readonly flags?: number;
    readonly nextSignCount?: number;
    readonly origin?: string;
    readonly rpId?: string;
  },
): WebAuthnAssertion {
  const rpId = options?.rpId ?? passkey.rpId;
  const origin = options?.origin ?? passkey.origin;
  const flags = options?.flags ?? (WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
  const nextSignCount = options?.nextSignCount ?? passkey.signCount + 1;
  passkey.signCount = nextSignCount;

  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
  const authData = Buffer.alloc(37);
  rpIdHash.copy(authData, 0);
  authData[32] = flags;
  authData.writeUInt32BE(nextSignCount, 33);

  const clientDataObj = {
    type: 'webauthn.get',
    challenge,
    origin,
    crossOrigin: false,
  };
  const clientDataRaw = Buffer.from(JSON.stringify(clientDataObj), 'utf8');
  const clientDataHash = createHash('sha256').update(clientDataRaw).digest();
  const signedData = Buffer.concat([authData, clientDataHash]);
  const signature = cryptoSign('sha256', signedData, {
    key: passkey.privateKey,
    dsaEncoding: 'der',
  });

  return {
    rawId: passkey.credentialId,
    clientDataJSON: clientDataRaw.toString('base64url'),
    authenticatorData: authData.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

async function enrollTestPasskey(
  socketPath: string,
  passkey: TestPasskey,
  options?: { readonly label?: string; readonly deactivateExisting?: boolean },
): Promise<{ readonly factorId: string }> {
  const label = options?.label ?? 'yubikey-primary';
  const deactivateExisting = options?.deactivateExisting ?? false;

  const popRes = await ownerUnixRequest(
    socketPath,
    'POST',
    '/owner/stepup/passkey/enroll-challenge',
    {
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      coseAlgorithm: -7,
      rpId: passkey.rpId,
    },
  );
  expect(popRes.status).toBe(200);
  const popBody = popRes.body as {
    popChallengeId: string;
    popChallenge: string;
    rpId: string;
    expiresAt: string;
  };
  const popAssertion = signTestWebAuthnAssertion(passkey, popBody.popChallenge, {
    nextSignCount: 1,
  });

  const canonicalParams = {
    ...computePasskeyEnrollCanonicalParams({
      label,
      deactivateExisting,
      credentialId: passkey.credentialId,
      rpId: passkey.rpId,
      coseAlgorithm: -7,
      publicKeySpkiSha256: passkey.publicKeySpkiSha256,
    }),
    transports: ['usb'],
  };
  const stepUp = await createStepUpCred(socketPath, 'stepup:enroll', canonicalParams);

  const enrollRes = await ownerUnixRequest(socketPath, 'POST', '/owner/stepup/enroll', {
    factor: {
      factorType: 'passkey',
      label,
      credentialId: passkey.credentialId,
      rpId: passkey.rpId,
      coseAlgorithm: -7,
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      transports: ['usb'],
      popAssertion: {
        popChallengeId: popBody.popChallengeId,
        ...popAssertion,
      },
    },
    deactivateExisting,
    stepUp,
  });
  expect(enrollRes.status).toBe(200);
  const body = enrollRes.body as { factor: { id: string; factorType: string } };
  expect(body.factor.factorType).toBe('passkey');
  return { factorId: body.factor.id };
}

async function createPasskeyStepUpTwoPhase(
  socketPath: string,
  passkey: TestPasskey,
  operation: string,
  params: unknown,
): Promise<{ readonly challengeId: string }> {
  const chRes = await ownerUnixRequest(socketPath, 'POST', '/owner/stepup/challenges', {
    operation,
    params,
  });
  expect(chRes.status).toBe(200);
  const chBody = chRes.body as {
    challengeId: string;
    factorType: string;
    webAuthnChallenge: string;
  };
  expect(chBody.factorType).toBe('passkey');
  expect(chBody.webAuthnChallenge).toBeTruthy();

  const assertion = signTestWebAuthnAssertion(passkey, chBody.webAuthnChallenge);
  const assertRes = await ownerUnixRequest(
    socketPath,
    'POST',
    `/owner/stepup/challenges/${chBody.challengeId}/assert`,
    assertion,
  );
  expect(assertRes.status).toBe(200);
  const assertBody = assertRes.body as { verifiedAcr: string; verifiedAt: string };
  expect(assertBody.verifiedAcr).toBe('phishing_resistant');
  expect(assertBody.verifiedAt).toBeTruthy();

  return { challengeId: chBody.challengeId };
}

interface RawBridgeHttpResult {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: unknown;
}

function rawBridgeRequest(options: {
  readonly port: number;
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
  readonly path: string;
  readonly headers?: Record<string, string>;
  readonly body?: unknown;
}): Promise<RawBridgeHttpResult> {
  const encoded =
    options.body !== undefined ? Buffer.from(JSON.stringify(options.body), 'utf8') : undefined;
  const reqHeaders: Record<string, string | number> = {
    ...(options.headers ?? {}),
  };
  if (encoded !== undefined) {
    reqHeaders['content-type'] = 'application/json; charset=utf-8';
    reqHeaders['content-length'] = encoded.byteLength;
  }

  return new Promise<RawBridgeHttpResult>((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: options.port,
        path: options.path,
        method: options.method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let body: unknown = {};
          if (text.trim().length > 0) {
            try {
              body = JSON.parse(text);
            } catch {
              body = text;
            }
          }
          resolve({
            status: res.statusCode ?? 500,
            headers: res.headers,
            body,
          });
        });
      },
    );
    req.on('error', reject);
    if (encoded !== undefined) {
      req.write(encoded);
    }
    req.end();
  });
}

describe('V1.3 Permission Hierarchy, Blacklists, Passkey ACR-3 Step-Up, Batch & JIT Elevation Grants', () => {
  const harnesses: TestBrokerHarness[] = [];
  const standaloneBridges: OwnerHttpBridge[] = [];

  async function setup(options?: Parameters<typeof createTestBroker>[0]): Promise<TestBrokerHarness> {
    const h = await createTestBroker(options);
    harnesses.push(h);
    return h;
  }

  afterEach(async () => {
    while (standaloneBridges.length > 0) {
      const b = standaloneBridges.pop();
      if (b !== undefined) {
        await b.stop();
      }
    }
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  it('enforces Passkey PoP enrollment, two-phase assertion (R2), uniform ACR-3 (H1/H2/H8), factor revocation (M9), and startup-only WA_ALLOW_ACR_FALLBACK audit', async () => {
    const h = await setup({ passkeyAllowedOrigins: ['http://localhost:8790'] });
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    // Add & link an account so OOB self-chat notices can fire best-effort
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: '15550000001@s.whatsapp.net',
      lidJid: '10000000001@lid',
    });

    // M9: POST /owner/stepup/enroll requires explicit boolean deactivateExisting
    const missingDeactivate = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'missing-flag' },
    });
    expect(missingDeactivate.status).toBe(400);
    expect((missingDeactivate.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Create a passphrase challenge BEFORE enrolling passkey (to verify zero TOCTOU bypass after passkey enroll!)
    const prePasskeyChallenge = await createStepUpCred(h.socketPath, 'backup:create', {
      filename: 'before-passkey.db',
    });

    // Enroll ES256 passkey via PoP challenge while keeping passphrase active (`deactivateExisting: false`)
    const passkey = createTestEs256Passkey();
    const { factorId: passkeyFactorId } = await enrollTestPasskey(h.socketPath, passkey, {
      label: 'macbook-touchid',
      deactivateExisting: false,
    });

    // High-severity audit event & best-effort OOB self-chat security notice recorded
    const enrollAudits = h.broker.store.audit.list({ eventType: 'stepup_factor_enrolled' });
    expect(enrollAudits).toHaveLength(1);
    expect(enrollAudits[0]?.severity).toBe('high');
    expect(enrollAudits[0]?.metadata).toMatchObject({
      factorId: passkeyFactorId,
      factorType: 'passkey',
      publicKeySpkiSha256: passkey.publicKeySpkiSha256,
    });
    await waitUntil(() => slot1.sentTexts.some((t) => t.text.includes('Step-up factor enrolled')));
    expect(slot1.sentTexts.some((t) => t.text.includes(passkey.publicKeySpkiSha256.slice(0, 16)))).toBe(
      true,
    );

    // GET /owner/stepup/factors lists active factors with passkey metadata (zero secrets)
    const factorsRes = await ownerUnixRequest(h.socketPath, 'GET', '/owner/stepup/factors');
    expect(factorsRes.status).toBe(200);
    const factors = (
      factorsRes.body as {
        factors: { id: string; factorType: string; publicKeySpkiSha256?: string }[];
      }
    ).factors;
    expect(factors).toHaveLength(2);
    const passphraseFactor = factors.find((f) => f.factorType === 'passphrase');
    const pkFactor = factors.find((f) => f.factorType === 'passkey');
    expect(passphraseFactor).toBeDefined();
    expect(pkFactor?.publicKeySpkiSha256).toBe(passkey.publicKeySpkiSha256);

    // Uniform ACR-3 rule: once passkey is enrolled, OOB self-chat & non-passkey challenges are REJECTED (403 ERR_STEP_UP_ASSURANCE_TOO_LOW)
    const oobRejected = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'oob.db' },
      mode: 'oob_self_chat',
    });
    expect(oobRejected.status).toBe(403);
    expect((oobRejected.body as { code: string }).code).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');

    const passphraseChRejected = await ownerUnixRequest(
      h.socketPath,
      'POST',
      '/owner/stepup/challenges',
      {
        operation: 'backup:create',
        params: { filename: 'pw.db' },
        factorId: passphraseFactor?.id,
      },
    );
    expect(passphraseChRejected.status).toBe(403);
    expect((passphraseChRejected.body as { code: string }).code).toBe(
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
    );

    // Pre-existing passphrase challenge created BEFORE passkey enrollment is ALSO rejected at verify time!
    const preChallengeRejected = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'before-passkey.db',
      stepUp: prePasskeyChallenge,
    });
    expect(preChallengeRejected.status).toBe(403);
    expect((preChallengeRejected.body as { code: string }).code).toBe(
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
    );

    // Default challenge creation (no factorId) automatically selects the passkey factor
    const backupParams = { filename: 'acr3-backup.db' };
    const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: backupParams,
    });
    expect(chRes.status).toBe(200);
    const chBody = chRes.body as {
      challengeId: string;
      factorType: string;
      webAuthnChallenge: string;
      rpId: string;
      credentialId: string;
    };
    expect(chBody.factorType).toBe('passkey');
    expect(chBody.rpId).toBe('localhost');
    expect(chBody.credentialId).toBe(passkey.credentialId);

    // H5: GET /owner/stepup/challenges/:id returns authoritative server-stored paramsJson & summary
    const detailsRes = await ownerUnixRequest(
      h.socketPath,
      'GET',
      `/owner/stepup/challenges/${chBody.challengeId}`,
    );
    expect(detailsRes.status).toBe(200);
    expect(detailsRes.body).toMatchObject({
      challengeId: chBody.challengeId,
      operation: 'backup:create',
      params: backupParams,
      verifiedAt: null,
      verifiedAcr: null,
    });

    // R2 Two-Phase Assertion: assert via POST /owner/stepup/challenges/:id/assert, then consume with { challengeId }
    const assertion = signTestWebAuthnAssertion(passkey, chBody.webAuthnChallenge);
    const assertRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/stepup/challenges/${chBody.challengeId}/assert`,
      assertion,
    );
    expect(assertRes.status).toBe(200);
    expect((assertRes.body as { verifiedAcr: string }).verifiedAcr).toBe('phishing_resistant');

    // Execute operation with ONLY { challengeId }
    const backupOk = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'acr3-backup.db',
      stepUp: { challengeId: chBody.challengeId },
    });
    expect(backupOk.status).toBe(201);

    // Single-use: replaying the consumed two-phase challenge fails closed
    const replayFail = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'acr3-backup.db',
      stepUp: { challengeId: chBody.challengeId },
    });
    expect(replayFail.status).toBe(403);
    expect((replayFail.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // M9: Revoke passphrase factor under passkey ACR-3 step-up -> succeeds; attempting to revoke last active factor fails!
    const revokePassphraseStepUp = await createPasskeyStepUpTwoPhase(
      h.socketPath,
      passkey,
      'stepup:revoke',
      { factorId: passphraseFactor?.id },
    );
    const revokePassphraseRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/stepup/factors/${passphraseFactor?.id}/revoke`,
      { stepUp: revokePassphraseStepUp },
    );
    expect(revokePassphraseRes.status).toBe(200);
    expect((revokePassphraseRes.body as { factor: { active: boolean } }).factor.active).toBe(false);

    const revokeLastStepUp = await createPasskeyStepUpTwoPhase(
      h.socketPath,
      passkey,
      'stepup:revoke',
      { factorId: passkeyFactorId },
    );
    const revokeLastRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/stepup/factors/${passkeyFactorId}/revoke`,
      { stepUp: revokeLastStepUp },
    );
    expect(revokeLastRes.status).toBe(400);
    expect((revokeLastRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Startup-only WA_ALLOW_ACR_FALLBACK=1 emits critical audit at boot and permits ACR-2 fallback
    const hFallback = await setup({
      allowAcrFallback: true,
      passkeyAllowedOrigins: ['http://localhost:8790'],
    });
    await hFallback.initPassphrase();
    const fallbackAudits = hFallback.broker.store.audit.list({
      eventType: 'stepup_acr_fallback_enabled',
    });
    expect(fallbackAudits).toHaveLength(1);
    expect(fallbackAudits[0]?.severity).toBe('critical');

    const fallbackPk = createTestEs256Passkey({ credentialId: 'cred_fallback_001' });
    await enrollTestPasskey(hFallback.socketPath, fallbackPk, { deactivateExisting: false });
    const fbFactors = (
      (await ownerUnixRequest(hFallback.socketPath, 'GET', '/owner/stepup/factors')).body as {
        factors: { id: string; factorType: string }[];
      }
    ).factors;
    const fbPw = fbFactors.find((f) => f.factorType === 'passphrase');
    expect(fbPw).toBeDefined();

    // With allowAcrFallback=true, passphrase challenge still works even when passkey is active
    const fbCh = await ownerUnixRequest(hFallback.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'fallback-ok.db' },
      factorId: fbPw?.id,
    });
    expect(fbCh.status).toBe(200);
    const fbBackup = await ownerUnixRequest(hFallback.socketPath, 'POST', '/owner/backup', {
      filename: 'fallback-ok.db',
      stepUp: {
        challengeId: (fbCh.body as { challengeId: string }).challengeId,
        passphrase: TEST_PASSPHRASE,
      },
    });
    expect(fbBackup.status).toBe(201);

    // requireDeviceBoundPasskey rejects synced passkeys (BE=1) on enrollment PoP
    const hDeviceBound = await setup({
      requireDeviceBoundPasskey: true,
      passkeyAllowedOrigins: ['http://localhost:8790'],
    });
    await hDeviceBound.initPassphrase();
    const syncedPk = createTestEs256Passkey({ credentialId: 'cred_synced_001' });
    const syncedPop = (
      await ownerUnixRequest(hDeviceBound.socketPath, 'POST', '/owner/stepup/passkey/enroll-challenge', {
        publicKeySpkiBase64: syncedPk.publicKeySpkiBase64,
        coseAlgorithm: -7,
        rpId: syncedPk.rpId,
      })
    ).body as { popChallengeId: string; popChallenge: string };
    const syncedAssertion = signTestWebAuthnAssertion(syncedPk, syncedPop.popChallenge, {
      flags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BE,
      nextSignCount: 0,
    });
    const syncedEnrollParams = computePasskeyEnrollCanonicalParams({
      label: 'synced-key',
      deactivateExisting: false,
      credentialId: syncedPk.credentialId,
      rpId: syncedPk.rpId,
      coseAlgorithm: -7,
      publicKeySpkiSha256: syncedPk.publicKeySpkiSha256,
    });
    const syncedEnrollRes = await ownerUnixRequest(hDeviceBound.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passkey',
        label: 'synced-key',
        credentialId: syncedPk.credentialId,
        rpId: syncedPk.rpId,
        coseAlgorithm: -7,
        publicKeySpkiBase64: syncedPk.publicKeySpkiBase64,
        popAssertion: {
          popChallengeId: syncedPop.popChallengeId,
          ...syncedAssertion,
        },
      },
      deactivateExisting: false,
      stepUp: await createStepUpCred(hDeviceBound.socketPath, 'stepup:enroll', syncedEnrollParams),
    });
    expect(syncedEnrollRes.status).toBe(403);
    expect((syncedEnrollRes.body as { code: string }).code).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');
  });

  it('enforces R1 full-body opHash tampering detection across gated ops and L5 OOB self-chat rate-limit + summary', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-r1',
      slotId: 'slot-1',
      pnJid: '15550001001@s.whatsapp.net',
      lidJid: '10000001001@lid',
    });

    // R1: account:identity tampering detected
    const idParams = { accountId: 'acct-r1', pnJid: '15550001002@s.whatsapp.net', status: 'connected' };
    const idCred = await createStepUpCred(h.socketPath, 'account:identity', idParams);
    const idTampered = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-r1/identity', {
      pnJid: '15550009999@s.whatsapp.net',
      status: 'connected',
      stepUp: idCred,
    });
    expect(idTampered.status).toBe(403);
    expect((idTampered.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // R1: account:update readMode tampering detected
    const acctCred = await createStepUpCred(h.socketPath, 'account:update', {
      accountId: 'acct-r1',
      readMode: 'all_except_blacklist',
      allowUnresolvedLidAutoAlias: false,
    });
    const acctTampered = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-r1', {
      readMode: 'all_except_blacklist',
      allowUnresolvedLidAutoAlias: true,
      stepUp: acctCred,
    });
    expect(acctTampered.status).toBe(403);
    expect((acctTampered.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // R1: token:issue permissionTier tampering detected
    const tokCred = await createStepUpCred(h.socketPath, 'token:issue', {
      name: 'agent-t1',
      accountIds: ['acct-r1'],
      scopes: ['read', 'send:text'],
      expiresAt: null,
      permissionTier: 'L2',
    });
    const tokTampered = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'agent-t1',
      accountIds: ['acct-r1'],
      scopes: ['read', 'send:text'],
      expiresAt: null,
      permissionTier: 'L4',
      stepUp: tokCred,
    });
    expect(tokTampered.status).toBe(403);
    expect((tokTampered.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // M12: outbox:approve binds { outboxId, aliasId, action, payloadSha256 } and owner views include payloadPreview
    const aliasParams = {
      accountId: 'acct-r1',
      alias: 'bob',
      jid: '15552223333@s.whatsapp.net',
      type: 'dm',
      displayName: 'Bob',
      allowlisted: true,
    };
    const aliasRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });
    const aliasId = (aliasRes.body as { alias: { id: string } }).alias.id;

    const polParams = {
      accountId: 'acct-r1',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
    };
    const polResR1 = await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-r1', {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });
    expect(polResR1.status).toBe(200);
    const tokOkParams = {
      name: 'agent-t1',
      accountIds: ['acct-r1'],
      scopes: ['send:text'],
      expiresAt: null,
      permissionTier: 'L3',
    };
    const tokOk = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokOkParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokOkParams),
    });
    const tokenId = (tokOk.body as { record: { id: string } }).record.id;

    const pending = h.broker.store.outbox.create({
      accountId: 'acct-r1',
      aliasId,
      tokenId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'm12-key-1',
      payload: { action: 'send:text', text: 'Wire $50 to Bob' },
      approvalReason: 'default_policy',
    });

    // Owner outbox list exposes sanitized payloadPreview (H5/M12)
    const outboxList = await ownerUnixRequest(h.socketPath, 'GET', '/owner/outbox?accountId=acct-r1');
    expect(outboxList.status).toBe(200);
    const items = (outboxList.body as { items: { outboxId: string; payloadPreview?: { text?: string } }[] })
      .items;
    expect(items[0]?.payloadPreview?.text).toBe('Wire $50 to Bob');

    // Tampered payloadSha256 on outbox:approve challenge fails with ERR_STEP_UP_INVALID
    const badApproveCred = await createStepUpCred(h.socketPath, 'outbox:approve', {
      outboxId: pending.id,
      aliasId,
      action: 'send:text',
      payloadSha256: '0'.repeat(64),
    });
    const badApproveRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/outbox/${pending.id}/approve`,
      { stepUp: badApproveCred },
    );
    expect(badApproveRes.status).toBe(403);
    expect((badApproveRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Exact canonical tuple succeeds
    const realSha = canonicalSha256Hex(pending.payload);
    const goodApproveCred = await createStepUpCred(h.socketPath, 'outbox:approve', {
      outboxId: pending.id,
      aliasId,
      action: 'send:text',
      payloadSha256: realSha,
    });
    const goodApproveRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/outbox/${pending.id}/approve`,
      { stepUp: goodApproveCred },
    );
    expect(goodApproveRes.status).toBe(200);

    // L5: OOB self-chat challenge includes sanitized summary and enforces 5 / 10m rate limit
    for (let i = 0; i < 5; i += 1) {
      const oobRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'backup:create',
        params: { filename: `snap-${i}.db` },
        mode: 'oob_self_chat',
        accountId: 'acct-r1',
      });
      expect(oobRes.status).toBe(200);
    }
    expect(slot1.sentTexts.some((m) => m.text.includes('Summary: backup:create'))).toBe(true);
    const sixthOob = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'snap-5.db' },
      mode: 'oob_self_chat',
      accountId: 'acct-r1',
    });
    expect(sixthOob.status).toBe(429);
    expect((sixthOob.body as { code: string }).code).toBe('ERR_RATE_LIMITED');
  });

  it('enforces readMode=all_except_blacklist, HMAC auto-alias, C2 self-identity guards & purge, R6 alias merge, H2 JID safety, PN<->LID jid_pairs blacklists, and oracle-free read/write parity', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    // Create personal account WITHOUT lidJid yet
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-p',
      role: 'personal',
      slotId: 'slot-1',
      pnJid: '15550000100@s.whatsapp.net',
    });

    // Enable all_except_blacklist (widening -> step-up gated)
    const widenParams = { accountId: 'acct-p', readMode: 'all_except_blacklist' };
    const widenNoStepUp = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-p', {
      readMode: 'all_except_blacklist',
    });
    expect(widenNoStepUp.status).toBe(403);
    expect((widenNoStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    const widenOk = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-p', {
      readMode: 'all_except_blacklist',
      stepUp: await createStepUpCred(h.socketPath, 'account:update', widenParams),
    });
    expect(widenOk.status).toBe(200);

    // R15: autoAliasState reports missing_self_identity in both GET /owner/health and GET /owner/accounts
    const health1 = (await ownerUnixRequest(h.socketPath, 'GET', '/owner/health')).body as {
      capabilities: string[];
      autoAliasState: Record<string, { enabled: boolean; disabledReason: string | null }>;
    };
    for (const cap of GATEWAY_V1_3_CAPABILITIES) {
      expect(health1.capabilities).toContain(cap);
    }
    expect(health1.autoAliasState['acct-p']).toMatchObject({
      enabled: false,
      disabledReason: 'missing_self_identity',
    });

    // C2: Inbound unknown DM is DROPPED while self lidJid is missing!
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MSG_NO_LID_01',
        remoteJid: '15557770001@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'drop me', truncated: false } },
        hasMedia: false,
      },
    });
    await new Promise((r) => setTimeout(r, 60));
    expect(h.broker.store.aliases.listByAccount('acct-p')).toHaveLength(0);

    // Now learn self lidJid via connected event -> autoAliasState becomes enabled
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'connected',
      timestamp: new Date().toISOString(),
      payload: {
        pnJid: '15550000100@s.whatsapp.net',
        lidJid: '90000000100@lid',
      },
    });
    await waitUntil(() => h.broker.store.accounts.getById('acct-p')?.lidJid === '90000000100@lid');

    const accountsAfter = (await ownerUnixRequest(h.socketPath, 'GET', '/owner/accounts')).body as {
      accounts: { id: string; autoAliasState?: { enabled: boolean; disabledReason: string | null } }[];
    };
    expect(accountsAfter.accounts[0]?.autoAliasState?.enabled).toBe(true);

    // Inbound unknown DM creates HMAC auto_<12-hex> alias with displayName === alias (never pushName!)
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MSG_AUTO_01',
        remoteJid: '15557770001@s.whatsapp.net',
        remoteJidAlt: '7770001@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: {
          untrusted: true,
          truncated: false,
          pushName: { untrusted: true, value: 'INJECTED PUSH NAME', truncated: false },
          text: { untrusted: true, value: 'hello auto', truncated: false },
        },
        hasMedia: false,
      },
    });
    // Also drop @broadcast, fromMe, and unresolved LID-only!
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MSG_BCAST_01',
        remoteJid: 'status@broadcast',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'bcast', truncated: false } },
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MSG_FROMME_01',
        remoteJid: '15557770099@s.whatsapp.net',
        fromMe: true,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'from me', truncated: false } },
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MSG_LID_ONLY_01',
        remoteJid: '8880001@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'lid only', truncated: false } },
        hasMedia: false,
      },
    });

    await waitUntil(() => h.broker.store.aliases.listByAccount('acct-p').length === 1);
    const autoAliases = h.broker.store.aliases.listByAccount('acct-p');
    expect(autoAliases).toHaveLength(1);
    const autoAlias = autoAliases[0];
    if (autoAlias === undefined) {
      throw new Error('Expected autoAlias to be created');
    }
    expect(autoAlias.alias).toMatch(/^auto_[0-9a-f]{12}$/);
    expect(autoAlias.displayName).toBe(autoAlias.alias);
    expect(autoAlias.source).toBe('auto');
    expect(autoAlias.allowlisted).toBe(false);

    // R4: jid_pairs recorded the (15557770001@s.whatsapp.net, 7770001@lid) correspondence!
    const related = h.broker.store.jidPairs.resolveRelatedJids('acct-p', ['7770001@lid']);
    expect(related).toContain('15557770001@s.whatsapp.net');

    // C2: Self-chat collision recovery — create a second auto-alias, then update self lidJid to collide with it -> auto-purged + high audit!
    const collidingAuto = h.broker.store.aliases.create({
      accountId: 'acct-p',
      alias: 'auto_deadbeef1234',
      jid: '90000000999@lid',
      type: 'dm',
      displayName: 'auto_deadbeef1234',
      allowlisted: false,
      source: 'auto',
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'connected',
      timestamp: new Date().toISOString(),
      payload: { lidJid: '90000000999@lid' },
    });
    await waitUntil(() => h.broker.store.aliases.getById(collidingAuto.id) === null);
    const selfPurgeAudits = h.broker.store.audit.list({
      accountId: 'acct-p',
      eventType: 'auto_alias_purged_self_chat',
    });
    expect(selfPurgeAudits).toHaveLength(1);
    expect(selfPurgeAudits[0]?.severity).toBe('high');

    // R6: Conflict merge (auto into owner) on inbound paired (remoteJid, remoteJidAlt)
    const ownerAliasParams = {
      accountId: 'acct-p',
      alias: 'carol',
      jid: '15553334444@s.whatsapp.net',
      type: 'dm',
      displayName: 'Carol',
      allowlisted: true,
    };
    const carolOwner = (
      (
        await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
          ...ownerAliasParams,
          stepUp: await createStepUpCred(h.socketPath, 'alias:add', ownerAliasParams),
        })
      ).body as { alias: { id: string } }
    ).alias;
    const carolAuto = h.broker.store.aliases.create({
      accountId: 'acct-p',
      alias: 'auto_cafebabe0001',
      jid: '3334444@lid',
      type: 'dm',
      displayName: 'auto_cafebabe0001',
      allowlisted: false,
      source: 'auto',
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MSG_MERGE_01',
        remoteJid: '15553334444@s.whatsapp.net',
        remoteJidAlt: '3334444@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'merged!', truncated: false } },
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.aliases.getById(carolAuto.id) === null);
    const mergedCarol = h.broker.store.aliases.getById(carolOwner.id);
    expect(mergedCarol?.altJids).toContain('3334444@lid');
    const mergeAudits = h.broker.store.audit.list({ accountId: 'acct-p', eventType: 'alias_merged' });
    expect(mergeAudits).toHaveLength(1);
    expect(mergeAudits[0]?.metadata).toMatchObject({ mergedFrom: carolAuto.id });

    // M2: Promoting auto-alias via alias:update sets source='owner'
    const promoteParams = { aliasId: autoAlias.id, alias: 'dave', displayName: 'Dave', allowlisted: true };
    const promotedRes = await ownerUnixRequest(h.socketPath, 'PATCH', `/owner/aliases/${autoAlias.id}`, {
      alias: 'dave',
      displayName: 'Dave',
      allowlisted: true,
      stepUp: await createStepUpCred(h.socketPath, 'alias:update', promoteParams),
    });
    expect(promotedRes.status).toBe(200);
    expect((promotedRes.body as { alias: { source: string; alias: string } }).alias).toMatchObject({
      source: 'owner',
      alias: 'dave',
    });

    // Issue unscoped + scoped read/write tokens and test blacklist + oracle-free parity
    const polParams = {
      accountId: 'acct-p',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
    };
    const polResP = await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-p', {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });
    expect(polResP.status).toBe(200);

    const unscopedTokParams = {
      name: 'unscoped-l3',
      accountIds: ['acct-p'],
      scopes: ['read', 'mandates:read', 'send:text', 'media:download'],
      expiresAt: null,
      permissionTier: 'L3',
    };
    const unscopedIssued = (
      await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...unscopedTokParams,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', unscopedTokParams),
      })
    ).body as { token: string; record: { id: string } };

    const scopedTokParams = {
      name: 'scoped-l3',
      accountIds: ['acct-p'],
      scopes: ['read', 'mandates:read', 'media:download'],
      readAliasIds: [autoAlias.id, carolOwner.id],
      expiresAt: null,
      permissionTier: 'L3',
    };
    const scopedIssued = (
      await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...scopedTokParams,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', scopedTokParams),
      })
    ).body as { token: string; record: { id: string } };

    // Add group alias + message from Dave (via LID-only) & unresolved LID participant
    const grpParams = {
      accountId: 'acct-p',
      alias: 'team_group',
      jid: '120363000111222@g.us',
      type: 'group',
      displayName: 'Team',
      allowlisted: true,
    };
    const grpAlias = (
      (
        await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
          ...grpParams,
          stepUp: await createStepUpCred(h.socketPath, 'alias:add', grpParams),
        })
      ).body as { alias: { id: string } }
    ).alias;

    // R3: Blacklist Dave by PN ONLY (UNGATED tombstone!) -> hides Dave's messages & blocks LID-only group messages via jid_pairs!
    const blkRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: 'acct-p',
      jids: ['15557770001@s.whatsapp.net'],
      scope: 'both',
      reason: 'Private contact',
    });
    expect(blkRes.status).toBe(201);
    const blacklistId = (blkRes.body as { blacklist: { id: string } }).blacklist.id;

    // Tombstone: DB still has Dave's message, but agent read paths hide it completely!
    expect(h.broker.store.messages.getByMessageId('acct-p', 'MSG_AUTO_01')).not.toBeNull();

    // Group message from Dave's LID (resolved via jid_pairs!) AND group message from unresolved LID participant -> BOTH dropped pre-storage!
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'GRP_DAVE_LID_01',
        remoteJid: '120363000111222@g.us',
        participantJid: '7770001@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'dave in group', truncated: false } },
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'GRP_UNRES_LID_01',
        remoteJid: '120363000111222@g.us',
        participantJid: '99988877766@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'unknown lid', truncated: false } },
        hasMedia: false,
      },
    });
    await new Promise((r) => setTimeout(r, 60));
    expect(h.broker.store.messages.getByMessageId('acct-p', 'GRP_DAVE_LID_01')).toBeNull();
    expect(h.broker.store.messages.getByMessageId('acct-p', 'GRP_UNRES_LID_01')).toBeNull();

    // Oracle-free read parity (M4):
    // 1. wa_aliases_list omits blacklisted alias (and supports limit/cursor pagination!)
    const aliasesPage1 = await agentHttpRequest(
      h.baseUrl,
      'GET',
      '/v1/aliases?accountId=acct-p&limit=1',
      unscopedIssued.token,
    );
    expect(aliasesPage1.status).toBe(200);
    const page1Body = aliasesPage1.body as {
      aliases: { id: string; source?: string }[];
      nextCursor: string | null;
    };
    expect(page1Body.aliases).toHaveLength(1);
    expect(page1Body.aliases[0]?.source).toBe('owner');
    expect(page1Body.nextCursor).toBeTruthy();

    const aliasesAll = await agentHttpRequest(
      h.baseUrl,
      'GET',
      '/v1/aliases?accountId=acct-p',
      unscopedIssued.token,
    );
    const allIds = (aliasesAll.body as { aliases: { id: string }[] }).aliases.map((a) => a.id);
    expect(allIds).not.toContain(autoAlias.id);
    expect(allIds).toContain(carolOwner.id);
    expect(allIds).toContain(grpAlias.id);

    // 2. Scoped token requesting blacklisted alias vs nonexistent alias -> byte-identical ERR_FORBIDDEN
    const scopedBlkMsg = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-p&aliasId=${autoAlias.id}`,
      scopedIssued.token,
    );
    const scopedMissingMsg = await agentHttpRequest(
      h.baseUrl,
      'GET',
      '/v1/messages?accountId=acct-p&aliasId=als_does_not_exist',
      scopedIssued.token,
    );
    expect(scopedBlkMsg.status).toBe(403);
    expect(JSON.stringify(scopedBlkMsg.body)).toBe(JSON.stringify(scopedMissingMsg.body));

    // 3. Unscoped token sending to write-blacklisted alias vs nonexistent alias -> byte-identical ERR_POLICY_DENIED
    const sendBlk = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/text',
      unscopedIssued.token,
      {
        accountId: 'acct-p',
        aliasId: autoAlias.id,
        text: 'blocked write',
        idempotencyKey: 'blk-write-1',
      },
    );
    const sendMissing = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/text',
      unscopedIssued.token,
      {
        accountId: 'acct-p',
        aliasId: 'als_does_not_exist',
        text: 'blocked write',
        idempotencyKey: 'blk-write-2',
      },
    );
    expect(sendBlk.status).toBe(403);
    expect(JSON.stringify(sendBlk.body)).toBe(JSON.stringify(sendMissing.body));

    // Revoking blacklist requires step-up (`blacklist:remove`)
    const revokeNoStepUp = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/blacklists/${blacklistId}/revoke`,
      {},
    );
    expect(revokeNoStepUp.status).toBe(403);
    expect((revokeNoStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    const revokeOk = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/blacklists/${blacklistId}/revoke`,
      { stepUp: await createStepUpCred(h.socketPath, 'blacklist:remove', { blacklistId }) },
    );
    expect(revokeOk.status).toBe(200);

    // R14: Narrowing account readMode back to 'whitelist' is UNGATED!
    const narrowOk = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-p', {
      readMode: 'whitelist',
    });
    expect(narrowOk.status).toBe(200);
    expect((narrowOk.body as { account: { readMode: string } }).account.readMode).toBe('whitelist');

    // H2: Mutating alias JID atomically revokes active auto-approval mandates referencing that alias!
    const autoMandateParams = {
      accountId: 'acct-p',
      tokenIds: [unscopedIssued.record.id],
      aliasIds: [carolOwner.id],
      actions: ['send:text'],
      budgetTotal: 5,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto',
    };
    const autoMandate = (
      (
        await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
          ...autoMandateParams,
          stepUp: await createStepUpCred(h.socketPath, 'mandate:create', autoMandateParams),
        })
      ).body as { mandate: { id: string } }
    ).mandate;

    const jidMutateParams = {
      aliasId: carolOwner.id,
      jid: '15553339999@s.whatsapp.net',
    };
    const jidMutateRes = await ownerUnixRequest(
      h.socketPath,
      'PATCH',
      `/owner/aliases/${carolOwner.id}`,
      {
        jid: '15553339999@s.whatsapp.net',
        stepUp: await createStepUpCred(h.socketPath, 'alias:update', jidMutateParams),
      },
    );
    expect(jidMutateRes.status).toBe(200);
    expect(h.broker.store.mandates.getById(autoMandate.id)?.revokedAt).not.toBeNull();
  });

  it('enforces L0 kill-switch (cancelling outbox + aborting live wa_messages_wait), M13 live wait blacklist re-check, and JIT Elevation Grants (C1/H7/M10/R9)', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-e',
      slotId: 'slot-1',
      pnJid: '15550002001@s.whatsapp.net',
      lidJid: '20000002001@lid',
    });

    const polParams = {
      accountId: 'acct-e',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
    };
    const polResE = await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-e', {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });
    expect(polResE.status).toBe(200);

    const aliasParams = {
      accountId: 'acct-e',
      alias: 'erin',
      jid: '15554445555@s.whatsapp.net',
      type: 'dm',
      displayName: 'Erin',
      allowlisted: true,
    };
    const erinId = (
      (
        await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
          ...aliasParams,
          stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
        })
      ).body as { alias: { id: string } }
    ).alias.id;

    // Contradictory L1 + send:text fails closed with 400 ERR_VALIDATION
    const badTierRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'bad-l1',
      accountIds: ['acct-e'],
      scopes: ['read', 'send:text'],
      expiresAt: null,
      permissionTier: 'L1',
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', {
        name: 'bad-l1',
        accountIds: ['acct-e'],
        scopes: ['read', 'send:text'],
        expiresAt: null,
        permissionTier: 'L1',
      }),
    });
    expect(badTierRes.status).toBe(400);
    expect((badTierRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Issue untainted send-only L4 token AND tainted read+send L4 token
    const untaintedL4Params = {
      name: 'untainted-l4',
      accountIds: ['acct-e'],
      scopes: ['send:text', 'send:media', 'media:stage'],
      expiresAt: null,
      permissionTier: 'L4',
    };
    const untaintedL4 = (
      await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...untaintedL4Params,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', untaintedL4Params),
      })
    ).body as { token: string; record: { id: string; tainted: boolean; permissionTier: string } };
    expect(untaintedL4.record.tainted).toBe(false);
    expect(untaintedL4.record.permissionTier).toBe('L4');

    const taintedL4Params = {
      name: 'tainted-l4',
      accountIds: ['acct-e'],
      scopes: ['read', 'send:text', 'mandates:read'],
      expiresAt: null,
      permissionTier: 'L4',
    };
    const taintedL4 = (
      await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...taintedL4Params,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', taintedL4Params),
      })
    ).body as { token: string; record: { id: string; tainted: boolean } };
    expect(taintedL4.record.tainted).toBe(true);

    // Grant auto-approval whitelist elevation to BOTH tokens
    const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
    const grantUntaintedParams = {
      accountId: 'acct-e',
      tokenId: untaintedL4.record.id,
      actions: ['send:text', 'send:media'],
      targetMode: 'whitelist',
      aliasIds: [erinId],
      budgetTotal: 3,
      approvalMode: 'auto',
      reason: 'JIT deploy notice',
      expiresAt,
    };
    const grantUntaintedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/elevations', {
      ...grantUntaintedParams,
      stepUp: await createStepUpCred(h.socketPath, 'elevation:grant', grantUntaintedParams),
    });
    expect(grantUntaintedRes.status).toBe(201);
    const grantUntaintedId = (grantUntaintedRes.body as { elevation: { id: string } }).elevation.id;

    const grantTaintedParams = {
      accountId: 'acct-e',
      tokenId: taintedL4.record.id,
      actions: ['send:text'],
      targetMode: 'whitelist',
      aliasIds: [erinId],
      budgetTotal: 3,
      approvalMode: 'auto',
      reason: 'Tainted JIT check',
      expiresAt,
    };
    const grantTaintedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/elevations', {
      ...grantTaintedParams,
      stepUp: await createStepUpCred(h.socketPath, 'elevation:grant', grantTaintedParams),
    });
    expect(grantTaintedRes.status).toBe(201);
    const grantTaintedId = (grantTaintedRes.body as { elevation: { id: string } }).elevation.id;

    // M10: wa_mandates_list exposes additive opaque `elevations` summary (zero raw JIDs)
    const mandatesListRes = await agentHttpRequest(
      h.baseUrl,
      'GET',
      '/v1/mandates?accountId=acct-e',
      taintedL4.token,
    );
    expect(mandatesListRes.status).toBe(200);
    const mBody = mandatesListRes.body as {
      elevations?: { id: string; budgetRemaining: number; aliasIds: string[] }[];
    };
    expect(mBody.elevations).toHaveLength(1);
    expect(mBody.elevations?.[0]?.id).toBe(grantTaintedId);
    expect(JSON.stringify(mBody)).not.toContain('15554445555');

    // Untainted L4 auto-grant text send -> queued & dispatched, budget decremented
    const autoSendRes = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/text',
      untaintedL4.token,
      {
        accountId: 'acct-e',
        aliasId: erinId,
        text: 'JIT auto hello',
        idempotencyKey: 'jit-auto-1',
      },
    );
    expect(autoSendRes.status).toBe(200);
    expect((autoSendRes.body as { status: string }).status).toBe('queued');
    expect(h.broker.store.elevations.getById(grantUntaintedId)?.budgetRemaining).toBe(2);

    // C1: send:media via auto elevation grant ALWAYS lands in pending_approval (media_send)!
    const stagedMedia = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/media/stage',
      untaintedL4.token,
      {
        accountId: 'acct-e',
        mimeType: 'image/png',
        fileName: 'chart.png',
        contentBase64: createValidPngBytes().toString('base64'),
      },
    );
    expect(stagedMedia.status).toBe(200);
    const mediaSendRes = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/media',
      untaintedL4.token,
      {
        accountId: 'acct-e',
        aliasId: erinId,
        mediaRef: (stagedMedia.body as { mediaRef: string }).mediaRef,
        idempotencyKey: 'jit-media-1',
      },
    );
    expect(mediaSendRes.status).toBe(200);
    expect(mediaSendRes.body).toMatchObject({
      status: 'pending_approval',
      approvalReason: 'media_send',
    });

    // C1: Tainted L4 token with auto elevation grant ALWAYS lands in pending_approval (lethal_trifecta)!
    const taintedSendRes = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/text',
      taintedL4.token,
      {
        accountId: 'acct-e',
        aliasId: erinId,
        text: 'Tainted must be gated',
        idempotencyKey: 'jit-tainted-1',
      },
    );
    expect(taintedSendRes.status).toBe(200);
    expect(taintedSendRes.body).toMatchObject({
      status: 'pending_approval',
      approvalReason: 'lethal_trifecta',
    });
    const taintedPendingOutboxId = (taintedSendRes.body as { outboxId: string }).outboxId;

    // L8 + M13: Start a live wa_messages_wait on taintedL4, then lock taintedL4 to L0 (UNGATED downgrade!)
    // -> Immediately cancels pending outbox (refunding elevation budget!) AND aborts the live waiter!
    const waitPromise = agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/messages/wait',
      taintedL4.token,
      { accountId: 'acct-e', timeoutSeconds: 10 },
    );
    await waitUntil(() => h.broker.store.waitBus.getActiveWaiterCounts(taintedL4.record.id).token === 1);

    const lockRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/tokens/${taintedL4.record.id}/tier`,
      { permissionTier: 'L0' },
    );
    expect(lockRes.status).toBe(200);
    expect(lockRes.body).toMatchObject({
      cancelledOutboxCount: 1,
      abortedWaiters: 1,
    });
    expect(h.broker.store.outbox.getById(taintedPendingOutboxId)?.status).toBe('cancelled');
    expect(h.broker.store.elevations.getById(grantTaintedId)?.budgetRemaining).toBe(3); // Refunded!

    const waitRes = await waitPromise;
    expect(waitRes.status).toBe(403);
    expect((waitRes.body as { code: string }).code).toBe('ERR_POLICY_DENIED');

    // Upgrading tier back from L0 -> L4 requires step-up (`token:update_tier`)!
    const upgradeNoStepUp = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/tokens/${taintedL4.record.id}/tier`,
      { permissionTier: 'L4' },
    );
    expect(upgradeNoStepUp.status).toBe(403);
    expect((upgradeNoStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    // R9/M10: Owner approval sets ownerApprovedAt so claim succeeds AFTER grant TTL expires,
    // whereas an unapproved auto-queued item cancels when grant TTL expires!
    const mediaOutboxId = (mediaSendRes.body as { outboxId: string }).outboxId;
    const approveMediaRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/outbox/${mediaOutboxId}/approve`,
      { stepUp: await createStepUpCred(h.socketPath, 'outbox:approve', { outboxId: mediaOutboxId }) },
    );
    expect(approveMediaRes.status).toBe(200);
    const approvedMediaRow = h.broker.store.outbox.getById(mediaOutboxId);
    if (approvedMediaRow === null) {
      throw new Error('Expected approvedMediaRow to exist');
    }
    expect(approvedMediaRow.ownerApprovedAt).not.toBeNull();

    const afterExpiryIso = new Date(Date.parse(expiresAt) + 60_000).toISOString();
    expect(h.broker.core.reevaluateOutboxRow('claim', approvedMediaRow, afterExpiryIso)).toEqual({
      allowed: true,
    });
    const autoUnapprovedRow = h.broker.store.outbox.create({
      accountId: 'acct-e',
      aliasId: erinId,
      tokenId: untaintedL4.record.id,
      elevationGrantId: grantUntaintedId,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'jit-auto-expired-check',
      payload: { action: 'send:text', text: 'Should cancel after TTL' },
    });
    expect(h.broker.core.reevaluateOutboxRow('claim', autoUnapprovedRow, afterExpiryIso)).toMatchObject(
      {
        allowed: false,
        errorCode: 'ERR_ELEVATION_EXPIRED',
      },
    );

    // Instant UNGATED elevation revoke kill-switch
    const revElv = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/elevations/${grantUntaintedId}/revoke`,
      {},
    );
    expect(revElv.status).toBe(200);
    expect((revElv.body as { elevation: { revokedAt: string | null } }).elevation.revokedAt).not.toBeNull();

    // C1: all_except_blacklist elevation grant covers ONLY source='owner' aliases (NEVER source='auto')
    const autoTarget = h.broker.store.aliases.create({
      accountId: 'acct-e',
      alias: 'auto_112233445566',
      jid: '15559998877@s.whatsapp.net',
      type: 'dm',
      displayName: 'auto_112233445566',
      allowlisted: false,
      source: 'auto',
    });
    const broadGrantParams = {
      accountId: 'acct-e',
      tokenId: untaintedL4.record.id,
      actions: ['send:text'],
      targetMode: 'all_except_blacklist',
      aliasIds: [],
      budgetTotal: 2,
      approvalMode: 'required',
      reason: 'Broad owner-alias JIT',
      expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    };
    const broadGrantRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/elevations', {
      ...broadGrantParams,
      stepUp: await createStepUpCred(h.socketPath, 'elevation:grant', broadGrantParams),
    });
    expect(broadGrantRes.status).toBe(201);
    const sendToAutoRes = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/text',
      untaintedL4.token,
      {
        accountId: 'acct-e',
        aliasId: autoTarget.id,
        text: 'Must not reach auto alias',
        idempotencyKey: 'jit-auto-alias-denied',
      },
    );
    expect(sendToAutoRes.status).toBe(403);

    // M13: Mid-wait token-specific read blacklist suppresses live delivery on wa_messages_wait!
    const readerParams = {
      name: 'live-reader-l1',
      accountIds: ['acct-e'],
      scopes: ['read'],
      expiresAt: null,
      permissionTier: 'L1',
    };
    const readerTok = (
      await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...readerParams,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', readerParams),
      })
    ).body as { token: string; record: { id: string } };
    const midWaitPromise = agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/messages/wait',
      readerTok.token,
      { accountId: 'acct-e', timeoutSeconds: 1 },
    );
    await waitUntil(() => h.broker.store.waitBus.getActiveWaiterCounts(readerTok.record.id).token === 1);
    // Add token-specific read blacklist for Erin while waiter is already active
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: 'acct-e',
      tokenId: readerTok.record.id,
      aliasId: erinId,
      scope: 'read',
      reason: 'Mid-wait mute',
    });
    // Deliver inbound message for Erin -> MUST NOT be delivered to readerTok!
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'MID_WAIT_BLK_01',
        remoteJid: '15554445555@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: { untrusted: true, truncated: false, text: { untrusted: true, value: 'secret', truncated: false } },
        hasMedia: false,
      },
    });
    const midWaitRes = await midWaitPromise;
    expect(midWaitRes.status).toBe(200);
    expect((midWaitRes.body as { messages: unknown[]; timedOut: boolean }).messages).toHaveLength(0);
    expect((midWaitRes.body as { timedOut: boolean }).timedOut).toBe(true);

    // Verify at least 1 dispatched text
    await waitUntil(() => slot1.sentTexts.some((t) => t.text === 'JIT auto hello'));
    expect(slot1.sentTexts.some((t) => t.text === 'JIT auto hello')).toBe(true);
  });

  it('enforces atomic POST /owner/batch (H6 step-up commit before batch tx, rollback on failure, R11 TOTP restrictions, R10 bridge token redaction via WeakSet, idempotent GET /owner/batch/:id) and OwnerHttpBridge H9/R5 hardening', async () => {
    const h = await setup({
      passkeyAllowedOrigins: [
        'http://localhost:8790',
        'http://localhost:8795',
        'https://mybox.tail1234.ts.net',
      ],
      ownerHttpBridge: {
        enabled: true,
        host: '127.0.0.1',
        port: 0,
        pairingSecret: 'obp_test_v13_pairing_secret_0123456789abcdef',
        allowedOrigins: ['http://localhost:8795', 'https://mybox.tail1234.ts.net'],
      },
    });
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    // H9: Verify exact Tailscale Serve HTTPS origin/host acceptance & wildcard/non-ts.net rejection
    const logger = createBrokerLogger({ level: 'silent' });
    const dummyHandler = async (): Promise<void> => Promise.resolve();
    expect(
      () =>
        new OwnerHttpBridge({
          ownerHandler: dummyHandler,
          logger,
          allowedHosts: ['127.0.0.1:8790', 'mybox.tail1234.ts.net'],
          allowedOrigins: ['http://localhost:8795', 'https://mybox.tail1234.ts.net'],
        }),
    ).not.toThrow();
    for (const badOrigin of [
      'https://*.ts.net',
      'http://mybox.tail1234.ts.net',
      'https://evil.example.com',
      'http://localhost:*',
    ]) {
      expect(
        () => new OwnerHttpBridge({ ownerHandler: dummyHandler, logger, allowedOrigins: [badOrigin] }),
      ).toThrow(/loopback/);
    }
    for (const badHost of ['*.ts.net', 'evil.example.com:8790', '127.0.0.1:*']) {
      expect(
        () => new OwnerHttpBridge({ ownerHandler: dummyHandler, logger, allowedHosts: [badHost] }),
      ).toThrow(/loopback-only/);
    }

    // R5: Verify CSP / nosniff / referrer-policy headers on OwnerHttpBridge responses (even 401/403!)
    const bridge = h.broker.ownerHttpBridge;
    if (bridge === null) {
      throw new Error('Expected ownerHttpBridge to be initialized');
    }
    const bridgeAddr = bridge.getAddress();
    const unauthBridgeRes = await rawBridgeRequest({
      port: bridgeAddr.port,
      method: 'GET',
      path: '/owner/health',
      headers: { host: `127.0.0.1:${bridgeAddr.port}` },
    });
    expect(unauthBridgeRes.status).toBe(401);
    expect(unauthBridgeRes.headers['content-security-policy']).toBe(
      "default-src 'self'; script-src 'self'",
    );
    expect(unauthBridgeRes.headers['x-content-type-options']).toBe('nosniff');
    expect(unauthBridgeRes.headers['referrer-policy']).toBe('no-referrer');

    // Pair with OwnerHttpBridge to get session secret
    const pairRes = await rawBridgeRequest({
      port: bridgeAddr.port,
      method: 'POST',
      path: '/owner-bridge/pair',
      headers: {
        host: `127.0.0.1:${bridgeAddr.port}`,
        origin: 'https://mybox.tail1234.ts.net',
      },
      body: { pairingSecret: 'obp_test_v13_pairing_secret_0123456789abcdef' },
    });
    expect(pairRes.status).toBe(200);
    expect(pairRes.headers['access-control-allow-origin']).toBe('https://mybox.tail1234.ts.net');
    const sessionSecret = (pairRes.body as { sessionSecret: string }).sessionSecret;
    const bridgeHeaders = {
      host: `127.0.0.1:${bridgeAddr.port}`,
      authorization: `Bearer ${sessionSecret}`,
    };

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-b',
      slotId: 'slot-1',
      pnJid: '15550003001@s.whatsapp.net',
      lidJid: '30000003001@lid',
    });

    // R10: POST /owner/tokens over OwnerHttpBridge redacts token by default, reveals ONLY when revealTokens=true (bound in opHash)
    const bridgeTokParams = {
      name: 'bridge-redacted',
      accountIds: ['acct-b'],
      scopes: ['read'],
      expiresAt: null,
      permissionTier: 'L1',
    };
    const bridgeTokRedacted = await rawBridgeRequest({
      port: bridgeAddr.port,
      method: 'POST',
      path: '/owner/tokens',
      headers: bridgeHeaders,
      body: {
        ...bridgeTokParams,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', bridgeTokParams),
      },
    });
    expect(bridgeTokRedacted.status).toBe(201);
    expect(bridgeTokRedacted.body).toMatchObject({
      token: null,
      tokenRedacted: true,
    });
    expect(JSON.stringify(bridgeTokRedacted.body)).not.toContain('wag_');

    // Rejects $refStep in batch
    const refStepRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      operations: [
        {
          op: 'alias:add',
          params: {
            accountId: 'acct-b',
            alias: 'badref',
            jid: '$refStep.0.jid',
            type: 'dm',
            displayName: 'Bad',
            allowlisted: false,
          },
        },
      ],
    });
    expect(refStepRes.status).toBe(400);
    expect((refStepRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // R11: Under mfa (passphrase-only, no passkey yet), batch rejects L3/L4 token:issue with ERR_STEP_UP_ASSURANCE_TOO_LOW
    const mfaForbiddenBatch = {
      operations: [
        {
          op: 'token:issue',
          params: {
            id: 'tok_batch_l4_denied',
            name: 'l4-via-mfa',
            accountIds: ['acct-b'],
            scopes: ['send:text'],
            permissionTier: 'L4',
          },
        },
      ],
    };
    const mfaDeniedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...mfaForbiddenBatch,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:batch', mfaForbiddenBatch),
    });
    expect(mfaDeniedRes.status).toBe(403);
    expect((mfaDeniedRes.body as { code: string }).code).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');

    // Now enroll a passkey (ACR-3) and execute full atomic setup batch!
    const passkey = createTestEs256Passkey({ credentialId: 'cred_batch_001' });
    await enrollTestPasskey(h.socketPath, passkey, { deactivateExisting: false });

    // H6: Batch rollback on step 2 failure rolls back step 1 DB insert, yet DOES NOT roll back step-up challenge consumption!
    const failingBatchBody = {
      batchId: 'batch-rollback-01',
      operations: [
        {
          op: 'alias:add',
          params: {
            id: 'als_rolled_back',
            accountId: 'acct-b',
            alias: 'rolled_back',
            jid: '15556660001@s.whatsapp.net',
            type: 'dm',
            displayName: 'Rolled Back',
            allowlisted: true,
          },
        },
        {
          op: 'mandate:create',
          params: {
            id: 'mnd_invalid',
            accountId: 'acct-b',
            tokenIds: ['tok_missing'],
            aliasIds: ['als_does_not_exist'],
            actions: ['send:text'],
            budgetTotal: 5,
            expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          },
        },
      ],
    };
    const failBatchStepUp = await createPasskeyStepUpTwoPhase(
      h.socketPath,
      passkey,
      'stepup:batch',
      failingBatchBody,
    );
    const failBatchRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...failingBatchBody,
      stepUp: failBatchStepUp,
    });
    expect(failBatchRes.status).toBe(400);
    // DB mutation from step 0 was rolled back!
    expect(h.broker.store.aliases.getById('als_rolled_back')).toBeNull();
    // Step-up challenge remains consumed (NOT rolled back by batch tx failure!)
    expect(h.broker.store.stepUp.getChallengeById(failBatchStepUp.challengeId)?.consumedAt).not.toBeNull();

    // Successful ACR-3 atomic batch over OwnerHttpBridge (with token redaction!)
    const successBatchBody = {
      batchId: 'batch-setup-01',
      operations: [
        {
          op: 'alias:add',
          params: {
            id: 'als_batch_01',
            accountId: 'acct-b',
            alias: 'frank',
            jid: '15556660002@s.whatsapp.net',
            type: 'dm',
            displayName: 'Frank',
            allowlisted: true,
          },
        },
        {
          op: 'policy:set',
          params: {
            accountId: 'acct-b',
            profiles: ['mandate-scoped'],
            approvalDefault: 'required',
          },
        },
        {
          op: 'token:issue',
          params: {
            id: 'tok_batch_01',
            name: 'batch-l4-agent',
            accountIds: ['acct-b'],
            scopes: ['send:text'],
            permissionTier: 'L4',
          },
        },
        {
          op: 'elevation:grant',
          params: {
            id: 'elv_batch_01',
            accountId: 'acct-b',
            tokenId: 'tok_batch_01',
            actions: ['send:text'],
            targetMode: 'whitelist',
            aliasIds: ['als_batch_01'],
            budgetTotal: 5,
            approvalMode: 'auto',
            reason: 'Atomic batch setup',
            expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
          },
        },
      ],
    };

    const okBatchStepUp = await createPasskeyStepUpTwoPhase(
      h.socketPath,
      passkey,
      'stepup:batch',
      successBatchBody,
    );
    const okBatchRes = await rawBridgeRequest({
      port: bridgeAddr.port,
      method: 'POST',
      path: '/owner/batch',
      headers: bridgeHeaders,
      body: {
        ...successBatchBody,
        stepUp: okBatchStepUp,
      },
    });
    expect(okBatchRes.status).toBe(200);
    const okBatchBody = okBatchRes.body as {
      batchId: string;
      status: string;
      approverAcr: string;
      results: { op: string; result: { token?: string | null; tokenRedacted?: boolean } }[];
    };
    expect(okBatchBody.status).toBe('completed');
    expect(okBatchBody.approverAcr).toBe('phishing_resistant');
    // Bridge redacted the issued token because revealTokens !== true
    expect(okBatchBody.results[2]?.result.token).toBeNull();
    expect(okBatchBody.results[2]?.result.tokenRedacted).toBe(true);
    expect(JSON.stringify(okBatchBody)).not.toContain('wag_');

    // GET /owner/batch/:id returns sanitized summary (zero plaintext tokens)
    const getBatchRes = await ownerUnixRequest(h.socketPath, 'GET', '/owner/batch/batch-setup-01');
    expect(getBatchRes.status).toBe(200);
    expect(JSON.stringify(getBatchRes.body)).not.toContain('wag_');
    expect(
      (getBatchRes.body as { batch: { batchId: string; status: string } }).batch,
    ).toMatchObject({
      batchId: 'batch-setup-01',
      status: 'completed',
    });

    // Duplicate batchId rejected with 409 ERR_IDEMPOTENCY_CONFLICT
    const dupStepUp = await createPasskeyStepUpTwoPhase(
      h.socketPath,
      passkey,
      'stepup:batch',
      successBatchBody,
    );
    const dupRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...successBatchBody,
      stepUp: dupStepUp,
    });
    expect(dupRes.status).toBe(409);
    expect((dupRes.body as { code: string }).code).toBe('ERR_IDEMPOTENCY_CONFLICT');

    // Verify env var wiring in buildBrokerOptionsFromEnv
    const envOpts = buildBrokerOptionsFromEnv({
      WA_ALLOW_ACR_FALLBACK: '1',
      WA_PASSKEY_REQUIRE_DEVICE_BOUND: '1',
      WA_OWNER_BRIDGE_RP_ID: 'mybox.tail1234.ts.net',
      WA_OWNER_BRIDGE_ALLOWED_ORIGINS: 'https://mybox.tail1234.ts.net',
    });
    expect(envOpts.allowAcrFallback).toBe(true);
    expect(envOpts.requireDeviceBoundPasskey).toBe(true);
    expect(envOpts.passkeyAllowedRpIds).toContain('localhost');
    expect(envOpts.passkeyAllowedRpIds).toContain('mybox.tail1234.ts.net');
    // #13: No implicit localhost origins (8790/8795) are auto-trusted; only explicitly configured origins!
    expect(envOpts.passkeyAllowedOrigins).toEqual(['https://mybox.tail1234.ts.net']);
    const defaultEnvOpts = buildBrokerOptionsFromEnv({});
    expect(defaultEnvOpts.passkeyAllowedOrigins).toBeUndefined();

    // Verify no non-notice outbox messages were dispatched during rolled-back batch
    expect(slot1.sentTexts.filter((t) => !t.outboxId.startsWith('oob_notice_'))).toHaveLength(0);

    // #29: Failed batch with batchId recorded sanitized `status: 'failed'` outside rolled-back tx!
    const failedBatchRecord = await ownerUnixRequest(
      h.socketPath,
      'GET',
      '/owner/batch/batch-rollback-01',
    );
    expect(failedBatchRecord.status).toBe(200);
    expect(
      (failedBatchRecord.body as { batch: { batchId: string; status: string; summary: Record<string, unknown> } }).batch,
    ).toMatchObject({
      batchId: 'batch-rollback-01',
      status: 'failed',
      summary: {
        errorCode: 'ERR_VALIDATION',
        failedStepIndex: 1,
      },
    });
  });

  it('commits failed TOTP, passphrase, and OOB opHash-mismatch attempts so 5-attempt lockout holds (#1 CRITICAL)', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-lockout',
      slotId: 'slot-1',
      pnJid: '15550007701@s.whatsapp.net',
      lidJid: '77010000001@lid',
    });

    // 1. Passphrase lockout: 5 wrong passphrases lock out the challenge; 6th valid passphrase is REJECTED
    const pwChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'pw-lockout.db' },
    });
    expect(pwChRes.status).toBe(200);
    const pwChallengeId = (pwChRes.body as { challengeId: string }).challengeId;

    for (let i = 1; i <= 5; i += 1) {
      const badRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
        filename: 'pw-lockout.db',
        stepUp: { challengeId: pwChallengeId, passphrase: `wrong-passphrase-${i}` },
      });
      expect(badRes.status).toBe(403);
      expect((badRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
      const row = h.broker.store.stepUp.getChallengeById(pwChallengeId);
      expect(row?.attempts).toBe(i);
      if (i < 5) {
        expect(row?.invalidatedAt).toBeNull();
      } else {
        expect(row?.invalidatedAt).not.toBeNull();
      }
    }

    // 6th attempt with the REAL passphrase MUST be rejected by durable factor lockout (429 ERR_RATE_LIMITED),
    // AND even after clearing the factor lock, the exhausted challenge remains invalidated (403 ERR_STEP_UP_INVALID)!
    const validAfterPwLockout = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'pw-lockout.db',
      stepUp: { challengeId: pwChallengeId, passphrase: TEST_PASSPHRASE },
    });
    expect(validAfterPwLockout.status).toBe(429);
    expect((validAfterPwLockout.body as { code: string }).code).toBe('ERR_RATE_LIMITED');

    h.broker.store.database.db
      .prepare('UPDATE stepup_factors SET failed_attempts = 0, locked_until = NULL')
      .run();
    const validAfterLockClear = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'pw-lockout.db',
      stepUp: { challengeId: pwChallengeId, passphrase: TEST_PASSPHRASE },
    });
    expect(validAfterLockClear.status).toBe(403);
    expect((validAfterLockClear.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // 2. Enroll TOTP factor and verify 5 wrong TOTP codes lock out even before a valid 6th code
    const clientLockoutTotpSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const totpEnrollParams = {
      factorType: 'totp',
      label: 'lockout-totp',
      deactivateExisting: true,
      secretBase32: clientLockoutTotpSecret,
    };
    const totpEnrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'lockout-totp', secretBase32: clientLockoutTotpSecret },
      deactivateExisting: true,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:enroll', totpEnrollParams),
    });
    expect(totpEnrollRes.status).toBe(200);
    const totpSecret = (
      totpEnrollRes.body as { totpProvisioning: { secretBase32: string } }
    ).totpProvisioning.secretBase32;

    const totpChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'totp-lockout.db' },
    });
    expect(totpChRes.status).toBe(200);
    const totpChallengeId = (totpChRes.body as { challengeId: string }).challengeId;

    const realTotpCode = generateTotpCode(totpSecret, { timestampMs: Date.now() });
    const badTotpCode = realTotpCode === '000000' ? '111111' : '000000';

    for (let i = 1; i <= 5; i += 1) {
      const badRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
        filename: 'totp-lockout.db',
        stepUp: { challengeId: totpChallengeId, code: badTotpCode },
      });
      expect(badRes.status).toBe(403);
      expect((badRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    }
    const lockedTotpRow = h.broker.store.stepUp.getChallengeById(totpChallengeId);
    expect(lockedTotpRow?.attempts).toBe(5);
    expect(lockedTotpRow?.invalidatedAt).not.toBeNull();

    const validAfterTotpLockout = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'totp-lockout.db',
      stepUp: { challengeId: totpChallengeId, code: realTotpCode },
    });
    expect(validAfterTotpLockout.status).toBe(429);
    expect((validAfterTotpLockout.body as { code: string }).code).toBe('ERR_RATE_LIMITED');

    // Clear factor lock before testing OOB challenge opHash-mismatch invalidation.
    h.broker.store.database.db
      .prepare('UPDATE stepup_factors SET failed_attempts = 0, locked_until = NULL')
      .run();

    // 3. OOB self-chat challenge with mismatched opHash is immediately invalidated and cannot be reused with valid params
    const oobChRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'backup:create',
      params: { filename: 'oob-original.db' },
      mode: 'oob_self_chat',
      accountId: 'acct-lockout',
    });
    expect(oobChRes.status).toBe(200);
    const oobChallengeId = (oobChRes.body as { challengeId: string }).challengeId;
    await waitUntil(() => slot1.sentTexts.some((t) => t.outboxId === `oob_stepup_${oobChallengeId}`));
    const oobMsg = slot1.sentTexts.find((t) => t.outboxId === `oob_stepup_${oobChallengeId}`);
    const codeMatch = /Code:\s+([A-Z0-9-]+)/.exec(oobMsg?.text ?? '');
    expect(codeMatch?.[1]).toBeTruthy();
    const oobCode = codeMatch?.[1] ?? '';

    // Attempt with tampered filename (opHash mismatch) -> immediately invalidated!
    const oobMismatch = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'oob-tampered.db',
      stepUp: { challengeId: oobChallengeId, code: oobCode },
    });
    expect(oobMismatch.status).toBe(403);
    expect((oobMismatch.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    expect(h.broker.store.stepUp.getChallengeById(oobChallengeId)?.invalidatedAt).not.toBeNull();

    // Subsequent retry with the ORIGINAL valid filename and REAL OOB code MUST be rejected!
    const oobRetryValid = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'oob-original.db',
      stepUp: { challengeId: oobChallengeId, code: oobCode },
    });
    expect(oobRetryValid.status).toBe(403);
    expect((oobRetryValid.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
  });

  it('enforces blacklist purge without un-hiding group messages (#2/#8/#11/#26), sidecar bridge token redaction (#3), R11 batch checks (#4/#6), M4 parity (#9/#30), rotation (#10/#22), origin revocation (#13), and ingest guards (#24/#25/#28/#35)', async () => {
    const h = await setup({
      allowAcrFallback: true,
      passkeyAllowedOrigins: ['http://localhost:8790', 'http://localhost:8795'],
      factorChallengeRateLimitMax: 100,
    });
    await h.initPassphrase();

    // #28: Connect slot, bind account, and emit transport `connected` -> WA_ALLOW_ACR_FALLBACK critical notice delivered once!
    const slot1 = await h.connectSlot('slot-1');
    const addAcctRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-reg',
      role: 'personal',
      slotId: 'slot-1',
    });
    expect(addAcctRes.status).toBe(201);
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'connected',
      timestamp: new Date().toISOString(),
      payload: {
        pnJid: '15550008801@s.whatsapp.net',
        lidJid: '88010000001@lid',
      },
    });
    await waitUntil(() =>
      slot1.sentTexts.some((t) => t.text.includes('WA_ALLOW_ACR_FALLBACK=1')),
    );
    expect(
      slot1.sentTexts.filter((t) => t.text.includes('WA_ALLOW_ACR_FALLBACK=1')),
    ).toHaveLength(1);

    // Enable all_except_blacklist so we can also verify #24 (fromMe on auto-alias) and #25 (LID+LID quarantine)
    const widenBody = { readMode: 'all_except_blacklist' as const };
    const widenRes = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-reg', {
      ...widenBody,
      stepUp: await createStepUpCred(h.socketPath, 'account:update', {
        accountId: 'acct-reg',
        ...widenBody,
      }),
    });
    expect(widenRes.status).toBe(200);

    const untrustedTextFields = (text: string) => ({
      untrusted: true as const,
      truncated: false,
      text: { untrusted: true as const, value: text, truncated: false },
    });

    // #25: LID + LID remoteJidAlt pair MUST stay quarantined (not auto-aliased)
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_lid_lid_quarantine',
        remoteJid: '99111111@lid',
        remoteJidAlt: '99222222@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('lid-lid should be dropped'),
        hasMedia: false,
      },
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(h.broker.store.aliases.getByJid('acct-reg', '99111111@lid')).toBeNull();

    // #24: Inbound creates an auto-alias, then `fromMe: true` on that auto-alias MUST be dropped!
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_auto_inbound_1',
        remoteJid: '15557770001@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('hello from stranger'),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.aliases.getByJid('acct-reg', '15557770001@s.whatsapp.net') !== null);
    const autoAlias = h.broker.store.aliases.getByJid('acct-reg', '15557770001@s.whatsapp.net');
    expect(autoAlias?.source).toBe('auto');

    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_auto_fromme_dropped',
        remoteJid: '15557770001@s.whatsapp.net',
        fromMe: true,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('owner phone typed secret'),
        hasMedia: false,
      },
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(h.broker.store.messages.getByMessageId('acct-reg', 'msg_auto_fromme_dropped')).toBeNull();

    // Register group G, alias A (control), alias Q (aliased participant), and leave participant P unaliased
    const addAlias = async (params: {
      alias: string;
      jid: string;
      type: 'dm' | 'group';
      displayName: string;
      allowlisted?: boolean;
    }): Promise<string> => {
      const body = { accountId: 'acct-reg', ...params, allowlisted: params.allowlisted ?? false };
      const res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
        ...body,
        stepUp: await createStepUpCred(h.socketPath, 'alias:add', body),
      });
      expect(res.status).toBe(201);
      return (res.body as { alias: { id: string } }).alias.id;
    };

    const groupGId = await addAlias({
      alias: 'group_g',
      jid: '120363999000111@g.us',
      type: 'group',
      displayName: 'Group G',
      allowlisted: true,
    });
    const aliasAId = await addAlias({
      alias: 'alias_a',
      jid: '15557771001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Alias A',
      allowlisted: true,
    });
    const aliasQId = await addAlias({
      alias: 'alias_q',
      jid: '15557772002@s.whatsapp.net',
      type: 'dm',
      displayName: 'Participant Q',
    });
    const unaliasedPJid = '15557773003@s.whatsapp.net';

    // Issue unscoped L1 observer token & L2 operator-gated token
    const issueToken = async (params: {
      name: string;
      scopes: string[];
      permissionTier: 'L1' | 'L2' | 'L3' | 'L4';
      replacesTokenId?: string;
    }): Promise<{ token: string; id: string; permissionTier: string | null }> => {
      const body = {
        name: params.name,
        accountIds: ['acct-reg'],
        scopes: params.scopes,
        expiresAt: null,
        permissionTier: params.permissionTier,
        ...(params.replacesTokenId !== undefined ? { replacesTokenId: params.replacesTokenId } : {}),
      };
      const res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...body,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', body),
      });
      expect(res.status).toBe(201);
      const b = res.body as { token: string; record: { id: string; permissionTier: string | null } };
      return { token: b.token, id: b.record.id, permissionTier: b.record.permissionTier };
    };

    const unscopedL1 = await issueToken({
      name: 'unscoped-l1',
      scopes: ['read', 'media:download'],
      permissionTier: 'L1',
    });
    const unscopedL2 = await issueToken({
      name: 'unscoped-l2',
      scopes: ['read', 'send:text', 'outbox:cancel'],
      permissionTier: 'L2',
    });
    const otherL2 = await issueToken({
      name: 'other-l2',
      scopes: ['read', 'send:text', 'outbox:cancel'],
      permissionTier: 'L2',
    });

    // Ingest: messages in A (control), DM from Q, group message from unaliased P, group message from Q, and quote of P
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_a_1',
        remoteJid: '15557771001@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('control A message 1'),
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_a_2',
        remoteJid: '15557771001@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('control A message 2'),
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_q_dm',
        remoteJid: '15557772002@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('DM from Q'),
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_g_from_p',
        remoteJid: '120363999000111@g.us',
        participantJid: unaliasedPJid,
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('group msg from unaliased P'),
        hasMedia: true,
        mediaMimeType: 'image/png',
        mediaSizeBytes: 128,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_g_from_q',
        remoteJid: '120363999000111@g.us',
        participantJid: '15557772002@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('group msg from aliased Q'),
        hasMedia: false,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'msg_g_reply_to_p',
        remoteJid: '120363999000111@g.us',
        participantJid: '15557771001@s.whatsapp.net',
        quotedMessageId: 'msg_g_from_p',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: untrustedTextFields('reply quoting P'),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('acct-reg', 'msg_g_reply_to_p') !== null);

    // Capture cursor after msg_a_1 so we can verify blacklist purge does NOT expire A's cursor (#11)!
    const listAFirst = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-reg&aliasId=${encodeURIComponent(aliasAId)}&limit=1`,
      unscopedL1.token,
    );
    expect(listAFirst.status).toBe(200);
    const cursorAfterA1 = (listAFirst.body as { nextCursor: string }).nextCursor;
    expect(cursorAfterA1).toBeTruthy();

    // #8: Tombstone blacklist unaliased participant P by JID -> hides P's historical group message immediately
    // across wa_messages_list, wa_media_download, and strips quotedMessageId on msg_g_reply_to_p!
    const blkP = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: 'acct-reg',
      jids: [unaliasedPJid],
      scope: 'read',
      reason: 'hide unaliased P',
    });
    expect(blkP.status).toBe(201);

    const listGroupAfterP = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-reg&aliasId=${encodeURIComponent(groupGId)}`,
      unscopedL1.token,
    );
    expect(listGroupAfterP.status).toBe(200);
    const gMsgsAfterP = (listGroupAfterP.body as { messages: { messageId: string; quotedMessageId?: string }[] }).messages;
    expect(gMsgsAfterP.map((m) => m.messageId)).toEqual(['msg_g_from_q', 'msg_g_reply_to_p']);
    // Quote pointing to blacklisted unaliased P is stripped!
    expect(gMsgsAfterP.find((m) => m.messageId === 'msg_g_reply_to_p')?.quotedMessageId).toBeUndefined();

    // Media download of P's group message is hidden with oracle-free 404 for unscoped token
    const dlP = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/media/download',
      unscopedL1.token,
      { accountId: 'acct-reg', messageId: 'msg_g_from_p' },
    );
    expect(dlP.status).toBe(404);

    // #26: Token-scoped blacklist with purge: true MUST be rejected with ERR_VALIDATION!
    const badTokenPurge = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: 'acct-reg',
      tokenId: unscopedL1.id,
      aliasId: aliasQId,
      scope: 'read',
      purge: true,
    });
    expect(badTokenPurge.status).toBe(400);
    expect((badTokenPurge.body as { code: string }).code).toBe('ERR_VALIDATION');

    // #5: Hard purge MUST use dedicated 'blacklist:purge' op (NOT 'blacklist:remove')
    const purgeQParams = {
      accountId: 'acct-reg',
      aliasId: aliasQId,
      scope: 'read' as const,
      purge: true,
    };
    const wrongOpPurge = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      ...purgeQParams,
      stepUp: await createStepUpCred(h.socketPath, 'blacklist:remove', purgeQParams),
    });
    expect(wrongOpPurge.status).toBe(403);
    expect((wrongOpPurge.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // #2 & #11: Hard purge Q with 'blacklist:purge' deletes BOTH Q's DM AND Q's group message (never un-hiding it!)
    // AND leaves account min_retained_seq untouched so alias A's cursor does NOT expire!
    const purgeQRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      ...purgeQParams,
      stepUp: await createStepUpCred(h.socketPath, 'blacklist:purge', purgeQParams),
    });
    expect(purgeQRes.status).toBe(201);
    expect((purgeQRes.body as { purgedMessagesCount: number }).purgedMessagesCount).toBe(2);
    expect(h.broker.store.messages.getByMessageId('acct-reg', 'msg_q_dm')).toBeNull();
    expect(h.broker.store.messages.getByMessageId('acct-reg', 'msg_g_from_q')).toBeNull();

    const listGroupAfterPurgeQ = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-reg&aliasId=${encodeURIComponent(groupGId)}`,
      unscopedL1.token,
    );
    expect(
      (listGroupAfterPurgeQ.body as { messages: { messageId: string }[] }).messages.map(
        (m) => m.messageId,
      ),
    ).toEqual(['msg_g_reply_to_p']);

    // Verify alias A cursor after msg_a_1 is NOT expired and still delivers msg_a_2!
    const listANext = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-reg&aliasId=${encodeURIComponent(aliasAId)}&cursor=${encodeURIComponent(cursorAfterA1)}`,
      unscopedL1.token,
    );
    expect(listANext.status).toBe(200);
    expect(listANext.body).toMatchObject({ cursorExpired: false });
    expect(
      (listANext.body as { messages: { messageId: string }[] }).messages.map((m) => m.messageId),
    ).toEqual(['msg_a_2']);

    // #9: M4 unscoped token byte-identical parity between blacklisted alias (aliasQId) and nonexistent alias!
    const listBlacklistedQ = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-reg&aliasId=${encodeURIComponent(aliasQId)}`,
      unscopedL1.token,
    );
    const listNonexistent = await agentHttpRequest(
      h.baseUrl,
      'GET',
      '/v1/messages?accountId=acct-reg&aliasId=als_does_not_exist_999',
      unscopedL1.token,
    );
    expect(listBlacklistedQ.status).toBe(200);
    expect(listNonexistent.status).toBe(200);
    expect(JSON.stringify(listBlacklistedQ.body)).toBe(JSON.stringify(listNonexistent.body));

    const waitBlacklistedQ = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/messages/wait',
      unscopedL1.token,
      { accountId: 'acct-reg', aliasId: aliasQId, timeoutSeconds: 1 },
    );
    const waitNonexistent = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/messages/wait',
      unscopedL1.token,
      { accountId: 'acct-reg', aliasId: 'als_does_not_exist_999', timeoutSeconds: 1 },
    );
    expect(waitBlacklistedQ.status).toBe(200);
    expect(waitNonexistent.status).toBe(200);
    expect(JSON.stringify(waitBlacklistedQ.body)).toBe(JSON.stringify(waitNonexistent.body));

    // #30: wa_outbox_cancel parity: cross-principal and blacklisted alias return byte-identical 404 to nonexistent outboxId
    const polBody = {
      accountId: 'acct-reg',
      aliasId: null,
      profiles: ['group-allowlist'],
      approvalDefault: 'required',
      quotas: {},
    };
    const polRes = await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-reg', {
      profiles: polBody.profiles,
      approvalDefault: polBody.approvalDefault,
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polBody),
    });
    expect(polRes.status).toBe(200);
    const sendRes = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/send/text',
      unscopedL2.token,
      {
        accountId: 'acct-reg',
        aliasId: groupGId,
        text: 'pending approval text',
        idempotencyKey: 'idem_cancel_parity_1',
      },
    );
    expect(sendRes.status).toBe(200);
    const pendingOutboxId = (sendRes.body as { outboxId: string }).outboxId;

    // Different principal cannot cancel unscopedL2's outbox item (byte-identical to nonexistent)
    const cancelOtherPrincipal = await agentHttpRequest(
      h.baseUrl,
      'POST',
      `/v1/outbox/${encodeURIComponent(pendingOutboxId)}/cancel`,
      otherL2.token,
      { accountId: 'acct-reg' },
    );
    const cancelNonexistent = await agentHttpRequest(
      h.baseUrl,
      'POST',
      '/v1/outbox/out_does_not_exist_999/cancel',
      otherL2.token,
      { accountId: 'acct-reg' },
    );
    expect(cancelOtherPrincipal.status).toBe(404);
    expect(JSON.stringify(cancelOtherPrincipal.body)).toBe(JSON.stringify(cancelNonexistent.body));

    // #4: Batch outbox:approve binds `{ outboxId, aliasId, action, payloadSha256 }` and renders it in summary!
    const pendingRow = h.broker.store.outbox.getById(pendingOutboxId);
    expect(pendingRow).not.toBeNull();
    const expectedPayloadHash = canonicalSha256Hex(pendingRow?.payload);
    const batchApproveChallenge = await ownerUnixRequest(
      h.socketPath,
      'POST',
      '/owner/stepup/challenges',
      {
        operation: 'stepup:batch',
        params: {
          operations: [{ op: 'outbox:approve', params: { outboxId: pendingOutboxId } }],
        },
      },
    );
    expect(batchApproveChallenge.status).toBe(200);
    const batchApproveChBody = batchApproveChallenge.body as {
      challengeId: string;
      summary: string;
      params: { operations: { op: string; params: Record<string, unknown> }[] };
    };
    expect(batchApproveChBody.params.operations[0]?.params).toEqual({
      outboxId: pendingOutboxId,
      aliasId: groupGId,
      action: 'send:text',
      payloadSha256: expectedPayloadHash,
    });
    expect(batchApproveChBody.summary).toContain(pendingOutboxId);
    expect(batchApproveChBody.summary).toContain(expectedPayloadHash.slice(0, 16));

    // Tampered payloadSha256 challenge fails batch outbox:approve with ERR_STEP_UP_INVALID!
    const badBatchApproveCh = await ownerUnixRequest(
      h.socketPath,
      'POST',
      '/owner/stepup/challenges',
      {
        operation: 'stepup:batch',
        params: {
          operations: [
            {
              op: 'outbox:approve',
              params: {
                outboxId: pendingOutboxId,
                aliasId: groupGId,
                action: 'send:text',
                payloadSha256: '0'.repeat(64),
              },
            },
          ],
        },
      },
    );
    const tamperedBatchApprove = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      operations: [{ op: 'outbox:approve', params: { outboxId: pendingOutboxId } }],
      stepUp: {
        challengeId: (badBatchApproveCh.body as { challengeId: string }).challengeId,
        passphrase: TEST_PASSPHRASE,
      },
    });
    expect(tamperedBatchApprove.status).toBe(403);
    expect((tamperedBatchApprove.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // #6: TOTP/MFA-only batch `mandate:renew` on an existing `auto` mandate omitting `approvalMode` is REJECTED!
    const autoMandateBody = {
      accountId: 'acct-reg',
      tokenIds: [unscopedL2.id],
      aliasIds: [aliasAId],
      actions: ['send:text'],
      budgetTotal: 5,
      approvalMode: 'auto',
      rateLimit: { count: 2, periodSeconds: 3600 },
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    };
    const autoMandateRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...autoMandateBody,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', autoMandateBody),
    });
    expect(autoMandateRes.status).toBe(201);
    const autoMandateId = (autoMandateRes.body as { mandate: { id: string } }).mandate.id;

    const mfaRenewBatch = {
      operations: [
        {
          op: 'mandate:renew',
          params: {
            previousMandateId: autoMandateId,
            expiresAt: new Date(Date.now() + 2 * 86_400_000).toISOString(),
          },
        },
      ],
    };
    const mfaRenewRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      ...mfaRenewBatch,
      stepUp: await createStepUpCred(h.socketPath, 'stepup:batch', mfaRenewBatch),
    });
    expect(mfaRenewRes.status).toBe(403);
    expect((mfaRenewRes.body as { code: string }).code).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');

    // #10 & #22: Token rotation preserves token-scoped blacklists AND preserves narrowing L1 permissionTier!
    const tokBlkRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: 'acct-reg',
      tokenId: unscopedL1.id,
      aliasId: aliasAId,
      scope: 'read',
      reason: 'token-scoped hide A',
    });
    expect(tokBlkRes.status).toBe(201);

    const rotateBody = {
      name: 'unscoped-l1-rotated',
      accountIds: ['acct-reg'],
      scopes: ['read'],
      expiresAt: null,
      replacesTokenId: unscopedL1.id,
    };
    const rotatedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...rotateBody,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', rotateBody),
    });
    expect(rotatedRes.status).toBe(201);
    const rotated = rotatedRes.body as { token: string; record: { id: string; permissionTier: string | null } };
    expect(rotated.record.permissionTier).toBe('L1');

    // Rotated token STILL has aliasAId hidden by the carried-over token-scoped blacklist!
    const rotatedListA = await agentHttpRequest(
      h.baseUrl,
      'GET',
      `/v1/messages?accountId=acct-reg&aliasId=${encodeURIComponent(aliasAId)}`,
      rotated.token,
    );
    expect(rotatedListA.status).toBe(200);
    expect((rotatedListA.body as { messages: unknown[] }).messages).toHaveLength(0);

    // #3 HIGH: Sidecar OwnerHttpBridge proxying over Unix socket `owner.sock` (compose.desktop.yaml topology)
    // MUST redact plaintext `wag_*` tokens on POST /owner/tokens and POST /owner/batch unless revealTokens === true!
    const sidecarPairingSecret = ['obp', 'sidecar_test_pairing_secret_0123456789abcdef'].join('_');
    const sidecarBridge = new OwnerHttpBridge({
      host: '127.0.0.1',
      port: 0,
      pairingSecret: sidecarPairingSecret,
      logger: createBrokerLogger({ level: 'silent' }),
      ownerHandler: (req, res) =>
        new Promise<void>((resolve) => {
          const headers: Record<string, string | string[]> = {};
          if (req.headers['content-type'] !== undefined) {
            headers['content-type'] = req.headers['content-type'];
          }
          if (req.headers['content-length'] !== undefined) {
            headers['content-length'] = req.headers['content-length'];
          }
          if (req.headers.accept !== undefined) {
            headers.accept = req.headers.accept;
          }
          const up = httpRequest(
            {
              socketPath: h.socketPath,
              method: req.method ?? 'GET',
              path: req.url ?? '/',
              headers,
            },
            (upRes) => {
              res.writeHead(upRes.statusCode ?? 502, upRes.headers);
              upRes.pipe(res);
              upRes.on('end', resolve);
              upRes.on('error', () => {
                res.end();
                resolve();
              });
            },
          );
          up.on('error', () => {
            if (!res.headersSent) {
              res.writeHead(502, { 'content-type': 'application/json' });
            }
            res.end(JSON.stringify({ code: 'ERR_TRANSPORT_DISCONNECTED' }));
            resolve();
          });
          req.pipe(up);
        }),
    });
    const sidecarStarted = await sidecarBridge.start();
    try {
      const pairRes = await fetch(`${sidecarStarted.baseUrl}/owner-bridge/pair`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sidecarPairingSecret}`,
        },
        body: '{}',
      });
      expect(pairRes.status).toBe(200);
      const { sessionSecret } = (await pairRes.json()) as { sessionSecret: string };

      // 3a. POST /owner/tokens without revealTokens -> REDACTED in sidecar!
      const sidecarTokBody = {
        name: 'sidecar-redacted-tok',
        accountIds: ['acct-reg'],
        scopes: ['read'],
        expiresAt: null,
        permissionTier: 'L1',
      };
      const sidecarTokRes = await fetch(`${sidecarStarted.baseUrl}/owner/tokens`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionSecret}`,
        },
        body: JSON.stringify({
          ...sidecarTokBody,
          stepUp: await createStepUpCred(h.socketPath, 'token:issue', sidecarTokBody),
        }),
      });
      expect(sidecarTokRes.status).toBe(201);
      const sidecarTokText = await sidecarTokRes.text();
      expect(sidecarTokText).not.toContain('wag_');
      const sidecarTokJson = JSON.parse(sidecarTokText) as {
        token: string | null;
        tokenRedacted?: boolean;
      };
      expect(sidecarTokJson.token).toBeNull();
      expect(sidecarTokJson.tokenRedacted).toBe(true);

      // 3b. POST /owner/tokens WITH revealTokens: true -> plaintext returned!
      const sidecarRevealBody = {
        name: 'sidecar-revealed-tok',
        accountIds: ['acct-reg'],
        scopes: ['read'],
        expiresAt: null,
        permissionTier: 'L1',
        revealTokens: true,
      };
      const sidecarRevealRes = await fetch(`${sidecarStarted.baseUrl}/owner/tokens`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionSecret}`,
        },
        body: JSON.stringify({
          ...sidecarRevealBody,
          stepUp: await createStepUpCred(h.socketPath, 'token:issue', sidecarRevealBody),
        }),
      });
      expect(sidecarRevealRes.status).toBe(201);
      const sidecarRevealJson = (await sidecarRevealRes.json()) as { token: string | null };
      expect(sidecarRevealJson.token).toMatch(/^wag_/);

      // 3c. POST /owner/batch without revealTokens -> REDACTED in sidecar!
      const sidecarBatchBody = {
        operations: [
          {
            op: 'token:issue',
            params: {
              id: 'tok_sidecar_batch_1',
              name: 'sidecar-batch-tok',
              accountIds: ['acct-reg'],
              scopes: ['read'],
              permissionTier: 'L1',
            },
          },
        ],
      };
      const sidecarBatchRes = await fetch(`${sidecarStarted.baseUrl}/owner/batch`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionSecret}`,
        },
        body: JSON.stringify({
          ...sidecarBatchBody,
          stepUp: await createStepUpCred(h.socketPath, 'stepup:batch', sidecarBatchBody),
        }),
      });
      expect(sidecarBatchRes.status).toBe(200);
      const sidecarBatchText = await sidecarBatchRes.text();
      expect(sidecarBatchText).not.toContain('wag_');
      const sidecarBatchJson = JSON.parse(sidecarBatchText) as {
        tokensRedacted?: boolean;
        results: { result: { token: string | null; tokenRedacted?: boolean } }[];
      };
      expect(sidecarBatchJson.tokensRedacted).toBe(true);
      expect(sidecarBatchJson.results[0]?.result.token).toBeNull();
      expect(sidecarBatchJson.results[0]?.result.tokenRedacted).toBe(true);
    } finally {
      await sidecarBridge.stop();
    }

    // #5 & #35: Summary sanitizer strips C1, bidi overrides/isolates, zero-width chars, and renders security-relevant fields!
    const dirtySummary = sanitizeSummaryText(
      'label=\u202Eevil\u2066\u200F\u200B\uFEFF\u0085safe',
    );
    expect(dirtySummary).toBe('label=evilsafe');

    const elevSummary = buildChallengeSummary('elevation:grant', {
      accountId: 'acct-reg',
      tokenId: 'tok_1',
      targetMode: 'all_except_blacklist',
      actions: ['send:text'],
      aliasIds: [],
      budgetTotal: 100,
      approvalMode: 'required',
      expiresAt: '2026-12-10T12:00:00.000Z',
      reason: 'urgent',
    });
    expect(elevSummary).toContain('targetMode="all_except_blacklist"');
    expect(elevSummary).toContain('budgetTotal=100');
    expect(elevSummary).toContain('approvalMode="required"');
    expect(elevSummary).toContain('reason="urgent"');

    const enrollSummary = buildChallengeSummary('stepup:enroll', {
      factorType: 'totp',
      label: 'backup',
      deactivateExisting: true,
    });
    expect(enrollSummary).toContain('deactivateExisting=true');

    // #13: Unconfigured passkeyAllowedOrigins rejects http://localhost:8795 by default,
    // AND removing an origin from broker config immediately revokes it for already-enrolled passkeys!
    const hNoOrigins = await setup();
    await hNoOrigins.initPassphrase();
    const unconfPk = createTestEs256Passkey({
      credentialId: 'cred_no_origin',
      origin: 'http://localhost:8795',
    });
    const unconfPop = (
      await ownerUnixRequest(hNoOrigins.socketPath, 'POST', '/owner/stepup/passkey/enroll-challenge', {
        publicKeySpkiBase64: unconfPk.publicKeySpkiBase64,
        coseAlgorithm: -7,
        rpId: unconfPk.rpId,
      })
    ).body as { popChallengeId: string; popChallenge: string };
    const unconfEnrollParams = computePasskeyEnrollCanonicalParams({
      label: 'unconf',
      deactivateExisting: false,
      credentialId: unconfPk.credentialId,
      rpId: unconfPk.rpId,
      coseAlgorithm: -7,
      publicKeySpkiSha256: unconfPk.publicKeySpkiSha256,
    });
    const unconfEnrollRes = await ownerUnixRequest(hNoOrigins.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passkey',
        label: 'unconf',
        credentialId: unconfPk.credentialId,
        rpId: unconfPk.rpId,
        coseAlgorithm: -7,
        publicKeySpkiBase64: unconfPk.publicKeySpkiBase64,
        popAssertion: {
          popChallengeId: unconfPop.popChallengeId,
          ...signTestWebAuthnAssertion(unconfPk, unconfPop.popChallenge, { nextSignCount: 1 }),
        },
      },
      deactivateExisting: false,
      stepUp: await createStepUpCred(hNoOrigins.socketPath, 'stepup:enroll', unconfEnrollParams),
    });
    expect(unconfEnrollRes.status).toBe(400);
    expect((unconfEnrollRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Enroll passkey on h with origin http://localhost:8795, then restart broker with ONLY http://localhost:8790
    const revokablePk = createTestEs256Passkey({
      credentialId: 'cred_origin_revoke',
      origin: 'http://localhost:8795',
    });
    await enrollTestPasskey(h.socketPath, revokablePk, {
      label: 'origin-revokable',
      deactivateExisting: false,
    });
    await h.broker.stop();

    const restartedBroker = createBrokerDaemon({
      dbPath: h.dbPath,
      blobsDir: h.blobsDir,
      backupsDir: h.backupsDir,
      ownerSocketPath: h.socketPath,
      bootstrapSecretFilePath: h.bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      passkeyAllowedOrigins: ['http://localhost:8790'],
      slots: [],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await restartedBroker.start();
    try {
      const revokedOriginCh = await ownerUnixRequest(
        h.socketPath,
        'POST',
        '/owner/stepup/challenges',
        {
          operation: 'backup:create',
          params: { filename: 'revoked-origin.db' },
        },
      );
      expect(revokedOriginCh.status).toBe(200);
      const revokedChBody = revokedOriginCh.body as {
        challengeId: string;
        webAuthnChallenge: string;
      };
      const revokedAssertRes = await ownerUnixRequest(
        h.socketPath,
        'POST',
        `/owner/stepup/challenges/${revokedChBody.challengeId}/assert`,
        signTestWebAuthnAssertion(revokablePk, revokedChBody.webAuthnChallenge),
      );
      expect(revokedAssertRes.status).toBe(403);
      expect((revokedAssertRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    } finally {
      await restartedBroker.stop();
    }
  });

  it('enforces table-driven R1 per-op per-field opHash tamper rejection across ALL 26 STEP_UP_GATED_OPS (#17)', async () => {
    const h = await setup({ factorChallengeRateLimitMax: 500 });
    await h.initPassphrase();

    interface OpTamperCase {
      readonly op: StepUpGatedOp;
      readonly baseParams: Record<string, unknown>;
      readonly mutations: readonly { readonly field: string; readonly value: unknown }[];
    }

    const cases: readonly OpTamperCase[] = [
      {
        op: 'mandate:create',
        baseParams: {
          accountId: 'acct1',
          tokenIds: ['tok_1'],
          aliasIds: ['als_1'],
          actions: ['send:text'],
          budgetTotal: 5,
          approvalMode: 'required',
          expiresAt: '2027-01-01T00:00:00.000Z',
          rateLimit: { count: 2, periodSeconds: 3600 },
          allowMultiAliasPersonal: false,
          allowUnthrottledPersonal: false,
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'tokenIds', value: ['tok_1', 'tok_2'] },
          { field: 'aliasIds', value: ['als_1', 'als_2'] },
          { field: 'actions', value: ['send:text', 'send:media'] },
          { field: 'budgetTotal', value: 50 },
          { field: 'approvalMode', value: 'auto' },
          { field: 'expiresAt', value: '2027-02-01T00:00:00.000Z' },
          { field: 'rateLimit', value: { count: 99, periodSeconds: 3600 } },
          { field: 'allowMultiAliasPersonal', value: true },
          { field: 'allowUnthrottledPersonal', value: true },
        ],
      },
      {
        op: 'mandate:renew',
        baseParams: {
          previousMandateId: 'mnd_1',
          tokenIds: ['tok_1'],
          aliasIds: ['als_1'],
          actions: ['send:text'],
          budgetTotal: 5,
          approvalMode: 'required',
          expiresAt: '2027-01-01T00:00:00.000Z',
          clearRateLimit: false,
          revokePrevious: true,
        },
        mutations: [
          { field: 'previousMandateId', value: 'mnd_2' },
          { field: 'tokenIds', value: ['tok_2'] },
          { field: 'aliasIds', value: ['als_2'] },
          { field: 'actions', value: ['send:media'] },
          { field: 'budgetTotal', value: 10 },
          { field: 'approvalMode', value: 'auto' },
          { field: 'expiresAt', value: '2027-03-01T00:00:00.000Z' },
          { field: 'clearRateLimit', value: true },
          { field: 'revokePrevious', value: false },
        ],
      },
      {
        op: 'policy:set',
        baseParams: {
          accountId: 'acct1',
          aliasId: null,
          profiles: ['read-only'],
          approvalDefault: 'required',
          quotas: { maxMessagesPerMinute: 10 },
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'aliasId', value: 'als_1' },
          { field: 'profiles', value: ['mandate-scoped'] },
          { field: 'approvalDefault', value: 'auto' },
          { field: 'quotas', value: { maxMessagesPerMinute: 100 } },
        ],
      },
      {
        op: 'token:issue',
        baseParams: {
          name: 'agent-1',
          accountIds: ['acct1'],
          scopes: ['read'],
          permissionTier: 'L1',
          writeCeiling: 'mandate',
          revealTokens: false,
          readAliasIds: ['als_1'],
          identityAliasIds: ['als_1'],
          replacesTokenId: 'tok_old',
          expiresAt: null,
        },
        mutations: [
          { field: 'name', value: 'agent-2' },
          { field: 'accountIds', value: ['acct1', 'acct2'] },
          { field: 'scopes', value: ['read', 'send:text'] },
          { field: 'permissionTier', value: 'L4' },
          { field: 'writeCeiling', value: 'known_chats' },
          { field: 'revealTokens', value: true },
          { field: 'readAliasIds', value: null },
          { field: 'identityAliasIds', value: null },
          { field: 'replacesTokenId', value: 'tok_other' },
          { field: 'expiresAt', value: '2027-01-01T00:00:00.000Z' },
        ],
      },
      {
        op: 'outbox:approve',
        baseParams: {
          outboxId: 'out_1',
          aliasId: 'als_1',
          action: 'send:text',
          payloadSha256: 'a'.repeat(64),
        },
        mutations: [
          { field: 'outboxId', value: 'out_2' },
          { field: 'aliasId', value: 'als_2' },
          { field: 'action', value: 'send:media' },
          { field: 'payloadSha256', value: 'b'.repeat(64) },
        ],
      },
      {
        op: 'account:link',
        baseParams: { accountId: 'acct1', mode: 'qr', phoneNumberE164: null },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'mode', value: 'pairing_code' },
          { field: 'phoneNumberE164', value: '+15551234567' },
        ],
      },
      {
        op: 'alias:add',
        baseParams: {
          accountId: 'acct1',
          alias: 'alice',
          jid: '15551110001@s.whatsapp.net',
          altJids: ['1110001@lid'],
          type: 'dm',
          displayName: 'Alice',
          allowlisted: false,
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'alias', value: 'bob' },
          { field: 'jid', value: '15551110002@s.whatsapp.net' },
          { field: 'altJids', value: ['2220002@lid'] },
          { field: 'type', value: 'group' },
          { field: 'displayName', value: 'Bob' },
          { field: 'allowlisted', value: true },
        ],
      },
      {
        op: 'alias:update',
        baseParams: {
          aliasId: 'als_1',
          alias: 'alice',
          jid: '15551110001@s.whatsapp.net',
          altJids: ['1110001@lid'],
          type: 'dm',
          displayName: 'Alice',
          allowlisted: false,
        },
        mutations: [
          { field: 'aliasId', value: 'als_2' },
          { field: 'alias', value: 'mallory' },
          { field: 'jid', value: '15551110099@s.whatsapp.net' },
          { field: 'altJids', value: ['9990001@lid'] },
          { field: 'type', value: 'group' },
          { field: 'displayName', value: 'Mallory' },
          { field: 'allowlisted', value: true },
        ],
      },
      {
        op: 'alias:remove',
        baseParams: { aliasId: 'als_1' },
        mutations: [{ field: 'aliasId', value: 'als_2' }],
      },
      {
        op: 'account:unlink',
        baseParams: { accountId: 'acct1' },
        mutations: [{ field: 'accountId', value: 'acct2' }],
      },
      {
        op: 'media:stage',
        baseParams: {
          accountId: 'acct1',
          tokenId: 'tok_1',
          mimeType: 'image/png',
          fileName: 'a.png',
          sha256: 'c'.repeat(64),
          sizeBytes: 123,
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'tokenId', value: 'tok_2' },
          { field: 'mimeType', value: 'application/pdf' },
          { field: 'fileName', value: 'b.pdf' },
          { field: 'sha256', value: 'd'.repeat(64) },
          { field: 'sizeBytes', value: 456 },
        ],
      },
      {
        op: 'backup:create',
        baseParams: { filename: 'backup-1.db' },
        mutations: [{ field: 'filename', value: 'backup-2.db' }],
      },
      {
        op: 'outbox:resolve',
        baseParams: { outboxId: 'out_1', status: 'delivered' },
        mutations: [
          { field: 'outboxId', value: 'out_2' },
          { field: 'status', value: 'failed' },
        ],
      },
      {
        op: 'stepup:enroll',
        baseParams: {
          factorType: 'passkey',
          label: 'pk-1',
          deactivateExisting: false,
          credentialId: 'cred_1',
          rpId: 'localhost',
          coseAlgorithm: -7,
          publicKeySpkiSha256: 'e'.repeat(64),
          allowedOrigins: ['http://localhost:8790'],
          transports: ['usb'],
        },
        mutations: [
          { field: 'label', value: 'pk-2' },
          { field: 'deactivateExisting', value: true },
          { field: 'credentialId', value: 'cred_2' },
          { field: 'rpId', value: 'example.com' },
          { field: 'coseAlgorithm', value: -8 },
          { field: 'publicKeySpkiSha256', value: 'f'.repeat(64) },
          { field: 'allowedOrigins', value: ['http://localhost:8795'] },
          { field: 'transports', value: ['internal'] },
        ],
      },
      {
        op: 'group:create',
        baseParams: {
          accountId: 'acct1',
          subject: 'Team',
          alias: 'team',
          participants: ['15551110001@s.whatsapp.net'],
          allowlisted: false,
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'subject', value: 'Other' },
          { field: 'alias', value: 'other' },
          { field: 'participants', value: ['15551110002@s.whatsapp.net'] },
          { field: 'allowlisted', value: true },
        ],
      },
      {
        op: 'account:update',
        baseParams: {
          accountId: 'acct1',
          role: 'bot',
          readMode: 'whitelist',
          writeScope: 'mandate',
          openApproval: 'required',
          mediaApproval: 'required',
          sendQuota: { perHour: 30 },
          allowUnresolvedLidAutoAlias: false,
          purgeAutoAliases: false,
          displayName: 'Work',
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'role', value: 'personal' },
          { field: 'readMode', value: 'all_except_blacklist' },
          { field: 'writeScope', value: 'known_chats' },
          { field: 'openApproval', value: 'auto' },
          { field: 'mediaApproval', value: 'auto' },
          { field: 'sendQuota', value: { perHour: 3000 } },
          { field: 'allowUnresolvedLidAutoAlias', value: true },
          { field: 'purgeAutoAliases', value: true },
          { field: 'displayName', value: 'Personal' },
        ],
      },
      {
        op: 'blacklist:remove',
        baseParams: { blacklistId: 'blk_1' },
        mutations: [{ field: 'blacklistId', value: 'blk_2' }],
      },
      {
        op: 'blacklist:purge',
        baseParams: {
          accountId: 'acct1',
          aliasId: 'als_1',
          jids: ['15551110001@s.whatsapp.net'],
          scope: 'read',
          purge: true,
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'aliasId', value: 'als_2' },
          { field: 'jids', value: ['15551110002@s.whatsapp.net'] },
          { field: 'scope', value: 'both' },
        ],
      },
      {
        op: 'elevation:grant',
        baseParams: {
          accountId: 'acct1',
          tokenId: 'tok_1',
          actions: ['send:text'],
          targetMode: 'whitelist',
          aliasIds: ['als_1'],
          budgetTotal: 5,
          approvalMode: 'required',
          rateLimit: { count: 2, periodSeconds: 3600 },
          expiresAt: '2026-12-10T12:00:00.000Z',
          reason: 'ops',
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'tokenId', value: 'tok_2' },
          { field: 'actions', value: ['send:text', 'send:media'] },
          { field: 'targetMode', value: 'all_except_blacklist' },
          { field: 'aliasIds', value: ['als_1', 'als_2'] },
          { field: 'budgetTotal', value: 50 },
          { field: 'approvalMode', value: 'auto' },
          { field: 'rateLimit', value: null },
          { field: 'expiresAt', value: '2026-12-10T13:00:00.000Z' },
          { field: 'reason', value: 'tampered' },
        ],
      },
      {
        op: 'stepup:batch',
        baseParams: {
          batchId: 'batch_1',
          revealTokens: false,
          operations: [
            {
              op: 'outbox:approve',
              params: {
                outboxId: 'out_1',
                aliasId: 'als_1',
                action: 'send:text',
                payloadSha256: 'a'.repeat(64),
              },
            },
          ],
        },
        mutations: [
          { field: 'batchId', value: 'batch_2' },
          { field: 'revealTokens', value: true },
          {
            field: 'operations',
            value: [
              {
                op: 'outbox:approve',
                params: {
                  outboxId: 'out_1',
                  aliasId: 'als_1',
                  action: 'send:text',
                  payloadSha256: 'b'.repeat(64),
                },
              },
            ],
          },
        ],
      },
      {
        op: 'stepup:revoke',
        baseParams: { factorId: 'fac_1' },
        mutations: [{ field: 'factorId', value: 'fac_2' }],
      },
      {
        op: 'token:update_tier',
        baseParams: { tokenId: 'tok_1', permissionTier: 'L3' },
        mutations: [
          { field: 'tokenId', value: 'tok_2' },
          { field: 'permissionTier', value: 'L4' },
        ],
      },
      {
        op: 'token:update_ceiling',
        baseParams: { tokenId: 'tok_1', writeCeiling: 'known_chats' },
        mutations: [
          { field: 'tokenId', value: 'tok_2' },
          { field: 'writeCeiling', value: 'mandate' },
        ],
      },
      {
        op: 'account:identity',
        baseParams: {
          accountId: 'acct1',
          pnJid: '15550001111@s.whatsapp.net',
          lidJid: '1110001@lid',
          status: 'connected',
        },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'pnJid', value: '15550002222@s.whatsapp.net' },
          { field: 'lidJid', value: '2220002@lid' },
          { field: 'status', value: 'disconnected' },
        ],
      },
      {
        op: 'chat:backfill-all',
        baseParams: { accountId: 'acct1', countPerChat: 50 },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'countPerChat', value: 51 },
          { field: 'allAvailable', value: true },
        ],
      },
      {
        op: 'chat:backfill',
        baseParams: { accountId: 'acct1', alias: 'alice', count: 50 },
        mutations: [
          { field: 'accountId', value: 'acct2' },
          { field: 'alias', value: 'bob' },
          { field: 'count', value: 51 },
        ],
      },
    ];

    // Assert complete coverage of ALL 26 STEP_UP_GATED_OPS!
    expect(cases.map((c) => c.op).sort()).toEqual([...STEP_UP_GATED_OPS].sort());
    expect(STEP_UP_GATED_OPS).toHaveLength(26);

    for (const tc of cases) {
      const baseHash = computeStepUpOpHash(tc.op, tc.baseParams);
      for (const mut of tc.mutations) {
        h.broker.store.database.db
          .prepare('UPDATE stepup_factors SET failed_attempts = 0, locked_until = NULL')
          .run();
        const tamperedParams = { ...tc.baseParams, [mut.field]: mut.value };
        const tamperedHash = computeStepUpOpHash(tc.op, tamperedParams);
        expect(tamperedHash).not.toBe(baseHash);

        const ch = await h.broker.stepUp.createChallenge({
          operation: tc.op,
          params: tc.baseParams,
        });
        expect(() =>
          h.broker.stepUp.verifyOperationStepUp({
            operation: tc.op,
            params: tamperedParams,
            stepUp: { challengeId: ch.challengeId, passphrase: TEST_PASSPHRASE },
          }),
        ).toThrow(/different operation or parameters|ERR_STEP_UP_INVALID/i);
      }
    }
  });
});
