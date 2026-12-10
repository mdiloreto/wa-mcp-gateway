import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import {
  GATEWAY_V1_3_CAPABILITIES,
  canonicalSha256Hex,
  type WebAuthnAssertion,
} from '@wa-mcp-gateway/core-contracts';
import {
  WEBAUTHN_FLAG_BE,
  WEBAUTHN_FLAG_UP,
  WEBAUTHN_FLAG_UV,
  computePasskeyEnrollCanonicalParams,
} from '@wa-mcp-gateway/policy-guard';
import { afterEach, describe, expect, it } from 'vitest';
import {
  OwnerHttpBridge,
  buildBrokerOptionsFromEnv,
  createBrokerLogger,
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

  const canonicalParams = computePasskeyEnrollCanonicalParams({
    label,
    deactivateExisting,
    credentialId: passkey.credentialId,
    rpId: passkey.rpId,
    coseAlgorithm: -7,
    publicKeySpkiSha256: passkey.publicKeySpkiSha256,
  });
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
    const h = await setup();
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
    const hFallback = await setup({ allowAcrFallback: true });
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
    const hDeviceBound = await setup({ requireDeviceBoundPasskey: true });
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
    expect(envOpts.passkeyAllowedOrigins).toContain('http://localhost:8790');
    expect(envOpts.passkeyAllowedOrigins).toContain('https://mybox.tail1234.ts.net');

    // Verify no non-notice outbox messages were dispatched during rolled-back batch
    expect(slot1.sentTexts.filter((t) => !t.outboxId.startsWith('oob_notice_'))).toHaveLength(0);
  });
});
