import {
  GatewayError,
  type WebAuthnAssertion,
  type WebAuthnCoseAlgorithm,
} from '@wa-mcp-gateway/core-contracts';
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  StepUpEngine,
  WEBAUTHN_FLAG_AT,
  WEBAUTHN_FLAG_BE,
  WEBAUTHN_FLAG_BS,
  WEBAUTHN_FLAG_ED,
  WEBAUTHN_FLAG_UP,
  WEBAUTHN_FLAG_UV,
  computePasskeyEnrollCanonicalParams,
  computeStepUpOpHash,
  computeWebAuthnPopChallenge,
  computeWebAuthnStepUpChallenge,
  generateTotpCode,
  parseAndValidatePasskeySpki,
  validatePasskeyRpId,
  verifyWebAuthnAssertion,
} from '../src/index.js';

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

interface GeneratedTestKey {
  readonly privateKey: KeyObject;
  readonly publicKeySpkiBase64: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
}

function generateTestKey(alg: WebAuthnCoseAlgorithm): GeneratedTestKey {
  if (alg === -7) {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
    return {
      privateKey,
      publicKeySpkiBase64: spkiDer.toString('base64'),
      coseAlgorithm: -7,
    };
  }
  if (alg === -8) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
    return {
      privateKey,
      publicKeySpkiBase64: spkiDer.toString('base64'),
      coseAlgorithm: -8,
    };
  }
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  return {
    privateKey,
    publicKeySpkiBase64: spkiDer.toString('base64'),
    coseAlgorithm: -257,
  };
}

function buildAssertion(params: {
  readonly key: GeneratedTestKey;
  readonly rawId: string;
  readonly challenge: string;
  readonly rpId: string;
  readonly origin: string;
  readonly flags?: number;
  readonly signCount?: number;
  readonly type?: string;
  readonly crossOrigin?: boolean;
  readonly extensionBytes?: Buffer;
  readonly ecdsaEncoding?: 'der' | 'ieee-p1363';
}): WebAuthnAssertion {
  const clientDataObj: Record<string, unknown> = {
    type: params.type ?? 'webauthn.get',
    challenge: params.challenge,
    origin: params.origin,
  };
  if (params.crossOrigin !== undefined) {
    clientDataObj.crossOrigin = params.crossOrigin;
  }
  const clientDataBuf = Buffer.from(JSON.stringify(clientDataObj), 'utf8');

  const rpIdHash = createHash('sha256').update(params.rpId, 'utf8').digest();
  const flags = params.flags ?? (WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(params.signCount ?? 1, 0);

  const authDataParts = [rpIdHash, Buffer.from([flags]), signCountBuf];
  if (params.extensionBytes !== undefined) {
    authDataParts.push(params.extensionBytes);
  }
  const authDataBuf = Buffer.concat(authDataParts);
  const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
  const signedData = Buffer.concat([authDataBuf, clientDataHash]);

  let sigBuf: Buffer;
  if (params.key.coseAlgorithm === -7) {
    sigBuf = cryptoSign(
      'sha256',
      signedData,
      { key: params.key.privateKey, dsaEncoding: params.ecdsaEncoding ?? 'der' },
    );
  } else if (params.key.coseAlgorithm === -8) {
    sigBuf = cryptoSign(null, signedData, params.key.privateKey);
  } else {
    sigBuf = cryptoSign('sha256', signedData, params.key.privateKey);
  }

  return {
    rawId: params.rawId,
    clientDataJSON: clientDataBuf.toString('base64url'),
    authenticatorData: authDataBuf.toString('base64url'),
    signature: sigBuf.toString('base64url'),
  };
}

describe('Pure node:crypto WebAuthn Verifier (C3, H9, M8, L1)', () => {
  const es256Key = generateTestKey(-7);
  const ed25519Key = generateTestKey(-8);
  const rs256Key = generateTestKey(-257);

  it('validates SPKI key/algorithm consistency strictly and rejects weak RSA-1024 and mismatched curves (L1)', () => {
    const parsedEs = parseAndValidatePasskeySpki(es256Key.publicKeySpkiBase64, -7);
    expect(parsedEs.keyObject.asymmetricKeyType).toBe('ec');
    expect(parsedEs.spkiSha256Hex).toMatch(/^[0-9a-f]{64}$/);

    const parsedEd = parseAndValidatePasskeySpki(ed25519Key.publicKeySpkiBase64, -8);
    expect(parsedEd.keyObject.asymmetricKeyType).toBe('ed25519');

    const parsedRsa = parseAndValidatePasskeySpki(rs256Key.publicKeySpkiBase64, -257);
    expect(parsedRsa.keyObject.asymmetricKeyType).toBe('rsa');

    // Cross-algorithm mismatches rejected
    expectGatewayError(
      () => parseAndValidatePasskeySpki(es256Key.publicKeySpkiBase64, -8),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () => parseAndValidatePasskeySpki(ed25519Key.publicKeySpkiBase64, -7),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () => parseAndValidatePasskeySpki(rs256Key.publicKeySpkiBase64, -7),
      'ERR_VALIDATION',
    );

    // Non-P-256 curve (P-384) rejected for ES256 (-7)
    const p384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const p384Base64 = p384.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    expectGatewayError(() => parseAndValidatePasskeySpki(p384Base64, -7), 'ERR_VALIDATION');

    // Weak RSA-1024 rejected for RS256 (-257)
    const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const rsa1024Base64 = rsa1024.publicKey
      .export({ format: 'der', type: 'spki' })
      .toString('base64');
    expectGatewayError(() => parseAndValidatePasskeySpki(rsa1024Base64, -257), 'ERR_VALIDATION');
  });

  it('validates passkey rpId strictly, rejecting IP literals, schemes, ports, paths, and whitespace', () => {
    expect(validatePasskeyRpId('localhost')).toBe('localhost');
    expect(validatePasskeyRpId('  LocalHost  ')).toBe('localhost');
    expect(validatePasskeyRpId('gateway.tail1234.ts.net')).toBe('gateway.tail1234.ts.net');
    expect(
      validatePasskeyRpId('gateway.tail1234.ts.net', ['localhost', 'gateway.tail1234.ts.net']),
    ).toBe('gateway.tail1234.ts.net');

    const invalidRpIds = [
      '',
      '   ',
      '127.0.0.1',
      '::1',
      '[::1]',
      'https://localhost',
      'localhost:8443',
      'localhost/owner',
      'bad host.example.com',
      'example.com:443',
      'singlelabel',
      '.leading.example.com',
      'trailing.example.com.',
      'double..dot.example.com',
      '192.168.1.10',
    ];
    for (const bad of invalidRpIds) {
      expectGatewayError(() => validatePasskeyRpId(bad), 'ERR_VALIDATION');
    }

    expectGatewayError(
      () => validatePasskeyRpId('other.example.com', ['localhost']),
      'ERR_VALIDATION',
    );
  });

  it('verifies valid ES256 (DER), Ed25519 (EdDSA), and RS256 (RSA-2048) assertions including ED extension bytes', () => {
    const rpId = 'localhost';
    const origin = 'http://localhost:8787';
    const opHash = computeStepUpOpHash('elevation:grant', { accountId: 'acc_1' });
    const challenge = computeWebAuthnStepUpChallenge('chg_1', '0123456789abcdef', opHash);

    for (const key of [es256Key, ed25519Key, rs256Key]) {
      const assertion = buildAssertion({
        key,
        rawId: `cred_${key.coseAlgorithm}`,
        challenge,
        rpId,
        origin,
        flags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_ED,
        signCount: 5,
        extensionBytes: Buffer.from([0xa1, 0x63, 0x66, 0x6f, 0x6f, 0xf5]),
      });

      const verified = verifyWebAuthnAssertion({
        assertion,
        expectedCredentialId: `cred_${key.coseAlgorithm}`,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        allowedOrigins: [origin],
        publicKeySpkiBase64: key.publicKeySpkiBase64,
        coseAlgorithm: key.coseAlgorithm,
        storedSignCount: 4,
      });

      expect(verified).toEqual({
        verified: true,
        acr: 'phishing_resistant',
        newSignCount: 5,
        backupEligible: false,
        backupState: false,
      });
    }
  });

  it('rejects raw IEEE P1363 ECDSA signatures and accepts only strict ASN.1 DER for ES256 (L1)', () => {
    const rpId = 'localhost';
    const origin = 'http://localhost:8787';
    const challenge = computeWebAuthnPopChallenge(
      'pop_1',
      'nonce_hex_1234',
      parseAndValidatePasskeySpki(es256Key.publicKeySpkiBase64, -7).spkiSha256Hex,
    );

    const p1363Assertion = buildAssertion({
      key: es256Key,
      rawId: 'cred_es256',
      challenge,
      rpId,
      origin,
      ecdsaEncoding: 'ieee-p1363',
    });

    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: p1363Assertion,
          expectedCredentialId: 'cred_es256',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );
  });

  it('rejects wrong rpIdHash, UP=0, UV=0, AT=1 (M8), crossOrigin=true, wrong type, and port-wildcard origins (H9)', () => {
    const rpId = 'localhost';
    const origin = 'http://localhost:8787';
    const challenge = computeWebAuthnStepUpChallenge('chg_flags', 'nonce1', 'a'.repeat(64));

    // Wrong rpIdHash
    const wrongRp = buildAssertion({
      key: es256Key,
      rawId: 'cred_1',
      challenge,
      rpId: 'evil.example.com',
      origin,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: wrongRp,
          expectedCredentialId: 'cred_1',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // UP=0 rejected
    const noUp = buildAssertion({
      key: es256Key,
      rawId: 'cred_1',
      challenge,
      rpId,
      origin,
      flags: WEBAUTHN_FLAG_UV,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: noUp,
          expectedCredentialId: 'cred_1',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // UV=0 rejected
    const noUv = buildAssertion({
      key: es256Key,
      rawId: 'cred_1',
      challenge,
      rpId,
      origin,
      flags: WEBAUTHN_FLAG_UP,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: noUv,
          expectedCredentialId: 'cred_1',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // AT=1 rejected on assertion (M8)
    const withAt = buildAssertion({
      key: es256Key,
      rawId: 'cred_1',
      challenge,
      rpId,
      origin,
      flags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_AT,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: withAt,
          expectedCredentialId: 'cred_1',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // crossOrigin: true rejected
    const crossOrigin = buildAssertion({
      key: es256Key,
      rawId: 'cred_1',
      challenge,
      rpId,
      origin,
      crossOrigin: true,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: crossOrigin,
          expectedCredentialId: 'cred_1',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // Port wildcard / different port origin rejected (exact origin match only — H9)
    const wrongPortOrigin = buildAssertion({
      key: es256Key,
      rawId: 'cred_1',
      challenge,
      rpId,
      origin: 'http://localhost:9999',
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: wrongPortOrigin,
          expectedCredentialId: 'cred_1',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin, 'http://localhost:*'],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );
  });

  it('enforces signCount rollback rejection, 0->0 synced passkeys, requireDeviceBound (BE=1), and tampered challenge/rawId', () => {
    const rpId = 'localhost';
    const origin = 'http://localhost:8787';
    const opHash = computeStepUpOpHash('policy:set', { accountId: 'acc_1' });
    const challenge = computeWebAuthnStepUpChallenge('chg_cnt', 'nonce_abc', opHash);

    // Synced passkey 0 -> 0 accepted when requireDeviceBound is false
    const syncedAssertion = buildAssertion({
      key: ed25519Key,
      rawId: 'cred_synced',
      challenge,
      rpId,
      origin,
      flags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BE | WEBAUTHN_FLAG_BS,
      signCount: 0,
    });
    const syncedRes = verifyWebAuthnAssertion({
      assertion: syncedAssertion,
      expectedCredentialId: 'cred_synced',
      expectedChallenge: challenge,
      expectedRpId: rpId,
      allowedOrigins: [origin],
      publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
      coseAlgorithm: -8,
      storedSignCount: 0,
      requireDeviceBound: false,
    });
    expect(syncedRes).toEqual({
      verified: true,
      acr: 'phishing_resistant',
      newSignCount: 0,
      backupEligible: true,
      backupState: true,
    });

    // requireDeviceBound: true rejects BE=1 with ERR_STEP_UP_ASSURANCE_TOO_LOW
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: syncedAssertion,
          expectedCredentialId: 'cred_synced',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
          coseAlgorithm: -8,
          storedSignCount: 0,
          requireDeviceBound: true,
        }),
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
    );

    // signCount rollback (stored=5, new=5 or new=4) rejected
    const staleCounter = buildAssertion({
      key: ed25519Key,
      rawId: 'cred_hw',
      challenge,
      rpId,
      origin,
      signCount: 5,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: staleCounter,
          expectedCredentialId: 'cred_hw',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
          coseAlgorithm: -8,
          storedSignCount: 5,
        }),
      'ERR_STEP_UP_INVALID',
    );
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: staleCounter,
          expectedCredentialId: 'cred_hw',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
          coseAlgorithm: -8,
          storedSignCount: 6,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // Tampered opHash, challengeNonce, or rawId rejected
    const tamperedOpChallenge = computeWebAuthnStepUpChallenge(
      'chg_cnt',
      'nonce_abc',
      computeStepUpOpHash('policy:set', { accountId: 'acc_2' }),
    );
    const tamperedNonceChallenge = computeWebAuthnStepUpChallenge('chg_cnt', 'nonce_xyz', opHash);

    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: syncedAssertion,
          expectedCredentialId: 'cred_synced',
          expectedChallenge: tamperedOpChallenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
          coseAlgorithm: -8,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: syncedAssertion,
          expectedCredentialId: 'cred_synced',
          expectedChallenge: tamperedNonceChallenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
          coseAlgorithm: -8,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: { ...syncedAssertion, rawId: 'cred_other' },
          expectedCredentialId: 'cred_synced',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: ed25519Key.publicKeySpkiBase64,
          coseAlgorithm: -8,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );
  });

  it('integrates passkey PoP enrollment (key-bound opHash C3/R12) and WebAuthn challenge verification inside StepUpEngine', () => {
    const origin = 'http://localhost:8787';
    const engine = new StepUpEngine({
      allowedOrigins: [origin],
      allowedRpIds: ['localhost'],
    });
    const bootstrap = engine.initBootstrap();
    const t0 = new Date('2026-06-01T12:00:00.000Z');

    const totpEnrolled = engine.bootstrapInit({
      bootstrapSecret: bootstrap.plaintextSecret,
      factor: { factorType: 'totp', label: 'initial-totp' },
      now: t0,
    });
    const totpSecret = totpEnrolled.totpProvisioning?.secretBase32 ?? '';

    const parsedSpki = parseAndValidatePasskeySpki(es256Key.publicKeySpkiBase64, -7);
    const popChallenge = engine.createPasskeyPopChallenge({
      publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
      coseAlgorithm: -7,
      rpId: 'localhost',
      now: t0,
    });
    const popAssertion = buildAssertion({
      key: es256Key,
      rawId: 'cred_touchid_1',
      challenge: popChallenge.webAuthnChallenge,
      rpId: 'localhost',
      origin,
      flags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BE,
      signCount: 1,
    });

    const enrollParams = computePasskeyEnrollCanonicalParams({
      label: 'macbook-touchid',
      deactivateExisting: false,
      credentialId: 'cred_touchid_1',
      rpId: 'localhost',
      coseAlgorithm: -7,
      publicKeySpkiSha256: parsedSpki.spkiSha256Hex,
    });

    const enrollCh = engine.createChallenge({
      operation: 'stepup:enroll',
      params: enrollParams,
      now: t0,
    });
    const totpCode = generateTotpCode(totpSecret, { timestampMs: t0.getTime() });

    const passkeyEnrolled = engine.enrollFactorWithStepUp({
      challengeId: enrollCh.id,
      code: totpCode,
      deactivateExisting: false,
      newFactor: {
        factorType: 'passkey',
        label: 'macbook-touchid',
        credentialId: 'cred_touchid_1',
        rpId: 'localhost',
        coseAlgorithm: -7,
        publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
        popChallengeId: popChallenge.id,
        popAssertion,
      },
      now: t0,
    });

    expect(passkeyEnrolled.factor.factorType).toBe('passkey');
    expect(passkeyEnrolled.factor.publicKeySpkiSha256).toBe(parsedSpki.spkiSha256Hex);
    expect(passkeyEnrolled.factor.signCount).toBe(1);
    expect(passkeyEnrolled.factor.backupEligible).toBe(true);
    expect(passkeyEnrolled.factor.backupState).toBe(false);
    expect(engine.hasActivePasskey()).toBe(true);

    // Once passkey is active, TOTP challenge creation fails with ERR_STEP_UP_ASSURANCE_TOO_LOW
    expectGatewayError(
      () =>
        engine.createChallenge({
          operation: 'elevation:grant',
          params: { accountId: 'acc_1' },
          factorId: totpEnrolled.factor.id,
          now: t0,
        }),
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
    );

    // Default challenge selects passkey and computes webAuthnChallenge + challengeNonce + paramsJson
    const chPasskey = engine.createChallenge({
      operation: 'elevation:grant',
      params: { accountId: 'acc_1', budgetTotal: 5 },
      now: t0,
    });
    expect(chPasskey.factorId).toBe(passkeyEnrolled.factor.id);
    expect(chPasskey.challengeNonce).toMatch(/^[0-9a-f]{32}$/);
    expect(chPasskey.paramsJson).toBe('{"accountId":"acc_1","budgetTotal":5}');
    expect(chPasskey.webAuthnChallenge).toBe(
      computeWebAuthnStepUpChallenge(chPasskey.id, chPasskey.challengeNonce, chPasskey.opHash),
    );

    const assertion = buildAssertion({
      key: es256Key,
      rawId: 'cred_touchid_1',
      challenge: chPasskey.webAuthnChallenge ?? '',
      rpId: 'localhost',
      origin,
      signCount: 2,
    });

    const verified = engine.verifyChallenge({
      challengeId: chPasskey.id,
      operation: 'elevation:grant',
      params: { budgetTotal: 5, accountId: 'acc_1' },
      webAuthnAssertion: assertion,
      now: t0,
    });
    expect(verified.verified).toBe(true);
    expect(verified.acr).toBe('phishing_resistant');
    expect(verified.method).toBe('webauthn');
    expect(verified.factorType).toBe('passkey');
  });

  it('rejects weak RSA exponents (e=1 / e=3), Ed448, RSA-PSS, invalid BS=1&&BE=0 flags, malformed DER signatures, and origin port/trailing-slash mismatches (#17, #19, #20)', () => {
    // #19: Reject RSA public keys with publicExponent !== 65537 (e.g., e=1 or e=3)
    const baseRsaJwk = createPublicKey({
      key: Buffer.from(rs256Key.publicKeySpkiBase64, 'base64'),
      format: 'der',
      type: 'spki',
    }).export({ format: 'jwk' });
    const weakRsaExp1Spki = createPublicKey({
      key: { ...baseRsaJwk, e: 'AQ' }, // e = 1
      format: 'jwk',
    })
      .export({ format: 'der', type: 'spki' })
      .toString('base64');
    expectGatewayError(
      () => parseAndValidatePasskeySpki(weakRsaExp1Spki, -257),
      'ERR_VALIDATION',
    );

    const weakRsaExp3Spki = createPublicKey({
      key: { ...baseRsaJwk, e: 'Aw' }, // e = 3
      format: 'jwk',
    })
      .export({ format: 'der', type: 'spki' })
      .toString('base64');
    expectGatewayError(
      () => parseAndValidatePasskeySpki(weakRsaExp3Spki, -257),
      'ERR_VALIDATION',
    );

    // #17: Reject Ed448 for COSE -8 and RSA-PSS SPKI for COSE -257
    const ed448Spki = generateKeyPairSync('ed448')
      .publicKey.export({ format: 'der', type: 'spki' })
      .toString('base64');
    expectGatewayError(() => parseAndValidatePasskeySpki(ed448Spki, -8), 'ERR_VALIDATION');

    const rsaPssSpki = generateKeyPairSync('rsa-pss', {
      modulusLength: 2048,
      hashAlgorithm: 'sha256',
      mgf1HashAlgorithm: 'sha256',
    })
      .publicKey.export({ format: 'der', type: 'spki' })
      .toString('base64');
    expectGatewayError(() => parseAndValidatePasskeySpki(rsaPssSpki, -257), 'ERR_VALIDATION');

    const origin = 'http://localhost:8787';
    const rpId = 'localhost';
    const challenge = computeWebAuthnStepUpChallenge('chg_edge', 'nonce_edge', 'a'.repeat(64));

    // #20: Reject BS=1 && BE=0 invalid flag combination
    const bsWithoutBe = buildAssertion({
      key: es256Key,
      rawId: 'cred_flags',
      challenge,
      rpId,
      origin,
      flags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BS,
      signCount: 1,
    });
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: bsWithoutBe,
          expectedCredentialId: 'cred_flags',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // #17: Reject trailing bytes, non-minimal sequence length, and unnecessary zero-padding in DER ECDSA signature
    const validEs256 = buildAssertion({
      key: es256Key,
      rawId: 'cred_der',
      challenge,
      rpId,
      origin,
      signCount: 1,
    });
    const validSigBuf = Buffer.from(validEs256.signature, 'base64url');
    const trailingByteSig = Buffer.concat([validSigBuf, Buffer.from([0x00])]).toString('base64url');
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: { ...validEs256, signature: trailingByteSig },
          expectedCredentialId: 'cred_der',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // Non-minimal 0x81 length encoding for a short sequence (< 128 bytes)
    const nonMinimalLenSig = Buffer.concat([
      Buffer.from([0x30, 0x81, validSigBuf.byteLength - 2]),
      validSigBuf.subarray(2),
    ]).toString('base64url');
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: { ...validEs256, signature: nonMinimalLenSig },
          expectedCredentialId: 'cred_der',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // Unnecessary leading 0x00 padding on r INTEGER (r = 0x00 0x01, s = 0x01)
    const zeroPaddedIntSig = Buffer.from([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]).toString(
      'base64url',
    );
    expectGatewayError(
      () =>
        verifyWebAuthnAssertion({
          assertion: { ...validEs256, signature: zeroPaddedIntSig },
          expectedCredentialId: 'cred_der',
          expectedChallenge: challenge,
          expectedRpId: rpId,
          allowedOrigins: [origin],
          publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
          coseAlgorithm: -7,
          storedSignCount: 0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // #17: Reject origin port mismatch and trailing slash variant
    for (const badOrigin of ['http://localhost:8788', 'http://localhost:8787/', 'https://localhost:8787']) {
      const badOriginAssertion = buildAssertion({
        key: es256Key,
        rawId: 'cred_origin',
        challenge,
        rpId,
        origin: badOrigin,
        signCount: 1,
      });
      expectGatewayError(
        () =>
          verifyWebAuthnAssertion({
            assertion: badOriginAssertion,
            expectedCredentialId: 'cred_origin',
            expectedChallenge: challenge,
            expectedRpId: rpId,
            allowedOrigins: [origin],
            publicKeySpkiBase64: es256Key.publicKeySpkiBase64,
            coseAlgorithm: -7,
            storedSignCount: 0,
          }),
        'ERR_STEP_UP_INVALID',
      );
    }
  });
});
