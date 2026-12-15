import {
  GatewayError,
  SHA256_HEX_REGEX,
  TokenIntrospectResponseSchema,
} from '@wa-mcp-gateway/core-contracts';
import { describe, expect, it } from 'vitest';
import {
  CAPABILITY_TOKEN_ENTROPY_BITS,
  STEP_UP_CHALLENGE_TTL_MS,
  STEP_UP_GATED_OPS,
  STEP_UP_MAX_ATTEMPTS,
  StepUpEngine,
  assertAliasReadable,
  assertAliasesReadable,
  assertOutboxItemAccessible,
  canAccessOutboxItem,
  canProjectParticipantAlias,
  computeStepUpOpHash,
  derivePassphraseKey,
  encodeBase32,
  generateCapabilityToken,
  generateOobStepUpCode,
  generateTotpCode,
  hashCapabilityToken,
  introspectCapabilityToken,
  isStepUpGatedOp,
  resolveAuthorizedReadAliases,
  resolveTokenPrincipalId,
  validateTokenAliasGrants,
  verifyCapabilityToken,
  verifyCapabilityTokenHash,
  verifyOobStepUpCode,
  verifyPassphrase,
  verifyTotpCode,
  type PolicyTokenRecord,
  type StepUpOobDeliveryPayload,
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

describe('Capability Tokens (256-bit + SHA-256 + Constant-Time Verification)', () => {
  it('generates 256-bit random tokens in base64url and hex formats and verifies in constant time', () => {
    const t1 = generateCapabilityToken();
    const t2 = generateCapabilityToken({ format: 'hex', prefix: 'wag_' });

    expect(t1.entropyBits).toBe(CAPABILITY_TOKEN_ENTROPY_BITS);
    expect(t1.plaintextToken.startsWith('wag_')).toBe(true);
    expect(t1.plaintextToken.length).toBeGreaterThanOrEqual(47); // wag_ + 43 base64url chars
    expect(t1.tokenHash).toMatch(SHA256_HEX_REGEX);
    expect(t1.tokenHash).toBe(hashCapabilityToken(t1.plaintextToken));

    expect(t2.plaintextToken).toMatch(/^wag_[0-9a-f]{64}$/);
    expect(t1.plaintextToken).not.toBe(t2.plaintextToken);

    expect(verifyCapabilityTokenHash(t1.plaintextToken, t1.tokenHash)).toBe(true);
    expect(verifyCapabilityTokenHash(t1.plaintextToken, t1.tokenHash.toUpperCase())).toBe(true);
    expect(verifyCapabilityTokenHash(`${t1.plaintextToken}x`, t1.tokenHash)).toBe(false);
    expect(verifyCapabilityTokenHash('', t1.tokenHash)).toBe(false);
    expect(verifyCapabilityTokenHash(t1.plaintextToken, 'not-a-sha256')).toBe(false);
  });

  it('rejects revoked, expired, missing, or mismatched token records with ERR_UNAUTHORIZED', () => {
    const issued = generateCapabilityToken();
    const now = '2026-06-01T12:00:00.000Z';
    const record: PolicyTokenRecord = {
      id: 'tok_1',
      tokenHash: issued.tokenHash,
      scopes: ['read', 'send:text'],
      accountIds: ['acc_1'],
      tainted: true,
      expiresAt: '2026-06-02T12:00:00.000Z',
      revokedAt: null,
    };

    const verified = verifyCapabilityToken(issued.plaintextToken, record, now);
    expect(verified.id).toBe('tok_1');

    const introspected = introspectCapabilityToken(issued.plaintextToken, record, now);
    expect(introspected).toEqual({
      active: true,
      tokenId: 'tok_1',
      accountIds: ['acc_1'],
      scopes: ['read', 'send:text'],
      tainted: true,
      expiresAt: '2026-06-02T12:00:00.000Z',
      readAliasIds: null,
      identityAliasIds: null,
      principalId: 'tok_1',
    });
    expect(TokenIntrospectResponseSchema.parse(introspected)).toEqual(introspected);

    expectGatewayError(
      () => verifyCapabilityToken('wrong-token', record, now),
      'ERR_UNAUTHORIZED',
    );
    expectGatewayError(
      () => verifyCapabilityToken(issued.plaintextToken, null, now),
      'ERR_UNAUTHORIZED',
    );
    expectGatewayError(
      () =>
        verifyCapabilityToken(
          issued.plaintextToken,
          { ...record, revokedAt: '2026-06-01T11:00:00.000Z' },
          now,
        ),
      'ERR_UNAUTHORIZED',
    );
    expectGatewayError(
      () =>
        verifyCapabilityToken(
          issued.plaintextToken,
          { ...record, expiresAt: '2026-06-01T12:00:00.000Z' },
          now,
        ),
      'ERR_UNAUTHORIZED',
    );
  });

  it('exposes readAliasIds, identityAliasIds, and principalId on introspection and rejects empty arrays fail-closed', () => {
    const issued = generateCapabilityToken();
    const now = '2026-06-01T12:00:00.000Z';
    const scopedRecord: PolicyTokenRecord = {
      id: 'tok_rotated_2',
      principalId: 'tok_orig_1',
      tokenHash: issued.tokenHash,
      scopes: ['read'],
      accountIds: ['acc_1'],
      tainted: true,
      expiresAt: '2026-06-02T12:00:00.000Z',
      revokedAt: null,
      readAliasIds: ['als_group', 'als_group'],
      identityAliasIds: ['als_alice'],
    };

    const introspected = introspectCapabilityToken(issued.plaintextToken, scopedRecord, now);
    expect(introspected).toEqual({
      active: true,
      tokenId: 'tok_rotated_2',
      accountIds: ['acc_1'],
      scopes: ['read'],
      tainted: true,
      expiresAt: '2026-06-02T12:00:00.000Z',
      readAliasIds: ['als_group'],
      identityAliasIds: ['als_alice'],
      principalId: 'tok_orig_1',
    });
    expect(TokenIntrospectResponseSchema.parse(introspected)).toEqual(introspected);
    expect(resolveTokenPrincipalId(scopedRecord)).toBe('tok_orig_1');
    expect(resolveTokenPrincipalId(introspected)).toBe('tok_orig_1');
    expect(resolveTokenPrincipalId({ id: 'tok_standalone', principalId: null })).toBe(
      'tok_standalone',
    );

    // Empty readAliasIds or identityAliasIds arrays MUST fail closed with ERR_VALIDATION
    expectGatewayError(() => validateTokenAliasGrants([], null), 'ERR_VALIDATION');
    expectGatewayError(() => validateTokenAliasGrants(null, []), 'ERR_VALIDATION');
    expectGatewayError(() => validateTokenAliasGrants([''], null), 'ERR_VALIDATION');
    expectGatewayError(() => validateTokenAliasGrants(null, ['   ']), 'ERR_VALIDATION');
    expectGatewayError(
      () =>
        introspectCapabilityToken(
          issued.plaintextToken,
          { ...scopedRecord, readAliasIds: [] },
          now,
        ),
      'ERR_VALIDATION',
    );
    expectGatewayError(
      () =>
        introspectCapabilityToken(
          issued.plaintextToken,
          { ...scopedRecord, identityAliasIds: [] },
          now,
        ),
      'ERR_VALIDATION',
    );

    expect(validateTokenAliasGrants(undefined, undefined)).toEqual({
      readAliasIds: null,
      identityAliasIds: null,
    });
    expect(validateTokenAliasGrants(['als_a', 'als_b', 'als_a'], ['als_u1'])).toEqual({
      readAliasIds: ['als_a', 'als_b'],
      identityAliasIds: ['als_u1'],
    });
  });

  it('enforces H8 multi-account fail-closed zero-read and oracle-free ERR_FORBIDDEN alias checks', () => {
    const multiAcctScoped = {
      accountIds: ['acct_a', 'acct_b'],
      readAliasIds: ['als_a1'] as readonly string[],
    };
    const legacyUnscoped = {
      accountIds: ['acct_a'],
      readAliasIds: null,
    };

    // Account A has overlap -> restricted to intersection
    expect(
      resolveAuthorizedReadAliases(multiAcctScoped, 'acct_a', ['als_a1', 'als_a2']),
    ).toEqual(['als_a1']);

    // Account B has NO listed alias -> empty array (zero read access), NEVER null/account-wide!
    expect(
      resolveAuthorizedReadAliases(multiAcctScoped, 'acct_b', ['als_b1', 'als_b2']),
    ).toEqual([]);

    // Legacy unscoped token gets null on authorized account, [] on unauthorized account
    expect(resolveAuthorizedReadAliases(legacyUnscoped, 'acct_a', ['als_a1'])).toBeNull();
    expect(resolveAuthorizedReadAliases(legacyUnscoped, 'acct_b', ['als_b1'])).toEqual([]);

    // assertAliasReadable / assertAliasesReadable: identical ERR_FORBIDDEN for unauthorized vs nonexistent
    expect(() => {
      assertAliasReadable(multiAcctScoped, 'als_a1');
      assertAliasesReadable(multiAcctScoped, ['als_a1']);
      assertAliasReadable(legacyUnscoped, 'als_anything');
    }).not.toThrow();

    const unauthErr = expectGatewayError(() => {
      assertAliasReadable(multiAcctScoped, 'als_b1');
    }, 'ERR_FORBIDDEN');
    const nonexistentErr = expectGatewayError(() => {
      assertAliasReadable(multiAcctScoped, 'als_does_not_exist');
    }, 'ERR_FORBIDDEN');
    const multiErr = expectGatewayError(() => {
      assertAliasesReadable(multiAcctScoped, ['als_a1', 'als_does_not_exist']);
    }, 'ERR_FORBIDDEN');

    expect(unauthErr.toEnvelope()).toEqual(nonexistentErr.toEnvelope());
    expect(unauthErr.toEnvelope()).toEqual(multiErr.toEnvelope());
    expect(unauthErr.details).toBeUndefined();
    expect(unauthErr.httpStatus).toBe(403);
    expect(unauthErr.retryable).toBe(false);
  });

  it('enforces H5 identityAliasIds participant projection separate from readAliasIds DM scope', () => {
    const groupExpenseToken = {
      readAliasIds: ['als_group'] as readonly string[],
      identityAliasIds: ['als_alice'] as readonly string[],
    };

    // Group participant identity visible for als_alice, hidden for unlisted participants & even als_group
    expect(canProjectParticipantAlias(groupExpenseToken, 'als_alice')).toBe(true);
    expect(canProjectParticipantAlias(groupExpenseToken, 'als_bob')).toBe(false);
    expect(canProjectParticipantAlias(groupExpenseToken, 'als_group')).toBe(false);
    expect(canProjectParticipantAlias(groupExpenseToken, null)).toBe(false);
    expect(canProjectParticipantAlias(groupExpenseToken, undefined)).toBe(false);

    // Reading als_alice DMs still fails closed with ERR_FORBIDDEN
    expectGatewayError(() => {
      assertAliasReadable(groupExpenseToken, 'als_alice');
    }, 'ERR_FORBIDDEN');

    // When identityAliasIds is null, fall back to readAliasIds
    const readOnlyScoped = {
      readAliasIds: ['als_group', 'als_alice'] as readonly string[],
      identityAliasIds: null,
    };
    expect(canProjectParticipantAlias(readOnlyScoped, 'als_alice')).toBe(true);
    expect(canProjectParticipantAlias(readOnlyScoped, 'als_bob')).toBe(false);

    // Explicit identityAliasIds on legacy readAliasIds: null still restricts participant projection
    const legacyWithIdentity = {
      readAliasIds: null,
      identityAliasIds: ['als_alice'] as readonly string[],
    };
    expect(canProjectParticipantAlias(legacyWithIdentity, 'als_alice')).toBe(true);
    expect(canProjectParticipantAlias(legacyWithIdentity, 'als_bob')).toBe(false);

    // Fully legacy unscoped allows any non-empty participantAliasId
    const legacyUnscoped = { readAliasIds: null, identityAliasIds: null };
    expect(canProjectParticipantAlias(legacyUnscoped, 'als_anyone')).toBe(true);
    expect(canProjectParticipantAlias(legacyUnscoped, '')).toBe(false);
  });

  it('enforces H4 outbox access by caller principal OR readAliasIds with oracle-free ERR_FORBIDDEN', () => {
    const scopedRotatedToken = {
      id: 'tok_a_v2',
      principalId: 'prin_a',
      readAliasIds: ['als_a'] as readonly string[],
    };
    const legacyToken = {
      id: 'tok_legacy',
      principalId: null,
      readAliasIds: null,
    };

    // Own principal can inspect outbox item even on an alias outside readAliasIds
    expect(canAccessOutboxItem(scopedRotatedToken, 'prin_a', 'als_write_only')).toBe(true);
    expect(() => {
      assertOutboxItemAccessible(scopedRotatedToken, {
        ownerPrincipalId: 'prin_a',
        aliasId: 'als_write_only',
      });
    }).not.toThrow();

    // Another principal's outbox item on a readable alias is permitted
    expect(canAccessOutboxItem(scopedRotatedToken, 'prin_b', 'als_a')).toBe(true);

    // Another principal's outbox item on an unauthorized alias is forbidden
    expect(canAccessOutboxItem(scopedRotatedToken, 'prin_b', 'als_b')).toBe(false);

    // Oracle-free: unauthorized outbox item and nonexistent outbox item return identical ERR_FORBIDDEN
    const unauthOutboxErr = expectGatewayError(() => {
      assertOutboxItemAccessible(scopedRotatedToken, {
        ownerPrincipalId: 'prin_b',
        aliasId: 'als_b',
      });
    }, 'ERR_FORBIDDEN');
    const missingOutboxErr = expectGatewayError(() => {
      assertOutboxItemAccessible(scopedRotatedToken, null);
    }, 'ERR_FORBIDDEN');
    expect(unauthOutboxErr.toEnvelope()).toEqual(missingOutboxErr.toEnvelope());
    expect(unauthOutboxErr.details).toBeUndefined();

    // Legacy unscoped token can inspect any outbox item on authorized account, and gets ERR_NOT_FOUND if missing
    expect(canAccessOutboxItem(legacyToken, 'prin_b', 'als_b')).toBe(true);
    expectGatewayError(() => {
      assertOutboxItemAccessible(legacyToken, null);
    }, 'ERR_NOT_FOUND');
  });
});

describe('RFC 6238 TOTP & Passphrase-Derived Key', () => {
  // Official RFC 6238 Appendix B SHA-1 test vectors (secret = ASCII "12345678901234567890")
  const rfcSecret = Buffer.from('12345678901234567890', 'ascii');
  const rfcSecretBase32 = encodeBase32(rfcSecret);

  it('matches official RFC 6238 SHA-1 test vectors', () => {
    const vectors: readonly (readonly [number, string])[] = [
      [59, '94287082'],
      [1111111109, '07081804'],
      [1111111111, '14050471'],
      [1234567890, '89005924'],
      [2000000000, '69279037'],
      [20000000000, '65353130'],
    ];

    for (const [epochSeconds, expected8Digit] of vectors) {
      const code = generateTotpCode(rfcSecretBase32, {
        timestampMs: epochSeconds * 1000,
        digits: 8,
        periodSeconds: 30,
      });
      expect(code).toBe(expected8Digit);
    }
  });

  it('accepts ±1 30s window, rejects ±2 window, and blocks time-step replay', () => {
    const baseMs = 1_700_000_010_000; // step N
    const codePrev = generateTotpCode(rfcSecretBase32, { timestampMs: baseMs - 30_000 });
    const codeCurr = generateTotpCode(rfcSecretBase32, { timestampMs: baseMs });
    const codeNext = generateTotpCode(rfcSecretBase32, { timestampMs: baseMs + 30_000 });
    const codeOld2 = generateTotpCode(rfcSecretBase32, { timestampMs: baseMs - 60_000 });
    const codeFut2 = generateTotpCode(rfcSecretBase32, { timestampMs: baseMs + 60_000 });

    const rPrev = verifyTotpCode(rfcSecretBase32, codePrev, { timestampMs: baseMs });
    expect(rPrev.valid).toBe(true);

    const rCurr = verifyTotpCode(rfcSecretBase32, codeCurr, { timestampMs: baseMs });
    expect(rCurr.valid).toBe(true);
    if (!rCurr.valid) {
      throw new Error('Expected valid TOTP result');
    }

    const rNext = verifyTotpCode(rfcSecretBase32, codeNext, { timestampMs: baseMs });
    expect(rNext.valid).toBe(true);

    expect(verifyTotpCode(rfcSecretBase32, codeOld2, { timestampMs: baseMs })).toEqual({
      valid: false,
      reason: 'mismatch',
    });
    expect(verifyTotpCode(rfcSecretBase32, codeFut2, { timestampMs: baseMs })).toEqual({
      valid: false,
      reason: 'mismatch',
    });

    // Replaying the same step or an earlier step is rejected
    expect(
      verifyTotpCode(rfcSecretBase32, codeCurr, {
        timestampMs: baseMs,
        lastAcceptedStep: rCurr.matchedStep,
      }),
    ).toEqual({
      valid: false,
      reason: 'replayed_step',
    });
    expect(
      verifyTotpCode(rfcSecretBase32, codePrev, {
        timestampMs: baseMs,
        lastAcceptedStep: rCurr.matchedStep,
      }),
    ).toEqual({
      valid: false,
      reason: 'replayed_step',
    });
  });

  it('derives and verifies scrypt passphrase key in constant time', () => {
    expectGatewayError(() => derivePassphraseKey('short'), 'ERR_VALIDATION');

    const material = derivePassphraseKey('correct-horse-battery-staple');
    expect(verifyPassphrase('correct-horse-battery-staple', material)).toBe(true);
    expect(verifyPassphrase('correct-horse-battery-staplE', material)).toBe(false);
    expect(verifyPassphrase('', material)).toBe(false);
  });
});

describe('Owner Step-Up Engine (Bootstrap, Op-Binding, Lockout, TTL, OOB)', () => {
  it('exposes the exact full set of 26 gated owner operations including V1.3 operations and chat:backfill', () => {
    expect(STEP_UP_GATED_OPS).toEqual([
      'mandate:create',
      'mandate:renew',
      'policy:set',
      'token:issue',
      'outbox:approve',
      'account:link',
      'alias:add',
      'alias:update',
      'alias:remove',
      'account:unlink',
      'media:stage',
      'backup:create',
      'outbox:resolve',
      'stepup:enroll',
      'group:create',
      'account:update',
      'blacklist:remove',
      'blacklist:purge',
      'elevation:grant',
      'stepup:batch',
      'stepup:revoke',
      'token:update_tier',
      'account:identity',
      'chat:backfill',
      'chat:backfill-all',
      'token:update_ceiling',
    ]);
    for (const op of STEP_UP_GATED_OPS) {
      expect(isStepUpGatedOp(op)).toBe(true);
    }
    expect(isStepUpGatedOp('account:list')).toBe(false);
  });

  it('blocks every gated operation with ERR_STEP_UP_NOT_ENROLLED prior to wa-owner init', () => {
    const engine = new StepUpEngine();
    engine.initBootstrap();

    expect(engine.isEnrolled()).toBe(false);
    expectGatewayError(() => {
      engine.assertEnrolled();
    }, 'ERR_STEP_UP_NOT_ENROLLED');

    for (const op of STEP_UP_GATED_OPS) {
      expectGatewayError(
        () => engine.createChallenge({ operation: op, params: { accountId: 'acc_1' } }),
        'ERR_STEP_UP_NOT_ENROLLED',
      );
    }
  });

  it('enforces one-time bootstrap consumption and TOTP replay + cross-op swap + 5-attempt lockout + 5-min TTL', () => {
    const engine = new StepUpEngine();
    const bootstrap = engine.initBootstrap();
    const t0 = new Date('2026-06-01T12:00:00.000Z');

    // Wrong bootstrap secret rejected
    expectGatewayError(
      () =>
        engine.bootstrapInit({
          bootstrapSecret: 'wrong-secret',
          factor: { factorType: 'totp', label: 'owner-totp' },
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );
    expect(engine.isEnrolled()).toBe(false);

    // Valid bootstrap enrolls TOTP factor
    const enrolled = engine.bootstrapInit({
      bootstrapSecret: bootstrap.plaintextSecret,
      factor: { factorType: 'totp', label: 'owner-totp' },
      now: t0,
    });
    expect(engine.isEnrolled()).toBe(true);
    const totpSecret = enrolled.totpProvisioning?.secretBase32;
    expect(totpSecret).toBeDefined();
    if (totpSecret === undefined) {
      throw new Error('Expected totpProvisioning.secretBase32');
    }

    // Reusing bootstrap secret a second time fails
    expectGatewayError(
      () =>
        engine.bootstrapInit({
          bootstrapSecret: bootstrap.plaintextSecret,
          factor: { factorType: 'totp', label: 'attacker-totp' },
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // RFC 8785 key-order canonicalization invariance on opHash
    const hash1 = computeStepUpOpHash('alias:add', { jid: '15551234567@s.whatsapp.net', alias: 'bob' });
    const hash2 = computeStepUpOpHash('alias:add', { alias: 'bob', jid: '15551234567@s.whatsapp.net' });
    expect(hash1).toBe(hash2);

    // 1. Cross-operation swap immediately invalidates challenge
    const chSwap = engine.createChallenge({
      operation: 'alias:add',
      params: { accountId: 'acc_1', alias: 'bob', jid: '15551112222@s.whatsapp.net' },
      now: t0,
    });
    const validCode0 = generateTotpCode(totpSecret, { timestampMs: t0.getTime() });

    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chSwap.id,
          operation: 'alias:update',
          params: { accountId: 'acc_1', alias: 'bob', jid: '15559998888@s.whatsapp.net' },
          code: validCode0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );
    // Challenge is now permanently invalidated even if retried with original op + params!
    expect(engine.getChallenge(chSwap.id)?.invalidatedAt).not.toBeNull();
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chSwap.id,
          operation: 'alias:add',
          params: { accountId: 'acc_1', alias: 'bob', jid: '15551112222@s.whatsapp.net' },
          code: validCode0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // 2. Altered params on SAME operation also invalidates challenge
    const chParamTamper = engine.createChallenge({
      operation: 'alias:add',
      params: { accountId: 'acc_1', alias: 'bob', jid: '15551112222@s.whatsapp.net' },
      now: t0,
    });
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chParamTamper.id,
          operation: 'alias:add',
          params: { accountId: 'acc_1', alias: 'bob', jid: '15559998888@s.whatsapp.net' },
          code: validCode0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // 3. Valid verification succeeds (canonical key order irrelevant) and blocks replay
    const chValid = engine.createChallenge({
      operation: 'alias:add',
      params: { alias: 'bob', accountId: 'acc_1', jid: '15551112222@s.whatsapp.net' },
      now: t0,
    });
    const verified = engine.verifyChallenge({
      challengeId: chValid.id,
      operation: 'alias:add',
      params: { jid: '15551112222@s.whatsapp.net', accountId: 'acc_1', alias: 'bob' },
      code: validCode0,
      now: t0,
    });
    expect(verified.verified).toBe(true);

    // Replaying the same challenge fails
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chValid.id,
          operation: 'alias:add',
          params: { alias: 'bob', accountId: 'acc_1', jid: '15551112222@s.whatsapp.net' },
          code: validCode0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // Replaying the same TOTP code on a brand-new challenge within the same time-step fails!
    const chReplayStep = engine.createChallenge({
      operation: 'token:issue',
      params: { name: 'agent-2' },
      now: t0,
    });
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chReplayStep.id,
          operation: 'token:issue',
          params: { name: 'agent-2' },
          code: validCode0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // 4. Strict 5-attempt brute-force lockout
    const tNextStep = new Date(t0.getTime() + 60_000);
    const chLockout = engine.createChallenge({
      operation: 'outbox:approve',
      params: { outboxId: 'obx_1' },
      now: tNextStep,
    });
    const goodNextCode = generateTotpCode(totpSecret, { timestampMs: tNextStep.getTime() });
    const badCode = goodNextCode === '000000' ? '111111' : '000000';

    for (let i = 0; i < STEP_UP_MAX_ATTEMPTS; i += 1) {
      expectGatewayError(
        () =>
          engine.verifyChallenge({
            challengeId: chLockout.id,
            operation: 'outbox:approve',
            params: { outboxId: 'obx_1' },
            code: badCode,
            now: tNextStep,
          }),
        'ERR_STEP_UP_INVALID',
      );
    }
    expect(engine.getChallenge(chLockout.id)?.attempts).toBe(5);
    expect(engine.getChallenge(chLockout.id)?.invalidatedAt).not.toBeNull();

    // 6th attempt with the REAL valid code MUST fail due to lockout
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chLockout.id,
          operation: 'outbox:approve',
          params: { outboxId: 'obx_1' },
          code: goodNextCode,
          now: tNextStep,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // 5. Strict 5-minute TTL enforcement
    const chTtl = engine.createChallenge({
      operation: 'backup:create',
      params: { out: 'snap.db' },
      now: tNextStep,
    });
    const expiredAt = new Date(tNextStep.getTime() + STEP_UP_CHALLENGE_TTL_MS);
    const codeAtExpiry = generateTotpCode(totpSecret, { timestampMs: expiredAt.getTime() });
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chTtl.id,
          operation: 'backup:create',
          params: { out: 'snap.db' },
          code: codeAtExpiry,
          now: expiredAt,
        }),
      'ERR_STEP_UP_INVALID',
    );
  });

  it('supports in-memory passphrase factor, stepup:enroll rotation, and self-chat OOB delivery hook', async () => {
    const delivered: StepUpOobDeliveryPayload[] = [];
    const engine = new StepUpEngine({
      oobDeliveryHook: {
        deliverOobCode(payload) {
          delivered.push(payload);
        },
      },
    });
    const bootstrap = engine.initBootstrap();
    const t0 = new Date('2026-06-01T14:00:00.000Z');

    engine.bootstrapInit({
      bootstrapSecret: bootstrap.plaintextSecret,
      factor: {
        factorType: 'passphrase',
        label: 'owner-pass',
        passphrase: 'super-secret-owner-passphrase',
      },
      now: t0,
    });

    // Passphrase challenge succeeds for matching op+params
    const chPass = engine.createChallenge({
      operation: 'policy:set',
      params: { accountId: 'acc_1', profiles: ['mandate-scoped'] },
      now: t0,
    });
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chPass.id,
          operation: 'policy:set',
          params: { accountId: 'acc_1', profiles: ['mandate-scoped'] },
          passphrase: 'wrong-passphrase-attempt',
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );
    const passOk = engine.verifyChallenge({
      challengeId: chPass.id,
      operation: 'policy:set',
      params: { accountId: 'acc_1', profiles: ['mandate-scoped'] },
      passphrase: 'super-secret-owner-passphrase',
      now: t0,
    });
    expect(passOk.verified).toBe(true);

    // Self-chat OOB challenge invokes hook and verifies code bound to opHash
    const { challenge: oobCh, oobCode } = await engine.createOobChallenge({
      operation: 'account:unlink',
      params: { accountId: 'acc_1' },
      now: t0,
    });
    expect(delivered).toHaveLength(1);
    expect(delivered[0]?.plaintextCode).toBe(oobCode);
    expect(delivered[0]?.opHash).toBe(oobCh.opHash);

    // Standalone OOB helper check
    const standalone = generateOobStepUpCode(oobCh.opHash);
    expect(verifyOobStepUpCode(standalone.plaintextCode.toLowerCase(), oobCh.opHash, standalone.codeHash)).toBe(true);
    expect(verifyOobStepUpCode('AAAA-BBBB', oobCh.opHash, standalone.codeHash)).toBe(false);

    // Verify OOB challenge with normalized formatting (lowercase, no dash)
    const oobOk = engine.verifyChallenge({
      challengeId: oobCh.id,
      operation: 'account:unlink',
      params: { accountId: 'acc_1' },
      code: oobCode.toLowerCase().replace('-', ' '),
      now: t0,
    });
    expect(oobOk.verified).toBe(true);

    // Factor rotation via stepup:enroll requires existing step-up confirmation
    const enrollParams = {
      factorType: 'totp',
      label: 'rotated-totp',
      deactivateExisting: true,
    };
    const chRotate = engine.createChallenge({
      operation: 'stepup:enroll',
      params: enrollParams,
      now: t0,
    });
    const rotated = engine.enrollFactorWithStepUp({
      challengeId: chRotate.id,
      passphrase: 'super-secret-owner-passphrase',
      newFactor: { factorType: 'totp', label: 'rotated-totp' },
      deactivateExisting: true,
      now: t0,
    });
    expect(rotated.factor.factorType).toBe('totp');
    expect(engine.listActiveFactors()).toHaveLength(1);
    expect(engine.listActiveFactors()[0]?.label).toBe('rotated-totp');
  });

  it('gates group:create and account:update with RFC 8785 opHash binding, rejecting cross-op replay and param tampering', () => {
    const engine = new StepUpEngine();
    const bootstrap = engine.initBootstrap();
    const t0 = new Date('2026-06-15T12:00:00.000Z');

    const enrolled = engine.bootstrapInit({
      bootstrapSecret: bootstrap.plaintextSecret,
      factor: { factorType: 'totp', label: 'owner-totp' },
      now: t0,
    });
    const secret = enrolled.totpProvisioning?.secretBase32;
    if (secret === undefined) {
      throw new Error('Expected totpProvisioning.secretBase32');
    }

    // Challenge bound to group:create cannot be replayed against account:update
    const groupCreateParams = {
      accountId: 'acct_bot',
      alias: 'alias_savings_group',
      subject: 'Household Savings',
      participants: ['+15550101001'],
    };
    const chGroupCreate = engine.createChallenge({
      operation: 'group:create',
      params: groupCreateParams,
      now: t0,
    });
    const code0 = generateTotpCode(secret, { timestampMs: t0.getTime() });

    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chGroupCreate.id,
          operation: 'account:update',
          params: { accountId: 'acct_personal', role: 'bot' },
          code: code0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );
    // Challenge is permanently invalidated after cross-op replay attempt.
    expect(engine.getChallenge(chGroupCreate.id)?.invalidatedAt).not.toBeNull();
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chGroupCreate.id,
          operation: 'group:create',
          params: groupCreateParams,
          code: code0,
          now: t0,
        }),
      'ERR_STEP_UP_INVALID',
    );

    // Valid group:create challenge succeeds with key-order-independent RFC 8785 params.
    const chGroupValid = engine.createChallenge({
      operation: 'group:create',
      params: groupCreateParams,
      now: t0,
    });
    const verifiedGroup = engine.verifyChallenge({
      challengeId: chGroupValid.id,
      operation: 'group:create',
      params: {
        subject: 'Household Savings',
        participants: ['+15550101001'],
        alias: 'alias_savings_group',
        accountId: 'acct_bot',
      },
      code: code0,
      now: t0,
    });
    expect(verifiedGroup.verified).toBe(true);
    expect(verifiedGroup.operation).toBe('group:create');

    // account:update challenge rejects role-tampering and enforces 5-minute TTL + 5-attempt lockout.
    const t1 = new Date(t0.getTime() + 30_000);
    const code1 = generateTotpCode(secret, { timestampMs: t1.getTime() });
    const chRoleTamper = engine.createChallenge({
      operation: 'account:update',
      params: { accountId: 'acct_bot', role: 'personal' },
      now: t1,
    });
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chRoleTamper.id,
          operation: 'account:update',
          params: { accountId: 'acct_bot', role: 'bot' },
          code: code1,
          now: t1,
        }),
      'ERR_STEP_UP_INVALID',
    );
    expect(engine.getChallenge(chRoleTamper.id)?.invalidatedAt).not.toBeNull();

    // Valid account:update succeeds on matching params, and expired account:update fails.
    const chRoleValid = engine.createChallenge({
      operation: 'account:update',
      params: { accountId: 'acct_bot', role: 'personal' },
      now: t1,
    });
    const verifiedRole = engine.verifyChallenge({
      challengeId: chRoleValid.id,
      operation: 'account:update',
      params: { role: 'personal', accountId: 'acct_bot' },
      code: code1,
      now: t1,
    });
    expect(verifiedRole.verified).toBe(true);
    expect(verifiedRole.operation).toBe('account:update');

    const chRoleExpired = engine.createChallenge({
      operation: 'account:update',
      params: { accountId: 'acct_bot', role: 'bot' },
      now: t1,
    });
    const tExpired = new Date(t1.getTime() + STEP_UP_CHALLENGE_TTL_MS);
    const codeExpired = generateTotpCode(secret, { timestampMs: tExpired.getTime() });
    expectGatewayError(
      () =>
        engine.verifyChallenge({
          challengeId: chRoleExpired.id,
          operation: 'account:update',
          params: { accountId: 'acct_bot', role: 'bot' },
          code: codeExpired,
          now: tExpired,
        }),
      'ERR_STEP_UP_INVALID',
    );
  });
});
