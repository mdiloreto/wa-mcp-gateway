/**
 * Regression suite for the step-up security hardening:
 * - Bootstrap secret validation happens BEFORE any passkey PoP challenge is consumed.
 * - OOB self-chat lockout is durable and survives broker restarts (stepup_oob_lock, v7).
 * - Expired step-up challenge records are purged by periodic GC.
 */
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { BrokerDaemon } from '../src/index.js';
import {
  createTestBroker,
  ownerUnixRequest,
  type TestBrokerHarness,
} from './helpers.js';

interface Es256PasskeyFixture {
  readonly credentialId: string;
  readonly rpId: string;
  readonly origin: string;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKeyPem: string;
  signCount: number;
}

function createEs256Passkey(): Es256PasskeyFixture {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  return {
    credentialId: `cred_${randomBytes(6).toString('hex')}`,
    rpId: 'localhost',
    origin: 'http://localhost:8790',
    publicKeySpkiBase64: spkiDer.toString('base64'),
    publicKeySpkiSha256: createHash('sha256').update(spkiDer).digest('hex'),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    signCount: 0,
  };
}

function signAssertion(fixture: Es256PasskeyFixture, challengeBase64Url: string) {
  const rpIdHash = createHash('sha256').update(fixture.rpId, 'utf8').digest();
  const flags = Buffer.from([0x05]); // UP=1 | UV=1
  fixture.signCount += 1;
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(fixture.signCount, 0);
  const authData = Buffer.concat([rpIdHash, flags, signCountBuf]);
  const clientDataBuf = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeBase64Url,
      origin: fixture.origin,
      crossOrigin: false,
    }),
    'utf8',
  );
  const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
  const signature = cryptoSign(
    'sha256',
    Buffer.concat([authData, clientDataHash]),
    fixture.privateKeyPem,
  );
  return {
    rawId: fixture.credentialId,
    clientDataJSON: clientDataBuf.toString('base64url'),
    authenticatorData: authData.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

const PK_ORIGINS = ['http://localhost:8790'];

describe('Step-up security regressions', () => {
  const harnesses: TestBrokerHarness[] = [];
  const extraBrokers: BrokerDaemon[] = [];

  async function setup(
    overrides?: Parameters<typeof createTestBroker>[0],
  ): Promise<TestBrokerHarness> {
    const h = await createTestBroker(overrides);
    harnesses.push(h);
    return h;
  }

  afterEach(async () => {
    while (extraBrokers.length > 0) {
      const b = extraBrokers.pop();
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

  function restartBroker(h: TestBrokerHarness): Promise<BrokerDaemon> {
    const broker = new BrokerDaemon({
      dbPath: h.dbPath,
      blobsDir: h.blobsDir,
      backupsDir: h.backupsDir,
      ownerSocketPath: h.socketPath,
      bootstrapSecretFilePath: h.bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: h.slots,
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      passkeyAllowedOrigins: PK_ORIGINS,
      factorChallengeRateLimitMax: 100,
      logLevel: 'error',
    });
    extraBrokers.push(broker);
    return broker.start().then(() => broker);
  }

  it('bootstrap secret is validated before consuming the passkey PoP challenge (invalid secret must not burn PoP)', async () => {
    const h = await setup({
      passkeyAllowedOrigins: PK_ORIGINS,
      passkeyAllowedRpIds: ['localhost'],
    });
    const fixture = createEs256Passkey();
    const realSecret = readFileSync(h.bootstrapSecretFile, 'utf8').trim();

    const popRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      '/owner/stepup/passkey/enroll-challenge',
      {
        rpId: fixture.rpId,
        publicKeySpkiBase64: fixture.publicKeySpkiBase64,
        coseAlgorithm: -7,
      },
    );
    expect(popRes.status).toBe(200);
    const pop = popRes.body as { popChallengeId: string; popChallenge: string };
    const popAssertion = {
      popChallengeId: pop.popChallengeId,
      ...signAssertion(fixture, pop.popChallenge),
    };
    const factorBody = {
      factorType: 'passkey',
      label: 'pk1',
      credentialId: fixture.credentialId,
      rpId: fixture.rpId,
      coseAlgorithm: -7,
      publicKeySpkiBase64: fixture.publicKeySpkiBase64,
      popAssertion,
    };

    // 1. Wrong bootstrap secret: rejected.
    const wrong = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret: 'wrong-sekrit',
      factor: factorBody,
    });
    expect((wrong.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // 2. The SAME PoP assertion + the correct secret must still succeed —
    //    the invalid-secret attempt must not have consumed the single-use challenge.
    const retry = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret: realSecret,
      factor: factorBody,
    });
    expect(retry.status).toBe(200);

    // 3. After consumption, a fresh PoP challenge cannot re-init the bootstrap.
    const popRes2 = await ownerUnixRequest(
      h.socketPath,
      'POST',
      '/owner/stepup/passkey/enroll-challenge',
      {
        rpId: fixture.rpId,
        publicKeySpkiBase64: fixture.publicKeySpkiBase64,
        coseAlgorithm: -7,
      },
    );
    const pop2 = popRes2.body as { popChallengeId: string; popChallenge: string };
    const afterConsumed = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret: realSecret,
      factor: {
        ...factorBody,
        popAssertion: {
          popChallengeId: pop2.popChallengeId,
          ...signAssertion(fixture, pop2.popChallenge),
        },
      },
    });
    expect(afterConsumed.status).not.toBe(200);
    expect((afterConsumed.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
  });

  it('OOB self-chat lockout persists across broker restart', async () => {
    const h = await setup({ factorChallengeRateLimitMax: 100 });
    await h.initPassphrase();
    const factorId = h.broker.store.stepUp.listActiveFactors()[0]?.id ?? '';

    // Linked, online account with a self PN JID so OOB delivery (fake slot) succeeds.
    const slotClient = await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
    });

    const mkOob = (): Promise<{ status: number; body: unknown }> =>
      ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenge', {
        operation: 'backup:create',
        params: { filename: 'oob.db' },
        mode: 'oob_self_chat',
      });

    const oob1 = await mkOob();
    expect(oob1.status).toBe(200);
    const oob1Id = (oob1.body as { challengeId: string }).challengeId;

    // 4 wrong OOB codes on oob1 (maxAttempts=5), then 1 on oob2 => 5th global OOB failure.
    for (let i = 0; i < 4; i += 1) {
      const r = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
        filename: 'oob.db',
        stepUp: { challengeId: oob1Id, code: 'ZZZZ-ZZZZ' },
      });
      expect((r.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    }
    const oob2 = await mkOob();
    expect(oob2.status).toBe(200);
    const fifth = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'oob.db',
      stepUp: {
        challengeId: (oob2.body as { challengeId: string }).challengeId,
        code: 'ZZZZ-ZZZZ',
      },
    });
    expect((fifth.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Global OOB bucket locked; factor lock untouched (separate buckets, R4-A).
    const lockedOob = await mkOob();
    expect((lockedOob.body as { code: string }).code).toBe('ERR_RATE_LIMITED');
    expect(h.broker.store.stepUp.getFactorLockState(factorId)?.lockedUntil ?? null).toBeNull();

    // Restart: the durable OOB lock MUST survive.
    await h.broker.stop();
    await slotClient.close();
    const broker2 = await restartBroker(h);
    const ep = broker2.slotRpc.getSlotEndpoint('slot-1');
    expect(ep).not.toBeNull();
    const { FakeSlotRpcClient } = await import('./helpers.js');
    const slotClient2 = await FakeSlotRpcClient.connect({
      host: ep?.host ?? '127.0.0.1',
      port: ep?.port ?? 0,
      slotId: 'slot-1',
      secret: h.slots[0]?.secret ?? '',
    });

    const afterRestart = await mkOob();
    expect(afterRestart.status).not.toBe(200);
    expect((afterRestart.body as { code: string }).code).toBe('ERR_RATE_LIMITED');
    expect(broker2.store.stepUp.getFactorLockState(factorId)?.lockedUntil ?? null).toBeNull();
    await slotClient2.close();
  });

  it('purges expired step-up challenges, PoP challenges, and old batch executions while keeping fresh rows', async () => {
    const h = await setup();
    await h.initPassphrase();

    const createOld = async (filename: string): Promise<string> => {
      const res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenge', {
        operation: 'backup:create',
        params: { filename },
        mode: 'factor',
      });
      expect(res.status).toBe(200);
      return (res.body as { challengeId: string }).challengeId;
    };
    const oldChallengeId = await createOld('old.db');
    const freshChallengeId = await createOld('fresh.db');

    // Expire the old challenge row.
    h.broker.store.database.db
      .prepare("UPDATE stepup_challenges SET expires_at = '2000-01-01T00:00:00.000Z' WHERE id = ?")
      .run(oldChallengeId);

    const oldDate = new Date('2000-01-01T00:00:00.000Z');
    const oldPop = h.broker.store.stepUp.createPopChallenge({
      publicKeySpkiSha256: 'a'.repeat(64),
      rpId: 'localhost',
      now: oldDate,
    });
    const freshPop = h.broker.store.stepUp.createPopChallenge({
      publicKeySpkiSha256: 'b'.repeat(64),
      rpId: 'localhost',
    });

    const nowMs = Date.now();
    const oldBatchMs = nowMs - 31 * 24 * 60 * 60 * 1000;
    const oldBatch = h.broker.store.stepUp.recordBatchExecution({
      batchId: 'batch-old',
      status: 'completed',
      summary: {},
      now: new Date(oldBatchMs).toISOString(),
    });
    const freshBatch = h.broker.store.stepUp.recordBatchExecution({
      batchId: 'batch-fresh',
      status: 'completed',
      summary: {},
    });

    const purged = h.broker.core.purgeExpiredStepUpRecords(new Date(nowMs));
    expect(purged).toBe(3);

    expect(h.broker.store.stepUp.getChallengeById(oldChallengeId)).toBeNull();
    expect(h.broker.store.stepUp.getChallengeById(freshChallengeId)).not.toBeNull();
    expect(h.broker.store.stepUp.getPopChallengeById(oldPop.id)).toBeNull();
    expect(h.broker.store.stepUp.getPopChallengeById(freshPop.id)).not.toBeNull();
    expect(h.broker.store.stepUp.getBatchExecution(oldBatch.batchId)).toBeNull();
    expect(h.broker.store.stepUp.getBatchExecution(freshBatch.batchId)).not.toBeNull();
  });

  it('migrates the persistent OOB lock state table and defaults to zero', async () => {
    const h = await setup();

    const row = h.broker.store.database.db
      .prepare('SELECT id, failed_attempts, locked_until, last_failed_at FROM stepup_oob_lock WHERE id = 1')
      .get() as {
      id: number;
      failed_attempts: number;
      locked_until: string | null;
      last_failed_at: string | null;
    };
    expect(row).toEqual({
      id: 1,
      failed_attempts: 0,
      locked_until: null,
      last_failed_at: null,
    });
    expect(h.broker.store.stepUp.getOobLockState()).toEqual({
      failedAttempts: 0,
      lockedUntil: null,
      lastFailedAt: null,
    });

    const recorded = h.broker.store.stepUp.recordOobFailure(Date.parse('2026-01-01T00:00:00.000Z'));
    expect(recorded).toEqual({ failedAttempts: 1, lockedUntil: null });
    expect(h.broker.store.stepUp.getOobLockState()).toEqual({
      failedAttempts: 1,
      lockedUntil: null,
      lastFailedAt: '2026-01-01T00:00:00.000Z',
    });

    h.broker.store.stepUp.resetOobLock();
    expect(h.broker.store.stepUp.getOobLockState()).toEqual({
      failedAttempts: 0,
      lockedUntil: null,
      lastFailedAt: null,
    });
  });
});
