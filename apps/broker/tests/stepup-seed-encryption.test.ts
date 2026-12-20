import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  encryptTotpSeed,
  generateTotpCode,
  generateTotpSecret,
} from '@wa-mcp-gateway/policy-guard';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BROKER_REDACTED_PATHS,
  BrokerDaemon,
  buildChallengeSummary,
  sanitizeChallengeParamsForDisplay,
  scrubLogValue,
  type SlotListenerConfig,
} from '../src/index.js';
import {
  createStepUpCred,
  createTestBroker,
  ownerUnixRequest,
  type TestBrokerHarness,
} from './helpers.js';

describe('TOTP seed encryption at rest', () => {
  const harnesses: TestBrokerHarness[] = [];
  const extraBrokers: BrokerDaemon[] = [];
  const tempDirs: string[] = [];

  async function setup(
    overrides?: Parameters<typeof createTestBroker>[0],
  ): Promise<TestBrokerHarness> {
    const h = await createTestBroker(overrides);
    harnesses.push(h);
    return h;
  }

  function createMasterKeyFile(): { readonly keyFile: string; readonly keyHex: string } {
    const dir = mkdtempSync(path.join(tmpdir(), 'wa-totp-key-'));
    tempDirs.push(dir);
    const keyHex = randomBytes(32).toString('hex');
    const keyFile = path.join(dir, 'totp-master.key');
    writeFileSync(keyFile, `${keyHex}\n`, { encoding: 'utf8', mode: 0o600 });
    return { keyFile, keyHex };
  }

  function startBrokerOnHarness(
    h: TestBrokerHarness,
    options?: { readonly totpMasterKeyFile?: string },
  ): Promise<BrokerDaemon> {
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
      factorChallengeRateLimitMax: 100,
      logLevel: 'error',
      ...(options?.totpMasterKeyFile !== undefined
        ? { totpMasterKeyFile: options.totpMasterKeyFile }
        : {}),
    });
    extraBrokers.push(broker);
    return broker.start().then(() => broker);
  }

  function readFactorMetadata(
    h: TestBrokerHarness,
    factorId: string,
  ): { readonly raw: string; readonly parsed: Record<string, unknown> } {
    const row = h.broker.store.database.db
      .prepare('SELECT metadata_json FROM stepup_factors WHERE id = ?')
      .get(factorId) as { metadata_json: string };
    return {
      raw: row.metadata_json,
      parsed: JSON.parse(row.metadata_json) as Record<string, unknown>,
    };
  }

  afterEach(async () => {
    while (extraBrokers.length > 0) {
      const b = extraBrokers.pop();
      if (b !== undefined) {
        await b.stop().catch(() => undefined);
      }
    }
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir !== undefined) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('enrolls a TOTP factor encrypted with the master key and returns the provisioning seed only once', async () => {
    const { keyFile, keyHex } = createMasterKeyFile();
    const h = await setup({ totpMasterKeyFile: keyFile });
    await h.initPassphrase();

    const seed = generateTotpSecret().secretBase32;
    const enrollStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'totp',
      label: 'encrypted-totp',
      deactivateExisting: false,
      secretBase32: seed,
    });
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'encrypted-totp', secretBase32: seed },
      deactivateExisting: false,
      stepUp: enrollStepUp,
    });
    expect(enrollRes.status).toBe(200);
    const enrollBody = enrollRes.body as {
      factor: { id: string; factorType: string };
      totpProvisioning?: { secretBase32: string; otpauthUri: string };
    };
    expect(enrollBody.factor.factorType).toBe('totp');
    expect(enrollBody.totpProvisioning?.secretBase32).toBe(seed);
    expect(JSON.stringify(enrollBody)).not.toContain('secretEnc');

    const meta = readFactorMetadata(h, enrollBody.factor.id);
    expect(meta.raw).not.toContain(seed);
    expect('secretBase32' in meta.parsed).toBe(false);
    expect(typeof meta.parsed.secretEnc).toBe('string');
    expect(String(meta.parsed.secretEnc).startsWith('enc:v1:')).toBe(true);
    expect(keyHex.length).toBe(64);
  });

  it('verifies TOTP codes with encrypted storage, rejects replays, and persists lastAcceptedStep without plaintext', async () => {
    const { keyFile } = createMasterKeyFile();
    const h = await setup({ totpMasterKeyFile: keyFile });

    const bootstrapSecret = readFileSync(h.bootstrapSecretFile, 'utf8').trim();
    const seed = generateTotpSecret().secretBase32;
    const initRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret,
      factor: { factorType: 'totp', label: 'totp-primary', secretBase32: seed },
    });
    expect(initRes.status).toBe(200);
    const initBody = initRes.body as {
      factor: { id: string; factorType: string };
      totpProvisioning?: { secretBase32: string };
    };
    expect(initBody.totpProvisioning?.secretBase32).toBe(seed);
    const factorId = initBody.factor.id;

    let meta = readFactorMetadata(h, factorId);
    expect(meta.raw).not.toContain(seed);
    expect('secretBase32' in meta.parsed).toBe(false);
    expect(typeof meta.parsed.secretEnc).toBe('string');

    const code = generateTotpCode(seed);
    const cred1 = await createStepUpCred(
      h.socketPath,
      'backup:create',
      { filename: 'encrypted-ok.db' },
      { code },
    );
    const okRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'encrypted-ok.db',
      stepUp: cred1,
    });
    expect(okRes.status).toBe(201);

    meta = readFactorMetadata(h, factorId);
    expect(meta.raw).not.toContain(seed);
    expect('secretBase32' in meta.parsed).toBe(false);
    expect(typeof meta.parsed.secretEnc).toBe('string');
    expect(typeof meta.parsed.lastAcceptedStep).toBe('number');

    const cred2 = await createStepUpCred(
      h.socketPath,
      'backup:create',
      { filename: 'encrypted-replay.db' },
      { code },
    );
    const replayRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'encrypted-replay.db',
      stepUp: cred2,
    });
    expect(replayRes.status).not.toBe(201);
    expect((replayRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    meta = readFactorMetadata(h, factorId);
    expect(meta.raw).not.toContain(seed);
    expect('secretBase32' in meta.parsed).toBe(false);
    expect(typeof meta.parsed.secretEnc).toBe('string');
  });

  it('migrates legacy plaintext TOTP seeds at startup and is idempotent across restarts', async () => {
    const h = await setup();
    await h.initPassphrase();

    const seed = generateTotpSecret().secretBase32;
    const enrollStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'totp',
      label: 'legacy-totp',
      deactivateExisting: false,
      secretBase32: seed,
    });
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'legacy-totp', secretBase32: seed },
      deactivateExisting: false,
      stepUp: enrollStepUp,
    });
    expect(enrollRes.status).toBe(200);
    const factorId = (enrollRes.body as { factor: { id: string } }).factor.id;

    // Legacy deployment without a master key stores plaintext.
    const legacyMeta = readFactorMetadata(h, factorId);
    expect(legacyMeta.raw).toContain(seed);
    expect(legacyMeta.parsed.secretBase32).toBe(seed);
    expect('secretEnc' in legacyMeta.parsed).toBe(false);

    const { keyFile } = createMasterKeyFile();
    await h.broker.stop();
    const broker2 = await startBrokerOnHarness(h, { totpMasterKeyFile: keyFile });

    const migratedRaw = (
      broker2.store.database.db
        .prepare('SELECT metadata_json FROM stepup_factors WHERE id = ?')
        .get(factorId) as { metadata_json: string }
    ).metadata_json;
    const migratedMeta = JSON.parse(migratedRaw) as Record<string, unknown>;
    expect(migratedRaw).not.toContain(seed);
    expect('secretBase32' in migratedMeta).toBe(false);
    expect(typeof migratedMeta.secretEnc).toBe('string');
    expect(String(migratedMeta.secretEnc).startsWith('enc:v1:')).toBe(true);

    const migrationAudits = broker2.store.audit.list({
      eventType: 'stepup_seed_encryption_migrated',
    });
    expect(migrationAudits).toHaveLength(1);
    expect(migrationAudits[0]?.severity).toBe('info');
    expect(migrationAudits[0]?.metadata.migratedCount).toBe(1);
    expect(migrationAudits[0]?.metadata.validatedCount).toBe(0);
    expect(JSON.stringify(migrationAudits[0])).not.toContain(seed);

    // TOTP verification works after migration (bind the challenge to the TOTP factor).
    const code = generateTotpCode(seed);
    const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenge', {
      operation: 'backup:create',
      params: { filename: 'post-migration.db' },
      mode: 'factor',
      factorId,
    });
    expect(chRes.status).toBe(200);
    const challengeId = (chRes.body as { challengeId: string }).challengeId;
    const backupRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'post-migration.db',
      stepUp: { challengeId, code },
    });
    expect(backupRes.status).toBe(201);

    const afterVerifyRaw = (
      broker2.store.database.db
        .prepare('SELECT metadata_json FROM stepup_factors WHERE id = ?')
        .get(factorId) as { metadata_json: string }
    ).metadata_json;
    const afterVerifyMeta = JSON.parse(afterVerifyRaw) as Record<string, unknown>;
    expect(afterVerifyRaw).not.toContain(seed);
    expect(typeof afterVerifyMeta.secretEnc).toBe('string');
    expect(typeof afterVerifyMeta.lastAcceptedStep).toBe('number');

    // Second restart: validates existing ciphertext and migrates nothing.
    await broker2.stop();
    const broker3 = await startBrokerOnHarness(h, { totpMasterKeyFile: keyFile });
    const idempotentRaw = (
      broker3.store.database.db
        .prepare('SELECT metadata_json FROM stepup_factors WHERE id = ?')
        .get(factorId) as { metadata_json: string }
    ).metadata_json;
    expect(idempotentRaw).toBe(afterVerifyRaw);
    expect(
      broker3.store.audit.list({ eventType: 'stepup_seed_encryption_migrated' }),
    ).toHaveLength(1);
  });

  it('fails startup for missing or short key files and for encrypted factors without a key', async () => {
    const missingDir = mkdtempSync(path.join(tmpdir(), 'wa-totp-missing-'));
    tempDirs.push(missingDir);
    const baseOptions = (root: string) => ({
      dbPath: path.join(root, 'broker.db'),
      blobsDir: path.join(root, 'blobs'),
      backupsDir: path.join(root, 'backups'),
      ownerSocketPath: path.join(root, 'owner.sock'),
      bootstrapSecretFilePath: path.join(root, 'bootstrap-secret'),
      slots: [] as SlotListenerConfig[],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'error',
    });

    expect(
      () =>
        new BrokerDaemon({
          ...baseOptions(missingDir),
          totpMasterKeyFile: path.join(missingDir, 'missing.key'),
        }),
    ).toThrow('TOTP master key file is missing, unreadable, or not a 64-hex-character key');

    const shortKeyDir = mkdtempSync(path.join(tmpdir(), 'wa-totp-short-'));
    tempDirs.push(shortKeyDir);
    const shortKeyFile = path.join(shortKeyDir, 'short.key');
    writeFileSync(shortKeyFile, 'a'.repeat(32), { encoding: 'utf8' });
    expect(
      () =>
        new BrokerDaemon({
          ...baseOptions(shortKeyDir),
          totpMasterKeyFile: shortKeyFile,
        }),
    ).toThrow('TOTP master key file is missing, unreadable, or not a 64-hex-character key');

    const { keyFile } = createMasterKeyFile();
    const h = await setup({ totpMasterKeyFile: keyFile });
    await h.initPassphrase();
    const seed = generateTotpSecret().secretBase32;
    const enrollStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'totp',
      label: 'no-key-test',
      deactivateExisting: false,
      secretBase32: seed,
    });
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'no-key-test', secretBase32: seed },
      deactivateExisting: false,
      stepUp: enrollStepUp,
    });
    expect(enrollRes.status).toBe(200);

    await h.broker.stop();
    const noKeyBroker = new BrokerDaemon({
      ...baseOptions(h.rootDir),
      ownerSocketPath: h.socketPath,
      bootstrapSecretFilePath: h.bootstrapSecretFile,
      slots: h.slots,
      factorChallengeRateLimitMax: 100,
    });
    extraBrokers.push(noKeyBroker);
    await expect(noKeyBroker.start()).rejects.toThrow(
      'TOTP seeds are encrypted but WA_TOTP_MASTER_KEY_FILE is not configured',
    );
    await noKeyBroker.stop().catch(() => undefined);
  });

  it('redacts secretEnc and TOTP seeds from display params, challenge summaries, and logs', async () => {
    const { keyFile } = createMasterKeyFile();
    const h = await setup({ totpMasterKeyFile: keyFile });
    await h.initPassphrase();

    const seed = generateTotpSecret().secretBase32;
    const envelope = encryptTotpSeed(randomBytes(32), 'fac_redaction_probe', seed);

    // Requests carrying the storage-internal envelope are rejected before hashing.
    const rejectRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'totp',
        label: 'redaction-reject',
        deactivateExisting: false,
        secretBase32: seed,
        secretEnc: envelope,
      },
    });
    expect(rejectRes.status).toBe(400);
    expect((rejectRes.body as { code: string }).code).toBe('ERR_VALIDATION');
    expect((rejectRes.body as { message: string }).message).toContain(
      'secretEnc is a storage-internal field',
    );

    // Challenge + summary for a real TOTP stepup:enroll contain no seed.
    const chRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:enroll',
      params: {
        factorType: 'totp',
        label: 'redaction-totp',
        deactivateExisting: false,
        secretBase32: seed,
      },
    });
    expect(chRes.status).toBe(200);
    const chId = (chRes.body as { challengeId: string }).challengeId;
    const detailsRes = await ownerUnixRequest(
      h.socketPath,
      'GET',
      `/owner/stepup/challenges/${chId}`,
    );
    expect(detailsRes.status).toBe(200);
    const details = detailsRes.body as { params: Record<string, unknown>; summary: string };
    expect(JSON.stringify(details)).not.toContain(seed);
    expect(details.params.totpSecret).toBe('<bound>');
    expect(details.summary).not.toContain('secretEnc');
    expect(h.broker.store.stepUp.getChallengeById(chId)?.paramsJson ?? '').not.toContain(seed);

    const sanitized = sanitizeChallengeParamsForDisplay('stepup:enroll', {
      factorType: 'totp',
      label: 'x',
      secretEnc: envelope,
    }) as Record<string, unknown>;
    expect(sanitized.totpSecret).toBe('<bound>');
    expect(JSON.stringify(sanitized)).not.toContain(envelope);
    expect(JSON.stringify(sanitized)).not.toContain('secretEnc');

    const summary = buildChallengeSummary('stepup:enroll', {
      factorType: 'totp',
      label: 'x',
      secretEnc: envelope,
    });
    expect(summary).not.toContain(envelope);
    expect(summary).not.toContain(seed);
    expect(summary).toContain('totpSecret="<bound>"');

    expect(BROKER_REDACTED_PATHS).toContain('secretEnc');
    expect(BROKER_REDACTED_PATHS).toContain('*.secretEnc');
    const scrubbed = scrubLogValue({
      secretEnc: envelope,
      nested: { secretEnc: envelope },
    }) as { secretEnc: string; nested: { secretEnc: string } };
    expect(scrubbed.secretEnc).toBe('[REDACTED]');
    expect(scrubbed.nested.secretEnc).toBe('[REDACTED]');
    expect(JSON.stringify(scrubbed)).not.toContain(envelope);
  });

  it('produces backups that contain no plaintext TOTP seed', async () => {
    const { keyFile } = createMasterKeyFile();
    const h = await setup({ totpMasterKeyFile: keyFile });
    await h.initPassphrase();

    const seed = generateTotpSecret().secretBase32;
    const enrollStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', {
      factorType: 'totp',
      label: 'backup-hygiene-totp',
      deactivateExisting: false,
      secretBase32: seed,
    });
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'backup-hygiene-totp', secretBase32: seed },
      deactivateExisting: false,
      stepUp: enrollStepUp,
    });
    expect(enrollRes.status).toBe(200);

    const backup = h.broker.store.backupToDirectory(h.backupsDir, 'seed-hygiene.db');
    expect(backup.integrityOk).toBe(true);
    const backupBytes = readFileSync(backup.path);
    expect(backupBytes.includes(Buffer.from(seed, 'utf8'))).toBe(false);
  });
});
