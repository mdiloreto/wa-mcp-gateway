import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import {
  createEnrollPassphraseCommitment,
  generateTotpCode,
  generateTotpSecret,
} from '@wa-mcp-gateway/policy-guard';
import { GatewayError, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import { BATCH_OPERATION_PARAM_SCHEMAS, OWNER_GATED_ROUTE_BODY_SCHEMAS } from '../src/index.js';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixNdjsonStream,
  ownerUnixRequest,
  waitUntil,
  type TestBrokerHarness,
} from './helpers.js';

describe('Owner Unix socket (0600) lifecycle & step-up enforcement', () => {
  const harnesses: TestBrokerHarness[] = [];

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
  });

  it('creates owner.sock with 0600 permissions, enforces ERR_STEP_UP_NOT_ENROLLED before init, and consumes one-time bootstrap secret', async () => {
    const h = await setup();

    const st = statSync(h.socketPath);
    expect(st.isSocket()).toBe(true);
    expect(st.mode & 0o777).toBe(0o600);

    // Health reports stepUpEnrolled: false initially
    const healthBefore = await ownerUnixRequest(h.socketPath, 'GET', '/owner/health');
    expect(healthBefore.status).toBe(200);
    expect((healthBefore.body as { stepUpEnrolled: boolean }).stepUpEnrolled).toBe(false);

    // Sensitive owner operations fail closed with ERR_STEP_UP_NOT_ENROLLED (412) before init
    const preInitToken = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'early',
      accountIds: [],
      scopes: ['read'],
    });
    expect(preInitToken.status).toBe(412);
    expect((preInitToken.body as { code: string }).code).toBe('ERR_STEP_UP_NOT_ENROLLED');

    const preInitChallenge = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenge', {
      operation: 'token:issue',
      params: {},
    });
    expect(preInitChallenge.status).toBe(412);
    expect((preInitChallenge.body as { code: string }).code).toBe('ERR_STEP_UP_NOT_ENROLLED');

    // Wrong bootstrap secret fails with ERR_STEP_UP_INVALID
    const badInit = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret: 'wrong-bootstrap-secret',
      factor: { factorType: 'passphrase', label: 'primary', passphrase: TEST_PASSPHRASE },
    });
    expect(badInit.status).toBe(403);
    expect((badInit.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    expect(existsSync(h.bootstrapSecretFile)).toBe(true);

    // Valid one-time bootstrap secret succeeds and deletes file on disk
    const secret = readFileSync(h.bootstrapSecretFile, 'utf8').trim();
    const okInit = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret: secret,
      factor: { factorType: 'passphrase', label: 'primary', passphrase: TEST_PASSPHRASE },
    });
    expect(okInit.status).toBe(200);
    expect((okInit.body as { factor: { factorType: string } }).factor.factorType).toBe('passphrase');
    expect(existsSync(h.bootstrapSecretFile)).toBe(false);

    // Reusing bootstrap secret a second time fails closed
    const secondInit = await ownerUnixRequest(h.socketPath, 'POST', '/owner/init', {
      bootstrapSecret: secret,
      factor: { factorType: 'passphrase', label: 'second', passphrase: TEST_PASSPHRASE },
    });
    expect(secondInit.status).toBe(403);
    expect((secondInit.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
  });

  it('supports stepup enroll (TOTP & passphrase) and rejects cross-op challenge swaps with ERR_STEP_UP_INVALID', async () => {
    const h = await setup();
    await h.initPassphrase();

    // Enroll a TOTP factor using the passphrase factor (client-generated secretBase32, R3-4)
    const clientTotpSecret = generateTotpSecret().secretBase32;
    const enrollTotpParams = {
      factorType: 'totp',
      label: 'owner-totp',
      deactivateExisting: true,
      secretBase32: clientTotpSecret,
    };
    const enrollStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', enrollTotpParams);
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'owner-totp', secretBase32: clientTotpSecret },
      deactivateExisting: true,
      stepUp: enrollStepUp,
    });
    expect(enrollRes.status).toBe(200);
    const enrollBody = enrollRes.body as {
      factor: { id: string; factorType: string };
      totpProvisioning?: { secretBase32: string; otpauthUri: string };
    };
    expect(enrollBody.factor.factorType).toBe('totp');
    expect(enrollBody.totpProvisioning?.secretBase32).toBeTruthy();
    expect(enrollBody.totpProvisioning?.otpauthUri).toContain('otpauth://totp/');

    const secretBase32 = enrollBody.totpProvisioning?.secretBase32 ?? '';
    const validTotpCode = generateTotpCode(secretBase32);

    // Cross-op swap: create a challenge bound to `backup:create`, attempt to use it for `token:issue`
    const wrongOpChallenge = await createStepUpCred(
      h.socketPath,
      'backup:create',
      { filename: 'snap.db' },
      { code: validTotpCode },
    );
    const swappedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'swapped-token',
      accountIds: [],
      scopes: ['read'],
      expiresAt: null,
      stepUp: wrongOpChallenge,
    });
    expect(swappedRes.status).toBe(403);
    expect((swappedRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Missing step-up fails with ERR_STEP_UP_REQUIRED
    const missingStepUp = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'no-stepup',
      accountIds: [],
      scopes: ['read'],
      expiresAt: null,
    });
    expect(missingStepUp.status).toBe(403);
    expect((missingStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    // Now use valid TOTP code on properly bound `stepup:enroll` to rotate back to passphrase
    const rotateCommitment = createEnrollPassphraseCommitment('new-rotated-passphrase-99');
    const rotateParams = {
      factorType: 'passphrase',
      label: 'rotated-passphrase',
      deactivateExisting: true,
      passphraseSaltHex: rotateCommitment.saltHex,
      passphraseCommitmentHex: rotateCommitment.commitmentHex,
    };
    const totpCred = await createStepUpCred(h.socketPath, 'stepup:enroll', rotateParams, {
      code: validTotpCode,
    });
    const rotateRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: {
        factorType: 'passphrase',
        label: 'rotated-passphrase',
        passphrase: 'new-rotated-passphrase-99',
      },
      deactivateExisting: true,
      passphraseSaltHex: rotateCommitment.saltHex,
      stepUp: totpCred,
    });
    expect(rotateRes.status).toBe(200);
    expect((rotateRes.body as { factor: { factorType: string } }).factor.factorType).toBe('passphrase');
  });

  it('enforces slot availability/online checks on account add, streams QR & pairing code on link, and waits for wipeAuth ack on unlink', async () => {
    const h = await setup();
    await h.initPassphrase();

    // No slot online yet -> ERR_SLOT_OFFLINE (503)
    const offlineAdd = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-1',
    });
    expect(offlineAdd.status).toBe(503);
    expect((offlineAdd.body as { code: string }).code).toBe('ERR_SLOT_OFFLINE');

    // Connect slot-1 online
    let allowWipeAck = false;
    const slot1 = await h.connectSlot('slot-1', {
      onLinkQr: () => {
        setTimeout(() => {
          slot1.emitEvent({
            type: 'event',
            slotId: 'slot-1',
            event: 'qr',
            timestamp: new Date().toISOString(),
            payload: { qr: '2@FAKE-QR-DATA-1234', expiresAt: new Date(Date.now() + 30_000).toISOString() },
          });
        }, 20);
      },
      onLinkPairingCode: (_accountId, phone) => `PAIR-${phone.slice(-4)}`,
      onWipeAuth: () => {
        if (!allowWipeAck) {
          throw new Error('simulated wipe failure before ack');
        }
        return { wiped: true };
      },
    });

    // Account add binds slot-1
    const add1 = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-1',
      displayName: 'Primary',
      slotId: 'slot-1',
    });
    expect(add1.status).toBe(201);
    expect((add1.body as { account: { slotId: string } }).account.slotId).toBe('slot-1');

    // Attempting to bind slot-1 again -> ERR_SLOT_UNAVAILABLE (409)
    const addDup = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-dup',
      slotId: 'slot-1',
    });
    expect(addDup.status).toBe(409);
    expect((addDup.body as { code: string }).code).toBe('ERR_SLOT_UNAVAILABLE');

    // Stream QR via NDJSON
    const qrStepUp = await createStepUpCred(h.socketPath, 'account:link', {
      accountId: 'acct-1',
      mode: 'qr',
    });
    const qrStream = await ownerUnixNdjsonStream(h.socketPath, '/owner/accounts/acct-1/link', {
      mode: 'qr',
      stream: true,
      maxEvents: 1,
      timeoutMs: 3_000,
      stepUp: qrStepUp,
    });
    expect(qrStream.status).toBe(200);
    expect(qrStream.events.some((e) => (e as { type?: string }).type === 'qr')).toBe(true);
    expect(qrStream.events.some((e) => (e as { type?: string }).type === 'done')).toBe(true);

    // Pairing code link
    const pairStepUp = await createStepUpCred(h.socketPath, 'account:link', {
      accountId: 'acct-1',
      mode: 'pairing_code',
      phoneNumberE164: '15551234567',
    });
    const pairRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts/acct-1/link', {
      mode: 'pairing_code',
      phoneNumberE164: '+15551234567',
      stream: false,
      stepUp: pairStepUp,
    });
    expect(pairRes.status).toBe(200);
    expect((pairRes.body as { pairingCode: string }).pairingCode).toBe('PAIR-4567');

    // Account unlink MUST wait for wipeAuth ack; if wipeAuth fails, slot remains bound!
    const unlinkStepUp1 = await createStepUpCred(h.socketPath, 'account:unlink', {
      accountId: 'acct-1',
    });
    const unlinkFail = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts/acct-1/unlink', {
      stepUp: unlinkStepUp1,
    });
    expect(unlinkFail.status).toBe(503);
    expect(h.broker.store.accounts.getById('acct-1')?.slotId).toBe('slot-1');

    // Now allow wipeAuth ack -> slot is unbound and reusable
    allowWipeAck = true;
    const unlinkStepUp2 = await createStepUpCred(h.socketPath, 'account:unlink', {
      accountId: 'acct-1',
    });
    const unlinkOk = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts/acct-1/unlink', {
      stepUp: unlinkStepUp2,
    });
    expect(unlinkOk.status).toBe(200);
    expect((unlinkOk.body as { wipedSlotId: string; account: { slotId: string | null } }).wipedSlotId).toBe('slot-1');
    expect((unlinkOk.body as { account: { slotId: string | null } }).account.slotId).toBeNull();

    // Slot-1 is now free for acct-2
    const add2 = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-2',
      slotId: 'slot-1',
    });
    expect(add2.status).toBe(201);
  });

  it('covers alias, policy, mandate, token, outbox, media stage, audit, and filename-only backup', async () => {
    const h = await setup({ factorChallengeRateLimitMax: 100 });
    await h.initPassphrase();
    await h.connectSlot('slot-1');

    // Add account with PN & LID self identities
    const acctRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '77778888@lid',
    });
    expect(acctRes.status).toBe(201);

    // Self-chat alias rejected with ERR_FORBIDDEN_SELF_CHAT
    const selfAliasParams = {
      accountId: 'acct-1',
      alias: 'myself',
      jid: '15550001111@s.whatsapp.net',
      type: 'dm',
      displayName: 'Myself',
      allowlisted: true,
    };
    const selfAliasRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...selfAliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', selfAliasParams),
    });
    expect(selfAliasRes.status).toBe(403);
    expect((selfAliasRes.body as { code: string }).code).toBe('ERR_FORBIDDEN_SELF_CHAT');

    // Alias add / list / update / remove
    const aliasParams = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15552223333@s.whatsapp.net',
      type: 'dm',
      displayName: 'Alice',
      allowlisted: false,
    };
    const aliasAdd = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });
    expect(aliasAdd.status).toBe(201);
    const aliasId = (aliasAdd.body as { alias: { id: string } }).alias.id;

    const aliasUpdateParams = { aliasId, displayName: 'Alice Updated', allowlisted: true };
    const aliasUpd = await ownerUnixRequest(h.socketPath, 'PATCH', `/owner/aliases/${aliasId}`, {
      displayName: 'Alice Updated',
      allowlisted: true,
      stepUp: await createStepUpCred(h.socketPath, 'alias:update', aliasUpdateParams),
    });
    expect(aliasUpd.status).toBe(200);
    expect((aliasUpd.body as { alias: { displayName: string; allowlisted: boolean } }).alias).toMatchObject({
      displayName: 'Alice Updated',
      allowlisted: true,
    });

    const aliasList = await ownerUnixRequest(h.socketPath, 'GET', '/owner/aliases?accountId=acct-1');
    expect(aliasList.status).toBe(200);
    expect((aliasList.body as { aliases: unknown[] }).aliases).toHaveLength(1);

    // Policy set & get
    const polParams = {
      accountId: 'acct-1',
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: { maxMessagesPerMinute: 10 },
    };
    const polSet = await ownerUnixRequest(h.socketPath, 'PUT', '/owner/policies/acct-1', {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: { maxMessagesPerMinute: 10 },
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });
    expect(polSet.status).toBe(200);

    const polGet = await ownerUnixRequest(h.socketPath, 'GET', '/owner/policies/acct-1');
    expect(polGet.status).toBe(200);
    expect((polGet.body as { accountPolicy: { profiles: string[] } }).accountPolicy.profiles).toEqual([
      'mandate-scoped',
    ]);

    // Token issue / list / revoke
    const tokParams = {
      name: 'agent-1',
      accountIds: ['acct-1'],
      scopes: ['read', 'send:text'],
      expiresAt: null,
    };
    const tokIssue = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });
    expect(tokIssue.status).toBe(201);
    const tokBody = tokIssue.body as { token: string; record: { id: string; tainted: boolean } };
    expect(tokBody.token.startsWith('wag_')).toBe(true);
    expect(tokBody.record.tainted).toBe(true);

    const tokList = await ownerUnixRequest(h.socketPath, 'GET', '/owner/tokens');
    expect(tokList.status).toBe(200);
    const listStr = JSON.stringify(tokList.body);
    expect(listStr).not.toContain(tokBody.token);

    // Mandate create / renew / list / revoke
    const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
    const mParams = {
      accountId: 'acct-1',
      tokenIds: [tokBody.record.id],
      aliasIds: [aliasId],
      actions: ['send:text'],
      budgetTotal: 5,
      expiresAt,
      approvalMode: 'required',
    };
    const mCreate = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });
    expect(mCreate.status).toBe(201);
    const mandateId = (mCreate.body as { mandate: { id: string } }).mandate.id;

    const renewExpires = new Date(Date.now() + 7_200_000).toISOString();
    const renewParams = { previousMandateId: mandateId, expiresAt: renewExpires, budgetTotal: 10 };
    const mRenew = await ownerUnixRequest(h.socketPath, 'POST', `/owner/mandates/${mandateId}/renew`, {
      expiresAt: renewExpires,
      budgetTotal: 10,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:renew', renewParams),
    });
    expect(mRenew.status).toBe(201);
    const renewedId = (mRenew.body as { mandate: { id: string; version: number } }).mandate.id;
    expect((mRenew.body as { mandate: { version: number } }).mandate.version).toBe(2);

    const mList = await ownerUnixRequest(h.socketPath, 'GET', '/owner/mandates?accountId=acct-1');
    expect(mList.status).toBe(200);
    expect((mList.body as { mandates: unknown[] }).mandates.length).toBeGreaterThanOrEqual(2);

    // Outbox list / reject / approve / resolve
    const outbox1 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId,
      tokenId: tokBody.record.id,
      mandateId: renewedId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'idem-rej-1',
      payload: { action: 'send:text', text: 'hello reject' },
      approvalReason: 'default_policy',
    });
    const outbox2 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId,
      tokenId: tokBody.record.id,
      mandateId: renewedId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'idem-app-1',
      payload: { action: 'send:text', text: 'hello approve' },
      approvalReason: 'default_policy',
    });

    const obList = await ownerUnixRequest(h.socketPath, 'GET', '/owner/outbox?accountId=acct-1');
    expect(obList.status).toBe(200);
    expect((obList.body as { items: unknown[] }).items).toHaveLength(2);

    const obReject = await ownerUnixRequest(h.socketPath, 'POST', `/owner/outbox/${outbox1.id}/reject`, {});
    expect(obReject.status).toBe(200);
    expect((obReject.body as { item: { status: string } }).item.status).toBe('cancelled');

    const obApprove = await ownerUnixRequest(h.socketPath, 'POST', `/owner/outbox/${outbox2.id}/approve`, {
      stepUp: await createStepUpCred(h.socketPath, 'outbox:approve', { outboxId: outbox2.id }),
    });
    expect(obApprove.status).toBe(200);
    expect((obApprove.body as { item: { status: string } }).item.status).toBe('queued');

    // Create uncertain row and resolve it via owner endpoint
    const outbox3 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId,
      tokenId: tokBody.record.id,
      mandateId: renewedId,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'idem-unc-1',
      payload: { action: 'send:text', text: 'uncertain msg' },
    });
    h.broker.store.outbox.claim(outbox3.id);
    h.broker.store.outbox.recordDispatchOutcome(outbox3.id, {
      outcome: 'uncertain',
      errorCode: 'ERR_TRANSPORT_DISCONNECTED',
    });
    const obResolve = await ownerUnixRequest(h.socketPath, 'POST', `/owner/outbox/${outbox3.id}/resolve`, {
      status: 'delivered',
      stepUp: await createStepUpCred(h.socketPath, 'outbox:resolve', {
        outboxId: outbox3.id,
        status: 'delivered',
      }),
    });
    expect(obResolve.status).toBe(200);
    expect((obResolve.body as { item: { status: string } }).item.status).toBe('delivered');

    // Media stage (owner)
    const png = createValidPngBytes();
    const pngSha = createHash('sha256').update(png).digest('hex');
    const stageRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/media/stage', {
      accountId: 'acct-1',
      mimeType: 'image/png',
      fileName: 'logo.png',
      contentBase64: png.toString('base64'),
      stepUp: await createStepUpCred(h.socketPath, 'media:stage', {
        accountId: 'acct-1',
        tokenId: 'owner',
        mimeType: 'image/png',
        fileName: 'logo.png',
        sha256: pngSha,
        sizeBytes: png.byteLength,
      }),
    });
    expect(stageRes.status).toBe(201);
    expect((stageRes.body as { sha256: string }).sha256).toBe(pngSha);

    // Revoke mandate, revoke token, remove alias
    const mRevoke = await ownerUnixRequest(h.socketPath, 'POST', `/owner/mandates/${renewedId}/revoke`, {});
    expect(mRevoke.status).toBe(200);
    expect((mRevoke.body as { mandate: { revokedAt: string | null } }).mandate.revokedAt).not.toBeNull();

    const tRevoke = await ownerUnixRequest(h.socketPath, 'POST', `/owner/tokens/${tokBody.record.id}/revoke`, {});
    expect(tRevoke.status).toBe(200);
    expect((tRevoke.body as { token: { revokedAt: string | null } }).token.revokedAt).not.toBeNull();

    const aRemove = await ownerUnixRequest(h.socketPath, 'DELETE', `/owner/aliases/${aliasId}`, {
      stepUp: await createStepUpCred(h.socketPath, 'alias:remove', { aliasId }),
    });
    expect(aRemove.status).toBe(200);
    expect((aRemove.body as { removed: boolean }).removed).toBe(true);

    // Audit list & export
    const auditList = await ownerUnixRequest(h.socketPath, 'GET', '/owner/audit?limit=10');
    expect(auditList.status).toBe(200);
    expect((auditList.body as { events: unknown[] }).events.length).toBeGreaterThan(0);

    const auditExport = await ownerUnixRequest(h.socketPath, 'GET', '/owner/audit/export?afterSeq=0');
    expect(auditExport.status).toBe(200);
    expect((auditExport.body as { events: unknown[] }).events.length).toBeGreaterThanOrEqual(5);

    // Backup rejects path traversal & absolute paths
    for (const badName of ['../escape.db', '/tmp/abs.db', 'sub/dir.db', '..']) {
      const badBackup = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
        filename: badName,
        stepUp: await createStepUpCred(h.socketPath, 'backup:create', { filename: badName }),
      });
      expect(badBackup.status).toBe(400);
      expect((badBackup.body as { code: string }).code).toBe('ERR_VALIDATION');
    }

    // Valid filename-only backup succeeds inside backupsDir
    const okBackup = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'snapshot-01.db',
      stepUp: await createStepUpCred(h.socketPath, 'backup:create', { filename: 'snapshot-01.db' }),
    });
    expect(okBackup.status).toBe(201);
    const backupInfo = (okBackup.body as { backup: { filename: string; integrityOk: boolean } }).backup;
    expect(backupInfo.filename).toBe('snapshot-01.db');
    expect(backupInfo.integrityOk).toBe(true);
    expect(existsSync(path.join(h.backupsDir, 'snapshot-01.db'))).toBe(true);
  });

  it('supports V1.1 step-up-bound token scoping/rotation, DM-only altJids with self-LID guard, mandate rate limits & 90-day cap, and owner-only expiringWithinDays filter', async () => {
    const h = await setup({ factorChallengeRateLimitMax: 100 });
    await h.initPassphrase();
    await h.connectSlot('slot-1');

    // Start account WITHOUT self-LID to verify M3 unknown-self-LID guard
    const acctRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
    });
    expect(acctRes.status).toBe(201);

    // 1. Adding @lid altJid while account.lidJid is unknown fails closed with 409 ERR_ACCOUNT_NOT_LINKED
    const unknownLidParams = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15551234567@s.whatsapp.net',
      altJids: ['987654321@lid'],
      type: 'dm',
      displayName: 'Alice',
      allowlisted: true,
    };
    const unknownLidRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...unknownLidParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', unknownLidParams),
    });
    expect(unknownLidRes.status).toBe(409);
    expect((unknownLidRes.body as { code: string }).code).toBe('ERR_ACCOUNT_NOT_LINKED');

    // Now set account self-LID (step-up gated via account:identity in V1.3)
    const setIdParams = {
      accountId: 'acct-1',
      lidJid: '11112222333@lid',
      status: 'connected',
    };
    const setIdRes = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-1/identity', {
      lidJid: '11112222333@lid',
      status: 'connected',
      stepUp: await createStepUpCred(h.socketPath, 'account:identity', setIdParams),
    });
    expect(setIdRes.status).toBe(200);

    // Group alias with altJids is rejected with 400 ERR_VALIDATION
    const groupAltParams = {
      accountId: 'acct-1',
      alias: 'expenses',
      jid: '120363000001@g.us',
      altJids: ['987654321@lid'],
      type: 'group',
      displayName: 'Expenses',
      allowlisted: true,
    };
    const groupAltRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...groupAltParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', groupAltParams),
    });
    expect(groupAltRes.status).toBe(400);
    expect((groupAltRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Self-chat altJid (account's own LID with device suffix) rejected with 403 ERR_FORBIDDEN_SELF_CHAT
    const selfAltParams = {
      accountId: 'acct-1',
      alias: 'alice-bad',
      jid: '15551234567@s.whatsapp.net',
      altJids: ['11112222333@lid'],
      type: 'dm',
      displayName: 'Alice Bad',
      allowlisted: false,
    };
    const selfAltRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...selfAltParams,
      altJids: ['11112222333:5@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', selfAltParams),
    });
    expect(selfAltRes.status).toBe(403);
    expect((selfAltRes.body as { code: string }).code).toBe('ERR_FORBIDDEN_SELF_CHAT');

    // Tampered altJids fails step-up binding with 403 ERR_STEP_UP_INVALID
    const validDmParams = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15551234567@s.whatsapp.net',
      altJids: ['987654321@lid'],
      type: 'dm',
      displayName: 'Alice',
      allowlisted: true,
    };
    const tamperedAltRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...validDmParams,
      altJids: ['555555555@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', validDmParams),
    });
    expect(tamperedAltRes.status).toBe(403);
    expect((tamperedAltRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Valid DM alias with device-suffixed LID altJid succeeds and normalizes :3 away
    const addAlice = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...validDmParams,
      altJids: ['987654321:3@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', validDmParams),
    });
    expect(addAlice.status).toBe(201);
    const aliceAlias = (addAlice.body as { alias: { id: string; altJids: string[] } }).alias;
    expect(aliceAlias.altJids).toEqual(['987654321@lid']);

    // Update DM alias altJids via PATCH under step-up
    const updAltParams = { aliasId: aliceAlias.id, altJids: ['987654321@lid', '444333222@lid'] };
    const updAlice = await ownerUnixRequest(h.socketPath, 'PATCH', `/owner/aliases/${aliceAlias.id}`, {
      altJids: ['987654321@lid', '444333222:1@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'alias:update', updAltParams),
    });
    expect(updAlice.status).toBe(200);
    expect((updAlice.body as { alias: { altJids: string[] } }).alias.altJids).toEqual([
      '987654321@lid',
      '444333222@lid',
    ]);

    // Register a group alias for token scoping
    const grpParams = {
      accountId: 'acct-1',
      alias: 'expenses',
      jid: '120363000001@g.us',
      type: 'group',
      displayName: 'Expenses',
      allowlisted: true,
    };
    const addGrp = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...grpParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', grpParams),
    });
    expect(addGrp.status).toBe(201);
    const grpAliasId = (addGrp.body as { alias: { id: string } }).alias.id;

    // 2. Token issuance: reject empty readAliasIds / identityAliasIds with 400 ERR_VALIDATION
    const emptyReadTok = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'empty-read',
      accountIds: ['acct-1'],
      scopes: ['read'],
      readAliasIds: [],
    });
    expect(emptyReadTok.status).toBe(400);
    expect((emptyReadTok.body as { code: string }).code).toBe('ERR_VALIDATION');

    const emptyIdTok = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      name: 'empty-id',
      accountIds: ['acct-1'],
      scopes: ['read'],
      identityAliasIds: [],
    });
    expect(emptyIdTok.status).toBe(400);
    expect((emptyIdTok.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Issue v1 token with step-up-bound readAliasIds & identityAliasIds
    const tokV1Params = {
      name: 'expense-v1',
      accountIds: ['acct-1'],
      scopes: ['read', 'send:text'],
      expiresAt: null,
      readAliasIds: [grpAliasId],
      identityAliasIds: [aliceAlias.id],
    };
    // Tampering readAliasIds breaks step-up binding
    const tamperedTokRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokV1Params,
      readAliasIds: [aliceAlias.id],
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokV1Params),
    });
    expect(tamperedTokRes.status).toBe(403);
    expect((tamperedTokRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    const tokV1Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokV1Params,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokV1Params),
    });
    expect(tokV1Res.status).toBe(201);
    const tokV1 = (
      tokV1Res.body as {
        record: {
          id: string;
          principalId: string;
          readAliasIds: string[] | null;
          identityAliasIds: string[] | null;
        };
      }
    ).record;
    expect(tokV1.principalId).toBe(tokV1.id);
    expect(tokV1.readAliasIds).toEqual([grpAliasId]);
    expect(tokV1.identityAliasIds).toEqual([aliceAlias.id]);

    // Unknown replacesTokenId fails with 404 ERR_NOT_FOUND
    const badReplaceParams = {
      name: 'expense-bad',
      accountIds: ['acct-1'],
      scopes: ['read'],
      expiresAt: null,
      replacesTokenId: 'tok_does_not_exist',
    };
    const badReplaceRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...badReplaceParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', badReplaceParams),
    });
    expect(badReplaceRes.status).toBe(404);
    expect((badReplaceRes.body as { code: string }).code).toBe('ERR_NOT_FOUND');

    // Rotate v1 -> v2 via replacesTokenId inherits principalId
    const tokV2Params = {
      name: 'expense-v2',
      accountIds: ['acct-1'],
      scopes: ['read', 'send:text'],
      expiresAt: null,
      readAliasIds: [grpAliasId],
      identityAliasIds: [aliceAlias.id],
      replacesTokenId: tokV1.id,
    };
    const tokV2Res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokV2Params,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokV2Params),
    });
    expect(tokV2Res.status).toBe(201);
    const tokV2 = (tokV2Res.body as { record: { id: string; principalId: string } }).record;
    expect(tokV2.id).not.toBe(tokV1.id);
    expect(tokV2.principalId).toBe(tokV1.id);

    // 3. Mandates: 90-day cap, rateLimit, renew preserve/clear, and owner-only expiringWithinDays
    const over90Days = new Date(Date.now() + 91 * 86_400_000).toISOString();
    const badTtlParams = {
      accountId: 'acct-1',
      tokenIds: [tokV2.id],
      aliasIds: [grpAliasId],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt: over90Days,
      approvalMode: 'auto',
    };
    const badTtlRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...badTtlParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', badTtlParams),
    });
    expect(badTtlRes.status).toBe(400);
    expect((badTtlRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Out-of-bounds rateLimit (periodSeconds < 60) rejected with 400 ERR_VALIDATION
    const badRateRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      accountId: 'acct-1',
      tokenIds: [tokV2.id],
      aliasIds: [grpAliasId],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 3 * 86_400_000).toISOString(),
      approvalMode: 'auto',
      rateLimit: { count: 5, periodSeconds: 30 },
    });
    expect(badRateRes.status).toBe(400);
    expect((badRateRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Create soon-expiring (3d) low-budget (1 of 10) rate-limited mandate
    const soonExpiresAt = new Date(Date.now() + 3 * 86_400_000).toISOString();
    const mSoonParams = {
      accountId: 'acct-1',
      tokenIds: [tokV2.id],
      aliasIds: [grpAliasId],
      actions: ['send:text'],
      budgetTotal: 1,
      expiresAt: soonExpiresAt,
      approvalMode: 'auto',
      rateLimit: { count: 2, periodSeconds: 120 },
    };
    const mSoonRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...mSoonParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mSoonParams),
    });
    expect(mSoonRes.status).toBe(201);
    const mSoon = (
      mSoonRes.body as {
        mandate: {
          id: string;
          rateLimit: { count: number; periodSeconds: number } | null;
          rateUsedInWindow: number | null;
          expiringSoon: boolean;
          lowBudget: boolean;
        };
      }
    ).mandate;
    expect(mSoon.rateLimit).toEqual({ count: 2, periodSeconds: 120 });
    expect(mSoon.rateUsedInWindow).toBe(0);
    expect(mSoon.expiringSoon).toBe(true);
    expect(mSoon.lowBudget).toBe(true);

    // Renew without rateLimit preserves existing rateLimit (30d expiry -> expiringSoon: false)
    const farExpiresAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
    const renewPreserveParams = {
      previousMandateId: mSoon.id,
      expiresAt: farExpiresAt,
      budgetTotal: 50,
    };
    const mPreserveRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/mandates/${mSoon.id}/renew`,
      {
        expiresAt: farExpiresAt,
        budgetTotal: 50,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:renew', renewPreserveParams),
      },
    );
    expect(mPreserveRes.status).toBe(201);
    const mPreserve = (
      mPreserveRes.body as {
        mandate: {
          id: string;
          rateLimit: { count: number; periodSeconds: number } | null;
          expiringSoon: boolean;
          lowBudget: boolean;
        };
      }
    ).mandate;
    expect(mPreserve.rateLimit).toEqual({ count: 2, periodSeconds: 120 });
    expect(mPreserve.expiringSoon).toBe(false);
    expect(mPreserve.lowBudget).toBe(false);

    // Simultaneous rateLimit + clearRateLimit rejected with 400 ERR_VALIDATION
    const badClearParams = {
      previousMandateId: mPreserve.id,
      expiresAt: farExpiresAt,
      rateLimit: { count: 3, periodSeconds: 60 },
      clearRateLimit: true,
    };
    const badClearRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/mandates/${mPreserve.id}/renew`,
      {
        expiresAt: farExpiresAt,
        rateLimit: { count: 3, periodSeconds: 60 },
        clearRateLimit: true,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:renew', badClearParams),
      },
    );
    expect(badClearRes.status).toBe(400);
    expect((badClearRes.body as { code: string }).code).toBe('ERR_VALIDATION');

    // Renew with clearRateLimit: true clears rateLimit -> null and rateUsedInWindow -> null
    const renewClearParams = {
      previousMandateId: mPreserve.id,
      expiresAt: farExpiresAt,
      clearRateLimit: true,
    };
    const mClearedRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/mandates/${mPreserve.id}/renew`,
      {
        expiresAt: farExpiresAt,
        clearRateLimit: true,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:renew', renewClearParams),
      },
    );
    expect(mClearedRes.status).toBe(201);
    const mCleared = (
      mClearedRes.body as {
        mandate: {
          rateLimit: null;
          rateUsedInWindow: null;
        };
      }
    ).mandate;
    expect(mCleared.rateLimit).toBeNull();
    expect(mCleared.rateUsedInWindow).toBeNull();

    // GET /owner/mandates?expiringWithinDays=7 returns ONLY mSoon (3d < 7d), NOT 30d mandates!
    const expiringList = await ownerUnixRequest(
      h.socketPath,
      'GET',
      '/owner/mandates?accountId=acct-1&expiringWithinDays=7',
    );
    expect(expiringList.status).toBe(200);
    const expiringMandates = (
      expiringList.body as {
        mandates: { id: string; expiringSoon: boolean; lowBudget: boolean; rateUsedInWindow: number | null }[];
      }
    ).mandates;
    expect(expiringMandates.map((m) => m.id)).toEqual([mSoon.id]);
    expect(expiringMandates[0]?.expiringSoon).toBe(true);
    expect(expiringMandates[0]?.lowBudget).toBe(true);
    expect(expiringMandates[0]?.rateUsedInWindow).toBe(0);
  });

  it('transitions account from restart_required disconnect to connected, populates normalized pnJid/lidJid and linkedAt, audits account_connected, and ends account link stream', async () => {
    const h = await setup();
    await h.initPassphrase();

    const connectedTimestamp = '2026-12-06T12:34:56.000Z';
    const slot1 = await h.connectSlot('slot-1', {
      onLinkQr: () => {
        setTimeout(() => {
          slot1.emitEvent({
            type: 'event',
            slotId: 'slot-1',
            event: 'qr',
            timestamp: '2026-12-06T12:34:50.000Z',
            payload: { qr: '2@REAL-PAIRING-QR' },
          });
        }, 15);
        setTimeout(() => {
          slot1.emitEvent({
            type: 'event',
            slotId: 'slot-1',
            event: 'disconnect',
            timestamp: '2026-12-06T12:34:53.000Z',
            payload: {
              disconnect: {
                code: 515,
                rawCode: 515,
                reason: 'restart_required',
                action: 'reconnect_clean',
                ownerAlert: false,
              },
              quarantined: false,
            },
          });
        }, 30);
        setTimeout(() => {
          slot1.emitEvent({
            type: 'event',
            slotId: 'slot-1',
            event: 'connected',
            timestamp: connectedTimestamp,
            payload: {
              pnJid: '15550003333:6@S.WHATSAPP.NET',
              lidJid: '180075194519755:6@LID',
            },
          });
        }, 50);
      },
    });

    const addRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_primary',
      displayName: 'Primary',
      slotId: 'slot-1',
    });
    expect(addRes.status).toBe(201);

    const linkStepUp = await createStepUpCred(h.socketPath, 'account:link', {
      accountId: 'acct_primary',
      mode: 'qr',
    });
    const stream = await ownerUnixNdjsonStream(h.socketPath, '/owner/accounts/acct_primary/link', {
      mode: 'qr',
      stream: true,
      maxEvents: 5,
      timeoutMs: 3_000,
      stepUp: linkStepUp,
    });

    expect(stream.status).toBe(200);
    expect(stream.events).toEqual([
      { type: 'qr', qr: '2@REAL-PAIRING-QR' },
      {
        type: 'connected',
        pnJid: '15550003333@s.whatsapp.net',
        lidJid: '180075194519755@lid',
      },
      { type: 'done' },
    ]);

    const account = h.broker.store.accounts.getById('acct_primary');
    expect(account).toMatchObject({
      id: 'acct_primary',
      status: 'connected',
      disconnectReason: null,
      pnJid: '15550003333@s.whatsapp.net',
      lidJid: '180075194519755@lid',
      linkedAt: connectedTimestamp,
    });

    const connectedAudits = h.broker.store.audit.list({
      accountId: 'acct_primary',
      eventType: 'account_connected',
    });
    expect(connectedAudits).toHaveLength(1);
    expect(connectedAudits[0]).toMatchObject({
      severity: 'info',
      actorType: 'transport',
      actorId: 'slot-1',
      accountId: 'acct_primary',
      metadata: {
        hasPnJid: true,
        hasLidJid: true,
      },
    });

    // Subsequent connected event omitting pnJid/lidJid preserves existing values and original linkedAt
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'connected',
      timestamp: '2026-12-06T13:00:00.000Z',
      payload: {},
    });
    await waitUntil(
      () =>
        h.broker.store.audit.list({ accountId: 'acct_primary', eventType: 'account_connected' })
          .length === 2,
    );
    const afterReconnect = h.broker.store.accounts.getById('acct_primary');
    expect(afterReconnect).toMatchObject({
      status: 'connected',
      disconnectReason: null,
      pnJid: '15550003333@s.whatsapp.net',
      lidJid: '180075194519755@lid',
      linkedAt: connectedTimestamp,
    });
  });

  it('auto-reconnects previously linked or restart_required accounts on slot online, but skips fresh unlinked accounts and halted accounts whose connection was replaced', async () => {
    const h = await setup();
    await h.initPassphrase();

    // 1. Fresh bound account (disconnected, linkedAt: null, disconnectReason: null) -> NO auto-connect
    let slot1 = await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({ id: 'acct_fresh', slotId: 'slot-1' });
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));

    const freshConnectCalls: string[] = [];
    slot1 = await h.connectSlot('slot-1', {
      onConnect: (accountId) => {
        freshConnectCalls.push(accountId);
      },
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(freshConnectCalls).toEqual([]);

    // 2. Previously linked account (linkedAt != null) -> auto-connects on slot reconnect
    h.broker.store.accounts.update('acct_fresh', {
      status: 'disconnected',
      linkedAt: '2026-12-06T10:00:00.000Z',
      disconnectReason: 'connection_closed',
    });
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));

    const linkedConnectCalls: string[] = [];
    slot1 = await h.connectSlot('slot-1', {
      onConnect: (accountId) => {
        linkedConnectCalls.push(accountId);
      },
    });
    await waitUntil(() => linkedConnectCalls.length === 1);
    expect(linkedConnectCalls).toEqual(['acct_fresh']);

    // 3. Account in restart_required (even with linkedAt: null) -> auto-connects on slot reconnect
    const slot2 = await h.connectSlot('slot-2');
    h.broker.core.ownerAddAccount({ id: 'acct_515', slotId: 'slot-2' });
    h.broker.store.accounts.update('acct_515', {
      status: 'disconnected',
      disconnectReason: 'restart_required',
    });
    await slot2.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-2'));

    const restartConnectCalls: string[] = [];
    await h.connectSlot('slot-2', {
      onConnect: (accountId) => {
        restartConnectCalls.push(accountId);
      },
    });
    await waitUntil(() => restartConnectCalls.length === 1);
    expect(restartConnectCalls).toEqual(['acct_515']);

    // 4. Halted account replaced by another session (even with linkedAt != null) -> NEVER auto-connects
    h.broker.store.accounts.update('acct_fresh', {
      status: 'halted',
      disconnectReason: 'connection_replaced',
    });
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));

    const haltedConnectCalls: string[] = [];
    slot1 = await h.connectSlot('slot-1', {
      onConnect: (accountId) => {
        haltedConnectCalls.push(accountId);
      },
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(haltedConnectCalls).toEqual([]);

    // 4b. Halted account for any other reason -> auto-connects, so the slow retry survives a worker restart
    h.broker.store.accounts.update('acct_fresh', {
      status: 'halted',
      disconnectReason: 'forbidden',
    });
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));

    const haltedRetryConnectCalls: string[] = [];
    slot1 = await h.connectSlot('slot-1', {
      onConnect: (accountId) => {
        haltedRetryConnectCalls.push(accountId);
      },
    });
    await waitUntil(() => haltedRetryConnectCalls.length === 1);
    expect(haltedRetryConnectCalls).toEqual(['acct_fresh']);

    // 5. Unlinked account (status: 'unlinked', even with linkedAt != null) -> NEVER auto-connects
    h.broker.store.accounts.update('acct_fresh', {
      status: 'unlinked',
      disconnectReason: 'logged_out',
    });
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));

    const unlinkedConnectCalls: string[] = [];
    await h.connectSlot('slot-1', {
      onConnect: (accountId) => {
        unlinkedConnectCalls.push(accountId);
      },
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(unlinkedConnectCalls).toEqual([]);
  });

  it('writes one account_halted audit row per halt episode and a new row when the reason changes', async () => {
    const h = await setup();
    await h.initPassphrase();

    const slot1 = await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({ id: 'acct_halt', slotId: 'slot-1' });

    const emitHalt = (code: number, reason: string, second: number): void => {
      slot1.emitEvent({
        type: 'event',
        slotId: 'slot-1',
        event: 'disconnect',
        timestamp: `2026-12-06T12:00:0${second}.000Z`,
        payload: {
          disconnect: { code, rawCode: code, reason, action: 'halt_alert', ownerAlert: true },
          quarantined: false,
        },
      });
    };
    const haltedRows = (): number =>
      h.broker.store.audit.list({ accountId: 'acct_halt', eventType: 'account_halted' }).length;

    emitHalt(403, 'forbidden', 1);
    await waitUntil(() => haltedRows() === 1);
    emitHalt(403, 'forbidden', 2);
    await new Promise((r) => setTimeout(r, 80));
    expect(haltedRows()).toBe(1);

    emitHalt(500, 'bad_session', 3);
    await waitUntil(() => haltedRows() === 2);
    expect(h.broker.store.accounts.getById('acct_halt')).toMatchObject({
      status: 'halted',
      disconnectReason: 'bad_session',
    });
  });

  it('marks a connected account disconnected with reason slot_offline when its slot drops, but leaves halted accounts alone', async () => {
    const h = await setup();
    await h.initPassphrase();
    const linkedAt = '2026-12-06T10:00:00.000Z';

    const slot1 = await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({ id: 'acct_up', slotId: 'slot-1' });
    h.broker.store.accounts.update('acct_up', { status: 'connected', linkedAt });
    await slot1.close();
    await waitUntil(() => h.broker.store.accounts.getById('acct_up')?.status === 'disconnected');
    expect(h.broker.store.accounts.getById('acct_up')).toMatchObject({
      status: 'disconnected',
      disconnectReason: 'slot_offline',
    });
    expect(
      h.broker.store.audit.list({ accountId: 'acct_up', eventType: 'account_disconnected' }),
    ).toHaveLength(1);

    const slot2 = await h.connectSlot('slot-2');
    h.broker.core.ownerAddAccount({ id: 'acct_replaced', slotId: 'slot-2' });
    const halted = { status: 'halted', disconnectReason: 'connection_replaced' } as const;
    h.broker.store.accounts.update('acct_replaced', { ...halted, linkedAt });
    await slot2.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-2'));
    expect(h.broker.store.accounts.getById('acct_replaced')).toMatchObject(halted);
  });

  it('supports account.role on create/update with step-up gating and rejects cross-op step-up replay', async () => {
    const h = await setup();
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    await h.connectSlot('slot-2');

    // Default role on create is 'bot'
    const addBot = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_bot',
      displayName: 'Bot Account',
      slotId: 'slot-1',
    });
    expect(addBot.status).toBe(201);
    expect((addBot.body as { account: { role: string } }).account.role).toBe('bot');

    // Explicit role 'personal' on create
    const addPersonal = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_personal',
      displayName: 'Personal Account',
      role: 'personal',
      slotId: 'slot-2',
    });
    expect(addPersonal.status).toBe(201);
    expect((addPersonal.body as { account: { role: string } }).account.role).toBe('personal');

    // GET /owner/accounts returns role on every account
    const listRes = await ownerUnixRequest(h.socketPath, 'GET', '/owner/accounts');
    expect(listRes.status).toBe(200);
    const listed = (listRes.body as { accounts: { id: string; role: string }[] }).accounts;
    expect(listed.find((a) => a.id === 'acct_bot')?.role).toBe('bot');
    expect(listed.find((a) => a.id === 'acct_personal')?.role).toBe('personal');

    // PATCH /owner/accounts/:id without step-up fails with 403 ERR_STEP_UP_REQUIRED
    const noStepUp = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct_bot', {
      role: 'personal',
    });
    expect(noStepUp.status).toBe(403);
    expect((noStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    // Step-up code bound to group:create CANNOT be replayed on account:update
    const groupCreateCred = await createStepUpCred(h.socketPath, 'group:create', {
      accountId: 'acct_personal',
      subject: 'Savings',
      participants: ['15550101001@s.whatsapp.net'],
      alias: 'alias_savings_group',
      displayName: 'Savings',
      allowlisted: false,
    });
    const replayedRes = await ownerUnixRequest(
      h.socketPath,
      'PATCH',
      '/owner/accounts/acct_personal',
      {
        role: 'bot',
        stepUp: groupCreateCred,
      },
    );
    expect(replayedRes.status).toBe(403);
    expect((replayedRes.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Valid step-up updates role & displayName and appends immutable account_updated audit event
    const updateParams = {
      accountId: 'acct_bot',
      displayName: 'Bot Promoted Personal',
      role: 'personal',
    };
    const okUpdate = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct_bot', {
      displayName: 'Bot Promoted Personal',
      role: 'personal',
      stepUp: await createStepUpCred(h.socketPath, 'account:update', updateParams),
    });
    expect(okUpdate.status).toBe(200);
    expect((okUpdate.body as { account: { role: string; displayName: string } }).account).toMatchObject({
      role: 'personal',
      displayName: 'Bot Promoted Personal',
    });

    const audits = h.broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'account_updated',
    });
    expect(audits).toHaveLength(1);
    expect(audits[0]?.metadata).toMatchObject({
      previousRole: 'bot',
      role: 'personal',
      displayNameChanged: true,
    });
  });

  it('enforces step-up, pre-RPC validation, self-chat denial, atomic alias/known_chat/audit registration, and failure recovery on POST /owner/groups', async () => {
    const h = await setup();
    await h.initPassphrase();

    let nextGroupJid = '120363777888999@g.us';
    const slot1 = await h.connectSlot('slot-1', {
      onCreateGroup: (input) => ({
        groupJid: nextGroupJid,
        subject: input.subject,
        participantJids: [...(input.participants ?? [])],
        createdAt: '2026-12-08T10:00:00.000Z',
      }),
    });

    // Unlinked account (no pnJid/lidJid/linkedAt, status disconnected)
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_bot',
      displayName: 'Bot',
      slotId: 'slot-1',
    });

    const baseGroupBody = {
      accountId: 'acct_bot',
      subject: 'Household Savings',
      participants: ['+15550101001'],
      alias: 'alias_savings_group',
      displayName: 'Household Savings',
      allowlisted: true,
    };
    const baseCanonicalParams = {
      accountId: 'acct_bot',
      subject: 'Household Savings',
      participants: ['15550101001@s.whatsapp.net'],
      alias: 'alias_savings_group',
      displayName: 'Household Savings',
      allowlisted: true,
    };

    // 1. Missing step-up -> 403 ERR_STEP_UP_REQUIRED before RPC
    const noStepUp = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', baseGroupBody);
    expect(noStepUp.status).toBe(403);
    expect((noStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    expect(slot1.createdGroups).toHaveLength(0);

    // 2. Unlinked account -> 409 ERR_ACCOUNT_NOT_LINKED before RPC
    const unlinkedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...baseGroupBody,
      stepUp: await createStepUpCred(h.socketPath, 'group:create', baseCanonicalParams),
    });
    expect(unlinkedRes.status).toBe(409);
    expect((unlinkedRes.body as { code: string }).code).toBe('ERR_ACCOUNT_NOT_LINKED');
    expect(slot1.createdGroups).toHaveLength(0);

    // Link account with self PN & LID (step-up gated via account:identity in V1.3)
    const linkIdParams = {
      accountId: 'acct_bot',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '99998888777@lid',
      status: 'connected',
    };
    await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct_bot/identity', {
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '99998888777@lid',
      status: 'connected',
      stepUp: await createStepUpCred(h.socketPath, 'account:identity', linkIdParams),
    });

    // 3. Self-chat PN participant -> 403 ERR_FORBIDDEN_SELF_CHAT before RPC
    const selfPnParams = {
      ...baseCanonicalParams,
      participants: ['15550001111@s.whatsapp.net'],
    };
    const selfPnRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...baseGroupBody,
      participants: ['+15550001111'],
      stepUp: await createStepUpCred(h.socketPath, 'group:create', selfPnParams),
    });
    expect(selfPnRes.status).toBe(403);
    expect((selfPnRes.body as { code: string }).code).toBe('ERR_FORBIDDEN_SELF_CHAT');
    expect(slot1.createdGroups).toHaveLength(0);

    // 4. Self-chat LID participant -> 403 ERR_FORBIDDEN_SELF_CHAT before RPC
    const selfLidParams = {
      ...baseCanonicalParams,
      participants: ['99998888777@lid'],
    };
    const selfLidRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...baseGroupBody,
      participants: ['99998888777:4@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'group:create', selfLidParams),
    });
    expect(selfLidRes.status).toBe(403);
    expect((selfLidRes.body as { code: string }).code).toBe('ERR_FORBIDDEN_SELF_CHAT');
    expect(slot1.createdGroups).toHaveLength(0);

    // 5. Happy path: invokes createGroup RPC and atomically registers group alias + known_chat + audit
    const okRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...baseGroupBody,
      stepUp: await createStepUpCred(h.socketPath, 'group:create', baseCanonicalParams),
    });
    expect(okRes.status).toBe(201);
    const created = okRes.body as {
      group: { groupJid: string; subject: string; participantJids: string[]; createdAt: string };
      alias: { id: string; alias: string; type: string; jid: string; allowlisted: boolean };
    };
    expect(created.group).toEqual({
      groupJid: '120363777888999@g.us',
      subject: 'Household Savings',
      participantJids: ['15550101001@s.whatsapp.net'],
      createdAt: '2026-12-08T10:00:00.000Z',
    });
    expect(created.alias).toMatchObject({
      alias: 'alias_savings_group',
      type: 'group',
      jid: '120363777888999@g.us',
      allowlisted: true,
    });
    expect(slot1.createdGroups).toHaveLength(1);

    // Verify known_chats joined with registeredAliasId
    const chatsRes = await ownerUnixRequest(h.socketPath, 'GET', '/owner/accounts/acct_bot/chats');
    expect(chatsRes.status).toBe(200);
    expect(
      (chatsRes.body as { chats: { jid: string; registeredAliasId: string | null }[] }).chats,
    ).toContainEqual(
      expect.objectContaining({
        jid: '120363777888999@g.us',
        type: 'group',
        displayName: 'Household Savings',
        registeredAliasId: created.alias.id,
      }),
    );

    // Verify immutable group_created audit event
    const groupAudits = h.broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'group_created',
    });
    expect(groupAudits).toHaveLength(1);
    expect(groupAudits[0]?.metadata).toMatchObject({
      alias: 'alias_savings_group',
      groupJid: '120363777888999@g.us',
    });

    // 6. Duplicate alias name rejected pre-RPC with 400 ERR_VALIDATION (no second RPC call!)
    const dupAliasRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...baseGroupBody,
      stepUp: await createStepUpCred(h.socketPath, 'group:create', baseCanonicalParams),
    });
    expect(dupAliasRes.status).toBe(400);
    expect((dupAliasRes.body as { code: string }).code).toBe('ERR_VALIDATION');
    expect(slot1.createdGroups).toHaveLength(1);

    // 7. Local insert conflict after remote create (duplicate JID returned by transport) logs high-severity audit & returns groupJid in error details
    nextGroupJid = '120363777888999@g.us'; // already indexed on alias_savings_group
    const conflictParams = {
      accountId: 'acct_bot',
      subject: 'Second Group',
      participants: ['15550101001@s.whatsapp.net'],
      alias: 'alias_second_group',
      displayName: 'Second Group',
      allowlisted: false,
    };
    const conflictRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...conflictParams,
      stepUp: await createStepUpCred(h.socketPath, 'group:create', conflictParams),
    });
    expect(conflictRes.status).toBe(400);
    expect((conflictRes.body as { details?: { groupJid?: string } }).details?.groupJid).toBe(
      '120363777888999@g.us',
    );
    const failAudits = h.broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'group_create_alias_registration_failed',
    });
    expect(failAudits).toHaveLength(1);
    expect(failAudits[0]?.severity).toBe('high');
    expect(failAudits[0]?.metadata.groupJid).toBe('120363777888999@g.us');

    // 8. Offline slot fails closed with 503 ERR_SLOT_OFFLINE
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));
    const offlineParams = {
      accountId: 'acct_bot',
      subject: 'Offline Group',
      participants: ['15550101001@s.whatsapp.net'],
      alias: 'alias_offline_group',
      displayName: 'Offline Group',
      allowlisted: false,
    };
    const offlineRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/groups', {
      ...offlineParams,
      stepUp: await createStepUpCred(h.socketPath, 'group:create', offlineParams),
    });
    expect(offlineRes.status).toBe(503);
    expect((offlineRes.body as { code: string }).code).toBe('ERR_SLOT_OFFLINE');
    expect(h.broker.store.aliases.getByName('acct_bot', 'alias_offline_group')).toBeNull();
  });

  it('interrupts bulk history when WhatsApp disconnects while the slot stays online', async () => {
    const h = await setup();
    await h.initPassphrase();
    const accountId = 'acct_history_disconnect';
    const { store } = h.broker;
    const slot = await h.connectSlot('slot-1', {
      onFetchHistory: () => {
        store.accounts.update(accountId, { status: 'disconnected' });
        throw new Error('Lost WhatsApp connection');
      },
    });
    h.broker.core.ownerAddAccount({
      id: accountId, displayName: 'History', slotId: 'slot-1',
      pnJid: '15550001001@s.whatsapp.net', lidJid: '1001001001@lid',
    });
    store.accounts.update(accountId, { status: 'connected', readMode: 'full' });
    store.knownChats.upsertBatch(accountId, [
      { jid: '15559990001@s.whatsapp.net', chatType: 'dm', displayName: 'First' },
      { jid: '15559990002@s.whatsapp.net', chatType: 'dm', displayName: 'Second' },
    ]);
    const params = { accountId, countPerChat: 10 };
    const run = async () => ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill-all', {
      ...params, stepUp: await createStepUpCred(h.socketPath, 'chat:backfill-all', params),
    });
    const unavailable = { status: 503, body: { code: 'ERR_TRANSPORT_DISCONNECTED' } };
    expect(await run()).toMatchObject(unavailable);
    expect(store.audit.list({ accountId, eventType: 'chat_history_import_interrupted' })).toHaveLength(1);
    expect(await run()).toMatchObject(unavailable);
    expect(slot.fetchedHistories).toHaveLength(1);

    store.accounts.update(accountId, { status: 'connected' });
    slot.handlers.onFetchHistory = () => {
      throw new GatewayError('ERR_TRANSPORT_DISCONNECTED', undefined, { disconnected: true });
    };
    expect(await run()).toMatchObject(unavailable);
    expect(slot.fetchedHistories).toHaveLength(2);

    slot.handlers.onFetchHistory = () => ({ received: 0, timedOut: false });
    expect(await run()).toMatchObject({ status: 200, body: { chats: 2, failed: 0 } });
    expect(slot.fetchedHistories).toHaveLength(4);
  });

  it('binds full mode and all-available history separately, pages serially, and stops on downgrade', async () => {
    const h = await setup();
    await h.initPassphrase();
    const accountId = 'acct_full';
    const remoteJid = '15559990001@s.whatsapp.net';
    let page = 0;
    const slot = await h.connectSlot('slot-1', {
      onFetchHistory: ({ count }) => {
        page++;
        if (page === 3) {
          return { received: 0, timedOut: false };
        }
        const timestamp = new Date(Date.UTC(2025, 0, 5 - page)).toISOString();
        h.broker.core.handleTransportEvent('slot-1', {
          type: 'event', slotId: 'slot-1', event: 'inboundMessage', timestamp,
          payload: {
            messageId: `page-${String(page)}`, remoteJid, fromMe: page === 1, history: true,
            timestamp, hasMedia: false, fields: sanitizeUntrustedInboundFields({ text: 'import' }),
          },
        });
        return {
          received: count, timedOut: false,
          oldest: { messageId: `page-${String(page)}`, fromMe: page === 1, timestampMs: Date.parse(timestamp) },
        };
      },
    });
    h.broker.core.ownerAddAccount({
      id: accountId, displayName: 'Full', slotId: 'slot-1',
      pnJid: '15550001001@s.whatsapp.net', lidJid: '1001001001@lid',
    });
    h.broker.store.accounts.update(accountId, { status: 'connected' });
    h.broker.store.knownChats.upsertBatch(accountId, [
      { jid: remoteJid, chatType: 'dm', displayName: 'Known' },
    ]);
    const accountUrl = '/owner/accounts/' + accountId;
    const path = '/owner/chats/backfill-all';
    const full = { accountId, readMode: 'full' };
    const all = { accountId, allAvailable: true };
    const run = async () => ownerUnixRequest(h.socketPath, 'POST', path, {
      ...all, stepUp: await createStepUpCred(h.socketPath, 'chat:backfill-all', all),
    });
    expect((await ownerUnixRequest(h.socketPath, 'PATCH', accountUrl, { readMode: 'full' })).status).toBe(403);
    expect((await run()).status).toBe(403);
    expect((await ownerUnixRequest(h.socketPath, 'PATCH', accountUrl, {
      readMode: 'full', stepUp: await createStepUpCred(h.socketPath, 'account:update', full),
    })).status).toBe(200);
    expect(h.broker.store.aliases.listByAccount(accountId)[0]?.alias).toMatch(/^auto_sync_/);
    expect((await ownerUnixRequest(h.socketPath, 'POST', path, all)).status).toBe(403);
    expect((await ownerUnixRequest(h.socketPath, 'POST', path, { ...all, countPerChat: 1 })).status).toBe(400);
    expect(slot.fetchedHistories).toHaveLength(0);
    const result = await run();
    expect(result).toMatchObject({ status: 200, body: {
      accountId, chats: 1, received: 400, failed: 0, skipped: 0, incomplete: 0, timedOut: 0,
    } });
    expect(slot.fetchedHistories.map(p => p.count)).toEqual([200, 200, 200]);
    expect(slot.fetchedHistories[1]?.anchor).toMatchObject({ messageId: 'page-1', fromMe: true });
    expect(slot.fetchedHistories[2]?.anchor.messageId).toBe('page-2');
    expect(h.broker.store.messages.list({ accountId }).messages).toHaveLength(2);
    expect(h.broker.store.messages.listAfterSeq(accountId, 0, { liveOnly: true })).toEqual([]);
    const audit = h.broker.store.audit.list({ accountId, eventType: 'chat_history_import_progress' });
    expect(audit).toHaveLength(1);
    expect(JSON.stringify(audit)).not.toContain(remoteJid);

    slot.handlers.onFetchHistory = () => ({
      received: 200, timedOut: false,
      oldest: { messageId: 'page-1', fromMe: true, timestampMs: Date.UTC(2025, 0, 4) },
    });
    expect((await run()).body).toMatchObject({ incomplete: 1 });
    expect(slot.fetchedHistories[3]?.anchor.messageId).not.toBe('page-2');
    expect(slot.fetchedHistories[4]?.anchor.messageId).toBe('page-1');
    slot.handlers.onFetchHistory = ({ anchor }) => ({ received: 0, timedOut: anchor.messageId !== 'page-1' });
    expect((await run()).body).toMatchObject({ timedOut: 1, incomplete: 0 });
    expect(slot.fetchedHistories.at(-1)?.anchor.messageId).toBe('page-1');
    slot.handlers.onFetchHistory = ({ anchor }) => {
      if (anchor.messageId !== 'page-1') {
        throw new Error('Synthetic anchor unsupported');
      }
      return { received: 0, timedOut: false };
    };
    expect((await run()).body).toMatchObject({ failed: 1, incomplete: 0 });
    expect(slot.fetchedHistories.at(-1)?.anchor.messageId).toBe('page-1');
    slot.handlers.onFetchHistory = () => {
      h.broker.core.ownerUpdateAccount({ accountId, readMode: 'all_except_blacklist', stepUp: undefined });
      return { received: 10, timedOut: false };
    };
    expect((await run()).status).toBe(403);
    expect(h.broker.store.messages.list({ accountId }).messages).toEqual([]);
    expect(slot.fetchedHistories).toHaveLength(10);
  });

  it('step-up gates owner chat backfill, resolves stored/synthetic anchors, forwards fetchHistory, and audits without JIDs or content', async () => {
    const h = await setup();
    await h.initPassphrase();

    const slot1 = await h.connectSlot('slot-1', {
      onFetchHistory: (input) => ({
        received: input.count > 10 ? 7 : 2,
        timedOut: input.count === 99,
      }),
    });

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_bot',
      displayName: 'Bot',
      slotId: 'slot-1',
    });

    const aliasName = 'alias_backfill_dm';
    const aliasJid = '15559990001@s.whatsapp.net';
    const defaultCount = 50;
    const baseParams = { accountId: 'acct_bot', alias: aliasName, count: defaultCount };

    // 1. Missing step-up -> 403 ERR_STEP_UP_REQUIRED before any RPC
    const noStepUp = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      accountId: 'acct_bot',
      alias: aliasName,
    });
    expect(noStepUp.status).toBe(403);
    expect((noStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    expect(slot1.fetchedHistories).toHaveLength(0);

    // 2. Unlinked account -> 409 ERR_ACCOUNT_NOT_LINKED before any RPC
    const unlinked = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      ...baseParams,
      stepUp: await createStepUpCred(h.socketPath, 'chat:backfill', baseParams),
    });
    expect(unlinked.status).toBe(409);
    expect((unlinked.body as { code: string }).code).toBe('ERR_ACCOUNT_NOT_LINKED');
    expect(slot1.fetchedHistories).toHaveLength(0);

    const botIdentityParams = {
      accountId: 'acct_bot',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '99998888777@lid',
      status: 'connected',
    };
    const botIdentityRes = await ownerUnixRequest(
      h.socketPath,
      'PATCH',
      '/owner/accounts/acct_bot/identity',
      {
        pnJid: botIdentityParams.pnJid,
        lidJid: botIdentityParams.lidJid,
        status: botIdentityParams.status,
        stepUp: await createStepUpCred(h.socketPath, 'account:identity', botIdentityParams),
      },
    );
    expect(botIdentityRes.status).toBe(200);

    // 3. Unknown alias -> 404 ERR_NOT_FOUND before any RPC
    const unknownAlias = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      ...baseParams,
      stepUp: await createStepUpCred(h.socketPath, 'chat:backfill', baseParams),
    });
    expect(unknownAlias.status).toBe(404);
    expect((unknownAlias.body as { code: string }).code).toBe('ERR_NOT_FOUND');
    expect(slot1.fetchedHistories).toHaveLength(0);

    // 4. Register the alias, then backfill with no stored messages -> synthetic anchor
    const aliasParams = {
      accountId: 'acct_bot',
      alias: aliasName,
      jid: aliasJid,
      type: 'dm',
      displayName: 'Backfill DM',
      allowlisted: true,
    };
    const addAlias = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });
    expect(addAlias.status).toBe(201);
    const aliasId = (addAlias.body as { alias: { id: string } }).alias.id;

    const syntheticRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      ...baseParams,
      stepUp: await createStepUpCred(h.socketPath, 'chat:backfill', baseParams),
    });
    expect(syntheticRes.status).toBe(200);
    expect(syntheticRes.body).toMatchObject({
      accountId: 'acct_bot',
      alias: aliasName,
      requested: defaultCount,
      received: 7,
      anchor: 'synthetic',
      timedOut: false,
    });
    expect(slot1.fetchedHistories).toHaveLength(1);
    expect(slot1.fetchedHistories[0]).toMatchObject({
      remoteJid: aliasJid,
      count: defaultCount,
      anchor: { fromMe: true },
    });
    expect(slot1.fetchedHistories[0]?.anchor.messageId).toMatch(/^[0-9A-F]{20}$/);
    expect(slot1.fetchedHistories[0]).not.toHaveProperty('altJids');

    // 5. Stored anchor = OLDEST message by WhatsApp timestamp (inbound -> fromMe false)
    h.broker.store.messages.append({
      accountId: 'acct_bot',
      aliasId,
      messageId: 'STORED-NEWER',
      direction: 'outbound',
      timestamp: '2026-12-02T00:00:00.000Z',
      fields: { untrusted: true, truncated: false },
    });
    h.broker.store.messages.append({
      accountId: 'acct_bot',
      aliasId,
      messageId: 'STORED-OLDEST',
      direction: 'inbound',
      timestamp: '2026-12-01T00:00:00.000Z',
      fields: { untrusted: true, truncated: false },
    });

    const storedParams = { accountId: 'acct_bot', alias: aliasName, count: 5 };
    const storedRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      ...storedParams,
      stepUp: await createStepUpCred(h.socketPath, 'chat:backfill', storedParams),
    });
    expect(storedRes.status).toBe(200);
    expect(storedRes.body).toMatchObject({
      requested: 5,
      received: 2,
      anchor: 'stored',
      timedOut: false,
    });
    expect(slot1.fetchedHistories[1]).toEqual({
      remoteJid: aliasJid,
      count: 5,
      anchor: {
        messageId: 'STORED-OLDEST',
        fromMe: false,
        timestampMs: Date.parse('2026-12-01T00:00:00.000Z'),
      },
    });

    // 6b. Alias altJids are forwarded and timedOut reaches response + audit.
    const altAliasParams = {
      accountId: 'acct_bot',
      alias: 'alias_backfill_alt',
      jid: '15559990002@s.whatsapp.net',
      altJids: ['1001001@lid'],
      type: 'dm',
      displayName: 'Backfill Alt',
      allowlisted: true,
    };
    const addAltAlias = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...altAliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', {
        accountId: 'acct_bot',
        alias: 'alias_backfill_alt',
        jid: '15559990002@s.whatsapp.net',
        altJids: ['1001001@lid'],
        type: 'dm',
        displayName: 'Backfill Alt',
        allowlisted: true,
      }),
    });
    expect(addAltAlias.status).toBe(201);
    const timedOutParams = { accountId: 'acct_bot', alias: 'alias_backfill_alt', count: 99 };
    const timedOutRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      ...timedOutParams,
      stepUp: await createStepUpCred(h.socketPath, 'chat:backfill', timedOutParams),
    });
    expect(timedOutRes.status).toBe(200);
    expect(timedOutRes.body).toMatchObject({
      alias: 'alias_backfill_alt',
      requested: 99,
      received: 7,
      timedOut: true,
    });
    expect(slot1.fetchedHistories[2]).toMatchObject({
      remoteJid: '15559990002@s.whatsapp.net',
      altJids: ['1001001@lid'],
      count: 99,
    });

    // 6. Count bounds rejected by the strict owner body schema
    const badCount = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      accountId: 'acct_bot',
      alias: aliasName,
      count: 201,
    });
    expect(badCount.status).toBe(400);
    expect((badCount.body as { code: string }).code).toBe('ERR_VALIDATION');

    // 7. Audit events carry alias metadata + counts only (no JIDs, no message content)
    const audits = h.broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'chat_history_backfill',
    });
    expect(audits).toHaveLength(3);
    for (const audit of audits) {
      expect(Object.keys(audit.metadata).sort()).toEqual([
        'alias',
        'aliasId',
        'anchor',
        'received',
        'requested',
        'timedOut',
      ]);
      expect(JSON.stringify(audit.metadata)).not.toContain('@');
    }
    expect(audits[0]?.metadata).toMatchObject({ aliasId, timedOut: false });
    expect(audits[1]?.metadata).toMatchObject({ aliasId, timedOut: false });
    expect(audits[2]?.metadata).toMatchObject({ alias: 'alias_backfill_alt', timedOut: true });

    // 8. Offline slot fails closed with 503 ERR_SLOT_OFFLINE
    await slot1.close();
    await waitUntil(() => !h.broker.slotRpc.isSlotOnline('slot-1'));
    const offlineParams = { accountId: 'acct_bot', alias: aliasName, count: 3 };
    const offlineRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/chats/backfill', {
      ...offlineParams,
      stepUp: await createStepUpCred(h.socketPath, 'chat:backfill', offlineParams),
    });
    expect(offlineRes.status).toBe(503);
    expect((offlineRes.body as { code: string }).code).toBe('ERR_SLOT_OFFLINE');
  });

  it('ingests knownChats push events dropping self-chat PN/LID JIDs and serves GET /owner/accounts/:id/chats joined with registeredAliasId', async () => {
    const h = await setup();
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_bot',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '88887777666@lid',
    });

    const telecomParams = {
      accountId: 'acct_bot',
      alias: 'alias_telecom_bot',
      jid: '15559990001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Telecom Bot',
      allowlisted: true,
    };
    const addTelecom = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...telecomParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', telecomParams),
    });
    expect(addTelecom.status).toBe(201);
    const telecomAliasId = (addTelecom.body as { alias: { id: string } }).alias.id;

    // Emit knownChats batch containing valid DM, unregistered group, and self-chat PN & LID variants
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'knownChats',
      timestamp: '2026-12-08T11:00:00.000Z',
      payload: {
        chats: [
          {
            jid: '15550001111:5@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'Self PN',
            lastActivityAt: '2026-12-08T11:00:00.000Z',
          },
          {
            jid: '88887777666:2@lid',
            chatType: 'dm',
            displayName: 'Self LID',
            lastActivityAt: '2026-12-08T10:59:00.000Z',
          },
          {
            jid: '15559990001@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'Telecom Support\u202E',
            lastActivityAt: '2026-12-08T10:58:00.000Z',
          },
          {
            jid: '120363000111222@g.us',
            chatType: 'group',
            displayName: 'Family Group',
            lastActivityAt: '2026-12-08T10:50:00.000Z',
          },
        ],
      },
    });

    await waitUntil(() => h.broker.store.knownChats.listByAccount('acct_bot').length === 2);

    const res = await ownerUnixRequest(h.socketPath, 'GET', '/owner/accounts/acct_bot/chats');
    expect(res.status).toBe(200);
    const body = res.body as {
      accountId: string;
      chats: {
        jid: string;
        type: string;
        displayName: string;
        registeredAliasId: string | null;
      }[];
    };
    expect(body.accountId).toBe('acct_bot');
    expect(body.chats).toHaveLength(2);
    // Self-chat PN and LID MUST be omitted
    expect(body.chats.some((c) => c.jid.includes('15550001111') || c.jid.includes('88887777666'))).toBe(false);
    expect(body.chats[0]).toMatchObject({
      jid: '15559990001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Telecom Support',
      registeredAliasId: telecomAliasId,
    });
    expect(body.chats[1]).toMatchObject({
      jid: '120363000111222@g.us',
      type: 'group',
      displayName: 'Family Group',
      registeredAliasId: null,
    });

    // Unknown account returns 404
    const missingRes = await ownerUnixRequest(h.socketPath, 'GET', '/owner/accounts/acct_missing/chats');
    expect(missingRes.status).toBe(404);
  });

  it('enforces personal-account mandate guardrails (single-alias default, default 5/3600 rate limit, clearRateLimit block, step-up-bound overrides, warnings + audit)', async () => {
    const h = await setup();
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    await h.connectSlot('slot-2');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_personal',
      role: 'personal',
      slotId: 'slot-1',
    });
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_bot',
      role: 'bot',
      slotId: 'slot-2',
    });

    const addAlias = async (accountId: string, alias: string, jid: string): Promise<string> => {
      const p = { accountId, alias, jid, type: 'dm', displayName: alias, allowlisted: true };
      const r = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
        ...p,
        stepUp: await createStepUpCred(h.socketPath, 'alias:add', p),
      });
      return (r.body as { alias: { id: string } }).alias.id;
    };

    const pAlias1 = await addAlias('acct_personal', 'alice', '15551110001@s.whatsapp.net');
    const pAlias2 = await addAlias('acct_personal', 'bob', '15551110002@s.whatsapp.net');
    const bAlias1 = await addAlias('acct_bot', 'alice', '15551110001@s.whatsapp.net');
    const bAlias2 = await addAlias('acct_bot', 'bob', '15551110002@s.whatsapp.net');

    const tokParams = {
      name: 'mandate-guard-agent',
      accountIds: ['acct_personal', 'acct_bot'],
      scopes: ['send:text' as const],
      expiresAt: null,
    };
    const tokRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });
    const tokenId = (tokRes.body as { record: { id: string } }).record.id;
    const expiresAt = new Date(Date.now() + 7 * 86_400_000).toISOString();

    // 1. Multi-alias mandate on personal account FAILS without allowMultiAliasPersonal
    const multiPersonalParams = {
      accountId: 'acct_personal',
      tokenIds: [tokenId],
      aliasIds: [pAlias1, pAlias2],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt,
      approvalMode: 'required',
    };
    const multiDenied = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...multiPersonalParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', multiPersonalParams),
    });
    expect(multiDenied.status).toBe(400);
    expect((multiDenied.body as { code: string }).code).toBe('ERR_VALIDATION');

    // 2. Same multi-alias mandate succeeds on bot account with zero warnings
    const multiBotParams = {
      accountId: 'acct_bot',
      tokenIds: [tokenId],
      aliasIds: [bAlias1, bAlias2],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt,
      approvalMode: 'required',
    };
    const multiBotRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...multiBotParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', multiBotParams),
    });
    expect(multiBotRes.status).toBe(201);
    expect((multiBotRes.body as { warnings?: string[] }).warnings).toBeUndefined();
    expect((multiBotRes.body as { mandate: { rateLimit: unknown } }).mandate.rateLimit).toBeNull();

    // 3. Single-alias mandate on personal account without rateLimit applies default 5/3600 and emits warnings
    const singlePersonalParams = {
      accountId: 'acct_personal',
      tokenIds: [tokenId],
      aliasIds: [pAlias1],
      actions: ['send:text'],
      budgetTotal: 10,
      expiresAt,
      approvalMode: 'auto',
    };
    const singlePersonalRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...singlePersonalParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', singlePersonalParams),
    });
    expect(singlePersonalRes.status).toBe(201);
    const singlePersonalBody = singlePersonalRes.body as {
      mandate: { id: string; rateLimit: { count: number; periodSeconds: number } | null };
      warnings?: string[];
    };
    expect(singlePersonalBody.mandate.rateLimit).toEqual({ count: 5, periodSeconds: 3600 });
    expect(singlePersonalBody.warnings).toEqual([
      'personal_account_mandate',
      'personal_account_auto_approval',
    ]);

    // Verify warnings persisted in immutable audit_events
    const createdAudits = h.broker.store.audit.list({
      accountId: 'acct_personal',
      eventType: 'mandate_created',
    });
    expect(createdAudits).toHaveLength(1);
    expect(createdAudits[0]?.metadata).toMatchObject({
      accountRole: 'personal',
      defaultRateLimitApplied: true,
      warnings: ['personal_account_mandate', 'personal_account_auto_approval'],
    });

    // 4. Multi-alias override MUST be bound into step-up params (tampering fails with ERR_STEP_UP_INVALID)
    const tamperedOverride = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...multiPersonalParams,
      allowMultiAliasPersonal: true,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', multiPersonalParams),
    });
    expect(tamperedOverride.status).toBe(403);
    expect((tamperedOverride.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Step-up-bound allowMultiAliasPersonal: true succeeds with multi-alias warning
    const multiPersonalOverrideParams = {
      ...multiPersonalParams,
      allowMultiAliasPersonal: true,
    };
    const multiPersonalOk = await ownerUnixRequest(h.socketPath, 'POST', '/owner/mandates', {
      ...multiPersonalOverrideParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', multiPersonalOverrideParams),
    });
    expect(multiPersonalOk.status).toBe(201);
    expect((multiPersonalOk.body as { warnings?: string[] }).warnings).toContain(
      'personal_account_multi_alias_override',
    );

    // 5. Renew with clearRateLimit: true on personal account FAILS without allowUnthrottledPersonal
    const renewExpires = new Date(Date.now() + 14 * 86_400_000).toISOString();
    const clearDeniedParams = {
      previousMandateId: singlePersonalBody.mandate.id,
      expiresAt: renewExpires,
      clearRateLimit: true,
    };
    const clearDenied = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/mandates/${singlePersonalBody.mandate.id}/renew`,
      {
        expiresAt: renewExpires,
        clearRateLimit: true,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:renew', clearDeniedParams),
      },
    );
    expect(clearDenied.status).toBe(400);
    expect((clearDenied.body as { code: string }).code).toBe('ERR_VALIDATION');

    // 6. Renew with step-up-bound allowUnthrottledPersonal: true succeeds and records warning + audit
    const clearOverrideParams = {
      previousMandateId: singlePersonalBody.mandate.id,
      expiresAt: renewExpires,
      clearRateLimit: true,
      allowUnthrottledPersonal: true,
    };
    const clearOk = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/mandates/${singlePersonalBody.mandate.id}/renew`,
      {
        expiresAt: renewExpires,
        clearRateLimit: true,
        allowUnthrottledPersonal: true,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:renew', clearOverrideParams),
      },
    );
    expect(clearOk.status).toBe(201);
    const clearOkBody = clearOk.body as {
      mandate: { rateLimit: null };
      warnings?: string[];
    };
    expect(clearOkBody.mandate.rateLimit).toBeNull();
    expect(clearOkBody.warnings).toContain('personal_account_unthrottled_override');

    const renewAudits = h.broker.store.audit.list({
      accountId: 'acct_personal',
      eventType: 'mandate_renewed',
    });
    expect(renewAudits).toHaveLength(1);
    expect(renewAudits[0]?.metadata).toMatchObject({
      accountRole: 'personal',
      overridesUsed: {
        allowMultiAliasPersonal: false,
        allowUnthrottledPersonal: true,
      },
    });
    expect(renewAudits[0]?.metadata.warnings).toContain('personal_account_unthrottled_override');
  });

  it('gates account write axes asymmetrically against the stored values and keeps every pre-existing gated case gated', async () => {
    const h = await setup();
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    const addRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: 'acct_axes',
      displayName: 'Axes',
      slotId: 'slot-1',
    });
    expect(addRes.status).toBe(201);

    const listed = await ownerUnixRequest(h.socketPath, 'GET', '/owner/accounts');
    expect(
      (listed.body as { accounts: Record<string, unknown>[] }).accounts.find((a) => a.id === 'acct_axes'),
    ).toMatchObject({
      writeScope: 'mandate',
      openApproval: 'required',
      mediaApproval: 'required',
      sendQuota: {},
    });

    const patch = (accountId: string, body: Record<string, unknown>) =>
      ownerUnixRequest(h.socketPath, 'PATCH', `/owner/accounts/${accountId}`, body);
    const stored = () => h.broker.store.accounts.getById('acct_axes');

    // Pre-existing gated cases stay gated without a credential.
    for (const body of [
      { displayName: 'Renamed' },
      { purgeAutoAliases: true },
      { role: 'personal' },
      { readMode: 'all_except_blacklist' },
      { allowUnresolvedLidAutoAlias: true },
    ]) {
      const res = await patch('acct_axes', body);
      expect(res.status, JSON.stringify(body)).toBe(403);
      expect((res.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    }
    // An unknown account id has nothing to compare against, so it stays gated for axis fields too.
    const unknownAxis = await patch('acct_missing', { writeScope: 'none' });
    expect(unknownAxis.status).toBe(403);
    expect((unknownAxis.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    // Pre-existing ungated narrowing is unchanged.
    expect((await patch('acct_axes', { readMode: 'whitelist' })).status).toBe(200);

    // Widening any axis needs step-up and leaves the stored value untouched when refused.
    for (const body of [
      { writeScope: 'known_chats' },
      { openApproval: 'elevation' },
      { mediaApproval: 'auto' },
    ]) {
      const res = await patch('acct_axes', body);
      expect(res.status, JSON.stringify(body)).toBe(403);
      expect((res.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    }
    expect(stored()).toMatchObject({
      writeScope: 'mandate',
      openApproval: 'required',
      mediaApproval: 'required',
    });

    // A credential bound to different axis values cannot authorize a widening.
    const mismatched = await patch('acct_axes', {
      writeScope: 'known_chats',
      stepUp: await createStepUpCred(h.socketPath, 'account:update', {
        accountId: 'acct_axes',
        writeScope: 'mandate',
      }),
    });
    expect(mismatched.status).toBe(403);
    expect((mismatched.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');
    expect(stored()?.writeScope).toBe('mandate');

    // Widening with a bound credential succeeds. Newly set quota limits are narrowing.
    const openParams = {
      accountId: 'acct_axes',
      writeScope: 'known_chats',
      openApproval: 'auto',
      mediaApproval: 'auto',
      sendQuota: { perHour: 30, perDay: 100 },
    };
    const { accountId: _accountId, ...openBody } = openParams;
    const widened = await patch('acct_axes', {
      ...openBody,
      stepUp: await createStepUpCred(h.socketPath, 'account:update', openParams),
    });
    expect(widened.status).toBe(200);
    expect(stored()).toMatchObject({
      writeScope: 'known_chats',
      openApproval: 'auto',
      mediaApproval: 'auto',
      sendQuota: { perHour: 30, perDay: 100 },
    });

    // Equal values and strictly lower values are ungated, including all fields at once.
    expect((await patch('acct_axes', { writeScope: 'known_chats' })).status).toBe(200);
    expect((await patch('acct_axes', { sendQuota: { perHour: 30, perDay: 100 } })).status).toBe(200);

    // One widening field gates the whole update, even next to narrowing ones.
    const mixed = await patch('acct_axes', { openApproval: 'required', sendQuota: { perHour: 31, perDay: 100 } });
    expect(mixed.status).toBe(403);
    expect((mixed.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    // Removing a limit (or an empty quota) is widening; adding a new limit is narrowing.
    for (const sendQuota of [{}, { perHour: 30 }, { perDay: 100 }]) {
      const res = await patch('acct_axes', { sendQuota });
      expect(res.status, JSON.stringify(sendQuota)).toBe(403);
    }
    expect((await patch('acct_axes', { sendQuota: { perHour: 30, perDay: 100, perMinute: 2 } })).status).toBe(200);

    const narrowed = await patch('acct_axes', {
      writeScope: 'mandate',
      openApproval: 'required',
      mediaApproval: 'required',
      sendQuota: { perHour: 10, perDay: 50, perMinute: 1 },
    });
    expect(narrowed.status).toBe(200);
    expect(stored()).toMatchObject({
      writeScope: 'mandate',
      openApproval: 'required',
      mediaApproval: 'required',
      sendQuota: { perHour: 10, perDay: 50, perMinute: 1 },
    });
    const narrowAudit = h.broker.store.audit
      .list({ accountId: 'acct_axes', eventType: 'account_updated' })
      .find((a) => a.metadata.previousWriteScope === 'known_chats' && a.metadata.writeScope === 'mandate');
    expect(narrowAudit?.severity).toBe('info');
    expect(narrowAudit?.metadata).toMatchObject({
      previousOpenApproval: 'auto',
      openApproval: 'required',
      previousMediaApproval: 'auto',
      mediaApproval: 'required',
    });
    const widenAudit = h.broker.store.audit
      .list({ accountId: 'acct_axes', eventType: 'account_updated' })
      .find((a) => a.metadata.previousWriteScope === 'mandate' && a.metadata.writeScope === 'known_chats');
    expect(widenAudit?.severity).toBe('warn');

    // Invalid axis values and unknown quota keys are rejected before any state change.
    for (const body of [{ writeScope: 'any_number' }, { sendQuota: { perWeek: 1 } }, { sendQuota: { perHour: 0 } }]) {
      const res = await patch('acct_axes', body);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect((res.body as { code: string }).code).toBe('ERR_VALIDATION');
    }
  });

  it('exposes token:update_ceiling on POST /owner/tokens/:id/ceiling with raise-only gating, scope rule, rotation reset and batch exclusion', async () => {
    const h = await setup();
    await h.initPassphrase();
    await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({ id: 'acct-1', slotId: 'slot-1' });

    expect(Object.keys(OWNER_GATED_ROUTE_BODY_SCHEMAS)).toContain('token:update_ceiling');
    expect(Object.keys(OWNER_GATED_ROUTE_BODY_SCHEMAS['token:update_ceiling'].shape).sort()).toEqual([
      'stepUp',
      'writeCeiling',
    ]);
    expect(Object.keys(BATCH_OPERATION_PARAM_SCHEMAS)).not.toContain('token:update_ceiling');

    const issue = async (body: Record<string, unknown>) =>
      ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...body,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', body),
      });

    // Default ceiling is mandate and is listed on every token.
    const readParams = { name: 'reader', accountIds: ['acct-1'], scopes: ['read', 'send:text'], expiresAt: null };
    const readTok = await issue(readParams);
    expect(readTok.status).toBe(201);
    const readId = (readTok.body as { record: { id: string; writeCeiling: string } }).record.id;
    expect((readTok.body as { record: { writeCeiling: string } }).record.writeCeiling).toBe('mandate');
    const listed = await ownerUnixRequest(h.socketPath, 'GET', '/owner/tokens');
    expect(
      (listed.body as { tokens: { id: string; writeCeiling: string }[] }).tokens.find((t) => t.id === readId)
        ?.writeCeiling,
    ).toBe('mandate');

    const sendOnlyParams = { name: 'sender', accountIds: ['acct-1'], scopes: ['send:text'], expiresAt: null };
    const sendOnly = await issue(sendOnlyParams);
    expect(sendOnly.status).toBe(201);
    const sendOnlyId = (sendOnly.body as { record: { id: string } }).record.id;

    // Raising needs step-up bound to { tokenId, writeCeiling }.
    const noCred = await ownerUnixRequest(h.socketPath, 'POST', `/owner/tokens/${readId}/ceiling`, {
      writeCeiling: 'known_chats',
    });
    expect(noCred.status).toBe(403);
    expect((noCred.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');
    expect(h.broker.store.tokens.getById(readId)?.writeCeiling).toBe('mandate');

    const raised = await ownerUnixRequest(h.socketPath, 'POST', `/owner/tokens/${readId}/ceiling`, {
      writeCeiling: 'known_chats',
      stepUp: await createStepUpCred(h.socketPath, 'token:update_ceiling', {
        tokenId: readId,
        writeCeiling: 'known_chats',
      }),
    });
    expect(raised.status).toBe(200);
    expect((raised.body as { token: { writeCeiling: string } }).token.writeCeiling).toBe('known_chats');
    expect(
      h.broker.store.audit.list({ eventType: 'token_ceiling_updated' })[0]?.metadata,
    ).toMatchObject({ tokenId: readId, previousWriteCeiling: 'mandate', writeCeiling: 'known_chats', raised: true });

    // Keeping or lowering the ceiling is ungated.
    for (const writeCeiling of ['known_chats', 'mandate']) {
      const res = await ownerUnixRequest(h.socketPath, 'POST', `/owner/tokens/${readId}/ceiling`, {
        writeCeiling,
      });
      expect(res.status, writeCeiling).toBe(200);
    }
    expect(h.broker.store.tokens.getById(readId)?.writeCeiling).toBe('mandate');

    // A token with neither read nor media:download scope cannot be raised, even with a credential.
    const sendOnlyRaise = await ownerUnixRequest(h.socketPath, 'POST', `/owner/tokens/${sendOnlyId}/ceiling`, {
      writeCeiling: 'known_chats',
      stepUp: await createStepUpCred(h.socketPath, 'token:update_ceiling', {
        tokenId: sendOnlyId,
        writeCeiling: 'known_chats',
      }),
    });
    expect(sendOnlyRaise.status).toBe(400);
    expect((sendOnlyRaise.body as { code: string }).code).toBe('ERR_VALIDATION');
    expect(h.broker.store.tokens.getById(sendOnlyId)?.writeCeiling).toBe('mandate');

    // Issuance applies the same scope rule and binds writeCeiling into the step-up.
    const sendOnlyOpen = await issue({ ...sendOnlyParams, name: 'sender-open', writeCeiling: 'known_chats' });
    expect(sendOnlyOpen.status).toBe(400);
    expect((sendOnlyOpen.body as { code: string }).code).toBe('ERR_VALIDATION');
    const openParams = { ...readParams, name: 'reader-open', writeCeiling: 'known_chats' };
    const openTok = await issue(openParams);
    expect(openTok.status).toBe(201);
    const openId = (openTok.body as { record: { id: string; writeCeiling: string } }).record.id;
    expect((openTok.body as { record: { writeCeiling: string } }).record.writeCeiling).toBe('known_chats');
    const tampered = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...openParams,
      name: 'reader-tampered',
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', {
        ...openParams,
        name: 'reader-tampered',
        writeCeiling: 'mandate',
      }),
    });
    expect(tampered.status).toBe(403);
    expect((tampered.body as { code: string }).code).toBe('ERR_STEP_UP_INVALID');

    // Rotation never inherits known_chats.
    const rotated = await issue({ ...readParams, name: 'reader-rotated', replacesTokenId: openId });
    expect(rotated.status).toBe(201);
    expect((rotated.body as { record: { writeCeiling: string } }).record.writeCeiling).toBe('mandate');

    // Batch issuance rejects writeCeiling, and token:update_ceiling is not a batchable op.
    const batchWithCeiling = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      operations: [
        {
          op: 'token:issue',
          params: { name: 'batch-open', accountIds: ['acct-1'], scopes: ['read'], writeCeiling: 'known_chats' },
        },
      ],
    });
    expect(batchWithCeiling.status).toBe(400);
    expect((batchWithCeiling.body as { code: string }).code).toBe('ERR_VALIDATION');
    const batchUpdateCeiling = await ownerUnixRequest(h.socketPath, 'POST', '/owner/batch', {
      operations: [
        { op: 'token:update_ceiling', params: { tokenId: readId, writeCeiling: 'known_chats' } },
      ],
    });
    expect(batchUpdateCeiling.status).toBe(400);
    expect((batchUpdateCeiling.body as { code: string }).code).toBe('ERR_VALIDATION');
    expect(h.broker.store.tokens.getById(readId)?.writeCeiling).toBe('mandate');
  });
});
