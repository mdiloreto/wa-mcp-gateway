import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { generateTotpCode } from '@wa-mcp-gateway/policy-guard';
import { afterEach, describe, expect, it } from 'vitest';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixNdjsonStream,
  ownerUnixRequest,
  type TestBrokerHarness,
} from './helpers.js';

describe('Owner Unix socket (0600) lifecycle & step-up enforcement', () => {
  const harnesses: TestBrokerHarness[] = [];

  async function setup(): Promise<TestBrokerHarness> {
    const h = await createTestBroker();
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

    // Enroll a TOTP factor using the passphrase factor
    const enrollTotpParams = {
      factorType: 'totp',
      label: 'owner-totp',
      deactivateExisting: true,
    };
    const enrollStepUp = await createStepUpCred(h.socketPath, 'stepup:enroll', enrollTotpParams);
    const enrollRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/enroll', {
      factor: { factorType: 'totp', label: 'owner-totp' },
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
    const rotateParams = {
      factorType: 'passphrase',
      label: 'rotated-passphrase',
      deactivateExisting: true,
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
    const h = await setup();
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
        mimeType: 'image/png',
        fileName: 'logo.png',
        sha256: pngSha,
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
});
