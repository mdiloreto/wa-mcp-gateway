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
  waitUntil,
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

  it('supports V1.1 step-up-bound token scoping/rotation, DM-only altJids with self-LID guard, mandate rate limits & 90-day cap, and owner-only expiringWithinDays filter', async () => {
    const h = await setup();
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
      alias: 'flor',
      jid: '5491112345678@s.whatsapp.net',
      altJids: ['987654321@lid'],
      type: 'dm',
      displayName: 'Flor',
      allowlisted: true,
    };
    const unknownLidRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...unknownLidParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', unknownLidParams),
    });
    expect(unknownLidRes.status).toBe(409);
    expect((unknownLidRes.body as { code: string }).code).toBe('ERR_ACCOUNT_NOT_LINKED');

    // Now set account self-LID
    const setIdRes = await ownerUnixRequest(h.socketPath, 'PATCH', '/owner/accounts/acct-1/identity', {
      lidJid: '11112222333@lid',
      status: 'connected',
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
      alias: 'flor-bad',
      jid: '5491112345678@s.whatsapp.net',
      altJids: ['11112222333@lid'],
      type: 'dm',
      displayName: 'Flor Bad',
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
      alias: 'flor',
      jid: '5491112345678@s.whatsapp.net',
      altJids: ['987654321@lid'],
      type: 'dm',
      displayName: 'Flor',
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
    const addFlor = await ownerUnixRequest(h.socketPath, 'POST', '/owner/aliases', {
      ...validDmParams,
      altJids: ['987654321:3@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', validDmParams),
    });
    expect(addFlor.status).toBe(201);
    const florAlias = (addFlor.body as { alias: { id: string; altJids: string[] } }).alias;
    expect(florAlias.altJids).toEqual(['987654321@lid']);

    // Update DM alias altJids via PATCH under step-up
    const updAltParams = { aliasId: florAlias.id, altJids: ['987654321@lid', '444333222@lid'] };
    const updFlor = await ownerUnixRequest(h.socketPath, 'PATCH', `/owner/aliases/${florAlias.id}`, {
      altJids: ['987654321@lid', '444333222:1@lid'],
      stepUp: await createStepUpCred(h.socketPath, 'alias:update', updAltParams),
    });
    expect(updFlor.status).toBe(200);
    expect((updFlor.body as { alias: { altJids: string[] } }).alias.altJids).toEqual([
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
      identityAliasIds: [florAlias.id],
    };
    // Tampering readAliasIds breaks step-up binding
    const tamperedTokRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
      ...tokV1Params,
      readAliasIds: [florAlias.id],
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
    expect(tokV1.identityAliasIds).toEqual([florAlias.id]);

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
      identityAliasIds: [florAlias.id],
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
              pnJid: '5491167243055:6@S.WHATSAPP.NET',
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
        pnJid: '5491167243055@s.whatsapp.net',
        lidJid: '180075194519755@lid',
      },
      { type: 'done' },
    ]);

    const account = h.broker.store.accounts.getById('acct_primary');
    expect(account).toMatchObject({
      id: 'acct_primary',
      status: 'connected',
      disconnectReason: null,
      pnJid: '5491167243055@s.whatsapp.net',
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
      pnJid: '5491167243055@s.whatsapp.net',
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
});
