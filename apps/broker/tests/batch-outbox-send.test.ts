import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { type WebAuthnAssertion } from '@wa-mcp-gateway/core-contracts';
import {
  WEBAUTHN_FLAG_UP,
  WEBAUTHN_FLAG_UV,
  computePasskeyEnrollCanonicalParams,
} from '@wa-mcp-gateway/policy-guard';
import { afterEach, describe, expect, it } from 'vitest';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixRequest,
  waitUntil,
  type FakeSlotRpcClient,
  type HttpJsonResult,
  type TestBrokerHarness,
} from './helpers.js';

const ORIGIN = 'http://localhost:8790';
const ACCOUNT_ID = 'acct-s';
const SELF_JID = '15550009001@s.whatsapp.net';
const CONTACT_JID = '15551230001@s.whatsapp.net';
const OTHER_JID = '15551230002@s.whatsapp.net';
const ALIAS_ID = 'als_new';

interface TestPasskey {
  readonly credentialId: string;
  readonly rpId: string;
  readonly origin: string;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKey: KeyObject;
  signCount: number;
}

function createTestEs256Passkey(): TestPasskey {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  return {
    credentialId: 'cred_batch_send_001',
    rpId: 'localhost',
    origin: ORIGIN,
    publicKeySpkiBase64: spkiDer.toString('base64'),
    publicKeySpkiSha256: createHash('sha256').update(spkiDer).digest('hex'),
    privateKey,
    signCount: 0,
  };
}

function signTestWebAuthnAssertion(
  passkey: TestPasskey,
  challenge: string,
  nextSignCount: number = passkey.signCount + 1,
): WebAuthnAssertion {
  passkey.signCount = nextSignCount;
  const authData = Buffer.alloc(37);
  createHash('sha256').update(passkey.rpId, 'utf8').digest().copy(authData, 0);
  authData[32] = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV;
  authData.writeUInt32BE(nextSignCount, 33);

  const clientDataRaw = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge,
      origin: passkey.origin,
      crossOrigin: false,
    }),
    'utf8',
  );
  const signedData = Buffer.concat([authData, createHash('sha256').update(clientDataRaw).digest()]);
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

async function enrollTestPasskey(socketPath: string, passkey: TestPasskey): Promise<void> {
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
  const popBody = popRes.body as { popChallengeId: string; popChallenge: string };
  const popAssertion = signTestWebAuthnAssertion(passkey, popBody.popChallenge, 1);

  const canonicalParams = {
    ...computePasskeyEnrollCanonicalParams({
      label: 'batch-send-key',
      deactivateExisting: false,
      credentialId: passkey.credentialId,
      rpId: passkey.rpId,
      coseAlgorithm: -7,
      publicKeySpkiSha256: passkey.publicKeySpkiSha256,
    }),
    transports: ['usb'],
  };
  const enrollRes = await ownerUnixRequest(socketPath, 'POST', '/owner/stepup/enroll', {
    factor: {
      factorType: 'passkey',
      label: 'batch-send-key',
      credentialId: passkey.credentialId,
      rpId: passkey.rpId,
      coseAlgorithm: -7,
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      transports: ['usb'],
      popAssertion: { popChallengeId: popBody.popChallengeId, ...popAssertion },
    },
    deactivateExisting: false,
    stepUp: await createStepUpCred(socketPath, 'stepup:enroll', canonicalParams),
  });
  expect(enrollRes.status).toBe(200);
}

async function createPasskeyStepUp(
  socketPath: string,
  passkey: TestPasskey,
  params: unknown,
): Promise<{ readonly challengeId: string }> {
  const chRes = await ownerUnixRequest(socketPath, 'POST', '/owner/stepup/challenges', {
    operation: 'stepup:batch',
    params,
  });
  expect(chRes.status).toBe(200);
  const chBody = chRes.body as { challengeId: string; webAuthnChallenge: string };
  const assertRes = await ownerUnixRequest(
    socketPath,
    'POST',
    `/owner/stepup/challenges/${chBody.challengeId}/assert`,
    signTestWebAuthnAssertion(passkey, chBody.webAuthnChallenge),
  );
  expect(assertRes.status).toBe(200);
  return { challengeId: chBody.challengeId };
}

interface BatchOp {
  readonly op: string;
  readonly params: Record<string, unknown>;
}

interface BatchBody {
  readonly batchId?: string;
  readonly operations: readonly BatchOp[];
}

interface Context {
  readonly h: TestBrokerHarness;
  readonly slot1: FakeSlotRpcClient;
  readonly passkey: TestPasskey;
  readonly l4TokenId: string;
  readonly l2TokenId: string;
  readonly media: { readonly mediaRef: string; readonly sha256: string };
  readonly ops: ReturnType<typeof buildOps>;
}

function buildOps(
  l4TokenId: string,
  l2TokenId: string,
  media: { readonly mediaRef: string; readonly sha256: string },
) {
  const mandateExpiresAt = new Date(Date.now() + 3_600_000).toISOString();
  const grantExpiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
  return {
    aliasAdd: {
      op: 'alias:add',
      params: {
        id: ALIAS_ID,
        accountId: ACCOUNT_ID,
        alias: 'nina',
        jid: CONTACT_JID,
        type: 'dm',
        displayName: 'Nina',
        allowlisted: false,
      },
    } satisfies BatchOp,
    mandateCreate: {
      op: 'mandate:create',
      params: {
        id: 'mnd_new',
        accountId: ACCOUNT_ID,
        tokenIds: [l2TokenId],
        aliasIds: [ALIAS_ID],
        actions: ['send:media'],
        budgetTotal: 3,
        expiresAt: mandateExpiresAt,
        approvalMode: 'required',
      },
    } satisfies BatchOp,
    grant: {
      op: 'elevation:grant',
      params: {
        id: 'elv_new',
        accountId: ACCOUNT_ID,
        tokenId: l4TokenId,
        actions: ['send:text'],
        targetMode: 'whitelist',
        aliasIds: [ALIAS_ID],
        budgetTotal: 1,
        approvalMode: 'required',
        reason: 'first contact',
        expiresAt: grantExpiresAt,
      },
    } satisfies BatchOp,
    sendText: (overrides: Record<string, unknown> = {}): BatchOp => ({
      op: 'outbox:send',
      params: {
        action: 'send:text',
        accountId: ACCOUNT_ID,
        aliasId: ALIAS_ID,
        recipientJid: CONTACT_JID,
        tokenId: l4TokenId,
        idempotencyKey: 'idem-text-1',
        text: 'Hello Nina',
        ...overrides,
      },
    }),
    sendMedia: (overrides: Record<string, unknown> = {}): BatchOp => ({
      op: 'outbox:send',
      params: {
        action: 'send:media',
        accountId: ACCOUNT_ID,
        aliasId: ALIAS_ID,
        recipientJid: CONTACT_JID,
        tokenId: l2TokenId,
        idempotencyKey: 'idem-media-1',
        mediaRef: media.mediaRef,
        mediaSha256: media.sha256,
        mimeType: 'image/png',
        fileName: 'chart.png',
        caption: 'The chart',
        ...overrides,
      },
    }),
  };
}

describe('stepup:batch outbox:send', () => {
  const harnesses: TestBrokerHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()?.cleanup();
    }
  });

  async function prepare(): Promise<Context> {
    const h = await createTestBroker({
      allowAcrFallback: true,
      passkeyAllowedOrigins: [ORIGIN],
    });
    harnesses.push(h);
    await h.initPassphrase();
    const slot1 = await h.connectSlot('slot-1');

    await ownerUnixRequest(h.socketPath, 'POST', '/owner/accounts', {
      id: ACCOUNT_ID,
      slotId: 'slot-1',
      pnJid: SELF_JID,
      lidJid: '20000009001@lid',
    });
    const policy = {
      aliasId: null,
      profiles: ['mandate-scoped'],
      approvalDefault: 'required',
      quotas: {},
    };
    const policyRes = await ownerUnixRequest(h.socketPath, 'PUT', `/owner/policies/${ACCOUNT_ID}`, {
      ...policy,
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', {
        accountId: ACCOUNT_ID,
        ...policy,
      }),
    });
    expect(policyRes.status).toBe(200);

    const issueToken = async (
      name: string,
      scopes: string[],
      permissionTier: string,
    ): Promise<{ token: string; id: string }> => {
      const params = { name, accountIds: [ACCOUNT_ID], scopes, expiresAt: null, permissionTier };
      const res = await ownerUnixRequest(h.socketPath, 'POST', '/owner/tokens', {
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', params),
      });
      expect(res.status).toBe(201);
      const body = res.body as { token: string; record: { id: string } };
      return { token: body.token, id: body.record.id };
    };
    const l4 = await issueToken('l4-sender', ['send:text'], 'L4');
    const l2 = await issueToken('l2-media', ['media:stage', 'send:media'], 'L2');

    // Staged by the owner and bound to the L2 token, so no mandate is needed before the batch.
    const png = createValidPngBytes();
    const sha256 = createHash('sha256').update(png).digest('hex');
    const stageRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/media/stage', {
      accountId: ACCOUNT_ID,
      tokenId: l2.id,
      mimeType: 'image/png',
      fileName: 'chart.png',
      contentBase64: png.toString('base64'),
      stepUp: await createStepUpCred(h.socketPath, 'media:stage', {
        accountId: ACCOUNT_ID,
        tokenId: l2.id,
        mimeType: 'image/png',
        fileName: 'chart.png',
        sha256,
        sizeBytes: png.byteLength,
      }),
    });
    expect(stageRes.status, JSON.stringify(stageRes.body)).toBe(201);
    const media = { mediaRef: (stageRes.body as { mediaRef: string }).mediaRef, sha256 };

    const passkey = createTestEs256Passkey();
    await enrollTestPasskey(h.socketPath, passkey);

    return {
      h,
      slot1,
      passkey,
      l4TokenId: l4.id,
      l2TokenId: l2.id,
      media,
      ops: buildOps(l4.id, l2.id, media),
    };
  }

  async function runBatch(ctx: Context, body: BatchBody): Promise<HttpJsonResult> {
    const stepUp = await createPasskeyStepUp(ctx.h.socketPath, ctx.passkey, body);
    return ownerUnixRequest(ctx.h.socketPath, 'POST', '/owner/batch', { ...body, stepUp });
  }

  function code(res: HttpJsonResult): string {
    return (res.body as { code?: string }).code ?? JSON.stringify(res.body);
  }

  function firstContactBatch(ctx: Context, batchId: string): BatchBody {
    const { ops } = ctx;
    return {
      batchId,
      operations: [ops.aliasAdd, ops.mandateCreate, ops.grant, ops.sendText(), ops.sendMedia()],
    };
  }

  async function seedContact(ctx: Context): Promise<void> {
    const res = await runBatch(ctx, {
      batchId: 'batch-seed',
      operations: [ctx.ops.aliasAdd, ctx.ops.mandateCreate, ctx.ops.grant],
    });
    expect(res.status).toBe(200);
  }

  function outboxRows(ctx: Context) {
    return ctx.h.broker.store.outbox.list({ accountId: ACCOUNT_ID });
  }

  function expectNothingCreated(ctx: Context): void {
    const { store } = ctx.h.broker;
    expect(store.aliases.getById(ALIAS_ID)).toBeNull();
    expect(store.mandates.getById('mnd_new')).toBeNull();
    expect(store.elevations.getById('elv_new')).toBeNull();
    expect(outboxRows(ctx)).toHaveLength(0);
    expect(sentToContact(ctx).texts).toHaveLength(0);
    expect(sentToContact(ctx).medias).toHaveLength(0);
  }

  function sentToContact(ctx: Context) {
    return {
      texts: ctx.slot1.sentTexts.filter((t) => t.recipientJid === CONTACT_JID),
      medias: ctx.slot1.sentMedias.filter((m) => m.metadata.recipientJid === CONTACT_JID),
    };
  }

  async function settle(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, 150));
  }

  it('registers a contact and sends one text and one document with one passkey confirmation', async () => {
    const ctx = await prepare();
    const res = await runBatch(ctx, firstContactBatch(ctx, 'batch-first-contact'));
    expect(res.status).toBe(200);
    const results = (res.body as { results: { op: string; result: { item?: { outboxId: string } } }[] })
      .results;
    expect(results.map((r) => r.op)).toEqual([
      'alias:add',
      'mandate:create',
      'elevation:grant',
      'outbox:send',
      'outbox:send',
    ]);

    await waitUntil(
      () => sentToContact(ctx).texts.length >= 1 && sentToContact(ctx).medias.length >= 1,
      5_000,
    );
    await settle();
    expect(sentToContact(ctx).texts).toHaveLength(1);
    expect(sentToContact(ctx).medias).toHaveLength(1);
    expect(sentToContact(ctx).texts[0]?.text).toBe('Hello Nina');
    expect(sentToContact(ctx).medias[0]?.metadata).toMatchObject({
      fileName: 'chart.png',
      sha256: ctx.media.sha256,
      caption: 'The chart',
    });

    const rows = outboxRows(ctx);
    expect(rows).toHaveLength(2);
    const textRow = rows.find((r) => r.idempotencyKey === 'idem-text-1');
    const mediaRow = rows.find((r) => r.idempotencyKey === 'idem-media-1');
    expect(textRow).toMatchObject({
      aliasId: ALIAS_ID,
      tokenId: ctx.l4TokenId,
      elevationGrantId: 'elv_new',
      action: 'send:text',
      payload: { action: 'send:text', text: 'Hello Nina' },
    });
    expect(mediaRow).toMatchObject({
      aliasId: ALIAS_ID,
      tokenId: ctx.l2TokenId,
      mandateId: 'mnd_new',
      action: 'send:media',
      payload: {
        action: 'send:media',
        mediaRef: ctx.media.mediaRef,
        mediaSha256: ctx.media.sha256,
        fileName: 'chart.png',
        caption: 'The chart',
      },
    });
    expect(textRow?.ownerApprovedAt).toBeTruthy();
    expect(mediaRow?.ownerApprovedAt).toBeTruthy();
    expect(results[3]?.result.item?.outboxId).toBe(textRow?.id);
    expect(results[4]?.result.item?.outboxId).toBe(mediaRow?.id);
  });

  it('refuses a passphrase approval even when the ACR fallback is on', async () => {
    const ctx = await prepare();
    const factors = (
      (await ownerUnixRequest(ctx.h.socketPath, 'GET', '/owner/stepup/factors')).body as {
        factors: { id: string; factorType: string }[];
      }
    ).factors;
    const passphraseFactor = factors.find((f) => f.factorType === 'passphrase');
    const body = firstContactBatch(ctx, 'batch-mfa');
    const chRes = await ownerUnixRequest(ctx.h.socketPath, 'POST', '/owner/stepup/challenge', {
      operation: 'stepup:batch',
      params: body,
      factorId: passphraseFactor?.id,
    });
    expect(chRes.status).toBe(200);
    const res = await ownerUnixRequest(ctx.h.socketPath, 'POST', '/owner/batch', {
      ...body,
      stepUp: {
        challengeId: (chRes.body as { challengeId: string }).challengeId,
        passphrase: TEST_PASSPHRASE,
      },
    });
    expect(res.status).toBe(403);
    expect(code(res)).toBe('ERR_STEP_UP_ASSURANCE_TOO_LOW');
    expectNothingCreated(ctx);
  });

  it('rejects any change to the signed recipient, content or alias', async () => {
    const ctx = await prepare();
    const { ops } = ctx;
    const base = firstContactBatch(ctx, 'batch-tamper');
    const mutations: readonly { readonly label: string; readonly tampered: BatchOp[] }[] = [
      { label: 'text', tampered: [ops.sendText({ text: 'Hello Nina!' })] },
      { label: 'caption', tampered: [ops.sendMedia({ caption: 'Another chart' })] },
      { label: 'sha256', tampered: [ops.sendMedia({ mediaSha256: 'b'.repeat(64) })] },
      { label: 'fileName', tampered: [ops.sendMedia({ fileName: 'other.png' })] },
      { label: 'recipientJid', tampered: [ops.sendText({ recipientJid: OTHER_JID })] },
      { label: 'aliasId', tampered: [ops.sendText({ aliasId: 'als_other' })] },
    ];

    for (const { label, tampered } of mutations) {
      const stepUp = await createPasskeyStepUp(ctx.h.socketPath, ctx.passkey, base);
      const tamperedBody: BatchBody = {
        ...base,
        operations: base.operations.map((entry) => {
          const replacement = tampered.find(
            (t) => t.params.action === entry.params.action && entry.op === 'outbox:send',
          );
          return replacement ?? entry;
        }),
      };
      const res = await ownerUnixRequest(ctx.h.socketPath, 'POST', '/owner/batch', {
        ...tamperedBody,
        stepUp,
      });
      expect(code(res), label).toBe('ERR_STEP_UP_INVALID');
    }
    expectNothingCreated(ctx);
  });

  it('refuses a recipient that is not the alias jid, also after the alias is repointed', async () => {
    const ctx = await prepare();
    const { ops } = ctx;

    const wrongJid = await runBatch(ctx, {
      operations: [
        ops.aliasAdd,
        ops.mandateCreate,
        ops.grant,
        ops.sendText({ recipientJid: OTHER_JID }),
      ],
    });
    expect(code(wrongJid)).toBe('ERR_POLICY_DENIED');
    expectNothingCreated(ctx);

    await seedContact(ctx);
    const body: BatchBody = { operations: [ops.sendText()] };
    const stepUp = await createPasskeyStepUp(ctx.h.socketPath, ctx.passkey, body);
    ctx.h.broker.store.aliases.update(ALIAS_ID, { jid: OTHER_JID });
    const repointed = await ownerUnixRequest(ctx.h.socketPath, 'POST', '/owner/batch', {
      ...body,
      stepUp,
    });
    expect(code(repointed)).toBe('ERR_POLICY_DENIED');
    expect(outboxRows(ctx)).toHaveLength(0);
    await settle();
    expect(ctx.slot1.sentTexts.filter((t) => t.recipientJid === OTHER_JID)).toHaveLength(0);
  });

  it('refuses media whose staged sha256 differs from the signed one', async () => {
    const ctx = await prepare();
    const res = await runBatch(ctx, {
      operations: [
        ctx.ops.aliasAdd,
        ctx.ops.mandateCreate,
        ctx.ops.grant,
        ctx.ops.sendMedia({ mediaSha256: 'a'.repeat(64) }),
      ],
    });
    expect(res.status).toBe(400);
    expect(code(res)).toBe('ERR_VALIDATION');
    expectNothingCreated(ctx);
  });

  it('refuses blacklisted, self-chat, revoked-token and secret-bearing sends with a full rollback', async () => {
    const ctx = await prepare();
    const { ops, h } = ctx;

    await seedContact(ctx);
    const blockedAlias = h.broker.store.aliases.create({
      accountId: ACCOUNT_ID,
      alias: 'blocked',
      jid: OTHER_JID,
      type: 'dm',
      displayName: 'Blocked',
      allowlisted: false,
    });
    const blacklist = await ownerUnixRequest(h.socketPath, 'POST', '/owner/blacklists', {
      accountId: ACCOUNT_ID,
      jids: [OTHER_JID],
      scope: 'write',
      reason: 'no writes',
    });
    expect(blacklist.status).toBe(201);
    const blacklisted = await runBatch(ctx, {
      operations: [
        {
          op: 'elevation:grant',
          params: { ...ops.grant.params, id: 'elv_blocked', aliasIds: [blockedAlias.id] },
        },
        ops.sendText({
          aliasId: blockedAlias.id,
          recipientJid: OTHER_JID,
          idempotencyKey: 'idem-blocked',
        }),
      ],
    });
    expect(code(blacklisted)).toBe('ERR_POLICY_DENIED');
    expect(h.broker.store.elevations.getById('elv_blocked')).toBeNull();

    const secret = await runBatch(ctx, {
      operations: [
        ops.sendText({
          idempotencyKey: 'idem-secret',
          text: 'Here is key ghp_1234567890abcdefghijklmnopqrstuvwxyz1234',
        }),
      ],
    });
    expect(code(secret)).toBe('ERR_SECRET_TRIPWIRE');
    // The scan audit event survives the batch rollback.
    expect(h.broker.store.audit.list({ eventType: 'secret_tripwire_blocked' })).toHaveLength(1);

    // Self-chat stays forbidden even when the alias is registered in the same batch.
    const selfChat = await runBatch(ctx, {
      operations: [
        {
          op: 'alias:add',
          params: { ...ops.aliasAdd.params, id: 'als_self', alias: 'myself', jid: SELF_JID },
        },
        ops.sendText({
          aliasId: 'als_self',
          recipientJid: SELF_JID,
          idempotencyKey: 'idem-self',
        }),
      ],
    });
    expect(code(selfChat)).toBe('ERR_FORBIDDEN_SELF_CHAT');
    expect(h.broker.store.aliases.getById('als_self')).toBeNull();

    const revoke = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/tokens/${ctx.l4TokenId}/revoke`,
      {},
    );
    expect(revoke.status).toBe(200);
    const revoked = await runBatch(ctx, {
      operations: [ops.sendText({ idempotencyKey: 'idem-revoked' })],
    });
    expect(code(revoked)).toBe('ERR_UNAUTHORIZED');

    await settle();
    expect(outboxRows(ctx)).toHaveLength(0);
    expect(sentToContact(ctx).texts).toHaveLength(0);
  });

  it('gives no authority of its own when no mandate or grant covers the alias', async () => {
    const ctx = await prepare();
    const res = await runBatch(ctx, { operations: [ctx.ops.aliasAdd, ctx.ops.sendText()] });
    expect(code(res)).toBe('ERR_POLICY_DENIED');
    expectNothingCreated(ctx);
  });

  it('sends nothing a second time when a batch or an idempotency key is replayed', async () => {
    const ctx = await prepare();
    const body = firstContactBatch(ctx, 'batch-replay');
    expect((await runBatch(ctx, body)).status).toBe(200);
    await waitUntil(
      () => sentToContact(ctx).texts.length >= 1 && sentToContact(ctx).medias.length >= 1,
      5_000,
    );

    const sameBatch = await runBatch(ctx, body);
    expect(sameBatch.status).toBe(409);
    expect(code(sameBatch)).toBe('ERR_IDEMPOTENCY_CONFLICT');

    const sameKey = await runBatch(ctx, {
      batchId: 'batch-replay-2',
      operations: [ctx.ops.sendText(), ctx.ops.sendMedia()],
    });
    expect(sameKey.status).toBe(409);
    expect(code(sameKey)).toBe('ERR_IDEMPOTENCY_CONFLICT');
    const record = async (batchId: string) =>
      (await ownerUnixRequest(ctx.h.socketPath, 'GET', `/owner/batch/${batchId}`)).body;
    expect(await record('batch-replay')).toMatchObject({ batch: { status: 'completed' } });
    expect(await record('batch-replay-2')).toMatchObject({ batch: { status: 'failed' } });

    await settle();
    expect(outboxRows(ctx)).toHaveLength(2);
    expect(sentToContact(ctx).texts).toHaveLength(1);
    expect(sentToContact(ctx).medias).toHaveLength(1);
  });

  it('shows the complete recipient and content in the challenge details', async () => {
    const ctx = await prepare();
    const longText = Array.from({ length: 4096 }, (_, i) => String.fromCharCode(97 + (i % 26))).join(
      '',
    );
    const body: BatchBody = {
      operations: [
        ctx.ops.aliasAdd,
        ctx.ops.sendText({ text: longText }),
        ctx.ops.sendMedia({ caption: 'c'.repeat(2048) }),
      ],
    };
    const chRes = await ownerUnixRequest(ctx.h.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:batch',
      params: body,
    });
    const challengeId = (chRes.body as { challengeId: string }).challengeId;
    const details = await ownerUnixRequest(
      ctx.h.socketPath,
      'GET',
      `/owner/stepup/challenges/${challengeId}`,
    );
    expect(details.status).toBe(200);
    const shown = details.body as {
      summary: string;
      params: { operations: { op: string; params: Record<string, unknown> }[] };
    };
    const textParams = shown.params.operations[1]?.params;
    const mediaParams = shown.params.operations[2]?.params;
    expect(textParams?.text).toBe(longText);
    expect(textParams?.recipientJid).toBe(CONTACT_JID);
    expect(mediaParams).toMatchObject({
      recipientJid: CONTACT_JID,
      fileName: 'chart.png',
      mediaSha256: ctx.media.sha256,
      caption: 'c'.repeat(2048),
    });
    expect(shown.summary).toContain(`recipientJid="${CONTACT_JID}"`);
  });

  it('works as the only operation of a batch for an existing contact and grant', async () => {
    const ctx = await prepare();
    await seedContact(ctx);
    const res = await runBatch(ctx, { batchId: 'batch-single', operations: [ctx.ops.sendText()] });
    expect(res.status).toBe(200);
    await waitUntil(() => sentToContact(ctx).texts.length >= 1, 5_000);
    await settle();
    expect(sentToContact(ctx).texts).toHaveLength(1);
    const row = outboxRows(ctx).find((r) => r.idempotencyKey === 'idem-text-1');
    expect(row?.ownerApprovedAt).toBeTruthy();
  });
});
