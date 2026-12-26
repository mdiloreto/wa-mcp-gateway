import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import {
  WaMenuReplyOutputSchema,
  WaSendMediaOutputSchema,
  WaSendTextOutputSchema,
  type TransportSendResult,
  type TransportSendTextInput,
  type WebAuthnAssertion,
} from '@wa-mcp-gateway/core-contracts';
import type { TokenRecord } from '@wa-mcp-gateway/durable-store';
import { WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV } from '@wa-mcp-gateway/policy-guard';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BrokerDaemon } from '../src/broker.js';
import { buildBrokerOptionsFromEnv } from '../src/main.js';
import { AUTO_APPROVAL_RATE_LIMIT_MAX, AUTO_APPROVAL_RATE_LIMIT_WINDOW_MS } from '../src/stepup-service.js';
import {
  FakeSlotRpcClient,
  TEST_PASSPHRASE,
  createStepUpCred,
  createValidPngBytes,
  ownerUnixRequest,
  waitUntil,
} from './helpers.js';

const T0 = '2026-01-01T00:00:00.000Z';
const ORIGIN = 'http://localhost:8790';
const URL_BASE = 'https://approve.example.test/gw';
const SENDER_JID = '15550001111@s.whatsapp.net';
const OWNER_JID = '15550002222@s.whatsapp.net';
const CONTACT_JID = '15552223333@s.whatsapp.net';
const SLOTS = [
  { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: 'secret-slot-1-hex-0123456789abcdef' },
  { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: 'secret-slot-2-hex-fedcba9876543210' },
];
const AUTO_TOKEN_ID = 'tok_auto';
const SECOND_AUTO_TOKEN_ID = 'tok_auto2';
const PLAIN_TOKEN_ID = 'tok_plain';

interface TestPasskey {
  readonly credentialId: string;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKey: KeyObject;
  signCount: number;
}

function createPasskey(): TestPasskey {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  return {
    credentialId: 'cred_auto_approval_001',
    publicKeySpkiBase64: spkiDer.toString('base64'),
    publicKeySpkiSha256: createHash('sha256').update(spkiDer).digest('hex'),
    privateKey,
    signCount: 0,
  };
}

function sign(passkey: TestPasskey, challenge: string): WebAuthnAssertion {
  passkey.signCount += 1;
  const authData = Buffer.alloc(37);
  createHash('sha256').update('localhost', 'utf8').digest().copy(authData, 0);
  authData[32] = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV;
  authData.writeUInt32BE(passkey.signCount, 33);
  const clientDataRaw = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge, origin: ORIGIN, crossOrigin: false }),
    'utf8',
  );
  const signedData = Buffer.concat([authData, createHash('sha256').update(clientDataRaw).digest()]);
  const signature = cryptoSign('sha256', signedData, { key: passkey.privateKey, dsaEncoding: 'der' });
  return {
    rawId: passkey.credentialId,
    clientDataJSON: clientDataRaw.toString('base64url'),
    authenticatorData: authData.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

interface RigOptions {
  readonly notice?: boolean;
  readonly passkey?: boolean;
}

interface Rig {
  broker: BrokerDaemon;
  sender: FakeSlotRpcClient;
  readonly passkey: TestPasskey;
  readonly socketPath: string;
  readonly logLines: string[];
  aliasId: string;
  setSendResult(result: TransportSendResult): void;
  restart(): Promise<void>;
  cleanup(): Promise<void>;
}

function sendTexts(rig: Rig): TransportSendTextInput[] {
  // The ACR fallback mode also self-chats a startup warning, which is not an agent send.
  return rig.sender.sentTexts.filter(
    (t) => !t.outboxId.startsWith('approval_notice_') && !t.outboxId.startsWith('oob_notice_'),
  );
}

function notices(rig: Rig): TransportSendTextInput[] {
  return rig.sender.sentTexts.filter((t) => t.outboxId.startsWith('approval_notice_'));
}

function challengeIdOf(notice: TransportSendTextInput | undefined): string {
  const match = /\/approve\/([^\s]+)/.exec(notice?.text ?? '');
  if (match?.[1] === undefined) {
    throw new Error('notice carries no approval link');
  }
  return decodeURIComponent(match[1]);
}

async function startRig(options: RigOptions = {}): Promise<Rig> {
  const useNotice = options.notice ?? true;
  const usePasskey = options.passkey ?? true;
  const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-aal-'));
  const socketPath = path.join(rootDir, 'owner.sock');
  const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
  const logLines: string[] = [];
  const logDestination = new Writable({
    write(chunk: Buffer | string, _enc, cb) {
      logLines.push(...String(chunk).split('\n').filter((l) => l.trim().length > 0));
      cb();
    },
  });
  const build = (): BrokerDaemon =>
    new BrokerDaemon({
      dbPath: path.join(rootDir, 'broker.db'),
      blobsDir: path.join(rootDir, 'blobs'),
      backupsDir: path.join(rootDir, 'backups'),
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: SLOTS,
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      allowAcrFallback: true,
      passkeyAllowedOrigins: [ORIGIN],
      logLevel: 'debug',
      logDestination,
      ...(useNotice
        ? {
            approvalNotice: {
              urlBase: URL_BASE,
              fromAccountId: 'acct-from',
              toAccountId: 'acct-owner',
              autoApprovalPrincipals: [AUTO_TOKEN_ID, SECOND_AUTO_TOKEN_ID],
            },
          }
        : {}),
    });

  const passkey = createPasskey();
  const clients: FakeSlotRpcClient[] = [];
  let result: TransportSendResult = { outcome: 'written' };
  const connect = async (broker: BrokerDaemon, slotId: string): Promise<FakeSlotRpcClient> => {
    const ep = broker.slotRpc.getSlotEndpoint(slotId);
    const cfg = SLOTS.find((s) => s.slotId === slotId);
    if (ep === null || cfg === undefined) {
      throw new Error(`Unknown slot '${slotId}'`);
    }
    const client = await FakeSlotRpcClient.connect({
      host: ep.host,
      port: ep.port,
      slotId,
      secret: cfg.secret,
      ...(slotId === 'slot-1' ? { handlers: { onSendText: () => result } } : {}),
    });
    clients.push(client);
    return client;
  };

  let broker = build();
  await broker.start();
  const rig: Rig = {
    broker,
    sender: await connect(broker, 'slot-1'),
    passkey,
    socketPath,
    logLines,
    aliasId: '',
    setSendResult(next) {
      result = next;
    },
    async restart() {
      for (const c of clients.splice(0)) {
        await c.close();
      }
      await broker.stop();
      broker = build();
      await broker.start();
      rig.broker = broker;
      rig.sender = await connect(broker, 'slot-1');
      await connect(broker, 'slot-2');
    },
    async cleanup() {
      for (const c of clients.splice(0)) {
        await c.close();
      }
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
  await connect(broker, 'slot-2');

  const init = await ownerUnixRequest(socketPath, 'POST', '/owner/init', {
    bootstrapSecret: readFileSync(bootstrapSecretFile, 'utf8').trim(),
    factor: { factorType: 'passphrase', label: 'primary', passphrase: TEST_PASSPHRASE },
  });
  expect(init.status).toBe(200);

  const { core, store } = broker;
  store.accounts.create({
    id: 'acct-from',
    displayName: 'Sender',
    slotId: 'slot-1',
    status: 'connected',
    pnJid: SENDER_JID,
    linkedAt: T0,
    now: T0,
  });
  store.accounts.create({
    id: 'acct-owner',
    displayName: 'Owner',
    slotId: 'slot-2',
    status: 'connected',
    pnJid: OWNER_JID,
    linkedAt: T0,
    now: T0,
  });
  store.accounts.update('acct-from', {
    writeScope: 'known_chats',
    openApproval: 'required',
    mediaApproval: 'required',
  });
  const aliasParams = {
    accountId: 'acct-from',
    alias: 'contact',
    jid: CONTACT_JID,
    type: 'dm' as const,
    displayName: 'Contact',
    allowlisted: true,
  };
  const alias = core.ownerAddAlias({
    ...aliasParams,
    stepUp: await createStepUpCred(socketPath, 'alias:add', aliasParams),
  });
  const policyParams = {
    accountId: 'acct-from',
    aliasId: null,
    profiles: ['mandate-scoped' as const],
    approvalDefault: 'required' as const,
    quotas: {},
  };
  core.ownerSetPolicy({
    ...policyParams,
    stepUp: await createStepUpCred(socketPath, 'policy:set', policyParams),
  });
  for (const id of [AUTO_TOKEN_ID, SECOND_AUTO_TOKEN_ID, PLAIN_TOKEN_ID]) {
    const params = {
      id,
      name: id,
      accountIds: ['acct-from'],
      scopes: ['read' as const, 'send:text' as const, 'send:media' as const, 'send:menu' as const, 'media:stage' as const],
      permissionTier: 'L4' as const,
      expiresAt: null,
      writeCeiling: 'known_chats' as const,
    };
    core.ownerIssueToken({
      ...params,
      stepUp: await createStepUpCred(socketPath, 'token:issue', params),
    });
  }
  rig.aliasId = alias.id;

  // Enrolled last: once a passkey exists, the passphrase step-ups above would no longer be chosen.
  if (usePasskey) {
    store.stepUp.enrollFactor({
      factorType: 'passkey',
      label: 'test-key',
      metadata: {
        credentialId: passkey.credentialId,
        rpId: 'localhost',
        coseAlgorithm: -7,
        publicKeySpkiBase64: passkey.publicKeySpkiBase64,
        publicKeySpkiSha256: passkey.publicKeySpkiSha256,
        signCount: 0,
      },
    });
  }
  return rig;
}

describe('automatic approval link', () => {
  const rigs: Rig[] = [];
  async function setup(options: RigOptions = {}): Promise<Rig> {
    const rig = await startRig(options);
    rigs.push(rig);
    return rig;
  }

  afterEach(async () => {
    while (rigs.length > 0) {
      await rigs.pop()?.cleanup();
    }
  });

  function token(rig: Rig, id = AUTO_TOKEN_ID): TokenRecord {
    const record = rig.broker.store.tokens.getById(id);
    if (record === null) {
      throw new Error(`token ${id} missing`);
    }
    return record;
  }

  function sendText(rig: Rig, key: string, id = AUTO_TOKEN_ID, text = `hello ${key}`) {
    return rig.broker.core.agentSendText(token(rig, id), {
      accountId: 'acct-from',
      aliasId: rig.aliasId,
      text,
      idempotencyKey: key,
    });
  }

  async function sign_(rig: Rig, challengeId: string) {
    const details = rig.broker.core.ownerGetStepUpChallengeDetails(challengeId);
    return ownerUnixRequest(
      rig.socketPath,
      'POST',
      `/owner/stepup/challenges/${challengeId}/assert`,
      sign(rig.passkey, details.webAuthnChallenge ?? ''),
    );
  }

  function autoChallengeRows(rig: Rig, outboxId: string) {
    return rig.broker.store.database.db
      .prepare('SELECT id, invalidated_at, expires_at FROM stepup_challenges WHERE auto_approve_outbox_id = ?')
      .all(outboxId) as { id: string; invalidated_at: string | null; expires_at: string }[];
  }

  async function settle(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, 150));
  }

  it('sends one link for an opted-in text send and never shows it to the agent', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    expect(out).toMatchObject({ status: 'pending_approval', ownerNotice: 'requested', replayed: false });
    await waitUntil(() => notices(rig).length === 1);
    await settle();
    expect(notices(rig)).toHaveLength(1);
    expect(notices(rig)[0]?.recipientJid).toBe(OWNER_JID);

    const challengeId = challengeIdOf(notices(rig)[0]);
    expect(Object.keys(out).sort()).toEqual(
      ['approvalReason', 'outboxId', 'ownerNotice', 'replayed', 'status'].sort(),
    );
    expect(JSON.stringify(out)).not.toContain(challengeId);
    expect(JSON.stringify(out)).not.toContain(URL_BASE);
    expect(WaSendTextOutputSchema.parse(out)).toEqual(out);

    const audits = rig.broker.store.audit.list({ eventType: 'outbox_auto_approval_requested' });
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({
      severity: 'info',
      accountId: 'acct-from',
      aliasId: rig.aliasId,
      outboxId: out.outboxId,
      metadata: { challengeId },
    });
    expect(autoChallengeRows(rig, out.outboxId)).toHaveLength(1);
  });

  it('approves and dispatches exactly once when the owner signs that link, even if it is submitted twice', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    await waitUntil(() => notices(rig).length === 1);
    const challengeId = challengeIdOf(notices(rig)[0]);

    const details = rig.broker.core.ownerGetStepUpChallengeDetails(challengeId);
    const assertion = sign(rig.passkey, details.webAuthnChallenge ?? '');
    const path_ = `/owner/stepup/challenges/${challengeId}/assert`;
    const first = await ownerUnixRequest(rig.socketPath, 'POST', path_, assertion);
    expect(first.status).toBe(200);
    expect(Object.keys(first.body as object).sort()).toEqual(
      ['challengeId', 'operation', 'opHash', 'verifiedAcr', 'verifiedAt', 'verifiedExpiresAt'].sort(),
    );
    const second = await ownerUnixRequest(rig.socketPath, 'POST', path_, assertion);
    expect(second.status).toBeGreaterThanOrEqual(400);

    await waitUntil(() => sendTexts(rig).length === 1);
    await settle();
    expect(sendTexts(rig)).toHaveLength(1);
    expect(sendTexts(rig)[0]?.text).toBe('hello k1');
    expect(rig.broker.store.outbox.getById(out.outboxId)?.status).not.toBe('pending_approval');
    expect(rig.broker.store.audit.list({ eventType: 'outbox_auto_approval_failed' })).toHaveLength(0);
  });

  it('still dispatches once when the broker is rebuilt on the same database between link and signature', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    await waitUntil(() => notices(rig).length === 1);
    const challengeId = challengeIdOf(notices(rig)[0]);

    await rig.restart();
    expect(rig.broker.store.outbox.getById(out.outboxId)?.status).toBe('pending_approval');
    expect((await sign_(rig, challengeId)).status).toBe(200);

    await waitUntil(() => sendTexts(rig).length === 1);
    await settle();
    expect(sendTexts(rig)).toHaveLength(1);
  });

  it('does not dispatch twice when the owner approves by hand while a link is live', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    await waitUntil(() => notices(rig).length === 1);
    const autoChallengeId = challengeIdOf(notices(rig)[0]);

    const manual = await ownerUnixRequest(rig.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'outbox:approve',
      params: { outboxId: out.outboxId },
      mode: 'factor',
    });
    const manualId = (manual.body as { challengeId: string }).challengeId;
    expect((await sign_(rig, manualId)).status).toBe(200);
    rig.broker.core.ownerApproveOutbox({ outboxId: out.outboxId, stepUp: { challengeId: manualId } });
    await waitUntil(() => sendTexts(rig).length === 1);

    expect((await sign_(rig, autoChallengeId)).status).toBe(200);
    await settle();
    expect(sendTexts(rig)).toHaveLength(1);
    const failed = rig.broker.store.audit.list({ eventType: 'outbox_auto_approval_failed' });
    expect(failed).toHaveLength(1);
    expect(failed[0]?.metadata).toMatchObject({ challengeId: autoChallengeId });
  });

  it('requests a link for media and menu replies too', async () => {
    const rig = await setup();
    const png = createValidPngBytes();
    const staged = rig.broker.core.agentStageMedia(token(rig), {
      accountId: 'acct-from',
      mimeType: 'image/png',
      fileName: 'chart.png',
      contentBase64: png.toString('base64'),
    });
    const media = rig.broker.core.agentSendMedia(token(rig), {
      accountId: 'acct-from',
      aliasId: rig.aliasId,
      mediaRef: staged.mediaRef,
      idempotencyKey: 'media-1',
    });
    expect(media).toMatchObject({ status: 'pending_approval', ownerNotice: 'requested' });
    expect(WaSendMediaOutputSchema.parse(media)).toEqual(media);

    const menu = rig.broker.core.agentSendMenuReply(token(rig), {
      accountId: 'acct-from',
      aliasId: rig.aliasId,
      targetMessageId: 'menu-msg-1',
      selectedOptionId: 'opt_yes',
      idempotencyKey: 'menu-1',
    });
    expect(menu).toMatchObject({ status: 'pending_approval', ownerNotice: 'requested' });
    expect(WaMenuReplyOutputSchema.parse(menu)).toEqual(menu);

    await waitUntil(() => notices(rig).length === 2);
    await settle();
    expect(notices(rig)).toHaveLength(2);
  });

  it('requests nothing for a principal that is not opted in, without a passkey, or without a notifier', async () => {
    const rig = await setup();
    const plain = sendText(rig, 'k1', PLAIN_TOKEN_ID);
    expect(plain.status).toBe('pending_approval');
    expect(plain).not.toHaveProperty('ownerNotice');
    await settle();
    expect(notices(rig)).toHaveLength(0);
    expect(rig.broker.store.database.db.prepare('SELECT COUNT(*) AS n FROM stepup_challenges WHERE auto_approve_outbox_id IS NOT NULL').get()).toEqual({ n: 0 });

    for (const options of [{ passkey: false }, { notice: false }]) {
      const other = await setup(options);
      const out = sendText(other, 'k1');
      expect(out.status).toBe('pending_approval');
      expect(out).not.toHaveProperty('ownerNotice');
      await settle();
      expect(notices(other)).toHaveLength(0);
      expect(autoChallengeRows(other, out.outboxId)).toHaveLength(0);
    }
  });

  it('leaves the row pending when a wa-owner style outbox:approve challenge is signed', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1', PLAIN_TOKEN_ID);
    const manual = await ownerUnixRequest(rig.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'outbox:approve',
      params: { outboxId: out.outboxId },
      mode: 'factor',
      notifyOwner: true,
    });
    const manualId = (manual.body as { challengeId: string }).challengeId;
    expect((await sign_(rig, manualId)).status).toBe(200);
    await settle();
    expect(rig.broker.store.outbox.getById(out.outboxId)?.status).toBe('pending_approval');
    expect(sendTexts(rig)).toHaveLength(0);
    expect(rig.broker.store.stepUp.getChallengeById(manualId)?.autoApproveOutboxId).toBeNull();
  });

  it('sends no second link on a replay while one is live, and a new one after it expired', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    await waitUntil(() => notices(rig).length === 1);

    const replay = sendText(rig, 'k1');
    expect(replay).toMatchObject({ outboxId: out.outboxId, replayed: true, ownerNotice: 'requested' });
    await settle();
    expect(notices(rig)).toHaveLength(1);

    const stored = rig.broker.store.database.db
      .prepare('SELECT response_json FROM idempotency_records')
      .all() as { response_json: string }[];
    expect(JSON.stringify(stored)).not.toContain('ownerNotice');

    const [first] = autoChallengeRows(rig, out.outboxId);
    rig.broker.store.database.db
      .prepare('UPDATE stepup_challenges SET expires_at = ? WHERE id = ?')
      .run('2000-01-01T00:00:00.000Z', first?.id);
    const again = sendText(rig, 'k1');
    expect(again).toMatchObject({ outboxId: out.outboxId, replayed: true, ownerNotice: 'requested' });
    await waitUntil(() => notices(rig).length === 2);
    expect(challengeIdOf(notices(rig)[1])).not.toBe(challengeIdOf(notices(rig)[0]));
    expect(autoChallengeRows(rig, out.outboxId)).toHaveLength(2);
    expect(rig.broker.store.outbox.list({})).toHaveLength(1);
  });

  it('invalidates the challenge when the notice fails, so a retry sends a new link', async () => {
    const rig = await setup();
    rig.setSendResult({ outcome: 'failed_prewrite', errorCode: 'ERR_SLOT_OFFLINE' });
    const out = sendText(rig, 'k1');
    expect(out.status).toBe('pending_approval');
    await waitUntil(() => autoChallengeRows(rig, out.outboxId)[0]?.invalidated_at !== null);
    expect(autoChallengeRows(rig, out.outboxId)[0]?.invalidated_at).not.toBeNull();
    expect(rig.broker.store.stepUp.findLiveAutoApproveChallenge(out.outboxId)).toBeNull();

    rig.setSendResult({ outcome: 'written' });
    const retry = sendText(rig, 'k1');
    expect(retry).toMatchObject({ outboxId: out.outboxId, replayed: true, ownerNotice: 'requested' });
    await waitUntil(() => notices(rig).filter((n) => n.text.includes('/approve/')).length === 2);
    expect(autoChallengeRows(rig, out.outboxId)).toHaveLength(2);
    expect(rig.broker.store.stepUp.findLiveAutoApproveChallenge(out.outboxId)).not.toBeNull();
  });

  describe('signing after the row changed', () => {
    async function expectNothingSent(rig: Rig, challengeId: string, expectedCode?: string) {
      const res = await sign_(rig, challengeId);
      expect(res.status).toBe(200);
      await settle();
      expect(sendTexts(rig)).toHaveLength(0);
      const failed = rig.broker.store.audit.list({ eventType: 'outbox_auto_approval_failed' });
      expect(failed).toHaveLength(1);
      expect(failed[0]?.severity).toBe('warn');
      expect(failed[0]?.metadata).toMatchObject({ challengeId });
      if (expectedCode !== undefined) {
        expect(failed[0]?.metadata).toMatchObject({ errorCode: expectedCode });
      }
      expect(JSON.stringify(failed[0])).not.toContain('hello');
    }

    it('after the row was cancelled', async () => {
      const rig = await setup();
      const out = sendText(rig, 'k1');
      await waitUntil(() => notices(rig).length === 1);
      rig.broker.core.ownerRejectOutbox(out.outboxId);
      await expectNothingSent(rig, challengeIdOf(notices(rig)[0]));
      expect(rig.broker.store.outbox.getById(out.outboxId)?.status).toBe('cancelled');
    });

    it('after the alias was blacklisted for writes', async () => {
      const rig = await setup();
      const out = sendText(rig, 'k1');
      await waitUntil(() => notices(rig).length === 1);
      rig.broker.store.blacklists.create({ accountId: 'acct-from', jids: [CONTACT_JID], scope: 'write' });
      await expectNothingSent(rig, challengeIdOf(notices(rig)[0]));
      expect(rig.broker.store.outbox.getById(out.outboxId)?.status).toBe('cancelled');
    });

    it('after the stored payload changed', async () => {
      const rig = await setup();
      const out = sendText(rig, 'k1');
      await waitUntil(() => notices(rig).length === 1);
      rig.broker.store.database.db
        .prepare('UPDATE outbox SET payload_json = ? WHERE id = ?')
        .run(JSON.stringify({ action: 'send:text', text: 'something else' }), out.outboxId);
      await expectNothingSent(rig, challengeIdOf(notices(rig)[0]), 'ERR_STEP_UP_INVALID');
      expect(rig.broker.store.outbox.getById(out.outboxId)?.status).toBe('pending_approval');
    });
  });

  it('sends a new link bound to the new passkey after the old one was replaced', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    await waitUntil(() => notices(rig).length === 1);
    const oldFactorId = rig.broker.store.stepUp.listActiveFactors().find((f) => f.factorType === 'passkey')?.id;

    const replacement = rig.broker.store.stepUp.enrollFactor({
      factorType: 'passkey',
      label: 'replacement',
      deactivateExisting: true,
      metadata: {
        credentialId: 'cred_replacement',
        rpId: 'localhost',
        coseAlgorithm: -7,
        publicKeySpkiBase64: rig.passkey.publicKeySpkiBase64,
        publicKeySpkiSha256: rig.passkey.publicKeySpkiSha256,
        signCount: 0,
      },
    });
    expect(rig.broker.store.stepUp.findLiveAutoApproveChallenge(out.outboxId)).toBeNull();

    const again = sendText(rig, 'k1');
    expect(again).toMatchObject({ replayed: true, ownerNotice: 'requested' });
    await waitUntil(() => notices(rig).length === 2);
    const live = rig.broker.store.stepUp.findLiveAutoApproveChallenge(out.outboxId);
    expect(live?.factorId).toBe(replacement.id);
    expect(live?.factorId).not.toBe(oldFactorId);
  });

  it('leaves no challenge and returns normally when setup fails', async () => {
    const malformed = await setup();
    malformed.broker.store.database.db
      .prepare("UPDATE stepup_factors SET metadata_json = '{}' WHERE factor_type = 'passkey'")
      .run();
    const a = sendText(malformed, 'k1');
    expect(a.status).toBe('pending_approval');
    expect(a).not.toHaveProperty('ownerNotice');
    await settle();
    expect(notices(malformed)).toHaveLength(0);
    expect(autoChallengeRows(malformed, a.outboxId)).toHaveLength(0);

    const rig = await setup();
    const audit = rig.broker.store.audit;
    const original = audit.append.bind(audit);
    const spy = vi.spyOn(audit, 'append').mockImplementation((event) => {
      if (event.eventType === 'outbox_auto_approval_requested') {
        throw new Error('audit unavailable');
      }
      return original(event);
    });
    try {
      const b = sendText(rig, 'k1');
      expect(b.status).toBe('pending_approval');
      expect(b).not.toHaveProperty('ownerNotice');
      expect(autoChallengeRows(rig, b.outboxId)).toHaveLength(0);
      await settle();
      expect(notices(rig)).toHaveLength(0);
    } finally {
      spy.mockRestore();
    }
  });

  it('refuses an invalid signature on an automatic challenge and sends nothing', async () => {
    const rig = await setup();
    const out = sendText(rig, 'k1');
    await waitUntil(() => notices(rig).length === 1);
    const challengeId = challengeIdOf(notices(rig)[0]);
    const details = rig.broker.core.ownerGetStepUpChallengeDetails(challengeId);
    const other = createPasskey();
    other.signCount = rig.passkey.signCount;
    const forged = sign({ ...other, credentialId: rig.passkey.credentialId }, details.webAuthnChallenge ?? '');
    const res = await ownerUnixRequest(
      rig.socketPath,
      'POST',
      `/owner/stepup/challenges/${challengeId}/assert`,
      forged,
    );
    expect(res.status).toBeGreaterThanOrEqual(400);
    // The attempt counter proves the signature itself was checked, not just the route.
    expect(rig.broker.store.stepUp.getChallengeById(challengeId)).toMatchObject({
      attempts: 1,
      verifiedAt: null,
    });
    await settle();
    expect(rig.broker.store.outbox.getById(out.outboxId)?.status).toBe('pending_approval');
    expect(sendTexts(rig)).toHaveLength(0);
  });

  it('dispatches only the row whose own link was signed', async () => {
    const rig = await setup();
    const a = sendText(rig, 'ka', AUTO_TOKEN_ID, 'text A');
    const b = sendText(rig, 'kb', AUTO_TOKEN_ID, 'text B');
    await waitUntil(() => notices(rig).length === 2);
    const idFor = (outboxId: string): string => {
      const live = rig.broker.store.stepUp.findLiveAutoApproveChallenge(outboxId);
      if (live === null) {
        throw new Error('no live link');
      }
      return live.id;
    };
    expect((await sign_(rig, idFor(b.outboxId))).status).toBe(200);
    await waitUntil(() => sendTexts(rig).length === 1);
    await settle();
    expect(sendTexts(rig).map((t) => t.text)).toEqual(['text B']);
    expect(rig.broker.store.outbox.getById(a.outboxId)?.status).toBe('pending_approval');
    expect(rig.broker.store.stepUp.findLiveAutoApproveChallenge(a.outboxId)).not.toBeNull();
  });

  it('sends media and menu rows once when their own links are signed', async () => {
    const rig = await setup();
    const staged = rig.broker.core.agentStageMedia(token(rig), {
      accountId: 'acct-from',
      mimeType: 'image/png',
      fileName: 'chart.png',
      contentBase64: createValidPngBytes().toString('base64'),
    });
    const media = rig.broker.core.agentSendMedia(token(rig), {
      accountId: 'acct-from',
      aliasId: rig.aliasId,
      mediaRef: staged.mediaRef,
      idempotencyKey: 'media-1',
    });
    const menu = rig.broker.core.agentSendMenuReply(token(rig), {
      accountId: 'acct-from',
      aliasId: rig.aliasId,
      targetMessageId: 'menu-msg-1',
      selectedOptionId: 'opt_yes',
      idempotencyKey: 'menu-1',
    });
    await waitUntil(() => notices(rig).length === 2);
    for (const out of [media, menu]) {
      const live = rig.broker.store.stepUp.findLiveAutoApproveChallenge(out.outboxId);
      expect(live).not.toBeNull();
      expect((await sign_(rig, live?.id ?? '')).status).toBe(200);
    }
    await waitUntil(() => rig.sender.sentMedias.length > 0 && rig.sender.sentMenuReplies.length > 0);
    await settle();
    expect(rig.sender.sentMedias.map((m) => m.metadata.outboxId)).toEqual([media.outboxId]);
    expect(rig.sender.sentMenuReplies.map((m) => m.outboxId)).toEqual([menu.outboxId]);
    expect(rig.broker.store.audit.list({ eventType: 'outbox_auto_approval_failed' })).toHaveLength(0);
  });

  it('counts the limit per principal and frees a slot after the window', async () => {
    const rig = await setup();
    for (let i = 0; i < AUTO_APPROVAL_RATE_LIMIT_MAX; i += 1) {
      expect(sendText(rig, 'k' + String(i)).ownerNotice).toBe('requested');
    }
    expect(sendText(rig, 'k-over')).not.toHaveProperty('ownerNotice');
    expect(sendText(rig, 'other', SECOND_AUTO_TOKEN_ID).ownerNotice).toBe('requested');

    const t0 = new Date('2030-01-01T00:00:00.000Z');
    const create = (now: Date) =>
      rig.broker.stepUp.createAutoApprovalChallenge({ outboxId: 'obx_x', principalId: 'principal-w', now });
    for (let i = 0; i < AUTO_APPROVAL_RATE_LIMIT_MAX; i += 1) {
      create(t0);
    }
    expect(() => create(new Date(t0.getTime() + 1))).toThrow(/rate limit/);
    expect(() => create(new Date(t0.getTime() + AUTO_APPROVAL_RATE_LIMIT_WINDOW_MS + 1))).not.toThrow();
  });

  it('keeps its own limit: the 11th request gets no link and the owner can still create challenges', async () => {
    const rig = await setup();
    const outs = [];
    for (let i = 0; i < AUTO_APPROVAL_RATE_LIMIT_MAX; i += 1) {
      outs.push(sendText(rig, `k${i}`));
    }
    expect(outs.every((o) => o.ownerNotice === 'requested')).toBe(true);
    await waitUntil(() => notices(rig).length === AUTO_APPROVAL_RATE_LIMIT_MAX, 5_000);

    const over = sendText(rig, 'k-over');
    expect(over.status).toBe('pending_approval');
    expect(over).not.toHaveProperty('ownerNotice');
    await settle();
    expect(notices(rig)).toHaveLength(AUTO_APPROVAL_RATE_LIMIT_MAX);
    expect(autoChallengeRows(rig, over.outboxId)).toHaveLength(0);
    expect(rig.logLines.some((l) => l.includes('Automatic approval link not created'))).toBe(true);

    // The owner's per-factor limit (15) was not touched by the ten automatic links.
    for (let i = 0; i < 15; i += 1) {
      const res = await ownerUnixRequest(rig.socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'outbox:approve',
        params: { outboxId: over.outboxId },
        mode: 'factor',
      });
      expect(res.status).toBe(200);
    }
  });

  it('requests no link for a batch outbox:send, which approves in the same step', async () => {
    const rig = await setup();
    const params = {
      operations: [
        {
          op: 'outbox:send',
          params: {
            action: 'send:text',
            accountId: 'acct-from',
            aliasId: rig.aliasId,
            recipientJid: CONTACT_JID,
            tokenId: AUTO_TOKEN_ID,
            idempotencyKey: 'batch-1',
            text: 'from batch',
          },
        },
      ],
    };
    const ch = await ownerUnixRequest(rig.socketPath, 'POST', '/owner/stepup/challenges', {
      operation: 'stepup:batch',
      params,
    });
    const challengeId = (ch.body as { challengeId: string }).challengeId;
    expect((await sign_(rig, challengeId)).status).toBe(200);
    const res = await ownerUnixRequest(rig.socketPath, 'POST', '/owner/batch', {
      ...params,
      stepUp: { challengeId },
    });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    await waitUntil(() => sendTexts(rig).length === 1);
    await settle();
    expect(sendTexts(rig)).toHaveLength(1);
    expect(notices(rig)).toHaveLength(0);
    expect(rig.broker.store.database.db.prepare('SELECT COUNT(*) AS n FROM stepup_challenges WHERE auto_approve_outbox_id IS NOT NULL').get()).toEqual({ n: 0 });
  });

  describe('configuration', () => {
    const NOTICE_ENV = {
      BROKER_APPROVAL_URL_BASE: URL_BASE,
      BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID: 'acct-from',
      BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID: 'acct-owner',
    };

    it('reads a trimmed comma list, defaults to none and refuses it without the notice settings', () => {
      expect(buildBrokerOptionsFromEnv(NOTICE_ENV).approvalNotice?.autoApprovalPrincipals).toBeUndefined();
      expect(
        buildBrokerOptionsFromEnv({
          ...NOTICE_ENV,
          BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS: ' tok_a, ,tok_b ,',
        }).approvalNotice?.autoApprovalPrincipals,
      ).toEqual(['tok_a', 'tok_b']);
      expect(() =>
        buildBrokerOptionsFromEnv({ BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS: 'tok_a' }),
      ).toThrow(/BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS/);
      expect(
        buildBrokerOptionsFromEnv({ BROKER_APPROVAL_NOTICE_AUTO_PRINCIPALS: ' , ' }).approvalNotice,
      ).toBeUndefined();
    });
  });
});
