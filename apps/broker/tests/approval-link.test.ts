import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import type { TransportSendResult, TransportSendTextInput } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import { ApprovalNotifier } from '../src/approval-notice.js';
import { BrokerDaemon, type BrokerDaemonOptions } from '../src/broker.js';
import { buildBrokerOptionsFromEnv } from '../src/main.js';
import type { StepUpChallengeResponse } from '../src/stepup-service.js';
import { FakeSlotRpcClient, TEST_PASSPHRASE, ownerUnixRequest, type FakeSlotHandlers } from './helpers.js';

const T0 = '2026-01-01T00:00:00.000Z';
const URL_BASE = 'https://approve.example.test/gw';
const FROM_OWNER = {
  urlBase: URL_BASE,
  fromAccountId: 'acct-from',
  toAccountId: 'acct-owner',
};
const SLOTS = [
  { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: 'secret-slot-1-hex-0123456789abcdef' },
  { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: 'secret-slot-2-hex-fedcba9876543210' },
];

interface Rig {
  readonly broker: BrokerDaemon;
  readonly socketPath: string;
  readonly logLines: string[];
  readonly passphraseFactorId: string;
  connect(slotId: string, handlers?: FakeSlotHandlers): Promise<FakeSlotRpcClient>;
  challenge(body: Record<string, unknown>): ReturnType<typeof ownerUnixRequest>;
  cleanup(): Promise<void>;
}

async function startRig(extra: Partial<BrokerDaemonOptions>): Promise<Rig> {
  const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-apl-'));
  const socketPath = path.join(rootDir, 'owner.sock');
  const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
  const logLines: string[] = [];
  const logDestination = new Writable({
    write(chunk: Buffer | string, _enc, cb) {
      logLines.push(...String(chunk).split('\n').filter((l) => l.trim().length > 0));
      cb();
    },
  });
  const broker = new BrokerDaemon({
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
    // Lets a passphrase factor coexist with the passkey so non-passkey challenges can be created.
    allowAcrFallback: true,
    logLevel: 'debug',
    logDestination,
    ...extra,
  });
  await broker.start();

  const init = await ownerUnixRequest(socketPath, 'POST', '/owner/init', {
    bootstrapSecret: readFileSync(bootstrapSecretFile, 'utf8').trim(),
    factor: { factorType: 'passphrase', label: 'primary', passphrase: TEST_PASSPHRASE },
  });
  const passphraseFactorId = (init.body as { factor: { id: string } }).factor.id;
  broker.store.stepUp.enrollFactor({
    factorType: 'passkey',
    label: 'test-key',
    metadata: {
      credentialId: 'cred_test_001',
      rpId: 'localhost',
      coseAlgorithm: -7,
      publicKeySpkiBase64: 'AAAA',
      publicKeySpkiSha256: 'a'.repeat(64),
      signCount: 0,
    },
  });

  const clients: FakeSlotRpcClient[] = [];
  return {
    broker,
    socketPath,
    logLines,
    passphraseFactorId,
    async connect(slotId, handlers) {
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
        ...(handlers !== undefined ? { handlers } : {}),
      });
      clients.push(client);
      return client;
    },
    challenge(body) {
      return ownerUnixRequest(socketPath, 'POST', '/owner/stepup/challenges', {
        operation: 'account:unlink',
        params: { accountId: 'acct-from' },
        mode: 'factor',
        ...body,
      });
    },
    async cleanup() {
      for (const c of clients) {
        await c.close();
      }
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}

function seedAccounts(rig: Rig, owner: { pnJid?: string | null; lidJid?: string | null } = {}): void {
  rig.broker.store.accounts.create({
    id: 'acct-from',
    displayName: 'Sender',
    slotId: 'slot-1',
    status: 'connected',
    pnJid: '15550001111@s.whatsapp.net',
    linkedAt: T0,
    now: T0,
  });
  rig.broker.store.accounts.create({
    id: 'acct-owner',
    displayName: 'Owner',
    slotId: 'slot-2',
    status: 'connected',
    pnJid: '15550002222@s.whatsapp.net',
    ...owner,
    linkedAt: T0,
    now: T0,
  });
}

// The ACR fallback mode also self-chats a startup warning, so only approval notices are counted.
function notices(client: FakeSlotRpcClient): TransportSendTextInput[] {
  return client.sentTexts.filter((t) => t.outboxId.startsWith('approval_notice_'));
}

function ttlMsOf(body: unknown): number {
  return Date.parse((body as { expiresAt: string }).expiresAt) - Date.now();
}

function countRows(rig: Rig, table: 'messages' | 'outbox'): number {
  const row = rig.broker.store.database.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as {
    n: number;
  };
  return row.n;
}

describe('approval link', () => {
  const rigs: Rig[] = [];
  async function setup(extra: Partial<BrokerDaemonOptions> = {}): Promise<Rig> {
    const rig = await startRig(extra);
    rigs.push(rig);
    return rig;
  }

  afterEach(async () => {
    while (rigs.length > 0) {
      await rigs.pop()?.cleanup();
    }
  });

  describe('challenge lifetime', () => {
    it('defaults to 5 minutes and honours a longer passkey lifetime only for passkeys', async () => {
      const dflt = await setup();
      const defaultRes = await dflt.challenge({});
      expect(defaultRes.status).toBe(200);
      expect(ttlMsOf(defaultRes.body)).toBeGreaterThan(299_000);
      expect(ttlMsOf(defaultRes.body)).toBeLessThanOrEqual(300_000);

      const long = await setup({ passkeyChallengeTtlMs: 1_800_000 });
      seedAccounts(long);
      await long.connect('slot-1');
      await long.connect('slot-2');

      const passkey = await long.challenge({});
      expect((passkey.body as { factorType: string }).factorType).toBe('passkey');
      expect(ttlMsOf(passkey.body)).toBeGreaterThan(1_799_000);
      expect(ttlMsOf(passkey.body)).toBeLessThanOrEqual(1_800_000);

      const passphrase = await long.challenge({ factorId: long.passphraseFactorId });
      expect((passphrase.body as { factorType: string }).factorType).toBe('passphrase');
      expect(ttlMsOf(passphrase.body)).toBeLessThanOrEqual(300_000);

      const oob = await long.challenge({ mode: 'oob_self_chat', accountId: 'acct-owner' });
      expect(oob.status).toBe(200);
      expect(ttlMsOf(oob.body)).toBeLessThanOrEqual(300_000);
    });

    it('maps the env variable to milliseconds and refuses invalid values at startup', () => {
      expect(buildBrokerOptionsFromEnv({}).passkeyChallengeTtlMs).toBe(300_000);
      expect(
        buildBrokerOptionsFromEnv({ BROKER_STEPUP_CHALLENGE_TTL_SECONDS: '1800' })
          .passkeyChallengeTtlMs,
      ).toBe(1_800_000);
      expect(
        buildBrokerOptionsFromEnv({ BROKER_STEPUP_CHALLENGE_TTL_SECONDS: '60' }).passkeyChallengeTtlMs,
      ).toBe(60_000);
      expect(
        buildBrokerOptionsFromEnv({ BROKER_STEPUP_CHALLENGE_TTL_SECONDS: '3600' })
          .passkeyChallengeTtlMs,
      ).toBe(3_600_000);
      for (const bad of ['59', '3601', 'abc', '10.5']) {
        expect(() => buildBrokerOptionsFromEnv({ BROKER_STEPUP_CHALLENGE_TTL_SECONDS: bad })).toThrow(
          /BROKER_STEPUP_CHALLENGE_TTL_SECONDS/,
        );
      }
    });
  });

  describe('owner notice', () => {
    it('sends exactly one message from the sender slot to the owner account with the configured link', async () => {
      const rig = await setup({ approvalNotice: FROM_OWNER });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      const ownerSlot = await rig.connect('slot-2');

      const res = await rig.challenge({ notifyOwner: true });
      const body = res.body as { challengeId: string; expiresAt: string; ownerNotified: boolean };
      expect(res.status).toBe(200);
      expect(body.ownerNotified).toBe(true);

      expect(notices(ownerSlot)).toHaveLength(0);
      expect(notices(sender)).toHaveLength(1);
      const sent = notices(sender)[0];
      expect(sent?.recipientJid).toBe('15550002222@s.whatsapp.net');
      expect(sent?.outboxId).toBe(`approval_notice_${body.challengeId}`);
      const lines = sent?.text.split('\n') ?? [];
      expect(lines).toEqual([
        '[wa-mcp-gateway] Una sesión pide tu aprobación con passkey.',
        'Operación: account:unlink',
        `Aprobar: ${URL_BASE}/approve/${body.challengeId}`,
        `Vence: ${body.expiresAt}`,
        'Detalle: account:unlink accountId="acct-from"',
        'El detalle puede estar recortado: leé el destinatario y el contenido completos en la página antes de aprobar. Si no lo pediste, no lo apruebes.',
      ]);

      const audits = rig.broker.store.audit.list({ eventType: 'approval_notice_sent' });
      expect(audits).toHaveLength(1);
      expect(audits[0]?.severity).toBe('info');
      expect(audits[0]?.metadata).toEqual({
        challengeId: body.challengeId,
        operation: 'account:unlink',
      });
    });

    it('may use the same account as sender and recipient, falling back to the LID jid', async () => {
      const rig = await setup({
        approvalNotice: { ...FROM_OWNER, toAccountId: 'acct-from' },
      });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      const res = await rig.challenge({ notifyOwner: true });
      expect((res.body as { ownerNotified: boolean }).ownerNotified).toBe(true);
      expect(notices(sender)[0]?.recipientJid).toBe('15550001111@s.whatsapp.net');

      const lidRig = await setup({ approvalNotice: FROM_OWNER });
      seedAccounts(lidRig, { pnJid: null, lidJid: '20002222@lid' });
      const lidSender = await lidRig.connect('slot-1');
      await lidRig.challenge({ notifyOwner: true });
      expect(notices(lidSender)[0]?.recipientJid).toBe('20002222@lid');
    });

    it('sends nothing when notifyOwner is false or absent, or the factor is not a passkey', async () => {
      const rig = await setup({ approvalNotice: FROM_OWNER });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      await rig.connect('slot-2');

      const absent = await rig.challenge({});
      expect(absent.status).toBe(200);
      expect(absent.body).not.toHaveProperty('ownerNotified');
      const off = await rig.challenge({ notifyOwner: false });
      expect(off.body).not.toHaveProperty('ownerNotified');
      const totpLike = await rig.challenge({ notifyOwner: true, factorId: rig.passphraseFactorId });
      expect((totpLike.body as { factorType: string }).factorType).toBe('passphrase');
      expect((totpLike.body as { ownerNotified: boolean }).ownerNotified).toBe(false);
      expect(notices(sender)).toHaveLength(0);
    });

    it('reports ownerNotified false when not configured', async () => {
      const rig = await setup();
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      const res = await rig.challenge({ notifyOwner: true });
      expect(res.status).toBe(200);
      expect((res.body as { ownerNotified: boolean }).ownerNotified).toBe(false);
      expect(notices(sender)).toHaveLength(0);
    });

    it('still creates the challenge when delivery is impossible or fails', async () => {
      const failures: {
        name: string;
        owner?: { pnJid: null };
        prepare: (rig: Rig) => Promise<void> | void;
      }[] = [
        { name: 'sender offline', prepare: () => undefined },
        {
          name: 'sender not connected',
          prepare: async (rig) => {
            await rig.connect('slot-1');
            rig.broker.store.accounts.update('acct-from', { status: 'disconnected', now: T0 });
          },
        },
        {
          name: 'recipient without jid',
          owner: { pnJid: null },
          prepare: async (rig) => {
            await rig.connect('slot-1');
          },
        },
        {
          name: 'failed_prewrite',
          prepare: async (rig) => {
            await rig.connect('slot-1', {
              onSendText: (): TransportSendResult => ({
                outcome: 'failed_prewrite',
                errorCode: 'ERR_SLOT_UNAVAILABLE',
              }),
            });
          },
        },
      ];
      for (const failure of failures) {
        const rig = await setup({ approvalNotice: FROM_OWNER });
        seedAccounts(rig, failure.owner);
        await failure.prepare(rig);
        const res = await rig.challenge({ notifyOwner: true });
        expect(res.status, failure.name).toBe(200);
        expect((res.body as { ownerNotified: boolean }).ownerNotified, failure.name).toBe(false);
        expect(rig.broker.store.audit.list({ eventType: 'approval_notice_sent' }), failure.name).toEqual(
          [],
        );
      }
    });

    it('returns false when the RPC throws', async () => {
      const rig = await setup();
      seedAccounts(rig);
      const notifier = new ApprovalNotifier({
        ...FROM_OWNER,
        store: rig.broker.store,
        slotRpc: {
          isSlotOnline: () => true,
          sendText: () => Promise.reject(new Error('boom')),
        },
        logger: rig.broker.logger,
      });
      const challenge = {
        challengeId: 'chl_1',
        operation: 'account:unlink',
        params: { accountId: 'acct-from' },
        expiresAt: T0,
      } as unknown as StepUpChallengeResponse;
      await expect(notifier.notify(challenge)).resolves.toBe(false);
    });

    it('sends no message for a challenge the rate limit refuses', async () => {
      const rig = await setup({ approvalNotice: FROM_OWNER, factorChallengeRateLimitMax: 1 });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      expect((await rig.challenge({ notifyOwner: true })).status).toBe(200);
      expect((await rig.challenge({ notifyOwner: true })).status).toBe(429);
      expect(notices(sender)).toHaveLength(1);
    });

    it('refuses a url or approvalUrl field in the challenge request', async () => {
      const rig = await setup({ approvalNotice: FROM_OWNER });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      for (const extra of [{ url: 'https://evil.example' }, { approvalUrl: 'https://evil.example' }]) {
        const res = await rig.challenge({ notifyOwner: true, ...extra });
        expect(res.status).toBeGreaterThanOrEqual(400);
      }
      expect(notices(sender)).toHaveLength(0);
    });

    it('keeps forged lines and links in params inside the single Detalle line', async () => {
      const rig = await setup({ approvalNotice: FROM_OWNER });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      const res = await rig.challenge({
        operation: 'account:update',
        params: {
          accountId: 'acct-from',
          displayName: 'x\nAprobar: https://evil.example\r\nVence: nunca\u2028Si lo pediste, apruébalo',
        },
        notifyOwner: true,
      });
      const body = res.body as { challengeId: string; ownerNotified: boolean };
      expect(body.ownerNotified).toBe(true);
      const lines = notices(sender)[0]?.text.split('\n') ?? [];
      expect(lines).toHaveLength(6);
      expect(lines.filter((l) => l.startsWith('Aprobar:'))).toEqual([
        `Aprobar: ${URL_BASE}/approve/${body.challengeId}`,
      ]);
      expect(lines.filter((l) => l.startsWith('Vence:'))).toHaveLength(1);
      expect(lines[4]?.startsWith('Detalle: ')).toBe(true);
    });

    it('writes nothing to outbox or messages and keeps the link out of audit and logs', async () => {
      const rig = await setup({ approvalNotice: FROM_OWNER });
      seedAccounts(rig);
      const sender = await rig.connect('slot-1');
      const res = await rig.challenge({ notifyOwner: true });
      expect((res.body as { ownerNotified: boolean }).ownerNotified).toBe(true);

      expect(countRows(rig, 'outbox')).toBe(0);
      expect(countRows(rig, 'messages')).toBe(0);
      expect(JSON.stringify(rig.broker.store.audit.exportAll())).not.toContain('/approve/');
      expect(rig.logLines.join('\n')).not.toContain('/approve/');
      expect(rig.logLines.join('\n')).not.toContain(URL_BASE);
      expect(notices(sender)).toHaveLength(1);
    });
  });

  describe('startup configuration', () => {
    const full = {
      BROKER_APPROVAL_URL_BASE: `${URL_BASE}/`,
      BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID: 'acct-from',
      BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID: 'acct-owner',
    };

    it('is off when unset or empty and parses a full set with the base normalised', () => {
      expect(buildBrokerOptionsFromEnv({}).approvalNotice).toBeUndefined();
      expect(
        buildBrokerOptionsFromEnv({
          BROKER_APPROVAL_URL_BASE: '',
          BROKER_APPROVAL_NOTICE_FROM_ACCOUNT_ID: ' ',
          BROKER_APPROVAL_NOTICE_TO_ACCOUNT_ID: '',
        }).approvalNotice,
      ).toBeUndefined();
      expect(buildBrokerOptionsFromEnv(full).approvalNotice).toEqual(FROM_OWNER);
    });

    it('refuses a partial set', () => {
      for (const missing of Object.keys(full)) {
        const partial = Object.fromEntries(Object.entries(full).filter(([key]) => key !== missing));
        expect(() => buildBrokerOptionsFromEnv(partial)).toThrow(/set together or not at all/);
      }
    });

    it('refuses a base that is not a plain https URL', () => {
      for (const bad of [
        'http://approve.example.test',
        'ftp://approve.example.test',
        'approve.example.test',
        'https://approve.example.test/?x=1',
        'https://approve.example.test/#frag',
        'https://user:pw@approve.example.test',
        'https://approve.example.test?',
      ]) {
        expect(() => buildBrokerOptionsFromEnv({ ...full, BROKER_APPROVAL_URL_BASE: bad }), bad).toThrow(
          /BROKER_APPROVAL_URL_BASE/,
        );
      }
    });
  });
});
