import type {
  TransportOutboxSeenResult,
  TransportSendResult,
} from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  waitUntil,
  type FakeSlotHandlers,
  type TestBrokerHarness,
} from './helpers.js';

const DELAY_MS = 40;
const SETTLE_MS = 400;

const DISCONNECTED: TransportSendResult = {
  outcome: 'failed_prewrite',
  errorCode: 'ERR_TRANSPORT_DISCONNECTED',
};
const UPLOAD_FAILED: TransportSendResult = {
  outcome: 'failed_prewrite',
  errorCode: 'ERR_MEDIA_UPLOAD_FAILED',
};
const WRITTEN: TransportSendResult = { outcome: 'written' };

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('Outbox retry of sends proven not to have been written', () => {
  const harnesses: TestBrokerHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()?.cleanup();
    }
  });

  interface Seeded {
    readonly accountId: string;
    readonly aliasId: string;
    readonly tokenId: string;
    readonly mandateId: string;
  }

  async function setup(delaysMs: readonly number[] = [DELAY_MS, DELAY_MS, DELAY_MS]) {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();
    // The daemon builds the core with the production delays; tests shorten them.
    (h.broker.core as unknown as { outboxRetryDelaysMs: readonly number[] }).outboxRetryDelaysMs =
      delaysMs;

    async function seed(
      accountId: string,
      slotId: string,
      jid: string,
      limits: {
        budgetTotal: number;
        rateLimit?: { count: number; periodSeconds: number };
      } = { budgetTotal: 5 },
    ): Promise<Seeded> {
      h.broker.core.ownerAddAccount({ id: accountId, slotId });
      const aliasParams = {
        accountId,
        alias: `alias-${accountId}`,
        jid,
        type: 'dm' as const,
        displayName: 'Contact',
        allowlisted: true,
      };
      const alias = h.broker.core.ownerAddAlias({
        ...aliasParams,
        stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
      });
      const polParams = {
        accountId,
        aliasId: null,
        profiles: ['mandate-scoped' as const],
        approvalDefault: 'required' as const,
        quotas: {},
      };
      h.broker.core.ownerSetPolicy({
        ...polParams,
        stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
      });
      const tokParams = {
        name: `agent-${accountId}`,
        accountIds: [accountId],
        scopes: ['send:text' as const, 'send:media' as const],
        expiresAt: null,
      };
      const tok = h.broker.core.ownerIssueToken({
        ...tokParams,
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
      });
      const mParams = {
        accountId,
        tokenIds: [tok.record.id],
        aliasIds: [alias.id],
        actions: ['send:text' as const, 'send:media' as const],
        ...limits,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        approvalMode: 'auto' as const,
      };
      const mandate = h.broker.core.ownerCreateMandate({
        ...mParams,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
      });
      return { accountId, aliasId: alias.id, tokenId: tok.record.id, mandateId: mandate.id };
    }

    function queueText(seeded: Seeded, key: string, approved = false): string {
      const row = h.broker.store.outbox.create({
        accountId: seeded.accountId,
        aliasId: seeded.aliasId,
        tokenId: seeded.tokenId,
        mandateId: seeded.mandateId,
        action: 'send:text',
        initialStatus: approved ? 'pending_approval' : 'queued',
        idempotencyKey: key,
        payload: { action: 'send:text', text: `hello ${key}` },
        ...(approved ? { approvalReason: 'default_policy' as const } : {}),
      });
      if (approved) {
        h.broker.store.outbox.approve(row.id);
      }
      return row.id;
    }

    function queueMedia(seeded: Seeded, bytes: Buffer): string {
      const staged = h.broker.store.mediaBlobs.stage({
        tokenId: seeded.tokenId,
        accountId: seeded.accountId,
        mimeType: 'image/png',
        fileName: 'chart.png',
        bytes,
        skipQuotaCheck: true,
      });
      const row = h.broker.store.outbox.create({
        accountId: seeded.accountId,
        aliasId: seeded.aliasId,
        tokenId: seeded.tokenId,
        mandateId: seeded.mandateId,
        action: 'send:media',
        initialStatus: 'pending_approval',
        idempotencyKey: 'media-1',
        payload: {
          action: 'send:media',
          mediaRef: staged.mediaRef,
          mediaSha256: staged.sha256,
          mimeType: 'image/png',
          fileName: 'chart.png',
        },
        approvalReason: 'default_policy',
      });
      h.broker.store.outbox.approve(row.id);
      return row.id;
    }

    const status = (id: string): string | undefined => h.broker.store.outbox.getById(id)?.status;
    const auditCount = (eventType: string): number =>
      h.broker.store.audit.list({ eventType, limit: 100 }).length;
    const budget = (seeded: Seeded): number | undefined =>
      h.broker.store.mandates.getById(seeded.mandateId)?.budgetRemaining;

    return { h, seed, queueText, queueMedia, status, auditCount, budget };
  }

  /** A slot whose text sends answer from a script; the last answer repeats. */
  function scriptedSlot(
    script: readonly (TransportSendResult | 'throw')[],
    extra: FakeSlotHandlers = {},
  ): FakeSlotHandlers {
    let calls = 0;
    const next = (): TransportSendResult => {
      const step = script[Math.min(calls, script.length - 1)];
      calls += 1;
      if (step === 'throw' || step === undefined) {
        throw new Error('rpc exploded');
      }
      return step;
    };
    return {
      onSendText: next,
      onSendMedia: next,
      onQueryOutboxSeen: () => ({ seen: false, tombstoned: false }),
      ...extra,
    };
  }

  const PEER = '15552223333@s.whatsapp.net';

  it('retries an owner-approved media send with the same ids and bytes', async () => {
    const t = await setup();
    const slot = await t.h.connectSlot('slot-1', scriptedSlot([UPLOAD_FAILED, WRITTEN]));
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueMedia(seeded, createValidPngBytes());
    const approvedAt = t.h.broker.store.outbox.getById(id)?.ownerApprovedAt;
    expect(approvedAt).toBeTruthy();

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(id) === 'dispatched', 3_000);

    expect(t.status(id)).toBe('dispatched');
    expect(slot.sentMedias).toHaveLength(2);
    const [first, second] = slot.sentMedias;
    expect(second?.metadata.outboxId).toBe(first?.metadata.outboxId);
    expect(second?.metadata.outboxId).toBe(id);
    expect(second?.metadata.messageId).toBe(first?.metadata.messageId);
    expect(second?.bytes.equals(first?.bytes ?? Buffer.alloc(0))).toBe(true);
    const row = t.h.broker.store.outbox.getById(id);
    expect(row?.ownerApprovedAt).toBe(approvedAt);
    expect(t.auditCount('outbox_retry_scheduled')).toBe(1);
    expect(t.budget(seeded)).toBe(4);
  });

  it('retries a text send after ERR_TRANSPORT_DISCONNECTED', async () => {
    const t = await setup();
    const slot = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED, WRITTEN]));
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1', true);

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(id) === 'dispatched', 3_000);

    expect(t.status(id)).toBe('dispatched');
    expect(slot.sentTexts).toHaveLength(2);
    expect(slot.sentTexts[1]?.outboxId).toBe(slot.sentTexts[0]?.outboxId);
    expect(slot.sentTexts[1]?.messageId).toBe(slot.sentTexts[0]?.messageId);
    expect(t.budget(seeded)).toBe(4);
  });

  it('retries when the mandate allows exactly this one send', async () => {
    const t = await setup();
    const slot = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED, WRITTEN]));
    const seeded = await t.seed('acct-1', 'slot-1', PEER, {
      budgetTotal: 1,
      rateLimit: { count: 1, periodSeconds: 3_600 },
    });
    const id = t.queueText(seeded, 'text-1', true);

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(id) === 'dispatched', 3_000);

    expect(t.status(id)).toBe('dispatched');
    expect(slot.sentTexts).toHaveLength(2);
    expect(t.budget(seeded)).toBe(0);
  });

  it('gives up after one attempt plus three retries and refunds the budget once', async () => {
    const t = await setup();
    const slot = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED]));
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(id) === 'failed_prewrite', 3_000);
    await sleep(SETTLE_MS);

    expect(slot.sentTexts).toHaveLength(4);
    const row = t.h.broker.store.outbox.getById(id);
    expect(row?.status).toBe('failed_prewrite');
    expect(row?.errorCode).toBe('ERR_TRANSPORT_DISCONNECTED');
    expect(t.auditCount('outbox_retry_scheduled')).toBe(3);
    expect(t.auditCount('outbox_failed_prewrite')).toBe(1);
    expect(t.budget(seeded)).toBe(5);
  });

  it.each([
    ['uncertain', { outcome: 'uncertain', errorCode: 'ERR_TRANSPORT_DISCONNECTED' }, 'uncertain'],
    ['a throwing RPC', 'throw', 'uncertain'],
    ['ERR_VALIDATION', { outcome: 'failed_prewrite', errorCode: 'ERR_VALIDATION' }, 'failed_prewrite'],
    [
      'ERR_OUTBOX_DUPLICATE',
      { outcome: 'failed_prewrite', errorCode: 'ERR_OUTBOX_DUPLICATE' },
      'failed_prewrite',
    ],
    [
      'ERR_MEDIA_TOO_LARGE',
      { outcome: 'failed_prewrite', errorCode: 'ERR_MEDIA_TOO_LARGE' },
      'failed_prewrite',
    ],
  ] as const)('does not retry %s', async (_name, answer, finalStatus) => {
    const t = await setup();
    const calls: string[] = [];
    const slot = await t.h.connectSlot(
      'slot-1',
      scriptedSlot([answer], {
        onQueryOutboxSeen: () => {
          calls.push('seen');
          return { seen: false, tombstoned: false };
        },
      }),
    );
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(id) === finalStatus, 3_000);
    await sleep(SETTLE_MS);

    expect(t.status(id)).toBe(finalStatus);
    expect(slot.sentTexts).toHaveLength(1);
    expect(calls).toEqual([]);
    expect(t.auditCount('outbox_retry_scheduled')).toBe(0);
  });

  it.each([
    ['answers seen', (): TransportOutboxSeenResult => ({ seen: true, tombstoned: false })],
    [
      'throws',
      (): TransportOutboxSeenResult => {
        throw new Error('query exploded');
      },
    ],
  ])('does not send again when the seen query %s', async (_name, onQueryOutboxSeen) => {
    const t = await setup();
    const slot = await t.h.connectSlot(
      'slot-1',
      scriptedSlot([DISCONNECTED, WRITTEN], { onQueryOutboxSeen }),
    );
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(id) === 'failed_prewrite', 3_000);
    await sleep(SETTLE_MS);

    expect(slot.sentTexts).toHaveLength(1);
    const row = t.h.broker.store.outbox.getById(id);
    expect(row?.status).toBe('failed_prewrite');
    expect(row?.errorCode).toBe('ERR_TRANSPORT_DISCONNECTED');
    expect(t.budget(seeded)).toBe(5);
  });

  it('spends an attempt while the slot is offline and sends once when it is back', async () => {
    const t = await setup([150, 500, DELAY_MS]);
    const handlers = scriptedSlot([DISCONNECTED, WRITTEN]);
    const first = await t.h.connectSlot('slot-1', handlers);
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => first.sentTexts.length === 1, 3_000);
    await first.close();
    await waitUntil(() => !t.h.broker.slotRpc.isSlotOnline('slot-1'), 3_000);

    // The first retry finds the slot offline and schedules the second.
    await waitUntil(() => t.auditCount('outbox_retry_scheduled') === 2, 3_000);
    expect(t.status(id)).toBe('claimed');
    const second = await t.h.connectSlot('slot-1', handlers);
    await waitUntil(() => t.status(id) === 'dispatched', 3_000);

    expect(first.sentTexts).toHaveLength(1);
    expect(second.sentTexts).toHaveLength(1);
    expect(second.sentTexts[0]?.messageId).toBe(first.sentTexts[0]?.messageId);
  });

  describe('authorization withdrawn while the retry waits', () => {
    it.each([
      ['token revoked', (t: Awaited<ReturnType<typeof setup>>, s: Seeded) => {
        t.h.broker.store.tokens.revoke(s.tokenId);
      }],
      ['mandate revoked', (t: Awaited<ReturnType<typeof setup>>, s: Seeded) => {
        t.h.broker.store.mandates.revoke(s.mandateId);
      }],
      ['alias blacklisted', (t: Awaited<ReturnType<typeof setup>>, s: Seeded) => {
        t.h.broker.core.ownerAddBlacklist({
          accountId: s.accountId,
          aliasId: s.aliasId,
          scope: 'write',
          stepUp: undefined,
        });
      }],
    ])('does not send when the %s', async (_name, withdraw) => {
      const t = await setup([300, DELAY_MS, DELAY_MS]);
      const slot = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED, WRITTEN]));
      const seeded = await t.seed('acct-1', 'slot-1', PEER);
      const id = t.queueText(seeded, 'text-1', true);

      t.h.broker.core.triggerOutboxDispatch();
      await waitUntil(() => slot.sentTexts.length === 1, 3_000);
      await waitUntil(() => t.auditCount('outbox_retry_scheduled') === 1, 3_000);
      withdraw(t, seeded);
      await waitUntil(() => t.status(id) === 'failed_prewrite', 3_000);
      await sleep(SETTLE_MS);

      expect(slot.sentTexts).toHaveLength(1);
      expect(t.status(id)).toBe('failed_prewrite');
    });
  });

  it('leaves the row to a receipt that arrives while it waits', async () => {
    const t = await setup([300, DELAY_MS, DELAY_MS]);
    const slot = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED, WRITTEN]));
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.auditCount('outbox_retry_scheduled') === 1, 3_000);
    const messageId = t.h.broker.store.outbox.getById(id)?.messageId;
    expect(messageId).toBeTruthy();
    t.h.broker.store.outbox.reconcileReceipt({
      accountId: 'acct-1',
      messageId: messageId ?? '',
      status: 'server_ack',
    });
    await sleep(600);

    expect(slot.sentTexts).toHaveLength(1);
    expect(t.status(id)).toBe('server_ack');
  });

  it('keeps dispatching other accounts while one send waits', async () => {
    const t = await setup([800, DELAY_MS, DELAY_MS]);
    const slot1 = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED, WRITTEN]));
    const slot2 = await t.h.connectSlot('slot-2', scriptedSlot([WRITTEN]));
    const one = await t.seed('acct-1', 'slot-1', PEER);
    const two = await t.seed('acct-2', 'slot-2', '15554445555@s.whatsapp.net');
    const waiting = t.queueText(one, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.auditCount('outbox_retry_scheduled') === 1, 3_000);
    const other = t.queueText(two, 'text-2');
    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.status(other) === 'dispatched', 3_000);

    expect(slot2.sentTexts).toHaveLength(1);
    expect(slot1.sentTexts).toHaveLength(1);
    expect(t.status(waiting)).toBe('claimed');
    await waitUntil(() => t.status(waiting) === 'dispatched', 3_000);
    expect(slot1.sentTexts).toHaveLength(2);
  });

  it('sends nothing after stop() and leaves the row to startup recovery', async () => {
    const t = await setup([200, DELAY_MS, DELAY_MS]);
    const slot = await t.h.connectSlot('slot-1', scriptedSlot([DISCONNECTED, WRITTEN]));
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.auditCount('outbox_retry_scheduled') === 1, 3_000);
    t.h.broker.core.stop();
    await sleep(500);

    expect(slot.sentTexts).toHaveLength(1);
    expect(t.status(id)).toBe('claimed');

    const report = await t.h.broker.core.recoverInFlightOutbox();
    expect(report.tombstonedToFailedPrewrite).toEqual([id]);
    expect(t.status(id)).toBe('failed_prewrite');
    expect(slot.sentTexts).toHaveLength(1);
  });

  it('never sends the same retry twice when dispatches overlap', async () => {
    const t = await setup([100, DELAY_MS, DELAY_MS]);
    const slot = await t.h.connectSlot(
      'slot-1',
      scriptedSlot([DISCONNECTED, WRITTEN], {
        onQueryOutboxSeen: async () => {
          await sleep(60);
          return { seen: false, tombstoned: false };
        },
      }),
    );
    const seeded = await t.seed('acct-1', 'slot-1', PEER);
    const id = t.queueText(seeded, 'text-1');

    t.h.broker.core.triggerOutboxDispatch();
    await waitUntil(() => t.auditCount('outbox_retry_scheduled') === 1, 3_000);
    await sleep(100);
    t.h.broker.core.triggerOutboxDispatch();
    t.h.broker.core.triggerOutboxDispatch();
    await Promise.all([
      t.h.broker.core.dispatchQueuedOutbox(),
      t.h.broker.core.dispatchQueuedOutbox(),
    ]);
    await waitUntil(() => t.status(id) === 'dispatched', 3_000);
    await sleep(SETTLE_MS);

    expect(slot.sentTexts).toHaveLength(2);
  });
});
