import { isGatewayError } from '@wa-mcp-gateway/core-contracts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

function createTestStore() {
  const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-outbox-'));
  tempDirs.push(dir);
  const store = openDurableStore({
    dbPath: path.join(dir, 'broker.db'),
    blobsDir: path.join(dir, 'blobs'),
  });
  store.accounts.create({ id: 'acc_1', displayName: 'Work', slotId: 'slot-1' });
  const mandate = store.mandates.create({
    accountId: 'acc_1',
    tokenIds: ['tok_1'],
    aliasIds: ['als_1'],
    actions: ['send:text', 'send:media'],
    budgetTotal: 3,
    expiresAt: '2027-01-01T00:00:00.000Z',
    approvalMode: 'auto',
  });
  return { store, mandate };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Outbox 11-state lifecycle, atomic budget accounting, recovery, receipts, and RFC 8785 idempotency', () => {
  it('atomically decrements mandate budget on creation, generates random 128-bit Baileys messageId on claim, and refunds on reject/cancel/reeval/failed_prewrite', () => {
    const { store, mandate } = createTestStore();
    try {
      // 1. Create pending_approval -> budget drops 3 -> 2; owner reject refunds 2 -> 3.
      const item1 = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: 'k-1',
        payload: { action: 'send:text', text: 'hello 1' },
        approvalReason: 'default_policy',
      });
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      const rejected = store.outbox.reject(item1.id);
      expect(rejected.status).toBe('cancelled');
      expect(rejected.cancelReason).toBe('owner_rejected');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

      // 2. Approve-time policy re-evaluation failure cancels with policy_reeval and refunds.
      const item2 = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: 'k-2',
        payload: { action: 'send:text', text: 'hello 2' },
      });
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      const reevalCancelled = store.outbox.approve(item2.id, {
        reevaluate: () => ({ allowed: false, errorCode: 'ERR_MANDATE_REVOKED' }),
      });
      expect(reevalCancelled.status).toBe('cancelled');
      expect(reevalCancelled.cancelReason).toBe('policy_reeval');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

      // 3. Agent conditional cancel on queued succeeds & refunds; on claimed fails with ERR_OUTBOX_NOT_CANCELLABLE.
      const item3 = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'k-3',
        payload: { action: 'send:text', text: 'hello 3' },
      });
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      const agentCancelled = store.outbox.cancel(item3.id, { accountId: 'acc_1' });
      expect(agentCancelled.status).toBe('cancelled');
      expect(agentCancelled.cancelReason).toBe('agent_cancelled');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

      // 4. Claim persists random 128-bit Baileys-format messageId (3EB0 + 32 hex chars).
      const item4 = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'k-4',
        payload: { action: 'send:text', text: 'hello 4' },
      });
      expect(item4.messageId).toBeNull();
      const claimed = store.outbox.claim(item4.id);
      expect(claimed.status).toBe('claimed');
      expect(claimed.messageId).toMatch(/^3EB0[0-9A-F]{32}$/);

      // Conditional cancel on claimed row MUST fail with ERR_OUTBOX_NOT_CANCELLABLE.
      try {
        store.outbox.cancel(claimed.id, { accountId: 'acc_1' });
        expect.unreachable('Expected ERR_OUTBOX_NOT_CANCELLABLE');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_OUTBOX_NOT_CANCELLABLE').toBe(true);
      }
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      // 5. failed_prewrite dispatch outcome refunds mandate budget atomically.
      const prewriteFailed = store.outbox.recordDispatchOutcome(claimed.id, {
        outcome: 'failed_prewrite',
        errorCode: 'ERR_TRANSPORT_DISCONNECTED',
      });
      expect(prewriteFailed.status).toBe('failed_prewrite');
      expect(prewriteFailed.errorCode).toBe('ERR_TRANSPORT_DISCONNECTED');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

      // 6. Claim-time policy re-evaluation failure cancels and refunds.
      const item5 = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'k-5',
        payload: { action: 'send:text', text: 'hello 5' },
      });
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);
      const claimDenied = store.outbox.claim(item5.id, {
        reevaluate: () => ({ allowed: false, errorCode: 'ERR_UNAUTHORIZED' }),
      });
      expect(claimDenied.status).toBe('cancelled');
      expect(claimDenied.cancelReason).toBe('policy_reeval');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

      // 7. Exhausting budget throws ERR_MANDATE_BUDGET_EXCEEDED.
      for (let i = 0; i < 3; i += 1) {
        store.outbox.create({
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: mandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: `exhaust-${i}`,
          payload: { action: 'send:text', text: `msg ${i}` },
        });
      }
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(0);

      try {
        store.outbox.create({
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: mandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'exhaust-overflow',
          payload: { action: 'send:text', text: 'over budget' },
        });
        expect.unreachable('Expected ERR_MANDATE_BUDGET_EXCEEDED');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_MANDATE_BUDGET_EXCEEDED').toBe(true);
      }
    } finally {
      store.close();
    }
  });

  it('recovers in-flight rows using queryOutboxSeen/tombstoneOutbox without auto-retrying uncertain rows', async () => {
    const { store, mandate } = createTestStore();
    try {
      const unseen = store.outbox.claim(
        store.outbox.create({
          id: 'obx_unseen',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: mandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'rec-1',
          payload: { action: 'send:text', text: 'unseen' },
        }).id,
      );
      const seen = store.outbox.claim(
        store.outbox.create({
          id: 'obx_seen',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: mandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'rec-2',
          payload: { action: 'send:text', text: 'seen' },
        }).id,
      );
      const dispatched = store.outbox.recordDispatchOutcome(
        store.outbox.claim(
          store.outbox.create({
            id: 'obx_dispatched',
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_1',
            mandateId: mandate.id,
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'rec-3',
            payload: { action: 'send:text', text: 'dispatched' },
          }).id,
        ).id,
        { outcome: 'written' },
      );

      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(0);

      const tombstonedIds: string[] = [];
      const report = await store.outbox.recoverInFlight({
        queryOutboxSeen: (_accountId, outboxId) => {
          if (outboxId === unseen.id) {
            return Promise.resolve({ seen: false, tombstoned: false });
          }
          if (outboxId === seen.id) {
            return Promise.resolve({ seen: true, tombstoned: false });
          }
          return Promise.reject(new Error('slot offline'));
        },
        tombstoneOutbox: (_accountId, outboxId) => {
          tombstonedIds.push(outboxId);
          return Promise.resolve({ tombstoned: true });
        },
      });

      expect(tombstonedIds).toEqual([unseen.id]);
      expect(report.tombstonedToFailedPrewrite).toEqual([unseen.id]);
      expect([...report.transitionedToUncertain].sort()).toEqual([dispatched.id, seen.id]);

      expect(store.outbox.getById(unseen.id)?.status).toBe('failed_prewrite');
      expect(store.outbox.getById(seen.id)?.status).toBe('uncertain');
      expect(store.outbox.getById(dispatched.id)?.status).toBe('uncertain');
      // Only unseen row refunded budget (0 -> 1).
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(1);
    } finally {
      store.close();
    }
  });

  it('reconciles server receipts monotonically, handles ERROR NACKs, alerts on failed_prewrite misclassification, and supports owner resolve', () => {
    const { store, mandate } = createTestStore();
    try {
      // Case A: uncertain receives READ first, then out-of-order DELIVERY_ACK -> stays read.
      const itemA = store.outbox.recordDispatchOutcome(
        store.outbox.claim(
          store.outbox.create({
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_1',
            mandateId: mandate.id,
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'rcp-a',
            payload: { action: 'send:text', text: 'a' },
          }).id,
        ).id,
        { outcome: 'uncertain', errorCode: 'ERR_TRANSPORT_DISCONNECTED' },
      );

      const readRes = store.outbox.reconcileReceipt({
        accountId: 'acc_1',
        messageId: itemA.messageId ?? '',
        status: 'read',
      });
      expect(readRes.updated).toBe(true);
      expect(readRes.status).toBe('read');

      const lateDeliver = store.outbox.reconcileReceipt({
        accountId: 'acc_1',
        messageId: itemA.messageId ?? '',
        status: 'delivered',
      });
      expect(lateDeliver.matched).toBe(true);
      expect(lateDeliver.updated).toBe(false);
      expect(store.outbox.getById(itemA.id)?.status).toBe('read');

      // Case B: failed_prewrite receives SERVER_ACK -> reconciles to server_ack + high-severity audit alert + callback.
      const itemB = store.outbox.recordDispatchOutcome(
        store.outbox.claim(
          store.outbox.create({
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_1',
            mandateId: mandate.id,
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'rcp-b',
            payload: { action: 'send:text', text: 'b' },
          }).id,
        ).id,
        { outcome: 'failed_prewrite', errorCode: 'ERR_TRANSPORT_DISCONNECTED' },
      );

      const alertSpy = vi.fn();
      const misclassRes = store.outbox.reconcileReceipt({
        accountId: 'acc_1',
        messageId: itemB.messageId ?? '',
        status: 'server_ack',
        onMisclassification: alertSpy,
      });
      expect(misclassRes.updated).toBe(true);
      expect(misclassRes.status).toBe('server_ack');
      expect(misclassRes.misclassified).toBe(true);
      expect(alertSpy).toHaveBeenCalledTimes(1);

      const alerts = store.audit.list({ eventType: 'prewrite_misclassification' });
      expect(alerts).toHaveLength(1);
      expect(alerts[0]?.severity).toBe('high');
      expect(alerts[0]?.outboxId).toBe(itemB.id);

      // Case C: dispatched receives server ERROR -> failed.
      const itemC = store.outbox.recordDispatchOutcome(
        store.outbox.claim(
          store.outbox.create({
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_1',
            mandateId: mandate.id,
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'rcp-c',
            payload: { action: 'send:text', text: 'c' },
          }).id,
        ).id,
        { outcome: 'written' },
      );
      const errRes = store.outbox.reconcileReceipt({
        accountId: 'acc_1',
        messageId: itemC.messageId ?? '',
        status: 'failed',
        serverErrorCode: 406,
      });
      expect(errRes.updated).toBe(true);
      expect(store.outbox.getById(itemC.id)?.status).toBe('failed');

      // Case D: owner manually resolves uncertain row -> failed + audit event.
      const itemD = store.outbox.recordDispatchOutcome(
        store.outbox.claim(
          store.outbox.create({
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_1',
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'rcp-d',
            payload: { action: 'send:text', text: 'd' },
          }).id,
        ).id,
        { outcome: 'uncertain', errorCode: 'ERR_TRANSPORT_DISCONNECTED' },
      );
      const resolved = store.outbox.resolveUncertain(itemD.id, 'failed');
      expect(resolved.item.status).toBe('failed');
      expect(resolved.auditEvent.eventType).toBe('outbox_uncertain_resolved');
    } finally {
      store.close();
    }
  });

  it('enforces scoped (tokenId, toolName, idempotencyKey) RFC 8785 canonical JSON idempotency with 7-day TTL', () => {
    const { store, mandate } = createTestStore();
    try {
      const t0 = new Date('2026-06-01T00:00:00.000Z');
      const first = store.idempotency.execute({
        tokenId: 'tok_1',
        toolName: 'wa_send_text',
        idempotencyKey: 'idem-001',
        payload: { accountId: 'acc_1', aliasId: 'als_1', text: 'hello' },
        now: t0,
        create: () => {
          const item = store.outbox.create({
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_1',
            mandateId: mandate.id,
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'idem-001',
            payload: { action: 'send:text', text: 'hello' },
          });
          return { response: { outboxId: item.id, status: item.status }, outboxId: item.id };
        },
      });
      expect(first.replayed).toBe(false);
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      // Reordered JSON keys produce identical RFC 8785 canonical hash -> replays without duplicate!
      const replay = store.idempotency.execute({
        tokenId: 'tok_1',
        toolName: 'wa_send_text',
        idempotencyKey: 'idem-001',
        payload: { text: 'hello', aliasId: 'als_1', accountId: 'acc_1' },
        now: new Date(t0.getTime() + 60_000),
        create: () => {
          throw new Error('Must not execute create() on replay');
        },
      });
      expect(replay.replayed).toBe(true);
      expect(replay.response).toEqual(first.response);
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      // Different payload on same key fails with ERR_IDEMPOTENCY_CONFLICT.
      try {
        store.idempotency.execute({
          tokenId: 'tok_1',
          toolName: 'wa_send_text',
          idempotencyKey: 'idem-001',
          payload: { accountId: 'acc_1', aliasId: 'als_1', text: 'tampered' },
          now: new Date(t0.getTime() + 120_000),
          create: () => ({ response: {} }),
        });
        expect.unreachable('Expected ERR_IDEMPOTENCY_CONFLICT');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_IDEMPOTENCY_CONFLICT').toBe(true);
      }

      // Different tokenId with same key is isolated.
      const otherToken = store.idempotency.execute({
        tokenId: 'tok_other',
        toolName: 'wa_send_text',
        idempotencyKey: 'idem-001',
        payload: { accountId: 'acc_1', aliasId: 'als_1', text: 'different' },
        now: t0,
        create: () => ({ response: { outboxId: 'other' } }),
      });
      expect(otherToken.replayed).toBe(false);

      // After 7-day TTL expires, same key can be reused with a new payload.
      const after8Days = new Date(t0.getTime() + 8 * 24 * 60 * 60 * 1000);
      const fresh = store.idempotency.execute({
        tokenId: 'tok_1',
        toolName: 'wa_send_text',
        idempotencyKey: 'idem-001',
        payload: { accountId: 'acc_1', aliasId: 'als_1', text: 'after ttl' },
        now: after8Days,
        create: () => ({ response: { outboxId: 'new-after-ttl' } }),
      });
      expect(fresh.replayed).toBe(false);
      expect(fresh.response).toEqual({ outboxId: 'new-after-ttl' });
    } finally {
      store.close();
    }
  });
});
