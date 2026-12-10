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
  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
  const mandate = store.mandates.create({
    accountId: 'acc_1',
    tokenIds: ['tok_1'],
    aliasIds: ['als_1'],
    actions: ['send:text', 'send:media'],
    budgetTotal: 3,
    expiresAt,
    approvalMode: 'auto',
    now: nowIso,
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

  it('enforces principal-scoped (principalId, accountId, aliasId, toolName, idempotencyKey) RFC 8785 idempotency with token-rotation replay and cross-principal isolation', () => {
    const { store, mandate } = createTestStore();
    try {
      const t0 = new Date();
      const first = store.idempotency.execute({
        principalId: 'prn_agent_a',
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_a1',
        toolName: 'wa_send_text',
        idempotencyKey: 'idem-001',
        payload: { accountId: 'acc_1', aliasId: 'als_1', text: 'hello' },
        now: t0,
        create: () => {
          const item = store.outbox.create({
            accountId: 'acc_1',
            aliasId: 'als_1',
            tokenId: 'tok_a1',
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
      expect(first.record.principalId).toBe('prn_agent_a');
      expect(first.record.tokenId).toBe('tok_a1');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      // Reordered JSON keys + rotated replacement token sharing principalId -> replays cleanly!
      const replay = store.idempotency.execute({
        principalId: 'prn_agent_a',
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_a2_rotated',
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
      expect(replay.record.tokenId).toBe('tok_a1');
      expect(store.mandates.getById(mandate.id)?.budgetRemaining).toBe(2);

      // Same principal with modified payload fails with ERR_IDEMPOTENCY_CONFLICT.
      try {
        store.idempotency.execute({
          principalId: 'prn_agent_a',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_a2_rotated',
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

      // Distinct principal using SAME (accountId, aliasId, toolName, idempotencyKey) is a clean cache MISS
      // (zero silent send loss and zero ERR_IDEMPOTENCY_CONFLICT probing oracle!).
      const otherPrincipal = store.idempotency.execute({
        principalId: 'prn_agent_b',
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_b1',
        toolName: 'wa_send_text',
        idempotencyKey: 'idem-001',
        payload: { accountId: 'acc_1', aliasId: 'als_1', text: 'different agent message' },
        now: t0,
        create: () => ({ response: { outboxId: 'other-principal-outbox' } }),
      });
      expect(otherPrincipal.replayed).toBe(false);
      expect(otherPrincipal.response).toEqual({ outboxId: 'other-principal-outbox' });

      // Non-alias tool uses sentinel aliasId = '' cleanly; send tool rejects empty aliasId.
      const nonAlias = store.idempotency.execute({
        principalId: 'prn_agent_a',
        accountId: 'acc_1',
        tokenId: 'tok_a1',
        toolName: 'wa_media_stage',
        idempotencyKey: 'stage-1',
        payload: { sha256: 'abc' },
        now: t0,
        create: () => ({ response: { mediaRef: 'mref_1' } }),
      });
      expect(nonAlias.record.aliasId).toBe('');

      try {
        store.idempotency.check({
          principalId: 'prn_agent_a',
          accountId: 'acc_1',
          aliasId: '',
          toolName: 'wa_send_text',
          idempotencyKey: 'missing-alias',
          payload: { text: 'hi' },
        });
        expect.unreachable('Expected ERR_VALIDATION for send tool without aliasId');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // After 7-day TTL expires, same key can be reused with a new payload.
      const after8Days = new Date(t0.getTime() + 8 * 24 * 60 * 60 * 1000);
      const fresh = store.idempotency.execute({
        principalId: 'prn_agent_a',
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_a1',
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

  it('enforces create/renew-only 90-day mandate expiry cap (grandfathering V1 mandates), bounded rateLimit, and clearRateLimit on renew', () => {
    const { store } = createTestStore();
    try {
      const t0 = '2026-06-01T00:00:00.000Z';
      const plus90d = new Date(Date.parse(t0) + 90 * 86_400_000).toISOString();
      const plus91d = new Date(Date.parse(t0) + 91 * 86_400_000).toISOString();
      const plus180d = new Date(Date.parse(t0) + 180 * 86_400_000).toISOString();

      // Creating > 90 days fails with ERR_VALIDATION.
      try {
        store.mandates.create({
          accountId: 'acc_1',
          tokenIds: ['tok_1'],
          aliasIds: ['als_1'],
          actions: ['send:text'],
          budgetTotal: 10,
          expiresAt: plus91d,
          now: t0,
        });
        expect.unreachable('Expected ERR_VALIDATION for > 90d expiry');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // Invalid rateLimit bounds fail with ERR_VALIDATION.
      for (const badRate of [
        { count: 0, periodSeconds: 60 },
        { count: 10_001, periodSeconds: 60 },
        { count: 5, periodSeconds: 59 },
        { count: 5, periodSeconds: 7_776_001 },
      ]) {
        try {
          store.mandates.create({
            accountId: 'acc_1',
            tokenIds: ['tok_1'],
            aliasIds: ['als_1'],
            actions: ['send:text'],
            budgetTotal: 10,
            expiresAt: plus90d,
            rateLimit: badRate,
            now: t0,
          });
          expect.unreachable(`Expected ERR_VALIDATION for rateLimit ${JSON.stringify(badRate)}`);
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
        }
      }

      // Exactly 90 days + valid rateLimit succeeds.
      const m1 = store.mandates.create({
        accountId: 'acc_1',
        tokenIds: ['tok_1'],
        aliasIds: ['als_1'],
        actions: ['send:text'],
        budgetTotal: 10,
        expiresAt: plus90d,
        rateLimit: { count: 2, periodSeconds: 3600 },
        now: t0,
      });
      expect(m1.rateLimit).toEqual({ count: 2, periodSeconds: 3600 });

      // Renew > 90 days fails with ERR_VALIDATION.
      try {
        store.mandates.renew({
          previousMandateId: m1.id,
          expiresAt: plus91d,
          now: t0,
        });
        expect.unreachable('Expected ERR_VALIDATION on renew > 90d');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // Renew omitting rateLimit preserves previous rateLimit.
      const m2 = store.mandates.renew({
        previousMandateId: m1.id,
        expiresAt: plus90d,
        now: t0,
      });
      expect(m2.rateLimit).toEqual({ count: 2, periodSeconds: 3600 });

      // Renew with BOTH rateLimit and clearRateLimit: true fails with ERR_VALIDATION.
      try {
        store.mandates.renew({
          previousMandateId: m2.id,
          expiresAt: plus90d,
          rateLimit: { count: 5, periodSeconds: 300 },
          clearRateLimit: true,
          now: t0,
        });
        expect.unreachable('Expected ERR_VALIDATION for rateLimit + clearRateLimit');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // Renew with clearRateLimit: true clears rateLimit to null.
      const m3 = store.mandates.renew({
        previousMandateId: m2.id,
        expiresAt: plus90d,
        clearRateLimit: true,
        now: t0,
      });
      expect(m3.rateLimit).toBeNull();

      // Grandfathered V1 mandate with 180-day expiry continues to work on read & outbox creation!
      store.database.db
        .prepare(
          `INSERT INTO mandates (
            id, version, previous_mandate_id, account_id, token_ids_json, alias_ids_json,
            actions_json, budget_total, budget_remaining, expires_at, revoked_at, approval_mode, created_at
          ) VALUES ('mnd_grandfathered', 1, NULL, 'acc_1', '["tok_1"]', '["als_1"]', '["send:text"]', 5, 5, ?, NULL, 'auto', ?)`,
        )
        .run(plus180d, t0);
      const grandfathered = store.mandates.getById('mnd_grandfathered');
      expect(grandfathered?.expiresAt).toBe(plus180d);
      const obx = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        mandateId: 'mnd_grandfathered',
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'gf-1',
        payload: { action: 'send:text', text: 'grandfathered works' },
        now: t0,
      });
      expect(obx.mandateId).toBe('mnd_grandfathered');
      expect(store.mandates.getById('mnd_grandfathered')?.budgetRemaining).toBe(4);
    } finally {
      store.close();
    }
  });

  it('enforces approval-burst-safe rolling rate limits, skips rate-limited rows at claim without cancelling, preserves message_id via COALESCE, and provides cross-account origin lookup', () => {
    const { store } = createTestStore();
    try {
      store.accounts.update('acc_1', {
        pnJid: '15550000001@s.whatsapp.net',
        lidJid: '100000001@lid',
      });
      store.accounts.create({
        id: 'acc_2',
        displayName: 'Second',
        pnJid: '15550000002@s.whatsapp.net',
        lidJid: '100000002@lid',
      });

      const baseMs = Date.parse('2026-06-01T00:00:00.000Z');
      const atHour = (h: number, extraSec = 0) =>
        new Date(baseMs + h * 3_600_000 + extraSec * 1000).toISOString();

      const rateMandate = store.mandates.create({
        id: 'mnd_burst',
        accountId: 'acc_1',
        tokenIds: ['tok_1'],
        aliasIds: ['als_1'],
        actions: ['send:text'],
        budgetTotal: 10,
        expiresAt: new Date(baseMs + 30 * 86_400_000).toISOString(),
        approvalMode: 'required',
        rateLimit: { count: 2, periodSeconds: 3600 },
        now: atHour(0),
      });

      // Create 5 older pending_approval rows spaced across earlier hours (2 at 0h, 2 at 2h, 1 at 4h).
      const rows = [
        store.outbox.create({
          id: 'obx_b1',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: rateMandate.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'b-1',
          payload: { action: 'send:text', text: 'b1' },
          now: atHour(0, 1),
        }),
        store.outbox.create({
          id: 'obx_b2',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: rateMandate.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'b-2',
          payload: { action: 'send:text', text: 'b2' },
          now: atHour(0, 2),
        }),
        store.outbox.create({
          id: 'obx_b3',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: rateMandate.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'b-3',
          payload: { action: 'send:text', text: 'b3' },
          now: atHour(2, 1),
        }),
        store.outbox.create({
          id: 'obx_b4',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: rateMandate.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'b-4',
          payload: { action: 'send:text', text: 'b4' },
          now: atHour(2, 2),
        }),
        store.outbox.create({
          id: 'obx_b5',
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: rateMandate.id,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: 'b-5',
          payload: { action: 'send:text', text: 'b5' },
          now: atHour(4, 1),
        }),
      ];

      // Synchronous creation cap check: a 3rd create inside hour 0 fails with ERR_RATE_LIMITED without debiting budget!
      const budgetBefore = store.mandates.getById(rateMandate.id)?.budgetRemaining;
      expect(budgetBefore).toBeDefined();
      try {
        store.outbox.create({
          accountId: 'acc_1',
          aliasId: 'als_1',
          tokenId: 'tok_1',
          mandateId: rateMandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'b-sync-limit',
          payload: { action: 'send:text', text: 'over sync rate' },
          now: atHour(0, 10),
        });
        expect.unreachable('Expected ERR_RATE_LIMITED on synchronous create');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_RATE_LIMITED').toBe(true);
      }
      expect(store.mandates.getById(rateMandate.id)?.budgetRemaining).toBe(budgetBefore);

      // Owner approves ALL 5 simultaneously at hour 10!
      for (const r of rows) {
        store.outbox.approve(r.id, { now: atHour(10) });
      }

      // Also enqueue an unrelated row on acc_2 so we verify claimNext doesn't head-of-line block!
      const otherRow = store.outbox.create({
        id: 'obx_other_mandate',
        accountId: 'acc_2',
        aliasId: 'als_2',
        tokenId: 'tok_2',
        action: 'send:text',
        initialStatus: 'queued',
        idempotencyKey: 'other-1',
        payload: { action: 'send:text', text: 'unrelated' },
        now: atHour(10, 5),
      });

      // Claim 1 & 2 succeed at hour 10 and record claimedAt = atHour(10).
      const c1 = store.outbox.claimNext({ now: atHour(10, 10) });
      expect(c1.claimed?.id).toBe('obx_b1');
      expect(c1.claimed?.claimedAt).toBe(atHour(10, 10));

      const c2 = store.outbox.claimNext({ now: atHour(10, 11) });
      expect(c2.claimed?.id).toBe('obx_b2');
      expect(c2.claimed?.claimedAt).toBe(atHour(10, 11));

      // Claim 3 MUST skip obx_b3, obx_b4, obx_b5 (leaving them 'queued', NEVER cancelled) and claim obx_other_mandate!
      const c3 = store.outbox.claimNext({ now: atHour(10, 12) });
      expect(c3.skippedRateLimitedIds).toEqual(['obx_b3', 'obx_b4', 'obx_b5']);
      expect(c3.cancelled).toEqual([]);
      expect(c3.claimed?.id).toBe(otherRow.id);

      // Verify remaining 3 rows are STILL 'queued' (never cancelled, budget untouched).
      for (const id of ['obx_b3', 'obx_b4', 'obx_b5']) {
        expect(store.outbox.getById(id)?.status).toBe('queued');
      }
      expect(store.mandates.getById(rateMandate.id)?.budgetRemaining).toBe(5);

      // Once rolling window opens at hour 11 + 12s, obx_b3 claims cleanly!
      const c4 = store.outbox.claimNext({ now: atHour(11, 12) });
      expect(c4.claimed?.id).toBe('obx_b3');
      expect(c4.claimed?.claimedAt).toBe(atHour(11, 12));

      // Verify COALESCE(message_id, ?) preserves an existing message_id on claim!
      store.database.db
        .prepare("UPDATE outbox SET message_id = '3EB0PRESERVED00000000000000000099' WHERE id = 'obx_b4'")
        .run();
      const preserved = store.outbox.claim('obx_b4', {
        now: atHour(11, 15),
        messageIdGenerator: () => '3EB0OVERWRITE00000000000000000000',
      });
      expect(preserved.status).toBe('claimed');
      expect(preserved.messageId).toBe('3EB0PRESERVED00000000000000000099');

      // Cross-account anti-forgery origin lookup: finds claimed/dispatched/etc. with sending account PN/LID,
      // and returns null for failed_prewrite / failed / queued / unknown.
      const c1MessageId = c1.claimed?.messageId ?? '';
      expect(c1MessageId.length).toBeGreaterThan(0);
      const candidate = store.outbox.findGatewayOriginCandidate(c1MessageId);
      expect(candidate).toEqual({
        outboxId: 'obx_b1',
        accountId: 'acc_1',
        status: 'claimed',
        selfPnJid: '15550000001@s.whatsapp.net',
        selfLidJid: '100000001@lid',
      });

      // Transition obx_b2 to failed_prewrite -> MUST return null from findGatewayOriginCandidate!
      store.outbox.recordDispatchOutcome('obx_b2', {
        outcome: 'failed_prewrite',
        errorCode: 'ERR_TRANSPORT_DISCONNECTED',
      });
      const c2MessageId = c2.claimed?.messageId ?? '';
      expect(c2MessageId.length).toBeGreaterThan(0);
      expect(store.outbox.findGatewayOriginCandidate(c2MessageId)).toBeNull();
    } finally {
      store.close();
    }
  });
});
