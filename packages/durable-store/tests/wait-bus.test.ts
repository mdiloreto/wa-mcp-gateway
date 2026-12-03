import { isGatewayError, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { decodeMessageCursor, openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

function createTestStore(options?: {
  readonly maxWaitersPerToken?: number;
  readonly maxGlobalWaiters?: number;
  readonly maxMessagesPerChat?: number;
}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-wait-'));
  tempDirs.push(dir);
  const store = openDurableStore({
    dbPath: path.join(dir, 'broker.db'),
    blobsDir: path.join(dir, 'blobs'),
    ...(options?.maxMessagesPerChat !== undefined
      ? { maxMessagesPerChat: options.maxMessagesPerChat }
      : {}),
    waitBus: {
      ...(options?.maxWaitersPerToken !== undefined
        ? { maxWaitersPerToken: options.maxWaitersPerToken }
        : {}),
      ...(options?.maxGlobalWaiters !== undefined
        ? { maxGlobalWaiters: options.maxGlobalWaiters }
        : {}),
    },
  });
  store.accounts.create({ id: 'acc_1', displayName: 'Primary' });
  store.accounts.create({ id: 'acc_2', displayName: 'Secondary' });
  return store;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Messages repository & reactive MessageWaitBus', () => {
  it('captures concurrent commit between waiter subscription and initial query without losing or duplicating events', async () => {
    const store = createTestStore();
    try {
      const m1 = store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_1',
        messageId: 'wa-msg-1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'first' }),
      });

      // Deterministic race test: commit wa-msg-2 strictly AFTER subscription and BEFORE initial DB query!
      const result = await store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        cursor: m1.record.cursor,
        timeoutMs: 5000,
        onBeforeInitialQuery: () => {
          // Verify waiter is ALREADY subscribed before initial query runs.
          expect(store.waitBus.getActiveWaiterCounts('tok_1')).toEqual({ global: 1, token: 1 });
          store.messages.append({
            accountId: 'acc_1',
            aliasId: 'als_1',
            messageId: 'wa-msg-2',
            direction: 'inbound',
            timestamp: '2026-06-01T00:00:01.000Z',
            fields: sanitizeUntrustedInboundFields({ text: 'race-window message' }),
          });
        },
      });

      expect(result.timedOut).toBe(false);
      expect(result.messages).toHaveLength(1);
      expect(result.messages[0]?.messageId).toBe('wa-msg-2');
      expect(result.cursor).toBe(result.messages[0]?.cursor);
      expect(store.waitBus.getActiveWaiterCounts('tok_1')).toEqual({ global: 0, token: 0 });
    } finally {
      store.close();
    }
  });

  it('wakes reactively on async commit, filters by aliasId, caps at 100 messages, and enforces cross-account cursor isolation', async () => {
    const store = createTestStore();
    try {
      const initialCursor = store.messages.getCurrentCursor('acc_1');

      // Cross-account cursor rejected.
      expect(() => decodeMessageCursor(initialCursor, 'acc_2')).toThrow();

      const waitPromise = store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        aliasId: 'als_target',
        cursor: initialCursor,
        timeoutMs: 5000,
      });

      expect(store.waitBus.getActiveWaiterCounts('tok_1')).toEqual({ global: 1, token: 1 });

      // Message on another alias should NOT wake als_target waiter.
      store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_other',
        messageId: 'other-1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'noise' }),
      });
      expect(store.waitBus.getActiveWaiterCounts('tok_1').global).toBe(1);

      // Message on target alias wakes immediately.
      store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_target',
        messageId: 'target-1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:01.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'hello' }),
        interactiveMenu: {
          kind: 'buttons',
          options: [{ optionId: 'btn_1', title: 'Approve' }],
        },
      });

      const woke = await waitPromise;
      expect(woke.timedOut).toBe(false);
      expect(woke.messages).toHaveLength(1);
      expect(woke.messages[0]?.messageId).toBe('target-1');
      expect(woke.messages[0]?.interactiveMenu?.options[0]?.optionId).toBe('btn_1');

      // Verify max 100 messages per wake cap even when > 100 exist past cursor.
      const beforeBurstCursor = store.messages.getCurrentCursor('acc_1');
      for (let i = 0; i < 120; i += 1) {
        store.messages.append({
          accountId: 'acc_1',
          aliasId: 'als_burst',
          messageId: `burst-${i}`,
          direction: 'inbound',
          timestamp: '2026-06-01T00:01:00.000Z',
          fields: sanitizeUntrustedInboundFields({ text: `m${i}` }),
        });
      }

      const capped = await store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        cursor: beforeBurstCursor,
        limit: 200, // exceeds 100, must be capped to 100
        timeoutMs: 5000,
      });
      expect(capped.messages).toHaveLength(100);
      expect(capped.messages[0]?.messageId).toBe('burst-0');
      expect(capped.messages[99]?.messageId).toBe('burst-99');

      // Next wait from returned cursor gets the remaining 20 messages cleanly.
      const rest = await store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        cursor: capped.cursor ?? undefined,
        timeoutMs: 5000,
      });
      expect(rest.messages).toHaveLength(20);
      expect(rest.messages[0]?.messageId).toBe('burst-100');
      expect(rest.messages[19]?.messageId).toBe('burst-119');
    } finally {
      store.close();
    }
  });

  it('releases waiter slot immediately on AbortSignal and enforces per-token and global waiter caps', async () => {
    const store = createTestStore({
      maxWaitersPerToken: 2,
      maxGlobalWaiters: 3,
    });

    try {
      const ac1 = new AbortController();
      const ac2 = new AbortController();
      const ac3 = new AbortController();

      const w1 = store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        timeoutMs: 10_000,
        signal: ac1.signal,
      });
      const w2 = store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        timeoutMs: 10_000,
        signal: ac2.signal,
      });
      expect(store.waitBus.getActiveWaiterCounts('tok_1')).toEqual({ global: 2, token: 2 });

      // 3rd waiter for tok_1 exceeds per-token cap (2) -> ERR_RATE_LIMITED.
      try {
        await store.waitBus.waitForMessages({
          tokenId: 'tok_1',
          accountId: 'acc_1',
          timeoutMs: 10_000,
        });
        expect.unreachable('Expected ERR_RATE_LIMITED for per-token cap');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_RATE_LIMITED').toBe(true);
      }

      // tok_2 takes global slot #3.
      const w3 = store.waitBus.waitForMessages({
        tokenId: 'tok_2',
        accountId: 'acc_1',
        timeoutMs: 10_000,
        signal: ac3.signal,
      });
      expect(store.waitBus.getActiveWaiterCounts('tok_2')).toEqual({ global: 3, token: 1 });

      // tok_3 exceeds global cap (3) -> ERR_RATE_LIMITED.
      try {
        await store.waitBus.waitForMessages({
          tokenId: 'tok_3',
          accountId: 'acc_1',
          timeoutMs: 10_000,
        });
        expect.unreachable('Expected ERR_RATE_LIMITED for global cap');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_RATE_LIMITED').toBe(true);
      }

      // Aborting ac1 immediately releases slot synchronously before awaiting rejection!
      ac1.abort();
      expect(store.waitBus.getActiveWaiterCounts('tok_1')).toEqual({ global: 2, token: 1 });
      await expect(w1).rejects.toThrow();

      ac2.abort();
      ac3.abort();
      expect(store.waitBus.getActiveWaiterCounts('tok_1')).toEqual({ global: 0, token: 0 });
      expect(store.waitBus.getActiveWaiterCounts('tok_2')).toEqual({ global: 0, token: 0 });
      await expect(w2).rejects.toThrow();
      await expect(w3).rejects.toThrow();
    } finally {
      store.close();
    }
  });

  it('bounds stored messages per chat while keeping account_seq strictly monotonic', () => {
    const store = createTestStore({ maxMessagesPerChat: 5 });
    try {
      let lastSeq = 0;
      for (let i = 1; i <= 10; i += 1) {
        const { record } = store.messages.append({
          accountId: 'acc_1',
          aliasId: 'als_bounded',
          messageId: `m-${i}`,
          direction: 'inbound',
          timestamp: '2026-06-01T00:00:00.000Z',
          fields: sanitizeUntrustedInboundFields({ text: `msg ${i}` }),
        });
        expect(record.seq).toBe(lastSeq + 1);
        lastSeq = record.seq;
      }

      const listed = store.messages.list({ accountId: 'acc_1', aliasId: 'als_bounded' });
      expect(listed.messages).toHaveLength(5);
      expect(listed.messages.map((m) => m.messageId)).toEqual([
        'm-6',
        'm-7',
        'm-8',
        'm-9',
        'm-10',
      ]);
      expect(store.messages.getLastSeq('acc_1')).toBe(10);
    } finally {
      store.close();
    }
  });
});
