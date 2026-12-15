import { isGatewayError, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  decodeMessageCursor,
  formatSameChatQuoteKey,
  openDurableStore,
} from '../src/index.js';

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
  it('keeps late history out of both wait paths and never displaces live rows on backfill', async () => {
    const store = createTestStore({ maxMessagesPerChat: 3 });
    try {
      const accountId = 'acc_1';
      const aliasId = 'als_1';
      const base = {
        accountId, aliasId, direction: 'inbound' as const,
        fields: sanitizeUntrustedInboundFields({ text: 'fixture' }),
      };
      const live = store.messages.append({
        ...base, messageId: 'live', timestamp: '2026-06-01T00:00:03.000Z',
      });
      const waitInput = { accountId, tokenId: 'tok', cursor: live.record.cursor, timeoutMs: 1000 };
      const waiting = store.waitBus.waitForMessages(waitInput);
      const prior = {
        ...base, messageId: 'prior', timestamp: '2026-06-01T00:00:02.000Z', history: true,
      };
      const older = {
        ...base, messageId: 'older', timestamp: '2026-06-01T00:00:01.000Z', history: true,
      };
      expect(store.messages.append(prior).record?.history).toBe(true);
      expect(store.messages.append(older).inserted).toBe(true);
      expect(store.messages.append(older).inserted).toBe(false);
      const replay = store.waitBus.waitForMessages(waitInput);
      expect(store.waitBus.getActiveWaiterCounts('tok').token).toBe(2);
      expect(store.messages.append({ ...older, messageId: 'over-cap' })).toEqual({
        inserted: false, record: null,
      });
      expect(store.messages.getLastSeq(accountId)).toBe(3);
      expect(store.messages.list({ accountId }).messages.map(m => m.messageId)).toEqual([
        'live', 'prior', 'older',
      ]);
      store.messages.append({
        ...base, messageId: 'new', timestamp: '2026-06-01T00:00:04.000Z',
      });
      for (const result of await Promise.all([waiting, replay])) {
        expect(result.messages.map(m => m.messageId)).toEqual(['new']);
        expect(result.cursorExpired).toBe(false);
      }
      expect(store.messages.getAliasPruneWatermark(accountId, aliasId)).toBe(0);
      expect(store.messages.getByMessageId(accountId, 'older')).toBeNull();
      expect(store.messages.getByMessageId(accountId, 'live')).not.toBeNull();
      expect(store.messages.list({ accountId, search: 'fixture' }).messages.map(m => m.messageId))
        .toEqual(['new', 'live', 'prior']);
    } finally {
      store.close();
    }
  });

  it('keeps authorized full history outside the rolling cap and respects downgrade and purge', async () => {
    const store = createTestStore({ maxMessagesPerChat: 2 });
    try {
      const accountId = 'acc_1';
      const aliasId = 'als_1';
      const base = {
        accountId, aliasId, direction: 'inbound' as const,
        fields: sanitizeUntrustedInboundFields({ text: 'live' }),
        timestamp: '2026-06-01T00:00:00.000Z',
        now: '2026-06-01T00:00:00.000Z',
      };
      const archive = {
        ...base, history: true, fullOnly: true, timestamp: '2001-01-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'archive' }),
      };
      expect(() => store.messages.append({ ...archive, messageId: 'unapproved' })).toThrow();
      store.accounts.update(accountId, { readMode: 'full' });
      const first = store.messages.append({ ...base, messageId: 'first' });
      for (let i = 0; i < 5; i++) {
        expect(store.messages.append({ ...archive, messageId: `old_${i}` }).inserted).toBe(true);
      }
      expect(store.messages.append({ ...archive, messageId: 'old_0' }).inserted).toBe(false);
      expect(store.messages.purgeOlderThan('2026-01-01T00:00:00.000Z', accountId)).toBe(0);
      expect(store.messages.getByMessageId(accountId, 'first')).not.toBeNull();
      expect(store.messages.append({ ...base, messageId: 'legacy', history: true }).inserted).toBe(true);
      expect(store.messages.append({ ...base, messageId: 'over', history: true }).inserted).toBe(false);
      const waiting = store.waitBus.waitForMessages({
        accountId, tokenId: 'tok', cursor: first.record.cursor, timeoutMs: 1000,
      });
      store.messages.append({ ...base, messageId: 'second' });
      const result = await waiting;
      expect(result.messages.map(m => m.messageId)).toEqual(['second']);
      expect(result.cursorExpired).toBe(false);
      expect(store.messages.getByMessageId(accountId, 'legacy')).toBeNull();
      expect(store.messages.list({ accountId, search: 'archive' }).messages).toHaveLength(5);

      store.accounts.update(accountId, { readMode: 'all_except_blacklist' });
      store.messages.append({ ...base, messageId: 'third' });
      expect(store.messages.getAliasPruneWatermark(accountId, aliasId)).toBe(first.record.seq);
      expect(store.messages.list({ accountId }).messages.map(m => m.messageId)).toEqual(['second', 'third']);
      expect(store.messages.getByMessageId(accountId, 'old_0')).toBeNull();
      expect(store.messages.list({ accountId, search: 'archive' }).messages).toEqual([]);

      store.accounts.update(accountId, { readMode: 'full' });
      expect(store.messages.list({ accountId, search: 'archive' }).messages).toHaveLength(5);
      expect(store.messages.purgeForBlacklist(accountId, { aliasIds: [aliasId] })).toBe(7);
      expect(store.database.db.prepare('SELECT count(*) AS n FROM message_search').get()?.n).toBe(0);
      expect(store.database.db.prepare('PRAGMA foreign_key_check').all()).toEqual([]);
    } finally {
      store.close();
    }
  });

  it('pages timestamp ties backwards with opaque, account-bound cursors and literal FTS', () => {
    const store = createTestStore();
    try {
      const accountId = 'acc_1';
      const base = {
        accountId, aliasId: 'als_1', direction: 'inbound' as const,
        fields: sanitizeUntrustedInboundFields({ text: 'café con leche' }),
        timestamp: '2026-06-01T00:00:03.000Z',
      };
      const live = store.messages.append({ ...base, messageId: 'first' });
      store.messages.append({
        ...base, messageId: 'second', fields: sanitizeUntrustedInboundFields({ caption: 'Cafe con' }),
      });
      store.messages.append({
        ...base, messageId: 'old', history: true, timestamp: '2026-06-01T00:00:01.000Z',
      });
      const opts = { accountId, search: 'cafe con', limit: 1 };
      const first = store.messages.list(opts);
      expect(first.messages.map(m => m.messageId)).toEqual(['second']);
      const cursor = first.nextCursor ?? '';
      const second = store.messages.list({ ...opts, cursor });
      expect(second.messages.map(m => m.messageId)).toEqual(['first']);
      const last = store.messages.list({ ...opts, cursor: second.nextCursor ?? '' });
      expect(last.messages.map(m => m.messageId)).toEqual(['old']);
      expect(last.nextCursor).toBeNull();
      expect(store.messages.list({ accountId, order: 'backward' }).messages)
        .toEqual([...first.messages, ...second.messages, ...last.messages]);
      expect(store.messages.list({ ...opts, search: 'cafe" OR "leche' }).messages).toEqual([]);
      expect(() => store.messages.list({ ...opts, cursor, accountId: 'acc_2' })).toThrow();
      expect(() => store.messages.list({ accountId, cursor })).toThrow();
      expect(() => store.messages.list({ ...opts, cursor: live.record.cursor })).toThrow();
      expect(() => store.messages.list({ ...opts, order: 'forward' })).toThrow();
      for (const search of [' ', '*', 'x'.repeat(257), 'bad\0term']) {
        expect(() => store.messages.list({ ...opts, search })).toThrow();
      }
    } finally {
      store.close();
    }
  });

  it('enforces alias, participant and account filters before paginating search results', () => {
    const store = createTestStore();
    try {
      const accountId = 'acc_1';
      const base = {
        accountId, aliasId: 'group', direction: 'inbound' as const,
        fields: sanitizeUntrustedInboundFields({ text: 'meeting' }),
        timestamp: '2026-06-01T00:00:00.000Z',
      };
      const jid = '15550001234@s.whatsapp.net';
      store.messages.append({ ...base, messageId: 'visible' });
      store.messages.append({ ...base, messageId: 'other-account', accountId: 'acc_2' });
      store.messages.append({ ...base, messageId: 'other-chat', aliasId: 'other' });
      store.messages.append({ ...base, messageId: 'blocked-chat', aliasId: 'blocked' });
      store.messages.append({ ...base, messageId: 'blocked-participant', participantAliasId: 'blocked' });
      store.messages.append({ ...base, messageId: 'blocked-jid', participantJid: jid });
      const options = {
        accountId, search: 'meeting', allowedAliasIds: ['group', 'blocked'],
        excludedAliasIds: ['blocked'], excludedParticipantJids: [jid], limit: 1,
      };
      const page = store.messages.list(options);
      expect(page.messages.map(m => m.messageId)).toEqual(['visible']);
      expect(page.nextCursor).toBeNull();
      expect(JSON.stringify(page)).not.toContain(jid);
      expect(store.messages.list({ ...options, allowedAliasIds: [] }).messages).toEqual([]);
      expect(store.messages.list({ ...options, aliasId: 'other' }).messages).toEqual([]);
      store.messages.purgeForBlacklist(accountId, { aliasIds: ['group'] });
      expect(store.messages.list(options).messages).toEqual([]);
      const indexed = store.database.db.prepare(
        "SELECT count(*) AS n FROM message_search WHERE message_search MATCH 'meeting'",
      ).get();
      expect(indexed?.n).toBe(3);
    } finally {
      store.close();
    }
  });

  it('hides full-only messages from media, history, quote and wait reads after downgrade', async () => {
    const store = createTestStore();
    try {
      const accountId = 'acc_1';
      const aliasId = 'auto_1';
      const cursor = store.messages.getCurrentCursor(accountId);
      const row = {
        accountId, aliasId, direction: 'outbound' as const, messageId: 'mine', fullOnly: true,
        fields: sanitizeUntrustedInboundFields({ text: 'meeting' }),
        timestamp: '2026-06-01T00:00:00.000Z',
        media: { hasMedia: true as const, mimeType: 'image/jpeg' },
      };
      expect(() => store.messages.append(row)).toThrow();
      store.accounts.update(accountId, { readMode: 'full' });
      store.messages.append(row);
      expect(store.messages.getByMessageId(accountId, row.messageId)?.media?.hasMedia).toBe(true);
      store.accounts.update(accountId, { readMode: 'all_except_blacklist' });
      expect(store.messages.getByMessageId(accountId, row.messageId)).toBeNull();
      expect(store.messages.getOldestForAlias(accountId, aliasId)).toBeNull();
      expect(store.messages.list({ accountId }).messages).toEqual([]);
      expect(store.messages.list({ accountId, search: 'meeting' }).messages).toEqual([]);
      expect(store.messages.verifySameChatQuotedMessageIds(accountId, [
        { aliasId, quotedMessageId: row.messageId },
      ]).size).toBe(0);
      const wait = await store.waitBus.waitForMessages({
        accountId, tokenId: 'tok', cursor, timeoutMs: 20,
      });
      expect(wait.timedOut).toBe(true);
      store.accounts.update(accountId, { readMode: 'full' });
      expect(store.messages.list({ accountId, search: 'meeting' }).messages).toHaveLength(1);
    } finally {
      store.close();
    }
  });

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
      expect(store.messages.getAliasPruneWatermark('acc_1', 'als_bounded')).toBe(5);
      expect(store.messages.getMinRetainedSeq('acc_1')).toBe(6);
    } finally {
      store.close();
    }
  });

  it('stores origin, participantAliasId, and quotedMessageId and supports multi-alias aliasIds + allowedAliasIds filtering', async () => {
    const store = createTestStore();
    try {
      const m1 = store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_1',
        messageId: 'orig-1',
        direction: 'inbound',
        participantAliasId: 'als_alice',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'from device' }),
      });
      expect(m1.record.origin).toBe('device');
      expect(m1.record.participantAliasId).toBe('als_alice');
      expect(m1.record.quotedMessageId).toBeUndefined();

      const m2 = store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_2',
        messageId: 'gw-reply-2',
        direction: 'outbound',
        origin: 'gateway',
        quotedMessageId: 'orig-1',
        timestamp: '2026-06-01T00:00:01.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'from gateway' }),
      });
      expect(m2.record.origin).toBe('gateway');
      expect(m2.record.quotedMessageId).toBe('orig-1');

      store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_3',
        messageId: 'other-3',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:02.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'third alias' }),
      });

      // Multi-alias aliasIds filter
      const multi = store.messages.list({
        accountId: 'acc_1',
        aliasIds: ['als_1', 'als_3'],
      });
      expect(multi.messages.map((m) => m.messageId)).toEqual(['orig-1', 'other-3']);
      expect(multi.cursorExpired).toBe(false);

      // Mutual exclusivity: specifying both aliasId and aliasIds throws ERR_VALIDATION
      expect(() =>
        store.messages.list({
          accountId: 'acc_1',
          aliasId: 'als_1',
          aliasIds: ['als_2'],
        }),
      ).toThrow();
      await expect(
        store.waitBus.waitForMessages({
          tokenId: 'tok_1',
          accountId: 'acc_1',
          aliasId: 'als_1',
          aliasIds: ['als_2'],
          timeoutMs: 1000,
        }),
      ).rejects.toSatisfy((err: unknown) => isGatewayError(err) && err.code === 'ERR_VALIDATION');

      // Fail-closed empty allowedAliasIds returns empty without leaking last_seq cursor
      const zeroRead = store.messages.list({
        accountId: 'acc_1',
        allowedAliasIds: [],
      });
      expect(zeroRead.messages).toEqual([]);
      expect(zeroRead.nextCursor).toBeNull();
      expect(zeroRead.cursorExpired).toBe(false);
    } finally {
      store.close();
    }
  });

  it('tracks per-alias watermarks across retention and TTL purge, isolates cross-alias cursors, and advances cursors on cursorExpired without hot-looping', async () => {
    const store = createTestStore({ maxMessagesPerChat: 2 });
    try {
      // Seed 1 message on als_2 at seq=1, then 4 messages on als_1 at seq=2..5 (pruning seq=2,3 on als_1!)
      const mAls2 = store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_2',
        messageId: 'als2-1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:01.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'quiet chat' }),
        now: '2026-06-01T00:00:01.000Z',
      });
      expect(mAls2.record.seq).toBe(1);

      const mAls1First = store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_1',
        messageId: 'als1-1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:02.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'm1' }),
        now: '2026-06-01T00:00:02.000Z',
      });
      for (let i = 2; i <= 4; i += 1) {
        store.messages.append({
          accountId: 'acc_1',
          aliasId: 'als_1',
          messageId: `als1-${i}`,
          direction: 'inbound',
          timestamp: `2026-06-01T00:00:0${i + 1}.000Z`,
          fields: sanitizeUntrustedInboundFields({ text: `m${i}` }),
          now: `2026-06-01T00:00:0${i + 1}.000Z`,
        });
      }

      // als_1 pruned seq=2,3 -> max_pruned_seq = 3; als_2 has 0 pruned messages.
      expect(store.messages.getAliasPruneWatermark('acc_1', 'als_1')).toBe(3);
      expect(store.messages.getAliasPruneWatermark('acc_1', 'als_2')).toBe(0);

      // Cross-alias isolation: als_2 waiter at seq=1 (< 3) MUST observe cursorExpired: false!
      const als2Wait = await store.waitBus.waitForMessages({
        tokenId: 'tok_2',
        accountId: 'acc_1',
        allowedAliasIds: ['als_2'],
        cursor: mAls2.record.cursor,
        timeoutMs: 40,
      });
      expect(als2Wait.timedOut).toBe(true);
      expect(als2Wait.cursorExpired).toBe(false);

      // als_1 waiter at seq=2 (< 3) MUST resolve immediately with cursorExpired: true and advanced cursor!
      const als1Expired = await store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        allowedAliasIds: ['als_1'],
        cursor: mAls1First.record.cursor,
        timeoutMs: 5000,
      });
      expect(als1Expired.timedOut).toBe(false);
      expect(als1Expired.cursorExpired).toBe(true);
      expect(als1Expired.messages.map((m) => m.messageId)).toEqual(['als1-3', 'als1-4']);
      expect(als1Expired.cursor).not.toBeNull();
      expect(decodeMessageCursor(als1Expired.cursor ?? '', 'acc_1')).toBe(5);

      // TTL purge deletes ALL remaining messages on als_1 (seq=4,5), advancing als_1 watermark to 5
      // while leaving 0 retained messages on als_1.
      const purged = store.messages.purgeOlderThan('2026-06-01T00:01:00.000Z', 'acc_1');
      expect(purged).toBe(3); // als2-1 (seq 1), als1-3 (seq 4), als1-4 (seq 5)
      expect(store.messages.getAliasPruneWatermark('acc_1', 'als_1')).toBe(5);
      expect(store.messages.getAliasPruneWatermark('acc_1', 'als_2')).toBe(1);
      expect(store.messages.getMinRetainedSeq('acc_1')).toBe(6);

      // Hot-loop regression: caller resuming at seq=2 on als_1 with 0 retained messages gets
      // cursorExpired: true AND cursor advanced to seq=5 (effectiveMaxPrunedSeq).
      const ttlExpired = await store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        aliasIds: ['als_1'],
        cursor: mAls1First.record.cursor,
        timeoutMs: 5000,
      });
      expect(ttlExpired.timedOut).toBe(false);
      expect(ttlExpired.cursorExpired).toBe(true);
      expect(ttlExpired.messages).toEqual([]);
      const advancedCursor = ttlExpired.cursor ?? '';
      expect(decodeMessageCursor(advancedCursor, 'acc_1')).toBe(5);

      // Next wait with returned cursor MUST NOT hot-loop — sees cursorExpired: false and parks until timeout!
      const secondWait = await store.waitBus.waitForMessages({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        aliasIds: ['als_1'],
        cursor: advancedCursor,
        timeoutMs: 40,
      });
      expect(secondWait.timedOut).toBe(true);
      expect(secondWait.cursorExpired).toBe(false);
    } finally {
      store.close();
    }
  });

  it('filters waitBus wakeups server-side by allowedAliasIds with zero spurious wakeups or SQLite queries for unrelated consumers', async () => {
    const store = createTestStore();
    try {
      const initialCursor = store.messages.getCurrentCursor('acc_1');
      const acB = new AbortController();

      const waitA = store.waitBus.waitForMessages({
        tokenId: 'tok_a',
        accountId: 'acc_1',
        allowedAliasIds: ['als_1'],
        cursor: initialCursor,
        timeoutMs: 5000,
      });
      const waitB = store.waitBus.waitForMessages({
        tokenId: 'tok_b',
        accountId: 'acc_1',
        allowedAliasIds: ['als_2'],
        cursor: initialCursor,
        timeoutMs: 5000,
        signal: acB.signal,
      });

      // Spy AFTER both initial queries finished so we count ONLY wakeup-triggered queries!
      const listSpy = vi.spyOn(store.messages, 'listAfterSeq');

      store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_1',
        messageId: 'msg-for-a',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'only for A' }),
      });

      const resA = await waitA;
      expect(resA.messages.map((m) => m.messageId)).toEqual(['msg-for-a']);
      // Strictly 1 wakeup query (Waiter A); Waiter B experienced ZERO spurious wakeups!
      expect(listSpy).toHaveBeenCalledTimes(1);
      expect(store.waitBus.getActiveWaiterCounts('tok_b')).toEqual({ global: 1, token: 1 });

      listSpy.mockRestore();
      acB.abort();
      await expect(waitB).rejects.toThrow();
    } finally {
      store.close();
    }
  });

  it('verifies same-chat quotedMessageIds in a batched query across messages and outbox while rejecting cross-alias and cross-account quotes', () => {
    const store = createTestStore();
    try {
      store.messages.append({
        accountId: 'acc_1',
        aliasId: 'als_1',
        messageId: 'MSG_IN_ALS1',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'hello' }),
      });
      store.messages.append({
        accountId: 'acc_2',
        aliasId: 'als_1',
        messageId: 'MSG_IN_ACC2',
        direction: 'inbound',
        timestamp: '2026-06-01T00:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'other account' }),
      });

      // Outbox message sent on (acc_1, als_2)
      const claimed = store.outbox.claim(
        store.outbox.create({
          accountId: 'acc_1',
          aliasId: 'als_2',
          tokenId: 'tok_1',
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'q-outbox-1',
          payload: { action: 'send:text', text: 'sent via outbox' },
        }).id,
        { messageIdGenerator: () => 'OUTBOX_MSG_ALS2' },
      );
      expect(claimed.messageId).toBe('OUTBOX_MSG_ALS2');

      const verified = store.messages.verifySameChatQuotedMessageIds('acc_1', [
        { aliasId: 'als_1', quotedMessageId: 'MSG_IN_ALS1' }, // valid: messages match
        { aliasId: 'als_2', quotedMessageId: 'OUTBOX_MSG_ALS2' }, // valid: outbox match
        { aliasId: 'als_2', quotedMessageId: 'MSG_IN_ALS1' }, // INVALID: cross-alias
        { aliasId: 'als_1', quotedMessageId: 'OUTBOX_MSG_ALS2' }, // INVALID: cross-alias
        { aliasId: 'als_1', quotedMessageId: 'MSG_IN_ACC2' }, // INVALID: cross-account
        { aliasId: 'als_1', quotedMessageId: 'NONEXISTENT_ID' }, // INVALID: missing
      ]);

      expect(verified.has(formatSameChatQuoteKey('als_1', 'MSG_IN_ALS1'))).toBe(true);
      expect(verified.has(formatSameChatQuoteKey('als_2', 'OUTBOX_MSG_ALS2'))).toBe(true);
      expect(verified.has(formatSameChatQuoteKey('als_2', 'MSG_IN_ALS1'))).toBe(false);
      expect(verified.has(formatSameChatQuoteKey('als_1', 'OUTBOX_MSG_ALS2'))).toBe(false);
      expect(verified.has(formatSameChatQuoteKey('als_1', 'MSG_IN_ACC2'))).toBe(false);
      expect(verified.has(formatSameChatQuoteKey('als_1', 'NONEXISTENT_ID'))).toBe(false);
      expect(verified.size).toBe(2);
    } finally {
      store.close();
    }
  });
});
