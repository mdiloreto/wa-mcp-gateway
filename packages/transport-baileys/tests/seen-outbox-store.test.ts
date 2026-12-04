import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_SEEN_OUTBOX_TTL_MS,
  SEEN_OUTBOX_FILENAME,
  SeenOutboxStore,
  defaultAtomicFsOps,
  type AtomicFsOps,
} from '../src/index.js';

describe('SeenOutboxStore', () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), 'wa-seen-outbox-test-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir !== undefined) {
        await rm(dir, { recursive: true, force: true });
      }
    }
  });

  it('durably records outboxId and messageId with parent-dir fsync and rejects duplicates across restarts', async () => {
    const dir = await makeTempDir();
    const fsyncedDirs: string[] = [];
    const fsOps: AtomicFsOps = {
      ...defaultAtomicFsOps,
      fsyncDir: async (dirPath) => {
        fsyncedDirs.push(dirPath);
        await defaultAtomicFsOps.fsyncDir(dirPath);
      },
    };

    const store = await SeenOutboxStore.open(dir, { fsOps });
    expect(await store.query('out-1')).toEqual({ seen: false, tombstoned: false });

    const first = await store.recordPreDispatch('out-1', 'MSG-1');
    expect(first).toEqual({ recorded: true, duplicate: false });
    expect(fsyncedDirs).toContain(dir);

    // Duplicate outboxId rejected
    const dupOutbox = await store.recordPreDispatch('out-1', 'MSG-NEW');
    expect(dupOutbox).toEqual({ recorded: false, duplicate: true, duplicateField: 'outboxId' });

    // Duplicate messageId with different outboxId rejected
    const dupMessage = await store.recordPreDispatch('out-2', 'MSG-1');
    expect(dupMessage).toEqual({ recorded: false, duplicate: true, duplicateField: 'messageId' });

    // Reload from disk and confirm durability
    const reloaded = await SeenOutboxStore.open(dir);
    expect(await reloaded.query('out-1')).toEqual({ seen: true, tombstoned: false });
    expect(reloaded.isDuplicate('out-1', 'MSG-OTHER')).toBe('outboxId');
    expect(reloaded.isDuplicate('out-OTHER', 'MSG-1')).toBe('messageId');
  });

  it('tombstones unseen outboxIds and rejects subsequent dispatch', async () => {
    const dir = await makeTempDir();
    const store = await SeenOutboxStore.open(dir);

    expect(await store.query('out-unseen')).toEqual({ seen: false, tombstoned: false });
    expect(await store.tombstone('out-unseen', 'MSG-TOMB')).toEqual({ tombstoned: true });
    expect(await store.query('out-unseen')).toEqual({ seen: true, tombstoned: true });

    const retryByOutbox = await store.recordPreDispatch('out-unseen', 'MSG-FRESH');
    expect(retryByOutbox.duplicate).toBe(true);

    const retryByMessage = await store.recordPreDispatch('out-fresh', 'MSG-TOMB');
    expect(retryByMessage.duplicate).toBe(true);
  });

  it('garbage-collects entries older than 30 days and wipes cleanly', async () => {
    const dir = await makeTempDir();
    let clockMs = Date.parse('2026-01-01T00:00:00.000Z');
    const store = await SeenOutboxStore.open(dir, {
      ttlMs: DEFAULT_SEEN_OUTBOX_TTL_MS,
      now: () => clockMs,
    });

    await store.recordPreDispatch('old-outbox', 'MSG-OLD');

    // Advance 20 days and add a recent entry
    clockMs += 20 * 24 * 60 * 60 * 1000;
    await store.recordPreDispatch('new-outbox', 'MSG-NEW');

    // Advance another 11 days (old-outbox is 31 days old; new-outbox is 11 days old)
    clockMs += 11 * 24 * 60 * 60 * 1000;
    const removed = await store.gc();
    expect(removed).toBe(1);

    expect(await store.query('old-outbox')).toEqual({ seen: false, tombstoned: false });
    expect(await store.query('new-outbox')).toEqual({ seen: true, tombstoned: false });

    await store.wipe();
    expect(store.size()).toBe(0);
    await expect(stat(join(dir, SEEN_OUTBOX_FILENAME))).rejects.toThrow();
  });
});
