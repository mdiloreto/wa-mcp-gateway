import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { WAMessage } from 'baileys';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_MEDIA_CACHE_TTL_MS,
  MEDIA_CACHE_FILENAME,
  MediaCacheStore,
  defaultAtomicFsOps,
  type AtomicFsOps,
} from '../src/index.js';

function makePdfMessage(
  id: string,
  mediaKey: Uint8Array,
  fileSha256: Uint8Array,
): WAMessage {
  return {
    key: {
      id,
      remoteJid: '15551234567@s.whatsapp.net',
      fromMe: false,
    },
    message: {
      documentMessage: {
        mimetype: 'application/pdf',
        fileName: `${id}.pdf`,
        mediaKey,
        fileSha256,
        fileLength: 1024,
      },
    },
  };
}

describe('MediaCacheStore', () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), 'wa-media-cache-test-'));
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

  it('persists and reloads WAMessage with binary mediaKey and fileSha256 losslessly', async () => {
    const dir = await makeTempDir();
    const fsyncedDirs: string[] = [];
    const fsOps: AtomicFsOps = {
      ...defaultAtomicFsOps,
      fsyncDir: async (dirPath) => {
        fsyncedDirs.push(dirPath);
        await defaultAtomicFsOps.fsyncDir(dirPath);
      },
    };

    const mediaKey = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]);
    const fileSha256 = new Uint8Array([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]);
    const msg = makePdfMessage('PDF-1', mediaKey, fileSha256);

    const store = await MediaCacheStore.open(dir, { fsOps });
    await store.upsert('15551234567@s.whatsapp.net::PDF-1', msg);
    await store.flush();

    expect(fsyncedDirs).toContain(dir);

    const reloaded = await MediaCacheStore.open(dir);
    const entries = reloaded.entries();
    expect(entries).toHaveLength(1);
    expect(entries[0]?.key).toBe('15551234567@s.whatsapp.net::PDF-1');

    const reloadedDoc = entries[0]?.message.message?.documentMessage;
    expect(reloadedDoc?.fileName).toBe('PDF-1.pdf');
    expect(reloadedDoc?.mimetype).toBe('application/pdf');
    expect(Buffer.isBuffer(reloadedDoc?.mediaKey)).toBe(true);
    expect(Buffer.from(reloadedDoc?.mediaKey ?? [])).toEqual(mediaKey);
    expect(Buffer.isBuffer(reloadedDoc?.fileSha256)).toBe(true);
    expect(Buffer.from(reloadedDoc?.fileSha256 ?? [])).toEqual(Buffer.from(fileSha256));
  });

  it('enforces maxEntries LRU eviction and refreshes recency on re-upsert', async () => {
    const dir = await makeTempDir();
    const store = await MediaCacheStore.open(dir, { maxEntries: 2 });

    const m1 = makePdfMessage('M1', Buffer.from([1]), Buffer.from([11]));
    const m2 = makePdfMessage('M2', Buffer.from([2]), Buffer.from([12]));
    const m1Updated = makePdfMessage('M1', Buffer.from([1, 9]), Buffer.from([11, 9]));
    const m3 = makePdfMessage('M3', Buffer.from([3]), Buffer.from([13]));

    await store.upsert('k1', m1);
    await store.upsert('k2', m2);
    // Re-upsert k1 so k2 becomes the oldest entry
    await store.upsert('k1', m1Updated);
    await store.upsert('k3', m3);

    expect(store.entries().map((e) => e.key)).toEqual(['k1', 'k3']);
    expect(Buffer.from(store.entries()[0]?.message.message?.documentMessage?.mediaKey ?? [])).toEqual(
      Buffer.from([1, 9]),
    );

    const reloaded = await MediaCacheStore.open(dir, { maxEntries: 2 });
    expect(reloaded.entries().map((e) => e.key)).toEqual(['k1', 'k3']);
  });

  it('prunes entries older than ttlMs on open and upsert', async () => {
    const dir = await makeTempDir();
    let clockMs = Date.parse('2026-01-01T00:00:00.000Z');
    const store = await MediaCacheStore.open(dir, {
      ttlMs: DEFAULT_MEDIA_CACHE_TTL_MS,
      now: () => clockMs,
    });

    await store.upsert('old-key', makePdfMessage('OLD', Buffer.from([1]), Buffer.from([2])));

    // Advance 20 days and add a newer entry
    clockMs += 20 * 24 * 60 * 60 * 1000;
    await store.upsert('new-key', makePdfMessage('NEW', Buffer.from([3]), Buffer.from([4])));

    // Advance another 11 days: old-key is 31 days old (> 30d), new-key is 11 days old
    clockMs += 11 * 24 * 60 * 60 * 1000;
    const reloaded = await MediaCacheStore.open(dir, {
      ttlMs: DEFAULT_MEDIA_CACHE_TTL_MS,
      now: () => clockMs,
    });
    expect(reloaded.entries().map((e) => e.key)).toEqual(['new-key']);
  });

  it('deletes entries on disk via delete() and removes the file via wipe()', async () => {
    const dir = await makeTempDir();
    const store = await MediaCacheStore.open(dir);

    await store.upsert('k1', makePdfMessage('M1', Buffer.from([1]), Buffer.from([11])));
    await store.upsert('k2', makePdfMessage('M2', Buffer.from([2]), Buffer.from([12])));

    await store.delete('k1');
    // Deleting a non-existent key is a safe no-op
    await store.delete('does-not-exist');

    const reloaded = await MediaCacheStore.open(dir);
    expect(reloaded.entries().map((e) => e.key)).toEqual(['k2']);

    await reloaded.wipe();
    expect(reloaded.entries()).toEqual([]);
    await expect(stat(join(dir, MEDIA_CACHE_FILENAME))).rejects.toThrow();

    // Wiping when already absent succeeds cleanly
    await reloaded.wipe();
  });

  it('recovers gracefully with empty cache and invokes onCorrupt when file is corrupt JSON or invalid structure', async () => {
    const dir = await makeTempDir();
    const filePath = join(dir, MEDIA_CACHE_FILENAME);
    await writeFile(filePath, '{not valid json', 'utf8');

    const onCorrupt = vi.fn();
    const store = await MediaCacheStore.open(dir, { onCorrupt });
    expect(store.entries()).toEqual([]);
    expect(onCorrupt).toHaveBeenCalledTimes(1);

    // Invalid schema structure (wrong version)
    await writeFile(filePath, JSON.stringify({ version: 99, entries: [] }), 'utf8');
    const onCorruptSchema = vi.fn();
    const store2 = await MediaCacheStore.open(dir, { onCorrupt: onCorruptSchema });
    expect(store2.entries()).toEqual([]);
    expect(onCorruptSchema).toHaveBeenCalledTimes(1);
  });
});
