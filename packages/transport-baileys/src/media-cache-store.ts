import { join } from 'node:path';
import { BufferJSON, type WAMessage } from 'baileys';
import { z } from 'zod';
import {
  atomicRemoveFile,
  atomicWriteFile,
  defaultAtomicFsOps,
  isEnoent,
  type AtomicFsOps,
} from './fs-atomic.js';

export const MEDIA_CACHE_FILENAME = 'media-message-cache.json';
export const DEFAULT_MEDIA_CACHE_MAX_ENTRIES = 500;
export const DEFAULT_MEDIA_CACHE_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

const MediaCacheEntrySchema = z.strictObject({
  key: z.string().min(1),
  recordedAtMs: z.number().int().nonnegative(),
  message: z.custom<WAMessage>(
    (value): value is WAMessage =>
      typeof value === 'object' &&
      value !== null &&
      !Array.isArray(value) &&
      'key' in value &&
      typeof (value as { key?: unknown }).key === 'object' &&
      (value as { key?: unknown }).key !== null,
  ),
});

const MediaCacheFileSchema = z.strictObject({
  version: z.literal(1),
  entries: z.array(MediaCacheEntrySchema),
});

export type MediaCacheEntry = z.infer<typeof MediaCacheEntrySchema>;

export interface MediaCacheStoreOptions {
  readonly fsOps?: AtomicFsOps;
  readonly maxEntries?: number;
  readonly ttlMs?: number;
  readonly now?: () => number;
  readonly onCorrupt?: (error: unknown) => void;
}

/**
 * Durable LRU cache for inbound media `WAMessage` metadata persisted on `authDir`.
 *
 * Uses Baileys `BufferJSON` replacer/reviver so binary media fields (`mediaKey`,
 * `fileSha256`, `fileEncSha256`, etc.) round-trip losslessly across restarts.
 */
export class MediaCacheStore {
  public readonly authDir: string;
  public readonly filePath: string;
  private readonly fsOps: AtomicFsOps;
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly cache = new Map<string, MediaCacheEntry>();
  private writeQueue: Promise<void> = Promise.resolve();

  private constructor(
    authDir: string,
    fsOps: AtomicFsOps,
    maxEntries: number,
    ttlMs: number,
    now: () => number,
    initialEntries: readonly MediaCacheEntry[],
  ) {
    this.authDir = authDir;
    this.filePath = join(authDir, MEDIA_CACHE_FILENAME);
    this.fsOps = fsOps;
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.now = now;

    for (const entry of initialEntries) {
      if (this.cache.has(entry.key)) {
        this.cache.delete(entry.key);
      }
      this.cache.set(entry.key, entry);
    }
    this.pruneInMemory(this.now());
  }

  public static async open(
    authDir: string,
    options: MediaCacheStoreOptions = {},
  ): Promise<MediaCacheStore> {
    const fsOps = options.fsOps ?? defaultAtomicFsOps;
    const maxEntries = Math.max(0, Math.trunc(options.maxEntries ?? DEFAULT_MEDIA_CACHE_MAX_ENTRIES));
    const ttlMs = options.ttlMs ?? DEFAULT_MEDIA_CACHE_TTL_MS;
    const now = options.now ?? (() => Date.now());
    const filePath = join(authDir, MEDIA_CACHE_FILENAME);

    let raw: string | null = null;
    try {
      raw = await fsOps.readFile(filePath, 'utf8');
    } catch (error) {
      if (!isEnoent(error)) {
        throw error;
      }
    }

    let entries: MediaCacheEntry[] = [];
    if (raw !== null) {
      try {
        const parsed = MediaCacheFileSchema.parse(JSON.parse(raw, BufferJSON.reviver));
        entries = parsed.entries;
      } catch (error) {
        options.onCorrupt?.(error);
        entries = [];
      }
    }

    return new MediaCacheStore(authDir, fsOps, maxEntries, ttlMs, now, entries);
  }

  public entries(): readonly { readonly key: string; readonly message: WAMessage }[] {
    this.pruneInMemory(this.now());
    const result: { readonly key: string; readonly message: WAMessage }[] = [];
    for (const entry of this.cache.values()) {
      result.push({ key: entry.key, message: entry.message });
    }
    return result;
  }

  public upsert(key: string, message: WAMessage): Promise<void> {
    return this.enqueueWrite(async () => {
      const nowMs = this.now();
      if (this.cache.has(key)) {
        this.cache.delete(key);
      }
      this.cache.set(key, {
        key,
        recordedAtMs: Math.trunc(nowMs),
        message,
      });
      this.pruneInMemory(nowMs);
      await this.persistLocked();
    });
  }

  public delete(key: string): Promise<void> {
    return this.enqueueWrite(async () => {
      if (!this.cache.delete(key)) {
        return;
      }
      await this.persistLocked();
    });
  }

  public async flush(): Promise<void> {
    await this.writeQueue;
  }

  public wipe(): Promise<void> {
    return this.enqueueWrite(async () => {
      this.cache.clear();
      await atomicRemoveFile(this.filePath, this.fsOps);
    });
  }

  private pruneInMemory(nowMs: number): number {
    let removed = 0;
    for (const [key, entry] of this.cache.entries()) {
      if (nowMs - entry.recordedAtMs > this.ttlMs) {
        this.cache.delete(key);
        removed += 1;
      }
    }
    while (this.cache.size > this.maxEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.cache.delete(oldestKey);
      removed += 1;
    }
    return removed;
  }

  private async persistLocked(): Promise<void> {
    const payload = {
      version: 1 as const,
      entries: Array.from(this.cache.values()),
    };
    const serialized = JSON.stringify(payload, BufferJSON.replacer);
    await atomicWriteFile(this.filePath, serialized, this.fsOps);
  }

  private enqueueWrite<T>(work: () => Promise<T>): Promise<T> {
    const next = this.writeQueue.then(work);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
}
