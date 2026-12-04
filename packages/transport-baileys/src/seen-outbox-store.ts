import { join } from 'node:path';
import type {
  TransportOutboxSeenResult,
  TransportTombstoneResult,
} from '@wa-mcp-gateway/core-contracts';
import { z } from 'zod';
import {
  atomicWriteFile,
  defaultAtomicFsOps,
  isEnoent,
  type AtomicFsOps,
} from './fs-atomic.js';

export const SEEN_OUTBOX_FILENAME = 'seen-outbox-ids.json';
export const DEFAULT_SEEN_OUTBOX_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

const SeenOutboxEntrySchema = z.strictObject({
  outboxId: z.string().min(1),
  messageId: z.string().min(1).optional(),
  tombstoned: z.boolean(),
  recordedAtMs: z.number().int().nonnegative(),
});

const SeenOutboxFileSchema = z.strictObject({
  version: z.literal(1),
  entries: z.array(SeenOutboxEntrySchema),
});

export type SeenOutboxEntry = z.infer<typeof SeenOutboxEntrySchema>;

export interface SeenOutboxStoreOptions {
  readonly fsOps?: AtomicFsOps;
  readonly ttlMs?: number;
  readonly now?: () => number;
}

export interface RecordPreDispatchResult {
  readonly recorded: boolean;
  readonly duplicate: boolean;
  readonly duplicateField?: 'outboxId' | 'messageId';
}

/**
 * Durable `fsync`'d deduplication store persisted on `auth-slot-k`.
 *
 * Tracks BOTH `outboxId` and `messageId` with 30-day TTL garbage collection.
 * Must be written and `fsync`'d BEFORE calling `relayMessage` so crash recovery
 * and duplicate dispatches can never double-send a WhatsApp message.
 */
export class SeenOutboxStore {
  public readonly authDir: string;
  public readonly filePath: string;
  private readonly fsOps: AtomicFsOps;
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly byOutboxId = new Map<string, SeenOutboxEntry>();
  private readonly byMessageId = new Map<string, string>();
  private writeQueue: Promise<void> = Promise.resolve();

  private constructor(
    authDir: string,
    fsOps: AtomicFsOps,
    ttlMs: number,
    now: () => number,
    initialEntries: readonly SeenOutboxEntry[],
  ) {
    this.authDir = authDir;
    this.filePath = join(authDir, SEEN_OUTBOX_FILENAME);
    this.fsOps = fsOps;
    this.ttlMs = ttlMs;
    this.now = now;

    for (const entry of initialEntries) {
      this.byOutboxId.set(entry.outboxId, entry);
      if (entry.messageId !== undefined) {
        this.byMessageId.set(entry.messageId, entry.outboxId);
      }
    }
  }

  public static async open(
    authDir: string,
    options: SeenOutboxStoreOptions = {},
  ): Promise<SeenOutboxStore> {
    const fsOps = options.fsOps ?? defaultAtomicFsOps;
    const ttlMs = options.ttlMs ?? DEFAULT_SEEN_OUTBOX_TTL_MS;
    const now = options.now ?? (() => Date.now());
    const filePath = join(authDir, SEEN_OUTBOX_FILENAME);

    let entries: SeenOutboxEntry[] = [];
    try {
      const raw = await fsOps.readFile(filePath, 'utf8');
      const parsed = SeenOutboxFileSchema.parse(JSON.parse(raw));
      entries = parsed.entries;
    } catch (error) {
      if (!isEnoent(error)) {
        throw error;
      }
    }

    const store = new SeenOutboxStore(authDir, fsOps, ttlMs, now, entries);
    await store.gc();
    return store;
  }

  public isDuplicate(outboxId: string, messageId?: string): 'outboxId' | 'messageId' | null {
    this.pruneExpiredInMemory(this.now());
    if (this.byOutboxId.has(outboxId)) {
      return 'outboxId';
    }
    if (messageId !== undefined && this.byMessageId.has(messageId)) {
      return 'messageId';
    }
    return null;
  }

  public recordPreDispatch(outboxId: string, messageId: string): Promise<RecordPreDispatchResult> {
    return this.enqueueWrite(async () => {
      const nowMs = this.now();
      this.pruneExpiredInMemory(nowMs);

      if (this.byOutboxId.has(outboxId)) {
        return { recorded: false, duplicate: true, duplicateField: 'outboxId' };
      }
      if (this.byMessageId.has(messageId)) {
        return { recorded: false, duplicate: true, duplicateField: 'messageId' };
      }

      const entry: SeenOutboxEntry = {
        outboxId,
        messageId,
        tombstoned: false,
        recordedAtMs: Math.trunc(nowMs),
      };
      this.byOutboxId.set(outboxId, entry);
      this.byMessageId.set(messageId, outboxId);

      try {
        await this.persistLocked();
      } catch (error) {
        this.byOutboxId.delete(outboxId);
        this.byMessageId.delete(messageId);
        throw error;
      }

      return { recorded: true, duplicate: false };
    });
  }

  public async query(outboxId: string): Promise<TransportOutboxSeenResult> {
    await this.writeQueue;
    this.pruneExpiredInMemory(this.now());
    const entry = this.byOutboxId.get(outboxId);
    if (entry === undefined) {
      return { seen: false, tombstoned: false };
    }
    return { seen: true, tombstoned: entry.tombstoned };
  }

  public tombstone(outboxId: string, messageId?: string): Promise<TransportTombstoneResult> {
    return this.enqueueWrite(async () => {
      const nowMs = this.now();
      this.pruneExpiredInMemory(nowMs);

      const existing = this.byOutboxId.get(outboxId);
      const effectiveMessageId = existing?.messageId ?? messageId;
      const updated: SeenOutboxEntry = {
        outboxId,
        ...(effectiveMessageId !== undefined ? { messageId: effectiveMessageId } : {}),
        tombstoned: true,
        recordedAtMs: existing?.recordedAtMs ?? Math.trunc(nowMs),
      };
      this.byOutboxId.set(outboxId, updated);
      if (effectiveMessageId !== undefined) {
        this.byMessageId.set(effectiveMessageId, outboxId);
      }

      await this.persistLocked();
      return { tombstoned: true };
    });
  }

  public gc(nowMs?: number): Promise<number> {
    return this.enqueueWrite(async () => {
      const removed = this.pruneExpiredInMemory(nowMs ?? this.now());
      if (removed > 0) {
        await this.persistLocked();
      }
      return removed;
    });
  }

  public wipe(): Promise<void> {
    return this.enqueueWrite(async () => {
      this.byOutboxId.clear();
      this.byMessageId.clear();
      await this.fsOps.rm(this.filePath, { force: true });
      await this.fsOps.fsyncDir(this.authDir);
    });
  }

  public size(): number {
    return this.byOutboxId.size;
  }

  private pruneExpiredInMemory(nowMs: number): number {
    const cutoff = nowMs - this.ttlMs;
    let removed = 0;
    for (const [outboxId, entry] of this.byOutboxId.entries()) {
      if (entry.recordedAtMs < cutoff) {
        this.byOutboxId.delete(outboxId);
        if (entry.messageId !== undefined && this.byMessageId.get(entry.messageId) === outboxId) {
          this.byMessageId.delete(entry.messageId);
        }
        removed += 1;
      }
    }
    return removed;
  }

  private async persistLocked(): Promise<void> {
    const payload = {
      version: 1 as const,
      entries: Array.from(this.byOutboxId.values()),
    };
    await atomicWriteFile(this.filePath, JSON.stringify(payload), this.fsOps);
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
