import path from 'node:path';
import {
  DurableSqliteDatabase,
  type BackupResult,
  type DurableDatabaseOptions,
  type SqlitePragmaStatus,
} from './database.js';
import { AccountsRepository } from './repositories/accounts.js';
import { AliasesRepository } from './repositories/aliases.js';
import { AuditRepository } from './repositories/audit.js';
import { IdempotencyRepository } from './repositories/idempotency.js';
import { MandatesRepository } from './repositories/mandates.js';
import { MediaBlobStore } from './repositories/media-blobs.js';
import { MessagesRepository } from './repositories/messages.js';
import { OutboxRepository } from './repositories/outbox.js';
import { PoliciesRepository } from './repositories/policies.js';
import { StepUpRepository } from './repositories/stepup.js';
import { TokensRepository } from './repositories/tokens.js';
import type { MediaQuotaConfig, OrphanSweepResult } from './types.js';
import { MessageWaitBus, type MessageWaitBusOptions } from './wait-bus.js';

export interface DurableStoreOptions extends DurableDatabaseOptions {
  /**
   * Separate directory/volume for content-addressed media blobs (isolated from SQLite data dir).
   */
  readonly blobsDir: string;
  readonly mediaQuotas?: Partial<MediaQuotaConfig>;
  readonly maxMessagesPerChat?: number;
  readonly idempotencyTtlMs?: number;
  readonly waitBus?: MessageWaitBusOptions;
  /**
   * When true (default), sweeps leftover `.tmp-*` files and unreferenced orphan files
   * inside `blobsDir` at startup.
   */
  readonly sweepOrphanBlobsOnStartup?: boolean;
}

export class DurableStore {
  public readonly database: DurableSqliteDatabase;
  public readonly accounts: AccountsRepository;
  public readonly aliases: AliasesRepository;
  public readonly policies: PoliciesRepository;
  public readonly mandates: MandatesRepository;
  public readonly tokens: TokensRepository;
  public readonly stepUp: StepUpRepository;
  public readonly audit: AuditRepository;
  public readonly messages: MessagesRepository;
  public readonly waitBus: MessageWaitBus;
  public readonly mediaBlobs: MediaBlobStore;
  public readonly idempotency: IdempotencyRepository;
  public readonly outbox: OutboxRepository;
  public readonly startupOrphanSweep: OrphanSweepResult | null;

  public constructor(options: DurableStoreOptions) {
    this.database = new DurableSqliteDatabase({
      dbPath: options.dbPath,
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.mountGuard !== undefined ? { mountGuard: options.mountGuard } : {}),
      ...(options.migrations !== undefined ? { migrations: options.migrations } : {}),
    });

    this.accounts = new AccountsRepository(this.database);
    this.aliases = new AliasesRepository(this.database);
    this.policies = new PoliciesRepository(this.database);
    this.mandates = new MandatesRepository(this.database);
    this.tokens = new TokensRepository(this.database);
    this.stepUp = new StepUpRepository(this.database);
    this.audit = new AuditRepository(this.database);
    this.messages = new MessagesRepository(this.database, {
      ...(options.maxMessagesPerChat !== undefined
        ? { maxMessagesPerChat: options.maxMessagesPerChat }
        : {}),
    });
    this.waitBus = new MessageWaitBus(this.messages, options.waitBus);
    this.messages.setCommitNotifier((record) => {
      this.waitBus.notify(record);
    });

    this.mediaBlobs = new MediaBlobStore(
      this.database,
      path.resolve(options.blobsDir),
      options.mediaQuotas,
    );
    this.idempotency = new IdempotencyRepository(this.database, options.idempotencyTtlMs);
    this.outbox = new OutboxRepository(this.database, this.mandates, this.audit);

    if (options.sweepOrphanBlobsOnStartup ?? true) {
      this.startupOrphanSweep = this.mediaBlobs.sweepOrphanFiles();
    } else {
      this.startupOrphanSweep = null;
    }
  }

  public getPragmaStatus(): SqlitePragmaStatus {
    return this.database.getPragmaStatus();
  }

  public backupToDirectory(backupsDir: string, filename: string): BackupResult {
    return this.database.backupToDirectory(backupsDir, filename);
  }

  public close(): void {
    this.waitBus.close();
    this.database.close();
  }
}

export function openDurableStore(options: DurableStoreOptions): DurableStore {
  return new DurableStore(options);
}
