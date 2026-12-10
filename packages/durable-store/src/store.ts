import {
  GatewayError,
  getJidKind,
  normalizeJid,
} from '@wa-mcp-gateway/core-contracts';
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
import { BlacklistsRepository } from './repositories/blacklists.js';
import { BrokerKeysRepository } from './repositories/broker-keys.js';
import { ElevationsRepository } from './repositories/elevations.js';
import { IdempotencyRepository } from './repositories/idempotency.js';
import { JidPairsRepository } from './repositories/jid-pairs.js';
import { KnownChatsRepository } from './repositories/known-chats.js';
import { MandatesRepository } from './repositories/mandates.js';
import { MediaBlobStore } from './repositories/media-blobs.js';
import { MessagesRepository } from './repositories/messages.js';
import { OutboxRepository } from './repositories/outbox.js';
import { PoliciesRepository } from './repositories/policies.js';
import { StepUpRepository } from './repositories/stepup.js';
import { TokensRepository } from './repositories/tokens.js';
import type {
  MediaQuotaConfig,
  OrphanSweepResult,
  RegisterCreatedGroupAliasInput,
  RegisterCreatedGroupAliasResult,
} from './types.js';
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
  public readonly knownChats: KnownChatsRepository;
  public readonly policies: PoliciesRepository;
  public readonly mandates: MandatesRepository;
  public readonly tokens: TokensRepository;
  public readonly stepUp: StepUpRepository;
  public readonly audit: AuditRepository;
  public readonly brokerKeys: BrokerKeysRepository;
  public readonly jidPairs: JidPairsRepository;
  public readonly blacklists: BlacklistsRepository;
  public readonly elevations: ElevationsRepository;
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
    this.knownChats = new KnownChatsRepository(this.database);
    this.policies = new PoliciesRepository(this.database);
    this.mandates = new MandatesRepository(this.database);
    this.tokens = new TokensRepository(this.database);
    this.stepUp = new StepUpRepository(this.database);
    this.audit = new AuditRepository(this.database);
    this.brokerKeys = new BrokerKeysRepository(this.database);
    this.jidPairs = new JidPairsRepository(this.database);
    this.blacklists = new BlacklistsRepository(this.database, this.jidPairs);
    this.elevations = new ElevationsRepository(this.database);
    this.messages = new MessagesRepository(this.database, {
      ...(options.maxMessagesPerChat !== undefined
        ? { maxMessagesPerChat: options.maxMessagesPerChat }
        : {}),
    });
    this.waitBus = new MessageWaitBus(this.messages, options.waitBus);
    this.messages.setCommitNotifier((record, internalMeta) => {
      this.waitBus.notify(record, internalMeta);
    });

    this.mediaBlobs = new MediaBlobStore(
      this.database,
      path.resolve(options.blobsDir),
      options.mediaQuotas,
    );
    this.idempotency = new IdempotencyRepository(this.database, options.idempotencyTtlMs);
    this.outbox = new OutboxRepository(this.database, this.mandates, this.audit, this.elevations);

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

  /**
   * Atomically registers a newly created WhatsApp group alias in `aliases` + `alias_jid_index`,
   * upserts its discovery entry in `known_chats`, and appends an immutable `audit_events` row
   * inside a single SQLite write transaction.
   */
  public registerCreatedGroupAlias(
    input: RegisterCreatedGroupAliasInput,
  ): RegisterCreatedGroupAliasResult {
    const normalizedGroupJid = normalizeJid(input.groupJid);
    if (getJidKind(normalizedGroupJid) !== 'group') {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Created group JID must be a canonical @g.us WhatsApp group JID',
        { field: 'groupJid', jid: normalizedGroupJid },
      );
    }

    const displayName = (input.displayName ?? input.subject).trim();
    if (displayName.length === 0 || displayName.length > 128) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Group alias displayName must be between 1 and 128 characters',
        { field: 'displayName' },
      );
    }

    const now = input.now ?? input.createdAt ?? new Date().toISOString();
    const knownChatDisplayName = input.subject.trim() || displayName;

    return this.database.transaction(() => {
      const alias = this.aliases.create({
        ...(input.id !== undefined ? { id: input.id } : {}),
        accountId: input.accountId,
        alias: input.alias,
        jid: normalizedGroupJid,
        type: 'group',
        displayName,
        ...(input.allowlisted !== undefined ? { allowlisted: input.allowlisted } : {}),
        now,
      });

      this.knownChats.upsertBatch(
        input.accountId,
        [
          {
            jid: normalizedGroupJid,
            chatType: 'group',
            displayName: knownChatDisplayName,
            lastActivityAt: input.createdAt ?? now,
          },
        ],
        undefined,
        now,
      );

      const auditEvent = this.audit.append({
        severity: 'info',
        eventType: input.auditEventType ?? 'group_created',
        actorType: input.actorType ?? 'owner',
        actorId: input.actorId ?? 'owner',
        accountId: input.accountId,
        aliasId: alias.id,
        timestamp: now,
        metadata: {
          alias: alias.alias,
          groupJid: normalizedGroupJid,
          participantCount: input.participantJids?.length ?? 0,
          allowlisted: alias.allowlisted,
          ...(input.auditMetadata ?? {}),
        },
      });

      return { alias, auditEvent };
    });
  }

  public close(): void {
    this.waitBus.close();
    this.database.close();
  }
}

export function openDurableStore(options: DurableStoreOptions): DurableStore {
  return new DurableStore(options);
}
