import path from 'node:path';
import {
  openDurableStore,
  type DurableStore,
  type DurableStoreOptions,
  type OutboxRecoveryReport,
} from '@wa-mcp-gateway/durable-store';
import type { DestinationStream, Logger } from 'pino';
import { AccountDownAlerter } from './account-down-alerter.js';
import { ApprovalNotifier, type ApprovalNoticeConfig } from './approval-notice.js';
import { AgentHttpServer } from './agent-http-server.js';
import { BrokerCore, type BrokerEgressHealth } from './broker-core.js';
import { createBrokerLogger } from './logger.js';
import {
  OwnerHttpBridge,
  type OwnerHttpBridgeConfig,
} from './owner-http-bridge.js';
import {
  DEFAULT_OWNER_SOCKET_PATH,
  OwnerSocketServer,
} from './owner-socket-server.js';
import { SlidingWindowRateLimiter, type RateLimiterOptions } from './rate-limiter.js';
import { SlotRpcServer, type SlotListenerConfig } from './slot-rpc-server.js';
import { BrokerStepUpService } from './stepup-service.js';

// Account-state changes (quarantine/unlink/halt, self-identity) must never be silently lost, so
// their handler errors propagate; every other event is isolated so one bad row cannot take down all slots.
const FAIL_CLOSED_TRANSPORT_EVENTS: ReadonlySet<string> = new Set(['disconnect', 'connected']);

export interface BrokerDaemonOptions {
  readonly dbPath: string;
  readonly blobsDir: string;
  readonly backupsDir: string;
  readonly ownerSocketPath?: string;
  readonly bootstrapSecretFilePath?: string;
  readonly totpMasterKeyFile?: string;
  readonly agentHttpHost?: string;
  readonly agentHttpPort?: number;
  readonly ownerHttpBridge?: OwnerHttpBridgeConfig;
  readonly allowAcrFallback?: boolean;
  readonly requireDeviceBoundPasskey?: boolean;
  readonly resetLocksOnStartup?: boolean;
  readonly passkeyAllowedOrigins?: readonly string[];
  readonly passkeyAllowedRpIds?: readonly string[];
  readonly factorChallengeRateLimitMax?: number;
  readonly factorChallengeRateLimitWindowMs?: number;
  readonly egress?: BrokerEgressHealth;
  readonly slots: readonly SlotListenerConfig[];
  readonly mountGuard?: DurableStoreOptions['mountGuard'];
  readonly mediaQuotas?: DurableStoreOptions['mediaQuotas'];
  readonly waitBus?: DurableStoreOptions['waitBus'];
  readonly rateLimiter?: RateLimiterOptions;
  readonly handshakeTimeoutMs?: number;
  readonly commandTimeoutMs?: number;
  readonly dispatchPollIntervalMs?: number;
  readonly gcIntervalMs?: number;
  readonly accountDownAlert?: { accountId: string; thresholdMs: number };
  readonly approvalNotice?: ApprovalNoticeConfig;
  readonly passkeyChallengeTtlMs?: number;
  readonly runStartupRecovery?: boolean;
  readonly logLevel?: string;
  readonly logDestination?: DestinationStream;
  readonly logger?: Logger;
}

const DEFAULT_DISPATCH_POLL_INTERVAL_MS = 1_000;
const DEFAULT_GC_INTERVAL_MS = 60_000;
const DEFAULT_ACCOUNT_DOWN_ALERT_INTERVAL_MS = 60_000;

/**
 * Top-level Broker Daemon process orchestrator.
 * Sole process opening `DurableStore` and executing `policy-guard`.
 */
export class BrokerDaemon {
  public readonly store: DurableStore;
  public readonly logger: Logger;
  public readonly slotRpc: SlotRpcServer;
  public readonly stepUp: BrokerStepUpService;
  public readonly rateLimiter: SlidingWindowRateLimiter;
  public readonly core: BrokerCore;
  public readonly agentHttp: AgentHttpServer;
  public readonly ownerSocket: OwnerSocketServer;
  public readonly ownerHttpBridge: OwnerHttpBridge | null;
  public readonly bootstrapSecretFilePath: string;

  private readonly dispatchPollIntervalMs: number;
  private readonly gcIntervalMs: number;
  private readonly runStartupRecoveryOnStart: boolean;
  private readonly accountDownAlerter: AccountDownAlerter | null;
  private dispatchTimer: ReturnType<typeof setInterval> | null = null;
  private gcTimer: ReturnType<typeof setInterval> | null = null;
  private accountDownAlertTimer: ReturnType<typeof setInterval> | null = null;
  private accountDownAlertCheckRunning = false;
  private started = false;

  public constructor(options: BrokerDaemonOptions) {
    this.logger =
      options.logger ??
      createBrokerLogger({
        ...(options.logLevel !== undefined ? { level: options.logLevel } : {}),
        ...(options.logDestination !== undefined ? { destination: options.logDestination } : {}),
      });

    this.store = openDurableStore({
      dbPath: options.dbPath,
      blobsDir: options.blobsDir,
      ...(options.mountGuard !== undefined ? { mountGuard: options.mountGuard } : {}),
      ...(options.mediaQuotas !== undefined ? { mediaQuotas: options.mediaQuotas } : {}),
      ...(options.waitBus !== undefined ? { waitBus: options.waitBus } : {}),
    });

    this.rateLimiter = new SlidingWindowRateLimiter(options.rateLimiter);
    this.bootstrapSecretFilePath =
      options.bootstrapSecretFilePath ??
      path.join(path.dirname(path.resolve(options.dbPath)), 'bootstrap-secret');

    let coreRef: BrokerCore | null = null;

    this.slotRpc = new SlotRpcServer({
      slots: options.slots,
      logger: this.logger,
      ...(options.handshakeTimeoutMs !== undefined
        ? { handshakeTimeoutMs: options.handshakeTimeoutMs }
        : {}),
      ...(options.commandTimeoutMs !== undefined
        ? { commandTimeoutMs: options.commandTimeoutMs }
        : {}),
      onEvent: (slotId, event) => {
        if (FAIL_CLOSED_TRANSPORT_EVENTS.has(event.event)) {
          coreRef?.handleTransportEvent(slotId, event);
          return;
        }
        try {
          coreRef?.handleTransportEvent(slotId, event);
        } catch (error: unknown) {
          this.logger.error(
            {
              slotId,
              event: event.event,
              err: error instanceof Error ? error.message : 'unknown',
            },
            'Failed to handle transport event',
          );
        }
      },
      onSlotOnline: (slotId) => {
        coreRef?.handleSlotOnline(slotId);
      },
      onSlotOffline: (slotId) => {
        coreRef?.handleSlotOffline(slotId);
      },
      onSecurityViolation: (violation) => {
        coreRef?.handleSlotSecurityViolation(violation);
      },
    });

    this.stepUp = new BrokerStepUpService({
      store: this.store,
      slotRpc: this.slotRpc,
      logger: this.logger,
      bootstrapSecretFilePath: this.bootstrapSecretFilePath,
      ...(options.totpMasterKeyFile !== undefined
        ? { totpMasterKeyFilePath: options.totpMasterKeyFile }
        : {}),
      ...(options.allowAcrFallback !== undefined
        ? { allowAcrFallback: options.allowAcrFallback }
        : {}),
      ...(options.requireDeviceBoundPasskey !== undefined
        ? { requireDeviceBoundPasskey: options.requireDeviceBoundPasskey }
        : {}),
      ...(options.resetLocksOnStartup !== undefined
        ? { resetLocksOnStartup: options.resetLocksOnStartup }
        : {}),
      ...(options.passkeyAllowedOrigins !== undefined
        ? { passkeyAllowedOrigins: options.passkeyAllowedOrigins }
        : {}),
      ...(options.passkeyAllowedRpIds !== undefined
        ? { passkeyAllowedRpIds: options.passkeyAllowedRpIds }
        : {}),
      ...(options.passkeyChallengeTtlMs !== undefined
        ? { passkeyChallengeTtlMs: options.passkeyChallengeTtlMs }
        : {}),
      ...(options.factorChallengeRateLimitMax !== undefined
        ? { factorChallengeRateLimitMax: options.factorChallengeRateLimitMax }
        : {}),
      ...(options.factorChallengeRateLimitWindowMs !== undefined
        ? { factorChallengeRateLimitWindowMs: options.factorChallengeRateLimitWindowMs }
        : {}),
    });

    this.core = new BrokerCore({
      store: this.store,
      slotRpc: this.slotRpc,
      stepUp: this.stepUp,
      rateLimiter: this.rateLimiter,
      logger: this.logger,
      backupsDir: options.backupsDir,
      ...(options.approvalNotice !== undefined
        ? {
            approvalNotifier: new ApprovalNotifier({
              ...options.approvalNotice,
              store: this.store,
              slotRpc: this.slotRpc,
              logger: this.logger,
            }),
          }
        : {}),
      ...(options.egress !== undefined ? { egress: options.egress } : {}),
    });
    coreRef = this.core;

    this.agentHttp = new AgentHttpServer({
      core: this.core,
      ...(options.agentHttpHost !== undefined ? { host: options.agentHttpHost } : {}),
      ...(options.agentHttpPort !== undefined ? { port: options.agentHttpPort } : {}),
    });

    this.ownerSocket = new OwnerSocketServer({
      core: this.core,
      socketPath: options.ownerSocketPath ?? DEFAULT_OWNER_SOCKET_PATH,
    });

    this.ownerHttpBridge =
      options.ownerHttpBridge?.enabled === true
        ? new OwnerHttpBridge({
            ownerHandler: (req, res) => this.ownerSocket.handleHttpRequest(req, res),
            logger: this.logger,
            ...(options.ownerHttpBridge.host !== undefined
              ? { host: options.ownerHttpBridge.host }
              : {}),
            ...(options.ownerHttpBridge.port !== undefined
              ? { port: options.ownerHttpBridge.port }
              : {}),
            ...(options.ownerHttpBridge.allowedHosts !== undefined
              ? { allowedHosts: options.ownerHttpBridge.allowedHosts }
              : {}),
            ...(options.ownerHttpBridge.allowedOrigins !== undefined
              ? { allowedOrigins: options.ownerHttpBridge.allowedOrigins }
              : {}),
            ...(options.ownerHttpBridge.pairingSecret !== undefined
              ? { pairingSecret: options.ownerHttpBridge.pairingSecret }
              : {}),
            ...(options.ownerHttpBridge.pairingSecretFilePath !== undefined
              ? { pairingSecretFilePath: options.ownerHttpBridge.pairingSecretFilePath }
              : {}),
            ...(options.ownerHttpBridge.pairingSecretTtlMs !== undefined
              ? { pairingSecretTtlMs: options.ownerHttpBridge.pairingSecretTtlMs }
              : {}),
            ...(options.ownerHttpBridge.sessionSecret !== undefined
              ? { sessionSecret: options.ownerHttpBridge.sessionSecret }
              : {}),
            ...(options.ownerHttpBridge.sessionSecretFilePath !== undefined
              ? { sessionSecretFilePath: options.ownerHttpBridge.sessionSecretFilePath }
              : {}),
            ...(options.ownerHttpBridge.sessionTtlMs !== undefined
              ? { sessionTtlMs: options.ownerHttpBridge.sessionTtlMs }
              : {}),
          })
        : null;

    this.dispatchPollIntervalMs =
      options.dispatchPollIntervalMs ?? DEFAULT_DISPATCH_POLL_INTERVAL_MS;
    this.gcIntervalMs = options.gcIntervalMs ?? DEFAULT_GC_INTERVAL_MS;
    this.accountDownAlerter =
      options.accountDownAlert !== undefined
        ? new AccountDownAlerter({
            store: this.store,
            slotRpc: this.slotRpc,
            logger: this.logger,
            alertAccountId: options.accountDownAlert.accountId,
            thresholdMs: options.accountDownAlert.thresholdMs,
          })
        : null;
    this.runStartupRecoveryOnStart = options.runStartupRecovery ?? true;
  }

  public async start(): Promise<{ readonly recovery: OutboxRecoveryReport | null }> {
    if (this.started) {
      return { recovery: null };
    }
    this.started = true;

    this.stepUp.ensureBootstrapInitialized();

    await this.slotRpc.start();
    await this.agentHttp.start();
    await this.ownerSocket.start();
    if (this.ownerHttpBridge !== null) {
      await this.ownerHttpBridge.start();
    }

    let recovery: OutboxRecoveryReport | null = null;
    if (this.runStartupRecoveryOnStart) {
      recovery = await this.core.recoverInFlightOutbox();
    }

    if (this.dispatchPollIntervalMs > 0) {
      this.dispatchTimer = setInterval(() => {
        this.core.triggerOutboxDispatch();
      }, this.dispatchPollIntervalMs);
      this.dispatchTimer.unref();
    }

    if (this.gcIntervalMs > 0) {
      this.gcTimer = setInterval(() => {
        try {
          this.core.runMediaGc();
          this.core.purgeExpiredIdempotency();
          this.core.purgeExpiredStepUpRecords();
        } catch (err) {
          this.logger.warn(
            { err: err instanceof Error ? err.message : 'unknown' },
            'Periodic broker maintenance GC failed',
          );
        }
      }, this.gcIntervalMs);
      this.gcTimer.unref();
    }

    if (this.accountDownAlerter !== null) {
      const accountDownAlerter = this.accountDownAlerter;
      this.accountDownAlertTimer = setInterval(() => {
        if (this.accountDownAlertCheckRunning) {
          return;
        }
        this.accountDownAlertCheckRunning = true;
        void accountDownAlerter
          .check()
          .catch((err: unknown) => {
            this.logger.warn(
              { err: err instanceof Error ? err.message : 'unknown' },
              'Account-down alert check failed',
            );
          })
          .finally(() => {
            this.accountDownAlertCheckRunning = false;
          });
      }, DEFAULT_ACCOUNT_DOWN_ALERT_INTERVAL_MS);
      this.accountDownAlertTimer.unref();
    }

    this.logger.info(
      {
        ownerSocketPath: this.ownerSocket.socketPath,
        ownerHttpBridgeEnabled: this.ownerHttpBridge !== null,
        agentHttp: this.agentHttp.getAddress().baseUrl,
        configuredSlots: this.slotRpc.listConfiguredSlotIds(),
      },
      'Broker daemon started',
    );

    return { recovery };
  }

  public async stop(): Promise<void> {
    if (this.dispatchTimer !== null) {
      clearInterval(this.dispatchTimer);
      this.dispatchTimer = null;
    }
    if (this.gcTimer !== null) {
      clearInterval(this.gcTimer);
      this.gcTimer = null;
    }
    if (this.accountDownAlertTimer !== null) {
      clearInterval(this.accountDownAlertTimer);
      this.accountDownAlertTimer = null;
    }
    this.core.stop();

    if (this.ownerHttpBridge !== null) {
      await this.ownerHttpBridge.stop();
    }
    await this.ownerSocket.stop();
    await this.agentHttp.stop();
    await this.slotRpc.stop();
    this.store.close();
    this.started = false;
  }
}

export function createBrokerDaemon(options: BrokerDaemonOptions): BrokerDaemon {
  return new BrokerDaemon(options);
}
