import { fileURLToPath } from 'node:url';
import {
  BaileysAccountTransport,
  createRedactedTransportLogger,
  installConsoleRedaction,
  type BaileysTransportConfig,
} from '@wa-mcp-gateway/transport-baileys';
import { loadWorkerConfigFromEnv, type TransportWorkerConfig } from './config.js';
import { TransportRpcWorker } from './rpc-client.js';

export * from './config.js';
export * from './blob-stream-channel.js';
export * from './rpc-client.js';

// Under Docker's default 10 s stop grace period, so the worker exits before SIGKILL.
const SHUTDOWN_TIMEOUT_MS = 8_000;

export interface StartedTransportWorker {
  readonly transport: BaileysAccountTransport;
  readonly rpcWorker: TransportRpcWorker;
  readonly brokerLost: Promise<void>;
  stop(): Promise<void>;
}

export async function startTransportWorker(
  config: TransportWorkerConfig,
  transportOverrides: Partial<BaileysTransportConfig> = {},
): Promise<StartedTransportWorker> {
  const logger = transportOverrides.logger ?? createRedactedTransportLogger(config.logLevel);
  const transport = await BaileysAccountTransport.create({
    authDir: config.authDir,
    proxyUrl: config.proxyUrl,
    ...(config.waVersion !== undefined ? { waVersion: config.waVersion } : {}),
    logger,
    ...transportOverrides,
  });

  let resolveBrokerLost: () => void = () => undefined;
  const brokerLost = new Promise<void>((resolve) => {
    resolveBrokerLost = resolve;
  });

  const rpcWorker = new TransportRpcWorker({
    slotId: config.slotId,
    brokerHost: config.brokerHost,
    brokerPort: config.brokerPort,
    slotSecret: config.slotSecret,
    transport,
    logger,
    handshakeTimeoutMs: config.handshakeTimeoutMs,
    onConnectionLost: resolveBrokerLost,
  });

  try {
    await rpcWorker.start();
  } catch (error) {
    await transport.close();
    throw error;
  }

  return {
    transport,
    rpcWorker,
    brokerLost,
    async stop(): Promise<void> {
      await rpcWorker.stop();
      await transport.close();
    },
  };
}

async function runMain(): Promise<void> {
  installConsoleRedaction();
  const config = await loadWorkerConfigFromEnv();
  const logger = createRedactedTransportLogger(config.logLevel);
  const worker = await startTransportWorker(config, { logger });
  logger.info({ slotId: config.slotId }, 'Transport worker authenticated to broker RPC (idle until bound)');

  let shuttingDown = false;
  const shutdown = async (signal: string, exitCode: number): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info({ slotId: config.slotId, signal }, 'Shutting down transport worker');
    // A wedged close must not keep the worker alive without a broker session.
    setTimeout(() => {
      logger.error({ slotId: config.slotId, signal }, 'Transport worker shutdown timed out; forcing exit');
      process.exit(exitCode);
    }, SHUTDOWN_TIMEOUT_MS);
    try {
      await worker.stop();
    } catch (error) {
      logger.error(
        { slotId: config.slotId, err: error instanceof Error ? error.message : 'unknown' },
        'Transport worker shutdown failed',
      );
    } finally {
      process.exit(exitCode);
    }
  };

  process.once('SIGTERM', () => {
    void shutdown('SIGTERM', 0);
  });
  process.once('SIGINT', () => {
    void shutdown('SIGINT', 0);
  });

  void worker.brokerLost.then(() => {
    logger.warn(
      { slotId: config.slotId },
      'Broker RPC session lost; exiting so the container restarts',
    );
    void shutdown('broker-lost', 1);
  });
}

const isDirectEntry =
  process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];

if (isDirectEntry) {
  void runMain().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : 'Fatal transport worker error';
    process.stderr.write(`${JSON.stringify({ level: 'fatal', msg: message })}\n`);
    process.exit(1);
  });
}
