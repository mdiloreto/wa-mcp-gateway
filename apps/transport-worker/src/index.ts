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

export interface StartedTransportWorker {
  readonly transport: BaileysAccountTransport;
  readonly rpcWorker: TransportRpcWorker;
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

  const rpcWorker = new TransportRpcWorker({
    slotId: config.slotId,
    brokerHost: config.brokerHost,
    brokerPort: config.brokerPort,
    slotSecret: config.slotSecret,
    transport,
    logger,
    handshakeTimeoutMs: config.handshakeTimeoutMs,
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

  const shutdown = async (signal: string): Promise<void> => {
    logger.info({ slotId: config.slotId, signal }, 'Shutting down transport worker');
    await worker.stop();
    process.exit(0);
  };

  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
  process.once('SIGINT', () => {
    void shutdown('SIGINT');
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
