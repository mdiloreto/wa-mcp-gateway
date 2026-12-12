import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  GatewayError,
  isGatewayError,
  MAX_MCP_RAW_BODY_BYTES,
} from '@wa-mcp-gateway/core-contracts';
import pino, { type Logger } from 'pino';
import {
  createBrokerAgentClient,
  type BrokerAgentClient,
} from './broker-client.js';
import {
  buildDefaultAllowedHosts,
  DEFAULT_LISTEN_PORT,
  DEFAULT_LOCAL_HOST,
  DEFAULT_MCP_PATH,
  extractBearerToken,
  readJsonBodyWithLimit,
  validateHostAndOrigin,
  writeErrorEnvelope,
  writeJsonResponse,
} from './http-security.js';
import { createPerRequestMcpServer } from './mcp-factory.js';

export interface McpHttpServerOptions {
  readonly listenHost?: string;
  readonly listenPort?: number;
  readonly mcpPath?: string;
  readonly allowedHosts?: readonly string[];
  readonly brokerBaseUrl?: string;
  readonly brokerClient?: BrokerAgentClient;
  readonly brokerTimeoutMs?: number;
  readonly brokerWaitTimeoutMs?: number;
  readonly brokerMediaTimeoutMs?: number;
  readonly maxBodyBytes?: number;
  readonly bodyReadTimeoutMs?: number;
  readonly maxConnections?: number;
  readonly enableJsonResponse?: boolean;
  readonly logger?: Logger;
}

export interface McpHttpServer {
  readonly server: http.Server;
  start(): Promise<{ readonly host: string; readonly port: number; readonly url: string }>;
  stop(): Promise<void>;
  getAllowedHosts(): readonly string[];
}

export function createMcpLogger(level: string = process.env.LOG_LEVEL ?? 'info'): Logger {
  return pino({
    name: 'wa-mcp-server',
    level,
    redact: {
      paths: [
        'authorization',
        'req.headers.authorization',
        'headers.authorization',
        'token',
        'bearerToken',
        'contentBase64',
      ],
      censor: '[REDACTED]',
    },
  });
}

export function createMcpHttpServer(options: McpHttpServerOptions): McpHttpServer {
  const listenHost = options.listenHost ?? DEFAULT_LOCAL_HOST;
  const listenPort = options.listenPort ?? DEFAULT_LISTEN_PORT;
  const mcpPath = options.mcpPath ?? DEFAULT_MCP_PATH;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_MCP_RAW_BODY_BYTES;
  const enableJsonResponse = options.enableJsonResponse ?? true;
  const logger = options.logger ?? createMcpLogger('silent');

  let brokerClient: BrokerAgentClient;
  if (options.brokerClient !== undefined) {
    brokerClient = options.brokerClient;
  } else if (options.brokerBaseUrl !== undefined) {
    brokerClient = createBrokerAgentClient({
      baseUrl: options.brokerBaseUrl,
      ...(options.brokerTimeoutMs !== undefined
        ? { defaultTimeoutMs: options.brokerTimeoutMs }
        : {}),
      ...(options.brokerWaitTimeoutMs !== undefined
        ? { waitTimeoutMs: options.brokerWaitTimeoutMs }
        : {}),
      ...(options.brokerMediaTimeoutMs !== undefined
        ? { mediaTimeoutMs: options.brokerMediaTimeoutMs }
        : {}),
    });
  } else {
    throw new GatewayError('ERR_VALIDATION', 'Either brokerClient or brokerBaseUrl must be provided');
  }

  let effectiveAllowedHosts: readonly string[] =
    options.allowedHosts !== undefined
      ? Object.freeze([...options.allowedHosts])
      : buildDefaultAllowedHosts(listenPort);

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    // 1. Custom pre-SDK Host and Origin middleware runs on EVERY request before the SDK.
    const hostOriginError = validateHostAndOrigin(req, effectiveAllowedHosts);
    if (hostOriginError !== null) {
      logger.warn({ event: 'mcp_host_origin_rejected', path: req.url }, hostOriginError.message);
      writeErrorEnvelope(res, hostOriginError);
      return;
    }

    let pathname: string;
    try {
      pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    } catch {
      writeErrorEnvelope(res, new GatewayError('ERR_VALIDATION', 'Malformed request URL'));
      return;
    }

    // 2. Minimal health endpoint on allowlisted Host without Origin.
    if (pathname === '/healthz') {
      if (req.method !== 'GET') {
        writeJsonResponse(
          res,
          405,
          { code: 'ERR_VALIDATION', message: 'Method not allowed', retryable: false },
          { Allow: 'GET' },
        );
        return;
      }
      writeJsonResponse(res, 200, { ok: true });
      return;
    }

    if (pathname !== mcpPath) {
      writeErrorEnvelope(res, new GatewayError('ERR_NOT_FOUND', 'Endpoint not found'));
      return;
    }

    // 3. Require Authorization: Bearer <token> and verify via Broker POST /v1/token/introspect
    //    on EVERY request to /mcp (including initialize, notifications/initialized, tools/list, tools/call).
    const bearerToken = extractBearerToken(req);
    if (bearerToken === null) {
      writeErrorEnvelope(
        res,
        new GatewayError('ERR_UNAUTHORIZED', 'Missing or malformed Authorization Bearer token'),
        { 'WWW-Authenticate': 'Bearer' },
      );
      return;
    }

    const requestAbortController = new AbortController();
    const onClientAbort = (): void => {
      if (!res.writableEnded && !requestAbortController.signal.aborted) {
        requestAbortController.abort();
      }
    };
    res.on('close', onClientAbort);
    req.on('aborted', onClientAbort);

    try {
      let tokenInfo;
      try {
        tokenInfo = await brokerClient.introspectToken(bearerToken, {
          signal: requestAbortController.signal,
        });
      } catch (err: unknown) {
        if (requestAbortController.signal.aborted) {
          return;
        }
        if (isGatewayError(err)) {
          const headers =
            err.httpStatus === 401 ? { 'WWW-Authenticate': 'Bearer' } : undefined;
          writeErrorEnvelope(res, err, headers);
          return;
        }
        writeErrorEnvelope(
          res,
          new GatewayError('ERR_UNAUTHORIZED', 'Token introspection failed'),
          { 'WWW-Authenticate': 'Bearer' },
        );
        return;
      }

      // Stateless Streamable HTTP endpoint accepts POST only; returning 405 for GET tells
      // MCP clients that no standalone server-push SSE stream is offered.
      if (req.method !== 'POST') {
        writeJsonResponse(
          res,
          405,
          {
            jsonrpc: '2.0',
            error: {
              code: -32000,
              message: 'Method not allowed; stateless MCP endpoint accepts POST only',
            },
            id: null,
          },
          { Allow: 'POST' },
        );
        return;
      }

      // 4. Custom 6 MiB raw body parser BEFORE delegating parsedBody to the MCP SDK transport.
      let parsedBody: unknown;
      try {
        parsedBody = await readJsonBodyWithLimit(req, maxBodyBytes, options.bodyReadTimeoutMs);
      } catch (err: unknown) {
        if (req.socket.destroyed) {
          return;
        }
        if (isGatewayError(err)) {
          if (err.httpStatus === 413) {
            res.once('finish', () => req.socket.destroy());
            writeErrorEnvelope(res, err, { Connection: 'close' });
          } else {
            writeErrorEnvelope(res, err);
          }
          return;
        }
        writeErrorEnvelope(res, new GatewayError('ERR_VALIDATION', 'Invalid request body'));
        return;
      }

      // 5. Fresh per-request McpServer + stateless StreamableHTTPServerTransport (zero cross-token state).
      const mcpServer = createPerRequestMcpServer({
        bearerToken,
        tokenInfo,
        brokerClient,
        requestAbortSignal: requestAbortController.signal,
      });

      // Defense-in-depth transport options mirroring our pre-SDK Host/Origin middleware.
      const transportOptions: {
        sessionIdGenerator: undefined;
        enableJsonResponse: boolean;
        enableDnsRebindingProtection: boolean;
        allowedHosts: string[];
        allowedOrigins: string[];
      } = {
        sessionIdGenerator: undefined,
        enableJsonResponse,
        enableDnsRebindingProtection: true,
        allowedHosts: [...effectiveAllowedHosts],
        allowedOrigins: [],
      };
      const transport = new StreamableHTTPServerTransport(transportOptions);

      await mcpServer.connect(transport);
      try {
        await transport.handleRequest(req, res, parsedBody);
      } finally {
        await Promise.allSettled([transport.close(), mcpServer.close()]);
      }
    } finally {
      res.removeListener('close', onClientAbort);
      req.removeListener('aborted', onClientAbort);
    }
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err: unknown) => {
      logger.error(
        { event: 'mcp_unhandled_request_error', message: err instanceof Error ? err.message : 'unknown' },
        'Unhandled MCP HTTP error',
      );
      writeErrorEnvelope(
        res,
        new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'Internal MCP server error'),
      );
    });
  });

  // Disable Node's default request timeout that could prematurely sever 45s wa_messages_wait calls,
  // while keeping header timeout bounded against slowloris attacks.
  server.maxConnections = options.maxConnections ?? 256;
  server.requestTimeout = 0;
  server.headersTimeout = 15_000;

  return {
    server,
    getAllowedHosts(): readonly string[] {
      return effectiveAllowedHosts;
    },
    async start(): Promise<{ readonly host: string; readonly port: number; readonly url: string }> {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error): void => {
          server.removeListener('listening', onListening);
          reject(err);
        };
        const onListening = (): void => {
          server.removeListener('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(listenPort, listenHost);
      });

      const addr = server.address() as AddressInfo | null;
      const actualPort = addr?.port ?? listenPort;
      if (options.allowedHosts === undefined) {
        effectiveAllowedHosts = buildDefaultAllowedHosts(actualPort);
      }

      const displayHost = listenHost === '0.0.0.0' ? '127.0.0.1' : listenHost;
      const url = `http://${displayHost}:${actualPort}${mcpPath}`;
      logger.info({ event: 'mcp_server_started', host: listenHost, port: actualPort, mcpPath });
      return { host: listenHost, port: actualPort, url };
    },
    async stop(): Promise<void> {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => {
          if (err !== undefined) {
            reject(err);
            return;
          }
          resolve();
        });
      });
    },
  };
}
