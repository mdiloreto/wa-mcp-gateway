import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  AGENT_API_V1_PATHS,
  AgentOutboxAccountQuerySchema,
  AgentTokenIntrospectRequestSchema,
  GatewayError,
  MAX_MCP_RAW_BODY_BYTES,
  WaAliasesListInputSchema,
  WaMandatesListInputSchema,
  WaMediaDownloadInputSchema,
  WaMenuReplyInputSchema,
  WaMessagesListInputSchema,
  WaMessagesWaitInputSchema,
  WaSendMediaInputSchema,
  WaSendTextInputSchema,
} from '@wa-mcp-gateway/core-contracts';
import { z } from 'zod';
import type { BrokerCore } from './broker-core.js';
import {
  extractBearerToken,
  parsePositiveIntQuery,
  readJsonBody,
  sendErrorResponse,
  sendJson,
} from './http-utils.js';

export interface AgentHttpServerOptions {
  readonly core: BrokerCore;
  readonly host?: string;
  readonly port?: number;
  readonly maxBodyBytes?: number;
}

const RawMediaStageRequestSchema = z.strictObject({
  accountId: z.string().min(1),
  mimeType: z.string().min(1),
  fileName: z.string().min(1).max(255),
  contentBase64: z.string().min(1),
});

const OUTBOX_STATUS_REGEX = /^\/v1\/outbox\/([^/]+)$/;
const OUTBOX_CANCEL_REGEX = /^\/v1\/outbox\/([^/]+)\/cancel$/;

/**
 * Broker Agent HTTP API v1 server matching `AGENT_API_V1_PATHS` in `core-contracts`.
 *
 * Verifies the caller's `Authorization: Bearer <token>` on EVERY call via `policy-guard`
 * SHA-256 constant-time lookup, returns oracle-free `ERR_NOT_FOUND` for out-of-scope accounts,
 * enforces sliding-window rate limits, RFC 8785 idempotency, lethal-trifecta durable taint,
 * outbound secret tripwire, media magic-byte/size validation, and `wa_messages_wait` abort cleanup.
 */
export class AgentHttpServer {
  private readonly core: BrokerCore;
  private readonly host: string;
  private readonly port: number;
  private readonly maxBodyBytes: number;
  private readonly server: Server;
  private boundHost: string;
  private boundPort: number;

  public constructor(options: AgentHttpServerOptions) {
    this.core = options.core;
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port ?? 0;
    this.maxBodyBytes = options.maxBodyBytes ?? MAX_MCP_RAW_BODY_BYTES;
    this.boundHost = this.host;
    this.boundPort = this.port;

    this.server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    // Ensure HTTP server timeout exceeds max 45s wait duration cleanly.
    this.server.requestTimeout = 90_000;
    this.server.headersTimeout = 15_000;
  }

  public async start(): Promise<{ readonly host: string; readonly port: number }> {
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen({ host: this.host, port: this.port }, () => {
        this.server.off('error', reject);
        const addr = this.server.address() as AddressInfo | null;
        if (addr !== null) {
          this.boundHost = addr.address;
          this.boundPort = addr.port;
        }
        resolve();
      });
    });
    return { host: this.boundHost, port: this.boundPort };
  }

  public async stop(): Promise<void> {
    if (!this.server.listening) {
      return;
    }
    await new Promise<void>((resolve) => {
      this.server.close(() => {
        resolve();
      });
      this.server.closeAllConnections();
    });
  }

  public getAddress(): { readonly host: string; readonly port: number; readonly baseUrl: string } {
    return {
      host: this.boundHost,
      port: this.boundPort,
      baseUrl: `http://${this.boundHost}:${this.boundPort}`,
    };
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', 'http://broker.local');
      const pathname = url.pathname;

      // Every single Agent API v1 call MUST present a valid Bearer token.
      const bearer = extractBearerToken(req);

      // POST /v1/token/introspect
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.tokenIntrospect) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes, true);
        AgentTokenIntrospectRequestSchema.parse(rawBody);
        const result = this.core.agentIntrospect(bearer);
        sendJson(res, 200, result);
        return;
      }

      const token = this.core.authenticateAgentBearer(bearer);

      // GET /v1/accounts
      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.accountsList) {
        sendJson(res, 200, this.core.agentListAccounts(token));
        return;
      }

      // GET /v1/aliases?accountId=...&limit=...&cursor=...
      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.aliasesList) {
        const limit = parsePositiveIntQuery(url.searchParams.get('limit'), 'limit');
        const cursor = url.searchParams.get('cursor') ?? undefined;
        const parsed = WaAliasesListInputSchema.parse({
          accountId: url.searchParams.get('accountId') ?? '',
          ...(limit !== undefined ? { limit } : {}),
          ...(cursor !== undefined ? { cursor } : {}),
        });
        sendJson(
          res,
          200,
          this.core.agentListAliases(token, parsed.accountId, {
            ...(parsed.limit !== undefined ? { limit: parsed.limit } : {}),
            ...(parsed.cursor !== undefined ? { cursor: parsed.cursor } : {}),
          }),
        );
        return;
      }

      // GET /v1/messages?accountId=...&aliasId=...&aliasIds=...&cursor=...&limit=...
      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.messagesList) {
        const limit = parsePositiveIntQuery(url.searchParams.get('limit'), 'limit');
        const aliasId = url.searchParams.get('aliasId') ?? undefined;
        const rawAliasIds = url.searchParams.getAll('aliasIds');
        const aliasIds =
          rawAliasIds.length > 0
            ? rawAliasIds
                .flatMap((entry) => entry.split(','))
                .map((entry) => entry.trim())
                .filter((entry) => entry.length > 0)
            : undefined;
        const cursor = url.searchParams.get('cursor') ?? undefined;
        const parsed = WaMessagesListInputSchema.parse({
          order: url.searchParams.get('order') ?? undefined,
          search: url.searchParams.get('search') ?? undefined,
          accountId: url.searchParams.get('accountId') ?? '',
          ...(aliasId !== undefined ? { aliasId } : {}),
          ...(aliasIds !== undefined ? { aliasIds } : {}),
          ...(cursor !== undefined ? { cursor } : {}),
          ...(limit !== undefined ? { limit } : {}),
        });
        sendJson(res, 200, this.core.agentListMessages(token, parsed));
        return;
      }

      // POST /v1/messages/wait
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.messagesWait) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes);
        const parsed = WaMessagesWaitInputSchema.parse(rawBody);
        const abortController = new AbortController();
        const onClose = (): void => {
          if (!res.writableEnded) {
            abortController.abort(new DOMException('Client disconnected during wait', 'AbortError'));
          }
        };
        req.on('close', onClose);
        res.on('close', onClose);
        try {
          const result = await this.core.agentWaitMessages(token, parsed, abortController.signal);
          sendJson(res, 200, result);
        } catch (err) {
          if (abortController.signal.aborted) {
            return;
          }
          throw err;
        } finally {
          req.off('close', onClose);
          res.off('close', onClose);
        }
        return;
      }

      // POST /v1/send/text
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.sendText) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes);
        const parsed = WaSendTextInputSchema.parse(rawBody);
        sendJson(res, 200, this.core.agentSendText(token, parsed));
        return;
      }

      // POST /v1/send/media
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.sendMedia) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes);
        const parsed = WaSendMediaInputSchema.parse(rawBody);
        sendJson(res, 200, this.core.agentSendMedia(token, parsed));
        return;
      }

      // POST /v1/send/menu-reply
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.sendMenuReply) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes);
        const parsed = WaMenuReplyInputSchema.parse(rawBody);
        sendJson(res, 200, this.core.agentSendMenuReply(token, parsed));
        return;
      }

      // GET /v1/outbox/:id?accountId=...
      if (method === 'GET') {
        const statusMatch = OUTBOX_STATUS_REGEX.exec(pathname);
        if (statusMatch?.[1] !== undefined) {
          const outboxId = decodeURIComponent(statusMatch[1]);
          const parsed = AgentOutboxAccountQuerySchema.parse({
            accountId: url.searchParams.get('accountId') ?? '',
          });
          sendJson(res, 200, this.core.agentGetOutboxStatus(token, parsed.accountId, outboxId));
          return;
        }
      }

      // POST /v1/outbox/:id/cancel
      if (method === 'POST') {
        const cancelMatch = OUTBOX_CANCEL_REGEX.exec(pathname);
        if (cancelMatch?.[1] !== undefined) {
          const outboxId = decodeURIComponent(cancelMatch[1]);
          const rawBody = await readJsonBody(req, this.maxBodyBytes, true);
          const candidateAccountId =
            typeof rawBody === 'object' &&
            rawBody !== null &&
            'accountId' in rawBody &&
            typeof (rawBody as { accountId?: unknown }).accountId === 'string'
              ? (rawBody as { accountId: string }).accountId
              : (url.searchParams.get('accountId') ?? '');
          const parsed = AgentOutboxAccountQuerySchema.parse({ accountId: candidateAccountId });
          sendJson(res, 200, this.core.agentCancelOutbox(token, parsed.accountId, outboxId));
          return;
        }
      }

      // GET /v1/mandates?accountId=...
      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.mandatesList) {
        if (url.searchParams.has('expiringWithinDays')) {
          throw new GatewayError(
            'ERR_VALIDATION',
            "Query parameter 'expiringWithinDays' is not supported on Agent API",
            { field: 'expiringWithinDays' },
          );
        }
        const checkAliasId = url.searchParams.get('checkAliasId') ?? undefined;
        const checkAction = url.searchParams.get('checkAction') ?? undefined;
        const checkMandateId = url.searchParams.get('checkMandateId') ?? undefined;
        const hasCheck =
          checkAliasId !== undefined ||
          checkAction !== undefined ||
          checkMandateId !== undefined;
        const parsed = WaMandatesListInputSchema.parse({
          accountId: url.searchParams.get('accountId') ?? '',
          ...(hasCheck
            ? {
                check: {
                  ...(checkAliasId !== undefined ? { aliasId: checkAliasId } : {}),
                  ...(checkAction !== undefined ? { action: checkAction } : {}),
                  ...(checkMandateId !== undefined ? { mandateId: checkMandateId } : {}),
                },
              }
            : {}),
        });
        sendJson(res, 200, this.core.agentListMandates(token, parsed.accountId, parsed.check));
        return;
      }

      // POST /v1/media/stage
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.mediaStage) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes);
        const parsed = RawMediaStageRequestSchema.parse(rawBody);
        sendJson(res, 200, this.core.agentStageMedia(token, parsed));
        return;
      }

      // POST /v1/media/download
      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.mediaDownload) {
        const rawBody = await readJsonBody(req, this.maxBodyBytes);
        const parsed = WaMediaDownloadInputSchema.parse(rawBody);
        const result = await this.core.agentDownloadMedia(token, parsed);
        sendJson(res, 200, result);
        return;
      }

      throw new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    } catch (err) {
      sendErrorResponse(res, err);
    }
  }
}
