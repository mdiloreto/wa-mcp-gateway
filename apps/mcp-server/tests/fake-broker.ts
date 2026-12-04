import { createHash } from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  AGENT_API_V1_PATHS,
  GatewayError,
  hasScopeForTool,
  MAX_AGENT_MEDIA_BYTES,
  sanitizeUntrustedInboundFields,
  type AgentAccountSummary,
  type AgentAlias,
  type AgentMessage,
  type AllowedMediaMimeType,
  type Mandate,
  type McpToolName,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';

export interface FakeTokenRecord {
  readonly tokenId: string;
  active: boolean;
  readonly accountIds: string[];
  readonly scopes: TokenScope[];
  tainted: boolean;
  readonly expiresAt: string | null;
}

export interface FakeInboundMedia {
  readonly messageId: string;
  readonly accountId: string;
  readonly mimeType: AllowedMediaMimeType;
  readonly fileName: string;
  readonly bytes: Buffer;
}

export interface FakeBrokerStats {
  introspectCalls: number;
  toolApiCalls: { method: string; path: string; tokenId: string }[];
  activeWaiters: number;
  abortedWaiters: number;
}

export interface FakeBrokerServer {
  readonly baseUrl: string;
  readonly stats: FakeBrokerStats;
  readonly tokens: Map<string, FakeTokenRecord>;
  readonly accounts: Map<string, AgentAccountSummary>;
  readonly aliases: Map<string, AgentAlias[]>;
  readonly messages: Map<string, AgentMessage[]>;
  readonly mandates: Map<string, Mandate[]>;
  readonly inboundMedia: Map<string, FakeInboundMedia>;
  waitBehavior: 'immediate' | 'timeout_fast' | 'hang_until_abort';
  simulatedDelayMsByToken: Map<string, number>;
  returnUnsanitizedMessageOnce: boolean;
  stop(): Promise<void>;
}

function writeJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function writeError(res: ServerResponse, err: GatewayError): void {
  writeJson(res, err.httpStatus, err.toEnvelope());
}

async function readBodyJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (text.length === 0) {
    return {};
  }
  return JSON.parse(text) as unknown;
}

function extractBearer(req: IncomingMessage): string | null {
  const header = req.headers.authorization;
  if (typeof header !== 'string') {
    return null;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match?.[1] ?? null;
}

export async function startFakeBrokerServer(): Promise<FakeBrokerServer> {
  const tokens = new Map<string, FakeTokenRecord>();
  const accounts = new Map<string, AgentAccountSummary>();
  const aliases = new Map<string, AgentAlias[]>();
  const messages = new Map<string, AgentMessage[]>();
  const mandates = new Map<string, Mandate[]>();
  const inboundMedia = new Map<string, FakeInboundMedia>();
  const simulatedDelayMsByToken = new Map<string, number>();

  const stats: FakeBrokerStats = {
    introspectCalls: 0,
    toolApiCalls: [],
    activeWaiters: 0,
    abortedWaiters: 0,
  };

  let waitBehavior: 'immediate' | 'timeout_fast' | 'hang_until_abort' = 'immediate';
  let returnUnsanitizedMessageOnce = false;
  let outboxCounter = 0;

  const authorize = (
    req: IncomingMessage,
    res: ServerResponse,
    requiredTool?: McpToolName,
  ): FakeTokenRecord | null => {
    const rawToken = extractBearer(req);
    if (rawToken === null) {
      writeError(res, new GatewayError('ERR_UNAUTHORIZED', 'Missing bearer token'));
      return null;
    }
    const record = tokens.get(rawToken);
    if (!record?.active) {
      writeError(res, new GatewayError('ERR_UNAUTHORIZED', 'Invalid or revoked token'));
      return null;
    }
    if (requiredTool !== undefined && !hasScopeForTool(record.scopes, requiredTool)) {
      writeError(
        res,
        new GatewayError('ERR_POLICY_DENIED', `Token lacks scope for ${requiredTool}`),
      );
      return null;
    }
    return record;
  };

  const checkAccountScope = (
    token: FakeTokenRecord,
    accountId: string,
    res: ServerResponse,
  ): boolean => {
    if (!token.accountIds.includes(accountId)) {
      writeError(res, new GatewayError('ERR_NOT_FOUND', 'Account not found'));
      return false;
    }
    return true;
  };

  const maybeDelay = async (tokenId: string): Promise<void> => {
    const delayMs = simulatedDelayMsByToken.get(tokenId);
    if (delayMs !== undefined && delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  };

  const server = http.createServer((req, res) => {
    void (async () => {
      const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      const pathname = parsedUrl.pathname;
      const method = req.method ?? 'GET';

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.tokenIntrospect) {
        stats.introspectCalls += 1;
        const token = authorize(req, res);
        if (token === null) {
          return;
        }
        writeJson(res, 200, {
          active: token.active,
          tokenId: token.tokenId,
          accountIds: token.accountIds,
          scopes: token.scopes,
          tainted: token.tainted,
          expiresAt: token.expiresAt,
        });
        return;
      }

      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.accountsList) {
        const token = authorize(req, res, 'wa_accounts_list');
        if (token === null) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        await maybeDelay(token.tokenId);
        const visible = token.accountIds
          .map((id) => accounts.get(id))
          .filter((a): a is AgentAccountSummary => a !== undefined);
        writeJson(res, 200, { accounts: visible });
        return;
      }

      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.aliasesList) {
        const token = authorize(req, res, 'wa_aliases_list');
        if (token === null) {
          return;
        }
        const accountId = parsedUrl.searchParams.get('accountId') ?? '';
        if (!checkAccountScope(token, accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        await maybeDelay(token.tokenId);
        writeJson(res, 200, { accountId, aliases: aliases.get(accountId) ?? [] });
        return;
      }

      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.messagesList) {
        const token = authorize(req, res, 'wa_messages_list');
        if (token === null) {
          return;
        }
        const accountId = parsedUrl.searchParams.get('accountId') ?? '';
        if (!checkAccountScope(token, accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        await maybeDelay(token.tokenId);
        const list = messages.get(accountId) ?? [];
        const nextCursor = list.length > 0 ? (list[list.length - 1]?.cursor ?? null) : null;
        writeJson(res, 200, { accountId, messages: list, nextCursor });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.messagesWait) {
        const token = authorize(req, res, 'wa_messages_wait');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as {
          accountId: string;
          cursor?: string;
          timeoutSeconds?: number;
        };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });

        if (waitBehavior === 'timeout_fast') {
          // Empty wait timeout MUST NOT mutate token taint.
          await new Promise((resolve) => setTimeout(resolve, 30));
          writeJson(res, 200, {
            accountId: body.accountId,
            messages: [],
            cursor: body.cursor ?? 'cur-0',
            timedOut: true,
          });
          return;
        }

        if (waitBehavior === 'hang_until_abort') {
          stats.activeWaiters += 1;
          await new Promise<void>((resolve) => {
            const onClose = (): void => {
              if (!res.writableEnded) {
                stats.abortedWaiters += 1;
              }
              stats.activeWaiters = Math.max(0, stats.activeWaiters - 1);
              resolve();
            };
            res.once('close', onClose);
          });
          return;
        }

        let list = messages.get(body.accountId) ?? [];
        if (returnUnsanitizedMessageOnce) {
          returnUnsanitizedMessageOnce = false;
          list = [
            {
              messageId: 'msg-dirty-1',
              accountId: body.accountId,
              aliasId: 'alias-1',
              direction: 'inbound',
              timestamp: '2026-12-03T12:00:00Z',
              cursor: 'cur-dirty-1',
              untrusted: true,
              fields: {
                untrusted: true,
                truncated: false,
                text: {
                  untrusted: true,
                  value: 'Hello\u202Eevil\u200Bworld\u{E0041}',
                  truncated: false,
                },
                pushName: {
                  untrusted: true,
                  value: 'Bob\uFEFF\u202A',
                  truncated: false,
                },
              },
            },
          ];
        }
        const cursor = list.length > 0 ? (list[list.length - 1]?.cursor ?? body.cursor ?? null) : (body.cursor ?? null);
        writeJson(res, 200, {
          accountId: body.accountId,
          messages: list,
          cursor,
          timedOut: false,
        });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.sendText) {
        const token = authorize(req, res, 'wa_send_text');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as { accountId: string; text: string };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        await maybeDelay(token.tokenId);
        outboxCounter += 1;
        writeJson(res, 200, {
          outboxId: `outbox-${token.tokenId}-${outboxCounter}`,
          status: token.tainted ? 'pending_approval' : 'queued',
          ...(token.tainted ? { approvalReason: 'lethal_trifecta' } : {}),
          replayed: false,
        });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.sendMedia) {
        const token = authorize(req, res, 'wa_send_media');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as { accountId: string };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        outboxCounter += 1;
        writeJson(res, 200, {
          outboxId: `outbox-media-${outboxCounter}`,
          status: 'pending_approval',
          approvalReason: 'media_send',
          replayed: false,
        });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.sendMenuReply) {
        const token = authorize(req, res, 'wa_menu_reply');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as { accountId: string };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        outboxCounter += 1;
        writeJson(res, 200, {
          outboxId: `outbox-menu-${outboxCounter}`,
          status: 'queued',
          replayed: false,
        });
        return;
      }

      if (method === 'GET' && pathname === AGENT_API_V1_PATHS.mandatesList) {
        const token = authorize(req, res, 'wa_mandates_list');
        if (token === null) {
          return;
        }
        const accountId = parsedUrl.searchParams.get('accountId') ?? '';
        if (!checkAccountScope(token, accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        writeJson(res, 200, { accountId, mandates: mandates.get(accountId) ?? [] });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.mediaStage) {
        const token = authorize(req, res, 'wa_media_stage');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as {
          accountId: string;
          mimeType: AllowedMediaMimeType;
          fileName: string;
          contentBase64: string;
        };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        const decoded = Buffer.from(body.contentBase64, 'base64');
        if (decoded.byteLength > MAX_AGENT_MEDIA_BYTES) {
          writeError(
            res,
            new GatewayError(
              'ERR_MEDIA_TOO_LARGE',
              `Decoded media size ${decoded.byteLength} exceeds ${MAX_AGENT_MEDIA_BYTES} bytes`,
              { sizeBytes: decoded.byteLength, maxBytes: MAX_AGENT_MEDIA_BYTES },
            ),
          );
          return;
        }
        if (
          body.mimeType === 'application/pdf' &&
          !decoded.subarray(0, 5).equals(Buffer.from('%PDF-'))
        ) {
          writeError(
            res,
            new GatewayError('ERR_MEDIA_INVALID', 'PDF magic bytes verification failed'),
          );
          return;
        }
        const sha256 = createHash('sha256').update(decoded).digest('hex');
        writeJson(res, 200, {
          mediaRef: `mref_${sha256.slice(0, 16)}`,
          mimeType: body.mimeType,
          sha256,
          sizeBytes: decoded.byteLength,
          fileName: body.fileName,
          expiresAt: '2026-12-04T12:00:00Z',
        });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.mediaDownload) {
        const token = authorize(req, res, 'wa_media_download');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as { accountId: string; messageId: string };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        const item = inboundMedia.get(body.messageId);
        if (item?.accountId !== body.accountId) {
          writeError(res, new GatewayError('ERR_NOT_FOUND', 'Inbound media not found'));
          return;
        }
        if (item.bytes.byteLength > MAX_AGENT_MEDIA_BYTES) {
          writeError(
            res,
            new GatewayError(
              'ERR_MEDIA_TOO_LARGE',
              `Inbound media exceeds ${MAX_AGENT_MEDIA_BYTES} bytes`,
            ),
          );
          return;
        }
        // Durable taint recorded on download.
        token.tainted = true;
        const sha256 = createHash('sha256').update(item.bytes).digest('hex');
        writeJson(res, 200, {
          messageId: item.messageId,
          mimeType: item.mimeType,
          sha256,
          sizeBytes: item.bytes.byteLength,
          fileName: item.fileName,
          contentBase64: item.bytes.toString('base64'),
        });
        return;
      }

      const outboxCancelMatch = /^\/v1\/outbox\/([^/]+)\/cancel$/.exec(pathname);
      if (method === 'POST' && outboxCancelMatch !== null) {
        const token = authorize(req, res, 'wa_outbox_cancel');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as { accountId: string };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        const outboxId = decodeURIComponent(outboxCancelMatch[1] ?? '');
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        writeJson(res, 200, {
          outboxId,
          status: 'cancelled',
          cancelReason: 'agent_cancelled',
        });
        return;
      }

      const outboxStatusMatch = /^\/v1\/outbox\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && outboxStatusMatch !== null) {
        const token = authorize(req, res, 'wa_outbox_status');
        if (token === null) {
          return;
        }
        const accountId = parsedUrl.searchParams.get('accountId') ?? '';
        if (!checkAccountScope(token, accountId, res)) {
          return;
        }
        const outboxId = decodeURIComponent(outboxStatusMatch[1] ?? '');
        stats.toolApiCalls.push({ method, path: pathname, tokenId: token.tokenId });
        writeJson(res, 200, {
          item: {
            outboxId,
            accountId,
            aliasId: 'alias-1',
            action: 'send:text',
            status: 'delivered',
            messageId: 'wa-msg-1234',
            createdAt: '2026-12-03T12:00:00Z',
            updatedAt: '2026-12-03T12:00:02Z',
          },
        });
        return;
      }

      writeError(res, new GatewayError('ERR_NOT_FOUND', `Unknown broker route ${method} ${pathname}`));
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  // Seed default fixtures used across tests.
  accounts.set('acct-a', {
    id: 'acct-a',
    displayName: 'Account Alpha',
    status: 'connected',
    policyProfiles: ['mandate-scoped'],
    linkedAt: '2026-12-01T10:00:00Z',
  });
  accounts.set('acct-b', {
    id: 'acct-b',
    displayName: 'Account Beta',
    status: 'connected',
    policyProfiles: ['read-only'],
    linkedAt: '2026-12-02T10:00:00Z',
  });

  aliases.set('acct-a', [
    {
      id: 'alias-a1',
      accountId: 'acct-a',
      alias: 'alice',
      type: 'dm',
      displayName: 'Alice',
      allowlisted: true,
    },
  ]);
  aliases.set('acct-b', [
    {
      id: 'alias-b1',
      accountId: 'acct-b',
      alias: 'bob',
      type: 'dm',
      displayName: 'Bob',
      allowlisted: true,
    },
  ]);

  messages.set('acct-a', [
    {
      messageId: 'msg-a1',
      accountId: 'acct-a',
      aliasId: 'alias-a1',
      direction: 'inbound',
      timestamp: '2026-12-03T10:00:00Z',
      cursor: 'cur-a1',
      untrusted: true,
      fields: sanitizeUntrustedInboundFields({ text: 'Hello from Alice', pushName: 'Alice' }),
    },
  ]);
  messages.set('acct-b', [
    {
      messageId: 'msg-b1',
      accountId: 'acct-b',
      aliasId: 'alias-b1',
      direction: 'inbound',
      timestamp: '2026-12-03T10:01:00Z',
      cursor: 'cur-b1',
      untrusted: true,
      fields: sanitizeUntrustedInboundFields({ text: 'Hello from Bob', pushName: 'Bob' }),
    },
  ]);

  mandates.set('acct-a', [
    {
      id: 'mandate-a1',
      version: 1,
      previousMandateId: null,
      accountId: 'acct-a',
      tokenIds: ['tok-a'],
      aliasIds: ['alias-a1'],
      actions: ['send:text', 'send:media', 'send:menu', 'media:download'],
      budgetTotal: 10,
      budgetRemaining: 8,
      expiresAt: '2026-12-10T00:00:00Z',
      revokedAt: null,
      approvalMode: 'required',
      createdAt: '2026-12-01T00:00:00Z',
    },
  ]);

  return {
    baseUrl,
    stats,
    tokens,
    accounts,
    aliases,
    messages,
    mandates,
    inboundMedia,
    simulatedDelayMsByToken,
    get waitBehavior() {
      return waitBehavior;
    },
    set waitBehavior(value) {
      waitBehavior = value;
    },
    get returnUnsanitizedMessageOnce() {
      return returnUnsanitizedMessageOnce;
    },
    set returnUnsanitizedMessageOnce(value) {
      returnUnsanitizedMessageOnce = value;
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
