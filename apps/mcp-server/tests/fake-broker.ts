import { createHash } from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  AGENT_API_V1_PATHS,
  GATEWAY_V1_1_CAPABILITIES,
  GatewayError,
  agentDownloadByteCap,
  hasScopeForTool,
  MAX_AGENT_MEDIA_BYTES,
  resolveRequestedAliasFilter,
  sanitizeUntrustedInboundFields,
  type AgentAccountSummary,
  type AgentAlias,
  type AgentMessage,
  type AllowedMediaMimeType,
  type Mandate,
  type McpToolName,
  type OutboxStatus,
  type TokenScope,
} from '@wa-mcp-gateway/core-contracts';

export interface FakeTokenRecord {
  readonly tokenId: string;
  active: boolean;
  readonly accountIds: string[];
  readonly scopes: TokenScope[];
  tainted: boolean;
  readonly expiresAt: string | null;
  readonly readAliasIds?: readonly string[] | null;
  readonly identityAliasIds?: readonly string[] | null;
  readonly principalId?: string;
}

export interface FakeInboundMedia {
  readonly messageId: string;
  readonly accountId: string;
  readonly aliasId?: string;
  readonly mimeType: AllowedMediaMimeType;
  readonly fileName: string;
  readonly bytes: Buffer;
}

export interface FakeOutboxRecord {
  readonly outboxId: string;
  readonly accountId: string;
  readonly aliasId: string;
  readonly ownerPrincipalId: string;
  readonly action: 'send:text' | 'send:media' | 'send:menu';
  readonly status: OutboxStatus;
  readonly messageId?: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface FakeBrokerToolCall {
  readonly method: string;
  readonly path: string;
  readonly query?: string;
  readonly body?: unknown;
  readonly tokenId: string;
}

export interface FakeCursorExpiredOverride {
  list?: { readonly cursorExpired: boolean; readonly nextCursor: string | null };
  wait?: { readonly cursorExpired: boolean; readonly cursor: string | null };
}

export interface FakeBrokerStats {
  introspectCalls: number;
  toolApiCalls: FakeBrokerToolCall[];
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
  readonly outboxItems: Map<string, FakeOutboxRecord>;
  readonly sendMessageIdByTool: Map<'wa_send_text' | 'wa_send_media' | 'wa_menu_reply', string>;
  readonly cursorExpiredOverride: FakeCursorExpiredOverride;
  gatewayCapabilities: readonly string[];
  waitBehavior: 'immediate' | 'timeout_fast' | 'hang_until_abort';
  simulatedDelayMsByToken: Map<string, number>;
  returnUnsanitizedMessageOnce: boolean;
  returnUnsanitizedMenuOptionsOnce: boolean;
  returnRawJidInMenuOnce: boolean;
  menuReplyUnsupportedError: {
    readonly message?: string;
    readonly details?: Record<string, unknown>;
  } | null;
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
  const outboxItems = new Map<string, FakeOutboxRecord>();
  const sendMessageIdByTool = new Map<'wa_send_text' | 'wa_send_media' | 'wa_menu_reply', string>();
  const cursorExpiredOverride: FakeCursorExpiredOverride = {};
  const simulatedDelayMsByToken = new Map<string, number>();

  const stats: FakeBrokerStats = {
    introspectCalls: 0,
    toolApiCalls: [],
    activeWaiters: 0,
    abortedWaiters: 0,
  };

  let gatewayCapabilities: readonly string[] = [...GATEWAY_V1_1_CAPABILITIES];
  let waitBehavior: 'immediate' | 'timeout_fast' | 'hang_until_abort' = 'immediate';
  let returnUnsanitizedMessageOnce = false;
  let returnUnsanitizedMenuOptionsOnce = false;
  let returnRawJidInMenuOnce = false;
  let menuReplyUnsupportedError: {
    readonly message?: string;
    readonly details?: Record<string, unknown>;
  } | null = null;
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

  const filterMessagesForToken = (
    token: FakeTokenRecord,
    allMessages: readonly AgentMessage[],
    requestedAliases: readonly string[] | undefined,
    res: ServerResponse,
  ): AgentMessage[] | null => {
    const readScope = token.readAliasIds ?? null;
    if (readScope !== null) {
      const allowedSet = new Set(readScope);
      if (requestedAliases !== undefined) {
        for (const requestedAlias of requestedAliases) {
          if (!allowedSet.has(requestedAlias)) {
            writeError(
              res,
              new GatewayError('ERR_FORBIDDEN', 'Access to the requested alias is forbidden'),
            );
            return null;
          }
        }
        const reqSet = new Set(requestedAliases);
        return allMessages.filter((m) => reqSet.has(m.aliasId));
      }
      return allMessages.filter((m) => allowedSet.has(m.aliasId));
    }

    if (requestedAliases !== undefined) {
      const reqSet = new Set(requestedAliases);
      return allMessages.filter((m) => reqSet.has(m.aliasId));
    }
    return [...allMessages];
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
          readAliasIds: token.readAliasIds ?? null,
          identityAliasIds: token.identityAliasIds ?? null,
          ...(token.principalId !== undefined ? { principalId: token.principalId } : {}),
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
        writeJson(res, 200, {
          accounts: visible,
          gatewayCapabilities: [...gatewayCapabilities],
          readAliasIds: token.readAliasIds !== undefined ? token.readAliasIds : null,
          identityAliasIds: token.identityAliasIds !== undefined ? token.identityAliasIds : null,
        });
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
        stats.toolApiCalls.push({
          method,
          path: pathname,
          query: parsedUrl.search,
          tokenId: token.tokenId,
        });
        await maybeDelay(token.tokenId);
        const accountAliases = aliases.get(accountId) ?? [];
        const readScope = token.readAliasIds ?? null;
        const visibleAliases =
          readScope !== null
            ? accountAliases.filter((a) => readScope.includes(a.id))
            : accountAliases;
        writeJson(res, 200, { accountId, aliases: visibleAliases });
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
        stats.toolApiCalls.push({
          method,
          path: pathname,
          query: parsedUrl.search,
          tokenId: token.tokenId,
        });
        await maybeDelay(token.tokenId);

        const aliasIdParam = parsedUrl.searchParams.get('aliasId') ?? undefined;
        const rawAliasIdsParams = parsedUrl.searchParams.getAll('aliasIds');
        const parsedAliasIds =
          rawAliasIdsParams.length > 0
            ? rawAliasIdsParams.flatMap((entry) => entry.split(',')).filter((s) => s.length > 0)
            : undefined;
        let requestedAliases: readonly string[] | undefined;
        try {
          requestedAliases = resolveRequestedAliasFilter({
            ...(aliasIdParam !== undefined ? { aliasId: aliasIdParam } : {}),
            ...(parsedAliasIds !== undefined ? { aliasIds: parsedAliasIds } : {}),
          });
        } catch (err: unknown) {
          if (err instanceof GatewayError) {
            writeError(res, err);
            return;
          }
          throw err;
        }

        const filtered = filterMessagesForToken(
          token,
          messages.get(accountId) ?? [],
          requestedAliases,
          res,
        );
        if (filtered === null) {
          return;
        }

        let responseMessages: unknown[] = filtered;
        if (returnRawJidInMenuOnce) {
          returnRawJidInMenuOnce = false;
          responseMessages = [
            {
              messageId: 'msg-rawjid-menu-1',
              accountId,
              aliasId: 'alias-a1',
              direction: 'inbound',
              origin: 'device',
              timestamp: '2026-12-03T12:00:00Z',
              cursor: 'cur-rawjid-1',
              untrusted: true,
              fields: sanitizeUntrustedInboundFields({ text: 'Choose an option' }),
              menuOptions: {
                untrusted: true,
                menuKind: 'buttons',
                options: [
                  {
                    id: 'opt_1',
                    label: { untrusted: true, value: 'Support', truncated: false },
                    rawJid: '15551234567@s.whatsapp.net',
                  },
                ],
                truncated: false,
              },
            },
          ];
        } else if (returnUnsanitizedMenuOptionsOnce) {
          returnUnsanitizedMenuOptionsOnce = false;
          responseMessages = [
            {
              messageId: 'msg-dirty-menu-list-1',
              accountId,
              aliasId: 'alias-a1',
              direction: 'inbound',
              origin: 'device',
              timestamp: '2026-12-03T12:00:00Z',
              cursor: 'cur-dirty-menu-1',
              untrusted: true,
              fields: sanitizeUntrustedInboundFields({ text: 'Pick an option' }),
              menuOptions: {
                untrusted: true,
                menuKind: 'native_flow',
                options: [
                  {
                    id: 'opt_\u200B1\u202E',
                    label: {
                      untrusted: true,
                      value: '\u202E\u{E0001}\u{E0048}\uFF23heck \uFB01le',
                      truncated: false,
                    },
                    description: {
                      untrusted: true,
                      value: 'View\u2066 plan\uFEFF',
                      truncated: false,
                    },
                  },
                  {
                    id: '\u200B\u202E   ',
                    label: { untrusted: true, value: 'Drop me', truncated: false },
                  },
                ],
                expiresAtHint: '2026-12-09T00:00:00Z\u200B',
                truncated: false,
              },
            },
          ];
        }

        const listOverride = cursorExpiredOverride.list;
        const nextCursor =
          listOverride !== undefined
            ? listOverride.nextCursor
            : filtered.length > 0
              ? (filtered[filtered.length - 1]?.cursor ?? null)
              : null;
        const cursorExpired = listOverride?.cursorExpired ?? false;
        writeJson(res, 200, { accountId, messages: responseMessages, nextCursor, cursorExpired });
        return;
      }

      if (method === 'POST' && pathname === AGENT_API_V1_PATHS.messagesWait) {
        const token = authorize(req, res, 'wa_messages_wait');
        if (token === null) {
          return;
        }
        const body = (await readBodyJson(req)) as {
          accountId: string;
          aliasId?: string;
          aliasIds?: string[];
          cursor?: string;
          timeoutSeconds?: number;
          limit?: number;
        };
        if (!checkAccountScope(token, body.accountId, res)) {
          return;
        }
        stats.toolApiCalls.push({
          method,
          path: pathname,
          body,
          tokenId: token.tokenId,
        });

        let requestedAliases: readonly string[] | undefined;
        try {
          requestedAliases = resolveRequestedAliasFilter({
            ...(body.aliasId !== undefined ? { aliasId: body.aliasId } : {}),
            ...(body.aliasIds !== undefined ? { aliasIds: body.aliasIds } : {}),
          });
        } catch (err: unknown) {
          if (err instanceof GatewayError) {
            writeError(res, err);
            return;
          }
          throw err;
        }

        const baseMessages = messages.get(body.accountId) ?? [];
        const filtered = filterMessagesForToken(token, baseMessages, requestedAliases, res);
        if (filtered === null) {
          return;
        }

        if (cursorExpiredOverride.wait !== undefined) {
          writeJson(res, 200, {
            accountId: body.accountId,
            messages: filtered,
            cursor: cursorExpiredOverride.wait.cursor,
            timedOut: false,
            cursorExpired: cursorExpiredOverride.wait.cursorExpired,
          });
          return;
        }

        if (waitBehavior === 'timeout_fast') {
          // Empty wait timeout MUST NOT mutate token taint.
          await new Promise((resolve) => setTimeout(resolve, 30));
          writeJson(res, 200, {
            accountId: body.accountId,
            messages: [],
            cursor: body.cursor ?? 'cur-0',
            timedOut: true,
            cursorExpired: false,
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

        let list = filtered;
        if (returnUnsanitizedMenuOptionsOnce) {
          returnUnsanitizedMenuOptionsOnce = false;
          list = [
            {
              messageId: 'msg-dirty-menu-wait-1',
              accountId: body.accountId,
              aliasId: 'alias-a1',
              direction: 'inbound',
              origin: 'device',
              timestamp: '2026-12-03T12:00:00Z',
              cursor: 'cur-dirty-menu-wait-1',
              untrusted: true,
              fields: sanitizeUntrustedInboundFields({ text: 'Choose' }),
              menuOptions: {
                untrusted: true,
                menuKind: 'list',
                options: [
                  {
                    id: 'row_\u200Bpay\u202E',
                    label: {
                      untrusted: true,
                      value: 'Pay\u202E \uFB01nal\u{E0041}',
                      truncated: false,
                    },
                    description: {
                      untrusted: true,
                      value: 'Instant\u200B transfer\uFEFF',
                      truncated: false,
                    },
                  },
                ],
                truncated: false,
              },
            },
          ];
        } else if (returnUnsanitizedMessageOnce) {
          returnUnsanitizedMessageOnce = false;
          list = [
            {
              messageId: 'msg-dirty-1',
              accountId: body.accountId,
              aliasId: 'alias-1',
              direction: 'inbound',
              origin: 'device',
              participantAliasId: 'als_user1',
              quotedMessageId: '3EB0123456',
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
          cursorExpired: false,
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
        stats.toolApiCalls.push({ method, path: pathname, body, tokenId: token.tokenId });
        await maybeDelay(token.tokenId);
        outboxCounter += 1;
        const messageId = sendMessageIdByTool.get('wa_send_text');
        writeJson(res, 200, {
          outboxId: `outbox-${token.tokenId}-${outboxCounter}`,
          status: token.tainted ? 'pending_approval' : 'queued',
          ...(messageId !== undefined ? { messageId } : {}),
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
        stats.toolApiCalls.push({ method, path: pathname, body, tokenId: token.tokenId });
        outboxCounter += 1;
        const messageId = sendMessageIdByTool.get('wa_send_media');
        writeJson(res, 200, {
          outboxId: `outbox-media-${outboxCounter}`,
          status: 'pending_approval',
          ...(messageId !== undefined ? { messageId } : {}),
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
        stats.toolApiCalls.push({ method, path: pathname, body, tokenId: token.tokenId });
        if (menuReplyUnsupportedError !== null) {
          writeError(
            res,
            new GatewayError(
              'ERR_UNSUPPORTED_OPERATION',
              menuReplyUnsupportedError.message ??
                'Native interactive menu reply is not supported for this menu kind; use wa_send_text instead',
              menuReplyUnsupportedError.details,
            ),
          );
          return;
        }
        outboxCounter += 1;
        const messageId = sendMessageIdByTool.get('wa_menu_reply');
        writeJson(res, 200, {
          outboxId: `outbox-menu-${outboxCounter}`,
          status: 'queued',
          ...(messageId !== undefined ? { messageId } : {}),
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
        stats.toolApiCalls.push({
          method,
          path: pathname,
          ...(parsedUrl.search.length > 0 ? { query: parsedUrl.search } : {}),
          tokenId: token.tokenId,
        });
        const checkAliasId = parsedUrl.searchParams.get('checkAliasId');
        const checkAction = parsedUrl.searchParams.get('checkAction');
        const checkMandateId = parsedUrl.searchParams.get('checkMandateId');
        const hasCheck =
          checkAliasId !== null || checkAction !== null || checkMandateId !== null;
        writeJson(res, 200, {
          accountId,
          mandates: mandates.get(accountId) ?? [],
          ...(hasCheck
            ? {
                check:
                  checkAliasId === 'alias-a1' && checkAction === 'send:text'
                    ? { decision: 'queued', authPath: 'open' }
                    : { decision: 'denied', errorCode: 'ERR_POLICY_DENIED' },
              }
            : {}),
        });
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
        stats.toolApiCalls.push({ method, path: pathname, body, tokenId: token.tokenId });
        const item = inboundMedia.get(body.messageId);
        const readScope = token.readAliasIds ?? null;
        if (readScope !== null) {
          if (
            item?.accountId !== body.accountId ||
            item.aliasId === undefined ||
            !readScope.includes(item.aliasId)
          ) {
            writeError(
              res,
              new GatewayError('ERR_FORBIDDEN', 'Access to the requested media is forbidden'),
            );
            return;
          }
        } else if (item?.accountId !== body.accountId) {
          writeError(res, new GatewayError('ERR_NOT_FOUND', 'Inbound media not found'));
          return;
        }
        const maxBytes = agentDownloadByteCap(item.mimeType);
        if (item.bytes.byteLength > maxBytes) {
          writeError(
            res,
            new GatewayError(
              'ERR_MEDIA_TOO_LARGE',
              `Inbound media exceeds ${maxBytes} bytes`,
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
        stats.toolApiCalls.push({
          method,
          path: pathname,
          query: parsedUrl.search,
          tokenId: token.tokenId,
        });
        const stored = outboxItems.get(outboxId);
        const readScope = token.readAliasIds ?? null;
        if (readScope !== null) {
          const callerPrincipal = token.principalId ?? token.tokenId;
          if (
            stored?.accountId !== accountId ||
            (stored.ownerPrincipalId !== callerPrincipal && !readScope.includes(stored.aliasId))
          ) {
            writeError(
              res,
              new GatewayError('ERR_FORBIDDEN', 'Access to the requested outbox item is forbidden'),
            );
            return;
          }
          writeJson(res, 200, {
            item: {
              outboxId: stored.outboxId,
              accountId: stored.accountId,
              aliasId: stored.aliasId,
              action: stored.action,
              status: stored.status,
              ...(stored.messageId !== undefined ? { messageId: stored.messageId } : {}),
              createdAt: stored.createdAt,
              updatedAt: stored.updatedAt,
            },
          });
          return;
        }
        if (stored?.accountId === accountId) {
          writeJson(res, 200, {
            item: {
              outboxId: stored.outboxId,
              accountId: stored.accountId,
              aliasId: stored.aliasId,
              action: stored.action,
              status: stored.status,
              ...(stored.messageId !== undefined ? { messageId: stored.messageId } : {}),
              createdAt: stored.createdAt,
              updatedAt: stored.updatedAt,
            },
          });
          return;
        }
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
    role: 'bot',
    status: 'connected',
    policyProfiles: ['mandate-scoped'],
    linkedAt: '2026-12-01T10:00:00Z',
  });
  accounts.set('acct-b', {
    id: 'acct-b',
    displayName: 'Account Beta',
    role: 'personal',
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
      origin: 'device',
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
      origin: 'device',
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
      rateLimit: null,
      rateUsedInWindow: null,
      expiringSoon: false,
      lowBudget: false,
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
    outboxItems,
    sendMessageIdByTool,
    cursorExpiredOverride,
    simulatedDelayMsByToken,
    get gatewayCapabilities() {
      return gatewayCapabilities;
    },
    set gatewayCapabilities(value) {
      gatewayCapabilities = value;
    },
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
    get returnUnsanitizedMenuOptionsOnce() {
      return returnUnsanitizedMenuOptionsOnce;
    },
    set returnUnsanitizedMenuOptionsOnce(value) {
      returnUnsanitizedMenuOptionsOnce = value;
    },
    get returnRawJidInMenuOnce() {
      return returnRawJidInMenuOnce;
    },
    set returnRawJidInMenuOnce(value) {
      returnRawJidInMenuOnce = value;
    },
    get menuReplyUnsupportedError() {
      return menuReplyUnsupportedError;
    },
    set menuReplyUnsupportedError(value) {
      menuReplyUnsupportedError = value;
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
