import type { z } from 'zod';
import {
  AGENT_API_V1_PATHS,
  AgentTokenIntrospectResponseSchema,
  buildOutboxCancelPath,
  buildOutboxStatusPath,
  ErrorEnvelopeSchema,
  GatewayError,
  MAX_WAIT_TIMEOUT_SECONDS,
  WaAccountsListOutputSchema,
  WaAliasesListOutputSchema,
  WaMandatesListOutputSchema,
  WaMediaDownloadOutputSchema,
  WaMediaStageOutputSchema,
  WaMenuReplyOutputSchema,
  WaMessagesListOutputSchema,
  WaMessagesWaitOutputSchema,
  WaOutboxCancelOutputSchema,
  WaOutboxStatusOutputSchema,
  WaSendMediaOutputSchema,
  WaSendTextOutputSchema,
  type TokenIntrospectResponse,
  type WaAccountsListOutput,
  type WaAliasesListInput,
  type WaAliasesListOutput,
  type WaMandatesListInput,
  type WaMandatesListOutput,
  type WaMediaDownloadInput,
  type WaMediaDownloadOutput,
  type WaMediaStageInput,
  type WaMediaStageOutput,
  type WaMenuReplyInput,
  type WaMenuReplyOutput,
  type WaMessagesListInput,
  type WaMessagesListOutput,
  type WaMessagesWaitInput,
  type WaMessagesWaitOutput,
  type WaOutboxCancelInput,
  type WaOutboxCancelOutput,
  type WaOutboxStatusInput,
  type WaOutboxStatusOutput,
  type WaSendMediaInput,
  type WaSendMediaOutput,
  type WaSendTextInput,
  type WaSendTextOutput,
} from '@wa-mcp-gateway/core-contracts';

export const DEFAULT_BROKER_TIMEOUT_MS = 15_000;
export const DEFAULT_BROKER_WAIT_TIMEOUT_MS = 55_000;
export const DEFAULT_BROKER_MEDIA_TIMEOUT_MS = 30_000;

export interface BrokerAgentClientOptions {
  readonly baseUrl: string;
  readonly defaultTimeoutMs?: number;
  readonly waitTimeoutMs?: number;
  readonly mediaTimeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

export interface BrokerRequestOptions {
  readonly signal?: AbortSignal;
}

export interface BrokerAgentClient {
  introspectToken(
    bearerToken: string,
    options?: BrokerRequestOptions,
  ): Promise<TokenIntrospectResponse>;
  listAccounts(
    bearerToken: string,
    options?: BrokerRequestOptions,
  ): Promise<WaAccountsListOutput>;
  listAliases(
    bearerToken: string,
    input: WaAliasesListInput,
    options?: BrokerRequestOptions,
  ): Promise<WaAliasesListOutput>;
  listMessages(
    bearerToken: string,
    input: WaMessagesListInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMessagesListOutput>;
  waitMessages(
    bearerToken: string,
    input: WaMessagesWaitInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMessagesWaitOutput>;
  sendText(
    bearerToken: string,
    input: WaSendTextInput,
    options?: BrokerRequestOptions,
  ): Promise<WaSendTextOutput>;
  sendMedia(
    bearerToken: string,
    input: WaSendMediaInput,
    options?: BrokerRequestOptions,
  ): Promise<WaSendMediaOutput>;
  sendMenuReply(
    bearerToken: string,
    input: WaMenuReplyInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMenuReplyOutput>;
  getOutboxStatus(
    bearerToken: string,
    input: WaOutboxStatusInput,
    options?: BrokerRequestOptions,
  ): Promise<WaOutboxStatusOutput>;
  cancelOutbox(
    bearerToken: string,
    input: WaOutboxCancelInput,
    options?: BrokerRequestOptions,
  ): Promise<WaOutboxCancelOutput>;
  listMandates(
    bearerToken: string,
    input: WaMandatesListInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMandatesListOutput>;
  stageMedia(
    bearerToken: string,
    input: WaMediaStageInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMediaStageOutput>;
  downloadMedia(
    bearerToken: string,
    input: WaMediaDownloadInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMediaDownloadOutput>;
}

function normalizeBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Invalid brokerBaseUrl');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new GatewayError('ERR_VALIDATION', 'brokerBaseUrl must use http or https protocol');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new GatewayError('ERR_VALIDATION', 'brokerBaseUrl must not contain embedded credentials');
  }
  return parsed.toString().replace(/\/+$/, '');
}

function mapFallbackHttpStatusToError(status: number): GatewayError {
  switch (status) {
    case 400:
      return new GatewayError('ERR_VALIDATION', 'Broker rejected request parameters');
    case 401:
      return new GatewayError('ERR_UNAUTHORIZED', 'Capability token is invalid or revoked');
    case 403:
      return new GatewayError('ERR_FORBIDDEN', 'Access to the requested resource is forbidden');
    case 404:
      return new GatewayError('ERR_NOT_FOUND', 'Requested resource was not found');
    case 409:
      return new GatewayError('ERR_IDEMPOTENCY_CONFLICT', 'Broker reported resource conflict');
    case 413:
      return new GatewayError('ERR_PAYLOAD_TOO_LARGE', 'Broker rejected oversized payload');
    case 422:
      return new GatewayError('ERR_VALIDATION', 'Broker rejected unprocessable request');
    case 429:
      return new GatewayError('ERR_RATE_LIMITED', 'Broker rate limit exceeded');
    case 501:
      return new GatewayError('ERR_UNSUPPORTED_OPERATION', 'Operation not supported');
    default:
      return new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'Broker service unavailable');
  }
}

function isReadonlyStringArray(
  value: string | number | readonly string[],
): value is readonly string[] {
  return Array.isArray(value);
}

function buildQueryPath(
  basePath: string,
  params: Record<string, string | number | readonly string[] | undefined>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined) {
      continue;
    }
    if (isReadonlyStringArray(value)) {
      for (const entry of value) {
        search.append(key, entry);
      }
    } else {
      search.set(key, String(value));
    }
  }
  const qs = search.toString();
  return qs.length > 0 ? `${basePath}?${qs}` : basePath;
}

export class HttpBrokerAgentClient implements BrokerAgentClient {
  private readonly baseUrl: string;
  private readonly defaultTimeoutMs: number;
  private readonly waitTimeoutMs: number;
  private readonly mediaTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  public constructor(options: BrokerAgentClientOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_BROKER_TIMEOUT_MS;
    this.waitTimeoutMs = options.waitTimeoutMs ?? DEFAULT_BROKER_WAIT_TIMEOUT_MS;
    this.mediaTimeoutMs = options.mediaTimeoutMs ?? DEFAULT_BROKER_MEDIA_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;

    if (!Number.isFinite(this.defaultTimeoutMs) || this.defaultTimeoutMs <= 0) {
      throw new GatewayError('ERR_VALIDATION', 'defaultTimeoutMs must be a positive number');
    }
    if (
      !Number.isFinite(this.waitTimeoutMs) ||
      this.waitTimeoutMs <= MAX_WAIT_TIMEOUT_SECONDS * 1000
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `waitTimeoutMs must be strictly greater than ${MAX_WAIT_TIMEOUT_SECONDS * 1000} ms`,
      );
    }
    if (!Number.isFinite(this.mediaTimeoutMs) || this.mediaTimeoutMs <= 0) {
      throw new GatewayError('ERR_VALIDATION', 'mediaTimeoutMs must be a positive number');
    }
  }

  public async introspectToken(
    bearerToken: string,
    options?: BrokerRequestOptions,
  ): Promise<TokenIntrospectResponse> {
    const result = await this.request(
      'POST',
      AGENT_API_V1_PATHS.tokenIntrospect,
      bearerToken,
      {},
      AgentTokenIntrospectResponseSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
    if (!result.active) {
      throw new GatewayError('ERR_UNAUTHORIZED', 'Capability token is inactive or revoked');
    }
    return result;
  }

  public async listAccounts(
    bearerToken: string,
    options?: BrokerRequestOptions,
  ): Promise<WaAccountsListOutput> {
    return this.request(
      'GET',
      AGENT_API_V1_PATHS.accountsList,
      bearerToken,
      undefined,
      WaAccountsListOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async listAliases(
    bearerToken: string,
    input: WaAliasesListInput,
    options?: BrokerRequestOptions,
  ): Promise<WaAliasesListOutput> {
    return this.request(
      'GET',
      buildQueryPath(AGENT_API_V1_PATHS.aliasesList, {
        accountId: input.accountId,
        limit: input.limit,
        cursor: input.cursor,
      }),
      bearerToken,
      undefined,
      WaAliasesListOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async listMessages(
    bearerToken: string,
    input: WaMessagesListInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMessagesListOutput> {
    return this.request(
      'GET',
      buildQueryPath(AGENT_API_V1_PATHS.messagesList, {
        accountId: input.accountId,
        aliasId: input.aliasId,
        aliasIds: input.aliasIds,
        order: input.order,
        search: input.search,
        cursor: input.cursor,
        limit: input.limit,
      }),
      bearerToken,
      undefined,
      WaMessagesListOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async waitMessages(
    bearerToken: string,
    input: WaMessagesWaitInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMessagesWaitOutput> {
    return this.request(
      'POST',
      AGENT_API_V1_PATHS.messagesWait,
      bearerToken,
      input,
      WaMessagesWaitOutputSchema,
      this.waitTimeoutMs,
      options?.signal,
    );
  }

  public async sendText(
    bearerToken: string,
    input: WaSendTextInput,
    options?: BrokerRequestOptions,
  ): Promise<WaSendTextOutput> {
    return this.request(
      'POST',
      AGENT_API_V1_PATHS.sendText,
      bearerToken,
      input,
      WaSendTextOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async sendMedia(
    bearerToken: string,
    input: WaSendMediaInput,
    options?: BrokerRequestOptions,
  ): Promise<WaSendMediaOutput> {
    return this.request(
      'POST',
      AGENT_API_V1_PATHS.sendMedia,
      bearerToken,
      input,
      WaSendMediaOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async sendMenuReply(
    bearerToken: string,
    input: WaMenuReplyInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMenuReplyOutput> {
    return this.request(
      'POST',
      AGENT_API_V1_PATHS.sendMenuReply,
      bearerToken,
      input,
      WaMenuReplyOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async getOutboxStatus(
    bearerToken: string,
    input: WaOutboxStatusInput,
    options?: BrokerRequestOptions,
  ): Promise<WaOutboxStatusOutput> {
    return this.request(
      'GET',
      buildQueryPath(buildOutboxStatusPath(input.outboxId), { accountId: input.accountId }),
      bearerToken,
      undefined,
      WaOutboxStatusOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async cancelOutbox(
    bearerToken: string,
    input: WaOutboxCancelInput,
    options?: BrokerRequestOptions,
  ): Promise<WaOutboxCancelOutput> {
    return this.request(
      'POST',
      buildOutboxCancelPath(input.outboxId),
      bearerToken,
      { accountId: input.accountId },
      WaOutboxCancelOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async listMandates(
    bearerToken: string,
    input: WaMandatesListInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMandatesListOutput> {
    return this.request(
      'GET',
      buildQueryPath(AGENT_API_V1_PATHS.mandatesList, {
        accountId: input.accountId,
        checkAliasId: input.check?.aliasId,
        checkAction: input.check?.action,
        checkMandateId: input.check?.mandateId,
      }),
      bearerToken,
      undefined,
      WaMandatesListOutputSchema,
      this.defaultTimeoutMs,
      options?.signal,
    );
  }

  public async stageMedia(
    bearerToken: string,
    input: WaMediaStageInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMediaStageOutput> {
    return this.request(
      'POST',
      AGENT_API_V1_PATHS.mediaStage,
      bearerToken,
      input,
      WaMediaStageOutputSchema,
      this.mediaTimeoutMs,
      options?.signal,
    );
  }

  public async downloadMedia(
    bearerToken: string,
    input: WaMediaDownloadInput,
    options?: BrokerRequestOptions,
  ): Promise<WaMediaDownloadOutput> {
    return this.request(
      'POST',
      AGENT_API_V1_PATHS.mediaDownload,
      bearerToken,
      input,
      WaMediaDownloadOutputSchema,
      this.mediaTimeoutMs,
      options?.signal,
    );
  }

  private async request<T extends z.ZodType>(
    method: 'GET' | 'POST',
    pathWithQuery: string,
    bearerToken: string,
    body: unknown,
    responseSchema: T,
    timeoutMs: number,
    callerSignal?: AbortSignal,
  ): Promise<z.infer<T>> {
    const url = `${this.baseUrl}${pathWithQuery}`;
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal =
      callerSignal !== undefined ? AbortSignal.any([callerSignal, timeoutSignal]) : timeoutSignal;

    const headers: Record<string, string> = {
      Accept: 'application/json',
      Authorization: `Bearer ${bearerToken}`,
    };

    const init: RequestInit = {
      method,
      headers,
      signal,
    };

    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body ?? {});
    }

    let response: Response;
    try {
      response = await this.fetchImpl(url, init);
    } catch (err: unknown) {
      if (callerSignal?.aborted) {
        throw err;
      }
      throw new GatewayError(
        'ERR_TRANSPORT_DISCONNECTED',
        'Failed to reach broker Agent HTTP API',
      );
    }

    let parsedJson: unknown;
    try {
      parsedJson = await response.json();
    } catch {
      if (!response.ok) {
        throw mapFallbackHttpStatusToError(response.status);
      }
      throw new GatewayError('ERR_VALIDATION', 'Broker returned malformed JSON response');
    }

    if (!response.ok) {
      const envelope = ErrorEnvelopeSchema.safeParse(parsedJson);
      if (envelope.success) {
        throw new GatewayError(
          envelope.data.code,
          envelope.data.message,
          envelope.data.details,
        );
      }
      throw mapFallbackHttpStatusToError(response.status);
    }

    const validated = responseSchema.safeParse(parsedJson);
    if (!validated.success) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Broker response failed core-contracts schema validation',
      );
    }

    return validated.data;
  }
}

export function createBrokerAgentClient(options: BrokerAgentClientOptions): BrokerAgentClient {
  return new HttpBrokerAgentClient(options);
}
