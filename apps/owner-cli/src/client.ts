import { request as httpRequest, type RequestOptions } from 'node:http';
import {
  ErrorEnvelopeSchema,
  GatewayError,
  type Account,
  type AccountMediaApproval,
  type AccountOpenApproval,
  type AccountReadMode,
  type AccountRole,
  type AccountSendQuota,
  type AccountStatus,
  type AccountWriteScope,
  type BatchStepUpOperation,
  type BlacklistScope,
  type ChatBlacklistEntry,
  type ElevationAction,
  type ElevationGrant,
  type ElevationRateLimit,
  type ElevationTargetMode,
  type MandateApprovalMode,
  type OutboxStatus,
  type OutboxStatusView,
  type OwnerStepUpCredential,
  type PermissionTier,
  type StepUpAcr,
  type StepUpFactorType,
  type TokenScope,
  type TokenWriteCeiling,
  type WebAuthnAssertion,
  type WebAuthnCoseAlgorithm,
  type WebAuthnPopAssertion,
} from '@wa-mcp-gateway/core-contracts';

export const DEFAULT_OWNER_SOCKET_PATH = '/run/wa-gateway/owner.sock';

export interface ValidatedLoopbackBridgeEndpoint {
  readonly baseUrl: string;
  readonly host: '127.0.0.1' | 'localhost';
  readonly port: number;
  readonly hostHeader: string;
}

export interface BridgePairResponse {
  readonly sessionSecret: string;
  readonly expiresAt: string;
  readonly ttlSeconds: number;
}

export interface OwnerStepUpChallengeResponse {
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: StepUpFactorType;
  readonly mode: 'factor' | 'oob_self_chat';
  readonly operation: string;
  readonly opHash: string;
  readonly expiresAt: string;
  readonly maxAttempts?: number;
  readonly deliveredViaSelfChat?: boolean;
  readonly webAuthnChallenge?: string;
  readonly rpId?: string;
  readonly credentialId?: string;
  readonly params?: unknown;
  readonly summary?: string;
  readonly verifiedAt?: string | null;
  readonly verifiedAcr?: StepUpAcr | null;
  readonly ownerNotified?: boolean;
}

export interface OwnerStepUpChallengeDetails {
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: StepUpFactorType;
  readonly operation: string;
  readonly opHash: string;
  readonly params: unknown;
  readonly summary: string;
  readonly expiresAt: string;
  readonly verifiedAt: string | null;
  readonly verifiedAcr: StepUpAcr | null;
  readonly consumedAt: string | null;
  readonly invalidatedAt: string | null;
  readonly webAuthnChallenge?: string;
  readonly rpId?: string;
  readonly credentialId?: string;
}

export interface OwnerStepUpAssertResponse {
  readonly challengeId: string;
  readonly operation: string;
  readonly opHash: string;
  readonly verifiedAt: string;
  readonly verifiedAcr: StepUpAcr;
  readonly verifiedExpiresAt: string;
}

export interface OwnerPasskeyPopChallengeResponse {
  readonly popChallengeId: string;
  readonly popChallenge: string;
  readonly rpId: string;
  readonly expiresAt: string;
}

export interface OwnerStepUpFactorView {
  readonly id: string;
  readonly factorType: StepUpFactorType;
  readonly label: string;
  readonly active: boolean;
  readonly createdAt: string;
  readonly revokedAt: string | null;
  readonly credentialId?: string;
  readonly rpId?: string;
  readonly coseAlgorithm?: WebAuthnCoseAlgorithm;
  readonly publicKeySpkiSha256?: string;
  readonly signCount?: number;
  readonly backupEligible?: boolean;
  readonly backupState?: boolean;
  readonly transports?: readonly string[];
}

export type OwnerFactorEnrollPayload =
  | {
      readonly factorType: 'totp';
      readonly label: string;
      readonly secretBase32?: string;
      readonly issuer?: string;
      readonly accountName?: string;
    }
  | {
      readonly factorType: 'passphrase';
      readonly label: string;
      readonly passphrase: string;
    }
  | {
      readonly factorType: 'passkey';
      readonly label: string;
      readonly credentialId: string;
      readonly rpId: string;
      readonly coseAlgorithm: WebAuthnCoseAlgorithm;
      readonly publicKeySpkiBase64: string;
      readonly transports?: readonly string[];
      readonly popAssertion: WebAuthnPopAssertion;
      readonly allowedOrigins?: readonly string[];
    };

export interface OwnerOutboxPayloadPreview {
  readonly text?: string;
  readonly caption?: string;
  readonly fileName?: string;
  readonly quotedMessageId?: string;
  readonly targetMessageId?: string;
  readonly mimeType?: string;
  readonly mediaSha256?: string;
  readonly hiddenCharactersRemoved?: boolean;
  readonly charactersNormalized?: boolean;
  readonly previewTruncated?: boolean;
  readonly selectedText?: string;
  readonly selectedOptionId?: string;
}

export interface OwnerOutboxItemView extends OutboxStatusView {
  readonly payloadPreview?: OwnerOutboxPayloadPreview;
}

export interface OwnerBatchStatusRecord {
  readonly batchId: string;
  readonly status: string;
  readonly summary: unknown;
  readonly createdAt: string;
}

export function validateLoopbackBridgeUrl(rawUrl: string): ValidatedLoopbackBridgeEndpoint {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Owner HTTP Bridge URL must be a loopback http://127.0.0.1:<port> or http://localhost:<port> URL',
      { field: 'bridgeUrl' },
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid Owner HTTP Bridge URL '${rawUrl}': expected http://127.0.0.1:<port> or http://localhost:<port>`,
      { field: 'bridgeUrl' },
    );
  }

  if (parsed.protocol !== 'http:') {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Owner HTTP Bridge URL must use http:// loopback transport (got '${parsed.protocol}')`,
      { field: 'bridgeUrl' },
    );
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Owner HTTP Bridge URL must not contain embedded credentials',
      { field: 'bridgeUrl' },
    );
  }

  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Owner HTTP Bridge URL must not include a path, query string, or fragment',
      { field: 'bridgeUrl' },
    );
  }

  const hostname = parsed.hostname.toLowerCase();
  if (hostname !== '127.0.0.1' && hostname !== 'localhost') {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Owner HTTP Bridge URL must target loopback only (127.0.0.1 or localhost), got '${parsed.hostname}'`,
      { field: 'bridgeUrl' },
    );
  }

  const port = parsed.port.length > 0 ? Number(parsed.port) : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new GatewayError('ERR_VALIDATION', 'Owner HTTP Bridge URL has an invalid TCP port', {
      field: 'bridgeUrl',
    });
  }

  const hostHeader = `${hostname}:${port}`;
  return {
    baseUrl: `http://${hostHeader}`,
    host: hostname,
    port,
    hostHeader,
  };
}

function validateBridgeSecret(secret: string, field: string): string {
  const trimmed = secret.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Owner HTTP Bridge ${field} must be a non-empty string without whitespace`,
      { field },
    );
  }
  return trimmed;
}

export interface OwnerClientOptions {
  readonly socketPath?: string;
  readonly bridgeUrl?: string;
  readonly bridgeSecret?: string;
  readonly timeoutMs?: number;
}

export interface OwnerHttpResponse<T = unknown> {
  readonly statusCode: number;
  readonly data: T;
}

/**
 * Owner Plane HTTP client communicating over `/run/wa-gateway/owner.sock` by default,
 * or over an explicit loopback-only authenticated Owner HTTP Bridge (`127.0.0.1` / `localhost`).
 */
export class OwnerSocketClient {
  public readonly mode: 'socket' | 'bridge';
  public readonly socketPath: string;
  public readonly bridgeUrl: string | null;
  private readonly bridgeEndpoint: ValidatedLoopbackBridgeEndpoint | null;
  private readonly bridgeSecret: string | null;
  private readonly timeoutMs: number;

  public constructor(options?: OwnerClientOptions) {
    this.socketPath = options?.socketPath ?? DEFAULT_OWNER_SOCKET_PATH;
    this.timeoutMs = options?.timeoutMs ?? 60_000;

    if (options?.bridgeUrl !== undefined && options.bridgeUrl.trim().length > 0) {
      this.bridgeEndpoint = validateLoopbackBridgeUrl(options.bridgeUrl);
      this.bridgeUrl = this.bridgeEndpoint.baseUrl;
      this.mode = 'bridge';
      this.bridgeSecret =
        options.bridgeSecret !== undefined
          ? validateBridgeSecret(options.bridgeSecret, 'bridgeSecret')
          : null;
    } else {
      this.bridgeEndpoint = null;
      this.bridgeUrl = null;
      this.mode = 'socket';
      this.bridgeSecret = null;
    }
  }

  public get<T = unknown>(reqPath: string): Promise<T> {
    return this.requestJson<T>('GET', reqPath);
  }

  public post<T = unknown>(reqPath: string, body?: unknown): Promise<T> {
    return this.requestJson<T>('POST', reqPath, body);
  }

  public put<T = unknown>(reqPath: string, body?: unknown): Promise<T> {
    return this.requestJson<T>('PUT', reqPath, body);
  }

  public patch<T = unknown>(reqPath: string, body?: unknown): Promise<T> {
    return this.requestJson<T>('PATCH', reqPath, body);
  }

  public delete<T = unknown>(reqPath: string, body?: unknown): Promise<T> {
    return this.requestJson<T>('DELETE', reqPath, body);
  }

  public pairWithBridge(pairingSecret: string): Promise<BridgePairResponse> {
    if (this.bridgeEndpoint === null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'pairWithBridge requires an Owner HTTP Bridge URL (--bridge-url)',
        { field: 'bridgeUrl' },
      );
    }
    const validPairingSecret = validateBridgeSecret(pairingSecret, 'pairingSecret');
    return this.requestJson<BridgePairResponse>(
      'POST',
      '/owner-bridge/pair',
      {},
      validPairingSecret,
    );
  }

  private buildRequestOptions(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    reqPath: string,
    extraHeaders: Record<string, string | number>,
    overrideBearerSecret?: string,
  ): RequestOptions {
    // One approved import may span hours of serial history requests.
    const timeout = method === 'POST' && reqPath === '/owner/chats/backfill-all' ? 0 : this.timeoutMs;
    if (this.bridgeEndpoint !== null) {
      const secret = overrideBearerSecret ?? this.bridgeSecret;
      if (secret === null) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Owner HTTP Bridge requires a session secret (--bridge-secret, --bridge-secret-file, or WA_OWNER_BRIDGE_SESSION_SECRET)',
          { field: 'bridgeSecret' },
        );
      }
      return {
        host: this.bridgeEndpoint.host,
        port: this.bridgeEndpoint.port,
        path: reqPath,
        method,
        timeout,
        headers: {
          host: this.bridgeEndpoint.hostHeader,
          authorization: `Bearer ${secret}`,
          ...extraHeaders,
        },
      };
    }

    return {
      socketPath: this.socketPath,
      path: reqPath,
      method,
      timeout,
      headers: extraHeaders,
    };
  }

  private formatConnectionErrorMessage(err: Error): string {
    if (this.bridgeUrl !== null) {
      return `Failed to connect to broker Owner HTTP Bridge '${this.bridgeUrl}': ${err.message}`;
    }
    return `Failed to connect to broker owner socket '${this.socketPath}': ${err.message}`;
  }

  public requestJson<T = unknown>(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    reqPath: string,
    body?: unknown,
    overrideBearerSecret?: string,
  ): Promise<T> {
    const encoded = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : undefined;
    const reqOpts = this.buildRequestOptions(
      method,
      reqPath,
      encoded !== undefined
        ? {
            'content-type': 'application/json; charset=utf-8',
            'content-length': encoded.byteLength,
          }
        : {},
      overrideBearerSecret,
    );

    return new Promise<T>((resolve, reject) => {
      const req = httpRequest(reqOpts, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on('end', () => {
          const statusCode = res.statusCode ?? 500;
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown = {};
          if (text.trim().length > 0) {
            try {
              parsed = JSON.parse(text);
            } catch {
              reject(
                new GatewayError(
                  'ERR_VALIDATION',
                  `Broker returned non-JSON response (HTTP ${statusCode})`,
                ),
              );
              return;
            }
          }

          if (statusCode >= 400) {
            const envelope = ErrorEnvelopeSchema.safeParse(parsed);
            if (envelope.success) {
              reject(
                new GatewayError(
                  envelope.data.code,
                  envelope.data.message,
                  envelope.data.details,
                ),
              );
              return;
            }
            reject(
              new GatewayError(
                'ERR_VALIDATION',
                `Broker owner request failed with HTTP ${statusCode}`,
              ),
            );
            return;
          }

          resolve(parsed as T);
        });
      });

      req.on('timeout', () => {
        req.destroy(
          new GatewayError(
            'ERR_TRANSPORT_DISCONNECTED',
            this.bridgeUrl !== null
              ? 'Owner HTTP Bridge request timed out'
              : 'Owner socket request timed out',
          ),
        );
      });

      req.on('error', (err) => {
        if (err instanceof GatewayError) {
          reject(err);
          return;
        }
        reject(new GatewayError('ERR_TRANSPORT_DISCONNECTED', this.formatConnectionErrorMessage(err)));
      });

      if (encoded !== undefined) {
        req.write(encoded);
      }
      req.end();
    });
  }

  /**
   * Streams NDJSON server-push events (e.g., QR / pairing codes for `account link`).
   */
  public postNdjsonStream(
    reqPath: string,
    body: unknown,
    onEvent: (event: unknown) => void,
  ): Promise<void> {
    const encoded = Buffer.from(JSON.stringify(body), 'utf8');
    const reqOpts = this.buildRequestOptions('POST', reqPath, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': encoded.byteLength,
    });

    return new Promise<void>((resolve, reject) => {
      const req = httpRequest(reqOpts, (res) => {
        const statusCode = res.statusCode ?? 500;
        if (statusCode >= 400) {
          const errChunks: Buffer[] = [];
          res.on('data', (chunk: Buffer | string) => {
            errChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          });
          res.on('end', () => {
            const text = Buffer.concat(errChunks).toString('utf8');
            try {
              const parsed: unknown = JSON.parse(text);
              const envelope = ErrorEnvelopeSchema.safeParse(parsed);
              if (envelope.success) {
                reject(
                  new GatewayError(
                    envelope.data.code,
                    envelope.data.message,
                    envelope.data.details,
                  ),
                );
                return;
              }
            } catch {
              // Fall through to generic error.
            }
            reject(
              new GatewayError(
                'ERR_VALIDATION',
                `Broker owner stream failed with HTTP ${statusCode}`,
              ),
            );
          });
          return;
        }

        let buffer = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          buffer += chunk;
          let newlineIdx = buffer.indexOf('\n');
          while (newlineIdx !== -1) {
            const line = buffer.slice(0, newlineIdx).trim();
            buffer = buffer.slice(newlineIdx + 1);
            if (line.length > 0) {
              try {
                onEvent(JSON.parse(line) as unknown);
              } catch {
                // Ignore malformed keepalive lines.
              }
            }
            newlineIdx = buffer.indexOf('\n');
          }
        });
        res.on('end', () => {
          const trailing = buffer.trim();
          if (trailing.length > 0) {
            try {
              onEvent(JSON.parse(trailing) as unknown);
            } catch {
              // Ignore trailing fragment.
            }
          }
          resolve();
        });
        res.on('error', (err) => {
          reject(err);
        });
      });

      req.on('timeout', () => {
        req.destroy(
          new GatewayError(
            'ERR_TRANSPORT_DISCONNECTED',
            this.bridgeUrl !== null
              ? 'Owner HTTP Bridge stream timed out'
              : 'Owner socket stream timed out',
          ),
        );
      });
      req.on('error', (err) => {
        if (err instanceof GatewayError) {
          reject(err);
          return;
        }
        reject(new GatewayError('ERR_TRANSPORT_DISCONNECTED', this.formatConnectionErrorMessage(err)));
      });

      req.write(encoded);
      req.end();
    });
  }

  // --------------------------------------------------------------------------
  // Typed Owner Plane V1.3 Helper Methods
  // --------------------------------------------------------------------------

  public createStepUpChallenge(input: {
    readonly operation: string;
    readonly params: unknown;
    readonly mode?: 'factor' | 'oob_self_chat';
    readonly factorId?: string;
    readonly accountId?: string;
    readonly notifyOwner?: boolean;
  }): Promise<OwnerStepUpChallengeResponse> {
    return this.post<OwnerStepUpChallengeResponse>('/owner/stepup/challenges', input);
  }

  public getStepUpChallenge(challengeId: string): Promise<OwnerStepUpChallengeDetails> {
    return this.get<OwnerStepUpChallengeDetails>(
      `/owner/stepup/challenges/${encodeURIComponent(challengeId)}`,
    );
  }

  public assertStepUpChallenge(
    challengeId: string,
    assertion: WebAuthnAssertion,
  ): Promise<OwnerStepUpAssertResponse> {
    return this.post<OwnerStepUpAssertResponse>(
      `/owner/stepup/challenges/${encodeURIComponent(challengeId)}/assert`,
      assertion,
    );
  }

  public createPasskeyPopChallenge(input: {
    readonly publicKeySpkiBase64?: string;
    readonly publicKeySpkiSha256?: string;
    readonly coseAlgorithm?: WebAuthnCoseAlgorithm;
    readonly rpId: string;
  }): Promise<OwnerPasskeyPopChallengeResponse> {
    return this.post<OwnerPasskeyPopChallengeResponse>(
      '/owner/stepup/passkey/enroll-challenge',
      input,
    );
  }

  public listStepUpFactors(includeRevoked = false): Promise<{
    readonly factors: readonly OwnerStepUpFactorView[];
  }> {
    const suffix = includeRevoked ? '?includeRevoked=true' : '';
    return this.get<{ readonly factors: readonly OwnerStepUpFactorView[] }>(
      `/owner/stepup/factors${suffix}`,
    );
  }

  public enrollStepUpFactor(input: {
    readonly factor: OwnerFactorEnrollPayload;
    readonly deactivateExisting: boolean;
    readonly passphraseSaltHex?: string;
    readonly stepUp?: OwnerStepUpCredential;
  }): Promise<{
    readonly factor: OwnerStepUpFactorView;
    readonly totpProvisioning?: { readonly secretBase32: string; readonly otpauthUri: string };
  }> {
    return this.post('/owner/stepup/enroll', input);
  }

  public revokeStepUpFactor(
    factorId: string,
    stepUp?: OwnerStepUpCredential,
  ): Promise<{ readonly factor: OwnerStepUpFactorView }> {
    return this.post(
      `/owner/stepup/factors/${encodeURIComponent(factorId)}/revoke`,
      stepUp !== undefined ? { stepUp } : {},
    );
  }

  public updateAccount(
    accountId: string,
    input: {
      readonly displayName?: string;
      readonly role?: AccountRole;
      readonly readMode?: AccountReadMode;
      readonly writeScope?: AccountWriteScope;
      readonly openApproval?: AccountOpenApproval;
      readonly mediaApproval?: AccountMediaApproval;
      readonly sendQuota?: AccountSendQuota;
      readonly allowUnresolvedLidAutoAlias?: boolean;
      readonly purgeAutoAliases?: boolean;
      readonly stepUp?: OwnerStepUpCredential;
    },
  ): Promise<{ readonly account: Account }> {
    return this.patch<{ readonly account: Account }>(
      `/owner/accounts/${encodeURIComponent(accountId)}`,
      input,
    );
  }

  public updateAccountIdentity(
    accountId: string,
    input: {
      readonly pnJid?: string | null;
      readonly lidJid?: string | null;
      readonly status?: AccountStatus;
      readonly stepUp?: OwnerStepUpCredential;
    },
  ): Promise<{ readonly account: Account }> {
    return this.patch<{ readonly account: Account }>(
      `/owner/accounts/${encodeURIComponent(accountId)}/identity`,
      input,
    );
  }

  public issueToken(input: {
    readonly name: string;
    readonly accountIds: readonly string[];
    readonly scopes: readonly TokenScope[];
    readonly expiresAt?: string | null;
    readonly readAliasIds?: readonly string[] | null;
    readonly identityAliasIds?: readonly string[] | null;
    readonly replacesTokenId?: string;
    readonly permissionTier?: PermissionTier | null;
    readonly writeCeiling?: TokenWriteCeiling;
    readonly revealTokens?: boolean;
    readonly stepUp?: OwnerStepUpCredential;
  }): Promise<Record<string, unknown>> {
    return this.post<Record<string, unknown>>('/owner/tokens', input);
  }

  public updateTokenTier(
    tokenId: string,
    permissionTier: PermissionTier,
    stepUp?: OwnerStepUpCredential,
  ): Promise<{
    readonly token: Record<string, unknown>;
    readonly cancelledOutboxCount: number;
    readonly abortedWaiters: number;
  }> {
    return this.post(`/owner/tokens/${encodeURIComponent(tokenId)}/tier`, {
      permissionTier,
      ...(stepUp !== undefined ? { stepUp } : {}),
    });
  }

  public updateTokenCeiling(
    tokenId: string,
    writeCeiling: TokenWriteCeiling,
    stepUp?: OwnerStepUpCredential,
  ): Promise<{
    readonly token: Record<string, unknown>;
  }> {
    return this.post(`/owner/tokens/${encodeURIComponent(tokenId)}/ceiling`, {
      writeCeiling,
      ...(stepUp !== undefined ? { stepUp } : {}),
    });
  }

  public addBlacklist(input: {
    readonly accountId: string;
    readonly tokenId?: string | null;
    readonly aliasId?: string | null;
    readonly jids?: readonly string[];
    readonly scope: BlacklistScope;
    readonly reason?: string;
    readonly purge?: boolean;
    readonly stepUp?: OwnerStepUpCredential;
  }): Promise<{ readonly blacklist: ChatBlacklistEntry; readonly purgedMessagesCount?: number }> {
    return this.post('/owner/blacklists', input);
  }

  public listBlacklists(options?: {
    readonly accountId?: string;
    readonly tokenId?: string | null;
    readonly scope?: BlacklistScope;
    readonly includeRevoked?: boolean;
  }): Promise<{ readonly blacklists: readonly ChatBlacklistEntry[] }> {
    const qs = new URLSearchParams();
    if (options?.accountId !== undefined) {
      qs.set('accountId', options.accountId);
    }
    if (options?.tokenId !== undefined) {
      qs.set('tokenId', options.tokenId ?? 'null');
    }
    if (options?.scope !== undefined) {
      qs.set('scope', options.scope);
    }
    if (options?.includeRevoked === true) {
      qs.set('includeRevoked', 'true');
    }
    const suffix = qs.toString().length > 0 ? `?${qs.toString()}` : '';
    return this.get<{ readonly blacklists: readonly ChatBlacklistEntry[] }>(
      `/owner/blacklists${suffix}`,
    );
  }

  public revokeBlacklist(
    blacklistId: string,
    stepUp?: OwnerStepUpCredential,
  ): Promise<{ readonly blacklist: ChatBlacklistEntry }> {
    return this.post(
      `/owner/blacklists/${encodeURIComponent(blacklistId)}/revoke`,
      stepUp !== undefined ? { stepUp } : {},
    );
  }

  public grantElevation(input: {
    readonly accountId: string;
    readonly tokenId: string;
    readonly actions: readonly ElevationAction[];
    readonly targetMode?: ElevationTargetMode;
    readonly aliasIds?: readonly string[];
    readonly budgetTotal: number;
    readonly rateLimit?: ElevationRateLimit | null;
    readonly approvalMode?: MandateApprovalMode;
    readonly reason: string;
    readonly expiresAt: string;
    readonly allowMultiAliasPersonal?: boolean;
    readonly allowUnthrottledPersonal?: boolean;
    readonly stepUp?: OwnerStepUpCredential;
  }): Promise<{ readonly elevation: ElevationGrant; readonly warnings?: readonly string[] }> {
    return this.post('/owner/elevations', input);
  }

  public listElevations(options?: {
    readonly accountId?: string;
    readonly tokenId?: string;
    readonly includeInactive?: boolean;
  }): Promise<{ readonly elevations: readonly ElevationGrant[] }> {
    const qs = new URLSearchParams();
    if (options?.accountId !== undefined) {
      qs.set('accountId', options.accountId);
    }
    if (options?.tokenId !== undefined) {
      qs.set('tokenId', options.tokenId);
    }
    if (options?.includeInactive !== undefined) {
      qs.set('includeInactive', options.includeInactive ? 'true' : 'false');
    }
    const suffix = qs.toString().length > 0 ? `?${qs.toString()}` : '';
    return this.get<{ readonly elevations: readonly ElevationGrant[] }>(
      `/owner/elevations${suffix}`,
    );
  }

  public revokeElevation(grantId: string): Promise<{ readonly elevation: ElevationGrant }> {
    return this.post(`/owner/elevations/${encodeURIComponent(grantId)}/revoke`, {});
  }

  public executeBatch(input: {
    readonly batchId?: string;
    readonly operations: readonly BatchStepUpOperation[];
    readonly revealTokens?: boolean;
    readonly stepUp?: OwnerStepUpCredential;
  }): Promise<{
    readonly batchId?: string;
    readonly status: 'completed';
    readonly approverAcr: StepUpAcr;
    readonly results: readonly {
      readonly index: number;
      readonly op: BatchStepUpOperation['op'];
      readonly result: Record<string, unknown>;
    }[];
  }> {
    return this.post('/owner/batch', input);
  }

  public getBatchStatus(batchId: string): Promise<{ readonly batch: OwnerBatchStatusRecord }> {
    return this.get<{ readonly batch: OwnerBatchStatusRecord }>(
      `/owner/batch/${encodeURIComponent(batchId)}`,
    );
  }

  public listOutbox(options?: {
    readonly accountId?: string;
    readonly outboxId?: string;
    readonly status?: OutboxStatus;
    readonly limit?: number;
  }): Promise<{ readonly items: readonly OwnerOutboxItemView[] }> {
    const qs = new URLSearchParams();
    if (options?.accountId !== undefined) {
      qs.set('accountId', options.accountId);
    }
    if (options?.outboxId !== undefined) {
      qs.set('outboxId', options.outboxId);
    }
    if (options?.status !== undefined) {
      qs.set('status', options.status);
    }
    if (options?.limit !== undefined) {
      qs.set('limit', String(options.limit));
    }
    const suffix = qs.toString().length > 0 ? `?${qs.toString()}` : '';
    return this.get<{ readonly items: readonly OwnerOutboxItemView[] }>(`/owner/outbox${suffix}`);
  }

  public approveOutbox(
    outboxId: string,
    stepUp?: OwnerStepUpCredential,
  ): Promise<{ readonly item: OwnerOutboxItemView }> {
    return this.post(
      `/owner/outbox/${encodeURIComponent(outboxId)}/approve`,
      stepUp !== undefined ? { stepUp } : {},
    );
  }
}
