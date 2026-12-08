import { request as httpRequest, type RequestOptions } from 'node:http';
import {
  ErrorEnvelopeSchema,
  GatewayError,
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
        timeout: this.timeoutMs,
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
      timeout: this.timeoutMs,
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
}
