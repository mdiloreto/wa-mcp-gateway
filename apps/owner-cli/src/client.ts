import { request as httpRequest } from 'node:http';
import {
  ErrorEnvelopeSchema,
  GatewayError,
} from '@wa-mcp-gateway/core-contracts';

export const DEFAULT_OWNER_SOCKET_PATH = '/run/wa-gateway/owner.sock';

export interface OwnerClientOptions {
  readonly socketPath?: string;
  readonly timeoutMs?: number;
}

export interface OwnerHttpResponse<T = unknown> {
  readonly statusCode: number;
  readonly data: T;
}

/**
 * Unix domain socket HTTP client communicating exclusively with `/run/wa-gateway/owner.sock`.
 */
export class OwnerSocketClient {
  public readonly socketPath: string;
  private readonly timeoutMs: number;

  public constructor(options?: OwnerClientOptions) {
    this.socketPath = options?.socketPath ?? DEFAULT_OWNER_SOCKET_PATH;
    this.timeoutMs = options?.timeoutMs ?? 60_000;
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

  public requestJson<T = unknown>(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    reqPath: string,
    body?: unknown,
  ): Promise<T> {
    const encoded = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : undefined;

    return new Promise<T>((resolve, reject) => {
      const req = httpRequest(
        {
          socketPath: this.socketPath,
          path: reqPath,
          method,
          timeout: this.timeoutMs,
          headers:
            encoded !== undefined
              ? {
                  'content-type': 'application/json; charset=utf-8',
                  'content-length': encoded.byteLength,
                }
              : {},
        },
        (res) => {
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
        },
      );

      req.on('timeout', () => {
        req.destroy(new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'Owner socket request timed out'));
      });

      req.on('error', (err) => {
        if (err instanceof GatewayError) {
          reject(err);
          return;
        }
        reject(
          new GatewayError(
            'ERR_TRANSPORT_DISCONNECTED',
            `Failed to connect to broker owner socket '${this.socketPath}': ${err.message}`,
          ),
        );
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

    return new Promise<void>((resolve, reject) => {
      const req = httpRequest(
        {
          socketPath: this.socketPath,
          path: reqPath,
          method: 'POST',
          timeout: this.timeoutMs,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'content-length': encoded.byteLength,
          },
        },
        (res) => {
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
        },
      );

      req.on('timeout', () => {
        req.destroy(new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'Owner socket stream timed out'));
      });
      req.on('error', (err) => {
        reject(
          new GatewayError(
            'ERR_TRANSPORT_DISCONNECTED',
            `Failed to connect to broker owner socket '${this.socketPath}': ${err.message}`,
          ),
        );
      });

      req.write(encoded);
      req.end();
    });
  }
}
