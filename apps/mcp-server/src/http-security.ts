import type { IncomingMessage, ServerResponse } from 'node:http';
import { GatewayError, MAX_MCP_RAW_BODY_BYTES } from '@wa-mcp-gateway/core-contracts';

export const DEFAULT_LOCAL_HOST = '127.0.0.1';
export const DEFAULT_LISTEN_HOST = DEFAULT_LOCAL_HOST;
export const DEFAULT_LISTEN_PORT = 8788;
export const DEFAULT_MCP_PATH = '/mcp';

const BEARER_HEADER_REGEX = /^Bearer\s+(\S+)$/i;

export function buildDefaultAllowedHosts(port: number): readonly string[] {
  return Object.freeze([`127.0.0.1:${port}`, `localhost:${port}`]);
}

function countRawHeader(rawHeaders: readonly string[], lowerName: string): number {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i]?.toLowerCase() === lowerName) {
      count += 1;
    }
  }
  return count;
}

/**
 * Custom pre-SDK Host and Origin middleware check.
 *
 * Runs ahead of `@modelcontextprotocol/sdk` on EVERY HTTP request:
 * - Rejects ANY request carrying an `Origin` header (even empty or with `allowedOrigins: []`) with HTTP 403.
 * - Rejects ANY request with missing, duplicate, or non-allowlisted `Host` header with HTTP 403.
 */
export function validateHostAndOrigin(
  req: IncomingMessage,
  allowedHosts: readonly string[],
): GatewayError | null {
  const originCount = countRawHeader(req.rawHeaders, 'origin');
  if (originCount > 0 || req.headers.origin !== undefined) {
    return new GatewayError(
      'ERR_POLICY_DENIED',
      'Requests carrying an Origin header are forbidden on this local MCP endpoint',
    );
  }

  const hostCount = countRawHeader(req.rawHeaders, 'host');
  if (hostCount !== 1) {
    return new GatewayError('ERR_POLICY_DENIED', 'Missing or duplicate Host header');
  }

  const hostHeader = req.headers.host;
  if (typeof hostHeader !== 'string' || hostHeader.length === 0 || /\s/.test(hostHeader)) {
    return new GatewayError('ERR_POLICY_DENIED', 'Invalid Host header');
  }

  const normalizedHost = hostHeader.toLowerCase();
  const isAllowed = allowedHosts.some((allowed) => allowed.toLowerCase() === normalizedHost);
  if (!isAllowed) {
    return new GatewayError('ERR_POLICY_DENIED', 'Host header is not allowlisted');
  }

  return null;
}

/**
 * Extracts a single `Authorization: Bearer <token>` header without leaking the token value.
 * Rejects missing, duplicate, malformed, or non-Bearer Authorization headers.
 */
export function extractBearerToken(req: IncomingMessage): string | null {
  const authCount = countRawHeader(req.rawHeaders, 'authorization');
  if (authCount !== 1) {
    return null;
  }

  const authHeader = req.headers.authorization;
  if (typeof authHeader !== 'string') {
    return null;
  }

  const match = BEARER_HEADER_REGEX.exec(authHeader.trim());
  const token = match?.[1];
  if (token === undefined || token.length === 0) {
    return null;
  }

  return token;
}

/**
 * Reads and parses a JSON HTTP request body with a hard raw-byte cap (default 6 MiB).
 *
 * Enforces the byte ceiling BEFORE buffering past `maxBytes` so oversized requests fail
 * closed immediately with HTTP 413 (`ERR_PAYLOAD_TOO_LARGE`), while allowing 4 MiB decoded
 * base64 media payloads (~5.6 MB JSON) to pass cleanly into tool handling.
 */
export async function readJsonBodyWithLimit(
  req: IncomingMessage,
  maxBytes: number = MAX_MCP_RAW_BODY_BYTES,
  bodyReadTimeoutMs = 15_000,
): Promise<unknown> {
  const contentLengthHeader = req.headers['content-length'];
  if (typeof contentLengthHeader === 'string' && contentLengthHeader.trim() !== '') {
    const trimmed = contentLengthHeader.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid Content-Length header');
    }
    const declaredLength = Number(trimmed);
    if (!Number.isSafeInteger(declaredLength) || declaredLength > maxBytes) {
      throw new GatewayError(
        'ERR_PAYLOAD_TOO_LARGE',
        `Request body exceeds maximum allowed size of ${maxBytes} bytes`,
        { maxBytes },
      );
    }
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;

  await new Promise<void>((resolve, reject) => {
    let settled = false;

    const finish = (err?: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
      req.removeListener('close', onAborted);
      if (err !== undefined) {
        reject(err);
      } else {
        resolve();
      }
    };

    const onData = (chunk: Buffer | string): void => {
      if (settled) {
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        req.pause();
        finish(
          new GatewayError(
            'ERR_PAYLOAD_TOO_LARGE',
            `Request body exceeds maximum allowed size of ${maxBytes} bytes`,
            { maxBytes },
          ),
        );
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      finish();
    };

    const onError = (): void => {
      finish(new GatewayError('ERR_VALIDATION', 'Failed to read HTTP request body'));
    };

    const onAborted = (): void => {
      finish(new GatewayError('ERR_VALIDATION', 'HTTP request aborted while reading body'));
    };

    const timer = setTimeout(() => {
      finish(new GatewayError('ERR_VALIDATION', 'Request body read timed out'));
      req.destroy();
    }, bodyReadTimeoutMs);

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onAborted);
  });

  if (totalBytes === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Request body must not be empty');
  }

  const rawText = Buffer.concat(chunks, totalBytes).toString('utf8');
  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Invalid JSON request body');
  }
}

export function writeJsonResponse(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(payload);
}

export function writeErrorEnvelope(
  res: ServerResponse,
  error: GatewayError,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  writeJsonResponse(res, error.httpStatus, error.toEnvelope(), extraHeaders);
}
