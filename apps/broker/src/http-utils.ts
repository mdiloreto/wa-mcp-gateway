import type { IncomingMessage, ServerResponse } from 'node:http';
import { GatewayError, isGatewayError, type ErrorEnvelope } from '@wa-mcp-gateway/core-contracts';
import type { ZodError } from 'zod';

export async function readJsonBody(
  req: IncomingMessage,
  maxBytes: number,
  allowEmpty = false,
): Promise<unknown> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error): void => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    req.on('data', (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        req.pause();
        fail(
          new GatewayError(
            'ERR_PAYLOAD_TOO_LARGE',
            `Request body exceeds maximum allowed size of ${maxBytes} bytes`,
            { maxBytes },
          ),
        );
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    });

    req.on('error', (err) => {
      fail(err);
    });

    req.on('aborted', () => {
      fail(new GatewayError('ERR_VALIDATION', 'Request body aborted by client'));
    });
  });

  if (totalBytes === 0) {
    if (allowEmpty) {
      return {};
    }
    throw new GatewayError('ERR_VALIDATION', 'Request body must not be empty');
  }

  const rawText = Buffer.concat(chunks, totalBytes).toString('utf8').trim();
  if (rawText.length === 0) {
    if (allowEmpty) {
      return {};
    }
    throw new GatewayError('ERR_VALIDATION', 'Request body must not be empty');
  }

  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Request body is not valid JSON');
  }
}

export function extractBearerToken(req: IncomingMessage): string {
  const header = req.headers.authorization;
  if (typeof header !== 'string') {
    throw new GatewayError('ERR_UNAUTHORIZED', 'Missing Authorization header');
  }
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  if (match?.[1] === undefined || match[1].length === 0) {
    throw new GatewayError('ERR_UNAUTHORIZED', 'Malformed Bearer Authorization header');
  }
  return match[1];
}

export function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.writableEnded) {
    return;
  }
  const encoded = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': encoded.byteLength,
    'cache-control': 'no-store',
  });
  res.end(encoded);
}

export function sendErrorResponse(res: ServerResponse, error: unknown): void {
  if (res.writableEnded) {
    return;
  }
  if (isGatewayError(error)) {
    sendJson(res, error.httpStatus, error.toEnvelope());
    return;
  }
  if (isZodError(error)) {
    const gw = new GatewayError('ERR_VALIDATION', 'Request validation failed', {
      issues: error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
    sendJson(res, gw.httpStatus, gw.toEnvelope());
    return;
  }
  const fallback: ErrorEnvelope = {
    code: 'ERR_VALIDATION',
    message: 'Internal broker request error',
    retryable: false,
  };
  sendJson(res, 500, fallback);
}

function isZodError(value: unknown): value is ZodError {
  return (
    typeof value === 'object' &&
    value !== null &&
    'name' in value &&
    (value as { name?: unknown }).name === 'ZodError' &&
    'issues' in value &&
    Array.isArray((value as { issues?: unknown }).issues)
  );
}

export function parsePositiveIntQuery(
  raw: string | null,
  field: string,
): number | undefined {
  if (raw === null || raw.length === 0) {
    return undefined;
  }
  if (!/^\d+$/.test(raw)) {
    throw new GatewayError('ERR_VALIDATION', `Query parameter '${field}' must be an integer`, {
      field,
    });
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num)) {
    throw new GatewayError('ERR_VALIDATION', `Query parameter '${field}' out of range`, {
      field,
    });
  }
  return num;
}
