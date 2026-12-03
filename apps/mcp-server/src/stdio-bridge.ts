#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import {
  ErrorEnvelopeSchema,
  GatewayError,
  MAX_MCP_RAW_BODY_BYTES,
  type ErrorEnvelope,
} from '@wa-mcp-gateway/core-contracts';

export const DEFAULT_STDIO_MCP_URL = 'http://127.0.0.1:8788/mcp';
export const DEFAULT_STDIO_REQUEST_TIMEOUT_MS = 60_000;

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);
const OVERSIZED_WINDOW_BYTES = 4096;
const JSONRPC_ID_REGEX_GLOBAL = /"id"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+)/g;

export interface StdioBridgeOptions {
  readonly mcpUrl: string;
  readonly bearerToken: string;
  readonly input?: Readable;
  readonly output?: Writable;
  readonly errorOutput?: Writable;
  readonly maxMessageBytes?: number;
  readonly requestTimeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

export interface StdioBridgeHandle {
  readonly done: Promise<void>;
  stop(): void;
}

/**
 * Validates that the configured MCP endpoint URL is strictly loopback HTTP (`127.0.0.1` or `localhost`).
 */
export function validateLoopbackMcpUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'WA_MCP_URL must be a valid URL');
  }

  if (parsed.protocol !== 'http:') {
    throw new GatewayError(
      'ERR_VALIDATION',
      'WA_MCP_URL must use http: scheme targeting local loopback',
    );
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new GatewayError('ERR_VALIDATION', 'WA_MCP_URL must not contain embedded credentials');
  }

  const normalizedHost = parsed.hostname.toLowerCase();
  if (!ALLOWED_LOOPBACK_HOSTS.has(normalizedHost)) {
    throw new GatewayError(
      'ERR_POLICY_DENIED',
      'WA_MCP_URL must target loopback host 127.0.0.1 or localhost only',
    );
  }

  return parsed.toString();
}

/**
 * Loads the capability token from `WA_MCP_TOKEN_FILE` (preferred, mode 0600) or `WA_MCP_TOKEN`.
 * Never includes token material in error messages or warnings.
 */
export function loadBridgeToken(
  env: NodeJS.ProcessEnv = process.env,
  errorOutput: Writable = process.stderr,
): string {
  const tokenFile = env.WA_MCP_TOKEN_FILE?.trim();
  if (tokenFile !== undefined && tokenFile.length > 0) {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(tokenFile);
    } catch {
      throw new GatewayError('ERR_UNAUTHORIZED', 'Failed to stat WA_MCP_TOKEN_FILE');
    }

    if ((stat.mode & 0o077) !== 0) {
      errorOutput.write(
        `${JSON.stringify({
          event: 'stdio_bridge_token_file_permissions_warning',
          message: 'WA_MCP_TOKEN_FILE permissions are broader than 0600; restrict with chmod 600',
        })}\n`,
      );
    }

    let rawContent: string;
    try {
      rawContent = fs.readFileSync(tokenFile, 'utf8');
    } catch {
      throw new GatewayError('ERR_UNAUTHORIZED', 'Failed to read WA_MCP_TOKEN_FILE');
    }

    const token = rawContent.trim();
    if (token.length === 0) {
      throw new GatewayError('ERR_UNAUTHORIZED', 'WA_MCP_TOKEN_FILE is empty');
    }
    return token;
  }

  const envToken = env.WA_MCP_TOKEN?.trim();
  if (envToken !== undefined && envToken.length > 0) {
    return envToken;
  }

  throw new GatewayError(
    'ERR_UNAUTHORIZED',
    'Missing capability token: configure WA_MCP_TOKEN_FILE (preferred, mode 0600) or WA_MCP_TOKEN',
  );
}

function extractRequestIds(parsedMessage: unknown): (string | number)[] {
  const list = Array.isArray(parsedMessage) ? parsedMessage : [parsedMessage];
  const ids: (string | number)[] = [];
  for (const item of list) {
    if (typeof item === 'object' && item !== null && 'id' in item) {
      const idVal = (item as { id?: unknown }).id;
      if (typeof idVal === 'string' || typeof idVal === 'number') {
        ids.push(idVal);
      }
    }
  }
  return ids;
}

function extractIdFromText(text: string, preferLast: boolean): string | number | null {
  let candidate: string | undefined;
  for (const match of text.matchAll(JSONRPC_ID_REGEX_GLOBAL)) {
    const raw = match[1];
    if (raw !== undefined) {
      candidate = raw;
      if (!preferLast) {
        break;
      }
    }
  }
  if (candidate === undefined) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(candidate);
    if (typeof parsed === 'string' || typeof parsed === 'number') {
      return parsed;
    }
  } catch {
    return null;
  }
  return null;
}

function formatJsonRpcErrorLine(
  id: string | number | null,
  jsonRpcCode: number,
  envelope: ErrorEnvelope,
): string {
  return `${JSON.stringify({
    jsonrpc: '2.0',
    id,
    error: {
      code: jsonRpcCode,
      message: `[${envelope.code}] ${envelope.message}`,
      data: envelope,
    },
  })}\n`;
}

function parseSseDataMessages(sseText: string): unknown[] {
  const messages: unknown[] = [];
  const blocks = sseText.split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const dataLines: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length === 0) {
      continue;
    }
    const joined = dataLines.join('\n').trim();
    if (joined.length === 0) {
      continue;
    }
    try {
      messages.push(JSON.parse(joined) as unknown);
    } catch {
      // Ignore malformed SSE event data frames
    }
  }
  return messages;
}

function maybeCaptureProtocolVersion(
  responseMessage: unknown,
  onVersion: (version: string) => void,
): void {
  if (typeof responseMessage !== 'object' || responseMessage === null) {
    return;
  }
  const result = (responseMessage as { result?: unknown }).result;
  if (typeof result !== 'object' || result === null) {
    return;
  }
  const protocolVersion = (result as { protocolVersion?: unknown }).protocolVersion;
  if (typeof protocolVersion === 'string' && protocolVersion.length > 0) {
    onVersion(protocolVersion);
  }
}

export function createStdioBridge(options: StdioBridgeOptions): StdioBridgeHandle {
  const mcpUrl = validateLoopbackMcpUrl(options.mcpUrl);
  const bearerToken = options.bearerToken.trim();
  if (bearerToken.length === 0) {
    throw new GatewayError('ERR_UNAUTHORIZED', 'Capability token must not be empty');
  }

  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const errorOutput = options.errorOutput ?? process.stderr;
  const maxMessageBytes = options.maxMessageBytes ?? MAX_MCP_RAW_BODY_BYTES;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_STDIO_REQUEST_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const bridgeAbortController = new AbortController();
  const inFlight = new Set<Promise<void>>();
  let negotiatedProtocolVersion: string | undefined;

  const writeStdout = (line: string): void => {
    if (!output.writableEnded) {
      output.write(line);
    }
  };

  const forwardLine = async (rawLine: string): Promise<void> => {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) {
      return;
    }

    let parsedMessage: unknown;
    try {
      parsedMessage = JSON.parse(trimmed) as unknown;
    } catch {
      const err = new GatewayError('ERR_VALIDATION', 'Invalid JSON-RPC message on stdin');
      writeStdout(formatJsonRpcErrorLine(null, -32700, err.toEnvelope()));
      return;
    }

    const requestIds = extractRequestIds(parsedMessage);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${bearerToken}`,
    };
    if (negotiatedProtocolVersion !== undefined) {
      headers['mcp-protocol-version'] = negotiatedProtocolVersion;
    }

    const timeoutSignal = AbortSignal.timeout(requestTimeoutMs);
    const signal = AbortSignal.any([bridgeAbortController.signal, timeoutSignal]);

    let response: Response;
    try {
      response = await fetchImpl(mcpUrl, {
        method: 'POST',
        headers,
        body: trimmed,
        signal,
      });
    } catch {
      if (bridgeAbortController.signal.aborted) {
        return;
      }
      const err = new GatewayError(
        'ERR_TRANSPORT_DISCONNECTED',
        'Failed to reach loopback Streamable HTTP MCP endpoint',
      );
      for (const id of requestIds) {
        writeStdout(formatJsonRpcErrorLine(id, -32000, err.toEnvelope()));
      }
      return;
    }

    if (response.status === 202) {
      await response.body?.cancel().catch(() => undefined);
      return;
    }

    const contentType = response.headers.get('content-type') ?? '';

    if (!response.ok) {
      const rawErrorText = await response.text().catch(() => '');
      let envelope: ErrorEnvelope | null = null;
      try {
        const parsedErr: unknown = JSON.parse(rawErrorText);
        const validated = ErrorEnvelopeSchema.safeParse(parsedErr);
        if (validated.success) {
          envelope = validated.data;
        }
      } catch {
        // Fall through to status-mapped envelope
      }

      if (envelope === null) {
        if (response.status === 401) {
          envelope = new GatewayError(
            'ERR_UNAUTHORIZED',
            'Capability token rejected by MCP server',
          ).toEnvelope();
        } else if (response.status === 413) {
          envelope = new GatewayError(
            'ERR_PAYLOAD_TOO_LARGE',
            'Request payload exceeds 6 MiB limit',
          ).toEnvelope();
        } else if (response.status === 403) {
          envelope = new GatewayError(
            'ERR_POLICY_DENIED',
            'Request rejected by MCP server security policy',
          ).toEnvelope();
        } else {
          envelope = new GatewayError(
            'ERR_TRANSPORT_DISCONNECTED',
            `MCP server returned HTTP ${response.status}`,
          ).toEnvelope();
        }
      }

      for (const id of requestIds) {
        writeStdout(formatJsonRpcErrorLine(id, -32000, envelope));
      }
      return;
    }

    if (contentType.includes('text/event-stream')) {
      const sseText = await response.text();
      const messages = parseSseDataMessages(sseText);
      for (const msg of messages) {
        maybeCaptureProtocolVersion(msg, (v) => {
          negotiatedProtocolVersion = v;
        });
        writeStdout(`${JSON.stringify(msg)}\n`);
      }
      return;
    }

    const responseText = await response.text();
    if (responseText.trim().length === 0) {
      return;
    }

    let parsedResponse: unknown;
    try {
      parsedResponse = JSON.parse(responseText) as unknown;
    } catch {
      const err = new GatewayError('ERR_VALIDATION', 'Invalid JSON response from MCP server');
      for (const id of requestIds) {
        writeStdout(formatJsonRpcErrorLine(id, -32000, err.toEnvelope()));
      }
      return;
    }

    if (Array.isArray(parsedResponse)) {
      for (const item of parsedResponse) {
        maybeCaptureProtocolVersion(item, (v) => {
          negotiatedProtocolVersion = v;
        });
        writeStdout(`${JSON.stringify(item)}\n`);
      }
      return;
    }

    maybeCaptureProtocolVersion(parsedResponse, (v) => {
      negotiatedProtocolVersion = v;
    });
    writeStdout(`${JSON.stringify(parsedResponse)}\n`);
  };

  const dispatchLine = (line: string): void => {
    const task = forwardLine(line).catch((err: unknown) => {
      const message = err instanceof Error ? err.message : 'Unexpected bridge error';
      errorOutput.write(
        `${JSON.stringify({ event: 'stdio_bridge_request_error', error: message })}\n`,
      );
    });
    inFlight.add(task);
    void task.finally(() => {
      inFlight.delete(task);
    });
  };

  // Bounded line framing state: never buffers beyond `maxMessageBytes` per line.
  let lineChunks: Buffer[] = [];
  let lineByteCount = 0;
  let lineOversized = false;
  let oversizedPrefix = Buffer.alloc(0);
  let oversizedSuffix = Buffer.alloc(0);

  const resetLineState = (): void => {
    lineChunks = [];
    lineByteCount = 0;
    lineOversized = false;
    oversizedPrefix = Buffer.alloc(0);
    oversizedSuffix = Buffer.alloc(0);
  };

  const updateOversizedSuffix = (segment: Buffer): void => {
    if (segment.byteLength === 0) {
      return;
    }
    const tailSlice =
      segment.byteLength > OVERSIZED_WINDOW_BYTES
        ? segment.subarray(segment.byteLength - OVERSIZED_WINDOW_BYTES)
        : segment;
    if (tailSlice.byteLength === OVERSIZED_WINDOW_BYTES) {
      oversizedSuffix = Buffer.from(tailSlice);
      return;
    }
    const combined = Buffer.concat([oversizedSuffix, tailSlice]);
    oversizedSuffix =
      combined.byteLength > OVERSIZED_WINDOW_BYTES
        ? combined.subarray(combined.byteLength - OVERSIZED_WINDOW_BYTES)
        : combined;
  };

  const emitOversizedLineError = (): void => {
    const id =
      extractIdFromText(oversizedPrefix.toString('utf8'), false) ??
      extractIdFromText(oversizedSuffix.toString('utf8'), true);
    const err = new GatewayError(
      'ERR_PAYLOAD_TOO_LARGE',
      `JSON-RPC message exceeds maximum allowed size of ${maxMessageBytes} bytes`,
      { maxBytes: maxMessageBytes },
    );
    writeStdout(formatJsonRpcErrorLine(id, -32000, err.toEnvelope()));
  };

  const appendSegment = (segment: Buffer): void => {
    if (segment.byteLength === 0) {
      return;
    }
    if (lineOversized) {
      updateOversizedSuffix(segment);
      return;
    }

    const nextSize = lineByteCount + segment.byteLength;
    if (nextSize > maxMessageBytes) {
      lineOversized = true;
      const combinedHead = Buffer.concat(
        [...lineChunks, segment],
        Math.min(nextSize, OVERSIZED_WINDOW_BYTES),
      );
      oversizedPrefix = combinedHead.subarray(0, OVERSIZED_WINDOW_BYTES);
      // Seed tail window from the end of existing lineChunks before appending segment
      // so a JSON-RPC "id" split across the threshold chunk boundary is still captured.
      let tailRemaining = OVERSIZED_WINDOW_BYTES;
      const tailParts: Buffer[] = [];
      for (let i = lineChunks.length - 1; i >= 0 && tailRemaining > 0; i -= 1) {
        const chunk = lineChunks[i];
        if (chunk === undefined) {
          continue;
        }
        if (chunk.byteLength >= tailRemaining) {
          tailParts.unshift(chunk.subarray(chunk.byteLength - tailRemaining));
          tailRemaining = 0;
        } else {
          tailParts.unshift(chunk);
          tailRemaining -= chunk.byteLength;
        }
      }
      oversizedSuffix = tailParts.length > 0 ? Buffer.concat(tailParts) : Buffer.alloc(0);
      updateOversizedSuffix(segment);
      lineChunks = [];
      lineByteCount = nextSize;
      return;
    }

    lineChunks.push(segment);
    lineByteCount = nextSize;
  };

  const flushLine = (): void => {
    if (lineOversized) {
      emitOversizedLineError();
      resetLineState();
      return;
    }
    if (lineByteCount === 0) {
      resetLineState();
      return;
    }
    const lineBuffer = Buffer.concat(lineChunks, lineByteCount);
    resetLineState();
    const rawLine = lineBuffer.toString('utf8').replace(/\r$/, '');
    dispatchLine(rawLine);
  };

  const done = new Promise<void>((resolve) => {
    const onData = (chunk: Buffer | string): void => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      let offset = 0;
      while (offset < buf.byteLength) {
        const nlIndex = buf.indexOf(0x0a, offset);
        if (nlIndex === -1) {
          appendSegment(buf.subarray(offset));
          break;
        }
        appendSegment(buf.subarray(offset, nlIndex));
        flushLine();
        offset = nlIndex + 1;
      }
    };

    const finish = (): void => {
      input.removeListener('data', onData);
      input.removeListener('end', onEnd);
      input.removeListener('error', onError);
      void Promise.allSettled(Array.from(inFlight)).then(() => {
        resolve();
      });
    };

    const onEnd = (): void => {
      if (lineByteCount > 0 || lineOversized) {
        flushLine();
      }
      finish();
    };

    const onError = (): void => {
      bridgeAbortController.abort();
      finish();
    };

    input.on('data', onData);
    input.once('end', onEnd);
    input.once('error', onError);
  });

  return {
    done,
    stop(): void {
      bridgeAbortController.abort();
    },
  };
}

export async function runStdioBridge(env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const mcpUrl = env.WA_MCP_URL?.trim() ?? DEFAULT_STDIO_MCP_URL;
  const effectiveUrl = mcpUrl.length > 0 ? mcpUrl : DEFAULT_STDIO_MCP_URL;
  const bearerToken = loadBridgeToken(env, process.stderr);

  const bridge = createStdioBridge({
    mcpUrl: effectiveUrl,
    bearerToken,
    input: process.stdin,
    output: process.stdout,
    errorOutput: process.stderr,
  });

  const onSignal = (): void => {
    bridge.stop();
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  await bridge.done;
}

function isDirectExecution(): boolean {
  const entryArg = process.argv[1];
  if (entryArg === undefined) {
    return false;
  }
  const currentFile = fileURLToPath(import.meta.url);
  return path.resolve(entryArg) === path.resolve(currentFile);
}

if (isDirectExecution()) {
  runStdioBridge(process.env).catch((err: unknown) => {
    const message = err instanceof Error ? err.message : 'Fatal stdio bridge error';
    process.stderr.write(`${JSON.stringify({ event: 'stdio_bridge_fatal', error: message })}\n`);
    process.exit(1);
  });
}
