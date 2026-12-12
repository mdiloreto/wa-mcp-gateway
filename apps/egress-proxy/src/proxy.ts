import net from 'node:net';
import { type AuditLogger, type AuditLogEntry, createPinoAuditLogger } from './audit.js';
import {
  DEFAULT_ALLOWED_DOMAINS,
  DEFAULT_ALLOWED_PORTS,
  DEFAULT_MAX_EARLY_DATA_BYTES,
  DEFAULT_MAX_HEADER_BYTES,
  looksLikePipelinedHttpRequest,
  normalizeAllowedDomains,
  parseConnectRequest,
} from './parser.js';
import {
  createDefaultDnsResolver,
  defaultPinnedDialer,
  dialPinnedIps,
  type DnsResolver,
  resolveAndValidateGlobalUnicast,
  type UpstreamDialer,
} from './resolver.js';

export const DEFAULT_LISTEN_HOST = '0.0.0.0';
export const DEFAULT_LISTEN_PORT = 3128;
export const DEFAULT_HEADER_TIMEOUT_MS = 10_000;
export const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_CONCURRENT_TUNNELS = 64;
export const DEFAULT_IDLE_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_TUNNEL_BYTES = 128 * 1024 * 1024;

export type SlotByIpResolver =
  | Readonly<Record<string, string>>
  | ((remoteAddress: string | undefined) => string | undefined);

export interface EgressProxyOptions {
  readonly listenHost?: string;
  readonly listenPort?: number;
  readonly allowedDomains?: readonly string[];
  readonly allowedPorts?: readonly number[];
  readonly maxHeaderBytes?: number;
  readonly maxEarlyDataBytes?: number;
  readonly headerTimeoutMs?: number;
  readonly connectTimeoutMs?: number;
  readonly maxConnections?: number;
  readonly maxSocketsPerIp?: number;
  readonly maxConcurrentTunnels?: number;
  readonly idleTimeoutMs?: number;
  readonly maxTunnelBytes?: number;
  readonly resolver?: DnsResolver;
  readonly dialer?: UpstreamDialer;
  readonly slotCredentials?: Readonly<Record<string, string>>;
  readonly slotByIp?: SlotByIpResolver;
  readonly auditLogger?: AuditLogger;
  readonly onAuditLog?: (entry: AuditLogEntry) => void;
}

export interface EgressProxyServer {
  start(): Promise<{ readonly host: string; readonly port: number }>;
  stop(): Promise<void>;
  getActiveTunnelCount(): number;
  address(): { readonly host: string; readonly port: number } | null;
}

const CRLFCRLF = Buffer.from('\r\n\r\n', 'ascii');
const SAFE_SLOT_RE = /^[A-Za-z0-9._:-]{1,64}$/;

function buildHttpErrorResponse(status: 403 | 405 | 502 | 503): string {
  switch (status) {
    case 403:
      return 'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n';
    case 405:
      return 'HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\nContent-Length: 0\r\n\r\n';
    case 502:
      return 'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n';
    case 503:
      return 'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n';
  }
}

function normalizeRemoteIp(remoteAddress: string | undefined): string | undefined {
  if (remoteAddress === undefined || remoteAddress.length === 0) {
    return undefined;
  }
  if (remoteAddress.startsWith('::ffff:')) {
    return remoteAddress.slice('::ffff:'.length);
  }
  return remoteAddress;
}

function resolveSlotFromIp(
  normalizedIp: string | undefined,
  slotByIp: SlotByIpResolver | undefined,
): string | null {
  if (slotByIp !== undefined) {
    const mapped =
      typeof slotByIp === 'function'
        ? slotByIp(normalizedIp)
        : normalizedIp !== undefined && Object.prototype.hasOwnProperty.call(slotByIp, normalizedIp)
          ? slotByIp[normalizedIp]
          : undefined;
    if (mapped !== undefined && SAFE_SLOT_RE.test(mapped)) {
      return mapped;
    }
  }
  if (normalizedIp !== undefined && SAFE_SLOT_RE.test(normalizedIp)) {
    return normalizedIp;
  }
  return null;
}

function hasBareLineEndingBefore(buf: Buffer, limit: number): boolean {
  const end = Math.min(buf.length, limit);
  for (let i = 0; i < end; i += 1) {
    const byte = buf[i];
    if (byte === 0x0a) {
      if (i === 0 || buf[i - 1] !== 0x0d) {
        return true;
      }
    } else if (byte === 0x0d) {
      if (i + 1 < end && buf[i + 1] !== 0x0a) {
        return true;
      }
    }
  }
  return false;
}

function sendErrorAndClose(socket: net.Socket, status: 403 | 405 | 502 | 503): void {
  if (socket.destroyed) {
    return;
  }
  socket.removeAllListeners('data');
  socket.resume();
  const payload = buildHttpErrorResponse(status);
  socket.end(payload);
  const killTimer = setTimeout(() => {
    if (!socket.destroyed) {
      socket.destroy();
    }
  }, 1_000);
  killTimer.unref();
  socket.once('close', () => {
    clearTimeout(killTimer);
  });
}

export function createEgressProxy(options: EgressProxyOptions = {}): EgressProxyServer {
  const listenHost = options.listenHost ?? DEFAULT_LISTEN_HOST;
  const listenPort = options.listenPort ?? DEFAULT_LISTEN_PORT;
  const allowedDomains = normalizeAllowedDomains(options.allowedDomains ?? DEFAULT_ALLOWED_DOMAINS);
  const allowedPorts = options.allowedPorts ?? DEFAULT_ALLOWED_PORTS;
  const maxHeaderBytes = options.maxHeaderBytes ?? DEFAULT_MAX_HEADER_BYTES;
  const maxEarlyDataBytes = options.maxEarlyDataBytes ?? DEFAULT_MAX_EARLY_DATA_BYTES;
  const headerTimeoutMs = options.headerTimeoutMs ?? DEFAULT_HEADER_TIMEOUT_MS;
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const maxSocketsPerIp = options.maxSocketsPerIp ?? 64;
  const maxConcurrentTunnels = options.maxConcurrentTunnels ?? DEFAULT_MAX_CONCURRENT_TUNNELS;
  const idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
  const maxTunnelBytes = options.maxTunnelBytes ?? DEFAULT_MAX_TUNNEL_BYTES;
  const resolver = options.resolver ?? createDefaultDnsResolver();
  const dialer = options.dialer ?? defaultPinnedDialer;
  const slotCredentials = options.slotCredentials;
  const slotByIp = options.slotByIp;
  const auditLogger =
    options.auditLogger ?? createPinoAuditLogger(undefined, options.onAuditLog);

  let activeTunnels = 0;
  const openSockets = new Set<net.Socket>();
  const socketsPerIp = new Map<string | undefined, number>();
  const activeTunnelTeardowns = new Set<() => void>();

  function emitAudit(entry: Omit<AuditLogEntry, 'timestamp'>): void {
    auditLogger.log({
      timestamp: new Date().toISOString(),
      ...entry,
    });
  }

  function handleConnection(clientSocket: net.Socket): void {
    const startTimeMs = Date.now();
    const ip = normalizeRemoteIp(clientSocket.remoteAddress);
    const ipFallbackSlot = resolveSlotFromIp(ip, slotByIp);
    const count = socketsPerIp.get(ip) ?? 0;
    if (count >= maxSocketsPerIp) {
      clientSocket.destroy();
      emitAudit({
        slot: ipFallbackSlot,
        domain: null,
        port: null,
        decision: 'deny',
        status: 503,
        pinnedIp: null,
        bytesTransferred: 0,
        durationMs: Date.now() - startTimeMs,
        reason: 'socket_limit_per_ip_exceeded',
      });
      return;
    }

    socketsPerIp.set(ip, count + 1);
    openSockets.add(clientSocket);
    clientSocket.once('close', () => {
      openSockets.delete(clientSocket);
      const remaining = (socketsPerIp.get(ip) ?? 1) - 1;
      if (remaining === 0) {
        socketsPerIp.delete(ip);
      } else {
        socketsPerIp.set(ip, remaining);
      }
    });
    // Prevent unhandled socket errors from crashing the proxy process.
    clientSocket.on('error', () => {
      // Handled via close/state transitions.
    });

    let state: 'reading_headers' | 'connecting' | 'tunneling' | 'closed' = 'reading_headers';
    let headerChunks: Buffer[] = [];
    let headerTotalBytes = 0;

    const headerTimer = setTimeout(() => {
      if (state !== 'reading_headers') {
        return;
      }
      state = 'closed';
      emitAudit({
        slot: ipFallbackSlot,
        domain: null,
        port: null,
        decision: 'deny',
        status: 403,
        pinnedIp: null,
        bytesTransferred: 0,
        durationMs: Date.now() - startTimeMs,
        reason: 'header_timeout',
      });
      sendErrorAndClose(clientSocket, 403);
    }, headerTimeoutMs);
    headerTimer.unref();

    const clearHeaderTimer = (): void => {
      clearTimeout(headerTimer);
    };

    clientSocket.once('close', () => {
      clearHeaderTimer();
      if (state === 'reading_headers') {
        state = 'closed';
      }
    });

    const onHeaderData = (chunk: Buffer): void => {
      if (state !== 'reading_headers') {
        return;
      }

      headerChunks.push(chunk);
      headerTotalBytes += chunk.length;

      const combined = headerChunks.length === 1 ? (headerChunks[0] ?? chunk) : Buffer.concat(headerChunks);
      const headerEndIdx = combined.indexOf(CRLFCRLF);

      if (headerEndIdx === -1) {
        if (hasBareLineEndingBefore(combined, Math.min(combined.length, maxHeaderBytes))) {
          state = 'closed';
          clearHeaderTimer();
          emitAudit({
            slot: ipFallbackSlot,
            domain: null,
            port: null,
            decision: 'deny',
            status: 403,
            pinnedIp: null,
            bytesTransferred: 0,
            durationMs: Date.now() - startTimeMs,
            reason: 'malformed_line_ending',
          });
          sendErrorAndClose(clientSocket, 403);
          return;
        }

        if (headerTotalBytes > maxHeaderBytes) {
          state = 'closed';
          clearHeaderTimer();
          emitAudit({
            slot: ipFallbackSlot,
            domain: null,
            port: null,
            decision: 'deny',
            status: 403,
            pinnedIp: null,
            bytesTransferred: 0,
            durationMs: Date.now() - startTimeMs,
            reason: 'header_too_large',
          });
          sendErrorAndClose(clientSocket, 403);
          return;
        }

        headerChunks = [combined];
        return;
      }

      const headerByteLength = headerEndIdx + CRLFCRLF.length;
      clearHeaderTimer();
      clientSocket.off('data', onHeaderData);

      if (headerByteLength > maxHeaderBytes) {
        state = 'closed';
        emitAudit({
          slot: ipFallbackSlot,
          domain: null,
          port: null,
          decision: 'deny',
          status: 403,
          pinnedIp: null,
          bytesTransferred: 0,
          durationMs: Date.now() - startTimeMs,
          reason: 'header_too_large',
        });
        sendErrorAndClose(clientSocket, 403);
        return;
      }

      const headerBuffer = combined.subarray(0, headerByteLength);
      const initialEarlyData = combined.subarray(headerByteLength);
      headerChunks = [];

      const parsed = parseConnectRequest(headerBuffer, initialEarlyData, {
        allowedDomains,
        allowedPorts,
        maxEarlyDataBytes,
        ...(slotCredentials !== undefined ? { slotCredentials } : {}),
      });

      if (!parsed.ok) {
        state = 'closed';
        emitAudit({
          slot: parsed.slot ?? ipFallbackSlot,
          domain: parsed.domain,
          port: parsed.port,
          decision: 'deny',
          status: parsed.status,
          pinnedIp: null,
          bytesTransferred: 0,
          durationMs: Date.now() - startTimeMs,
          reason: parsed.reason,
        });
        sendErrorAndClose(clientSocket, parsed.status);
        return;
      }

      const attributedSlot = parsed.slot ?? ipFallbackSlot;

      // Enforce concurrent tunnel cap synchronously before async DNS/dialing.
      if (activeTunnels >= maxConcurrentTunnels) {
        state = 'closed';
        emitAudit({
          slot: attributedSlot,
          domain: parsed.host,
          port: parsed.port,
          decision: 'deny',
          status: 503,
          pinnedIp: null,
          bytesTransferred: 0,
          durationMs: Date.now() - startTimeMs,
          reason: 'concurrency_limit_exceeded',
        });
        sendErrorAndClose(clientSocket, 503);
        return;
      }

      activeTunnels += 1;
      let slotReleased = false;
      const releaseConcurrencySlot = (): void => {
        if (!slotReleased) {
          slotReleased = true;
          activeTunnels = Math.max(0, activeTunnels - 1);
        }
      };

      state = 'connecting';
      const connectState = { aborted: false };
      const isConnectingAborted = (): boolean => connectState.aborted || clientSocket.destroyed;
      const earlyDataChunks: Buffer[] = parsed.earlyData.length > 0 ? [parsed.earlyData] : [];
      let earlyDataBytes = parsed.earlyData.length;

      const onConnectingData = (extraChunk: Buffer): void => {
        if (state !== 'connecting' || connectState.aborted) {
          return;
        }
        earlyDataChunks.push(extraChunk);
        earlyDataBytes += extraChunk.length;

        if (earlyDataBytes > maxEarlyDataBytes) {
          connectState.aborted = true;
          state = 'closed';
          clientSocket.off('data', onConnectingData);
          releaseConcurrencySlot();
          emitAudit({
            slot: attributedSlot,
            domain: parsed.host,
            port: parsed.port,
            decision: 'deny',
            status: 403,
            pinnedIp: null,
            bytesTransferred: 0,
            durationMs: Date.now() - startTimeMs,
            reason: 'early_data_too_large',
          });
          sendErrorAndClose(clientSocket, 403);
          return;
        }

        const mergedEarly = Buffer.concat(earlyDataChunks);
        if (looksLikePipelinedHttpRequest(mergedEarly)) {
          connectState.aborted = true;
          state = 'closed';
          clientSocket.off('data', onConnectingData);
          releaseConcurrencySlot();
          emitAudit({
            slot: attributedSlot,
            domain: parsed.host,
            port: parsed.port,
            decision: 'deny',
            status: 403,
            pinnedIp: null,
            bytesTransferred: 0,
            durationMs: Date.now() - startTimeMs,
            reason: 'pipelined_request',
          });
          sendErrorAndClose(clientSocket, 403);
        }
      };

      const onConnectingClose = (): void => {
        if (state === 'connecting') {
          connectState.aborted = true;
          state = 'closed';
        }
      };

      clientSocket.on('data', onConnectingData);
      clientSocket.once('close', onConnectingClose);

      void (async () => {
        try {
          const resolution = await resolveAndValidateGlobalUnicast(parsed.host, resolver);
          if (isConnectingAborted()) {
            releaseConcurrencySlot();
            return;
          }

          if (!resolution.ok) {
            state = 'closed';
            clientSocket.off('data', onConnectingData);
            clientSocket.off('close', onConnectingClose);
            releaseConcurrencySlot();
            const status = resolution.reason === 'dns_resolution_failed' ? 503 : 403;
            emitAudit({
              slot: attributedSlot,
              domain: parsed.host,
              port: parsed.port,
              decision: 'deny',
              status,
              pinnedIp: null,
              bytesTransferred: 0,
              durationMs: Date.now() - startTimeMs,
              reason: resolution.reason,
            });
            sendErrorAndClose(clientSocket, status);
            return;
          }

          const dialResult = await dialPinnedIps(
            parsed.host,
            parsed.port,
            resolution.ips,
            dialer,
            connectTimeoutMs,
            isConnectingAborted,
          );

          if (isConnectingAborted()) {
            if (dialResult.ok) {
              dialResult.socket.destroy();
            }
            releaseConcurrencySlot();
            return;
          }

          if (!dialResult.ok) {
            state = 'closed';
            clientSocket.off('data', onConnectingData);
            clientSocket.off('close', onConnectingClose);
            releaseConcurrencySlot();
            emitAudit({
              slot: attributedSlot,
              domain: parsed.host,
              port: parsed.port,
              decision: 'allow',
              status: 502,
              pinnedIp: null,
              bytesTransferred: 0,
              durationMs: Date.now() - startTimeMs,
              reason: dialResult.reason,
            });
            sendErrorAndClose(clientSocket, 502);
            return;
          }

          const upstreamSocket = dialResult.socket;
          const pinnedIp = dialResult.pinnedIp;

          openSockets.add(upstreamSocket);
          upstreamSocket.once('close', () => {
            openSockets.delete(upstreamSocket);
          });

          clientSocket.off('data', onConnectingData);
          clientSocket.off('close', onConnectingClose);

          state = 'tunneling';
          establishTunnel({
            clientSocket,
            upstreamSocket,
            earlyData: earlyDataChunks.length > 0 ? Buffer.concat(earlyDataChunks) : Buffer.alloc(0),
            slot: attributedSlot,
            domain: parsed.host,
            port: parsed.port,
            pinnedIp,
            startTimeMs,
            releaseConcurrencySlot,
          });
        } catch {
          if (!connectState.aborted) {
            state = 'closed';
            clientSocket.off('data', onConnectingData);
            clientSocket.off('close', onConnectingClose);
            releaseConcurrencySlot();
            emitAudit({
              slot: attributedSlot,
              domain: parsed.host,
              port: parsed.port,
              decision: 'deny',
              status: 403,
              pinnedIp: null,
              bytesTransferred: 0,
              durationMs: Date.now() - startTimeMs,
              reason: 'internal_connect_error',
            });
            sendErrorAndClose(clientSocket, 403);
          } else {
            releaseConcurrencySlot();
          }
        }
      })();
    };

    clientSocket.on('data', onHeaderData);
  }

  interface TunnelParams {
    readonly clientSocket: net.Socket;
    readonly upstreamSocket: net.Socket;
    readonly earlyData: Buffer;
    readonly slot: string | null;
    readonly domain: string;
    readonly port: number;
    readonly pinnedIp: string;
    readonly startTimeMs: number;
    readonly releaseConcurrencySlot: () => void;
  }

  function establishTunnel(params: TunnelParams): void {
    const {
      clientSocket,
      upstreamSocket,
      earlyData,
      slot,
      domain,
      port,
      pinnedIp,
      startTimeMs,
      releaseConcurrencySlot,
    } = params;

    let bytesTransferred = 0;
    let finalized = false;
    let terminationReason = 'tunnel_closed';
    let clientClosed = false;
    let upstreamClosed = false;

    const finalizeTunnel = (reason: string, forceDestroy: boolean): void => {
      if (finalized) {
        return;
      }
      finalized = true;
      terminationReason = reason;
      clearTimeout(idleTimer);
      activeTunnelTeardowns.delete(shutdownTeardown);

      if (forceDestroy) {
        if (!clientSocket.destroyed) {
          clientSocket.destroy();
        }
        if (!upstreamSocket.destroyed) {
          upstreamSocket.destroy();
        }
      }

      releaseConcurrencySlot();
      emitAudit({
        slot,
        domain,
        port,
        decision: 'allow',
        status: 200,
        pinnedIp,
        bytesTransferred,
        durationMs: Date.now() - startTimeMs,
        reason: terminationReason,
      });
    };

    const shutdownTeardown = (): void => {
      finalizeTunnel('server_shutdown', true);
    };
    activeTunnelTeardowns.add(shutdownTeardown);

    const idleTimer = setTimeout(() => {
      finalizeTunnel('idle_timeout', true);
    }, idleTimeoutMs);
    idleTimer.unref();

    const refreshIdle = (): void => {
      if (!finalized) {
        idleTimer.refresh();
      }
    };

    const forwardChunk = (source: net.Socket, target: net.Socket, chunk: Buffer): void => {
      if (finalized) {
        return;
      }
      if (bytesTransferred + chunk.length > maxTunnelBytes) {
        finalizeTunnel('byte_cap_exceeded', true);
        return;
      }
      bytesTransferred += chunk.length;
      refreshIdle();

      if (target.destroyed || !target.writable) {
        return;
      }
      const canContinue = target.write(chunk);
      if (!canContinue && !source.destroyed) {
        source.pause();
      }
    };

    clientSocket.on('data', (chunk: Buffer) => {
      forwardChunk(clientSocket, upstreamSocket, chunk);
    });

    upstreamSocket.on('data', (chunk: Buffer) => {
      forwardChunk(upstreamSocket, clientSocket, chunk);
    });

    upstreamSocket.on('drain', () => {
      if (!finalized && !clientSocket.destroyed) {
        clientSocket.resume();
      }
    });

    clientSocket.on('drain', () => {
      if (!finalized && !upstreamSocket.destroyed) {
        upstreamSocket.resume();
      }
    });

    clientSocket.on('end', () => {
      if (!upstreamSocket.destroyed) {
        upstreamSocket.end();
      }
    });

    upstreamSocket.on('end', () => {
      if (!clientSocket.destroyed) {
        clientSocket.end();
      }
    });

    clientSocket.on('error', () => {
      finalizeTunnel('client_error', true);
    });

    upstreamSocket.on('error', () => {
      finalizeTunnel('upstream_error', true);
    });

    const drainAndClosePeer = (peer: net.Socket): void => {
      if (peer.destroyed) {
        return;
      }
      if (peer.writableLength > 0 && peer.writable) {
        peer.once('finish', () => {
          if (!peer.destroyed) {
            peer.destroy();
          }
        });
        peer.end();
      } else {
        peer.destroy();
      }
    };

    clientSocket.once('close', () => {
      clientClosed = true;
      drainAndClosePeer(upstreamSocket);
      if (upstreamClosed || upstreamSocket.destroyed) {
        finalizeTunnel('tunnel_closed', false);
      }
    });

    upstreamSocket.once('close', () => {
      upstreamClosed = true;
      drainAndClosePeer(clientSocket);
      if (clientClosed || clientSocket.destroyed) {
        finalizeTunnel('tunnel_closed', false);
      }
    });

    // Establish tunnel with HTTP/1.1 200 Connection Established.
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');

    // Forward any bounded early data buffered before tunnel establishment.
    if (earlyData.length > 0) {
      forwardChunk(clientSocket, upstreamSocket, earlyData);
    }
  }

  const server = net.createServer({ allowHalfOpen: false }, handleConnection);
  server.maxConnections = options.maxConnections ?? 256;

  return {
    start(): Promise<{ readonly host: string; readonly port: number }> {
      return new Promise((resolve, reject) => {
        const onError = (err: Error): void => {
          reject(err);
        };
        server.once('error', onError);
        server.listen(listenPort, listenHost, () => {
          server.off('error', onError);
          const addr = server.address();
          if (addr === null || typeof addr === 'string') {
            reject(new Error('Failed to bind egress proxy TCP address'));
            return;
          }
          resolve({ host: addr.address, port: addr.port });
        });
      });
    },

    stop(): Promise<void> {
      return new Promise((resolve, reject) => {
        for (const teardown of [...activeTunnelTeardowns]) {
          teardown();
        }
        for (const socket of [...openSockets]) {
          if (!socket.destroyed) {
            socket.destroy();
          }
        }
        if (!server.listening) {
          resolve();
          return;
        }
        server.close((err) => {
          if (err !== undefined) {
            reject(err);
            return;
          }
          resolve();
        });
      });
    },

    getActiveTunnelCount(): number {
      return activeTunnels;
    },

    address(): { readonly host: string; readonly port: number } | null {
      const addr = server.address();
      if (addr === null || typeof addr === 'string') {
        return null;
      }
      return { host: addr.address, port: addr.port };
    },
  };
}
