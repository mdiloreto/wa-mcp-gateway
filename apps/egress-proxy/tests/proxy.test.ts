import net from 'node:net';
import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import { type AuditLogEntry, createPinoAuditLogger } from '../src/audit.js';
import { buildOptionsFromEnv } from '../src/main.js';
import {
  createEgressProxy,
  type EgressProxyOptions,
  type EgressProxyServer,
} from '../src/proxy.js';
import { type DialTarget, type DnsResolver } from '../src/resolver.js';

function makeNoDataError(): NodeJS.ErrnoException {
  const err = new Error('ENODATA') as NodeJS.ErrnoException;
  err.code = 'ENODATA';
  return err;
}

interface EchoServerHandle {
  readonly port: number;
  readonly connections: Set<net.Socket>;
  close(): Promise<void>;
}

async function startEchoServer(): Promise<EchoServerHandle> {
  const connections = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    connections.add(socket);
    socket.on('close', () => {
      connections.delete(socket);
    });
    socket.on('error', () => {
      // ignore reset in teardown tests
    });
    socket.on('data', (chunk) => {
      if (!socket.destroyed && socket.writable) {
        socket.write(chunk);
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });

  const addr = server.address();
  if (addr === null || typeof addr === 'string') {
    throw new Error('Failed to bind local echo server');
  }

  return {
    port: addr.port,
    connections,
    close(): Promise<void> {
      for (const s of [...connections]) {
        s.destroy();
      }
      return new Promise((resolve, reject) => {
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

function sendRawRequestAndReadResponse(
  port: number,
  rawPayload: string | Buffer,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    const chunks: Buffer[] = [];
    socket.once('error', reject);
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
    });
    socket.once('close', () => {
      resolve(Buffer.concat(chunks).toString('latin1'));
    });
    socket.once('connect', () => {
      socket.write(rawPayload);
    });
  });
}

interface EstablishedClient {
  readonly socket: net.Socket;
  readonly responseHeader: string;
  readonly initialBody: Buffer;
}

function openConnectTunnel(
  proxyPort: number,
  requestRaw: string,
): Promise<EstablishedClient> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port: proxyPort });
    const chunks: Buffer[] = [];
    const crlfcrlf = Buffer.from('\r\n\r\n', 'ascii');

    const onError = (err: Error): void => {
      reject(err);
    };

    const onData = (chunk: Buffer): void => {
      chunks.push(chunk);
      const merged = Buffer.concat(chunks);
      const idx = merged.indexOf(crlfcrlf);
      if (idx !== -1) {
        socket.off('data', onData);
        socket.off('error', onError);
        const header = merged.subarray(0, idx + 4).toString('latin1');
        const rest = merged.subarray(idx + 4);
        resolve({ socket, responseHeader: header, initialBody: rest });
      }
    };

    socket.once('error', onError);
    socket.on('data', onData);
    socket.once('connect', () => {
      socket.write(requestRaw);
    });
  });
}

function connectLocalSocket(port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    socket.once('error', reject);
    socket.once('connect', () => {
      socket.off('error', reject);
      resolve(socket);
    });
  });
}

function waitForClose(socket: net.Socket): Promise<void> {
  if (socket.destroyed) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    socket.once('close', () => {
      resolve();
    });
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error('Timed out waiting for condition');
    }
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
}

describe('Egress Proxy end-to-end TCP server', () => {
  const cleanups: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  async function startProxy(
    overrides: EgressProxyOptions = {},
  ): Promise<{
    proxy: EgressProxyServer;
    port: number;
    logs: AuditLogEntry[];
    rawLogChunks: string[];
  }> {
    const logs: AuditLogEntry[] = [];
    const rawLogChunks: string[] = [];
    const logStream = new PassThrough();
    logStream.on('data', (chunk: Buffer) => {
      rawLogChunks.push(chunk.toString('utf8'));
    });

    const auditLogger = createPinoAuditLogger(logStream, (entry) => {
      logs.push(entry);
    });

    const proxy = createEgressProxy({
      listenHost: '127.0.0.1',
      listenPort: 0,
      auditLogger,
      ...overrides,
    });
    const addr = await proxy.start();
    cleanups.push(() => proxy.stop());
    return { proxy, port: addr.port, logs, rawLogChunks };
  }

  it('drops connections beyond maxConnections before processing headers', async () => {
    const { port, logs } = await startProxy({ maxConnections: 1 });
    const first = await connectLocalSocket(port);
    try {
      const second = await connectLocalSocket(port);
      await waitForClose(second);
      expect(logs).toEqual([]);
      expect(first.destroyed).toBe(false);
    } finally {
      first.destroy();
    }
  });

  it('denies excess sockets per IP before reading bytes and releases capacity on close', async () => {
    const { port, logs } = await startProxy({ maxSocketsPerIp: 1 });
    const first = await connectLocalSocket(port);
    const second = await connectLocalSocket(port);
    await waitForClose(second);
    expect(logs).toMatchObject([{
      slot: '127.0.0.1',
      decision: 'deny',
      status: 503,
      bytesTransferred: 0,
      reason: 'socket_limit_per_ip_exceeded',
    }]);
    first.end();
    await waitForClose(first);
    const response = await sendRawRequestAndReadResponse(port, 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n');
    expect(response).toContain('405 Method Not Allowed');
  });

  it('rejects non-CONNECT methods with exact HTTP 405 and zero DNS/dial calls', async () => {
    let dnsCalled = false;
    let dialCalled = false;
    const { port, logs } = await startProxy({
      resolver: {
        resolve4: () => {
          dnsCalled = true;
          return Promise.resolve(['157.240.1.54']);
        },
        resolve6: () => {
          dnsCalled = true;
          return Promise.reject(makeNoDataError());
        },
      },
      dialer: () => {
        dialCalled = true;
        return Promise.reject(new Error('should not dial'));
      },
    });

    const resGet = await sendRawRequestAndReadResponse(
      port,
      'GET https://web.whatsapp.com/ HTTP/1.1\r\nHost: web.whatsapp.com\r\n\r\n',
    );
    expect(resGet).toContain('HTTP/1.1 405 Method Not Allowed\r\n');
    expect(resGet).toContain('Allow: CONNECT\r\n');

    const resPost = await sendRawRequestAndReadResponse(
      port,
      'POST / HTTP/1.1\r\nHost: web.whatsapp.com\r\n\r\n',
    );
    expect(resPost).toContain('HTTP/1.1 405 Method Not Allowed\r\n');

    expect(dnsCalled).toBe(false);
    expect(dialCalled).toBe(false);
    expect(logs.map((l) => l.status)).toEqual([405, 405]);
  });

  it('rejects headers exceeding 8 KiB with exact HTTP 403 without DNS or dialing', async () => {
    let dnsCalled = false;
    const { port, logs } = await startProxy({
      resolver: {
        resolve4: () => {
          dnsCalled = true;
          return Promise.resolve(['157.240.1.54']);
        },
        resolve6: () => Promise.reject(makeNoDataError()),
      },
    });

    const hugeHeader = `CONNECT web.whatsapp.com:443 HTTP/1.1\r\nX-Pad: ${'A'.repeat(8500)}\r\n\r\n`;
    const res = await sendRawRequestAndReadResponse(port, hugeHeader);
    expect(res).toContain('HTTP/1.1 403 Forbidden\r\n');
    expect(dnsCalled).toBe(false);
    expect(logs[0]?.status).toBe(403);
    expect(logs[0]?.reason).toBe('header_too_large');
  });

  it('rejects malformed, punycode, userinfo, percent-encoded, absolute-form, IP-literal, non-443, and pipelined targets with 403', async () => {
    let dnsCalled = false;
    let dialCalled = false;
    const { port } = await startProxy({
      resolver: {
        resolve4: () => {
          dnsCalled = true;
          return Promise.resolve(['157.240.1.54']);
        },
        resolve6: () => Promise.reject(makeNoDataError()),
      },
      dialer: () => {
        dialCalled = true;
        return Promise.reject(new Error('should not dial'));
      },
    });

    const badRequests = [
      'CONNECT xn--whatsapp.com:443 HTTP/1.1\r\n\r\n',
      'CONNECT user@web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
      'CONNECT web.whatsapp.com%2f:443 HTTP/1.1\r\n\r\n',
      'CONNECT https://web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
      'CONNECT 157.240.1.54:443 HTTP/1.1\r\n\r\n',
      'CONNECT [2a03:2880:f11c:8083::]:443 HTTP/1.1\r\n\r\n',
      'CONNECT web.whatsapp.com:80 HTTP/1.1\r\n\r\n',
      'CONNECT evil-whatsapp.com:443 HTTP/1.1\r\n\r\n',
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\nCONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\nGET http://evil.com/ HTTP/1.1\r\n\r\n',
    ];

    for (const raw of badRequests) {
      const response = await sendRawRequestAndReadResponse(port, raw);
      expect(response).toContain('HTTP/1.1 403 Forbidden\r\n');
    }

    expect(dnsCalled).toBe(false);
    expect(dialCalled).toBe(false);
  });

  it('rejects pipelined request arriving asynchronously while DNS/dial is in flight', async () => {
    let releaseDns!: () => void;
    const dnsStarted = new Promise<void>((resolve) => {
      releaseDns = resolve;
    });
    let resolveDnsAnswer!: (ips: string[]) => void;
    const dnsGate = new Promise<string[]>((resolve) => {
      resolveDnsAnswer = resolve;
    });

    const { port, logs, proxy } = await startProxy({
      resolver: {
        resolve4: () => {
          releaseDns();
          return dnsGate;
        },
        resolve6: () => Promise.reject(makeNoDataError()),
      },
      dialer: () => Promise.reject(new Error('should not dial')),
    });

    const socket = net.createConnection({ host: '127.0.0.1', port });
    const chunks: Buffer[] = [];
    socket.on('data', (c: Buffer) => chunks.push(c));
    await new Promise<void>((resolve) => socket.once('connect', resolve));

    socket.write('CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n');
    await dnsStarted;
    socket.write('CONNECT evil.com:443 HTTP/1.1\r\n\r\n');

    await waitForClose(socket);
    resolveDnsAnswer(['157.240.1.54']);

    expect(Buffer.concat(chunks).toString('latin1')).toContain('HTTP/1.1 403 Forbidden\r\n');
    expect(logs[0]?.reason).toBe('pipelined_request');
    expect(proxy.getActiveTunnelCount()).toBe(0);
  });

  it('rejects every non-global-unicast DNS answer with exact HTTP 403 and zero dial attempts', async () => {
    const blockedDnsIps = [
      { v4: ['127.0.0.1'], v6: [] },
      { v4: ['169.254.169.254'], v6: [] },
      { v4: ['10.0.0.5'], v6: [] },
      { v4: ['198.18.0.1'], v6: [] },
      { v4: ['224.0.0.1'], v6: [] },
      { v4: [], v6: ['fc00::1'] },
      { v4: [], v6: ['64:ff9b::1'] },
      { v4: [], v6: ['2001::1'] },
      { v4: [], v6: ['2002::1'] },
      { v4: [], v6: ['::ffff:127.0.0.1'] },
      { v4: ['157.240.1.54'], v6: ['fe80::1'] },
    ];

    let current: { readonly v4: readonly string[]; readonly v6: readonly string[] } = {
      v4: ['127.0.0.1'],
      v6: [],
    };
    let dialCount = 0;

    const { port } = await startProxy({
      resolver: {
        resolve4: () => Promise.resolve(current.v4),
        resolve6: () => Promise.resolve(current.v6),
      },
      dialer: () => {
        dialCount += 1;
        return Promise.reject(new Error('must never dial'));
      },
    });

    for (const candidate of blockedDnsIps) {
      current = candidate;
      const response = await sendRawRequestAndReadResponse(
        port,
        'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
      );
      expect(response).toContain('HTTP/1.1 403 Forbidden\r\n');
    }

    expect(dialCount).toBe(0);
  });

  it('ignores spoofed Host, normalizes mixed-case trailing-dot target, dials pinned IP with fallback (single DNS lookup), and tunnels live TCP roundtrip', async () => {
    const echo = await startEchoServer();
    cleanups.push(() => echo.close());

    let resolve4Calls = 0;
    let resolve6Calls = 0;
    const dialedTargets: DialTarget[] = [];

    const resolver: DnsResolver = {
      resolve4: (host) => {
        resolve4Calls += 1;
        expect(host).toBe('web.whatsapp.com');
        return Promise.resolve(['157.240.1.54', '31.13.64.51']);
      },
      resolve6: () => {
        resolve6Calls += 1;
        return Promise.reject(makeNoDataError());
      },
    };

    const { port, logs, proxy } = await startProxy({
      resolver,
      dialer: (target) => {
        dialedTargets.push(target);
        if (target.ip === '157.240.1.54') {
          return Promise.reject(new Error('ECONNREFUSED'));
        }
        return connectLocalSocket(echo.port);
      },
    });

    const client = await openConnectTunnel(
      port,
      'CONNECT WEB.WHATSAPP.COM.:443 HTTP/1.1\r\nHost: evil.example\r\n\r\n',
    );
    expect(client.responseHeader).toBe('HTTP/1.1 200 Connection Established\r\n\r\n');
    expect(resolve4Calls).toBe(1);
    expect(resolve6Calls).toBe(1);
    expect(dialedTargets.map((t) => `${t.ip}:${t.port}`)).toEqual([
      '157.240.1.54:443',
      '31.13.64.51:443',
    ]);

    const payload = 'hello-through-pinned-tunnel';
    const echoed = await new Promise<string>((resolve, reject) => {
      client.socket.once('error', reject);
      client.socket.once('data', (chunk: Buffer) => {
        resolve(chunk.toString('utf8'));
      });
      client.socket.write(payload);
    });

    expect(echoed).toBe(payload);
    client.socket.end();
    await waitForClose(client.socket);
    await waitForCondition(() => logs.length === 1 && proxy.getActiveTunnelCount() === 0);

    expect(logs[0]).toMatchObject({
      domain: 'web.whatsapp.com',
      port: 443,
      decision: 'allow',
      status: 200,
      pinnedIp: '31.13.64.51',
      bytesTransferred: Buffer.byteLength(payload) * 2,
      reason: 'tunnel_closed',
    });
  });

  it('enforces concurrent tunnel cap with exact HTTP 503 without disrupting active tunnels', async () => {
    const echo = await startEchoServer();
    cleanups.push(() => echo.close());

    const { port, logs, proxy } = await startProxy({
      maxConcurrentTunnels: 2,
      resolver: {
        resolve4: () => Promise.resolve(['157.240.1.54']),
        resolve6: () => Promise.reject(makeNoDataError()),
      },
      dialer: () => connectLocalSocket(echo.port),
    });

    const tunnel1 = await openConnectTunnel(
      port,
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    const tunnel2 = await openConnectTunnel(
      port,
      'CONNECT mmg.whatsapp.net:443 HTTP/1.1\r\n\r\n',
    );
    expect(proxy.getActiveTunnelCount()).toBe(2);

    const rejected503 = await sendRawRequestAndReadResponse(
      port,
      'CONNECT whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(rejected503).toContain('HTTP/1.1 503 Service Unavailable\r\n');

    // Verify existing tunnels remain healthy.
    const ping = await new Promise<string>((resolve, reject) => {
      tunnel1.socket.once('error', reject);
      tunnel1.socket.once('data', (chunk: Buffer) => {
        resolve(chunk.toString('utf8'));
      });
      tunnel1.socket.write('still-alive');
    });
    expect(ping).toBe('still-alive');

    // Close tunnel2 -> slot frees -> new tunnel succeeds.
    tunnel2.socket.destroy();
    await waitForCondition(() => proxy.getActiveTunnelCount() === 1);

    const tunnel3 = await openConnectTunnel(
      port,
      'CONNECT whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(tunnel3.responseHeader).toBe('HTTP/1.1 200 Connection Established\r\n\r\n');

    tunnel1.socket.destroy();
    tunnel3.socket.destroy();
    await waitForCondition(() => proxy.getActiveTunnelCount() === 0);

    const deny503 = logs.find((entry) => entry.status === 503);
    expect(deny503).toMatchObject({
      domain: 'whatsapp.com',
      port: 443,
      decision: 'deny',
      status: 503,
      reason: 'concurrency_limit_exceeded',
    });
  });

  it('enforces per-tunnel idle timeout and tears down both sockets cleanly', async () => {
    const echo = await startEchoServer();
    cleanups.push(() => echo.close());

    const { port, logs, proxy } = await startProxy({
      idleTimeoutMs: 120,
      resolver: {
        resolve4: () => Promise.resolve(['157.240.1.54']),
        resolve6: () => Promise.reject(makeNoDataError()),
      },
      dialer: () => connectLocalSocket(echo.port),
    });

    const client = await openConnectTunnel(
      port,
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(client.responseHeader).toBe('HTTP/1.1 200 Connection Established\r\n\r\n');

    await waitForClose(client.socket);
    await waitForCondition(
      () => logs.length === 1 && proxy.getActiveTunnelCount() === 0 && echo.connections.size === 0,
    );

    expect(logs[0]).toMatchObject({
      domain: 'web.whatsapp.com',
      port: 443,
      decision: 'allow',
      status: 200,
      pinnedIp: '157.240.1.54',
      reason: 'idle_timeout',
    });
  });

  it('enforces per-tunnel total byte cap and destroys both sockets cleanly once exceeded', async () => {
    const echo = await startEchoServer();
    cleanups.push(() => echo.close());

    const { port, logs, proxy } = await startProxy({
      maxTunnelBytes: 64,
      resolver: {
        resolve4: () => Promise.resolve(['157.240.1.54']),
        resolve6: () => Promise.reject(makeNoDataError()),
      },
      dialer: () => connectLocalSocket(echo.port),
    });

    const client = await openConnectTunnel(
      port,
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(client.responseHeader).toBe('HTTP/1.1 200 Connection Established\r\n\r\n');

    // Sending 50 bytes -> upstream receives 50 (total 50) and echoes 50 back -> exceeds 64 byte cap!
    client.socket.write(Buffer.alloc(50, 0x41));
    await waitForClose(client.socket);
    await waitForCondition(
      () => logs.length === 1 && proxy.getActiveTunnelCount() === 0 && echo.connections.size === 0,
    );

    expect(logs[0]).toMatchObject({
      domain: 'web.whatsapp.com',
      port: 443,
      decision: 'allow',
      status: 200,
      pinnedIp: '157.240.1.54',
      reason: 'byte_cap_exceeded',
    });
    expect(logs[0]?.bytesTransferred).toBeLessThanOrEqual(64);
  });

  it('emits domain-only structured JSON audit logs with slot attribution and ZERO secret or payload leakage', async () => {
    const echo = await startEchoServer();
    cleanups.push(() => echo.close());

    const proxySecret = 'ULTRA_SECRET_PROXY_PASS_999';
    const userinfoSecret = 'LEAK_ME_NOT_555';
    const tunnelPayload = 'TOP_SECRET_TUNNEL_PAYLOAD_XYZ_777';
    const encodedAuth = Buffer.from(`slot-1:${proxySecret}`, 'utf8').toString('base64');

    const { port, logs, rawLogChunks, proxy } = await startProxy({
      allowedDomains: ['custom-wa.test'],
      slotCredentials: { 'slot-1': proxySecret },
      resolver: {
        resolve4: () => Promise.resolve(['157.240.1.54']),
        resolve6: () => Promise.reject(makeNoDataError()),
      },
      dialer: () => connectLocalSocket(echo.port),
    });

    // 1. Allowed tunnel with Proxy-Authorization + secret payload
    const client = await openConnectTunnel(
      port,
      `CONNECT sub.custom-wa.test:443 HTTP/1.1\r\nProxy-Authorization: Basic ${encodedAuth}\r\n\r\n`,
    );
    expect(client.responseHeader).toBe('HTTP/1.1 200 Connection Established\r\n\r\n');

    const echoed = await new Promise<string>((resolve, reject) => {
      client.socket.once('error', reject);
      client.socket.once('data', (chunk: Buffer) => {
        resolve(chunk.toString('utf8'));
      });
      client.socket.write(tunnelPayload);
    });
    expect(echoed).toBe(tunnelPayload);
    client.socket.end();
    await waitForClose(client.socket);

    // 2. Denied request containing secret in userinfo
    const deniedRes = await sendRawRequestAndReadResponse(
      port,
      `CONNECT user:${userinfoSecret}@sub.custom-wa.test:443 HTTP/1.1\r\nProxy-Authorization: Basic ${encodedAuth}\r\n\r\n`,
    );
    expect(deniedRes).toContain('HTTP/1.1 403 Forbidden\r\n');

    await waitForCondition(() => logs.length === 2 && proxy.getActiveTunnelCount() === 0);

    const rawSerializedLogs = rawLogChunks.join('');
    expect(rawSerializedLogs).not.toContain(proxySecret);
    expect(rawSerializedLogs).not.toContain(encodedAuth);
    expect(rawSerializedLogs).not.toContain('Proxy-Authorization');
    expect(rawSerializedLogs).not.toContain(tunnelPayload);
    expect(rawSerializedLogs).not.toContain(userinfoSecret);

    const parsedLines = rawSerializedLogs
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(parsedLines).toHaveLength(2);

    const allowedKeys = new Set([
      'level',
      'timestamp',
      'slot',
      'domain',
      'port',
      'decision',
      'status',
      'pinnedIp',
      'bytesTransferred',
      'durationMs',
      'reason',
    ]);

    for (const record of parsedLines) {
      for (const key of Object.keys(record)) {
        expect(allowedKeys.has(key)).toBe(true);
      }
      expect(typeof record.timestamp).toBe('string');
      expect(typeof record.durationMs).toBe('number');
    }

    expect(parsedLines[0]).toMatchObject({
      slot: 'slot-1',
      domain: 'sub.custom-wa.test',
      port: 443,
      decision: 'allow',
      status: 200,
      pinnedIp: '157.240.1.54',
      bytesTransferred: Buffer.byteLength(tunnelPayload) * 2,
      reason: 'tunnel_closed',
    });

    expect(parsedLines[1]).toMatchObject({
      slot: 'slot-1',
      domain: null,
      port: null,
      decision: 'deny',
      status: 403,
      pinnedIp: null,
      bytesTransferred: 0,
      reason: 'userinfo_not_allowed',
    });
  });

  it('attributes slot identity via slotByIp mapping when Proxy-Authorization is absent', async () => {
    const { port, logs } = await startProxy({
      slotByIp: { '127.0.0.1': 'slot-3' },
      resolver: {
        resolve4: () => Promise.resolve(['157.240.1.54']),
        resolve6: () => Promise.reject(makeNoDataError()),
      },
    });

    const res = await sendRawRequestAndReadResponse(
      port,
      'CONNECT evil.example:443 HTTP/1.1\r\n\r\n',
    );
    expect(res).toContain('HTTP/1.1 403 Forbidden\r\n');
    expect(logs[0]).toMatchObject({
      slot: 'slot-3',
      domain: 'evil.example',
      port: 443,
      decision: 'deny',
      status: 403,
      reason: 'domain_not_allowed',
    });
  });

  it('returns HTTP 503 for transient dns_resolution_failed while preserving HTTP 403 for policy denials', async () => {
    let dialCount = 0;
    let dnsMode: 'transient_fail' | 'private_ip' | 'no_records' = 'transient_fail';

    const makeDnsErr = (code: string): NodeJS.ErrnoException => {
      const err = new Error(code) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const { port, logs, proxy } = await startProxy({
      resolver: {
        resolve4: () => {
          if (dnsMode === 'transient_fail') {
            return Promise.reject(makeDnsErr('EAI_AGAIN'));
          }
          if (dnsMode === 'private_ip') {
            return Promise.resolve(['10.0.0.5']);
          }
          return Promise.reject(makeNoDataError());
        },
        resolve6: () => {
          if (dnsMode === 'transient_fail') {
            return Promise.reject(makeDnsErr('ETIMEOUT'));
          }
          return Promise.reject(makeNoDataError());
        },
      },
      dialer: () => {
        dialCount += 1;
        return Promise.reject(new Error('must never dial'));
      },
    });

    // 1. Transient DNS outage -> HTTP 503 Service Unavailable
    const transientRes = await sendRawRequestAndReadResponse(
      port,
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(transientRes).toContain('HTTP/1.1 503 Service Unavailable\r\n');
    expect(logs.at(-1)).toMatchObject({
      domain: 'web.whatsapp.com',
      port: 443,
      decision: 'deny',
      status: 503,
      reason: 'dns_resolution_failed',
    });
    expect(proxy.getActiveTunnelCount()).toBe(0);

    // 2. Private IP DNS answer -> HTTP 403 Forbidden
    dnsMode = 'private_ip';
    const privateIpRes = await sendRawRequestAndReadResponse(
      port,
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(privateIpRes).toContain('HTTP/1.1 403 Forbidden\r\n');
    expect(logs.at(-1)).toMatchObject({
      domain: 'web.whatsapp.com',
      port: 443,
      decision: 'deny',
      status: 403,
      reason: 'non_global_unicast_ip',
    });

    // 3. No valid DNS records (ENODATA) -> HTTP 403 Forbidden
    dnsMode = 'no_records';
    const noRecordsRes = await sendRawRequestAndReadResponse(
      port,
      'CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n',
    );
    expect(noRecordsRes).toContain('HTTP/1.1 403 Forbidden\r\n');
    expect(logs.at(-1)).toMatchObject({
      domain: 'web.whatsapp.com',
      port: 443,
      decision: 'deny',
      status: 403,
      reason: 'dns_no_valid_ips',
    });

    // 4. Non-allowlisted domain -> HTTP 403 Forbidden
    const blockedDomainRes = await sendRawRequestAndReadResponse(
      port,
      'CONNECT evil.example:443 HTTP/1.1\r\n\r\n',
    );
    expect(blockedDomainRes).toContain('HTTP/1.1 403 Forbidden\r\n');
    expect(logs.at(-1)).toMatchObject({
      domain: 'evil.example',
      port: 443,
      decision: 'deny',
      status: 403,
      reason: 'domain_not_allowed',
    });

    expect(dialCount).toBe(0);
    expect(proxy.getActiveTunnelCount()).toBe(0);
  });
});

describe('main.ts env configuration', () => {
  it('parses valid environment configuration and rejects invalid values', () => {
    const opts = buildOptionsFromEnv({
      EGRESS_PROXY_HOST: '127.0.0.1',
      EGRESS_PROXY_PORT: '8080',
      EGRESS_PROXY_MAX_CONCURRENT_TUNNELS: '32',
      EGRESS_PROXY_IDLE_TIMEOUT_MS: '15000',
      EGRESS_PROXY_MAX_TUNNEL_BYTES: '1048576',
      EGRESS_PROXY_SLOT_MAP_JSON: '{"10.10.0.2":"slot-1"}',
    });

    expect(opts).toMatchObject({
      listenHost: '127.0.0.1',
      listenPort: 8080,
      maxConcurrentTunnels: 32,
      idleTimeoutMs: 15000,
      maxTunnelBytes: 1048576,
      slotByIp: { '10.10.0.2': 'slot-1' },
    });

    expect(() =>
      buildOptionsFromEnv({ EGRESS_PROXY_MAX_CONCURRENT_TUNNELS: '0' }),
    ).toThrow(/Invalid positive integer/);
    expect(() =>
      buildOptionsFromEnv({ EGRESS_PROXY_PORT: '70000' }),
    ).toThrow(/Out-of-range port/);
  });
});
