import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer } from 'node:http';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import { connect, type AddressInfo, type Socket } from 'node:net';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getWAUploadToServer, type UserFacingSocketConfig, type WAVersion } from 'baileys';
import pino from 'pino';
import { afterEach, describe, expect, it } from 'vitest';
import { BaileysAccountTransport, DEFAULT_PINNED_WA_VERSION, type BaileysSocketLike } from '../src/index.js';

/**
 * Regression: Baileys uploads media with `https.request({ agent: fetchAgent })`, which only accepts a
 * Node `http.Agent`. This test drives the real Baileys upload function with the config the transport
 * hands to Baileys, against a local TLS server reached only through a local CONNECT proxy.
 */
describe('Baileys media upload through the egress proxy', () => {
  const cleanups: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  function listen(server: HttpServer | HttpsServer): Promise<number> {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        resolve((server.address() as AddressInfo).port);
      });
    });
  }

  function closeServer(server: HttpServer | HttpsServer, sockets: Set<Socket>): Promise<void> {
    return new Promise((resolve) => {
      for (const socket of sockets) {
        socket.destroy();
      }
      server.close(() => {
        resolve();
      });
    });
  }

  async function startTlsServer(dir: string) {
    const keyPath = join(dir, 'key.pem');
    const certPath = join(dir, 'cert.pem');
    execFileSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
        '-keyout', keyPath, '-out', certPath,
      ],
      { stdio: 'ignore' },
    );
    const received: Buffer[] = [];
    const sockets = new Set<Socket>();
    let tlsConnections = 0;
    const server = createHttpsServer(
      { key: await readFile(keyPath), cert: await readFile(certPath) },
      (req: IncomingMessage, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          received.push(Buffer.concat(chunks));
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ url: 'https://media.invalid/file', direct_path: '/v/file' }));
        });
      },
    );
    server.on('secureConnection', () => {
      tlsConnections += 1;
    });
    server.on('connection', (socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
    });
    const port = await listen(server);
    cleanups.push(() => closeServer(server, sockets));
    return { port, received, tlsConnections: () => tlsConnections };
  }

  async function startConnectProxy() {
    const connectTargets: string[] = [];
    const sockets = new Set<Socket>();
    const server = createHttpServer((_req, res) => {
      res.statusCode = 405;
      res.end();
    });
    server.on('connection', (socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
    });
    server.on('connect', (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
      const target = req.url ?? '';
      connectTargets.push(target);
      const [host, port] = target.split(':');
      const upstream = connect(Number(port), host, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      sockets.add(upstream);
      upstream.on('close', () => sockets.delete(upstream));
      upstream.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => upstream.destroy());
    });
    const port = await listen(server);
    cleanups.push(() => closeServer(server, sockets));
    return { port, connectTargets };
  }

  async function captureSocketConfig(proxyUrl: string, authDir: string): Promise<UserFacingSocketConfig> {
    const captured: UserFacingSocketConfig[] = [];
    const transport = await BaileysAccountTransport.create({
      authDir,
      proxyUrl,
      fetchWaWebVersion: (): Promise<{ version: WAVersion; isLatest: boolean }> =>
        Promise.resolve({ version: DEFAULT_PINNED_WA_VERSION, isLatest: false }),
      socketFactory: (cfg) => {
        captured.push(cfg);
        return { ev: new EventEmitter(), end: () => undefined } as unknown as BaileysSocketLike;
      },
    });
    cleanups.push(async () => {
      await transport.close();
    });
    await transport.connect();
    const cfg = captured[0];
    if (cfg === undefined) {
      throw new Error('socket factory was not called');
    }
    return cfg;
  }

  it('uploads attachment bytes through the proxy with the config the transport gives Baileys', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wa-upload-proxy-'));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));

    const tls = await startTlsServer(dir);
    const proxy = await startConnectProxy();
    const cfg = await captureSocketConfig(`http://127.0.0.1:${proxy.port}`, join(dir, 'auth'));

    const payload = Buffer.from('fake-attachment-bytes-0123456789');
    const filePath = join(dir, 'payload.bin');
    await writeFile(filePath, payload);

    const upload = getWAUploadToServer(
      {
        customUploadHosts: [],
        fetchAgent: cfg.fetchAgent,
        logger: pino({ level: 'silent' }),
        options: cfg.options,
      } as unknown as Parameters<typeof getWAUploadToServer>[0],
      () => Promise.resolve({ auth: 'fake-auth', ttl: 300, fetchDate: new Date(), hosts: [{ hostname: `127.0.0.1:${tls.port}`, maxContentLengthBytes: 1 << 30 }] }),
    );

    // The throwaway self-signed certificate is trusted only for the duration of this call.
    const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    try {
      const result = await upload(filePath, {
        mediaType: 'document',
        fileEncSha256B64: Buffer.from('digest').toString('base64'),
        timeoutMs: 10_000,
      });
      expect(result).toMatchObject({ mediaUrl: 'https://media.invalid/file', directPath: '/v/file' });
    } finally {
      if (previous === undefined) {
        Reflect.deleteProperty(process.env, 'NODE_TLS_REJECT_UNAUTHORIZED');
      } else {
        process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
      }
    }

    expect(tls.received).toHaveLength(1);
    expect(tls.received[0]?.equals(payload)).toBe(true);
    // Every TLS connection to the server arrived through a proxy CONNECT; none was direct.
    expect(proxy.connectTargets).toEqual([`127.0.0.1:${tls.port}`]);
    expect(tls.tlsConnections()).toBe(proxy.connectTargets.length);
  });
});
