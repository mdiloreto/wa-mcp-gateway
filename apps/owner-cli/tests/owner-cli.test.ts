import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createConnection, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { BrokerDaemon } from '@wa-mcp-gateway/broker';
import {
  RpcCommandRequestSchema,
  RpcFrameDecoder,
  RpcHandshakeChallengeSchema,
  RpcHandshakeResultSchema,
  computeHandshakeHmac,
  encodeControlFrame,
  type RpcCommandResponse,
  type RpcPushEvent,
  type WebAuthnAssertion,
} from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  OwnerSocketClient,
  buildElevationGrantRerunCommand,
  runOwnerCli,
  type OwnerCliResult,
} from '../src/index.js';

function createEs256PasskeyFixture(rpId = 'localhost', origin = 'http://localhost:8795'): {
  readonly credentialId: string;
  readonly rpId: string;
  readonly origin: string;
  readonly coseAlgorithm: -7;
  readonly publicKeySpkiBase64: string;
  readonly publicKeySpkiSha256: string;
  readonly privateKey: KeyObject;
  signAssertion(challengeBase64Url: string, signCount: number): WebAuthnAssertion;
} {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const publicKeySpkiBase64 = spkiDer.toString('base64');
  const publicKeySpkiSha256 = createHash('sha256').update(spkiDer).digest('hex');
  const credentialId = Buffer.from(`cred-${publicKeySpkiSha256.slice(0, 16)}`, 'utf8').toString(
    'base64url',
  );

  return {
    credentialId,
    rpId,
    origin,
    coseAlgorithm: -7,
    publicKeySpkiBase64,
    publicKeySpkiSha256,
    privateKey,
    signAssertion(challengeBase64Url: string, signCount: number): WebAuthnAssertion {
      const clientDataRaw = Buffer.from(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: challengeBase64Url,
          origin,
          crossOrigin: false,
        }),
        'utf8',
      );
      const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
      const flags = Buffer.from([0x05]); // UP=1 | UV=1, AT=0
      const counter = Buffer.alloc(4);
      counter.writeUInt32BE(signCount, 0);
      const authData = Buffer.concat([rpIdHash, flags, counter]);
      const clientDataHash = createHash('sha256').update(clientDataRaw).digest();
      const signature = cryptoSign('sha256', Buffer.concat([authData, clientDataHash]), privateKey);
      return {
        rawId: credentialId,
        clientDataJSON: clientDataRaw.toString('base64url'),
        authenticatorData: authData.toString('base64url'),
        signature: signature.toString('base64url'),
      };
    },
  };
}

const PASSPHRASE = 'owner-cli-e2e-passphrase-2026';

function createValidPngBytes(): Buffer {
  return Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
  ]);
}

interface CliRunCapture {
  readonly result: OwnerCliResult;
  readonly stdout: string;
  readonly stderr: string;
  readonly json: unknown;
}

async function execCli(
  socketPath: string,
  args: readonly string[],
  extra?: { readonly renderQr?: (qr: string) => string },
): Promise<CliRunCapture> {
  const outChunks: string[] = [];
  const errChunks: string[] = [];
  const result = await runOwnerCli(['--socket', socketPath, ...args], {
    stdout: (text) => outChunks.push(text),
    stderr: (text) => errChunks.push(text),
    env: {},
    ...(extra?.renderQr !== undefined ? { renderQr: extra.renderQr } : {}),
  });
  const stdout = outChunks.join('');
  const stderr = errChunks.join('');
  let json: unknown = undefined;
  if (args.includes('--json') && stdout.trim().length > 0) {
    json = JSON.parse(stdout.trim());
  }
  return { result, stdout, stderr, json };
}

interface ConnectedSlot {
  readonly socket: Socket;
  readonly wipedCount: () => number;
  close(): Promise<void>;
}

async function connectFakeSlot(
  host: string,
  port: number,
  slotId: string,
  secret: string,
  options?: { readonly emitConnectedOnLinkQr?: boolean },
): Promise<ConnectedSlot> {
  const socket = createConnection({ host, port });
  socket.setNoDelay(true);
  const decoder = new RpcFrameDecoder();
  let wiped = 0;

  await new Promise<void>((resolve, reject) => {
    let authed = false;
    socket.on('error', (err) => {
      if (!authed) {
        reject(err);
      }
    });
    socket.on('data', (chunk: Buffer) => {
      for (const frame of decoder.push(chunk)) {
        if (!authed) {
          if (frame.kind !== 'control') {
            continue;
          }
          const ch = RpcHandshakeChallengeSchema.safeParse(frame.payload);
          if (ch.success) {
            socket.write(
              encodeControlFrame({
                type: 'auth.response',
                slotId,
                nonce: ch.data.nonce,
                hmacHex: computeHandshakeHmac(secret, slotId, ch.data.nonce),
              }),
            );
            continue;
          }
          const res = RpcHandshakeResultSchema.safeParse(frame.payload);
          if (res.success) {
            authed = true;
            if (res.data.ok) {
              resolve();
            } else {
              reject(new Error('Slot auth failed'));
            }
          }
          continue;
        }

        if (frame.kind !== 'control') {
          continue;
        }
        const cmdCheck = RpcCommandRequestSchema.safeParse(frame.payload);
        if (!cmdCheck.success) {
          continue;
        }
        const cmd = cmdCheck.data;
        const sendOk = (result: unknown): void => {
          const resp: RpcCommandResponse = {
            type: 'response',
            requestId: cmd.requestId,
            ok: true,
            result,
          };
          socket.write(encodeControlFrame(resp));
        };

        if (cmd.command === 'linkQr') {
          sendOk({ ok: true });
          setTimeout(() => {
            const ev: RpcPushEvent = {
              type: 'event',
              slotId,
              event: 'qr',
              timestamp: new Date().toISOString(),
              payload: { qr: '2@CLI-E2E-QR-TOKEN' },
            };
            socket.write(encodeControlFrame(ev));
            if (options?.emitConnectedOnLinkQr) {
              setTimeout(() => {
                const connEv: RpcPushEvent = {
                  type: 'event',
                  slotId,
                  event: 'connected',
                  timestamp: new Date().toISOString(),
                  payload: {
                    pnJid: '15550003333@s.whatsapp.net',
                    lidJid: '180075194519755@lid',
                  },
                };
                socket.write(encodeControlFrame(connEv));
              }, 15);
            }
          }, 15);
        } else if (cmd.command === 'linkPairingCode') {
          sendOk({ pairingCode: 'CLIE-2E99' });
        } else if (cmd.command === 'wipeAuth') {
          wiped += 1;
          sendOk({ wiped: true });
        } else if (cmd.command === 'sendText') {
          sendOk({ outcome: 'written' });
        } else if (cmd.command === 'createGroup') {
          const params = cmd.params as {
            readonly subject: string;
            readonly participants?: readonly string[];
          };
          sendOk({
            groupJid: '120363999000111222@g.us',
            subject: params.subject,
            participantJids: [...(params.participants ?? [])],
            createdAt: new Date().toISOString(),
          });
        } else if (cmd.command === 'fetchHistory') {
          const params = cmd.params as { readonly count: number };
          sendOk({ received: Math.min(params.count, 3), timedOut: params.count === 99 });
        } else {
          sendOk({ ok: true });
        }
      }
    });
  });

  return {
    socket,
    wipedCount: () => wiped,
    close: () =>
      new Promise<void>((resolve) => {
        if (socket.destroyed) {
          resolve();
          return;
        }
        socket.once('close', () => {
          resolve();
        });
        socket.destroy();
      }),
  };
}

describe('wa-owner CLI end-to-end against real BrokerDaemon Owner Unix socket', () => {
  const cleanups: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('executes full operator workflow (init, account, alias, policy, mandate, token, outbox, media, audit, backup) with --json output', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const slotSecret = 'cli-e2e-slot-secret-0123456789abcdef';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const ep = broker.slotRpc.getSlotEndpoint('slot-1');
    if (ep === null) {
      throw new Error('slot-1 endpoint missing');
    }
    const slot = await connectFakeSlot(ep.host, ep.port, 'slot-1', slotSecret);

    cleanups.push(async () => {
      await slot.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    // 1. init (bootstrap from secret file)
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'ops-primary',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);
    expect((initRun.json as { factor: { factorType: string; label: string } }).factor).toMatchObject({
      factorType: 'passphrase',
      label: 'ops-primary',
    });

    // 2. account add & account list
    const acctAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--name',
      'Work WA',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550001111@s.whatsapp.net',
      '--json',
    ]);
    expect(acctAdd.result.exitCode).toBe(0);
    expect((acctAdd.json as { account: { id: string; slotId: string } }).account).toMatchObject({
      id: 'work',
      slotId: 'slot-1',
    });

    const acctList = await execCli(socketPath, ['account', 'list', '--json']);
    expect(acctList.result.exitCode).toBe(0);
    expect((acctList.json as { accounts: { id: string }[] }).accounts.map((a) => a.id)).toEqual([
      'work',
    ]);

    // 3. account link (QR streaming + pairing code)
    const renderedQrs: string[] = [];
    const linkQr = await execCli(
      socketPath,
      [
        'account',
        'link',
        '--account',
        'work',
        '--max-events',
        '1',
        '--timeout-ms',
        '3000',
        '--stepup-passphrase',
        PASSPHRASE,
      ],
      {
        renderQr: (qr) => {
          renderedQrs.push(qr);
          return `[QR:${qr}]`;
        },
      },
    );
    expect(linkQr.result.exitCode).toBe(0);
    expect(renderedQrs).toEqual(['2@CLI-E2E-QR-TOKEN']);

    const linkPair = await execCli(socketPath, [
      'account',
      'link',
      '--account',
      'work',
      '--pairing-code',
      '+15551234567',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(linkPair.result.exitCode).toBe(0);
    expect((linkPair.json as { pairingCode: string }).pairingCode).toBe('CLIE-2E99');

    // 4. alias add / update / list
    const aliasAdd = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'work',
      '--alias',
      'alice',
      '--jid',
      '15552223333@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Alice',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(aliasAdd.result.exitCode).toBe(0);
    const aliasId = (aliasAdd.json as { alias: { id: string } }).alias.id;

    const aliasUpdate = await execCli(socketPath, [
      'alias',
      'update',
      '--id',
      aliasId,
      '--name',
      'Alice Prime',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(aliasUpdate.result.exitCode).toBe(0);
    expect((aliasUpdate.json as { alias: { displayName: string } }).alias.displayName).toBe(
      'Alice Prime',
    );

    const aliasList = await execCli(socketPath, ['alias', 'list', '--account', 'work', '--json']);
    expect(aliasList.result.exitCode).toBe(0);
    expect((aliasList.json as { aliases: unknown[] }).aliases).toHaveLength(1);

    // 5. policy set & get
    const polSet = await execCli(socketPath, [
      'policy',
      'set',
      '--account',
      'work',
      '--profiles',
      'mandate-scoped',
      '--approval-default',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(polSet.result.exitCode).toBe(0);

    const polGet = await execCli(socketPath, ['policy', 'get', '--account', 'work', '--json']);
    expect(polGet.result.exitCode).toBe(0);
    expect((polGet.json as { accountPolicy: { profiles: string[] } }).accountPolicy.profiles).toEqual(
      ['mandate-scoped'],
    );

    // 6. token issue / list / revoke
    const tokIssue = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'cli-agent',
      '--account',
      'work',
      '--scope',
      'read,send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(tokIssue.result.exitCode).toBe(0);
    const tokData = tokIssue.json as { token: string; record: { id: string } };
    expect(tokData.token.startsWith('wag_')).toBe(true);

    const tokList = await execCli(socketPath, ['token', 'list', '--json']);
    expect(tokList.result.exitCode).toBe(0);
    expect((tokList.json as { tokens: { id: string }[] }).tokens.map((t) => t.id)).toContain(
      tokData.record.id,
    );

    // 7. mandate create / renew / list / revoke
    const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
    const mCreate = await execCli(socketPath, [
      'mandate',
      'create',
      '--account',
      'work',
      '--tokens',
      tokData.record.id,
      '--aliases',
      aliasId,
      '--actions',
      'send:text',
      '--budget',
      '5',
      '--expires',
      expiresAt,
      '--approval-mode',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mCreate.result.exitCode).toBe(0);
    const mandateId = (mCreate.json as { mandate: { id: string } }).mandate.id;

    const mRenew = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      mandateId,
      '--budget',
      '8',
      '--expires',
      new Date(Date.now() + 7_200_000).toISOString(),
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mRenew.result.exitCode).toBe(0);
    const renewedId = (mRenew.json as { mandate: { id: string; version: number } }).mandate.id;
    expect((mRenew.json as { mandate: { version: number } }).mandate.version).toBe(2);

    const mList = await execCli(socketPath, ['mandate', 'list', '--account', 'work', '--json']);
    expect(mList.result.exitCode).toBe(0);
    expect((mList.json as { mandates: unknown[] }).mandates.length).toBeGreaterThanOrEqual(2);

    // 8. outbox list / approve / reject / resolve
    const ob1 = broker.store.outbox.create({
      accountId: 'work',
      aliasId,
      tokenId: tokData.record.id,
      mandateId: renewedId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'cli-ob-1',
      payload: { action: 'send:text', text: 'approve me' },
      approvalReason: 'default_policy',
    });
    const ob2 = broker.store.outbox.create({
      accountId: 'work',
      aliasId,
      tokenId: tokData.record.id,
      mandateId: renewedId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'cli-ob-2',
      payload: { action: 'send:text', text: 'reject me' },
      approvalReason: 'default_policy',
    });

    const obList = await execCli(socketPath, ['outbox', 'list', '--account', 'work', '--json']);
    expect(obList.result.exitCode).toBe(0);
    expect((obList.json as { items: unknown[] }).items).toHaveLength(2);

    const obApprove = await execCli(socketPath, [
      'outbox',
      'approve',
      '--id',
      ob1.id,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(obApprove.result.exitCode).toBe(0);
    expect((obApprove.json as { item: { status: string } }).item.status).toBe('queued');

    const obReject = await execCli(socketPath, ['outbox', 'reject', '--id', ob2.id, '--json']);
    expect(obReject.result.exitCode).toBe(0);
    expect((obReject.json as { item: { status: string } }).item.status).toBe('cancelled');

    // 9. media stage
    const pngFile = path.join(rootDir, 'sample.png');
    writeFileSync(pngFile, createValidPngBytes());
    const mediaStage = await execCli(socketPath, [
      'media',
      'stage',
      '--account',
      'work',
      '--file',
      pngFile,
      '--mime',
      'image/png',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mediaStage.result.exitCode).toBe(0);
    expect((mediaStage.json as { mediaRef: string }).mediaRef).toBeTruthy();

    // 10. backup --out (rejects traversal, accepts filename-only)
    const badBackup = await execCli(socketPath, [
      'backup',
      '--out',
      '../escape.db',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(badBackup.result.exitCode).toBe(1);
    expect((badBackup.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    const okBackup = await execCli(socketPath, [
      'backup',
      '--out',
      'cli-snap.db',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(okBackup.result.exitCode).toBe(0);
    expect((okBackup.json as { backup: { filename: string; integrityOk: boolean } }).backup).toMatchObject({
      filename: 'cli-snap.db',
      integrityOk: true,
    });
    expect(existsSync(path.join(backupsDir, 'cli-snap.db'))).toBe(true);

    // 11. audit list & export
    const auditList = await execCli(socketPath, ['audit', 'list', '--limit', '5', '--json']);
    expect(auditList.result.exitCode).toBe(0);
    expect((auditList.json as { events: unknown[] }).events.length).toBeGreaterThan(0);

    const auditExport = await execCli(socketPath, ['audit', 'export', '--after-seq', '0', '--json']);
    expect(auditExport.result.exitCode).toBe(0);
    expect((auditExport.json as { events: unknown[] }).events.length).toBeGreaterThanOrEqual(5);

    // 12. mandate revoke, token revoke, alias remove, account unlink
    const mRevoke = await execCli(socketPath, ['mandate', 'revoke', '--id', renewedId, '--json']);
    expect(mRevoke.result.exitCode).toBe(0);

    const tRevoke = await execCli(socketPath, ['token', 'revoke', '--id', tokData.record.id, '--json']);
    expect(tRevoke.result.exitCode).toBe(0);

    const aRemove = await execCli(socketPath, [
      'alias',
      'remove',
      '--id',
      aliasId,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(aRemove.result.exitCode).toBe(0);

    const unlink = await execCli(socketPath, [
      'account',
      'unlink',
      '--account',
      'work',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(unlink.result.exitCode).toBe(0);
    expect((unlink.json as { wipedSlotId: string }).wipedSlotId).toBe('slot-1');
    expect(slot.wipedCount()).toBe(1);
  });

  it('rejects unknown flags, subcommand-mismatched flags, and missing flag values fail-closed with ERR_VALIDATION', async () => {
    const dummySocket = '/tmp/wa-cli-never-connected.sock';

    const invalidCases: readonly { readonly desc: string; readonly args: readonly string[] }[] = [
      {
        desc: 'wrong flag --label on token issue (expects --name)',
        args: ['token', 'issue', '--label', 'my-agent', '--account', 'work', '--scope', 'read', '--json'],
      },
      {
        desc: 'unknown flag --scopes on token issue',
        args: ['token', 'issue', '--name', 'my-agent', '--scopes', 'read', '--json'],
      },
      {
        desc: 'unknown flag --ttl on token issue',
        args: ['token', 'issue', '--name', 'my-agent', '--scope', 'read', '--ttl', '3600', '--json'],
      },
      {
        desc: 'unknown flag --bogus with =value',
        args: ['account', 'list', '--bogus=1', '--json'],
      },
      {
        desc: 'unknown flag --bogus without value',
        args: ['account', 'list', '--bogus', '--json'],
      },
      {
        desc: 'valid global/other-subcommand flag --account on token list',
        args: ['token', 'list', '--account', 'work', '--json'],
      },
      {
        desc: 'boolean flag --keep-existing on unsupported subcommand init',
        args: ['init', '--secret', 'abc', '--type', 'totp', '--keep-existing', '--json'],
      },
      {
        desc: 'value flag --name at end of argv without value',
        args: ['token', 'issue', '--scope', 'read', '--json', '--name'],
      },
      {
        desc: 'value flag --name immediately followed by another --flag',
        args: ['token', 'issue', '--name', '--scope', 'read', '--json'],
      },
      {
        desc: 'boolean flag passed with =value',
        args: ['account', 'list', '--active-only=true', '--json'],
      },
    ];

    for (const tc of invalidCases) {
      const res = await execCli(dummySocket, tc.args);
      expect(res.result.exitCode, tc.desc).toBe(1);
      expect((res.json as { error: { code: string } }).error.code, tc.desc).toBe('ERR_VALIDATION');
    }

    // Also verify human-mode stderr output on missing flag value / unknown flag.
    const errChunks: string[] = [];
    const humanRes = await runOwnerCli(['--socket', dummySocket, 'token', 'issue', '--bogus'], {
      stdout: () => undefined,
      stderr: (t) => errChunks.push(t),
      env: {},
    });
    expect(humanRes.exitCode).toBe(1);
    expect(errChunks.join('')).toContain('ERR_VALIDATION');
    expect(errChunks.join('')).toContain('--bogus');
  });

  it('documents all V1.1 flags in wa-owner --help and rejects invalid V1.1 CLI flag combinations before calling broker', async () => {
    const dummySocket = '/tmp/wa-cli-never-connected.sock';

    const helpRun = await execCli(dummySocket, ['--help']);
    expect(helpRun.result.exitCode).toBe(0);
    for (const flag of [
      '--alt-jid',
      '--read-aliases',
      '--identity-aliases',
      '--replaces',
      '--rate-count',
      '--rate-period-seconds',
      '--clear-rate-limit',
      '--expiring-within-days',
    ]) {
      expect(helpRun.stdout, `help should document ${flag}`).toContain(flag);
    }

    const soonIso = new Date(Date.now() + 86_400_000).toISOString();
    const invalidCases: readonly { readonly desc: string; readonly args: readonly string[] }[] = [
      {
        desc: 'empty --read-aliases value',
        args: ['token', 'issue', '--name', 't1', '--account', 'bot', '--scope', 'read', '--read-aliases', '', '--json'],
      },
      {
        desc: 'comma-only --read-aliases value',
        args: ['token', 'issue', '--name', 't1', '--account', 'bot', '--scope', 'read', '--read-aliases', ' , ', '--json'],
      },
      {
        desc: 'empty --identity-aliases value',
        args: ['token', 'issue', '--name', 't1', '--account', 'bot', '--scope', 'read', '--identity-aliases', '', '--json'],
      },
      {
        desc: 'empty --replaces value',
        args: ['token', 'issue', '--name', 't1', '--account', 'bot', '--scope', 'read', '--replaces', '   ', '--json'],
      },
      {
        desc: 'empty --alt-jid value on alias add',
        args: [
          'alias',
          'add',
          '--account',
          'bot',
          '--alias',
          'alice',
          '--jid',
          '15551234567@s.whatsapp.net',
          '--type',
          'dm',
          '--alt-jid',
          '',
          '--json',
        ],
      },
      {
        desc: 'unpaired --rate-count on mandate create',
        args: [
          'mandate',
          'create',
          '--account',
          'bot',
          '--tokens',
          'tok_1',
          '--aliases',
          'als_1',
          '--actions',
          'send:text',
          '--budget',
          '10',
          '--expires',
          soonIso,
          '--rate-count',
          '5',
          '--json',
        ],
      },
      {
        desc: 'unpaired --rate-period-seconds on mandate create',
        args: [
          'mandate',
          'create',
          '--account',
          'bot',
          '--tokens',
          'tok_1',
          '--aliases',
          'als_1',
          '--actions',
          'send:text',
          '--budget',
          '10',
          '--expires',
          soonIso,
          '--rate-period-seconds',
          '3600',
          '--json',
        ],
      },
      {
        desc: 'out-of-bounds --rate-count 0 on mandate create',
        args: [
          'mandate',
          'create',
          '--account',
          'bot',
          '--tokens',
          'tok_1',
          '--aliases',
          'als_1',
          '--actions',
          'send:text',
          '--budget',
          '10',
          '--expires',
          soonIso,
          '--rate-count',
          '0',
          '--rate-period-seconds',
          '3600',
          '--json',
        ],
      },
      {
        desc: 'out-of-bounds --rate-period-seconds 59 on mandate create',
        args: [
          'mandate',
          'create',
          '--account',
          'bot',
          '--tokens',
          'tok_1',
          '--aliases',
          'als_1',
          '--actions',
          'send:text',
          '--budget',
          '10',
          '--expires',
          soonIso,
          '--rate-count',
          '5',
          '--rate-period-seconds',
          '59',
          '--json',
        ],
      },
      {
        desc: '--clear-rate-limit rejected on mandate create',
        args: [
          'mandate',
          'create',
          '--account',
          'bot',
          '--tokens',
          'tok_1',
          '--aliases',
          'als_1',
          '--actions',
          'send:text',
          '--budget',
          '10',
          '--expires',
          soonIso,
          '--clear-rate-limit',
          '--json',
        ],
      },
      {
        desc: '--clear-rate-limit combined with --rate-count on mandate renew',
        args: [
          'mandate',
          'renew',
          '--id',
          'mnd_1',
          '--expires',
          soonIso,
          '--clear-rate-limit',
          '--rate-count',
          '5',
          '--rate-period-seconds',
          '3600',
          '--json',
        ],
      },
      {
        desc: 'unpaired --rate-count on mandate renew',
        args: [
          'mandate',
          'renew',
          '--id',
          'mnd_1',
          '--expires',
          soonIso,
          '--rate-count',
          '5',
          '--json',
        ],
      },
      {
        desc: 'non-positive --expiring-within-days 0 on mandate list',
        args: ['mandate', 'list', '--account', 'bot', '--expiring-within-days', '0', '--json'],
      },
      {
        desc: 'negative --expiring-within-days on mandate list',
        args: ['mandate', 'list', '--account', 'bot', '--expiring-within-days', '-3', '--json'],
      },
    ];

    for (const tc of invalidCases) {
      const res = await execCli(dummySocket, tc.args);
      expect(res.result.exitCode, tc.desc).toBe(1);
      expect((res.json as { error: { code: string } }).error.code, tc.desc).toBe('ERR_VALIDATION');
    }
  });

  it('supports V1.1 token scoping/rotation/warnings, DM-only --alt-jid, rolling-rate mandates, and mandate list lifecycle rendering end-to-end', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-v11-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');

    const slotSecret1 = 'cli-v11-slot-secret-1-0123456789abcd';
    const slotSecret2 = 'cli-v11-slot-secret-2-0123456789abcd';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: [
        { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret1 },
        { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: slotSecret2 },
      ],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      factorChallengeRateLimitMax: 100,
      logLevel: 'silent',
    });
    await broker.start();

    const ep1 = broker.slotRpc.getSlotEndpoint('slot-1');
    const ep2 = broker.slotRpc.getSlotEndpoint('slot-2');
    if (ep1 === null || ep2 === null) {
      throw new Error('slot endpoints missing');
    }
    const slot1 = await connectFakeSlot(ep1.host, ep1.port, 'slot-1', slotSecret1);
    const slot2 = await connectFakeSlot(ep2.host, ep2.port, 'slot-2', slotSecret2);

    cleanups.push(async () => {
      await slot1.close();
      await slot2.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    // Bootstrap owner step-up factor
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'ops-v11',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    // Account with unknown self-LID initially
    const acctUnlinkedLid = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'no-lid',
      '--name',
      'No LID Yet',
      '--pn-jid',
      '15550001111@s.whatsapp.net',
      '--json',
    ]);
    expect(acctUnlinkedLid.result.exitCode).toBe(0);

    // Account with known PN + LID
    const acctBot = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'bot',
      '--name',
      'Bot Account',
      '--pn-jid',
      '15550002222@s.whatsapp.net',
      '--lid-jid',
      '111222333@lid',
      '--json',
    ]);
    expect(acctBot.result.exitCode).toBe(0);

    // --- 1. alias add / update with --alt-jid ---
    // Fail-closed: @lid alt-JID when account self-LID is unknown
    const unknownLidRes = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'no-lid',
      '--alias',
      'alice',
      '--type',
      'dm',
      '--name',
      'Alice',
      '--jid',
      '15551234567@s.whatsapp.net',
      '--alt-jid',
      '987654321@lid',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(unknownLidRes.result.exitCode).toBe(1);
    expect((unknownLidRes.json as { error: { code: string } }).error.code).toBe(
      'ERR_ACCOUNT_NOT_LINKED',
    );

    // Fail-closed: group alias with --alt-jid rejected with ERR_VALIDATION
    const groupAltRes = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'bot',
      '--alias',
      'expenses',
      '--type',
      'group',
      '--name',
      'Expenses',
      '--jid',
      '120363000000000001@g.us',
      '--alt-jid',
      '987654321@lid',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(groupAltRes.result.exitCode).toBe(1);
    expect((groupAltRes.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Valid group alias (no --alt-jid)
    const groupAdd = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'bot',
      '--alias',
      'expenses',
      '--type',
      'group',
      '--name',
      'Expenses',
      '--jid',
      '120363000000000001@g.us',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(groupAdd.result.exitCode).toBe(0);
    const groupAliasId = (groupAdd.json as { alias: { id: string } }).alias.id;

    // Updating group alias with --alt-jid fails with ERR_VALIDATION
    const groupUpdateAlt = await execCli(socketPath, [
      'alias',
      'update',
      '--id',
      groupAliasId,
      '--alt-jid',
      '987654321@lid',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(groupUpdateAlt.result.exitCode).toBe(1);
    expect((groupUpdateAlt.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Fail-closed: self-chat --alt-jid rejected with ERR_FORBIDDEN_SELF_CHAT
    const selfChatAltRes = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'bot',
      '--alias',
      'spoof-self',
      '--type',
      'dm',
      '--name',
      'Spoof Self',
      '--jid',
      '15551234568@s.whatsapp.net',
      '--alt-jid',
      '111222333@lid',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(selfChatAltRes.result.exitCode).toBe(1);
    expect((selfChatAltRes.json as { error: { code: string } }).error.code).toBe(
      'ERR_FORBIDDEN_SELF_CHAT',
    );

    // Valid DM alias with repeatable & comma-separated --alt-jid (including device suffix normalization)
    const dmAdd = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'bot',
      '--alias',
      'alice',
      '--type',
      'dm',
      '--name',
      'Alice',
      '--jid',
      '15551234567:1@s.whatsapp.net',
      '--alt-jid',
      '987654321:3@lid,15559998888@s.whatsapp.net',
      '--alt-jid',
      '987654321@lid',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(dmAdd.result.exitCode).toBe(0);
    const dmAlias = (dmAdd.json as { alias: { id: string; jid: string; altJids: string[] } }).alias;
    expect(dmAlias.jid).toBe('15551234567@s.whatsapp.net');
    expect(dmAlias.altJids).toEqual(['987654321@lid', '15559998888@s.whatsapp.net']);

    // Update DM alias --alt-jid under step-up
    const dmUpdate = await execCli(socketPath, [
      'alias',
      'update',
      '--id',
      dmAlias.id,
      '--alt-jid',
      '987654321@lid',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(dmUpdate.result.exitCode).toBe(0);
    expect((dmUpdate.json as { alias: { altJids: string[] } }).alias.altJids).toEqual([
      '987654321@lid',
    ]);

    // --- 2. token issue with --read-aliases, --identity-aliases, --replaces, and unscoped warning ---
    // Unscoped read token warns on stderr AND includes warnings[] in --json output
    const unscopedRead = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'legacy-ro',
      '--account',
      'bot',
      '--scope',
      'read',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(unscopedRead.result.exitCode).toBe(0);
    expect(unscopedRead.stderr).toContain('Warning:');
    expect(unscopedRead.stderr).toContain('--read-aliases');
    const unscopedReadJson = unscopedRead.json as {
      record: { id: string; readAliasIds: string[] | null };
      warnings: string[];
    };
    expect(unscopedReadJson.record.readAliasIds).toBeNull();
    expect(unscopedReadJson.warnings).toHaveLength(1);
    expect(unscopedReadJson.warnings[0]).toContain('--read-aliases');

    // Unscoped read token in human mode ALSO warns on stderr
    const unscopedHuman = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'legacy-human',
      '--account',
      'bot',
      '--scope',
      'read',
      '--stepup-passphrase',
      PASSPHRASE,
    ]);
    expect(unscopedHuman.result.exitCode).toBe(0);
    expect(unscopedHuman.stderr).toContain('Warning:');
    expect(unscopedHuman.stderr).toContain('--read-aliases');

    // Unscoped media:download token ALSO warns
    const unscopedMedia = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'legacy-media',
      '--account',
      'bot',
      '--scope',
      'media:download',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(unscopedMedia.result.exitCode).toBe(0);
    expect(unscopedMedia.stderr).toContain('Warning:');
    expect((unscopedMedia.json as { warnings: string[] }).warnings).toHaveLength(1);

    // Send-only token without --read-aliases emits NO warning
    const sendOnlyTok = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'sender-only',
      '--account',
      'bot',
      '--scope',
      'send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(sendOnlyTok.result.exitCode).toBe(0);
    expect(sendOnlyTok.stderr).toBe('');
    expect((sendOnlyTok.json as { warnings: string[] }).warnings).toEqual([]);

    // Scoped token with repeatable/comma-separated --read-aliases and --identity-aliases: NO warning
    const scopedV1 = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'expense-v1',
      '--account',
      'bot',
      '--scope',
      'read,send:text',
      '--read-aliases',
      groupAliasId,
      '--identity-aliases',
      `${dmAlias.id},${groupAliasId}`,
      '--identity-aliases',
      dmAlias.id,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(scopedV1.result.exitCode).toBe(0);
    expect(scopedV1.stderr).toBe('');
    const scopedV1Json = scopedV1.json as {
      record: {
        id: string;
        principalId: string;
        readAliasIds: string[];
        identityAliasIds: string[];
      };
      warnings: string[];
    };
    expect(scopedV1Json.warnings).toEqual([]);
    expect(scopedV1Json.record.readAliasIds).toEqual([groupAliasId]);
    expect(scopedV1Json.record.identityAliasIds).toEqual([dmAlias.id, groupAliasId]);

    // Rotate token with --replaces <tokenId>: preserves principalId lineage!
    const scopedV2 = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'expense-v2',
      '--account',
      'bot',
      '--scope',
      'read,send:text',
      '--read-aliases',
      groupAliasId,
      '--identity-aliases',
      dmAlias.id,
      '--replaces',
      scopedV1Json.record.id,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(scopedV2.result.exitCode).toBe(0);
    expect(scopedV2.stderr).toBe('');
    const scopedV2Json = scopedV2.json as {
      record: {
        id: string;
        principalId: string;
        readAliasIds: string[];
        identityAliasIds: string[];
      };
      warnings: string[];
    };
    expect(scopedV2Json.record.id).not.toBe(scopedV1Json.record.id);
    expect(scopedV2Json.record.principalId).toBe(scopedV1Json.record.principalId);
    expect(scopedV2Json.record.readAliasIds).toEqual([groupAliasId]);
    expect(scopedV2Json.record.identityAliasIds).toEqual([dmAlias.id]);

    // --replaces nonexistent token fails with ERR_NOT_FOUND
    const badReplaces = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'bad-rot',
      '--account',
      'bot',
      '--scope',
      'read',
      '--read-aliases',
      groupAliasId,
      '--replaces',
      'tok_nonexistent',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(badReplaces.result.exitCode).toBe(1);
    expect((badReplaces.json as { error: { code: string } }).error.code).toBe('ERR_NOT_FOUND');

    // --- 3. mandate create / renew with rolling rate limits, --clear-rate-limit, and >90-day cap ---
    const over90Days = new Date(Date.now() + 91 * 86_400_000).toISOString();
    const tooLongCreate = await execCli(socketPath, [
      'mandate',
      'create',
      '--account',
      'bot',
      '--tokens',
      scopedV2Json.record.id,
      '--aliases',
      groupAliasId,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      over90Days,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(tooLongCreate.result.exitCode).toBe(1);
    expect((tooLongCreate.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Create soon-expiring rate-limited mandate (expires in 2 days)
    const in2Days = new Date(Date.now() + 2 * 86_400_000).toISOString();
    const mRateCreate = await execCli(socketPath, [
      'mandate',
      'create',
      '--account',
      'bot',
      '--tokens',
      scopedV2Json.record.id,
      '--aliases',
      groupAliasId,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      in2Days,
      '--approval-mode',
      'auto',
      '--rate-count',
      '5',
      '--rate-period-seconds',
      '3600',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mRateCreate.result.exitCode).toBe(0);
    const m1 = (
      mRateCreate.json as {
        mandate: {
          id: string;
          rateLimit: { count: number; periodSeconds: number } | null;
          rateUsedInWindow: number | null;
          expiringSoon: boolean;
          lowBudget: boolean;
        };
      }
    ).mandate;
    expect(m1.rateLimit).toEqual({ count: 5, periodSeconds: 3600 });
    expect(m1.rateUsedInWindow).toBe(0);
    expect(m1.expiringSoon).toBe(true);
    expect(m1.lowBudget).toBe(false);

    // Renew with >90-day expiry fails with ERR_VALIDATION
    const tooLongRenew = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      m1.id,
      '--expires',
      over90Days,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(tooLongRenew.result.exitCode).toBe(1);
    expect((tooLongRenew.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Renew without rate flags inherits existing rateLimit (expires in 30 days)
    const in30Days = new Date(Date.now() + 30 * 86_400_000).toISOString();
    const mRenewKeep = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      m1.id,
      '--expires',
      in30Days,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mRenewKeep.result.exitCode).toBe(0);
    const m2 = (
      mRenewKeep.json as {
        mandate: {
          id: string;
          version: number;
          rateLimit: { count: number; periodSeconds: number } | null;
          expiringSoon: boolean;
        };
      }
    ).mandate;
    expect(m2.version).toBe(2);
    expect(m2.rateLimit).toEqual({ count: 5, periodSeconds: 3600 });
    expect(m2.expiringSoon).toBe(false);

    // Renew with updated --rate-count + --rate-period-seconds and low budget (budget=1 -> lowBudget=true)
    const in35Days = new Date(Date.now() + 35 * 86_400_000).toISOString();
    const mRenewUpdateRate = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      m2.id,
      '--budget',
      '1',
      '--expires',
      in35Days,
      '--rate-count',
      '12',
      '--rate-period-seconds',
      '7200',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mRenewUpdateRate.result.exitCode).toBe(0);
    const m2b = (
      mRenewUpdateRate.json as {
        mandate: {
          id: string;
          version: number;
          rateLimit: { count: number; periodSeconds: number } | null;
          lowBudget: boolean;
        };
      }
    ).mandate;
    expect(m2b.version).toBe(3);
    expect(m2b.rateLimit).toEqual({ count: 12, periodSeconds: 7200 });
    expect(m2b.lowBudget).toBe(true);

    // Renew with --clear-rate-limit clears rateLimit to null
    const in45Days = new Date(Date.now() + 45 * 86_400_000).toISOString();
    const mRenewClear = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      m2b.id,
      '--expires',
      in45Days,
      '--clear-rate-limit',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(mRenewClear.result.exitCode).toBe(0);
    const m3 = (
      mRenewClear.json as {
        mandate: {
          id: string;
          version: number;
          rateLimit: { count: number; periodSeconds: number } | null;
          rateUsedInWindow: number | null;
        };
      }
    ).mandate;
    expect(m3.version).toBe(4);
    expect(m3.rateLimit).toBeNull();
    expect(m3.rateUsedInWindow).toBeNull();

    // Record one outbox usage against m1 so rateUsedInWindow === 1
    broker.store.outbox.create({
      accountId: 'bot',
      aliasId: groupAliasId,
      tokenId: scopedV2Json.record.id,
      mandateId: m1.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'v11-cli-rate-1',
      payload: { action: 'send:text', text: 'hello' },
    });

    // --- 4. mandate list --expiring-within-days + human & JSON lifecycle rendering ---
    const expiringJson = await execCli(socketPath, [
      'mandate',
      'list',
      '--account',
      'bot',
      '--expiring-within-days',
      '7',
      '--json',
    ]);
    expect(expiringJson.result.exitCode).toBe(0);
    const expiringMandates = (
      expiringJson.json as {
        mandates: {
          id: string;
          rateLimit: { count: number; periodSeconds: number } | null;
          rateUsedInWindow: number | null;
          expiringSoon: boolean;
          lowBudget: boolean;
        }[];
      }
    ).mandates;
    expect(expiringMandates.map((m) => m.id)).toEqual([m1.id]);
    expect(expiringMandates[0]).toMatchObject({
      id: m1.id,
      rateLimit: { count: 5, periodSeconds: 3600 },
      rateUsedInWindow: 1,
      expiringSoon: true,
      lowBudget: false,
    });

    // Human-readable output renders rateLimit, rateUsedInWindow, expiringSoon, lowBudget
    const allHuman = await execCli(socketPath, ['mandate', 'list', '--account', 'bot']);
    expect(allHuman.result.exitCode).toBe(0);
    expect(allHuman.stdout).toContain(`Mandates for account 'bot' (4):`);
    expect(allHuman.stdout).toContain(m1.id);
    expect(allHuman.stdout).toContain('rateLimit=5/3600s');
    expect(allHuman.stdout).toContain('rateUsedInWindow=1');
    expect(allHuman.stdout).toContain('expiringSoon=true');
    expect(allHuman.stdout).toContain('lowBudget=false');
    expect(allHuman.stdout).toContain(m2b.id);
    expect(allHuman.stdout).toContain('rateLimit=12/7200s');
    expect(allHuman.stdout).toContain('lowBudget=true');
    expect(allHuman.stdout).toContain(m3.id);
    expect(allHuman.stdout).toContain('rateLimit=none');
    expect(allHuman.stdout).toContain('rateUsedInWindow=n/a');
  });

  it('prints confirmation line when account link receives connected event in non-JSON mode', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-conn-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const slotSecret = 'cli-conn-slot-secret-0123456789abcdef';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const ep = broker.slotRpc.getSlotEndpoint('slot-1');
    if (ep === null) {
      throw new Error('slot-1 endpoint missing');
    }
    const slot = await connectFakeSlot(ep.host, ep.port, 'slot-1', slotSecret, {
      emitConnectedOnLinkQr: true,
    });

    cleanups.push(async () => {
      await slot.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'ops-primary',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    const acctAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'acct_primary',
      '--slot',
      'slot-1',
      '--json',
    ]);
    expect(acctAdd.result.exitCode).toBe(0);

    const linkRes = await execCli(
      socketPath,
      [
        'account',
        'link',
        '--account',
        'acct_primary',
        '--max-events',
        '5',
        '--timeout-ms',
        '3000',
        '--stepup-passphrase',
        PASSPHRASE,
      ],
      { renderQr: (qr) => `[QR:${qr}]` },
    );
    expect(linkRes.result.exitCode).toBe(0);
    expect(linkRes.stdout).toContain("[QR:2@CLI-E2E-QR-TOKEN]");
    expect(linkRes.stdout).toContain("Account 'acct_primary' connected.\n");
  });

  it('supports V1.2 account roles, step-up group create, owner-only chats list, personal mandate guardrails/warnings, and loopback Owner HTTP Bridge transport', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-v12-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const pairingSecretFile = path.join(rootDir, 'bridge-pairing-secret');
    const sessionSecretFile = path.join(rootDir, 'bridge-session-secret');
    const slotSecret1 = 'cli-v12-slot-secret-1-0123456789abcd';
    const slotSecret2 = 'cli-v12-slot-secret-2-0123456789abcd';
    const pairingSecret = 'obp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      ownerHttpBridge: {
        enabled: true,
        host: '127.0.0.1',
        port: 0,
        pairingSecret,
        pairingSecretFilePath: pairingSecretFile,
      },
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: [
        { slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret1 },
        { slotId: 'slot-2', host: '127.0.0.1', port: 0, secret: slotSecret2 },
      ],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      factorChallengeRateLimitMax: 100,
      logLevel: 'silent',
    });
    await broker.start();

    const bridgeAddr = broker.ownerHttpBridge?.getAddress() ?? null;
    if (bridgeAddr === null) {
      throw new Error('Owner HTTP Bridge did not start');
    }

    const ep1 = broker.slotRpc.getSlotEndpoint('slot-1');
    const ep2 = broker.slotRpc.getSlotEndpoint('slot-2');
    if (ep1 === null || ep2 === null) {
      throw new Error('slot endpoints missing');
    }
    const slot1 = await connectFakeSlot(ep1.host, ep1.port, 'slot-1', slotSecret1);
    const slot2 = await connectFakeSlot(ep2.host, ep2.port, 'slot-2', slotSecret2);

    cleanups.push(async () => {
      await slot1.close();
      await slot2.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    // 0. --help documents V1.2 commands and flags
    const helpRun = await execCli(socketPath, ['--help']);
    expect(helpRun.result.exitCode).toBe(0);
    for (const token of [
      '--bridge-url',
      '--bridge-secret',
      '--bridge-secret-file',
      'account add|update|preset|list|link|unlink',
      'group create',
      'chats list',
      'chats backfill',
      '--role',
      '--allow-multi-alias-personal',
      '--allow-unthrottled-personal',
      '--profile',
    ]) {
      expect(helpRun.stdout).toContain(token);
    }

    // Bootstrap step-up factor
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'ops-v12',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    // 1. account add --role (default bot, explicit personal, invalid rejected)
    const badRoleAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'bad_role',
      '--role',
      'admin',
      '--json',
    ]);
    expect(badRoleAdd.result.exitCode).toBe(1);
    expect((badRoleAdd.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    const botAcct = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'acct_bot',
      '--name',
      'Bot Account',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550001001@s.whatsapp.net',
      '--lid-jid',
      '1001001@lid',
      '--json',
    ]);
    expect(botAcct.result.exitCode).toBe(0);
    expect((botAcct.json as { account: { role: string } }).account.role).toBe('bot');

    const personalAcct = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'acct_personal',
      '--name',
      'Personal Account',
      '--role',
      'personal',
      '--slot',
      'slot-2',
      '--pn-jid',
      '15550002002@s.whatsapp.net',
      '--lid-jid',
      '2002002@lid',
      '--json',
    ]);
    expect(personalAcct.result.exitCode).toBe(0);
    expect((personalAcct.json as { account: { role: string } }).account.role).toBe('personal');

    // 2. account update requires step-up and updates role + displayName
    const updateNoStepUp = await execCli(socketPath, [
      'account',
      'update',
      '--account',
      'acct_bot',
      '--role',
      'personal',
      '--json',
    ]);
    expect(updateNoStepUp.result.exitCode).toBe(1);
    expect((updateNoStepUp.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    const updateToPersonal = await execCli(socketPath, [
      'account',
      'update',
      '--account',
      'acct_bot',
      '--display-name',
      'Bot Renamed',
      '--role',
      'personal',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(updateToPersonal.result.exitCode).toBe(0);
    expect(
      (updateToPersonal.json as { account: { displayName: string; role: string } }).account,
    ).toMatchObject({ displayName: 'Bot Renamed', role: 'personal' });

    const updateBackToBot = await execCli(socketPath, [
      'account',
      'update',
      '--account',
      'acct_bot',
      '--role',
      'bot',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(updateBackToBot.result.exitCode).toBe(0);
    expect((updateBackToBot.json as { account: { role: string } }).account.role).toBe('bot');

    // 3. group create requires step-up and atomically registers group alias
    const groupNoStepUp = await execCli(socketPath, [
      'group',
      'create',
      '--account',
      'acct_bot',
      '--subject',
      'Household Savings',
      '--participants',
      '+15550101001',
      '--alias',
      'alias_savings_group',
      '--json',
    ]);
    expect(groupNoStepUp.result.exitCode).toBe(1);
    expect((groupNoStepUp.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    const groupCreated = await execCli(socketPath, [
      'group',
      'create',
      '--account',
      'acct_bot',
      '--subject',
      'Household Savings',
      '--participants',
      '+15550101001,15550101002:1@s.whatsapp.net',
      '--participants',
      '+15550101001',
      '--alias',
      'alias_savings_group',
      '--display-name',
      'Savings Group',
      '--allowlisted',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(groupCreated.result.exitCode).toBe(0);
    const groupData = groupCreated.json as {
      group: { groupJid: string; subject: string; participantJids: string[] };
      alias: { id: string; alias: string; type: string; jid: string; allowlisted: boolean };
    };
    expect(groupData.group.groupJid).toBe('120363999000111222@g.us');
    expect(groupData.group.participantJids).toEqual([
      '15550101001@s.whatsapp.net',
      '15550101002@s.whatsapp.net',
    ]);
    expect(groupData.alias).toMatchObject({
      alias: 'alias_savings_group',
      type: 'group',
      jid: '120363999000111222@g.us',
      allowlisted: true,
    });

    // Duplicate alias rejected before calling transport
    const dupGroup = await execCli(socketPath, [
      'group',
      'create',
      '--account',
      'acct_bot',
      '--subject',
      'Duplicate Savings',
      '--alias',
      'alias_savings_group',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(dupGroup.result.exitCode).toBe(1);
    expect((dupGroup.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // 4. chats list (sanitized displayName, chat type, JID, registeredAliasId, excluding self-chat)
    broker.store.knownChats.upsertBatch(
      'acct_bot',
      [
        {
          jid: '15550101001@s.whatsapp.net',
          chatType: 'dm',
          displayName: 'Telecom\u202E Bot\u200B',
          lastActivityAt: '2026-12-08T10:00:00Z',
        },
        {
          jid: '15550001001@s.whatsapp.net',
          chatType: 'dm',
          displayName: 'Self Chat Should Be Excluded',
          lastActivityAt: '2026-12-08T10:05:00Z',
        },
      ],
      { pnJid: '15550001001@s.whatsapp.net', lidJid: '1001001@lid' },
    );

    const chatsJson = await execCli(socketPath, [
      'chats',
      'list',
      '--account',
      'acct_bot',
      '--json',
    ]);
    expect(chatsJson.result.exitCode).toBe(0);
    const chatsData = chatsJson.json as {
      accountId: string;
      chats: { jid: string; type: string; displayName: string; registeredAliasId?: string | null }[];
    };
    expect(chatsData.accountId).toBe('acct_bot');
    expect(chatsData.chats.map((c) => c.jid)).not.toContain('15550001001@s.whatsapp.net');
    const dmChat = chatsData.chats.find((c) => c.jid === '15550101001@s.whatsapp.net');
    const grpChat = chatsData.chats.find((c) => c.jid === '120363999000111222@g.us');
    expect(dmChat).toMatchObject({
      jid: '15550101001@s.whatsapp.net',
      type: 'dm',
      displayName: 'Telecom Bot',
    });
    expect(grpChat).toMatchObject({
      jid: '120363999000111222@g.us',
      type: 'group',
      registeredAliasId: groupData.alias.id,
    });

    const chatsHuman = await execCli(socketPath, ['chats', 'list', '--account', 'acct_bot']);
    expect(chatsHuman.result.exitCode).toBe(0);
    expect(chatsHuman.stdout).toContain('[dm] Telecom Bot | 15550101001@s.whatsapp.net | alias=unregistered');
    expect(chatsHuman.stdout).toContain(
      `[group] Household Savings | 120363999000111222@g.us | alias=${groupData.alias.id}`,
    );

    // 4b. chats backfill is step-up gated, validates --count, and returns requested/received/anchor
    const backfillNoStepUp = await execCli(socketPath, [
      'chats',
      'backfill',
      '--account',
      'acct_bot',
      '--alias',
      'alias_savings_group',
      '--json',
    ]);
    expect(backfillNoStepUp.result.exitCode).toBe(1);
    expect((backfillNoStepUp.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    const backfillBadCount = await execCli(socketPath, [
      'chats',
      'backfill',
      '--account',
      'acct_bot',
      '--alias',
      'alias_savings_group',
      '--count',
      '0',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(backfillBadCount.result.exitCode).toBe(1);
    expect((backfillBadCount.json as { error: { code: string } }).error.code).toBe(
      'ERR_VALIDATION',
    );

    const backfillSciCount = await execCli(socketPath, [
      'chats',
      'backfill',
      '--account',
      'acct_bot',
      '--alias',
      'alias_savings_group',
      '--count',
      '1e2',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(backfillSciCount.result.exitCode).toBe(1);
    expect((backfillSciCount.json as { error: { code: string } }).error.code).toBe(
      'ERR_VALIDATION',
    );

    const backfill = await execCli(socketPath, [
      'chats',
      'backfill',
      '--account',
      'acct_bot',
      '--alias',
      '  alias_savings_group  ',
      '--count',
      '5',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(backfill.result.exitCode).toBe(0);
    expect(backfill.json).toEqual({
      accountId: 'acct_bot',
      alias: 'alias_savings_group',
      requested: 5,
      received: 3,
      anchor: 'synthetic',
      timedOut: false,
    });

    const backfillHuman = await execCli(socketPath, [
      'chats',
      'backfill',
      '--account',
      'acct_bot',
      '--alias',
      'alias_savings_group',
      '--count',
      '5',
      '--stepup-passphrase',
      PASSPHRASE,
    ]);
    expect(backfillHuman.result.exitCode).toBe(0);
    expect(backfillHuman.stdout).toContain(
      "Backfill for alias 'alias_savings_group' on account 'acct_bot': requested 5, received 3 (anchor: synthetic).",
    );

    const backfillTimedOut = await execCli(socketPath, [
      'chats',
      'backfill',
      '--account',
      'acct_bot',
      '--alias',
      'alias_savings_group',
      '--count',
      '99',
      '--stepup-passphrase',
      PASSPHRASE,
    ]);
    expect(backfillTimedOut.result.exitCode).toBe(0);
    expect(backfillTimedOut.stdout).toContain(
      "Backfill for alias 'alias_savings_group' on account 'acct_bot': requested 99, received 3 (anchor: synthetic). Timed out waiting for the phone; nothing older arrived or the phone did not answer.",
    );

    // 5. Personal account mandate guardrails, overrides, and risk warnings
    const pAlias1 = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'acct_personal',
      '--alias',
      'alias_telecom_bot',
      '--type',
      'dm',
      '--name',
      'Telecom Bot',
      '--jid',
      '15550101001@s.whatsapp.net',
      '--allowlisted',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(pAlias1.result.exitCode).toBe(0);
    const pAlias1Id = (pAlias1.json as { alias: { id: string } }).alias.id;

    const pAlias2 = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'acct_personal',
      '--alias',
      'alias_utility_bot',
      '--type',
      'dm',
      '--name',
      'Utility Bot',
      '--jid',
      '15550101009@s.whatsapp.net',
      '--allowlisted',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(pAlias2.result.exitCode).toBe(0);
    const pAlias2Id = (pAlias2.json as { alias: { id: string } }).alias.id;

    const pTok = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'personal-agent',
      '--account',
      'acct_personal',
      '--scope',
      'send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(pTok.result.exitCode).toBe(0);
    const pTokData = pTok.json as { token: string; record: { id: string } };

    const expiresIso = new Date(Date.now() + 7 * 86_400_000).toISOString();

    // Multi-alias mandate on personal account fails closed without --allow-multi-alias-personal
    const multiDenied = await execCli(socketPath, [
      'mandate',
      'create',
      '--account',
      'acct_personal',
      '--tokens',
      pTokData.record.id,
      '--aliases',
      `${pAlias1Id},${pAlias2Id}`,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      expiresIso,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(multiDenied.result.exitCode).toBe(1);
    expect((multiDenied.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Explicit --allow-multi-alias-personal succeeds, applies default rate limit (5/3600s), and emits warnings
    const multiAllowed = await execCli(socketPath, [
      'mandate',
      'create',
      '--account',
      'acct_personal',
      '--tokens',
      pTokData.record.id,
      '--aliases',
      `${pAlias1Id},${pAlias2Id}`,
      '--actions',
      'send:text',
      '--budget',
      '10',
      '--expires',
      expiresIso,
      '--approval-mode',
      'auto',
      '--allow-multi-alias-personal',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(multiAllowed.result.exitCode).toBe(0);
    const multiJson = multiAllowed.json as {
      mandate: { id: string; rateLimit: { count: number; periodSeconds: number } | null };
      warnings: string[];
    };
    expect(multiJson.mandate.rateLimit).toEqual({ count: 5, periodSeconds: 3600 });
    expect(multiJson.warnings.length).toBeGreaterThan(0);
    expect(multiAllowed.stderr).toContain('Warning:');

    // Renew with --clear-rate-limit fails without --allow-unthrottled-personal
    const clearDenied = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      multiJson.mandate.id,
      '--expires',
      new Date(Date.now() + 14 * 86_400_000).toISOString(),
      '--clear-rate-limit',
      '--allow-multi-alias-personal',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(clearDenied.result.exitCode).toBe(1);
    expect((clearDenied.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Renew with --clear-rate-limit + --allow-unthrottled-personal succeeds and prints warnings in human mode too
    const clearAllowedHuman = await execCli(socketPath, [
      'mandate',
      'renew',
      '--id',
      multiJson.mandate.id,
      '--expires',
      new Date(Date.now() + 14 * 86_400_000).toISOString(),
      '--clear-rate-limit',
      '--allow-multi-alias-personal',
      '--allow-unthrottled-personal',
      '--stepup-passphrase',
      PASSPHRASE,
    ]);
    expect(clearAllowedHuman.result.exitCode).toBe(0);
    expect(clearAllowedHuman.stderr).toContain('Warning:');
    expect(clearAllowedHuman.stdout).toContain('Warnings:');

    // 6. Optional loopback Owner HTTP Bridge transport
    // 6a. Non-loopback --bridge-url fails closed with ERR_VALIDATION before any network call
    for (const badUrl of [
      'http://192.168.1.50:8790',
      'http://0.0.0.0:8790',
      'http://attacker.example:8790',
      'https://127.0.0.1:8790',
      'http://user:pass@127.0.0.1:8790',
    ]) {
      const out: string[] = [];
      const res = await runOwnerCli(
        ['--bridge-url', badUrl, '--bridge-secret', 'obs_dummy_secret', 'account', 'list', '--json'],
        { stdout: (t) => out.push(t), stderr: () => undefined, env: {} },
      );
      expect(res.exitCode, badUrl).toBe(1);
      expect((JSON.parse(out.join('')) as { error: { code: string } }).error.code, badUrl).toBe(
        'ERR_VALIDATION',
      );
    }

    // 6b. Missing session secret fails closed with ERR_VALIDATION
    {
      const out: string[] = [];
      const res = await runOwnerCli(['--bridge-url', bridgeAddr.baseUrl, 'account', 'list', '--json'], {
        stdout: (t) => out.push(t),
        stderr: () => undefined,
        env: {},
      });
      expect(res.exitCode).toBe(1);
      expect((JSON.parse(out.join('')) as { error: { code: string } }).error.code).toBe(
        'ERR_VALIDATION',
      );
    }

    // 6c. Pair with bridge using short-lived pairing secret -> receive sessionSecret
    const pairingClient = new OwnerSocketClient({ bridgeUrl: bridgeAddr.baseUrl });
    const paired = await pairingClient.pairWithBridge(pairingSecret);
    expect(paired.sessionSecret.startsWith('obs_')).toBe(true);
    expect(paired.ttlSeconds).toBeGreaterThan(0);

    // 6d. Agent Plane token presented as --bridge-secret fails with ERR_UNAUTHORIZED
    {
      const out: string[] = [];
      const res = await runOwnerCli(
        ['--bridge-url', bridgeAddr.baseUrl, '--bridge-secret', pTokData.token, 'account', 'list', '--json'],
        { stdout: (t) => out.push(t), stderr: () => undefined, env: {} },
      );
      expect(res.exitCode).toBe(1);
      expect((JSON.parse(out.join('')) as { error: { code: string } }).error.code).toBe(
        'ERR_UNAUTHORIZED',
      );
    }

    // 6e. Valid session secret via --bridge-secret, --bridge-secret-file, and env vars works for reads & step-up writes
    {
      const out: string[] = [];
      const res = await runOwnerCli(
        [
          '--bridge-url',
          bridgeAddr.baseUrl,
          '--bridge-secret',
          paired.sessionSecret,
          'chats',
          'list',
          '--account',
          'acct_bot',
          '--json',
        ],
        { stdout: (t) => out.push(t), stderr: () => undefined, env: {} },
      );
      expect(res.exitCode).toBe(0);
      const parsed = JSON.parse(out.join('')) as { accountId: string; chats: unknown[] };
      expect(parsed.accountId).toBe('acct_bot');
      expect(parsed.chats.length).toBeGreaterThanOrEqual(2);
    }

    writeFileSync(sessionSecretFile, `${paired.sessionSecret}\n`, { mode: 0o600 });
    {
      const out: string[] = [];
      const res = await runOwnerCli(
        [
          '--bridge-url',
          bridgeAddr.baseUrl,
          '--bridge-secret-file',
          sessionSecretFile,
          'account',
          'update',
          '--account',
          'acct_bot',
          '--display-name',
          'Bot Via Bridge',
          '--stepup-passphrase',
          PASSPHRASE,
          '--json',
        ],
        { stdout: (t) => out.push(t), stderr: () => undefined, env: {} },
      );
      expect(res.exitCode).toBe(0);
      expect(
        (JSON.parse(out.join('')) as { account: { displayName: string } }).account.displayName,
      ).toBe('Bot Via Bridge');
    }

    {
      const out: string[] = [];
      const res = await runOwnerCli(['account', 'list', '--json'], {
        stdout: (t) => out.push(t),
        stderr: () => undefined,
        env: {
          WA_OWNER_BRIDGE_URL: bridgeAddr.baseUrl,
          WA_OWNER_BRIDGE_SESSION_SECRET_FILE: sessionSecretFile,
        },
      });
      expect(res.exitCode).toBe(0);
      const parsed = JSON.parse(out.join('')) as { accounts: { id: string }[] };
      expect(parsed.accounts.map((a) => a.id)).toContain('acct_bot');
    }

    // 6f. QR NDJSON streaming (account link) works over loopback Owner HTTP Bridge
    {
      const out: string[] = [];
      const renderedBridgeQrs: string[] = [];
      const res = await runOwnerCli(
        [
          '--bridge-url',
          bridgeAddr.baseUrl,
          '--bridge-secret',
          paired.sessionSecret,
          'account',
          'link',
          '--account',
          'acct_bot',
          '--max-events',
          '1',
          '--timeout-ms',
          '3000',
          '--stepup-passphrase',
          PASSPHRASE,
        ],
        {
          stdout: (t) => out.push(t),
          stderr: () => undefined,
          env: {},
          renderQr: (qr) => {
            renderedBridgeQrs.push(qr);
            return `[BRIDGE-QR:${qr}]`;
          },
        },
      );
      expect(res.exitCode).toBe(0);
      expect(renderedBridgeQrs).toEqual(['2@CLI-E2E-QR-TOKEN']);
      expect(out.join('')).toContain('[BRIDGE-QR:2@CLI-E2E-QR-TOKEN]');
    }
  });

  async function setupV13Fixture() {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-v13-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const pairingSecret = ['obp', 'v13_cli_pairing_secret_0123456789abcdef'].join('_');
    const slotSecret = 'cli-v13-slot-secret-0123456789abcdef';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      ownerHttpBridge: {
        enabled: true,
        host: '127.0.0.1',
        port: 0,
        pairingSecret,
      },
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const ep = broker.slotRpc.getSlotEndpoint('slot-1');
    const bridgeAddr = broker.ownerHttpBridge?.getAddress() ?? null;
    if (ep === null || bridgeAddr === null) {
      throw new Error('slot or bridge endpoint missing');
    }
    const slot = await connectFakeSlot(ep.host, ep.port, 'slot-1', slotSecret);

    cleanups.push(async () => {
      await slot.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    // Init passphrase factor
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'v13-primary',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    return { socketPath, broker, bridgeAddr, pairingSecret, rootDir };
  }

  it('requires independent approvals for full mode and bulk import, and allows downgrades', async () => {
    const { socketPath } = await setupV13Fixture();
    const added = await execCli(socketPath, [
      'account', 'add', '--id', 'work', '--name', 'Work', '--slot', 'slot-1',
      '--pn-jid', '15550004444@s.whatsapp.net', '--json',
    ]);
    expect(added.result.exitCode).toBe(0);
    const linked = await execCli(socketPath, [
      'account', 'identity', 'work', '--lid-jid', '444400001@lid', '--status', 'connected',
      '--stepup-passphrase', PASSPHRASE, '--json',
    ]);
    expect(linked.result.exitCode).toBe(0);

    const modeArgs = ['account', 'update', 'work', '--read-mode'];
    const fullDenied = await execCli(socketPath, [...modeArgs, 'full', '--json']);
    expect(fullDenied.json).toMatchObject({ error: { code: 'ERR_STEP_UP_REQUIRED' } });
    const full = await execCli(socketPath, [
      ...modeArgs, 'full', '--stepup-passphrase', PASSPHRASE, '--json',
    ]);
    expect(full.json).toMatchObject({ account: { readMode: 'full' } });
    const bulk = ['chats', 'backfill-all', '--account', 'work', '--all-available', '--json'];
    const importDenied = await execCli(socketPath, bulk);
    expect(importDenied.json).toMatchObject({ error: { code: 'ERR_STEP_UP_REQUIRED' } });
    const imported = await execCli(socketPath, [...bulk, '--stepup-passphrase', PASSPHRASE]);
    expect(imported.result.exitCode).toBe(0);
    expect(imported.json).toMatchObject({
      accountId: 'work', chats: 0, failed: 0, timedOut: 0, incomplete: 0,
    });
    const lower = await execCli(socketPath, [...modeArgs, 'all_except_blacklist', '--json']);
    expect(lower.json).toMatchObject({ account: { readMode: 'all_except_blacklist' } });
  });

  it('supports V1.3 blacklists, readMode narrowing/widening, account identity, token tiers & reveal-tokens, elevation grants, atomic batch, stepup factors/revoke, and non-blind outbox approve', async () => {
    const { socketPath, broker, bridgeAddr, pairingSecret, rootDir } = await setupV13Fixture();

    // Verify V1.3 help text
    const helpRun = await execCli(socketPath, ['--help']);
    expect(helpRun.result.exitCode).toBe(0);
    for (const token of [
      'blacklist add|list|remove',
      'elevation grant|list|revoke',
      'token issue|tier|ceiling|list|revoke',
      'stepup challenge|factors|enroll|revoke',
      '--read-mode',
      '--allow-unresolved-lid-auto-alias',
      '--purge-auto-aliases',
      '--tier',
      '--reveal-tokens',
      '--stepup-challenge-id',
      '--wait-passkey',
      '--approval-url-base',
    ]) {
      expect(helpRun.stdout).toContain(token);
    }

    // Stepup factors + enroll secondary (explicit deactivateExisting=false via --keep-existing) + revoke
    const enrollSecond = await execCli(socketPath, [
      'stepup',
      'enroll',
      '--type',
      'totp',
      '--label',
      'v13-totp-backup',
      '--keep-existing',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(enrollSecond.result.exitCode).toBe(0);
    const secondFactorId = (enrollSecond.json as { factor: { id: string } }).factor.id;

    const factorsRes = await execCli(socketPath, ['stepup', 'factors', '--json']);
    expect(factorsRes.result.exitCode).toBe(0);
    expect((factorsRes.json as { factors: { id: string }[] }).factors).toHaveLength(2);

    const revokeFactorRes = await execCli(socketPath, [
      'stepup',
      'revoke',
      secondFactorId,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(revokeFactorRes.result.exitCode).toBe(0);
    expect((revokeFactorRes.json as { factor: { revokedAt: string | null } }).factor.revokedAt).not.toBeNull();

    // Add account & test account identity (step-up gated)
    const acctAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--name',
      'Work V13',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550004444@s.whatsapp.net',
      '--json',
    ]);
    expect(acctAdd.result.exitCode).toBe(0);

    const idNoStepUp = await execCli(socketPath, [
      'account',
      'identity',
      'work',
      '--lid-jid',
      '444400001@lid',
      '--json',
    ]);
    expect(idNoStepUp.result.exitCode).toBe(1);
    expect((idNoStepUp.json as { error: { code: string } }).error.code).toBe('ERR_STEP_UP_REQUIRED');

    const idOk = await execCli(socketPath, [
      'account',
      'identity',
      'work',
      '--lid-jid',
      '444400001@lid',
      '--status',
      'connected',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(idOk.result.exitCode).toBe(0);
    expect((idOk.json as { account: { lidJid: string; status: string } }).account).toMatchObject({
      lidJid: '444400001@lid',
      status: 'connected',
    });

    // Account update: widening readMode requires step-up; narrowing skips step-up!
    const widenDenied = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--read-mode',
      'all_except_blacklist',
      '--json',
    ]);
    expect(widenDenied.result.exitCode).toBe(1);
    expect((widenDenied.json as { error: { code: string } }).error.code).toBe('ERR_STEP_UP_REQUIRED');

    const widenOk = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--read-mode',
      'all_except_blacklist',
      '--allow-unresolved-lid-auto-alias',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(widenOk.result.exitCode).toBe(0);
    expect(
      (widenOk.json as { account: { readMode: string; allowUnresolvedLidAutoAlias: boolean } })
        .account,
    ).toMatchObject({
      readMode: 'all_except_blacklist',
      allowUnresolvedLidAutoAlias: true,
    });

    // Narrowing-only (readMode=whitelist & allowUnresolvedLidAutoAlias=false) succeeds UNGATED!
    const narrowOk = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--read-mode',
      'whitelist',
      '--allow-unresolved-lid-auto-alias',
      'false',
      '--json',
    ]);
    expect(narrowOk.result.exitCode).toBe(0);
    expect(
      (narrowOk.json as { account: { readMode: string; allowUnresolvedLidAutoAlias: boolean } })
        .account,
    ).toMatchObject({
      readMode: 'whitelist',
      allowUnresolvedLidAutoAlias: false,
    });

    // --purge-auto-aliases requires step-up
    const purgeDenied = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--purge-auto-aliases',
      '--json',
    ]);
    expect(purgeDenied.result.exitCode).toBe(1);
    expect((purgeDenied.json as { error: { code: string } }).error.code).toBe('ERR_STEP_UP_REQUIRED');

    // Add alias + policy
    const aliasAdd = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'work',
      '--alias',
      'bob',
      '--jid',
      '15557778888@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Bob',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(aliasAdd.result.exitCode).toBe(0);
    const bobAliasId = (aliasAdd.json as { alias: { id: string } }).alias.id;

    const polSet = await execCli(socketPath, [
      'policy',
      'set',
      '--account',
      'work',
      '--profiles',
      'mandate-scoped',
      '--approval-default',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(polSet.result.exitCode).toBe(0);

    // Blacklist add (ungated tombstone), list, add with --purge (step-up gated), remove (step-up gated)
    const blkAdd = await execCli(socketPath, [
      'blacklist',
      'add',
      '--account',
      'work',
      '--jid',
      '15556667777@s.whatsapp.net',
      '--scope',
      'both',
      '--reason',
      'private contact',
      '--json',
    ]);
    expect(blkAdd.result.exitCode).toBe(0);
    const blkId = (blkAdd.json as { blacklist: { id: string; scope: string } }).blacklist.id;

    const blkList = await execCli(socketPath, [
      'blacklist',
      'list',
      '--account',
      'work',
      '--json',
    ]);
    expect(blkList.result.exitCode).toBe(0);
    expect((blkList.json as { blacklists: { id: string }[] }).blacklists.map((b) => b.id)).toContain(
      blkId,
    );

    const blkPurgeNoStepUp = await execCli(socketPath, [
      'blacklist',
      'add',
      '--account',
      'work',
      '--jid',
      '15556667778@s.whatsapp.net',
      '--scope',
      'read',
      '--purge',
      '--json',
    ]);
    expect(blkPurgeNoStepUp.result.exitCode).toBe(1);
    expect((blkPurgeNoStepUp.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    const blkPurgeOk = await execCli(socketPath, [
      'blacklist',
      'add',
      '--account',
      'work',
      '--jid',
      '15556667778@s.whatsapp.net',
      '--scope',
      'read',
      '--purge',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(blkPurgeOk.result.exitCode).toBe(0);

    const blkRemoveDenied = await execCli(socketPath, ['blacklist', 'remove', blkId, '--json']);
    expect(blkRemoveDenied.result.exitCode).toBe(1);
    expect((blkRemoveDenied.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    const blkRemoveOk = await execCli(socketPath, [
      'blacklist',
      'remove',
      blkId,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(blkRemoveOk.result.exitCode).toBe(0);
    expect(
      (blkRemoveOk.json as { blacklist: { revokedAt: string | null } }).blacklist.revokedAt,
    ).not.toBeNull();

    // Token issue with --tier L4 + Owner HTTP Bridge --reveal-tokens check
    const pairingClient = new OwnerSocketClient({ bridgeUrl: bridgeAddr.baseUrl });
    const paired = await pairingClient.pairWithBridge(pairingSecret);

    const redactedBridgeOut: string[] = [];
    const redactedBridgeRes = await runOwnerCli(
      [
        '--bridge-url',
        bridgeAddr.baseUrl,
        '--bridge-secret',
        paired.sessionSecret,
        'token',
        'issue',
        '--name',
        'bridge-redacted',
        '--account',
        'work',
        '--scope',
        'read',
        '--tier',
        'L1',
        '--read-aliases',
        bobAliasId,
        '--stepup-passphrase',
        PASSPHRASE,
        '--json',
      ],
      { stdout: (t) => redactedBridgeOut.push(t), stderr: () => undefined, env: {} },
    );
    expect(redactedBridgeRes.exitCode).toBe(0);
    const redactedBridgeJson = JSON.parse(redactedBridgeOut.join('')) as {
      token: string | null;
      tokenRedacted?: boolean;
      record: { permissionTier: string };
    };
    expect(redactedBridgeJson.token).toBeNull();
    expect(redactedBridgeJson.tokenRedacted).toBe(true);
    expect(redactedBridgeJson.record.permissionTier).toBe('L1');

    const revealedBridgeOut: string[] = [];
    const revealedBridgeRes = await runOwnerCli(
      [
        '--bridge-url',
        bridgeAddr.baseUrl,
        '--bridge-secret',
        paired.sessionSecret,
        'token',
        'issue',
        '--name',
        'bridge-revealed',
        '--account',
        'work',
        '--scope',
        'read,send:text',
        '--tier',
        'L4',
        '--read-aliases',
        bobAliasId,
        '--reveal-tokens',
        '--stepup-passphrase',
        PASSPHRASE,
        '--json',
      ],
      { stdout: (t) => revealedBridgeOut.push(t), stderr: () => undefined, env: {} },
    );
    expect(revealedBridgeRes.exitCode).toBe(0);
    const revealedBridgeJson = JSON.parse(revealedBridgeOut.join('')) as {
      token: string;
      record: { id: string; permissionTier: string };
    };
    expect(revealedBridgeJson.token.startsWith('wag_')).toBe(true);
    expect(revealedBridgeJson.record.permissionTier).toBe('L4');
    const l4TokenId = revealedBridgeJson.record.id;

    // token tier: downgrade L4 -> L2 is UNGATED; upgrade L2 -> L4 requires step-up
    const tierDown = await execCli(socketPath, ['token', 'tier', l4TokenId, '--tier', 'L2', '--json']);
    expect(tierDown.result.exitCode).toBe(0);
    expect((tierDown.json as { token: { permissionTier: string } }).token.permissionTier).toBe('L2');

    const tierUpDenied = await execCli(socketPath, [
      'token',
      'tier',
      l4TokenId,
      '--tier',
      'L4',
      '--json',
    ]);
    expect(tierUpDenied.result.exitCode).toBe(1);
    expect((tierUpDenied.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );

    const tierUpOk = await execCli(socketPath, [
      'token',
      'tier',
      l4TokenId,
      '--tier',
      'L4',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(tierUpOk.result.exitCode).toBe(0);
    expect((tierUpOk.json as { token: { permissionTier: string } }).token.permissionTier).toBe('L4');

    // Elevation grant / list / ungated revoke
    const elvGrant = await execCli(socketPath, [
      'elevation',
      'grant',
      '--account',
      'work',
      '--token',
      l4TokenId,
      '--actions',
      'send:text',
      '--ttl',
      '15m',
      '--budget',
      '10',
      '--reason',
      'incident response',
      '--target-mode',
      'whitelist',
      '--aliases',
      bobAliasId,
      '--approval',
      'required',
      '--rate-limit',
      '5/60m',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(elvGrant.result.exitCode).toBe(0);
    const grantId = (elvGrant.json as { elevation: { id: string; budgetTotal: number } }).elevation.id;

    const elvList = await execCli(socketPath, [
      'elevation',
      'list',
      '--account',
      'work',
      '--token',
      l4TokenId,
      '--json',
    ]);
    expect(elvList.result.exitCode).toBe(0);
    expect((elvList.json as { elevations: { id: string }[] }).elevations.map((e) => e.id)).toEqual([
      grantId,
    ]);

    // Non-blind outbox approve: verify stderr prints target alias, action, and sanitized payloadPreview!
    const obPending = broker.store.outbox.create({
      accountId: 'work',
      aliasId: bobAliasId,
      tokenId: l4TokenId,
      mandateId: null,
      elevationGrantId: grantId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'v13-cli-ob-preview',
      payload: { action: 'send:text', text: 'Quarterly summary ready' },
      approvalReason: 'default_policy',
    });

    const obApprove = await execCli(socketPath, [
      'outbox',
      'approve',
      obPending.id,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(obApprove.result.exitCode).toBe(0);
    expect(obApprove.stderr).toContain(`Target alias: ${bobAliasId}`);
    expect(obApprove.stderr).toContain('Action: send:text');
    expect(obApprove.stderr).toContain('Quarterly summary ready');
    expect((obApprove.json as { item: { status: string } }).item.status).toBe('queued');

    // Elevation revoke is an ungated kill-switch
    const elvRevoke = await execCli(socketPath, ['elevation', 'revoke', grantId, '--json']);
    expect(elvRevoke.result.exitCode).toBe(0);
    expect((elvRevoke.json as { elevation: { revokedAt: string | null } }).elevation.revokedAt).not.toBeNull();

    // Atomic batch via --file and inline --json + batch status
    const batchFile = path.join(rootDir, 'batch-ops.json');
    writeFileSync(
      batchFile,
      JSON.stringify([
        {
          op: 'alias:add',
          params: {
            id: 'als_batch_cli_1',
            accountId: 'work',
            alias: 'carol',
            jid: '15559990001@s.whatsapp.net',
            type: 'dm',
            displayName: 'Carol',
            allowlisted: false,
          },
        },
        {
          op: 'token:issue',
          params: {
            id: 'tok_batch_cli_1',
            name: 'batch-observer',
            accountIds: ['work'],
            scopes: ['read'],
            readAliasIds: ['als_batch_cli_1'],
            permissionTier: 'L1',
          },
        },
      ]),
    );

    const batchRun = await execCli(socketPath, [
      'batch',
      '--file',
      batchFile,
      '--batch-id',
      'batch_cli_setup_01',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(batchRun.result.exitCode).toBe(0);
    expect((batchRun.json as { status: string; results: unknown[] }).status).toBe('completed');
    expect((batchRun.json as { results: unknown[] }).results).toHaveLength(2);

    const batchStatus = await execCli(socketPath, [
      'batch',
      'status',
      'batch_cli_setup_01',
      '--json',
    ]);
    expect(batchStatus.result.exitCode).toBe(0);
    expect((batchStatus.json as { batch: { batchId: string; status: string } }).batch).toMatchObject({
      batchId: 'batch_cli_setup_01',
      status: 'completed',
    });

    // Inline --json batch payload
    const inlineOps = JSON.stringify([
      {
        op: 'blacklist:add',
        params: {
          accountId: 'work',
          jids: ['15559990002@s.whatsapp.net'],
          scope: 'read',
          reason: 'inline batch test',
        },
      },
    ]);
    const inlineBatchRun = await execCli(socketPath, [
      'batch',
      '--json',
      inlineOps,
      '--batch-id',
      'batch_cli_inline_02',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(inlineBatchRun.result.exitCode).toBe(0);
    expect((inlineBatchRun.json as { status: string }).status).toBe('completed');
  });

  it('shows the quoted id, hidden-character warning and visible line break before approval', async () => {
    const { socketPath, broker } = await setupV13Fixture();

    const acctAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--name',
      'Work preview',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550004444@s.whatsapp.net',
      '--json',
    ]);
    expect(acctAdd.result.exitCode).toBe(0);
    const aliasAdd = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'work',
      '--alias',
      'bob',
      '--jid',
      '15557778888@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Bob',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(aliasAdd.result.exitCode).toBe(0);
    const aliasId = (aliasAdd.json as { alias: { id: string } }).alias.id;
    const tokRes = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'preview-agent',
      '--account',
      'work',
      '--scope',
      'send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(tokRes.result.exitCode).toBe(0);
    const tokenId = (tokRes.json as { record: { id: string } }).record.id;

    const pending = broker.store.outbox.create({
      accountId: 'work',
      aliasId,
      tokenId,
      mandateId: null,
      elevationGrantId: null,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'cli-preview-fidelity',
      payload: {
        action: 'send:text',
        text: `Total 100\n000\u2028ok\u200B${'\nx'.repeat(2000)}END`,
        quotedMessageId: 'QUOTEDMSG0001',
      },
      approvalReason: 'default_policy',
    });

    const approve = await execCli(socketPath, [
      'outbox',
      'approve',
      pending.id,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(approve.stderr).toContain('Preview quoted message: QUOTEDMSG0001');
    expect(approve.stderr).toContain('WARNING: the message contains hidden');
    expect(approve.stderr).toContain('Preview text: Total 100 \u23CE 000 \u23CE ok \u23CE x');
    expect(approve.stderr).toContain('\u23CE xEND\n');
    expect(approve.stderr).not.toContain('Total 100\n000');
  });

  async function seedPreviewOutbox(texts: readonly string[]) {
    const { socketPath, broker } = await setupV13Fixture();
    const acctAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--name',
      'Work preview',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550004444@s.whatsapp.net',
      '--json',
    ]);
    expect(acctAdd.result.exitCode).toBe(0);
    const aliasAdd = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'work',
      '--alias',
      'bob',
      '--jid',
      '15557778888@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Bob',
      '--allowlisted',
      'true',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    const aliasId = (aliasAdd.json as { alias: { id: string } }).alias.id;
    const tokRes = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'preview-agent',
      '--account',
      'work',
      '--scope',
      'send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    const tokenId = (tokRes.json as { record: { id: string } }).record.id;
    const ids = texts.map(
      (text, i) =>
        broker.store.outbox.create({
          accountId: 'work',
          aliasId,
          tokenId,
          mandateId: null,
          elevationGrantId: null,
          action: 'send:text',
          initialStatus: 'pending_approval',
          idempotencyKey: `cli-preview-seed-${i}`,
          payload: { action: 'send:text', text },
          approvalReason: 'default_policy',
        }).id,
    );
    return { socketPath, ids, broker, aliasId, tokenId };
  }

  it('prints no raw C1 control character from broker data, as JSON or as text', async () => {
    const { socketPath } = await seedPreviewOutbox(['a\u009Bb\u0085c']);

    const asJson = await execCli(socketPath, ['outbox', 'list', '--json']);
    expect(asJson.stdout).not.toMatch(/[\u007F-\u009F]/);
    const parsed = asJson.json as { items: { payloadPreview?: { text?: string } }[] };
    expect(parsed.items[0]?.payloadPreview?.text).toBe('a\u009Bb\u0085c');

    const asText = await execCli(socketPath, ['outbox', 'list']);
    expect(asText.stdout).not.toMatch(/[\u007F-\u009F]/);
  });

  it('collapses blank padding in the approval preview and keeps the text after it visible', async () => {
    const { socketPath, ids } = await seedPreviewOutbox([
      `head${'\n'.repeat(2000)}tail`,
      `a${' '.repeat(700)}${'\u00A0'.repeat(700)}${'\u3000'.repeat(600)}b`,
      `a${' \u00AD'.repeat(500)}b`,
      'one\n\ntwo',
    ]);
    const previews: string[] = [];
    for (const id of ids) {
      const run = await execCli(socketPath, [
        'outbox',
        'approve',
        id,
        '--stepup-passphrase',
        PASSPHRASE,
        '--json',
      ]);
      previews.push(run.stderr);
    }
    expect(previews[0]).toContain('Preview text: head [2000 blank characters] tail');
    expect(previews[1]).toContain('Preview text: a [2000 blank characters] b');
    expect(previews[2]).toContain('Preview text: a [500 blank characters] b');
    expect(previews[3]).toContain('Preview text: one \u23CE  \u23CE two');
  });

  it('approves an item that is outside the first 1000 pending rows', async () => {
    const { socketPath, broker, aliasId, tokenId } = await seedPreviewOutbox([]);
    const base = Date.now() - 60_000;
    const create = (i: number, text: string, at: number): string =>
      broker.store.outbox.create({
        accountId: 'work',
        aliasId,
        tokenId,
        mandateId: null,
        elevationGrantId: null,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: `cli-window-${i}`,
        payload: { action: 'send:text', text },
        approvalReason: 'default_policy',
        now: new Date(at).toISOString(),
      }).id;
    const policy = await execCli(socketPath, [
      'policy',
      'set',
      '--account',
      'work',
      '--profiles',
      'mandate-scoped',
      '--approval-default',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(policy.result.exitCode).toBe(0);
    const l4Token = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'preview-l4',
      '--account',
      'work',
      '--scope',
      'send:text',
      '--tier',
      'L4',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(l4Token.result.exitCode).toBe(0);
    const l4TokenId = (l4Token.json as { record: { id: string } }).record.id;
    const grant = await execCli(socketPath, [
      'elevation',
      'grant',
      '--account',
      'work',
      '--token',
      l4TokenId,
      '--actions',
      'send:text',
      '--ttl',
      '15m',
      '--budget',
      '10',
      '--reason',
      'preview lookup',
      '--target-mode',
      'whitelist',
      '--aliases',
      aliasId,
      '--approval',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(grant.result.exitCode).toBe(0);
    const grantId = (grant.json as { elevation: { id: string } }).elevation.id;
    let targetId = '';
    broker.store.database.transaction(() => {
      for (let i = 0; i < 1000; i += 1) {
        create(i, `older ${i}`, base);
      }
      targetId = broker.store.outbox.create({
        accountId: 'work',
        aliasId,
        tokenId: l4TokenId,
        mandateId: null,
        elevationGrantId: grantId,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: 'cli-window-target',
        payload: { action: 'send:text', text: 'newest item text' },
        approvalReason: 'default_policy',
        now: new Date(base + 5_000).toISOString(),
      }).id;
    });
    const window = broker.store.outbox.list({ status: 'pending_approval', limit: 1000 });
    expect(window.some((item) => item.id === targetId)).toBe(false);

    const run = await execCli(socketPath, [
      'outbox',
      'approve',
      targetId,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(run.stderr).toContain('Preview text: newest item text');
    expect(run.result.exitCode).toBe(0);
    expect((run.json as { item: { outboxId: string; status: string } }).item).toMatchObject({
      outboxId: targetId,
      status: 'queued',
    });
    expect(broker.store.outbox.getById(targetId)?.status).not.toBe('pending_approval');
  });

  async function withFakeBroker(
    respond: (url: string) => { readonly status: number; readonly body: unknown },
    run: (socketPath: string, requests: string[]) => Promise<void>,
  ) {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-fake-'));
    const socketPath = path.join(rootDir, 'owner.sock');
    const requests: string[] = [];
    const server = createServer((req, res) => {
      requests.push(`${req.method ?? ''} ${req.url ?? ''}`);
      const answer = respond(req.url ?? '');
      res.writeHead(answer.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(answer.body));
    });
    await new Promise<void>((resolve) => server.listen(socketPath, resolve));
    try {
      await run(socketPath, requests);
    } finally {
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      });
      rmSync(rootDir, { recursive: true, force: true });
    }
  }

  describe('approval preview size lines', () => {
    const approvalArgs = (id: string): string[] => [
      'outbox',
      'approve',
      id,
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ];

    it('prints the whole text of many short lines, then its size', async () => {
      const text = Array.from({ length: 1000 }, () => 'x').join('\n');
      const { socketPath, ids } = await seedPreviewOutbox([text]);
      const run = await execCli(socketPath, approvalArgs(ids[0] ?? ''));
      const shown = ` ${Array.from({ length: 1000 }, () => 'x').join(' \u23CE ')}`;
      expect(run.stderr).toContain(`Preview text:${shown}\n  Preview text size: 1999 characters, 1000 lines\n`);
    });

    it('counts a caption, an emoji as one character and every kind of line break', async () => {
      await withFakeBroker(
        () => ({
          status: 200,
          body: {
            items: [
              {
                outboxId: 'obx_missing',
                accountId: 'work',
                aliasId: 'als_x',
                action: 'send:media',
                status: 'pending_approval',
                payloadPreview: { caption: 'a\u{1F600}\r\nb\rc\u2028d\u2029e\nf' },
              },
            ],
          },
        }),
        async (socketPath) => {
          const run = await execCli(socketPath, [
            'outbox',
            'approve',
            'obx_missing',
            '--stepup-passphrase',
            PASSPHRASE,
            '--json',
          ]);
          expect(run.stderr).toContain('\n  Preview caption size: 13 characters, 6 lines\n');
        },
      );
    });

    it('says 1 line for a one-line text', async () => {
      const { socketPath, ids } = await seedPreviewOutbox(['h']);
      const run = await execCli(socketPath, approvalArgs(ids[0] ?? ''));
      expect(run.stderr).toContain('  Preview text size: 1 character, 1 line\n');
    });
  });

  describe('approval needs a preview', () => {
    const approveArgs = ['outbox', 'approve', 'obx_missing', '--stepup-passphrase', PASSPHRASE, '--json'];

    it('stops when the outbox list fails', async () => {
      await withFakeBroker(
        () => ({ status: 500, body: { code: 'ERR_INTERNAL', message: 'list failed' } }),
        async (socketPath, requests) => {
          const run = await execCli(socketPath, approveArgs);
          expect(run.result.exitCode).not.toBe(0);
          expect(requests.every((r) => r.startsWith('GET /owner/outbox'))).toBe(true);
        },
      );
    });

    it('stops when the broker answers with a different item that has a preview', async () => {
      await withFakeBroker(
        () => ({
          status: 200,
          body: {
            items: [
              {
                outboxId: 'obx_other',
                accountId: 'work',
                aliasId: 'als_other',
                action: 'send:text',
                status: 'pending_approval',
                payloadPreview: { text: 'CONTENT OF ANOTHER ITEM' },
              },
            ],
          },
        }),
        async (socketPath, requests) => {
          const run = await execCli(socketPath, approveArgs);
          expect(run.result.exitCode).not.toBe(0);
          expect(run.stderr).not.toContain('CONTENT OF ANOTHER ITEM');
          expect(run.stdout).not.toContain('CONTENT OF ANOTHER ITEM');
          expect(requests.every((r) => r.startsWith('GET /owner/outbox'))).toBe(true);
        },
      );
    });

    it.each([
      ['is not listed', []],
      ['is listed without a preview', [{ outboxId: 'obx_missing', status: 'pending_approval' }]],
    ])('stops when the item %s', async (_name, items) => {
      await withFakeBroker(
        () => ({ status: 200, body: { items } }),
        async (socketPath, requests) => {
          const run = await execCli(socketPath, approveArgs);
          expect(run.result.exitCode).not.toBe(0);
          expect(JSON.stringify(run.json)).toContain('nothing was approved');
          expect(requests.every((r) => r.startsWith('GET /owner/outbox'))).toBe(true);
        },
      );
    });
  });

  it('supports two-phase Passkey CLI approval (--stepup-passkey + --stepup-challenge-id and --wait-passkey)', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-passkey-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const slotSecret = 'cli-passkey-slot-secret-0123456789ab';

    const service = createEs256PasskeyFixture('approve.example.test', 'https://approve.example.test');
    const serviceBase = `${service.origin}/wa`;
    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      passkeyAllowedOrigins: ['http://localhost:8795', service.origin],
      passkeyAllowedRpIds: ['localhost', service.rpId],
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const ep = broker.slotRpc.getSlotEndpoint('slot-1');
    if (ep === null) {
      throw new Error('slot-1 missing');
    }
    const slot = await connectFakeSlot(ep.host, ep.port, 'slot-1', slotSecret);

    cleanups.push(async () => {
      await slot.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    const client = new OwnerSocketClient({ socketPath });

    // 1. Bootstrap with passphrase, then enroll ES256 passkey with PoP
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'bootstrap-pp',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    const passkey = createEs256PasskeyFixture('localhost', 'http://localhost:8795');
    const popCh = await client.createPasskeyPopChallenge({
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      coseAlgorithm: passkey.coseAlgorithm,
      rpId: passkey.rpId,
    });
    const popSig = passkey.signAssertion(popCh.popChallenge, 1);

    const enrollCh = await client.createStepUpChallenge({
      operation: 'stepup:enroll',
      params: {
        factorType: 'passkey',
        label: 'yubikey-cli',
        deactivateExisting: true,
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiSha256: passkey.publicKeySpkiSha256,
        transports: ['usb'],
      },
    });
    const enrolled = await client.enrollStepUpFactor({
      factor: {
        factorType: 'passkey',
        label: 'yubikey-cli',
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiBase64: passkey.publicKeySpkiBase64,
        transports: ['usb'],
        popAssertion: {
          popChallengeId: popCh.popChallengeId,
          ...popSig,
        },
      },
      deactivateExisting: true,
      stepUp: { challengeId: enrollCh.challengeId, passphrase: PASSPHRASE },
    });
    expect(enrolled.factor.factorType).toBe('passkey');

    // Keep the legacy passkey first so the broker default would select the wrong RP.
    const servicePop = await client.createPasskeyPopChallenge({
      publicKeySpkiBase64: service.publicKeySpkiBase64,
      coseAlgorithm: service.coseAlgorithm,
      rpId: service.rpId,
    });
    const serviceFactor = {
      factorType: 'passkey' as const,
      label: 'service',
      credentialId: service.credentialId,
      rpId: service.rpId,
      coseAlgorithm: service.coseAlgorithm,
    };
    const authorize = await client.createStepUpChallenge({
      operation: 'stepup:enroll',
      params: {
        ...serviceFactor,
        publicKeySpkiSha256: service.publicKeySpkiSha256,
        deactivateExisting: false,
      },
    });
    if (authorize.webAuthnChallenge === undefined) throw new Error('Missing enrollment challenge');
    await client.assertStepUpChallenge(
      authorize.challengeId,
      passkey.signAssertion(authorize.webAuthnChallenge, 2),
    );
    const serviceEnrolled = await client.enrollStepUpFactor({
      factor: {
        ...serviceFactor,
        publicKeySpkiBase64: service.publicKeySpkiBase64,
        popAssertion: {
          popChallengeId: servicePop.popChallengeId,
          ...service.signAssertion(servicePop.popChallenge, 1),
        },
      },
      deactivateExisting: false,
      stepUp: { challengeId: authorize.challengeId },
    });

    // Add account + ungated blacklist entry
    const acctRes = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550005555@s.whatsapp.net',
      '--lid-jid',
      '555500001@lid',
      '--json',
    ]);
    expect(acctRes.result.exitCode).toBe(0);

    const blkRes = await execCli(socketPath, [
      'blacklist',
      'add',
      '--account',
      'work',
      '--jid',
      '15558889999@s.whatsapp.net',
      '--scope',
      'read',
      '--json',
    ]);
    expect(blkRes.result.exitCode).toBe(0);
    const blkId = (blkRes.json as { blacklist: { id: string } }).blacklist.id;

    for (const [base, flags, expectedId] of [
      [serviceBase, [], serviceEnrolled.factor.id],
      [serviceBase, ['--factor-id', enrolled.factor.id], enrolled.factor.id],
      ['https://other.example.test/wa', [], enrolled.factor.id],
      ['http://approve.example.test/wa', [], enrolled.factor.id],
    ] as const) {
      const raw = await execCli(socketPath, [
        'stepup',
        'challenge',
        '--op',
        'blacklist:remove',
        '--params-json',
        JSON.stringify({ blacklistId: blkId }),
        '--approval-url-base',
        base,
        ...flags,
        '--json',
      ]);
      expect(raw.json).toMatchObject({ factorId: expectedId });
    }

    // 2. Two-phase manual flow: --stepup-passkey prints challengeId, summary, approvalUrl
    const phase1 = await execCli(socketPath, [
      'blacklist',
      'remove',
      blkId,
      '--stepup-passkey',
      '--approval-url-base',
      serviceBase,
      '--json',
    ]);
    expect(phase1.result.exitCode).toBe(0);
    const phase1Json = phase1.json as {
      status: string;
      challengeId: string;
      summary: string;
      approvalUrl: string;
      challenge: { webAuthnChallenge: string };
    };
    expect(phase1Json.status).toBe('passkey_approval_required');
    expect(phase1Json.approvalUrl).toBe(`${serviceBase}/approve/${phase1Json.challengeId}`);
    expect(phase1Json.summary).toContain('blacklist:remove');

    // Browser asserts the challenge via POST /owner/stepup/challenges/:id/assert
    const assertRes = await client.assertStepUpChallenge(
      phase1Json.challengeId,
      service.signAssertion(phase1Json.challenge.webAuthnChallenge, 2),
    );
    expect(assertRes.verifiedAcr).toBe('phishing_resistant');

    // Phase 2: CLI consumes pre-verified challenge via --stepup-challenge-id
    const phase2 = await execCli(socketPath, [
      'blacklist',
      'remove',
      blkId,
      '--stepup-challenge-id',
      phase1Json.challengeId,
      '--json',
    ]);
    expect(phase2.result.exitCode).toBe(0);
    expect(
      (phase2.json as { blacklist: { revokedAt: string | null } }).blacklist.revokedAt,
    ).not.toBeNull();

    // 3. --wait-passkey polling flow: prints approval URL to stderr, polls until verifiedAt !== null, consumes atomically
    const waitStdout: string[] = [];
    const waitStderr: string[] = [];
    const waitPromise = runOwnerCli(
      [
        '--socket',
        socketPath,
        'account',
        'update',
        'work',
        '--read-mode',
        'all_except_blacklist',
        '--wait-passkey',
        '--json',
      ],
      {
        stdout: (t) => waitStdout.push(t),
        stderr: (t) => waitStderr.push(t),
        env: { WA_APPROVAL_URL_BASE: serviceBase },
        passkeyPollIntervalMs: 20,
      },
    );

    // Wait for stderr to contain the approval URL, extract challengeId, fetch challenge details, and assert it!
    const deadline = Date.now() + 4_000;
    let extractedChallengeId: string | undefined;
    while (Date.now() < deadline) {
      const stderrJoined = waitStderr.join('');
      const match =
        /Approval URL:\s+https:\/\/approve\.example\.test\/wa\/approve\/([^\s]+)/.exec(stderrJoined);
      if (match?.[1] !== undefined) {
        extractedChallengeId = decodeURIComponent(match[1]);
        break;
      }
      await new Promise((r) => setTimeout(r, 15));
    }
    if (extractedChallengeId === undefined) {
      throw new Error('Failed to extract passkey challengeId from stderr');
    }

    const details = await client.getStepUpChallenge(extractedChallengeId);
    expect(details.verifiedAt).toBeNull();
    if (details.webAuthnChallenge === undefined) {
      throw new Error('Expected webAuthnChallenge on passkey challenge details');
    }

    await client.assertStepUpChallenge(
      extractedChallengeId,
      service.signAssertion(details.webAuthnChallenge, 3),
    );

    const waitResult = await waitPromise;
    expect(waitResult.exitCode).toBe(0);
    const waitJson = JSON.parse(waitStdout.join('')) as { account: { readMode: string } };
    expect(waitJson.account.readMode).toBe('all_except_blacklist');
  });

  it('enforces CLI safety contracts: explicit stepup enroll flags (#14/#33), blacklist:purge (#5/#26), manual two-phase elevation grant --ttl (#15), and --wait-passkey client deadline (#34)', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-opus-reg-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const slotSecret = 'cli-opus-reg-slot-secret-0123456789ab';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      passkeyAllowedOrigins: ['http://localhost:8795'],
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const ep = broker.slotRpc.getSlotEndpoint('slot-1');
    if (ep === null) {
      throw new Error('slot-1 missing');
    }
    const slot = await connectFakeSlot(ep.host, ep.port, 'slot-1', slotSecret);

    cleanups.push(async () => {
      await slot.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    const client = new OwnerSocketClient({ socketPath });

    // Bootstrap with passphrase
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'bootstrap-pp',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    // #14: `stepup enroll` MUST fail with ERR_VALIDATION when neither --keep-existing nor --deactivate-existing is given!
    const enrollMissingFlag = await execCli(socketPath, [
      'stepup',
      'enroll',
      '--type',
      'totp',
      '--label',
      'missing-choice',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(enrollMissingFlag.result.exitCode).toBe(1);
    expect((enrollMissingFlag.json as { error: { code: string } }).error.code).toBe(
      'ERR_VALIDATION',
    );

    // #33: `stepup enroll` with padded label trims before hashing and succeeds cleanly!
    const enrollPaddedLabel = await execCli(socketPath, [
      'stepup',
      'enroll',
      '--type',
      'totp',
      '--label',
      '  padded-totp-label  ',
      '--keep-existing',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(enrollPaddedLabel.result.exitCode).toBe(0);
    expect((enrollPaddedLabel.json as { factor: { label: string } }).factor.label).toBe(
      'padded-totp-label',
    );

    // Add account, alias, and L4 token for blacklist:purge + elevation grant tests
    const acctRes = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550006666@s.whatsapp.net',
      '--lid-jid',
      '666600001@lid',
      '--json',
    ]);
    expect(acctRes.result.exitCode).toBe(0);

    const aliasRes = await execCli(socketPath, [
      'alias',
      'add',
      '--account',
      'work',
      '--alias',
      'target1',
      '--jid',
      '15556661111@s.whatsapp.net',
      '--type',
      'dm',
      '--name',
      'Target One',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(aliasRes.result.exitCode).toBe(0);
    const aliasId = (aliasRes.json as { alias: { id: string } }).alias.id;

    const tokRes = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'elev-l4',
      '--account',
      'work',
      '--scope',
      'send:text',
      '--tier',
      'L4',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(tokRes.result.exitCode).toBe(0);
    const l4TokenId = (tokRes.json as { record: { id: string } }).record.id;

    const polRes = await execCli(socketPath, [
      'policy',
      'set',
      '--account',
      'work',
      '--profiles',
      'mandate-scoped',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(polRes.result.exitCode).toBe(0);

    // #26: `blacklist add --purge --token <id>` rejected with ERR_VALIDATION!
    const badPurgeTok = await execCli(socketPath, [
      'blacklist',
      'add',
      '--account',
      'work',
      '--alias',
      aliasId,
      '--token',
      l4TokenId,
      '--scope',
      'read',
      '--purge',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(badPurgeTok.result.exitCode).toBe(1);
    expect((badPurgeTok.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // #5: `blacklist add --purge` uses dedicated 'blacklist:purge' op and succeeds!
    const okPurge = await execCli(socketPath, [
      'blacklist',
      'add',
      '--account',
      'work',
      '--jid',
      '15556669999@s.whatsapp.net',
      '--scope',
      'read',
      '--purge',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(okPurge.result.exitCode).toBe(0);

    // Enroll passkey to test #14 passkey-deactivation guard, #15 two-phase elevation grant --ttl 5m, and #34 wait deadline
    const passkey = createEs256PasskeyFixture('localhost', 'http://localhost:8795');
    const popCh = await client.createPasskeyPopChallenge({
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      coseAlgorithm: passkey.coseAlgorithm,
      rpId: passkey.rpId,
    });
    const popSig = passkey.signAssertion(popCh.popChallenge, 1);
    const enrollCh = await client.createStepUpChallenge({
      operation: 'stepup:enroll',
      params: {
        factorType: 'passkey',
        label: 'yubikey-reg',
        deactivateExisting: false,
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiSha256: passkey.publicKeySpkiSha256,
        transports: ['usb'],
      },
    });
    await client.enrollStepUpFactor({
      factor: {
        factorType: 'passkey',
        label: 'yubikey-reg',
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiBase64: passkey.publicKeySpkiBase64,
        transports: ['usb'],
        popAssertion: {
          popChallengeId: popCh.popChallengeId,
          ...popSig,
        },
      },
      deactivateExisting: false,
      stepUp: { challengeId: enrollCh.challengeId, passphrase: PASSPHRASE },
    });

    // #14: With active passkey, `--deactivate-existing` without `--confirm-deactivate-passkey` MUST fail!
    const deactivatePkRefused = await execCli(socketPath, [
      'stepup',
      'enroll',
      '--type',
      'totp',
      '--label',
      'would-downgrade',
      '--deactivate-existing',
      '--stepup-passkey',
      '--json',
    ]);
    expect(deactivatePkRefused.result.exitCode).toBe(1);
    expect((deactivatePkRefused.json as { error: { code: string } }).error.code).toBe(
      'ERR_VALIDATION',
    );

    // #15: Manual two-phase `elevation grant --ttl 5m --stepup-passkey` prints `--expires-at` and
    // re-running phase 2 with `--ttl 5m --stepup-challenge-id <id>` reuses bound expiresAt and SUCCEEDS!
    const elevPhase1HumanOut: string[] = [];
    const elevPhase1Res = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'elevation',
        'grant',
        '--account',
        'work',
        '--token',
        l4TokenId,
        '--actions',
        'send:text',
        '--ttl',
        '5m',
        '--budget',
        '3',
        '--reason',
        'manual two-phase ttl test',
        '--aliases',
        aliasId,
        '--stepup-passkey',
      ],
      {
        stdout: (t) => elevPhase1HumanOut.push(t),
        stderr: () => undefined,
        env: {},
      },
    );
    expect(elevPhase1Res.exitCode).toBe(0);
    const phase1Text = elevPhase1HumanOut.join('');
    expect(phase1Text).toContain('Summary:');
    expect(phase1Text).toContain('Params:');
    expect(phase1Text).toContain('--expires-at ');
    // R2-4: Rerun hint prints ready-to-run command with --expires-at and WITHOUT --ttl!
    expect(phase1Text).toContain('Re-run with: wa-owner ');
    expect(phase1Text).not.toContain('--ttl');
    const phase1Data = elevPhase1Res.data as {
      challengeId: string;
      boundExpiresAt: string;
      challenge: { webAuthnChallenge: string };
    };
    expect(phase1Data.boundExpiresAt).toBeTruthy();

    // Pause briefly (> 20ms) so a naive recomputation of Date.now() + 5m would differ AND drop below 300s!
    await new Promise((r) => setTimeout(r, 30));

    await client.assertStepUpChallenge(
      phase1Data.challengeId,
      passkey.signAssertion(phase1Data.challenge.webAuthnChallenge, 2),
    );

    // R2-4: Supplying a conflicting explicit --expires-at in phase 2 MUST fail with ERR_VALIDATION!
    const conflictingExpires = await execCli(socketPath, [
      'elevation',
      'grant',
      '--account',
      'work',
      '--token',
      l4TokenId,
      '--actions',
      'send:text',
      '--expires-at',
      new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      '--budget',
      '3',
      '--reason',
      'manual two-phase ttl test',
      '--aliases',
      aliasId,
      '--stepup-challenge-id',
      phase1Data.challengeId,
      '--json',
    ]);
    expect(conflictingExpires.result.exitCode).toBe(1);
    expect((conflictingExpires.json as { error: { code: string } }).error.code).toBe(
      'ERR_VALIDATION',
    );

    // Phase 2: Re-run with `--ttl 5m --stepup-challenge-id <id>` (CLI fetches bound expiresAt automatically,
    // notes it on stderr, and SUCCEEDS!)
    const elevPhase2 = await execCli(socketPath, [
      'elevation',
      'grant',
      '--account',
      'work',
      '--token',
      l4TokenId,
      '--actions',
      'send:text',
      '--ttl',
      '5m',
      '--budget',
      '3',
      '--reason',
      'manual two-phase ttl test',
      '--aliases',
      aliasId,
      '--stepup-challenge-id',
      phase1Data.challengeId,
      '--json',
    ]);
    expect(elevPhase2.result.exitCode).toBe(0);
    expect(elevPhase2.stderr).toContain('Using bound expiresAt');
    expect((elevPhase2.json as { elevation: { expiresAt: string } }).elevation.expiresAt).toBe(
      phase1Data.boundExpiresAt,
    );

    // #34: `--wait-passkey` enforces hard client-side polling deadline (does not loop forever!)
    const timeoutStdout: string[] = [];
    const timeoutRes = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'backup',
        '--out',
        'never-approved.db',
        '--wait-passkey',
        '--json',
      ],
      {
        stdout: (t) => timeoutStdout.push(t),
        stderr: () => undefined,
        env: {},
        passkeyPollIntervalMs: 15,
        passkeyMaxWaitMs: 80,
      },
    );
    expect(timeoutRes.exitCode).toBe(1);
    const timeoutJson = JSON.parse(timeoutStdout.join('')) as { error: { code: string } };
    expect(timeoutJson.error.code).toBe('ERR_STEP_UP_INVALID');
  });

  it('R3-8 & R3-3/R3-4: strips secret-bearing flags from CLI rerun hint and enrolls TOTP (client-generated secret) & passphrase (scrypt commitment) via CLI', async () => {
    // 1. R3-8: buildElevationGrantRerunCommand strips --bridge-secret, --passphrase, --stepup-passphrase, --stepup-code, --secret (both space and = forms)
    const rerunSeparate = buildElevationGrantRerunCommand(
      [
        '--bridge-url',
        'http://127.0.0.1:8790',
        '--bridge-secret',
        'SUPER_SECRET_BRIDGE_TOKEN',
        'elevation',
        'grant',
        '--account',
        'work',
        '--token',
        'tok_1',
        '--actions',
        'send:text',
        '--ttl',
        '5m',
        '--passphrase',
        'SECRET_PW_1',
        '--stepup-passphrase',
        'SECRET_STEPUP_PW',
        '--stepup-code',
        '654321',
        '--secret',
        'SECRET_TOTP_BASE32',
        '--stepup-passkey',
      ],
      'chg_abc123',
      '2026-12-10T12:00:00.000Z',
    );
    for (const secret of [
      '--bridge-secret',
      'SUPER_SECRET_BRIDGE_TOKEN',
      '--passphrase',
      'SECRET_PW_1',
      '--stepup-passphrase',
      'SECRET_STEPUP_PW',
      '--stepup-code',
      '654321',
      '--secret',
      'SECRET_TOTP_BASE32',
      '--ttl',
      '--stepup-passkey',
    ]) {
      expect(rerunSeparate).not.toContain(secret);
    }
    expect(rerunSeparate).toContain('--bridge-url http://127.0.0.1:8790');
    expect(rerunSeparate).toContain('--expires-at 2026-12-10T12:00:00.000Z');
    expect(rerunSeparate).toContain('--stepup-challenge-id chg_abc123');

    const rerunEquals = buildElevationGrantRerunCommand(
      [
        '--bridge-secret=EQ_BRIDGE_SECRET',
        '--passphrase=EQ_PW',
        '--stepup-passphrase=EQ_STEPUP_PW',
        '--stepup-code=999999',
        '--secret=EQ_TOTP_SECRET',
        'elevation',
        'grant',
        '--ttl=5m',
        '--account',
        'work',
      ],
      'chg_eq1',
      '2026-12-10T13:00:00.000Z',
    );
    for (const secret of [
      'bridge-secret',
      'EQ_BRIDGE_SECRET',
      'passphrase',
      'EQ_PW',
      'stepup-passphrase',
      'EQ_STEPUP_PW',
      'stepup-code',
      '999999',
      '--secret',
      'EQ_TOTP_SECRET',
      '--ttl',
    ]) {
      expect(rerunEquals).not.toContain(secret);
    }

    // 2. CLI `stepup enroll --type totp` (auto-generates 160-bit Base32 secret locally) and `--type passphrase` (scrypt commitment)
    const dir = mkdtempSync(path.join(tmpdir(), 'wa-cli-r3-'));
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');
    const backupsDir = path.join(dir, 'backups');
    const socketPath = path.join(dir, 'owner.sock');
    const bootstrapSecretFilePath = path.join(dir, 'bootstrap-secret');

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath,
      agentHttpPort: 0,
      slots: [],
      mountGuard: { allowUnsafeMount: true },
      runStartupRecovery: false,
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      logLevel: 'silent',
    });
    await broker.start();
    cleanups.push(async () => {
      await broker.stop();
      rmSync(dir, { recursive: true, force: true });
    });

    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFilePath,
      '--type',
      'passphrase',
      '--label',
      'init-pp',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    // TOTP enroll without --secret generates 160-bit Base32 secret locally and prints provisioning once!
    const totpHumanOut: string[] = [];
    const totpRun = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'cli-totp-local',
        '--keep-existing',
        '--stepup-passphrase',
        PASSPHRASE,
      ],
      {
        stdout: (t) => totpHumanOut.push(t),
        stderr: () => undefined,
        env: {},
      },
    );
    expect(totpRun.exitCode).toBe(0);
    const totpData = totpRun.data as {
      factor: { id: string; factorType: string };
      totpProvisioning: { secretBase32: string; otpauthUri: string };
    };
    expect(totpData.factor.factorType).toBe('totp');
    expect(totpData.totpProvisioning.secretBase32).toMatch(/^[A-Z2-7]{32}$/);
    expect(totpHumanOut.join('')).toContain(totpData.totpProvisioning.secretBase32);
    expect(totpHumanOut.join('')).toContain(totpData.totpProvisioning.otpauthUri);

    // Passphrase enroll computes scrypt commitment locally and succeeds!
    const ppRun = await execCli(socketPath, [
      'stepup',
      'enroll',
      '--type',
      'passphrase',
      '--label',
      'cli-pp-scrypt',
      '--passphrase',
      'new-strong-cli-passphrase-2026',
      '--keep-existing',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(ppRun.result.exitCode).toBe(0);
    expect((ppRun.json as { factor: { factorType: string } }).factor.factorType).toBe('passphrase');
  });

  it('R4-B: stores two-phase TOTP seed in 0600 state file off argv, auto-loads & deletes on run 2, prints otpauth URI once, refuses locally when missing, and supports --secret-file', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wa-cli-r4b-'));
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');
    const backupsDir = path.join(dir, 'backups');
    const socketPath = path.join(dir, 'owner.sock');
    const bootstrapSecretFilePath = path.join(dir, 'bootstrap-secret');
    const stateDir = path.join(dir, 'owner-state');
    const emptyStateDir = path.join(dir, 'empty-state');

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath,
      agentHttpPort: 0,
      passkeyAllowedOrigins: ['http://localhost:8795'],
      slots: [],
      mountGuard: { allowUnsafeMount: true },
      runStartupRecovery: false,
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      logLevel: 'silent',
    });
    await broker.start();
    cleanups.push(async () => {
      await broker.stop();
      rmSync(dir, { recursive: true, force: true });
    });

    const client = new OwnerSocketClient({ socketPath });

    // Bootstrap passphrase and enroll passkey so two-phase passkey flow is active
    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFilePath,
      '--type',
      'passphrase',
      '--label',
      'r4b-init-pp',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    const passkey = createEs256PasskeyFixture('localhost', 'http://localhost:8795');
    const popCh = await client.createPasskeyPopChallenge({
      publicKeySpkiBase64: passkey.publicKeySpkiBase64,
      coseAlgorithm: passkey.coseAlgorithm,
      rpId: passkey.rpId,
    });
    const pkEnrollCh = await client.createStepUpChallenge({
      operation: 'stepup:enroll',
      params: {
        factorType: 'passkey',
        label: 'r4b-passkey',
        deactivateExisting: false,
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiSha256: passkey.publicKeySpkiSha256,
      },
    });
    await client.enrollStepUpFactor({
      factor: {
        factorType: 'passkey',
        label: 'r4b-passkey',
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        coseAlgorithm: passkey.coseAlgorithm,
        publicKeySpkiBase64: passkey.publicKeySpkiBase64,
        popAssertion: {
          popChallengeId: popCh.popChallengeId,
          ...passkey.signAssertion(popCh.popChallenge, 1),
        },
      },
      deactivateExisting: false,
      stepUp: { challengeId: pkEnrollCh.challengeId, passphrase: PASSPHRASE },
    });

    // 1. Two-phase Run 1 (`--stepup-passkey` without `--wait-passkey`):
    //    Persists pending seed to 0600 file in WA_OWNER_STATE_DIR, NEVER prints raw seed or `--secret` hint!
    const run1Stdout: string[] = [];
    const run1Stderr: string[] = [];
    const run1 = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'r4b-two-phase-totp',
        '--keep-existing',
        '--stepup-passkey',
      ],
      {
        stdout: (t) => run1Stdout.push(t),
        stderr: (t) => run1Stderr.push(t),
        env: { WA_OWNER_STATE_DIR: stateDir },
      },
    );
    expect(run1.exitCode).toBe(0);
    const run1Data = run1.data as {
      status: string;
      challengeId: string;
      challenge: { webAuthnChallenge: string };
    };
    expect(run1Data.status).toBe('passkey_approval_required');
    const pendingFile = path.join(stateDir, `pending-totp-${run1Data.challengeId}.secret`);
    expect(existsSync(pendingFile)).toBe(true);
    expect(statSync(pendingFile).mode & 0o777).toBe(0o600);
    const storedSeed = readFileSync(pendingFile, 'utf8').trim();
    expect(storedSeed).toMatch(/^[A-Z2-7]{32}$/);

    const run1OutText = run1Stdout.join('');
    const run1ErrText = run1Stderr.join('');
    expect(run1OutText).not.toContain('--secret');
    expect(run1OutText).not.toContain(storedSeed);
    expect(run1ErrText).not.toContain('--secret');
    expect(run1ErrText).not.toContain(storedSeed);
    expect(run1OutText).toContain(`--stepup-challenge-id ${run1Data.challengeId}`);

    // Approve the passkey challenge in the broker (simulating browser approval)
    const chDetails = await client.getStepUpChallenge(run1Data.challengeId);
    await client.assertStepUpChallenge(
      run1Data.challengeId,
      passkey.signAssertion(chDetails.webAuthnChallenge ?? '', 2),
    );

    // 2. Run 2 when pending seed is missing MUST fail closed locally with ERR_VALIDATION BEFORE contacting broker!
    const missingStdout: string[] = [];
    const missingRun = await runOwnerCli(
      [
        '--socket',
        path.join(dir, 'nonexistent-broker.sock'),
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'r4b-two-phase-totp',
        '--keep-existing',
        '--stepup-challenge-id',
        run1Data.challengeId,
        '--json',
      ],
      {
        stdout: (t) => missingStdout.push(t),
        stderr: () => undefined,
        env: { WA_OWNER_STATE_DIR: emptyStateDir },
      },
    );
    expect(missingRun.exitCode).toBe(1);
    const missingJson = JSON.parse(missingStdout.join('')) as {
      error: { code: string; message: string };
    };
    expect(missingJson.error.code).toBe('ERR_VALIDATION');
    expect(missingJson.error.message).toContain('--secret-file');
    // Broker challenge MUST remain completely untouched (verified, unconsumed, not invalidated)!
    const untouchedChallenge = await client.getStepUpChallenge(run1Data.challengeId);
    expect(untouchedChallenge.verifiedAt).not.toBeNull();
    expect(untouchedChallenge.consumedAt).toBeNull();
    expect(untouchedChallenge.invalidatedAt).toBeNull();

    // 3. Run 2 with WA_OWNER_STATE_DIR (NO --secret on argv!) auto-loads seed, succeeds, deletes pending file,
    //    and prints the provisioning otpauth:// URI (and raw seed) ONCE!
    const run2Stdout: string[] = [];
    const run2Stderr: string[] = [];
    const run2 = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'r4b-two-phase-totp',
        '--keep-existing',
        '--stepup-challenge-id',
        run1Data.challengeId,
      ],
      {
        stdout: (t) => run2Stdout.push(t),
        stderr: (t) => run2Stderr.push(t),
        env: { WA_OWNER_STATE_DIR: stateDir },
      },
    );
    expect(run2.exitCode).toBe(0);
    expect(existsSync(pendingFile)).toBe(false);
    const run2Data = run2.data as {
      factor: { id: string; factorType: string; label: string };
      totpProvisioning: { secretBase32: string; otpauthUri: string };
    };
    expect(run2Data.factor.factorType).toBe('totp');
    expect(run2Data.totpProvisioning.secretBase32).toBe(storedSeed);

    const run2OutText = run2Stdout.join('');
    expect(run2OutText).toContain(run2Data.totpProvisioning.otpauthUri);
    // Raw seed appears EXACTLY once (solely inside the otpauth:// URI) and never on stderr!
    expect(run2OutText.split(storedSeed).length - 1).toBe(1);
    expect(run2Stderr.join('')).not.toContain(storedSeed);

    // 4. Explicit --secret-file enforces 0600 permissions and works cleanly in two-phase flow without deleting caller's file!
    const badPermSecretFile = path.join(dir, 'totp-bad-perm.secret');
    writeFileSync(badPermSecretFile, 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n', { mode: 0o644 });
    const badPermOut: string[] = [];
    const badPermRun = await runOwnerCli(
      [
        '--socket',
        path.join(dir, 'nonexistent-broker.sock'),
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'r4b-secret-file',
        '--keep-existing',
        '--secret-file',
        badPermSecretFile,
        '--json',
      ],
      {
        stdout: (t) => badPermOut.push(t),
        stderr: () => undefined,
        env: { WA_OWNER_STATE_DIR: stateDir },
      },
    );
    expect(badPermRun.exitCode).toBe(1);
    expect((JSON.parse(badPermOut.join('')) as { error: { code: string } }).error.code).toBe(
      'ERR_VALIDATION',
    );

    const userSecretFile = path.join(dir, 'totp-user.secret');
    const userSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    writeFileSync(userSecretFile, `${userSecret}\n`, { mode: 0o600 });

    const sfRun1 = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'r4b-secret-file',
        '--keep-existing',
        '--secret-file',
        userSecretFile,
        '--stepup-passkey',
        '--json',
      ],
      {
        stdout: () => undefined,
        stderr: () => undefined,
        env: { WA_OWNER_STATE_DIR: stateDir },
      },
    );
    expect(sfRun1.exitCode).toBe(0);
    const sfChId = (sfRun1.data as { challengeId: string }).challengeId;
    const sfDetails = await client.getStepUpChallenge(sfChId);
    await client.assertStepUpChallenge(
      sfChId,
      passkey.signAssertion(sfDetails.webAuthnChallenge ?? '', 3),
    );

    const sfRun2 = await runOwnerCli(
      [
        '--socket',
        socketPath,
        'stepup',
        'enroll',
        '--type',
        'totp',
        '--label',
        'r4b-secret-file',
        '--keep-existing',
        '--secret-file',
        userSecretFile,
        '--stepup-challenge-id',
        sfChId,
        '--json',
      ],
      {
        stdout: () => undefined,
        stderr: () => undefined,
        env: { WA_OWNER_STATE_DIR: stateDir },
      },
    );
    expect(sfRun2.exitCode).toBe(0);
    expect(existsSync(userSecretFile)).toBe(true);
    expect(
      (sfRun2.data as { totpProvisioning: { secretBase32: string } }).totpProvisioning.secretBase32,
    ).toBe(userSecret);
  });

  it('rejects invalid write-axis and ceiling values locally with ERR_VALIDATION before any broker request', async () => {
    const dummySocket = '/tmp/wa-cli-never-connected.sock';

    const helpRun = await execCli(dummySocket, ['--help']);
    expect(helpRun.result.exitCode).toBe(0);
    for (const token of [
      '--write-scope',
      '--open-approval',
      '--media-approval',
      '--send-quota',
      '--clear-send-quota',
      '--confirm-open',
      '--write-ceiling',
      'account preset',
      'token issue|tier|ceiling',
    ]) {
      expect(helpRun.stdout, `help should document ${token}`).toContain(token);
    }

    const invalidCases: readonly { readonly desc: string; readonly args: readonly string[] }[] = [
      {
        desc: 'invalid --write-scope value',
        args: ['account', 'update', 'bot', '--write-scope', 'any_number', '--json'],
      },
      {
        desc: 'invalid --open-approval value',
        args: ['account', 'update', 'bot', '--open-approval', 'sometimes', '--json'],
      },
      {
        desc: 'invalid --media-approval value',
        args: ['account', 'update', 'bot', '--media-approval', 'elevation', '--json'],
      },
      {
        desc: 'send-quota with unknown key',
        args: ['account', 'update', 'bot', '--send-quota', '{"bogus":1}', '--json'],
      },
      {
        desc: 'send-quota with zero limit',
        args: ['account', 'update', 'bot', '--send-quota', '{"perHour":0}', '--json'],
      },
      {
        desc: 'send-quota with non-JSON value',
        args: ['account', 'update', 'bot', '--send-quota', 'not-json', '--json'],
      },
      {
        desc: '--send-quota combined with --clear-send-quota',
        args: [
          'account',
          'update',
          'bot',
          '--send-quota',
          '{"perHour":30}',
          '--clear-send-quota',
          '--json',
        ],
      },
      {
        desc: 'open preset without --confirm-open',
        args: ['account', 'preset', 'bot', 'open', '--json'],
      },
      {
        desc: 'open-supervised preset without --confirm-open',
        args: ['account', 'preset', 'bot', 'open-supervised', '--json'],
      },
      {
        desc: 'unknown preset name',
        args: ['account', 'preset', 'bot', 'everything', '--json'],
      },
      {
        desc: 'invalid --write-ceiling on token issue',
        args: [
          'token',
          'issue',
          '--name',
          't1',
          '--account',
          'bot',
          '--scope',
          'read',
          '--write-ceiling',
          'any_number',
          '--json',
        ],
      },
      {
        desc: 'invalid --write-ceiling on token ceiling',
        args: ['token', 'ceiling', 'tok_a', '--write-ceiling', 'any_number', '--json'],
      },
    ];

    for (const tc of invalidCases) {
      const res = await execCli(dummySocket, tc.args);
      expect(res.result.exitCode, tc.desc).toBe(1);
      expect((res.json as { error: { code: string } }).error.code, tc.desc).toBe('ERR_VALIDATION');
    }
  });

  it('supports account write axes, presets, profile warning, and token write ceilings end-to-end', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-cli-axes-'));
    const dbPath = path.join(rootDir, 'broker.db');
    const blobsDir = path.join(rootDir, 'blobs');
    const backupsDir = path.join(rootDir, 'backups');
    const socketPath = path.join(rootDir, 'owner.sock');
    const bootstrapSecretFile = path.join(rootDir, 'bootstrap-secret');
    const slotSecret = 'cli-axes-slot-secret-0123456789abcdef';

    const broker = new BrokerDaemon({
      dbPath,
      blobsDir,
      backupsDir,
      ownerSocketPath: socketPath,
      bootstrapSecretFilePath: bootstrapSecretFile,
      agentHttpHost: '127.0.0.1',
      agentHttpPort: 0,
      slots: [{ slotId: 'slot-1', host: '127.0.0.1', port: 0, secret: slotSecret }],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    const ep = broker.slotRpc.getSlotEndpoint('slot-1');
    if (ep === null) {
      throw new Error('slot-1 endpoint missing');
    }
    const slot = await connectFakeSlot(ep.host, ep.port, 'slot-1', slotSecret);

    cleanups.push(async () => {
      await slot.close();
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    const initRun = await execCli(socketPath, [
      'init',
      '--secret-file',
      bootstrapSecretFile,
      '--type',
      'passphrase',
      '--label',
      'axes-primary',
      '--passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(initRun.result.exitCode).toBe(0);

    const acctAdd = await execCli(socketPath, [
      'account',
      'add',
      '--id',
      'work',
      '--name',
      'Work Axes',
      '--slot',
      'slot-1',
      '--pn-jid',
      '15550009999@s.whatsapp.net',
      '--json',
    ]);
    expect(acctAdd.result.exitCode).toBe(0);

    interface AxisView {
      readonly id: string;
      readonly readMode?: string;
      readonly writeScope?: string;
      readonly openApproval?: string;
      readonly mediaApproval?: string;
      readonly sendQuota?: Record<string, number>;
    }
    const getAccount = async (id: string): Promise<AxisView> => {
      const res = await execCli(socketPath, ['account', 'list', '--json']);
      expect(res.result.exitCode).toBe(0);
      const found = (res.json as { accounts: AxisView[] }).accounts.find((a) => a.id === id);
      if (found === undefined) {
        throw new Error(`account '${id}' missing from account list`);
      }
      return found;
    };

    // Narrow defaults are shown for an account that never set the axes.
    expect(await getAccount('work')).toMatchObject({
      readMode: 'whitelist',
      writeScope: 'mandate',
      openApproval: 'required',
      mediaApproval: 'required',
      sendQuota: {},
    });

    // Update sets the write axes (step-up supplied); the profile warning fires
    // because no mandate-scoped profile is set yet.
    const setAxes = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--write-scope',
      'known_chats',
      '--open-approval',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(setAxes.result.exitCode).toBe(0);
    expect(setAxes.stderr).toContain('wa-owner policy set');
    expect(setAxes.stderr).toContain('mandate-scoped');
    expect(await getAccount('work')).toMatchObject({
      writeScope: 'known_chats',
      openApproval: 'required',
    });

    // Widening an axis without step-up is rejected and changes nothing.
    const widenDenied = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--open-approval',
      'auto',
      '--json',
    ]);
    expect(widenDenied.result.exitCode).toBe(1);
    expect((widenDenied.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );
    expect((await getAccount('work')).openApproval).toBe('required');

    // One widening field gates the whole update.
    const autoOk = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--open-approval',
      'auto',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(autoOk.result.exitCode).toBe(0);
    const mixedDenied = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--open-approval',
      'required',
      '--media-approval',
      'auto',
      '--json',
    ]);
    expect(mixedDenied.result.exitCode).toBe(1);
    expect((mixedDenied.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );
    expect(await getAccount('work')).toMatchObject({
      openApproval: 'auto',
      mediaApproval: 'required',
    });

    // Setting a quota on an account with none is narrowing (ungated); lowering
    // every axis in one update is also ungated.
    const quotaSet = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--send-quota',
      '{"perHour":100}',
      '--json',
    ]);
    expect(quotaSet.result.exitCode).toBe(0);
    const narrowAll = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--write-scope',
      'mandate',
      '--open-approval',
      'required',
      '--send-quota',
      '{"perHour":30}',
      '--json',
    ]);
    expect(narrowAll.result.exitCode).toBe(0);
    expect(await getAccount('work')).toMatchObject({
      writeScope: 'mandate',
      openApproval: 'required',
      sendQuota: { perHour: 30 },
    });

    // Clearing the quota removes a limit (widening): gated, then succeeds with step-up.
    const clearDenied = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--clear-send-quota',
      '--json',
    ]);
    expect(clearDenied.result.exitCode).toBe(1);
    expect((clearDenied.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );
    const clearOk = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--clear-send-quota',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(clearOk.result.exitCode).toBe(0);
    expect((await getAccount('work')).sendQuota).toEqual({});

    // Existing gated cases stay gated: displayName, purge-auto-aliases, unknown id.
    for (const args of [
      ['account', 'update', 'work', '--display-name', 'Renamed', '--json'],
      ['account', 'update', 'work', '--purge-auto-aliases', '--json'],
      ['account', 'update', 'ghost', '--write-scope', 'known_chats', '--json'],
    ] as const) {
      const denied = await execCli(socketPath, [...args]);
      expect(denied.result.exitCode).toBe(1);
      expect((denied.json as { error: { code: string } }).error.code).toBe(
        'ERR_STEP_UP_REQUIRED',
      );
    }

    // Open preset without --confirm-open fails and changes nothing.
    const unconfirmed = await execCli(socketPath, [
      'account',
      'preset',
      'work',
      'open',
      '--json',
    ]);
    expect(unconfirmed.result.exitCode).toBe(1);
    expect((unconfirmed.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');
    expect((await getAccount('work')).writeScope).toBe('mandate');

    // Preset prints the widening axes; a newly set quota is narrowing, not widening.
    const supervised = await execCli(socketPath, [
      'account',
      'preset',
      'work',
      'open-supervised',
      '--confirm-open',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(supervised.result.exitCode).toBe(0);
    expect(supervised.stderr).toContain('Widening axes: readMode, writeScope');
    expect(supervised.stderr).toContain('wa-owner policy set');
    expect(await getAccount('work')).toMatchObject({
      readMode: 'all_except_blacklist',
      writeScope: 'known_chats',
      openApproval: 'required',
      mediaApproval: 'required',
      sendQuota: { perMinute: 5, perHour: 30, perDay: 150, distinctRecipientsPerDay: 20 },
    });

    // The open preset widens openApproval from the open-supervised state.
    const openPreset = await execCli(socketPath, [
      'account',
      'preset',
      'work',
      'open',
      '--confirm-open',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(openPreset.result.exitCode).toBe(0);
    expect(openPreset.stderr).toContain('Widening axes: openApproval');
    expect((await getAccount('work')).openApproval).toBe('auto');

    // A narrowing preset is ungated.
    const readOnlyPreset = await execCli(socketPath, [
      'account',
      'preset',
      'work',
      'read-only',
      '--json',
    ]);
    expect(readOnlyPreset.result.exitCode).toBe(0);
    expect(await getAccount('work')).toMatchObject({
      writeScope: 'none',
      openApproval: 'required',
    });

    // Token issue: default ceiling is mandate; --write-ceiling known_chats sticks.
    const defaultTok = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'axes-default',
      '--account',
      'work',
      '--scope',
      'read,send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(defaultTok.result.exitCode).toBe(0);
    const defaultTokId = (defaultTok.json as { record: { id: string } }).record.id;

    const openTok = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'axes-open',
      '--account',
      'work',
      '--scope',
      'read,send:text',
      '--write-ceiling',
      'known_chats',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(openTok.result.exitCode).toBe(0);
    const openTokId = (openTok.json as { record: { id: string } }).record.id;

    const tokList = await execCli(socketPath, ['token', 'list', '--json']);
    expect(tokList.result.exitCode).toBe(0);
    const tokViews = (tokList.json as { tokens: { id: string; writeCeiling?: string }[] }).tokens;
    expect(tokViews.find((t) => t.id === defaultTokId)?.writeCeiling).toBe('mandate');
    expect(tokViews.find((t) => t.id === openTokId)?.writeCeiling).toBe('known_chats');

    // Raising the ceiling needs step-up; lowering it does not.
    const raiseDenied = await execCli(socketPath, [
      'token',
      'ceiling',
      defaultTokId,
      '--write-ceiling',
      'known_chats',
      '--json',
    ]);
    expect(raiseDenied.result.exitCode).toBe(1);
    expect((raiseDenied.json as { error: { code: string } }).error.code).toBe(
      'ERR_STEP_UP_REQUIRED',
    );
    const raiseOk = await execCli(socketPath, [
      'token',
      'ceiling',
      defaultTokId,
      '--write-ceiling',
      'known_chats',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(raiseOk.result.exitCode).toBe(0);
    expect(
      (raiseOk.json as { token: { writeCeiling: string } }).token.writeCeiling,
    ).toBe('known_chats');
    const lowerOk = await execCli(socketPath, [
      'token',
      'ceiling',
      defaultTokId,
      '--write-ceiling',
      'mandate',
      '--json',
    ]);
    expect(lowerOk.result.exitCode).toBe(0);
    expect((lowerOk.json as { token: { writeCeiling: string } }).token.writeCeiling).toBe(
      'mandate',
    );

    // Raising the ceiling of a send-only token is rejected with ERR_VALIDATION.
    const sendOnlyTok = await execCli(socketPath, [
      'token',
      'issue',
      '--name',
      'axes-send-only',
      '--account',
      'work',
      '--scope',
      'send:text',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(sendOnlyTok.result.exitCode).toBe(0);
    const sendOnlyTokId = (sendOnlyTok.json as { record: { id: string } }).record.id;
    const raiseSendOnly = await execCli(socketPath, [
      'token',
      'ceiling',
      sendOnlyTokId,
      '--write-ceiling',
      'known_chats',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(raiseSendOnly.result.exitCode).toBe(1);
    expect((raiseSendOnly.json as { error: { code: string } }).error.code).toBe('ERR_VALIDATION');

    // Human (non-JSON) list output also shows the axes and the ceiling.
    const humanTokens = await execCli(socketPath, ['token', 'list']);
    expect(humanTokens.result.exitCode).toBe(0);
    expect(humanTokens.stdout).toContain('writeCeiling');
    const humanAccounts = await execCli(socketPath, ['account', 'list']);
    expect(humanAccounts.result.exitCode).toBe(0);
    for (const field of ['writeScope', 'openApproval', 'mediaApproval', 'sendQuota']) {
      expect(humanAccounts.stdout).toContain(field);
    }

    // Once the mandate-scoped profile is set, the profile warning no longer fires.
    const polSet = await execCli(socketPath, [
      'policy',
      'set',
      '--account',
      'work',
      '--profiles',
      'mandate-scoped',
      '--approval-default',
      'required',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(polSet.result.exitCode).toBe(0);
    const reopenOk = await execCli(socketPath, [
      'account',
      'update',
      'work',
      '--write-scope',
      'known_chats',
      '--stepup-passphrase',
      PASSPHRASE,
      '--json',
    ]);
    expect(reopenOk.result.exitCode).toBe(0);
    expect(reopenOk.stderr).not.toContain('do not include');
    expect((await getAccount('work')).writeScope).toBe('known_chats');
  });
});

describe('owner bulk history CLI', () => {
  it('validates limits and reports a partial result without losing counts', async () => {
    const args = ['chats', 'backfill-all', '--account', 'work'];
    const result = {
      accountId: 'work', chats: 4, received: 15, timedOut: 1, skipped: 0, incomplete: 1, failed: 1,
    };
    const post = vi.spyOn(OwnerSocketClient.prototype, 'post').mockResolvedValue(result);
    try {
      for (const flags of [
        ['--count-per-chat', '501'],
        ['--count-per-chat', '0'],
        ['--count-per-chat', '1e2'],
        ['--all-available', '--count-per-chat', '5'],
      ]) {
        const invalid = await execCli('/tmp/unused.sock', [...args, ...flags, '--json']);
        expect(invalid.json).toMatchObject({ error: { code: 'ERR_VALIDATION' } });
      }
      expect(post).not.toHaveBeenCalled();
      const partial = await execCli('/tmp/unused.sock', [...args, '--json']);
      expect(partial.json).toEqual(result);
      expect(partial.result.exitCode).toBe(1);
      expect(post).toHaveBeenCalledWith('/owner/chats/backfill-all', {
        accountId: 'work', countPerChat: 200,
      });
      const all = await execCli('/tmp/unused.sock', [...args, '--all-available']);
      expect(all.stdout).toContain('History import incomplete');
      expect(post).toHaveBeenLastCalledWith('/owner/chats/backfill-all', {
        accountId: 'work', allAvailable: true,
      });
    } finally {
      post.mockRestore();
    }
  });
});

describe('wa-owner approval link notice', () => {
  const passkeyChallenge = (ownerNotified?: boolean, expiresAt = '2026-01-01T00:30:00.000Z') => ({
    challengeId: 'chl_notice_1',
    factorId: 'fac_pk',
    factorType: 'passkey' as const,
    mode: 'factor' as const,
    operation: 'backup:create',
    opHash: 'h'.repeat(64),
    expiresAt,
    summary: 'backup:create filename=x.db',
    params: { filename: 'x.db' },
    ...(ownerNotified !== undefined ? { ownerNotified } : {}),
  });
  const details = (verifiedAt: string | null) => ({
    challengeId: 'chl_notice_1',
    summary: 'backup:create filename=x.db',
    params: { filename: 'x.db' },
    expiresAt: '2026-01-01T00:30:00.000Z',
    verifiedAt,
    invalidatedAt: null,
    consumedAt: null,
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('asks the broker to notify the owner when a passkey challenge is created, and prints the result', async () => {
    const create = vi
      .spyOn(OwnerSocketClient.prototype, 'createStepUpChallenge')
      .mockResolvedValue(passkeyChallenge(true));
    vi.spyOn(OwnerSocketClient.prototype, 'getStepUpChallenge').mockResolvedValue(
      details(null) as never,
    );

    const gated = await execCli('/tmp/unused.sock', ['backup', '--out', 'x.db', '--stepup-passkey']);
    expect(create).toHaveBeenLastCalledWith(
      expect.objectContaining({ mode: 'factor', notifyOwner: true }),
    );
    expect(gated.stdout).toContain('  Sent to your WhatsApp: yes');

    create.mockResolvedValue(passkeyChallenge(false));
    const gatedJson = await execCli('/tmp/unused.sock', [
      'backup', '--out', 'x.db', '--stepup-passkey', '--json',
    ]);
    expect(gatedJson.json).toMatchObject({ ownerNotified: false });
    const gatedHuman = await execCli('/tmp/unused.sock', ['backup', '--out', 'x.db', '--stepup-passkey']);
    expect(gatedHuman.stdout).toContain(
      '  Sent to your WhatsApp: no (open the link from this terminal)',
    );

    const direct = await execCli('/tmp/unused.sock', ['stepup', 'challenge', '--op', 'backup:create']);
    expect(create).toHaveBeenLastCalledWith(
      expect.objectContaining({ mode: 'factor', notifyOwner: true }),
    );
    expect(direct.stdout).toContain('Sent to your WhatsApp: no');

    create.mockResolvedValue(passkeyChallenge(true));
    const directJson = await execCli('/tmp/unused.sock', [
      'stepup', 'challenge', '--op', 'backup:create', '--json',
    ]);
    expect(directJson.json).toMatchObject({ ownerNotified: true });
  });

  it('prints the notice line while waiting for the passkey', async () => {
    vi.spyOn(OwnerSocketClient.prototype, 'createStepUpChallenge').mockResolvedValue(
      passkeyChallenge(true),
    );
    vi.spyOn(OwnerSocketClient.prototype, 'getStepUpChallenge').mockResolvedValue(
      details('2026-01-01T00:01:00.000Z') as never,
    );
    vi.spyOn(OwnerSocketClient.prototype, 'post').mockResolvedValue({ ok: true });
    const res = await execCli('/tmp/unused.sock', ['backup', '--out', 'x.db', '--wait-passkey']);
    expect(res.result.exitCode).toBe(0);
    expect(res.stderr).toContain('  Sent to your WhatsApp: yes');
  });

  it('does not ask for a notice when a code or passphrase is given, and prints no line', async () => {
    const create = vi
      .spyOn(OwnerSocketClient.prototype, 'createStepUpChallenge')
      .mockResolvedValue({ ...passkeyChallenge(), factorType: 'totp' });
    vi.spyOn(OwnerSocketClient.prototype, 'post').mockResolvedValue({ ok: true });
    for (const flags of [['--stepup-code', '123456'], ['--stepup-passphrase', 'pw']]) {
      const res = await execCli('/tmp/unused.sock', ['backup', '--out', 'x.db', ...flags]);
      expect(res.result.exitCode).toBe(0);
      expect(res.stdout).not.toContain('Sent to your WhatsApp');
    }
    expect(create).toHaveBeenCalledTimes(2);
    for (const call of create.mock.calls) {
      expect(call[0]).not.toHaveProperty('notifyOwner');
    }
  });

  it('waits for the passkey until the challenge expiresAt when no deadline override is given', async () => {
    vi.useFakeTimers({ now: Date.parse('2026-01-01T00:00:00.000Z') });
    const verifiedAtMs = Date.parse('2026-01-01T00:20:00.000Z');
    vi.spyOn(OwnerSocketClient.prototype, 'getStepUpChallenge').mockImplementation(() =>
      Promise.resolve(
        details(Date.now() >= verifiedAtMs ? new Date(verifiedAtMs).toISOString() : null) as never,
      ),
    );
    vi.spyOn(OwnerSocketClient.prototype, 'post').mockResolvedValue({ ok: true });

    const outChunks: string[] = [];
    const run = runOwnerCli(
      ['--socket', '/tmp/unused.sock', 'backup', '--out', 'x.db', '--stepup-challenge-id', 'chl_notice_1', '--wait-passkey', '--json'],
      {
        stdout: (t) => outChunks.push(t),
        stderr: () => undefined,
        env: {},
        passkeyPollIntervalMs: 30_000,
      },
    );
    await vi.advanceTimersByTimeAsync(21 * 60 * 1000);
    const result = await run;
    expect(result.exitCode).toBe(0);
  });
});
