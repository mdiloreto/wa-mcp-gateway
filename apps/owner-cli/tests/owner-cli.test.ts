import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
} from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import { runOwnerCli, type OwnerCliResult } from '../src/index.js';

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
          }, 15);
        } else if (cmd.command === 'linkPairingCode') {
          sendOk({ pairingCode: 'CLIE-2E99' });
        } else if (cmd.command === 'wipeAuth') {
          wiped += 1;
          sendOk({ wiped: true });
        } else if (cmd.command === 'sendText') {
          sendOk({ outcome: 'written' });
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
});
