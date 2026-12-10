import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Crash recovery under real SIGKILL (kill -9) child process termination', () => {
  it('preserves WAL synchronous=FULL committed outbox claims across SIGKILL and recovers unseen vs seen/dispatched rows cleanly', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-sigkill-'));
    tempDirs.push(dir);

    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    const thisDir = path.dirname(fileURLToPath(import.meta.url));
    const distIndexUrl = pathToFileURL(path.resolve(thisDir, '../dist/index.js')).href;

    const childScript = `
      import { openDurableStore } from ${JSON.stringify(distIndexUrl)};

      const store = openDurableStore({
        dbPath: ${JSON.stringify(dbPath)},
        blobsDir: ${JSON.stringify(blobsDir)},
      });

      store.accounts.create({ id: 'acc_crash', displayName: 'CrashTest', slotId: 'slot-1' });
      const mandate = store.mandates.create({
        id: 'mnd_crash',
        accountId: 'acc_crash',
        tokenIds: ['tok_crash'],
        aliasIds: ['als_crash'],
        actions: ['send:text'],
        budgetTotal: 3,
        expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
        approvalMode: 'auto',
      });

      const unseen = store.outbox.claim(
        store.outbox.create({
          id: 'obx_unseen',
          accountId: 'acc_crash',
          aliasId: 'als_crash',
          tokenId: 'tok_crash',
          mandateId: mandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'crash-1',
          payload: { action: 'send:text', text: 'unseen before kill -9' },
        }).id,
      );

      const seen = store.outbox.claim(
        store.outbox.create({
          id: 'obx_seen',
          accountId: 'acc_crash',
          aliasId: 'als_crash',
          tokenId: 'tok_crash',
          mandateId: mandate.id,
          action: 'send:text',
          initialStatus: 'queued',
          idempotencyKey: 'crash-2',
          payload: { action: 'send:text', text: 'seen before kill -9' },
        }).id,
      );

      const dispatched = store.outbox.recordDispatchOutcome(
        store.outbox.claim(
          store.outbox.create({
            id: 'obx_dispatched',
            accountId: 'acc_crash',
            aliasId: 'als_crash',
            tokenId: 'tok_crash',
            mandateId: mandate.id,
            action: 'send:text',
            initialStatus: 'queued',
            idempotencyKey: 'crash-3',
            payload: { action: 'send:text', text: 'dispatched before kill -9' },
          }).id,
        ).id,
        { outcome: 'written' },
      );

      // Signal committed message IDs and deliberately do NOT close SQLite before parent sends SIGKILL!
      process.stdout.write(JSON.stringify({
        ready: true,
        unseenMsgId: unseen.messageId,
        seenMsgId: seen.messageId,
        dispatchedMsgId: dispatched.messageId,
      }) + '\\n');

      setInterval(() => {}, 1000);
    `;

    const child = spawn(process.execPath, ['--input-type=module', '-e', childScript], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stderrText = '';
    child.stderr.on('data', (chunk: Buffer) => {
      stderrText += chunk.toString('utf8');
    });

    const readyPayload = await new Promise<{
      ready: boolean;
      unseenMsgId: string;
      seenMsgId: string;
      dispatchedMsgId: string;
    }>((resolve, reject) => {
      let stdoutBuf = '';
      const onData = (chunk: Buffer): void => {
        stdoutBuf += chunk.toString('utf8');
        const nl = stdoutBuf.indexOf('\n');
        if (nl !== -1) {
          child.stdout.off('data', onData);
          resolve(
            JSON.parse(stdoutBuf.slice(0, nl)) as {
              ready: boolean;
              unseenMsgId: string;
              seenMsgId: string;
              dispatchedMsgId: string;
            },
          );
        }
      };
      child.stdout.on('data', onData);
      child.once('exit', (code, signal) => {
        reject(
          new Error(
            `Child exited before ready (code=${String(code)}, signal=${String(signal)}): ${stderrText}`,
          ),
        );
      });
    });

    expect(readyPayload.ready).toBe(true);
    expect(readyPayload.unseenMsgId).toMatch(/^3EB0[0-9A-F]{32}$/);

    // Hard kill with SIGKILL (kill -9) without graceful SQLite close/checkpoint.
    const exitSignal = await new Promise<NodeJS.Signals | null>((resolve) => {
      child.once('exit', (_code, signal) => {
        resolve(signal);
      });
      child.kill('SIGKILL');
    });
    expect(exitSignal).toBe('SIGKILL');

    // Reopen durable store after SIGKILL and verify WAL recovery + in-flight recovery.
    const recovered = openDurableStore({ dbPath, blobsDir });
    try {
      expect(recovered.mandates.getById('mnd_crash')?.budgetRemaining).toBe(0);
      expect(recovered.outbox.getById('obx_unseen')?.messageId).toBe(readyPayload.unseenMsgId);
      expect(recovered.outbox.getById('obx_seen')?.messageId).toBe(readyPayload.seenMsgId);
      expect(recovered.outbox.getById('obx_dispatched')?.messageId).toBe(
        readyPayload.dispatchedMsgId,
      );

      const tombstoned: string[] = [];
      const report = await recovered.outbox.recoverInFlight({
        queryOutboxSeen: (_accountId, outboxId) =>
          Promise.resolve({
            seen: outboxId !== 'obx_unseen',
            tombstoned: false,
          }),
        tombstoneOutbox: (_accountId, outboxId) => {
          tombstoned.push(outboxId);
          return Promise.resolve({ tombstoned: true });
        },
      });

      expect(tombstoned).toEqual(['obx_unseen']);
      expect(report.tombstonedToFailedPrewrite).toEqual(['obx_unseen']);
      expect([...report.transitionedToUncertain].sort()).toEqual(['obx_dispatched', 'obx_seen']);

      expect(recovered.outbox.getById('obx_unseen')?.status).toBe('failed_prewrite');
      expect(recovered.outbox.getById('obx_seen')?.status).toBe('uncertain');
      expect(recovered.outbox.getById('obx_dispatched')?.status).toBe('uncertain');
      expect(recovered.mandates.getById('mnd_crash')?.budgetRemaining).toBe(1);

      // Reconcile late server_ack on obx_seen cleanly.
      const ack = recovered.outbox.reconcileReceipt({
        accountId: 'acc_crash',
        messageId: readyPayload.seenMsgId,
        status: 'server_ack',
      });
      expect(ack.updated).toBe(true);
      expect(recovered.outbox.getById('obx_seen')?.status).toBe('server_ack');
    } finally {
      recovered.close();
    }
  });
});
