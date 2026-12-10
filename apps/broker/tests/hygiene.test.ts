import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { AGENT_API_V1_PATHS, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import { BrokerDaemon, createBrokerLogger } from '../src/index.js';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixNdjsonStream,
  ownerUnixRequest,
  type TestBrokerHarness,
} from './helpers.js';

describe('Operational hygiene: media quotas, TTL+refcount GC, orphan sweep, rate limits, and log redaction', () => {
  const harnesses: TestBrokerHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  it('enforces per-token media quota (ERR_MEDIA_QUOTA_EXCEEDED) and 24h TTL + refcount GC + orphan sweep', async () => {
    const h = await createTestBroker({
      mediaQuotas: {
        maxBytesPerToken: 2_000,
        maxFilesPerToken: 2,
        maxStagesPerWindow: 10,
        defaultTtlMs: 24 * 60 * 60 * 1_000,
      },
    });
    harnesses.push(h);
    await h.initPassphrase();
    await h.connectSlot('slot-1');

    h.broker.core.ownerAddAccount({ id: 'acct-1', slotId: 'slot-1' });
    const aliasParams = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15552223333@s.whatsapp.net',
      type: 'dm' as const,
      displayName: 'Alice',
      allowlisted: true,
    };
    const alias = h.broker.core.ownerAddAlias({
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });

    const polParams = {
      accountId: 'acct-1',
      aliasId: null,
      profiles: ['mandate-scoped' as const],
      approvalDefault: 'required' as const,
      quotas: {},
    };
    h.broker.core.ownerSetPolicy({
      ...polParams,
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });

    const tokParams = {
      name: 'quota-agent',
      accountIds: ['acct-1'],
      scopes: ['media:stage' as const, 'send:media' as const],
      expiresAt: null,
    };
    const tok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    const mParams = {
      accountId: 'acct-1',
      tokenIds: [tok.record.id],
      aliasIds: [alias.id],
      actions: ['send:media' as const],
      budgetTotal: 5,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'required' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // Stage 1st PNG (~1045 bytes) -> succeeds
    const png1 = createValidPngBytes(1_000);
    const stage1Res = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.mediaStage}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tok.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        accountId: 'acct-1',
        mimeType: 'image/png',
        fileName: 'one.png',
        contentBase64: png1.toString('base64'),
      }),
    });
    expect(stage1Res.status).toBe(200);
    const stage1 = (await stage1Res.json()) as { mediaRef: string; sha256: string };

    // Stage 2nd distinct PNG (~1045 bytes) -> exceeds 2000-byte per-token quota with 429 ERR_MEDIA_QUOTA_EXCEEDED
    const png2 = createValidPngBytes(1_000, 0x42);
    const stage2Res = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.mediaStage}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tok.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        accountId: 'acct-1',
        mimeType: 'image/png',
        fileName: 'two.png',
        contentBase64: png2.toString('base64'),
      }),
    });
    expect(stage2Res.status).toBe(429);
    const stage2Err = (await stage2Res.json()) as { code: string };
    expect(stage2Err.code).toBe('ERR_MEDIA_QUOTA_EXCEEDED');

    // Reference stage1 blob in an active pending_approval outbox row (refcount > 0)
    const sendMediaRes = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.sendMedia}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tok.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        accountId: 'acct-1',
        aliasId: alias.id,
        mediaRef: stage1.mediaRef,
        idempotencyKey: 'gc-media-1',
        mandateId: mandate.id,
      }),
    });
    expect(sendMediaRes.status).toBe(200);
    const outboxId = ((await sendMediaRes.json()) as { outboxId: string }).outboxId;

    const blobPath = h.broker.store.mediaBlobs.getBlobPath(stage1.sha256);
    expect(existsSync(blobPath)).toBe(true);

    // Drop an orphan file directly into blobsDir
    const orphanPath = path.join(h.blobsDir, 'deadbeef'.repeat(8));
    writeFileSync(orphanPath, Buffer.from('orphan'));
    expect(existsSync(orphanPath)).toBe(true);

    // Run GC 25 hours in the future while outbox is still pending_approval:
    // - Referenced blob MUST NOT be deleted (refcount > 0)!
    const future25h = new Date(Date.now() + 25 * 60 * 60 * 1_000);
    const gcWhileReferenced = h.broker.core.runMediaGc(future25h);
    expect(existsSync(blobPath)).toBe(true);
    expect(gcWhileReferenced.expiredRefsPreserved).toBeGreaterThanOrEqual(1);
    expect(gcWhileReferenced.blobsRemoved).toBe(0);

    // Startup/explicit orphan sweep removes orphan files from blobsDir without touching tracked blobs!
    const sweep = h.broker.store.mediaBlobs.sweepOrphanFiles();
    expect(sweep.orphanBlobsRemoved).toBeGreaterThanOrEqual(1);
    expect(existsSync(orphanPath)).toBe(false);
    expect(existsSync(blobPath)).toBe(true);

    // Reject the outbox row -> drops refcount to 0; running GC after 24h TTL deletes blob!
    h.broker.core.ownerRejectOutbox(outboxId);
    const gcAfterRelease = h.broker.core.runMediaGc(future25h);
    expect(gcAfterRelease.blobsRemoved).toBeGreaterThanOrEqual(1);
    expect(existsSync(blobPath)).toBe(false);

    // Startup orphan sweep: orphan file pre-existing in blobsDir is swept automatically on broker startup
    const startupDir = mkdtempSync(path.join(tmpdir(), 'wa-swp-'));
    const startupBlobs = path.join(startupDir, 'blobs');
    mkdirSync(startupBlobs, { recursive: true });
    const preExistingOrphan = path.join(startupBlobs, 'cafebabe'.repeat(8));
    writeFileSync(preExistingOrphan, Buffer.from('stale-orphan'));
    const startupBroker = new BrokerDaemon({
      dbPath: path.join(startupDir, 'broker.db'),
      blobsDir: startupBlobs,
      backupsDir: path.join(startupDir, 'backups'),
      ownerSocketPath: path.join(startupDir, 'owner.sock'),
      agentHttpPort: 0,
      slots: [],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    try {
      await startupBroker.start();
      expect(existsSync(preExistingOrphan)).toBe(false);
    } finally {
      await startupBroker.stop();
      rmSync(startupDir, { recursive: true, force: true });
    }
  });

  it('enforces Agent API sliding-window rate limits with HTTP 429 ERR_RATE_LIMITED', async () => {
    const h = await createTestBroker({
      rateLimiter: { maxRequestsPerWindow: 3, windowMs: 60_000 },
    });
    harnesses.push(h);
    await h.initPassphrase();

    const tokParams = {
      name: 'rate-agent',
      accountIds: [],
      scopes: ['read' as const],
      expiresAt: null,
    };
    const tok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    for (let i = 0; i < 3; i += 1) {
      const ok = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.accountsList}`, {
        headers: { authorization: `Bearer ${tok.token}` },
      });
      expect(ok.status).toBe(200);
    }

    const limited = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.accountsList}`, {
      headers: { authorization: `Bearer ${tok.token}` },
    });
    expect(limited.status).toBe(429);
    const body = (await limited.json()) as { code: string; retryable: boolean };
    expect(body.code).toBe('ERR_RATE_LIMITED');
    expect(body.retryable).toBe(true);
  });

  it('never leaks bearer tokens, QR strings, pairing codes, step-up codes, passphrases, or message bodies in structured logs', async () => {
    // 1. Direct logger redaction unit assertions
    const directLines: string[] = [];
    const directDest = new Writable({
      write(chunk: Buffer | string, _enc, cb) {
        directLines.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
        cb();
      },
    });
    const logger = createBrokerLogger({ level: 'debug', destination: directDest });

    const fakeBearer = 'wag_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456';
    const fakeQr = '2@SENSITIVE-QR-STRING-987654321';
    const fakeOobCode = 'ABCD-EFGH';
    const fakeBody = 'PRIVATE_MESSAGE_BODY_SENTINEL';
    const fakePass = 'SUPER_SECRET_PASSPHRASE_999';

    logger.info(
      {
        qr: fakeQr,
        pairingCode: 'PAIR-7788',
        stepUpCode: fakeOobCode,
        passphrase: fakePass,
        token: fakeBearer,
        authorization: `Bearer ${fakeBearer}`,
        text: fakeBody,
        caption: 'PRIVATE_CAPTION_SENTINEL',
        nested: {
          body: fakeBody,
          qrPayload: fakeQr,
          rawToken: fakeBearer,
        },
        freeform: `Leak attempt Bearer ${fakeBearer} and ${fakeOobCode}`,
      },
      `Message carrying ${fakeBearer} and ${fakeOobCode}`,
    );

    const directOutput = directLines.join('\n');
    expect(directOutput).not.toContain(fakeBearer);
    expect(directOutput).not.toContain(fakeQr);
    expect(directOutput).not.toContain('PAIR-7788');
    expect(directOutput).not.toContain(fakeOobCode);
    expect(directOutput).not.toContain(fakeBody);
    expect(directOutput).not.toContain('PRIVATE_CAPTION_SENTINEL');
    expect(directOutput).not.toContain(fakePass);

    // 2. End-to-end broker log audit across QR linking, OOB self-chat, token auth, and message flow
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase(TEST_PASSPHRASE);

    const e2eQrSentinel = '2@E2E-QR-SENTINEL-NEVER-LOG';
    const e2eMsgSentinel = 'E2E-SECRET-BODY-NEVER-LOG';

    const slot1 = await h.connectSlot('slot-1', {
      onLinkQr: () => {
        setTimeout(() => {
          slot1.emitEvent({
            type: 'event',
            slotId: 'slot-1',
            event: 'qr',
            timestamp: new Date().toISOString(),
            payload: { qr: e2eQrSentinel },
          });
        }, 15);
      },
    });

    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: '15551112222@s.whatsapp.net',
    });

    // Stream QR
    const qrStepUp = await createStepUpCred(h.socketPath, 'account:link', {
      accountId: 'acct-1',
      mode: 'qr',
    });
    await ownerUnixNdjsonStream(h.socketPath, '/owner/accounts/acct-1/link', {
      mode: 'qr',
      stream: true,
      maxEvents: 1,
      timeoutMs: 2_000,
      stepUp: qrStepUp,
    });

    // OOB self-chat code
    await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenge', {
      operation: 'backup:create',
      params: { filename: 'log-check.db' },
      mode: 'oob_self_chat',
      accountId: 'acct-1',
    });
    const oobText = slot1.sentTexts[0]?.text ?? '';
    const oobCode = /Code:\s*([A-Z0-9]{4}-[A-Z0-9]{4})/.exec(oobText)?.[1] ?? '';
    expect(oobCode.length).toBeGreaterThan(0);

    // Issue token and call Agent API
    const tokParams = {
      name: 'log-agent',
      accountIds: ['acct-1'],
      scopes: ['read' as const, 'send:text' as const],
      expiresAt: null,
    };
    const tok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    const aliasParams = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15552223333@s.whatsapp.net',
      type: 'dm' as const,
      displayName: 'Alice',
      allowlisted: true,
    };
    h.broker.core.ownerAddAlias({
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });

    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'log-in-1',
        remoteJid: '15552223333@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: e2eMsgSentinel }),
        hasMedia: false,
      },
    });
    await new Promise((r) => setTimeout(r, 40));

    await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1`, {
      headers: { authorization: `Bearer ${tok.token}` },
    });

    const brokerLogs = h.logLines.join('\n');
    expect(brokerLogs.length).toBeGreaterThan(0);
    expect(brokerLogs).not.toContain(TEST_PASSPHRASE);
    expect(brokerLogs).not.toContain(e2eQrSentinel);
    expect(brokerLogs).not.toContain(oobCode);
    expect(brokerLogs).not.toContain(tok.token);
    expect(brokerLogs).not.toContain(e2eMsgSentinel);
  });
});
