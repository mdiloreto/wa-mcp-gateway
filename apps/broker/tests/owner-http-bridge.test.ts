import { existsSync, readFileSync, statSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import path from 'node:path';
import { AGENT_API_V1_PATHS } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  OwnerHttpBridge,
  buildBrokerOptionsFromEnv,
  createBrokerLogger,
  loadEgressHealthFromEnv,
  loadOwnerHttpBridgeConfigFromEnv,
} from '../src/index.js';
import {
  TEST_PASSPHRASE,
  createStepUpCred,
  createTestBroker,
  waitUntil,
  type TestBrokerHarness,
} from './helpers.js';

interface RawHttpResult {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly text: string;
  readonly body: unknown;
}

function rawLoopbackRequest(options: {
  readonly port: number;
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
  readonly path: string;
  readonly headers?: Record<string, string>;
  readonly body?: unknown;
}): Promise<RawHttpResult> {
  const encoded =
    options.body !== undefined ? Buffer.from(JSON.stringify(options.body), 'utf8') : undefined;
  const reqHeaders: Record<string, string | number> = {
    ...(options.headers ?? {}),
  };
  if (encoded !== undefined) {
    reqHeaders['content-type'] = 'application/json; charset=utf-8';
    reqHeaders['content-length'] = encoded.byteLength;
  }

  return new Promise<RawHttpResult>((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: options.port,
        path: options.path,
        method: options.method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let body: unknown = {};
          if (text.trim().length > 0) {
            try {
              body = JSON.parse(text);
            } catch {
              body = text;
            }
          }
          resolve({
            status: res.statusCode ?? 500,
            headers: res.headers,
            text,
            body,
          });
        });
      },
    );
    req.on('error', reject);
    if (encoded !== undefined) {
      req.write(encoded);
    }
    req.end();
  });
}

describe('Opt-in loopback-only authenticated Owner HTTP Bridge', () => {
  const harnesses: TestBrokerHarness[] = [];
  const standaloneBridges: OwnerHttpBridge[] = [];

  afterEach(async () => {
    while (standaloneBridges.length > 0) {
      const b = standaloneBridges.pop();
      if (b !== undefined) {
        await b.stop();
      }
    }
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  it('is disabled by default and fails closed on non-loopback bind host, non-loopback Origin/Host allowlists, and wag_ secrets', async () => {
    // 1. Default env disables Owner HTTP Bridge
    expect(loadOwnerHttpBridgeConfigFromEnv({})).toBeUndefined();
    expect(buildBrokerOptionsFromEnv({}).ownerHttpBridge).toBeUndefined();
    expect(
      loadOwnerHttpBridgeConfigFromEnv({ BROKER_OWNER_BRIDGE_ENABLED: 'false' }),
    ).toBeUndefined();
    expect(() =>
      loadOwnerHttpBridgeConfigFromEnv({ BROKER_OWNER_BRIDGE_ENABLED: 'maybe' }),
    ).toThrow(/Invalid boolean value/);

    const h = await createTestBroker();
    harnesses.push(h);
    expect(h.broker.ownerHttpBridge).toBeNull();

    const logger = createBrokerLogger({ level: 'silent' });
    const dummyHandler = async (): Promise<void> => Promise.resolve();

    // 2. Rejects non-loopback bind hosts fail-closed at startup
    for (const badHost of ['0.0.0.0', '::', '::1', '192.168.1.10', 'example.com']) {
      expect(
        () =>
          new OwnerHttpBridge({
            ownerHandler: dummyHandler,
            logger,
            host: badHost,
            port: 0,
          }),
      ).toThrow(/must bind strictly to 127\.0\.0\.1/);
    }

    // 3. Rejects non-loopback allowedHosts and allowedOrigins fail-closed
    expect(
      () =>
        new OwnerHttpBridge({
          ownerHandler: dummyHandler,
          logger,
          allowedHosts: ['attacker.example:8790'],
        }),
    ).toThrow(/loopback-only/);

    for (const badOrigin of [
      'https://attacker.example',
      'http://192.168.1.5:3000',
      'http://127.0.0.1:3000/path',
      'https://127.0.0.1:3000',
    ]) {
      expect(
        () =>
          new OwnerHttpBridge({
            ownerHandler: dummyHandler,
            logger,
            allowedOrigins: [badOrigin],
          }),
      ).toThrow(/loopback/);
    }

    // 4. Rejects Agent Plane wag_ token prefix or short secrets in config
    expect(
      () =>
        new OwnerHttpBridge({
          ownerHandler: dummyHandler,
          logger,
          sessionSecret: 'wag_1234567890abcdef1234567890abcdef',
        }),
    ).toThrow(/distinct from Agent Plane/);

    expect(
      () =>
        new OwnerHttpBridge({
          ownerHandler: dummyHandler,
          logger,
          pairingSecret: 'too-short',
        }),
    ).toThrow(/at least 32/);
  });

  it('rejects bad Host (403), disallowed Origin (403), missing creds (401), Agent Plane tokens (401), and enforces secret isolation & TTL rotation', async () => {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();
    await h.connectSlot('slot-1');

    h.broker.core.ownerAddAccount({
      id: 'acct_bot',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
    });

    // Issue a real Agent Plane capability token
    const tokParams = {
      name: 'agent-isolation-check',
      accountIds: ['acct_bot'],
      scopes: ['read' as const],
      expiresAt: null,
    };
    const agentTok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    let fakeNowMs = 1_700_000_000_000;
    const pairingFile = path.join(h.rootDir, 'owner-bridge-pairing-secret');

    const bridge = new OwnerHttpBridge({
      ownerHandler: (req, res) => h.broker.ownerSocket.handleHttpRequest(req, res),
      logger: h.broker.logger,
      host: '127.0.0.1',
      port: 0,
      pairingSecretFilePath: pairingFile,
      pairingSecretTtlMs: 60_000,
      sessionTtlMs: 60_000,
      now: () => fakeNowMs,
    });
    standaloneBridges.push(bridge);

    const started = await bridge.start();
    const port = started.port;

    // Pairing secret written mode 0600 on disk
    expect(existsSync(pairingFile)).toBe(true);
    expect(statSync(pairingFile).mode & 0o777).toBe(0o600);
    const pairingSecret = readFileSync(pairingFile, 'utf8').trim();
    expect(pairingSecret.startsWith('obp_')).toBe(true);

    // 1. Pair using the short-lived pairing secret -> receives rotating short-lived session secret
    const pairOk = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner-bridge/pair',
      headers: { host: `127.0.0.1:${port}` },
      body: { pairingSecret },
    });
    expect(pairOk.status).toBe(200);
    const sessionSecret = (pairOk.body as { sessionSecret: string; ttlSeconds: number }).sessionSecret;
    expect(sessionSecret.startsWith('obs_')).toBe(true);
    expect((pairOk.body as { ttlSeconds: number }).ttlSeconds).toBe(60);

    // 2. Rejects non-loopback Host header with HTTP 403 EVEN with valid session secret
    const badHostRes = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `attacker.example:${port}`,
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(badHostRes.status).toBe(403);
    expect((badHostRes.body as { code: string }).code).toBe('ERR_POLICY_DENIED');

    // 3. Rejects ANY Origin header when allowedOrigins is empty (default []) with HTTP 403
    const badOriginRes = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        origin: 'http://127.0.0.1:5173',
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(badOriginRes.status).toBe(403);
    expect((badOriginRes.body as { code: string }).code).toBe('ERR_POLICY_DENIED');

    // 4. Rejects missing credentials with HTTP 401 ERR_UNAUTHORIZED
    const noAuthRes = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: { host: `127.0.0.1:${port}` },
    });
    expect(noAuthRes.status).toBe(401);
    expect((noAuthRes.body as { code: string }).code).toBe('ERR_UNAUTHORIZED');

    // 5. Rejects Agent Plane capability token on BOTH /owner/* and /owner-bridge/pair with HTTP 401
    const agentOnOwner = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${agentTok.token}`,
      },
    });
    expect(agentOnOwner.status).toBe(401);
    expect((agentOnOwner.body as { code: string }).code).toBe('ERR_UNAUTHORIZED');

    const agentOnPair = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner-bridge/pair',
      headers: { host: `127.0.0.1:${port}` },
      body: { pairingSecret: agentTok.token },
    });
    expect(agentOnPair.status).toBe(401);
    expect((agentOnPair.body as { code: string }).code).toBe('ERR_UNAUTHORIZED');

    // 6. Pairing secret CANNOT directly call /owner/* without pairing exchange
    const pairingDirectRes = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${pairingSecret}`,
      },
    });
    expect(pairingDirectRes.status).toBe(401);

    // 7. Bridge session secret MUST fail on Agent Plane /v1/accounts with HTTP 401!
    const bridgeOnAgent = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.accountsList}`, {
      headers: { authorization: `Bearer ${sessionSecret}` },
    });
    expect(bridgeOnAgent.status).toBe(401);

    // 8. Valid session secret works on both 127.0.0.1:<port> and localhost:<port>
    const okHealth = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `localhost:${port}`,
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(okHealth.status).toBe(200);
    expect((okHealth.body as { status: string }).status).toBe('ok');

    // 9. Session rotation issues a new secret and immediately invalidates the old one
    const rotateRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner-bridge/session/rotate',
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(rotateRes.status).toBe(200);
    const rotatedSecret = (rotateRes.body as { sessionSecret: string }).sessionSecret;
    expect(rotatedSecret).not.toBe(sessionSecret);

    const oldSecretAfterRotate = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${sessionSecret}`,
      },
    });
    expect(oldSecretAfterRotate.status).toBe(401);

    const newSecretWorks = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        'x-owner-bridge-secret': rotatedSecret,
      },
    });
    expect(newSecretWorks.status).toBe(200);

    // 10. Advance clock past TTL -> both pairing secret and session secret expire fail-closed (401)
    fakeNowMs += 61_000;
    const expiredSessionRes = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${rotatedSecret}`,
      },
    });
    expect(expiredSessionRes.status).toBe(401);

    const expiredPairRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner-bridge/pair',
      headers: { host: `127.0.0.1:${port}` },
      body: { pairingSecret },
    });
    expect(expiredPairRes.status).toBe(401);

    // 11. Stop bridge cleans up generated pairing secret file; ZERO bridge secrets in logs or audit_events!
    await bridge.stop();
    expect(existsSync(pairingFile)).toBe(false);

    const combinedLogs = h.logLines.join('\n');
    const combinedAudits = JSON.stringify(h.broker.store.audit.exportAll(0));
    for (const secret of [pairingSecret, sessionSecret, rotatedSecret]) {
      expect(combinedLogs).not.toContain(secret);
      expect(combinedAudits).not.toContain(secret);
    }
  });

  it('supports explicit loopback allowedOrigins (CORS) and full Owner Plane Control Center parity (QR streaming, known chats, step-up group create, outbox approve/reject)', async () => {
    const pairingSecret = 'obp_test_pairing_secret_0123456789abcdef0123456789abcdef';
    const allowedOrigin = 'http://127.0.0.1:5173';

    const h = await createTestBroker({
      ownerHttpBridge: {
        enabled: true,
        host: '127.0.0.1',
        port: 0,
        allowedOrigins: [allowedOrigin],
        pairingSecret,
      },
    });
    harnesses.push(h);
    await h.initPassphrase();

    const bridge = h.broker.ownerHttpBridge;
    expect(bridge).not.toBeNull();
    if (bridge === null) {
      return;
    }
    const { port } = bridge.getAddress();

    const qrSentinel = '2@BRIDGE-QR-SENTINEL-DO-NOT-LOG';
    const slot1 = await h.connectSlot('slot-1', {
      onLinkQr: () => {
        setTimeout(() => {
          slot1.emitEvent({
            type: 'event',
            slotId: 'slot-1',
            event: 'qr',
            timestamp: new Date().toISOString(),
            payload: { qr: qrSentinel },
          });
        }, 15);
      },
      onCreateGroup: (input) => ({
        groupJid: '120363555444333@g.us',
        subject: input.subject,
        participantJids: [...(input.participants ?? [])],
        createdAt: '2026-12-08T12:00:00.000Z',
      }),
    });

    // 1. CORS preflight: allowlisted loopback origin -> 204; disallowed origin -> 403
    const goodPreflight = await rawLoopbackRequest({
      port,
      method: 'OPTIONS',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        origin: allowedOrigin,
      },
    });
    expect(goodPreflight.status).toBe(204);
    expect(goodPreflight.headers['access-control-allow-origin']).toBe(allowedOrigin);

    const badPreflight = await rawLoopbackRequest({
      port,
      method: 'OPTIONS',
      path: '/owner/health',
      headers: {
        host: `127.0.0.1:${port}`,
        origin: 'http://127.0.0.1:9999',
      },
    });
    expect(badPreflight.status).toBe(403);

    // 2. Pair from allowlisted Origin to obtain short-lived session secret
    const pairRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner-bridge/pair',
      headers: {
        host: `127.0.0.1:${port}`,
        origin: allowedOrigin,
      },
      body: { pairingSecret },
    });
    expect(pairRes.status).toBe(200);
    const sessionSecret = (pairRes.body as { sessionSecret: string }).sessionSecret;

    const authHeaders = {
      host: `127.0.0.1:${port}`,
      origin: allowedOrigin,
      authorization: `Bearer ${sessionSecret}`,
    };

    const bridgeStepUp = async (operation: string, params: unknown) => {
      const c = await rawLoopbackRequest({
        port,
        method: 'POST',
        path: '/owner/stepup/challenge',
        headers: authHeaders,
        body: { operation, params, mode: 'factor' },
      });
      expect(c.status).toBe(200);
      return {
        challengeId: (c.body as { challengeId: string }).challengeId,
        passphrase: TEST_PASSPHRASE,
      };
    };

    // 3. Create account over bridge
    const addAcct = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner/accounts',
      headers: authHeaders,
      body: {
        id: 'acct_desktop',
        displayName: 'Desktop Bot',
        role: 'bot',
        slotId: 'slot-1',
        pnJid: '15550001111@s.whatsapp.net',
      },
    });
    expect(addAcct.status).toBe(201);

    // 4. Stream QR linking over SSE (Accept: text/event-stream) with step-up enforcement
    const qrMissingStepUp = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner/accounts/acct_desktop/link',
      headers: { ...authHeaders, accept: 'text/event-stream' },
      body: { mode: 'qr', stream: true, maxEvents: 1, timeoutMs: 2_000 },
    });
    expect(qrMissingStepUp.status).toBe(403);
    expect((qrMissingStepUp.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    const qrSseRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner/accounts/acct_desktop/link',
      headers: { ...authHeaders, accept: 'text/event-stream' },
      body: {
        mode: 'qr',
        stream: true,
        maxEvents: 1,
        timeoutMs: 2_000,
        stepUp: await bridgeStepUp('account:link', { accountId: 'acct_desktop', mode: 'qr' }),
      },
    });
    expect(qrSseRes.status).toBe(200);
    expect(String(qrSseRes.headers['content-type'])).toContain('text/event-stream');
    expect(qrSseRes.text).toContain('event: qr');
    expect(qrSseRes.text).toContain(qrSentinel);
    expect(qrSseRes.text).toContain('event: done');

    // 5. Known chats discovery over bridge
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'knownChats',
      timestamp: '2026-12-08T12:01:00.000Z',
      payload: {
        chats: [
          {
            jid: '15553334444@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'Telecom Bot',
            lastActivityAt: '2026-12-08T12:01:00.000Z',
          },
        ],
      },
    });
    await waitUntil(() => h.broker.store.knownChats.listByAccount('acct_desktop').length === 1);

    const chatsRes = await rawLoopbackRequest({
      port,
      method: 'GET',
      path: '/owner/accounts/acct_desktop/chats',
      headers: authHeaders,
    });
    expect(chatsRes.status).toBe(200);
    expect((chatsRes.body as { chats: { jid: string }[] }).chats).toHaveLength(1);

    // 6. Step-up-gated group creation over bridge
    const groupParams = {
      accountId: 'acct_desktop',
      subject: 'Savings Group',
      participants: ['15550101001@s.whatsapp.net'],
      alias: 'alias_savings_group',
      displayName: 'Savings Group',
      allowlisted: true,
    };
    const groupRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner/groups',
      headers: authHeaders,
      body: {
        accountId: 'acct_desktop',
        subject: 'Savings Group',
        participants: ['+15550101001'],
        alias: 'alias_savings_group',
        displayName: 'Savings Group',
        allowlisted: true,
        stepUp: await bridgeStepUp('group:create', groupParams),
      },
    });
    expect(groupRes.status).toBe(201);
    const groupAliasId = (groupRes.body as { alias: { id: string } }).alias.id;

    // 7. Outbox approve & reject over bridge (preserving step-up on approve)
    const polParams = {
      accountId: 'acct_desktop',
      aliasId: null,
      profiles: ['mandate-scoped' as const],
      approvalDefault: 'required' as const,
      quotas: {},
    };
    await rawLoopbackRequest({
      port,
      method: 'PUT',
      path: '/owner/policies/acct_desktop',
      headers: authHeaders,
      body: {
        aliasId: null,
        profiles: ['mandate-scoped'],
        approvalDefault: 'required',
        quotas: {},
        stepUp: await bridgeStepUp('policy:set', polParams),
      },
    });

    const tokParams = {
      name: 'desktop-agent',
      accountIds: ['acct_desktop'],
      scopes: ['send:text' as const],
      expiresAt: null,
    };
    const tokRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner/tokens',
      headers: authHeaders,
      body: {
        ...tokParams,
        stepUp: await bridgeStepUp('token:issue', tokParams),
      },
    });
    const tokenId = (tokRes.body as { record: { id: string } }).record.id;

    const mParams = {
      accountId: 'acct_desktop',
      tokenIds: [tokenId],
      aliasIds: [groupAliasId],
      actions: ['send:text' as const],
      budgetTotal: 5,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'required' as const,
    };
    const mRes = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: '/owner/mandates',
      headers: authHeaders,
      body: {
        ...mParams,
        stepUp: await bridgeStepUp('mandate:create', mParams),
      },
    });
    const mandateId = (mRes.body as { mandate: { id: string } }).mandate.id;

    const pendingApprove = h.broker.store.outbox.create({
      accountId: 'acct_desktop',
      aliasId: groupAliasId,
      tokenId,
      mandateId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'bridge-app-1',
      payload: { action: 'send:text', text: 'Approve me' },
      approvalReason: 'group_send',
    });
    const pendingReject = h.broker.store.outbox.create({
      accountId: 'acct_desktop',
      aliasId: groupAliasId,
      tokenId,
      mandateId,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'bridge-rej-1',
      payload: { action: 'send:text', text: 'Reject me' },
      approvalReason: 'group_send',
    });

    // Approve without step-up fails closed with 403 ERR_STEP_UP_REQUIRED
    const noStepUpApprove = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: `/owner/outbox/${pendingApprove.id}/approve`,
      headers: authHeaders,
      body: {},
    });
    expect(noStepUpApprove.status).toBe(403);
    expect((noStepUpApprove.body as { code: string }).code).toBe('ERR_STEP_UP_REQUIRED');

    // Approve with valid step-up succeeds
    const okApprove = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: `/owner/outbox/${pendingApprove.id}/approve`,
      headers: authHeaders,
      body: {
        stepUp: await bridgeStepUp('outbox:approve', { outboxId: pendingApprove.id }),
      },
    });
    expect(okApprove.status).toBe(200);
    expect((okApprove.body as { item: { status: string } }).item.status).toBe('queued');

    // Reject succeeds
    const okReject = await rawLoopbackRequest({
      port,
      method: 'POST',
      path: `/owner/outbox/${pendingReject.id}/reject`,
      headers: authHeaders,
      body: {},
    });
    expect(okReject.status).toBe(200);
    expect((okReject.body as { item: { status: string } }).item.status).toBe('cancelled');

    // Zero QR payloads or bridge secrets persisted in logs or audit_events
    const combinedLogs = h.logLines.join('\n');
    const combinedAudits = JSON.stringify(h.broker.store.audit.exportAll(0));
    expect(combinedLogs).not.toContain(qrSentinel);
    expect(combinedLogs).not.toContain(pairingSecret);
    expect(combinedLogs).not.toContain(sessionSecret);
    expect(combinedAudits).not.toContain(qrSentinel);
    expect(combinedAudits).not.toContain(pairingSecret);
    expect(combinedAudits).not.toContain(sessionSecret);
  });

  it('parses BROKER_EGRESS_ISOLATED into BrokerCore.getHealth().egress and omits it when unset', async () => {
    expect(loadEgressHealthFromEnv({})).toBeUndefined();
    expect(buildBrokerOptionsFromEnv({}).egress).toBeUndefined();

    const isolatedTrue = loadEgressHealthFromEnv({ BROKER_EGRESS_ISOLATED: 'true' });
    expect(isolatedTrue).toEqual({
      isolated: true,
      detail: 'Docker internal egress-proxy topology (egress-wan isolated)',
    });
    expect(buildBrokerOptionsFromEnv({ BROKER_EGRESS_ISOLATED: 'true' }).egress).toEqual(
      isolatedTrue,
    );

    const isolatedFalse = loadEgressHealthFromEnv({ BROKER_EGRESS_ISOLATED: 'false' });
    expect(isolatedFalse?.isolated).toBe(false);
    expect(buildBrokerOptionsFromEnv({ BROKER_EGRESS_ISOLATED: 'false' }).egress).toEqual(
      isolatedFalse,
    );

    expect(() => loadEgressHealthFromEnv({ BROKER_EGRESS_ISOLATED: 'maybe' })).toThrow(
      /Invalid boolean value/,
    );

    const hDefault = await createTestBroker();
    harnesses.push(hDefault);
    expect(hDefault.broker.core.getHealth().egress).toBeUndefined();

    const hIsolated = await createTestBroker({ egress: isolatedTrue });
    harnesses.push(hIsolated);
    expect(hIsolated.broker.core.getHealth().egress).toEqual(isolatedTrue);

    const hBroken = await createTestBroker({ egress: isolatedFalse });
    harnesses.push(hBroken);
    expect(hBroken.broker.core.getHealth().egress).toEqual(isolatedFalse);
  });
});
