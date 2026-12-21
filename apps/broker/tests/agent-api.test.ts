import { createHash } from 'node:crypto';
import {
  AGENT_API_V1_PATHS,
  GATEWAY_CAPABILITIES,
  MAX_AGENT_AUDIO_DOWNLOAD_BYTES,
  MAX_AGENT_MEDIA_BYTES,
  MAX_AUTO_ALIASES_PER_HOUR,
  sanitizeMenuOptions,
  sanitizeUntrustedInboundFields,
} from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixRequest,
  type FakeSlotHandlers,
  type FakeSlotRpcClient,
  type TestBrokerHarness,
} from './helpers.js';

interface AgentSetup {
  readonly harness: TestBrokerHarness;
  readonly slot1: FakeSlotRpcClient;
  readonly aliasId: string;
  readonly fullToken: string;
  readonly fullTokenId: string;
  readonly sendOnlyToken: string;
  readonly sendOnlyTokenId: string;
  readonly requiredMandateId: string;
  readonly autoMandateId: string;
  readonly pngBytes: Buffer;
}

async function waitFor(
  predicate: () => boolean,
  description: string,
  timeoutMs = 2_000,
  intervalMs = 10,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() <= deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${description}`);
}

async function agentFetch(
  baseUrl: string,
  method: 'GET' | 'POST',
  reqPath: string,
  token?: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<{ readonly status: number; readonly body: unknown }> {
  const headers: Record<string, string> = {};
  if (token !== undefined) {
    headers.authorization = `Bearer ${token}`;
  }
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    ...(signal !== undefined ? { signal } : {}),
  });
  const text = await res.text();
  return {
    status: res.status,
    body: text.trim().length > 0 ? (JSON.parse(text) as unknown) : {},
  };
}

describe('Broker Agent HTTP API v1', () => {
  const harnesses: TestBrokerHarness[] = [];

  async function setupAgentWorld(onDownloadMedia?: FakeSlotHandlers['onDownloadMedia']): Promise<AgentSetup> {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();

    const pngBytes = createValidPngBytes(1_024);
    const slot1 = await h.connectSlot('slot-1', {
      onDownloadMedia: onDownloadMedia ?? (() => ({
        bytes: pngBytes,
        mimeType: 'image/png',
        fileName: 'photo.png',
      })),
    });
    await h.connectSlot('slot-2');

    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      displayName: 'Account One',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
    });
    h.broker.core.ownerAddAccount({
      id: 'acct-2',
      displayName: 'Hidden Account Two',
      slotId: 'slot-2',
      pnJid: '15550002222@s.whatsapp.net',
    });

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

    const fullTokParams = {
      name: 'full-agent',
      accountIds: ['acct-1'],
      scopes: [
        'read' as const,
        'mandates:read' as const,
        'send:text' as const,
        'send:media' as const,
        'send:menu' as const,
        'media:stage' as const,
        'media:download' as const,
        'outbox:cancel' as const,
      ],
      expiresAt: null,
    };
    const fullTok = h.broker.core.ownerIssueToken({
      ...fullTokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', fullTokParams),
    });

    const sendOnlyParams = {
      name: 'send-only-agent',
      accountIds: ['acct-1'],
      scopes: ['send:text' as const, 'send:menu' as const, 'outbox:cancel' as const],
      expiresAt: null,
    };
    const sendOnlyTok = h.broker.core.ownerIssueToken({
      ...sendOnlyParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', sendOnlyParams),
    });

    const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
    const reqMParams = {
      accountId: 'acct-1',
      tokenIds: [fullTok.record.id],
      aliasIds: [alias.id],
      actions: ['send:text' as const, 'send:media' as const, 'send:menu' as const, 'media:download' as const],
      budgetTotal: 10,
      expiresAt,
      approvalMode: 'required' as const,
    };
    const requiredMandate = h.broker.core.ownerCreateMandate({
      ...reqMParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', reqMParams),
    });

    const autoMParams = {
      accountId: 'acct-1',
      tokenIds: [sendOnlyTok.record.id],
      aliasIds: [alias.id],
      actions: ['send:text' as const, 'send:menu' as const],
      budgetTotal: 10,
      expiresAt,
      approvalMode: 'auto' as const,
    };
    const autoMandate = h.broker.core.ownerCreateMandate({
      ...autoMParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', autoMParams),
    });

    return {
      harness: h,
      slot1,
      aliasId: alias.id,
      fullToken: fullTok.token,
      fullTokenId: fullTok.record.id,
      sendOnlyToken: sendOnlyTok.token,
      sendOnlyTokenId: sendOnlyTok.record.id,
      requiredMandateId: requiredMandate.id,
      autoMandateId: autoMandate.id,
      pngBytes,
    };
  }

  it('scopes full history, names and own messages to the current read mode including in-flight media', async () => {
    const { harness: h, fullToken, fullTokenId, slot1 } = await setupAgentWorld();
    const accountId = 'acct-1';
    const remoteJid = '15558889999@s.whatsapp.net';
    const stamp = new Date().toISOString();
    const token = h.broker.store.tokens.getById(fullTokenId);
    if (!token) {
      throw new Error('Missing test token');
    }
    h.broker.store.accounts.update(accountId, { lidJid: '99999@lid', readMode: 'full' });
    h.broker.core.handleTransportEvent('slot-1', {
      type: 'event', slotId: 'slot-1', event: 'knownChats', timestamp: stamp,
      payload: { chats: [
        { jid: remoteJid, chatType: 'dm', displayName: 'Known contact' },
        { jid: '15550001111@s.whatsapp.net', chatType: 'dm', displayName: 'Self' },
        { jid: '15550003333@s.whatsapp.net', chatType: 'dm', displayName: '15550003333@s.whatsapp.net' },
      ] },
    });
    const aliases = h.broker.core.agentListAliases(token, accountId).aliases;
    const known = aliases.find(a => a.untrustedName?.value === 'Known contact');
    expect(aliases.filter(a => a.source === 'auto')).toHaveLength(2);
    expect(known?.untrustedName?.untrusted).toBe(true);
    expect(known?.displayName).toMatch(/^auto_sync_/);
    expect(JSON.stringify(aliases)).not.toContain('@s.whatsapp.net');
    expect(h.broker.core.agentListAliases({ ...token, identityAliasIds: [] }, accountId)
      .aliases.every(a => !a.untrustedName)).toBe(true);
    for (const [messageId, history] of [['old', true], ['own', false]] as const) {
      h.broker.core.handleTransportEvent('slot-1', {
        type: 'event', slotId: 'slot-1', event: 'inboundMessage', timestamp: stamp,
        payload: {
          messageId, remoteJid, fromMe: true, history, timestamp: stamp,
          fields: sanitizeUntrustedInboundFields({ text: 'needle' }),
          hasMedia: true, mediaMimeType: 'image/png',
        },
      });
    }

    const path = AGENT_API_V1_PATHS.messagesList + '?accountId=acct-1&search=needle&order=backward&limit=1';
    const first = await agentFetch(h.baseUrl, 'GET', path, fullToken);
    expect(first).toMatchObject({ status: 200, body: { messages: [{ messageId: 'own', direction: 'outbound' }] } });
    const cursor = (first.body as { nextCursor: string }).nextCursor;
    const second = await agentFetch(h.baseUrl, 'GET', path + '&cursor=' + cursor, fullToken);
    expect(second.body).toMatchObject({ messages: [{ messageId: 'old', history: true }], nextCursor: null });
    expect(h.broker.core.agentListMessages({ ...token, readAliasIds: [] }, {
      accountId, cursor, search: 'needle',
    }).messages).toEqual([]);

    slot1.handlers.onDownloadMedia = () => {
      h.broker.core.ownerUpdateAccount({ accountId, readMode: 'all_except_blacklist', stepUp: undefined });
      return { bytes: createValidPngBytes(100), mimeType: 'image/png', fileName: 'image.png' };
    };
    await expect(h.broker.core.agentDownloadMedia(token, { accountId, messageId: 'own' }))
      .rejects.toMatchObject({ code: 'ERR_NOT_FOUND' });
    expect(h.broker.core.agentListAliases(token, accountId).aliases).toHaveLength(1);
    expect(h.broker.core.agentListMessages(token, { accountId }).messages).toEqual([]);
    expect((await agentFetch(h.baseUrl, 'GET', path, fullToken)).status).toBe(403);
  });

  it('redacts sync participants but keeps group messages and activates only eligible live chats after downgrade', async () => {
    const { harness: h, fullTokenId } = await setupAgentWorld();
    const { core, store } = h.broker;
    const token = store.tokens.getById(fullTokenId);
    if (!token) {
      throw new Error('Missing test token');
    }
    const accountId = 'acct-1';
    const jid = '15558889999@s.whatsapp.net';
    const blocked = '15558880000@s.whatsapp.net';
    const timestamp = new Date().toISOString();
    const group = store.aliases.create({
      accountId, alias: 'team', jid: '120363888888888@g.us', type: 'group',
      displayName: 'Team', allowlisted: true,
    });
    store.accounts.update(accountId, { lidJid: '99999@lid', readMode: 'full' });
    core.handleTransportEvent('slot-1', {
      type: 'event', slotId: 'slot-1', event: 'knownChats', timestamp,
      payload: { chats: [jid, blocked].map(remote => ({
        jid: remote, chatType: 'dm' as const, displayName: 'Known contact',
      })) },
    });
    const sync = store.aliases.listByAccount(accountId).find(a => a.jid === jid);
    if (!sync) {
      throw new Error('Missing synchronized chat');
    }
    const inbound = (messageId: string, remoteJid = jid, history = false, fromMe = false) => {
      core.handleTransportEvent('slot-1', {
        type: 'event', slotId: 'slot-1', event: 'inboundMessage', timestamp,
        payload: {
          messageId, remoteJid, fromMe, history, timestamp, hasMedia: false,
          ...(remoteJid === group.jid ? { participantJid: jid } : {}),
          fields: sanitizeUntrustedInboundFields({ text: 'test' }),
        },
      });
    };
    inbound('old', jid, true);
    inbound('group', group.jid);
    const team = () => core.agentListMessages(token, { accountId, aliasId: group.id }).messages;
    expect(team()).toMatchObject([{ participantAliasId: sync.id }]);
    core.ownerUpdateAccount({ accountId, readMode: 'all_except_blacklist', stepUp: undefined });
    expect(team()).toMatchObject([{ messageId: 'group' }]);
    expect(team()[0]).not.toHaveProperty('participantAliasId');
    store.blacklists.create({ accountId, jids: [blocked], scope: 'read' });
    inbound('blocked', blocked);
    inbound('old');
    inbound('own', jid, false, true);
    inbound('late', jid, true);
    const cap = vi.spyOn(store.aliases, 'countAutoCreatedSince').mockReturnValue(MAX_AUTO_ALIASES_PER_HOUR);
    try {
      inbound('capped');
    } finally {
      cap.mockRestore();
    }
    expect(store.aliases.countAutoByAccount(accountId)).toBe(0);
    inbound('live');
    expect(store.aliases.countAutoByAccount(accountId)).toBe(1);
    expect(store.aliases.getById(sync.id)?.alias).toMatch(/^auto_live_/);
    expect(core.agentListAliases(token, accountId).aliases.filter(a => a.source === 'auto')).toHaveLength(1);
    expect(core.agentListMessages(token, { accountId, aliasId: sync.id }).messages)
      .toMatchObject([{ messageId: 'live' }]);
  });

  it('streams large inbound Ogg notes over slot RPC and rechecks the returned MIME', async () => {
    const limits = new Map<string, number>();
    const { harness: h, slot1, fullToken } = await setupAgentWorld(({ messageId, maxBytes }) => {
      limits.set(messageId, maxBytes);
      const spoof = messageId === 'spoof';
      const bytes = Buffer.alloc(Math.min(maxBytes, MAX_AGENT_MEDIA_BYTES + 1));
      bytes.write(spoof ? '%PDF-' : 'OggS');
      return { bytes, mimeType: spoof ? 'application/pdf' : 'audio/ogg', fileName: 'clip.ogg' };
    });
    for (const messageId of ['voice', 'spoof', 'outbound', 'other']) {
      slot1.emitEvent({
        type: 'event', slotId: 'slot-1', event: 'inboundMessage', timestamp: new Date().toISOString(),
        payload: {
          messageId, remoteJid: '15552223333@s.whatsapp.net', fromMe: messageId === 'outbound',
          timestamp: new Date().toISOString(), fields: sanitizeUntrustedInboundFields({}),
          hasMedia: true, mediaMimeType: messageId === 'other' ? 'image/png' : 'audio/ogg; codecs=opus',
          mediaSizeBytes: MAX_AGENT_MEDIA_BYTES + 1,
        },
      });
      await waitFor(() => h.broker.store.messages.getByMessageId('acct-1', messageId) !== null, messageId);
      const dl = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.mediaDownload, fullToken, {
        accountId: 'acct-1', messageId,
      });
      const extended = messageId === 'voice' || messageId === 'spoof';
      expect(limits.get(messageId)).toBe(extended ? MAX_AGENT_AUDIO_DOWNLOAD_BYTES : MAX_AGENT_MEDIA_BYTES);
      if (messageId === 'voice') {
        expect(dl.status).toBe(200);
        expect(dl.body).toMatchObject({ mimeType: 'audio/ogg', sizeBytes: MAX_AGENT_MEDIA_BYTES + 1 });
      } else if (messageId === 'spoof') {
        expect(dl.body).toMatchObject({ code: 'ERR_MEDIA_TOO_LARGE' });
      }
    }
  });

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  it('verifies bearer tokens on /v1/token/introspect, scopes /v1/accounts, and returns oracle-free ERR_NOT_FOUND for out-of-scope accounts', async () => {
    const { harness: h, fullToken, fullTokenId } = await setupAgentWorld();

    // Missing auth header -> 401 ERR_UNAUTHORIZED
    const noAuth = await agentFetch(h.baseUrl, 'GET', AGENT_API_V1_PATHS.accountsList);
    expect(noAuth.status).toBe(401);
    expect((noAuth.body as { code: string }).code).toBe('ERR_UNAUTHORIZED');

    // Introspect returns token metadata
    const intro = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.tokenIntrospect, fullToken, {});
    expect(intro.status).toBe(200);
    expect(intro.body).toMatchObject({
      tokenId: fullTokenId,
      accountIds: ['acct-1'],
      tainted: true,
    });

    // /v1/accounts lists only acct-1 (never acct-2)
    const accts = await agentFetch(h.baseUrl, 'GET', AGENT_API_V1_PATHS.accountsList, fullToken);
    expect(accts.status).toBe(200);
    const list = (accts.body as { accounts: { id: string }[] }).accounts;
    expect(list.map((a) => a.id)).toEqual(['acct-1']);

    // Oracle-free ERR_NOT_FOUND: out-of-scope existing `acct-2` and nonexistent `acct-does-not-exist`
    // MUST return byte-for-byte identical error envelopes across endpoints!
    for (const pathTemplate of [
      (id: string) => `${AGENT_API_V1_PATHS.aliasesList}?accountId=${id}`,
      (id: string) => `${AGENT_API_V1_PATHS.messagesList}?accountId=${id}`,
      (id: string) => `${AGENT_API_V1_PATHS.mandatesList}?accountId=${id}`,
      (id: string) => `/v1/outbox/obx_fake?accountId=${id}`,
    ]) {
      const outOfScope = await agentFetch(h.baseUrl, 'GET', pathTemplate('acct-2'), fullToken);
      const nonExistent = await agentFetch(h.baseUrl, 'GET', pathTemplate('acct-nonexistent'), fullToken);
      expect(outOfScope.status).toBe(404);
      expect(nonExistent.status).toBe(404);
      expect(outOfScope.body).toEqual(nonExistent.body);
      expect((outOfScope.body as { code: string }).code).toBe('ERR_NOT_FOUND');
    }

    // Revoking token immediately causes 401 ERR_UNAUTHORIZED
    h.broker.core.ownerRevokeToken(fullTokenId);
    const afterRevoke = await agentFetch(h.baseUrl, 'GET', AGENT_API_V1_PATHS.accountsList, fullToken);
    expect(afterRevoke.status).toBe(401);
    expect((afterRevoke.body as { code: string }).code).toBe('ERR_UNAUTHORIZED');
  });

  it('serves /v1/aliases (zero raw JIDs), /v1/messages, /v1/mandates, and /v1/messages/wait with cursor and abort cleanup', async () => {
    const { harness: h, slot1, aliasId, fullToken, requiredMandateId } = await setupAgentWorld();

    // /v1/aliases exposes alias without raw JID
    const aliases = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.aliasesList}?accountId=acct-1`,
      fullToken,
    );
    expect(aliases.status).toBe(200);
    expect(JSON.stringify(aliases.body)).not.toContain('s.whatsapp.net');
    expect((aliases.body as { aliases: { id: string }[] }).aliases[0]?.id).toBe(aliasId);

    // /v1/mandates returns caller-bound mandates
    const mandates = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.mandatesList}?accountId=acct-1`,
      fullToken,
    );
    expect(mandates.status).toBe(200);
    expect((mandates.body as { mandates: { id: string }[] }).mandates.map((m) => m.id)).toEqual([
      requiredMandateId,
    ]);

    // Emit inbound message -> visible on /v1/messages with untrusted: true
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'in-msg-1',
        remoteJid: '15552223333@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Hello from Alice' }),
        hasMedia: false,
      },
    });
    await waitFor(
      () => h.broker.store.messages.getByMessageId('acct-1', 'in-msg-1') !== null,
      'in-msg-1 persisted',
    );

    const msgs = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&limit=10`,
      fullToken,
    );
    expect(msgs.status).toBe(200);
    const msgsBody = msgs.body as {
      messages: { messageId: string; untrusted: boolean }[];
      nextCursor: string | null;
    };
    expect(msgsBody.messages).toHaveLength(1);
    expect(msgsBody.messages[0]?.messageId).toBe('in-msg-1');
    expect(msgsBody.messages[0]?.untrusted).toBe(true);
    expect(msgsBody.nextCursor).not.toBeNull();

    // /v1/messages/wait blocks on cursor until second message arrives
    const waitPromise = agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.messagesWait,
      fullToken,
      {
        accountId: 'acct-1',
        aliasId,
        cursor: msgsBody.nextCursor ?? undefined,
        timeoutSeconds: 10,
      },
    );

    await waitFor(
      () => h.broker.store.waitBus.getActiveWaiterCounts().global === 1,
      'messages/wait waiter registered',
    );
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'in-msg-2',
        remoteJid: '15552223333@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Second msg' }),
        hasMedia: false,
      },
    });

    const waitRes = await waitPromise;
    expect(waitRes.status).toBe(200);
    const waitBody = waitRes.body as {
      messages: { messageId: string }[];
      cursor: string;
      timedOut: boolean;
    };
    expect(waitBody.timedOut).toBe(false);
    expect(waitBody.messages.map((m) => m.messageId)).toEqual(['in-msg-2']);

    // Abort cleanup: disconnect mid-wait must release WaitBus waiter cleanly
    const ac = new AbortController();
    const abortedWait = agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.messagesWait,
      fullToken,
      {
        accountId: 'acct-1',
        cursor: waitBody.cursor,
        timeoutSeconds: 30,
      },
      ac.signal,
    ).catch(() => null);

    await waitFor(
      () => h.broker.store.waitBus.getActiveWaiterCounts().global === 1,
      'aborted wait registered',
    );
    expect(h.broker.store.waitBus.getActiveWaiterCounts().global).toBe(1);
    ac.abort();
    await abortedWait;
    await waitFor(
      () => h.broker.store.waitBus.getActiveWaiterCounts().global === 0,
      'aborted wait released',
    );
    expect(h.broker.store.waitBus.getActiveWaiterCounts().global).toBe(0);
  });

  it('handles /v1/send/text, /v1/send/menu-reply, /v1/outbox/:id, conditional /v1/outbox/:id/cancel, /v1/media/stage, /v1/send/media, and /v1/media/download', async () => {
    const {
      harness: h,
      slot1,
      aliasId,
      fullToken,
      sendOnlyToken,
      requiredMandateId,
      autoMandateId,
      pngBytes,
    } = await setupAgentWorld();

    // 1. Tainted `fullToken` sending text defaults to pending_approval (lethal_trifecta)
    const taintedSend = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, fullToken, {
      accountId: 'acct-1',
      aliasId,
      text: 'Hello pending',
      idempotencyKey: 'idem-text-1',
      mandateId: requiredMandateId,
    });
    expect(taintedSend.status).toBe(200);
    const taintedBody = taintedSend.body as {
      outboxId: string;
      status: string;
      approvalReason?: string;
      replayed: boolean;
    };
    expect(taintedBody.status).toBe('pending_approval');
    expect(taintedBody.approvalReason).toBe('lethal_trifecta');
    expect(taintedBody.replayed).toBe(false);

    // Idempotent replay with same key & payload returns replayed: true
    const replayed = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, fullToken, {
      accountId: 'acct-1',
      aliasId,
      text: 'Hello pending',
      idempotencyKey: 'idem-text-1',
      mandateId: requiredMandateId,
    });
    expect(replayed.status).toBe(200);
    expect((replayed.body as { outboxId: string; replayed: boolean })).toMatchObject({
      outboxId: taintedBody.outboxId,
      replayed: true,
    });

    // Idempotency conflict with mutated payload -> 409 ERR_IDEMPOTENCY_CONFLICT
    const conflict = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, fullToken, {
      accountId: 'acct-1',
      aliasId,
      text: 'Mutated text',
      idempotencyKey: 'idem-text-1',
      mandateId: requiredMandateId,
    });
    expect(conflict.status).toBe(409);
    expect((conflict.body as { code: string }).code).toBe('ERR_IDEMPOTENCY_CONFLICT');

    // Outbound secret tripwire blocks API key -> 422 ERR_SECRET_TRIPWIRE
    const tripwire = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, fullToken, {
      accountId: 'acct-1',
      aliasId,
      text: 'Here is key ghp_1234567890abcdefghijklmnopqrstuvwxyz1234',
      idempotencyKey: 'idem-secret-1',
      mandateId: requiredMandateId,
    });
    expect(tripwire.status).toBe(422);
    expect((tripwire.body as { code: string }).code).toBe('ERR_SECRET_TRIPWIRE');

    // /v1/outbox/:id status & conditional /v1/outbox/:id/cancel succeeds while pending_approval
    const obStatus = await agentFetch(
      h.baseUrl,
      'GET',
      `/v1/outbox/${taintedBody.outboxId}?accountId=acct-1`,
      fullToken,
    );
    expect(obStatus.status).toBe(200);
    expect((obStatus.body as { item: { status: string } }).item.status).toBe('pending_approval');

    const obCancel = await agentFetch(
      h.baseUrl,
      'POST',
      `/v1/outbox/${taintedBody.outboxId}/cancel`,
      fullToken,
      { accountId: 'acct-1' },
    );
    expect(obCancel.status).toBe(200);
    expect(obCancel.body).toMatchObject({
      outboxId: taintedBody.outboxId,
      status: 'cancelled',
      cancelReason: 'agent_cancelled',
    });

    // 2. Untainted `sendOnlyToken` auto-queues and dispatches text & menu reply
    const autoSend = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, sendOnlyToken, {
      accountId: 'acct-1',
      aliasId,
      text: 'Auto-dispatched text',
      idempotencyKey: 'idem-auto-1',
      mandateId: autoMandateId,
    });
    expect(autoSend.status).toBe(200);
    const autoOutboxId = (autoSend.body as { outboxId: string; status: string }).outboxId;
    expect((autoSend.body as { status: string }).status).toBe('queued');

    const menuSend = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.sendMenuReply,
      sendOnlyToken,
      {
        accountId: 'acct-1',
        aliasId,
        targetMessageId: 'menu-msg-1',
        selectedOptionId: 'opt_yes',
        selectedText: 'Yes',
        idempotencyKey: 'idem-menu-1',
        mandateId: autoMandateId,
      },
    );
    expect(menuSend.status).toBe(200);

    await h.broker.core.dispatchQueuedOutbox();
    await waitFor(
      () =>
        slot1.sentTexts.some((t) => t.outboxId === autoOutboxId) &&
        slot1.sentMenuReplies.some((m) => m.selectedOptionId === 'opt_yes'),
      'auto text and menu reply dispatched',
    );

    expect(slot1.sentTexts.some((t) => t.outboxId === autoOutboxId)).toBe(true);
    expect(slot1.sentMenuReplies.some((m) => m.selectedOptionId === 'opt_yes')).toBe(true);

    // Conditional cancel fails with 409 ERR_OUTBOX_NOT_CANCELLABLE once dispatched!
    const cancelLate = await agentFetch(
      h.baseUrl,
      'POST',
      `/v1/outbox/${autoOutboxId}/cancel`,
      sendOnlyToken,
      { accountId: 'acct-1' },
    );
    expect(cancelLate.status).toBe(409);
    expect((cancelLate.body as { code: string }).code).toBe('ERR_OUTBOX_NOT_CANCELLABLE');

    // 3. /v1/media/stage + /v1/send/media (always defaults to pending_approval: media_send)
    const stage = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.mediaStage, fullToken, {
      accountId: 'acct-1',
      mimeType: 'image/png',
      fileName: 'diagram.png',
      contentBase64: pngBytes.toString('base64'),
    });
    expect(stage.status).toBe(200);
    const mediaRef = (stage.body as { mediaRef: string }).mediaRef;

    const sendMedia = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendMedia, fullToken, {
      accountId: 'acct-1',
      aliasId,
      mediaRef,
      caption: 'See diagram',
      idempotencyKey: 'idem-media-1',
      mandateId: requiredMandateId,
    });
    expect(sendMedia.status).toBe(200);
    const mediaOutbox = sendMedia.body as { outboxId: string; status: string; approvalReason?: string };
    expect(mediaOutbox.status).toBe('pending_approval');
    expect(mediaOutbox.approvalReason).toBe('media_send');

    // Owner approves media outbox -> dispatches blobStream to slot-1
    const approveRes = await ownerUnixRequest(
      h.socketPath,
      'POST',
      `/owner/outbox/${mediaOutbox.outboxId}/approve`,
      {
        stepUp: await createStepUpCred(h.socketPath, 'outbox:approve', {
          outboxId: mediaOutbox.outboxId,
        }),
      },
    );
    expect(approveRes.status).toBe(200);
    await h.broker.core.dispatchQueuedOutbox();
    await waitFor(
      () => slot1.sentMedias.some((m) => m.metadata.outboxId === mediaOutbox.outboxId),
      'approved media outbox dispatched',
    );
    expect(slot1.sentMedias.some((m) => m.metadata.outboxId === mediaOutbox.outboxId)).toBe(true);

    // 4. /v1/media/download streams from transport slot, validates magic bytes, returns base64
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'in-photo-1',
        remoteJid: '15552223333@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ caption: 'Photo' }),
        hasMedia: true,
        mediaMimeType: 'image/png',
        mediaSizeBytes: pngBytes.byteLength,
      },
    });
    await waitFor(
      () => h.broker.store.messages.getByMessageId('acct-1', 'in-photo-1') !== null,
      'in-photo-1 persisted',
    );

    const dl = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.mediaDownload, fullToken, {
      accountId: 'acct-1',
      messageId: 'in-photo-1',
    });
    expect(dl.status).toBe(200);
    const dlBody = dl.body as {
      messageId: string;
      mimeType: string;
      sha256: string;
      contentBase64: string;
    };
    expect(dlBody.messageId).toBe('in-photo-1');
    expect(dlBody.mimeType).toBe('image/png');
    expect(dlBody.sha256).toBe(createHash('sha256').update(pngBytes).digest('hex'));
    expect(Buffer.from(dlBody.contentBase64, 'base64').equals(pngBytes)).toBe(true);
  });

  it('runs the outbound secret tripwire on the menu reply option id, with or without a label', async () => {
    const { harness: h, slot1, aliasId, sendOnlyToken, autoMandateId } = await setupAgentWorld();
    const secret = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234';
    // The transport shows the option id when there is no label, and always sends it in the
    // reply's machine-readable fields, so both must pass the same scan as the label.
    const blocked = [
      { selectedOptionId: 'opt_yes', selectedText: `Yes ${secret}` },
      { selectedOptionId: secret },
      { selectedOptionId: secret, selectedText: 'Yes' },
    ];
    const clean = [{ selectedOptionId: 'opt_yes' }, { selectedOptionId: 'opt_yes', selectedText: 'Yes' }];

    const results: { httpStatus: number; code?: string; outboxStatus?: string }[] = [];
    for (const [i, reply] of [...blocked, ...clean].entries()) {
      const res = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendMenuReply, sendOnlyToken, {
        accountId: 'acct-1',
        aliasId,
        targetMessageId: 'menu-msg-1',
        ...reply,
        idempotencyKey: `idem-menu-secret-${i}`,
        mandateId: autoMandateId,
      });
      const body = res.body as { code?: string; status?: string };
      results.push({ httpStatus: res.status, code: body.code, outboxStatus: body.status });
    }
    await waitFor(
      () =>
        h.broker.store.outbox
          .list({ accountId: 'acct-1' })
          .every((row) => row.status !== 'queued' && row.status !== 'claimed'),
      'queued menu replies dispatched',
    );

    expect({
      results,
      menuOutboxRows: h.broker.store.outbox
        .list({ accountId: 'acct-1' })
        .filter((row) => row.action === 'send:menu').length,
      dispatchedOptionIds: slot1.sentMenuReplies.map((m) => m.selectedOptionId),
      tripwireAuditEvents: h.broker.store.audit.list({ eventType: 'secret_tripwire_blocked' }).length,
    }).toEqual({
      results: [
        ...blocked.map(() => ({ httpStatus: 422, code: 'ERR_SECRET_TRIPWIRE' })),
        ...clean.map(() => ({ httpStatus: 200, outboxStatus: 'queued' })),
      ],
      menuOutboxRows: clean.length,
      dispatchedOptionIds: clean.map((reply) => reply.selectedOptionId),
      tripwireAuditEvents: blocked.length,
    });
  });

  it('enforces V1.1 fail-closed readAliasIds, multi-account zero-read, oracle-free ERR_FORBIDDEN (alias/media/outbox), identityAliasIds group projection, cross-chat quote stripping, and per-alias cursorExpired', async () => {
    const { harness: h, slot1, aliasId: aliceAliasId, fullToken, pngBytes } = await setupAgentWorld();

    // Register extra aliases on acct-1 (bob DM + expenses group) and acct-2 (secret DM)
    const addAlias = async (
      accountId: string,
      alias: string,
      jid: string,
      type: 'dm' | 'group',
    ) => {
      const params = {
        accountId,
        alias,
        jid,
        type,
        displayName: alias,
        allowlisted: true,
      };
      return h.broker.core.ownerAddAlias({
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'alias:add', params),
      });
    };

    const bobAlias = await addAlias('acct-1', 'bob', '15553334444@s.whatsapp.net', 'dm');
    const expensesGroup = await addAlias('acct-1', 'expenses', '120363888001@g.us', 'group');
    const acct2Secret = await addAlias('acct-2', 'secret-dm', '15554445555@s.whatsapp.net', 'dm');

    // Persist a message on acct-2 so we can verify zero-read on multi-account scoped token
    h.broker.store.messages.append({
      accountId: 'acct-2',
      aliasId: acct2Secret.id,
      messageId: 'acct2-msg-1',
      direction: 'inbound',
      origin: 'device',
      timestamp: new Date().toISOString(),
      fields: sanitizeUntrustedInboundFields({ text: 'Hidden on acct-2' }),
    });

    // Issue a multi-account scoped token:
    // - accountIds: ['acct-1', 'acct-2']
    // - readAliasIds: [expensesGroup.id] (ZERO aliases on acct-2!)
    // - identityAliasIds: [aliceAliasId] (can see Alice as group participant, CANNOT read Alice DM!)
    const scopedTokParams = {
      name: 'expense-scoped',
      accountIds: ['acct-1', 'acct-2'],
      scopes: ['read' as const, 'media:download' as const, 'mandates:read' as const],
      expiresAt: null,
      readAliasIds: [expensesGroup.id],
      identityAliasIds: [aliceAliasId],
    };
    const scopedTok = h.broker.core.ownerIssueToken({
      ...scopedTokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', scopedTokParams),
    });

    // Grant media:download mandate covering expensesGroup for scopedTok
    const mParams = {
      accountId: 'acct-1',
      tokenIds: [scopedTok.record.id],
      aliasIds: [expensesGroup.id],
      actions: ['media:download' as const],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 2 * 86_400_000).toISOString(),
      approvalMode: 'auto' as const,
      rateLimit: { count: 5, periodSeconds: 300 },
    };
    h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // 1. /v1/accounts exposes readAliasIds, identityAliasIds, and all 11 V1.1 + V1.2 gatewayCapabilities
    const acctsRes = await agentFetch(h.baseUrl, 'GET', AGENT_API_V1_PATHS.accountsList, scopedTok.token);
    expect(acctsRes.status).toBe(200);
    expect(acctsRes.body).toMatchObject({
      gatewayCapabilities: [...GATEWAY_CAPABILITIES],
      readAliasIds: [expensesGroup.id],
      identityAliasIds: [aliceAliasId],
    });

    // /v1/token/introspect exposes readAliasIds, identityAliasIds, principalId
    const introRes = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.tokenIntrospect,
      scopedTok.token,
      {},
    );
    expect(introRes.status).toBe(200);
    expect(introRes.body).toMatchObject({
      tokenId: scopedTok.record.id,
      readAliasIds: [expensesGroup.id],
      identityAliasIds: [aliceAliasId],
      principalId: scopedTok.record.principalId,
    });

    // 2. /v1/aliases returns ONLY [expensesGroup] on acct-1 and [] (zero-read!) on acct-2
    const acct1Aliases = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.aliasesList}?accountId=acct-1`,
      scopedTok.token,
    );
    expect(acct1Aliases.status).toBe(200);
    expect((acct1Aliases.body as { aliases: { id: string }[] }).aliases.map((a) => a.id)).toEqual([
      expensesGroup.id,
    ]);

    const acct2Aliases = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.aliasesList}?accountId=acct-2`,
      scopedTok.token,
    );
    expect(acct2Aliases.status).toBe(200);
    expect((acct2Aliases.body as { aliases: unknown[] }).aliases).toEqual([]);

    // Multi-account zero-read on /v1/messages & /v1/messages/wait for acct-2 (never falls back to account-wide!)
    const acct2Msgs = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-2`,
      scopedTok.token,
    );
    expect(acct2Msgs.status).toBe(200);
    expect(acct2Msgs.body).toMatchObject({
      accountId: 'acct-2',
      messages: [],
      cursorExpired: false,
    });

    const acct2Wait = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.messagesWait,
      scopedTok.token,
      { accountId: 'acct-2', timeoutSeconds: 10 },
    );
    expect(acct2Wait.status).toBe(200);
    expect(acct2Wait.body).toMatchObject({
      accountId: 'acct-2',
      messages: [],
      cursorExpired: false,
    });

    // Explicit alias on acct-2 returns 403 ERR_FORBIDDEN
    const acct2Explicit = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-2&aliasId=${acct2Secret.id}`,
      scopedTok.token,
    );
    expect(acct2Explicit.status).toBe(403);
    expect((acct2Explicit.body as { code: string }).code).toBe('ERR_FORBIDDEN');

    // 3. Oracle-free alias read check: existing unauthorized alias (alice) vs nonexistent alias return byte-for-byte identical 403 ERR_FORBIDDEN!
    const unauthMsg = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&aliasId=${aliceAliasId}`,
      scopedTok.token,
    );
    const missingMsg = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&aliasId=als_does_not_exist`,
      scopedTok.token,
    );
    expect(unauthMsg.status).toBe(403);
    expect(missingMsg.status).toBe(403);
    expect(unauthMsg.body).toEqual(missingMsg.body);
    expect((unauthMsg.body as { code: string }).code).toBe('ERR_FORBIDDEN');

    // Mutual exclusivity of aliasId vs aliasIds on both GET /v1/messages and POST /v1/messages/wait
    const bothList = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&aliasId=${expensesGroup.id}&aliasIds=${expensesGroup.id}`,
      scopedTok.token,
    );
    expect(bothList.status).toBe(400);
    expect((bothList.body as { code: string }).code).toBe('ERR_VALIDATION');

    const bothWait = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.messagesWait,
      scopedTok.token,
      {
        accountId: 'acct-1',
        aliasId: expensesGroup.id,
        aliasIds: [expensesGroup.id],
        timeoutSeconds: 5,
      },
    );
    expect(bothWait.status).toBe(400);
    expect((bothWait.body as { code: string }).code).toBe('ERR_VALIDATION');

    // 4. Group participant projection (identityAliasIds vs readAliasIds) + same-chat vs cross-chat quote stripping!
    // Emit a DM message in Alice's chat (unauthorized for scopedTok) and a group message in expensesGroup
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'ALICEDM0001',
        remoteJid: '15552223333@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Private Alice DM' }),
        hasMedia: true,
        mediaMimeType: 'image/png',
        mediaSizeBytes: pngBytes.byteLength,
      },
    });
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'GRPMSG0001',
        remoteJid: '120363888001@g.us',
        participantJid: '15552223333@s.whatsapp.net', // Alice (in identityAliasIds)
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Alice in group' }),
        hasMedia: true,
        mediaMimeType: 'image/png',
        mediaSizeBytes: pngBytes.byteLength,
      },
    });
    await waitFor(
      () =>
        h.broker.store.messages.getByMessageId('acct-1', 'ALICEDM0001') !== null &&
        h.broker.store.messages.getByMessageId('acct-1', 'GRPMSG0001') !== null,
      'initial DM and group messages persisted',
    );

    // Bob in group quoting GRPMSG0001 (same-chat -> MUST keep quotedMessageId; Bob NOT in identityAliasIds -> participantAliasId omitted for scopedTok)
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'GRPMSG0002',
        remoteJid: '120363888001@g.us',
        participantJid: '15553334444@s.whatsapp.net', // Bob (NOT in identityAliasIds)
        quotedMessageId: 'GRPMSG0001',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Bob same-chat reply' }),
        hasMedia: false,
      },
    });
    // Alice in group quoting ALICEDM0001 (cross-chat -> MUST strip quotedMessageId for BOTH scoped AND legacy tokens!)
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'GRPMSG0003',
        remoteJid: '120363888001@g.us',
        participantJid: '15552223333@s.whatsapp.net',
        quotedMessageId: 'ALICEDM0001',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Cross-chat quote attempt' }),
        hasMedia: false,
      },
    });
    await waitFor(
      () =>
        h.broker.store.messages.getByMessageId('acct-1', 'GRPMSG0002') !== null &&
        h.broker.store.messages.getByMessageId('acct-1', 'GRPMSG0003') !== null,
      'group reply messages persisted',
    );

    // Query with comma-separated/repeated aliasIds on GET /v1/messages
    const scopedMsgsRes = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&aliasIds=${expensesGroup.id}`,
      scopedTok.token,
    );
    expect(scopedMsgsRes.status).toBe(200);
    const scopedMsgs = (
      scopedMsgsRes.body as {
        messages: {
          messageId: string;
          origin: string;
          participantAliasId?: string;
          quotedMessageId?: string;
        }[];
        nextCursor: string | null;
        cursorExpired: boolean;
      }
    );
    expect(scopedMsgs.cursorExpired).toBe(false);
    expect(scopedMsgs.messages.map((m) => m.messageId)).toEqual([
      'GRPMSG0001',
      'GRPMSG0002',
      'GRPMSG0003',
    ]);
    // Alice projected via identityAliasIds; Bob omitted; origin present
    expect(scopedMsgs.messages[0]?.participantAliasId).toBe(aliceAliasId);
    expect(scopedMsgs.messages[0]?.origin).toBe('device');
    expect(scopedMsgs.messages[1]?.participantAliasId).toBeUndefined();
    expect(scopedMsgs.messages[1]?.quotedMessageId).toBe('GRPMSG0001');
    // Cross-chat quote stripped for scoped token
    expect(scopedMsgs.messages[2]?.participantAliasId).toBe(aliceAliasId);
    expect(scopedMsgs.messages[2]?.quotedMessageId).toBeUndefined();

    // Legacy unscoped token ALSO gets cross-chat quote stripped (M5), while seeing Bob's participantAliasId
    const legacyMsgsRes = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&aliasIds=${expensesGroup.id},${bobAlias.id}`,
      fullToken,
    );
    expect(legacyMsgsRes.status).toBe(200);
    const legacyMsgs = (
      legacyMsgsRes.body as {
        messages: { messageId: string; participantAliasId?: string; quotedMessageId?: string }[];
      }
    ).messages;
    const legacyMsg2 = legacyMsgs.find((m) => m.messageId === 'GRPMSG0002');
    const legacyMsg3 = legacyMsgs.find((m) => m.messageId === 'GRPMSG0003');
    expect(legacyMsg2?.participantAliasId).toBe(bobAlias.id);
    expect(legacyMsg2?.quotedMessageId).toBe('GRPMSG0001');
    expect(legacyMsg3?.quotedMessageId).toBeUndefined();

    // 5. Media download oracle test (H4): missing messageId, text-only messageId in authorized alias,
    // and media messageId in unauthorized alias ALL return byte-for-byte identical 403 ERR_FORBIDDEN!
    const dlMissing = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.mediaDownload,
      scopedTok.token,
      { accountId: 'acct-1', messageId: 'NONEXISTENT_MSG' },
    );
    const dlNoMedia = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.mediaDownload,
      scopedTok.token,
      { accountId: 'acct-1', messageId: 'GRPMSG0002' },
    );
    const dlUnauthMedia = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.mediaDownload,
      scopedTok.token,
      { accountId: 'acct-1', messageId: 'ALICEDM0001' },
    );
    expect(dlMissing.status).toBe(403);
    expect(dlNoMedia.status).toBe(403);
    expect(dlUnauthMedia.status).toBe(403);
    expect(dlMissing.body).toEqual(dlNoMedia.body);
    expect(dlMissing.body).toEqual(dlUnauthMedia.body);
    expect((dlMissing.body as { code: string }).code).toBe('ERR_FORBIDDEN');

    // Authorized media download on expensesGroup succeeds
    const dlAllowed = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.mediaDownload,
      scopedTok.token,
      { accountId: 'acct-1', messageId: 'GRPMSG0001' },
    );
    expect(dlAllowed.status).toBe(200);

    // 6. Outbox status oracle test (H4): unauthorized alias outbox item vs nonexistent outbox ID return identical 403 ERR_FORBIDDEN!
    const otherToken = h.broker.store.tokens.list()[0];
    if (otherToken === undefined) {
      throw new Error('Expected at least one token in store');
    }
    const otherOutbox = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: aliceAliasId,
      tokenId: otherToken.id,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'oracle-other-1',
      payload: { action: 'send:text', text: 'Other principal send to Alice' },
      approvalReason: 'default_policy',
    });
    const obUnauth = await agentFetch(
      h.baseUrl,
      'GET',
      `/v1/outbox/${otherOutbox.id}?accountId=acct-1`,
      scopedTok.token,
    );
    const obMissing = await agentFetch(
      h.baseUrl,
      'GET',
      '/v1/outbox/obx_does_not_exist?accountId=acct-1',
      scopedTok.token,
    );
    expect(obUnauth.status).toBe(403);
    expect(obMissing.status).toBe(403);
    expect(obUnauth.body).toEqual(obMissing.body);
    expect((obUnauth.body as { code: string }).code).toBe('ERR_FORBIDDEN');

    // 7. Per-alias cursorExpired + non-hot-looping cursor advancement
    const firstCursor = (
      await agentFetch(
        h.baseUrl,
        'GET',
        `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&limit=1`,
        scopedTok.token,
      )
    ).body as { nextCursor: string };
    expect(firstCursor.nextCursor).toBeTruthy();

    // Purge all messages on acct-1 -> advances alias_prune_watermarks for expensesGroup
    const futureIso = new Date(Date.now() + 60_000).toISOString();
    h.broker.store.messages.purgeOlderThan(futureIso, 'acct-1');

    const expiredWait = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.messagesWait,
      scopedTok.token,
      { accountId: 'acct-1', cursor: firstCursor.nextCursor, timeoutSeconds: 5 },
    );
    expect(expiredWait.status).toBe(200);
    const expiredBody = expiredWait.body as {
      cursorExpired: boolean;
      timedOut: boolean;
      cursor: string;
    };
    expect(expiredBody.cursorExpired).toBe(true);
    expect(expiredBody.timedOut).toBe(false);
    expect(expiredBody.cursor).not.toBe(firstCursor.nextCursor);

    // Calling /v1/messages with the advanced cursor sees cursorExpired: false (no hot-loop!)
    const afterAdvance = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1&cursor=${encodeURIComponent(expiredBody.cursor)}`,
      scopedTok.token,
    );
    expect(afterAdvance.status).toBe(200);
    expect((afterAdvance.body as { cursorExpired: boolean }).cursorExpired).toBe(false);

    // 8. Enriched mandate lifecycle on GET /v1/mandates + rejection of owner-only expiringWithinDays
    const agentMandates = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.mandatesList}?accountId=acct-1`,
      scopedTok.token,
    );
    expect(agentMandates.status).toBe(200);
    const mList = (
      agentMandates.body as {
        mandates: {
          rateLimit: { count: number; periodSeconds: number } | null;
          rateUsedInWindow: number | null;
          expiringSoon: boolean;
          lowBudget: boolean;
        }[];
      }
    ).mandates;
    expect(mList).toHaveLength(1);
    expect(mList[0]?.rateLimit).toEqual({ count: 5, periodSeconds: 300 });
    expect(mList[0]?.rateUsedInWindow).toBe(0);
    expect(mList[0]?.expiringSoon).toBe(true);
    expect(mList[0]?.lowBudget).toBe(false);

    const rejectedExpiryQuery = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.mandatesList}?accountId=acct-1&expiringWithinDays=7`,
      scopedTok.token,
    );
    expect(rejectedExpiryQuery.status).toBe(400);
    expect((rejectedExpiryQuery.body as { code: string }).code).toBe('ERR_VALIDATION');
  });

  it('isolates idempotency across unrelated principals, replays cleanly across --replaces token rotation, and enriches canonical messageId', async () => {
    const { harness: h, aliasId } = await setupAgentWorld();

    // Issue two unrelated agent tokens (agentA and agentB) plus a rotated token (agentA_v2 replacing agentA)
    const issueTok = async (name: string, replacesTokenId?: string) => {
      const params: Record<string, unknown> = {
        name,
        accountIds: ['acct-1'],
        scopes: ['read', 'send:text'],
        expiresAt: null,
        readAliasIds: [aliasId],
        ...(replacesTokenId !== undefined ? { replacesTokenId } : {}),
      };
      return h.broker.core.ownerIssueToken({
        name,
        accountIds: ['acct-1'],
        scopes: ['read', 'send:text'],
        expiresAt: null,
        readAliasIds: [aliasId],
        ...(replacesTokenId !== undefined ? { replacesTokenId } : {}),
        stepUp: await createStepUpCred(h.socketPath, 'token:issue', params),
      });
    };

    const agentA = await issueTok('agent-a-v1');
    const agentB = await issueTok('agent-b-v1');
    const agentAV2 = await issueTok('agent-a-v2', agentA.record.id);

    expect(agentAV2.record.principalId).toBe(agentA.record.id);
    expect(agentB.record.principalId).not.toBe(agentA.record.id);

    // Mandate covering all three tokens with auto approval so dispatch populates messageId
    const mParams = {
      accountId: 'acct-1',
      tokenIds: [agentA.record.id, agentB.record.id, agentAV2.record.id],
      aliasIds: [aliasId],
      actions: ['send:text' as const],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // 1. agentA sends with idempotencyKey 'daily-2026-12-04'
    const sendA = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, agentA.token, {
      accountId: 'acct-1',
      aliasId,
      text: 'Agent A report',
      idempotencyKey: 'daily-2026-12-04',
      mandateId: mandate.id,
    });
    expect(sendA.status).toBe(200);
    const sendABody = sendA.body as { outboxId: string; replayed: boolean };
    expect(sendABody.replayed).toBe(false);

    // 2. Unrelated agentB sends with the EXACT SAME idempotencyKey & DIFFERENT payload ->
    // MUST succeed independently (no silent send loss, no 409 conflict oracle!)
    const sendB = await agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.sendText, agentB.token, {
      accountId: 'acct-1',
      aliasId,
      text: 'Agent B totally different report',
      idempotencyKey: 'daily-2026-12-04',
      mandateId: mandate.id,
    });
    expect(sendB.status).toBe(200);
    const sendBBody = sendB.body as { outboxId: string; replayed: boolean };
    expect(sendBBody.replayed).toBe(false);
    expect(sendBBody.outboxId).not.toBe(sendABody.outboxId);

    // Dispatch queued outbox so agentA's outbox item gets its canonical messageId
    await h.broker.core.dispatchQueuedOutbox();
    const outboxStatusRes = await agentFetch(
      h.baseUrl,
      'GET',
      `/v1/outbox/${sendABody.outboxId}?accountId=acct-1`,
      agentAV2.token,
    );
    expect(outboxStatusRes.status).toBe(200);
    const canonicalMessageId = (
      outboxStatusRes.body as { item: { messageId: string | null } }
    ).item.messageId;
    expect(canonicalMessageId).toBeTruthy();

    // 3. Rotated token agentA_v2 replays agentA's send -> MUST replay (replayed: true, same outboxId)
    // AND enrich `messageId` matching GET /v1/outbox/:id!
    const replayAV2 = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.sendText,
      agentAV2.token,
      {
        accountId: 'acct-1',
        aliasId,
        text: 'Agent A report',
        idempotencyKey: 'daily-2026-12-04',
        mandateId: mandate.id,
      },
    );
    expect(replayAV2.status).toBe(200);
    expect(replayAV2.body).toMatchObject({
      outboxId: sendABody.outboxId,
      messageId: canonicalMessageId,
      replayed: true,
    });
  });

  it('surfaces account.role on /v1/accounts, projects menuOptions on /v1/messages & /v1/messages/wait, preserves sendMenuReply unsupported fallback without rewriting to sendText, and exposes zero known_chats on Agent Plane', async () => {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();

    const slot1 = await h.connectSlot('slot-1', {
      onSendMenuReply: () => ({
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_send_text',
      }),
    });
    await h.connectSlot('slot-2');

    h.broker.core.ownerAddAccount({
      id: 'acct_bot',
      displayName: 'Bot Account',
      role: 'bot',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
    });
    h.broker.core.ownerAddAccount({
      id: 'acct_personal',
      displayName: 'Personal Account',
      role: 'personal',
      slotId: 'slot-2',
      pnJid: '15550002222@s.whatsapp.net',
    });

    const aliasParams = {
      accountId: 'acct_bot',
      alias: 'telecom',
      jid: '15557778888@s.whatsapp.net',
      type: 'dm' as const,
      displayName: 'Telecom Bot',
      allowlisted: true,
    };
    const alias = h.broker.core.ownerAddAlias({
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });

    const polParams = {
      accountId: 'acct_bot',
      aliasId: null,
      profiles: ['mandate-scoped' as const],
      approvalDefault: 'auto' as const,
      quotas: {},
    };
    h.broker.core.ownerSetPolicy({
      ...polParams,
      stepUp: await createStepUpCred(h.socketPath, 'policy:set', polParams),
    });

    const tokParams = {
      name: 'v12-agent',
      accountIds: ['acct_bot', 'acct_personal'],
      scopes: ['read' as const, 'send:menu' as const, 'send:text' as const],
      expiresAt: null,
    };
    const tok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    const mParams = {
      accountId: 'acct_bot',
      tokenIds: [tok.record.id],
      aliasIds: [alias.id],
      actions: ['send:menu' as const, 'send:text' as const],
      budgetTotal: 5,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // 1. /v1/accounts returns account.role and advertises all 11 V1.1 + V1.2 gatewayCapabilities flags
    const acctsRes = await agentFetch(h.baseUrl, 'GET', AGENT_API_V1_PATHS.accountsList, tok.token);
    expect(acctsRes.status).toBe(200);
    const acctsBody = acctsRes.body as {
      accounts: { id: string; role: string }[];
      gatewayCapabilities: string[];
    };
    expect(acctsBody.accounts.find((a) => a.id === 'acct_bot')?.role).toBe('bot');
    expect(acctsBody.accounts.find((a) => a.id === 'acct_personal')?.role).toBe('personal');
    expect(acctsBody.gatewayCapabilities).toEqual([...GATEWAY_CAPABILITIES]);

    // 2. Seed known_chats and confirm Agent Plane NEVER exposes chat discovery or raw JIDs
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'knownChats',
      timestamp: new Date().toISOString(),
      payload: {
        chats: [
          {
            jid: '15556669999@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'Private Unregistered Contact',
            lastActivityAt: new Date().toISOString(),
          },
        ],
      },
    });
    await waitFor(
      () => h.broker.store.knownChats.listByAccount('acct_bot').length === 1,
      'knownChats persisted for owner',
    );
    for (const forbiddenPath of [
      '/v1/chats?accountId=acct_bot',
      '/v1/accounts/acct_bot/chats',
      '/owner/accounts/acct_bot/chats',
    ]) {
      const denied = await agentFetch(h.baseUrl, 'GET', forbiddenPath, tok.token);
      expect(denied.status).toBe(404);
      expect(JSON.stringify(denied.body)).not.toContain('15556669999');
    }

    // 3. Emit inbound interactive menu message with structured menuOptions
    const menuOptions = sanitizeMenuOptions({
      menuKind: 'native_flow',
      options: [
        { id: 'opt_bill', label: 'Pay Bill\u202E', description: 'View and pay invoice' },
        { id: 'opt_help', label: 'Support' },
      ],
      expiresAtHint: '2026-12-09T00:00:00.000Z',
    });
    expect(menuOptions).toBeDefined();

    // Start /v1/messages/wait BEFORE emitting so we verify both wait AND list project menuOptions
    const waitPromise = agentFetch(h.baseUrl, 'POST', AGENT_API_V1_PATHS.messagesWait, tok.token, {
      accountId: 'acct_bot',
      aliasId: alias.id,
      timeoutSeconds: 3,
    });
    await new Promise((r) => setTimeout(r, 40));

    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: '2026-12-08T12:00:00.000Z',
      payload: {
        messageId: 'menu-in-1',
        remoteJid: '15557778888@s.whatsapp.net',
        fromMe: false,
        timestamp: '2026-12-08T12:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'Choose an option:' }),
        hasMedia: false,
        ...(menuOptions !== undefined ? { menuOptions } : {}),
      },
    });

    const waitRes = await waitPromise;
    expect(waitRes.status).toBe(200);
    const waitMessages = (
      waitRes.body as {
        messages: { messageId: string; menuOptions?: typeof menuOptions }[];
      }
    ).messages;
    expect(waitMessages).toHaveLength(1);
    expect(waitMessages[0]?.menuOptions).toEqual(menuOptions);

    const listRes = await agentFetch(
      h.baseUrl,
      'GET',
      `${AGENT_API_V1_PATHS.messagesList}?accountId=acct_bot&aliasId=${alias.id}`,
      tok.token,
    );
    expect(listRes.status).toBe(200);
    const listMessages = (
      listRes.body as {
        messages: { messageId: string; menuOptions?: typeof menuOptions }[];
      }
    ).messages;
    expect(listMessages).toHaveLength(1);
    expect(listMessages[0]?.menuOptions).toEqual(menuOptions);

    // 4. sendMenuReply returning ERR_UNSUPPORTED_OPERATION + fallback: 'wa_send_text':
    // records failed_prewrite, refunds budget, preserves fallback in audit metadata, and NEVER calls sendText!
    const sendMenuRes = await agentFetch(
      h.baseUrl,
      'POST',
      AGENT_API_V1_PATHS.sendMenuReply,
      tok.token,
      {
        accountId: 'acct_bot',
        aliasId: alias.id,
        targetMessageId: 'menu-in-1',
        selectedOptionId: 'opt_bill',
        selectedText: 'Pay Bill',
        idempotencyKey: 'menu-fallback-1',
        mandateId: mandate.id,
      },
    );
    expect(sendMenuRes.status).toBe(200);
    const outboxId = (sendMenuRes.body as { outboxId: string }).outboxId;

    await h.broker.core.dispatchQueuedOutbox();
    await waitFor(
      () => h.broker.store.outbox.getById(outboxId)?.status === 'failed_prewrite',
      'menu reply failed_prewrite',
    );

    const statusRes = await agentFetch(
      h.baseUrl,
      'GET',
      `/v1/outbox/${outboxId}?accountId=acct_bot`,
      tok.token,
    );
    expect(statusRes.status).toBe(200);
    expect((statusRes.body as { item: { status: string; errorCode?: string } }).item).toMatchObject({
      status: 'failed_prewrite',
      errorCode: 'ERR_UNSUPPORTED_OPERATION',
    });

    // Zero silent rewrite to sendText, mandate budget refunded back to 5
    expect(slot1.sentMenuReplies).toHaveLength(1);
    expect(slot1.sentTexts).toHaveLength(0);
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(5);

    const failedAudits = h.broker.store.audit.list({
      accountId: 'acct_bot',
      eventType: 'outbox_failed_prewrite',
    });
    expect(failedAudits).toHaveLength(1);
    expect(failedAudits[0]?.metadata).toMatchObject({
      action: 'send:menu',
      errorCode: 'ERR_UNSUPPORTED_OPERATION',
      fallback: 'wa_send_text',
    });
  });
});
