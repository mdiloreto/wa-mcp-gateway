import { createHash } from 'node:crypto';
import { AGENT_API_V1_PATHS, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  ownerUnixRequest,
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

  async function setupAgentWorld(): Promise<AgentSetup> {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();

    const pngBytes = createValidPngBytes(1_024);
    const slot1 = await h.connectSlot('slot-1', {
      onDownloadMedia: () => ({
        bytes: pngBytes,
        mimeType: 'image/png',
        fileName: 'photo.png',
      }),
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
});
