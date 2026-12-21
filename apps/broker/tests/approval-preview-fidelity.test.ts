// The owner sees what a send carries before approving it.
import { AGENT_API_V1_PATHS, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  waitUntil,
  type TestBrokerHarness,
} from './helpers.js';

const PEER_JID = '15552223333@s.whatsapp.net';
const STORED_MESSAGE_ID = 'INBOUNDMSG0001';

describe('approval preview fidelity', () => {
  let h: TestBrokerHarness;
  let token: string;
  let tokenId: string;
  let aliasId: string;
  let slot: Awaited<ReturnType<TestBrokerHarness['connectSlot']>>;

  beforeEach(async () => {
    h = await createTestBroker();
    await h.initPassphrase();
    slot = await h.connectSlot('slot-1');
    h.broker.core.ownerAddAccount({ id: 'acct-1', slotId: 'slot-1' });
    const aliasParams = {
      accountId: 'acct-1',
      alias: 'peer',
      jid: PEER_JID,
      type: 'dm' as const,
      displayName: 'Peer',
      allowlisted: true,
    };
    const alias = h.broker.core.ownerAddAlias({
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });
    aliasId = alias.id;
    const tokParams = {
      name: 'agent',
      accountIds: ['acct-1'],
      scopes: ['send:text' as const, 'send:media' as const, 'media:stage' as const],
      expiresAt: null,
    };
    const issued = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });
    token = issued.token;
    tokenId = issued.record.id;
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
    const mandateParams = {
      accountId: 'acct-1',
      tokenIds: [issued.record.id],
      aliasIds: [alias.id],
      actions: ['send:text' as const, 'send:media' as const],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'required' as const,
    };
    h.broker.core.ownerCreateMandate({
      ...mandateParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mandateParams),
    });

    slot.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: STORED_MESSAGE_ID,
        remoteJid: PEER_JID,
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'hello' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('acct-1', STORED_MESSAGE_ID) !== null);
  });

  afterEach(async () => {
    await h.cleanup();
  });

  async function sendText(body: Record<string, unknown>) {
    const res = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.sendText}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ accountId: 'acct-1', aliasId, ...body }),
    });
    return { status: res.status, body: (await res.json()) as { outboxId?: string } };
  }

  function pendingView(outboxId: string | undefined) {
    return h.broker.core
      .ownerListOutbox({ status: 'pending_approval' })
      .find((item) => item.outboxId === outboxId);
  }

  it('rejects a malformed quotedMessageId and queues nothing', async () => {
    const res = await sendText({
      text: 'hi',
      quotedMessageId: 'not a valid id!',
      idempotencyKey: 'k-malformed',
    });
    expect(res.status).toBe(400);
    expect(h.broker.store.outbox.list({ accountId: 'acct-1' })).toHaveLength(0);
  });

  it('rejects a well-formed quotedMessageId that is not stored in the chat', async () => {
    const res = await sendText({
      text: 'hi',
      quotedMessageId: 'UNKNOWNMSG0001',
      idempotencyKey: 'k-unknown',
    });
    expect(res.status).toBe(400);
    expect(h.broker.store.outbox.list({ accountId: 'acct-1' })).toHaveLength(0);
  });

  it('shows a stored quote in the preview and sends it unchanged after approval', async () => {
    const res = await sendText({
      text: 'hi',
      quotedMessageId: STORED_MESSAGE_ID,
      idempotencyKey: 'k-stored',
    });
    expect(res.status).toBe(200);
    expect(pendingView(res.body.outboxId)?.payloadPreview?.quotedMessageId).toBe(STORED_MESSAGE_ID);

    h.broker.core.ownerApproveOutbox({
      outboxId: String(res.body.outboxId),
      stepUp: await createStepUpCred(h.socketPath, 'outbox:approve', {
        outboxId: res.body.outboxId,
      }),
    });
    await waitUntil(() => slot.sentTexts.length === 1);
    expect(slot.sentTexts[0]?.quotedMessageId).toBe(STORED_MESSAGE_ID);
  });

  it('shows a 600-character text whole', async () => {
    const text = `${'a'.repeat(599)}Z`;
    const res = await sendText({ text, idempotencyKey: 'k-long' });
    const preview = pendingView(res.body.outboxId)?.payloadPreview;
    expect(preview?.text).toBe(text);
    expect(preview?.previewTruncated).toBeUndefined();
  });

  it('does not flag ordinary special characters as hidden', async () => {
    for (const [i, text] of ['Wait\u2026', 'Piso 1\u00BA', 'Gracias \u2764\uFE0F\r\n\tChau'].entries()) {
      const res = await sendText({ text, idempotencyKey: `k-ordinary-${i}` });
      expect(pendingView(res.body.outboxId)?.payloadPreview?.hiddenCharactersRemoved).toBe(false);
    }
  });

  it('notes when a compatibility form is shown in simplified form', async () => {
    const res = await sendText({ text: '10\u00B2', idempotencyKey: 'k-normalized' });
    const preview = pendingView(res.body.outboxId)?.payloadPreview;
    expect(preview?.charactersNormalized).toBe(true);
    expect(preview?.hiddenCharactersRemoved).toBe(false);

    const plain = await sendText({ text: 'caf\u00E9 and cafe\u0301', idempotencyKey: 'k-nfc' });
    expect(pendingView(plain.body.outboxId)?.payloadPreview?.charactersNormalized).toBe(false);
  });

  it.each([
    ['zero-width space', '\u200B'],
    ['soft hyphen', '\u00AD'],
    ['supplementary variation selector', '\u{E0100}'],
    ['escape control', '\u001B'],
  ])('flags a %s at the very end of a long text', async (_name, hidden) => {
    const res = await sendText({ text: `${'a'.repeat(3000)}${hidden}`, idempotencyKey: 'k-tail' });
    expect(pendingView(res.body.outboxId)?.payloadPreview?.hiddenCharactersRemoved).toBe(true);
  });

  it('flags a right-to-left override in a media file name', async () => {
    const stage = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.mediaStage}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        accountId: 'acct-1',
        mimeType: 'image/png',
        fileName: 'invoice\u202Egnp.exe.png',
        contentBase64: createValidPngBytes().toString('base64'),
      }),
    });
    expect(stage.status).toBe(200);
    const { mediaRef } = (await stage.json()) as { mediaRef: string };
    const sent = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.sendMedia}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ accountId: 'acct-1', aliasId, mediaRef, idempotencyKey: 'k-media' }),
    });
    expect(sent.status).toBe(200);
    const { outboxId } = (await sent.json()) as { outboxId: string };
    const preview = pendingView(outboxId)?.payloadPreview;
    expect(preview?.hiddenCharactersRemoved).toBe(true);
    expect(preview?.fileName).toBe('invoicegnp.exe.png');
  });

  it('flags hidden characters only when the preview omits something', async () => {
    const hidden = await sendText({ text: 'pay\u200Bment', idempotencyKey: 'k-hidden' });
    const hiddenPreview = pendingView(hidden.body.outboxId)?.payloadPreview;
    expect(hiddenPreview?.hiddenCharactersRemoved).toBe(true);
    expect(hiddenPreview?.text).toBe('payment');

    const plain = await sendText({ text: 'payment', idempotencyKey: 'k-plain' });
    expect(pendingView(plain.body.outboxId)?.payloadPreview?.hiddenCharactersRemoved).toBe(false);
  });

  it('shows the whole menu reply, with its target and flags', () => {
    const longLabel = `${'l'.repeat(399)}Z`;
    const row = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId,
      tokenId,
      mandateId: null,
      elevationGrantId: null,
      action: 'send:menu',
      initialStatus: 'pending_approval',
      idempotencyKey: 'k-menu',
      payload: {
        action: 'send:menu',
        targetMessageId: STORED_MESSAGE_ID,
        selectedOptionId: `${'o'.repeat(299)}\u200BZ`,
        selectedText: longLabel,
      },
      approvalReason: 'default_policy',
    });
    const preview = pendingView(row.id)?.payloadPreview;
    expect(preview?.targetMessageId).toBe(STORED_MESSAGE_ID);
    expect(preview?.selectedText).toBe(longLabel);
    expect(preview?.selectedOptionId).toBe(`${'o'.repeat(299)}Z`);
    expect(preview?.hiddenCharactersRemoved).toBe(true);
  });

  it.each([
    ['hidden characters', 'target\u200BID0001', 'hiddenCharactersRemoved'],
    ['more than the length cap', 'T'.repeat(5000), 'previewTruncated'],
  ] as const)('flags a menu target id with %s', (_name, targetMessageId, flag) => {
    const row = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId,
      tokenId,
      mandateId: null,
      elevationGrantId: null,
      action: 'send:menu',
      initialStatus: 'pending_approval',
      idempotencyKey: `k-menu-target-${flag}`,
      payload: { action: 'send:menu', targetMessageId, selectedOptionId: 'opt-1' },
      approvalReason: 'default_policy',
    });
    expect(pendingView(row.id)?.payloadPreview?.[flag]).toBe(true);
  });

  describe('quotes of messages the token may not read', () => {
    const GROUP_JID = '120363000000000001@g.us';
    const LISTED_JID = '15551110002@s.whatsapp.net';
    const UNLISTED_JID = '15551110003@s.whatsapp.net';
    const OK_JID = '15551110004@s.whatsapp.net';
    let groupAliasId: string;
    let listedAliasId: string;

    async function addAlias(alias: string, jid: string, type: 'dm' | 'group') {
      const params = {
        accountId: 'acct-1',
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
    }

    function inbound(messageId: string, participantJid: string) {
      slot.emitEvent({
        type: 'event',
        slotId: 'slot-1',
        event: 'inboundMessage',
        timestamp: new Date().toISOString(),
        payload: {
          messageId,
          remoteJid: GROUP_JID,
          participantJid,
          fromMe: false,
          timestamp: new Date().toISOString(),
          fields: sanitizeUntrustedInboundFields({ text: 'hello group' }),
          hasMedia: false,
        },
      });
    }

    beforeEach(async () => {
      listedAliasId = (await addAlias('listed', LISTED_JID, 'dm')).id;
      groupAliasId = (await addAlias('team', GROUP_JID, 'group')).id;
      const mandateParams = {
        accountId: 'acct-1',
        tokenIds: [tokenId],
        aliasIds: [groupAliasId],
        actions: ['send:text' as const],
        budgetTotal: 10,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        approvalMode: 'required' as const,
      };
      h.broker.core.ownerCreateMandate({
        ...mandateParams,
        stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mandateParams),
      });
      inbound('GROUPMSG_LISTED', LISTED_JID);
      inbound('GROUPMSG_UNLISTED', UNLISTED_JID);
      inbound('GROUPMSG_OK', OK_JID);
      await waitUntil(
        () => h.broker.store.messages.getByMessageId('acct-1', 'GROUPMSG_OK') !== null,
      );
      h.broker.core.ownerAddBlacklist({
        accountId: 'acct-1',
        aliasId: listedAliasId,
        scope: 'read',
        reason: 'read blacklist by alias',
      });
      h.broker.core.ownerAddBlacklist({
        accountId: 'acct-1',
        jids: [UNLISTED_JID],
        scope: 'read',
        reason: 'read blacklist by jid',
      });
    });

    async function quote(quotedMessageId: string, key: string) {
      const res = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.sendText}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          accountId: 'acct-1',
          aliasId: groupAliasId,
          text: 'hi',
          quotedMessageId,
          idempotencyKey: key,
        }),
      });
      return { status: res.status, body: await res.text() };
    }

    it.each(['GROUPMSG_LISTED', 'GROUPMSG_UNLISTED'])(
      'answers a quote of %s like an unknown message and queues nothing',
      async (quotedId) => {
        const unknown = await quote('UNKNOWNMSG0001', 'k-unknown');
        const blocked = await quote(quotedId, `k-${quotedId}`);
        expect(blocked).toEqual(unknown);
        expect(unknown.status).toBe(400);
        expect(h.broker.store.outbox.list({ accountId: 'acct-1' })).toHaveLength(0);
      },
    );

    it('lets a send-only token quote an allowed message', async () => {
      const res = await quote('GROUPMSG_OK', 'k-allowed');
      expect(res.status).toBe(200);
    });
  });
});
