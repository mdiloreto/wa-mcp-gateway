import { AGENT_API_V1_PATHS, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createStepUpCred,
  createTestBroker,
  ownerUnixRequest,
  waitUntil,
  type TestBrokerHarness,
} from './helpers.js';

describe('Outbox recovery, policy re-evaluation, monotonic receipts & self-chat OOB pre-storage drop', () => {
  const harnesses: TestBrokerHarness[] = [];

  async function setup(): Promise<TestBrokerHarness> {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();
    return h;
  }

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  it('recovers claimed in-flight outbox rows on startup via queryOutboxSeen & tombstoneOutbox without retries', async () => {
    const h = await setup();

    const seenIds = new Set<string>();
    const tombstonedIds: string[] = [];

    await h.connectSlot('slot-1', {
      onQueryOutboxSeen: (outboxId) => ({ seen: seenIds.has(outboxId), tombstoned: false }),
      onTombstoneOutbox: (outboxId) => {
        tombstonedIds.push(outboxId);
        return { tombstoned: true };
      },
    });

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

    const tokParams = {
      name: 'agent-rec',
      accountIds: ['acct-1'],
      scopes: ['send:text' as const],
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
      actions: ['send:text' as const],
      budgetTotal: 5,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // Create two claimed rows simulating a crash mid-dispatch
    const unseenRow = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'rec-unseen',
      payload: { action: 'send:text', text: 'never sent' },
    });
    h.broker.store.outbox.claim(unseenRow.id);

    const seenRow = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'rec-seen',
      payload: { action: 'send:text', text: 'already sent' },
    });
    h.broker.store.outbox.claim(seenRow.id);
    seenIds.add(seenRow.id);

    // Budget is now 3 (5 - 2)
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

    // Execute startup recovery
    const report = await h.broker.core.recoverInFlightOutbox();
    expect(report.tombstonedToFailedPrewrite).toEqual([unseenRow.id]);
    expect(report.transitionedToUncertain).toEqual([seenRow.id]);
    expect(tombstonedIds).toEqual([unseenRow.id]);

    expect(h.broker.store.outbox.getById(unseenRow.id)?.status).toBe('failed_prewrite');
    expect(h.broker.store.outbox.getById(seenRow.id)?.status).toBe('uncertain');
    // Unseen tombstoned row refunded 1 budget (3 -> 4); uncertain row did NOT refund
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(4);
  });

  it('re-evaluates policy at approve-time and claim-time, cancelling with policy_reeval and refunding mandate budget', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');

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
      name: 'agent-reeval',
      accountIds: ['acct-1'],
      scopes: ['send:text' as const],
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
      actions: ['send:text' as const],
      budgetTotal: 5,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'required' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // Pending approval row + queued row consume 2 budget (5 -> 3)
    const pendingRow = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'pending_approval',
      idempotencyKey: 'reeval-approve',
      payload: { action: 'send:text', text: 'will fail at approve' },
      approvalReason: 'default_policy',
    });
    const queuedRow = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'reeval-claim',
      payload: { action: 'send:text', text: 'will fail at claim' },
    });
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(3);

    // Revoke mandate BEFORE approve and claim run!
    h.broker.core.ownerRevokeMandate(mandate.id);

    // 1. Approve-time re-eval cancels with cancelReason: 'policy_reeval' and refunds 1 budget
    const approved = h.broker.core.ownerApproveOutbox({
      outboxId: pendingRow.id,
      stepUp: await createStepUpCred(h.socketPath, 'outbox:approve', { outboxId: pendingRow.id }),
    });
    expect(approved.status).toBe('cancelled');
    expect(approved.cancelReason).toBe('policy_reeval');
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(4);

    // 2. Claim-time re-eval cancels queuedRow with cancelReason: 'policy_reeval' and refunds 1 budget
    await h.broker.core.dispatchQueuedOutbox();
    const afterClaim = h.broker.store.outbox.getById(queuedRow.id);
    expect(afterClaim?.status).toBe('cancelled');
    expect(afterClaim?.cancelReason).toBe('policy_reeval');
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(5);
    expect(slot1.sentTexts).toHaveLength(0);
  });

  it('reconciles monotonic receipts (server_ack -> delivered -> read, ERROR -> failed) and ignores downgrades', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');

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
      name: 'agent-rcpt',
      accountIds: ['acct-1'],
      scopes: ['send:text' as const],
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
      actions: ['send:text' as const],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    const row1 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'rcpt-1',
      payload: { action: 'send:text', text: 'first' },
    });
    const row2 = h.broker.store.outbox.create({
      accountId: 'acct-1',
      aliasId: alias.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'rcpt-2',
      payload: { action: 'send:text', text: 'second' },
    });

    await h.broker.core.dispatchQueuedOutbox();
    const dispatched1 = h.broker.store.outbox.getById(row1.id);
    const dispatched2 = h.broker.store.outbox.getById(row2.id);
    expect(dispatched1?.status).toBe('dispatched');
    expect(dispatched2?.status).toBe('dispatched');
    const msgId1 = dispatched1?.messageId ?? '';
    const msgId2 = dispatched2?.messageId ?? '';

    // Monotonic progression on row1: server_ack -> delivered -> read
    for (const status of ['server_ack', 'delivered', 'read'] as const) {
      slot1.emitEvent({
        type: 'event',
        slotId: 'slot-1',
        event: 'receipt',
        timestamp: new Date().toISOString(),
        payload: {
          messageId: msgId1,
          remoteJid: '15552223333@s.whatsapp.net',
          status,
          timestamp: new Date().toISOString(),
        },
      });
      await waitUntil(() => h.broker.store.outbox.getById(row1.id)?.status === status);
      expect(h.broker.store.outbox.getById(row1.id)?.status).toBe(status);
    }

    // Attempt reverse downgrade (read -> delivered) -> must NOT regress
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'receipt',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: msgId1,
        remoteJid: '15552223333@s.whatsapp.net',
        status: 'delivered',
        timestamp: new Date().toISOString(),
      },
    });
    await new Promise((r) => setTimeout(r, 50));
    expect(h.broker.store.outbox.getById(row1.id)?.status).toBe('read');

    // ERROR receipt transitions row2 to failed
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'receipt',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: msgId2,
        remoteJid: '15552223333@s.whatsapp.net',
        status: 'failed',
        serverErrorCode: 405,
        timestamp: new Date().toISOString(),
      },
    });
    await waitUntil(() => h.broker.store.outbox.getById(row2.id)?.status === 'failed');
    expect(h.broker.store.outbox.getById(row2.id)?.status).toBe('failed');
  });

  it('delivers OOB step-up code via self-chat and drops PN, LID, and :N device-suffix self-chat events before messages, audit_events, and Agent API', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');

    const selfPn = '15551112222@s.whatsapp.net';
    const selfLid = '9988776655@lid';

    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: selfPn,
      lidJid: selfLid,
    });

    // Issue a read token so we can verify Agent API sees zero self-chat messages
    const readTokParams = {
      name: 'reader-selfchat-test',
      accountIds: ['acct-1'],
      scopes: ['read' as const],
      expiresAt: null,
    };
    const readTok = h.broker.core.ownerIssueToken({
      ...readTokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', readTokParams),
    });

    // Request OOB self-chat step-up challenge for `backup:create`
    const oobRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/stepup/challenge', {
      operation: 'backup:create',
      params: { filename: 'oob-backup.db' },
      mode: 'oob_self_chat',
      accountId: 'acct-1',
    });
    expect(oobRes.status).toBe(200);
    const oobBody = oobRes.body as { challengeId: string; deliveredViaSelfChat?: boolean };
    expect(oobBody.deliveredViaSelfChat).toBe(true);

    // Transport slot received sendText to selfPn with plaintext OOB code; zero outbox rows created
    expect(slot1.sentTexts).toHaveLength(1);
    const sentOob = slot1.sentTexts[0];
    expect(sentOob?.recipientJid).toBe(selfPn);
    expect(h.broker.store.outbox.list()).toHaveLength(0);

    const codeMatch = /Code:\s*([A-Z0-9]{4}-[A-Z0-9]{4})/.exec(sentOob?.text ?? '');
    expect(codeMatch?.[1]).toBeTruthy();
    const plaintextOobCode = codeMatch?.[1] ?? '';

    // Verify OOB code unlocks the bound `backup:create` operation
    const backupRes = await ownerUnixRequest(h.socketPath, 'POST', '/owner/backup', {
      filename: 'oob-backup.db',
      stepUp: {
        challengeId: oobBody.challengeId,
        code: plaintextOobCode,
      },
    });
    expect(backupRes.status).toBe(201);

    // Emit inbound + fromMe + receipt events across PN, LID, and :N device suffixes containing the OOB code!
    const selfChatVariants = [
      selfPn,
      '15551112222:12@s.whatsapp.net',
      selfLid,
      '9988776655:3@lid',
    ];

    let idx = 0;
    for (const jid of selfChatVariants) {
      for (const fromMe of [false, true]) {
        idx += 1;
        slot1.emitEvent({
          type: 'event',
          slotId: 'slot-1',
          event: 'inboundMessage',
          timestamp: new Date().toISOString(),
          payload: {
            messageId: `self-msg-${idx}`,
            remoteJid: jid,
            fromMe,
            timestamp: new Date().toISOString(),
            fields: sanitizeUntrustedInboundFields({ text: `Code: ${plaintextOobCode}` }),
            hasMedia: false,
          },
        });
      }
      slot1.emitEvent({
        type: 'event',
        slotId: 'slot-1',
        event: 'receipt',
        timestamp: new Date().toISOString(),
        payload: {
          messageId: `self-rcpt-${idx}`,
          remoteJid: jid,
          status: 'delivered',
          timestamp: new Date().toISOString(),
        },
      });
    }

    await new Promise((r) => setTimeout(r, 80));

    // 1. ZERO rows in SQLite `messages` table
    const msgCountRow = h.broker.store.database.db
      .prepare('SELECT COUNT(*) AS cnt FROM messages')
      .get() as { cnt: number };
    expect(msgCountRow.cnt).toBe(0);

    // 2. ZERO occurrences of plaintext OOB code in SQLite `audit_events`
    const allAudits = h.broker.store.audit.exportAll(0);
    expect(JSON.stringify(allAudits)).not.toContain(plaintextOobCode);

    // 3. ZERO messages exposed on Agent API `/v1/messages`
    const agentMsgsRes = await fetch(
      `${h.baseUrl}${AGENT_API_V1_PATHS.messagesList}?accountId=acct-1`,
      { headers: { authorization: `Bearer ${readTok.token}` } },
    );
    expect(agentMsgsRes.status).toBe(200);
    const agentMsgs = (await agentMsgsRes.json()) as { messages: unknown[] };
    expect(agentMsgs.messages).toHaveLength(0);
  });

  it('enforces anti-forgery origin tagging (H1) across accounts and prevents malicious messageId reuse from forging origin gateway', async () => {
    const h = await setup();
    const slotPersonal = await h.connectSlot('slot-1');
    const slotBot = await h.connectSlot('slot-2');

    const personalPn = '15550001111@s.whatsapp.net';
    const personalLid = '10001111@lid';
    const botPn = '15550002222@s.whatsapp.net';
    const botLid = '20002222@lid';
    const evePn = '15559998888@s.whatsapp.net';
    const groupJid = '120363999001@g.us';

    h.broker.core.ownerAddAccount({
      id: 'personal',
      slotId: 'slot-1',
      pnJid: personalPn,
      lidJid: personalLid,
    });
    h.broker.core.ownerAddAccount({
      id: 'bot',
      slotId: 'slot-2',
      pnJid: botPn,
      lidJid: botLid,
    });

    const addAlias = async (
      accountId: string,
      alias: string,
      jid: string,
      type: 'dm' | 'group',
      altJids?: string[],
    ) => {
      const params = {
        accountId,
        alias,
        jid,
        ...(altJids !== undefined ? { altJids } : {}),
        type,
        displayName: alias,
        allowlisted: true,
      };
      return h.broker.core.ownerAddAlias({
        ...params,
        stepUp: await createStepUpCred(h.socketPath, 'alias:add', params),
      });
    };

    const personalGrp = await addAlias('personal', 'shared-grp', groupJid, 'group');
    const botGrp = await addAlias('bot', 'shared-grp', groupJid, 'group');
    await addAlias('bot', 'personal-dm', personalPn, 'dm', [personalLid]);
    await addAlias('bot', 'eve-dm', evePn, 'dm');

    const polParams = {
      accountId: 'personal',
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
      name: 'personal-sender',
      accountIds: ['personal'],
      scopes: ['send:text' as const],
      expiresAt: null,
    };
    const tok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    const mParams = {
      accountId: 'personal',
      tokenIds: [tok.record.id],
      aliasIds: [personalGrp.id],
      actions: ['send:text' as const],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'auto' as const,
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // Dispatch a real gateway message from `personal` to `shared-grp`
    const outboxRow = h.broker.store.outbox.create({
      accountId: 'personal',
      aliasId: personalGrp.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'origin-real-1',
      payload: { action: 'send:text', text: 'Real gateway message' },
    });
    await h.broker.core.dispatchQueuedOutbox();
    const dispatched = h.broker.store.outbox.getById(outboxRow.id);
    expect(dispatched?.status).toBe('dispatched');
    const gatewayMsgId = dispatched?.messageId ?? '';
    expect(gatewayMsgId.length).toBeGreaterThan(0);

    // 1. Malicious contact `eve` reuses `gatewayMsgId` in a DM to `bot` -> MUST stay origin: 'device'!
    slotBot.emitEvent({
      type: 'event',
      slotId: 'slot-2',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: gatewayMsgId,
        remoteJid: evePn,
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Spoofed ID from Eve DM' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('bot', gatewayMsgId) !== null);
    expect(h.broker.store.messages.getByMessageId('bot', gatewayMsgId)?.origin).toBe('device');

    // Also test group spoofing with a second dispatched gateway message
    const outboxRow2 = h.broker.store.outbox.create({
      accountId: 'personal',
      aliasId: personalGrp.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'origin-real-2',
      payload: { action: 'send:text', text: 'Second real gateway message' },
    });
    await h.broker.core.dispatchQueuedOutbox();
    const gatewayMsgId2 = h.broker.store.outbox.getById(outboxRow2.id)?.messageId ?? '';

    // 2. Malicious contact `eve` reuses `gatewayMsgId2` inside `shared-grp` observed by `bot` -> MUST stay 'device'!
    slotBot.emitEvent({
      type: 'event',
      slotId: 'slot-2',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: gatewayMsgId2,
        remoteJid: groupJid,
        participantJid: evePn,
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Spoofed ID from Eve in group' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('bot', gatewayMsgId2) !== null);
    expect(h.broker.store.messages.getByMessageId('bot', gatewayMsgId2)?.origin).toBe('device');

    // 3. Legitimate cross-account observation by `bot` in `shared-grp` where participant is `personal`'s LID -> origin: 'gateway'!
    const outboxRow3 = h.broker.store.outbox.create({
      accountId: 'personal',
      aliasId: personalGrp.id,
      tokenId: tok.record.id,
      mandateId: mandate.id,
      action: 'send:text',
      initialStatus: 'queued',
      idempotencyKey: 'origin-real-3',
      payload: { action: 'send:text', text: 'Genuine cross-account group msg' },
    });
    await h.broker.core.dispatchQueuedOutbox();
    const gatewayMsgId3 = h.broker.store.outbox.getById(outboxRow3.id)?.messageId ?? '';

    slotBot.emitEvent({
      type: 'event',
      slotId: 'slot-2',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: gatewayMsgId3,
        remoteJid: groupJid,
        participantJid: '10001111:4@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Genuine cross-account group msg' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('bot', gatewayMsgId3) !== null);
    const botObserved = h.broker.store.messages.getByMessageId('bot', gatewayMsgId3);
    expect(botObserved?.origin).toBe('gateway');
    expect(botObserved?.aliasId).toBe(botGrp.id);

    // 4. Legitimate same-account echo (`fromMe: true` on `personal`) -> origin: 'gateway'
    slotPersonal.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: gatewayMsgId3,
        remoteJid: groupJid,
        fromMe: true,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Same-account echo' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('personal', gatewayMsgId3) !== null);
    expect(h.broker.store.messages.getByMessageId('personal', gatewayMsgId3)?.origin).toBe('gateway');

    // 5. Device-originated `fromMe: true` message NOT in outbox -> origin: 'device'
    slotPersonal.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'PHONE-SENT-MSG-1',
        remoteJid: groupJid,
        fromMe: true,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Typed on phone' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('personal', 'PHONE-SENT-MSG-1') !== null);
    expect(h.broker.store.messages.getByMessageId('personal', 'PHONE-SENT-MSG-1')?.origin).toBe('device');
  });

  it('unifies DM chats via (remoteJid, remoteJidAlt), resolves group participantAliasId via LID/PN, and drops self-chat via remoteJidAlt', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');

    const selfPn = '15550001111@s.whatsapp.net';
    const selfLid = '11110000@lid';
    const florPn = '5491112345678@s.whatsapp.net';
    const florLid = '987654321@lid';
    const mateoPn = '5491199998888@s.whatsapp.net';
    const groupJid = '120363123456@g.us';

    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      slotId: 'slot-1',
      pnJid: selfPn,
      lidJid: selfLid,
    });

    const florParams = {
      accountId: 'acct-1',
      alias: 'flor',
      jid: florPn,
      altJids: [florLid],
      type: 'dm' as const,
      displayName: 'Flor',
      allowlisted: true,
    };
    const flor = h.broker.core.ownerAddAlias({
      ...florParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', florParams),
    });

    const mateoParams = {
      accountId: 'acct-1',
      alias: 'mateo',
      jid: mateoPn,
      type: 'dm' as const,
      displayName: 'Mateo',
      allowlisted: true,
    };
    h.broker.core.ownerAddAlias({
      ...mateoParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', mateoParams),
    });

    const grpParams = {
      accountId: 'acct-1',
      alias: 'family',
      jid: groupJid,
      type: 'group' as const,
      displayName: 'Family',
      allowlisted: true,
    };
    const grp = h.broker.core.ownerAddAlias({
      ...grpParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', grpParams),
    });

    // 1. DM arriving with LID device suffix unifies to Flor's aliasId
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'dm-lid-1',
        remoteJid: '987654321:3@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'DM via LID' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('acct-1', 'dm-lid-1') !== null);
    expect(h.broker.store.messages.getByMessageId('acct-1', 'dm-lid-1')?.aliasId).toBe(flor.id);

    // 2. DM arriving with unknown remoteJid + Flor's PN in remoteJidAlt unifies to Flor
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'dm-alt-2',
        remoteJid: '55555555@lid',
        remoteJidAlt: florPn,
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'DM via remoteJidAlt' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('acct-1', 'dm-alt-2') !== null);
    expect(h.broker.store.messages.getByMessageId('acct-1', 'dm-alt-2')?.aliasId).toBe(flor.id);

    // 3. Self-chat drop via remoteJidAlt (even if remoteJid is non-self!) -> MUST be dropped before storage
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'self-via-alt-1',
        remoteJid: florPn,
        remoteJidAlt: '11110000:7@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'OOB secret in remoteJidAlt self-chat' }),
        hasMedia: false,
      },
    });

    // 4. Group message with Flor's LID in participantAltJid resolves participantAliasId -> flor.id
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'grp-part-1',
        remoteJid: groupJid,
        participantJid: '77777777@lid',
        participantAltJid: '987654321:2@lid',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Hello group' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('acct-1', 'grp-part-1') !== null);
    const grpMsg = h.broker.store.messages.getByMessageId('acct-1', 'grp-part-1');
    expect(grpMsg?.aliasId).toBe(grp.id);
    expect(grpMsg?.participantAliasId).toBe(flor.id);

    // 5. Group message with conflicting [participantJid -> flor, participantAltJid -> mateo] omits participantAliasId cleanly
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'grp-conflict-1',
        remoteJid: groupJid,
        participantJid: florPn,
        participantAltJid: mateoPn,
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'Conflicting participants' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => h.broker.store.messages.getByMessageId('acct-1', 'grp-conflict-1') !== null);
    expect(h.broker.store.messages.getByMessageId('acct-1', 'grp-conflict-1')?.participantAliasId).toBeUndefined();

    // Verify self-chat via remoteJidAlt was NEVER persisted
    expect(h.broker.store.messages.getByMessageId('acct-1', 'self-via-alt-1')).toBeNull();
  });

  it('enforces approval-burst rolling rate limits, skips rate-limited queued rows without cancelling, and drains automatically once window headroom frees up', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');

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
      name: 'burst-agent',
      accountIds: ['acct-1'],
      scopes: ['send:text' as const],
      expiresAt: null,
    };
    const tok = h.broker.core.ownerIssueToken({
      ...tokParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokParams),
    });

    // Mandate allows at most 2 sends per 60s rolling window
    const mParams = {
      accountId: 'acct-1',
      tokenIds: [tok.record.id],
      aliasIds: [alias.id],
      actions: ['send:text' as const],
      budgetTotal: 10,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      approvalMode: 'required' as const,
      rateLimit: { count: 2, periodSeconds: 60 },
    };
    const mandate = h.broker.core.ownerCreateMandate({
      ...mParams,
      stepUp: await createStepUpCred(h.socketPath, 'mandate:create', mParams),
    });

    // Seed 3 historical pending_approval rows spaced > 60s apart ~2 hours ago (outside each other's
    // and now's 60s rolling windows) to simulate an approval burst when approved simultaneously
    const basePastMs = Date.now() - 2 * 3_600_000;
    const rows = [1, 2, 3].map((i) =>
      h.broker.store.outbox.create({
        accountId: 'acct-1',
        aliasId: alias.id,
        tokenId: tok.record.id,
        mandateId: mandate.id,
        action: 'send:text',
        initialStatus: 'pending_approval',
        idempotencyKey: `burst-${i}`,
        payload: { action: 'send:text', text: `Burst message ${i}` },
        approvalReason: 'default_policy',
        now: new Date(basePastMs - (3 - i) * 120_000).toISOString(),
      }),
    );
    const [row1, row2, row3] = rows;
    if (row1 === undefined || row2 === undefined || row3 === undefined) {
      throw new Error('Expected 3 seeded outbox rows');
    }

    // Budget dropped 10 -> 7
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(7);

    // Owner approves all 3 simultaneously (approval burst!)
    for (const row of rows) {
      h.broker.store.outbox.approve(row.id, {
        reevaluate: (r) => h.broker.core.reevaluateOutboxRow('approve', r),
      });
    }

    // Dispatch pass: rows 1 & 2 claim (setting claimed_at = now) & dispatch; row 3 MUST skip without cancelling!
    await h.broker.core.dispatchQueuedOutbox();
    expect(h.broker.store.outbox.getById(row1.id)?.status).toBe('dispatched');
    expect(h.broker.store.outbox.getById(row2.id)?.status).toBe('dispatched');
    const deferredRow = h.broker.store.outbox.getById(row3.id);
    expect(deferredRow?.status).toBe('queued');
    expect(deferredRow?.cancelReason).toBeUndefined();
    expect(slot1.sentTexts).toHaveLength(2);
    // Budget MUST remain 7 (row 3 was NOT cancelled or refunded)
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(7);

    // Send-time synchronous rate limit: attempting a 4th send via Agent API fails with 429 ERR_RATE_LIMITED
    // without creating an outbox row or debiting budget!
    const rateLimitedSend = await fetch(`${h.baseUrl}${AGENT_API_V1_PATHS.sendText}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tok.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        accountId: 'acct-1',
        aliasId: alias.id,
        text: 'Blocked by rolling rate limit',
        idempotencyKey: 'burst-4-blocked',
        mandateId: mandate.id,
      }),
    });
    expect(rateLimitedSend.status).toBe(429);
    const rateLimitedBody = (await rateLimitedSend.json()) as { code: string; retryable: boolean };
    expect(rateLimitedBody.code).toBe('ERR_RATE_LIMITED');
    expect(rateLimitedBody.retryable).toBe(true);
    expect(h.broker.store.mandates.getById(mandate.id)?.budgetRemaining).toBe(7);

    // Backdate claimed_at on row 1 to 59.8s ago (200ms before the 60s window slot frees up)
    // and trigger one dispatch pass so BrokerCore arms the deferred dispatch timer for ~225ms!
    const almostExpired = new Date(Date.now() - 59_800).toISOString();
    h.broker.store.database.db
      .prepare('UPDATE outbox SET claimed_at = ? WHERE id = ?')
      .run(almostExpired, row1.id);

    await h.broker.core.dispatchQueuedOutbox();
    // Still queued immediately (window hasn't quite expired yet)
    expect(h.broker.store.outbox.getById(row3.id)?.status).toBe('queued');

    // Wait for the deferred dispatch timer to automatically drain row 3 without any manual call!
    await waitUntil(() => h.broker.store.outbox.getById(row3.id)?.status === 'dispatched', 2_000);
    expect(h.broker.store.outbox.getById(row3.id)?.status).toBe('dispatched');
    expect(slot1.sentTexts).toHaveLength(3);
  });
});
