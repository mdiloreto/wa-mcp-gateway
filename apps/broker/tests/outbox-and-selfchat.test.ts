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
});
