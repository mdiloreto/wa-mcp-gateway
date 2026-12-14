import {
  GatewayError,
  sanitizeUntrustedInboundFields,
} from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createStepUpCred,
  createTestBroker,
  createValidPngBytes,
  type TestBrokerHarness,
} from './helpers.js';

describe('Broker agentDownloadMedia: open-read policy & cache-miss hydration', () => {
  const harnesses: TestBrokerHarness[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  async function setupWorld(readMode: 'whitelist' | 'all_except_blacklist') {
    const h = await createTestBroker();
    harnesses.push(h);
    await h.initPassphrase();

    const pngBytes = createValidPngBytes(1_024);
    await h.connectSlot('slot-1', {
      onDownloadMedia: () => ({
        bytes: pngBytes,
        mimeType: 'image/png',
        fileName: 'photo.png',
      }),
    });

    h.broker.core.ownerAddAccount({
      id: 'acct-1',
      displayName: 'Account One',
      slotId: 'slot-1',
      pnJid: '15550001111@s.whatsapp.net',
      lidJid: '998877665544@lid',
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

    if (readMode === 'all_except_blacklist') {
      const updateParams = {
        accountId: 'acct-1',
        readMode: 'all_except_blacklist' as const,
      };
      h.broker.core.ownerUpdateAccount({
        ...updateParams,
        stepUp: await createStepUpCred(h.socketPath, 'account:update', updateParams),
      });
    }

    const aliasParams = {
      accountId: 'acct-1',
      alias: 'alice',
      jid: '15552223333@s.whatsapp.net',
      altJids: ['112233445566@lid'],
      type: 'dm' as const,
      displayName: 'Alice',
    };
    const alias = h.broker.core.ownerAddAlias({
      ...aliasParams,
      stepUp: await createStepUpCred(h.socketPath, 'alias:add', aliasParams),
    });

    const tokenParams = {
      name: 'download-agent',
      accountIds: ['acct-1'],
      scopes: ['read' as const, 'media:download' as const],
      permissionTier: 'L1' as const,
      expiresAt: null,
    };
    const issued = h.broker.core.ownerIssueToken({
      ...tokenParams,
      stepUp: await createStepUpCred(h.socketPath, 'token:issue', tokenParams),
    });

    return { h, alias, token: issued.record, pngBytes };
  }

  function appendMediaMessage(
    h: TestBrokerHarness,
    aliasId: string,
    messageId: string,
    timestamp: string,
    direction: 'inbound' | 'outbound' = 'inbound',
  ) {
    h.broker.store.messages.append({
      accountId: 'acct-1',
      aliasId,
      messageId,
      direction,
      timestamp,
      media: {
        hasMedia: true,
        mimeType: 'image/png',
        sizeBytes: 1_024,
      },
      fields: sanitizeUntrustedInboundFields({
        caption: 'photo',
      }),
    });
  }

  it('succeeds on readMode all_except_blacklist without a mandate and still hides blacklisted aliases oracle-free', async () => {
    const { h, alias, token, pngBytes } = await setupWorld('all_except_blacklist');
    appendMediaMessage(h, alias.id, 'msg-open-1', '2026-06-01T10:00:00.000Z');

    const res = await h.broker.core.agentDownloadMedia(token, {
      accountId: 'acct-1',
      messageId: 'msg-open-1',
    });
    expect(res.messageId).toBe('msg-open-1');
    expect(res.mimeType).toBe('image/png');
    expect(res.sizeBytes).toBe(pngBytes.byteLength);

    // Adding a read blacklist entry must hide the alias with oracle-free ERR_NOT_FOUND
    h.broker.core.ownerAddBlacklist({
      accountId: 'acct-1',
      aliasId: alias.id,
      scope: 'read',
      reason: 'block test',
    });

    await expect(
      h.broker.core.agentDownloadMedia(token, {
        accountId: 'acct-1',
        messageId: 'msg-open-1',
      }),
    ).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
      message: 'Requested resource was not found',
    });
  });

  it('denies on readMode whitelist without a mandate', async () => {
    const { h, alias, token } = await setupWorld('whitelist');
    appendMediaMessage(h, alias.id, 'msg-wl-1', '2026-06-01T10:00:00.000Z');

    await expect(
      h.broker.core.agentDownloadMedia(token, {
        accountId: 'acct-1',
        messageId: 'msg-wl-1',
      }),
    ).rejects.toMatchObject({
      code: 'ERR_POLICY_DENIED',
    });
  });

  it('hydrates via fetchHistory with the next newer message anchor on ERR_NOT_FOUND and succeeds on retry', async () => {
    const { h, alias, token, pngBytes } = await setupWorld('all_except_blacklist');
    appendMediaMessage(h, alias.id, 'msg-target', '2026-06-01T10:00:00.000Z', 'inbound');
    h.broker.store.messages.append({
      accountId: 'acct-1',
      aliasId: alias.id,
      messageId: 'msg-newer',
      direction: 'outbound',
      timestamp: '2026-06-01T10:05:00.000Z',
      fields: sanitizeUntrustedInboundFields({ text: 'newer reply' }),
    });

    const downloadSpy = vi
      .spyOn(h.broker.slotRpc, 'downloadMedia')
      .mockRejectedValueOnce(new GatewayError('ERR_NOT_FOUND', 'Message not in slot cache'))
      .mockResolvedValueOnce({
        bytes: pngBytes,
        mimeType: 'image/png',
        fileName: 'photo.png',
        sizeBytes: pngBytes.byteLength,
        sha256: 'ignored-by-validate',
      });
    const fetchHistorySpy = vi
      .spyOn(h.broker.slotRpc, 'fetchHistory')
      .mockResolvedValueOnce({ received: 5, timedOut: false });

    const res = await h.broker.core.agentDownloadMedia(token, {
      accountId: 'acct-1',
      messageId: 'msg-target',
    });

    expect(res.messageId).toBe('msg-target');
    expect(downloadSpy).toHaveBeenCalledTimes(2);
    expect(fetchHistorySpy).toHaveBeenCalledTimes(1);
    expect(fetchHistorySpy).toHaveBeenCalledWith('slot-1', {
      remoteJid: alias.jid,
      altJids: ['112233445566@lid'],
      count: 20,
      anchor: {
        messageId: 'msg-newer',
        fromMe: true,
        timestampMs: Date.parse('2026-06-01T10:05:00.000Z'),
      },
    });
  });

  it('uses a synthetic anchor when the target is the newest stored message', async () => {
    const { h, alias, token, pngBytes } = await setupWorld('all_except_blacklist');
    const targetTs = '2026-06-01T10:00:00.000Z';
    appendMediaMessage(h, alias.id, 'msg-newest', targetTs, 'inbound');

    const downloadSpy = vi
      .spyOn(h.broker.slotRpc, 'downloadMedia')
      .mockRejectedValueOnce(new GatewayError('ERR_NOT_FOUND', 'Message not in slot cache'))
      .mockResolvedValueOnce({
        bytes: pngBytes,
        mimeType: 'image/png',
        fileName: 'photo.png',
        sizeBytes: pngBytes.byteLength,
        sha256: 'ignored-by-validate',
      });
    const fetchHistorySpy = vi
      .spyOn(h.broker.slotRpc, 'fetchHistory')
      .mockResolvedValueOnce({ received: 2, timedOut: false });

    const res = await h.broker.core.agentDownloadMedia(token, {
      accountId: 'acct-1',
      messageId: 'msg-newest',
    });

    expect(res.messageId).toBe('msg-newest');
    expect(downloadSpy).toHaveBeenCalledTimes(2);
    expect(fetchHistorySpy).toHaveBeenCalledTimes(1);
    const callArgs = fetchHistorySpy.mock.calls[0]?.[1];
    expect(callArgs?.remoteJid).toBe(alias.jid);
    expect(callArgs?.count).toBe(20);
    expect(callArgs?.anchor.fromMe).toBe(true);
    expect(callArgs?.anchor.messageId).toMatch(/^[0-9A-F]{20}$/);
    expect(callArgs?.anchor.timestampMs).toBeGreaterThanOrEqual(Date.parse(targetTs) + 60_000);
  });

  it('propagates original ERR_NOT_FOUND if fetchHistory fails or retry still returns ERR_NOT_FOUND', async () => {
    const { h, alias, token } = await setupWorld('all_except_blacklist');
    appendMediaMessage(h, alias.id, 'msg-fail-1', '2026-06-01T10:00:00.000Z', 'inbound');

    const originalErr = new GatewayError('ERR_NOT_FOUND', 'Original cache miss');
    const downloadSpy = vi
      .spyOn(h.broker.slotRpc, 'downloadMedia')
      .mockRejectedValueOnce(originalErr);
    const fetchHistorySpy = vi
      .spyOn(h.broker.slotRpc, 'fetchHistory')
      .mockRejectedValueOnce(new GatewayError('ERR_TRANSPORT_DISCONNECTED', 'History fetch failed'));

    await expect(
      h.broker.core.agentDownloadMedia(token, {
        accountId: 'acct-1',
        messageId: 'msg-fail-1',
      }),
    ).rejects.toBe(originalErr);
    expect(downloadSpy).toHaveBeenCalledTimes(1);
    expect(fetchHistorySpy).toHaveBeenCalledTimes(1);

    // Retry still returning ERR_NOT_FOUND propagates ERR_NOT_FOUND
    downloadSpy.mockReset();
    fetchHistorySpy.mockReset();
    downloadSpy
      .mockRejectedValueOnce(new GatewayError('ERR_NOT_FOUND', 'First miss'))
      .mockRejectedValueOnce(new GatewayError('ERR_NOT_FOUND', 'Second miss'));
    fetchHistorySpy.mockResolvedValueOnce({ received: 0, timedOut: false });

    await expect(
      h.broker.core.agentDownloadMedia(token, {
        accountId: 'acct-1',
        messageId: 'msg-fail-1',
      }),
    ).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
      message: 'Second miss',
    });
    expect(downloadSpy).toHaveBeenCalledTimes(2);
    expect(fetchHistorySpy).toHaveBeenCalledTimes(1);
  });
});
