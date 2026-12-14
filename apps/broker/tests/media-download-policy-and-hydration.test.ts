import {
  GatewayError,
  MAX_AGENT_MEDIA_BYTES,
  agentDownloadByteCap,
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

  it('forwards altJids and fromMe to slotRpc.downloadMedia and never invokes fetchHistory', async () => {
    const { h, alias, token, pngBytes } = await setupWorld('all_except_blacklist');
    appendMediaMessage(h, alias.id, 'msg-inbound', '2026-06-01T10:00:00.000Z', 'inbound');
    appendMediaMessage(h, alias.id, 'msg-outbound', '2026-06-01T10:05:00.000Z', 'outbound');

    const downloadSpy = vi.spyOn(h.broker.slotRpc, 'downloadMedia').mockResolvedValue({
      bytes: pngBytes,
      mimeType: 'image/png',
      fileName: 'photo.png',
      sizeBytes: pngBytes.byteLength,
      sha256: 'ignored-by-validate',
    });
    const fetchHistorySpy = vi.spyOn(h.broker.slotRpc, 'fetchHistory');

    const inboundRes = await h.broker.core.agentDownloadMedia(token, {
      accountId: 'acct-1',
      messageId: 'msg-inbound',
    });
    expect(inboundRes.messageId).toBe('msg-inbound');
    expect(downloadSpy).toHaveBeenNthCalledWith(1, 'slot-1', {
      messageId: 'msg-inbound',
      remoteJid: alias.jid,
      altJids: ['112233445566@lid'],
      fromMe: false,
      maxBytes: agentDownloadByteCap('image/png'),
    });

    const outboundRes = await h.broker.core.agentDownloadMedia(token, {
      accountId: 'acct-1',
      messageId: 'msg-outbound',
    });
    expect(outboundRes.messageId).toBe('msg-outbound');
    expect(downloadSpy).toHaveBeenNthCalledWith(2, 'slot-1', {
      messageId: 'msg-outbound',
      remoteJid: alias.jid,
      altJids: ['112233445566@lid'],
      fromMe: true,
      maxBytes: MAX_AGENT_MEDIA_BYTES,
    });

    expect(fetchHistorySpy).not.toHaveBeenCalled();
  });

  it('propagates ERR_NOT_FOUND from slotRpc.downloadMedia without calling fetchHistory', async () => {
    const { h, alias, token } = await setupWorld('all_except_blacklist');
    appendMediaMessage(h, alias.id, 'msg-miss', '2026-06-01T10:00:00.000Z', 'inbound');

    const originalErr = new GatewayError('ERR_NOT_FOUND', 'Media message not found in transport cache');
    const downloadSpy = vi
      .spyOn(h.broker.slotRpc, 'downloadMedia')
      .mockRejectedValueOnce(originalErr);
    const fetchHistorySpy = vi.spyOn(h.broker.slotRpc, 'fetchHistory');

    await expect(
      h.broker.core.agentDownloadMedia(token, {
        accountId: 'acct-1',
        messageId: 'msg-miss',
      }),
    ).rejects.toBe(originalErr);
    expect(downloadSpy).toHaveBeenCalledTimes(1);
    expect(fetchHistorySpy).not.toHaveBeenCalled();
  });
});
