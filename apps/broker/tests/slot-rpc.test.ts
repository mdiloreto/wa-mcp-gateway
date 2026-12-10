import { createHash } from 'node:crypto';
import { createConnection } from 'node:net';
import { Readable } from 'node:stream';
import { encodeBlobChunkFrame, sanitizeUntrustedInboundFields } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  FakeSlotRpcClient,
  createTestBroker,
  createValidPdfBytes,
  createValidPngBytes,
  waitUntil,
  type TestBrokerHarness,
} from './helpers.js';

describe('Per-slot Transport RPC HMAC-SHA256 server & blobStream transfers', () => {
  const harnesses: TestBrokerHarness[] = [];

  async function setup(): Promise<TestBrokerHarness> {
    const h = await createTestBroker();
    harnesses.push(h);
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

  it('rejects invalid HMAC secret, wrong slotId claim, and unauthenticated binary frames', async () => {
    const h = await setup();
    const ep1 = h.broker.slotRpc.getSlotEndpoint('slot-1');
    expect(ep1).not.toBeNull();
    if (ep1 === null) {
      return;
    }

    // Wrong HMAC secret is rejected
    await expect(
      FakeSlotRpcClient.connect({
        host: ep1.host,
        port: ep1.port,
        slotId: 'slot-1',
        secret: 'totally-wrong-secret',
      }),
    ).rejects.toThrow(/ERR_UNAUTHORIZED/);
    expect(h.broker.slotRpc.isSlotOnline('slot-1')).toBe(false);

    // Valid secret for slot-2 presented on slot-1 listener is rejected
    await expect(
      FakeSlotRpcClient.connect({
        host: ep1.host,
        port: ep1.port,
        slotId: 'slot-1',
        claimedSlotId: 'slot-2',
        secret: 'secret-slot-2-hex-fedcba9876543210',
      }),
    ).rejects.toThrow(/ERR_UNAUTHORIZED/);

    // Binary blobChunk before handshake completion is rejected
    await new Promise<void>((resolve) => {
      const rawSocket = createConnection({ host: ep1.host, port: ep1.port }, () => {
        rawSocket.resume();
        rawSocket.write(
          encodeBlobChunkFrame({
            header: { streamId: 'unauth', seq: 0, final: true, byteLength: 3 },
            data: new Uint8Array([1, 2, 3]),
          }),
        );
      });
      rawSocket.on('close', () => {
        resolve();
      });
    });

    // Security violations are recorded in audit log
    const events = h.broker.store.audit.list();
    expect(events.some((e) => e.eventType === 'slot_rpc_handshake_failed')).toBe(true);
    expect(events.some((e) => e.eventType === 'slot_rpc_unauthenticated_frame')).toBe(true);
  });

  it('binds push event identity strictly to authenticated slot secret and rejects spoofing', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');
    await h.connectSlot('slot-2');

    // Create two accounts bound to slot-1 and slot-2 with aliases
    h.broker.core.ownerAddAccount({ id: 'acct-1', slotId: 'slot-1' });
    h.broker.core.ownerAddAccount({ id: 'acct-2', slotId: 'slot-2' });
    const alias2 = h.broker.store.aliases.create({
      accountId: 'acct-2',
      alias: 'bob',
      jid: '15553334444@s.whatsapp.net',
      type: 'dm',
      displayName: 'Bob',
      allowlisted: true,
    });

    // Authenticated slot-1 attempts to spoof a push event claiming slotId: 'slot-2'
    slot1.emitEvent({
      type: 'event',
      slotId: 'slot-2',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'spoof-msg-1',
        remoteJid: '15553334444@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'spoofed!' }),
        hasMedia: false,
      },
    });

    // Authenticated slot-1 attempts to inject undeclared `accountId` field on a push event
    slot1.sendRawControlFrame({
      type: 'event',
      slotId: 'slot-1',
      accountId: 'acct-2',
      event: 'inboundMessage',
      payload: {
        messageId: 'spoof-msg-2',
        remoteJid: '15553334444@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'extra-field!' }),
        hasMedia: false,
      },
    });

    await new Promise((r) => setTimeout(r, 80));

    // Zero messages stored on acct-2
    const acct2Msgs = h.broker.store.messages.list({ accountId: 'acct-2', aliasId: alias2.id });
    expect(acct2Msgs.messages).toHaveLength(0);

    // Violations audited as slot_rpc_slot_spoof
    const spoofAudits = h.broker.store.audit.list({ eventType: 'slot_rpc_slot_spoof' });
    expect(spoofAudits.length).toBeGreaterThanOrEqual(2);
  });

  it('streams multi-chunk <=64 KiB blobStream frames for sendMedia and downloadMedia and verifies SHA-256', async () => {
    const h = await setup();

    // Multi-chunk payloads (> 150 KiB -> >= 3 chunks of 64 KiB)
    const largePdf = createValidPdfBytes(150_000);
    const largePdfSha = createHash('sha256').update(largePdf).digest('hex');

    const largePng = createValidPngBytes(140_000);
    const largePngSha = createHash('sha256').update(largePng).digest('hex');

    let corruptDigest = false;
    const slot1 = await h.connectSlot('slot-1', {
      onDownloadMedia: () => ({
        bytes: largePng,
        mimeType: 'image/png',
        fileName: 'big.png',
        ...(corruptDigest ? { overrideSha256: '0'.repeat(64) } : {}),
      }),
    });

    // Test sendMedia streaming
    const mediaStream = Readable.from([largePdf.subarray(0, 50_000), largePdf.subarray(50_000)]) as AsyncIterable<Uint8Array>;

    const sendRes = await h.broker.slotRpc.sendMedia(
      'slot-1',
      {
        outboxId: 'obx-media-1',
        messageId: 'msg-media-1',
        recipientJid: '15552223333@s.whatsapp.net',
        sha256: largePdfSha,
        mimeType: 'application/pdf',
        fileName: 'report.pdf',
        sizeBytes: largePdf.byteLength,
      },
      mediaStream,
    );
    expect(sendRes).toEqual({ outcome: 'written' });
    expect(slot1.sentMedias).toHaveLength(1);
    expect(slot1.sentMedias[0]?.sha256).toBe(largePdfSha);
    expect(slot1.sentMedias[0]?.bytes.byteLength).toBe(largePdf.byteLength);
    expect(slot1.sentMedias[0]?.chunkCount).toBeGreaterThanOrEqual(3);

    // Test downloadMedia streaming
    const downloaded = await h.broker.slotRpc.downloadMedia('slot-1', {
      messageId: 'in-media-1',
      remoteJid: '15552223333@s.whatsapp.net',
      maxBytes: 4 * 1024 * 1024,
    });
    expect(downloaded.sha256).toBe(largePngSha);
    expect(downloaded.sizeBytes).toBe(largePng.byteLength);
    expect(downloaded.bytes.equals(largePng)).toBe(true);

    // Corrupted SHA-256 metadata fails closed with ERR_MEDIA_INVALID
    corruptDigest = true;
    await expect(
      h.broker.slotRpc.downloadMedia('slot-1', {
        messageId: 'in-media-2',
        remoteJid: '15552223333@s.whatsapp.net',
        maxBytes: 4 * 1024 * 1024,
      }),
    ).rejects.toMatchObject({ code: 'ERR_MEDIA_INVALID' });
  });

  it('logs and survives a throwing transport event handler without logging the payload', async () => {
    const h = await setup();
    const slot = await h.connectSlot('slot-1');
    const throwing = vi.spyOn(h.broker.core, 'handleTransportEvent').mockImplementation(() => {
      throw new Error('boom-handler');
    });

    slot.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'throw-1',
        remoteJid: '15553334444@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'DO-NOT-LOG-PAYLOAD' }),
        hasMedia: false,
      },
    });

    const isFailureLog = (line: string): boolean => {
      try {
        const parsed = JSON.parse(line) as Record<string, unknown>;
        return parsed.msg === 'Failed to handle transport event';
      } catch {
        return false;
      }
    };
    await waitUntil(() => h.logLines.some(isFailureLog), 2_000);

    const failureLine = h.logLines.find(isFailureLog);
    expect(failureLine).toBeDefined();
    const parsed = JSON.parse(failureLine ?? '{}') as Record<string, unknown>;
    expect(parsed.slotId).toBe('slot-1');
    expect(parsed.event).toBe('inboundMessage');
    expect(parsed.err).toContain('boom-handler');
    expect(failureLine).not.toContain('DO-NOT-LOG-PAYLOAD');
    expect(failureLine).not.toContain('throw-1');

    // Broker keeps running: slot stays online and later events reach the (restored) handler.
    throwing.mockRestore();
    expect(h.broker.slotRpc.isSlotOnline('slot-1')).toBe(true);
    expect(h.broker.core.getHealth()).toBeDefined();
    const restored = vi.spyOn(h.broker.core, 'handleTransportEvent');
    slot.emitEvent({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      timestamp: new Date().toISOString(),
      payload: {
        messageId: 'after-throw-1',
        remoteJid: '15553334444@s.whatsapp.net',
        fromMe: false,
        timestamp: new Date().toISOString(),
        fields: sanitizeUntrustedInboundFields({ text: 'after' }),
        hasMedia: false,
      },
    });
    await waitUntil(() => restored.mock.calls.length >= 1, 2_000);
    expect(restored.mock.calls.length).toBeGreaterThanOrEqual(1);
    expect(h.broker.slotRpc.isSlotOnline('slot-1')).toBe(true);
  });
  it('does not swallow a throwing handler for account-state events (disconnect, connected)', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    vi.spyOn(h.broker.core, 'handleTransportEvent').mockImplementation(() => {
      throw new Error('boom-account-state');
    });
    // The slot server invokes this callback synchronously from its socket data listener,
    // so a rethrow there is an uncaught exception, never a logged-and-ignored error.
    const onEvent = (
      h.broker.slotRpc as unknown as {
        onEvent: (slotId: string, event: unknown) => void;
      }
    ).onEvent;
    const timestamp = new Date().toISOString();
    expect(() => {
      onEvent('slot-1', {
        type: 'event',
        slotId: 'slot-1',
        event: 'disconnect',
        timestamp,
        payload: {
          disconnect: {
            code: 401,
            rawCode: 401,
            reason: 'logged_out',
            action: 'halt_quarantine_unlink',
            ownerAlert: true,
          },
          quarantined: true,
        },
      });
    }).toThrow('boom-account-state');
    expect(() => {
      onEvent('slot-1', {
        type: 'event',
        slotId: 'slot-1',
        event: 'connected',
        timestamp,
        payload: { pnJid: '15553334444@s.whatsapp.net' },
      });
    }).toThrow('boom-account-state');
    expect(h.logLines.some((l) => l.includes('Failed to handle transport event'))).toBe(false);
  });

  it('logs a throwing receipt handler without the payload and does not throw out of onEvent', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    vi.spyOn(h.broker.core, 'handleTransportEvent').mockImplementation(() => {
      throw new Error('boom-receipt');
    });
    const onEvent = (
      h.broker.slotRpc as unknown as {
        onEvent: (slotId: string, event: unknown) => void;
      }
    ).onEvent;
    expect(() => {
      onEvent('slot-1', {
        type: 'event',
        slotId: 'slot-1',
        event: 'receipt',
        timestamp: new Date().toISOString(),
        payload: {
          messageId: 'receipt-secret-id',
          remoteJid: '15553334444@s.whatsapp.net',
          status: 'delivered',
          timestamp: new Date().toISOString(),
        },
      });
    }).not.toThrow();

    const failureLine = h.logLines.find((l) => l.includes('Failed to handle transport event'));
    expect(failureLine).toBeDefined();
    const parsed = JSON.parse(failureLine ?? '{}') as Record<string, unknown>;
    expect(parsed.slotId).toBe('slot-1');
    expect(parsed.event).toBe('receipt');
    expect(parsed.err).toContain('boom-receipt');
    expect(failureLine).not.toContain('receipt-secret-id');
    expect(failureLine).not.toContain('15553334444');
  });
});
