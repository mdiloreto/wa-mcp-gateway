import { describe, expect, it } from 'vitest';
import {
  AGENT_API_V1_PATHS,
  AGENT_API_V1_ROUTES,
  GatewayError,
  RPC_BLOB_CHUNK_BYTES,
  RPC_COMMAND_NAMES,
  RPC_EVENT_NAMES,
  RPC_FRAME_TYPE_CONTROL,
  RPC_MAX_CONTROL_FRAME_BYTES,
  RpcCommandRequestSchema,
  RpcCommandResponseSchema,
  RpcFrameDecoder,
  RpcHandshakeChallengeSchema,
  RpcHandshakeResponseSchema,
  RpcPushEventSchema,
  TransportConnectedEventPayloadSchema,
  TransportCreateGroupInputSchema,
  TransportCreateGroupResultSchema,
  TransportFetchHistoryInputSchema,
  TransportFetchHistoryResultSchema,
  TransportInboundMessageEventPayloadSchema,
  TransportKnownChatsEventPayloadSchema,
  TransportPushEventSchema,
  TransportSendMediaPayloadSchema,
  buildOutboxCancelPath,
  buildOutboxStatusPath,
  classifyDisconnectCode,
  computeHandshakeHmac,
  encodeBlobChunkFrame,
  encodeControlFrame,
  sanitizeMenuOptions,
  sanitizeUntrustedInboundFields,
  verifyHandshakeHmac,
} from '../src/index.js';

const SAMPLE_SHA256 = 'a'.repeat(64);

describe('AccountTransport contract, DisconnectReason taxonomy, RPC framing, and Agent HTTP API', () => {
  it('accepts streamed media payload and rejects undeclared filePath field', () => {
    const valid = TransportSendMediaPayloadSchema.safeParse({
      outboxId: 'out-1',
      messageId: '3EB01234567890ABCDEF',
      recipientJid: '15551234567@s.whatsapp.net',
      blobStream: (async function* () {
        await Promise.resolve();
        yield new Uint8Array([1, 2, 3]);
      })(),
      sha256: SAMPLE_SHA256,
      mimeType: 'application/pdf',
      fileName: 'invoice.pdf',
      sizeBytes: 3,
    });
    expect(valid.success).toBe(true);

    const withFilePath = TransportSendMediaPayloadSchema.safeParse({
      outboxId: 'out-1',
      messageId: '3EB01234567890ABCDEF',
      recipientJid: '15551234567@s.whatsapp.net',
      blobStream: null,
      sha256: SAMPLE_SHA256,
      mimeType: 'application/pdf',
      fileName: 'invoice.pdf',
      sizeBytes: 3,
      filePath: '/etc/passwd',
    });
    expect(withFilePath.success).toBe(false);
  });

  it('classifies every disconnect status code according to the taxonomy', () => {
    expect(classifyDisconnectCode(515)).toMatchObject({
      code: 515,
      action: 'reconnect_clean',
      ownerAlert: false,
    });
    for (const backoffCode of [408, 428, 503]) {
      expect(classifyDisconnectCode(backoffCode)).toMatchObject({
        code: backoffCode,
        action: 'reconnect_backoff',
        ownerAlert: false,
      });
    }
    for (const haltCode of [440, 403, 411, 500]) {
      expect(classifyDisconnectCode(haltCode)).toMatchObject({
        code: haltCode,
        action: 'halt_alert',
        ownerAlert: true,
      });
    }
    expect(classifyDisconnectCode(401)).toMatchObject({
      code: 401,
      action: 'halt_quarantine_unlink',
      ownerAlert: true,
    });
    expect(classifyDisconnectCode(499)).toMatchObject({
      code: 'unknown',
      rawCode: 499,
      action: 'halt_alert',
      ownerAlert: true,
    });
    expect(classifyDisconnectCode(undefined)).toMatchObject({
      code: 'unknown',
      action: 'halt_alert',
      ownerAlert: true,
    });
  });

  it('encodes and decodes control frames and 64 KiB blobStream chunks across fragmented reads', () => {
    const decoder = new RpcFrameDecoder();
    const controlMsg = { type: 'command', requestId: 'req-1', command: 'wipeAuth', params: {} };
    const controlFrame = encodeControlFrame(controlMsg);

    const chunkBytes = new Uint8Array(RPC_BLOB_CHUNK_BYTES);
    chunkBytes.fill(0x42);
    const blobFrame = encodeBlobChunkFrame({
      header: {
        streamId: 'stream-1',
        seq: 0,
        final: true,
        byteLength: chunkBytes.byteLength,
      },
      data: chunkBytes,
    });

    const combined = Buffer.concat([controlFrame, blobFrame]);
    const decoded = [];
    // Feed in small 7-byte slices to test incremental reassembly
    for (let offset = 0; offset < combined.byteLength; offset += 7) {
      decoded.push(...decoder.push(combined.subarray(offset, offset + 7)));
    }

    expect(decoded).toHaveLength(2);
    expect(decoded[0]).toEqual({ kind: 'control', payload: controlMsg });
    expect(decoded[1]?.kind).toBe('blobChunk');
    if (decoded[1]?.kind === 'blobChunk') {
      expect(decoded[1].chunk.header).toEqual({
        streamId: 'stream-1',
        seq: 0,
        final: true,
        byteLength: RPC_BLOB_CHUNK_BYTES,
      });
      expect(decoded[1].chunk.data.byteLength).toBe(RPC_BLOB_CHUNK_BYTES);
      expect(decoded[1].chunk.data[0]).toBe(0x42);
    }
  });

  it('rejects oversized RPC control frames (> 1 MiB) from header alone with ERR_PAYLOAD_TOO_LARGE', () => {
    const decoder = new RpcFrameDecoder();
    const oversizedHeader = Buffer.alloc(5);
    oversizedHeader.writeUInt8(RPC_FRAME_TYPE_CONTROL, 0);
    oversizedHeader.writeUInt32BE(RPC_MAX_CONTROL_FRAME_BYTES + 1, 1);

    try {
      decoder.push(oversizedHeader);
      expect.unreachable('should have thrown ERR_PAYLOAD_TOO_LARGE');
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe('ERR_PAYLOAD_TOO_LARGE');
    }

    // Encoder also enforces > 1 MiB control frame and > 64 KiB blob chunk caps
    expect(() => encodeControlFrame({ big: 'x'.repeat(RPC_MAX_CONTROL_FRAME_BYTES) })).toThrow(
      GatewayError,
    );
    expect(() =>
      encodeBlobChunkFrame({
        header: {
          streamId: 's',
          seq: 0,
          final: true,
          byteLength: RPC_BLOB_CHUNK_BYTES + 1,
        },
        data: new Uint8Array(RPC_BLOB_CHUNK_BYTES + 1),
      }),
    ).toThrow(GatewayError);
  });

  it('verifies HMAC-SHA256 challenge-response handshake in constant time', () => {
    const secret = 'slot-1-super-secret-hex-material-0123456789abcdef';
    const nonce = '0123456789abcdef0123456789abcdef';
    const challenge = RpcHandshakeChallengeSchema.parse({
      type: 'auth.challenge',
      slotId: 'slot-1',
      nonce,
      issuedAt: '2026-12-03T00:00:00.000Z',
    });

    const hmacHex = computeHandshakeHmac(secret, challenge.slotId, challenge.nonce);
    const response = RpcHandshakeResponseSchema.parse({
      type: 'auth.response',
      slotId: challenge.slotId,
      nonce: challenge.nonce,
      hmacHex,
    });

    expect(verifyHandshakeHmac(secret, response.slotId, response.nonce, response.hmacHex)).toBe(
      true,
    );
    expect(verifyHandshakeHmac('wrong-secret', response.slotId, response.nonce, response.hmacHex)).toBe(
      false,
    );
    expect(verifyHandshakeHmac(secret, 'slot-2', response.nonce, response.hmacHex)).toBe(false);
    expect(verifyHandshakeHmac(secret, response.slotId, 'f'.repeat(32), response.hmacHex)).toBe(
      false,
    );
    expect(verifyHandshakeHmac(secret, response.slotId, response.nonce, 'not-hex')).toBe(false);
  });

  it('enumerates all 13 RPC commands and 7 push events and validates DTOs', () => {
    expect(RPC_COMMAND_NAMES).toEqual([
      'connect',
      'disconnect',
      'linkQr',
      'linkPairingCode',
      'sendText',
      'sendMedia',
      'sendMenuReply',
      'downloadMedia',
      'queryOutboxSeen',
      'tombstoneOutbox',
      'wipeAuth',
      'createGroup',
      'fetchHistory',
    ]);
    expect(RPC_EVENT_NAMES).toEqual([
      'qr',
      'pairingCode',
      'inboundMessage',
      'receipt',
      'disconnect',
      'connected',
      'knownChats',
    ]);

    const cmd = RpcCommandRequestSchema.parse({
      type: 'command',
      requestId: 'req-42',
      command: 'linkPairingCode',
      params: { accountId: 'personal', phoneNumberE164: '+15551234567' },
    });
    expect(cmd.command).toBe('linkPairingCode');

    const createGroupCmd = RpcCommandRequestSchema.parse({
      type: 'command',
      requestId: 'req-group-1',
      command: 'createGroup',
      params: {
        subject: 'Household Savings',
        participants: ['+15550101001'],
      },
    });
    expect(createGroupCmd.command).toBe('createGroup');
    expect(
      TransportCreateGroupInputSchema.parse({ subject: 'Solo Group' }),
    ).toEqual({ subject: 'Solo Group' });
    expect(
      TransportCreateGroupInputSchema.safeParse({
        subject: 'Household Savings',
        extra: 'rejected',
      }).success,
    ).toBe(false);

    const createGroupResult = {
      groupJid: '120363000000000001@g.us',
      subject: 'Household Savings',
      participantJids: ['15550101001@s.whatsapp.net'],
      createdAt: '2026-12-08T12:00:00.000Z',
    };
    expect(TransportCreateGroupResultSchema.parse(createGroupResult)).toEqual(createGroupResult);
    expect(
      RpcCommandResponseSchema.parse({
        type: 'response',
        requestId: 'req-group-1',
        ok: true,
        result: createGroupResult,
      }).ok,
    ).toBe(true);

    const fetchHistoryCmd = RpcCommandRequestSchema.parse({
      type: 'command',
      requestId: 'req-history-1',
      command: 'fetchHistory',
      params: {
        remoteJid: '15550101001@s.whatsapp.net',
        count: 50,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: 1_766_000_000_000 },
        altJids: ['1001001@lid'],
      },
    });
    expect(fetchHistoryCmd.command).toBe('fetchHistory');
    expect(
      TransportFetchHistoryInputSchema.safeParse({
        remoteJid: '15550101001@s.whatsapp.net',
        count: 0,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: 0 },
      }).success,
    ).toBe(false);
    expect(
      TransportFetchHistoryInputSchema.safeParse({
        remoteJid: '15550101001@s.whatsapp.net',
        count: 201,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: 0 },
      }).success,
    ).toBe(false);
    expect(
      TransportFetchHistoryInputSchema.safeParse({
        remoteJid: '15550101001@s.whatsapp.net',
        count: 10,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: -1 },
      }).success,
    ).toBe(false);
    expect(
      TransportFetchHistoryInputSchema.safeParse({
        remoteJid: '15550101001@s.whatsapp.net',
        count: 10,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: 0, extra: 1 },
      }).success,
    ).toBe(false);
    expect(
      TransportFetchHistoryInputSchema.safeParse({
        remoteJid: '15550101001@s.whatsapp.net',
        count: 10,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: 0 },
        altJids: [''],
      }).success,
    ).toBe(false);
    expect(
      TransportFetchHistoryInputSchema.safeParse({
        remoteJid: '15550101001@s.whatsapp.net',
        count: 10,
        anchor: { messageId: '3EB0AABBCCDD', fromMe: false, timestampMs: 0 },
        altJids: Array.from({ length: 17 }, (_, i) => `100${i}@lid`),
      }).success,
    ).toBe(false);

    const fetchHistoryResult = { received: 3, timedOut: false };
    expect(TransportFetchHistoryResultSchema.parse(fetchHistoryResult)).toEqual(
      fetchHistoryResult,
    );
    expect(TransportFetchHistoryResultSchema.safeParse({ received: -1, timedOut: false }).success).toBe(false);
    expect(TransportFetchHistoryResultSchema.safeParse({ received: 1 }).success).toBe(false);
    expect(
      TransportFetchHistoryResultSchema.safeParse({ received: 1, timedOut: 'no' }).success,
    ).toBe(false);
    expect(
      TransportFetchHistoryResultSchema.safeParse({ received: 1, timedOut: false, extra: true }).success,
    ).toBe(false);
    expect(
      RpcCommandResponseSchema.parse({
        type: 'response',
        requestId: 'req-history-1',
        ok: true,
        result: fetchHistoryResult,
      }),
    ).toMatchObject({ ok: true, result: { received: 3, timedOut: false } });
    expect(
      RpcCommandResponseSchema.safeParse({
        type: 'response',
        requestId: 'req-history-1',
        ok: true,
        result: { received: 'three', timedOut: false },
      }).success,
    ).toBe(false);

    const evt = RpcPushEventSchema.parse({
      type: 'event',
      slotId: 'slot-1',
      event: 'receipt',
      payload: {
        messageId: 'msg-1',
        remoteJid: '15551234567@s.whatsapp.net',
        status: 'server_ack',
        timestamp: '2026-12-03T00:00:00.000Z',
      },
      timestamp: '2026-12-03T00:00:00.000Z',
    });
    expect(evt.event).toBe('receipt');

    const menuOptions = sanitizeMenuOptions({
      menuKind: 'list',
      options: [{ id: 'row_1', label: 'Balance', description: 'Show balance' }],
    });
    const inboundPayload = {
      messageId: '3EB0AABBCCDD',
      remoteJid: '987654321@lid',
      remoteJidAlt: '15551234567@s.whatsapp.net',
      participantJid: '111222333@lid',
      participantAltJid: '15559876543@s.whatsapp.net',
      quotedMessageId: '3EB011223344',
      fromMe: false,
      timestamp: '2026-12-04T12:00:00.000Z',
      fields: sanitizeUntrustedInboundFields({ text: 'hello world' }),
      hasMedia: false,
      menuOptions,
    };
    expect(TransportInboundMessageEventPayloadSchema.parse(inboundPayload)).toEqual(inboundPayload);
    expect(
      TransportInboundMessageEventPayloadSchema.safeParse({
        ...inboundPayload,
        extraField: 'nope',
      }).success,
    ).toBe(false);

    const inboundEvt = RpcPushEventSchema.parse({
      type: 'event',
      slotId: 'slot-1',
      event: 'inboundMessage',
      payload: inboundPayload,
      timestamp: '2026-12-04T12:00:00.000Z',
    });
    expect(inboundEvt.event).toBe('inboundMessage');

    const connectedPayload = {
      pnJid: '15550003333@s.whatsapp.net',
      lidJid: '180075194519755@lid',
    };
    expect(TransportConnectedEventPayloadSchema.parse(connectedPayload)).toEqual(connectedPayload);
    expect(TransportConnectedEventPayloadSchema.parse({})).toEqual({});
    expect(
      TransportConnectedEventPayloadSchema.safeParse({
        ...connectedPayload,
        extra: 'rejected',
      }).success,
    ).toBe(false);

    const transportConnected = TransportPushEventSchema.parse({
      event: 'connected',
      payload: connectedPayload,
      timestamp: '2026-12-06T12:00:00.000Z',
    });
    expect(transportConnected.event).toBe('connected');

    const rpcConnected = RpcPushEventSchema.parse({
      type: 'event',
      slotId: 'slot-1',
      event: 'connected',
      payload: connectedPayload,
      timestamp: '2026-12-06T12:00:00.000Z',
    });
    expect(rpcConnected.event).toBe('connected');

    const knownChatsPayload = {
      chats: [
        {
          jid: '15550101001@s.whatsapp.net',
          chatType: 'dm',
          displayName: 'Telecom Bot',
          lastActivityAt: '2026-12-08T12:00:00.000Z',
        },
        {
          jid: '120363000000000001@g.us',
          chatType: 'group',
          displayName: 'Household Savings',
          lastActivityAt: null,
        },
      ],
    };
    expect(TransportKnownChatsEventPayloadSchema.parse(knownChatsPayload)).toEqual(
      knownChatsPayload,
    );
    expect(TransportKnownChatsEventPayloadSchema.safeParse({ chats: [] }).success).toBe(false);
    expect(
      TransportKnownChatsEventPayloadSchema.safeParse({
        ...knownChatsPayload,
        extra: true,
      }).success,
    ).toBe(false);

    const transportKnownChats = TransportPushEventSchema.parse({
      event: 'knownChats',
      payload: knownChatsPayload,
      timestamp: '2026-12-08T12:00:00.000Z',
    });
    expect(transportKnownChats.event).toBe('knownChats');

    const rpcKnownChats = RpcPushEventSchema.parse({
      type: 'event',
      slotId: 'slot-1',
      event: 'knownChats',
      payload: knownChatsPayload,
      timestamp: '2026-12-08T12:00:00.000Z',
    });
    expect(rpcKnownChats.event).toBe('knownChats');
  });

  it('defines exact Broker Agent HTTP API v1 paths for introspection and all 12 tools', () => {
    expect(AGENT_API_V1_PATHS).toEqual({
      tokenIntrospect: '/v1/token/introspect',
      accountsList: '/v1/accounts',
      aliasesList: '/v1/aliases',
      messagesList: '/v1/messages',
      messagesWait: '/v1/messages/wait',
      sendText: '/v1/send/text',
      sendMedia: '/v1/send/media',
      sendMenuReply: '/v1/send/menu-reply',
      outboxStatus: '/v1/outbox/:id',
      outboxCancel: '/v1/outbox/:id/cancel',
      mandatesList: '/v1/mandates',
      mediaStage: '/v1/media/stage',
      mediaDownload: '/v1/media/download',
    });

    expect(AGENT_API_V1_ROUTES.tokenIntrospect.method).toBe('POST');
    expect(AGENT_API_V1_ROUTES.accountsList.method).toBe('GET');
    expect(AGENT_API_V1_ROUTES.messagesWait.method).toBe('POST');
    expect(buildOutboxStatusPath('out-123')).toBe('/v1/outbox/out-123');
    expect(buildOutboxCancelPath('out-123')).toBe('/v1/outbox/out-123/cancel');
  });
});
