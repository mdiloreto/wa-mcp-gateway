import { describe, expect, it } from 'vitest';
import {
  ALLOWED_OUTBOX_TRANSITIONS,
  GatewayError,
  OUTBOX_STATUSES,
  OutboxStatusSchema,
  TransportSendResultSchema,
  assertOutboxTransition,
  canTransitionOutboxStatus,
  isPrewriteMisclassificationTransition,
  type OutboxStatus,
} from '../src/index.js';

describe('11-state outbox contract and transitions', () => {
  it('enumerates exactly eleven canonical outbox states', () => {
    expect(OUTBOX_STATUSES).toEqual([
      'pending_approval',
      'queued',
      'claimed',
      'dispatched',
      'server_ack',
      'delivered',
      'read',
      'failed_prewrite',
      'failed',
      'uncertain',
      'cancelled',
    ]);
    expect(OUTBOX_STATUSES).toHaveLength(11);
    for (const status of OUTBOX_STATUSES) {
      expect(OutboxStatusSchema.parse(status)).toBe(status);
    }
  });

  it('validates the full allowed transition matrix and rejects all disallowed transitions', () => {
    const expectedAllowed: Readonly<Record<OutboxStatus, readonly OutboxStatus[]>> = {
      pending_approval: ['queued', 'cancelled'],
      queued: ['claimed', 'cancelled'],
      claimed: [
        'dispatched',
        'failed_prewrite',
        'uncertain',
        'server_ack',
        'delivered',
        'read',
        'failed',
        'cancelled',
      ],
      dispatched: ['server_ack', 'delivered', 'read', 'failed', 'uncertain'],
      failed_prewrite: ['server_ack', 'delivered', 'read'],
      uncertain: ['server_ack', 'delivered', 'read', 'failed'],
      server_ack: ['delivered', 'read', 'failed'],
      delivered: ['read'],
      read: [],
      failed: [],
      cancelled: [],
    };

    expect(ALLOWED_OUTBOX_TRANSITIONS).toEqual(expectedAllowed);

    for (const from of OUTBOX_STATUSES) {
      for (const to of OUTBOX_STATUSES) {
        const shouldAllow = expectedAllowed[from].includes(to);
        expect(canTransitionOutboxStatus(from, to)).toBe(shouldAllow);

        if (shouldAllow) {
          expect(() => {
            assertOutboxTransition(from, to);
          }).not.toThrow();
        } else {
          expect(() => {
            assertOutboxTransition(from, to);
          }).toThrow(GatewayError);
          try {
            assertOutboxTransition(from, to);
          } catch (err) {
            expect(err).toBeInstanceOf(GatewayError);
            expect((err as GatewayError).code).toBe('ERR_VALIDATION');
          }
        }
      }
    }
  });

  it('rejects unknown outbox states with ERR_VALIDATION', () => {
    try {
      assertOutboxTransition('nonexistent', 'queued');
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe('ERR_VALIDATION');
    }

    try {
      assertOutboxTransition('queued', 'nonexistent');
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe('ERR_VALIDATION');
    }
  });

  it('detects failed_prewrite misclassification receipt transitions', () => {
    expect(isPrewriteMisclassificationTransition('failed_prewrite', 'server_ack')).toBe(true);
    expect(isPrewriteMisclassificationTransition('failed_prewrite', 'delivered')).toBe(true);
    expect(isPrewriteMisclassificationTransition('failed_prewrite', 'read')).toBe(true);
    expect(isPrewriteMisclassificationTransition('dispatched', 'server_ack')).toBe(false);
    expect(isPrewriteMisclassificationTransition('uncertain', 'delivered')).toBe(false);
  });

  it('validates TransportSendResult discriminated union strictly', () => {
    expect(TransportSendResultSchema.parse({ outcome: 'written' })).toEqual({
      outcome: 'written',
    });
    expect(
      TransportSendResultSchema.parse({
        outcome: 'failed_prewrite',
        errorCode: 'ERR_MEDIA_INVALID',
      }),
    ).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_MEDIA_INVALID',
    });
    expect(
      TransportSendResultSchema.parse({
        outcome: 'uncertain',
        errorCode: 'ERR_TRANSPORT_DISCONNECTED',
      }),
    ).toEqual({
      outcome: 'uncertain',
      errorCode: 'ERR_TRANSPORT_DISCONNECTED',
    });

    expect(
      TransportSendResultSchema.parse({
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_send_text',
      }),
    ).toEqual({
      outcome: 'failed_prewrite',
      errorCode: 'ERR_UNSUPPORTED_OPERATION',
      fallback: 'wa_send_text',
    });

    // Reject missing errorCode on failure outcomes, unknown fallback values, and extra properties
    expect(TransportSendResultSchema.safeParse({ outcome: 'failed_prewrite' }).success).toBe(false);
    expect(
      TransportSendResultSchema.safeParse({
        outcome: 'failed_prewrite',
        errorCode: 'ERR_UNSUPPORTED_OPERATION',
        fallback: 'wa_group_create',
      }).success,
    ).toBe(false);
    expect(
      TransportSendResultSchema.safeParse({
        outcome: 'written',
        extraField: true,
      }).success,
    ).toBe(false);
  });
});
