import { describe, expect, it } from 'vitest';
import {
  ERROR_CODES,
  ERROR_REGISTRY,
  ErrorCodeSchema,
  ErrorEnvelopeSchema,
  GatewayError,
  getErrorSpec,
  isGatewayError,
  type ErrorCode,
} from '../src/index.js';

describe('canonical error code registry', () => {
  const expectedMappings: Readonly<Record<ErrorCode, { httpStatus: number; retryable: boolean }>> =
    {
      ERR_VALIDATION: { httpStatus: 400, retryable: false },
      ERR_MEDIA_INVALID: { httpStatus: 400, retryable: false },
      ERR_UNAUTHORIZED: { httpStatus: 401, retryable: false },
      ERR_FORBIDDEN: { httpStatus: 403, retryable: false },
      ERR_POLICY_DENIED: { httpStatus: 403, retryable: false },
      ERR_FORBIDDEN_SELF_CHAT: { httpStatus: 403, retryable: false },
      ERR_MANDATE_EXPIRED: { httpStatus: 403, retryable: false },
      ERR_MANDATE_REVOKED: { httpStatus: 403, retryable: false },
      ERR_MANDATE_BUDGET_EXCEEDED: { httpStatus: 403, retryable: false },
      ERR_ELEVATION_EXPIRED: { httpStatus: 403, retryable: false },
      ERR_ELEVATION_REVOKED: { httpStatus: 403, retryable: false },
      ERR_ELEVATION_BUDGET_EXCEEDED: { httpStatus: 403, retryable: false },
      ERR_APPROVAL_REQUIRED: { httpStatus: 403, retryable: false },
      ERR_STEP_UP_REQUIRED: { httpStatus: 403, retryable: false },
      ERR_STEP_UP_INVALID: { httpStatus: 403, retryable: false },
      ERR_STEP_UP_ASSURANCE_TOO_LOW: { httpStatus: 403, retryable: false },
      ERR_NOT_FOUND: { httpStatus: 404, retryable: false },
      ERR_IDEMPOTENCY_CONFLICT: { httpStatus: 409, retryable: false },
      ERR_OUTBOX_DUPLICATE: { httpStatus: 409, retryable: false },
      ERR_OUTBOX_NOT_CANCELLABLE: { httpStatus: 409, retryable: false },
      ERR_OUTBOX_UNCERTAIN: { httpStatus: 409, retryable: false },
      ERR_SLOT_UNAVAILABLE: { httpStatus: 409, retryable: false },
      ERR_ACCOUNT_NOT_LINKED: { httpStatus: 409, retryable: false },
      ERR_STEP_UP_NOT_ENROLLED: { httpStatus: 412, retryable: false },
      ERR_PAYLOAD_TOO_LARGE: { httpStatus: 413, retryable: false },
      ERR_SECRET_TRIPWIRE: { httpStatus: 422, retryable: false },
      ERR_MEDIA_TOO_LARGE: { httpStatus: 422, retryable: false },
      ERR_MEDIA_UPLOAD_FAILED: { httpStatus: 502, retryable: true },
      ERR_MEDIA_QUOTA_EXCEEDED: { httpStatus: 429, retryable: false },
      ERR_RATE_LIMITED: { httpStatus: 429, retryable: true },
      ERR_UNSUPPORTED_OPERATION: { httpStatus: 501, retryable: false },
      ERR_SLOT_OFFLINE: { httpStatus: 503, retryable: true },
      ERR_TRANSPORT_DISCONNECTED: { httpStatus: 503, retryable: true },
    };

  it('defines exactly 33 canonical error codes with deterministic HTTP status and retryable flags', () => {
    expect(ERROR_CODES).toHaveLength(33);
    expect(Object.keys(ERROR_REGISTRY)).toHaveLength(33);
    expect(Object.keys(expectedMappings)).toHaveLength(33);

    for (const code of ERROR_CODES) {
      expect(ErrorCodeSchema.parse(code)).toBe(code);
      const spec = getErrorSpec(code);
      expect(spec.httpStatus).toBe(expectedMappings[code].httpStatus);
      expect(spec.retryable).toBe(expectedMappings[code].retryable);
      expect(spec.defaultMessage.length).toBeGreaterThan(0);
    }

    const forbiddenErr = new GatewayError('ERR_FORBIDDEN');
    expect(forbiddenErr.httpStatus).toBe(403);
    expect(forbiddenErr.retryable).toBe(false);
    expect(forbiddenErr.toEnvelope()).toEqual({
      code: 'ERR_FORBIDDEN',
      message: ERROR_REGISTRY.ERR_FORBIDDEN.defaultMessage,
      retryable: false,
    });
  });

  it('serializes GatewayError cleanly without leaking stack traces', () => {
    const err = new GatewayError('ERR_RATE_LIMITED', 'Waiter cap reached', { limit: 10 });
    expect(isGatewayError(err)).toBe(true);
    expect(isGatewayError(new Error('plain'))).toBe(false);
    expect(err.httpStatus).toBe(429);
    expect(err.retryable).toBe(true);

    const envelope = err.toEnvelope();
    expect(ErrorEnvelopeSchema.parse(envelope)).toEqual({
      code: 'ERR_RATE_LIMITED',
      message: 'Waiter cap reached',
      retryable: true,
      details: { limit: 10 },
    });

    const parsedJson = JSON.parse(JSON.stringify(err)) as Record<string, unknown>;
    expect(parsedJson).not.toHaveProperty('stack');
    expect(parsedJson).toEqual(envelope);
  });

  it('rejects unknown error codes and extra fields on ErrorEnvelopeSchema', () => {
    expect(
      ErrorEnvelopeSchema.safeParse({
        code: 'ERR_UNKNOWN',
        message: 'nope',
        retryable: false,
      }).success,
    ).toBe(false);

    expect(
      ErrorEnvelopeSchema.safeParse({
        code: 'ERR_VALIDATION',
        message: 'bad',
        retryable: false,
        stack: 'Error: leaked',
      }).success,
    ).toBe(false);
  });
});
