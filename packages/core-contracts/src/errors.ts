import { z } from 'zod';

export const ERROR_CODES = [
  'ERR_VALIDATION',
  'ERR_MEDIA_INVALID',
  'ERR_UNAUTHORIZED',
  'ERR_FORBIDDEN',
  'ERR_POLICY_DENIED',
  'ERR_FORBIDDEN_SELF_CHAT',
  'ERR_MANDATE_EXPIRED',
  'ERR_MANDATE_REVOKED',
  'ERR_MANDATE_BUDGET_EXCEEDED',
  'ERR_ELEVATION_EXPIRED',
  'ERR_ELEVATION_REVOKED',
  'ERR_ELEVATION_BUDGET_EXCEEDED',
  'ERR_APPROVAL_REQUIRED',
  'ERR_STEP_UP_REQUIRED',
  'ERR_STEP_UP_INVALID',
  'ERR_STEP_UP_ASSURANCE_TOO_LOW',
  'ERR_NOT_FOUND',
  'ERR_IDEMPOTENCY_CONFLICT',
  'ERR_OUTBOX_DUPLICATE',
  'ERR_OUTBOX_NOT_CANCELLABLE',
  'ERR_OUTBOX_UNCERTAIN',
  'ERR_SLOT_UNAVAILABLE',
  'ERR_ACCOUNT_NOT_LINKED',
  'ERR_STEP_UP_NOT_ENROLLED',
  'ERR_PAYLOAD_TOO_LARGE',
  'ERR_SECRET_TRIPWIRE',
  'ERR_MEDIA_TOO_LARGE',
  'ERR_MEDIA_UPLOAD_FAILED',
  'ERR_MEDIA_QUOTA_EXCEEDED',
  'ERR_RATE_LIMITED',
  'ERR_UNSUPPORTED_OPERATION',
  'ERR_SLOT_OFFLINE',
  'ERR_TRANSPORT_DISCONNECTED',
] as const;

export const ErrorCodeSchema = z.enum(ERROR_CODES);
export type ErrorCode = z.infer<typeof ErrorCodeSchema>;

export interface ErrorSpec {
  readonly httpStatus: number;
  readonly retryable: boolean;
  readonly defaultMessage: string;
}

export const ERROR_REGISTRY: Readonly<Record<ErrorCode, ErrorSpec>> = Object.freeze({
  ERR_VALIDATION: {
    httpStatus: 400,
    retryable: false,
    defaultMessage: 'Request validation failed',
  },
  ERR_MEDIA_INVALID: {
    httpStatus: 400,
    retryable: false,
    defaultMessage: 'Media payload failed MIME, magic-byte, or digest verification',
  },
  ERR_UNAUTHORIZED: {
    httpStatus: 401,
    retryable: false,
    defaultMessage: 'Authentication required or token invalid',
  },
  ERR_FORBIDDEN: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Access to the requested resource is forbidden',
  },
  ERR_POLICY_DENIED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Operation denied by account policy or token scope',
  },
  ERR_FORBIDDEN_SELF_CHAT: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Self-chat is unconditionally forbidden for agents and aliases',
  },
  ERR_MANDATE_EXPIRED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Mandate has expired',
  },
  ERR_MANDATE_REVOKED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Mandate has been revoked',
  },
  ERR_MANDATE_BUDGET_EXCEEDED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Mandate remaining budget is exhausted',
  },
  ERR_ELEVATION_EXPIRED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Elevation grant has expired',
  },
  ERR_ELEVATION_REVOKED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Elevation grant has been revoked',
  },
  ERR_ELEVATION_BUDGET_EXCEEDED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Elevation grant remaining budget is exhausted',
  },
  ERR_APPROVAL_REQUIRED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Operation requires owner approval',
  },
  ERR_STEP_UP_REQUIRED: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Operation requires step-up owner confirmation',
  },
  ERR_STEP_UP_INVALID: {
    httpStatus: 403,
    retryable: false,
    defaultMessage: 'Step-up confirmation code is invalid, expired, or bound to another operation',
  },
  ERR_STEP_UP_ASSURANCE_TOO_LOW: {
    httpStatus: 403,
    retryable: false,
    defaultMessage:
      'Operation requires a higher step-up assurance level (phishing-resistant passkey)',
  },
  ERR_NOT_FOUND: {
    httpStatus: 404,
    retryable: false,
    defaultMessage: 'Requested resource was not found',
  },
  ERR_IDEMPOTENCY_CONFLICT: {
    httpStatus: 409,
    retryable: false,
    defaultMessage: 'Idempotency key was reused with a different canonical payload',
  },
  ERR_OUTBOX_DUPLICATE: {
    httpStatus: 409,
    retryable: false,
    defaultMessage: 'Outbox ID or message ID has already been recorded by transport',
  },
  ERR_OUTBOX_NOT_CANCELLABLE: {
    httpStatus: 409,
    retryable: false,
    defaultMessage: 'Outbox item is no longer in a cancellable state',
  },
  ERR_OUTBOX_UNCERTAIN: {
    httpStatus: 409,
    retryable: false,
    defaultMessage: 'Outbox delivery state is uncertain and requires owner resolution',
  },
  ERR_SLOT_UNAVAILABLE: {
    httpStatus: 409,
    retryable: false,
    defaultMessage: 'No unbound online transport slot is available',
  },
  ERR_ACCOUNT_NOT_LINKED: {
    httpStatus: 409,
    retryable: false,
    defaultMessage: 'Account is not linked to a WhatsApp session',
  },
  ERR_STEP_UP_NOT_ENROLLED: {
    httpStatus: 412,
    retryable: false,
    defaultMessage: 'Owner step-up factor is not enrolled; run wa-owner init first',
  },
  ERR_PAYLOAD_TOO_LARGE: {
    httpStatus: 413,
    retryable: false,
    defaultMessage: 'Request body or RPC frame exceeds maximum allowed size',
  },
  ERR_SECRET_TRIPWIRE: {
    httpStatus: 422,
    retryable: false,
    defaultMessage: 'Outbound content matched secret or PII tripwire rule',
  },
  ERR_MEDIA_TOO_LARGE: {
    httpStatus: 422,
    retryable: false,
    defaultMessage: 'Decoded media size exceeds the allowed maximum',
  },
  ERR_MEDIA_UPLOAD_FAILED: {
    httpStatus: 502,
    retryable: true,
    defaultMessage: 'Media upload to WhatsApp failed',
  },
  ERR_MEDIA_QUOTA_EXCEEDED: {
    httpStatus: 429,
    retryable: false,
    defaultMessage: 'Per-token media staging quota exceeded',
  },
  ERR_RATE_LIMITED: {
    httpStatus: 429,
    retryable: true,
    defaultMessage: 'Rate limit or active waiter cap exceeded',
  },
  ERR_UNSUPPORTED_OPERATION: {
    httpStatus: 501,
    retryable: false,
    defaultMessage: 'Operation is not supported by the active transport',
  },
  ERR_SLOT_OFFLINE: {
    httpStatus: 503,
    retryable: true,
    defaultMessage: 'Target transport slot is offline',
  },
  ERR_TRANSPORT_DISCONNECTED: {
    httpStatus: 503,
    retryable: true,
    defaultMessage: 'Account transport is disconnected from WhatsApp',
  },
});

export const ErrorEnvelopeSchema = z.strictObject({
  code: ErrorCodeSchema,
  message: z.string().min(1),
  retryable: z.boolean(),
  details: z.record(z.string(), z.unknown()).optional(),
});

export type ErrorEnvelope = z.infer<typeof ErrorEnvelopeSchema>;

export function getErrorSpec(code: ErrorCode): ErrorSpec {
  return ERROR_REGISTRY[code];
}

export class GatewayError extends Error {
  public readonly code: ErrorCode;
  public readonly httpStatus: number;
  public readonly retryable: boolean;
  public readonly details?: Record<string, unknown>;

  public constructor(code: ErrorCode, message?: string, details?: Record<string, unknown>) {
    const spec = ERROR_REGISTRY[code];
    super(message ?? spec.defaultMessage);
    this.name = 'GatewayError';
    this.code = code;
    this.httpStatus = spec.httpStatus;
    this.retryable = spec.retryable;
    if (details !== undefined) {
      this.details = details;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }

  public toEnvelope(): ErrorEnvelope {
    const envelope: ErrorEnvelope = {
      code: this.code,
      message: this.message,
      retryable: this.retryable,
    };
    if (this.details !== undefined) {
      envelope.details = this.details;
    }
    return envelope;
  }

  public toJSON(): ErrorEnvelope {
    return this.toEnvelope();
  }
}

export function isGatewayError(value: unknown): value is GatewayError {
  return value instanceof GatewayError;
}
