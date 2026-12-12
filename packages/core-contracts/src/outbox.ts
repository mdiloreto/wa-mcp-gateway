import { z } from 'zod';
import { ErrorCodeSchema, GatewayError } from './errors.js';

export const OUTBOX_STATUSES = [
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
] as const;

export const OutboxStatusSchema = z.enum(OUTBOX_STATUSES);
export type OutboxStatus = z.infer<typeof OutboxStatusSchema>;

export const OUTBOX_CANCEL_REASONS = [
  'owner_rejected',
  'agent_cancelled',
  'policy_reeval',
] as const;

export const OutboxCancelReasonSchema = z.enum(OUTBOX_CANCEL_REASONS);
export type OutboxCancelReason = z.infer<typeof OutboxCancelReasonSchema>;

export const OUTBOX_APPROVAL_REASONS = [
  'default_policy',
  'group_send',
  'lethal_trifecta',
  'media_send',
] as const;

export const OutboxApprovalReasonSchema = z.enum(OUTBOX_APPROVAL_REASONS);
export type OutboxApprovalReason = z.infer<typeof OutboxApprovalReasonSchema>;

export const OUTBOX_ACTIONS = ['send:text', 'send:media', 'send:menu'] as const;
export const OutboxActionSchema = z.enum(OUTBOX_ACTIONS);
export type OutboxAction = z.infer<typeof OutboxActionSchema>;

export const OUTBOX_AUTH_PATHS = ['mandate', 'elevation', 'open', 'policy'] as const;
export const OutboxAuthPathSchema = z.enum(OUTBOX_AUTH_PATHS);
export type OutboxAuthPath = z.infer<typeof OutboxAuthPathSchema>;

export const CANCELLABLE_OUTBOX_STATUSES: readonly OutboxStatus[] = Object.freeze([
  'pending_approval',
  'queued',
]);

export const TERMINAL_OUTBOX_STATUSES: readonly OutboxStatus[] = Object.freeze([
  'read',
  'failed',
  'cancelled',
]);

export const RECEIPT_STATUS_RANK = Object.freeze({
  server_ack: 1,
  delivered: 2,
  read: 3,
} as const);

export type ReceiptProgressStatus = keyof typeof RECEIPT_STATUS_RANK;

export const ALLOWED_OUTBOX_TRANSITIONS: Readonly<Record<OutboxStatus, readonly OutboxStatus[]>> =
  Object.freeze({
    pending_approval: Object.freeze(['queued', 'cancelled'] as const),
    queued: Object.freeze(['claimed', 'cancelled'] as const),
    claimed: Object.freeze([
      'dispatched',
      'failed_prewrite',
      'uncertain',
      'server_ack',
      'delivered',
      'read',
      'failed',
      'cancelled',
    ] as const),
    dispatched: Object.freeze(['server_ack', 'delivered', 'read', 'failed', 'uncertain'] as const),
    failed_prewrite: Object.freeze(['server_ack', 'delivered', 'read'] as const),
    uncertain: Object.freeze(['server_ack', 'delivered', 'read', 'failed'] as const),
    server_ack: Object.freeze(['delivered', 'read', 'failed'] as const),
    delivered: Object.freeze(['read'] as const),
    read: Object.freeze([] as const),
    failed: Object.freeze([] as const),
    cancelled: Object.freeze([] as const),
  });

export function canTransitionOutboxStatus(from: OutboxStatus, to: OutboxStatus): boolean {
  return ALLOWED_OUTBOX_TRANSITIONS[from].includes(to);
}

export function assertOutboxTransition(from: unknown, to: unknown): void {
  const parsedFrom = OutboxStatusSchema.safeParse(from);
  if (!parsedFrom.success) {
    throw new GatewayError('ERR_VALIDATION', `Unknown outbox status: ${String(from)}`, {
      field: 'from',
    });
  }
  const parsedTo = OutboxStatusSchema.safeParse(to);
  if (!parsedTo.success) {
    throw new GatewayError('ERR_VALIDATION', `Unknown outbox status: ${String(to)}`, {
      field: 'to',
    });
  }
  if (!canTransitionOutboxStatus(parsedFrom.data, parsedTo.data)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid outbox transition from '${parsedFrom.data}' to '${parsedTo.data}'`,
      { from: parsedFrom.data, to: parsedTo.data },
    );
  }
}

export function isPrewriteMisclassificationTransition(
  from: OutboxStatus,
  to: OutboxStatus,
): boolean {
  return (
    from === 'failed_prewrite' &&
    (to === 'server_ack' || to === 'delivered' || to === 'read')
  );
}

export const OutboxItemSchema = z.strictObject({
  id: z.string().min(1),
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  tokenId: z.string().min(1),
  mandateId: z.string().min(1).nullable(),
  elevationGrantId: z.string().min(1).nullable().optional(),
  ownerApprovedAt: z.string().min(1).nullable().optional(),
  action: OutboxActionSchema,
  status: OutboxStatusSchema,
  messageId: z.string().min(1).nullable(),
  idempotencyKey: z.string().min(1).max(128),
  approvalReason: OutboxApprovalReasonSchema.optional(),
  cancelReason: OutboxCancelReasonSchema.optional(),
  errorCode: ErrorCodeSchema.optional(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
  dispatchedAt: z.string().min(1).nullable().optional(),
});

export type OutboxItem = z.infer<typeof OutboxItemSchema>;

export const OutboxStatusViewSchema = z.strictObject({
  outboxId: z.string().min(1),
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  elevationGrantId: z.string().min(1).nullable().optional(),
  ownerApprovedAt: z.string().min(1).nullable().optional(),
  action: OutboxActionSchema,
  status: OutboxStatusSchema,
  messageId: z.string().min(1).nullable(),
  approvalReason: OutboxApprovalReasonSchema.optional(),
  cancelReason: OutboxCancelReasonSchema.optional(),
  errorCode: ErrorCodeSchema.optional(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
});

export type OutboxStatusView = z.infer<typeof OutboxStatusViewSchema>;

export const TransportSendWrittenSchema = z.strictObject({
  outcome: z.literal('written'),
});

export const TransportSendFailedPrewriteSchema = z.strictObject({
  outcome: z.literal('failed_prewrite'),
  errorCode: ErrorCodeSchema,
  fallback: z.literal('wa_send_text').optional(),
});

export const TransportSendUncertainSchema = z.strictObject({
  outcome: z.literal('uncertain'),
  errorCode: ErrorCodeSchema,
});

export const TransportSendResultSchema = z.discriminatedUnion('outcome', [
  TransportSendWrittenSchema,
  TransportSendFailedPrewriteSchema,
  TransportSendUncertainSchema,
]);

export type TransportSendResult = z.infer<typeof TransportSendResultSchema>;
