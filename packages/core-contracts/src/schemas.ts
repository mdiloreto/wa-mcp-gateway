import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ErrorCodeSchema, GatewayError } from './errors.js';
import {
  OutboxActionSchema,
  OutboxApprovalReasonSchema,
  OutboxAuthPathSchema,
  OutboxCancelReasonSchema,
  OutboxStatusSchema,
  OutboxStatusViewSchema,
} from './outbox.js';
import {
  UntrustedInboundFieldsSchema,
  UntrustedMenuOptionsSchema,
  UntrustedTextSchema,
} from './untrusted.js';

export const E164_REGEX = /^\+?[1-9]\d{6,14}$/;
export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
export const QUOTED_MESSAGE_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;

export const GATEWAY_V1_1_CAPABILITIES = [
  'read_alias_scoping',
  'participant_alias_id',
  'message_origin',
  'quoted_message_id',
  'wait_alias_filter',
  'cursor_gap_signal',
  'rolling_rate_mandates',
  'account_alias_idempotency',
] as const;

export const GatewayV11CapabilitySchema = z.enum(GATEWAY_V1_1_CAPABILITIES);
export type GatewayV11Capability = z.infer<typeof GatewayV11CapabilitySchema>;

export const GATEWAY_V1_2_CAPABILITIES = [
  'owner_group_create',
  'structured_menu_options',
  'account_role_metadata',
] as const;

export const GatewayV12CapabilitySchema = z.enum(GATEWAY_V1_2_CAPABILITIES);
export type GatewayV12Capability = z.infer<typeof GatewayV12CapabilitySchema>;

export const GATEWAY_V1_3_CAPABILITIES = [
  'permission_tiers',
  'chat_blacklists',
  'read_all_except_blacklist',
  'passkey_stepup_acr',
  'batch_stepup',
  'jit_elevation_grants',
] as const;

export const GatewayV13CapabilitySchema = z.enum(GATEWAY_V1_3_CAPABILITIES);
export type GatewayV13Capability = z.infer<typeof GatewayV13CapabilitySchema>;

export const GATEWAY_CAPABILITIES = [
  ...GATEWAY_V1_1_CAPABILITIES,
  ...GATEWAY_V1_2_CAPABILITIES,
  ...GATEWAY_V1_3_CAPABILITIES,
] as const;

export const GatewayCapabilitySchema = z.enum(GATEWAY_CAPABILITIES);
export type GatewayCapability = z.infer<typeof GatewayCapabilitySchema>;

export const MAX_MANDATE_TTL_DAYS = 90;
export const MIN_MANDATE_RATE_PERIOD_SECONDS = 60;
export const MAX_MANDATE_RATE_PERIOD_SECONDS = 7_776_000;
export const MAX_MANDATE_RATE_COUNT = 10_000;
export const MANDATE_EXPIRING_SOON_DAYS = 7;
export const MANDATE_LOW_BUDGET_RATIO = 0.1;
export const MAX_MESSAGE_FILTER_ALIAS_IDS = 64;
export const MAX_GROUP_SUBJECT_LENGTH = 128;
export const MAX_GROUP_PARTICIPANTS_COUNT = 256;
export const MAX_CHAT_BACKFILL_COUNT = 200;
export const DEFAULT_CHAT_BACKFILL_COUNT = 50;

export const PERSONAL_DEFAULT_MANDATE_RATE_LIMIT = Object.freeze({
  count: 5,
  periodSeconds: 3600,
} as const);

export const ACCOUNT_ROLES = ['bot', 'personal'] as const;
export const AccountRoleSchema = z.enum(ACCOUNT_ROLES);
export type AccountRole = z.infer<typeof AccountRoleSchema>;
export const DEFAULT_ACCOUNT_ROLE: AccountRole = 'bot';

export function normalizeAccountRole(role?: AccountRole | null): AccountRole {
  if (role === undefined || role === null) {
    return DEFAULT_ACCOUNT_ROLE;
  }
  const parsed = AccountRoleSchema.safeParse(role);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid account role: expected 'bot' or 'personal'`,
      { field: 'role' },
    );
  }
  return parsed.data;
}

export const ACCOUNT_READ_MODES = ['whitelist', 'all_except_blacklist', 'full'] as const;
export const AccountReadModeSchema = z.enum(ACCOUNT_READ_MODES);
export type AccountReadMode = z.infer<typeof AccountReadModeSchema>;
export const DEFAULT_ACCOUNT_READ_MODE: AccountReadMode = 'whitelist';

export function normalizeAccountReadMode(readMode?: AccountReadMode | null): AccountReadMode {
  if (readMode === undefined || readMode === null) {
    return DEFAULT_ACCOUNT_READ_MODE;
  }
  const parsed = AccountReadModeSchema.safeParse(readMode);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid account readMode: expected 'whitelist', 'all_except_blacklist' or 'full'`,
      { field: 'readMode' },
    );
  }
  return parsed.data;
}

export const ACCOUNT_WRITE_SCOPES = ['none', 'mandate', 'known_chats'] as const;
export const AccountWriteScopeSchema = z.enum(ACCOUNT_WRITE_SCOPES);
export type AccountWriteScope = z.infer<typeof AccountWriteScopeSchema>;
export const DEFAULT_ACCOUNT_WRITE_SCOPE: AccountWriteScope = 'mandate';

export function normalizeAccountWriteScope(
  writeScope?: AccountWriteScope | null,
): AccountWriteScope {
  if (writeScope === undefined || writeScope === null) {
    return DEFAULT_ACCOUNT_WRITE_SCOPE;
  }
  const parsed = AccountWriteScopeSchema.safeParse(writeScope);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid account writeScope: expected 'none', 'mandate' or 'known_chats'`,
      { field: 'writeScope' },
    );
  }
  return parsed.data;
}

export const ACCOUNT_OPEN_APPROVALS = ['required', 'elevation', 'auto'] as const;
export const AccountOpenApprovalSchema = z.enum(ACCOUNT_OPEN_APPROVALS);
export type AccountOpenApproval = z.infer<typeof AccountOpenApprovalSchema>;
export const DEFAULT_ACCOUNT_OPEN_APPROVAL: AccountOpenApproval = 'required';

export function normalizeAccountOpenApproval(
  openApproval?: AccountOpenApproval | null,
): AccountOpenApproval {
  if (openApproval === undefined || openApproval === null) {
    return DEFAULT_ACCOUNT_OPEN_APPROVAL;
  }
  const parsed = AccountOpenApprovalSchema.safeParse(openApproval);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid account openApproval: expected 'required', 'elevation' or 'auto'`,
      { field: 'openApproval' },
    );
  }
  return parsed.data;
}

export const ACCOUNT_MEDIA_APPROVALS = ['required', 'auto'] as const;
export const AccountMediaApprovalSchema = z.enum(ACCOUNT_MEDIA_APPROVALS);
export type AccountMediaApproval = z.infer<typeof AccountMediaApprovalSchema>;
export const DEFAULT_ACCOUNT_MEDIA_APPROVAL: AccountMediaApproval = 'required';

export function normalizeAccountMediaApproval(
  mediaApproval?: AccountMediaApproval | null,
): AccountMediaApproval {
  if (mediaApproval === undefined || mediaApproval === null) {
    return DEFAULT_ACCOUNT_MEDIA_APPROVAL;
  }
  const parsed = AccountMediaApprovalSchema.safeParse(mediaApproval);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid account mediaApproval: expected 'required' or 'auto'`,
      { field: 'mediaApproval' },
    );
  }
  return parsed.data;
}

export const TOKEN_WRITE_CEILINGS = ['mandate', 'known_chats'] as const;
export const TokenWriteCeilingSchema = z.enum(TOKEN_WRITE_CEILINGS);
export type TokenWriteCeiling = z.infer<typeof TokenWriteCeilingSchema>;
export const DEFAULT_TOKEN_WRITE_CEILING: TokenWriteCeiling = 'mandate';

export function normalizeTokenWriteCeiling(
  writeCeiling?: TokenWriteCeiling | null,
): TokenWriteCeiling {
  if (writeCeiling === undefined || writeCeiling === null) {
    return DEFAULT_TOKEN_WRITE_CEILING;
  }
  const parsed = TokenWriteCeilingSchema.safeParse(writeCeiling);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid token writeCeiling: expected 'mandate' or 'known_chats'`,
      { field: 'writeCeiling' },
    );
  }
  return parsed.data;
}

export const AccountSendQuotaSchema = z.strictObject({
  perMinute: z.number().int().min(1).optional(),
  perHour: z.number().int().min(1).optional(),
  perDay: z.number().int().min(1).optional(),
  distinctRecipientsPerDay: z.number().int().min(1).optional(),
});
export type AccountSendQuota = z.infer<typeof AccountSendQuotaSchema>;
export const DEFAULT_ACCOUNT_SEND_QUOTA: AccountSendQuota = Object.freeze({});

export function normalizeAccountSendQuota(
  sendQuota?: AccountSendQuota | null,
): AccountSendQuota {
  if (sendQuota === undefined || sendQuota === null) {
    return DEFAULT_ACCOUNT_SEND_QUOTA;
  }
  const parsed = AccountSendQuotaSchema.safeParse(sendQuota);
  if (!parsed.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Invalid account sendQuota: limits must be positive integers (perMinute, perHour, perDay, distinctRecipientsPerDay) with no unknown keys',
      { field: 'sendQuota' },
    );
  }
  return parsed.data;
}

export const PRESET_DEFAULT_SEND_QUOTA: Required<AccountSendQuota> = Object.freeze({
  perMinute: 5,
  perHour: 30,
  perDay: 150,
  distinctRecipientsPerDay: 20,
});

export const ACCOUNT_PRESET_NAMES = [
  'read-only',
  'allowlist',
  'elevated',
  'open-supervised',
  'open',
] as const;
export type AccountPresetName = (typeof ACCOUNT_PRESET_NAMES)[number];

export interface AccountPresetAxes {
  readonly readMode?: AccountReadMode;
  readonly writeScope: AccountWriteScope;
  readonly openApproval: AccountOpenApproval;
  readonly mediaApproval: AccountMediaApproval;
  readonly sendQuota?: AccountSendQuota;
}

export const ACCOUNT_PRESETS: Readonly<Record<AccountPresetName, AccountPresetAxes>> =
  Object.freeze({
    'read-only': Object.freeze({
      writeScope: 'none',
      openApproval: 'required',
      mediaApproval: 'required',
    }),
    allowlist: Object.freeze({
      readMode: 'whitelist',
      writeScope: 'mandate',
      openApproval: 'required',
      mediaApproval: 'required',
    }),
    elevated: Object.freeze({
      readMode: 'all_except_blacklist',
      writeScope: 'known_chats',
      openApproval: 'elevation',
      mediaApproval: 'required',
      sendQuota: PRESET_DEFAULT_SEND_QUOTA,
    }),
    'open-supervised': Object.freeze({
      readMode: 'all_except_blacklist',
      writeScope: 'known_chats',
      openApproval: 'required',
      mediaApproval: 'required',
      sendQuota: PRESET_DEFAULT_SEND_QUOTA,
    }),
    open: Object.freeze({
      readMode: 'all_except_blacklist',
      writeScope: 'known_chats',
      openApproval: 'auto',
      mediaApproval: 'required',
      sendQuota: PRESET_DEFAULT_SEND_QUOTA,
    }),
  });

export const ALIAS_SOURCES = ['owner', 'auto'] as const;
export const AliasSourceSchema = z.enum(ALIAS_SOURCES);
export type AliasSource = z.infer<typeof AliasSourceSchema>;
export const DEFAULT_ALIAS_SOURCE: AliasSource = 'owner';

export const AUTO_ALIAS_PREFIX = 'auto_';
export const FULL_SYNC_ALIAS_PREFIX = 'auto_sync_';
export const FULL_LIVE_ALIAS_PREFIX = 'auto_live_';

export function isFullSyncAlias(alias: string): boolean {
  return alias.startsWith(FULL_SYNC_ALIAS_PREFIX) &&
    /^[0-9a-f]{12}$/.test(alias.slice(FULL_SYNC_ALIAS_PREFIX.length));
}

export function isHistoryAlias(alias: string): boolean {
  return isFullSyncAlias(alias) ||
    (alias.startsWith(FULL_LIVE_ALIAS_PREFIX) &&
      /^[0-9a-f]{12}$/.test(alias.slice(FULL_LIVE_ALIAS_PREFIX.length)));
}

export const MAX_AUTO_ALIASES_PER_ACCOUNT = 500;
export const MAX_AUTO_ALIASES_PER_HOUR = 50;

export const AutoAliasStateSchema = z.strictObject({
  enabled: z.boolean(),
  disabledReason: z.enum(['missing_self_identity', 'cap_reached']).nullable(),
  autoAliasCount: z.number().int().min(0),
  autoAliasCap: z.number().int().min(1),
});
export type AutoAliasState = z.infer<typeof AutoAliasStateSchema>;

export const PERMISSION_TIERS = ['L0', 'L1', 'L2', 'L3', 'L4'] as const;
export const PermissionTierSchema = z.enum(PERMISSION_TIERS);
export type PermissionTier = z.infer<typeof PermissionTierSchema>;

export const PERMISSION_TIER_RANK: Readonly<Record<PermissionTier, number>> = Object.freeze({
  L0: 0,
  L1: 1,
  L2: 2,
  L3: 3,
  L4: 4,
});

/**
 * Resolves a numeric rank for permission tier transition gating (R7).
 * Legacy tokens (`permissionTier === null | undefined`) rank as `L3` (3).
 */
export function resolvePermissionTierRank(tier: PermissionTier | null | undefined): number {
  if (tier === null || tier === undefined) {
    return PERMISSION_TIER_RANK.L3;
  }
  return PERMISSION_TIER_RANK[tier];
}

export const BLACKLIST_SCOPES = ['read', 'write', 'both'] as const;
export const BlacklistScopeSchema = z.enum(BLACKLIST_SCOPES);
export type BlacklistScope = z.infer<typeof BlacklistScopeSchema>;

export const ChatBlacklistEntrySchema = z.strictObject({
  id: z.string().min(1),
  accountId: z.string().min(1),
  tokenId: z.string().min(1).nullable(),
  aliasId: z.string().min(1).nullable(),
  jids: z.array(z.string().min(1)),
  scope: BlacklistScopeSchema,
  reason: z.string().max(256),
  createdAt: z.string().min(1),
  revokedAt: z.string().min(1).nullable(),
});
export type ChatBlacklistEntry = z.infer<typeof ChatBlacklistEntrySchema>;

export const STEP_UP_ACRS = ['mfa', 'phishing_resistant'] as const;
export const StepUpAcrSchema = z.enum(STEP_UP_ACRS);
export type StepUpAcr = z.infer<typeof StepUpAcrSchema>;

export const STEP_UP_FACTOR_TYPES = ['totp', 'passphrase', 'passkey'] as const;
export const StepUpFactorTypeSchema = z.enum(STEP_UP_FACTOR_TYPES);
export type StepUpFactorType = z.infer<typeof StepUpFactorTypeSchema>;

export const WEBAUTHN_COSE_ALGORITHMS = [-7, -8, -257] as const;
export type WebAuthnCoseAlgorithm = (typeof WEBAUTHN_COSE_ALGORITHMS)[number];
export const WebAuthnCoseAlgorithmSchema = z.union([
  z.literal(-7),
  z.literal(-8),
  z.literal(-257),
]);

export const WebAuthnAssertionSchema = z.strictObject({
  rawId: z.string().min(1),
  clientDataJSON: z.string().min(1),
  authenticatorData: z.string().min(1),
  signature: z.string().min(1),
  userHandle: z.string().min(1).nullable().optional(),
});
export type WebAuthnAssertion = z.infer<typeof WebAuthnAssertionSchema>;

export const WebAuthnPopAssertionSchema = z.strictObject({
  popChallengeId: z.string().min(1),
  rawId: z.string().min(1),
  clientDataJSON: z.string().min(1),
  authenticatorData: z.string().min(1),
  signature: z.string().min(1),
  userHandle: z.string().min(1).nullable().optional(),
});
export type WebAuthnPopAssertion = z.infer<typeof WebAuthnPopAssertionSchema>;

export const WebAuthnPasskeyEnrollPayloadSchema = z.strictObject({
  credentialId: z.string().min(1),
  rpId: z.string().min(1).max(255),
  coseAlgorithm: WebAuthnCoseAlgorithmSchema,
  publicKeySpkiBase64: z.string().min(1),
  transports: z.array(z.string().min(1).max(64)).max(16).optional(),
  popAssertion: WebAuthnPopAssertionSchema,
});
export type WebAuthnPasskeyEnrollPayload = z.infer<typeof WebAuthnPasskeyEnrollPayloadSchema>;

export const ELEVATION_ACTIONS = ['send:text', 'send:menu', 'send:media'] as const;
export const ElevationActionSchema = z.enum(ELEVATION_ACTIONS);
export type ElevationAction = z.infer<typeof ElevationActionSchema>;

export const ELEVATION_TARGET_MODES = ['whitelist', 'all_except_blacklist'] as const;
export const ElevationTargetModeSchema = z.enum(ELEVATION_TARGET_MODES);
export type ElevationTargetMode = z.infer<typeof ElevationTargetModeSchema>;

export const MIN_ELEVATION_TTL_SECONDS = 300;
export const MIN_ELEVATION_TTL_SKEW_SECONDS = 5;
export const MAX_ELEVATION_TTL_SECONDS = 3600;
export const MAX_ELEVATION_BUDGET = 100;
export const MAX_ELEVATION_RATE_COUNT = 1000;
export const MIN_ELEVATION_RATE_PERIOD_SECONDS = 60;
export const MAX_ELEVATION_RATE_PERIOD_SECONDS = 3600;
export const MAX_ELEVATION_PENDING_APPROVAL_TTL_MS = 24 * 60 * 60 * 1000;

export const ElevationRateLimitSchema = z.strictObject({
  count: z.number().int().min(1).max(MAX_ELEVATION_RATE_COUNT),
  periodSeconds: z
    .number()
    .int()
    .min(MIN_ELEVATION_RATE_PERIOD_SECONDS)
    .max(MAX_ELEVATION_RATE_PERIOD_SECONDS),
});
export type ElevationRateLimit = z.infer<typeof ElevationRateLimitSchema>;

export const DOCTOR_PROFILES = ['hardened', 'desktop'] as const;
export const DoctorProfileSchema = z.enum(DOCTOR_PROFILES);
export type DoctorProfile = z.infer<typeof DoctorProfileSchema>;
export const DEFAULT_DOCTOR_PROFILE: DoctorProfile = 'hardened';

export const E164Schema = z.string().regex(E164_REGEX);

export function normalizeE164Digits(input: string): string {
  if (!E164_REGEX.test(input)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Phone number must be E.164 format with 7 to 15 digits (optional leading +)',
      { field: 'phoneNumber' },
    );
  }
  return input.startsWith('+') ? input.slice(1) : input;
}

export const PN_JID_DOMAIN = 's.whatsapp.net';
export const LID_JID_DOMAIN = 'lid';
export const GROUP_JID_DOMAIN = 'g.us';

export type JidKind = 'pn' | 'lid' | 'group' | 'unknown';

export function normalizeJid(jid: string): string {
  const trimmed = jid.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid WhatsApp JID format', { field: 'jid' });
  }
  const atIndex = trimmed.indexOf('@');
  if (atIndex <= 0 || atIndex !== trimmed.lastIndexOf('@') || atIndex === trimmed.length - 1) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid WhatsApp JID format', { field: 'jid' });
  }
  const rawUser = trimmed.slice(0, atIndex);
  const domain = trimmed.slice(atIndex + 1).toLowerCase();
  const colonIndex = rawUser.indexOf(':');
  const baseUser = colonIndex === -1 ? rawUser : rawUser.slice(0, colonIndex);

  if (baseUser.length === 0 || domain.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Invalid WhatsApp JID format', { field: 'jid' });
  }
  if (colonIndex !== -1) {
    const deviceSuffix = rawUser.slice(colonIndex + 1);
    if (!/^\d+$/.test(deviceSuffix)) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid WhatsApp JID device suffix', {
        field: 'jid',
      });
    }
  }

  return `${baseUser}@${domain}`;
}

export function getJidKind(jid: string): JidKind {
  const normalized = normalizeJid(jid);
  const domain = normalized.slice(normalized.indexOf('@') + 1);
  if (domain === PN_JID_DOMAIN) {
    return 'pn';
  }
  if (domain === LID_JID_DOMAIN) {
    return 'lid';
  }
  if (domain === GROUP_JID_DOMAIN) {
    return 'group';
  }
  return 'unknown';
}

export interface SelfChatIdentities {
  readonly pnJid?: string | null;
  readonly lidJid?: string | null;
}

export function isSelfChatJid(candidateJid: string, selfIdentities: SelfChatIdentities): boolean {
  const normalizedCandidate = normalizeJid(candidateJid);
  if (typeof selfIdentities.pnJid === 'string' && selfIdentities.pnJid.length > 0) {
    if (normalizedCandidate === normalizeJid(selfIdentities.pnJid)) {
      return true;
    }
  }
  if (typeof selfIdentities.lidJid === 'string' && selfIdentities.lidJid.length > 0) {
    if (normalizedCandidate === normalizeJid(selfIdentities.lidJid)) {
      return true;
    }
  }
  return false;
}

export const DOCX_MIME = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
export const XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
export const ALLOWED_MEDIA_MIME_TYPES = [
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp',
  'audio/ogg',
  'video/mp4',
  DOCX_MIME,
  XLSX_MIME,
] as const;

export const AllowedMediaMimeTypeSchema = z.enum(ALLOWED_MEDIA_MIME_TYPES);
export type AllowedMediaMimeType = z.infer<typeof AllowedMediaMimeTypeSchema>;

export const MAX_AGENT_MEDIA_BYTES = 4 * 1024 * 1024;
export const MAX_AGENT_AUDIO_DOWNLOAD_BYTES = 16 * 1024 * 1024;

export function normalizeDownloadMime(mime: string): string {
  return /^audio\/ogg(?:[ \t]*;[ \t]*codecs[ \t]*=[ \t]*opus)?$/i.test(mime.trim())
    ? 'audio/ogg'
    : mime;
}

export function agentDownloadByteCap(mime: string): number {
  return normalizeDownloadMime(mime) === 'audio/ogg'
    ? MAX_AGENT_AUDIO_DOWNLOAD_BYTES
    : MAX_AGENT_MEDIA_BYTES;
}

export const MAX_OWNER_MEDIA_BYTES = 64 * 1024 * 1024;
export const MAX_MCP_RAW_BODY_BYTES = 6 * 1024 * 1024;
export const MAX_WAIT_TIMEOUT_SECONDS = 45;
export const MAX_WAIT_MESSAGES = 100;

export const POLICY_PROFILES = ['read-only', 'mandate-scoped', 'group-allowlist'] as const;
export const PolicyProfileSchema = z.enum(POLICY_PROFILES);
export type PolicyProfile = z.infer<typeof PolicyProfileSchema>;

export const ACCOUNT_STATUSES = [
  'unbound',
  'disconnected',
  'connecting',
  'connected',
  'unlinked',
  'halted',
] as const;
export const AccountStatusSchema = z.enum(ACCOUNT_STATUSES);
export type AccountStatus = z.infer<typeof AccountStatusSchema>;

export const AccountSchema = z.strictObject({
  id: z.string().min(1),
  slotId: z.string().min(1).nullable(),
  displayName: z.string().min(1).max(128),
  role: AccountRoleSchema.optional(),
  readMode: AccountReadModeSchema.optional(),
  writeScope: AccountWriteScopeSchema.optional(),
  openApproval: AccountOpenApprovalSchema.optional(),
  mediaApproval: AccountMediaApprovalSchema.optional(),
  sendQuota: AccountSendQuotaSchema.optional(),
  allowUnresolvedLidAutoAlias: z.boolean().optional(),
  autoAliasState: AutoAliasStateSchema.optional(),
  status: AccountStatusSchema,
  policyProfiles: z.array(PolicyProfileSchema).min(1),
  pnJid: z.string().min(1).nullable(),
  lidJid: z.string().min(1).nullable(),
  linkedAt: z.string().min(1).nullable(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
});

export type Account = z.infer<typeof AccountSchema>;

export const AgentAccountSummarySchema = z.strictObject({
  id: z.string().min(1),
  displayName: z.string().min(1).max(128),
  role: AccountRoleSchema.optional(),
  status: AccountStatusSchema,
  policyProfiles: z.array(PolicyProfileSchema).min(1),
  linkedAt: z.string().min(1).nullable(),
});

export type AgentAccountSummary = z.infer<typeof AgentAccountSummarySchema>;

export const ALIAS_TYPES = ['dm', 'group'] as const;
export const AliasTypeSchema = z.enum(ALIAS_TYPES);
export type AliasType = z.infer<typeof AliasTypeSchema>;

export const AliasSchema = z.strictObject({
  id: z.string().min(1),
  accountId: z.string().min(1),
  alias: z.string().min(1).max(128),
  type: AliasTypeSchema,
  displayName: z.string().min(1).max(128),
  jid: z.string().min(1),
  altJids: z.array(z.string().min(1)).optional(),
  allowlisted: z.boolean(),
  source: AliasSourceSchema.optional(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
});

export type Alias = z.infer<typeof AliasSchema>;

export const AgentAliasSchema = z.strictObject({
  untrustedName: UntrustedTextSchema.optional(),
  id: z.string().min(1),
  accountId: z.string().min(1),
  alias: z.string().min(1).max(128),
  type: AliasTypeSchema,
  displayName: z.string().min(1).max(128),
  allowlisted: z.boolean(),
  source: AliasSourceSchema.optional(),
});

export type AgentAlias = z.infer<typeof AgentAliasSchema>;

export const MANDATE_ACTIONS = [
  'send:text',
  'send:media',
  'send:menu',
  'media:download',
] as const;
export const MandateActionSchema = z.enum(MANDATE_ACTIONS);
export type MandateAction = z.infer<typeof MandateActionSchema>;

export const MANDATE_APPROVAL_MODES = ['required', 'auto'] as const;
export const MandateApprovalModeSchema = z.enum(MANDATE_APPROVAL_MODES);
export type MandateApprovalMode = z.infer<typeof MandateApprovalModeSchema>;

export const MandateRateLimitSchema = z.strictObject({
  count: z.number().int().min(1).max(MAX_MANDATE_RATE_COUNT),
  periodSeconds: z
    .number()
    .int()
    .min(MIN_MANDATE_RATE_PERIOD_SECONDS)
    .max(MAX_MANDATE_RATE_PERIOD_SECONDS),
});

export type MandateRateLimit = z.infer<typeof MandateRateLimitSchema>;

export const MandateSchema = z.strictObject({
  id: z.string().min(1),
  version: z.number().int().min(1),
  previousMandateId: z.string().min(1).nullable(),
  accountId: z.string().min(1),
  tokenIds: z.array(z.string().min(1)).min(1),
  aliasIds: z.array(z.string().min(1)).min(1),
  actions: z.array(MandateActionSchema).min(1),
  budgetTotal: z.number().int().min(0),
  budgetRemaining: z.number().int().min(0),
  expiresAt: z.string().min(1),
  revokedAt: z.string().min(1).nullable(),
  approvalMode: MandateApprovalModeSchema,
  rateLimit: MandateRateLimitSchema.nullable().optional(),
  rateUsedInWindow: z.number().int().min(0).nullable().optional(),
  expiringSoon: z.boolean().optional(),
  lowBudget: z.boolean().optional(),
  createdAt: z.string().min(1),
});

export type Mandate = z.infer<typeof MandateSchema>;

export const ElevationGrantSchema = z.strictObject({
  id: z.string().min(1),
  accountId: z.string().min(1),
  tokenId: z.string().min(1),
  actions: z.array(ElevationActionSchema).min(1),
  targetMode: ElevationTargetModeSchema,
  aliasIds: z.array(z.string().min(1)),
  budgetTotal: z.number().int().min(1).max(MAX_ELEVATION_BUDGET),
  budgetRemaining: z.number().int().min(0).max(MAX_ELEVATION_BUDGET),
  rateLimit: ElevationRateLimitSchema.nullable(),
  approvalMode: MandateApprovalModeSchema,
  approverAcr: StepUpAcrSchema,
  reason: z.string().max(256),
  expiresAt: z.string().min(1),
  revokedAt: z.string().min(1).nullable(),
  createdAt: z.string().min(1),
});
export type ElevationGrant = z.infer<typeof ElevationGrantSchema>;

export const AgentElevationSummarySchema = z.strictObject({
  id: z.string().min(1),
  accountId: z.string().min(1),
  actions: z.array(ElevationActionSchema).min(1),
  targetMode: ElevationTargetModeSchema,
  aliasIds: z.array(z.string().min(1)),
  budgetTotal: z.number().int().min(1).max(MAX_ELEVATION_BUDGET),
  budgetRemaining: z.number().int().min(0).max(MAX_ELEVATION_BUDGET),
  rateLimit: ElevationRateLimitSchema.nullable().optional(),
  rateUsedInWindow: z.number().int().min(0).nullable().optional(),
  approvalMode: MandateApprovalModeSchema,
  expiresAt: z.string().min(1),
  createdAt: z.string().min(1),
});
export type AgentElevationSummary = z.infer<typeof AgentElevationSummarySchema>;

export function computeMandateExpiringSoon(
  mandate: { readonly expiresAt: string; readonly revokedAt: string | null },
  now: Date | number | string = Date.now(),
  thresholdDays: number = MANDATE_EXPIRING_SOON_DAYS,
): boolean {
  if (mandate.revokedAt !== null) {
    return false;
  }
  const nowMs =
    typeof now === 'number' ? now : now instanceof Date ? now.getTime() : Date.parse(now);
  const expiresMs = Date.parse(mandate.expiresAt);
  if (!Number.isFinite(nowMs) || !Number.isFinite(expiresMs)) {
    return false;
  }
  const thresholdMs = thresholdDays * 86_400_000;
  return expiresMs > nowMs && expiresMs - nowMs <= thresholdMs;
}

export function computeMandateLowBudget(
  mandate: { readonly budgetTotal: number | null; readonly budgetRemaining: number },
  ratio: number = MANDATE_LOW_BUDGET_RATIO,
): boolean {
  if (mandate.budgetTotal === null) {
    return false;
  }
  return mandate.budgetRemaining <= Math.max(1, Math.floor(mandate.budgetTotal * ratio));
}

export const TOKEN_SCOPES = [
  'read',
  'mandates:read',
  'send:text',
  'send:media',
  'send:menu',
  'media:stage',
  'media:download',
  'outbox:cancel',
] as const;

export const TokenScopeSchema = z.enum(TOKEN_SCOPES);
export type TokenScope = z.infer<typeof TokenScopeSchema>;

export const MCP_TOOL_NAMES = [
  'wa_accounts_list',
  'wa_aliases_list',
  'wa_messages_list',
  'wa_messages_wait',
  'wa_outbox_status',
  'wa_mandates_list',
  'wa_send_text',
  'wa_send_media',
  'wa_menu_reply',
  'wa_media_stage',
  'wa_media_download',
  'wa_outbox_cancel',
] as const;

export const McpToolNameSchema = z.enum(MCP_TOOL_NAMES);
export type McpToolName = z.infer<typeof McpToolNameSchema>;

export const TOKEN_SCOPE_TOOL_MAP: Readonly<Record<TokenScope, readonly McpToolName[]>> =
  Object.freeze({
    read: Object.freeze([
      'wa_accounts_list',
      'wa_aliases_list',
      'wa_messages_list',
      'wa_messages_wait',
      'wa_outbox_status',
    ] as const),
    'mandates:read': Object.freeze(['wa_mandates_list'] as const),
    'send:text': Object.freeze(['wa_send_text'] as const),
    'send:media': Object.freeze(['wa_send_media'] as const),
    'send:menu': Object.freeze(['wa_menu_reply'] as const),
    'media:stage': Object.freeze(['wa_media_stage'] as const),
    'media:download': Object.freeze(['wa_media_download'] as const),
    'outbox:cancel': Object.freeze(['wa_outbox_cancel'] as const),
  });

export const TOOL_REQUIRED_SCOPE_MAP: Readonly<Record<McpToolName, TokenScope>> = Object.freeze({
  wa_accounts_list: 'read',
  wa_aliases_list: 'read',
  wa_messages_list: 'read',
  wa_messages_wait: 'read',
  wa_outbox_status: 'read',
  wa_mandates_list: 'mandates:read',
  wa_send_text: 'send:text',
  wa_send_media: 'send:media',
  wa_menu_reply: 'send:menu',
  wa_media_stage: 'media:stage',
  wa_media_download: 'media:download',
  wa_outbox_cancel: 'outbox:cancel',
});

export function hasScopeForTool(scopes: readonly TokenScope[], toolName: McpToolName): boolean {
  const required = TOOL_REQUIRED_SCOPE_MAP[toolName];
  return scopes.includes(required);
}

export const READ_TAINTING_SCOPES: readonly TokenScope[] = Object.freeze([
  'read',
  'media:download',
]);

export function isTaintingScopeSet(scopes: readonly TokenScope[]): boolean {
  return scopes.some((scope) => READ_TAINTING_SCOPES.includes(scope));
}

export const TokenIntrospectResponseSchema = z.strictObject({
  active: z.boolean(),
  tokenId: z.string().min(1),
  accountIds: z.array(z.string().min(1)),
  scopes: z.array(TokenScopeSchema),
  tainted: z.boolean(),
  expiresAt: z.string().min(1).nullable(),
  readAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  identityAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  principalId: z.string().min(1).optional(),
  permissionTier: PermissionTierSchema.nullable().optional(),
});

export type TokenIntrospectResponse = z.infer<typeof TokenIntrospectResponseSchema>;

export const MESSAGE_ORIGINS = ['device', 'gateway'] as const;
export const MessageOriginSchema = z.enum(MESSAGE_ORIGINS);
export type MessageOrigin = z.infer<typeof MessageOriginSchema>;

export const AgentMessageMediaMetaSchema = z.strictObject({
  mimeType: z.string().min(1),
  sizeBytes: z.number().int().min(0).optional(),
  hasMedia: z.literal(true),
});

export const AgentMessageSchema = z.strictObject({
  history: z.boolean().optional(),
  messageId: z.string().min(1),
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  direction: z.enum(['inbound', 'outbound']),
  origin: MessageOriginSchema,
  participantAliasId: z.string().min(1).optional(),
  quotedMessageId: z.string().min(1).optional(),
  timestamp: z.string().min(1),
  cursor: z.string().min(1),
  untrusted: z.literal(true),
  fields: UntrustedInboundFieldsSchema,
  media: AgentMessageMediaMetaSchema.optional(),
  menuOptions: UntrustedMenuOptionsSchema.optional(),
});

export type AgentMessage = z.infer<typeof AgentMessageSchema>;

export interface AliasFilterInput {
  readonly aliasId?: string;
  readonly aliasIds?: readonly string[];
}

export function resolveRequestedAliasFilter(
  input: AliasFilterInput,
): readonly string[] | undefined {
  if (input.aliasId !== undefined && input.aliasIds !== undefined) {
    throw new GatewayError('ERR_VALIDATION', 'Cannot specify both aliasId and aliasIds', {
      fields: ['aliasId', 'aliasIds'],
    });
  }
  if (input.aliasId !== undefined) {
    if (input.aliasId.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'aliasId must be a non-empty string', {
        field: 'aliasId',
      });
    }
    return [input.aliasId];
  }
  if (input.aliasIds !== undefined) {
    if (input.aliasIds.length === 0 || input.aliasIds.length > MAX_MESSAGE_FILTER_ALIAS_IDS) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `aliasIds must contain between 1 and ${MAX_MESSAGE_FILTER_ALIAS_IDS} alias IDs`,
        { field: 'aliasIds', max: MAX_MESSAGE_FILTER_ALIAS_IDS },
      );
    }
    const deduped: string[] = [];
    const seen = new Set<string>();
    for (const id of input.aliasIds) {
      if (id.length === 0) {
        throw new GatewayError('ERR_VALIDATION', 'aliasIds entries must be non-empty strings', {
          field: 'aliasIds',
        });
      }
      if (!seen.has(id)) {
        seen.add(id);
        deduped.push(id);
      }
    }
    return deduped;
  }
  return undefined;
}

// ============================================================================
// 12 Curated MCP Tool Input & Output Schemas (Pure z.strictObject — NO pipes/transforms/refines)
// ============================================================================

export const WaAccountsListInputSchema = z.strictObject({});
export const WaAccountsListOutputSchema = z.strictObject({
  accounts: z.array(AgentAccountSummarySchema),
  gatewayCapabilities: z.array(GatewayCapabilitySchema).optional(),
  readAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  identityAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
});

export const WaAliasesListInputSchema = z.strictObject({
  accountId: z.string().min(1),
  limit: z.number().int().min(1).max(MAX_AUTO_ALIASES_PER_ACCOUNT).optional(),
  cursor: z.string().min(1).optional(),
});
export const WaAliasesListOutputSchema = z.strictObject({
  accountId: z.string().min(1),
  aliases: z.array(AgentAliasSchema),
  nextCursor: z.string().nullable().optional(),
});

export const MAX_MESSAGE_SEARCH_LENGTH = 256;

export const WaMessagesListInputSchema = z.strictObject({
  order: z.enum(['forward', 'backward']).optional(),
  search: z.string().min(1).max(MAX_MESSAGE_SEARCH_LENGTH).optional(),
  accountId: z.string().min(1),
  aliasId: z.string().min(1).optional(),
  aliasIds: z.array(z.string().min(1)).min(1).max(MAX_MESSAGE_FILTER_ALIAS_IDS).optional(),
  cursor: z.string().min(1).optional(),
  limit: z.number().int().min(1).max(MAX_WAIT_MESSAGES).optional(),
});
export const WaMessagesListOutputSchema = z.strictObject({
  accountId: z.string().min(1),
  messages: z.array(AgentMessageSchema),
  nextCursor: z.string().nullable(),
  cursorExpired: z.boolean(),
});

export const WaMessagesWaitInputSchema = z.strictObject({
  accountId: z.string().min(1),
  aliasId: z.string().min(1).optional(),
  aliasIds: z.array(z.string().min(1)).min(1).max(MAX_MESSAGE_FILTER_ALIAS_IDS).optional(),
  cursor: z.string().min(1).optional(),
  timeoutSeconds: z.number().int().min(1).max(MAX_WAIT_TIMEOUT_SECONDS).optional(),
  limit: z.number().int().min(1).max(MAX_WAIT_MESSAGES).optional(),
});
export const WaMessagesWaitOutputSchema = z.strictObject({
  accountId: z.string().min(1),
  messages: z.array(AgentMessageSchema),
  cursor: z.string().nullable(),
  timedOut: z.boolean(),
  cursorExpired: z.boolean(),
});

export const WaSendTextInputSchema = z.strictObject({
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  text: z.string().min(1).max(4096),
  idempotencyKey: z.string().min(1).max(128),
  quotedMessageId: z.string().regex(QUOTED_MESSAGE_ID_REGEX).optional(),
  mandateId: z.string().min(1).optional(),
});
export const WaSendTextOutputSchema = z.strictObject({
  outboxId: z.string().min(1),
  status: OutboxStatusSchema,
  messageId: z.string().min(1).optional(),
  approvalReason: OutboxApprovalReasonSchema.optional(),
  ownerNotice: z.literal('requested').optional(),
  replayed: z.boolean(),
});

export const WaSendMediaInputSchema = z.strictObject({
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  mediaRef: z.string().min(1),
  caption: z.string().max(2048).optional(),
  idempotencyKey: z.string().min(1).max(128),
  mandateId: z.string().min(1).optional(),
});
export const WaSendMediaOutputSchema = z.strictObject({
  outboxId: z.string().min(1),
  status: OutboxStatusSchema,
  messageId: z.string().min(1).optional(),
  approvalReason: OutboxApprovalReasonSchema.optional(),
  ownerNotice: z.literal('requested').optional(),
  replayed: z.boolean(),
});

export const WaMenuReplyInputSchema = z.strictObject({
  accountId: z.string().min(1),
  aliasId: z.string().min(1),
  targetMessageId: z.string().min(1),
  selectedOptionId: z.string().min(1).max(256),
  selectedText: z.string().min(1).max(256).optional(),
  idempotencyKey: z.string().min(1).max(128),
  mandateId: z.string().min(1).optional(),
});
export const WaMenuReplyOutputSchema = z.strictObject({
  outboxId: z.string().min(1),
  status: OutboxStatusSchema,
  messageId: z.string().min(1).optional(),
  approvalReason: OutboxApprovalReasonSchema.optional(),
  ownerNotice: z.literal('requested').optional(),
  replayed: z.boolean(),
});

export const WaOutboxStatusInputSchema = z.strictObject({
  accountId: z.string().min(1),
  outboxId: z.string().min(1),
});
export const WaOutboxStatusOutputSchema = z.strictObject({
  item: OutboxStatusViewSchema,
});

export const WaOutboxCancelInputSchema = z.strictObject({
  accountId: z.string().min(1),
  outboxId: z.string().min(1),
});
export const WaOutboxCancelOutputSchema = z.strictObject({
  outboxId: z.string().min(1),
  status: z.literal('cancelled'),
  cancelReason: OutboxCancelReasonSchema,
});

export const WaMandatesListCheckInputSchema = z.strictObject({
  aliasId: z.string().min(1),
  action: OutboxActionSchema,
  mandateId: z.string().min(1).optional(),
});
export type WaMandatesListCheckInput = z.infer<typeof WaMandatesListCheckInputSchema>;

export const WaMandatesListCheckOutputSchema = z.strictObject({
  decision: z.enum(['queued', 'pending_approval', 'denied']),
  authPath: OutboxAuthPathSchema.optional(),
  approvalReason: OutboxApprovalReasonSchema.optional(),
  errorCode: ErrorCodeSchema.optional(),
});
export type WaMandatesListCheckOutput = z.infer<typeof WaMandatesListCheckOutputSchema>;

export const WaMandatesListInputSchema = z.strictObject({
  accountId: z.string().min(1),
  check: WaMandatesListCheckInputSchema.optional(),
});
export const WaMandatesListOutputSchema = z.strictObject({
  accountId: z.string().min(1),
  mandates: z.array(MandateSchema),
  elevations: z.array(AgentElevationSummarySchema).optional(),
  check: WaMandatesListCheckOutputSchema.optional(),
});

export const WaMediaStageInputSchema = z.strictObject({
  accountId: z.string().min(1),
  mimeType: AllowedMediaMimeTypeSchema,
  fileName: z.string().min(1).max(255),
  contentBase64: z.string().min(1),
});
export const WaMediaStageOutputSchema = z.strictObject({
  mediaRef: z.string().min(1),
  mimeType: AllowedMediaMimeTypeSchema,
  sha256: z.string().regex(SHA256_HEX_REGEX),
  sizeBytes: z.number().int().min(1),
  fileName: z.string().min(1).max(255),
  expiresAt: z.string().min(1),
});

export const WaMediaDownloadInputSchema = z.strictObject({
  accountId: z.string().min(1),
  messageId: z.string().min(1),
});
export const WaMediaDownloadOutputSchema = z.strictObject({
  messageId: z.string().min(1),
  mimeType: AllowedMediaMimeTypeSchema,
  sha256: z.string().regex(SHA256_HEX_REGEX),
  sizeBytes: z.number().int().min(1),
  fileName: z.string().min(1).max(255),
  contentBase64: z.string().min(1),
});

export const MCP_TOOL_INPUT_SCHEMAS = Object.freeze({
  wa_accounts_list: WaAccountsListInputSchema,
  wa_aliases_list: WaAliasesListInputSchema,
  wa_messages_list: WaMessagesListInputSchema,
  wa_messages_wait: WaMessagesWaitInputSchema,
  wa_outbox_status: WaOutboxStatusInputSchema,
  wa_mandates_list: WaMandatesListInputSchema,
  wa_send_text: WaSendTextInputSchema,
  wa_send_media: WaSendMediaInputSchema,
  wa_menu_reply: WaMenuReplyInputSchema,
  wa_media_stage: WaMediaStageInputSchema,
  wa_media_download: WaMediaDownloadInputSchema,
  wa_outbox_cancel: WaOutboxCancelInputSchema,
} as const satisfies Record<McpToolName, z.ZodObject<z.ZodRawShape>>);

export const MCP_TOOL_OUTPUT_SCHEMAS = Object.freeze({
  wa_accounts_list: WaAccountsListOutputSchema,
  wa_aliases_list: WaAliasesListOutputSchema,
  wa_messages_list: WaMessagesListOutputSchema,
  wa_messages_wait: WaMessagesWaitOutputSchema,
  wa_outbox_status: WaOutboxStatusOutputSchema,
  wa_mandates_list: WaMandatesListOutputSchema,
  wa_send_text: WaSendTextOutputSchema,
  wa_send_media: WaSendMediaOutputSchema,
  wa_menu_reply: WaMenuReplyOutputSchema,
  wa_media_stage: WaMediaStageOutputSchema,
  wa_media_download: WaMediaDownloadOutputSchema,
  wa_outbox_cancel: WaOutboxCancelOutputSchema,
} as const satisfies Record<McpToolName, z.ZodObject<z.ZodRawShape>>);

export type WaAccountsListInput = z.infer<typeof WaAccountsListInputSchema>;
export type WaAccountsListOutput = z.infer<typeof WaAccountsListOutputSchema>;
export type WaAliasesListInput = z.infer<typeof WaAliasesListInputSchema>;
export type WaAliasesListOutput = z.infer<typeof WaAliasesListOutputSchema>;
export type WaMessagesListInput = z.infer<typeof WaMessagesListInputSchema>;
export type WaMessagesListOutput = z.infer<typeof WaMessagesListOutputSchema>;
export type WaMessagesWaitInput = z.infer<typeof WaMessagesWaitInputSchema>;
export type WaMessagesWaitOutput = z.infer<typeof WaMessagesWaitOutputSchema>;
export type WaSendTextInput = z.infer<typeof WaSendTextInputSchema>;
export type WaSendTextOutput = z.infer<typeof WaSendTextOutputSchema>;
export type WaSendMediaInput = z.infer<typeof WaSendMediaInputSchema>;
export type WaSendMediaOutput = z.infer<typeof WaSendMediaOutputSchema>;
export type WaMenuReplyInput = z.infer<typeof WaMenuReplyInputSchema>;
export type WaMenuReplyOutput = z.infer<typeof WaMenuReplyOutputSchema>;
export type WaOutboxStatusInput = z.infer<typeof WaOutboxStatusInputSchema>;
export type WaOutboxStatusOutput = z.infer<typeof WaOutboxStatusOutputSchema>;
export type WaOutboxCancelInput = z.infer<typeof WaOutboxCancelInputSchema>;
export type WaOutboxCancelOutput = z.infer<typeof WaOutboxCancelOutputSchema>;
export type WaMandatesListInput = z.infer<typeof WaMandatesListInputSchema>;
export type WaMandatesListOutput = z.infer<typeof WaMandatesListOutputSchema>;
export type WaMediaStageInput = z.infer<typeof WaMediaStageInputSchema>;
export type WaMediaStageOutput = z.infer<typeof WaMediaStageOutputSchema>;
export type WaMediaDownloadInput = z.infer<typeof WaMediaDownloadInputSchema>;
export type WaMediaDownloadOutput = z.infer<typeof WaMediaDownloadOutputSchema>;

// ============================================================================
// Owner Plane V1.2 DTOs (Strictly Owner Plane — Never Exposed on Agent Plane)
// ============================================================================

export const OwnerStepUpCredentialSchema = z.strictObject({
  challengeId: z.string().min(1),
  code: z.string().min(1).optional(),
  passphrase: z.string().min(1).optional(),
  webAuthnAssertion: WebAuthnAssertionSchema.optional(),
});
export type OwnerStepUpCredential = z.infer<typeof OwnerStepUpCredentialSchema>;

export const OwnerAccountUpdateBodySchema = z.strictObject({
  displayName: z.string().min(1).max(128).optional(),
  role: AccountRoleSchema.optional(),
  readMode: AccountReadModeSchema.optional(),
  writeScope: AccountWriteScopeSchema.optional(),
  openApproval: AccountOpenApprovalSchema.optional(),
  mediaApproval: AccountMediaApprovalSchema.optional(),
  sendQuota: AccountSendQuotaSchema.optional(),
  allowUnresolvedLidAutoAlias: z.boolean().optional(),
  purgeAutoAliases: z.boolean().optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
});
export type OwnerAccountUpdateBody = z.infer<typeof OwnerAccountUpdateBodySchema>;

export const MAX_BATCH_STEP_UP_OPS = 8;

export const BATCH_STEP_UP_ALLOWED_OPS = [
  'alias:add',
  'alias:update',
  'blacklist:add',
  'policy:set',
  'token:issue',
  'mandate:create',
  'mandate:renew',
  'elevation:grant',
  'outbox:approve',
  'outbox:send',
] as const;

export const BatchStepUpAllowedOpSchema = z.enum(BATCH_STEP_UP_ALLOWED_OPS);
export type BatchStepUpAllowedOp = z.infer<typeof BatchStepUpAllowedOpSchema>;

export const BatchStepUpOperationSchema = z.strictObject({
  op: BatchStepUpAllowedOpSchema,
  params: z.record(z.string(), z.unknown()),
});
export type BatchStepUpOperation = z.infer<typeof BatchStepUpOperationSchema>;

export const OwnerBatchStepUpBodySchema = z.strictObject({
  batchId: z.string().min(1).max(128).optional(),
  operations: z.array(BatchStepUpOperationSchema).min(1).max(MAX_BATCH_STEP_UP_OPS),
  revealTokens: z.boolean().optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
});
export type OwnerBatchStepUpBody = z.infer<typeof OwnerBatchStepUpBodySchema>;

export const OwnerMandateCreateBodySchema = z.strictObject({
  accountId: z.string().min(1),
  tokenIds: z.array(z.string().min(1)).min(1),
  aliasIds: z.array(z.string().min(1)).min(1),
  actions: z.array(MandateActionSchema).min(1),
  budgetTotal: z.number().int().min(0),
  expiresAt: z.string().min(1),
  approvalMode: MandateApprovalModeSchema.optional(),
  rateLimit: MandateRateLimitSchema.nullable().optional(),
  allowMultiAliasPersonal: z.boolean().optional(),
  allowUnthrottledPersonal: z.boolean().optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
});
export type OwnerMandateCreateBody = z.infer<typeof OwnerMandateCreateBodySchema>;

export const OwnerMandateRenewBodySchema = z.strictObject({
  tokenIds: z.array(z.string().min(1)).min(1).optional(),
  aliasIds: z.array(z.string().min(1)).min(1).optional(),
  actions: z.array(MandateActionSchema).min(1).optional(),
  budgetTotal: z.number().int().min(0).optional(),
  expiresAt: z.string().min(1),
  approvalMode: MandateApprovalModeSchema.optional(),
  rateLimit: MandateRateLimitSchema.nullable().optional(),
  clearRateLimit: z.boolean().optional(),
  revokePrevious: z.boolean().optional(),
  allowMultiAliasPersonal: z.boolean().optional(),
  allowUnthrottledPersonal: z.boolean().optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
});
export type OwnerMandateRenewBody = z.infer<typeof OwnerMandateRenewBodySchema>;

export const OwnerMandateMutationResponseSchema = z.strictObject({
  mandate: MandateSchema,
  warnings: z.array(z.string().min(1)).optional(),
});
export type OwnerMandateMutationResponse = z.infer<typeof OwnerMandateMutationResponseSchema>;

export const OwnerGroupCreateBodySchema = z.strictObject({
  accountId: z.string().min(1),
  subject: z.string().min(1).max(MAX_GROUP_SUBJECT_LENGTH),
  participants: z.array(z.string().min(1)).max(MAX_GROUP_PARTICIPANTS_COUNT).optional(),
  alias: z.string().min(1).max(128),
  displayName: z.string().min(1).max(128).optional(),
  allowlisted: z.boolean().optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
});
export type OwnerGroupCreateBody = z.infer<typeof OwnerGroupCreateBodySchema>;

export const OwnerCreatedGroupSchema = z.strictObject({
  groupJid: z.string().min(1),
  subject: z.string().min(1).max(MAX_GROUP_SUBJECT_LENGTH),
  participantJids: z.array(z.string().min(1)),
  createdAt: z.string().min(1),
});
export type OwnerCreatedGroup = z.infer<typeof OwnerCreatedGroupSchema>;

export const OwnerGroupCreateResponseSchema = z.strictObject({
  group: OwnerCreatedGroupSchema,
  alias: AliasSchema,
});
export type OwnerGroupCreateResponse = z.infer<typeof OwnerGroupCreateResponseSchema>;

export const OwnerKnownChatSchema = z.strictObject({
  jid: z.string().min(1),
  type: AliasTypeSchema,
  displayName: z.string().min(1).max(256),
  lastActivityAt: z.string().min(1).nullable().optional(),
  updatedAt: z.string().min(1).optional(),
  registeredAliasId: z.string().min(1).nullable().optional(),
});
export type OwnerKnownChat = z.infer<typeof OwnerKnownChatSchema>;

export const OwnerChatsListResponseSchema = z.strictObject({
  accountId: z.string().min(1),
  chats: z.array(OwnerKnownChatSchema),
});
export type OwnerChatsListResponse = z.infer<typeof OwnerChatsListResponseSchema>;

export const OwnerChatBackfillBodySchema = z.strictObject({
  accountId: z.string().min(1),
  alias: z.string().min(1).max(128),
  count: z.number().int().min(1).max(MAX_CHAT_BACKFILL_COUNT).optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
});
export type OwnerChatBackfillBody = z.infer<typeof OwnerChatBackfillBodySchema>;

export const OwnerChatBackfillAnchorSchema = z.enum(['stored', 'synthetic']);
export type OwnerChatBackfillAnchor = z.infer<typeof OwnerChatBackfillAnchorSchema>;

export const OwnerChatBackfillResponseSchema = z.strictObject({
  accountId: z.string().min(1),
  alias: z.string().min(1).max(128),
  requested: z.number().int().min(1).max(MAX_CHAT_BACKFILL_COUNT),
  received: z.number().int().min(0),
  anchor: OwnerChatBackfillAnchorSchema,
  timedOut: z.boolean(),
});
export type OwnerChatBackfillResponse = z.infer<typeof OwnerChatBackfillResponseSchema>;

export const MAX_BULK_BACKFILL_COUNT_PER_CHAT = 500;

export const OwnerBulkBackfillBodySchema = z.strictObject({
  accountId: z.string().min(1),
  countPerChat: z.number().int().min(1).max(MAX_BULK_BACKFILL_COUNT_PER_CHAT).optional(),
  allAvailable: z.boolean().optional(),
  stepUp: OwnerStepUpCredentialSchema.optional(),
}).refine(body => body.allAvailable === undefined || body.countPerChat === undefined, {
  error: 'Specify either allAvailable or countPerChat',
});
export type OwnerBulkBackfillBody = z.infer<typeof OwnerBulkBackfillBodySchema>;

export const OwnerBulkBackfillResponseSchema = z.strictObject({
  accountId: z.string().min(1),
  chats: z.number().int().nonnegative(),
  received: z.number().int().nonnegative(),
  timedOut: z.number().int().nonnegative(),
  failed: z.number().int().nonnegative(),
  incomplete: z.number().int().nonnegative(),
  skipped: z.number().int().nonnegative(),
});
export type OwnerBulkBackfillResponse = z.infer<typeof OwnerBulkBackfillResponseSchema>;

// ============================================================================
// RFC 8785 (JCS) Deterministic Canonical JSON Serialization
// ============================================================================

function compareUtf16CodeUnits(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

function serializeCanonical(value: unknown, seen: WeakSet<object>): string {
  if (value === null) {
    return 'null';
  }

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number': {
      if (!Number.isFinite(value)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'RFC 8785 canonical JSON does not permit NaN or Infinity',
        );
      }
      // RFC 8785 §3.2.2.3: -0 serializes as 0, finite numbers follow ES2015 Number.prototype.toString
      return Object.is(value, -0) ? '0' : String(value);
    }
    case 'string':
      return JSON.stringify(value);
    case 'object': {
      if (seen.has(value)) {
        throw new GatewayError('ERR_VALIDATION', 'Circular structure cannot be canonicalized');
      }
      seen.add(value);
      try {
        if (Array.isArray(value)) {
          const items = value.map((item) =>
            item === undefined ? 'null' : serializeCanonical(item, seen),
          );
          return `[${items.join(',')}]`;
        }

        const record = value as Record<string, unknown>;
        const keys = Object.keys(record).sort(compareUtf16CodeUnits);
        const entries: string[] = [];
        for (const key of keys) {
          const propValue = record[key];
          if (propValue === undefined) {
            continue;
          }
          entries.push(`${JSON.stringify(key)}:${serializeCanonical(propValue, seen)}`);
        }
        return `{${entries.join(',')}}`;
      } finally {
        seen.delete(value);
      }
    }
    default:
      throw new GatewayError(
        'ERR_VALIDATION',
        `Unsupported value type '${typeof value}' for RFC 8785 canonical JSON`,
      );
  }
}

export function canonicalJson(value: unknown): string {
  return serializeCanonical(value, new WeakSet<object>());
}

export function canonicalSha256Hex(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}
