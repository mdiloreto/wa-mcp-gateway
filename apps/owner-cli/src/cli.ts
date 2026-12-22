import { createHash, randomBytes, scryptSync } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ACCOUNT_PRESET_NAMES,
  ACCOUNT_PRESETS,
  ALLOWED_MEDIA_MIME_TYPES,
  AccountSendQuotaSchema,
  AccountStatusSchema,
  BlacklistScopeSchema,
  DEFAULT_CHAT_BACKFILL_COUNT,
  DEFAULT_DOCTOR_PROFILE,
  DoctorProfileSchema,
  ElevationActionSchema,
  ElevationRateLimitSchema,
  ElevationTargetModeSchema,
  GatewayError,
  MAX_BULK_BACKFILL_COUNT_PER_CHAT,
  MAX_CHAT_BACKFILL_COUNT,
  MAX_ELEVATION_BUDGET,
  MAX_ELEVATION_TTL_SECONDS,
  MAX_GROUP_PARTICIPANTS_COUNT,
  MAX_GROUP_SUBJECT_LENGTH,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_OWNER_MEDIA_BYTES,
  MIN_ELEVATION_TTL_SECONDS,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  MandateApprovalModeSchema,
  MandateRateLimitSchema,
  OwnerBatchStepUpBodySchema,
  OwnerBulkBackfillResponseSchema,
  PN_JID_DOMAIN,
  PermissionTierSchema,
  TokenScopeSchema,
  TokenWriteCeilingSchema,
  isGatewayError,
  normalizeAccountMediaApproval,
  normalizeAccountOpenApproval,
  normalizeAccountReadMode,
  normalizeAccountRole,
  normalizeAccountSendQuota,
  normalizeAccountWriteScope,
  normalizeE164Digits,
  normalizeJid,
  normalizeTokenWriteCeiling,
  resolvePermissionTierRank,
  sanitizeUntrustedText,
  type AccountMediaApproval,
  type AccountOpenApproval,
  type AccountPresetName,
  type AccountReadMode,
  type AccountRole,
  type AccountSendQuota,
  type AccountStatus,
  type AccountWriteScope,
  type BatchStepUpOperation,
  type BlacklistScope,
  type ElevationAction,
  type ElevationRateLimit,
  type ElevationTargetMode,
  type Mandate,
  type MandateApprovalMode,
  type MandateRateLimit,
  type OwnerChatBackfillResponse,
  type OwnerChatsListResponse,
  type OwnerMandateMutationResponse,
  type OwnerStepUpCredential,
  type PermissionTier,
  type TokenScope,
  type TokenWriteCeiling,
} from '@wa-mcp-gateway/core-contracts';
import qrcodeTerminal from 'qrcode-terminal';
import {
  DEFAULT_OWNER_SOCKET_PATH,
  OwnerSocketClient,
  validateLoopbackBridgeUrl,
  type OwnerOutboxItemView,
  type OwnerStepUpChallengeResponse,
} from './client.js';
import {
  loadOwnerConfigFile,
  runHostDoctor,
  type DoctorProbes,
  type DoctorReport,
} from './doctor.js';
import {
  DEFAULT_SLOT_SECRET_COUNT,
  MAX_SLOT_SECRET_COUNT,
  MIN_SLOT_SECRET_COUNT,
  initSlotSecrets,
  type SecretInitResult,
} from './secrets.js';

export const DEFAULT_APPROVAL_URL_BASE = 'http://localhost:8795';
const MAX_WAIT_PASSKEY_CLIENT_DEADLINE_MS = 6 * 60 * 1000;
const PASSKEY_EXPIRY_GRACE_MS = 5 * 1000;

export interface OwnerCliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly doctorProbes?: Partial<DoctorProbes>;
  readonly renderQr?: (qr: string) => string;
  readonly passkeyPollIntervalMs?: number;
  readonly passkeyMaxWaitMs?: number;
}

export interface OwnerCliResult {
  readonly exitCode: number;
  readonly data?: unknown;
}

interface ParsedArgs {
  readonly positionals: string[];
  readonly flags: Map<string, string[]>;
  readonly booleans: Set<string>;
}

const GLOBAL_FLAGS = new Set([
  'socket',
  'bridge-url',
  'bridge-secret',
  'bridge-secret-file',
  'config',
  'json',
  'help',
]);

const STEPUP_FLAGS = [
  'stepup-code',
  'stepup-passphrase',
  'stepup-challenge',
  'stepup-challenge-id',
  'stepup-oob-account',
  'stepup-passkey',
  'wait-passkey',
  'approval-url-base',
  'factor-id',
] as const;

const BOOLEAN_FLAGS = new Set([
  'json',
  'help',
  'force',
  'keep-existing',
  'confirm-deactivate-passkey',
  'revoke-previous',
  'active-only',
  'clear-rate-limit',
  'clear-send-quota',
  'confirm-open',
  'all-available',
  'allow-multi-alias-personal',
  'allow-unthrottled-personal',
  'stepup-passkey',
  'wait-passkey',
  'purge',
  'purge-auto-aliases',
  'include-revoked',
  'include-inactive',
  'reveal-tokens',
]);

const OPTIONAL_VALUE_BOOL_FLAGS = new Set([
  'allowlisted',
  'allow-unresolved-lid-auto-alias',
  'deactivate-existing',
]);

const VALUE_FLAGS = new Set([
  'socket',
  'bridge-url',
  'bridge-secret',
  'bridge-secret-file',
  'config',
  'stepup-code',
  'stepup-passphrase',
  'stepup-challenge',
  'stepup-challenge-id',
  'stepup-oob-account',
  'approval-url-base',
  'factor-id',
  'secret',
  'secret-file',
  'type',
  'label',
  'passphrase',
  'op',
  'params-json',
  'mode',
  'account',
  'id',
  'name',
  'display-name',
  'role',
  'read-mode',
  'write-scope',
  'open-approval',
  'media-approval',
  'send-quota',
  'write-ceiling',
  'slot',
  'pn-jid',
  'lid-jid',
  'pairing-code',
  'max-events',
  'timeout-ms',
  'subject',
  'participants',
  'alias',
  'alias-id',
  'jid',
  'alt-jid',
  'count',
  'count-per-chat',
  'profiles',
  'profile',
  'approval-default',
  'tokens',
  'token',
  'aliases',
  'actions',
  'budget',
  'expires',
  'expires-at',
  'ttl',
  'reason',
  'target-mode',
  'approval',
  'approval-mode',
  'rate-limit',
  'rate-count',
  'rate-period-seconds',
  'expiring-within-days',
  'scope',
  'tier',
  'read-aliases',
  'identity-aliases',
  'replaces',
  'status',
  'limit',
  'file',
  'ops-json',
  'batch-id',
  'mime',
  'file-name',
  'token-id',
  'severity',
  'after-seq',
  'out',
  'agent-user',
  'dir',
  'slots',
]);

const COMMAND_ALLOWED_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  help: new Set<string>(),
  doctor: new Set(['agent-user', 'profile']),
  'secrets init': new Set(['dir', 'slots', 'force']),
  init: new Set(['secret', 'secret-file', 'type', 'label', 'passphrase']),
  'stepup challenge': new Set([
    'op',
    'params-json',
    'mode',
    'account',
    'factor-id',
    'approval-url-base',
  ]),
  'stepup factors': new Set(['include-revoked']),
  'stepup enroll': new Set([
    ...STEPUP_FLAGS,
    'type',
    'label',
    'keep-existing',
    'deactivate-existing',
    'confirm-deactivate-passkey',
    'passphrase',
    'secret',
    'secret-file',
  ]),
  'stepup revoke': new Set([...STEPUP_FLAGS, 'id']),
  'account add': new Set(['id', 'name', 'role', 'slot', 'pn-jid', 'lid-jid']),
  'account update': new Set([
    ...STEPUP_FLAGS,
    'account',
    'display-name',
    'role',
    'read-mode',
    'write-scope',
    'open-approval',
    'media-approval',
    'send-quota',
    'clear-send-quota',
    'allow-unresolved-lid-auto-alias',
    'purge-auto-aliases',
  ]),
  'account preset': new Set([...STEPUP_FLAGS, 'account', 'confirm-open']),
  'account identity': new Set([...STEPUP_FLAGS, 'account', 'pn-jid', 'lid-jid', 'status']),
  'account list': new Set<string>(),
  'account link': new Set([...STEPUP_FLAGS, 'account', 'pairing-code', 'max-events', 'timeout-ms']),
  'account unlink': new Set([...STEPUP_FLAGS, 'account']),
  'blacklist add': new Set([
    ...STEPUP_FLAGS,
    'account',
    'jid',
    'alias',
    'alias-id',
    'scope',
    'token',
    'token-id',
    'reason',
    'purge',
  ]),
  'blacklist list': new Set(['account', 'token', 'token-id', 'scope', 'include-revoked']),
  'blacklist remove': new Set([...STEPUP_FLAGS, 'id']),
  'group create': new Set([
    ...STEPUP_FLAGS,
    'account',
    'subject',
    'participants',
    'alias',
    'display-name',
    'allowlisted',
  ]),
  'chats list': new Set(['account']),
  'chats backfill-all': new Set([...STEPUP_FLAGS, 'account', 'count-per-chat', 'all-available']),
  'chats backfill': new Set([...STEPUP_FLAGS, 'account', 'alias', 'count']),
  'alias add': new Set([
    ...STEPUP_FLAGS,
    'account',
    'alias',
    'jid',
    'alt-jid',
    'type',
    'name',
    'allowlisted',
  ]),
  'alias update': new Set([
    ...STEPUP_FLAGS,
    'id',
    'alias',
    'jid',
    'alt-jid',
    'type',
    'name',
    'allowlisted',
  ]),
  'alias remove': new Set([...STEPUP_FLAGS, 'id']),
  'alias list': new Set(['account']),
  'policy set': new Set([...STEPUP_FLAGS, 'account', 'alias-id', 'profiles', 'approval-default']),
  'policy get': new Set(['account']),
  'mandate create': new Set([
    ...STEPUP_FLAGS,
    'account',
    'tokens',
    'aliases',
    'actions',
    'budget',
    'expires',
    'approval-mode',
    'rate-count',
    'rate-period-seconds',
    'allow-multi-alias-personal',
    'allow-unthrottled-personal',
  ]),
  'mandate renew': new Set([
    ...STEPUP_FLAGS,
    'id',
    'expires',
    'tokens',
    'aliases',
    'actions',
    'budget',
    'approval-mode',
    'rate-count',
    'rate-period-seconds',
    'clear-rate-limit',
    'revoke-previous',
    'allow-multi-alias-personal',
    'allow-unthrottled-personal',
  ]),
  'mandate revoke': new Set(['id']),
  'mandate list': new Set(['account', 'active-only', 'expiring-within-days']),
  'elevation grant': new Set([
    ...STEPUP_FLAGS,
    'account',
    'token',
    'token-id',
    'actions',
    'ttl',
    'expires',
    'expires-at',
    'budget',
    'reason',
    'target-mode',
    'aliases',
    'approval',
    'approval-mode',
    'rate-limit',
    'rate-count',
    'rate-period-seconds',
    'allow-multi-alias-personal',
    'allow-unthrottled-personal',
  ]),
  'elevation list': new Set(['account', 'token', 'token-id', 'include-inactive']),
  'elevation revoke': new Set(['id']),
  'token issue': new Set([
    ...STEPUP_FLAGS,
    'name',
    'account',
    'scope',
    'tier',
    'expires',
    'read-aliases',
    'identity-aliases',
    'replaces',
    'reveal-tokens',
    'write-ceiling',
  ]),
  'token tier': new Set([...STEPUP_FLAGS, 'id', 'tier']),
  'token ceiling': new Set([...STEPUP_FLAGS, 'id', 'write-ceiling']),
  'token list': new Set<string>(),
  'token revoke': new Set(['id']),
  batch: new Set([...STEPUP_FLAGS, 'file', 'ops-json', 'batch-id', 'reveal-tokens']),
  'batch status': new Set(['id', 'batch-id']),
  'outbox list': new Set(['account', 'status', 'limit']),
  'outbox approve': new Set([...STEPUP_FLAGS, 'id']),
  'outbox reject': new Set(['id']),
  'outbox resolve': new Set([...STEPUP_FLAGS, 'id', 'status']),
  'media stage': new Set([...STEPUP_FLAGS, 'account', 'file', 'mime', 'file-name', 'token-id']),
  'audit list': new Set(['account', 'type', 'severity', 'after-seq', 'limit']),
  'audit export': new Set(['after-seq']),
  backup: new Set([...STEPUP_FLAGS, 'out']),
};

function parseArgv(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  const unknownFlags: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }

    const eqIdx = arg.indexOf('=');
    if (eqIdx !== -1) {
      const name = arg.slice(2, eqIdx);
      const val = arg.slice(eqIdx + 1);
      if (name.length === 0) {
        throw new GatewayError('ERR_VALIDATION', `Invalid flag syntax '${arg}'`);
      }
      if (name === 'json' && positionals[0] === 'batch') {
        const list = flags.get('ops-json') ?? [];
        list.push(val);
        flags.set('ops-json', list);
        continue;
      }
      if (BOOLEAN_FLAGS.has(name)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Boolean flag --${name} does not accept a value`,
          { field: name },
        );
      }
      if (!VALUE_FLAGS.has(name) && !OPTIONAL_VALUE_BOOL_FLAGS.has(name)) {
        unknownFlags.push(`--${name}`);
        continue;
      }
      const list = flags.get(name) ?? [];
      list.push(val);
      flags.set(name, list);
      continue;
    }

    const name = arg.slice(2);
    if (name.length === 0) {
      throw new GatewayError('ERR_VALIDATION', "Invalid bare '--' argument");
    }

    if (name === 'json' && positionals[0] === 'batch') {
      const next = argv[i + 1];
      const nextTrimmed = next?.trim() ?? '';
      if (
        next !== undefined &&
        !next.startsWith('--') &&
        (nextTrimmed.startsWith('[') || nextTrimmed.startsWith('{'))
      ) {
        const list = flags.get('ops-json') ?? [];
        list.push(next);
        flags.set('ops-json', list);
        i += 1;
        continue;
      }
    }

    if (BOOLEAN_FLAGS.has(name)) {
      booleans.add(name);
      continue;
    }

    if (OPTIONAL_VALUE_BOOL_FLAGS.has(name)) {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        const list = flags.get(name) ?? [];
        list.push(next);
        flags.set(name, list);
        i += 1;
      } else {
        booleans.add(name);
      }
      continue;
    }

    if (VALUE_FLAGS.has(name)) {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        throw new GatewayError('ERR_VALIDATION', `Flag --${name} requires a value`, {
          field: name,
        });
      }
      const list = flags.get(name) ?? [];
      list.push(next);
      flags.set(name, list);
      i += 1;
      continue;
    }

    unknownFlags.push(`--${name}`);
  }

  if (unknownFlags.length > 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Unknown or unsupported flag(s): ${unknownFlags.join(', ')}`,
      { flags: unknownFlags },
    );
  }

  return { positionals, flags, booleans };
}

function assertAllowedFlags(parsed: ParsedArgs, commandKey: string): void {
  const allowed = COMMAND_ALLOWED_FLAGS[commandKey] ?? new Set<string>();
  const unsupported: string[] = [];
  for (const name of parsed.flags.keys()) {
    if (!GLOBAL_FLAGS.has(name) && !allowed.has(name)) {
      unsupported.push(`--${name}`);
    }
  }
  for (const name of parsed.booleans) {
    if (!GLOBAL_FLAGS.has(name) && !allowed.has(name)) {
      unsupported.push(`--${name}`);
    }
  }
  if (unsupported.length > 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Unknown or unsupported flag(s) for '${commandKey}': ${unsupported.join(', ')}`,
      { command: commandKey, flags: unsupported },
    );
  }
}

function getFlag(parsed: ParsedArgs, name: string): string | undefined {
  const vals = parsed.flags.get(name);
  return vals !== undefined && vals.length > 0 ? vals[vals.length - 1] : undefined;
}

function getFlagList(parsed: ParsedArgs, name: string): string[] {
  const vals = parsed.flags.get(name) ?? [];
  const out: string[] = [];
  for (const v of vals) {
    for (const part of v.split(',')) {
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        out.push(trimmed);
      }
    }
  }
  return out;
}

function parseOptionalNonEmptyFlagList(parsed: ParsedArgs, name: string): string[] | undefined {
  const vals = parsed.flags.get(name);
  if (vals === undefined) {
    return undefined;
  }
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const v of vals) {
    const parts = v
      .split(',')
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
    if (parts.length === 0) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Flag --${name} must contain at least one non-empty value`,
        { field: name },
      );
    }
    for (const part of parts) {
      if (!seen.has(part)) {
        seen.add(part);
        deduped.push(part);
      }
    }
  }
  if (deduped.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Flag --${name} must contain at least one non-empty value`,
      { field: name },
    );
  }
  return deduped;
}

function normalizeAltJidsForCanonicalParams(
  altJids: readonly string[],
  excludePrimaryJid?: string,
): string[] {
  const deduped: string[] = [];
  const seen = new Set<string>(
    excludePrimaryJid !== undefined ? [excludePrimaryJid.toLowerCase()] : [],
  );
  for (const raw of altJids) {
    const normalized = normalizeJid(raw);
    const key = normalized.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(normalized);
    }
  }
  return deduped;
}

function parseMandateRateLimitFlags(
  parsed: ParsedArgs,
  allowClear: boolean,
): {
  readonly rateLimit?: MandateRateLimit;
  readonly clearRateLimit?: true;
} {
  const rateCount = parseIntFlag(parsed, 'rate-count');
  const ratePeriodSeconds = parseIntFlag(parsed, 'rate-period-seconds');
  const clearRateLimit = allowClear && parsed.booleans.has('clear-rate-limit') ? true : undefined;

  if (clearRateLimit === true && (rateCount !== undefined || ratePeriodSeconds !== undefined)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Cannot combine --clear-rate-limit with --rate-count or --rate-period-seconds',
      { fields: ['clear-rate-limit', 'rate-count', 'rate-period-seconds'] },
    );
  }

  if ((rateCount !== undefined) !== (ratePeriodSeconds !== undefined)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Flags --rate-count and --rate-period-seconds must be provided together',
      { fields: ['rate-count', 'rate-period-seconds'] },
    );
  }

  if (rateCount !== undefined && ratePeriodSeconds !== undefined) {
    const validated = MandateRateLimitSchema.safeParse({
      count: rateCount,
      periodSeconds: ratePeriodSeconds,
    });
    if (!validated.success) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Invalid mandate rate limit: --rate-count must be 1..${MAX_MANDATE_RATE_COUNT} and --rate-period-seconds must be ${MIN_MANDATE_RATE_PERIOD_SECONDS}..${MAX_MANDATE_RATE_PERIOD_SECONDS}`,
        { fields: ['rate-count', 'rate-period-seconds'] },
      );
    }
    return { rateLimit: validated.data };
  }

  return clearRateLimit === true ? { clearRateLimit: true } : {};
}

const UNSCOPED_READ_TOKEN_WARNING =
  'Issuing token with unscoped account-wide read access (read/media:download scope without --read-aliases). Pass --read-aliases <id1,id2> to restrict read scope.';

function requireFlag(parsed: ParsedArgs, name: string): string {
  const val = getFlag(parsed, name);
  if (val === undefined || val.trim().length === 0) {
    throw new GatewayError('ERR_VALIDATION', `Missing required flag --${name}`, { field: name });
  }
  return val.trim();
}

function parseIntFlag(parsed: ParsedArgs, name: string): number | undefined {
  const raw = getFlag(parsed, name);
  if (raw === undefined) {
    return undefined;
  }
  if (!/^\d+$/.test(raw)) {
    throw new GatewayError('ERR_VALIDATION', `Flag --${name} must be a non-negative integer`, {
      field: name,
    });
  }
  return Number(raw);
}

function parseOptionalBoolFlag(parsed: ParsedArgs, name: string): boolean | undefined {
  const raw = getFlag(parsed, name);
  if (raw !== undefined) {
    if (raw === 'true' || raw === '1') {
      return true;
    }
    if (raw === 'false' || raw === '0') {
      return false;
    }
    throw new GatewayError('ERR_VALIDATION', `Flag --${name} must be true or false`, {
      field: name,
    });
  }
  if (parsed.booleans.has(name)) {
    return true;
  }
  return undefined;
}

const SAFE_BACKUP_FILENAME_REGEX = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;

function validateBackupFilenameClient(filename: string): string {
  if (
    filename.length === 0 ||
    filename.length > 255 ||
    filename === '.' ||
    filename === '..' ||
    filename.includes('..') ||
    filename.includes('/') ||
    filename.includes('\\') ||
    filename.includes('\0') ||
    path.basename(filename) !== filename ||
    !SAFE_BACKUP_FILENAME_REGEX.test(filename)
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Backup --out must be a simple filename without path separators or directory traversal',
      { field: 'out' },
    );
  }
  return filename;
}

function defaultRenderQr(qr: string): string {
  let rendered = '';
  qrcodeTerminal.generate(qr, { small: true }, (output: string) => {
    rendered = output;
  });
  return rendered;
}

function requireTargetId(
  parsed: ParsedArgs,
  flagNames: readonly string[],
  positionalIndex = 2,
  label?: string,
): string {
  const positional = parsed.positionals[positionalIndex]?.trim();
  let flagVal: string | undefined;
  let matchedFlag: string | undefined;
  for (const flagName of flagNames) {
    const val = getFlag(parsed, flagName)?.trim();
    if (val !== undefined) {
      if (val.length === 0) {
        throw new GatewayError('ERR_VALIDATION', `Flag --${flagName} must not be empty`, {
          field: flagName,
        });
      }
      if (flagVal !== undefined && flagVal !== val) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Conflicting values supplied for --${matchedFlag} and --${flagName}`,
          { fields: [matchedFlag, flagName] },
        );
      }
      flagVal = val;
      matchedFlag = flagName;
    }
  }
  if (positional !== undefined && positional.length > 0 && flagVal !== undefined && positional !== flagVal) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Conflicting positional ${label ?? flagNames[0] ?? 'id'} and --${matchedFlag}`,
    );
  }
  const resolved = flagVal ?? (positional !== undefined && positional.length > 0 ? positional : undefined);
  if (resolved === undefined) {
    const primary = flagNames[0] ?? 'id';
    throw new GatewayError(
      'ERR_VALIDATION',
      `Missing required ${label ?? primary} (pass positional argument or --${primary})`,
      { field: primary },
    );
  }
  return resolved;
}

function getOptionalAliasFlag(
  parsed: ParsedArgs,
  primary: string,
  secondary: string,
): string | undefined {
  const a = getFlag(parsed, primary)?.trim();
  const b = getFlag(parsed, secondary)?.trim();
  if (a !== undefined && b !== undefined && a !== b) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Conflicting values supplied for --${primary} and --${secondary}`,
      { fields: [primary, secondary] },
    );
  }
  const val = a ?? b;
  if (val?.length === 0) {
    throw new GatewayError('ERR_VALIDATION', `Flag --${a !== undefined ? primary : secondary} must not be empty`, {
      field: a !== undefined ? primary : secondary,
    });
  }
  return val;
}

function parseDurationSeconds(raw: string, field: string): number {
  const trimmed = raw.trim().toLowerCase();
  const match = /^(\d+)(s|m|h)?$/.exec(trimmed);
  if (match?.[1] === undefined) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid duration '${raw}' for --${field} (expected integer seconds or suffix s/m/h, e.g. 900, 15m, 1h)`,
      { field },
    );
  }
  const amount = Number(match[1]);
  const unit = match[2] ?? 's';
  const multiplier = unit === 'h' ? 3600 : unit === 'm' ? 60 : 1;
  return amount * multiplier;
}

function parseElevationTtlSeconds(raw: string): number {
  const seconds = parseDurationSeconds(raw, 'ttl');
  if (seconds < MIN_ELEVATION_TTL_SECONDS || seconds > MAX_ELEVATION_TTL_SECONDS) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Elevation --ttl must be between ${MIN_ELEVATION_TTL_SECONDS}s (5m) and ${MAX_ELEVATION_TTL_SECONDS}s (60m), got ${seconds}s`,
      { field: 'ttl', minSeconds: MIN_ELEVATION_TTL_SECONDS, maxSeconds: MAX_ELEVATION_TTL_SECONDS },
    );
  }
  return seconds;
}

function parseElevationRateLimitFlags(parsed: ParsedArgs): ElevationRateLimit | null | undefined {
  const rateLimitRaw = getFlag(parsed, 'rate-limit');
  const rateCount = parseIntFlag(parsed, 'rate-count');
  const ratePeriodSeconds = parseIntFlag(parsed, 'rate-period-seconds');

  if (rateLimitRaw !== undefined && (rateCount !== undefined || ratePeriodSeconds !== undefined)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Cannot combine --rate-limit with --rate-count or --rate-period-seconds',
      { fields: ['rate-limit', 'rate-count', 'rate-period-seconds'] },
    );
  }

  if (rateLimitRaw !== undefined) {
    const trimmed = rateLimitRaw.trim().toLowerCase();
    if (trimmed === 'none' || trimmed === 'null') {
      return null;
    }
    const parts = trimmed.split('/');
    if (parts.length !== 2 || parts[0] === undefined || parts[1] === undefined || !/^\d+$/.test(parts[0])) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Invalid --rate-limit '${rateLimitRaw}': expected <count>/<period> (e.g. 5/3600, 5/60m, 10/1h) or 'none'`,
        { field: 'rate-limit' },
      );
    }
    const count = Number(parts[0]);
    const periodSeconds = parseDurationSeconds(parts[1], 'rate-limit');
    const validated = ElevationRateLimitSchema.safeParse({ count, periodSeconds });
    if (!validated.success) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Invalid elevation --rate-limit: count must be 1..1000 and period must be 60..3600 seconds',
        { field: 'rate-limit' },
      );
    }
    return validated.data;
  }

  if ((rateCount !== undefined) !== (ratePeriodSeconds !== undefined)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Flags --rate-count and --rate-period-seconds must be provided together',
      { fields: ['rate-count', 'rate-period-seconds'] },
    );
  }

  if (rateCount !== undefined && ratePeriodSeconds !== undefined) {
    const validated = ElevationRateLimitSchema.safeParse({
      count: rateCount,
      periodSeconds: ratePeriodSeconds,
    });
    if (!validated.success) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Invalid elevation rate limit: count must be 1..1000 and period must be 60..3600 seconds',
        { fields: ['rate-count', 'rate-period-seconds'] },
      );
    }
    return validated.data;
  }

  return undefined;
}

function hasAnyStepUpFlags(parsed: ParsedArgs): boolean {
  for (const name of STEPUP_FLAGS) {
    if (parsed.flags.has(name) || parsed.booleans.has(name)) {
      return true;
    }
  }
  return false;
}

function resolveApprovalUrlBase(
  parsed: ParsedArgs,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const raw =
    getFlag(parsed, 'approval-url-base') ?? env.WA_APPROVAL_URL_BASE ?? DEFAULT_APPROVAL_URL_BASE;
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (trimmed.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Flag --approval-url-base must not be empty', {
      field: 'approval-url-base',
    });
  }
  return trimmed;
}

function buildPasskeyApprovalUrl(approvalUrlBase: string, challengeId: string): string {
  return `${approvalUrlBase}/approve/${encodeURIComponent(challengeId)}`;
}

async function preferredPasskeyId(
  client: OwnerSocketClient,
  parsed: ParsedArgs,
  env: Readonly<Record<string, string | undefined>>,
): Promise<string | undefined> {
  const approvalUrl = URL.parse(resolveApprovalUrlBase(parsed, env));
  if (approvalUrl?.protocol !== 'https:') return undefined;

  const { factors } = await client.listStepUpFactors();
  return factors.find(
    (factor) =>
      factor.factorType === 'passkey' &&
      factor.active &&
      factor.revokedAt === null &&
      factor.rpId === approvalUrl.hostname,
  )?.id;
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

const CLI_UNSAFE_DISPLAY_CHARS =
  /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]|[\uFE0E\uFE0F]/gu;
const CLI_DISPLAY_TRUNCATED_MARKER = ' ... [TRUNCATED]';
const CLI_MAX_PARAMS_DISPLAY_LENGTH = 4096;
const CLI_BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function createLocalEnrollPassphraseCommitment(passphrase: string): {
  readonly saltHex: string;
  readonly commitmentHex: string;
} {
  const saltBuf = randomBytes(16);
  const derived = scryptSync(passphrase, saltBuf, 32, {
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024,
  });
  return {
    saltHex: saltBuf.toString('hex'),
    commitmentHex: derived.toString('hex'),
  };
}

const SAFE_PENDING_CHALLENGE_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;

function resolveOwnerStateDir(env: Readonly<Record<string, string | undefined>>): string {
  const explicit = env.WA_OWNER_STATE_DIR?.trim();
  if (explicit !== undefined && explicit.length > 0) {
    return path.resolve(explicit);
  }
  const xdgStateHome = env.XDG_STATE_HOME?.trim();
  if (xdgStateHome !== undefined && xdgStateHome.length > 0) {
    return path.join(path.resolve(xdgStateHome), 'wa-mcp-gateway');
  }
  const home = env.HOME?.trim();
  const resolvedHome = home !== undefined && home.length > 0 ? home : os.homedir();
  return path.join(resolvedHome, '.local', 'state', 'wa-mcp-gateway');
}

function resolvePendingTotpSecretPath(
  env: Readonly<Record<string, string | undefined>>,
  challengeId: string,
): string {
  const trimmed = challengeId.trim();
  if (!SAFE_PENDING_CHALLENGE_ID_REGEX.test(trimmed)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Invalid --stepup-challenge-id format for pending TOTP seed lookup',
      { field: 'stepup-challenge-id' },
    );
  }
  return path.join(resolveOwnerStateDir(env), `pending-totp-${trimmed}.secret`);
}

function readStrictTotpSecretFile(filePath: string, sourceName: string): string {
  let stat;
  try {
    stat = lstatSync(filePath);
  } catch (err) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Failed to read TOTP secret file from ${sourceName}: ${err instanceof Error ? err.message : 'read error'}`,
      { field: 'secret-file' },
    );
  }
  if (!stat.isFile()) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `TOTP secret path from ${sourceName} must be a regular file`,
      { field: 'secret-file' },
    );
  }
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `TOTP secret file from ${sourceName} must have 0600 permissions (no group or world access)`,
      { field: 'secret-file' },
    );
  }
  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf8').trim();
  } catch (err) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Failed to read TOTP secret file from ${sourceName}: ${err instanceof Error ? err.message : 'read error'}`,
      { field: 'secret-file' },
    );
  }
  if (raw.length === 0 || /\s/.test(raw)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `TOTP secret file from ${sourceName} is empty or contains whitespace`,
      { field: 'secret-file' },
    );
  }
  return raw;
}

function writePendingTotpSecretFile(filePath: string, secretBase32: string): void {
  const dir = path.dirname(filePath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  writeFileSync(filePath, `${secretBase32}\n`, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    chmodSync(filePath, 0o600);
  }
}

function generateLocalTotpSecretBase32(): string {
  const bytes = randomBytes(20); // 160-bit RFC 4226 / RFC 6238 secret
  let output = '';
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += CLI_BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f] ?? '';
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += CLI_BASE32_ALPHABET[(value << (5 - bits)) & 0x1f] ?? '';
  }
  return output;
}

function formatSanitizedServerDisplay(text: string, maxLen = CLI_MAX_PARAMS_DISPLAY_LENGTH): string {
  const cleaned = text
    .replace(/[\r\n\t]+/g, ' ')
    .replace(CLI_UNSAFE_DISPLAY_CHARS, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= maxLen) {
    return cleaned;
  }
  const cut = Math.max(1, maxLen - CLI_DISPLAY_TRUNCATED_MARKER.length);
  return `${cleaned.slice(0, cut).trimEnd()}${CLI_DISPLAY_TRUNCATED_MARKER}`;
}

function formatSanitizedChallengeParams(params: unknown): string | null {
  if (params === undefined || params === null) {
    return null;
  }
  try {
    return formatSanitizedServerDisplay(JSON.stringify(params), CLI_MAX_PARAMS_DISPLAY_LENGTH);
  } catch {
    return null;
  }
}

function shellQuoteArg(arg: string): string {
  if (/^[A-Za-z0-9_./:@=+-]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function buildElevationGrantRerunCommand(
  argv: readonly string[],
  challengeId: string,
  expiresAt: string,
): string {
  const flagsWithValueToStrip = new Set([
    '--ttl',
    '--expires-at',
    '--expires',
    '--stepup-challenge-id',
    '--stepup-challenge',
    '--bridge-secret',
    '--passphrase',
    '--stepup-passphrase',
    '--stepup-code',
    '--secret',
  ]);
  const boolFlagsToStrip = new Set(['--stepup-passkey', '--wait-passkey']);
  const kept: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i] ?? '';
    if (boolFlagsToStrip.has(token)) {
      continue;
    }
    if (flagsWithValueToStrip.has(token)) {
      i += 1;
      continue;
    }
    const eqIndex = token.indexOf('=');
    if (eqIndex > 0) {
      const flagName = token.slice(0, eqIndex);
      if (flagsWithValueToStrip.has(flagName) || boolFlagsToStrip.has(flagName)) {
        continue;
      }
    }
    kept.push(token);
  }

  kept.push('--expires-at', expiresAt, '--stepup-challenge-id', challengeId);
  return `wa-owner ${kept.map(shellQuoteArg).join(' ')}`;
}

function ownerNotifiedLines(ownerNotified: boolean | undefined): string[] {
  if (ownerNotified === undefined) {
    return [];
  }
  return [
    ownerNotified
      ? '  Sent to your WhatsApp: yes'
      : '  Sent to your WhatsApp: no (open the link from this terminal)',
  ];
}

// Without an explicit `maxWaitMs`, the wait lasts until the challenge's own `expiresAt`.
async function waitForPasskeyVerification(
  client: OwnerSocketClient,
  challengeId: string,
  pollIntervalMs: number,
  maxWaitMs?: number,
): Promise<void> {
  const interval = Math.max(10, pollIntervalMs);
  // #34: Enforce a hard client-side polling deadline so missing/unparsable expiresAt never loops forever.
  const hardDeadlineMs =
    Date.now() + (maxWaitMs !== undefined ? Math.max(50, maxWaitMs) : MAX_WAIT_PASSKEY_CLIENT_DEADLINE_MS);
  let effectiveDeadlineMs = hardDeadlineMs;
  for (;;) {
    const details = await client.getStepUpChallenge(challengeId);
    if (details.verifiedAt !== null) {
      return;
    }
    if (details.invalidatedAt !== null) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Passkey step-up challenge was invalidated before verification',
      );
    }
    if (details.consumedAt !== null) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Passkey step-up challenge was already consumed',
      );
    }
    const nowMs = Date.now();
    const expiresMs = Date.parse(details.expiresAt);
    if (Number.isFinite(expiresMs)) {
      effectiveDeadlineMs =
        maxWaitMs !== undefined
          ? Math.min(hardDeadlineMs, expiresMs + PASSKEY_EXPIRY_GRACE_MS)
          : expiresMs + PASSKEY_EXPIRY_GRACE_MS;
      if (nowMs >= expiresMs) {
        throw new GatewayError(
          'ERR_STEP_UP_INVALID',
          'Passkey step-up challenge expired before verification',
        );
      }
    }
    if (nowMs >= effectiveDeadlineMs) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'Timed out waiting for passkey step-up verification',
      );
    }
    const remainingMs = effectiveDeadlineMs - nowMs;
    await delayMs(Math.min(interval, Math.max(1, remainingMs)));
  }
}

interface StepUpResolveContext {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly stderr: (text: string) => void;
  readonly passkeyPollIntervalMs: number;
  readonly passkeyMaxWaitMs: number | undefined;
}

type StepUpResolution =
  | { readonly kind: 'credential'; readonly stepUp: OwnerStepUpCredential | undefined }
  | { readonly kind: 'oob_sent'; readonly challenge: OwnerStepUpChallengeResponse }
  | {
      readonly kind: 'passkey_pending';
      readonly challenge: OwnerStepUpChallengeResponse;
      readonly approvalUrl: string;
      readonly serverSummary: string;
      readonly serverParams: unknown;
    };

async function resolveStepUpCredential(
  client: OwnerSocketClient,
  parsed: ParsedArgs,
  operation: string,
  canonicalParams: unknown,
  ctx: StepUpResolveContext,
): Promise<StepUpResolution> {
  const challengeIdFlag = getOptionalAliasFlag(parsed, 'stepup-challenge-id', 'stepup-challenge');
  const codeFlag = getFlag(parsed, 'stepup-code');
  const passphraseFlag = getFlag(parsed, 'stepup-passphrase');
  const oobAccountFlag = getFlag(parsed, 'stepup-oob-account');
  const factorIdFlag = getFlag(parsed, 'factor-id');
  const waitPasskey = parsed.booleans.has('wait-passkey');
  const passkeyFlag = parsed.booleans.has('stepup-passkey');
  const approvalUrlBaseFlag = getFlag(parsed, 'approval-url-base');

  if (challengeIdFlag !== undefined) {
    if (waitPasskey && codeFlag === undefined && passphraseFlag === undefined) {
      await waitForPasskeyVerification(
        client,
        challengeIdFlag,
        ctx.passkeyPollIntervalMs,
        ctx.passkeyMaxWaitMs,
      );
    }
    return {
      kind: 'credential',
      stepUp: {
        challengeId: challengeIdFlag,
        ...(codeFlag !== undefined ? { code: codeFlag } : {}),
        ...(passphraseFlag !== undefined ? { passphrase: passphraseFlag } : {}),
      },
    };
  }

  if (oobAccountFlag !== undefined) {
    const challenge = await client.createStepUpChallenge({
      operation,
      params: canonicalParams,
      mode: 'oob_self_chat',
      accountId: oobAccountFlag,
      ...(factorIdFlag !== undefined ? { factorId: factorIdFlag } : {}),
    });
    return { kind: 'oob_sent', challenge };
  }

  if (
    codeFlag !== undefined ||
    passphraseFlag !== undefined ||
    waitPasskey ||
    passkeyFlag ||
    approvalUrlBaseFlag !== undefined ||
    factorIdFlag !== undefined
  ) {
    const factorId =
      factorIdFlag ??
      (codeFlag === undefined && passphraseFlag === undefined
        ? await preferredPasskeyId(client, parsed, ctx.env)
        : undefined);
    const challenge = await client.createStepUpChallenge({
      operation,
      params: canonicalParams,
      mode: 'factor',
      ...(factorId !== undefined ? { factorId } : {}),
      ...(codeFlag === undefined && passphraseFlag === undefined ? { notifyOwner: true } : {}),
    });

    if (challenge.factorType === 'passkey') {
      const approvalUrl = buildPasskeyApprovalUrl(
        resolveApprovalUrlBase(parsed, ctx.env),
        challenge.challengeId,
      );
      // #5: Fetch authoritative server-stored summary & bound params via GET /owner/stepup/challenges/:id.
      let serverSummary = challenge.summary ?? operation;
      let serverParams: unknown = challenge.params ?? null;
      try {
        const details = await client.getStepUpChallenge(challenge.challengeId);
        serverSummary = details.summary;
        serverParams = details.params;
      } catch {
        // Fall back to createStepUpChallenge response fields if GET is unavailable.
      }
      const safeSummary = formatSanitizedServerDisplay(serverSummary, CLI_MAX_PARAMS_DISPLAY_LENGTH);
      const safeParamsText = formatSanitizedChallengeParams(serverParams);

      if (waitPasskey) {
        const lines = [
          `Passkey approval required for '${operation}':`,
          `  Challenge ID: ${challenge.challengeId}`,
          `  Summary: ${safeSummary}`,
          ...(safeParamsText !== null ? [`  Params: ${safeParamsText}`] : []),
          `  Approval URL: ${approvalUrl}`,
          ...ownerNotifiedLines(challenge.ownerNotified),
          `  Expires: ${challenge.expiresAt}`,
          'Waiting for passkey verification...',
        ];
        ctx.stderr(`${lines.join('\n')}\n`);
        await waitForPasskeyVerification(
          client,
          challenge.challengeId,
          ctx.passkeyPollIntervalMs,
          ctx.passkeyMaxWaitMs,
        );
        return {
          kind: 'credential',
          stepUp: { challengeId: challenge.challengeId },
        };
      }
      return {
        kind: 'passkey_pending',
        challenge,
        approvalUrl,
        serverSummary: safeSummary,
        serverParams,
      };
    }

    if (codeFlag === undefined && passphraseFlag === undefined) {
      return { kind: 'oob_sent', challenge };
    }

    return {
      kind: 'credential',
      stepUp: {
        challengeId: challenge.challengeId,
        ...(codeFlag !== undefined ? { code: codeFlag } : {}),
        ...(passphraseFlag !== undefined ? { passphrase: passphraseFlag } : {}),
      },
    };
  }

  return { kind: 'credential', stepUp: undefined };
}

const PREVIEW_BLANK_RUN = /[\s\u2800]{9,}/gu;
// Shared by the display form and the size line so the two cannot disagree about what a line is.
const PREVIEW_LINE_BREAK = /\r\n|[\r\n\u2028\u2029]/g;

/**
 * One display form for every preview field. Stripping comes before collapsing so an invisible
 * character between blanks cannot split a run, and line breaks become a visible marker so message
 * content cannot forge a preview line or push the real text off the screen.
 */
function formatPreviewField(val: string): string {
  return sanitizeUntrustedText(val, 4096)
    .value.replace(PREVIEW_LINE_BREAK, '\n')
    .replace(CLI_UNSAFE_DISPLAY_CHARS, (ch) => (ch === '\n' ? ch : ''))
    .replace(PREVIEW_BLANK_RUN, (run) => ` [${run.length} blank characters] `)
    .replace(/\n/g, ' \u23CE ');
}

/** Size of what the preview received, so a wall of short lines cannot hide where the message starts. */
function formatPreviewSize(label: string, val: string): string {
  const characters = Array.from(val).length;
  const lines = val.split(PREVIEW_LINE_BREAK).length;
  return `  ${label} size: ${characters} character${characters === 1 ? '' : 's'}, ${lines} line${lines === 1 ? '' : 's'}`;
}

function formatOutboxApprovalPreview(item: OwnerOutboxItemView): string {
  const lines = [
    `Approving outbox item '${item.outboxId}':`,
    `  Account: ${item.accountId}`,
    `  Target alias: ${item.aliasId}`,
    `  Action: ${item.action}`,
    `  Status: ${item.status}`,
  ];
  const preview = item.payloadPreview;
  if (preview !== undefined) {
    if (preview.text !== undefined) {
      lines.push(`  Preview text: ${formatPreviewField(preview.text)}`);
      lines.push(formatPreviewSize('Preview text', preview.text));
    }
    if (preview.quotedMessageId !== undefined) {
      lines.push(`  Preview quoted message: ${formatPreviewField(preview.quotedMessageId)}`);
    }
    if (preview.fileName !== undefined) {
      lines.push(`  Preview file: ${formatPreviewField(preview.fileName)}`);
    }
    if (preview.mimeType !== undefined) {
      lines.push(`  Preview media type: ${formatPreviewField(preview.mimeType)}`);
    }
    if (preview.mediaSha256 !== undefined) {
      lines.push(`  Preview media sha256: ${formatPreviewField(preview.mediaSha256)}`);
    }
    if (preview.caption !== undefined) {
      lines.push(`  Preview caption: ${formatPreviewField(preview.caption)}`);
      lines.push(formatPreviewSize('Preview caption', preview.caption));
    }
    if (preview.targetMessageId !== undefined) {
      lines.push(`  Preview menu message: ${formatPreviewField(preview.targetMessageId)}`);
    }
    if (preview.selectedOptionId !== undefined) {
      lines.push(`  Preview option: ${formatPreviewField(preview.selectedOptionId)}`);
    }
    if (preview.selectedText !== undefined) {
      lines.push(`  Preview label: ${formatPreviewField(preview.selectedText)}`);
    }
    if (preview.hiddenCharactersRemoved === true) {
      lines.push(
        '  WARNING: the message contains hidden or non-visible characters that this preview does not show.',
      );
    }
    if (preview.charactersNormalized === true) {
      lines.push(
        '  Note: some special characters are shown in a simplified form (for example, a superscript 2 as 2).',
      );
    }
    if (preview.previewTruncated === true) {
      lines.push('  WARNING: this preview is shorter than the message that will be sent.');
    }
  }
  return `${lines.join('\n')}\n`;
}

function hasAsciiControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function stripAsciiControls(input: string): string {
  return input.replace(CLI_UNSAFE_DISPLAY_CHARS, '');
}

function sanitizeChatDisplayName(displayName: string, fallbackJid: string): string {
  const sanitized = stripAsciiControls(sanitizeUntrustedText(displayName, 256).value).trim();
  return sanitized.length > 0 ? sanitized : fallbackJid;
}

function normalizeGroupParticipantsClient(rawParticipants: readonly string[]): string[] {
  if (rawParticipants.length > MAX_GROUP_PARTICIPANTS_COUNT) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Group participants count exceeds maximum of ${MAX_GROUP_PARTICIPANTS_COUNT}`,
      { field: 'participants', max: MAX_GROUP_PARTICIPANTS_COUNT },
    );
  }
  const seen = new Set<string>();
  const normalizedList: string[] = [];
  for (const rawEntry of rawParticipants) {
    const trimmed = rawEntry.trim();
    if (trimmed.length === 0 || hasAsciiControlChar(trimmed) || /\s/.test(trimmed)) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid group participant identifier', {
        field: 'participants',
      });
    }
    const jid = trimmed.includes('@')
      ? normalizeJid(trimmed)
      : `${normalizeE164Digits(trimmed)}@${PN_JID_DOMAIN}`;
    if (!seen.has(jid)) {
      seen.add(jid);
      normalizedList.push(jid);
    }
  }
  return normalizedList;
}

function readBridgeSecretFile(filePath: string, sourceName: string): string {
  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf8').trim();
  } catch (err) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Failed to read Owner HTTP Bridge secret file from ${sourceName}: ${err instanceof Error ? err.message : 'read error'}`,
      { field: 'bridgeSecretFile' },
    );
  }
  if (raw.length === 0 || /\s/.test(raw)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Owner HTTP Bridge secret file from ${sourceName} is empty or contains whitespace`,
      { field: 'bridgeSecretFile' },
    );
  }
  return raw;
}

function resolveBridgeTransport(
  parsed: ParsedArgs,
  env: Readonly<Record<string, string | undefined>>,
  config: { readonly bridgeUrl?: string; readonly bridgeSecretFile?: string },
): { readonly bridgeUrl: string; readonly bridgeSecret: string } | undefined {
  const bridgeUrlRaw = getFlag(parsed, 'bridge-url') ?? env.WA_OWNER_BRIDGE_URL ?? config.bridgeUrl;
  const bridgeSecretFlag = getFlag(parsed, 'bridge-secret');
  const bridgeSecretFileFlag = getFlag(parsed, 'bridge-secret-file');

  if (bridgeSecretFlag !== undefined && bridgeSecretFileFlag !== undefined) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Cannot specify both --bridge-secret and --bridge-secret-file',
      { fields: ['bridge-secret', 'bridge-secret-file'] },
    );
  }

  if (bridgeUrlRaw === undefined || bridgeUrlRaw.trim().length === 0) {
    if (bridgeSecretFlag !== undefined || bridgeSecretFileFlag !== undefined) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'Flags --bridge-secret and --bridge-secret-file require --bridge-url or WA_OWNER_BRIDGE_URL',
        { field: 'bridge-url' },
      );
    }
    return undefined;
  }

  // Validate loopback-only URL BEFORE resolving/checking the secret so non-loopback URLs always fail closed.
  const endpoint = validateLoopbackBridgeUrl(bridgeUrlRaw);

  let bridgeSecret: string | undefined;
  if (bridgeSecretFlag !== undefined) {
    bridgeSecret = bridgeSecretFlag.trim();
  } else if (bridgeSecretFileFlag !== undefined) {
    bridgeSecret = readBridgeSecretFile(bridgeSecretFileFlag, '--bridge-secret-file');
  } else if (
    env.WA_OWNER_BRIDGE_SESSION_SECRET !== undefined &&
    env.WA_OWNER_BRIDGE_SESSION_SECRET.trim().length > 0
  ) {
    bridgeSecret = env.WA_OWNER_BRIDGE_SESSION_SECRET.trim();
  } else if (
    env.WA_OWNER_BRIDGE_SESSION_SECRET_FILE !== undefined &&
    env.WA_OWNER_BRIDGE_SESSION_SECRET_FILE.trim().length > 0
  ) {
    bridgeSecret = readBridgeSecretFile(
      env.WA_OWNER_BRIDGE_SESSION_SECRET_FILE,
      'WA_OWNER_BRIDGE_SESSION_SECRET_FILE',
    );
  } else if (config.bridgeSecretFile !== undefined) {
    bridgeSecret = readBridgeSecretFile(config.bridgeSecretFile, 'config.bridgeSecretFile');
  }

  if (bridgeSecret === undefined || bridgeSecret.length === 0 || /\s/.test(bridgeSecret)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Owner HTTP Bridge requires a session secret via --bridge-secret, --bridge-secret-file, WA_OWNER_BRIDGE_SESSION_SECRET, or WA_OWNER_BRIDGE_SESSION_SECRET_FILE',
      { field: 'bridge-secret' },
    );
  }

  return { bridgeUrl: endpoint.baseUrl, bridgeSecret };
}

function formatHumanDoctorReport(report: DoctorReport): string {
  const lines = [
    `wa-owner doctor (${report.profile}): ${report.status.toUpperCase()}`,
    report.bridgeUrl !== undefined && report.bridgeUrl !== null
      ? `bridge: ${report.bridgeUrl}`
      : `socket: ${report.socketPath}`,
    `ownerUid: ${String(report.ownerUid)}, agentUser: ${String(report.agentUser)} (uid=${String(report.agentUid)})`,
  ];
  for (const check of report.checks) {
    lines.push(`  [${check.status.toUpperCase()}] ${check.id}: ${check.message}`);
  }
  if (report.warnings.length > 0) {
    lines.push('Warnings:');
    for (const warning of report.warnings) {
      lines.push(`  [WARN] ${warning.code}: ${warning.message}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function formatHumanSecretsInit(result: SecretInitResult): string {
  const lines: string[] = [
    `Slot secrets ready in ${result.dir} (${String(result.slots)} slot(s), force=${String(result.force)}):`,
  ];
  for (const entry of result.files) {
    lines.push(`  [${entry.status.toUpperCase()}] ${entry.path} (${entry.mode})`);
  }
  if (result.warnings.length > 0) {
    lines.push('Warnings:');
    for (const warning of result.warnings) {
      lines.push(`  [WARN] ${warning.code}: ${warning.file}: ${warning.message}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function formatHumanChatsList(data: OwnerChatsListResponse): string {
  if (data.chats.length === 0) {
    return `No known chats found for account '${data.accountId}'.\n`;
  }
  const lines: string[] = [
    `Known chats for account '${data.accountId}' (${String(data.chats.length)}):`,
  ];
  for (const chat of data.chats) {
    const safeName = sanitizeChatDisplayName(chat.displayName, chat.jid);
    const aliasText = chat.registeredAliasId ?? 'unregistered';
    lines.push(`  [${chat.type}] ${safeName} | ${chat.jid} | alias=${aliasText}`);
  }
  return `${lines.join('\n')}\n`;
}

function formatHumanChatBackfill(data: OwnerChatBackfillResponse): string {
  const base = `Backfill for alias '${data.alias}' on account '${data.accountId}': requested ${String(data.requested)}, received ${String(data.received)} (anchor: ${data.anchor}).`;
  if (data.timedOut) {
    return `${base} Timed out waiting for the phone; nothing older arrived or the phone did not answer.\n`;
  }
  return `${base}\n`;
}

function formatHumanMandateMutation(data: OwnerMandateMutationResponse): string {
  const lines = [JSON.stringify(data, null, 2)];
  if (data.warnings !== undefined && data.warnings.length > 0) {
    lines.push('Warnings:');
    for (const warning of data.warnings) {
      lines.push(`  [WARN] ${warning}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function formatHumanMandateList(data: {
  readonly accountId: string;
  readonly mandates: readonly Mandate[];
}): string {
  if (data.mandates.length === 0) {
    return `No mandates found for account '${data.accountId}'.\n`;
  }
  const nowMs = Date.now();
  const lines: string[] = [
    `Mandates for account '${data.accountId}' (${String(data.mandates.length)}):`,
  ];
  for (const m of data.mandates) {
    const status =
      m.revokedAt !== null
        ? 'revoked'
        : Date.parse(m.expiresAt) <= nowMs
          ? 'expired'
          : 'active';
    const rateLimitText =
      m.rateLimit !== undefined && m.rateLimit !== null
        ? `${String(m.rateLimit.count)}/${String(m.rateLimit.periodSeconds)}s`
        : 'none';
    const rateUsedText =
      m.rateUsedInWindow !== undefined && m.rateUsedInWindow !== null
        ? String(m.rateUsedInWindow)
        : 'n/a';
    const expiringSoonText = String(m.expiringSoon ?? false);
    const lowBudgetText = String(m.lowBudget ?? false);
    lines.push(`  ${m.id} (v${String(m.version)}, ${status}, approval=${m.approvalMode})`);
    lines.push(
      `    actions=${m.actions.join(',')} aliases=${m.aliasIds.join(',')} tokens=${m.tokenIds.join(',')}`,
    );
    lines.push(
      `    budget=${String(m.budgetRemaining)}/${String(m.budgetTotal)} expiresAt=${m.expiresAt} rateLimit=${rateLimitText} rateUsedInWindow=${rateUsedText} expiringSoon=${expiringSoonText} lowBudget=${lowBudgetText}`,
    );
  }
  return `${lines.join('\n')}\n`;
}

// --------------------------------------------------------------------------
// Account write axes helpers (open-permission-axes). The CLI compares against
// the stored account from GET /owner/accounts to decide whether to request a
// step-up credential; the broker stays authoritative for the actual gating.
// --------------------------------------------------------------------------

interface StoredAccountAxesView {
  readonly id: string;
  readonly readMode?: AccountReadMode | null;
  readonly writeScope?: AccountWriteScope | null;
  readonly openApproval?: AccountOpenApproval | null;
  readonly mediaApproval?: AccountMediaApproval | null;
  readonly sendQuota?: AccountSendQuota | null;
}

interface NormalizedAccountAxes {
  readonly readMode: AccountReadMode;
  readonly writeScope: AccountWriteScope;
  readonly openApproval: AccountOpenApproval;
  readonly mediaApproval: AccountMediaApproval;
  readonly sendQuota: AccountSendQuota;
}

const WRITE_SCOPE_RANK: Readonly<Record<AccountWriteScope, number>> = {
  none: 0,
  mandate: 1,
  known_chats: 2,
};
const OPEN_APPROVAL_RANK: Readonly<Record<AccountOpenApproval, number>> = {
  required: 0,
  elevation: 1,
  auto: 2,
};
const MEDIA_APPROVAL_RANK: Readonly<Record<AccountMediaApproval, number>> = {
  required: 0,
  auto: 1,
};
const READ_MODE_RANK: Readonly<Record<AccountReadMode, number>> = {
  whitelist: 0,
  all_except_blacklist: 1,
  full: 2,
};
const SEND_QUOTA_LIMIT_KEYS = [
  'perMinute',
  'perHour',
  'perDay',
  'distinctRecipientsPerDay',
] as const;

function normalizeStoredAccountAxes(
  view: StoredAccountAxesView | undefined,
): NormalizedAccountAxes {
  return {
    readMode: normalizeAccountReadMode(view?.readMode),
    writeScope: normalizeAccountWriteScope(view?.writeScope),
    openApproval: normalizeAccountOpenApproval(view?.openApproval),
    mediaApproval: normalizeAccountMediaApproval(view?.mediaApproval),
    sendQuota: normalizeAccountSendQuota(view?.sendQuota),
  };
}

function isSendQuotaWider(previous: AccountSendQuota, next: AccountSendQuota): boolean {
  return SEND_QUOTA_LIMIT_KEYS.some((key) => {
    const before = previous[key];
    const after = next[key];
    return before !== undefined && (after === undefined || after > before);
  });
}

function listWideningAccountAxes(
  stored: NormalizedAccountAxes,
  next: {
    readonly readMode?: AccountReadMode;
    readonly writeScope?: AccountWriteScope;
    readonly openApproval?: AccountOpenApproval;
    readonly mediaApproval?: AccountMediaApproval;
    readonly sendQuota?: AccountSendQuota;
  },
): string[] {
  const widening: string[] = [];
  if (
    next.readMode !== undefined &&
    READ_MODE_RANK[next.readMode] > READ_MODE_RANK[stored.readMode]
  ) {
    widening.push('readMode');
  }
  if (
    next.writeScope !== undefined &&
    WRITE_SCOPE_RANK[next.writeScope] > WRITE_SCOPE_RANK[stored.writeScope]
  ) {
    widening.push('writeScope');
  }
  if (
    next.openApproval !== undefined &&
    OPEN_APPROVAL_RANK[next.openApproval] > OPEN_APPROVAL_RANK[stored.openApproval]
  ) {
    widening.push('openApproval');
  }
  if (
    next.mediaApproval !== undefined &&
    MEDIA_APPROVAL_RANK[next.mediaApproval] > MEDIA_APPROVAL_RANK[stored.mediaApproval]
  ) {
    widening.push('mediaApproval');
  }
  if (next.sendQuota !== undefined && isSendQuotaWider(stored.sendQuota, next.sendQuota)) {
    widening.push('sendQuota');
  }
  return widening;
}

async function fetchStoredAccountAxes(
  client: OwnerSocketClient,
  accountId: string,
): Promise<NormalizedAccountAxes | undefined> {
  try {
    const listed = await client.get<{
      readonly accounts: readonly StoredAccountAxesView[];
    }>('/owner/accounts');
    const existing = listed.accounts.find((a) => a.id === accountId);
    return existing !== undefined ? normalizeStoredAccountAxes(existing) : undefined;
  } catch {
    return undefined;
  }
}

function parseSendQuotaFlag(raw: string): AccountSendQuota {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Flag --send-quota must be a JSON object (e.g. \'{"perHour":30}\')',
      { field: 'send-quota' },
    );
  }
  const validated = AccountSendQuotaSchema.safeParse(parsed);
  if (!validated.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Invalid --send-quota: limits must be positive integers (perMinute, perHour, perDay, distinctRecipientsPerDay) with no unknown keys',
      { field: 'send-quota' },
    );
  }
  return validated.data;
}

async function warnIfOpenPathBlockedByProfiles(
  client: OwnerSocketClient,
  accountId: string,
  resultingWriteScope: AccountWriteScope,
  stderr: (text: string) => void,
): Promise<void> {
  if (resultingWriteScope !== 'known_chats') {
    return;
  }
  try {
    const policyData = await client.get<{
      readonly accountPolicy: { readonly profiles: readonly string[] } | null;
    }>(`/owner/policies/${encodeURIComponent(accountId)}`);
    const profiles = policyData.accountPolicy?.profiles ?? [];
    if (!profiles.includes('mandate-scoped')) {
      stderr(
        `Warning: account '${accountId}' now has writeScope 'known_chats', but its policy profiles do not include 'mandate-scoped', so the open path will not authorize sends. Fix: wa-owner policy set --account ${accountId} --profiles mandate-scoped\n`,
      );
    }
  } catch {
    // The update already succeeded; a failed profile lookup must not fail it.
  }
}

/**
 * Executes the host `wa-owner` CLI against `/run/wa-gateway/owner.sock`.
 * Every subcommand supports `--json` structured output.
 */
export async function runOwnerCli(
  argv: readonly string[],
  io?: Partial<OwnerCliIo>,
): Promise<OwnerCliResult> {
  // JSON.stringify leaves U+007F..U+009F raw, so escape them as text on the way out.
  const escapeC1 = (text: string): string =>
    text.replace(/[\u007F-\u009F]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
  const rawStdout = io?.stdout ?? ((text: string) => process.stdout.write(text));
  const rawStderr = io?.stderr ?? ((text: string) => process.stderr.write(text));
  const stdout = (text: string): void => {
    rawStdout(escapeC1(text));
  };
  const stderr = (text: string): void => {
    rawStderr(escapeC1(text));
  };
  const env = io?.env ?? process.env;
  const renderQr = io?.renderQr ?? defaultRenderQr;
  const stepUpCtx: StepUpResolveContext = {
    env,
    stderr,
    passkeyPollIntervalMs: io?.passkeyPollIntervalMs ?? 250,
    passkeyMaxWaitMs: io?.passkeyMaxWaitMs,
  };

  let jsonMode = argv.includes('--json');

  const emitSuccess = (data: unknown, humanText?: string): OwnerCliResult => {
    if (jsonMode) {
      stdout(`${JSON.stringify(data)}\n`);
    } else {
      stdout(humanText ?? `${JSON.stringify(data, null, 2)}\n`);
    }
    return { exitCode: 0, data };
  };

  const emitStepUpPending = (
    stepUpRes: Extract<StepUpResolution, { readonly kind: 'oob_sent' | 'passkey_pending' }>,
    extra?: {
      readonly extraRerunFlags?: readonly string[];
      readonly boundExpiresAt?: string;
      readonly rerunCommand?: string;
    },
  ): OwnerCliResult => {
    if (stepUpRes.kind === 'passkey_pending') {
      const summary = stepUpRes.serverSummary;
      const safeParamsText = formatSanitizedChallengeParams(stepUpRes.serverParams);
      const rerunSuffix =
        extra?.extraRerunFlags !== undefined && extra.extraRerunFlags.length > 0
          ? ` ${extra.extraRerunFlags.join(' ')}`
          : '';
      const rerunHint =
        extra?.rerunCommand !== undefined
          ? `Re-run with: ${extra.rerunCommand}`
          : `Re-run with: --stepup-challenge-id ${stepUpRes.challenge.challengeId}${rerunSuffix}`;
      const payload = {
        status: 'passkey_approval_required',
        challengeId: stepUpRes.challenge.challengeId,
        summary,
        params: stepUpRes.serverParams,
        approvalUrl: stepUpRes.approvalUrl,
        expiresAt: stepUpRes.challenge.expiresAt,
        ...(extra?.boundExpiresAt !== undefined ? { boundExpiresAt: extra.boundExpiresAt } : {}),
        ...(extra?.rerunCommand !== undefined ? { rerunCommand: extra.rerunCommand } : {}),
        ...(stepUpRes.challenge.ownerNotified !== undefined
          ? { ownerNotified: stepUpRes.challenge.ownerNotified }
          : {}),
        challenge: stepUpRes.challenge,
      };
      const human =
        [
          'Passkey approval required:',
          `  Challenge ID: ${payload.challengeId}`,
          `  Summary: ${payload.summary}`,
          ...(safeParamsText !== null ? [`  Params: ${safeParamsText}`] : []),
          `  Approval URL: ${payload.approvalUrl}`,
          ...ownerNotifiedLines(stepUpRes.challenge.ownerNotified),
          `  Expires: ${payload.expiresAt}`,
          rerunHint,
        ].join('\n') + '\n';
      return emitSuccess(payload, human);
    }
    return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
  };

  try {
    const parsed = parseArgv(argv);
    jsonMode = parsed.booleans.has('json');

    const configPath = getFlag(parsed, 'config') ?? env.WA_OWNER_CONFIG;
    const config = loadOwnerConfigFile(configPath);
    const socketPath =
      getFlag(parsed, 'socket') ??
      env.WA_OWNER_SOCKET ??
      config.socketPath ??
      DEFAULT_OWNER_SOCKET_PATH;

    const [group, action] = parsed.positionals;

    if (group === undefined || group === 'help' || parsed.booleans.has('help')) {
      assertAllowedFlags(parsed, 'help');
      const usage = [
        'Usage: wa-owner [--socket <path> | --bridge-url <url> --bridge-secret <secret>] [--json] <command> [subcommand] [options]',
        '',
        'Global Transport Options:',
        '  --socket <path>                        Owner Unix domain socket path (default: /run/wa-gateway/owner.sock)',
        '  --bridge-url <url>                     Opt-in loopback Owner HTTP Bridge URL (http://127.0.0.1:<port> or http://localhost:<port>)',
        '  --bridge-secret <secret>               Owner HTTP Bridge short-lived session secret (or WA_OWNER_BRIDGE_SESSION_SECRET)',
        '  --bridge-secret-file <path>            File containing Owner HTTP Bridge session secret (or WA_OWNER_BRIDGE_SESSION_SECRET_FILE)',
        '',
        'Commands:',
        '  init                                   Bootstrap initial step-up factor (TOTP or passphrase)',
        '  stepup challenge|factors|enroll|revoke Manage step-up challenges and enrolled factors',
        '  account add|update|preset|list|link|unlink|identity Manage accounts, roles, readMode, write axes, presets, identity, and transport slots',
        '  blacklist add|list|remove              Manage account-wide and token-specific hard-deny chat blacklists',
        '  group create                           Create a WhatsApp group (step-up gated) and register its alias atomically',
        '  chats list                             List synced known chats/groups on the Owner Plane (never exposed to agents)',
        '  chats backfill-all                     Import history for eligible chats in full read mode (step-up gated)',
        '  chats backfill                         Fetch older messages for one registered alias chat (step-up gated)',
        '  alias add|update|remove|list           Manage WhatsApp recipient/group aliases',
        '  policy set|get                         Configure account/alias policy profiles',
        '  mandate create|renew|revoke|list       Manage token-bound outbound mandates',
        '  elevation grant|list|revoke            Manage scoped short-lived JIT elevation grants (L4 tokens)',
        '  token issue|tier|ceiling|list|revoke     Issue, adjust permission tier (L0-L4) and write ceiling, list, and revoke tokens',
        '  batch [--file <ops.json>] | status     Execute atomic step-up batch setup or inspect batch status',
        '  outbox list|approve|reject|resolve     Inspect and manage outbox approvals & uncertain rows',
        '  media stage                            Stage owner media (<= 64 MiB)',
        '  audit list|export                      Inspect or export immutable audit log',
        '  backup --out <filename>                Run WAL-consistent VACUUM INTO backup',
        '  secrets init                           Bootstrap per-slot RPC secrets (cross-platform, 0400/user-restricted)',
        '  doctor [--profile hardened|desktop]    Verify host isolation, broker health, and SQLite durability',
        '',
        'Step-Up Options (on gated commands):',
        '  --stepup-code <code>                   TOTP or OOB self-chat confirmation code',
        '  --stepup-passphrase <passphrase>       Owner step-up passphrase',
        '  --stepup-challenge-id <id>             Pre-verified passkey or pre-created step-up challenge ID (alias: --stepup-challenge)',
        '  --stepup-passkey                       Create a two-phase passkey challenge and print the approval URL',
        '  --wait-passkey                         Poll GET /owner/stepup/challenges/:id until passkey verified, then submit atomically',
        '  --approval-url-base <url>              Companion Control Center UI base URL for two-phase passkey approval links (default: http://localhost:8795; must be explicitly allowlisted in WA_OWNER_BRIDGE_ALLOWED_ORIGINS)',
        '  --stepup-oob-account <accountId>       Send an OOB self-chat challenge code on linked account',
        '  --factor-id <factorId>                 Explicitly select an enrolled step-up factor',
        '',
        'Key Subcommand Options:',
        '  account add|update|identity:',
        '    --role <bot|personal>                Account role (default: bot on add; step-up gated on update)',
        '    --display-name <name>                (update) Updated account display name',
        '    --read-mode <whitelist|all_except_blacklist|full> (update) Account inbound read mode (widening step-up gated)',
        '    --write-scope <none|mandate|known_chats> (update) Account outbound write scope (widening step-up gated)',
        '    --open-approval <required|elevation|auto> (update) Open-path approval mode (widening step-up gated)',
        '    --media-approval <required|auto>     (update) Media open-path approval mode (widening step-up gated)',
        '    --send-quota <json>                  (update) Account send quota JSON object, e.g. \'{"perHour":30}\' (raising/removing a limit step-up gated)',
        '    --clear-send-quota                   (update) Remove every account send limit (step-up gated: removing limits widens)',
        '    --allow-unresolved-lid-auto-alias <true|false> (update) Permit unresolved-LID auto-aliases (enabling step-up gated)',
        '    --purge-auto-aliases                 (update) Atomically delete all source=auto aliases and their messages (step-up gated)',
        '  account preset:',
        '    <accountId> <name>                   Preset name: read-only, allowlist, elevated, open-supervised, or open',
        '    --confirm-open                       Required to apply the open and open-supervised presets',
        '  blacklist add|list|remove:',
        '    --account <id>                       Target account ID',
        '    --jid <jid> / --alias <aliasId>      Target JID(s) (repeatable/csv) or registered alias ID',
        '    --scope <read|write|both>            Blacklist enforcement scope',
        '    --token <id>                         Optional token ID for token-specific blacklist',
        '    --reason <text>                      Optional audit reason (<= 256 chars)',
        '    --purge                              Hard-purge stored messages for read/both blacklist (step-up gated)',
        '    --include-revoked                    (list) Include revoked blacklist entries',
        '  group create:',
        '    --account <id>                       Linked account ID',
        '    --subject <name>                     WhatsApp group subject',
        '    --participants <e164-or-jid,...>     Optional initial participant E.164/PN JIDs (csv or repeatable)',
        '    --alias <aliasId>                    Canonical alias name to register atomically',
        '    --display-name <name>                Optional alias display name (defaults to subject)',
        '    --allowlisted                        Optionally mark created group alias as allowlisted',
        '  chats list:',
        '    --account <id>                       Account ID whose known chats should be listed',
        '  chats backfill-all:',
        '    --account <id>                       Linked account in full read mode',
        '    --all-available                      Request all available pages instead of a per-chat limit',
        `    --count-per-chat <n>                 Per-chat limit (1..${MAX_BULK_BACKFILL_COUNT_PER_CHAT}, default ${MAX_CHAT_BACKFILL_COUNT})`,
        '  chats backfill:',
        '    --account <id>                       Linked account ID owning the alias',
        '    --alias <aliasName>                  Registered alias chat to backfill',
        `    --count <n>                          Messages to request (1..${MAX_CHAT_BACKFILL_COUNT}, default ${DEFAULT_CHAT_BACKFILL_COUNT})`,
        '  alias add|update:',
        '    --alt-jid <jid>                      Secondary DM JID(s) (repeatable or comma-separated; DM aliases only)',
        '  mandate create|renew:',
        '    --rate-count <n>                     Rolling rate limit max sends (1..10000; requires --rate-period-seconds)',
        '    --rate-period-seconds <s>            Rolling rate limit window in seconds (60..7776000; requires --rate-count)',
        '    --clear-rate-limit                   (renew only) Clear inherited rate limit (mutually exclusive with rate flags)',
        '    --allow-multi-alias-personal         Explicit step-up-bound override allowing >1 alias on personal accounts',
        '    --allow-unthrottled-personal         Explicit step-up-bound override allowing unthrottled mandates on personal accounts',
        '  mandate list:',
        '    --active-only                        Exclude revoked and expired mandates',
        '    --expiring-within-days <n>           Filter active mandates expiring within N days (positive integer)',
        '  elevation grant|list|revoke:',
        '    --account <id> --token <id>          Target account and L4 capability token',
        '    --actions <csv>                      Subset of send:text,send:menu,send:media',
        '    --ttl <seconds|5m..60m>              Grant TTL between 300s (5m) and 3600s (60m)',
        '    --expires-at <iso>                   Explicit ISO-8601 expiry timestamp (alternative to --ttl; printed for manual two-phase passkey reuse)',
        '    --budget <1..100>                    Maximum outbound sends for this grant',
        '    --reason <text>                      Operator justification (1..256 chars)',
        '    --target-mode <whitelist|all_except_blacklist> Target alias mode (default: whitelist)',
        '    --aliases <csv>                      Required target alias IDs when target-mode=whitelist',
        '    --approval <required|auto>           Approval mode (default: required; auto forbidden with all_except_blacklist)',
        '    --rate-limit <count/period>          Rolling rate limit (e.g. 5/3600, 5/60m, or none)',
        '    --include-inactive                   (list) Include revoked/expired elevation grants',
        '  token issue|tier|ceiling:',
        '    --tier <L0|L1|L2|L3|L4>              Declarative permission ceiling tier',
        '    --write-ceiling <mandate|known_chats> (issue|ceiling) Token write ceiling (raising step-up gated: token:update_ceiling)',
        '    --reveal-tokens                      Reveal plaintext token over Owner HTTP Bridge (bound into step-up opHash)',
        '    --read-aliases <id1,id2>             Restrict read/media:download to specific alias IDs (repeatable/comma-separated)',
        '    --identity-aliases <id1,id2>         Restrict group participantAliasId projection to specific alias IDs',
        '    --replaces <tokenId>                 Rotate an existing token while preserving idempotency lineage',
        '  secrets init:',
        '    --dir <path>                         Target secrets directory (default: ./secrets or WA_SECRETS_DIR)',
        '    --slots <N>                          Number of slot secret files to ensure (default: 3, range: 1..32)',
        '    --force                              Rotate and overwrite existing slot secret files',
        '  batch:',
        '    --file <ops.json> / --json <raw>     JSON array of operations or { batchId?, operations, revealTokens? }',
        '    --batch-id <id>                      Optional idempotency batch ID',
        '    --reveal-tokens                      Reveal issued plaintext tokens over Owner HTTP Bridge',
        '  doctor:',
        '    --profile <hardened|desktop>         Diagnostics profile (default: hardened)',
      ].join('\n');
      return emitSuccess({ usage }, `${usage}\n`);
    }

    // ------------------------------------------------------------------------
    // secrets init (offline cross-platform per-slot secret bootstrap)
    // ------------------------------------------------------------------------
    if (group === 'secrets') {
      if (action === 'init') {
        assertAllowedFlags(parsed, 'secrets init');
        const dirFlag = getFlag(parsed, 'dir');
        const rawSlots = getFlag(parsed, 'slots');
        let slots = DEFAULT_SLOT_SECRET_COUNT;
        if (rawSlots !== undefined) {
          if (!/^\d+$/.test(rawSlots)) {
            throw new GatewayError(
              'ERR_VALIDATION',
              `Flag --slots must be an integer between ${MIN_SLOT_SECRET_COUNT} and ${MAX_SLOT_SECRET_COUNT} (got '${rawSlots}')`,
              { field: 'slots', min: MIN_SLOT_SECRET_COUNT, max: MAX_SLOT_SECRET_COUNT },
            );
          }
          slots = Number.parseInt(rawSlots, 10);
        }
        const force = parsed.booleans.has('force');
        const result = initSlotSecrets({
          ...(dirFlag !== undefined ? { dir: dirFlag } : {}),
          slots,
          force,
          env,
        });
        if (!jsonMode && result.warnings.length > 0) {
          for (const warning of result.warnings) {
            stderr(`Warning [${warning.code}]: ${warning.file}: ${warning.message}\n`);
          }
        }
        return emitSuccess(result, formatHumanSecretsInit(result));
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown secrets subcommand '${String(action)}'`);
    }

    const bridgeTransport = resolveBridgeTransport(parsed, env, config);
    const client =
      bridgeTransport !== undefined
        ? new OwnerSocketClient({
            bridgeUrl: bridgeTransport.bridgeUrl,
            bridgeSecret: bridgeTransport.bridgeSecret,
          })
        : new OwnerSocketClient({ socketPath });

    // ------------------------------------------------------------------------
    // doctor (host-side security checks)
    // ------------------------------------------------------------------------
    if (group === 'doctor') {
      assertAllowedFlags(parsed, 'doctor');
      const agentUserFlag = getFlag(parsed, 'agent-user');
      const rawProfile = getFlag(parsed, 'profile') ?? DEFAULT_DOCTOR_PROFILE;
      const parsedProfile = DoctorProfileSchema.safeParse(rawProfile);
      if (!parsedProfile.success) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Invalid --profile value '${rawProfile}': expected 'hardened' or 'desktop'`,
          { field: 'profile' },
        );
      }
      const report = await runHostDoctor({
        profile: parsedProfile.data,
        socketPath,
        ...(bridgeTransport !== undefined
          ? {
              bridgeUrl: bridgeTransport.bridgeUrl,
              bridgeSecret: bridgeTransport.bridgeSecret,
            }
          : {}),
        ...(agentUserFlag !== undefined ? { agentUser: agentUserFlag } : {}),
        ...(configPath !== undefined ? { configPath } : {}),
        env,
        ...(io?.doctorProbes !== undefined ? { probes: io.doctorProbes } : {}),
      });
      if (jsonMode) {
        stdout(`${JSON.stringify(report)}\n`);
      } else {
        stdout(formatHumanDoctorReport(report));
      }
      return { exitCode: report.status === 'ok' ? 0 : 1, data: report };
    }

    // ------------------------------------------------------------------------
    // init (one-time bootstrap secret)
    // ------------------------------------------------------------------------
    if (group === 'init') {
      assertAllowedFlags(parsed, 'init');
      const secretInline = getFlag(parsed, 'secret');
      const secretFile = getFlag(parsed, 'secret-file');
      const bootstrapSecret =
        secretInline ??
        (secretFile !== undefined ? readFileSync(secretFile, 'utf8').trim() : undefined);
      if (bootstrapSecret === undefined || bootstrapSecret.length === 0) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Provide one-time bootstrap secret via --secret or --secret-file',
        );
      }

      const factorType = requireFlag(parsed, 'type');
      const label = getFlag(parsed, 'label') ?? 'primary';

      let factor: Record<string, unknown>;
      if (factorType === 'totp') {
        factor = { factorType: 'totp', label };
      } else if (factorType === 'passphrase') {
        const passphrase = requireFlag(parsed, 'passphrase');
        factor = { factorType: 'passphrase', label, passphrase };
      } else {
        throw new GatewayError('ERR_VALIDATION', `Invalid factor --type '${factorType}' (expected totp or passphrase)`);
      }

      const data = await client.post('/owner/init', { bootstrapSecret, factor });
      return emitSuccess(data);
    }

    // ------------------------------------------------------------------------
    // stepup challenge | factors | enroll | revoke
    // ------------------------------------------------------------------------
    if (group === 'stepup') {
      if (action === 'challenge') {
        assertAllowedFlags(parsed, 'stepup challenge');
        const operation = requireFlag(parsed, 'op');
        const paramsJson = getFlag(parsed, 'params-json') ?? '{}';
        let params: unknown;
        try {
          params = JSON.parse(paramsJson);
        } catch {
          throw new GatewayError('ERR_VALIDATION', 'Invalid JSON in --params-json');
        }
        const modeRaw = getFlag(parsed, 'mode') ?? 'factor';
        if (modeRaw !== 'factor' && modeRaw !== 'oob_self_chat') {
          throw new GatewayError('ERR_VALIDATION', `Invalid --mode '${modeRaw}'`, { field: 'mode' });
        }
        const accountId = getFlag(parsed, 'account');
        const factorId =
          getFlag(parsed, 'factor-id') ??
          (modeRaw === 'factor' ? await preferredPasskeyId(client, parsed, env) : undefined);
        const data = await client.createStepUpChallenge({
          operation,
          params,
          mode: modeRaw,
          ...(accountId !== undefined ? { accountId } : {}),
          ...(factorId !== undefined ? { factorId } : {}),
          ...(modeRaw === 'factor' ? { notifyOwner: true } : {}),
        });
        if (data.factorType === 'passkey') {
          const approvalUrl = buildPasskeyApprovalUrl(
            resolveApprovalUrlBase(parsed, env),
            data.challengeId,
          );
          let serverSummary = data.summary ?? data.operation;
          let serverParams: unknown = data.params ?? null;
          try {
            const details = await client.getStepUpChallenge(data.challengeId);
            serverSummary = details.summary;
            serverParams = details.params;
          } catch {
            // Fall back to creation response fields.
          }
          const safeSummary = formatSanitizedServerDisplay(serverSummary, 1024);
          const safeParamsText = formatSanitizedChallengeParams(serverParams);
          const enriched = { ...data, summary: safeSummary, params: serverParams, approvalUrl };
          const human =
            [
              'Passkey step-up challenge created:',
              `  Challenge ID: ${data.challengeId}`,
              `  Summary: ${safeSummary}`,
              ...(safeParamsText !== null ? [`  Params: ${safeParamsText}`] : []),
              `  Approval URL: ${approvalUrl}`,
              ...ownerNotifiedLines(data.ownerNotified),
              `  Expires: ${data.expiresAt}`,
              `Re-run with: --stepup-challenge-id ${data.challengeId}`,
            ].join('\n') + '\n';
          return emitSuccess(enriched, human);
        }
        return emitSuccess(data);
      }

      if (action === 'factors') {
        assertAllowedFlags(parsed, 'stepup factors');
        const includeRevoked = parsed.booleans.has('include-revoked');
        const data = await client.listStepUpFactors(includeRevoked);
        return emitSuccess(data);
      }

      if (action === 'enroll') {
        assertAllowedFlags(parsed, 'stepup enroll');
        const factorType = requireFlag(parsed, 'type');
        // #33: Trim label before building canonicalParams so CLI matches broker hashing.
        const label = (getFlag(parsed, 'label') ?? 'rotated').trim();
        if (label.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Flag --label must not be empty', {
            field: 'label',
          });
        }
        const keepExisting = parsed.booleans.has('keep-existing');
        const deactivateExplicit = parseOptionalBoolFlag(parsed, 'deactivate-existing');
        if (keepExisting && deactivateExplicit !== undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Cannot combine --keep-existing with --deactivate-existing',
            { fields: ['keep-existing', 'deactivate-existing'] },
          );
        }
        // #14: Require explicit --keep-existing or --deactivate-existing (no implicit default).
        if (!keepExisting && deactivateExplicit === undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Explicitly specify either --keep-existing or --deactivate-existing (no implicit default)',
            { fields: ['keep-existing', 'deactivate-existing'] },
          );
        }
        const deactivateExisting: boolean = deactivateExplicit ?? false;

        let factor:
          | { readonly factorType: 'totp'; readonly label: string; readonly secretBase32: string }
          | {
              readonly factorType: 'passphrase';
              readonly label: string;
              readonly passphrase: string;
            };
        let generatedLocalTotpSecret = false;
        let pendingTotpSecretFileToDelete: string | undefined;
        let passphraseSaltHexForRequest: string | undefined;
        let canonicalParams: Record<string, unknown>;
        const existingChallengeId = getOptionalAliasFlag(
          parsed,
          'stepup-challenge-id',
          'stepup-challenge',
        );

        if (factorType === 'totp') {
          const providedSecret = getFlag(parsed, 'secret');
          const secretFileFlag = getFlag(parsed, 'secret-file');
          if (providedSecret !== undefined && secretFileFlag !== undefined) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'Cannot specify both --secret and --secret-file',
              { fields: ['secret', 'secret-file'] },
            );
          }

          let secretBase32: string;
          if (secretFileFlag !== undefined) {
            secretBase32 = readStrictTotpSecretFile(secretFileFlag, '--secret-file');
          } else if (providedSecret !== undefined) {
            secretBase32 = providedSecret.trim();
            if (secretBase32.length === 0) {
              throw new GatewayError('ERR_VALIDATION', 'Flag --secret must not be empty', {
                field: 'secret',
              });
            }
          } else if (existingChallengeId !== undefined) {
            // R4-B: In two-phase run 2, load the locally stored pending seed or fail closed BEFORE contacting the broker.
            const pendingPath = resolvePendingTotpSecretPath(env, existingChallengeId);
            if (!existsSync(pendingPath)) {
              throw new GatewayError(
                'ERR_VALIDATION',
                `No pending TOTP seed found locally for challenge '${existingChallengeId}' (expected ${pendingPath}). Re-run enrollment to start a new challenge or pass --secret-file <path>.`,
                { field: 'secret-file', challengeId: existingChallengeId },
              );
            }
            secretBase32 = readStrictTotpSecretFile(pendingPath, pendingPath);
            pendingTotpSecretFileToDelete = pendingPath;
          } else {
            secretBase32 = generateLocalTotpSecretBase32();
            generatedLocalTotpSecret = true;
          }

          factor = { factorType: 'totp', label, secretBase32 };
          canonicalParams = {
            factorType: 'totp',
            label,
            deactivateExisting,
            secretBase32Sha256: createHash('sha256').update(secretBase32, 'utf8').digest('hex'),
          };
        } else if (factorType === 'passphrase') {
          const passphrase = requireFlag(parsed, 'passphrase');
          factor = { factorType: 'passphrase', label, passphrase };
          if (existingChallengeId === undefined) {
            const commitment = createLocalEnrollPassphraseCommitment(passphrase);
            passphraseSaltHexForRequest = commitment.saltHex;
            canonicalParams = {
              factorType: 'passphrase',
              label,
              deactivateExisting,
              passphraseSaltHex: commitment.saltHex,
              passphraseCommitmentHex: commitment.commitmentHex,
            };
          } else {
            canonicalParams = {
              factorType: 'passphrase',
              label,
              deactivateExisting,
            };
          }
        } else {
          throw new GatewayError('ERR_VALIDATION', `Invalid factor --type '${factorType}'`);
        }

        // #14: Refuse deactivating an active passkey without explicit --confirm-deactivate-passkey.
        if (deactivateExisting && !parsed.booleans.has('confirm-deactivate-passkey')) {
          const { factors } = await client.listStepUpFactors(false);
          if (factors.some((f) => f.active && f.factorType === 'passkey')) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'Deactivating an active passkey factor lowers step-up assurance; re-run with --confirm-deactivate-passkey to acknowledge',
              { fields: ['deactivate-existing', 'confirm-deactivate-passkey'] },
            );
          }
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'stepup:enroll',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          if (factor.factorType === 'totp' && generatedLocalTotpSecret) {
            // R4-B: Persist locally generated TOTP seed to a 0600 state file keyed by challengeId (never print seed or --secret on argv!).
            const pendingPath = resolvePendingTotpSecretPath(env, stepUpRes.challenge.challengeId);
            writePendingTotpSecretFile(pendingPath, factor.secretBase32);
            stderr(
              `Saved pending TOTP seed (0600) to ${pendingPath}; it will be loaded automatically and deleted when you complete enrollment with --stepup-challenge-id ${stepUpRes.challenge.challengeId}.\n`,
            );
          }
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.enrollStepUpFactor({
          factor,
          deactivateExisting,
          ...(passphraseSaltHexForRequest !== undefined
            ? { passphraseSaltHex: passphraseSaltHexForRequest }
            : {}),
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        if (pendingTotpSecretFileToDelete !== undefined) {
          try {
            unlinkSync(pendingTotpSecretFileToDelete);
          } catch {
            // Ignore if already removed.
          }
        }
        const humanText =
          data.totpProvisioning !== undefined
            ? [
                `Enrolled TOTP step-up factor '${data.factor.label}' (${data.factor.id})`,
                `  otpauth URI: ${data.totpProvisioning.otpauthUri}`,
              ].join('\n') + '\n'
            : undefined;
        return emitSuccess(data, humanText);
      }

      if (action === 'revoke') {
        assertAllowedFlags(parsed, 'stepup revoke');
        const factorId = requireTargetId(parsed, ['id'], 2, 'factorId');
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'stepup:revoke',
          { factorId },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = await client.revokeStepUpFactor(factorId, stepUpRes.stepUp);
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown stepup subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // account add | update | identity | list | link | unlink
    // ------------------------------------------------------------------------
    if (group === 'account') {
      if (action === 'add') {
        assertAllowedFlags(parsed, 'account add');
        const id = requireFlag(parsed, 'id');
        const displayName = getFlag(parsed, 'name');
        const roleRaw = getFlag(parsed, 'role');
        const role =
          roleRaw !== undefined ? normalizeAccountRole(roleRaw.trim() as AccountRole) : undefined;
        const slotId = getFlag(parsed, 'slot');
        const pnJid = getFlag(parsed, 'pn-jid');
        const lidJid = getFlag(parsed, 'lid-jid');
        const data = await client.post('/owner/accounts', {
          id,
          ...(displayName !== undefined ? { displayName } : {}),
          ...(role !== undefined ? { role } : {}),
          ...(slotId !== undefined ? { slotId } : {}),
          ...(pnJid !== undefined ? { pnJid } : {}),
          ...(lidJid !== undefined ? { lidJid } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'update') {
        assertAllowedFlags(parsed, 'account update');
        const accountId = requireTargetId(parsed, ['account'], 2, 'accountId');
        const displayNameRaw = getFlag(parsed, 'display-name');
        const displayName = displayNameRaw !== undefined ? displayNameRaw.trim() : undefined;
        if (displayNameRaw !== undefined && displayName === '') {
          throw new GatewayError('ERR_VALIDATION', 'Flag --display-name must not be empty', {
            field: 'display-name',
          });
        }
        const roleRaw = getFlag(parsed, 'role');
        const role =
          roleRaw !== undefined ? normalizeAccountRole(roleRaw.trim() as AccountRole) : undefined;
        const readModeRaw = getFlag(parsed, 'read-mode');
        const readMode: AccountReadMode | undefined =
          readModeRaw !== undefined
            ? normalizeAccountReadMode(readModeRaw.trim() as AccountReadMode)
            : undefined;
        const allowUnresolvedLidAutoAlias = parseOptionalBoolFlag(
          parsed,
          'allow-unresolved-lid-auto-alias',
        );
        const purgeAutoAliases = parsed.booleans.has('purge-auto-aliases') ? true : undefined;
        const writeScopeRaw = getFlag(parsed, 'write-scope');
        const writeScope =
          writeScopeRaw !== undefined
            ? normalizeAccountWriteScope(writeScopeRaw.trim() as AccountWriteScope)
            : undefined;
        const openApprovalRaw = getFlag(parsed, 'open-approval');
        const openApproval =
          openApprovalRaw !== undefined
            ? normalizeAccountOpenApproval(openApprovalRaw.trim() as AccountOpenApproval)
            : undefined;
        const mediaApprovalRaw = getFlag(parsed, 'media-approval');
        const mediaApproval =
          mediaApprovalRaw !== undefined
            ? normalizeAccountMediaApproval(mediaApprovalRaw.trim() as AccountMediaApproval)
            : undefined;
        const clearSendQuota = parsed.booleans.has('clear-send-quota') ? true : undefined;
        const sendQuotaRaw = getFlag(parsed, 'send-quota');
        if (clearSendQuota !== undefined && sendQuotaRaw !== undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Cannot combine --clear-send-quota with --send-quota',
            { fields: ['clear-send-quota', 'send-quota'] },
          );
        }
        const sendQuota: AccountSendQuota | undefined =
          clearSendQuota !== undefined
            ? {}
            : sendQuotaRaw !== undefined
              ? parseSendQuotaFlag(sendQuotaRaw)
              : undefined;

        if (
          displayName === undefined &&
          role === undefined &&
          readMode === undefined &&
          writeScope === undefined &&
          openApproval === undefined &&
          mediaApproval === undefined &&
          sendQuota === undefined &&
          allowUnresolvedLidAutoAlias === undefined &&
          purgeAutoAliases === undefined
        ) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'account update requires at least one of --display-name, --role, --read-mode, --write-scope, --open-approval, --media-approval, --send-quota, --clear-send-quota, --allow-unresolved-lid-auto-alias, or --purge-auto-aliases',
          );
        }

        // Axis fields compare against the stored account; an unknown account has
        // nothing to compare against and stays gated. Legacy fields keep today's
        // rules, and the broker makes the authoritative decision either way.
        const hasAxisFields =
          writeScope !== undefined ||
          openApproval !== undefined ||
          mediaApproval !== undefined ||
          sendQuota !== undefined;
        const hasLegacyFields =
          displayName !== undefined ||
          role !== undefined ||
          readMode !== undefined ||
          allowUnresolvedLidAutoAlias !== undefined ||
          purgeAutoAliases !== undefined;
        const storedAxes =
          hasAxisFields || readMode === 'all_except_blacklist'
            ? await fetchStoredAccountAxes(client, accountId)
            : undefined;
        const narrowsReadMode =
          readMode === 'whitelist' ||
          (readMode === 'all_except_blacklist' && storedAxes?.readMode === 'full');
        const isStrictlyNarrowing =
          displayName === undefined &&
          role === undefined &&
          purgeAutoAliases !== true &&
          allowUnresolvedLidAutoAlias !== true &&
          (narrowsReadMode || (readMode === undefined && allowUnresolvedLidAutoAlias === false));
        let axesWiden = false;
        if (hasAxisFields) {
          axesWiden =
            storedAxes === undefined
              ? true
              : listWideningAccountAxes(storedAxes, {
                  ...(writeScope !== undefined ? { writeScope } : {}),
                  ...(openApproval !== undefined ? { openApproval } : {}),
                  ...(mediaApproval !== undefined ? { mediaApproval } : {}),
                  ...(sendQuota !== undefined ? { sendQuota } : {}),
                }).length > 0;
        }
        const requiresStepUp = hasAxisFields
          ? axesWiden || (hasLegacyFields && !isStrictlyNarrowing)
          : !isStrictlyNarrowing;

        const canonicalParams: Record<string, unknown> = { accountId };
        if (displayName !== undefined) {
          canonicalParams.displayName = displayName;
        }
        if (role !== undefined) {
          canonicalParams.role = role;
        }
        if (readMode !== undefined) {
          canonicalParams.readMode = readMode;
        }
        if (writeScope !== undefined) {
          canonicalParams.writeScope = writeScope;
        }
        if (openApproval !== undefined) {
          canonicalParams.openApproval = openApproval;
        }
        if (mediaApproval !== undefined) {
          canonicalParams.mediaApproval = mediaApproval;
        }
        if (sendQuota !== undefined) {
          canonicalParams.sendQuota = sendQuota;
        }
        if (allowUnresolvedLidAutoAlias !== undefined) {
          canonicalParams.allowUnresolvedLidAutoAlias = allowUnresolvedLidAutoAlias;
        }
        if (purgeAutoAliases !== undefined) {
          canonicalParams.purgeAutoAliases = purgeAutoAliases;
        }

        let stepUp: OwnerStepUpCredential | undefined;
        if (requiresStepUp) {
          const stepUpRes = await resolveStepUpCredential(
            client,
            parsed,
            'account:update',
            canonicalParams,
            stepUpCtx,
          );
          if (stepUpRes.kind !== 'credential') {
            return emitStepUpPending(stepUpRes);
          }
          stepUp = stepUpRes.stepUp;
        }

        const data = await client.updateAccount(accountId, {
          ...(displayName !== undefined ? { displayName } : {}),
          ...(role !== undefined ? { role } : {}),
          ...(readMode !== undefined ? { readMode } : {}),
          ...(writeScope !== undefined ? { writeScope } : {}),
          ...(openApproval !== undefined ? { openApproval } : {}),
          ...(mediaApproval !== undefined ? { mediaApproval } : {}),
          ...(sendQuota !== undefined ? { sendQuota } : {}),
          ...(allowUnresolvedLidAutoAlias !== undefined
            ? { allowUnresolvedLidAutoAlias }
            : {}),
          ...(purgeAutoAliases !== undefined ? { purgeAutoAliases } : {}),
          ...(stepUp !== undefined ? { stepUp } : {}),
        });
        await warnIfOpenPathBlockedByProfiles(
          client,
          accountId,
          normalizeAccountWriteScope(data.account.writeScope),
          stderr,
        );
        return emitSuccess(data);
      }

      if (action === 'preset') {
        assertAllowedFlags(parsed, 'account preset');
        const accountId = requireTargetId(parsed, ['account'], 2, 'accountId');
        const presetNameRaw = parsed.positionals[3]?.trim();
        if (presetNameRaw === undefined || presetNameRaw.length === 0) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Missing required preset name (expected read-only, allowlist, elevated, open-supervised, or open)',
            { field: 'preset' },
          );
        }
        if (!(ACCOUNT_PRESET_NAMES as readonly string[]).includes(presetNameRaw)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Unknown account preset '${presetNameRaw}': expected read-only, allowlist, elevated, open-supervised, or open`,
            { field: 'preset' },
          );
        }
        const presetName = presetNameRaw as AccountPresetName;
        if (
          (presetName === 'open' || presetName === 'open-supervised') &&
          !parsed.booleans.has('confirm-open')
        ) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Preset '${presetName}' requires --confirm-open`,
            { field: 'confirm-open' },
          );
        }
        const preset = ACCOUNT_PRESETS[presetName];
        const presetSendQuota =
          preset.sendQuota !== undefined ? { ...preset.sendQuota } : undefined;
        const storedAxes = await fetchStoredAccountAxes(client, accountId);
        const wideningAxes = listWideningAccountAxes(
          storedAxes ?? normalizeStoredAccountAxes(undefined),
          {
            ...(preset.readMode !== undefined ? { readMode: preset.readMode } : {}),
            writeScope: preset.writeScope,
            openApproval: preset.openApproval,
            mediaApproval: preset.mediaApproval,
            ...(presetSendQuota !== undefined ? { sendQuota: presetSendQuota } : {}),
          },
        );
        stderr(
          `Widening axes: ${wideningAxes.length > 0 ? wideningAxes.join(', ') : 'none'}\n`,
        );

        const canonicalParams: Record<string, unknown> = { accountId };
        if (preset.readMode !== undefined) {
          canonicalParams.readMode = preset.readMode;
        }
        canonicalParams.writeScope = preset.writeScope;
        canonicalParams.openApproval = preset.openApproval;
        canonicalParams.mediaApproval = preset.mediaApproval;
        if (presetSendQuota !== undefined) {
          canonicalParams.sendQuota = presetSendQuota;
        }

        // Same asymmetric rule as account update: axes compare against the stored
        // account (unknown stays gated); a preset readMode follows the legacy rule.
        const axesWiden =
          storedAxes === undefined
            ? true
            : listWideningAccountAxes(storedAxes, {
                writeScope: preset.writeScope,
                openApproval: preset.openApproval,
                mediaApproval: preset.mediaApproval,
                ...(presetSendQuota !== undefined ? { sendQuota: presetSendQuota } : {}),
              }).length > 0;
        const presetLegacyNarrowing =
          preset.readMode === 'whitelist' ||
          (preset.readMode === 'all_except_blacklist' && storedAxes?.readMode === 'full');
        const requiresStepUp =
          axesWiden || (preset.readMode !== undefined && !presetLegacyNarrowing);

        let stepUp: OwnerStepUpCredential | undefined;
        if (requiresStepUp) {
          const stepUpRes = await resolveStepUpCredential(
            client,
            parsed,
            'account:update',
            canonicalParams,
            stepUpCtx,
          );
          if (stepUpRes.kind !== 'credential') {
            return emitStepUpPending(stepUpRes);
          }
          stepUp = stepUpRes.stepUp;
        }

        const data = await client.updateAccount(accountId, {
          ...(preset.readMode !== undefined ? { readMode: preset.readMode } : {}),
          writeScope: preset.writeScope,
          openApproval: preset.openApproval,
          mediaApproval: preset.mediaApproval,
          ...(presetSendQuota !== undefined ? { sendQuota: presetSendQuota } : {}),
          ...(stepUp !== undefined ? { stepUp } : {}),
        });
        await warnIfOpenPathBlockedByProfiles(
          client,
          accountId,
          normalizeAccountWriteScope(data.account.writeScope),
          stderr,
        );
        return emitSuccess(data);
      }

      if (action === 'identity') {
        assertAllowedFlags(parsed, 'account identity');
        const accountId = requireTargetId(parsed, ['account'], 2, 'accountId');
        const pnJidRaw = getFlag(parsed, 'pn-jid');
        const lidJidRaw = getFlag(parsed, 'lid-jid');
        const statusRaw = getFlag(parsed, 'status');
        const pnJid =
          pnJidRaw !== undefined
            ? pnJidRaw.trim() === 'null'
              ? null
              : normalizeJid(pnJidRaw)
            : undefined;
        const lidJid =
          lidJidRaw !== undefined
            ? lidJidRaw.trim() === 'null'
              ? null
              : normalizeJid(lidJidRaw)
            : undefined;
        let status: AccountStatus | undefined;
        if (statusRaw !== undefined) {
          const parsedStatus = AccountStatusSchema.safeParse(statusRaw.trim());
          if (!parsedStatus.success) {
            throw new GatewayError('ERR_VALIDATION', `Invalid --status '${statusRaw}'`, {
              field: 'status',
            });
          }
          status = parsedStatus.data;
        }
        if (pnJid === undefined && lidJid === undefined && status === undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'account identity requires at least one of --pn-jid, --lid-jid, or --status',
          );
        }

        const canonicalParams: Record<string, unknown> = { accountId };
        if (pnJid !== undefined) {
          canonicalParams.pnJid = pnJid;
        }
        if (lidJid !== undefined) {
          canonicalParams.lidJid = lidJid;
        }
        if (status !== undefined) {
          canonicalParams.status = status;
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'account:identity',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.updateAccountIdentity(accountId, {
          ...(pnJid !== undefined ? { pnJid } : {}),
          ...(lidJid !== undefined ? { lidJid } : {}),
          ...(status !== undefined ? { status } : {}),
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'list') {
        assertAllowedFlags(parsed, 'account list');
        const data = await client.get('/owner/accounts');
        return emitSuccess(data);
      }

      if (action === 'link') {
        assertAllowedFlags(parsed, 'account link');
        const accountId = requireFlag(parsed, 'account');
        const pairingPhoneRaw = getFlag(parsed, 'pairing-code');
        const mode = pairingPhoneRaw !== undefined ? 'pairing_code' : 'qr';
        const normalizedPhone =
          pairingPhoneRaw !== undefined ? normalizeE164Digits(pairingPhoneRaw) : undefined;
        const maxEvents = parseIntFlag(parsed, 'max-events');
        const timeoutMs = parseIntFlag(parsed, 'timeout-ms');

        const canonicalParams =
          mode === 'pairing_code'
            ? { accountId, mode: 'pairing_code', phoneNumberE164: normalizedPhone }
            : { accountId, mode: 'qr' };

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'account:link',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        if (mode === 'pairing_code') {
          const data = await client.post(`/owner/accounts/${encodeURIComponent(accountId)}/link`, {
            mode: 'pairing_code',
            phoneNumberE164: normalizedPhone,
            stream: false,
            ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
          });
          return emitSuccess(data);
        }

        // QR server-push NDJSON stream: render via qrcode-terminal (never log QR!).
        const events: unknown[] = [];
        await client.postNdjsonStream(
          `/owner/accounts/${encodeURIComponent(accountId)}/link`,
          {
            mode: 'qr',
            stream: true,
            ...(maxEvents !== undefined ? { maxEvents } : {}),
            ...(timeoutMs !== undefined ? { timeoutMs } : {}),
            ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
          },
          (rawEv) => {
            events.push(rawEv);
            if (jsonMode || typeof rawEv !== 'object' || rawEv === null) {
              return;
            }
            const ev = rawEv as { type?: unknown; qr?: unknown };
            if (ev.type === 'qr' && typeof ev.qr === 'string') {
              stdout(`Scan QR code to link account '${accountId}':\n`);
              stdout(`${renderQr(ev.qr)}\n`);
            } else if (ev.type === 'connected') {
              stdout(`Account '${accountId}' connected.\n`);
            }
          },
        );

        if (jsonMode) {
          stdout(`${JSON.stringify({ accountId, mode: 'qr', events })}\n`);
        }
        return { exitCode: 0, data: { accountId, mode: 'qr', events } };
      }

      if (action === 'unlink') {
        assertAllowedFlags(parsed, 'account unlink');
        const accountId = requireFlag(parsed, 'account');
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'account:unlink',
          { accountId },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = await client.post(`/owner/accounts/${encodeURIComponent(accountId)}/unlink`, {
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown account subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // blacklist add | list | remove
    // ------------------------------------------------------------------------
    if (group === 'blacklist') {
      if (action === 'add') {
        assertAllowedFlags(parsed, 'blacklist add');
        const accountId = requireFlag(parsed, 'account');
        const rawJids = parseOptionalNonEmptyFlagList(parsed, 'jid');
        const jids = rawJids !== undefined ? rawJids.map((j) => normalizeJid(j)) : undefined;
        const aliasId = getOptionalAliasFlag(parsed, 'alias', 'alias-id');
        if (jids === undefined && aliasId === undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'blacklist add requires at least one of --jid or --alias',
            { fields: ['jid', 'alias'] },
          );
        }
        const scopeRaw = requireFlag(parsed, 'scope');
        const parsedScope = BlacklistScopeSchema.safeParse(scopeRaw);
        if (!parsedScope.success) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Invalid --scope '${scopeRaw}': expected 'read', 'write', or 'both'`,
            { field: 'scope' },
          );
        }
        const scope: BlacklistScope = parsedScope.data;
        const tokenId = getOptionalAliasFlag(parsed, 'token', 'token-id');
        const reason = getFlag(parsed, 'reason');
        if (reason !== undefined && reason.length > 256) {
          throw new GatewayError('ERR_VALIDATION', 'Flag --reason must be <= 256 characters', {
            field: 'reason',
          });
        }
        const purge = parsed.booleans.has('purge');
        if (purge && tokenId !== undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Cannot purge account history for a token-scoped blacklist',
            { fields: ['purge', 'token'] },
          );
        }

        let stepUp: OwnerStepUpCredential | undefined;
        if (purge) {
          const canonicalParams: Record<string, unknown> = {
            accountId,
            scope,
            purge: true,
          };
          if (aliasId !== undefined) {
            canonicalParams.aliasId = aliasId;
          }
          if (jids !== undefined) {
            canonicalParams.jids = jids;
          }
          if (reason !== undefined) {
            canonicalParams.reason = reason;
          }
          const stepUpRes = await resolveStepUpCredential(
            client,
            parsed,
            'blacklist:purge',
            canonicalParams,
            stepUpCtx,
          );
          if (stepUpRes.kind !== 'credential') {
            return emitStepUpPending(stepUpRes);
          }
          stepUp = stepUpRes.stepUp;
        }

        const data = await client.addBlacklist({
          accountId,
          scope,
          ...(tokenId !== undefined ? { tokenId } : {}),
          ...(aliasId !== undefined ? { aliasId } : {}),
          ...(jids !== undefined ? { jids } : {}),
          ...(reason !== undefined ? { reason } : {}),
          ...(purge ? { purge: true } : {}),
          ...(stepUp !== undefined ? { stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'list') {
        assertAllowedFlags(parsed, 'blacklist list');
        const accountId = getFlag(parsed, 'account');
        const tokenId = getOptionalAliasFlag(parsed, 'token', 'token-id');
        const scopeRaw = getFlag(parsed, 'scope');
        let scope: BlacklistScope | undefined;
        if (scopeRaw !== undefined) {
          const parsedScope = BlacklistScopeSchema.safeParse(scopeRaw);
          if (!parsedScope.success) {
            throw new GatewayError(
              'ERR_VALIDATION',
              `Invalid --scope '${scopeRaw}': expected 'read', 'write', or 'both'`,
              { field: 'scope' },
            );
          }
          scope = parsedScope.data;
        }
        const includeRevoked = parsed.booleans.has('include-revoked');
        const data = await client.listBlacklists({
          ...(accountId !== undefined ? { accountId } : {}),
          ...(tokenId !== undefined ? { tokenId: tokenId === 'null' ? null : tokenId } : {}),
          ...(scope !== undefined ? { scope } : {}),
          ...(includeRevoked ? { includeRevoked: true } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'remove') {
        assertAllowedFlags(parsed, 'blacklist remove');
        const blacklistId = requireTargetId(parsed, ['id'], 2, 'blacklistId');
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'blacklist:remove',
          { blacklistId },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = await client.revokeBlacklist(blacklistId, stepUpRes.stepUp);
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown blacklist subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // group create (step-up gated + atomic alias registration)
    // ------------------------------------------------------------------------
    if (group === 'group') {
      if (action === 'create') {
        assertAllowedFlags(parsed, 'group create');
        const accountId = requireFlag(parsed, 'account');
        const subject = requireFlag(parsed, 'subject');
        if (subject.length > MAX_GROUP_SUBJECT_LENGTH || hasAsciiControlChar(subject)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Group --subject must be 1..${MAX_GROUP_SUBJECT_LENGTH} characters without control characters`,
            { field: 'subject' },
          );
        }
        const alias = requireFlag(parsed, 'alias');
        if (alias.length > 128 || hasAsciiControlChar(alias)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Group --alias must be 1..128 characters without control characters',
            { field: 'alias' },
          );
        }
        const displayNameRaw = getFlag(parsed, 'display-name');
        const displayName = displayNameRaw !== undefined ? displayNameRaw.trim() : subject;
        if (
          displayName.length === 0 ||
          displayName.length > 128 ||
          hasAsciiControlChar(displayName)
        ) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Group --display-name must be 1..128 characters without control characters',
            { field: 'display-name' },
          );
        }
        const allowlisted = parseOptionalBoolFlag(parsed, 'allowlisted') ?? false;
        const rawParticipants = parseOptionalNonEmptyFlagList(parsed, 'participants');
        const participants =
          rawParticipants !== undefined ? normalizeGroupParticipantsClient(rawParticipants) : [];

        const canonicalParams = {
          accountId,
          subject,
          participants,
          alias,
          displayName,
          allowlisted,
        };

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'group:create',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.post('/owner/groups', {
          accountId,
          subject,
          ...(participants.length > 0 ? { participants } : {}),
          alias,
          displayName,
          allowlisted,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown group subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // chats list | backfill (owner-only synced chat discovery + on-demand history)
    // ------------------------------------------------------------------------
    if (group === 'chats') {
      if (action === 'list') {
        assertAllowedFlags(parsed, 'chats list');
        const accountId = requireFlag(parsed, 'account');
        const raw = await client.get<OwnerChatsListResponse>(
          `/owner/accounts/${encodeURIComponent(accountId)}/chats`,
        );
        const sanitized: OwnerChatsListResponse = {
          accountId: raw.accountId,
          chats: raw.chats.map((chat) => ({
            ...chat,
            displayName: sanitizeChatDisplayName(chat.displayName, chat.jid),
          })),
        };
        return emitSuccess(sanitized, formatHumanChatsList(sanitized));
      }

      if (action === 'backfill-all') {
        assertAllowedFlags(parsed, 'chats backfill-all');
        const accountId = requireFlag(parsed, 'account');
        const allAvailable = parsed.booleans.has('all-available');
        const raw = parseIntFlag(parsed, 'count-per-chat');
        if (allAvailable && raw !== undefined) {
          throw new GatewayError('ERR_VALIDATION', 'Choose --all-available or --count-per-chat');
        }
        const countPerChat = raw ?? MAX_CHAT_BACKFILL_COUNT;
        if (countPerChat < 1 || countPerChat > MAX_BULK_BACKFILL_COUNT_PER_CHAT) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `--count-per-chat must be an integer between 1 and ${MAX_BULK_BACKFILL_COUNT_PER_CHAT}`,
          );
        }
        const params = allAvailable ? { accountId, allAvailable } : { accountId, countPerChat };
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'chat:backfill-all',
          params,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = OwnerBulkBackfillResponseSchema.parse(
          await client.post('/owner/chats/backfill-all', { ...params, stepUp: stepUpRes.stepUp }),
        );
        const partial = data.incomplete + data.failed + data.timedOut > 0;
        const summary =
          `History import ${partial ? 'incomplete' : 'finished'} for ${data.chats} chats. ` +
          `Received ${data.received} messages before deduplication. ` +
          `Skipped ${data.skipped}, timed out ${data.timedOut}, failed ${data.failed}, ` +
          `stalled ${data.incomplete}.\n`;
        return { ...emitSuccess(data, summary), exitCode: partial ? 1 : 0 };
      }

      if (action === 'backfill') {
        assertAllowedFlags(parsed, 'chats backfill');
        const accountId = requireFlag(parsed, 'account');
        const alias = requireFlag(parsed, 'alias').trim();
        if (alias.length === 0 || alias.length > 128 || hasAsciiControlChar(alias)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Backfill --alias must be 1..128 characters without control characters',
            { field: 'alias' },
          );
        }
        const rawCount = getFlag(parsed, 'count');
        if (rawCount !== undefined && !/^[0-9]+$/.test(rawCount)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Backfill --count must be an integer between 1 and ${MAX_CHAT_BACKFILL_COUNT}`,
            { field: 'count' },
          );
        }
        const count = rawCount !== undefined ? Number(rawCount) : DEFAULT_CHAT_BACKFILL_COUNT;
        if (!Number.isInteger(count) || count < 1 || count > MAX_CHAT_BACKFILL_COUNT) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Backfill --count must be an integer between 1 and ${MAX_CHAT_BACKFILL_COUNT}`,
            { field: 'count' },
          );
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'chat:backfill',
          { accountId, alias, count },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.post<OwnerChatBackfillResponse>('/owner/chats/backfill', {
          accountId,
          alias,
          count,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data, formatHumanChatBackfill(data));
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown chats subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // alias add | update | remove | list
    // ------------------------------------------------------------------------
    if (group === 'alias') {
      if (action === 'add') {
        assertAllowedFlags(parsed, 'alias add');
        const accountId = requireFlag(parsed, 'account');
        const alias = requireFlag(parsed, 'alias');
        const jid = normalizeJid(requireFlag(parsed, 'jid'));
        const rawAltJids = parseOptionalNonEmptyFlagList(parsed, 'alt-jid');
        const altJids =
          rawAltJids !== undefined ? normalizeAltJidsForCanonicalParams(rawAltJids, jid) : undefined;
        const type = requireFlag(parsed, 'type');
        const displayName = getFlag(parsed, 'name') ?? alias;
        const allowlisted = parseOptionalBoolFlag(parsed, 'allowlisted') ?? false;
        const canonicalParams: Record<string, unknown> = {
          accountId,
          alias,
          jid,
          type,
          displayName,
          allowlisted,
        };
        if (altJids !== undefined) {
          canonicalParams.altJids = altJids;
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'alias:add',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.post('/owner/aliases', {
          ...canonicalParams,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'update') {
        assertAllowedFlags(parsed, 'alias update');
        const aliasId = requireFlag(parsed, 'id');
        const alias = getFlag(parsed, 'alias');
        const jidRaw = getFlag(parsed, 'jid');
        const jid = jidRaw !== undefined ? normalizeJid(jidRaw) : undefined;
        const rawAltJids = parseOptionalNonEmptyFlagList(parsed, 'alt-jid');
        const altJids =
          rawAltJids !== undefined ? normalizeAltJidsForCanonicalParams(rawAltJids, jid) : undefined;
        const type = getFlag(parsed, 'type');
        const displayName = getFlag(parsed, 'name');
        const allowlisted = parseOptionalBoolFlag(parsed, 'allowlisted');

        const canonicalParams: Record<string, unknown> = { aliasId };
        if (alias !== undefined) {
          canonicalParams.alias = alias;
        }
        if (jid !== undefined) {
          canonicalParams.jid = jid;
        }
        if (altJids !== undefined) {
          canonicalParams.altJids = altJids;
        }
        if (type !== undefined) {
          canonicalParams.type = type;
        }
        if (displayName !== undefined) {
          canonicalParams.displayName = displayName;
        }
        if (allowlisted !== undefined) {
          canonicalParams.allowlisted = allowlisted;
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'alias:update',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const body: Record<string, unknown> = {};
        if (alias !== undefined) {
          body.alias = alias;
        }
        if (jid !== undefined) {
          body.jid = jid;
        }
        if (altJids !== undefined) {
          body.altJids = altJids;
        }
        if (type !== undefined) {
          body.type = type;
        }
        if (displayName !== undefined) {
          body.displayName = displayName;
        }
        if (allowlisted !== undefined) {
          body.allowlisted = allowlisted;
        }
        if (stepUpRes.stepUp !== undefined) {
          body.stepUp = stepUpRes.stepUp;
        }

        const data = await client.patch(`/owner/aliases/${encodeURIComponent(aliasId)}`, body);
        return emitSuccess(data);
      }

      if (action === 'remove') {
        assertAllowedFlags(parsed, 'alias remove');
        const aliasId = requireFlag(parsed, 'id');
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'alias:remove',
          { aliasId },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = await client.delete(`/owner/aliases/${encodeURIComponent(aliasId)}`, {
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'list') {
        assertAllowedFlags(parsed, 'alias list');
        const accountId = requireFlag(parsed, 'account');
        const data = await client.get(
          `/owner/aliases?accountId=${encodeURIComponent(accountId)}`,
        );
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown alias subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // policy set | get
    // ------------------------------------------------------------------------
    if (group === 'policy') {
      if (action === 'set') {
        assertAllowedFlags(parsed, 'policy set');
        const accountId = requireFlag(parsed, 'account');
        const aliasId = getFlag(parsed, 'alias-id') ?? null;
        const profiles = getFlagList(parsed, 'profiles');
        if (profiles.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Provide at least one profile via --profiles');
        }
        const approvalDefault = getFlag(parsed, 'approval-default') ?? 'required';
        const quotas: Record<string, unknown> = {};
        const canonicalParams = { accountId, aliasId, profiles, approvalDefault, quotas };

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'policy:set',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.put(`/owner/policies/${encodeURIComponent(accountId)}`, {
          aliasId,
          profiles,
          approvalDefault,
          quotas,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'get') {
        assertAllowedFlags(parsed, 'policy get');
        const accountId = requireFlag(parsed, 'account');
        const data = await client.get(`/owner/policies/${encodeURIComponent(accountId)}`);
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown policy subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // mandate create | renew | revoke | list
    // ------------------------------------------------------------------------
    if (group === 'mandate') {
      if (action === 'create') {
        assertAllowedFlags(parsed, 'mandate create');
        const accountId = requireFlag(parsed, 'account');
        const tokenIds = getFlagList(parsed, 'tokens');
        const aliasIds = getFlagList(parsed, 'aliases');
        const actions = getFlagList(parsed, 'actions');
        const budgetTotal = parseIntFlag(parsed, 'budget');
        const expiresAt = requireFlag(parsed, 'expires');
        const approvalMode = getFlag(parsed, 'approval-mode') ?? 'required';
        const { rateLimit } = parseMandateRateLimitFlags(parsed, false);
        const allowMultiAliasPersonal = parsed.booleans.has('allow-multi-alias-personal')
          ? true
          : undefined;
        const allowUnthrottledPersonal = parsed.booleans.has('allow-unthrottled-personal')
          ? true
          : undefined;

        if (budgetTotal === undefined) {
          throw new GatewayError('ERR_VALIDATION', 'Missing required flag --budget');
        }

        const canonicalParams: Record<string, unknown> = {
          accountId,
          tokenIds,
          aliasIds,
          actions,
          budgetTotal,
          expiresAt,
          approvalMode,
        };
        if (rateLimit !== undefined) {
          canonicalParams.rateLimit = rateLimit;
        }
        if (allowMultiAliasPersonal !== undefined) {
          canonicalParams.allowMultiAliasPersonal = allowMultiAliasPersonal;
        }
        if (allowUnthrottledPersonal !== undefined) {
          canonicalParams.allowUnthrottledPersonal = allowUnthrottledPersonal;
        }
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'mandate:create',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.post<OwnerMandateMutationResponse>('/owner/mandates', {
          ...canonicalParams,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        if (data.warnings !== undefined && data.warnings.length > 0) {
          for (const warning of data.warnings) {
            stderr(`Warning: ${warning}\n`);
          }
        }
        return emitSuccess(data, formatHumanMandateMutation(data));
      }

      if (action === 'renew') {
        assertAllowedFlags(parsed, 'mandate renew');
        const previousMandateId = requireFlag(parsed, 'id');
        const expiresAt = requireFlag(parsed, 'expires');
        const tokenIds = getFlagList(parsed, 'tokens');
        const aliasIds = getFlagList(parsed, 'aliases');
        const actions = getFlagList(parsed, 'actions');
        const budgetTotal = parseIntFlag(parsed, 'budget');
        const approvalMode = getFlag(parsed, 'approval-mode');
        const { rateLimit, clearRateLimit } = parseMandateRateLimitFlags(parsed, true);
        const revokePrevious = parsed.booleans.has('revoke-previous') ? true : undefined;
        const allowMultiAliasPersonal = parsed.booleans.has('allow-multi-alias-personal')
          ? true
          : undefined;
        const allowUnthrottledPersonal = parsed.booleans.has('allow-unthrottled-personal')
          ? true
          : undefined;

        const canonicalParams: Record<string, unknown> = { previousMandateId, expiresAt };
        if (tokenIds.length > 0) {
          canonicalParams.tokenIds = tokenIds;
        }
        if (aliasIds.length > 0) {
          canonicalParams.aliasIds = aliasIds;
        }
        if (actions.length > 0) {
          canonicalParams.actions = actions;
        }
        if (budgetTotal !== undefined) {
          canonicalParams.budgetTotal = budgetTotal;
        }
        if (approvalMode !== undefined) {
          canonicalParams.approvalMode = approvalMode;
        }
        if (rateLimit !== undefined) {
          canonicalParams.rateLimit = rateLimit;
        }
        if (clearRateLimit !== undefined) {
          canonicalParams.clearRateLimit = clearRateLimit;
        }
        if (revokePrevious !== undefined) {
          canonicalParams.revokePrevious = revokePrevious;
        }
        if (allowMultiAliasPersonal !== undefined) {
          canonicalParams.allowMultiAliasPersonal = allowMultiAliasPersonal;
        }
        if (allowUnthrottledPersonal !== undefined) {
          canonicalParams.allowUnthrottledPersonal = allowUnthrottledPersonal;
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'mandate:renew',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const body: Record<string, unknown> = { expiresAt };
        if (tokenIds.length > 0) {
          body.tokenIds = tokenIds;
        }
        if (aliasIds.length > 0) {
          body.aliasIds = aliasIds;
        }
        if (actions.length > 0) {
          body.actions = actions;
        }
        if (budgetTotal !== undefined) {
          body.budgetTotal = budgetTotal;
        }
        if (approvalMode !== undefined) {
          body.approvalMode = approvalMode;
        }
        if (rateLimit !== undefined) {
          body.rateLimit = rateLimit;
        }
        if (clearRateLimit !== undefined) {
          body.clearRateLimit = clearRateLimit;
        }
        if (revokePrevious !== undefined) {
          body.revokePrevious = revokePrevious;
        }
        if (allowMultiAliasPersonal !== undefined) {
          body.allowMultiAliasPersonal = allowMultiAliasPersonal;
        }
        if (allowUnthrottledPersonal !== undefined) {
          body.allowUnthrottledPersonal = allowUnthrottledPersonal;
        }
        if (stepUpRes.stepUp !== undefined) {
          body.stepUp = stepUpRes.stepUp;
        }

        const data = await client.post<OwnerMandateMutationResponse>(
          `/owner/mandates/${encodeURIComponent(previousMandateId)}/renew`,
          body,
        );
        if (data.warnings !== undefined && data.warnings.length > 0) {
          for (const warning of data.warnings) {
            stderr(`Warning: ${warning}\n`);
          }
        }
        return emitSuccess(data, formatHumanMandateMutation(data));
      }

      if (action === 'revoke') {
        assertAllowedFlags(parsed, 'mandate revoke');
        const mandateId = requireFlag(parsed, 'id');
        const data = await client.post(
          `/owner/mandates/${encodeURIComponent(mandateId)}/revoke`,
          {},
        );
        return emitSuccess(data);
      }

      if (action === 'list') {
        assertAllowedFlags(parsed, 'mandate list');
        const accountId = requireFlag(parsed, 'account');
        const activeOnly = parsed.booleans.has('active-only');
        const expiringWithinDays = parseIntFlag(parsed, 'expiring-within-days');
        if (expiringWithinDays !== undefined && expiringWithinDays <= 0) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Flag --expiring-within-days must be a positive integer',
            { field: 'expiring-within-days' },
          );
        }
        const qs = new URLSearchParams({
          accountId,
          includeInactive: activeOnly ? 'false' : 'true',
        });
        if (expiringWithinDays !== undefined) {
          qs.set('expiringWithinDays', String(expiringWithinDays));
        }
        const data = await client.get<{
          readonly accountId: string;
          readonly mandates: readonly Mandate[];
        }>(`/owner/mandates?${qs.toString()}`);
        return emitSuccess(data, formatHumanMandateList(data));
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown mandate subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // elevation grant | list | revoke (JIT Scoped Elevation Grants)
    // ------------------------------------------------------------------------
    if (group === 'elevation') {
      if (action === 'grant') {
        assertAllowedFlags(parsed, 'elevation grant');
        const accountId = requireFlag(parsed, 'account');
        const tokenId = getOptionalAliasFlag(parsed, 'token', 'token-id');
        if (tokenId === undefined) {
          throw new GatewayError('ERR_VALIDATION', 'Missing required flag --token', {
            field: 'token',
          });
        }
        const rawActions = getFlagList(parsed, 'actions');
        if (rawActions.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Provide at least one action via --actions', {
            field: 'actions',
          });
        }
        const actions: ElevationAction[] = rawActions.map((act) => {
          const parsedAct = ElevationActionSchema.safeParse(act);
          if (!parsedAct.success) {
            throw new GatewayError(
              'ERR_VALIDATION',
              `Invalid elevation action '${act}': expected send:text, send:menu, or send:media`,
              { field: 'actions' },
            );
          }
          return parsedAct.data;
        });

        const ttlRaw = getFlag(parsed, 'ttl');
        const expiresRaw = getOptionalAliasFlag(parsed, 'expires-at', 'expires');
        const challengeIdFlag = getOptionalAliasFlag(
          parsed,
          'stepup-challenge-id',
          'stepup-challenge',
        );
        if (ttlRaw !== undefined && expiresRaw !== undefined) {
          throw new GatewayError('ERR_VALIDATION', 'Cannot combine --ttl and --expires-at', {
            fields: ['ttl', 'expires-at'],
          });
        }
        let expiresAt: string;
        if (challengeIdFlag !== undefined) {
          if (ttlRaw !== undefined) {
            // Still validate --ttl syntax if provided on phase-2 replay.
            parseElevationTtlSeconds(ttlRaw);
          }
          // #15 / R2-4: In manual phase 2, fetch GET /owner/stepup/challenges/:id so we reuse
          // the challenge's bound params.expiresAt (noting on stderr when --ttl was passed)
          // and reject any conflicting explicit --expires-at value.
          let boundExpiresAt: string | undefined;
          try {
            const challengeDetails = await client.getStepUpChallenge(challengeIdFlag);
            if (
              challengeDetails.operation === 'elevation:grant' &&
              typeof challengeDetails.params === 'object' &&
              challengeDetails.params !== null &&
              !Array.isArray(challengeDetails.params)
            ) {
              const rawBound = (challengeDetails.params as Record<string, unknown>).expiresAt;
              if (typeof rawBound === 'string' && rawBound.trim().length > 0) {
                boundExpiresAt = rawBound.trim();
              }
            }
          } catch {
            // Fall through to explicit --expires-at / TTL computation if challenge lookup fails.
          }
          if (expiresRaw !== undefined) {
            const trimmedExpires = expiresRaw.trim();
            if (boundExpiresAt !== undefined && trimmedExpires !== boundExpiresAt) {
              throw new GatewayError(
                'ERR_VALIDATION',
                `Explicit --expires-at '${trimmedExpires}' does not match bound challenge expiresAt '${boundExpiresAt}'`,
                { field: 'expires-at', boundExpiresAt },
              );
            }
            expiresAt = trimmedExpires;
          } else if (boundExpiresAt !== undefined) {
            if (ttlRaw !== undefined) {
              stderr(
                `Note: Using bound expiresAt '${boundExpiresAt}' from step-up challenge '${challengeIdFlag}' (ignoring --ttl ${ttlRaw}).\n`,
              );
            }
            expiresAt = boundExpiresAt;
          } else if (ttlRaw !== undefined) {
            expiresAt = new Date(Date.now() + parseElevationTtlSeconds(ttlRaw) * 1000).toISOString();
          } else {
            throw new GatewayError(
              'ERR_VALIDATION',
              'Missing required flag --ttl (5m..60m) or --expires-at <iso>',
              { field: 'ttl' },
            );
          }
        } else if (expiresRaw !== undefined) {
          expiresAt = expiresRaw.trim();
        } else if (ttlRaw !== undefined) {
          expiresAt = new Date(Date.now() + parseElevationTtlSeconds(ttlRaw) * 1000).toISOString();
        } else {
          throw new GatewayError(
            'ERR_VALIDATION',
            'Missing required flag --ttl (5m..60m) or --expires-at <iso>',
            { field: 'ttl' },
          );
        }

        const budgetTotal = parseIntFlag(parsed, 'budget');
        if (budgetTotal === undefined || budgetTotal < 1 || budgetTotal > MAX_ELEVATION_BUDGET) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Flag --budget must be an integer between 1 and ${MAX_ELEVATION_BUDGET}`,
            { field: 'budget' },
          );
        }

        const reason = requireFlag(parsed, 'reason');
        if (reason.length > 256) {
          throw new GatewayError('ERR_VALIDATION', 'Flag --reason must be 1..256 characters', {
            field: 'reason',
          });
        }

        const targetModeRaw = getFlag(parsed, 'target-mode') ?? 'whitelist';
        const parsedTargetMode = ElevationTargetModeSchema.safeParse(targetModeRaw);
        if (!parsedTargetMode.success) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Invalid --target-mode '${targetModeRaw}': expected 'whitelist' or 'all_except_blacklist'`,
            { field: 'target-mode' },
          );
        }
        const targetMode: ElevationTargetMode = parsedTargetMode.data;
        const aliasIds = getFlagList(parsed, 'aliases');

        const approvalRaw = getOptionalAliasFlag(parsed, 'approval', 'approval-mode') ?? 'required';
        const parsedApproval = MandateApprovalModeSchema.safeParse(approvalRaw);
        if (!parsedApproval.success) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Invalid --approval '${approvalRaw}': expected 'required' or 'auto'`,
            { field: 'approval' },
          );
        }
        const approvalMode: MandateApprovalMode = parsedApproval.data;

        const rateLimit = parseElevationRateLimitFlags(parsed);
        const allowMultiAliasPersonal = parsed.booleans.has('allow-multi-alias-personal')
          ? true
          : undefined;
        const allowUnthrottledPersonal = parsed.booleans.has('allow-unthrottled-personal')
          ? true
          : undefined;

        const canonicalParams: Record<string, unknown> = {
          accountId,
          tokenId,
          actions,
          targetMode,
          aliasIds,
          budgetTotal,
          approvalMode,
          reason,
          expiresAt,
        };
        if (rateLimit !== undefined) {
          canonicalParams.rateLimit = rateLimit;
        }
        if (allowMultiAliasPersonal !== undefined) {
          canonicalParams.allowMultiAliasPersonal = allowMultiAliasPersonal;
        }
        if (allowUnthrottledPersonal !== undefined) {
          canonicalParams.allowUnthrottledPersonal = allowUnthrottledPersonal;
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'elevation:grant',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(
            stepUpRes,
            stepUpRes.kind === 'passkey_pending'
              ? {
                  boundExpiresAt: expiresAt,
                  rerunCommand: buildElevationGrantRerunCommand(
                    argv,
                    stepUpRes.challenge.challengeId,
                    expiresAt,
                  ),
                }
              : undefined,
          );
        }

        const data = await client.grantElevation({
          accountId,
          tokenId,
          actions,
          targetMode,
          aliasIds,
          budgetTotal,
          ...(rateLimit !== undefined ? { rateLimit } : {}),
          approvalMode,
          reason,
          expiresAt,
          ...(allowMultiAliasPersonal !== undefined ? { allowMultiAliasPersonal } : {}),
          ...(allowUnthrottledPersonal !== undefined ? { allowUnthrottledPersonal } : {}),
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        if (data.warnings !== undefined && data.warnings.length > 0) {
          for (const warning of data.warnings) {
            stderr(`Warning: ${warning}\n`);
          }
        }
        return emitSuccess(data);
      }

      if (action === 'list') {
        assertAllowedFlags(parsed, 'elevation list');
        const accountId = getFlag(parsed, 'account');
        const tokenId = getOptionalAliasFlag(parsed, 'token', 'token-id');
        const includeInactive = parsed.booleans.has('include-inactive');
        const data = await client.listElevations({
          ...(accountId !== undefined ? { accountId } : {}),
          ...(tokenId !== undefined ? { tokenId } : {}),
          includeInactive,
        });
        return emitSuccess(data);
      }

      if (action === 'revoke') {
        assertAllowedFlags(parsed, 'elevation revoke');
        const grantId = requireTargetId(parsed, ['id'], 2, 'grantId');
        const data = await client.revokeElevation(grantId);
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown elevation subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // token issue | tier | list | revoke
    // ------------------------------------------------------------------------
    if (group === 'token') {
      if (action === 'issue') {
        assertAllowedFlags(parsed, 'token issue');
        const name = getFlag(parsed, 'name') ?? 'agent-token';
        const accountIds = getFlagList(parsed, 'account');
        const rawScopes = getFlagList(parsed, 'scope');
        const expiresAt = getFlag(parsed, 'expires') ?? null;
        const readAliasIds = parseOptionalNonEmptyFlagList(parsed, 'read-aliases');
        const identityAliasIds = parseOptionalNonEmptyFlagList(parsed, 'identity-aliases');
        const replacesTokenId = getFlag(parsed, 'replaces')?.trim();
        if (replacesTokenId?.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Flag --replaces must be a non-empty token ID', {
            field: 'replaces',
          });
        }

        if (rawScopes.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Provide at least one scope via --scope');
        }
        const scopes: TokenScope[] = rawScopes.map((s) => {
          const parsedScope = TokenScopeSchema.safeParse(s);
          if (!parsedScope.success) {
            throw new GatewayError('ERR_VALIDATION', `Invalid scope '${s}'`, { field: 'scope' });
          }
          return parsedScope.data;
        });

        const tierRaw = getFlag(parsed, 'tier');
        let permissionTier: PermissionTier | undefined;
        if (tierRaw !== undefined) {
          const parsedTier = PermissionTierSchema.safeParse(tierRaw.trim());
          if (!parsedTier.success) {
            throw new GatewayError(
              'ERR_VALIDATION',
              `Invalid --tier '${tierRaw}': expected L0, L1, L2, L3, or L4`,
              { field: 'tier' },
            );
          }
          permissionTier = parsedTier.data;
        }
        const writeCeilingRaw = getFlag(parsed, 'write-ceiling');
        let writeCeiling: TokenWriteCeiling | undefined;
        if (writeCeilingRaw !== undefined) {
          const parsedCeiling = TokenWriteCeilingSchema.safeParse(writeCeilingRaw.trim());
          if (!parsedCeiling.success) {
            throw new GatewayError(
              'ERR_VALIDATION',
              `Invalid --write-ceiling '${writeCeilingRaw}': expected mandate or known_chats`,
              { field: 'write-ceiling' },
            );
          }
          writeCeiling = parsedCeiling.data;
        }
        const revealTokens = parsed.booleans.has('reveal-tokens') ? true : undefined;

        const canonicalParams: Record<string, unknown> = { name, accountIds, scopes, expiresAt };
        if (readAliasIds !== undefined) {
          canonicalParams.readAliasIds = readAliasIds;
        }
        if (identityAliasIds !== undefined) {
          canonicalParams.identityAliasIds = identityAliasIds;
        }
        if (replacesTokenId !== undefined) {
          canonicalParams.replacesTokenId = replacesTokenId;
        }
        if (permissionTier !== undefined) {
          canonicalParams.permissionTier = permissionTier;
        }
        if (writeCeiling !== undefined) {
          canonicalParams.writeCeiling = writeCeiling;
        }
        if (revealTokens !== undefined) {
          canonicalParams.revealTokens = revealTokens;
        }
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'token:issue',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.issueToken({
          name,
          accountIds,
          scopes,
          expiresAt,
          ...(readAliasIds !== undefined ? { readAliasIds } : {}),
          ...(identityAliasIds !== undefined ? { identityAliasIds } : {}),
          ...(replacesTokenId !== undefined ? { replacesTokenId } : {}),
          ...(permissionTier !== undefined ? { permissionTier } : {}),
          ...(writeCeiling !== undefined ? { writeCeiling } : {}),
          ...(revealTokens !== undefined ? { revealTokens } : {}),
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });

        const hasReadScope = scopes.includes('read') || scopes.includes('media:download');
        const warnings: string[] =
          hasReadScope && readAliasIds === undefined ? [UNSCOPED_READ_TOKEN_WARNING] : [];
        for (const warning of warnings) {
          stderr(`Warning: ${warning}\n`);
        }

        return emitSuccess({ ...data, warnings });
      }

      if (action === 'tier') {
        assertAllowedFlags(parsed, 'token tier');
        const tokenId = requireTargetId(parsed, ['id'], 2, 'tokenId');
        const tierRaw = requireFlag(parsed, 'tier');
        const parsedTier = PermissionTierSchema.safeParse(tierRaw);
        if (!parsedTier.success) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Invalid --tier '${tierRaw}': expected L0, L1, L2, L3, or L4`,
            { field: 'tier' },
          );
        }
        const permissionTier = parsedTier.data;

        let stepUp: OwnerStepUpCredential | undefined;
        if (hasAnyStepUpFlags(parsed)) {
          let needsStepUp = true;
          try {
            const listed = await client.get<{
              readonly tokens: readonly { readonly id: string; readonly permissionTier?: PermissionTier | null }[];
            }>('/owner/tokens');
            const existing = listed.tokens.find((t) => t.id === tokenId);
            if (existing !== undefined) {
              needsStepUp =
                resolvePermissionTierRank(existing.permissionTier) <
                resolvePermissionTierRank(permissionTier);
            }
          } catch {
            // Fall through to step-up resolution; broker enforces exact rules.
          }

          if (needsStepUp) {
            const stepUpRes = await resolveStepUpCredential(
              client,
              parsed,
              'token:update_tier',
              { tokenId, permissionTier },
              stepUpCtx,
            );
            if (stepUpRes.kind !== 'credential') {
              return emitStepUpPending(stepUpRes);
            }
            stepUp = stepUpRes.stepUp;
          }
        }

        const data = await client.updateTokenTier(tokenId, permissionTier, stepUp);
        return emitSuccess(data);
      }

      if (action === 'ceiling') {
        assertAllowedFlags(parsed, 'token ceiling');
        const tokenId = requireTargetId(parsed, ['id'], 2, 'tokenId');
        const ceilingRaw = requireFlag(parsed, 'write-ceiling');
        const parsedCeiling = TokenWriteCeilingSchema.safeParse(ceilingRaw.trim());
        if (!parsedCeiling.success) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Invalid --write-ceiling '${ceilingRaw}': expected mandate or known_chats`,
            { field: 'write-ceiling' },
          );
        }
        const writeCeiling = parsedCeiling.data;

        let stepUp: OwnerStepUpCredential | undefined;
        if (hasAnyStepUpFlags(parsed)) {
          let needsStepUp = true;
          try {
            const listed = await client.get<{
              readonly tokens: readonly {
                readonly id: string;
                readonly writeCeiling?: TokenWriteCeiling | null;
              }[];
            }>('/owner/tokens');
            const existing = listed.tokens.find((t) => t.id === tokenId);
            if (existing !== undefined) {
              const previous = normalizeTokenWriteCeiling(existing.writeCeiling);
              needsStepUp = previous === 'mandate' && writeCeiling === 'known_chats';
            }
          } catch {
            // Fall through to step-up resolution; broker enforces exact rules.
          }

          if (needsStepUp) {
            const stepUpRes = await resolveStepUpCredential(
              client,
              parsed,
              'token:update_ceiling',
              { tokenId, writeCeiling },
              stepUpCtx,
            );
            if (stepUpRes.kind !== 'credential') {
              return emitStepUpPending(stepUpRes);
            }
            stepUp = stepUpRes.stepUp;
          }
        }

        const data = await client.updateTokenCeiling(tokenId, writeCeiling, stepUp);
        return emitSuccess(data);
      }

      if (action === 'list') {
        assertAllowedFlags(parsed, 'token list');
        const data = await client.get('/owner/tokens');
        return emitSuccess(data);
      }

      if (action === 'revoke') {
        assertAllowedFlags(parsed, 'token revoke');
        const tokenId = requireFlag(parsed, 'id');
        const data = await client.post(`/owner/tokens/${encodeURIComponent(tokenId)}/revoke`, {});
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown token subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // batch [--file <ops.json> | --json <raw>] | batch status <batchId>
    // ------------------------------------------------------------------------
    if (group === 'batch') {
      if (action === 'status') {
        assertAllowedFlags(parsed, 'batch status');
        const batchId = requireTargetId(parsed, ['batch-id', 'id'], 2, 'batchId');
        const data = await client.getBatchStatus(batchId);
        return emitSuccess(data);
      }

      if (action !== undefined) {
        throw new GatewayError('ERR_VALIDATION', `Unknown batch subcommand '${action}'`);
      }

      assertAllowedFlags(parsed, 'batch');
      const filePath = getFlag(parsed, 'file');
      const rawJsonFlag = getFlag(parsed, 'ops-json');
      if (filePath !== undefined && rawJsonFlag !== undefined) {
        throw new GatewayError('ERR_VALIDATION', 'Cannot combine --file with inline --json/--ops-json', {
          fields: ['file', 'ops-json'],
        });
      }
      if (filePath === undefined && rawJsonFlag === undefined) {
        throw new GatewayError('ERR_VALIDATION', 'Provide batch operations via --file <ops.json> or --json <raw>');
      }

      let rawText: string;
      if (filePath !== undefined) {
        try {
          rawText = readFileSync(filePath, 'utf8');
        } catch (err) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Failed to read batch file '${filePath}': ${err instanceof Error ? err.message : 'read error'}`,
            { field: 'file' },
          );
        }
      } else {
        rawText = rawJsonFlag ?? '';
      }

      let parsedPayload: unknown;
      try {
        parsedPayload = JSON.parse(rawText);
      } catch {
        throw new GatewayError('ERR_VALIDATION', 'Batch payload is not valid JSON');
      }

      const flagBatchId = getFlag(parsed, 'batch-id')?.trim();
      const flagRevealTokens = parsed.booleans.has('reveal-tokens') ? true : undefined;

      let operationsInput: unknown;
      let batchId: string | undefined = flagBatchId;
      let revealTokens: boolean | undefined = flagRevealTokens;

      if (Array.isArray(parsedPayload)) {
        operationsInput = parsedPayload;
      } else if (typeof parsedPayload === 'object' && parsedPayload !== null) {
        const rec = parsedPayload as Record<string, unknown>;
        operationsInput = rec.operations;
        if (typeof rec.batchId === 'string') {
          if (batchId !== undefined && batchId !== rec.batchId) {
            throw new GatewayError(
              'ERR_VALIDATION',
              'Conflicting batchId in payload and --batch-id flag',
              { field: 'batch-id' },
            );
          }
          batchId = rec.batchId;
        }
        if (typeof rec.revealTokens === 'boolean') {
          revealTokens = revealTokens ?? rec.revealTokens;
        }
      } else {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Batch JSON must be an array of operations or an object with an operations array',
        );
      }

      const validatedBody = OwnerBatchStepUpBodySchema.safeParse({
        ...(batchId !== undefined ? { batchId } : {}),
        operations: operationsInput,
        ...(revealTokens !== undefined ? { revealTokens } : {}),
      });
      if (!validatedBody.success) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Invalid batch operations payload: ${validatedBody.error.issues[0]?.message ?? 'schema error'}`,
          { field: 'operations' },
        );
      }

      const operations: readonly BatchStepUpOperation[] = validatedBody.data.operations;
      const canonicalParams: Record<string, unknown> = {
        operations: operations.map((o) => ({ op: o.op, params: o.params })),
      };
      if (validatedBody.data.batchId !== undefined) {
        canonicalParams.batchId = validatedBody.data.batchId;
      }
      if (validatedBody.data.revealTokens !== undefined) {
        canonicalParams.revealTokens = validatedBody.data.revealTokens;
      }

      const stepUpRes = await resolveStepUpCredential(
        client,
        parsed,
        'stepup:batch',
        canonicalParams,
        stepUpCtx,
      );
      if (stepUpRes.kind !== 'credential') {
        return emitStepUpPending(stepUpRes);
      }

      const data = await client.executeBatch({
        ...(validatedBody.data.batchId !== undefined ? { batchId: validatedBody.data.batchId } : {}),
        operations,
        ...(validatedBody.data.revealTokens !== undefined
          ? { revealTokens: validatedBody.data.revealTokens }
          : {}),
        ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
      });
      return emitSuccess(data);
    }

    // ------------------------------------------------------------------------
    // outbox list | approve | reject | resolve
    // ------------------------------------------------------------------------
    if (group === 'outbox') {
      if (action === 'list') {
        assertAllowedFlags(parsed, 'outbox list');
        const qs = new URLSearchParams();
        const accountId = getFlag(parsed, 'account');
        const status = getFlag(parsed, 'status');
        const limit = parseIntFlag(parsed, 'limit');
        if (accountId !== undefined) {
          qs.set('accountId', accountId);
        }
        if (status !== undefined) {
          qs.set('status', status);
        }
        if (limit !== undefined) {
          qs.set('limit', String(limit));
        }
        const suffix = qs.toString().length > 0 ? `?${qs.toString()}` : '';
        const data = await client.get(`/owner/outbox${suffix}`);
        return emitSuccess(data);
      }

      if (action === 'approve') {
        assertAllowedFlags(parsed, 'outbox approve');
        const outboxId = requireTargetId(parsed, ['id'], 2, 'outboxId');

        // M12: Never ask for a credential before the content to approve has been shown.
        // An older broker ignores the filter and returns other items, so pick by id.
        const listed = await client.listOutbox({ outboxId });
        const previewItem = listed.items.find((item) => item.outboxId === outboxId);
        if (previewItem?.payloadPreview === undefined) {
          throw new GatewayError(
            'ERR_NOT_FOUND',
            `Could not show the content of outbox item '${outboxId}', so nothing was approved.`,
          );
        }
        stderr(formatOutboxApprovalPreview(previewItem));

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'outbox:approve',
          { outboxId },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = await client.approveOutbox(outboxId, stepUpRes.stepUp);
        return emitSuccess(data);
      }

      if (action === 'reject') {
        assertAllowedFlags(parsed, 'outbox reject');
        const outboxId = requireTargetId(parsed, ['id'], 2, 'outboxId');
        const data = await client.post(`/owner/outbox/${encodeURIComponent(outboxId)}/reject`, {});
        return emitSuccess(data);
      }

      if (action === 'resolve') {
        assertAllowedFlags(parsed, 'outbox resolve');
        const outboxId = requireTargetId(parsed, ['id'], 2, 'outboxId');
        const status = requireFlag(parsed, 'status');
        if (status !== 'delivered' && status !== 'failed') {
          throw new GatewayError('ERR_VALIDATION', "outbox resolve --status must be 'delivered' or 'failed'");
        }
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'outbox:resolve',
          { outboxId, status },
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }
        const data = await client.post(`/owner/outbox/${encodeURIComponent(outboxId)}/resolve`, {
          status,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown outbox subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // media stage (owner max 64 MiB + MIME validation)
    // ------------------------------------------------------------------------
    if (group === 'media') {
      if (action === 'stage') {
        assertAllowedFlags(parsed, 'media stage');
        const accountId = requireFlag(parsed, 'account');
        const filePath = requireFlag(parsed, 'file');
        const mimeType = requireFlag(parsed, 'mime').toLowerCase();
        const fileName = getFlag(parsed, 'file-name') ?? path.basename(filePath);
        const tokenId = getFlag(parsed, 'token-id');

        if (!(ALLOWED_MEDIA_MIME_TYPES as readonly string[]).includes(mimeType)) {
          throw new GatewayError(
            'ERR_MEDIA_INVALID',
            `MIME type '${mimeType}' is not permitted in V1 media allowlist`,
          );
        }

        const bytes = readFileSync(filePath);
        if (bytes.byteLength === 0) {
          throw new GatewayError('ERR_MEDIA_INVALID', 'Media file is empty');
        }
        if (bytes.byteLength > MAX_OWNER_MEDIA_BYTES) {
          throw new GatewayError(
            'ERR_MEDIA_TOO_LARGE',
            `Owner media file exceeds ${MAX_OWNER_MEDIA_BYTES} bytes (64 MiB)`,
          );
        }

        const sha256 = createHash('sha256').update(bytes).digest('hex');
        const canonicalParams = {
          accountId,
          tokenId: tokenId ?? 'owner',
          mimeType,
          fileName,
          sha256,
          sizeBytes: bytes.byteLength,
        };
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'media:stage',
          canonicalParams,
          stepUpCtx,
        );
        if (stepUpRes.kind !== 'credential') {
          return emitStepUpPending(stepUpRes);
        }

        const data = await client.post('/owner/media/stage', {
          accountId,
          mimeType,
          fileName,
          contentBase64: bytes.toString('base64'),
          ...(tokenId !== undefined ? { tokenId } : {}),
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown media subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // audit list | export
    // ------------------------------------------------------------------------
    if (group === 'audit') {
      if (action === 'list') {
        assertAllowedFlags(parsed, 'audit list');
        const qs = new URLSearchParams();
        const accountId = getFlag(parsed, 'account');
        const eventType = getFlag(parsed, 'type');
        const severity = getFlag(parsed, 'severity');
        const afterSeq = parseIntFlag(parsed, 'after-seq');
        const limit = parseIntFlag(parsed, 'limit');
        if (accountId !== undefined) {
          qs.set('accountId', accountId);
        }
        if (eventType !== undefined) {
          qs.set('eventType', eventType);
        }
        if (severity !== undefined) {
          qs.set('severity', severity);
        }
        if (afterSeq !== undefined) {
          qs.set('afterSeq', String(afterSeq));
        }
        if (limit !== undefined) {
          qs.set('limit', String(limit));
        }
        const suffix = qs.toString().length > 0 ? `?${qs.toString()}` : '';
        const data = await client.get(`/owner/audit${suffix}`);
        return emitSuccess(data);
      }

      if (action === 'export') {
        assertAllowedFlags(parsed, 'audit export');
        const afterSeq = parseIntFlag(parsed, 'after-seq') ?? 0;
        const data = await client.get(`/owner/audit/export?afterSeq=${afterSeq}`);
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown audit subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // backup --out <filename>
    // ------------------------------------------------------------------------
    if (group === 'backup') {
      assertAllowedFlags(parsed, 'backup');
      const filename = validateBackupFilenameClient(requireFlag(parsed, 'out'));
      const stepUpRes = await resolveStepUpCredential(
        client,
        parsed,
        'backup:create',
        { filename },
        stepUpCtx,
      );
      if (stepUpRes.kind !== 'credential') {
        return emitStepUpPending(stepUpRes);
      }
      const data = await client.post('/owner/backup', {
        filename,
        ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
      });
      return emitSuccess(data);
    }

    throw new GatewayError('ERR_VALIDATION', `Unknown command '${group}'`);
  } catch (err) {
    const gw = isGatewayError(err)
      ? err
      : new GatewayError('ERR_VALIDATION', err instanceof Error ? err.message : 'CLI error');
    const envelope = gw.toEnvelope();
    if (jsonMode) {
      stdout(`${JSON.stringify({ error: envelope })}\n`);
    } else {
      stderr(`Error [${envelope.code}]: ${envelope.message}\n`);
    }
    return { exitCode: 1, data: { error: envelope } };
  }
}
