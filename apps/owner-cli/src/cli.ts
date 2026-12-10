import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  ALLOWED_MEDIA_MIME_TYPES,
  DEFAULT_CHAT_BACKFILL_COUNT,
  DEFAULT_DOCTOR_PROFILE,
  DoctorProfileSchema,
  GatewayError,
  MAX_CHAT_BACKFILL_COUNT,
  MAX_GROUP_PARTICIPANTS_COUNT,
  MAX_GROUP_SUBJECT_LENGTH,
  MAX_MANDATE_RATE_COUNT,
  MAX_MANDATE_RATE_PERIOD_SECONDS,
  MAX_OWNER_MEDIA_BYTES,
  MIN_MANDATE_RATE_PERIOD_SECONDS,
  MandateRateLimitSchema,
  PN_JID_DOMAIN,
  isGatewayError,
  normalizeAccountRole,
  normalizeE164Digits,
  normalizeJid,
  sanitizeUntrustedText,
  type AccountRole,
  type Mandate,
  type MandateRateLimit,
  type OwnerChatBackfillResponse,
  type OwnerChatsListResponse,
  type OwnerMandateMutationResponse,
} from '@wa-mcp-gateway/core-contracts';
import qrcodeTerminal from 'qrcode-terminal';
import {
  DEFAULT_OWNER_SOCKET_PATH,
  OwnerSocketClient,
  validateLoopbackBridgeUrl,
} from './client.js';
import {
  loadOwnerConfigFile,
  runHostDoctor,
  type DoctorProbes,
  type DoctorReport,
} from './doctor.js';

export interface OwnerCliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly doctorProbes?: Partial<DoctorProbes>;
  readonly renderQr?: (qr: string) => string;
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
  'stepup-oob-account',
  'factor-id',
] as const;

const BOOLEAN_FLAGS = new Set([
  'json',
  'help',
  'keep-existing',
  'revoke-previous',
  'active-only',
  'clear-rate-limit',
  'allow-multi-alias-personal',
  'allow-unthrottled-personal',
]);

const OPTIONAL_VALUE_BOOL_FLAGS = new Set(['allowlisted']);

const VALUE_FLAGS = new Set([
  'socket',
  'bridge-url',
  'bridge-secret',
  'bridge-secret-file',
  'config',
  'stepup-code',
  'stepup-passphrase',
  'stepup-challenge',
  'stepup-oob-account',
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
  'profiles',
  'profile',
  'approval-default',
  'tokens',
  'aliases',
  'actions',
  'budget',
  'expires',
  'approval-mode',
  'rate-count',
  'rate-period-seconds',
  'expiring-within-days',
  'scope',
  'read-aliases',
  'identity-aliases',
  'replaces',
  'status',
  'limit',
  'file',
  'mime',
  'file-name',
  'token-id',
  'severity',
  'after-seq',
  'out',
  'agent-user',
]);

const COMMAND_ALLOWED_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  help: new Set<string>(),
  doctor: new Set(['agent-user', 'profile']),
  init: new Set(['secret', 'secret-file', 'type', 'label', 'passphrase']),
  'stepup challenge': new Set(['op', 'params-json', 'mode', 'account', 'factor-id']),
  'stepup enroll': new Set([...STEPUP_FLAGS, 'type', 'label', 'keep-existing', 'passphrase']),
  'account add': new Set(['id', 'name', 'role', 'slot', 'pn-jid', 'lid-jid']),
  'account update': new Set([...STEPUP_FLAGS, 'account', 'display-name', 'role']),
  'account list': new Set<string>(),
  'account link': new Set([...STEPUP_FLAGS, 'account', 'pairing-code', 'max-events', 'timeout-ms']),
  'account unlink': new Set([...STEPUP_FLAGS, 'account']),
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
  'token issue': new Set([
    ...STEPUP_FLAGS,
    'name',
    'account',
    'scope',
    'expires',
    'read-aliases',
    'identity-aliases',
    'replaces',
  ]),
  'token list': new Set<string>(),
  'token revoke': new Set(['id']),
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

interface StepUpCredentialPayload {
  readonly challengeId: string;
  readonly code?: string;
  readonly passphrase?: string;
}

interface ChallengeCreateResponse {
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: 'totp' | 'passphrase';
  readonly mode: 'factor' | 'oob_self_chat';
  readonly operation: string;
  readonly opHash: string;
  readonly expiresAt: string;
}

async function resolveStepUpCredential(
  client: OwnerSocketClient,
  parsed: ParsedArgs,
  operation: string,
  canonicalParams: unknown,
): Promise<
  | { readonly kind: 'credential'; readonly stepUp: StepUpCredentialPayload | undefined }
  | { readonly kind: 'oob_sent'; readonly challenge: ChallengeCreateResponse }
> {
  const challengeIdFlag = getFlag(parsed, 'stepup-challenge');
  const codeFlag = getFlag(parsed, 'stepup-code');
  const passphraseFlag = getFlag(parsed, 'stepup-passphrase');
  const oobAccountFlag = getFlag(parsed, 'stepup-oob-account');
  const factorIdFlag = getFlag(parsed, 'factor-id');

  if (challengeIdFlag !== undefined) {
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
    const challenge = await client.post<ChallengeCreateResponse>('/owner/stepup/challenge', {
      operation,
      params: canonicalParams,
      mode: 'oob_self_chat',
      accountId: oobAccountFlag,
      ...(factorIdFlag !== undefined ? { factorId: factorIdFlag } : {}),
    });
    return { kind: 'oob_sent', challenge };
  }

  if (codeFlag !== undefined || passphraseFlag !== undefined) {
    const challenge = await client.post<ChallengeCreateResponse>('/owner/stepup/challenge', {
      operation,
      params: canonicalParams,
      mode: 'factor',
      ...(factorIdFlag !== undefined ? { factorId: factorIdFlag } : {}),
    });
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
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += input[i] ?? '';
    }
  }
  return out;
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

/**
 * Executes the host `wa-owner` CLI against `/run/wa-gateway/owner.sock`.
 * Every subcommand supports `--json` structured output.
 */
export async function runOwnerCli(
  argv: readonly string[],
  io?: Partial<OwnerCliIo>,
): Promise<OwnerCliResult> {
  const stdout = io?.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = io?.stderr ?? ((text: string) => process.stderr.write(text));
  const env = io?.env ?? process.env;
  const renderQr = io?.renderQr ?? defaultRenderQr;

  let jsonMode = argv.includes('--json');

  const emitSuccess = (data: unknown, humanText?: string): OwnerCliResult => {
    if (jsonMode) {
      stdout(`${JSON.stringify(data)}\n`);
    } else {
      stdout(humanText ?? `${JSON.stringify(data, null, 2)}\n`);
    }
    return { exitCode: 0, data };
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
        '  stepup challenge|enroll                Request challenge or enroll/rotate step-up factor',
        '  account add|update|list|link|unlink    Manage accounts, roles (bot|personal), and online transport slots',
        '  group create                           Create a WhatsApp group (step-up gated) and register its alias atomically',
        '  chats list                             List synced known chats/groups on the Owner Plane (never exposed to agents)',
        '  chats backfill                         Fetch older messages for one registered alias chat (step-up gated)',
        '  alias add|update|remove|list           Manage WhatsApp recipient/group aliases',
        '  policy set|get                         Configure account/alias policy profiles',
        '  mandate create|renew|revoke|list       Manage token-bound outbound mandates',
        '  token issue|list|revoke                Issue and revoke scoped agent capability tokens',
        '  outbox list|approve|reject|resolve     Inspect and manage outbox approvals & uncertain rows',
        '  media stage                            Stage owner media (<= 64 MiB)',
        '  audit list|export                      Inspect or export immutable audit log',
        '  backup --out <filename>                Run WAL-consistent VACUUM INTO backup',
        '  doctor [--profile hardened|desktop]    Verify host isolation, broker health, and SQLite durability',
        '',
        'Key Subcommand Options:',
        '  account add|update:',
        '    --role <bot|personal>                Account role (default: bot on add; step-up gated on update)',
        '    --display-name <name>                (update) Updated account display name',
        '  group create:',
        '    --account <id>                       Linked account ID',
        '    --subject <name>                     WhatsApp group subject',
        '    --participants <e164-or-jid,...>     Optional initial participant E.164/PN JIDs (csv or repeatable)',
        '    --alias <aliasId>                    Canonical alias name to register atomically',
        '    --display-name <name>                Optional alias display name (defaults to subject)',
        '    --allowlisted                        Optionally mark created group alias as allowlisted',
        '  chats list:',
        '    --account <id>                       Account ID whose known chats should be listed',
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
        '  token issue:',
        '    --read-aliases <id1,id2>             Restrict read/media:download to specific alias IDs (repeatable/comma-separated)',
        '    --identity-aliases <id1,id2>         Restrict group participantAliasId projection to specific alias IDs',
        '    --replaces <tokenId>                 Rotate an existing token while preserving idempotency lineage',
        '  doctor:',
        '    --profile <hardened|desktop>         Diagnostics profile (default: hardened)',
      ].join('\n');
      return emitSuccess({ usage }, `${usage}\n`);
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
    // stepup challenge | enroll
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
        const mode = getFlag(parsed, 'mode') ?? 'factor';
        const accountId = getFlag(parsed, 'account');
        const factorId = getFlag(parsed, 'factor-id');
        const data = await client.post('/owner/stepup/challenge', {
          operation,
          params,
          mode,
          ...(accountId !== undefined ? { accountId } : {}),
          ...(factorId !== undefined ? { factorId } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'enroll') {
        assertAllowedFlags(parsed, 'stepup enroll');
        const factorType = requireFlag(parsed, 'type');
        const label = getFlag(parsed, 'label') ?? 'rotated';
        const deactivateExisting = !parsed.booleans.has('keep-existing');
        let factor: Record<string, unknown>;
        if (factorType === 'totp') {
          factor = { factorType: 'totp', label };
        } else if (factorType === 'passphrase') {
          const passphrase = requireFlag(parsed, 'passphrase');
          factor = { factorType: 'passphrase', label, passphrase };
        } else {
          throw new GatewayError('ERR_VALIDATION', `Invalid factor --type '${factorType}'`);
        }

        const canonicalParams = { factorType, label, deactivateExisting };
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'stepup:enroll',
          canonicalParams,
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }

        const data = await client.post('/owner/stepup/enroll', {
          factor,
          deactivateExisting,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown stepup subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // account add | update | list | link | unlink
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
        const accountId = requireFlag(parsed, 'account');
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
        if (displayName === undefined && role === undefined) {
          throw new GatewayError(
            'ERR_VALIDATION',
            'account update requires at least one of --display-name or --role',
          );
        }

        const canonicalParams: Record<string, unknown> = { accountId };
        if (displayName !== undefined) {
          canonicalParams.displayName = displayName;
        }
        if (role !== undefined) {
          canonicalParams.role = role;
        }

        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'account:update',
          canonicalParams,
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }

        const body: Record<string, unknown> = {};
        if (displayName !== undefined) {
          body.displayName = displayName;
        }
        if (role !== undefined) {
          body.role = role;
        }
        if (stepUpRes.stepUp !== undefined) {
          body.stepUp = stepUpRes.stepUp;
        }

        const data = await client.patch(
          `/owner/accounts/${encodeURIComponent(accountId)}`,
          body,
        );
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        const stepUpRes = await resolveStepUpCredential(client, parsed, 'account:unlink', {
          accountId,
        });
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }
        const data = await client.post(`/owner/accounts/${encodeURIComponent(accountId)}/unlink`, {
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown account subcommand '${String(action)}'`);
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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

        const stepUpRes = await resolveStepUpCredential(client, parsed, 'chat:backfill', {
          accountId,
          alias,
          count,
        });
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        const stepUpRes = await resolveStepUpCredential(client, parsed, 'alias:remove', {
          aliasId,
        });
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
    // token issue | list | revoke
    // ------------------------------------------------------------------------
    if (group === 'token') {
      if (action === 'issue') {
        assertAllowedFlags(parsed, 'token issue');
        const name = getFlag(parsed, 'name') ?? 'agent-token';
        const accountIds = getFlagList(parsed, 'account');
        const scopes = getFlagList(parsed, 'scope');
        const expiresAt = getFlag(parsed, 'expires') ?? null;
        const readAliasIds = parseOptionalNonEmptyFlagList(parsed, 'read-aliases');
        const identityAliasIds = parseOptionalNonEmptyFlagList(parsed, 'identity-aliases');
        const replacesTokenId = getFlag(parsed, 'replaces')?.trim();
        if (replacesTokenId?.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Flag --replaces must be a non-empty token ID', {
            field: 'replaces',
          });
        }

        if (scopes.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Provide at least one scope via --scope');
        }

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
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'token:issue',
          canonicalParams,
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }

        const data = await client.post<Record<string, unknown>>('/owner/tokens', {
          ...canonicalParams,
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
        const outboxId = requireFlag(parsed, 'id');
        const stepUpRes = await resolveStepUpCredential(client, parsed, 'outbox:approve', {
          outboxId,
        });
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }
        const data = await client.post(`/owner/outbox/${encodeURIComponent(outboxId)}/approve`, {
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'reject') {
        assertAllowedFlags(parsed, 'outbox reject');
        const outboxId = requireFlag(parsed, 'id');
        const data = await client.post(`/owner/outbox/${encodeURIComponent(outboxId)}/reject`, {});
        return emitSuccess(data);
      }

      if (action === 'resolve') {
        assertAllowedFlags(parsed, 'outbox resolve');
        const outboxId = requireFlag(parsed, 'id');
        const status = requireFlag(parsed, 'status');
        if (status !== 'delivered' && status !== 'failed') {
          throw new GatewayError('ERR_VALIDATION', "outbox resolve --status must be 'delivered' or 'failed'");
        }
        const stepUpRes = await resolveStepUpCredential(client, parsed, 'outbox:resolve', {
          outboxId,
          status,
        });
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
        const canonicalParams = { accountId, mimeType, fileName, sha256 };
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'media:stage',
          canonicalParams,
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
      const stepUpRes = await resolveStepUpCredential(client, parsed, 'backup:create', {
        filename,
      });
      if (stepUpRes.kind === 'oob_sent') {
        return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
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
