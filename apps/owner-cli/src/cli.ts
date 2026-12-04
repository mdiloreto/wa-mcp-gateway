import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  ALLOWED_MEDIA_MIME_TYPES,
  GatewayError,
  MAX_OWNER_MEDIA_BYTES,
  isGatewayError,
  normalizeE164Digits,
  normalizeJid,
} from '@wa-mcp-gateway/core-contracts';
import qrcodeTerminal from 'qrcode-terminal';
import { DEFAULT_OWNER_SOCKET_PATH, OwnerSocketClient } from './client.js';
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

const VALUE_FLAGS = new Set([
  'socket',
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
  'slot',
  'pn-jid',
  'lid-jid',
  'pairing-code',
  'max-events',
  'timeout-ms',
  'alias',
  'alias-id',
  'jid',
  'allowlisted',
  'profiles',
  'approval-default',
  'tokens',
  'aliases',
  'actions',
  'budget',
  'expires',
  'approval-mode',
  'scope',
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

function parseArgv(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();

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
      const list = flags.get(name) ?? [];
      list.push(val);
      flags.set(name, list);
      continue;
    }

    const name = arg.slice(2);
    const next = argv[i + 1];
    if (VALUE_FLAGS.has(name) && next !== undefined && !next.startsWith('--')) {
      const list = flags.get(name) ?? [];
      list.push(next);
      flags.set(name, list);
      i += 1;
    } else {
      booleans.add(name);
    }
  }

  return { positionals, flags, booleans };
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

function formatHumanDoctorReport(report: DoctorReport): string {
  const lines = [
    `wa-owner doctor: ${report.status.toUpperCase()}`,
    `socket: ${report.socketPath}`,
    `ownerUid: ${String(report.ownerUid)}, agentUser: ${String(report.agentUser)} (uid=${String(report.agentUid)})`,
  ];
  for (const check of report.checks) {
    lines.push(`  [${check.status.toUpperCase()}] ${check.id}: ${check.message}`);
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

  const parsed = parseArgv(argv);
  const jsonMode = parsed.booleans.has('json');

  const configPath = getFlag(parsed, 'config') ?? env.WA_OWNER_CONFIG;
  const config = loadOwnerConfigFile(configPath);
  const socketPath =
    getFlag(parsed, 'socket') ??
    env.WA_OWNER_SOCKET ??
    config.socketPath ??
    DEFAULT_OWNER_SOCKET_PATH;

  const client = new OwnerSocketClient({ socketPath });

  const emitSuccess = (data: unknown, humanText?: string): OwnerCliResult => {
    if (jsonMode) {
      stdout(`${JSON.stringify(data)}\n`);
    } else {
      stdout(humanText ?? `${JSON.stringify(data, null, 2)}\n`);
    }
    return { exitCode: 0, data };
  };

  try {
    const [group, action] = parsed.positionals;

    if (group === undefined || group === 'help' || parsed.booleans.has('help')) {
      const usage = [
        'Usage: wa-owner [--socket <path>] [--json] <command> [subcommand] [options]',
        '',
        'Commands:',
        '  init                                   Bootstrap initial step-up factor (TOTP or passphrase)',
        '  stepup challenge|enroll                Request challenge or enroll/rotate step-up factor',
        '  account add|list|link|unlink           Manage accounts and online transport slots',
        '  alias add|update|remove|list           Manage WhatsApp recipient/group aliases',
        '  policy set|get                         Configure account/alias policy profiles',
        '  mandate create|renew|revoke|list       Manage token-bound outbound mandates',
        '  token issue|list|revoke                Issue and revoke scoped agent capability tokens',
        '  outbox list|approve|reject|resolve     Inspect and manage outbox approvals & uncertain rows',
        '  media stage                            Stage owner media (<= 64 MiB)',
        '  audit list|export                      Inspect or export immutable audit log',
        '  backup --out <filename>                Run WAL-consistent VACUUM INTO backup',
        '  doctor                                 Verify host isolation and broker SQLite durability',
      ].join('\n');
      return emitSuccess({ usage }, `${usage}\n`);
    }

    // ------------------------------------------------------------------------
    // doctor (host-side security checks)
    // ------------------------------------------------------------------------
    if (group === 'doctor') {
      const agentUserFlag = getFlag(parsed, 'agent-user');
      const report = await runHostDoctor({
        socketPath,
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
    // account add | list | link | unlink
    // ------------------------------------------------------------------------
    if (group === 'account') {
      if (action === 'add') {
        const id = requireFlag(parsed, 'id');
        const displayName = getFlag(parsed, 'name');
        const slotId = getFlag(parsed, 'slot');
        const pnJid = getFlag(parsed, 'pn-jid');
        const lidJid = getFlag(parsed, 'lid-jid');
        const data = await client.post('/owner/accounts', {
          id,
          ...(displayName !== undefined ? { displayName } : {}),
          ...(slotId !== undefined ? { slotId } : {}),
          ...(pnJid !== undefined ? { pnJid } : {}),
          ...(lidJid !== undefined ? { lidJid } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'list') {
        const data = await client.get('/owner/accounts');
        return emitSuccess(data);
      }

      if (action === 'link') {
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
            if (
              !jsonMode &&
              typeof rawEv === 'object' &&
              rawEv !== null &&
              (rawEv as { type?: unknown }).type === 'qr' &&
              typeof (rawEv as { qr?: unknown }).qr === 'string'
            ) {
              stdout(`Scan QR code to link account '${accountId}':\n`);
              stdout(`${renderQr((rawEv as { qr: string }).qr)}\n`);
            }
          },
        );

        if (jsonMode) {
          stdout(`${JSON.stringify({ accountId, mode: 'qr', events })}\n`);
        }
        return { exitCode: 0, data: { accountId, mode: 'qr', events } };
      }

      if (action === 'unlink') {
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
    // alias add | update | remove | list
    // ------------------------------------------------------------------------
    if (group === 'alias') {
      if (action === 'add') {
        const accountId = requireFlag(parsed, 'account');
        const alias = requireFlag(parsed, 'alias');
        const jid = normalizeJid(requireFlag(parsed, 'jid'));
        const type = requireFlag(parsed, 'type');
        const displayName = getFlag(parsed, 'name') ?? alias;
        const allowlisted = parseOptionalBoolFlag(parsed, 'allowlisted') ?? false;
        const canonicalParams = { accountId, alias, jid, type, displayName, allowlisted };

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
        const aliasId = requireFlag(parsed, 'id');
        const alias = getFlag(parsed, 'alias');
        const jidRaw = getFlag(parsed, 'jid');
        const jid = jidRaw !== undefined ? normalizeJid(jidRaw) : undefined;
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
        const accountId = requireFlag(parsed, 'account');
        const tokenIds = getFlagList(parsed, 'tokens');
        const aliasIds = getFlagList(parsed, 'aliases');
        const actions = getFlagList(parsed, 'actions');
        const budgetTotal = parseIntFlag(parsed, 'budget');
        const expiresAt = requireFlag(parsed, 'expires');
        const approvalMode = getFlag(parsed, 'approval-mode') ?? 'required';

        if (budgetTotal === undefined) {
          throw new GatewayError('ERR_VALIDATION', 'Missing required flag --budget');
        }

        const canonicalParams = {
          accountId,
          tokenIds,
          aliasIds,
          actions,
          budgetTotal,
          expiresAt,
          approvalMode,
        };
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'mandate:create',
          canonicalParams,
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }

        const data = await client.post('/owner/mandates', {
          ...canonicalParams,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'renew') {
        const previousMandateId = requireFlag(parsed, 'id');
        const expiresAt = requireFlag(parsed, 'expires');
        const tokenIds = getFlagList(parsed, 'tokens');
        const aliasIds = getFlagList(parsed, 'aliases');
        const actions = getFlagList(parsed, 'actions');
        const budgetTotal = parseIntFlag(parsed, 'budget');
        const approvalMode = getFlag(parsed, 'approval-mode');
        const revokePrevious = parsed.booleans.has('revoke-previous') ? true : undefined;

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
        if (revokePrevious !== undefined) {
          canonicalParams.revokePrevious = revokePrevious;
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
        if (revokePrevious !== undefined) {
          body.revokePrevious = revokePrevious;
        }
        if (stepUpRes.stepUp !== undefined) {
          body.stepUp = stepUpRes.stepUp;
        }

        const data = await client.post(
          `/owner/mandates/${encodeURIComponent(previousMandateId)}/renew`,
          body,
        );
        return emitSuccess(data);
      }

      if (action === 'revoke') {
        const mandateId = requireFlag(parsed, 'id');
        const data = await client.post(
          `/owner/mandates/${encodeURIComponent(mandateId)}/revoke`,
          {},
        );
        return emitSuccess(data);
      }

      if (action === 'list') {
        const accountId = requireFlag(parsed, 'account');
        const activeOnly = parsed.booleans.has('active-only');
        const data = await client.get(
          `/owner/mandates?accountId=${encodeURIComponent(accountId)}&includeInactive=${activeOnly ? 'false' : 'true'}`,
        );
        return emitSuccess(data);
      }

      throw new GatewayError('ERR_VALIDATION', `Unknown mandate subcommand '${String(action)}'`);
    }

    // ------------------------------------------------------------------------
    // token issue | list | revoke
    // ------------------------------------------------------------------------
    if (group === 'token') {
      if (action === 'issue') {
        const name = getFlag(parsed, 'name') ?? 'agent-token';
        const accountIds = getFlagList(parsed, 'account');
        const scopes = getFlagList(parsed, 'scope');
        const expiresAt = getFlag(parsed, 'expires') ?? null;

        if (scopes.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Provide at least one scope via --scope');
        }

        const canonicalParams = { name, accountIds, scopes, expiresAt };
        const stepUpRes = await resolveStepUpCredential(
          client,
          parsed,
          'token:issue',
          canonicalParams,
        );
        if (stepUpRes.kind === 'oob_sent') {
          return emitSuccess({ status: 'challenge_sent', challenge: stepUpRes.challenge });
        }

        const data = await client.post('/owner/tokens', {
          ...canonicalParams,
          ...(stepUpRes.stepUp !== undefined ? { stepUp: stepUpRes.stepUp } : {}),
        });
        return emitSuccess(data);
      }

      if (action === 'list') {
        const data = await client.get('/owner/tokens');
        return emitSuccess(data);
      }

      if (action === 'revoke') {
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
        const outboxId = requireFlag(parsed, 'id');
        const data = await client.post(`/owner/outbox/${encodeURIComponent(outboxId)}/reject`, {});
        return emitSuccess(data);
      }

      if (action === 'resolve') {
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
