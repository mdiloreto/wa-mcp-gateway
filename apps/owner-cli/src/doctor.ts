import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_DOCTOR_PROFILE,
  DoctorProfileSchema,
  GatewayError,
  type DoctorProfile,
} from '@wa-mcp-gateway/core-contracts';
import {
  DEFAULT_OWNER_SOCKET_PATH,
  OwnerSocketClient,
  validateLoopbackBridgeUrl,
} from './client.js';

export const WAL_UNSAFE_FSTYPES = [
  'virtiofs',
  '9p',
  'cifs',
  'smb3',
  'smbfs',
  'osxfuse',
  'macfuse',
  'afpfs',
  'webdav',
  'fakeowner',
  'grpcfuse',
] as const;

export function isWalUnsafeFstype(fstype: string | null): boolean {
  if (fstype === null || fstype.trim().length === 0) {
    return false;
  }
  const normalized = fstype.trim().toLowerCase();
  if ((WAL_UNSAFE_FSTYPES as readonly string[]).includes(normalized)) {
    return true;
  }
  if (normalized.startsWith('fuse.') || normalized === 'fuse' || normalized.startsWith('nfs')) {
    return true;
  }
  return false;
}

export interface DoctorCheckResult {
  readonly id: string;
  readonly status: 'pass' | 'fail';
  readonly message: string;
  readonly details?: Record<string, unknown>;
}

export interface DoctorWarning {
  readonly code: string;
  readonly message: string;
}

export interface EgressIsolationProbeResult {
  readonly isolated: boolean;
  readonly message?: string;
  readonly details?: Record<string, unknown>;
}

export interface DoctorReport {
  readonly status: 'ok' | 'fail';
  readonly profile: DoctorProfile;
  readonly ownerUid: number | null;
  readonly agentUser: string | null;
  readonly agentUid: number | null;
  readonly socketPath: string;
  readonly bridgeUrl?: string | null;
  readonly checks: readonly DoctorCheckResult[];
  readonly warnings: readonly DoctorWarning[];
}

export interface BrokerHealthSnapshot {
  readonly status: string;
  readonly stepUpEnrolled: boolean;
  readonly sqlite: {
    readonly dbPath: string;
    readonly fstype: string | null;
    readonly mountPoint: string | null;
    readonly mountSafe: boolean;
    readonly journalMode: string;
    readonly synchronous: number;
    readonly foreignKeys: number;
  };
  readonly slots: readonly {
    readonly slotId: string;
    readonly host: string;
    readonly port: number;
    readonly online: boolean;
    readonly accountId: string | null;
  }[];
  readonly egress?: {
    readonly isolated: boolean;
    readonly detail?: string;
  };
}

export interface SocketStatInfo {
  readonly exists: boolean;
  readonly isSocket: boolean;
  readonly mode: number;
  readonly uid: number;
}

export interface PosixStatLike {
  readonly uid: number;
  readonly gid: number;
  readonly mode: number;
}

export interface PosixPathAccessDeps {
  readonly realpath: (targetPath: string) => string;
  readonly stat: (targetPath: string) => PosixStatLike;
}

const DEFAULT_POSIX_PATH_ACCESS_DEPS: PosixPathAccessDeps = {
  realpath: (targetPath: string) => realpathSync(targetPath),
  stat: (targetPath: string) => statSync(targetPath),
};

export function getAncestorDirectories(resolvedPath: string): string[] {
  const normalized = path.posix.normalize(resolvedPath);
  const dir = path.posix.dirname(normalized);
  const ancestors: string[] = ['/'];
  if (dir === '/' || dir === '.') {
    return ancestors;
  }
  const segments = dir.split('/').filter((s) => s.length > 0);
  let current = '';
  for (const segment of segments) {
    current = `${current}/${segment}`;
    ancestors.push(current);
  }
  return ancestors;
}

export function canUserTraverseDirectory(
  dirStat: PosixStatLike,
  userUid: number,
  userGids: readonly number[],
): boolean {
  if (userUid === 0) {
    return true;
  }
  const mode = dirStat.mode & 0o777;
  if (userUid === dirStat.uid) {
    return (mode & 0o100) !== 0;
  }
  if (userGids.includes(dirStat.gid)) {
    return (mode & 0o010) !== 0;
  }
  return (mode & 0o001) !== 0;
}

/**
 * Determines whether a POSIX user (`userUid` / `userGids`) can connect to a Unix
 * domain socket at `socketPath`.
 *
 * Connecting to a Unix domain socket requires:
 *   1. Execute/search traversal permission on every ancestor directory from `/`
 *      down to the resolved realpath of the socket; and
 *   2. Write permission (`0o020` for group, `0o002` for world) on the resolved
 *      socket inode (read-only `0o004`/`0o040` is NOT sufficient on POSIX).
 *
 * Always returns `true` if `userUid === 0` (root) or `userUid === socketStat.uid`.
 */
export function canUserConnectUnixSocket(
  socketPath: string,
  userUid: number,
  userGids: readonly number[],
  deps: PosixPathAccessDeps = DEFAULT_POSIX_PATH_ACCESS_DEPS,
): boolean {
  try {
    const resolvedPath = path.posix.normalize(deps.realpath(socketPath));
    const socketStat = deps.stat(resolvedPath);
    if (userUid === 0 || userUid === socketStat.uid) {
      return true;
    }
    for (const dir of getAncestorDirectories(resolvedPath)) {
      const dirStat = deps.stat(dir);
      if (!canUserTraverseDirectory(dirStat, userUid, userGids)) {
        return false;
      }
    }
    const mode = socketStat.mode & 0o777;
    if (userGids.includes(socketStat.gid)) {
      return (mode & 0o020) !== 0;
    }
    return (mode & 0o002) !== 0;
  } catch {
    return false;
  }
}

export function parseCsrutilSipStatus(output: string): boolean | null {
  const lines = output.split(/\r?\n/).map((line) => line.trim().toLowerCase());
  for (const line of lines) {
    if (/^system integrity protection status:\s*enabled\.?$/.test(line)) {
      return true;
    }
    if (/^system integrity protection status:\s*disabled\.?$/.test(line)) {
      return false;
    }
  }
  return null;
}

/**
 * Injectable host OS probes for `wa-owner doctor`, enabling deterministic security
 * fail-hard testing without requiring root privileges or extra OS users in CI.
 */
export interface DoctorProbes {
  readonly platform?: NodeJS.Platform;
  readonly getOwnerUid: () => number | null;
  readonly resolveUserUid: (username: string) => number | null;
  readonly getUserGroups: (username: string) => readonly string[];
  readonly statSocket: (socketPath: string) => SocketStatInfo;
  readonly canAgentConnectOwnerSocket: (agentUser: string, socketPath: string) => boolean;
  readonly readPtraceScope: () => number | null;
  readonly checkMacSipEnabled?: () => boolean | null;
  readonly canAgentAccessDockerOrSbx: (
    agentUser: string,
    groups: readonly string[],
  ) => { readonly hasDocker: boolean; readonly hasSbx: boolean };
  readonly queryBrokerHealth: (socketPath: string) => Promise<BrokerHealthSnapshot>;
  readonly checkEgressIsolation?: () =>
    | Promise<EgressIsolationProbeResult>
    | EgressIsolationProbeResult;
}

export interface RunHostDoctorOptions {
  readonly profile?: string;
  readonly platform?: NodeJS.Platform;
  readonly socketPath?: string;
  readonly bridgeUrl?: string;
  readonly bridgeSecret?: string;
  readonly agentUser?: string;
  readonly configPath?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly probes?: Partial<DoctorProbes>;
}

interface OwnerConfigFile {
  readonly agentUser?: string;
  readonly socketPath?: string;
  readonly bridgeUrl?: string;
  readonly bridgeSecretFile?: string;
}

export function loadOwnerConfigFile(configPath: string | undefined): OwnerConfigFile {
  if (configPath === undefined || configPath.trim().length === 0 || !existsSync(configPath)) {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(configPath, 'utf8'));
    if (typeof parsed !== 'object' || parsed === null) {
      return {};
    }
    const rec = parsed as Record<string, unknown>;
    return {
      ...(typeof rec.agentUser === 'string' && rec.agentUser.trim().length > 0
        ? { agentUser: rec.agentUser.trim() }
        : {}),
      ...(typeof rec.socketPath === 'string' && rec.socketPath.trim().length > 0
        ? { socketPath: rec.socketPath.trim() }
        : {}),
      ...(typeof rec.bridgeUrl === 'string' && rec.bridgeUrl.trim().length > 0
        ? { bridgeUrl: rec.bridgeUrl.trim() }
        : {}),
      ...(typeof rec.bridgeSecretFile === 'string' && rec.bridgeSecretFile.trim().length > 0
        ? { bridgeSecretFile: rec.bridgeSecretFile.trim() }
        : {}),
    };
  } catch {
    return {};
  }
}

function resolveUserUidSync(username: string): number | null {
  try {
    const out = execFileSync('id', ['-u', username], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const uid = Number(out);
    return Number.isInteger(uid) ? uid : null;
  } catch {
    return null;
  }
}

function resolveUserGidsSync(username: string): number[] {
  try {
    const out = execFileSync('id', ['-G', username], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (out.length === 0) {
      return [];
    }
    return out
      .split(/\s+/)
      .map(Number)
      .filter((gid) => Number.isInteger(gid));
  } catch {
    return [];
  }
}

function defaultCheckMacSipEnabled(): boolean | null {
  try {
    const out = execFileSync('csrutil', ['status'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return parseCsrutilSipStatus(out);
  } catch {
    return null;
  }
}

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const INTERNAL_SERVICE_HOST_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function isInternalOrLoopbackHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase();
  if (host.length === 0 || host === '0.0.0.0' || host === '::' || host === '[::]') {
    return false;
  }
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]') {
    return true;
  }
  const v4 = IPV4_REGEX.exec(host);
  if (v4 !== null) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    const c = Number(v4[3]);
    const d = Number(v4[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) {
      return false;
    }
    if (a === 127 || a === 10) {
      return true;
    }
    if (a === 192 && b === 168) {
      return true;
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return true;
    }
    return false;
  }
  return INTERNAL_SERVICE_HOST_REGEX.test(host);
}

const DESKTOP_TRADEOFF_WARNINGS: readonly DoctorWarning[] = Object.freeze([
  {
    code: 'shared_desktop_os_user',
    message:
      'Desktop profile runs under a shared desktop OS user: other same-user processes on this workstation may be able to read local capability tokens or Owner HTTP Bridge session secrets. Use --profile hardened on a dedicated Linux host for OS-user isolation.',
  },
  {
    code: 'ptrace_scope_unverified_on_desktop',
    message:
      'Desktop profile does not enforce Linux kernel.yama.ptrace_scope >= 1 host isolation; cross-process memory inspection between same-user desktop processes is not guaranteed.',
  },
]);

function evaluateBrokerSlotsHealth(health: BrokerHealthSnapshot): DoctorCheckResult {
  const totalSlots = health.slots.length;
  const offlineSlots = health.slots.filter((s) => !s.online);
  const onlineSlots = totalSlots - offlineSlots.length;
  const boundOfflineSlots = offlineSlots.filter((s) => typeof s.accountId === 'string');
  const unboundOfflineSlots = offlineSlots.filter((s) => typeof s.accountId !== 'string');

  if (boundOfflineSlots.length > 0) {
    return {
      id: 'broker_slots_health',
      status: 'fail',
      message: `Transport slot health check failed (${onlineSlots}/${totalSlots} transport slots online; bound slot(s) offline: ${boundOfflineSlots.map((s) => `${s.slotId} (${String(s.accountId)})`).join(', ')})`,
      details: {
        stepUpEnrolled: health.stepUpEnrolled,
        totalSlots,
        onlineSlots,
        offlineSlotIds: offlineSlots.map((s) => s.slotId),
        boundOfflineSlotIds: boundOfflineSlots.map((s) => s.slotId),
        unboundOfflineSlotIds: unboundOfflineSlots.map((s) => s.slotId),
        slots: health.slots,
      },
    };
  }

  if (totalSlots > 0 && onlineSlots === 0) {
    return {
      id: 'broker_slots_health',
      status: 'fail',
      message: `Transport slot health check failed (0/${totalSlots} transport slots online; offline: ${offlineSlots.map((s) => s.slotId).join(', ')})`,
      details: {
        stepUpEnrolled: health.stepUpEnrolled,
        totalSlots,
        onlineSlots,
        offlineSlotIds: offlineSlots.map((s) => s.slotId),
        boundOfflineSlotIds: [],
        unboundOfflineSlotIds: unboundOfflineSlots.map((s) => s.slotId),
        slots: health.slots,
      },
    };
  }

  if (unboundOfflineSlots.length > 0) {
    const noun = unboundOfflineSlots.length === 1 ? 'slot' : 'slots';
    return {
      id: 'broker_slots_health',
      status: 'pass',
      message: `Broker reachable (${onlineSlots}/${totalSlots} transport slots online; ${unboundOfflineSlots.length} unbound optional ${noun} offline: ${unboundOfflineSlots.map((s) => s.slotId).join(', ')}, stepUpEnrolled=${health.stepUpEnrolled})`,
      details: {
        stepUpEnrolled: health.stepUpEnrolled,
        totalSlots,
        onlineSlots,
        unboundOfflineSlotIds: unboundOfflineSlots.map((s) => s.slotId),
        slots: health.slots,
      },
    };
  }

  return {
    id: 'broker_slots_health',
    status: 'pass',
    message: `Broker reachable (${onlineSlots}/${totalSlots} transport slots online, stepUpEnrolled=${health.stepUpEnrolled})`,
    details: {
      stepUpEnrolled: health.stepUpEnrolled,
      totalSlots,
      onlineSlots,
      slots: health.slots,
    },
  };
}

function createDefaultDoctorProbes(bridgeConfig?: {
  readonly bridgeUrl?: string;
  readonly bridgeSecret?: string;
}): DoctorProbes {
  return {
    getOwnerUid: () => (typeof process.getuid === 'function' ? process.getuid() : null),

    resolveUserUid: resolveUserUidSync,

    getUserGroups: (username: string) => {
      try {
        const out = execFileSync('id', ['-Gn', username], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        return out.length === 0 ? [] : out.split(/\s+/);
      } catch {
        return [];
      }
    },

    statSocket: (socketPath: string) => {
      try {
        const st = statSync(socketPath);
        return {
          exists: true,
          isSocket: st.isSocket(),
          mode: st.mode & 0o777,
          uid: st.uid,
        };
      } catch {
        return { exists: false, isSocket: false, mode: 0, uid: -1 };
      }
    },

    canAgentConnectOwnerSocket: (agentUser: string, socketPath: string) => {
      const agentUid = resolveUserUidSync(agentUser);
      if (agentUid === null) {
        return false;
      }
      const agentGids = resolveUserGidsSync(agentUser);
      return canUserConnectUnixSocket(socketPath, agentUid, agentGids);
    },

    readPtraceScope: () => {
      try {
        const raw = readFileSync('/proc/sys/kernel/yama/ptrace_scope', 'utf8').trim();
        const val = Number(raw);
        return Number.isInteger(val) ? val : null;
      } catch {
        return null;
      }
    },

    checkMacSipEnabled: defaultCheckMacSipEnabled,

    canAgentAccessDockerOrSbx: (agentUser: string, groups: readonly string[]) => {
      const lowerGroups = new Set(groups.map((g) => g.toLowerCase()));
      let hasDocker = lowerGroups.has('docker');
      let hasSbx = lowerGroups.has('sbx');

      const needsDockerSocketCheck = !hasDocker && existsSync('/var/run/docker.sock');
      const needsSbxSocketCheck = !hasSbx && existsSync('/run/sbx/sbx.sock');

      if (needsDockerSocketCheck || needsSbxSocketCheck) {
        const agentUid = resolveUserUidSync(agentUser);
        if (agentUid !== null) {
          const agentGids = resolveUserGidsSync(agentUser);
          if (needsDockerSocketCheck) {
            hasDocker = canUserConnectUnixSocket('/var/run/docker.sock', agentUid, agentGids);
          }
          if (needsSbxSocketCheck) {
            hasSbx = canUserConnectUnixSocket('/run/sbx/sbx.sock', agentUid, agentGids);
          }
        }
      }

      return { hasDocker, hasSbx };
    },

    queryBrokerHealth: async (socketPath: string) => {
      const client =
        bridgeConfig?.bridgeUrl !== undefined
          ? new OwnerSocketClient({
              bridgeUrl: bridgeConfig.bridgeUrl,
              ...(bridgeConfig.bridgeSecret !== undefined
                ? { bridgeSecret: bridgeConfig.bridgeSecret }
                : {}),
            })
          : new OwnerSocketClient({ socketPath });
      return client.get<BrokerHealthSnapshot>('/owner/health');
    },
  };
}

/**
 * Executes host and broker security invariant checks for `wa-owner doctor`.
 * - `hardened` (default): enforces all fail-hard Linux/macOS host OS-user, socket, ptrace/SIP,
 *   docker/sbx, broker, and SQLite durability checks.
 * - `desktop`: keeps core gateway invariants fail-hard (broker health, SQLite WAL/synchronous=FULL/
 *   mountSafe, slot health, egress isolation) while emitting explicit tradeoff warnings for shared
 *   desktop OS user and `ptrace_scope` limitations.
 */
export async function runHostDoctor(options: RunHostDoctorOptions = {}): Promise<DoctorReport> {
  const rawProfile = options.profile ?? DEFAULT_DOCTOR_PROFILE;
  const parsedProfile = DoctorProfileSchema.safeParse(rawProfile);
  if (!parsedProfile.success) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Invalid doctor profile '${rawProfile}': expected 'hardened' or 'desktop'`,
      { field: 'profile' },
    );
  }
  const profile: DoctorProfile = parsedProfile.data;

  const env = options.env ?? process.env;
  const configPath = options.configPath ?? env.WA_OWNER_CONFIG;
  const config = loadOwnerConfigFile(configPath);

  const socketPath =
    options.socketPath ?? env.WA_OWNER_SOCKET ?? config.socketPath ?? DEFAULT_OWNER_SOCKET_PATH;
  const rawBridgeUrl = options.bridgeUrl ?? env.WA_OWNER_BRIDGE_URL ?? config.bridgeUrl;
  const bridgeUrl =
    rawBridgeUrl !== undefined && rawBridgeUrl.trim().length > 0
      ? validateLoopbackBridgeUrl(rawBridgeUrl).baseUrl
      : undefined;
  const agentUser = options.agentUser ?? env.WA_AGENT_USER ?? config.agentUser ?? null;

  const probes: DoctorProbes = {
    ...createDefaultDoctorProbes({
      ...(bridgeUrl !== undefined ? { bridgeUrl } : {}),
      ...(options.bridgeSecret !== undefined ? { bridgeSecret: options.bridgeSecret } : {}),
    }),
    ...options.probes,
  };

  const checks: DoctorCheckResult[] = [];
  const warnings: DoctorWarning[] = [];
  const ownerUid = probes.getOwnerUid();
  let agentUid: number | null = null;

  if (profile === 'desktop') {
    warnings.push(...DESKTOP_TRADEOFF_WARNINGS);
    if (agentUser !== null && agentUser.trim().length > 0) {
      agentUid = probes.resolveUserUid(agentUser);
    }

    const healthTarget = bridgeUrl ?? socketPath;
    let health: BrokerHealthSnapshot | null = null;
    try {
      health = await probes.queryBrokerHealth(healthTarget);
    } catch (err) {
      checks.push({
        id: 'broker_sqlite_durability',
        status: 'fail',
        message: `Failed to query broker health over '${healthTarget}': ${err instanceof Error ? err.message : 'unknown error'}`,
        details: { target: healthTarget },
      });
      checks.push({
        id: 'broker_slots_health',
        status: 'fail',
        message: `Broker unreachable over '${healthTarget}'; unable to verify transport slot health`,
        details: { target: healthTarget },
      });
      checks.push({
        id: 'egress_isolation',
        status: 'fail',
        message: `Broker unreachable over '${healthTarget}'; unable to verify egress isolation`,
        details: { target: healthTarget },
      });
    }

    if (health !== null) {
      const brokerHealthy = health.status === 'ok';
      const unsafeFs = !health.sqlite.mountSafe || isWalUnsafeFstype(health.sqlite.fstype);
      const isMemory = health.sqlite.dbPath === ':memory:';
      const validWal = isMemory || health.sqlite.journalMode.toLowerCase() === 'wal';
      const validSync = health.sqlite.synchronous === 2;
      const validFk = health.sqlite.foreignKeys === 1;

      if (!brokerHealthy || unsafeFs || !validWal || !validSync || !validFk) {
        checks.push({
          id: 'broker_sqlite_durability',
          status: 'fail',
          message: `Broker SQLite durability invariant failed (status=${health.status}, fstype=${String(health.sqlite.fstype)}, mountSafe=${String(health.sqlite.mountSafe)}, journal_mode=${health.sqlite.journalMode}, synchronous=${health.sqlite.synchronous}, foreign_keys=${health.sqlite.foreignKeys})`,
          details: { status: health.status, ...health.sqlite },
        });
      } else {
        checks.push({
          id: 'broker_sqlite_durability',
          status: 'pass',
          message: `Broker SQLite verified (fstype=${String(health.sqlite.fstype)}, journal_mode=${health.sqlite.journalMode}, synchronous=FULL, foreign_keys=ON)`,
          details: health.sqlite,
        });
      }

      checks.push(evaluateBrokerSlotsHealth(health));

      // Egress isolation check (fail-hard on broken egress isolation)
      if (probes.checkEgressIsolation !== undefined) {
        const egressResult = await probes.checkEgressIsolation();
        checks.push({
          id: 'egress_isolation',
          status: egressResult.isolated ? 'pass' : 'fail',
          message:
            egressResult.message ??
            (egressResult.isolated
              ? 'Container egress isolation verified (egress-proxy enforced)'
              : 'Egress isolation check failed'),
          ...(egressResult.details !== undefined ? { details: egressResult.details } : {}),
        });
      } else if (health.egress !== undefined) {
        checks.push({
          id: 'egress_isolation',
          status: health.egress.isolated ? 'pass' : 'fail',
          message:
            health.egress.detail ??
            (health.egress.isolated
              ? 'Broker reported healthy egress-proxy isolation'
              : 'Broker reported broken egress isolation'),
          details: { ...health.egress },
        });
      } else if (
        env.WA_EGRESS_ISOLATION_VERIFIED === 'false' ||
        env.BROKER_EGRESS_DIRECT_ALLOWED === 'true'
      ) {
        checks.push({
          id: 'egress_isolation',
          status: 'fail',
          message: 'Egress isolation disabled or unverified by environment configuration',
        });
      } else {
        const exposedSlots = health.slots.filter((s) => !isInternalOrLoopbackHost(s.host));
        if (exposedSlots.length > 0) {
          checks.push({
            id: 'egress_isolation',
            status: 'fail',
            message: `Transport slot(s) bound to non-internal host(s): ${exposedSlots.map((s) => `${s.slotId}=${s.host}`).join(', ')}`,
            details: { exposedSlots: exposedSlots.map((s) => ({ slotId: s.slotId, host: s.host })) },
          });
        } else {
          checks.push({
            id: 'egress_isolation',
            status: 'pass',
            message:
              'Desktop egress isolation invariants verified (internal/loopback endpoints only; no direct public slot binding)',
            details: {
              bridgeUrl: bridgeUrl ?? null,
              slotHosts: health.slots.map((s) => s.host),
            },
          });
        }
      }
    }

    const allPassed = checks.every((c) => c.status === 'pass');
    return {
      status: allPassed ? 'ok' : 'fail',
      profile,
      ownerUid,
      agentUser,
      agentUid,
      socketPath,
      ...(bridgeUrl !== undefined ? { bridgeUrl } : {}),
      checks,
      warnings,
    };
  }

  // 1. Dedicated agent OS user separation (agent UID MUST NOT equal owner UID).
  if (agentUser === null || agentUser.trim().length === 0) {
    checks.push({
      id: 'agent_user_separation',
      status: 'fail',
      message: 'agentUser is not configured (pass --agent-user, set WA_AGENT_USER, or set agentUser in config)',
    });
  } else {
    agentUid = probes.resolveUserUid(agentUser);
    if (agentUid === null) {
      checks.push({
        id: 'agent_user_separation',
        status: 'fail',
        message: `Configured agentUser '${agentUser}' does not exist on host`,
        details: { agentUser },
      });
    } else if (ownerUid === null || agentUid === ownerUid) {
      checks.push({
        id: 'agent_user_separation',
        status: 'fail',
        message: `Security violation: agentUser '${agentUser}' shares UID ${agentUid} with owner UID ${String(ownerUid)}`,
        details: { agentUser, agentUid, ownerUid },
      });
    } else {
      checks.push({
        id: 'agent_user_separation',
        status: 'pass',
        message: `Dedicated agentUser '${agentUser}' (UID ${agentUid}) is isolated from owner UID ${ownerUid}`,
        details: { agentUser, agentUid, ownerUid },
      });
    }
  }

  // 2. Owner Unix socket mode 0600 and ownership.
  const sockStat = probes.statSocket(socketPath);
  if (!sockStat.exists || !sockStat.isSocket) {
    checks.push({
      id: 'owner_socket_permissions',
      status: 'fail',
      message: `Owner Unix socket '${socketPath}' does not exist or is not a socket`,
      details: { socketPath },
    });
  } else if (sockStat.mode !== 0o600 || (ownerUid !== null && sockStat.uid !== ownerUid)) {
    checks.push({
      id: 'owner_socket_permissions',
      status: 'fail',
      message: `Owner Unix socket '${socketPath}' must have mode 0600 owned by UID ${String(ownerUid)} (found mode 0${sockStat.mode.toString(8)}, uid ${sockStat.uid})`,
      details: { socketPath, mode: `0${sockStat.mode.toString(8)}`, uid: sockStat.uid, ownerUid },
    });
  } else {
    checks.push({
      id: 'owner_socket_permissions',
      status: 'pass',
      message: `Owner Unix socket '${socketPath}' has mode 0600 owned by UID ${sockStat.uid}`,
      details: { socketPath, mode: '0600', uid: sockStat.uid },
    });
  }

  // 3. Agent OS user CANNOT connect to /run/wa-gateway/owner.sock.
  if (agentUser !== null && agentUser.trim().length > 0) {
    const canConnect = probes.canAgentConnectOwnerSocket(agentUser, socketPath);
    if (canConnect) {
      checks.push({
        id: 'agent_owner_socket_denied',
        status: 'fail',
        message: `Security violation: agentUser '${agentUser}' can connect to owner socket '${socketPath}'`,
        details: { agentUser, socketPath },
      });
    } else {
      checks.push({
        id: 'agent_owner_socket_denied',
        status: 'pass',
        message: `agentUser '${agentUser}' is denied access to owner socket '${socketPath}'`,
        details: { agentUser, socketPath },
      });
    }
  } else {
    checks.push({
      id: 'agent_owner_socket_denied',
      status: 'fail',
      message: 'Cannot verify owner socket isolation without configured agentUser',
    });
  }

  // 4. Cross-process ptrace restriction:
  //    - Linux: kernel.yama.ptrace_scope >= 1 (FAIL HARD if 0 or unreadable).
  //    - macOS: System Integrity Protection (SIP) enabled via csrutil (FAIL HARD if disabled or unverifiable).
  const explicitPlatform = options.platform ?? options.probes?.platform;
  const effectivePlatform: NodeJS.Platform =
    explicitPlatform ??
    (options.probes?.checkMacSipEnabled !== undefined
      ? 'darwin'
      : options.probes?.readPtraceScope !== undefined
        ? 'linux'
        : process.platform);

  if (effectivePlatform === 'darwin') {
    const checkSip = probes.checkMacSipEnabled ?? defaultCheckMacSipEnabled;
    const sipEnabled = checkSip();
    if (sipEnabled === true) {
      checks.push({
        id: 'yama_ptrace_scope',
        status: 'pass',
        message:
          'macOS System Integrity Protection (SIP) is enabled (cross-user ptrace/task_for_pid restricted)',
        details: { platform: 'darwin', sipEnabled: true },
      });
    } else {
      checks.push({
        id: 'yama_ptrace_scope',
        status: 'fail',
        message:
          sipEnabled === false
            ? 'Security violation: macOS System Integrity Protection (SIP) is disabled (cross-user ptrace/task_for_pid unrestricted)'
            : 'Security violation: unable to verify macOS System Integrity Protection (SIP) status via csrutil',
        details: { platform: 'darwin', sipEnabled },
      });
    }
  } else {
    const ptraceScope = probes.readPtraceScope();
    if (ptraceScope === null || ptraceScope === 0 || ptraceScope < 1) {
      checks.push({
        id: 'yama_ptrace_scope',
        status: 'fail',
        message: `Security violation: kernel.yama.ptrace_scope must be >= 1 (found ${String(ptraceScope)})`,
        details: { ptraceScope },
      });
    } else {
      checks.push({
        id: 'yama_ptrace_scope',
        status: 'pass',
        message: `kernel.yama.ptrace_scope is ${ptraceScope} (>= 1)`,
        details: { ptraceScope },
      });
    }
  }

  // 5. Agent user has NO docker or sbx group/access.
  if (agentUser !== null && agentUser.trim().length > 0) {
    const groups = probes.getUserGroups(agentUser);
    const access = probes.canAgentAccessDockerOrSbx(agentUser, groups);
    if (access.hasDocker || access.hasSbx) {
      checks.push({
        id: 'agent_no_docker_or_sbx',
        status: 'fail',
        message: `Security violation: agentUser '${agentUser}' has privileged sandbox access (docker=${access.hasDocker}, sbx=${access.hasSbx})`,
        details: { agentUser, groups: [...groups], ...access },
      });
    } else {
      checks.push({
        id: 'agent_no_docker_or_sbx',
        status: 'pass',
        message: `agentUser '${agentUser}' has neither docker nor sbx access`,
        details: { agentUser },
      });
    }
  } else {
    checks.push({
      id: 'agent_no_docker_or_sbx',
      status: 'fail',
      message: 'Cannot verify docker/sbx denial without configured agentUser',
    });
  }

  // 6. Broker health, SQLite fstype/WAL/synchronous=FULL pragmas, and slot health.
  try {
    const health = await probes.queryBrokerHealth(socketPath);
    const unsafeFs = !health.sqlite.mountSafe || isWalUnsafeFstype(health.sqlite.fstype);
    const isMemory = health.sqlite.dbPath === ':memory:';
    const validWal = isMemory || health.sqlite.journalMode.toLowerCase() === 'wal';
    const validSync = health.sqlite.synchronous === 2;
    const validFk = health.sqlite.foreignKeys === 1;

    if (unsafeFs || !validWal || !validSync || !validFk) {
      checks.push({
        id: 'broker_sqlite_durability',
        status: 'fail',
        message: `Broker SQLite durability invariant failed (fstype=${String(health.sqlite.fstype)}, journal_mode=${health.sqlite.journalMode}, synchronous=${health.sqlite.synchronous}, foreign_keys=${health.sqlite.foreignKeys})`,
        details: health.sqlite,
      });
    } else {
      checks.push({
        id: 'broker_sqlite_durability',
        status: 'pass',
        message: `Broker SQLite verified (fstype=${String(health.sqlite.fstype)}, journal_mode=${health.sqlite.journalMode}, synchronous=FULL, foreign_keys=ON)`,
        details: health.sqlite,
      });
    }

    checks.push(evaluateBrokerSlotsHealth(health));
  } catch (err) {
    checks.push({
      id: 'broker_sqlite_durability',
      status: 'fail',
      message: `Failed to query broker health over '${socketPath}': ${err instanceof Error ? err.message : 'unknown error'}`,
      details: { socketPath },
    });
  }

  const allPassed = checks.every((c) => c.status === 'pass');
  return {
    status: allPassed ? 'ok' : 'fail',
    profile,
    ownerUid,
    agentUser,
    agentUid,
    socketPath,
    ...(bridgeUrl !== undefined ? { bridgeUrl } : {}),
    checks,
    warnings,
  };
}
