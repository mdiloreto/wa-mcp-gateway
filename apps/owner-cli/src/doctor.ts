import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { DEFAULT_OWNER_SOCKET_PATH, OwnerSocketClient } from './client.js';

export const WAL_UNSAFE_FSTYPES = [
  'virtiofs',
  '9p',
  'cifs',
  'smb3',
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

export interface DoctorReport {
  readonly status: 'ok' | 'fail';
  readonly ownerUid: number | null;
  readonly agentUser: string | null;
  readonly agentUid: number | null;
  readonly socketPath: string;
  readonly checks: readonly DoctorCheckResult[];
}

export interface BrokerHealthSnapshot {
  readonly status: 'ok';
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
}

export interface SocketStatInfo {
  readonly exists: boolean;
  readonly isSocket: boolean;
  readonly mode: number;
  readonly uid: number;
}

/**
 * Injectable host OS probes for `wa-owner doctor`, enabling deterministic security
 * fail-hard testing without requiring root privileges or extra OS users in CI.
 */
export interface DoctorProbes {
  readonly getOwnerUid: () => number | null;
  readonly resolveUserUid: (username: string) => number | null;
  readonly getUserGroups: (username: string) => readonly string[];
  readonly statSocket: (socketPath: string) => SocketStatInfo;
  readonly canAgentConnectOwnerSocket: (agentUser: string, socketPath: string) => boolean;
  readonly readPtraceScope: () => number | null;
  readonly canAgentAccessDockerOrSbx: (
    agentUser: string,
    groups: readonly string[],
  ) => { readonly hasDocker: boolean; readonly hasSbx: boolean };
  readonly queryBrokerHealth: (socketPath: string) => Promise<BrokerHealthSnapshot>;
}

export interface RunHostDoctorOptions {
  readonly socketPath?: string;
  readonly agentUser?: string;
  readonly configPath?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly probes?: Partial<DoctorProbes>;
}

interface OwnerConfigFile {
  readonly agentUser?: string;
  readonly socketPath?: string;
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
    };
  } catch {
    return {};
  }
}

function createDefaultDoctorProbes(): DoctorProbes {
  return {
    getOwnerUid: () => (typeof process.getuid === 'function' ? process.getuid() : null),

    resolveUserUid: (username: string) => {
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
    },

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
      // Static permission check first: if mode is 0600 and agentUid != socketUid,
      // non-root agentUser cannot connect. If world/group readable/writable, flag immediately.
      try {
        const st = statSync(socketPath);
        const mode = st.mode & 0o777;
        const agentUidOut = execFileSync('id', ['-u', agentUser], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        const agentUid = Number(agentUidOut);
        if (agentUid === 0 || agentUid === st.uid) {
          return true;
        }
        // Check world rw bits
        if ((mode & 0o006) !== 0) {
          return true;
        }
        // Check group rw bits if agentUser is in socket's group
        if ((mode & 0o060) !== 0) {
          const gidsOut = execFileSync('id', ['-G', agentUser], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
          }).trim();
          const gids = gidsOut.split(/\s+/).map(Number);
          if (gids.includes(st.gid)) {
            return true;
          }
        }
        return false;
      } catch {
        return false;
      }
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

    canAgentAccessDockerOrSbx: (agentUser: string, groups: readonly string[]) => {
      const lowerGroups = new Set(groups.map((g) => g.toLowerCase()));
      let hasDocker = lowerGroups.has('docker');
      let hasSbx = lowerGroups.has('sbx');

      // Also inspect `/var/run/docker.sock` permissions if present on host.
      if (!hasDocker && existsSync('/var/run/docker.sock')) {
        try {
          const st = statSync('/var/run/docker.sock');
          const mode = st.mode & 0o777;
          if ((mode & 0o006) !== 0) {
            hasDocker = true;
          } else {
            const agentUid = Number(
              execFileSync('id', ['-u', agentUser], {
                encoding: 'utf8',
                stdio: ['ignore', 'pipe', 'ignore'],
              }).trim(),
            );
            if (agentUid === 0 || agentUid === st.uid) {
              hasDocker = true;
            }
          }
        } catch {
          // Ignore stat failures.
        }
      }

      // Check sbx socket if present
      if (!hasSbx && existsSync('/run/sbx/sbx.sock')) {
        try {
          const st = statSync('/run/sbx/sbx.sock');
          if ((st.mode & 0o006) !== 0) {
            hasSbx = true;
          }
        } catch {
          // Ignore stat failures.
        }
      }

      return { hasDocker, hasSbx };
    },

    queryBrokerHealth: async (socketPath: string) => {
      const client = new OwnerSocketClient({ socketPath });
      return client.get<BrokerHealthSnapshot>('/owner/health');
    },
  };
}

/**
 * Executes all host and broker security invariant checks for `wa-owner doctor`.
 * Fails hard (`status: 'fail'`) on ANY violated invariant.
 */
export async function runHostDoctor(options: RunHostDoctorOptions = {}): Promise<DoctorReport> {
  const env = options.env ?? process.env;
  const configPath = options.configPath ?? env.WA_OWNER_CONFIG;
  const config = loadOwnerConfigFile(configPath);

  const socketPath =
    options.socketPath ?? env.WA_OWNER_SOCKET ?? config.socketPath ?? DEFAULT_OWNER_SOCKET_PATH;
  const agentUser = options.agentUser ?? env.WA_AGENT_USER ?? config.agentUser ?? null;

  const probes: DoctorProbes = {
    ...createDefaultDoctorProbes(),
    ...options.probes,
  };

  const checks: DoctorCheckResult[] = [];
  const ownerUid = probes.getOwnerUid();
  let agentUid: number | null = null;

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

  // 4. kernel.yama.ptrace_scope >= 1 (FAIL HARD if 0 or unreadable).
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

    const onlineSlots = health.slots.filter((s) => s.online).length;
    checks.push({
      id: 'broker_slots_health',
      status: 'pass',
      message: `Broker reachable (${onlineSlots}/${health.slots.length} transport slots online, stepUpEnrolled=${health.stepUpEnrolled})`,
      details: {
        stepUpEnrolled: health.stepUpEnrolled,
        totalSlots: health.slots.length,
        onlineSlots,
        slots: health.slots,
      },
    });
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
    ownerUid,
    agentUser,
    agentUid,
    socketPath,
    checks,
  };
}
