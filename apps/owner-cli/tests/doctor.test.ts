import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { BrokerDaemon } from '@wa-mcp-gateway/broker';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  OwnerSocketClient,
  canUserConnectUnixSocket,
  parseCsrutilSipStatus,
  runHostDoctor,
  runOwnerCli,
  type BrokerHealthSnapshot,
  type DoctorProbes,
  type DoctorReport,
  type PosixPathAccessDeps,
  type PosixStatLike,
} from '../src/index.js';

function createHealthyProbes(overrides?: Partial<DoctorProbes>): DoctorProbes {
  const healthyBroker: BrokerHealthSnapshot = {
    status: 'ok',
    stepUpEnrolled: true,
    sqlite: {
      dbPath: '/var/lib/wa-gateway/broker.db',
      fstype: 'ext4',
      mountPoint: '/var/lib/wa-gateway',
      mountSafe: true,
      journalMode: 'wal',
      synchronous: 2,
      foreignKeys: 1,
    },
    slots: [
      { slotId: 'slot-1', host: '127.0.0.1', port: 9101, online: true, accountId: 'acct-1' },
    ],
  };

  return {
    getOwnerUid: () => 1000,
    resolveUserUid: (username) => (username === 'wa-agent' ? 1001 : null),
    getUserGroups: () => ['wa-agent'],
    statSocket: () => ({ exists: true, isSocket: true, mode: 0o600, uid: 1000 }),
    canAgentConnectOwnerSocket: () => false,
    readPtraceScope: () => 1,
    canAgentAccessDockerOrSbx: () => ({ hasDocker: false, hasSbx: false }),
    queryBrokerHealth: () => Promise.resolve(healthyBroker),
    ...overrides,
  };
}

async function runDoctorCli(
  probes: Partial<DoctorProbes>,
  extraArgs: readonly string[] = [],
): Promise<{ readonly exitCode: number; readonly report: DoctorReport }> {
  const out: string[] = [];
  const res = await runOwnerCli(
    ['doctor', '--agent-user', 'wa-agent', '--socket', '/run/wa-gateway/owner.sock', '--json', ...extraArgs],
    {
      stdout: (t) => out.push(t),
      stderr: () => undefined,
      env: {},
      doctorProbes: probes,
    },
  );
  const report = JSON.parse(out.join('')) as DoctorReport;
  return { exitCode: res.exitCode, report };
}

describe('wa-owner doctor host isolation & durability fail-hard invariants', () => {
  const cleanups: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn !== undefined) {
        await fn();
      }
    }
  });

  it('passes with exit code 0 when all host isolation and SQLite durability checks are healthy', async () => {
    const { exitCode, report } = await runDoctorCli(createHealthyProbes());
    expect(exitCode).toBe(0);
    expect(report.status).toBe('ok');
    expect(report.checks.every((c) => c.status === 'pass')).toBe(true);
  });

  it('fails non-zero when agentUser UID equals owner UID', async () => {
    const { exitCode, report } = await runDoctorCli(
      createHealthyProbes({
        getOwnerUid: () => 1000,
        resolveUserUid: () => 1000,
      }),
    );
    expect(exitCode).toBe(1);
    expect(report.status).toBe('fail');
    const check = report.checks.find((c) => c.id === 'agent_user_separation');
    expect(check?.status).toBe('fail');
  });

  it('fails non-zero when agentUser can connect to owner socket or socket mode is not 0600', async () => {
    const canConn = await runDoctorCli(
      createHealthyProbes({
        canAgentConnectOwnerSocket: () => true,
      }),
    );
    expect(canConn.exitCode).toBe(1);
    expect(canConn.report.checks.find((c) => c.id === 'agent_owner_socket_denied')?.status).toBe(
      'fail',
    );

    const badMode = await runDoctorCli(
      createHealthyProbes({
        statSocket: () => ({ exists: true, isSocket: true, mode: 0o660, uid: 1000 }),
      }),
    );
    expect(badMode.exitCode).toBe(1);
    expect(badMode.report.checks.find((c) => c.id === 'owner_socket_permissions')?.status).toBe(
      'fail',
    );
  });

  it('fails non-zero when kernel.yama.ptrace_scope is 0 or unreadable', async () => {
    const zero = await runDoctorCli(createHealthyProbes({ readPtraceScope: () => 0 }));
    expect(zero.exitCode).toBe(1);
    expect(zero.report.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe('fail');

    const missing = await runDoctorCli(createHealthyProbes({ readPtraceScope: () => null }));
    expect(missing.exitCode).toBe(1);
    expect(missing.report.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe('fail');
  });

  it('fails non-zero when agentUser has docker or sbx access', async () => {
    const dockerAccess = await runDoctorCli(
      createHealthyProbes({
        getUserGroups: () => ['wa-agent', 'docker'],
        canAgentAccessDockerOrSbx: () => ({ hasDocker: true, hasSbx: false }),
      }),
    );
    expect(dockerAccess.exitCode).toBe(1);
    expect(dockerAccess.report.checks.find((c) => c.id === 'agent_no_docker_or_sbx')?.status).toBe(
      'fail',
    );

    const sbxAccess = await runDoctorCli(
      createHealthyProbes({
        getUserGroups: () => ['wa-agent', 'sbx'],
        canAgentAccessDockerOrSbx: () => ({ hasDocker: false, hasSbx: true }),
      }),
    );
    expect(sbxAccess.exitCode).toBe(1);
    expect(sbxAccess.report.checks.find((c) => c.id === 'agent_no_docker_or_sbx')?.status).toBe(
      'fail',
    );
  });

  it('fails non-zero when broker reports unsafe SQLite fstype or bad WAL/synchronous/foreign_keys pragmas', async () => {
    const baseHealth: BrokerHealthSnapshot = {
      status: 'ok',
      stepUpEnrolled: true,
      sqlite: {
        dbPath: '/var/lib/wa-gateway/broker.db',
        fstype: 'ext4',
        mountPoint: '/var/lib/wa-gateway',
        mountSafe: true,
        journalMode: 'wal',
        synchronous: 2,
        foreignKeys: 1,
      },
      slots: [],
    };

    const badCases: readonly BrokerHealthSnapshot['sqlite'][] = [
      { ...baseHealth.sqlite, fstype: 'virtiofs' },
      { ...baseHealth.sqlite, fstype: 'nfs4' },
      { ...baseHealth.sqlite, fstype: 'fuse.sshfs' },
      { ...baseHealth.sqlite, fstype: 'smbfs' },
      { ...baseHealth.sqlite, fstype: 'osxfuse' },
      { ...baseHealth.sqlite, fstype: 'macfuse' },
      { ...baseHealth.sqlite, fstype: 'afpfs' },
      { ...baseHealth.sqlite, fstype: 'webdav' },
      { ...baseHealth.sqlite, mountSafe: false },
      { ...baseHealth.sqlite, journalMode: 'delete' },
      { ...baseHealth.sqlite, synchronous: 1 },
      { ...baseHealth.sqlite, foreignKeys: 0 },
    ];

    for (const sqlite of badCases) {
      const res = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () => Promise.resolve({ ...baseHealth, sqlite }),
        }),
      );
      expect(res.exitCode).toBe(1);
      expect(res.report.checks.find((c) => c.id === 'broker_sqlite_durability')?.status).toBe(
        'fail',
      );
    }
  });

  it('queries real BrokerDaemon /owner/health over Unix socket cleanly', async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-doc-'));
    const socketPath = path.join(rootDir, 'owner.sock');
    const broker = new BrokerDaemon({
      dbPath: path.join(rootDir, 'broker.db'),
      blobsDir: path.join(rootDir, 'blobs'),
      backupsDir: path.join(rootDir, 'backups'),
      ownerSocketPath: socketPath,
      agentHttpPort: 0,
      slots: [],
      mountGuard: { allowUnsafeMount: true },
      dispatchPollIntervalMs: 0,
      gcIntervalMs: 0,
      runStartupRecovery: false,
      logLevel: 'silent',
    });
    await broker.start();

    cleanups.push(async () => {
      await broker.stop();
      rmSync(rootDir, { recursive: true, force: true });
    });

    const ownerUid = typeof process.getuid === 'function' ? process.getuid() : 1000;
    const report = await runHostDoctor({
      socketPath,
      agentUser: 'wa-agent',
      probes: {
        getOwnerUid: () => ownerUid,
        resolveUserUid: () => ownerUid + 1,
        getUserGroups: () => ['wa-agent'],
        canAgentConnectOwnerSocket: () => false,
        readPtraceScope: () => 1,
        canAgentAccessDockerOrSbx: () => ({ hasDocker: false, hasSbx: false }),
      },
    });

    // Real owner.sock (mode 0600, owned by current UID) + real broker SQLite WAL/FULL/FK=1
    expect(report.checks.find((c) => c.id === 'owner_socket_permissions')?.status).toBe('pass');
    expect(report.checks.find((c) => c.id === 'broker_sqlite_durability')?.status).toBe('pass');
    expect(report.status).toBe('ok');
  });

  it('accurately evaluates POSIX Unix socket write bits and ancestor directory traversal (no 0755 false positive)', () => {
    const makeFakeFs = (
      entries: Readonly<Record<string, PosixStatLike>>,
      symlinks: Readonly<Record<string, string>> = {},
    ): PosixPathAccessDeps => ({
      realpath: (p: string) => symlinks[p] ?? p,
      stat: (p: string) => {
        const entry = entries[p];
        if (entry === undefined) {
          throw new Error(`ENOENT: ${p}`);
        }
        return entry;
      },
    });

    // 1. OrbStack-style srwxr-xr-x (0755) docker.sock in traversable dirs: NOT writable by non-root agent.
    const orbstack0755 = makeFakeFs({
      '/': { uid: 0, gid: 0, mode: 0o755 },
      '/var': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run/docker.sock': { uid: 501, gid: 20, mode: 0o755 },
    });
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 502, [502], orbstack0755)).toBe(false);
    // Even if agent shares group 20 (staff), 0755 lacks group write bit (0o020).
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 502, [502, 20], orbstack0755)).toBe(
      false,
    );
    // Root (uid 0) and socket owner (uid 501) always have access.
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 0, [0], orbstack0755)).toBe(true);
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 501, [20], orbstack0755)).toBe(true);

    // 2. World-writable 0777/0666 socket behind a 0700 owner directory (symlinked target): unreachable by non-root agent.
    const behind0700 = makeFakeFs(
      {
        '/': { uid: 0, gid: 0, mode: 0o755 },
        '/Users': { uid: 0, gid: 0, mode: 0o755 },
        '/Users/alice': { uid: 501, gid: 20, mode: 0o755 },
        '/Users/alice/.orbstack': { uid: 501, gid: 20, mode: 0o700 },
        '/Users/alice/.orbstack/run': { uid: 501, gid: 20, mode: 0o755 },
        '/Users/alice/.orbstack/run/docker.sock': { uid: 501, gid: 20, mode: 0o777 },
      },
      {
        '/var/run/docker.sock': '/Users/alice/.orbstack/run/docker.sock',
      },
    );
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 502, [502, 20], behind0700)).toBe(
      false,
    );
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 0, [0], behind0700)).toBe(true);
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 501, [20], behind0700)).toBe(true);

    // 3. World-writable 0777 or 0666 socket in traversable dirs IS flagged!
    const worldWritable0777 = makeFakeFs({
      '/': { uid: 0, gid: 0, mode: 0o755 },
      '/var': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run/docker.sock': { uid: 0, gid: 0, mode: 0o777 },
    });
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 1001, [1001], worldWritable0777)).toBe(
      true,
    );

    const worldWritable0666 = makeFakeFs({
      '/': { uid: 0, gid: 0, mode: 0o755 },
      '/var': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run/docker.sock': { uid: 0, gid: 0, mode: 0o666 },
    });
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 1001, [1001], worldWritable0666)).toBe(
      true,
    );

    // 4. Group-writable 0660 socket in traversable dirs: flagged ONLY when agent is in socket's group.
    const groupWritable0660 = makeFakeFs({
      '/': { uid: 0, gid: 0, mode: 0o755 },
      '/var': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run': { uid: 0, gid: 0, mode: 0o755 },
      '/var/run/docker.sock': { uid: 0, gid: 999, mode: 0o660 },
    });
    expect(canUserConnectUnixSocket('/var/run/docker.sock', 1001, [1001], groupWritable0660)).toBe(
      false,
    );
    expect(
      canUserConnectUnixSocket('/var/run/docker.sock', 1001, [1001, 999], groupWritable0660),
    ).toBe(true);
  });

  it('uses macOS SIP check on darwin (pass when enabled, fail hard when disabled/unverifiable) and preserves strict Linux ptrace_scope check', async () => {
    expect(parseCsrutilSipStatus('System Integrity Protection status: enabled.\n')).toBe(true);
    expect(parseCsrutilSipStatus('System Integrity Protection status: disabled.\n')).toBe(false);
    expect(
      parseCsrutilSipStatus(
        'System Integrity Protection status: unknown (Custom Configuration).\n',
      ),
    ).toBeNull();
    expect(parseCsrutilSipStatus('')).toBeNull();

    // macOS with SIP enabled passes ptrace check (and apfs passes durability check).
    const darwinOk = await runDoctorCli(
      createHealthyProbes({
        platform: 'darwin',
        checkMacSipEnabled: () => true,
        queryBrokerHealth: () =>
          Promise.resolve({
            status: 'ok',
            stepUpEnrolled: true,
            sqlite: {
              dbPath: '/Users/owner/wa-gateway/broker.db',
              fstype: 'apfs',
              mountPoint: '/System/Volumes/Data',
              mountSafe: true,
              journalMode: 'wal',
              synchronous: 2,
              foreignKeys: 1,
            },
            slots: [],
          }),
      }),
    );
    expect(darwinOk.exitCode).toBe(0);
    expect(darwinOk.report.status).toBe('ok');
    const sipPass = darwinOk.report.checks.find((c) => c.id === 'yama_ptrace_scope');
    expect(sipPass?.status).toBe('pass');
    expect(sipPass?.message).toContain('SIP');

    // macOS with SIP disabled fails hard.
    const darwinDisabled = await runDoctorCli(
      createHealthyProbes({
        platform: 'darwin',
        checkMacSipEnabled: () => false,
      }),
    );
    expect(darwinDisabled.exitCode).toBe(1);
    expect(darwinDisabled.report.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe(
      'fail',
    );

    // macOS with unverifiable SIP (null) fails hard.
    const darwinUnknown = await runDoctorCli(
      createHealthyProbes({
        platform: 'darwin',
        checkMacSipEnabled: () => null,
      }),
    );
    expect(darwinUnknown.exitCode).toBe(1);
    expect(darwinUnknown.report.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe(
      'fail',
    );

    // Linux with ptrace_scope === 0 or null still fails hard even if checkMacSipEnabled were somehow present.
    const linuxZero = await runDoctorCli(
      createHealthyProbes({
        platform: 'linux',
        readPtraceScope: () => 0,
        checkMacSipEnabled: () => true,
      }),
    );
    expect(linuxZero.exitCode).toBe(1);
    expect(linuxZero.report.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe('fail');

    const linuxNull = await runDoctorCli(
      createHealthyProbes({
        platform: 'linux',
        readPtraceScope: () => null,
      }),
    );
    expect(linuxNull.exitCode).toBe(1);
    expect(linuxNull.report.checks.find((c) => c.id === 'yama_ptrace_scope')?.status).toBe('fail');
  });

  describe('profile-aware doctor (--profile hardened|desktop)', () => {
    it('defaults to hardened profile with empty warnings and rejects unknown --profile with ERR_VALIDATION', async () => {
      const def = await runDoctorCli(createHealthyProbes());
      expect(def.exitCode).toBe(0);
      expect(def.report.profile).toBe('hardened');
      expect(def.report.warnings).toEqual([]);

      const out: string[] = [];
      const badCli = await runOwnerCli(['doctor', '--profile', 'insecure', '--json'], {
        stdout: (t) => out.push(t),
        stderr: () => undefined,
        env: {},
        doctorProbes: createHealthyProbes(),
      });
      expect(badCli.exitCode).toBe(1);
      expect((JSON.parse(out.join('')) as { error: { code: string } }).error.code).toBe(
        'ERR_VALIDATION',
      );

      await expect(
        runHostDoctor({ profile: 'bogus', probes: createHealthyProbes() }),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof GatewayError && err.code === 'ERR_VALIDATION',
      );
    });

    it('passes healthy desktop profile with exit 0 and explicit shared-user and ptrace tradeoff warnings', async () => {
      // Simulate a typical Docker Desktop workstation: shared desktop OS user (no distinct agentUser),
      // no host Unix socket, and ptrace_scope=0 — all core gateway invariants remain healthy.
      const desktopProbes = createHealthyProbes({
        getOwnerUid: () => 501,
        resolveUserUid: () => 501,
        statSocket: () => ({ exists: false, isSocket: false, mode: 0, uid: -1 }),
        canAgentConnectOwnerSocket: () => true,
        readPtraceScope: () => 0,
        canAgentAccessDockerOrSbx: () => ({ hasDocker: true, hasSbx: false }),
      });

      const outJson: string[] = [];
      const jsonRes = await runOwnerCli(['doctor', '--profile', 'desktop', '--json'], {
        stdout: (t) => outJson.push(t),
        stderr: () => undefined,
        env: {},
        doctorProbes: desktopProbes,
      });
      expect(jsonRes.exitCode).toBe(0);
      const report = JSON.parse(outJson.join('')) as DoctorReport;
      expect(report.status).toBe('ok');
      expect(report.profile).toBe('desktop');
      expect(report.checks.every((c) => c.status === 'pass')).toBe(true);
      expect(report.checks.map((c) => c.id)).toEqual(
        expect.arrayContaining(['broker_sqlite_durability', 'broker_slots_health', 'egress_isolation']),
      );
      expect(report.warnings.map((w) => w.code)).toEqual(
        expect.arrayContaining(['shared_desktop_os_user', 'ptrace_scope_unverified_on_desktop']),
      );

      // Human-readable output prints profile and structured [WARN] tradeoff entries
      const outHuman: string[] = [];
      const humanRes = await runOwnerCli(['doctor', '--profile', 'desktop'], {
        stdout: (t) => outHuman.push(t),
        stderr: () => undefined,
        env: {},
        doctorProbes: desktopProbes,
      });
      expect(humanRes.exitCode).toBe(0);
      const humanText = outHuman.join('');
      expect(humanText).toContain('wa-owner doctor (desktop): OK');
      expect(humanText).toContain('[WARN] shared_desktop_os_user:');
      expect(humanText).toContain('[WARN] ptrace_scope_unverified_on_desktop:');
    });

    it('fails hard in desktop profile when broker is unreachable, SQLite WAL/mount/sync is broken, slot is offline, or egress isolation fails', async () => {
      const baseSlot = {
        slotId: 'slot-1',
        host: 'transport-slot-1',
        port: 9101,
        online: true,
        accountId: 'acct-1',
      };
      const baseHealth: BrokerHealthSnapshot = {
        status: 'ok',
        stepUpEnrolled: true,
        sqlite: {
          dbPath: '/var/lib/wa-gateway/broker.db',
          fstype: 'overlay',
          mountPoint: '/var/lib/wa-gateway',
          mountSafe: true,
          journalMode: 'wal',
          synchronous: 2,
          foreignKeys: 1,
        },
        slots: [baseSlot],
      };

      // 1. Unreachable broker
      const unreachable = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () => Promise.reject(new Error('ECONNREFUSED')),
        }),
        ['--profile', 'desktop'],
      );
      expect(unreachable.exitCode).toBe(1);
      expect(unreachable.report.status).toBe('fail');
      expect(unreachable.report.checks.find((c) => c.id === 'broker_sqlite_durability')?.status).toBe(
        'fail',
      );

      // 2. WAL-unsafe virtiofs / grpcfuse / mountSafe=false / journalMode!=wal / synchronous!=2
      const badSqliteCases: readonly BrokerHealthSnapshot['sqlite'][] = [
        { ...baseHealth.sqlite, fstype: 'virtiofs' },
        { ...baseHealth.sqlite, fstype: 'grpcfuse' },
        { ...baseHealth.sqlite, mountSafe: false },
        { ...baseHealth.sqlite, journalMode: 'delete' },
        { ...baseHealth.sqlite, synchronous: 1 },
        { ...baseHealth.sqlite, foreignKeys: 0 },
      ];
      for (const sqlite of badSqliteCases) {
        const res = await runDoctorCli(
          createHealthyProbes({
            queryBrokerHealth: () => Promise.resolve({ ...baseHealth, sqlite }),
          }),
          ['--profile', 'desktop'],
        );
        expect(res.exitCode).toBe(1);
        expect(res.report.checks.find((c) => c.id === 'broker_sqlite_durability')?.status).toBe(
          'fail',
        );
      }

      // 3. Offline transport slot
      const offlineSlot = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...baseHealth,
              slots: [{ ...baseSlot, online: false }],
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(offlineSlot.exitCode).toBe(1);
      expect(offlineSlot.report.checks.find((c) => c.id === 'broker_slots_health')?.status).toBe(
        'fail',
      );

      // 4. Broken egress isolation (via probe, health payload, and public slot host)
      const badEgressProbe = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () => Promise.resolve(baseHealth),
          checkEgressIsolation: () => ({
            isolated: false,
            message: 'Container has direct WAN access bypassing egress-proxy',
          }),
        }),
        ['--profile', 'desktop'],
      );
      expect(badEgressProbe.exitCode).toBe(1);
      expect(badEgressProbe.report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe(
        'fail',
      );

      const badEgressHealth = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...baseHealth,
              egress: { isolated: false, detail: 'egress-proxy disabled' },
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(badEgressHealth.exitCode).toBe(1);
      expect(badEgressHealth.report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe(
        'fail',
      );

      const publicSlotHost = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...baseHealth,
              slots: [{ ...baseSlot, host: '0.0.0.0' }],
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(publicSlotHost.exitCode).toBe(1);
      expect(publicSlotHost.report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe(
        'fail',
      );

      for (const externalHost of ['198.51.100.1', 'broker.example.com']) {
        const externalRes = await runDoctorCli(
          createHealthyProbes({
            queryBrokerHealth: () =>
              Promise.resolve({
                ...baseHealth,
                slots: [{ ...baseSlot, host: externalHost }],
              }),
          }),
          ['--profile', 'desktop'],
        );
        expect(externalRes.exitCode).toBe(1);
        expect(externalRes.report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe(
          'fail',
        );
      }
    });

    it('passes compose.desktop.yaml --profile slot-1 health shape (0.0.0.0 slots, egress.isolated=true, unbound optional slots offline) and fails hard on bound-offline, zero-online, or egress.isolated=false', async () => {
      const composeDesktopHealth: BrokerHealthSnapshot = {
        status: 'ok',
        stepUpEnrolled: true,
        sqlite: {
          dbPath: '/var/lib/wa-gateway/data/broker.db',
          fstype: 'ext4',
          mountPoint: '/var/lib/wa-gateway/data',
          mountSafe: true,
          journalMode: 'wal',
          synchronous: 2,
          foreignKeys: 1,
        },
        slots: [
          { slotId: 'slot-1', host: '0.0.0.0', port: 9101, online: true, accountId: 'acct_bot' },
          { slotId: 'slot-2', host: '0.0.0.0', port: 9102, online: false, accountId: null },
          { slotId: 'slot-3', host: '0.0.0.0', port: 9103, online: false, accountId: null },
        ],
        egress: {
          isolated: true,
          detail: 'Docker internal egress-proxy topology (egress-wan isolated)',
        },
      };

      // 1. Healthy compose.desktop.yaml `--profile slot-1` with bound online slot-1 and unbound offline slot-2..3
      const healthyRes = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () => Promise.resolve(composeDesktopHealth),
        }),
        ['--profile', 'desktop'],
      );
      expect(healthyRes.exitCode).toBe(0);
      expect(healthyRes.report.status).toBe('ok');
      expect(healthyRes.report.profile).toBe('desktop');
      const slotCheck = healthyRes.report.checks.find((c) => c.id === 'broker_slots_health');
      expect(slotCheck?.status).toBe('pass');
      expect(slotCheck?.message).toContain('1/3');
      expect(slotCheck?.message).toContain('slot-2, slot-3');
      expect(healthyRes.report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe('pass');
      expect(healthyRes.report.warnings.map((w) => w.code)).toEqual(
        expect.arrayContaining(['shared_desktop_os_user', 'ptrace_scope_unverified_on_desktop']),
      );

      // 2. Freshly booted `--profile slot-1` before any account is bound (slot-1 online & unbound, slot-2..3 offline & unbound)
      const preAccountRes = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...composeDesktopHealth,
              slots: [
                { slotId: 'slot-1', host: '0.0.0.0', port: 9101, online: true, accountId: null },
                { slotId: 'slot-2', host: '0.0.0.0', port: 9102, online: false, accountId: null },
                { slotId: 'slot-3', host: '0.0.0.0', port: 9103, online: false, accountId: null },
              ],
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(preAccountRes.exitCode).toBe(0);
      expect(preAccountRes.report.status).toBe('ok');

      // 3. Negative: egress.isolated=false fails hard
      const brokenEgress = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...composeDesktopHealth,
              egress: { isolated: false, detail: 'BROKER_EGRESS_ISOLATED=false' },
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(brokenEgress.exitCode).toBe(1);
      expect(brokenEgress.report.status).toBe('fail');
      expect(brokenEgress.report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe(
        'fail',
      );

      // 4. Negative: bound slot offline fails hard even when another slot is online
      const boundOffline = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...composeDesktopHealth,
              slots: [
                { slotId: 'slot-1', host: '0.0.0.0', port: 9101, online: true, accountId: 'acct_bot' },
                { slotId: 'slot-2', host: '0.0.0.0', port: 9102, online: false, accountId: 'acct_personal' },
                { slotId: 'slot-3', host: '0.0.0.0', port: 9103, online: false, accountId: null },
              ],
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(boundOffline.exitCode).toBe(1);
      expect(boundOffline.report.status).toBe('fail');
      expect(boundOffline.report.checks.find((c) => c.id === 'broker_slots_health')?.status).toBe(
        'fail',
      );

      // 5. Negative: all slots offline (onlineSlots === 0) fails hard even if all unbound
      const allOffline = await runDoctorCli(
        createHealthyProbes({
          queryBrokerHealth: () =>
            Promise.resolve({
              ...composeDesktopHealth,
              slots: [
                { slotId: 'slot-1', host: '0.0.0.0', port: 9101, online: false, accountId: null },
                { slotId: 'slot-2', host: '0.0.0.0', port: 9102, online: false, accountId: null },
                { slotId: 'slot-3', host: '0.0.0.0', port: 9103, online: false, accountId: null },
              ],
            }),
        }),
        ['--profile', 'desktop'],
      );
      expect(allOffline.exitCode).toBe(1);
      expect(allOffline.report.status).toBe('fail');
      expect(allOffline.report.checks.find((c) => c.id === 'broker_slots_health')?.status).toBe(
        'fail',
      );
    });

    it('queries real BrokerDaemon health over loopback Owner HTTP Bridge in desktop profile', async () => {
      const rootDir = mkdtempSync(path.join(tmpdir(), 'wa-doc-desktop-'));
      const socketPath = path.join(rootDir, 'owner.sock');
      const pairingSecret = 'obp_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

      const broker = new BrokerDaemon({
        dbPath: path.join(rootDir, 'broker.db'),
        blobsDir: path.join(rootDir, 'blobs'),
        backupsDir: path.join(rootDir, 'backups'),
        ownerSocketPath: socketPath,
        ownerHttpBridge: {
          enabled: true,
          host: '127.0.0.1',
          port: 0,
          pairingSecret,
        },
        agentHttpPort: 0,
        slots: [],
        mountGuard: { allowUnsafeMount: true },
        dispatchPollIntervalMs: 0,
        gcIntervalMs: 0,
        runStartupRecovery: false,
        logLevel: 'silent',
      });
      await broker.start();

      const bridgeAddr = broker.ownerHttpBridge?.getAddress() ?? null;
      if (bridgeAddr === null) {
        throw new Error('Owner HTTP Bridge did not start');
      }

      cleanups.push(async () => {
        await broker.stop();
        rmSync(rootDir, { recursive: true, force: true });
      });

      const paired = await new OwnerSocketClient({ bridgeUrl: bridgeAddr.baseUrl }).pairWithBridge(
        pairingSecret,
      );

      const out: string[] = [];
      const res = await runOwnerCli(
        [
          '--bridge-url',
          bridgeAddr.baseUrl,
          '--bridge-secret',
          paired.sessionSecret,
          'doctor',
          '--profile',
          'desktop',
          '--json',
        ],
        {
          stdout: (t) => out.push(t),
          stderr: () => undefined,
          env: {},
        },
      );
      expect(res.exitCode).toBe(0);
      const report = JSON.parse(out.join('')) as DoctorReport;
      expect(report.status).toBe('ok');
      expect(report.profile).toBe('desktop');
      expect(report.bridgeUrl).toBe(bridgeAddr.baseUrl);
      expect(report.checks.find((c) => c.id === 'broker_sqlite_durability')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'broker_slots_health')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'egress_isolation')?.status).toBe('pass');
      expect(report.warnings.map((w) => w.code)).toEqual(
        expect.arrayContaining(['shared_desktop_os_user', 'ptrace_scope_unverified_on_desktop']),
      );
    });
  });
});
