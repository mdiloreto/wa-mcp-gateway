import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { BrokerDaemon } from '@wa-mcp-gateway/broker';
import { afterEach, describe, expect, it } from 'vitest';
import {
  runHostDoctor,
  runOwnerCli,
  type BrokerHealthSnapshot,
  type DoctorProbes,
  type DoctorReport,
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
});
