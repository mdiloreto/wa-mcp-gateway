import net from 'node:net';
import { describe, expect, it } from 'vitest';
import {
  dialPinnedIps,
  type DnsResolver,
  resolveAndValidateGlobalUnicast,
  type VerifiedIp,
} from '../src/resolver.js';

function makeCodeError(code: string): NodeJS.ErrnoException {
  const err = new Error(code) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

describe('resolveAndValidateGlobalUnicast', () => {
  it('resolves both A and AAAA and returns deduplicated verified global-unicast IPs', async () => {
    const calls: string[] = [];
    const resolver: DnsResolver = {
      resolve4: (host) => {
        calls.push(`A:${host}`);
        return Promise.resolve(['157.240.1.54', '157.240.1.54', '31.13.64.51']);
      },
      resolve6: (host) => {
        calls.push(`AAAA:${host}`);
        return Promise.resolve(['2a03:2880:f11c:8083::']);
      },
    };

    const result = await resolveAndValidateGlobalUnicast('web.whatsapp.com', resolver);
    expect(calls).toEqual(['A:web.whatsapp.com', 'AAAA:web.whatsapp.com']);
    expect(result).toEqual({
      ok: true,
      ips: [
        { ip: '157.240.1.54', family: 4 },
        { ip: '31.13.64.51', family: 4 },
        { ip: '2a03:2880:f11c:8083::', family: 6 },
      ],
    });
  });

  it('rejects entire resolution if ANY A record is non-global-unicast', async () => {
    const resolver: DnsResolver = {
      resolve4: () => Promise.resolve(['157.240.1.54', '127.0.0.1']),
      resolve6: () => Promise.reject(makeCodeError('ENODATA')),
    };

    const result = await resolveAndValidateGlobalUnicast('web.whatsapp.com', resolver);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe('non_global_unicast_ip');
    }
  });

  it('rejects entire resolution if ANY AAAA record is non-global-unicast even when A is valid', async () => {
    const resolver: DnsResolver = {
      resolve4: () => Promise.resolve(['157.240.1.54']),
      resolve6: () => Promise.resolve(['fc00::1']),
    };

    const result = await resolveAndValidateGlobalUnicast('web.whatsapp.com', resolver);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe('non_global_unicast_ip');
    }
  });

  it('rejects when zero valid IPs exist across A and AAAA', async () => {
    const resolver: DnsResolver = {
      resolve4: () => Promise.reject(makeCodeError('ENODATA')),
      resolve6: () => Promise.reject(makeCodeError('ENODATA')),
    };

    const result = await resolveAndValidateGlobalUnicast('web.whatsapp.com', resolver);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe('dns_no_valid_ips');
    }
  });

  it('succeeds when only A or only AAAA records exist and all are global unicast', async () => {
    const resolver: DnsResolver = {
      resolve4: () => Promise.reject(makeCodeError('ENODATA')),
      resolve6: () => Promise.resolve(['2a03:2880:f11c:8083::']),
    };

    const result = await resolveAndValidateGlobalUnicast('web.whatsapp.com', resolver);
    expect(result).toEqual({
      ok: true,
      ips: [{ ip: '2a03:2880:f11c:8083::', family: 6 }],
    });
  });

  it('rejects family mismatch if resolve4 returns an IPv6 address', async () => {
    const resolver: DnsResolver = {
      resolve4: () => Promise.resolve(['2a03:2880:f11c:8083::']),
      resolve6: () => Promise.resolve([]),
    };

    const result = await resolveAndValidateGlobalUnicast('web.whatsapp.com', resolver);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe('non_global_unicast_ip');
    }
  });
});

describe('dialPinnedIps', () => {
  it('dials pinned verified IPs sequentially and falls back only across verified IPs', async () => {
    const dialed: string[] = [];
    const fakeSocket = new net.Socket();
    const ips: readonly VerifiedIp[] = [
      { ip: '157.240.1.54', family: 4 },
      { ip: '31.13.64.51', family: 4 },
    ];

    const result = await dialPinnedIps(
      'web.whatsapp.com',
      443,
      ips,
      (target) => {
        dialed.push(`${target.ip}:${target.port}`);
        if (target.ip === '157.240.1.54') {
          return Promise.reject(new Error('ECONNREFUSED'));
        }
        return Promise.resolve(fakeSocket);
      },
      1_000,
    );

    expect(dialed).toEqual(['157.240.1.54:443', '31.13.64.51:443']);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.pinnedIp).toBe('31.13.64.51');
      expect(result.socket).toBe(fakeSocket);
    }
    fakeSocket.destroy();
  });

  it('returns upstream_connect_failed when all verified IPs fail', async () => {
    const ips: readonly VerifiedIp[] = [
      { ip: '157.240.1.54', family: 4 },
      { ip: '31.13.64.51', family: 4 },
    ];

    const result = await dialPinnedIps(
      'web.whatsapp.com',
      443,
      ips,
      () => Promise.reject(new Error('ECONNREFUSED')),
      1_000,
    );

    expect(result).toEqual({ ok: false, reason: 'upstream_connect_failed' });
  });
});
