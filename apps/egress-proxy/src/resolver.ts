import dns from 'node:dns';
import net from 'node:net';
import { validateGlobalUnicastIp } from './ip.js';

export interface DnsResolver {
  resolve4(hostname: string): Promise<readonly string[]>;
  resolve6(hostname: string): Promise<readonly string[]>;
}

export interface VerifiedIp {
  readonly ip: string;
  readonly family: 4 | 6;
}

export type ResolveResult =
  | { readonly ok: true; readonly ips: readonly VerifiedIp[] }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

export interface DialTarget {
  readonly host: string;
  readonly ip: string;
  readonly family: 4 | 6;
  readonly port: number;
  readonly timeoutMs: number;
}

export type UpstreamDialer = (target: DialTarget) => Promise<net.Socket>;

export type DialPinnedResult =
  | { readonly ok: true; readonly socket: net.Socket; readonly pinnedIp: string }
  | { readonly ok: false; readonly reason: string; readonly aborted?: boolean };

export function createDefaultDnsResolver(): DnsResolver {
  return {
    resolve4: (hostname: string) => dns.promises.resolve4(hostname),
    resolve6: (hostname: string) => dns.promises.resolve6(hostname),
  };
}

const NO_RECORDS_ERROR_CODES = new Set([
  'ENODATA',
  'ENOTFOUND',
  'NODATA',
  'NOTFOUND',
  'ENOENT',
  'EAI_NONAME',
]);

function getErrorCode(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

/**
 * Resolves BOTH A (IPv4) and AAAA (IPv6) records for `hostname` and validates EVERY
 * returned IP against strict global-unicast-only rules.
 *
 * If ANY resolved IP is non-global-unicast, invalid, or mismatched in address family,
 * OR if zero valid global-unicast IPs exist, resolution fails closed without dialing.
 */
export async function resolveAndValidateGlobalUnicast(
  hostname: string,
  resolver: DnsResolver,
): Promise<ResolveResult> {
  const [res4, res6] = await Promise.allSettled([
    resolver.resolve4(hostname),
    resolver.resolve6(hostname),
  ]);

  let ipv4List: readonly string[] = [];
  let ipv6List: readonly string[] = [];
  let hardErrorCount = 0;

  if (res4.status === 'fulfilled') {
    ipv4List = res4.value;
  } else {
    const code = getErrorCode(res4.reason);
    if (code === undefined || !NO_RECORDS_ERROR_CODES.has(code)) {
      hardErrorCount += 1;
    }
  }

  if (res6.status === 'fulfilled') {
    ipv6List = res6.value;
  } else {
    const code = getErrorCode(res6.reason);
    if (code === undefined || !NO_RECORDS_ERROR_CODES.has(code)) {
      hardErrorCount += 1;
    }
  }

  const seen = new Set<string>();
  const verified: VerifiedIp[] = [];

  for (const ip of ipv4List) {
    const check = validateGlobalUnicastIp(ip);
    if (!check.allowed || check.family !== 4) {
      return {
        ok: false,
        reason: 'non_global_unicast_ip',
        detail: check.allowed ? 'ipv4_record_family_mismatch' : check.reason,
      };
    }
    if (!seen.has(check.ip)) {
      seen.add(check.ip);
      verified.push({ ip: check.ip, family: 4 });
    }
  }

  for (const ip of ipv6List) {
    const check = validateGlobalUnicastIp(ip);
    if (!check.allowed || check.family !== 6) {
      return {
        ok: false,
        reason: 'non_global_unicast_ip',
        detail: check.allowed ? 'ipv6_record_family_mismatch' : check.reason,
      };
    }
    if (!seen.has(check.ip)) {
      seen.add(check.ip);
      verified.push({ ip: check.ip, family: 6 });
    }
  }

  if (verified.length === 0) {
    return {
      ok: false,
      reason: hardErrorCount >= 2 ? 'dns_resolution_failed' : 'dns_no_valid_ips',
    };
  }

  return { ok: true, ips: verified };
}

/**
 * Default production dialer that dials the exact pinned IP address directly without
 * performing any secondary DNS resolution.
 */
export function defaultPinnedDialer(target: DialTarget): Promise<net.Socket> {
  const check = validateGlobalUnicastIp(target.ip);
  if (!check.allowed || check.family !== target.family) {
    return Promise.reject(new Error(`Refusing to dial non-global-unicast IP: ${target.ip}`));
  }

  return new Promise<net.Socket>((resolve, reject) => {
    let settled = false;

    const pinnedLookup: net.LookupFunction = (hostname, options, callback) => {
      if (hostname !== target.ip) {
        callback(new Error('Refusing unpinned DNS lookup'), '', 4);
        return;
      }
      if (options.all) {
        (
          callback as unknown as (
            err: NodeJS.ErrnoException | null,
            addresses: readonly dns.LookupAddress[],
          ) => void
        )(null, [{ address: target.ip, family: target.family }]);
        return;
      }
      callback(null, target.ip, target.family);
    };

    const socket = net.createConnection({
      host: target.ip,
      port: target.port,
      family: target.family,
      autoSelectFamily: false,
      lookup: pinnedLookup,
    });

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error('Upstream TCP connect timeout'));
      }
    }, target.timeoutMs);
    timer.unref();

    const cleanup = (): void => {
      clearTimeout(timer);
      socket.off('connect', onConnect);
      socket.off('error', onError);
    };

    const onConnect = (): void => {
      if (settled) {
        socket.destroy();
        return;
      }
      settled = true;
      cleanup();
      resolve(socket);
    };

    const onError = (err: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      socket.destroy();
      reject(err);
    };

    socket.once('connect', onConnect);
    socket.once('error', onError);
  });
}

/**
 * Dials verified pinned IPs sequentially, falling back ONLY across verified IPs
 * with zero secondary DNS queries.
 */
export async function dialPinnedIps(
  host: string,
  port: number,
  ips: readonly VerifiedIp[],
  dialer: UpstreamDialer,
  timeoutMs: number,
  shouldAbort?: () => boolean,
): Promise<DialPinnedResult> {
  for (const candidate of ips) {
    if (shouldAbort?.()) {
      return { ok: false, reason: 'client_aborted', aborted: true };
    }

    try {
      const socket = await dialer({
        host,
        ip: candidate.ip,
        family: candidate.family,
        port,
        timeoutMs,
      });

      if (shouldAbort?.()) {
        socket.destroy();
        return { ok: false, reason: 'client_aborted', aborted: true };
      }

      return { ok: true, socket, pinnedIp: candidate.ip };
    } catch {
      // Try next verified pinned IP without re-resolving DNS.
    }
  }

  return { ok: false, reason: 'upstream_connect_failed' };
}
