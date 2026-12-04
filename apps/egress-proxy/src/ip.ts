import net from 'node:net';

export type IpValidationResult =
  | { readonly allowed: true; readonly ip: string; readonly family: 4 | 6 }
  | { readonly allowed: false; readonly ip: string; readonly reason: string };

interface Ipv4Range {
  readonly prefix: number;
  readonly mask: number;
  readonly reason: string;
}

interface Ipv6Range {
  readonly prefix: bigint;
  readonly mask: bigint;
  readonly reason: string;
}

function ipv4Cidr(a: number, b: number, c: number, d: number, prefixLen: number, reason: string): Ipv4Range {
  const addr = (((a & 0xff) << 24) | ((b & 0xff) << 16) | ((c & 0xff) << 8) | (d & 0xff)) >>> 0;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return { prefix: (addr & mask) >>> 0, mask, reason };
}

function ipv6Cidr(prefixStr: string, prefixLen: number, reason: string): Ipv6Range {
  const addr = parseIpv6ToBigInt(prefixStr);
  if (addr === null) {
    throw new Error(`Invalid IPv6 CIDR prefix: ${prefixStr}`);
  }
  const allOnes = (1n << 128n) - 1n;
  const mask = prefixLen === 0 ? 0n : (allOnes << BigInt(128 - prefixLen)) & allOnes;
  return { prefix: addr & mask, mask, reason };
}

const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;

/**
 * Strictly parses a canonical dotted-quad IPv4 address (no leading zeros) into a 32-bit unsigned integer.
 */
export function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }

  let value = 0;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      return null;
    }
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

const IPV6_HEX_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;

/**
 * Strictly parses an IPv6 address (with optional `::` compression and optional embedded IPv4 suffix,
 * rejecting zone indices like `%eth0` and brackets) into a 128-bit unsigned BigInt.
 */
export function parseIpv6ToBigInt(raw: string): bigint | null {
  if (raw.length === 0 || raw.includes('%') || raw.includes('[') || raw.includes(']') || /\s/.test(raw)) {
    return null;
  }

  let normalized = raw;
  const dotIdx = normalized.indexOf('.');
  if (dotIdx !== -1) {
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon === -1) {
      return null;
    }
    const ipv4Suffix = normalized.slice(lastColon + 1);
    const ipv4Val = parseIpv4ToUint32(ipv4Suffix);
    if (ipv4Val === null) {
      return null;
    }
    const hi = ((ipv4Val >>> 16) & 0xffff).toString(16);
    const lo = (ipv4Val & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const leftRaw = doubleColonParts[0] ?? '';
    const rightRaw = doubleColonParts[1] ?? '';
    const leftParts = leftRaw === '' ? [] : leftRaw.split(':');
    const rightParts = rightRaw === '' ? [] : rightRaw.split(':');
    const totalExplicit = leftParts.length + rightParts.length;
    if (totalExplicit >= 8) {
      return null;
    }

    const leftGroups = parseHexGroups(leftParts);
    const rightGroups = parseHexGroups(rightParts);
    if (leftGroups === null || rightGroups === null) {
      return null;
    }

    const missing = 8 - totalExplicit;
    groups = [...leftGroups, ...new Array<number>(missing).fill(0), ...rightGroups];
  } else {
    const parts = normalized.split(':');
    if (parts.length !== 8) {
      return null;
    }
    const parsed = parseHexGroups(parts);
    if (parsed === null) {
      return null;
    }
    groups = parsed;
  }

  let value = 0n;
  for (const group of groups) {
    value = (value << 16n) | BigInt(group);
  }
  return value;
}

function parseHexGroups(parts: readonly string[]): number[] | null {
  const result: number[] = [];
  for (const part of parts) {
    if (!IPV6_HEX_GROUP_RE.test(part)) {
      return null;
    }
    result.push(Number.parseInt(part, 16));
  }
  return result;
}

const DENIED_IPV4_RANGES: readonly Ipv4Range[] = [
  ipv4Cidr(0, 0, 0, 0, 8, 'ipv4_unspecified'),
  ipv4Cidr(10, 0, 0, 0, 8, 'ipv4_private_rfc1918'),
  ipv4Cidr(100, 64, 0, 0, 10, 'ipv4_cgnat'),
  ipv4Cidr(127, 0, 0, 0, 8, 'ipv4_loopback'),
  ipv4Cidr(169, 254, 0, 0, 16, 'ipv4_link_local'),
  ipv4Cidr(172, 16, 0, 0, 12, 'ipv4_private_rfc1918'),
  ipv4Cidr(192, 0, 0, 0, 24, 'ipv4_ietf_protocol'),
  ipv4Cidr(192, 0, 2, 0, 24, 'ipv4_documentation'),
  ipv4Cidr(192, 88, 99, 0, 24, 'ipv4_6to4_relay_anycast'),
  ipv4Cidr(192, 168, 0, 0, 16, 'ipv4_private_rfc1918'),
  ipv4Cidr(198, 18, 0, 0, 15, 'ipv4_benchmarking'),
  ipv4Cidr(198, 51, 100, 0, 24, 'ipv4_documentation'),
  ipv4Cidr(203, 0, 113, 0, 24, 'ipv4_documentation'),
  ipv4Cidr(224, 0, 0, 0, 4, 'ipv4_multicast'),
  ipv4Cidr(240, 0, 0, 0, 4, 'ipv4_reserved_or_broadcast'),
];

const IPV6_GLOBAL_UNICAST_RANGE = ipv6Cidr('2000::', 3, 'ipv6_global_unicast');
const IPV6_IPV4_MAPPED_RANGE = ipv6Cidr('::ffff:0:0', 96, 'ipv6_ipv4_mapped');

const DENIED_IPV6_NAMED_RANGES: readonly Ipv6Range[] = [
  ipv6Cidr('::', 128, 'ipv6_unspecified'),
  ipv6Cidr('::1', 128, 'ipv6_loopback'),
  IPV6_IPV4_MAPPED_RANGE,
  ipv6Cidr('::', 96, 'ipv6_ipv4_compatible'),
  ipv6Cidr('64:ff9b::', 96, 'ipv6_nat64'),
  ipv6Cidr('64:ff9b:1::', 48, 'ipv6_nat64_local'),
  ipv6Cidr('100::', 64, 'ipv6_discard'),
  ipv6Cidr('2001::', 32, 'ipv6_teredo'),
  ipv6Cidr('2001:2::', 48, 'ipv6_benchmarking'),
  ipv6Cidr('2001:10::', 28, 'ipv6_orchid'),
  ipv6Cidr('2001:20::', 28, 'ipv6_orchid_v2'),
  ipv6Cidr('2001:db8::', 32, 'ipv6_documentation'),
  ipv6Cidr('2002::', 16, 'ipv6_6to4'),
  ipv6Cidr('3fff::', 20, 'ipv6_documentation'),
  ipv6Cidr('fc00::', 7, 'ipv6_ula'),
  ipv6Cidr('fe80::', 10, 'ipv6_link_local'),
  ipv6Cidr('ff00::', 8, 'ipv6_multicast'),
];

function validateIpv4Uint32(value: number, ip: string): IpValidationResult {
  for (const range of DENIED_IPV4_RANGES) {
    if (((value & range.mask) >>> 0) === range.prefix) {
      return { allowed: false, ip, reason: range.reason };
    }
  }
  return { allowed: true, ip, family: 4 };
}

/**
 * Validates that an IP address string is strictly a global unicast IPv4 or IPv6 address.
 * Any non-global, special-purpose, transition, multicast, documentation, private, loopback,
 * link-local, ULA, IPv4-mapped, or malformed IP address is rejected.
 */
export function validateGlobalUnicastIp(ip: string): IpValidationResult {
  const ipv4Val = parseIpv4ToUint32(ip);
  if (ipv4Val !== null) {
    return validateIpv4Uint32(ipv4Val, ip);
  }

  const ipv6Val = parseIpv6ToBigInt(ip);
  if (ipv6Val === null) {
    return { allowed: false, ip, reason: 'invalid_ip_address' };
  }

  // Always deny ::ffff:0:0/96 (IPv4-mapped IPv6), also inspecting embedded IPv4 for clarity.
  if ((ipv6Val & IPV6_IPV4_MAPPED_RANGE.mask) === IPV6_IPV4_MAPPED_RANGE.prefix) {
    const embeddedIpv4 = Number(ipv6Val & 0xffffffffn) >>> 0;
    const embeddedCheck = validateIpv4Uint32(embeddedIpv4, ip);
    const reason = embeddedCheck.allowed
      ? 'ipv6_ipv4_mapped'
      : `ipv6_ipv4_mapped_${embeddedCheck.reason}`;
    return { allowed: false, ip, reason };
  }

  for (const range of DENIED_IPV6_NAMED_RANGES) {
    if ((ipv6Val & range.mask) === range.prefix) {
      return { allowed: false, ip, reason: range.reason };
    }
  }

  // Fail closed: ONLY 2000::/3 is allocated for IPv6 Global Unicast.
  if ((ipv6Val & IPV6_GLOBAL_UNICAST_RANGE.mask) !== IPV6_GLOBAL_UNICAST_RANGE.prefix) {
    return { allowed: false, ip, reason: 'ipv6_non_global_unicast' };
  }

  return { allowed: true, ip, family: 6 };
}

export function isGlobalUnicastIp(ip: string): boolean {
  return validateGlobalUnicastIp(ip).allowed;
}

const NUMERIC_IP_LABEL_RE = /^(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$/;
const ALL_DIGITS_RE = /^\d+$/;

/**
 * Detects IP literals including standard IPv4/IPv6, bracketed IPv6, shorthand IPv4 (`127.1`),
 * integer IPv4 (`2130706433`), hexadecimal (`0x7f000001`, `0x7f.0.0.1`), and octal (`0177.0.0.1`).
 */
export function isIpLiteralHostname(normalizedLowerHost: string): boolean {
  if (normalizedLowerHost.length === 0) {
    return false;
  }

  if (
    normalizedLowerHost.includes(':') ||
    normalizedLowerHost.includes('[') ||
    normalizedLowerHost.includes(']')
  ) {
    return true;
  }

  if (net.isIP(normalizedLowerHost) !== 0) {
    return true;
  }

  const labels = normalizedLowerHost.split('.');
  if (labels.length >= 1 && labels.length <= 4 && labels.every((label) => NUMERIC_IP_LABEL_RE.test(label))) {
    return true;
  }

  // Per RFC 3696 §2, a valid DNS TLD is never all-numeric.
  const tld = labels[labels.length - 1];
  if (tld !== undefined && ALL_DIGITS_RE.test(tld)) {
    return true;
  }

  return false;
}
