import { describe, expect, it } from 'vitest';
import {
  isGlobalUnicastIp,
  isIpLiteralHostname,
  parseIpv4ToUint32,
  parseIpv6ToBigInt,
  validateGlobalUnicastIp,
} from '../src/ip.js';

describe('IPv4 global-unicast validation', () => {
  const deniedIpv4Cases: readonly [string, string][] = [
    ['0.0.0.0', 'ipv4_unspecified'],
    ['0.12.34.56', 'ipv4_unspecified'],
    ['0.255.255.255', 'ipv4_unspecified'],
    ['10.0.0.0', 'ipv4_private_rfc1918'],
    ['10.0.0.5', 'ipv4_private_rfc1918'],
    ['10.255.255.255', 'ipv4_private_rfc1918'],
    ['100.64.0.0', 'ipv4_cgnat'],
    ['100.100.1.1', 'ipv4_cgnat'],
    ['100.127.255.255', 'ipv4_cgnat'],
    ['127.0.0.0', 'ipv4_loopback'],
    ['127.0.0.1', 'ipv4_loopback'],
    ['127.255.255.255', 'ipv4_loopback'],
    ['169.254.0.0', 'ipv4_link_local'],
    ['169.254.169.254', 'ipv4_link_local'],
    ['169.254.255.255', 'ipv4_link_local'],
    ['172.16.0.0', 'ipv4_private_rfc1918'],
    ['172.20.10.5', 'ipv4_private_rfc1918'],
    ['172.31.255.255', 'ipv4_private_rfc1918'],
    ['192.0.0.0', 'ipv4_ietf_protocol'],
    ['192.0.0.1', 'ipv4_ietf_protocol'],
    ['192.0.0.255', 'ipv4_ietf_protocol'],
    ['192.0.2.0', 'ipv4_documentation'],
    ['192.0.2.1', 'ipv4_documentation'],
    ['192.88.99.1', 'ipv4_6to4_relay_anycast'],
    ['192.168.0.0', 'ipv4_private_rfc1918'],
    ['192.168.1.10', 'ipv4_private_rfc1918'],
    ['192.168.255.255', 'ipv4_private_rfc1918'],
    ['198.18.0.0', 'ipv4_benchmarking'],
    ['198.18.0.1', 'ipv4_benchmarking'],
    ['198.19.255.255', 'ipv4_benchmarking'],
    ['198.51.100.1', 'ipv4_documentation'],
    ['203.0.113.1', 'ipv4_documentation'],
    ['224.0.0.0', 'ipv4_multicast'],
    ['224.0.0.1', 'ipv4_multicast'],
    ['239.255.255.255', 'ipv4_multicast'],
    ['240.0.0.0', 'ipv4_reserved_or_broadcast'],
    ['240.0.0.1', 'ipv4_reserved_or_broadcast'],
    ['255.255.255.255', 'ipv4_reserved_or_broadcast'],
  ];

  it.each(deniedIpv4Cases)('denies non-global IPv4 %s (%s)', (ip, expectedReason) => {
    const result = validateGlobalUnicastIp(ip);
    expect(result.allowed).toBe(false);
    if (!result.allowed) {
      expect(result.reason).toBe(expectedReason);
    }
    expect(isGlobalUnicastIp(ip)).toBe(false);
  });

  const allowedIpv4Cases: readonly string[] = [
    '1.1.1.1',
    '8.8.8.8',
    '31.13.64.51',
    '93.184.216.34',
    '100.63.255.255',
    '100.128.0.0',
    '157.240.1.54',
    '172.15.255.255',
    '172.32.0.0',
    '198.17.255.255',
    '198.20.0.0',
    '223.255.255.254',
  ];

  it.each(allowedIpv4Cases)('allows global unicast IPv4 %s', (ip) => {
    const result = validateGlobalUnicastIp(ip);
    expect(result).toEqual({ allowed: true, ip, family: 4 });
  });

  it('rejects malformed IPv4 strings including leading zeros', () => {
    expect(parseIpv4ToUint32('010.0.0.1')).toBeNull();
    expect(parseIpv4ToUint32('256.0.0.1')).toBeNull();
    expect(parseIpv4ToUint32('1.2.3')).toBeNull();
    expect(parseIpv4ToUint32('1.2.3.4.5')).toBeNull();
    expect(validateGlobalUnicastIp('010.0.0.1').allowed).toBe(false);
  });
});

describe('IPv6 global-unicast validation', () => {
  const deniedIpv6Cases: readonly [string, string][] = [
    ['::', 'ipv6_unspecified'],
    ['0:0:0:0:0:0:0:0', 'ipv6_unspecified'],
    ['::1', 'ipv6_loopback'],
    ['0:0:0:0:0:0:0:1', 'ipv6_loopback'],
    ['::ffff:127.0.0.1', 'ipv6_ipv4_mapped_ipv4_loopback'],
    ['::ffff:10.0.0.1', 'ipv6_ipv4_mapped_ipv4_private_rfc1918'],
    ['::ffff:157.240.1.54', 'ipv6_ipv4_mapped'],
    ['::ffff:7f00:1', 'ipv6_ipv4_mapped_ipv4_loopback'],
    ['::ffff:9df0:136', 'ipv6_ipv4_mapped'],
    ['::127.0.0.1', 'ipv6_ipv4_compatible'],
    ['::157.240.1.54', 'ipv6_ipv4_compatible'],
    ['::2', 'ipv6_ipv4_compatible'],
    ['64:ff9b::1', 'ipv6_nat64'],
    ['64:ff9b::157.240.1.54', 'ipv6_nat64'],
    ['64:ff9b:1::1', 'ipv6_nat64_local'],
    ['64:ff9b:1:abcd::1', 'ipv6_nat64_local'],
    ['100::1', 'ipv6_discard'],
    ['100::ffff:ffff', 'ipv6_discard'],
    ['2001::1', 'ipv6_teredo'],
    ['2001:0000:4136:e378:8000:63bf:3fff:fdd2', 'ipv6_teredo'],
    ['2001:2::1', 'ipv6_benchmarking'],
    ['2001:10::1', 'ipv6_orchid'],
    ['2001:20::1', 'ipv6_orchid_v2'],
    ['2001:db8::1', 'ipv6_documentation'],
    ['2001:0db8:85a3::8a2e', 'ipv6_documentation'],
    ['2002::1', 'ipv6_6to4'],
    ['2002:9df0:0136::1', 'ipv6_6to4'],
    ['3fff::1', 'ipv6_documentation'],
    ['fc00::1', 'ipv6_ula'],
    ['fd12:3456:789a::1', 'ipv6_ula'],
    ['fe80::1', 'ipv6_link_local'],
    ['febf::ffff', 'ipv6_link_local'],
    ['ff00::1', 'ipv6_multicast'],
    ['ff02::1', 'ipv6_multicast'],
    ['1fff:ffff::1', 'ipv6_non_global_unicast'],
    ['4000::1', 'ipv6_non_global_unicast'],
    ['8000::1', 'ipv6_non_global_unicast'],
    ['fec0::1', 'ipv6_non_global_unicast'],
  ];

  it.each(deniedIpv6Cases)('denies non-global IPv6 %s (%s)', (ip, expectedReason) => {
    const result = validateGlobalUnicastIp(ip);
    expect(result.allowed).toBe(false);
    if (!result.allowed) {
      expect(result.reason).toBe(expectedReason);
    }
    expect(isGlobalUnicastIp(ip)).toBe(false);
  });

  const allowedIpv6Cases: readonly string[] = [
    '2a03:2880:f11c:8083::',
    '2a03:2880:f11c:8083:face:b00c:0:25de',
    '2606:4700:4700::1111',
    '2001:4860:4860::8888',
    '2400:cb00:2048:1::6814:155',
  ];

  it.each(allowedIpv6Cases)('allows global unicast IPv6 %s', (ip) => {
    const result = validateGlobalUnicastIp(ip);
    expect(result).toEqual({ allowed: true, ip, family: 6 });
  });

  it('rejects malformed IPv6 strings and zone identifiers', () => {
    expect(parseIpv6ToBigInt('fe80::1%eth0')).toBeNull();
    expect(parseIpv6ToBigInt('2a03:2880::1%eth0')).toBeNull();
    expect(parseIpv6ToBigInt('2a03::2880::1')).toBeNull();
    expect(parseIpv6ToBigInt('[2a03:2880::1]')).toBeNull();
    expect(parseIpv6ToBigInt('1:2:3:4:5:6:7')).toBeNull();
    expect(parseIpv6ToBigInt('1:2:3:4:5:6:7:8::')).toBeNull();
    expect(parseIpv6ToBigInt('::ffff:999.0.0.1')).toBeNull();
    expect(validateGlobalUnicastIp('not-an-ip').allowed).toBe(false);
  });
});

describe('IP literal hostname detection', () => {
  const ipLiterals: readonly string[] = [
    '157.240.1.54',
    '127.0.0.1',
    '127.1',
    '127.0.1',
    '2130706433',
    '0x7f000001',
    '0x7f.0.0.1',
    '0x7f.0x0.0x0.0x1',
    '0177.0.0.1',
    '017700000001',
    '[2a03:2880:f11c:8083::]',
    '2a03:2880:f11c:8083::',
    '::1',
  ];

  it.each(ipLiterals)('detects IP literal %s', (host) => {
    expect(isIpLiteralHostname(host)).toBe(true);
  });

  const domainHostnames: readonly string[] = [
    'whatsapp.com',
    'web.whatsapp.com',
    'mmg.whatsapp.net',
    '123.whatsapp.net',
    '0x1.whatsapp.com',
  ];

  it.each(domainHostnames)('does not misclassify domain %s as IP literal', (host) => {
    expect(isIpLiteralHostname(host)).toBe(false);
  });
});
