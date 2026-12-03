import { describe, expect, it } from 'vitest';
import {
  looksLikePipelinedHttpRequest,
  parseConnectRequest,
} from '../src/parser.js';

function req(raw: string): Buffer {
  return Buffer.from(raw, 'latin1');
}

describe('HTTP CONNECT strict parser', () => {
  describe('non-CONNECT methods return 405', () => {
    const methods = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'connect'];

    it.each(methods)('rejects %s with 405 Method Not Allowed', (method) => {
      const header = req(`${method} https://web.whatsapp.com/ HTTP/1.1\r\nHost: web.whatsapp.com\r\n\r\n`);
      const result = parseConnectRequest(header, Buffer.alloc(0));
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.status).toBe(405);
        expect(result.reason).toBe('method_not_allowed');
      }
    });

    it('rejects POST with Content-Length using 405 and preserves slot attribution', () => {
      const creds = Buffer.from('slot-1:secret-pass', 'utf8').toString('base64');
      const header = req(
        `POST / HTTP/1.1\r\nHost: web.whatsapp.com\r\nContent-Length: 12\r\nProxy-Authorization: Basic ${creds}\r\n\r\n`,
      );
      const result = parseConnectRequest(header, Buffer.alloc(0));
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.status).toBe(405);
        expect(result.slot).toBe('slot-1');
      }
    });
  });

  describe('valid WhatsApp allowlist targets and normalization', () => {
    const allowedTargets: readonly [string, string][] = [
      ['whatsapp.com:443', 'whatsapp.com'],
      ['whatsapp.net:443', 'whatsapp.net'],
      ['web.whatsapp.com:443', 'web.whatsapp.com'],
      ['mmg.whatsapp.net:443', 'mmg.whatsapp.net'],
      ['a.b.c.whatsapp.net:443', 'a.b.c.whatsapp.net'],
      ['WEB.WHATSAPP.COM.:443', 'web.whatsapp.com'],
      ['WHATSAPP.NET.:443', 'whatsapp.net'],
    ];

    it.each(allowedTargets)('allows %s normalized to %s while ignoring spoofed Host', (target, expectedHost) => {
      const header = req(
        `CONNECT ${target} HTTP/1.1\r\nHost: evil.example:443\r\nUser-Agent: test\r\n\r\n`,
      );
      const result = parseConnectRequest(header, Buffer.alloc(0));
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.host).toBe(expectedHost);
        expect(result.port).toBe(443);
        expect(result.slot).toBeNull();
      }
    });

    it('accepts bounded binary early data (e.g. TLS ClientHello)', () => {
      const header = req('CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n');
      const tlsClientHello = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]);
      const result = parseConnectRequest(header, tlsClientHello);
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.earlyData.equals(tlsClientHello)).toBe(true);
      }
    });
  });

  describe('malformed, disallowed, and adversarial CONNECT targets return 403', () => {
    const rejectedCases: readonly [string, string, string][] = [
      ['punycode apex', 'CONNECT xn--whatsapp.com:443 HTTP/1.1\r\n\r\n', 'punycode_not_allowed'],
      ['punycode subdomain', 'CONNECT sub.XN--80ak6aa92e.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'punycode_not_allowed'],
      ['userinfo', 'CONNECT user@web.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'userinfo_not_allowed'],
      ['userinfo with password', 'CONNECT user:secret@web.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'userinfo_not_allowed'],
      ['percent encoding', 'CONNECT web.whatsapp.com%2f:443 HTTP/1.1\r\n\r\n', 'percent_encoding_not_allowed'],
      ['percent encoded host', 'CONNECT %77eb.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'percent_encoding_not_allowed'],
      ['absolute-form https', 'CONNECT https://web.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'absolute_form_uri'],
      ['absolute-form path', 'CONNECT web.whatsapp.com/chat:443 HTTP/1.1\r\n\r\n', 'absolute_form_uri'],
      ['query string', 'CONNECT web.whatsapp.com?x=1:443 HTTP/1.1\r\n\r\n', 'absolute_form_uri'],
      ['fragment', 'CONNECT web.whatsapp.com#x:443 HTTP/1.1\r\n\r\n', 'absolute_form_uri'],
      ['extra space before port', 'CONNECT web.whatsapp.com :443 HTTP/1.1\r\n\r\n', 'whitespace_in_target'],
      ['double space after CONNECT', 'CONNECT  web.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'whitespace_in_target'],
      ['tab in target', 'CONNECT web.whatsapp.com\t:443 HTTP/1.1\r\n\r\n', 'invalid_request_line_chars'],
      ['IPv4 literal', 'CONNECT 157.240.1.54:443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['bracketed IPv6 literal', 'CONNECT [2a03:2880:f11c:8083::]:443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['unbracketed IPv6 literal', 'CONNECT 2a03:2880:f11c:8083:::443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['integer IP literal', 'CONNECT 2130706433:443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['hex IP literal', 'CONNECT 0x7f000001:443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['octal IP literal', 'CONNECT 0177.0.0.1:443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['shorthand IPv4 literal', 'CONNECT 127.1:443 HTTP/1.1\r\n\r\n', 'ip_literal'],
      ['port 80', 'CONNECT web.whatsapp.com:80 HTTP/1.1\r\n\r\n', 'port_not_allowed'],
      ['port 8443', 'CONNECT web.whatsapp.com:8443 HTTP/1.1\r\n\r\n', 'port_not_allowed'],
      ['leading zero port', 'CONNECT web.whatsapp.com:0443 HTTP/1.1\r\n\r\n', 'invalid_port'],
      ['missing port', 'CONNECT web.whatsapp.com HTTP/1.1\r\n\r\n', 'missing_port'],
      ['double trailing dot', 'CONNECT web.whatsapp.com..:443 HTTP/1.1\r\n\r\n', 'malformed_hostname'],
      ['leading dot', 'CONNECT .whatsapp.com:443 HTTP/1.1\r\n\r\n', 'malformed_hostname'],
      ['empty middle label', 'CONNECT web..whatsapp.com:443 HTTP/1.1\r\n\r\n', 'malformed_hostname'],
      ['leading hyphen label', 'CONNECT -web.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'malformed_hostname'],
      ['trailing hyphen label', 'CONNECT web-.whatsapp.com:443 HTTP/1.1\r\n\r\n', 'malformed_hostname'],
      ['suffix bypass domain', 'CONNECT evil-whatsapp.com:443 HTTP/1.1\r\n\r\n', 'domain_not_allowed'],
      ['prefix bypass domain', 'CONNECT whatsapp.com.evil.com:443 HTTP/1.1\r\n\r\n', 'domain_not_allowed'],
      ['other public domain', 'CONNECT example.com:443 HTTP/1.1\r\n\r\n', 'domain_not_allowed'],
      ['unsupported HTTP version', 'CONNECT web.whatsapp.com:443 HTTP/2.0\r\n\r\n', 'unsupported_http_version'],
      ['bare LF framing', 'CONNECT web.whatsapp.com:443 HTTP/1.1\n\n', 'malformed_line_ending'],
      ['obs-fold header', 'CONNECT web.whatsapp.com:443 HTTP/1.1\r\nX-A: 1\r\n continued\r\n\r\n', 'malformed_header_obs_fold'],
      ['Transfer-Encoding on CONNECT', 'CONNECT web.whatsapp.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n', 'forbidden_transfer_encoding'],
      ['non-zero Content-Length', 'CONNECT web.whatsapp.com:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\n', 'forbidden_content_length'],
      ['duplicate Proxy-Authorization', 'CONNECT web.whatsapp.com:443 HTTP/1.1\r\nProxy-Authorization: Basic c2xvdC0xOmE=\r\nProxy-Authorization: Basic c2xvdC0yOmI=\r\n\r\n', 'duplicate_proxy_authorization'],
    ];

    it.each(rejectedCases)('rejects %s with 403 (%s)', (_label, rawReq, expectedReason) => {
      const result = parseConnectRequest(req(rawReq), Buffer.alloc(0));
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.status).toBe(403);
        expect(result.reason).toBe(expectedReason);
      }
    });

    it('never exposes userinfo secret in domain field', () => {
      const result = parseConnectRequest(
        req('CONNECT user:TOP_SECRET_PASS@web.whatsapp.com:443 HTTP/1.1\r\n\r\n'),
        Buffer.alloc(0),
      );
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.domain).toBeNull();
        expect(JSON.stringify(result)).not.toContain('TOP_SECRET_PASS');
      }
    });

    it('rejects pipelined duplicate CONNECT and GET requests in early data', () => {
      const header = req('CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n');
      const pipelinedConnect = req('CONNECT evil.com:443 HTTP/1.1\r\n\r\n');
      const pipelinedGet = req('GET http://evil.com/ HTTP/1.1\r\n\r\n');

      expect(looksLikePipelinedHttpRequest(pipelinedConnect)).toBe(true);
      expect(looksLikePipelinedHttpRequest(pipelinedGet)).toBe(true);

      const res1 = parseConnectRequest(header, pipelinedConnect);
      expect(res1.ok).toBe(false);
      if (!res1.ok) {
        expect(res1.status).toBe(403);
        expect(res1.reason).toBe('pipelined_request');
      }

      const res2 = parseConnectRequest(header, pipelinedGet);
      expect(res2.ok).toBe(false);
      if (!res2.ok) {
        expect(res2.status).toBe(403);
        expect(res2.reason).toBe('pipelined_request');
      }
    });

    it('rejects oversized early data with 403', () => {
      const header = req('CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n');
      const result = parseConnectRequest(header, Buffer.alloc(100, 0x16), {
        maxEarlyDataBytes: 64,
      });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.status).toBe(403);
        expect(result.reason).toBe('early_data_too_large');
      }
    });
  });

  describe('Proxy-Authorization slot attribution and optional credential verification', () => {
    it('extracts slot identity from Basic auth without storing password', () => {
      const encoded = Buffer.from('slot-2:never-log-this-secret', 'utf8').toString('base64');
      const header = req(
        `CONNECT web.whatsapp.com:443 HTTP/1.1\r\nProxy-Authorization: Basic ${encoded}\r\n\r\n`,
      );
      const result = parseConnectRequest(header, Buffer.alloc(0));
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.slot).toBe('slot-2');
        expect(JSON.stringify(result)).not.toContain('never-log-this-secret');
      }
    });

    it('enforces slotCredentials when configured', () => {
      const valid = Buffer.from('slot-1:correct-horse', 'utf8').toString('base64');
      const wrong = Buffer.from('slot-1:wrong-horse', 'utf8').toString('base64');
      const opts = { slotCredentials: { 'slot-1': 'correct-horse' } };

      const okRes = parseConnectRequest(
        req(`CONNECT web.whatsapp.com:443 HTTP/1.1\r\nProxy-Authorization: Basic ${valid}\r\n\r\n`),
        Buffer.alloc(0),
        opts,
      );
      expect(okRes.ok).toBe(true);

      const badRes = parseConnectRequest(
        req(`CONNECT web.whatsapp.com:443 HTTP/1.1\r\nProxy-Authorization: Basic ${wrong}\r\n\r\n`),
        Buffer.alloc(0),
        opts,
      );
      expect(badRes.ok).toBe(false);
      if (!badRes.ok) {
        expect(badRes.status).toBe(403);
        expect(badRes.reason).toBe('proxy_auth_invalid');
      }

      const missingRes = parseConnectRequest(
        req('CONNECT web.whatsapp.com:443 HTTP/1.1\r\n\r\n'),
        Buffer.alloc(0),
        opts,
      );
      expect(missingRes.ok).toBe(false);
      if (!missingRes.ok) {
        expect(missingRes.status).toBe(403);
        expect(missingRes.reason).toBe('proxy_auth_required');
      }
    });
  });
});
