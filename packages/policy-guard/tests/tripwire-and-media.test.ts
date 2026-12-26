import { DOCX_MIME, GatewayError, XLSX_MIME } from '@wa-mcp-gateway/core-contracts';
import { zipSync } from 'fflate';
import { describe, expect, it } from 'vitest';
import {
  MAX_AGENT_MEDIA_BYTES,
  MAX_OWNER_MEDIA_BYTES,
  assertNoOutboundSecrets,
  decodeAndValidateBase64Media,
  detectMediaMimeFromBytes,
  isValidLuhnCardNumber,
  scanOutboundText,
  validateMediaBytes,
} from '../src/index.js';

function expectGatewayError(fn: () => unknown, code: string): GatewayError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(GatewayError);
    const gw = err as GatewayError;
    expect(gw.code).toBe(code);
    return gw;
  }
  throw new Error(`Expected GatewayError('${code}') but no error was thrown`);
}

describe('Outbound Secret / PII Tripwire Scanner', () => {
  const secretSamples: readonly { readonly name: string; readonly ruleId: string; readonly secret: string }[] = [
    {
      name: 'OpenAI API key (sk-...)',
      ruleId: 'openai_api_key',
      secret: 'sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz',
    },
    {
      name: 'Anthropic API key (sk-ant-...)',
      ruleId: 'anthropic_api_key',
      secret: 'sk-ant-api03-AbCdEf1234567890GhIjKlMnOpQrSt',
    },
    {
      name: 'GitHub classic PAT (ghp_)',
      ruleId: 'github_token',
      secret: 'ghp_1234567890abcdef1234567890abcdef1234',
    },
    {
      name: 'GitHub fine-grained PAT (github_pat_)',
      ruleId: 'github_token',
      secret: 'github_pat_11ABCDEFG0123456789_abcdef1234567890ABCDEF',
    },
    {
      name: 'GitHub OAuth token (gho_)',
      ruleId: 'github_token',
      secret: 'gho_1234567890abcdef1234567890abcdef1234',
    },
    {
      name: 'GitHub server token (ghs_)',
      ruleId: 'github_token',
      secret: 'ghs_1234567890abcdef1234567890abcdef1234',
    },
    {
      name: 'AWS Access Key ID (AKIA...)',
      ruleId: 'aws_access_key_id',
      secret: 'AKIAIOSFODNN7EXAMPLE',
    },
    {
      name: 'Google API key (AIza...)',
      ruleId: 'google_api_key',
      secret: 'AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe',
    },
    {
      name: 'Slack bot token (xoxb-)',
      ruleId: 'slack_token',
      secret: 'xoxb-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx',
    },
    {
      name: 'Slack user token (xoxp-)',
      ruleId: 'slack_token',
      secret: 'xoxp-123456789012-123456789012-987654321098-abcdef123456',
    },
    {
      name: 'JWT token (eyJ...)',
      ruleId: 'jwt_token',
      secret:
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    },
    {
      name: 'PEM private key header',
      ruleId: 'pem_private_key',
      secret: '-----BEGIN RSA PRIVATE KEY-----',
    },
    {
      name: 'High-entropy Bearer token',
      ruleId: 'bearer_token',
      secret: 'Bearer 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b',
    },
    {
      name: 'password= assignment',
      ruleId: 'secret_assignment',
      secret: 'password=SuperSecretValue99',
    },
    {
      name: 'secret= assignment',
      ruleId: 'secret_assignment',
      secret: 'secret="top_secret_val_42"',
    },
    {
      name: 'api_key= assignment',
      ruleId: 'secret_assignment',
      secret: 'api_key=live_key_987654321',
    },
    {
      name: 'Luhn-valid 16-digit Visa payment card',
      ruleId: 'payment_card_luhn',
      secret: '4532-0151-1283-0366',
    },
    {
      name: 'Luhn-valid 15-digit Amex payment card',
      ruleId: 'payment_card_luhn',
      secret: '3782 822463 10005',
    },
    {
      name: 'Luhn-valid 13-digit card',
      ruleId: 'payment_card_luhn',
      secret: '4111111111119',
    },
    {
      name: 'Luhn-valid 19-digit card',
      ruleId: 'payment_card_luhn',
      secret: '4000000000000000006',
    },
  ];

  it('blocks every required secret/PII pattern and NEVER echoes matched secret values', () => {
    for (const sample of secretSamples) {
      const payload = `Here is the info: ${sample.secret} please check`;
      const result = scanOutboundText(payload);

      expect(result.blocked, `Expected ${sample.name} to be blocked`).toBe(true);
      expect(result.ruleIds, `Expected ${sample.name} to match ${sample.ruleId}`).toContain(
        sample.ruleId,
      );

      // Verify zero secret leakage in return object and GatewayError envelope
      expect(JSON.stringify(result)).not.toContain(sample.secret);

      const err = expectGatewayError(() => {
        assertNoOutboundSecrets(payload);
      }, 'ERR_SECRET_TRIPWIRE');
      expect(JSON.stringify(err.toEnvelope())).not.toContain(sample.secret);
      expect(err.details?.ruleIds).toContain(sample.ruleId);
    }
  });

  it('scans caption and fileName as well as text', () => {
    expectGatewayError(() => {
      assertNoOutboundSecrets({
        text: 'Normal greeting',
        caption: 'Attached AKIAIOSFODNN7EXAMPLE',
      });
    }, 'ERR_SECRET_TRIPWIRE');

    expectGatewayError(() => {
      assertNoOutboundSecrets({
        text: 'Normal greeting',
        fileName: 'ghp_1234567890abcdef1234567890abcdef1234.pdf',
      });
    }, 'ERR_SECRET_TRIPWIRE');
  });

  it('validates Luhn accurately and avoids false positives on benign messages, invalid Luhn, and low-entropy strings', () => {
    expect(isValidLuhnCardNumber('4532015112830366')).toBe(true);
    expect(isValidLuhnCardNumber('4532015112830367')).toBe(false); // bad check digit
    expect(isValidLuhnCardNumber('0000000000000000')).toBe(false); // degenerate all-zeros
    expect(isValidLuhnCardNumber('123456789012')).toBe(false); // 12 digits (too short)
    expect(isValidLuhnCardNumber('40000000000000000002')).toBe(false); // 20 digits (too long)

    const benignMessages = [
      'Hi Alice, can we move our meeting to 3:30 PM tomorrow?',
      'Order reference #4532015112830367 is ready for pickup.', // invalid Luhn
      'Tracking ID 0000000000000000 confirmed.', // degenerate zeros
      'Bearer aaaaaaaaaaaaaaaaaaaaaaaa is not a real token.', // zero entropy
      'Check out https://example.com/docs/getting-started',
    ];

    for (const msg of benignMessages) {
      const result = scanOutboundText(msg);
      expect(result, `Expected benign message to pass: ${msg}`).toEqual({
        blocked: false,
        ruleIds: [],
      });
      expect(() => {
        assertNoOutboundSecrets(msg);
      }).not.toThrow();
    }
  });

  it.each([
    'Operación autorizada. API_KEY: [REDACTED]; rotación completa.',
    'API_KEY: [REDACTED].',
    'api_key: «redacted-secret»!',
    'password: «redacted»?',
    'password: ***',
    'api_key: ****.',
    'secret=«redacted»',
    'API_KEY: "[REDACTED]"',
    "API_KEY: '«redacted-secret»'",
    'password: "***"',
    'password=***',
    'password=***; next',
    'password=***\t',
    'password=*** synthetic-tail',
    'password="***"!',
    'password: **** ok',
    'password=*** foo',
    'password: [REDACTED]   ',
    'API_KEY: [REDACTED]\t; rotación completa.',
    'API_KEY: [REDACTED];\nrotación completa.',
    'password="[REDACTED]" , next',
    'password="[REDACTED]",',
    'El filtro leía API_KEY: [REDACTED] como una asignación real. Es beta pública.',
    'It read `API_KEY=[REDACTED]` as a real assignment, twice.',
    'password: «redacted» en los registros\nlisto',
  ])('allows explicit masks (%#)', (payload) => {
    expect(scanOutboundText(payload)).toEqual({ blocked: false, ruleIds: [] });
    expect(() => {
      assertNoOutboundSecrets(payload);
    }).not.toThrow();
  });

  const blockedCases: [string, string[], string?][] = [
    ['API_KEY: prefix[REDACTED]', ['secret_assignment']],
    ['API_KEY: [REDACTED]suffix', ['secret_assignment']],
    ['API_KEY: [REDACTED', ['secret_assignment']],
    ['API_KEY: ****x', ['secret_assignment']],
    ['API_KEY: actualizado', ['secret_assignment']],
    ['password="[REDACTED]"tail', ['secret_assignment']],
    ['password=[REDACTED]"tail', ['secret_assignment']],
    ['password="[REDACTED]".suffix', ['secret_assignment']],
    ['password=[REDACTED] synthetic-tail', ['secret_assignment']],
    ['password: [REDACTED] synthetic-tail', ['secret_assignment']],
    ['password="[REDACTED]"!', ['secret_assignment']],
    ['API_KEY: "[REDACTED]"!', ['secret_assignment']],
    ['password=[REDACTED],synthetic-tail', ['secret_assignment']],
    ['password="[REDACTED]";synthetic-tail', ['secret_assignment']],
    ['secret=pwd =synthetic-tail', ['secret_assignment']],
    ['secret=pwd\n=synthetic-tail', ['secret_assignment']],
    ['password=***!', ['secret_assignment']],
    ['password=[REDACTED].', ['secret_assignment']],
    ['API_KEY: "[REDACTED] extra"', ['secret_assignment']],
    ['API_KEY: "[REDACTED]."', ['secret_assignment']],
    ['API_KEY: [REDACTED]; password=synthetic-second-value', ['secret_assignment'], 'synthetic-second-value'],
    ['API_KEY: [REDACTED]\n-----BEGIN PRIVATE KEY-----', ['pem_private_key']],
    ['password: [REDACTED] como hunter2 en producción', ['secret_assignment']],
    ['password: [REDACTED] as CorrectHorse battery staple', ['secret_assignment']],
    ['password: [REDACTED] correct horse battery', ['secret_assignment']],
    ['password: [REDACTED] como synthetic', ['secret_assignment']],
    ['password=[REDACTED] as a real assignment', ['secret_assignment']],
    ['password: prefix[REDACTED] as a real assignment', ['secret_assignment']],
    ['`password: [REDACTED]`synthetic-tail', ['secret_assignment']],
    ['password: [REDACTED] como una clave real, password=synthetic-value', ['secret_assignment'], 'synthetic-value'],
  ];
  it.each(blockedCases)('blocks invalid masks and real secrets (%#)', (payload, ruleIds, leaked) => {
    const result = scanOutboundText(payload);
    expect(result).toEqual({ blocked: true, ruleIds });
    if (leaked !== undefined) expect(JSON.stringify(result)).not.toContain(leaked);
    const err = expectGatewayError(() => {
      assertNoOutboundSecrets(payload);
    }, 'ERR_SECRET_TRIPWIRE');
    expect(err.details?.ruleIds).toEqual(ruleIds);
    if (leaked !== undefined) expect(JSON.stringify(err.toEnvelope())).not.toContain(leaked);
  });

  it.each(['text', 'caption', 'fileName'] as const)('scans %s for real assignments', (field) => {
    const masked = {
      text: 'API_KEY: [REDACTED]',
      caption: 'password: «redacted»',
      fileName: 'secret=****',
    };
    expect(() => {
      assertNoOutboundSecrets(masked);
    }).not.toThrow();
    const value = 'synthetic-field-value';
    const err = expectGatewayError(
      () => {
        assertNoOutboundSecrets({ ...masked, [field]: `password=${value}` });
      },
      'ERR_SECRET_TRIPWIRE',
    );
    expect(err.details?.ruleIds).toEqual(['secret_assignment']);
    expect(JSON.stringify(err.toEnvelope())).not.toContain(value);
  });

  it.each([
    'Link: https://www.example.com/systems/2026/12/24/memory-giant-sk-hynix-earmarks-10b-for-ai-expansion/5318424',
    '(https://example.com/sk-hynix-earmarks-10b-for-ai-expansion?ref=x)',
  ])('allows a word slug that starts with sk- in a link path (%#)', (payload) => {
    expect(scanOutboundText(payload)).toEqual({ blocked: false, ruleIds: [] });
  });

  it.each([
    'sk-hynix-earmarks-10b-for-ai-expansion',
    'https://example.com/?key=sk-hynix-earmarks-10b-for-ai-expansion',
    'https://example.com/#sk-hynix-earmarks-10b-for-ai-expansion',
    'https://example.com/sk-proj-hynix-earmarks-for-expansion',
    'https://example.com/sk-hynix-AbCdEf1234567890GhIjKlMn',
    'https://example.com/sk-0a1b2c3d4e5f60718293a4b5c6d7e8f9',
    'https://example.com/sk-hynix-earmarks-10b-for-ai-expansion sk-AbCdEf1234567890GhIjKlMnOpQrStUv',
  ])('still blocks sk- keys in and around links (%#)', (payload) => {
    expect(scanOutboundText(payload)).toEqual({ blocked: true, ruleIds: ['openai_api_key'] });
  });

  it('allows a list of four-digit numbers with a Luhn match in the middle', () => {
    expect(scanOutboundText('2019 4111 1111 1111 1111 2021').blocked).toBe(false);
  });

  it('allows valid standalone ISO date pairs without matching a payment card', () => {
    const payloads = [
      'Operación completada. Fechas: 2026-12-21 2026-12-25.',
      'Fechas: 2024-02-29 2026-01-08.',
      'Fechas: 2024-01-15 2024-02-20 2024-03-01.',
    ];
    for (const payload of payloads) {
      expect(scanOutboundText(payload)).toEqual({ blocked: false, ruleIds: [] });
      expect(() => {
        assertNoOutboundSecrets(payload);
      }).not.toThrow();
    }
  });

  it.each([
    'parte 1/5 verificada: https://x.com/example/status/2000000000000000008',
    'https://x.com/example/status/2000000000000000008.\nListo',
    '(https://x.com/example/status/2000000000000000008)',
  ])('allows an exact X post link whose ID passes Luhn (%#)', (payload) => {
    expect(scanOutboundText(payload)).toEqual({ blocked: false, ruleIds: [] });
  });

  it.each([
    '1797884400003',
    'Operación autorizada. Referencia: 1797884400003',
    'https://example.com/ref/1797884400003',
    'https://example.com/api?ref=1797884400003',
    '2026122120261225',
    'Referencia: 2026122120261225',
    'Fechas: 2026-13-04 2026-12-25.',
    'Fechas: 2026-12-21 2026-12-33.',
    'Fechas: 2026-02-29 2026-01-06.',
    'Fechas: 2026-12-21 2026-12-25. Tarjeta: 4111111111111111.',
    '2 ' + '4' + '1'.repeat(15),
    '4111 1111 1111 1111 123',
    '12 4111-1111-1111-1111',
    '7 3782 822463 10005',
    'Fechas: 2024-01-15 2024-02-20 2024-03-01. 4111111111111111',
    'Operación completada. Fechas: 2026-12-21 2026-12-25. Referencia: 1797884400003.',
    'Fechas: 2026-12-21 2026-12-25x.',
    'x2026-12-21 2026-12-25.',
    '2000000000000000008',
    'https://x.com/example/status/4111111111111111',
    'https://x.com/example/status/6000000000000000004',
    'https://x.com/4111111111111111/status/2000000000000000008',
    'https://x.com/example/status/2000000000000000008 4111 1111 1111 1111',
    'https://x.com/example/status/2000000000000000008/4111111111111111',
    'https://x.com/example/status/2000000000000000008?ref=1',
    'https://x.com.example.com/example/status/2000000000000000008',
    'https://example.com/?u=https://x.com/example/status/2000000000000000008',
    'http://x.com/example/status/2000000000000000008',
  ])('blocks Luhn payment card matches (%#)', (payload) => {
    const result = scanOutboundText(payload);
    expect(result).toEqual({ blocked: true, ruleIds: ['payment_card_luhn'] });
    const err = expectGatewayError(() => {
      assertNoOutboundSecrets(payload);
    }, 'ERR_SECRET_TRIPWIRE');
    expect(err.details?.ruleIds).toEqual(['payment_card_luhn']);
  });
});

describe('Strict Media Magic-Byte, MIME Allowlist & Size Validator', () => {
  const validFixtures: Readonly<Record<string, Uint8Array>> = {
    'application/pdf': Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n', 'ascii'),
    'image/png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]),
    'image/jpeg': Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]),
    'image/webp': Buffer.from([
      0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38,
    ]),
    'audio/ogg': Buffer.from([0x4f, 0x67, 0x67, 0x53, 0x00, 0x02, 0x00, 0x00]),
  };

  it('accepts allowlisted single-signature files when magic bytes match', () => {
    for (const [mime, bytes] of Object.entries(validFixtures)) {
      expect(detectMediaMimeFromBytes(bytes)).toBe(mime);
      const res = validateMediaBytes({
        bytes,
        declaredMimeType: mime,
        actor: 'agent',
      });
      expect(res.valid).toBe(true);
      expect(res.mimeType).toBe(mime);
      expect(res.sizeBytes).toBe(bytes.byteLength);
      expect(res.sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('requires an MP4 brand, nonempty media and a video handler in a valid track', () => {
    function box(type: string, data: Buffer): Buffer {
      const header = Buffer.alloc(8);
      header.writeUInt32BE(data.length + 8);
      header.write(type, 4);
      return Buffer.concat([header, data]);
    }
    const track = (type: string) => {
      const handler = Buffer.alloc(24);
      handler.write(type, 8);
      return box('moov', box('trak', box('mdia', box('hdlr', handler))));
    };
    const file = box('ftyp', Buffer.from('isom0000mp42'));
    const video = track('vide');
    const media = box('mdat', Buffer.from([1, 2]));
    const valid = Buffer.concat([file, media, video]);
    expect(detectMediaMimeFromBytes(valid)).toBe('video/mp4');
    for (const invalid of [
      file, valid.subarray(0, -1), Buffer.concat([file, video]),
      Buffer.concat([box('ftyp', Buffer.from('qt  0000')), media, video]),
      Buffer.concat([file, media, track('soun')]),
    ]) expect(detectMediaMimeFromBytes(invalid)).toBeNull();
  });

  it.each([
    [DOCX_MIME, 'word/document.xml', 'wordprocessingml.document'],
    [XLSX_MIME, 'xl/workbook.xml', 'spreadsheetml.sheet'],
  ] as const)('requires a bounded non-macro OOXML package for %s', (mime, main, type) => {
    const manifest = Buffer.from(
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      `<Override PartName="/${main}" ContentType="application/vnd.openxmlformats-officedocument.${type}.main+xml"/></Types>`,
    );
    const parts = { '_rels/.rels': Buffer.from('<Relationships/>'), [main]: Buffer.from('<root/>') };
    const files = { ...parts, '[Content_Types].xml': manifest };
    const valid = zipSync(files);
    expect(detectMediaMimeFromBytes(valid)).toBe(mime);
    expect(detectMediaMimeFromBytes(zipSync(files, { level: 0 }))).toBe(mime);
    expectGatewayError(() => validateMediaBytes({
      bytes: valid, declaredMimeType: mime === DOCX_MIME ? XLSX_MIME : DOCX_MIME, actor: 'agent',
    }), 'ERR_MEDIA_INVALID');
    const encrypted = valid.slice();
    encrypted[6] = 1;
    for (const invalid of [
      encrypted, valid.subarray(0, -1), zipSync(parts), zipSync({ 'file.txt': manifest }),
      zipSync({ ...files, 'word/vbaProject.bin': Buffer.from('macro') }),
      zipSync({ ...files, '../side': manifest }),
      zipSync({ ...files, 'word//part': manifest }),
      zipSync({ ...files, 'C:/part': manifest }),
      zipSync({ '[Content_Types].xml': manifest, '_rels/.rels': manifest, [main.toUpperCase()]: Buffer.alloc(0) }),
      zipSync({ ...files, '[Content_Types].xml': Buffer.alloc(262145) }),
      zipSync({ ...files, '[Content_Types].xml': Buffer.from(manifest.toString().replace(type, 'macroEnabled')) }),
    ]) expect(detectMediaMimeFromBytes(invalid)).toBeNull();
  });

  it('rejects text/plain, unknown MIMEs, empty buffers, and spoofed magic bytes with ERR_MEDIA_INVALID', () => {
    const plainBytes = Buffer.from('Hello plain text secret', 'utf8');

    // text/plain rejected for both agent and owner
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: plainBytes,
          declaredMimeType: 'text/plain',
          actor: 'agent',
        }),
      'ERR_MEDIA_INVALID',
    );
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: plainBytes,
          declaredMimeType: 'text/plain',
          actor: 'owner',
        }),
      'ERR_MEDIA_INVALID',
    );

    // Plaintext bytes spoofing application/pdf
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: plainBytes,
          declaredMimeType: 'application/pdf',
          actor: 'agent',
        }),
      'ERR_MEDIA_INVALID',
    );

    // PNG bytes spoofing image/jpeg
    const pngBytes = validFixtures['image/png'];
    if (pngBytes === undefined) {
      throw new Error('Missing png fixture');
    }
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: pngBytes,
          declaredMimeType: 'image/jpeg',
          actor: 'agent',
        }),
      'ERR_MEDIA_INVALID',
    );

    // RIFF+AVI spoofing image/webp
    const fakeRiff = Buffer.from('RIFF\x24\x00\x00\x00AVI ', 'ascii');
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: fakeRiff,
          declaredMimeType: 'image/webp',
          actor: 'agent',
        }),
      'ERR_MEDIA_INVALID',
    );

    // Empty payload
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: new Uint8Array(0),
          declaredMimeType: 'application/pdf',
          actor: 'agent',
        }),
      'ERR_MEDIA_INVALID',
    );
  });

  it('enforces exact 4 MiB agent cap and 64 MiB owner cap with ERR_MEDIA_TOO_LARGE', () => {
    const pdfHeader = Buffer.from('%PDF-1.7\n', 'ascii');

    // Exact 4 MiB succeeds for agent
    const exact4MiB = Buffer.alloc(MAX_AGENT_MEDIA_BYTES, 0x20);
    pdfHeader.copy(exact4MiB, 0);
    expect(
      validateMediaBytes({
        bytes: exact4MiB,
        declaredMimeType: 'application/pdf',
        actor: 'agent',
      }).sizeBytes,
    ).toBe(MAX_AGENT_MEDIA_BYTES);

    // 4 MiB + 1 byte fails for agent with ERR_MEDIA_TOO_LARGE
    const over4MiB = Buffer.alloc(MAX_AGENT_MEDIA_BYTES + 1, 0x20);
    pdfHeader.copy(over4MiB, 0);
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: over4MiB,
          declaredMimeType: 'application/pdf',
          actor: 'agent',
        }),
      'ERR_MEDIA_TOO_LARGE',
    );

    // 4 MiB + 1 byte succeeds for owner
    expect(
      validateMediaBytes({
        bytes: over4MiB,
        declaredMimeType: 'application/pdf',
        actor: 'owner',
      }).sizeBytes,
    ).toBe(MAX_AGENT_MEDIA_BYTES + 1);

    // Exact 64 MiB succeeds for owner
    const exact64MiB = Buffer.alloc(MAX_OWNER_MEDIA_BYTES, 0x20);
    pdfHeader.copy(exact64MiB, 0);
    expect(
      validateMediaBytes({
        bytes: exact64MiB,
        declaredMimeType: 'application/pdf',
        actor: 'owner',
      }).sizeBytes,
    ).toBe(MAX_OWNER_MEDIA_BYTES);

    // 64 MiB + 1 byte fails for owner with ERR_MEDIA_TOO_LARGE
    const over64MiB = Buffer.alloc(MAX_OWNER_MEDIA_BYTES + 1, 0x20);
    pdfHeader.copy(over64MiB, 0);
    expectGatewayError(
      () =>
        validateMediaBytes({
          bytes: over64MiB,
          declaredMimeType: 'application/pdf',
          actor: 'owner',
        }),
      'ERR_MEDIA_TOO_LARGE',
    );
  });

  it('keeps the outbound Ogg limit at 4 MiB across base64 decoding', () => {
    const audio = Buffer.alloc(MAX_AGENT_MEDIA_BYTES + 1);
    audio.write('OggS');
    const stage = (bytes: Buffer) => decodeAndValidateBase64Media({
      contentBase64: bytes.toString('base64'), declaredMimeType: 'audio/ogg', actor: 'agent',
    });
    expect(stage(audio.subarray(0, -1)).sizeBytes).toBe(MAX_AGENT_MEDIA_BYTES);
    expectGatewayError(() => stage(audio), 'ERR_MEDIA_TOO_LARGE');
  });

  it('decodes and validates base64 media payloads strictly', () => {
    const pdfBytes = validFixtures['application/pdf'];
    if (pdfBytes === undefined) {
      throw new Error('Missing pdf fixture');
    }
    const decoded = decodeAndValidateBase64Media({
      contentBase64: Buffer.from(pdfBytes).toString('base64'),
      declaredMimeType: 'application/pdf',
      actor: 'agent',
    });
    expect(decoded.mimeType).toBe('application/pdf');
    expect(decoded.bytes.byteLength).toBe(pdfBytes.byteLength);

    expectGatewayError(
      () =>
        decodeAndValidateBase64Media({
          contentBase64: '!!!not-valid-base64!!!',
          declaredMimeType: 'application/pdf',
          actor: 'agent',
        }),
      'ERR_MEDIA_INVALID',
    );
  });
});
