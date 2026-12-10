import {
  GatewayError,
  WEBAUTHN_COSE_ALGORITHMS,
  type WebAuthnAssertion,
  type WebAuthnCoseAlgorithm,
} from '@wa-mcp-gateway/core-contracts';
import {
  createHash,
  createPublicKey,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { isIP } from 'node:net';

export const WEBAUTHN_FLAG_UP = 0x01;
export const WEBAUTHN_FLAG_UV = 0x04;
export const WEBAUTHN_FLAG_BE = 0x08;
export const WEBAUTHN_FLAG_BS = 0x10;
export const WEBAUTHN_FLAG_AT = 0x40;
export const WEBAUTHN_FLAG_ED = 0x80;

const MIN_AUTHENTICATOR_DATA_BYTES = 37;
const MIN_RSA_MODULUS_BITS = 2048;
const MAX_UINT32 = 0xffffffff;

const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL_REGEX = /^[A-Za-z0-9_-]+={0,2}$/;
const DNS_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface ParsedPasskeySpki {
  readonly keyObject: KeyObject;
  readonly spkiDer: Buffer;
  readonly spkiSha256Hex: string;
}

export interface VerifyWebAuthnAssertionInput {
  readonly assertion: WebAuthnAssertion;
  readonly expectedCredentialId: string;
  readonly expectedChallenge: string;
  readonly expectedRpId: string;
  readonly allowedOrigins: readonly string[];
  readonly publicKeySpkiBase64: string;
  readonly coseAlgorithm: WebAuthnCoseAlgorithm;
  readonly storedSignCount: number;
  readonly requireDeviceBound?: boolean;
}

export interface VerifiedWebAuthnAssertionResult {
  readonly verified: true;
  readonly acr: 'phishing_resistant';
  readonly newSignCount: number;
  readonly backupEligible: boolean;
  readonly backupState: boolean;
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.byteLength !== bufB.byteLength) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function decodeStrictBase64(input: string, field: string): Buffer {
  if (input.length === 0 || input.length % 4 === 1 || !BASE64_REGEX.test(input)) {
    throw new GatewayError('ERR_VALIDATION', `Invalid base64 encoding for ${field}`, { field });
  }
  const decoded = Buffer.from(input, 'base64');
  if (decoded.byteLength === 0) {
    throw new GatewayError('ERR_VALIDATION', `Decoded ${field} must not be empty`, { field });
  }
  return decoded;
}

function decodeStrictBase64Url(input: string, field: string): Buffer {
  if (input.length === 0 || input.length % 4 === 1 || !BASE64URL_REGEX.test(input)) {
    throw new GatewayError('ERR_STEP_UP_INVALID', `Invalid base64url encoding for ${field}`);
  }
  const decoded = Buffer.from(input, 'base64url');
  if (decoded.byteLength === 0) {
    throw new GatewayError('ERR_STEP_UP_INVALID', `Decoded ${field} must not be empty`);
  }
  return decoded;
}

/**
 * Validates that `sig` is a strictly well-formed ASN.1 DER `Ecdsa-Sig-Value`
 * (`SEQUENCE { r INTEGER, s INTEGER }`) with minimal integer encoding and no trailing bytes.
 * Rejects raw IEEE P1363 signatures and malformed DER encodings (L1).
 */
function isStrictDerEcdsaSignature(sig: Buffer): boolean {
  if (sig.byteLength < 8 || sig[0] !== 0x30) {
    return false;
  }

  let offset = 1;
  const seqLenByte = sig[offset];
  if (seqLenByte === undefined) {
    return false;
  }
  let seqLen: number;
  if ((seqLenByte & 0x80) === 0) {
    seqLen = seqLenByte;
    offset += 1;
  } else if (seqLenByte === 0x81) {
    const nextByte = sig[offset + 1];
    if (nextByte === undefined || nextByte < 0x80) {
      return false;
    }
    seqLen = nextByte;
    offset += 2;
  } else {
    return false;
  }

  if (offset + seqLen !== sig.byteLength) {
    return false;
  }

  const readDerInteger = (start: number): number | null => {
    if (start + 2 > sig.byteLength || sig[start] !== 0x02) {
      return null;
    }
    const intLen = sig[start + 1];
    if (intLen === undefined || intLen === 0 || (intLen & 0x80) !== 0) {
      return null;
    }
    const valueStart = start + 2;
    const valueEnd = valueStart + intLen;
    if (valueEnd > sig.byteLength) {
      return null;
    }
    const firstByte = sig[valueStart];
    if (firstByte === undefined || (firstByte & 0x80) !== 0) {
      return null;
    }
    if (intLen > 1 && firstByte === 0x00) {
      const secondByte = sig[valueStart + 1];
      if (secondByte === undefined || (secondByte & 0x80) === 0) {
        return null;
      }
    }
    return valueEnd;
  };

  const afterR = readDerInteger(offset);
  if (afterR === null) {
    return false;
  }
  const afterS = readDerInteger(afterR);
  return afterS === sig.byteLength;
}

/**
 * Parses a base64-encoded SubjectPublicKeyInfo (SPKI) DER public key and enforces strict
 * key/algorithm consistency against the declared WebAuthn COSE algorithm (L1):
 * - `-7` (ES256): EC P-256 (`prime256v1`)
 * - `-8` (EdDSA): Ed25519
 * - `-257` (RS256): RSA with modulus >= 2048 bits
 */
export function parseAndValidatePasskeySpki(
  publicKeySpkiBase64: string,
  coseAlgorithm: WebAuthnCoseAlgorithm,
): ParsedPasskeySpki {
  if (!(WEBAUTHN_COSE_ALGORITHMS as readonly number[]).includes(coseAlgorithm)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Unsupported WebAuthn COSE algorithm: ${String(coseAlgorithm)}`,
      { field: 'coseAlgorithm' },
    );
  }

  const spkiDer = decodeStrictBase64(publicKeySpkiBase64, 'publicKeySpkiBase64');

  let keyObject: KeyObject;
  try {
    keyObject = createPublicKey({
      key: spkiDer,
      format: 'der',
      type: 'spki',
    });
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Invalid SPKI DER public key', {
      field: 'publicKeySpkiBase64',
    });
  }

  if (coseAlgorithm === -7) {
    if (
      keyObject.asymmetricKeyType !== 'ec' ||
      keyObject.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'COSE algorithm -7 (ES256) requires an EC P-256 (prime256v1) SPKI public key',
        { field: 'publicKeySpkiBase64', coseAlgorithm },
      );
    }
  } else if (coseAlgorithm === -8) {
    if (keyObject.asymmetricKeyType !== 'ed25519') {
      throw new GatewayError(
        'ERR_VALIDATION',
        'COSE algorithm -8 (EdDSA) requires an Ed25519 SPKI public key',
        { field: 'publicKeySpkiBase64', coseAlgorithm },
      );
    }
  } else {
    const modulusLength = keyObject.asymmetricKeyDetails?.modulusLength ?? 0;
    const publicExponent = keyObject.asymmetricKeyDetails?.publicExponent;
    if (
      keyObject.asymmetricKeyType !== 'rsa' ||
      modulusLength < MIN_RSA_MODULUS_BITS ||
      publicExponent !== 65537n
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `COSE algorithm -257 (RS256) requires an RSA SPKI public key with modulus >= ${MIN_RSA_MODULUS_BITS} bits and public exponent 65537`,
        { field: 'publicKeySpkiBase64', coseAlgorithm },
      );
    }
  }

  const spkiSha256Hex = createHash('sha256').update(spkiDer).digest('hex');
  return {
    keyObject,
    spkiDer,
    spkiSha256Hex,
  };
}

/**
 * Validates and normalizes a WebAuthn Relying Party ID (`rpId`):
 * - Lowercase trimmed DNS hostname or `'localhost'`.
 * - Rejects IP literals (IPv4 including `127.0.0.1` and IPv6), schemes, ports, paths, whitespace.
 * - When `allowedRpIds` is provided, requires an exact match against the allowed list.
 */
export function validatePasskeyRpId(
  rpId: string,
  allowedRpIds?: readonly string[],
): string {
  const normalized = rpId.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 255) {
    throw new GatewayError('ERR_VALIDATION', 'WebAuthn rpId must be 1 to 255 characters', {
      field: 'rpId',
    });
  }
  if (
    /\s/.test(normalized) ||
    normalized.includes('://') ||
    normalized.includes(':') ||
    normalized.includes('/') ||
    normalized.includes('?') ||
    normalized.includes('#') ||
    normalized.includes('@') ||
    normalized.includes('[') ||
    normalized.includes(']')
  ) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'WebAuthn rpId must be a bare hostname without scheme, port, path, or whitespace',
      { field: 'rpId' },
    );
  }
  if (isIP(normalized) !== 0) {
    throw new GatewayError('ERR_VALIDATION', 'WebAuthn rpId must not be an IP address literal', {
      field: 'rpId',
    });
  }

  if (normalized !== 'localhost') {
    if (
      normalized.startsWith('.') ||
      normalized.endsWith('.') ||
      normalized.includes('..') ||
      !normalized.includes('.')
    ) {
      throw new GatewayError(
        'ERR_VALIDATION',
        'WebAuthn rpId must be localhost or a valid multi-label DNS hostname',
        { field: 'rpId' },
      );
    }
    const labels = normalized.split('.');
    for (const label of labels) {
      if (!DNS_LABEL_REGEX.test(label)) {
        throw new GatewayError('ERR_VALIDATION', 'WebAuthn rpId contains an invalid DNS label', {
          field: 'rpId',
        });
      }
    }
    const tld = labels[labels.length - 1] ?? '';
    if (/^\d+$/.test(tld)) {
      throw new GatewayError('ERR_VALIDATION', 'WebAuthn rpId must not be a numeric IP literal', {
        field: 'rpId',
      });
    }
  }

  if (allowedRpIds !== undefined) {
    const normalizedAllowed = allowedRpIds.map((entry) => entry.trim().toLowerCase());
    if (!normalizedAllowed.includes(normalized)) {
      throw new GatewayError('ERR_VALIDATION', 'WebAuthn rpId is not in the allowed rpId list', {
        field: 'rpId',
      });
    }
  }

  return normalized;
}

/**
 * Computes the deterministic WebAuthn step-up challenge:
 * `base64url(sha256("wa-stepup:" + challengeId + ":" + challengeNonce + ":" + opHash))`.
 */
export function computeWebAuthnStepUpChallenge(
  challengeId: string,
  challengeNonce: string,
  opHash: string,
): string {
  if (challengeId.length === 0 || challengeNonce.length === 0 || opHash.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'challengeId, challengeNonce, and opHash must be non-empty strings',
    );
  }
  return createHash('sha256')
    .update(`wa-stepup:${challengeId}:${challengeNonce}:${opHash}`, 'utf8')
    .digest('base64url');
}

/**
 * Computes the deterministic WebAuthn Proof-of-Possession (PoP) enrollment challenge:
 * `base64url(sha256("wa-pop:" + popChallengeId + ":" + popNonce + ":" + publicKeySpkiSha256))`.
 */
export function computeWebAuthnPopChallenge(
  popChallengeId: string,
  popNonce: string,
  publicKeySpkiSha256: string,
): string {
  if (popChallengeId.length === 0 || popNonce.length === 0 || publicKeySpkiSha256.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'popChallengeId, popNonce, and publicKeySpkiSha256 must be non-empty strings',
    );
  }
  return createHash('sha256')
    .update(`wa-pop:${popChallengeId}:${popNonce}:${publicKeySpkiSha256}`, 'utf8')
    .digest('base64url');
}

/**
 * Verifies a WebAuthn `webauthn.get` assertion strictly using `node:crypto` (zero external deps):
 * - Constant-time `rawId`, `challenge`, and `rpIdHash` checks
 * - Exact `origin` string match against `allowedOrigins` (no port wildcards)
 * - `UP=1`, `UV=1`, `AT=0` flags, `BE`/`BS` extraction, optional `requireDeviceBound` check
 * - Monotonic `signCount` enforcement (allowing `0 -> 0` for synced passkeys)
 * - Strict DER-only ECDSA verification for ES256 (`-7`), Ed25519 (`-8`), and RSA >= 2048 (`-257`)
 */
export function verifyWebAuthnAssertion(
  input: VerifyWebAuthnAssertionInput,
): VerifiedWebAuthnAssertionResult {
  const normalizedRpId = validatePasskeyRpId(input.expectedRpId);
  if (
    !Number.isInteger(input.storedSignCount) ||
    input.storedSignCount < 0 ||
    input.storedSignCount > MAX_UINT32
  ) {
    throw new GatewayError('ERR_VALIDATION', 'storedSignCount must be an unsigned 32-bit integer', {
      field: 'storedSignCount',
    });
  }
  if (input.allowedOrigins.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'allowedOrigins must contain at least one exact origin', {
      field: 'allowedOrigins',
    });
  }
  if (input.expectedCredentialId.length === 0 || input.expectedChallenge.length === 0) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'expectedCredentialId and expectedChallenge must be non-empty strings',
    );
  }

  const { keyObject } = parseAndValidatePasskeySpki(input.publicKeySpkiBase64, input.coseAlgorithm);

  if (!timingSafeStringEqual(input.assertion.rawId, input.expectedCredentialId)) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn credential rawId mismatch');
  }

  const clientDataRawBuf = decodeStrictBase64Url(input.assertion.clientDataJSON, 'clientDataJSON');
  let clientData: unknown;
  try {
    clientData = JSON.parse(clientDataRawBuf.toString('utf8'));
  } catch {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Malformed WebAuthn clientDataJSON');
  }
  if (typeof clientData !== 'object' || clientData === null || Array.isArray(clientData)) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn clientDataJSON must be a JSON object');
  }

  const record = clientData as Record<string, unknown>;
  if (record.type !== 'webauthn.get') {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn clientDataJSON type must be webauthn.get');
  }
  if (
    typeof record.challenge !== 'string' ||
    !timingSafeStringEqual(record.challenge, input.expectedChallenge)
  ) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn clientDataJSON challenge mismatch');
  }
  if (record.crossOrigin !== undefined && typeof record.crossOrigin !== 'boolean') {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Invalid WebAuthn clientDataJSON crossOrigin');
  }
  if (record.crossOrigin === true) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Cross-origin WebAuthn assertions are forbidden');
  }
  if (typeof record.origin !== 'string' || !input.allowedOrigins.includes(record.origin)) {
    throw new GatewayError(
      'ERR_STEP_UP_INVALID',
      'WebAuthn clientDataJSON origin is not in allowedOrigins',
    );
  }

  const authDataBuf = decodeStrictBase64Url(input.assertion.authenticatorData, 'authenticatorData');
  if (authDataBuf.byteLength < MIN_AUTHENTICATOR_DATA_BYTES) {
    throw new GatewayError(
      'ERR_STEP_UP_INVALID',
      'WebAuthn authenticatorData must be at least 37 bytes',
    );
  }

  const rpIdHash = authDataBuf.subarray(0, 32);
  const expectedRpIdHash = createHash('sha256').update(normalizedRpId, 'utf8').digest();
  if (!timingSafeEqual(rpIdHash, expectedRpIdHash)) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn rpIdHash mismatch');
  }

  const flags = authDataBuf[32];
  if (flags === undefined) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Missing WebAuthn authenticatorData flags');
  }
  if ((flags & WEBAUTHN_FLAG_UP) !== WEBAUTHN_FLAG_UP) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn User Presence (UP) flag must be set');
  }
  if ((flags & WEBAUTHN_FLAG_UV) !== WEBAUTHN_FLAG_UV) {
    throw new GatewayError(
      'ERR_STEP_UP_INVALID',
      'WebAuthn User Verification (UV) flag must be set',
    );
  }
  if ((flags & WEBAUTHN_FLAG_AT) !== 0) {
    throw new GatewayError(
      'ERR_STEP_UP_INVALID',
      'WebAuthn Attested Credential Data (AT) flag must not be set on assertions',
    );
  }

  const backupEligible = (flags & WEBAUTHN_FLAG_BE) !== 0;
  const backupState = (flags & WEBAUTHN_FLAG_BS) !== 0;
  if (backupState && !backupEligible) {
    throw new GatewayError(
      'ERR_STEP_UP_INVALID',
      'WebAuthn authenticatorData has invalid flag combination: BS=1 requires BE=1',
    );
  }

  const newSignCount = authDataBuf.readUInt32BE(33);
  if (
    (input.storedSignCount > 0 || newSignCount > 0) &&
    newSignCount <= input.storedSignCount
  ) {
    throw new GatewayError(
      'ERR_STEP_UP_INVALID',
      'WebAuthn authenticator signCount did not advance monotonically',
    );
  }

  const sigBuf = decodeStrictBase64Url(input.assertion.signature, 'signature');
  const clientDataHash = createHash('sha256').update(clientDataRawBuf).digest();
  const signedData = Buffer.concat([authDataBuf, clientDataHash]);

  let signatureValid: boolean;
  if (input.coseAlgorithm === -7) {
    if (!isStrictDerEcdsaSignature(sigBuf)) {
      throw new GatewayError(
        'ERR_STEP_UP_INVALID',
        'WebAuthn ES256 signature must be strictly ASN.1 DER encoded',
      );
    }
    signatureValid = cryptoVerify(
      'sha256',
      signedData,
      { key: keyObject, dsaEncoding: 'der' },
      sigBuf,
    );
  } else if (input.coseAlgorithm === -8) {
    signatureValid = cryptoVerify(null, signedData, keyObject, sigBuf);
  } else {
    signatureValid = cryptoVerify('sha256', signedData, keyObject, sigBuf);
  }

  if (!signatureValid) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'WebAuthn assertion signature verification failed', {
      reason: 'signature_invalid',
    });
  }

  if (input.requireDeviceBound === true && backupEligible) {
    throw new GatewayError(
      'ERR_STEP_UP_ASSURANCE_TOO_LOW',
      'Device-bound passkey required; synced/backup-eligible passkeys are rejected by policy',
    );
  }

  return {
    verified: true,
    acr: 'phishing_resistant',
    newSignCount,
    backupEligible,
    backupState,
  };
}
