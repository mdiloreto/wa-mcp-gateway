import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import type { Logger } from 'pino';
import { z } from 'zod';
import { readJsonBody, sendErrorResponse, sendJson } from './http-utils.js';

export const DEFAULT_OWNER_BRIDGE_HOST = '127.0.0.1';
export const DEFAULT_OWNER_BRIDGE_PORT = 8790;
export const DEFAULT_OWNER_BRIDGE_PAIRING_TTL_MS = 15 * 60 * 1_000; // 15 minutes
export const DEFAULT_OWNER_BRIDGE_SESSION_TTL_MS = 15 * 60 * 1_000; // 15 minutes
export const MIN_OWNER_BRIDGE_SECRET_LENGTH = 32;

const MAX_PAIR_BODY_BYTES = 4 * 1024;
const MAX_ACTIVE_SESSIONS = 16;
const BEARER_HEADER_REGEX = /^Bearer\s+(\S+)$/i;
const ALLOWED_LOOPBACK_HOST_HEADER_REGEX = /^(127\.0\.0\.1|localhost):(\d{1,5})$/i;
const TAILSCALE_DNS_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const AGENT_TOKEN_PREFIX = 'wag_';
const PAIRING_SECRET_PREFIX = 'obp_';
const SESSION_SECRET_PREFIX = 'obs_';

/**
 * Internal non-forgeable marker for requests arriving through `OwnerHttpBridge` (R10).
 * Never derived from HTTP headers so clients cannot spoof Unix socket vs HTTP bridge origin.
 */
const ownerBridgeRequests = new WeakSet<IncomingMessage>();

export function isOwnerHttpBridgeRequest(req: IncomingMessage): boolean {
  return ownerBridgeRequests.has(req);
}

function isValidTailscaleServeHostname(hostname: string): boolean {
  if (hostname.length === 0 || hostname.length > 253 || hostname.includes('*')) {
    return false;
  }
  const labels = hostname.split('.');
  // Concrete Tailscale MagicDNS hostnames have the form `<machine>.<tailnet>.ts.net` (>= 4 labels).
  if (labels.length < 4) {
    return false;
  }
  if (labels[labels.length - 1] !== 'net' || labels[labels.length - 2] !== 'ts') {
    return false;
  }
  return labels.every((label) => TAILSCALE_DNS_LABEL_REGEX.test(label));
}

const PairBodySchema = z.strictObject({
  pairingSecret: z.string().min(1).optional(),
});

export interface OwnerHttpBridgeConfig {
  readonly enabled: boolean;
  readonly host?: string;
  readonly port?: number;
  readonly allowedHosts?: readonly string[];
  readonly allowedOrigins?: readonly string[];
  readonly pairingSecret?: string;
  readonly pairingSecretFilePath?: string;
  readonly pairingSecretTtlMs?: number;
  readonly sessionSecret?: string;
  readonly sessionSecretFilePath?: string;
  readonly sessionTtlMs?: number;
}

export interface OwnerHttpBridgeOptions {
  readonly ownerHandler: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  readonly logger: Logger;
  readonly host?: string;
  readonly port?: number;
  readonly allowedHosts?: readonly string[];
  readonly allowedOrigins?: readonly string[];
  readonly pairingSecret?: string;
  readonly pairingSecretFilePath?: string;
  readonly pairingSecretTtlMs?: number;
  readonly sessionSecret?: string;
  readonly sessionSecretFilePath?: string;
  readonly sessionTtlMs?: number;
  readonly now?: () => number;
}

export interface IssuedBridgeSecret {
  readonly secret: string;
  readonly expiresAt: string;
  readonly ttlSeconds: number;
}

interface StoredSecretHash {
  readonly hashHex: string;
  readonly hashBuf: Buffer;
  readonly expiresAtMs: number;
}

function sha256Secret(secret: string): { readonly hashHex: string; readonly hashBuf: Buffer } {
  const hashBuf = createHash('sha256').update(secret, 'utf8').digest();
  return { hashHex: hashBuf.toString('hex'), hashBuf };
}

function constantTimeHashEqual(a: Buffer, b: Buffer): boolean {
  return a.byteLength === b.byteLength && timingSafeEqual(a, b);
}

function countRawHeader(rawHeaders: readonly string[], lowerName: string): number {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i]?.toLowerCase() === lowerName) {
      count += 1;
    }
  }
  return count;
}

function validateLoopbackBindHost(host: string): string {
  const normalized = host.trim().toLowerCase();
  if (normalized !== '127.0.0.1') {
    throw new GatewayError(
      'ERR_VALIDATION',
      `Owner HTTP Bridge must bind strictly to 127.0.0.1 (got '${host}')`,
      { field: 'host' },
    );
  }
  return '127.0.0.1';
}

function validatePort(port: number, field: string): number {
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new GatewayError('ERR_VALIDATION', `Invalid TCP port for ${field}`, { field });
  }
  return port;
}

function validatePositiveTtlMs(ttlMs: number, field: string): number {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `${field} must be an integer >= 1000 milliseconds`,
      { field },
    );
  }
  return ttlMs;
}

function validateConfiguredSecret(secret: string, field: string): string {
  const trimmed = secret.trim();
  if (trimmed.length < MIN_OWNER_BRIDGE_SECRET_LENGTH || /\s/.test(trimmed)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `${field} must be at least ${MIN_OWNER_BRIDGE_SECRET_LENGTH} non-whitespace characters`,
      { field },
    );
  }
  if (trimmed.startsWith(AGENT_TOKEN_PREFIX)) {
    throw new GatewayError(
      'ERR_VALIDATION',
      `${field} must be distinct from Agent Plane capability tokens`,
      { field },
    );
  }
  return trimmed;
}

export function buildDefaultOwnerBridgeAllowedHosts(port: number): readonly string[] {
  return Object.freeze([`127.0.0.1:${port}`, `localhost:${port}`]);
}

function validateAllowedHosts(hosts: readonly string[]): readonly string[] {
  if (hosts.length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Owner HTTP Bridge allowedHosts must not be empty', {
      field: 'allowedHosts',
    });
  }
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const entry of hosts) {
    const trimmed = entry.trim().toLowerCase();
    if (trimmed.length === 0 || /\s/.test(trimmed) || trimmed.includes('*')) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Owner HTTP Bridge allowedHost '${entry}' must be loopback-only (127.0.0.1:<port> or localhost:<port>) or an exact Tailscale Serve hostname (<machine>.<tailnet>.ts.net[:port])`,
        { field: 'allowedHosts' },
      );
    }

    const loopbackMatch = ALLOWED_LOOPBACK_HOST_HEADER_REGEX.exec(trimmed);
    if (loopbackMatch?.[2] !== undefined) {
      const portNum = Number(loopbackMatch[2]);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Owner HTTP Bridge allowedHost '${entry}' has invalid port`,
          { field: 'allowedHosts' },
        );
      }
    } else {
      const colonIdx = trimmed.indexOf(':');
      const hostPart = colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx);
      const portPart = colonIdx === -1 ? undefined : trimmed.slice(colonIdx + 1);
      if (!isValidTailscaleServeHostname(hostPart)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          `Owner HTTP Bridge allowedHost '${entry}' must be loopback-only (127.0.0.1:<port> or localhost:<port>) or an exact Tailscale Serve hostname (<machine>.<tailnet>.ts.net[:port])`,
          { field: 'allowedHosts' },
        );
      }
      if (portPart !== undefined) {
        if (!/^\d{1,5}$/.test(portPart)) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Owner HTTP Bridge allowedHost '${entry}' has invalid port`,
            { field: 'allowedHosts' },
          );
        }
        const portNum = Number(portPart);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          throw new GatewayError(
            'ERR_VALIDATION',
            `Owner HTTP Bridge allowedHost '${entry}' has invalid port`,
            { field: 'allowedHosts' },
          );
        }
      }
    }

    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      normalized.push(trimmed);
    }
  }
  return Object.freeze(normalized);
}

function normalizeAllowedBridgeOrigin(rawOrigin: string): string | null {
  const trimmed = rawOrigin.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed) || trimmed.includes('*')) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return null;
  }
  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
    return null;
  }
  const hostname = parsed.hostname.toLowerCase();
  if (hostname === '127.0.0.1' || hostname === 'localhost') {
    if (parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.origin.toLowerCase();
  }
  if (isValidTailscaleServeHostname(hostname)) {
    if (parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.origin.toLowerCase();
  }
  return null;
}

function validateAllowedOrigins(origins: readonly string[]): readonly string[] {
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const entry of origins) {
    const norm = normalizeAllowedBridgeOrigin(entry);
    if (norm === null) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Owner HTTP Bridge allowedOrigin '${entry}' must be a loopback http://127.0.0.1[:port] or http://localhost[:port] origin or an exact https://<machine>.<tailnet>.ts.net[:port] origin`,
        { field: 'allowedOrigins' },
      );
    }
    if (!seen.has(norm)) {
      seen.add(norm);
      normalized.push(norm);
    }
  }
  return Object.freeze(normalized);
}

function extractBridgeHeaderCredential(req: IncomingMessage): {
  readonly present: boolean;
  readonly secret: string | null;
  readonly malformed: boolean;
} {
  const authCount = countRawHeader(req.rawHeaders, 'authorization');
  const bridgeHeaderCount = countRawHeader(req.rawHeaders, 'x-owner-bridge-secret');

  if (authCount > 1 || bridgeHeaderCount > 1) {
    return { present: true, secret: null, malformed: true };
  }

  let bearerSecret: string | null = null;
  if (authCount === 1) {
    const rawAuth = req.headers.authorization;
    if (typeof rawAuth !== 'string') {
      return { present: true, secret: null, malformed: true };
    }
    const match = BEARER_HEADER_REGEX.exec(rawAuth.trim());
    if (match?.[1] === undefined || match[1].length === 0) {
      return { present: true, secret: null, malformed: true };
    }
    bearerSecret = match[1];
  }

  let customSecret: string | null = null;
  if (bridgeHeaderCount === 1) {
    const rawCustom = req.headers['x-owner-bridge-secret'];
    if (typeof rawCustom !== 'string' || rawCustom.trim().length === 0 || /\s/.test(rawCustom.trim())) {
      return { present: true, secret: null, malformed: true };
    }
    customSecret = rawCustom.trim();
  }

  if (bearerSecret !== null && customSecret !== null) {
    const h1 = sha256Secret(bearerSecret).hashBuf;
    const h2 = sha256Secret(customSecret).hashBuf;
    if (!constantTimeHashEqual(h1, h2)) {
      return { present: true, secret: null, malformed: true };
    }
    return { present: true, secret: bearerSecret, malformed: false };
  }

  const chosen = bearerSecret ?? customSecret;
  if (chosen === null) {
    return { present: false, secret: null, malformed: false };
  }
  return { present: true, secret: chosen, malformed: false };
}

/**
 * Opt-in loopback-only authenticated Owner HTTP Bridge (`127.0.0.1:<port>`).
 *
 * Security invariants:
 * - Disabled by default (`BROKER_OWNER_BRIDGE_ENABLED=false`).
 * - Binds strictly to `127.0.0.1` (fail-closed on any non-loopback host).
 * - Pre-handler `Host` & `Origin` rejection with HTTP `403` before auth or routing.
 * - Uses dedicated short-lived pairing/session secrets (256-bit random, SHA-256 + `timingSafeEqual`),
 *   completely isolated from Agent Plane capability tokens (`wag_*` / SQLite `tokens`) and never
 *   persisted in `audit_events` or structured logs.
 * - Dispatches directly into the exact same Owner Plane HTTP request handler as `/run/wa-gateway/owner.sock`
 *   so all step-up confirmation checks and streaming QR linking behave identically.
 */
export class OwnerHttpBridge {
  private readonly ownerHandler: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  private readonly logger: Logger;
  private readonly host: string;
  private readonly configuredPort: number;
  private readonly explicitAllowedHosts: readonly string[] | null;
  private readonly allowedOrigins: readonly string[];
  private readonly pairingSecretTtlMs: number;
  private readonly sessionTtlMs: number;
  private readonly initialPairingSecret: string | null;
  private readonly pairingSecretFilePath: string | null;
  private readonly initialSessionSecret: string | null;
  private readonly sessionSecretFilePath: string | null;
  private readonly now: () => number;
  private readonly server: Server;

  private boundHost: string;
  private boundPort: number;
  private effectiveAllowedHosts: readonly string[];
  private activePairingSecret: StoredSecretHash | null = null;
  private readonly activeSessions = new Map<string, StoredSecretHash>();
  private wrotePairingSecretFile = false;

  public constructor(options: OwnerHttpBridgeOptions) {
    this.ownerHandler = options.ownerHandler;
    this.logger = options.logger;
    this.host = validateLoopbackBindHost(options.host ?? DEFAULT_OWNER_BRIDGE_HOST);
    this.configuredPort = validatePort(
      options.port ?? DEFAULT_OWNER_BRIDGE_PORT,
      'ownerHttpBridge.port',
    );
    this.explicitAllowedHosts =
      options.allowedHosts !== undefined ? validateAllowedHosts(options.allowedHosts) : null;
    this.allowedOrigins =
      options.allowedOrigins !== undefined ? validateAllowedOrigins(options.allowedOrigins) : [];
    this.pairingSecretTtlMs = validatePositiveTtlMs(
      options.pairingSecretTtlMs ?? DEFAULT_OWNER_BRIDGE_PAIRING_TTL_MS,
      'ownerHttpBridge.pairingSecretTtlMs',
    );
    this.sessionTtlMs = validatePositiveTtlMs(
      options.sessionTtlMs ?? DEFAULT_OWNER_BRIDGE_SESSION_TTL_MS,
      'ownerHttpBridge.sessionTtlMs',
    );
    this.initialPairingSecret =
      options.pairingSecret !== undefined
        ? validateConfiguredSecret(options.pairingSecret, 'ownerHttpBridge.pairingSecret')
        : null;
    this.pairingSecretFilePath =
      options.pairingSecretFilePath !== undefined
        ? path.resolve(options.pairingSecretFilePath)
        : null;
    this.initialSessionSecret =
      options.sessionSecret !== undefined
        ? validateConfiguredSecret(options.sessionSecret, 'ownerHttpBridge.sessionSecret')
        : null;
    this.sessionSecretFilePath =
      options.sessionSecretFilePath !== undefined
        ? path.resolve(options.sessionSecretFilePath)
        : null;
    this.now = options.now ?? (() => Date.now());

    this.boundHost = this.host;
    this.boundPort = this.configuredPort;
    this.effectiveAllowedHosts =
      this.explicitAllowedHosts ?? buildDefaultOwnerBridgeAllowedHosts(this.configuredPort);

    this.server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    // Exceed maximum QR link stream timeout (120s) cleanly.
    this.server.requestTimeout = 135_000;
    this.server.headersTimeout = 15_000;
  }

  public async start(): Promise<{
    readonly host: string;
    readonly port: number;
    readonly baseUrl: string;
    readonly generatedPairingSecret?: IssuedBridgeSecret;
  }> {
    let generatedPairingSecret: IssuedBridgeSecret | undefined;

    // 1. Initialize short-lived pairing secret (never logged or persisted in SQLite).
    if (this.initialPairingSecret !== null) {
      this.registerPairingSecret(this.initialPairingSecret, this.pairingSecretTtlMs);
    } else if (this.pairingSecretFilePath !== null && existsSync(this.pairingSecretFilePath)) {
      const fileContent = readFileSync(this.pairingSecretFilePath, 'utf8').trim();
      if (fileContent.length > 0) {
        const validated = validateConfiguredSecret(
          fileContent,
          'ownerHttpBridge.pairingSecretFilePath',
        );
        this.registerPairingSecret(validated, this.pairingSecretTtlMs);
      } else {
        generatedPairingSecret = this.issuePairingSecret();
        this.writePairingSecretFile(generatedPairingSecret.secret);
      }
    } else {
      generatedPairingSecret = this.issuePairingSecret();
      if (this.pairingSecretFilePath !== null) {
        this.writePairingSecretFile(generatedPairingSecret.secret);
      }
    }

    // 2. Optionally initialize a pre-configured short-lived session secret for CLI/Control Center.
    if (this.initialSessionSecret !== null) {
      this.registerSessionSecret(this.initialSessionSecret, this.sessionTtlMs);
    } else if (this.sessionSecretFilePath !== null) {
      const fileContent = readFileSync(this.sessionSecretFilePath, 'utf8').trim();
      const validated = validateConfiguredSecret(
        fileContent,
        'ownerHttpBridge.sessionSecretFilePath',
      );
      this.registerSessionSecret(validated, this.sessionTtlMs);
    }

    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen({ host: this.host, port: this.configuredPort }, () => {
        this.server.off('error', reject);
        const addr = this.server.address() as AddressInfo | null;
        if (addr !== null) {
          this.boundHost = addr.address;
          this.boundPort = addr.port;
          if (this.explicitAllowedHosts === null) {
            this.effectiveAllowedHosts = buildDefaultOwnerBridgeAllowedHosts(addr.port);
          }
        }
        resolve();
      });
    });

    this.logger.info(
      {
        host: this.boundHost,
        port: this.boundPort,
        allowedOriginsCount: this.allowedOrigins.length,
        pairingSecretFile: this.pairingSecretFilePath,
      },
      'Opt-in loopback Owner HTTP Bridge started',
    );

    return {
      host: this.boundHost,
      port: this.boundPort,
      baseUrl: `http://${this.boundHost}:${this.boundPort}`,
      ...(generatedPairingSecret !== undefined ? { generatedPairingSecret } : {}),
    };
  }

  public async stop(): Promise<void> {
    this.activePairingSecret = null;
    this.activeSessions.clear();

    if (this.wrotePairingSecretFile && this.pairingSecretFilePath !== null) {
      this.wrotePairingSecretFile = false;
      if (existsSync(this.pairingSecretFilePath)) {
        try {
          unlinkSync(this.pairingSecretFilePath);
        } catch {
          // Ignore if already removed.
        }
      }
    }

    if (!this.server.listening) {
      return;
    }

    await new Promise<void>((resolve) => {
      this.server.close(() => {
        resolve();
      });
      this.server.closeAllConnections();
    });
  }

  public getAddress(): { readonly host: string; readonly port: number; readonly baseUrl: string } {
    return {
      host: this.boundHost,
      port: this.boundPort,
      baseUrl: `http://${this.boundHost}:${this.boundPort}`,
    };
  }

  public getAllowedHosts(): readonly string[] {
    return this.effectiveAllowedHosts;
  }

  public getAllowedOrigins(): readonly string[] {
    return this.allowedOrigins;
  }

  /**
   * Generates and activates a fresh 256-bit short-lived pairing secret, invalidating any previous one.
   */
  public issuePairingSecret(ttlMs: number = this.pairingSecretTtlMs): IssuedBridgeSecret {
    const validTtlMs = validatePositiveTtlMs(ttlMs, 'pairingSecretTtlMs');
    const secret = `${PAIRING_SECRET_PREFIX}${randomBytes(32).toString('hex')}`;
    const expiresAtMs = this.registerPairingSecret(secret, validTtlMs);
    return {
      secret,
      expiresAt: new Date(expiresAtMs).toISOString(),
      ttlSeconds: Math.floor(validTtlMs / 1_000),
    };
  }

  /**
   * Generates and activates a fresh 256-bit short-lived session secret.
   */
  public issueSessionSecret(ttlMs: number = this.sessionTtlMs): IssuedBridgeSecret {
    const validTtlMs = validatePositiveTtlMs(ttlMs, 'sessionTtlMs');
    const secret = `${SESSION_SECRET_PREFIX}${randomBytes(32).toString('hex')}`;
    const expiresAtMs = this.registerSessionSecret(secret, validTtlMs);
    return {
      secret,
      expiresAt: new Date(expiresAtMs).toISOString(),
      ttlSeconds: Math.floor(validTtlMs / 1_000),
    };
  }

  public revokeAllSessions(): void {
    this.activeSessions.clear();
  }

  private writePairingSecretFile(secret: string): void {
    if (this.pairingSecretFilePath === null) {
      return;
    }
    const parentDir = path.dirname(this.pairingSecretFilePath);
    if (!existsSync(parentDir)) {
      mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    }
    writeFileSync(this.pairingSecretFilePath, `${secret}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    this.wrotePairingSecretFile = true;
  }

  private registerPairingSecret(secret: string, ttlMs: number): number {
    const { hashHex, hashBuf } = sha256Secret(secret);
    const expiresAtMs = this.now() + ttlMs;
    this.activePairingSecret = { hashHex, hashBuf, expiresAtMs };
    return expiresAtMs;
  }

  private registerSessionSecret(secret: string, ttlMs: number): number {
    this.pruneExpiredSessions();
    const { hashHex, hashBuf } = sha256Secret(secret);
    const expiresAtMs = this.now() + ttlMs;

    if (!this.activeSessions.has(hashHex) && this.activeSessions.size >= MAX_ACTIVE_SESSIONS) {
      // Evict the oldest session entry to keep memory strictly bounded.
      const oldestKey = this.activeSessions.keys().next().value;
      if (oldestKey !== undefined) {
        this.activeSessions.delete(oldestKey);
      }
    }

    this.activeSessions.set(hashHex, { hashHex, hashBuf, expiresAtMs });
    return expiresAtMs;
  }

  private pruneExpiredSessions(): void {
    const nowMs = this.now();
    for (const [key, entry] of this.activeSessions) {
      if (entry.expiresAtMs <= nowMs) {
        this.activeSessions.delete(key);
      }
    }
  }

  private verifyPairingSecret(presented: string): boolean {
    if (presented.length === 0 || presented.startsWith(AGENT_TOKEN_PREFIX)) {
      return false;
    }
    const active = this.activePairingSecret;
    if (active === null || active.expiresAtMs <= this.now()) {
      return false;
    }
    const candidate = sha256Secret(presented).hashBuf;
    return constantTimeHashEqual(candidate, active.hashBuf);
  }

  private verifySessionSecret(presented: string): StoredSecretHash | null {
    if (presented.length === 0 || presented.startsWith(AGENT_TOKEN_PREFIX)) {
      return null;
    }
    this.pruneExpiredSessions();
    if (this.activeSessions.size === 0) {
      return null;
    }
    const candidate = sha256Secret(presented).hashBuf;
    let matched: StoredSecretHash | null = null;
    // Constant-time scan over the bounded active session map.
    for (const entry of this.activeSessions.values()) {
      if (constantTimeHashEqual(candidate, entry.hashBuf)) {
        matched = entry;
      }
    }
    return matched;
  }

  private validateHostAndOrigin(
    req: IncomingMessage,
  ): { readonly ok: true; readonly matchedOrigin: string | null } | { readonly ok: false; readonly error: GatewayError } {
    const hostCount = countRawHeader(req.rawHeaders, 'host');
    if (hostCount !== 1) {
      return {
        ok: false,
        error: new GatewayError('ERR_POLICY_DENIED', 'Missing or duplicate Host header'),
      };
    }

    const hostHeader = req.headers.host;
    if (typeof hostHeader !== 'string' || hostHeader.length === 0 || /\s/.test(hostHeader)) {
      return {
        ok: false,
        error: new GatewayError('ERR_POLICY_DENIED', 'Invalid Host header'),
      };
    }

    const normalizedHost = hostHeader.toLowerCase();
    const hostAllowed = this.effectiveAllowedHosts.some((allowed) => allowed === normalizedHost);
    if (!hostAllowed) {
      return {
        ok: false,
        error: new GatewayError('ERR_POLICY_DENIED', 'Host header is not allowlisted'),
      };
    }

    const originCount = countRawHeader(req.rawHeaders, 'origin');
    if (originCount > 1) {
      return {
        ok: false,
        error: new GatewayError('ERR_POLICY_DENIED', 'Duplicate Origin header is forbidden'),
      };
    }

    if (originCount === 1 || req.headers.origin !== undefined) {
      if (this.allowedOrigins.length === 0) {
        return {
          ok: false,
          error: new GatewayError(
            'ERR_POLICY_DENIED',
            'Requests carrying an Origin header are forbidden on this Owner HTTP Bridge',
          ),
        };
      }
      const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
      const normalizedOrigin = normalizeAllowedBridgeOrigin(rawOrigin);
      if (normalizedOrigin === null || !this.allowedOrigins.includes(normalizedOrigin)) {
        return {
          ok: false,
          error: new GatewayError('ERR_POLICY_DENIED', 'Origin header is not allowlisted'),
        };
      }
      return { ok: true, matchedOrigin: normalizedOrigin };
    }

    return { ok: true, matchedOrigin: null };
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // R5: Enforce strict XSS & content-type hardening headers on ALL OwnerHttpBridge responses.
    res.setHeader('content-security-policy', "default-src 'self'; script-src 'self'");
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');

    try {
      // 1. Pre-handler Host and Origin validation (HTTP 403 before auth or routing).
      const hostOrigin = this.validateHostAndOrigin(req);
      if (!hostOrigin.ok) {
        this.logger.warn(
          { event: 'owner_bridge_host_origin_rejected', path: req.url },
          hostOrigin.error.message,
        );
        sendErrorResponse(res, hostOrigin.error);
        return;
      }

      if (hostOrigin.matchedOrigin !== null) {
        res.setHeader('access-control-allow-origin', hostOrigin.matchedOrigin);
        res.setHeader('vary', 'Origin');
        res.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
        res.setHeader(
          'access-control-allow-headers',
          'Authorization, Content-Type, X-Owner-Bridge-Secret',
        );
      }

      const method = (req.method ?? 'GET').toUpperCase();

      // Handle CORS preflight strictly when Origin was explicitly allowlisted.
      if (method === 'OPTIONS') {
        if (hostOrigin.matchedOrigin === null) {
          sendErrorResponse(
            res,
            new GatewayError('ERR_POLICY_DENIED', 'OPTIONS preflight requires an allowlisted Origin'),
          );
          return;
        }
        res.writeHead(204, { 'cache-control': 'no-store' });
        res.end();
        return;
      }

      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const pathname = url.pathname;

      // 2. Bridge pairing exchange: POST /owner-bridge/pair
      if (method === 'POST' && pathname === '/owner-bridge/pair') {
        const headerCred = extractBridgeHeaderCredential(req);
        if (headerCred.malformed) {
          throw new GatewayError('ERR_UNAUTHORIZED', 'Malformed Owner HTTP Bridge credential');
        }
        const rawBody = await readJsonBody(req, MAX_PAIR_BODY_BYTES, true);
        const body = PairBodySchema.parse(rawBody);
        const presentedPairingSecret = headerCred.secret ?? body.pairingSecret ?? '';
        if (!this.verifyPairingSecret(presentedPairingSecret)) {
          throw new GatewayError(
            'ERR_UNAUTHORIZED',
            'Invalid or expired Owner HTTP Bridge pairing secret',
          );
        }

        const issued = this.issueSessionSecret();
        sendJson(res, 200, {
          sessionSecret: issued.secret,
          expiresAt: issued.expiresAt,
          ttlSeconds: issued.ttlSeconds,
        });
        return;
      }

      // 3. All other endpoints require a valid, non-expired Owner HTTP Bridge session secret.
      const cred = extractBridgeHeaderCredential(req);
      if (cred.malformed || !cred.present || cred.secret === null) {
        throw new GatewayError('ERR_UNAUTHORIZED', 'Missing or malformed Owner HTTP Bridge session secret');
      }
      const matchedSession = this.verifySessionSecret(cred.secret);
      if (matchedSession === null) {
        throw new GatewayError(
          'ERR_UNAUTHORIZED',
          'Invalid or expired Owner HTTP Bridge session secret',
        );
      }

      // 4. Bridge session rotation / revocation endpoints.
      if (method === 'POST' && pathname === '/owner-bridge/session/rotate') {
        this.activeSessions.delete(matchedSession.hashHex);
        const issued = this.issueSessionSecret();
        sendJson(res, 200, {
          sessionSecret: issued.secret,
          expiresAt: issued.expiresAt,
          ttlSeconds: issued.ttlSeconds,
        });
        return;
      }

      if (method === 'POST' && pathname === '/owner-bridge/session/revoke') {
        this.activeSessions.delete(matchedSession.hashHex);
        sendJson(res, 200, { revoked: true });
        return;
      }

      // 5. Full Owner Plane parity: dispatch directly into OwnerSocketServer's exact handler.
      ownerBridgeRequests.add(req);
      await this.ownerHandler(req, res);
    } catch (err) {
      sendErrorResponse(res, err);
    }
  }
}
