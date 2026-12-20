import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import type { WAVersion } from 'baileys';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { ProxyAgent } from 'undici';

/**
 * Pinned WhatsApp Web protocol version tuple (matching baileys@7.1.1 defaults),
 * used as the fallback when live resolution fails.
 *
 * `fetchLatestBaileysVersion` MUST NEVER be called: it performs hidden GitHub egress.
 * `fetchLatestWaWebVersion` is allowed because it only queries
 * `https://web.whatsapp.com/sw.js`, and callers route it through `proxyAgents.fetchDispatcher`
 * (egress-proxy) so it stays inside the `whatsapp.com` allowlist.
 */
export const DEFAULT_PINNED_WA_VERSION: WAVersion = [2, 3000, 1057620564];

export function isValidWaVersionTuple(value: unknown): value is WAVersion {
  return (
    Array.isArray(value) &&
    value.length === 3 &&
    value.every((part) => typeof part === 'number' && Number.isInteger(part) && part >= 0)
  );
}

export interface DualProxyAgents {
  readonly proxyUrl: string;
  /**
   * Node `http.Agent` for Baileys `agent` (WebSocket signaling) and `fetchAgent` (media upload,
   * which Baileys sends with `https.request`).
   */
  readonly agent: HttpsProxyAgent<string>;
  /**
   * Undici dispatcher for native `fetch` calls (media download, WA Web version lookup). It is not a
   * Node agent and must never be passed where Node expects one.
   */
  readonly fetchDispatcher: ProxyAgent;
  close(): Promise<void>;
}

export function validateProxyUrl(proxyUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(proxyUrl);
  } catch {
    throw new GatewayError('ERR_VALIDATION', 'Invalid proxy URL configured for transport', {
      field: 'proxyUrl',
    });
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new GatewayError(
      'ERR_VALIDATION',
      'Transport proxy URL must use http:// or https:// protocol',
      { field: 'proxyUrl' },
    );
  }
  return parsed.toString();
}

export function createDualProxyAgents(proxyUrl: string): DualProxyAgents {
  const normalizedUrl = validateProxyUrl(proxyUrl);
  const agent = new HttpsProxyAgent(normalizedUrl);
  const fetchDispatcher = new ProxyAgent(normalizedUrl);

  return {
    proxyUrl: normalizedUrl,
    agent,
    fetchDispatcher,
    async close(): Promise<void> {
      agent.destroy();
      await fetchDispatcher.close();
    },
  };
}

export function parseWaVersionString(raw: string): WAVersion {
  const parts = raw.trim().split('.');
  if (parts.length !== 3) {
    throw new GatewayError(
      'ERR_VALIDATION',
      'WA_VERSION must contain exactly 3 dot-separated integers (e.g. 2.3000.1056491763)',
      { field: 'waVersion' },
    );
  }
  const nums = parts.map((part) => Number(part));
  const [major, minor, patch] = nums;
  if (
    major === undefined ||
    minor === undefined ||
    patch === undefined ||
    !Number.isInteger(major) ||
    !Number.isInteger(minor) ||
    !Number.isInteger(patch) ||
    major < 0 ||
    minor < 0 ||
    patch < 0
  ) {
    throw new GatewayError('ERR_VALIDATION', 'WA_VERSION parts must be non-negative integers', {
      field: 'waVersion',
    });
  }
  return [major, minor, patch];
}
