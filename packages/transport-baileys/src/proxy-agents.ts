import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import type { WAVersion } from 'baileys';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { ProxyAgent } from 'undici';

/**
 * Pinned WhatsApp Web protocol version tuple (matching baileys@7.0.1 defaults).
 * Never call `fetchLatestBaileysVersion` (which performs hidden GitHub egress).
 */
export const DEFAULT_PINNED_WA_VERSION: WAVersion = [2, 3000, 1056491763];

export interface DualProxyAgents {
  readonly proxyUrl: string;
  /** `HttpsProxyAgent` passed to Baileys `agent` for WebSocket signaling. */
  readonly agent: HttpsProxyAgent<string>;
  /** Undici `ProxyAgent` (exposing `.dispatch()`) passed to Baileys `fetchAgent` for media HTTP. */
  readonly fetchAgent: ProxyAgent;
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
  const fetchAgent = new ProxyAgent(normalizedUrl);

  return {
    proxyUrl: normalizedUrl,
    agent,
    fetchAgent,
    async close(): Promise<void> {
      agent.destroy();
      await fetchAgent.close();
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
