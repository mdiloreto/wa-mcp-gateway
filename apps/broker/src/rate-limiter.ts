import { GatewayError } from '@wa-mcp-gateway/core-contracts';

export interface RateLimiterOptions {
  readonly maxRequestsPerWindow?: number;
  readonly windowMs?: number;
  readonly now?: () => number;
}

export const DEFAULT_RATE_LIMIT_MAX_REQUESTS = 120;
export const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;

/**
 * In-memory sliding-window rate limiter keyed by caller token (or token+account).
 * Throws `ERR_RATE_LIMITED` (HTTP 429, retryable: true) when exceeded.
 */
export class SlidingWindowRateLimiter {
  private readonly defaultMaxRequests: number;
  private readonly defaultWindowMs: number;
  private readonly nowFn: () => number;
  private readonly buckets = new Map<string, number[]>();

  public constructor(options?: RateLimiterOptions) {
    this.defaultMaxRequests = options?.maxRequestsPerWindow ?? DEFAULT_RATE_LIMIT_MAX_REQUESTS;
    this.defaultWindowMs = options?.windowMs ?? DEFAULT_RATE_LIMIT_WINDOW_MS;
    this.nowFn = options?.now ?? (() => Date.now());
  }

  public consume(
    key: string,
    override?: { readonly maxRequests?: number; readonly windowMs?: number },
  ): void {
    const maxRequests = override?.maxRequests ?? this.defaultMaxRequests;
    const windowMs = override?.windowMs ?? this.defaultWindowMs;
    const now = this.nowFn();
    const cutoff = now - windowMs;

    let timestamps = this.buckets.get(key);
    if (timestamps === undefined) {
      timestamps = [];
      this.buckets.set(key, timestamps);
    }

    // Evict expired entries outside the sliding window.
    let dropCount = 0;
    while (dropCount < timestamps.length && (timestamps[dropCount] ?? 0) <= cutoff) {
      dropCount += 1;
    }
    if (dropCount > 0) {
      timestamps.splice(0, dropCount);
    }

    if (timestamps.length >= maxRequests) {
      throw new GatewayError(
        'ERR_RATE_LIMITED',
        `Rate limit exceeded (${maxRequests} requests per ${windowMs}ms)`,
        { limit: maxRequests, windowMs },
      );
    }

    timestamps.push(now);
  }

  public reset(): void {
    this.buckets.clear();
  }

  /**
   * Read-only counterpart to `consume`: reports whether a request would be rate-limited
   * without recording a new request or mutating buckets.
   */
  public wouldExceed(
    key: string,
    override?: { readonly maxRequests?: number; readonly windowMs?: number },
  ): boolean {
    const maxRequests = override?.maxRequests ?? this.defaultMaxRequests;
    const windowMs = override?.windowMs ?? this.defaultWindowMs;
    const cutoff = this.nowFn() - windowMs;
    const timestamps = this.buckets.get(key);
    if (timestamps === undefined) {
      return false;
    }
    let activeCount = 0;
    for (const timestamp of timestamps) {
      if (timestamp > cutoff) {
        activeCount += 1;
      }
    }
    return activeCount >= maxRequests;
  }
}
