import pino, { type DestinationStream } from 'pino';

export type AuditDecision = 'allow' | 'deny';

export interface AuditLogEntry {
  readonly timestamp: string;
  readonly slot: string | null;
  readonly domain: string | null;
  readonly port: number | null;
  readonly decision: AuditDecision;
  readonly status: number;
  readonly pinnedIp: string | null;
  readonly bytesTransferred: number;
  readonly durationMs: number;
  readonly reason: string;
}

export interface AuditLogger {
  log(entry: AuditLogEntry): void;
}

/**
 * Creates a strict domain-only JSON audit logger backed by pino.
 * Only the explicitly allowlisted AuditLogEntry fields are serialized;
 * tunnel payloads, raw headers, and Proxy-Authorization credentials are never accepted or logged.
 */
export function createPinoAuditLogger(
  destination?: DestinationStream,
  onEntry?: (entry: AuditLogEntry) => void,
): AuditLogger {
  const logger = pino(
    {
      level: 'info',
      base: null,
      timestamp: false,
    },
    destination ?? process.stdout,
  );

  return {
    log(entry: AuditLogEntry): void {
      const safeEntry: AuditLogEntry = {
        timestamp: entry.timestamp,
        slot: entry.slot,
        domain: entry.domain,
        port: entry.port,
        decision: entry.decision,
        status: entry.status,
        pinnedIp: entry.pinnedIp,
        bytesTransferred: entry.bytesTransferred,
        durationMs: entry.durationMs,
        reason: entry.reason,
      };
      logger.info(safeEntry);
      if (onEntry !== undefined) {
        onEntry(safeEntry);
      }
    },
  };
}
