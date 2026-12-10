import { GatewayError, SHA256_HEX_REGEX } from '@wa-mcp-gateway/core-contracts';
import { randomUUID } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';
import type {
  AppendAuditEventInput,
  AuditActorType,
  AuditEventRecord,
  AuditSeverity,
} from '../types.js';

const FORBIDDEN_AUDIT_METADATA_KEYS = new Set([
  'body',
  'text',
  'caption',
  'messagebody',
  'messagetext',
  'rawtoken',
  'token',
  'bearertoken',
  'qr',
  'qrpayload',
  'stepupcode',
  'confirmationcode',
  'code',
  'passphrase',
  'secret',
  'password',
  'totpsecret',
]);

interface AuditRow {
  readonly seq: number;
  readonly event_id: string;
  readonly timestamp: string;
  readonly severity: string;
  readonly event_type: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly account_id: string | null;
  readonly alias_id: string | null;
  readonly outbox_id: string | null;
  readonly mandate_id: string | null;
  readonly rule_id: string | null;
  readonly payload_hash: string | null;
  readonly metadata_json: string;
}

function assertSafeAuditMetadata(value: unknown, pathPrefix = ''): void {
  if (value === null || typeof value !== 'object') {
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertSafeAuditMetadata(value[i], `${pathPrefix}[${i}]`);
    }
    return;
  }
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_AUDIT_METADATA_KEYS.has(key.toLowerCase())) {
      throw new GatewayError(
        'ERR_VALIDATION',
        `Audit event metadata must not contain sensitive or raw content field '${pathPrefix}${key}'`,
        { field: `${pathPrefix}${key}` },
      );
    }
    assertSafeAuditMetadata(nested, `${pathPrefix}${key}.`);
  }
}

function mapAuditRow(row: AuditRow): AuditEventRecord {
  const parsed: unknown = JSON.parse(row.metadata_json);
  const metadata =
    typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  return {
    seq: row.seq,
    eventId: row.event_id,
    timestamp: row.timestamp,
    severity: row.severity as AuditSeverity,
    eventType: row.event_type,
    actorType: row.actor_type as AuditActorType,
    actorId: row.actor_id,
    accountId: row.account_id,
    aliasId: row.alias_id,
    outboxId: row.outbox_id,
    mandateId: row.mandate_id,
    ruleId: row.rule_id,
    payloadHash: row.payload_hash,
    metadata,
  };
}

export interface ListAuditEventsOptions {
  readonly accountId?: string;
  readonly eventType?: string;
  readonly severity?: AuditSeverity;
  readonly afterSeq?: number;
  readonly limit?: number;
}

export class AuditRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  /**
   * Appends an immutable audit event. Stores only IDs, SHA-256 hashes, rule IDs,
   * and safe metadata — rejects raw message bodies, QR payloads, step-up codes, or tokens.
   */
  public append(input: AppendAuditEventInput): AuditEventRecord {
    const eventId = input.eventId ?? `aud_${randomUUID()}`;
    const timestamp = input.timestamp ?? new Date().toISOString();
    const metadata = input.metadata ?? {};

    assertSafeAuditMetadata(metadata);

    let payloadHash: string | null = null;
    if (input.payloadHash !== undefined && input.payloadHash !== null) {
      const normalized = input.payloadHash.toLowerCase();
      if (!SHA256_HEX_REGEX.test(normalized)) {
        throw new GatewayError(
          'ERR_VALIDATION',
          'Audit payloadHash must be a 64-character SHA-256 hex digest',
          { field: 'payloadHash' },
        );
      }
      payloadHash = normalized;
    }

    const result = this.database.db
      .prepare(
        `INSERT INTO audit_events (
          event_id, timestamp, severity, event_type, actor_type, actor_id,
          account_id, alias_id, outbox_id, mandate_id, rule_id, payload_hash, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        eventId,
        timestamp,
        input.severity,
        input.eventType,
        input.actorType,
        input.actorId,
        input.accountId ?? null,
        input.aliasId ?? null,
        input.outboxId ?? null,
        input.mandateId ?? null,
        input.ruleId ?? null,
        payloadHash,
        JSON.stringify(metadata),
      );

    return {
      seq: Number(result.lastInsertRowid),
      eventId,
      timestamp,
      severity: input.severity,
      eventType: input.eventType,
      actorType: input.actorType,
      actorId: input.actorId,
      accountId: input.accountId ?? null,
      aliasId: input.aliasId ?? null,
      outboxId: input.outboxId ?? null,
      mandateId: input.mandateId ?? null,
      ruleId: input.ruleId ?? null,
      payloadHash,
      metadata,
    };
  }

  public list(options?: ListAuditEventsOptions): AuditEventRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (options?.accountId !== undefined) {
      clauses.push('account_id = ?');
      params.push(options.accountId);
    }
    if (options?.eventType !== undefined) {
      clauses.push('event_type = ?');
      params.push(options.eventType);
    }
    if (options?.severity !== undefined) {
      clauses.push('severity = ?');
      params.push(options.severity);
    }
    if (options?.afterSeq !== undefined) {
      clauses.push('seq > ?');
      params.push(options.afterSeq);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(options?.limit ?? 100, 1), 1000);
    params.push(limit);

    const rows = this.database.db
      .prepare(`SELECT * FROM audit_events ${where} ORDER BY seq ASC LIMIT ?`)
      .all(...params) as unknown as AuditRow[];

    return rows.map(mapAuditRow);
  }

  public exportAll(afterSeq = 0): AuditEventRecord[] {
    const rows = this.database.db
      .prepare('SELECT * FROM audit_events WHERE seq > ? ORDER BY seq ASC')
      .all(afterSeq) as unknown as AuditRow[];
    return rows.map(mapAuditRow);
  }
}
