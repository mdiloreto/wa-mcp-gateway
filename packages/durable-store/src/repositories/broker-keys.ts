import { GatewayError } from '@wa-mcp-gateway/core-contracts';
import { randomBytes } from 'node:crypto';
import type { DurableSqliteDatabase } from '../database.js';

interface BrokerKeyRow {
  readonly name: string;
  readonly key_hex: string;
  readonly created_at: string;
}

export class BrokerKeysRepository {
  public constructor(private readonly database: DurableSqliteDatabase) {}

  public getKey(name: string): string | null {
    const trimmed = name.trim();
    if (trimmed.length === 0) {
      return null;
    }
    const row = this.database.db
      .prepare('SELECT name, key_hex, created_at FROM broker_keys WHERE name = ?')
      .get(trimmed) as BrokerKeyRow | undefined;
    return row?.key_hex ?? null;
  }

  /**
   * Returns an existing 256-bit hex key for `name`, or atomically generates and
   * persists a new cryptographically random 32-byte (64-hex-char) key once.
   */
  public getOrCreateKey(name: string, now?: string): string {
    const trimmed = name.trim();
    if (trimmed.length === 0) {
      throw new GatewayError('ERR_VALIDATION', 'Broker key name must be a non-empty string', {
        field: 'name',
      });
    }
    const createdAt = now ?? new Date().toISOString();

    return this.database.transaction(() => {
      const existing = this.database.db
        .prepare('SELECT key_hex FROM broker_keys WHERE name = ?')
        .get(trimmed) as { key_hex: string } | undefined;
      if (existing !== undefined) {
        return existing.key_hex;
      }

      const keyHex = randomBytes(32).toString('hex');
      this.database.db
        .prepare('INSERT INTO broker_keys (name, key_hex, created_at) VALUES (?, ?, ?)')
        .run(trimmed, keyHex, createdAt);
      return keyHex;
    });
  }
}
