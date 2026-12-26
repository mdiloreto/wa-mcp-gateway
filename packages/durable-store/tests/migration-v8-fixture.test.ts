import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { MIGRATIONS, applyMigrations, openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('schema v8 -> v9 automatic approval challenges', () => {
  it('keeps an existing challenge row and adds the nullable column', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-mig-v9-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'broker.db');
    const now = '2026-12-10T12:00:00.000Z';
    const opHash = 'a'.repeat(64);

    const seed = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true });
    try {
      applyMigrations(
        seed,
        MIGRATIONS.filter((m) => m.version <= 8),
      );
      seed
        .prepare(
          `INSERT INTO stepup_factors (id, factor_type, label, metadata_json, active, created_at)
           VALUES ('fac_v8', 'passkey', 'key', '{}', 1, ?)`,
        )
        .run(now);
      seed
        .prepare(
          `INSERT INTO stepup_challenges (
            id, factor_id, operation, op_hash, code_hash, attempts, max_attempts, expires_at,
            consumed_at, invalidated_at, created_at
          ) VALUES ('chg_v8', 'fac_v8', 'outbox:approve', ?, NULL, 0, 5, '2999-01-01T00:00:00.000Z', NULL, NULL, ?)`,
        )
        .run(opHash, now);
    } finally {
      seed.close();
    }

    const store = openDurableStore({ dbPath, blobsDir: path.join(dir, 'blobs') });
    try {
      expect(store.database.getAppliedMigrations().map((m) => m.version)).toEqual([
        1, 2, 3, 4, 5, 6, 7, 8, 9,
      ]);
      const existing = store.stepUp.getChallengeById('chg_v8');
      expect(existing?.opHash).toBe(opHash);
      expect(existing?.autoApproveOutboxId).toBeNull();
      expect(store.stepUp.findLiveAutoApproveChallenge('obx_any')).toBeNull();

      const created = store.stepUp.createChallenge({
        factorId: 'fac_v8',
        operation: 'outbox:approve',
        opHash,
        autoApproveOutboxId: 'obx_1',
      });
      expect(created.autoApproveOutboxId).toBe('obx_1');
      expect(store.stepUp.findLiveAutoApproveChallenge('obx_1')?.id).toBe(created.id);
      store.stepUp.invalidateChallenge(created.id);
      expect(store.stepUp.findLiveAutoApproveChallenge('obx_1')).toBeNull();
    } finally {
      store.close();
    }
  });
});
