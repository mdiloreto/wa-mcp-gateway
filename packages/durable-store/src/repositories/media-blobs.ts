import {
  AllowedMediaMimeTypeSchema,
  GatewayError,
  SHA256_HEX_REGEX,
  TERMINAL_OUTBOX_STATUSES,
  type AllowedMediaMimeType,
} from '@wa-mcp-gateway/core-contracts';
import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  createReadStream,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';
import type { DurableSqliteDatabase } from '../database.js';
import { stripMediaMetadata } from '../exif-strip.js';
import type {
  MediaGcResult,
  MediaQuotaConfig,
  MediaRefRecord,
  OrphanSweepResult,
  StageMediaInput,
} from '../types.js';

export const DEFAULT_MEDIA_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const DEFAULT_MEDIA_QUOTAS: Readonly<MediaQuotaConfig> = Object.freeze({
  maxBytesPerToken: 32 * 1024 * 1024, // 32 MiB active staged bytes per token
  maxFilesPerToken: 50,
  maxStagesPerWindow: 30,
  rateWindowMs: 60_000,
  defaultTtlMs: DEFAULT_MEDIA_TTL_MS,
});

interface MediaRefRow {
  readonly media_ref: string;
  readonly sha256: string;
  readonly token_id: string;
  readonly account_id: string;
  readonly mime_type: string;
  readonly file_name: string;
  readonly size_bytes: number;
  readonly expires_at: string;
  readonly created_at: string;
}

function mapMediaRefRow(row: MediaRefRow): MediaRefRecord {
  return {
    mediaRef: row.media_ref,
    sha256: row.sha256,
    tokenId: row.token_id,
    accountId: row.account_id,
    mimeType: AllowedMediaMimeTypeSchema.parse(row.mime_type),
    fileName: row.file_name,
    sizeBytes: row.size_bytes,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

function fsyncDirectory(dirPath: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dirPath, 'r');
    fsyncSync(fd);
  } catch {
    // Some container/tmpfs environments disallow fsync on directory fds; ignore EINVAL/EBADF safely.
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

function writeFileAtomically(dirPath: string, fileName: string, data: Buffer): string {
  const finalPath = path.join(dirPath, fileName);
  if (existsSync(finalPath)) {
    return finalPath;
  }

  const tmpName = `.tmp-${fileName}-${randomUUID()}`;
  const tmpPath = path.join(dirPath, tmpName);
  const fd = openSync(tmpPath, 'wx', 0o600);
  try {
    let offset = 0;
    while (offset < data.byteLength) {
      const written = writeSync(fd, data, offset, data.byteLength - offset);
      offset += written;
    }
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort temp cleanup.
    }
    throw err;
  }
  closeSync(fd);

  renameSync(tmpPath, finalPath);
  fsyncDirectory(dirPath);
  return finalPath;
}

const TERMINAL_STATUS_SQL = TERMINAL_OUTBOX_STATUSES.map((s) => `'${s}'`).join(', ');

export class MediaBlobStore {
  public readonly blobsDir: string;
  public readonly quotas: MediaQuotaConfig;

  public constructor(
    private readonly database: DurableSqliteDatabase,
    blobsDir: string,
    quotas?: Partial<MediaQuotaConfig>,
  ) {
    this.blobsDir = path.resolve(blobsDir);
    this.quotas = {
      ...DEFAULT_MEDIA_QUOTAS,
      ...quotas,
    };
    if (!existsSync(this.blobsDir)) {
      mkdirSync(this.blobsDir, { recursive: true, mode: 0o700 });
    }
  }

  /**
   * Stages a media payload:
   * 1. Strips EXIF/GPS/XMP metadata for JPEG and WebP BEFORE hashing.
   * 2. Enforces per-token bytes, file count, and staging rate quotas BEFORE touching `blobsDir`.
   * 3. Writes content-addressed SHA-256 blob atomically into `blobsDir`.
   * 4. Records `(tokenId, accountId)`-bound `mediaRef` with 24h default TTL.
   */
  public stage(input: StageMediaInput): MediaRefRecord {
    const mimeType: AllowedMediaMimeType = AllowedMediaMimeTypeSchema.parse(input.mimeType);
    if (input.bytes.byteLength === 0) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Media payload cannot be empty');
    }
    if (input.fileName.trim().length === 0 || input.fileName.length > 255) {
      throw new GatewayError('ERR_VALIDATION', 'Invalid media fileName', { field: 'fileName' });
    }

    const nowDate = input.now ?? new Date();
    const nowIso = nowDate.toISOString();
    const ttlMs = input.ttlMs ?? this.quotas.defaultTtlMs;
    const expiresAt = new Date(nowDate.getTime() + ttlMs).toISOString();

    // Strip EXIF/GPS/XMP metadata BEFORE SHA-256 content-addressing.
    const cleaned = stripMediaMetadata(mimeType, input.bytes);
    const sha256 = createHash('sha256').update(cleaned).digest('hex');
    const sizeBytes = cleaned.byteLength;

    // Enforce quotas and verify account existence BEFORE writing any file to blobsDir.
    this.database.transaction(() => {
      const account = this.database.db
        .prepare('SELECT id FROM accounts WHERE id = ?')
        .get(input.accountId) as { id: string } | undefined;
      if (account === undefined) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${input.accountId}' not found`);
      }

      if (!input.skipQuotaCheck) {
        this.assertQuotaAvailable(input.tokenId, sizeBytes, nowDate);
      }
    });

    // Write content-addressed blob atomically to separate blobsDir.
    writeFileAtomically(this.blobsDir, sha256, cleaned);

    const mediaRef = `mref_${randomUUID()}`;

    return this.database.transaction(() => {
      // Re-verify quotas atomically inside the final commit transaction.
      if (!input.skipQuotaCheck) {
        this.assertQuotaAvailable(input.tokenId, sizeBytes, nowDate);
      }

      this.database.db
        .prepare(
          `INSERT OR IGNORE INTO media_blobs (sha256, size_bytes, mime_type, created_at)
           VALUES (?, ?, ?, ?)`,
        )
        .run(sha256, sizeBytes, mimeType, nowIso);

      this.database.db
        .prepare(
          `INSERT INTO media_refs (
            media_ref, sha256, token_id, account_id, mime_type, file_name,
            size_bytes, expires_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          mediaRef,
          sha256,
          input.tokenId,
          input.accountId,
          mimeType,
          input.fileName,
          sizeBytes,
          expiresAt,
          nowIso,
        );

      this.database.db
        .prepare(
          'INSERT INTO media_stage_events (token_id, size_bytes, created_at) VALUES (?, ?, ?)',
        )
        .run(input.tokenId, sizeBytes, nowIso);

      return {
        mediaRef,
        sha256,
        tokenId: input.tokenId,
        accountId: input.accountId,
        mimeType,
        fileName: input.fileName,
        sizeBytes,
        expiresAt,
        createdAt: nowIso,
      };
    });
  }

  private assertQuotaAvailable(tokenId: string, incomingBytes: number, nowDate: Date): void {
    const nowIso = nowDate.toISOString();
    const usage = this.database.db
      .prepare(
        `SELECT COUNT(*) AS file_count, COALESCE(SUM(size_bytes), 0) AS total_bytes
         FROM media_refs
         WHERE token_id = ? AND expires_at > ?`,
      )
      .get(tokenId, nowIso) as { file_count: number; total_bytes: number } | undefined;

    const currentFiles = usage?.file_count ?? 0;
    const currentBytes = usage?.total_bytes ?? 0;

    if (currentFiles + 1 > this.quotas.maxFilesPerToken) {
      throw new GatewayError(
        'ERR_MEDIA_QUOTA_EXCEEDED',
        `Token '${tokenId}' exceeded maximum staged file count quota (${this.quotas.maxFilesPerToken})`,
        { quota: 'file_count', limit: this.quotas.maxFilesPerToken },
      );
    }

    if (currentBytes + incomingBytes > this.quotas.maxBytesPerToken) {
      throw new GatewayError(
        'ERR_MEDIA_QUOTA_EXCEEDED',
        `Token '${tokenId}' exceeded maximum staged bytes quota (${this.quotas.maxBytesPerToken})`,
        { quota: 'bytes', limit: this.quotas.maxBytesPerToken },
      );
    }

    const windowStartIso = new Date(nowDate.getTime() - this.quotas.rateWindowMs).toISOString();
    const rateRow = this.database.db
      .prepare(
        `SELECT COUNT(*) AS stage_count
         FROM media_stage_events
         WHERE token_id = ? AND created_at > ?`,
      )
      .get(tokenId, windowStartIso) as { stage_count: number } | undefined;

    const recentStages = rateRow?.stage_count ?? 0;
    if (recentStages >= this.quotas.maxStagesPerWindow) {
      throw new GatewayError(
        'ERR_MEDIA_QUOTA_EXCEEDED',
        `Token '${tokenId}' exceeded media staging rate quota (${this.quotas.maxStagesPerWindow} per ${this.quotas.rateWindowMs}ms)`,
        { quota: 'rate', limit: this.quotas.maxStagesPerWindow },
      );
    }
  }

  /**
   * Resolves a `mediaRef` strictly enforcing `(tokenId, accountId)` ownership and TTL.
   */
  public getScopedRef(
    mediaRef: string,
    scope: { readonly tokenId: string; readonly accountId: string; readonly now?: Date },
  ): MediaRefRecord {
    const nowIso = (scope.now ?? new Date()).toISOString();
    const row = this.database.db
      .prepare(
        `SELECT * FROM media_refs
         WHERE media_ref = ? AND token_id = ? AND account_id = ?`,
      )
      .get(mediaRef, scope.tokenId, scope.accountId) as MediaRefRow | undefined;

    if (row === undefined || Date.parse(row.expires_at) <= Date.parse(nowIso)) {
      throw new GatewayError('ERR_NOT_FOUND', `Media reference '${mediaRef}' not found or expired`);
    }

    return mapMediaRefRow(row);
  }

  public getRefUnscoped(mediaRef: string): MediaRefRecord | null {
    const row = this.database.db
      .prepare('SELECT * FROM media_refs WHERE media_ref = ?')
      .get(mediaRef) as MediaRefRow | undefined;
    return row === undefined ? null : mapMediaRefRow(row);
  }

  public getBlobPath(sha256: string): string {
    const normalized = sha256.toLowerCase();
    if (!SHA256_HEX_REGEX.test(normalized)) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid blob SHA-256 digest');
    }
    return path.join(this.blobsDir, normalized);
  }

  public readBlobBytes(sha256: string): Buffer {
    const blobPath = this.getBlobPath(sha256);
    if (!existsSync(blobPath)) {
      throw new GatewayError('ERR_NOT_FOUND', `Media blob '${sha256}' not found on disk`);
    }
    return readFileSync(blobPath);
  }

  public openBlobStream(sha256: string): AsyncIterable<Uint8Array> {
    const blobPath = this.getBlobPath(sha256);
    if (!existsSync(blobPath)) {
      throw new GatewayError('ERR_NOT_FOUND', `Media blob '${sha256}' not found on disk`);
    }
    return createReadStream(blobPath, { highWaterMark: 64 * 1024 });
  }

  /**
   * Refcount garbage collection:
   * - Removes expired `media_refs` ONLY when not referenced by any non-terminal outbox row.
   * - Removes unreferenced `media_blobs` (neither referenced by remaining `media_refs`
   *   nor by any non-terminal outbox row) from SQLite and unlinks their files from `blobsDir`.
   */
  public runGc(now?: Date): MediaGcResult {
    const nowDate = now ?? new Date();
    const nowIso = nowDate.toISOString();
    const rateCutoffIso = new Date(nowDate.getTime() - this.quotas.rateWindowMs).toISOString();

    const { expiredRefsRemoved, expiredRefsPreserved, blobsToDelete } = this.database.transaction(
      () => {
        const preservedRow = this.database.db
          .prepare(
            `SELECT COUNT(*) AS count
             FROM media_refs mr
             WHERE mr.expires_at <= ?
               AND EXISTS (
                 SELECT 1 FROM outbox o
                 WHERE o.media_ref = mr.media_ref
                   AND o.status NOT IN (${TERMINAL_STATUS_SQL})
               )`,
          )
          .get(nowIso) as { count: number } | undefined;

        const deleteRefsResult = this.database.db
          .prepare(
            `DELETE FROM media_refs
             WHERE expires_at <= ?
               AND NOT EXISTS (
                 SELECT 1 FROM outbox o
                 WHERE o.media_ref = media_refs.media_ref
                   AND o.status NOT IN (${TERMINAL_STATUS_SQL})
               )`,
          )
          .run(nowIso);

        const unreferencedBlobs = this.database.db
          .prepare(
            `SELECT mb.sha256
             FROM media_blobs mb
             WHERE NOT EXISTS (
               SELECT 1 FROM media_refs mr WHERE mr.sha256 = mb.sha256
             )
               AND NOT EXISTS (
                 SELECT 1 FROM outbox o
                 WHERE o.media_sha256 = mb.sha256
                   AND o.status NOT IN (${TERMINAL_STATUS_SQL})
               )`,
          )
          .all() as { sha256: string }[];

        const deleteBlobStmt = this.database.db.prepare(
          'DELETE FROM media_blobs WHERE sha256 = ?',
        );
        for (const row of unreferencedBlobs) {
          deleteBlobStmt.run(row.sha256);
        }

        // Clean up expired staging rate-window events.
        this.database.db
          .prepare('DELETE FROM media_stage_events WHERE created_at <= ?')
          .run(rateCutoffIso);

        return {
          expiredRefsRemoved: Number(deleteRefsResult.changes),
          expiredRefsPreserved: preservedRow?.count ?? 0,
          blobsToDelete: unreferencedBlobs.map((r) => r.sha256),
        };
      },
    );

    let blobsRemoved = 0;
    for (const sha256 of blobsToDelete) {
      const blobPath = path.join(this.blobsDir, sha256);
      if (existsSync(blobPath)) {
        unlinkSync(blobPath);
      }
      blobsRemoved += 1;
    }
    if (blobsRemoved > 0) {
      fsyncDirectory(this.blobsDir);
    }

    return {
      expiredRefsRemoved,
      expiredRefsPreserved,
      blobsRemoved,
    };
  }

  /**
   * Startup orphan sweep: deletes leftover `.tmp-*` staging files and any file
   * inside `blobsDir` not tracked in `media_blobs`.
   */
  public sweepOrphanFiles(): OrphanSweepResult {
    const knownRows = this.database.db
      .prepare('SELECT sha256 FROM media_blobs')
      .all() as { sha256: string }[];
    const knownSet = new Set<string>(knownRows.map((r) => r.sha256));

    let tempFilesRemoved = 0;
    let orphanBlobsRemoved = 0;

    const entries = readdirSync(this.blobsDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isFile()) {
        continue;
      }
      const fullPath = path.join(this.blobsDir, entry.name);
      if (entry.name.startsWith('.tmp-')) {
        unlinkSync(fullPath);
        tempFilesRemoved += 1;
        continue;
      }
      if (!knownSet.has(entry.name)) {
        unlinkSync(fullPath);
        orphanBlobsRemoved += 1;
      }
    }

    if (tempFilesRemoved > 0 || orphanBlobsRemoved > 0) {
      fsyncDirectory(this.blobsDir);
    }

    return {
      tempFilesRemoved,
      orphanBlobsRemoved,
    };
  }
}
