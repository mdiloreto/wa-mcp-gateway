import { isGatewayError } from '@wa-mcp-gateway/core-contracts';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { openDurableStore, stripJpegMetadata, stripWebpMetadata } from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-media-'));
  tempDirs.push(dir);
  return dir;
}

/**
 * Builds a syntactically valid minimal JPEG with JFIF APP0, optional EXIF/GPS APP1,
 * optional COM comment, SOF0, and SOS scan data + EOI.
 */
function buildSyntheticJpeg(options: {
  readonly exifPayload?: string;
  readonly comment?: string;
  readonly scanBytes?: Uint8Array;
}): Buffer {
  const parts: Buffer[] = [];
  // SOI
  parts.push(Buffer.from([0xff, 0xd8]));

  // APP0 (JFIF) - must be preserved
  const jfifBody = Buffer.from('JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00', 'binary');
  const app0Header = Buffer.alloc(4);
  app0Header[0] = 0xff;
  app0Header[1] = 0xe0;
  app0Header.writeUInt16BE(jfifBody.byteLength + 2, 2);
  parts.push(app0Header, jfifBody);

  // APP1 (EXIF/GPS) - must be stripped
  if (options.exifPayload !== undefined) {
    const exifBody = Buffer.from(`Exif\0\0${options.exifPayload}`, 'utf8');
    const app1Header = Buffer.alloc(4);
    app1Header[0] = 0xff;
    app1Header[1] = 0xe1;
    app1Header.writeUInt16BE(exifBody.byteLength + 2, 2);
    parts.push(app1Header, exifBody);
  }

  // COM (Comment) - must be stripped
  if (options.comment !== undefined) {
    const comBody = Buffer.from(options.comment, 'utf8');
    const comHeader = Buffer.alloc(4);
    comHeader[0] = 0xff;
    comHeader[1] = 0xfe;
    comHeader.writeUInt16BE(comBody.byteLength + 2, 2);
    parts.push(comHeader, comBody);
  }

  // SOS + scan data + EOI
  const scan = Buffer.from(options.scanBytes ?? [0x00, 0x01, 0x02, 0x03, 0xff, 0xd9]);
  parts.push(Buffer.from([0xff, 0xda]), scan);
  return Buffer.concat(parts);
}

/**
 * Builds a syntactically valid extended WebP RIFF container with VP8X, optional EXIF/XMP chunks,
 * and a VP8 bitstream chunk.
 */
function buildSyntheticWebp(options: {
  readonly exifPayload?: string;
  readonly xmpPayload?: string;
  readonly vp8Data?: Buffer;
}): Buffer {
  const chunks: Buffer[] = [];

  const pushChunk = (fourCc: string, payload: Buffer): void => {
    const hdr = Buffer.alloc(8);
    hdr.write(fourCc, 0, 'ascii');
    hdr.writeUInt32LE(payload.byteLength, 4);
    chunks.push(hdr, payload);
    if (payload.byteLength % 2 === 1) {
      chunks.push(Buffer.from([0x00]));
    }
  };

  // VP8X (10 bytes): set EXIF (0x08) and XMP (0x04) bits when present, plus ICC (0x20) bit to confirm others preserved.
  const vp8x = Buffer.alloc(10, 0);
  vp8x[0] =
    0x20 |
    (options.exifPayload !== undefined ? 0x08 : 0) |
    (options.xmpPayload !== undefined ? 0x04 : 0);
  pushChunk('VP8X', vp8x);

  pushChunk('VP8 ', options.vp8Data ?? Buffer.from([0xde, 0xad, 0xbe, 0xef]));

  if (options.exifPayload !== undefined) {
    pushChunk('EXIF', Buffer.from(options.exifPayload, 'utf8'));
  }
  if (options.xmpPayload !== undefined) {
    pushChunk('XMP ', Buffer.from(options.xmpPayload, 'utf8'));
  }

  const body = Buffer.concat(chunks);
  const riff = Buffer.alloc(12 + body.byteLength);
  riff.write('RIFF', 0, 'ascii');
  riff.writeUInt32LE(4 + body.byteLength, 4);
  riff.write('WEBP', 8, 'ascii');
  body.copy(riff, 12);
  return riff;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('MediaBlobStore EXIF stripping, scoping, quotas, refcount GC, and orphan sweep', () => {
  it('strips EXIF/GPS/COM from JPEG and EXIF/XMP from WebP before SHA-256 content-addressing', () => {
    const jpegWithGps = buildSyntheticJpeg({
      exifPayload: 'GPSLatitude=37.7749,GPSLongitude=-122.4194',
      comment: 'SecretCameraSerial#999',
    });
    const jpegClean = buildSyntheticJpeg({});

    const strippedJpeg = stripJpegMetadata(jpegWithGps);
    expect(strippedJpeg.toString('utf8')).not.toContain('GPSLatitude');
    expect(strippedJpeg.toString('utf8')).not.toContain('SecretCameraSerial');
    expect(strippedJpeg.toString('binary')).toContain('JFIF');
    expect(strippedJpeg.equals(jpegClean)).toBe(true);

    const webpWithExif = buildSyntheticWebp({
      exifPayload: 'GPSAltitude=420m',
      xmpPayload: '<x:xmpmeta>secret</x:xmpmeta>',
    });
    const webpClean = buildSyntheticWebp({});
    const strippedWebp = stripWebpMetadata(webpWithExif);
    expect(strippedWebp.toString('utf8')).not.toContain('GPSAltitude');
    expect(strippedWebp.toString('utf8')).not.toContain('xmpmeta');
    // VP8X chunk flags byte at offset 12 + 8 = 20: ICC bit (0x20) preserved, EXIF (0x08) & XMP (0x04) cleared.
    expect(strippedWebp[20]).toBe(0x20);
    expect(strippedWebp.equals(webpClean)).toBe(true);

    const dir = makeTempDir();
    const store = openDurableStore({
      dbPath: path.join(dir, 'broker.db'),
      blobsDir: path.join(dir, 'blobs'),
    });
    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Main' });

      const ref1 = store.mediaBlobs.stage({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        mimeType: 'image/jpeg',
        fileName: 'photo1.jpg',
        bytes: jpegWithGps,
      });
      const ref2 = store.mediaBlobs.stage({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        mimeType: 'image/jpeg',
        fileName: 'photo2.jpg',
        bytes: jpegClean,
      });

      // Stripping BEFORE hashing means both deduplicate to the exact same SHA-256 blob!
      expect(ref1.sha256).toBe(ref2.sha256);
      expect(ref1.mediaRef).not.toBe(ref2.mediaRef);
      expect(store.mediaBlobs.readBlobBytes(ref1.sha256).toString('utf8')).not.toContain(
        'GPSLatitude',
      );
    } finally {
      store.close();
    }
  });

  it('enforces (tokenId, accountId) mediaRef binding and per-token bytes/count/rate quotas without writing to disk', () => {
    const dir = makeTempDir();
    const blobsDir = path.join(dir, 'blobs');
    const store = openDurableStore({
      dbPath: path.join(dir, 'broker.db'),
      blobsDir,
      mediaQuotas: {
        maxBytesPerToken: 100,
        maxFilesPerToken: 2,
        maxStagesPerWindow: 3,
        rateWindowMs: 60_000,
      },
    });

    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Acc 1' });
      store.accounts.create({ id: 'acc_2', displayName: 'Acc 2' });

      const pdfBytes = Buffer.from('%PDF-1.7\nhello world\n', 'utf8');
      const staged = store.mediaBlobs.stage({
        tokenId: 'tok_a',
        accountId: 'acc_1',
        mimeType: 'application/pdf',
        fileName: 'doc.pdf',
        bytes: pdfBytes,
      });

      // Bound caller succeeds.
      expect(
        store.mediaBlobs.getScopedRef(staged.mediaRef, {
          tokenId: 'tok_a',
          accountId: 'acc_1',
        }).sha256,
      ).toBe(staged.sha256);

      // Different token or different account fails with ERR_NOT_FOUND.
      for (const scope of [
        { tokenId: 'tok_b', accountId: 'acc_1' },
        { tokenId: 'tok_a', accountId: 'acc_2' },
      ]) {
        try {
          store.mediaBlobs.getScopedRef(staged.mediaRef, scope);
          expect.unreachable('Expected ERR_NOT_FOUND for mismatched mediaRef scope');
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_NOT_FOUND').toBe(true);
        }
      }

      // Exceeding bytes quota fails with ERR_MEDIA_QUOTA_EXCEEDED without writing to blobsDir.
      const filesBefore = readdirSync(blobsDir);
      try {
        store.mediaBlobs.stage({
          tokenId: 'tok_a',
          accountId: 'acc_1',
          mimeType: 'application/pdf',
          fileName: 'too-big-for-quota.pdf',
          bytes: Buffer.alloc(95, 0x41),
        });
        expect.unreachable('Expected ERR_MEDIA_QUOTA_EXCEEDED (bytes)');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_MEDIA_QUOTA_EXCEEDED').toBe(true);
      }
      expect(readdirSync(blobsDir)).toEqual(filesBefore);

      // Second small file succeeds (count = 2), third exceeds maxFilesPerToken=2.
      store.mediaBlobs.stage({
        tokenId: 'tok_a',
        accountId: 'acc_1',
        mimeType: 'application/pdf',
        fileName: 'doc2.pdf',
        bytes: Buffer.from('%PDF-2', 'utf8'),
      });
      const filesAfterSecond = readdirSync(blobsDir);
      try {
        store.mediaBlobs.stage({
          tokenId: 'tok_a',
          accountId: 'acc_1',
          mimeType: 'application/pdf',
          fileName: 'doc3.pdf',
          bytes: Buffer.from('%PDF-3', 'utf8'),
        });
        expect.unreachable('Expected ERR_MEDIA_QUOTA_EXCEEDED (file_count)');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_MEDIA_QUOTA_EXCEEDED').toBe(true);
      }
      expect(readdirSync(blobsDir)).toEqual(filesAfterSecond);

      // Rate quota test on a fresh token with low rate cap.
      const t0 = new Date('2026-06-01T00:00:00.000Z');
      // Stage 2 files (at file cap=2), expire them, stage 1 more (3 stages in window), 4th fails rate!
      const shortTtl = 1000;
      store.mediaBlobs.stage({
        tokenId: 'tok_rate',
        accountId: 'acc_1',
        mimeType: 'application/pdf',
        fileName: 'r1.pdf',
        bytes: Buffer.from('%PDF-r1', 'utf8'),
        ttlMs: shortTtl,
        now: t0,
      });
      store.mediaBlobs.stage({
        tokenId: 'tok_rate',
        accountId: 'acc_1',
        mimeType: 'application/pdf',
        fileName: 'r2.pdf',
        bytes: Buffer.from('%PDF-r2', 'utf8'),
        ttlMs: shortTtl,
        now: new Date(t0.getTime() + 100),
      });
      store.mediaBlobs.stage({
        tokenId: 'tok_rate',
        accountId: 'acc_1',
        mimeType: 'application/pdf',
        fileName: 'r3.pdf',
        bytes: Buffer.from('%PDF-r3', 'utf8'),
        ttlMs: shortTtl,
        now: new Date(t0.getTime() + 2000),
      });

      try {
        store.mediaBlobs.stage({
          tokenId: 'tok_rate',
          accountId: 'acc_1',
          mimeType: 'application/pdf',
          fileName: 'r4.pdf',
          bytes: Buffer.from('%PDF-r4', 'utf8'),
          ttlMs: shortTtl,
          now: new Date(t0.getTime() + 4000),
        });
        expect.unreachable('Expected ERR_MEDIA_QUOTA_EXCEEDED (rate)');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_MEDIA_QUOTA_EXCEEDED').toBe(true);
      }
    } finally {
      store.close();
    }
  });

  it('preserves expired blobs referenced by non-terminal outbox rows during GC, frees them once terminal, and sweeps startup orphans', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'broker.db');
    const blobsDir = path.join(dir, 'blobs');

    const store = openDurableStore({ dbPath, blobsDir });
    let keptSha256: string;
    let outboxId: string;

    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Main' });

      const t0 = new Date('2026-06-01T00:00:00.000Z');
      const refReferenced = store.mediaBlobs.stage({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        mimeType: 'image/png',
        fileName: 'attached.png',
        bytes: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x01, 0x02]),
        now: t0,
      });
      const refUnreferenced = store.mediaBlobs.stage({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        mimeType: 'image/png',
        fileName: 'unused.png',
        bytes: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x09, 0x08]),
        now: t0,
      });
      keptSha256 = refReferenced.sha256;

      // Stream verification.
      const streamedChunks: Buffer[] = [];
      for await (const chunk of store.mediaBlobs.openBlobStream(refReferenced.sha256)) {
        streamedChunks.push(Buffer.from(chunk));
      }
      expect(Buffer.concat(streamedChunks)).toEqual(
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x01, 0x02]),
      );

      // Reference refReferenced from a pending_approval outbox row.
      const obx = store.outbox.create({
        accountId: 'acc_1',
        aliasId: 'als_1',
        tokenId: 'tok_1',
        action: 'send:media',
        initialStatus: 'pending_approval',
        idempotencyKey: 'idem-media-1',
        payload: {
          action: 'send:media',
          mediaRef: refReferenced.mediaRef,
          mediaSha256: refReferenced.sha256,
          mimeType: 'image/png',
          fileName: 'attached.png',
        },
        approvalReason: 'media_send',
      });
      outboxId = obx.id;

      // Advance past 24h TTL and run GC.
      const after25Hours = new Date(t0.getTime() + 25 * 60 * 60 * 1000);
      const gc1 = store.mediaBlobs.runGc(after25Hours);
      expect(gc1.expiredRefsRemoved).toBe(1);
      expect(gc1.expiredRefsPreserved).toBe(1);
      expect(gc1.blobsRemoved).toBe(1);

      // Unreferenced blob removed; referenced blob preserved on disk!
      expect(existsSync(store.mediaBlobs.getBlobPath(refUnreferenced.sha256))).toBe(false);
      expect(existsSync(store.mediaBlobs.getBlobPath(refReferenced.sha256))).toBe(true);

      // Transition outbox row to terminal (cancelled), then GC cleans up ref + blob.
      store.outbox.reject(outboxId);
      const gc2 = store.mediaBlobs.runGc(after25Hours);
      expect(gc2.expiredRefsRemoved).toBe(1);
      expect(gc2.expiredRefsPreserved).toBe(0);
      expect(gc2.blobsRemoved).toBe(1);
      expect(existsSync(store.mediaBlobs.getBlobPath(keptSha256))).toBe(false);

      // Stage a fresh blob so we verify startup orphan sweep keeps tracked blobs.
      const tracked = store.mediaBlobs.stage({
        tokenId: 'tok_1',
        accountId: 'acc_1',
        mimeType: 'application/pdf',
        fileName: 'keep.pdf',
        bytes: Buffer.from('%PDF-keep', 'utf8'),
      });
      keptSha256 = tracked.sha256;
    } finally {
      store.close();
    }

    // Plant leftover .tmp-* file and unreferenced orphan file before reopening.
    const tmpFile = path.join(blobsDir, '.tmp-leftover-crash');
    const orphanFile = path.join(blobsDir, 'a'.repeat(64));
    writeFileSync(tmpFile, 'partial');
    writeFileSync(orphanFile, 'orphan');

    const reopened = openDurableStore({ dbPath, blobsDir });
    try {
      expect(reopened.startupOrphanSweep).toEqual({
        tempFilesRemoved: 1,
        orphanBlobsRemoved: 1,
      });
      expect(existsSync(tmpFile)).toBe(false);
      expect(existsSync(orphanFile)).toBe(false);
      expect(existsSync(reopened.mediaBlobs.getBlobPath(keptSha256))).toBe(true);
    } finally {
      reopened.close();
    }
  });
});
