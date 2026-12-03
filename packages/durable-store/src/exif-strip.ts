import { GatewayError, type AllowedMediaMimeType } from '@wa-mcp-gateway/core-contracts';

// JPEG markers carrying EXIF/GPS/XMP/IPTC/comments that must be stripped before hashing/storage.
const JPEG_STRIPPED_MARKERS = new Set<number>([
  0xe1, // APP1 (EXIF, GPS, XMP)
  0xec, // APP12 (Picture Info / Ducky)
  0xed, // APP13 (Photoshop / IPTC)
  0xfe, // COM (Comment)
]);

function isStandaloneJpegMarker(marker: number): boolean {
  return (
    marker === 0x01 || // TEM
    marker === 0xd8 || // SOI
    marker === 0xd9 || // EOI
    (marker >= 0xd0 && marker <= 0xd7) // RST0..RST7
  );
}

/**
 * Strips EXIF, GPS, XMP, IPTC, and comment segments from a JPEG buffer without
 * touching image scan data or requiring native image libraries.
 */
export function stripJpegMetadata(input: Uint8Array): Buffer {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buf.byteLength < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid JPEG header (missing SOI marker)');
  }

  const parts: Buffer[] = [buf.subarray(0, 2)];
  let offset = 2;

  while (offset < buf.byteLength) {
    // Expect 0xFF marker prefix; skip fill 0xFF bytes per JPEG spec.
    if (buf[offset] !== 0xff) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Malformed JPEG segment alignment');
    }
    while (offset < buf.byteLength && buf[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= buf.byteLength) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Truncated JPEG marker');
    }

    const marker = buf[offset];
    if (marker === undefined) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Truncated JPEG marker');
    }
    offset += 1;

    // Start of Scan (SOS): copy marker + scan header + entropy data + EOI verbatim.
    if (marker === 0xda) {
      parts.push(Buffer.from([0xff, 0xda]));
      parts.push(buf.subarray(offset));
      return Buffer.concat(parts);
    }

    if (marker === 0xd9) {
      parts.push(Buffer.from([0xff, 0xd9]));
      return Buffer.concat(parts);
    }

    if (isStandaloneJpegMarker(marker)) {
      parts.push(Buffer.from([0xff, marker]));
      continue;
    }

    if (offset + 2 > buf.byteLength) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Truncated JPEG segment length');
    }

    const segmentLength = buf.readUInt16BE(offset);
    if (segmentLength < 2 || offset + segmentLength > buf.byteLength) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid JPEG segment length');
    }

    const segmentEnd = offset + segmentLength;
    if (!JPEG_STRIPPED_MARKERS.has(marker)) {
      parts.push(Buffer.from([0xff, marker]));
      parts.push(buf.subarray(offset, segmentEnd));
    }

    offset = segmentEnd;
  }

  return Buffer.concat(parts);
}

const WEBP_VP8X_EXIF_FLAG = 0x08;
const WEBP_VP8X_XMP_FLAG = 0x04;

/**
 * Strips EXIF and XMP RIFF chunks from a WebP container and clears the EXIF/XMP
 * feature bits in any VP8X extended header chunk, updating the RIFF container length.
 */
export function stripWebpMetadata(input: Uint8Array): Buffer {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (
    buf.byteLength < 12 ||
    buf.toString('ascii', 0, 4) !== 'RIFF' ||
    buf.toString('ascii', 8, 12) !== 'WEBP'
  ) {
    throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid WebP RIFF container header');
  }

  const declaredRiffSize = buf.readUInt32LE(4);
  if (declaredRiffSize < 4 || 8 + declaredRiffSize > buf.byteLength) {
    throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid or truncated WebP RIFF length');
  }

  const riffEnd = 8 + declaredRiffSize;
  const keptChunks: Buffer[] = [];
  let offset = 12;

  while (offset < riffEnd) {
    if (offset + 8 > riffEnd) {
      throw new GatewayError('ERR_MEDIA_INVALID', 'Truncated WebP chunk header');
    }

    const fourCc = buf.toString('ascii', offset, offset + 4);
    const chunkSize = buf.readUInt32LE(offset + 4);
    const paddedSize = chunkSize + (chunkSize % 2);
    const chunkEnd = offset + 8 + paddedSize;

    if (chunkEnd > riffEnd) {
      throw new GatewayError('ERR_MEDIA_INVALID', `Truncated WebP chunk '${fourCc}'`);
    }

    if (fourCc === 'EXIF' || fourCc === 'XMP ') {
      offset = chunkEnd;
      continue;
    }

    if (fourCc === 'VP8X') {
      if (chunkSize < 10) {
        throw new GatewayError('ERR_MEDIA_INVALID', 'Invalid WebP VP8X chunk length');
      }
      const chunkCopy = Buffer.from(buf.subarray(offset, chunkEnd));
      const flagsByte = chunkCopy[8] ?? 0;
      chunkCopy[8] = flagsByte & ~(WEBP_VP8X_EXIF_FLAG | WEBP_VP8X_XMP_FLAG);
      keptChunks.push(chunkCopy);
    } else {
      keptChunks.push(buf.subarray(offset, chunkEnd));
    }

    offset = chunkEnd;
  }

  const chunksPayload = Buffer.concat(keptChunks);
  const totalSize = 12 + chunksPayload.byteLength;
  const output = Buffer.allocUnsafe(totalSize);
  output.write('RIFF', 0, 'ascii');
  output.writeUInt32LE(totalSize - 8, 4);
  output.write('WEBP', 8, 'ascii');
  chunksPayload.copy(output, 12);

  return output;
}

/**
 * Strips EXIF/GPS/XMP metadata for JPEG and WebP inputs; returns other allowed
 * media types unchanged.
 */
export function stripMediaMetadata(
  mimeType: AllowedMediaMimeType,
  bytes: Uint8Array,
): Buffer {
  if (mimeType === 'image/jpeg') {
    return stripJpegMetadata(bytes);
  }
  if (mimeType === 'image/webp') {
    return stripWebpMetadata(bytes);
  }
  return Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
}
