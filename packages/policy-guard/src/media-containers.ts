import { crc32, inflateRawSync } from 'node:zlib';
import { DOCX_MIME, XLSX_MIME } from '@wa-mcp-gateway/core-contracts';
import { SaxesParser } from 'saxes';

const MP4_BRAND = /^(?:isom|iso[2-9]|mp4[12]|avc1|M4V |dash)$/;

export function isMp4Video(data: Buffer): boolean {
  const found = { video: false, media: false };
  let boxes = 0;
  const path = ['moov', 'trak', 'mdia', 'hdlr'];
  function inspect(start: number, end: number, depth: number): boolean {
    for (let pos = start; pos < end;) {
      if (++boxes > 8192 || end - pos < 8) return false;
      const type = data.toString('latin1', pos + 4, pos + 8);
      let size = data.readUInt32BE(pos);
      const body = pos + (size === 1 ? 16 : 8);
      if (body > end) return false;
      if (size === 1) size = Number(data.readBigUInt64BE(pos + 8));
      else if (size === 0) size = end - pos;
      const next = pos + size;
      if (next < body || next > end) return false;
      if (pos === 0) {
        if (type !== 'ftyp' || next - body < 8 || next - body > 4096 || (next - body) % 4 !== 0) return false;
        let supported = false;
        for (let i = body; i < next && !supported; i += 4) {
          if (i !== body + 4) supported = MP4_BRAND.test(data.toString('latin1', i, i + 4));
        }
        if (!supported) return false;
      } else if (depth === 0 && type === 'mdat' && body < next) {
        found.media = true;
      } else if (type === path[depth]) {
        if (type === 'hdlr') {
          if (next - body >= 24 && data.toString('latin1', body + 8, body + 12) === 'vide') found.video = true;
        } else if (!inspect(body, next, depth + 1)) return false;
      }
      pos = next;
    }
    return true;
  }
  return inspect(0, data.length, 0) && found.video && found.media;
}

const WORD = 'word/document.xml';
const EXCEL = 'xl/workbook.xml';
const TYPES_NS = 'http://schemas.openxmlformats.org/package/2006/content-types';
const MAX_MANIFEST_BYTES = 256 * 1024;

function matchesManifest(xml: Buffer, main: string): boolean {
  const parser = new SaxesParser({ xmlns: true });
  let depth = 0;
  let found = false;
  const expected = main === WORD
    ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'
    : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml';
  parser.on('doctype', () => { throw new Error('Unexpected DTD'); });
  parser.on('opentag', (tag) => {
    depth++;
    const validTag = depth === 1
      ? tag.local === 'Types'
      : depth === 2 && ['Default', 'Override'].includes(tag.local);
    if (tag.uri !== TYPES_NS || !validTag) {
      throw new Error('Invalid content types');
    }
    const type = tag.attributes.ContentType?.value ?? '';
    if (/macro|vba/i.test(type)) throw new Error('Macro content');
    if (tag.local === 'Override' && tag.attributes.PartName?.value === '/' + main) {
      if (found || type !== expected) throw new Error('Invalid main part');
      found = true;
    }
  });
  parser.on('closetag', () => { depth--; });
  parser.write(new TextDecoder('utf-8', { fatal: true }).decode(xml)).close();
  return found;
}

// Read only the standard single-disk ZIP directory and the bounded manifest.
// Never extract arbitrary entries or allocate from untrusted ZIP size fields.
export function detectOfficeMime(data: Buffer): typeof DOCX_MIME | typeof XLSX_MIME | null {
  try {
    const end = data.lastIndexOf('PK\x05\x06', data.length - 22, 'latin1');
    if (end < 0 || end + 22 + data.readUInt16LE(end + 20) !== data.length ||
        data.readUInt32LE(end + 4) !== 0) return null;
    const count = data.readUInt16LE(end + 10);
    const directory = data.readUInt32LE(end + 16);
    if (count > 4096 || count !== data.readUInt16LE(end + 8) ||
        directory + data.readUInt32LE(end + 12) !== end) return null;
    const names = new Set<string>();
    let manifest: Buffer | undefined;
    let expanded = 0;
    let pos = directory;
    for (let i = 0; i < count; i++) {
      if (data.readUInt32LE(pos) !== 0x02014b50) return null;
      const flags = data.readUInt16LE(pos + 8);
      const method = data.readUInt16LE(pos + 10);
      const packed = data.readUInt32LE(pos + 20);
      const size = data.readUInt32LE(pos + 24);
      const length = data.readUInt16LE(pos + 28);
      const local = data.readUInt32LE(pos + 42);
      expanded += size;
      if (expanded > 128 * 1024 * 1024 || (flags & 1) || ![0, 8].includes(method) ||
          (method === 0 && packed !== size) || !length || length > 1024 ||
          data.readUInt32LE(local) !== 0x04034b50 || data.readUInt16LE(local + 6) !== flags ||
          data.readUInt16LE(local + 8) !== method || data.readUInt16LE(local + 26) !== length) return null;
      const rawName = data.subarray(pos + 46, pos + 46 + length);
      const name = rawName.toString('utf8');
      const key = name.toLowerCase();
      const start = local + 30 + length + data.readUInt16LE(local + 28);
      if (start + packed > directory || !rawName.equals(data.subarray(local + 30, local + 30 + length)) ||
          names.has(key) || name.includes('\0') || /(?:^\/|\/\/|\\|:|(?:^|\/)\.\.?(?:\/|$)|vba|macrosheet)/i.test(name)) return null;
      names.add(key);
      if ([WORD, EXCEL, '_rels/.rels'].includes(key) && (name !== key || !size || !packed)) return null;
      if (name === '[Content_Types].xml') {
        if (!size || size > MAX_MANIFEST_BYTES) return null;
        const bytes = data.subarray(start, start + packed);
        manifest = method === 0 ? bytes : inflateRawSync(bytes, { maxOutputLength: size });
        if (manifest.length !== size || crc32(manifest) !== data.readUInt32LE(pos + 16)) return null;
      }
      pos += 46 + length + data.readUInt16LE(pos + 30) + data.readUInt16LE(pos + 32);
    }
    if (pos !== end || !manifest || !names.has('_rels/.rels') || names.has(WORD) === names.has(EXCEL)) return null;
    const main = names.has(WORD) ? WORD : EXCEL;
    if (!matchesManifest(manifest, main)) return null;
    return main === WORD ? DOCX_MIME : XLSX_MIME;
  } catch {
    return null;
  }
}
