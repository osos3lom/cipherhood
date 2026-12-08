import { fail } from './types';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const strict = new TextDecoder('utf-8', { fatal: true });

export const utf8 = (s: string): Uint8Array => encoder.encode(s);
export const text = (b: Uint8Array): string => decoder.decode(b);

export function isUtf8(b: Uint8Array): boolean {
  try {
    strict.decode(b);
    return true;
  } catch {
    return false;
  }
}

/** Copy into a plain ArrayBuffer (what WebCrypto / streams want). */
export function ab(u: Uint8Array): ArrayBuffer {
  return u.slice().buffer as ArrayBuffer;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** Constant-time byte comparison for equal-length buffers. */
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Read a ReadableStream with a hard byte cap to defeat decompression bombs. */
export async function readStreamBounded(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        fail(
          `تجاوز حجم المخرج الحد الأقصى المسموح (${Math.round(maxBytes / 1048576)} م.ب) — حماية من قنابل الضغط`,
          `Decompressed output exceeded safety limit (${Math.round(maxBytes / 1048576)} MB) — decompression bomb protection`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return concat(...chunks);
}

/* ---------- hex ---------- */

export function toHex(b: Uint8Array, sep = '', prefix = ''): string {
  const h = new Array<string>(b.length);
  for (let i = 0; i < b.length; i++) h[i] = prefix + b[i].toString(16).padStart(2, '0');
  return h.join(sep);
}

export function fromHex(s: string): Uint8Array {
  const c = s.replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '');
  if (c.length % 2) fail('عدد خانات النظام الست عشري فردي', 'Odd number of hex digits');
  const out = new Uint8Array(c.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16);
  return out;
}

/* ---------- base64 ---------- */

export function toBase64(b: Uint8Array, urlSafe = false): string {
  let s = '';
  const CH = 0x8000;
  for (let i = 0; i < b.length; i += CH) s += String.fromCharCode(...b.subarray(i, i + CH));
  let r = btoa(s);
  if (urlSafe) r = r.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return r;
}

export function fromBase64(s: string): Uint8Array {
  let c = s.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (/[^A-Za-z0-9+/]/.test(c)) fail('محرف غير صالح في Base64', 'Invalid Base64 character');
  if (c.length % 4 === 1) fail('طول Base64 غير صالح', 'Invalid Base64 length');
  while (c.length % 4) c += '=';
  const bin = atob(c);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* ---------- analysis helpers ---------- */

export function entropy(b: Uint8Array): number {
  if (!b.length) return 0;
  const f = new Array<number>(256).fill(0);
  for (let i = 0; i < b.length; i++) f[b[i]]++;
  let e = 0;
  for (const c of f) {
    if (!c) continue;
    const p = c / b.length;
    e -= p * Math.log2(p);
  }
  return e;
}

const isArabic = (c: number) => (c >= 0x600 && c <= 0x6ff) || (c >= 0x750 && c <= 0x77f) || (c >= 0xfb50 && c <= 0xfeff);

/** 0..1 — share of characters that are printable (Latin, Arabic, punctuation, emoji…). */
export function readability(b: Uint8Array): number {
  if (!b.length || !isUtf8(b)) return 0;
  const s = text(b);
  let good = 0;
  let total = 0;
  for (const ch of s) {
    total++;
    const c = ch.codePointAt(0)!;
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || isArabic(c) || (c >= 0xa0 && c < 0x600) || (c >= 0x2000 && c < 0x2bff) || c >= 0x1f300) good++;
  }
  return total ? good / total : 0;
}

/** Share of letters/spaces — separates prose from encoded noise. */
export function letterRatio(s: string): number {
  if (!s.length) return 0;
  let n = 0;
  let total = 0;
  for (const ch of s) {
    total++;
    if (/[\p{L}\s]/u.test(ch)) n++;
  }
  return n / total;
}

export function arabicRatio(s: string): number {
  let a = 0;
  let total = 0;
  for (const ch of s) {
    if (/\s/.test(ch)) continue;
    total++;
    if (isArabic(ch.codePointAt(0)!)) a++;
  }
  return total ? a / total : 0;
}

export function looksBinary(b: Uint8Array): boolean {
  if (!b.length) return false;
  if (!isUtf8(b)) return true;
  const s = text(b);
  let ctrl = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 32 && c !== 9 && c !== 10 && c !== 13) ctrl++;
  }
  return ctrl > Math.max(0, s.length * 0.02);
}

export function hexdump(b: Uint8Array, maxBytes = 16 * 512): string {
  const lines: string[] = [];
  const n = Math.min(b.length, maxBytes);
  for (let off = 0; off < n; off += 16) {
    const row = b.subarray(off, Math.min(off + 16, n));
    const hex = Array.from(row, (x) => x.toString(16).padStart(2, '0')).join(' ');
    const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
    lines.push(`${off.toString(16).padStart(8, '0')}  ${hex.padEnd(47, ' ')}  |${asc}|`);
  }
  if (b.length > n) lines.push(`… ${b.length - n} more bytes`);
  return lines.join('\n');
}

/* ---------- file signatures ---------- */

const sig = (b: Uint8Array, bytes: number[], off = 0) => b.length >= off + bytes.length && bytes.every((x, i) => b[off + i] === x);

export interface FileType {
  mime: string;
  ext: string;
  label: string;
}

export function detectType(b: Uint8Array): FileType | null {
  const t = (mime: string, ext: string, label: string) => ({ mime, ext, label });
  if (sig(b, [0x89, 0x50, 0x4e, 0x47])) return t('image/png', 'png', 'PNG image');
  if (sig(b, [0xff, 0xd8, 0xff])) return t('image/jpeg', 'jpg', 'JPEG image');
  if (sig(b, [0x47, 0x49, 0x46, 0x38])) return t('image/gif', 'gif', 'GIF image');
  if (sig(b, [0x52, 0x49, 0x46, 0x46]) && sig(b, [0x57, 0x45, 0x42, 0x50], 8)) return t('image/webp', 'webp', 'WebP image');
  if (sig(b, [0x25, 0x50, 0x44, 0x46])) return t('application/pdf', 'pdf', 'PDF document');
  if (sig(b, [0x50, 0x4b, 0x03, 0x04])) return t('application/zip', 'zip', 'ZIP archive (or DOCX/XLSX/APK/JAR)');
  if (sig(b, [0x1f, 0x8b])) return t('application/gzip', 'gz', 'Gzip stream');
  if (b.length > 1 && b[0] === 0x78 && ((b[0] << 8) | b[1]) % 31 === 0) return t('application/zlib', 'zlib', 'Zlib stream');
  if (sig(b, [0x42, 0x5a, 0x68])) return t('application/x-bzip2', 'bz2', 'Bzip2 archive');
  if (sig(b, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return t('application/x-xz', 'xz', 'XZ archive');
  if (sig(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return t('application/x-7z-compressed', '7z', '7-Zip archive');
  if (sig(b, [0x52, 0x61, 0x72, 0x21])) return t('application/vnd.rar', 'rar', 'RAR archive');
  if (sig(b, [0x7f, 0x45, 0x4c, 0x46])) return t('application/x-elf', 'elf', 'ELF executable');
  if (sig(b, [0x4d, 0x5a])) return t('application/x-msdownload', 'exe', 'Windows PE executable');
  if (sig(b, [0x00, 0x61, 0x73, 0x6d])) return t('application/wasm', 'wasm', 'WebAssembly module');
  if (sig(b, [0xca, 0xfe, 0xba, 0xbe])) return t('application/java-vm', 'class', 'Java class / Mach-O fat');
  if (sig(b, [0x49, 0x44, 0x33]) || sig(b, [0xff, 0xfb])) return t('audio/mpeg', 'mp3', 'MP3 audio');
  if (sig(b, [0x4f, 0x67, 0x67, 0x53])) return t('audio/ogg', 'ogg', 'Ogg media');
  if (sig(b, [0x66, 0x74, 0x79, 0x70], 4)) return t('video/mp4', 'mp4', 'MP4 / ISO media');
  if (sig(b, [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65])) return t('application/vnd.sqlite3', 'sqlite', 'SQLite database');
  const head = text(b.subarray(0, 256)).trimStart();
  if (/^<svg[\s>]/i.test(head) || (/^<\?xml/i.test(head) && /<svg[\s>]/i.test(text(b.subarray(0, 1024))))) return t('image/svg+xml', 'svg', 'SVG image');
  return null;
}

/** Safe raster image formats only (excludes image/svg+xml to prevent same-origin Blob XSS). */
const SAFE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
export const isImage = (ft: FileType | null) => !!ft && SAFE_IMAGE_MIMES.has(ft.mime);

/** Graphemes, so Arabic letters keep their diacritics and emoji stay whole. */
export function graphemes(s: string): string[] {
  const Seg = (Intl as unknown as { Segmenter?: new (l?: string, o?: { granularity: string }) => { segment(s: string): Iterable<{ segment: string }> } }).Segmenter;
  if (Seg) return Array.from(new Seg(undefined, { granularity: 'grapheme' }).segment(s), (x) => x.segment);
  return Array.from(s);
}
