import { type Args, type OpDef, fail, opt } from '../types';
import * as B from '../bytes';

export const T = (fn: (s: string, a: Args) => string) => (i: Uint8Array, a: Args) => B.utf8(fn(B.text(i), a));

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function toBase32(b: Uint8Array): string {
  let bits = 0;
  let val = 0;
  let out = '';
  for (const x of b) {
    val = (val << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += B32[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
    val &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  while (out.length % 8) out += '=';
  return out;
}

export function fromBase32(s: string): Uint8Array {
  const c = s.toUpperCase().replace(/[\s=]/g, '');
  const out: number[] = [];
  let bits = 0;
  let val = 0;
  for (const ch of c) {
    const i = B32.indexOf(ch);
    if (i < 0) fail(`محرف غير صالح في Base32: ${ch}`, `Invalid Base32 character: ${ch}`);
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
      val &= (1 << bits) - 1;
    }
  }
  return new Uint8Array(out);
}

const MAX_BASE58_INPUT = 64 * 1024;

export function toBase58(b: Uint8Array): string {
  if (b.length > MAX_BASE58_INPUT) fail('حجم Base58 أكبر من الحد المسموح (64 ك.ب)', 'Base58 input exceeds 64 KB safety limit');
  let zeros = 0;
  while (zeros < b.length && b[zeros] === 0) zeros++;
  let n = 0n;
  for (const x of b) n = n * 256n + BigInt(x);
  const chars: string[] = [];
  while (n > 0n) {
    chars.push(B58[Number(n % 58n)]);
    n /= 58n;
  }
  return '1'.repeat(zeros) + chars.reverse().join('');
}

export function fromBase58(str: string): Uint8Array {
  const s = str.trim();
  if (s.length > MAX_BASE58_INPUT * 2) fail('حجم Base58 أكبر من الحد المسموح', 'Base58 input exceeds safety limit');
  let zeros = 0;
  while (zeros < s.length && s[zeros] === '1') zeros++;
  let n = 0n;
  for (const c of s) {
    const i = B58.indexOf(c);
    if (i < 0) fail(`محرف غير صالح في Base58: ${c}`, `Invalid Base58 character: ${c}`);
    n = n * 58n + BigInt(i);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.push(Number(n % 256n));
    n /= 256n;
  }
  bytes.reverse();
  return new Uint8Array([...new Array(zeros).fill(0), ...bytes]);
}

/** Byte-level percent decoding: never throws, keeps invalid UTF-8 as raw bytes. */
export function percentDecode(s: string, plusSpace: boolean): Uint8Array {
  const out: number[] = [];
  const src = plusSpace ? s.replace(/\+/g, ' ') : s;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '%' && /^[0-9a-fA-F]{2}$/.test(src.substr(i + 1, 2))) {
      out.push(parseInt(src.substr(i + 1, 2), 16));
      i += 2;
    } else {
      const cp = src.codePointAt(i)!;
      const enc = B.utf8(String.fromCodePoint(cp));
      for (const x of enc) out.push(x);
      if (cp > 0xffff) i++;
    }
  }
  return new Uint8Array(out);
}

const HTML_NAMED: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: '\u00a0',
  copy: '©',
  reg: '®',
  trade: '™',
  mdash: '—',
  ndash: '–',
  hellip: '…',
  laquo: '«',
  raquo: '»',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
  bull: '•',
  middot: '·',
  times: '×',
  divide: '÷',
  plusmn: '±',
  euro: '€',
  pound: '£',
  yen: '¥',
};

function safeCodePoint(n: number, fallback: string): string {
  if (!Number.isInteger(n) || n < 0 || n > 0x10ffff) return fallback;
  return String.fromCodePoint(n);
}

/** Pure-JS HTML entity decoder (never uses innerHTML, Trusted-Types safe). */
export function decodeHtmlEntities(s: string): string {
  return s.replace(/&(#\d+|#x[0-9a-f]+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const cp = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return safeCodePoint(cp, m);
    }
    const k = e.toLowerCase();
    return Object.prototype.hasOwnProperty.call(HTML_NAMED, k) ? HTML_NAMED[k] : m;
  });
}

export function unicodeUnescape(s: string): string {
  return s
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (m, h: string) => safeCodePoint(parseInt(h, 16), m))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/U\+([0-9a-fA-F]{4,6})/g, (m, h: string) => safeCodePoint(parseInt(h, 16), m));
}

const hexDelims = [
  opt('none', 'بدون', 'None'),
  opt('space', 'مسافة', 'Space'),
  opt('colon', 'نقطتان :', 'Colon'),
  opt('0x', '0x مع فاصلة', '0x, comma'),
  opt('\\x', '\\x', '\\x'),
];

export const encodingOps: OpDef[] = [
  {
    id: 'to_base64',
    name: { ar: 'إلى Base64', en: 'To Base64' },
    desc: { ar: 'ترميز البايتات بصيغة Base64 القياسية أو الآمنة للروابط.', en: 'Encode bytes as standard or URL-safe Base64.' },
    category: 'encoding',
    keywords: 'b64 base 64 قاعدة ترميز encode',
    args: [{ key: 'variant', label: { ar: 'الأبجدية', en: 'Alphabet' }, type: 'select', default: 'std', options: [opt('std', 'قياسية', 'Standard'), opt('url', 'آمنة للروابط', 'URL-safe')] }],
    run: (i, a) => B.utf8(B.toBase64(i, a.variant === 'url')),
  },
  {
    id: 'from_base64',
    name: { ar: 'من Base64', en: 'From Base64' },
    desc: { ar: 'فك ترميز Base64 (يقبل الصيغتين القياسية والآمنة للروابط).', en: 'Decode Base64 (standard or URL-safe).' },
    category: 'encoding',
    keywords: 'b64 base 64 قاعدة فك decode',
    args: [],
    run: (i) => B.fromBase64(B.text(i)),
  },
  {
    id: 'to_hex',
    name: { ar: 'إلى ست عشري', en: 'To Hex' },
    desc: { ar: 'تمثيل كل بايت بخانتين ست عشريتين.', en: 'Represent each byte as two hex digits.' },
    category: 'encoding',
    keywords: 'hex hexadecimal base16 سداسي ستة عشر',
    args: [{ key: 'delim', label: { ar: 'الفاصل', en: 'Delimiter' }, type: 'select', default: 'space', options: hexDelims }],
    run: (i, a) => {
      const d = a.delim as string;
      if (d === 'space') return B.utf8(B.toHex(i, ' '));
      if (d === 'colon') return B.utf8(B.toHex(i, ':'));
      if (d === '0x') return B.utf8(B.toHex(i, ', ', '0x'));
      if (d === '\\x') return B.utf8(B.toHex(i, '', '\\x'));
      return B.utf8(B.toHex(i));
    },
  },
  {
    id: 'from_hex',
    name: { ar: 'من ست عشري', en: 'From Hex' },
    desc: { ar: 'تحويل الخانات الست عشرية إلى بايتات (يتجاهل الفواصل و0x و\\x).', en: 'Hex digits to bytes (ignores delimiters, 0x and \\x).' },
    category: 'encoding',
    keywords: 'hex hexadecimal base16 سداسي',
    args: [],
    run: (i) => B.fromHex(B.text(i)),
  },
  {
    id: 'to_base32',
    name: { ar: 'إلى Base32', en: 'To Base32' },
    desc: { ar: 'ترميز RFC 4648 Base32 — شائع في مفاتيح المصادقة الثنائية.', en: 'RFC 4648 Base32 — common in 2FA secrets.' },
    category: 'encoding',
    keywords: 'base32 b32 totp 2fa',
    args: [],
    run: (i) => B.utf8(toBase32(i)),
  },
  {
    id: 'from_base32',
    name: { ar: 'من Base32', en: 'From Base32' },
    desc: { ar: 'فك ترميز Base32.', en: 'Decode Base32.' },
    category: 'encoding',
    keywords: 'base32 b32 totp',
    args: [],
    run: (i) => fromBase32(B.text(i)),
  },
  {
    id: 'to_base58',
    name: { ar: 'إلى Base58', en: 'To Base58' },
    desc: { ar: 'أبجدية بيتكوين Base58 (بلا 0 وO وI وl).', en: 'Bitcoin Base58 alphabet (no 0/O/I/l).' },
    category: 'encoding',
    keywords: 'base58 bitcoin btc ipfs',
    args: [],
    run: (i) => B.utf8(toBase58(i)),
  },
  {
    id: 'from_base58',
    name: { ar: 'من Base58', en: 'From Base58' },
    desc: { ar: 'فك ترميز Base58.', en: 'Decode Base58.' },
    category: 'encoding',
    keywords: 'base58 bitcoin',
    args: [],
    run: (i) => fromBase58(B.text(i)),
  },
  {
    id: 'to_binary',
    name: { ar: 'إلى ثنائي', en: 'To Binary' },
    desc: { ar: 'كل بايت كثماني خانات من 0 و1.', en: 'Each byte as eight 0/1 digits.' },
    category: 'encoding',
    keywords: 'binary bits ثنائي بت',
    args: [],
    run: (i) => B.utf8(Array.from(i, (x) => x.toString(2).padStart(8, '0')).join(' ')),
  },
  {
    id: 'from_binary',
    name: { ar: 'من ثنائي', en: 'From Binary' },
    desc: { ar: 'تحويل مجموعات من ثماني خانات ثنائية إلى بايتات.', en: 'Groups of eight bits to bytes.' },
    category: 'encoding',
    keywords: 'binary bits ثنائي',
    args: [],
    run: (i) => {
      const c = B.text(i).replace(/[^01]/g, '');
      if (c.length % 8) fail('عدد البتات ليس من مضاعفات 8', 'Bit count is not a multiple of 8');
      const out = new Uint8Array(c.length / 8);
      for (let k = 0; k < out.length; k++) out[k] = parseInt(c.substr(k * 8, 8), 2);
      return out;
    },
  },
  {
    id: 'to_decimal',
    name: { ar: 'إلى عشري', en: 'To Decimal' },
    desc: { ar: 'قيمة كل بايت بالنظام العشري.', en: 'Each byte as a decimal number.' },
    category: 'encoding',
    keywords: 'decimal charcode عشري ascii',
    args: [{ key: 'delim', label: { ar: 'الفاصل', en: 'Delimiter' }, type: 'select', default: ' ', options: [opt(' ', 'مسافة', 'Space'), opt(',', 'فاصلة', 'Comma')] }],
    run: (i, a) => B.utf8(Array.from(i).join(a.delim === ',' ? ',' : ' ')),
  },
  {
    id: 'from_decimal',
    name: { ar: 'من عشري', en: 'From Decimal' },
    desc: { ar: 'أرقام عشرية (0–255) إلى بايتات.', en: 'Decimal numbers (0–255) to bytes.' },
    category: 'encoding',
    keywords: 'decimal charcode عشري',
    args: [],
    run: (i) => {
      const nums = B.text(i).split(/[^\d]+/).filter(Boolean).map(Number);
      if (nums.some((n) => n > 255)) fail('قيمة أكبر من 255', 'Value larger than 255');
      return new Uint8Array(nums);
    },
  },
  {
    id: 'url_encode',
    name: { ar: 'ترميز URL', en: 'URL Encode' },
    desc: { ar: 'ترميز النسبة المئوية للروابط — يدعم العربية.', en: 'Percent-encoding for URLs — Arabic-safe.' },
    category: 'encoding',
    keywords: 'url percent uri رابط escape',
    args: [{ key: 'mode', label: { ar: 'النمط', en: 'Mode' }, type: 'select', default: 'component', options: [opt('component', 'مكوّن', 'Component'), opt('uri', 'رابط كامل', 'Full URI'), opt('all', 'كل البايتات', 'Every byte')] }],
    run: (i, a) => {
      if (a.mode === 'all') return B.utf8(B.toHex(i, '', '%').toUpperCase());
      const s = B.text(i);
      return B.utf8(a.mode === 'uri' ? encodeURI(s) : encodeURIComponent(s));
    },
  },
  {
    id: 'url_decode',
    name: { ar: 'فك ترميز URL', en: 'URL Decode' },
    desc: { ar: 'فك ترميز النسبة المئوية على مستوى البايت.', en: 'Byte-level percent decoding.' },
    category: 'encoding',
    keywords: 'url percent uri رابط unescape',
    args: [{ key: 'plus', label: { ar: '+ تعني مسافة', en: '+ as space' }, type: 'bool', default: true }],
    run: (i, a) => percentDecode(B.text(i), !!a.plus),
  },
  {
    id: 'html_encode',
    name: { ar: 'ترميز كيانات HTML', en: 'HTML Entity Encode' },
    desc: { ar: 'تحويل المحارف الخاصة إلى كيانات HTML.', en: 'Escape special characters as HTML entities.' },
    category: 'encoding',
    keywords: 'html entity xss escape',
    args: [{ key: 'all', label: { ar: 'غير-ASCII أيضاً', en: 'Non-ASCII too' }, type: 'bool', default: false }],
    run: T((s, a) => {
      const map: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
      let r = s.replace(/[&<>"']/g, (c) => map[c]);
      if (a.all) r = Array.from(r, (c) => (c.codePointAt(0)! > 126 ? `&#${c.codePointAt(0)};` : c)).join('');
      return r;
    }),
  },
  {
    id: 'html_decode',
    name: { ar: 'فك كيانات HTML', en: 'HTML Entity Decode' },
    desc: { ar: 'تحويل الكيانات (&amp;lt; و&amp;#1575;) إلى محارف.', en: 'Turn entities (&amp;lt;, &amp;#1575;) into characters.' },
    category: 'encoding',
    keywords: 'html entity unescape',
    args: [],
    run: T((s) => decodeHtmlEntities(s)),
  },
  {
    id: 'unicode_escape',
    name: { ar: 'هروب يونيكود', en: 'Unicode Escape' },
    desc: { ar: 'تحويل المحارف إلى \\uXXXX — مفيد لكشف المحارف الخفية في النص العربي.', en: 'Characters to \\uXXXX — great for spotting hidden marks in Arabic text.' },
    category: 'encoding',
    keywords: 'unicode escape \\u codepoint يونيكود',
    args: [
      { key: 'all', label: { ar: 'كل المحارف', en: 'All characters' }, type: 'bool', default: false },
      { key: 'fmt', label: { ar: 'الصيغة', en: 'Format' }, type: 'select', default: 'u', options: [opt('u', '\\uXXXX', '\\uXXXX'), opt('U+', 'U+XXXX', 'U+XXXX'), opt('brace', '\\u{X}', '\\u{X}')] },
    ],
    run: T((s, a) =>
      Array.from(s, (c) => {
        const cp = c.codePointAt(0)!;
        if (!a.all && cp < 128) return c;
        const h = cp.toString(16).toUpperCase();
        if (a.fmt === 'U+') return `U+${h.padStart(4, '0')} `;
        if (a.fmt === 'brace' || cp > 0xffff) return `\\u{${h}}`;
        return `\\u${h.padStart(4, '0')}`;
      }).join(''),
    ),
  },
  {
    id: 'unicode_unescape',
    name: { ar: 'إلغاء هروب يونيكود', en: 'Unicode Unescape' },
    desc: { ar: 'تحويل \\uXXXX و\\xXX وU+XXXX إلى محارف.', en: 'Turn \\uXXXX, \\xXX and U+XXXX into characters.' },
    category: 'encoding',
    keywords: 'unicode unescape يونيكود',
    args: [],
    run: T((s) => unicodeUnescape(s)),
  },
];
