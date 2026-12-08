import { type ArgDef, type Args, type OpDef, fail, opt } from '../types';
import * as B from '../bytes';

/* ---------- MD5 (RFC 1321) ---------- */
const MD5_K = new Uint32Array(64).map((_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);
const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

export function md5(data: Uint8Array): Uint8Array {
  const len = data.length;
  const buf = new Uint8Array((((len + 8) >>> 6) + 1) * 64);
  buf.set(data);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  const bits = len * 8;
  dv.setUint32(buf.length - 8, bits >>> 0, true);
  dv.setUint32(buf.length - 4, Math.floor(bits / 2 ** 32), true);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true);
    let A = a0;
    let Bv = b0;
    let C = c0;
    let D = d0;
    for (let i = 0; i < 64; i++) {
      let F: number;
      let g: number;
      if (i < 16) {
        F = (Bv & C) | (~Bv & D);
        g = i;
      } else if (i < 32) {
        F = (D & Bv) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = Bv ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (Bv | ~D);
        g = (7 * i) % 16;
      }
      const s = MD5_S[(i >> 4) * 4 + (i % 4)];
      F = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = Bv;
      Bv = (Bv + ((F << s) | (F >>> (32 - s)))) >>> 0;
    }
    a0 = (a0 + A) >>> 0;
    b0 = (b0 + Bv) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16);
  const o = new DataView(out.buffer);
  o.setUint32(0, a0, true);
  o.setUint32(4, b0, true);
  o.setUint32(8, c0, true);
  o.setUint32(12, d0, true);
  return out;
}

/* ---------- CRC-32 ---------- */
const CRC_TABLE = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
export function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/* ---------- helpers ---------- */
const fmtArg: ArgDef = {
  key: 'format',
  label: { ar: 'صيغة المخرج', en: 'Output' },
  type: 'select',
  default: 'hex',
  options: [opt('hex', 'ست عشري', 'Hex'), opt('base64', 'Base64', 'Base64'), opt('raw', 'بايتات خام', 'Raw bytes')],
};
export const fmtOut = (d: Uint8Array, a: Args) => (a.format === 'base64' ? B.utf8(B.toBase64(d)) : a.format === 'raw' ? d : B.utf8(B.toHex(d)));
const digest = async (alg: string, i: Uint8Array) => new Uint8Array(await crypto.subtle.digest(alg, B.ab(i)));

const shaOp = (id: string, alg: string, keywords = ''): OpDef => ({
  id,
  name: { ar: alg, en: alg },
  desc: { ar: `بصمة ${alg} عبر WebCrypto.`, en: `${alg} digest via WebCrypto.` },
  category: 'hash',
  keywords: `sha hash digest تجزئة بصمة ${keywords}`,
  args: [fmtArg],
  run: async (i, a) => fmtOut(await digest(alg, i), a),
});

export const hashOps: OpDef[] = [
  {
    id: 'md5',
    name: { ar: 'MD5', en: 'MD5' },
    desc: { ar: 'بصمة MD5 (للتحقق فقط — غير آمنة تشفيرياً).', en: 'MD5 digest (integrity only — not collision-safe).' },
    category: 'hash',
    keywords: 'md5 hash تجزئة بصمة',
    args: [fmtArg],
    run: (i, a) => fmtOut(md5(i), a),
  },
  {
    id: 'sha1',
    name: { ar: 'SHA-1', en: 'SHA-1' },
    desc: { ar: 'بصمة SHA-1 عبر WebCrypto (مكسورة التصادم — للتوافق فقط).', en: 'SHA-1 digest via WebCrypto (collision-broken — legacy interop only).' },
    category: 'hash',
    keywords: 'sha sha1 hash digest تجزئة بصمة',
    args: [fmtArg],
    run: async (i, a) => fmtOut(await digest('SHA-1', i), a),
  },
  shaOp('sha256', 'SHA-256', 'sha2'),
  shaOp('sha384', 'SHA-384', 'sha2'),
  shaOp('sha512', 'SHA-512', 'sha2'),
  {
    id: 'crc32',
    name: { ar: 'CRC-32', en: 'CRC-32' },
    desc: { ar: 'مجموع اختباري CRC-32 (كما في ZIP وPNG).', en: 'CRC-32 checksum (as used by ZIP and PNG).' },
    category: 'hash',
    keywords: 'crc checksum مجموع اختباري',
    args: [],
    run: (i) => B.utf8(crc32(i).toString(16).padStart(8, '0')),
  },
  {
    id: 'all_hashes',
    name: { ar: 'كل البصمات', en: 'All hashes' },
    desc: { ar: 'MD5 وSHA-1/256/384/512 وCRC-32 دفعة واحدة.', en: 'MD5, SHA-1/256/384/512 and CRC-32 at once.' },
    category: 'hash',
    keywords: 'all hashes every digest كل البصمات',
    args: [],
    run: async (i) => {
      const rows: [string, string][] = [
        ['MD5', B.toHex(md5(i))],
        ['SHA-1', B.toHex(await digest('SHA-1', i))],
        ['SHA-256', B.toHex(await digest('SHA-256', i))],
        ['SHA-384', B.toHex(await digest('SHA-384', i))],
        ['SHA-512', B.toHex(await digest('SHA-512', i))],
        ['CRC-32', crc32(i).toString(16).padStart(8, '0')],
      ];
      return B.utf8(rows.map(([k, v]) => `${k.padEnd(8)} ${v}`).join('\n'));
    },
  },
];

/* ---------- Modern crypto (WebCrypto) ---------- */

const ITER = 600_000;
const MIN_ITER = 100_000;
const MAX_ITER = 5_000_000;

function parseIterations(raw: unknown): number {
  const n = Math.trunc(Number(raw ?? ITER));
  if (!Number.isFinite(n) || n < MIN_ITER || n > MAX_ITER) {
    fail(
      `تكرارات PBKDF2 يجب أن تكون بين ${MIN_ITER.toLocaleString('en')} و ${MAX_ITER.toLocaleString('en')}`,
      `PBKDF2 iterations must be between ${MIN_ITER.toLocaleString('en')} and ${MAX_ITER.toLocaleString('en')}`,
    );
  }
  return n;
}

async function passKey(pass: string, salt: Uint8Array, iterations: number) {
  const base = await crypto.subtle.importKey('raw', B.ab(B.utf8(pass)), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: B.ab(salt), iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const passArgs: ArgDef[] = [
  { key: 'pass', label: { ar: 'كلمة المرور', en: 'Passphrase' }, type: 'text', default: '', placeholder: 'أدخل كلمة مرور قوية / Enter passphrase', secret: true },
  { key: 'iter', label: { ar: 'تكرارات PBKDF2', en: 'PBKDF2 rounds' }, type: 'number', default: ITER },
];

export const cryptoOps: OpDef[] = [
  {
    id: 'aes_keygen',
    name: { ar: 'توليد مفتاح AES + IV', en: 'Generate AES key + IV' },
    desc: {
      ar: 'توليد مفتاح متماثل عشوائي آمن (128 أو 256 بت) وIV بطول 96 بت عبر CSPRNG المتصفح محلياً.',
      en: 'Generate a cryptographically random 128- or 256-bit AES key and 96-bit GCM IV locally via browser CSPRNG.',
    },
    category: 'crypto',
    keywords: 'aes keygen random key iv symmetric توليد مفتاح عشوائي',
    noInput: true,
    args: [
      { key: 'bits', label: { ar: 'الطول', en: 'Key size' }, type: 'select', default: '256', options: [opt('256', '256 بت (موصى به)', '256-bit (recommended)'), opt('128', '128 بت', '128-bit')] },
      { key: 'fmt', label: { ar: 'الصيغة', en: 'Format' }, type: 'select', default: 'hex', options: [opt('hex', 'ست عشري', 'Hex'), opt('base64', 'Base64', 'Base64')] },
    ],
    run: (_i, a) => {
      const bytes = a.bits === '128' ? 16 : 32;
      const key = crypto.getRandomValues(new Uint8Array(bytes));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const enc = (u: Uint8Array) => (a.fmt === 'base64' ? B.toBase64(u) : B.toHex(u));
      const out = JSON.stringify({ alg: `AES-${bytes * 8}-GCM`, key: enc(key), iv: enc(iv), keyBytes: bytes, ivBytes: 12 }, null, 2);
      key.fill(0);
      iv.fill(0);
      return B.utf8(out);
    },
  },
  {
    id: 'aes_pass_encrypt',
    name: { ar: 'تشفير AES-GCM بكلمة مرور', en: 'AES-GCM encrypt (passphrase)' },
    desc: {
      ar: 'AES-256-GCM مع اشتقاق مفتاح PBKDF2-SHA256 (600,000 تكرار افتراضياً). المخرج: ملح(16) + IV(12) + نص مشفر + وسم.',
      en: 'AES-256-GCM with PBKDF2-SHA256 key derivation (600,000 rounds default). Output: salt(16) ‖ IV(12) ‖ ciphertext ‖ tag.',
    },
    category: 'crypto',
    keywords: 'aes gcm encrypt password passphrase تشفير كلمة مرور',
    args: passArgs,
    run: async (i, a) => {
      if (!a.pass) fail('أدخل كلمة مرور', 'Enter a passphrase');
      const rounds = parseIterations(a.iter);
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await passKey(String(a.pass), salt, rounds);
      const aad = B.utf8(`cipherhood/aes-gcm/v1|iter=${rounds}`);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: B.ab(iv), additionalData: B.ab(aad) }, key, B.ab(i)));
      return B.concat(salt, iv, ct);
    },
  },
  {
    id: 'aes_pass_decrypt',
    name: { ar: 'فك AES-GCM بكلمة مرور', en: 'AES-GCM decrypt (passphrase)' },
    desc: { ar: 'يفك مخرجات «تشفير AES-GCM بكلمة مرور».', en: 'Decrypts output of “AES-GCM encrypt (passphrase)”.' },
    category: 'crypto',
    keywords: 'aes gcm decrypt password فك تشفير',
    args: passArgs,
    run: async (i, a) => {
      if (!a.pass) fail('أدخل كلمة مرور', 'Enter a passphrase');
      if (i.length < 16 + 12 + 16) fail('البيانات أقصر من أن تكون نصاً مشفراً', 'Input is too short to be ciphertext');
      const rounds = parseIterations(a.iter);
      const salt = i.subarray(0, 16);
      const iv = i.subarray(16, 28);
      const ct = i.subarray(28);
      const key = await passKey(String(a.pass), salt, rounds);
      const aad = B.utf8(`cipherhood/aes-gcm/v1|iter=${rounds}`);
      try {
        return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: B.ab(iv), additionalData: B.ab(aad) }, key, B.ab(ct)));
      } catch {
        // Legacy fallback for ciphertexts created prior to AAD binding.
        try {
          return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: B.ab(iv) }, key, B.ab(ct)));
        } catch {
          return fail('فشل فك التشفير — كلمة مرور خاطئة أو بيانات تالفة', 'Decryption failed — wrong passphrase or tampered data');
        }
      }
    },
  },
  {
    id: 'aes_raw',
    name: { ar: 'AES بمفتاح خام', en: 'AES (raw key)' },
    desc: { ar: 'AES-GCM/CBC/CTR بمفتاح وIV ست عشريين — للاختبار والتوافق مع الأنظمة.', en: 'AES-GCM/CBC/CTR with hex key & IV — for testing and interop.' },
    category: 'crypto',
    keywords: 'aes cbc ctr gcm key iv تشفير مفتاح',
    args: [
      { key: 'op', label: { ar: 'العملية', en: 'Operation' }, type: 'select', default: 'dec', options: [opt('enc', 'تشفير', 'Encrypt'), opt('dec', 'فك', 'Decrypt')] },
      { key: 'mode', label: { ar: 'النمط', en: 'Mode' }, type: 'select', default: 'AES-GCM', options: [opt('AES-GCM', 'GCM (مصادَق)', 'GCM (AEAD)'), opt('AES-CBC', 'CBC (غير مصادَق)', 'CBC (unauth)'), opt('AES-CTR', 'CTR (غير مصادَق)', 'CTR (unauth)')] },
      { key: 'key', label: { ar: 'المفتاح (hex)', en: 'Key (hex)' }, type: 'text', default: '', placeholder: '32 or 64 hex chars (128/256-bit)', secret: true },
      { key: 'iv', label: { ar: 'IV (hex)', en: 'IV (hex)' }, type: 'text', default: '', placeholder: '24 hex chars (GCM) or 32 (CBC/CTR)' },
    ],
    run: async (i, a) => {
      if (!String(a.key ?? '').trim()) fail('أدخل مفتاح AES بالنظام الست عشري', 'Enter an AES key in hex');
      const keyBytes = B.fromHex(String(a.key));
      if (![16, 32].includes(keyBytes.length)) fail('طول المفتاح يجب أن يكون 16 أو 32 بايت', 'Key must be 16 or 32 bytes (AES-192 is not in WebCrypto)');
      const iv = B.fromHex(String(a.iv ?? ''));
      const mode = String(a.mode);
      if (mode === 'AES-GCM') {
        if (iv.length !== 12) fail('IV لـ AES-GCM يجب أن يكون 12 بايت (24 خانة ست عشرية)', 'AES-GCM IV must be 12 bytes (24 hex chars)');
      } else if (mode === 'AES-CBC' || mode === 'AES-CTR') {
        if (iv.length !== 16) fail('IV يجب أن يكون 16 بايت (32 خانة ست عشرية)', 'IV must be 16 bytes (32 hex chars)');
      } else {
        fail(`نمط AES غير مدعوم: ${mode}`, `Unsupported AES mode: ${mode}`);
      }
      const params = mode === 'AES-CTR' ? { name: mode, counter: B.ab(iv), length: 64 } : { name: mode, iv: B.ab(iv) };
      const key = await crypto.subtle.importKey('raw', B.ab(keyBytes), { name: mode }, false, ['encrypt', 'decrypt']);
      keyBytes.fill(0);
      try {
        const out = a.op === 'enc' ? await crypto.subtle.encrypt(params, key, B.ab(i)) : await crypto.subtle.decrypt(params, key, B.ab(i));
        return new Uint8Array(out);
      } catch {
        return fail('فشلت العملية — تحقق من المفتاح وIV والحشو', 'Operation failed — check key, IV and padding');
      }
    },
  },
  {
    id: 'hmac',
    name: { ar: 'HMAC', en: 'HMAC' },
    desc: { ar: 'رمز مصادقة الرسائل بمفتاح سري.', en: 'Keyed message authentication code.' },
    category: 'crypto',
    keywords: 'hmac mac signature توقيع مصادقة',
    args: [
      { key: 'key', label: { ar: 'المفتاح', en: 'Key' }, type: 'text', default: '', placeholder: 'أدخل مفتاح HMAC / Enter HMAC key', secret: true },
      { key: 'hash', label: { ar: 'الخوارزمية', en: 'Hash' }, type: 'select', default: 'SHA-256', options: ['SHA-256', 'SHA-384', 'SHA-512', 'SHA-1'].map((h) => opt(h, h, h)) },
      fmtArg,
    ],
    run: async (i, a) => {
      const rawKey = B.utf8(String(a.key ?? ''));
      if (!rawKey.length) fail('أدخل مفتاحاً لـ HMAC', 'Enter a non-empty HMAC key');
      const allowedHashes = new Set(['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']);
      const hash = String(a.hash);
      if (!allowedHashes.has(hash)) fail(`خوارزمية تجزئة غير صالحة: ${hash}`, `Invalid hash algorithm: ${hash}`);
      const key = await crypto.subtle.importKey('raw', B.ab(rawKey), { name: 'HMAC', hash }, false, ['sign']);
      rawKey.fill(0);
      return fmtOut(new Uint8Array(await crypto.subtle.sign('HMAC', key, B.ab(i))), a);
    },
  },
];
