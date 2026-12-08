/*
 * Post-quantum cryptography — FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
 * plus hybrid X25519+ML-KEM-768, a KEM+AES-GCM "seal" with AAD & transcript binding,
 * local key-vault loader, and a crypto-inventory scanner that emits a migration report
 * or a CycloneDX 1.6 CBOM.
 *
 * Keys travel between nodes as JSON "bundles" tagged {"$ch":"cipherhood/pqc"}.
 * Multi-input nodes merge every connected bundle, so a flow can model Alice and Bob
 * on separate branches.
 */
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f, slh_dsa_sha2_192f, slh_dsa_sha2_256f, slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { type Args, type L, type OpDef, fail, opt } from '../types';
import * as B from '../bytes';

export const BUNDLE_TAG = 'cipherhood/pqc';

export type Bundle = Record<string, string | undefined> & { $ch: string; alg?: string; kind?: string };

interface Kem {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(pk: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(ct: Uint8Array, sk: Uint8Array): Uint8Array;
  lengths: { seed?: number; publicKey?: number; secretKey?: number; cipherText?: number };
}
interface Sig {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, sk: Uint8Array): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean;
  lengths: { seed?: number; publicKey?: number; secretKey?: number; signature?: number };
}

export const KEMS: Record<string, { impl: Kem; std: string; level: number }> = {
  'ML-KEM-768': { impl: ml_kem768 as unknown as Kem, std: 'FIPS 203', level: 3 },
  'X25519+ML-KEM-768': { impl: ml_kem768_x25519 as unknown as Kem, std: 'Hybrid (FIPS 203 + RFC 7748)', level: 3 },
  'ML-KEM-512': { impl: ml_kem512 as unknown as Kem, std: 'FIPS 203', level: 1 },
  'ML-KEM-1024': { impl: ml_kem1024 as unknown as Kem, std: 'FIPS 203', level: 5 },
};
export const SIGS: Record<string, { impl: Sig; std: string; level: number }> = {
  'ML-DSA-65': { impl: ml_dsa65 as unknown as Sig, std: 'FIPS 204', level: 3 },
  'ML-DSA-44': { impl: ml_dsa44 as unknown as Sig, std: 'FIPS 204', level: 2 },
  'ML-DSA-87': { impl: ml_dsa87 as unknown as Sig, std: 'FIPS 204', level: 5 },
  'SLH-DSA-SHA2-128f': { impl: slh_dsa_sha2_128f as unknown as Sig, std: 'FIPS 205', level: 1 },
  'SLH-DSA-SHAKE-128f': { impl: slh_dsa_shake_128f as unknown as Sig, std: 'FIPS 205', level: 1 },
  'SLH-DSA-SHA2-192f': { impl: slh_dsa_sha2_192f as unknown as Sig, std: 'FIPS 205', level: 3 },
  'SLH-DSA-SHA2-256f': { impl: slh_dsa_sha2_256f as unknown as Sig, std: 'FIPS 205', level: 5 },
};

const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

function getKem(alg: string) {
  if (!hasOwn(KEMS, alg)) fail(`خوارزمية KEM غير معروفة: ${alg}`, `Unknown KEM algorithm: ${alg}`);
  return KEMS[alg];
}
function getSig(alg: string) {
  if (!hasOwn(SIGS, alg)) fail(`خوارزمية توقيع غير معروفة: ${alg}`, `Unknown signature algorithm: ${alg}`);
  return SIGS[alg];
}

/* ---------- optional local vault resolver (plugged in by UI/browser) ---------- */

export type VaultResolver = (keyId: string, view: 'keypair' | 'public') => Promise<Bundle | null>;
let vaultResolver: VaultResolver | null = null;
export function setVaultResolver(fn: VaultResolver | null) {
  vaultResolver = fn;
}

/* ---------- bundle plumbing ---------- */

export function parseBundle(b: Uint8Array): Bundle | null {
  if (!b.length || (b[0] !== 0x7b && b[0] !== 0x20 && b[0] !== 0x0a && b[0] !== 0x0d && b[0] !== 0x09)) return null;
  try {
    const o = JSON.parse(B.text(b));
    return o && typeof o === 'object' && !Array.isArray(o) && o.$ch === BUNDLE_TAG ? (o as Bundle) : null;
  } catch {
    return null;
  }
}

const emit = (o: Record<string, string | number | undefined>) => B.utf8(JSON.stringify({ $ch: BUNDLE_TAG, ...o }, null, 2));

function gather(inputs: Uint8Array[]) {
  const bundles: Bundle[] = [];
  let message: Uint8Array | null = null;
  for (const i of inputs) {
    const b = parseBundle(i);
    if (b) bundles.push(b);
    else if (!message) message = i;
  }
  return { bundles, message };
}

/** Most recent bundle that carries a given own string field (and, optionally, of a given kind). */
function field(bundles: Bundle[], key: string, kinds?: string[]): { value: Uint8Array; bundle: Bundle } | null {
  for (let k = bundles.length - 1; k >= 0; k--) {
    const b = bundles[k];
    if (hasOwn(b, key) && typeof b[key] === 'string' && b[key]!.length > 0 && (!kinds || kinds.includes(b.kind ?? ''))) {
      return { value: B.fromBase64(b[key]!), bundle: b };
    }
  }
  return null;
}

/**
 * Cryptographically sound deterministic seed derivation via HKDF-SHA-512 with
 * algorithm and length domain separation (supports arbitrary lengths including 72/96 B SLH-DSA seeds).
 */
async function seedFor(input: Uint8Array, a: Args, len: number | undefined, alg: string): Promise<Uint8Array | undefined> {
  if (a.seed !== 'input' || !len) return undefined;
  if (!input.length) fail('وضع البذرة من المُدخل يحتاج مُدخلاً موصولاً', 'Seed-from-input needs a connected input');
  const ikm = await crypto.subtle.importKey('raw', B.ab(input), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-512',
      salt: B.ab(B.utf8('cipherhood/pqc-seed/v2')),
      info: B.ab(B.utf8(`${alg}|${len}`)),
    },
    ikm,
    len * 8,
  );
  return new Uint8Array(bits);
}

async function hkdfAesKey(ss: Uint8Array, info: string, salt?: Uint8Array) {
  const base = await crypto.subtle.importKey('raw', B.ab(ss), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: salt ? B.ab(salt) : new ArrayBuffer(0), info: B.ab(B.utf8(info)) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function sealAad(alg: string, kemCt: Uint8Array, iv: Uint8Array): Uint8Array {
  return B.concat(B.utf8(`cipherhood/pqc-seal/v2|${alg}|`), kemCt, iv);
}

const ar = (a: Args) => a.__lang !== 'en';

const seedArg = {
  key: 'seed',
  label: { ar: 'البذرة', en: 'Seed' },
  type: 'select' as const,
  default: 'random',
  options: [opt('random', 'عشوائية آمنة', 'Secure random'), opt('input', 'مشتقة من المُدخل (للاختبار)', 'From input (testing)')],
};

/* ---------- ASN.1 DER OID parser (safe, byte-aligned TLV traversal) ---------- */

function extractDerOids(der: Uint8Array): Set<string> {
  const oids = new Set<string>();
  const walk = (start: number, end: number, depth: number) => {
    if (depth > 32) return;
    let pos = start;
    while (pos + 2 <= end) {
      const tag = der[pos++];
      if (tag === 0x00 && der[pos] === 0x00) break;
      let len = der[pos++];
      if (len & 0x80) {
        const n = len & 0x7f;
        if (n === 0 || n > 4 || pos + n > end) break;
        len = 0;
        for (let i = 0; i < n; i++) len = (len << 8) | der[pos++];
      }
      if (len < 0 || pos + len > end) break;
      const valStart = pos;
      const valEnd = pos + len;
      if (tag === 0x06 && len >= 2 && len <= 32) {
        oids.add(B.toHex(der.subarray(valStart, valEnd)));
      } else if ((tag & 0x20) !== 0) {
        // Constructed TLV (SEQUENCE, SET, context-specific constructed)
        walk(valStart, valEnd, depth + 1);
      } else if (tag === 0x03 && len > 2 && der[valStart] === 0x00) {
        // BIT STRING encapsulating an ASN.1 structure (e.g. SubjectPublicKeyInfo / certs)
        const innerTag = der[valStart + 1];
        if ((innerTag & 0x20) !== 0) walk(valStart + 1, valEnd, depth + 1);
      } else if (tag === 0x04 && len > 2) {
        // OCTET STRING encapsulating ASN.1 (e.g. PKCS#8 privateKey / X.509 extensions)
        const innerTag = der[valStart];
        if (innerTag === 0x30) walk(valStart, valEnd, depth + 1);
      }
      pos = valEnd;
    }
  };
  walk(0, der.length, 0);
  return oids;
}

/* ---------- crypto inventory scanner ---------- */

type Risk = 'critical' | 'high' | 'medium' | 'ok' | 'pqc';
interface Rule {
  id: string;
  name: string;
  re: RegExp;
  risk: Risk;
  primitive: string;
  qlevel: number;
  why: L;
  fix: L;
}

const HNDL: L = {
  ar: 'تبادل مفاتيح كلاسيكي: معرّض لهجوم «احصد الآن، فك لاحقاً» — البيانات الملتقطة اليوم قابلة للفك مستقبلاً.',
  en: 'Classical key exchange: exposed to “harvest now, decrypt later” — traffic captured today can be decrypted later.',
};
const SIGRISK: L = {
  ar: 'توقيع كلاسيكي: يمكن لحاسوب كمي تزويره. مُهمَل بعد 2030 وممنوع بعد 2035 (NIST IR 8547).',
  en: 'Classical signature: forgeable by a quantum computer. Deprecated after 2030, disallowed after 2035 (NIST IR 8547).',
};

const RULES: Rule[] = [
  { id: 'tls-old', name: 'SSL 3 / TLS 1.0 / 1.1', re: /\b(?:SSLv3|TLSv1(?:\.[01])?|TLS\s?1\.[01])\b(?!\.)/gi, risk: 'critical', primitive: 'protocol', qlevel: 0, why: { ar: 'بروتوكول مكسور كلاسيكياً.', en: 'Classically broken protocol.' }, fix: { ar: 'TLS 1.3 مع المجموعة الهجينة X25519MLKEM768', en: 'TLS 1.3 with the X25519MLKEM768 hybrid group' } },
  { id: 'weak-sym', name: 'DES / 3DES / RC4 / RC2', re: /\b(?:3DES|DES-EDE3?|TDEA|Triple[- ]?DES|DES-CBC|RC4|ARCFOUR|RC2)\b/gi, risk: 'critical', primitive: 'block-cipher', qlevel: 0, why: { ar: 'تشفير متماثل ضعيف (≤112 بت) — ممنوع بعد 2030.', en: 'Weak symmetric cipher (≤112-bit) — disallowed after 2030.' }, fix: { ar: 'AES-256-GCM', en: 'AES-256-GCM' } },
  { id: 'aes-ecb', name: 'AES-ECB (insecure mode)', re: /\bAES(?:[-_ ]?(?:128|192|256))?[-_ ]?ECB\b/gi, risk: 'critical', primitive: 'block-cipher', qlevel: 0, why: { ar: 'نمط ECB يكشف أنماط النص الأصلي ولا يوفر سرية دلالية أو مصادقة.', en: 'ECB mode leaks plaintext patterns and provides neither semantic security nor authentication.' }, fix: { ar: 'AES-256-GCM', en: 'AES-256-GCM' } },
  { id: 'weak-hash', name: 'MD5 / SHA-1', re: /\b(?:MD5|MD4|SHA-?1)\b(?!\d)|sha1WithRSA|md5WithRSA|ecdsa-with-SHA1/gi, risk: 'critical', primitive: 'hash', qlevel: 0, why: { ar: 'دالة تجزئة مكسورة التصادم.', en: 'Collision-broken hash.' }, fix: { ar: 'SHA-256 أو SHA3-256', en: 'SHA-256 or SHA3-256' } },
  { id: 'rsa-weak', name: 'RSA ≤ 1024', re: /\bRSA[-_ ]?(?:512|768|1024)\b/gi, risk: 'critical', primitive: 'pke', qlevel: 0, why: { ar: 'مفتاح RSA قصير مكسور حتى كلاسيكياً.', en: 'Short RSA key — weak even classically.' }, fix: { ar: 'ML-KEM-768 / ML-DSA-65', en: 'ML-KEM-768 / ML-DSA-65' } },
  { id: 'kex-ecdh', name: 'ECDH / ECDHE / X25519 / X448', re: /\b(?:ECDHE?|X25519(?!MLKEM)|X448|Curve25519|ecdh-sha2-nistp\d+|curve25519-sha256)\b/gi, risk: 'critical', primitive: 'key-agree', qlevel: 0, why: HNDL, fix: { ar: 'هجين X25519MLKEM768 ثم ML-KEM-768 (FIPS 203)', en: 'Hybrid X25519MLKEM768, then ML-KEM-768 (FIPS 203)' } },
  { id: 'kex-dh', name: 'Diffie-Hellman (DH/DHE/FFDHE)', re: /\b(?:DHE?(?:_RSA|-RSA)?|FFDHE\d*|diffie-hellman-group[\w-]*|Diffie[- ]Hellman)\b/gi, risk: 'critical', primitive: 'key-agree', qlevel: 0, why: HNDL, fix: { ar: 'ML-KEM-768 أو هجين X25519MLKEM768', en: 'ML-KEM-768 or hybrid X25519MLKEM768' } },
  { id: 'kex-rsa', name: 'RSA key transport', re: /\bTLS_RSA_WITH_\w+|\bRSA-OAEP(?:-256)?\b|\bRSAES\b|\bRSA_PKCS1(?:_v1_5)?\b|\bkeyEncipherment\b/gi, risk: 'critical', primitive: 'pke', qlevel: 0, why: HNDL, fix: { ar: 'ML-KEM-768 (FIPS 203)', en: 'ML-KEM-768 (FIPS 203)' } },
  { id: 'sig-rsa', name: 'RSA signatures / keys', re: /\bRSA(?![-_ ]?(?:512|768|1024)\b)(?:[-_ ]?(?:2048|3072|4096|8192))?\b(?![-_]OAEP)|\bssh-rsa\b|\b(?:RS|PS)(?:256|384|512)\b|rsaEncryption|sha(?:256|384|512)WithRSA|BEGIN RSA (?:PRIVATE|PUBLIC) KEY/g, risk: 'high', primitive: 'signature', qlevel: 0, why: SIGRISK, fix: { ar: 'ML-DSA-65 (FIPS 204) أو SLH-DSA (FIPS 205)', en: 'ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)' } },
  { id: 'sig-ecdsa', name: 'ECDSA / NIST curves', re: /\b(?:ECDSA|ES(?:256|384|512)|ecdsa-sha2-nistp\d+|secp(?:256|384|521)r1|prime256v1|secp256k1|P-?(?:256|384|521))\b|BEGIN EC PRIVATE KEY/gi, risk: 'high', primitive: 'signature', qlevel: 0, why: SIGRISK, fix: { ar: 'ML-DSA-65 (FIPS 204)', en: 'ML-DSA-65 (FIPS 204)' } },
  { id: 'sig-eddsa', name: 'EdDSA (Ed25519 / Ed448)', re: /\b(?:Ed25519|Ed448|EdDSA|ssh-ed25519)\b/gi, risk: 'high', primitive: 'signature', qlevel: 0, why: SIGRISK, fix: { ar: 'ML-DSA-65، أو SLH-DSA للتوقيعات طويلة العمر', en: 'ML-DSA-65, or SLH-DSA for long-lived signatures' } },
  { id: 'sig-dsa', name: 'DSA', re: /\b(?:DSA(?!-\d)|ssh-dss)\b/g, risk: 'high', primitive: 'signature', qlevel: 0, why: SIGRISK, fix: { ar: 'ML-DSA-65 (FIPS 204)', en: 'ML-DSA-65 (FIPS 204)' } },
  { id: 'tls12', name: 'TLS 1.2', re: /\bTLS\s?v?1\.2\b/gi, risk: 'medium', primitive: 'protocol', qlevel: 0, why: { ar: 'لا يدعم مجموعات المفاتيح الهجينة المعيارية بعد.', en: 'No standardised hybrid PQ key-exchange groups.' }, fix: { ar: 'الترقية إلى TLS 1.3', en: 'Upgrade to TLS 1.3' } },
  { id: 'aes-unauth', name: 'AES-CBC / AES-CTR (unauthenticated)', re: /\bAES[-_ ]?(?:128|192|256)[-_ ]?(?:CBC|CTR)\b/gi, risk: 'medium', primitive: 'block-cipher', qlevel: 1, why: { ar: 'نمط غير مصادَق — عُرضة للتلاعب أو هجمات أوراكل الحشو ما لم يقترن بـ HMAC.', en: 'Unauthenticated mode — malleable / padding-oracle prone unless paired with Encrypt-then-MAC.' }, fix: { ar: 'AES-256-GCM أو ChaCha20-Poly1305', en: 'AES-256-GCM or ChaCha20-Poly1305' } },
  { id: 'pre-std', name: 'Kyber / Dilithium / SPHINCS+ (draft names)', re: /\b(?:Kyber\d*|Dilithium\d?|SPHINCS\+?)\b/gi, risk: 'medium', primitive: 'kem', qlevel: 3, why: { ar: 'أسماء مسودات ما قبل التوحيد — قد لا تتوافق مع FIPS 203/204/205 النهائية.', en: 'Pre-standard draft names — may not interoperate with final FIPS 203/204/205.' }, fix: { ar: 'ML-KEM / ML-DSA / SLH-DSA النهائية', en: 'Final ML-KEM / ML-DSA / SLH-DSA' } },
  { id: 'aes128', name: 'AES-128 (AEAD)', re: /\bAES[-_ ]?128(?:[-_ ]?(?:GCM|CCM))?\b(?![-_ ]?(?:CBC|CTR|ECB)\b)/gi, risk: 'ok', primitive: 'ae', qlevel: 1, why: { ar: 'يبقى معتمداً (الفئة 1).', en: 'Remains approved (Category 1).' }, fix: { ar: 'AES-256-GCM للأسرار طويلة العمر إن اقتضت السياسة', en: 'AES-256-GCM for long-lived secrets if policy requires' } },
  { id: 'sym-strong', name: 'AES-256-GCM / ChaCha20-Poly1305', re: /\b(?:AES[-_ ]?256(?:[-_ ]?(?:GCM|CCM))?(?![-_ ]?(?:CBC|CTR|ECB)\b)|ChaCha20(?:-Poly1305)?)\b/gi, risk: 'ok', primitive: 'ae', qlevel: 5, why: { ar: 'تشفير مصادَق مقاوم للكم بهامش كافٍ.', en: 'Quantum-resistant AEAD with ample margin.' }, fix: { ar: '—', en: '—' } },
  { id: 'hash-strong', name: 'SHA-2 / SHA-3', re: /\b(?:SHA-?(?:256|384|512)|SHA3-(?:256|384|512)|SHAKE(?:128|256))\b/gi, risk: 'ok', primitive: 'hash', qlevel: 2, why: { ar: 'دوال تجزئة معتمدة.', en: 'Approved hash functions.' }, fix: { ar: '—', en: '—' } },
  { id: 'tls13', name: 'TLS 1.3', re: /\bTLS\s?v?1\.3\b/gi, risk: 'ok', primitive: 'protocol', qlevel: 0, why: { ar: 'جاهز للمجموعات الهجينة.', en: 'Ready for hybrid groups.' }, fix: { ar: 'فعّل X25519MLKEM768', en: 'Enable X25519MLKEM768' } },
  { id: 'pqc-kem', name: 'ML-KEM / Hybrid KEM', re: /\b(?:ML-?KEM(?:-?(?:512|768|1024))?|X25519MLKEM768|SecP256r1MLKEM768|HQC)\b/gi, risk: 'pqc', primitive: 'kem', qlevel: 3, why: { ar: 'آلية تغليف مفاتيح ما بعد الكم معيارية ✔', en: 'Standardised post-quantum KEM ✔' }, fix: { ar: '—', en: '—' } },
  { id: 'pqc-sig', name: 'ML-DSA / SLH-DSA / FN-DSA', re: /\b(?:ML-?DSA(?:-?(?:44|65|87))?|SLH-?DSA[\w-]*|FN-DSA)\b/gi, risk: 'pqc', primitive: 'signature', qlevel: 3, why: { ar: 'توقيع رقمي ما بعد الكم معياري ✔', en: 'Standardised post-quantum signature ✔' }, fix: { ar: '—', en: '—' } },
];

const OIDS: [string, string, Risk][] = [
  ['2a864886f70d010104', 'md5WithRSAEncryption', 'critical'],
  ['2a864886f70d010105', 'sha1WithRSAEncryption', 'critical'],
  ['2a864886f70d010101', 'RSA (rsaEncryption)', 'high'],
  ['2a864886f70d01010b', 'sha256WithRSAEncryption', 'high'],
  ['2a864886f70d01010c', 'sha384WithRSAEncryption', 'high'],
  ['2a864886f70d01010d', 'sha512WithRSAEncryption', 'high'],
  ['2a864886f70d01010a', 'RSASSA-PSS', 'high'],
  ['2a8648ce380401', 'DSA', 'high'],
  ['2a8648ce3d0201', 'EC public key (ECDSA/ECDH)', 'high'],
  ['2a8648ce3d030107', 'NIST P-256', 'high'],
  ['2b81040022', 'NIST P-384', 'high'],
  ['2b81040023', 'NIST P-521', 'high'],
  ['2a8648ce3d040302', 'ecdsa-with-SHA256', 'high'],
  ['2a8648ce3d040303', 'ecdsa-with-SHA384', 'high'],
  ['2a8648ce3d040304', 'ecdsa-with-SHA512', 'high'],
  ['2b6570', 'Ed25519', 'high'],
  ['2b6571', 'Ed448', 'high'],
  ['2b656e', 'X25519', 'critical'],
  ['2b656f', 'X448', 'critical'],
  ['608648016503040311', 'ML-DSA-44', 'pqc'],
  ['608648016503040312', 'ML-DSA-65', 'pqc'],
  ['608648016503040313', 'ML-DSA-87', 'pqc'],
  ['608648016503040314', 'SLH-DSA-SHA2-128s', 'pqc'],
  ['608648016503040315', 'SLH-DSA-SHA2-128f', 'pqc'],
  ['608648016503040316', 'SLH-DSA-SHA2-192s', 'pqc'],
  ['608648016503040317', 'SLH-DSA-SHA2-192f', 'pqc'],
  ['608648016503040318', 'SLH-DSA-SHA2-256s', 'pqc'],
  ['608648016503040319', 'SLH-DSA-SHA2-256f', 'pqc'],
  ['60864801650304031a', 'SLH-DSA-SHAKE-128s', 'pqc'],
  ['60864801650304031b', 'SLH-DSA-SHAKE-128f', 'pqc'],
  ['60864801650304031c', 'SLH-DSA-SHAKE-192s', 'pqc'],
  ['60864801650304031d', 'SLH-DSA-SHAKE-192f', 'pqc'],
  ['60864801650304031e', 'SLH-DSA-SHAKE-256s', 'pqc'],
  ['60864801650304031f', 'SLH-DSA-SHAKE-256f', 'pqc'],
  ['608648016503040401', 'ML-KEM-512', 'pqc'],
  ['608648016503040402', 'ML-KEM-768', 'pqc'],
  ['608648016503040403', 'ML-KEM-1024', 'pqc'],
];

interface Finding {
  rule: Rule;
  lines: number[];
  matches: Set<string>;
}

/** Linear-time PEM block finder (avoids quadratic backtracking on unclosed BEGIN headers). */
function findPemBlocks(src: string): { label: string; bodyStart: number; bodyEnd: number; headerIdx: number; body: string }[] {
  const blocks: { label: string; bodyStart: number; bodyEnd: number; headerIdx: number; body: string }[] = [];
  const beginRe = /-----BEGIN ([A-Z0-9 ]{1,64})-----/g;
  let m: RegExpExecArray | null;
  while ((m = beginRe.exec(src))) {
    const label = m[1];
    const bodyStart = m.index + m[0].length;
    const endMarker = `-----END ${label}-----`;
    const bodyEnd = src.indexOf(endMarker, bodyStart);
    if (bodyEnd < 0) continue;
    blocks.push({ label, bodyStart, bodyEnd, headerIdx: m.index, body: src.slice(bodyStart, bodyEnd) });
    beginRe.lastIndex = bodyEnd + endMarker.length;
  }
  return blocks;
}

function scan(src: string) {
  const lines = src.split('\n');
  const found = new Map<string, Finding>();
  const offsets: number[] = [];
  let acc = 0;
  for (const ln of lines) {
    offsets.push(acc);
    acc += ln.length + 1;
  }
  const lineOf = (idx: number) => {
    let lo = 0;
    let hi = offsets.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (offsets[mid] <= idx) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const pemBlocks = findPemBlocks(src);
  const inPem = (i: number) => pemBlocks.some((b) => i >= b.bodyStart && i < b.bodyEnd);

  for (const rule of RULES) {
    for (const m of src.matchAll(rule.re)) {
      if (inPem(m.index!)) continue;
      const f = found.get(rule.id) ?? { rule, lines: [], matches: new Set<string>() };
      const ln = lineOf(m.index!);
      if (!f.lines.includes(ln)) f.lines.push(ln);
      f.matches.add(m[0]);
      found.set(rule.id, f);
    }
  }
  const pems: { label: string; line: number; algs: { name: string; risk: Risk }[] }[] = [];
  for (const blk of pemBlocks) {
    let der: Uint8Array;
    try {
      der = B.fromBase64(blk.body);
    } catch {
      continue;
    }
    const oids = extractDerOids(der);
    const algs = OIDS.filter(([o]) => oids.has(o)).map(([, name, risk]) => ({ name, risk }));
    pems.push({ label: blk.label, line: lineOf(blk.headerIdx), algs });
  }
  return { found: [...found.values()], pems };
}

const RISK_ORDER: Risk[] = ['critical', 'high', 'medium', 'ok', 'pqc'];
const RISK_L: Record<Risk, L> = {
  critical: { ar: 'حرج', en: 'CRITICAL' },
  high: { ar: 'عالٍ', en: 'HIGH' },
  medium: { ar: 'متوسط', en: 'MEDIUM' },
  ok: { ar: 'سليم', en: 'OK' },
  pqc: { ar: 'جاهز للكم', en: 'PQC' },
};
const RISK_ICON: Record<Risk, string> = { critical: '⛔', high: '🔴', medium: '🟠', ok: '🟢', pqc: '🛡️' };
const PRIORITY: Record<Risk, string> = { critical: 'P1', high: 'P2', medium: 'P3', ok: '—', pqc: '—' };

function report(src: string, isAr: boolean): string {
  const { found, pems } = scan(src);
  const t = (x: L) => (isAr ? x.ar : x.en);
  const counts: Record<Risk, number> = { critical: 0, high: 0, medium: 0, ok: 0, pqc: 0 };
  for (const f of found) counts[f.rule.risk]++;
  for (const p of pems) for (const a of p.algs) counts[a.risk]++;

  const hasAssets = found.length > 0 || pems.length > 0;
  let score = Math.max(0, Math.min(100, 100 - counts.critical * 12 - counts.high * 6 - counts.medium * 3 + Math.min(counts.pqc, 3) * 5));
  // Never rate a target with critical or high vulnerabilities as "Ready".
  if (counts.critical > 0) score = Math.min(score, 49);
  else if (counts.high > 0) score = Math.min(score, 79);

  const grade = !hasAssets
    ? isAr
      ? 'لا توجد أصول تشفيرية'
      : 'No crypto assets'
    : score >= 85
      ? isAr
        ? 'جاهز'
        : 'Ready'
      : score >= 60
        ? isAr
          ? 'جزئي'
          : 'Partial'
        : score >= 30
          ? isAr
            ? 'معرّض'
            : 'Exposed'
          : isAr
            ? 'معرّض بشدة'
            : 'Highly exposed';

  const bar = hasAssets ? '█'.repeat(Math.round(score / 5)).padEnd(20, '░') : '░'.repeat(20);
  const out: string[] = [];
  out.push(isAr ? '◆ تقرير جاهزية ما بعد الكم — سايفرهود' : '◆ Post-quantum readiness report — Cipherhood');
  out.push('═'.repeat(46));
  out.push(`${isAr ? 'الدرجة' : 'Score'}: ${hasAssets ? `${score}/100` : 'N/A'}  ${bar}  ${grade}`);
  out.push(RISK_ORDER.map((r) => `${RISK_ICON[r]} ${t(RISK_L[r])}: ${counts[r]}`).join('   '));
  out.push('');
  const sorted = [...found].sort((a, b) => RISK_ORDER.indexOf(a.rule.risk) - RISK_ORDER.indexOf(b.rule.risk));
  for (const f of sorted) {
    out.push(`${RISK_ICON[f.rule.risk]} ${t(RISK_L[f.rule.risk])} · ${PRIORITY[f.rule.risk]} — ${f.rule.name} (×${f.lines.length})`);
    out.push(`   ${isAr ? 'وُجد' : 'Seen'}: ${[...f.matches].slice(0, 6).join(', ')}   ${isAr ? 'الأسطر' : 'Lines'}: ${f.lines.slice(0, 12).join(', ')}`);
    out.push(`   ${isAr ? 'السبب' : 'Why'}: ${t(f.rule.why)}`);
    if (f.rule.risk !== 'ok' && f.rule.risk !== 'pqc') out.push(`   ${isAr ? 'البديل' : 'Migrate to'}: ${t(f.rule.fix)}`);
    out.push('');
  }
  if (pems.length) {
    out.push(isAr ? '— كتل PEM (تحليل ASN.1 DER لمعرّفات OID) —' : '— PEM blocks (ASN.1 DER OID parsing) —');
    for (const p of pems)
      out.push(`   ${isAr ? 'سطر' : 'line'} ${p.line}  ${p.label}: ${p.algs.length ? p.algs.map((a) => `${RISK_ICON[a.risk]} ${a.name}`).join(' · ') : isAr ? 'غير معروف' : 'unknown'}`);
    out.push('');
  }
  if (!hasAssets) out.push(isAr ? 'لم يُعثر على خوارزميات تشفير معروفة في المُدخل.' : 'No known cryptographic algorithms found in the input.');
  out.push('─'.repeat(46));
  out.push(
    isAr
      ? 'المرجع: NIST IR 8547 (أكتوبر 2026) — إهمال RSA/ECC بعد 2030 ومنعها بعد 2035. أولوية تبادل المفاتيح أولاً (P1) بسبب «احصد الآن، فك لاحقاً». صدّر النتائج كـ CBOM لسجل الجرد.'
      : 'Reference: NIST IR 8547 (Oct 2026) — RSA/ECC deprecated after 2030, disallowed after 2035. Migrate key exchange first (P1) because of harvest-now-decrypt-later. Export as CBOM for your inventory.',
  );
  return out.join('\n');
}

function cbom(src: string): string {
  const { found, pems } = scan(src);
  const uuid = crypto.randomUUID();
  const components = [
    ...found.map((f) => ({
      type: 'cryptographic-asset',
      'bom-ref': `crypto:${f.rule.id}`,
      name: f.rule.name,
      cryptoProperties: {
        assetType: f.rule.primitive === 'protocol' ? 'protocol' : 'algorithm',
        ...(f.rule.primitive === 'protocol' ? {} : { algorithmProperties: { primitive: f.rule.primitive, nistQuantumSecurityLevel: f.rule.qlevel } }),
      },
      evidence: { occurrences: f.lines.map((line) => ({ location: 'cipherhood-input', line })) },
      properties: [
        { name: 'cipherhood:risk', value: f.rule.risk },
        { name: 'cipherhood:migrationPriority', value: PRIORITY[f.rule.risk] },
        { name: 'cipherhood:replacement', value: f.rule.fix.en },
        { name: 'cipherhood:matches', value: [...f.matches].join(', ') },
      ],
    })),
    ...pems.flatMap((p, k) =>
      p.algs.map((a, j) => {
        const isCert = /CERTIFICATE/.test(p.label);
        return {
          type: 'cryptographic-asset',
          'bom-ref': `pem:${k}:${j}`,
          name: a.name,
          cryptoProperties: isCert
            ? { assetType: 'certificate' }
            : { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: /PRIVATE/.test(p.label) ? 'private-key' : 'public-key' } },
          evidence: { occurrences: [{ location: 'cipherhood-input', line: p.line }] },
          properties: [
            { name: 'cipherhood:risk', value: a.risk },
            { name: 'cipherhood:pemLabel', value: p.label },
          ],
        };
      }),
    ),
  ];
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: `urn:uuid:${uuid}`,
      version: 1,
      metadata: { timestamp: new Date().toISOString(), tools: { components: [{ type: 'application', name: 'Cipherhood', version: '0.1.0' }] } },
      components,
    },
    null,
    2,
  );
}

/* ---------- ops ---------- */

const kemOptions = Object.keys(KEMS).map((k) => opt(k, k, k));
const sigOptions = Object.keys(SIGS).map((k) => opt(k, k, k));
const ALLOWED_PICK_FIELDS = new Set(['public', 'publicKey', 'sharedSecret', 'cipherText', 'signature', 'secretKey']);

export const pqcOps: OpDef[] = [
  {
    id: 'pqc_scan',
    name: { ar: 'جرد التشفير وجاهزية الكم', en: 'Crypto inventory & PQ readiness' },
    desc: {
      ar: 'يفحص الشيفرات والإعدادات وشهادات PEM بحثاً عن خوارزميات معرّضة للكم، ويصنّفها بالأولوية ويقترح البديل — أو يصدّرها كـ CBOM (CycloneDX 1.6) لسجل الجرد.',
      en: 'Scans code, configs and PEM certificates for quantum-vulnerable crypto, ranks by migration priority and suggests replacements — or exports a CycloneDX 1.6 CBOM for your inventory.',
    },
    category: 'pqc',
    keywords: 'pqc quantum inventory cbom cyclonedx scan audit readiness sama nist 8547 جرد كمي جاهزية فحص',
    args: [
      { key: 'format', label: { ar: 'المخرج', en: 'Output' }, type: 'select', default: 'report', options: [opt('report', 'تقرير', 'Report'), opt('cbom', 'CBOM ‏(CycloneDX)', 'CBOM (CycloneDX)')] },
    ],
    run: (i, a) => B.utf8(a.format === 'cbom' ? cbom(B.text(i)) : report(B.text(i), ar(a))),
  },
  {
    id: 'pqc_kem_keygen',
    name: { ar: 'مفاتيح ML-KEM', en: 'ML-KEM keypair' },
    desc: {
      ar: 'توليد زوج مفاتيح لآلية تغليف المفاتيح ML-KEM (FIPS 203) أو الهجين X25519+ML-KEM-768. لا يحتاج مُدخلاً.',
      en: 'Generate an ML-KEM (FIPS 203) or hybrid X25519+ML-KEM-768 keypair. No input needed.',
    },
    category: 'pqc',
    keywords: 'ml-kem kyber kem keygen keypair fips 203 hybrid x25519 مفاتيح كمي',
    noInput: true,
    args: [{ key: 'alg', label: { ar: 'الخوارزمية', en: 'Algorithm' }, type: 'select', default: 'ML-KEM-768', options: kemOptions }, seedArg],
    run: async (i, a) => {
      const alg = String(a.alg || 'ML-KEM-768');
      const k = getKem(alg);
      const { publicKey, secretKey } = k.impl.keygen(await seedFor(i, a, k.impl.lengths.seed, alg));
      return emit({ kind: 'kem-keypair', alg, std: k.std, publicKey: B.toBase64(publicKey), secretKey: B.toBase64(secretKey) });
    },
  },
  {
    id: 'pqc_kem_encaps',
    name: { ar: 'تغليف مفتاح (KEM)', en: 'KEM encapsulate' },
    desc: {
      ar: 'باستخدام المفتاح العام فقط: ينتج نصاً مغلّفاً يُرسل للطرف الآخر وسرّاً مشتركاً يبقى عندك.',
      en: 'Using only the public key: produces a ciphertext to send and a shared secret you keep.',
    },
    category: 'pqc',
    keywords: 'encapsulate encaps kem ml-kem shared secret تغليف سر مشترك',
    multi: true,
    args: [],
    runMulti: (inputs) => {
      const { bundles, message } = gather(inputs);
      const pk = field(bundles, 'publicKey', ['kem-keypair', 'kem-public']);
      const alg = pk?.bundle.alg ?? 'ML-KEM-768';
      const k = getKem(alg);
      const pub = pk?.value ?? (message ? B.fromBase64(B.text(message)) : fail('صِل مفتاحاً عاماً لـ ML-KEM', 'Connect an ML-KEM public key'));
      try {
        const { cipherText, sharedSecret } = k.impl.encapsulate(pub);
        return emit({ kind: 'kem-encaps', alg, cipherText: B.toBase64(cipherText), sharedSecret: B.toBase64(sharedSecret) });
      } catch {
        return fail('مفتاح عام غير صالح لهذه الخوارزمية', 'Invalid public key for this KEM algorithm');
      }
    },
  },
  {
    id: 'pqc_kem_decaps',
    name: { ar: 'فك التغليف (KEM)', en: 'KEM decapsulate' },
    desc: {
      ar: 'صِل النص المغلّف وزوج المفاتيح: يستعيد السر المشترك نفسه.',
      en: 'Connect the ciphertext and the keypair: recovers the same shared secret.',
    },
    category: 'pqc',
    keywords: 'decapsulate decaps kem ml-kem shared secret فك تغليف',
    multi: true,
    args: [],
    runMulti: (inputs) => {
      const { bundles } = gather(inputs);
      const ct = field(bundles, 'cipherText', ['kem-encaps']) ?? fail('صِل مخرج «تغليف مفتاح»', 'Connect a “KEM encapsulate” output');
      const sk = field(bundles, 'secretKey', ['kem-keypair']) ?? fail('صِل زوج مفاتيح ML-KEM (يحتوي المفتاح السري)', 'Connect the ML-KEM keypair (with secret key)');
      const alg = sk.bundle.alg ?? 'ML-KEM-768';
      if (ct.bundle.alg && ct.bundle.alg !== alg) fail('عدم تطابق الخوارزميات', `Algorithm mismatch: ${ct.bundle.alg} vs ${alg}`);
      const k = getKem(alg);
      try {
        const ss = k.impl.decapsulate(ct.value, sk.value);
        return emit({ kind: 'kem-decaps', alg, sharedSecret: B.toBase64(ss) });
      } catch {
        return fail('فشل فك التغليف — مفتاح أو نص مغلّف غير صالح', 'Decapsulation failed — invalid key or ciphertext');
      }
    },
  },
  {
    id: 'pqc_sig_keygen',
    name: { ar: 'مفاتيح توقيع ML-DSA / SLH-DSA', en: 'ML-DSA / SLH-DSA keypair' },
    desc: {
      ar: 'توليد مفاتيح توقيع ما بعد الكم: ML-DSA (شبكي، FIPS 204) أو SLH-DSA (قائم على التجزئة، FIPS 205).',
      en: 'Generate post-quantum signing keys: ML-DSA (lattice, FIPS 204) or SLH-DSA (hash-based, FIPS 205).',
    },
    category: 'pqc',
    keywords: 'ml-dsa dilithium slh-dsa sphincs signature keygen fips 204 205 توقيع مفاتيح',
    noInput: true,
    args: [{ key: 'alg', label: { ar: 'الخوارزمية', en: 'Algorithm' }, type: 'select', default: 'ML-DSA-65', options: sigOptions }, seedArg],
    run: async (i, a) => {
      const alg = String(a.alg || 'ML-DSA-65');
      const s = getSig(alg);
      const { publicKey, secretKey } = s.impl.keygen(await seedFor(i, a, s.impl.lengths.seed, alg));
      return emit({ kind: 'sig-keypair', alg, std: s.std, publicKey: B.toBase64(publicKey), secretKey: B.toBase64(secretKey) });
    },
  },
  {
    id: 'pqc_sign',
    name: { ar: 'توقيع ما بعد الكم', en: 'PQ sign' },
    desc: {
      ar: 'صِل الرسالة وزوج مفاتيح التوقيع. يُخرج التوقيع فقط (دون المفتاح السري).',
      en: 'Connect the message and signing keypair. Outputs the signature only (never the secret key).',
    },
    category: 'pqc',
    keywords: 'sign signature ml-dsa slh-dsa توقيع',
    multi: true,
    args: [],
    runMulti: async (inputs) => {
      const { bundles, message } = gather(inputs);
      if (!message) fail('صِل الرسالة المراد توقيعها', 'Connect the message to sign');
      const sk = field(bundles, 'secretKey', ['sig-keypair']) ?? fail('صِل زوج مفاتيح توقيع', 'Connect a signing keypair');
      const alg = sk.bundle.alg ?? 'ML-DSA-65';
      const s = getSig(alg);
      const sig = s.impl.sign(message!, sk.value);
      const digest = B.toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', B.ab(message!))));
      return emit({ kind: 'signature', alg, signature: B.toBase64(sig), messageSha256: digest, bytes: sig.length });
    },
  },
  {
    id: 'pqc_verify',
    name: { ar: 'التحقق من التوقيع', en: 'PQ verify' },
    desc: {
      ar: 'صِل الرسالة وحزمة التوقيع والمفتاح العام الموثوق للموقّع. أي تعديل ولو بحرف واحد يُكشف.',
      en: 'Connect the message, signature bundle, and the signer’s trusted public key. Any alteration is detected.',
    },
    category: 'pqc',
    keywords: 'verify signature ml-dsa slh-dsa تحقق توقيع',
    multi: true,
    args: [],
    runMulti: (inputs, a) => {
      const { bundles, message } = gather(inputs);
      if (!message) fail('صِل الرسالة', 'Connect the message');
      const sig = field(bundles, 'signature', ['signature']) ?? fail('صِل حزمة التوقيع', 'Connect the signature bundle');
      // Only trust explicit key bundles — never a self-asserted publicKey inside an untrusted signature bundle.
      const pk =
        field(bundles, 'publicKey', ['sig-public', 'sig-keypair']) ??
        fail(
          'صِل المفتاح العام الموثوق للموقّع (العرض العام أو زوج المفاتيح)',
          'Connect the signer’s trusted public key (public view or keypair)',
        );
      const alg = pk.bundle.alg ?? sig.bundle.alg ?? 'ML-DSA-65';
      if (sig.bundle.alg && pk.bundle.alg && sig.bundle.alg !== pk.bundle.alg) {
        fail('عدم تطابق خوارزمية التوقيع والمفتاح العام', `Algorithm mismatch: signature ${sig.bundle.alg} vs key ${pk.bundle.alg}`);
      }
      const s = getSig(alg);
      let ok = false;
      try {
        ok = s.impl.verify(sig.value, message!, pk.value);
      } catch {
        ok = false;
      }
      const isAr = ar(a);
      return B.utf8(
        ok
          ? isAr
            ? `✅ التوقيع صالح — ${alg}`
            : `✅ Signature valid — ${alg}`
          : isAr
            ? `❌ التوقيع غير صالح — الرسالة أو التوقيع أو المفتاح لا يتطابق (${alg})`
            : `❌ Invalid signature — message, signature, or key does not match (${alg})`,
      );
    },
  },
  {
    id: 'pqc_seal',
    name: { ar: 'تشفير هجين لمستلم (KEM + AES)', en: 'Seal to recipient (KEM + AES)' },
    desc: {
      ar: 'تشفير رسالة بالمفتاح العام للمستلم: ML-KEM ← HKDF-SHA256 ← AES-256-GCM مع ربط AAD (على غرار HPKE).',
      en: 'Encrypt to a recipient’s public key: ML-KEM → HKDF-SHA256 → AES-256-GCM with AAD binding (HPKE-style).',
    },
    category: 'pqc',
    keywords: 'seal encrypt hybrid hpke kem aes recipient تشفير هجين مستلم',
    multi: true,
    args: [],
    runMulti: async (inputs) => {
      const { bundles, message } = gather(inputs);
      if (!message) fail('صِل الرسالة', 'Connect the message');
      const pk = field(bundles, 'publicKey', ['kem-keypair', 'kem-public']) ?? fail('صِل المفتاح العام للمستلم', 'Connect the recipient’s public key');
      const alg = pk.bundle.alg ?? 'ML-KEM-768';
      const k = getKem(alg);
      const { cipherText, sharedSecret } = k.impl.encapsulate(pk.value);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await hkdfAesKey(sharedSecret, `cipherhood/pqc-seal/v2|${alg}`, cipherText);
      const aad = sealAad(alg, cipherText, iv);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: B.ab(iv), additionalData: B.ab(aad) }, key, B.ab(message!)));
      sharedSecret.fill(0);
      return emit({ kind: 'sealed', v: 2, alg, kemCipherText: B.toBase64(cipherText), iv: B.toBase64(iv), ciphertext: B.toBase64(ct) });
    },
  },
  {
    id: 'pqc_open',
    name: { ar: 'فتح رسالة مختومة', en: 'Open sealed message' },
    desc: { ar: 'صِل الرسالة المختومة وزوج مفاتيح المستلم لاستعادة النص الأصلي والتحقق من سلامة الغلاف.', en: 'Connect the sealed message and the recipient keypair to recover plaintext and verify envelope integrity.' },
    category: 'pqc',
    keywords: 'open decrypt sealed hpke فتح فك',
    multi: true,
    args: [],
    runMulti: async (inputs) => {
      const { bundles } = gather(inputs);
      const sealed = [...bundles].reverse().find((b) => b.kind === 'sealed') ?? fail('صِل مخرج «تشفير هجين لمستلم»', 'Connect a “Seal to recipient” output');
      const sk = field(bundles, 'secretKey', ['kem-keypair']) ?? fail('صِل زوج مفاتيح المستلم', 'Connect the recipient keypair');
      const alg = sealed.alg ?? 'ML-KEM-768';
      if (sk.bundle.alg && sk.bundle.alg !== alg) fail('عدم تطابق الخوارزميات', `Algorithm mismatch: ${alg} vs ${sk.bundle.alg}`);
      if (typeof sealed.kemCipherText !== 'string' || typeof sealed.iv !== 'string' || typeof sealed.ciphertext !== 'string') {
        fail('حزمة الرسالة المختومة ناقصة أو تالفة', 'Sealed bundle is missing required fields');
      }
      const k = getKem(alg);
      const kemCt = B.fromBase64(sealed.kemCipherText);
      const iv = B.fromBase64(sealed.iv);
      if (iv.length !== 12) fail('طول IV يجب أن يكون 12 بايت لـ AES-GCM', 'IV must be exactly 12 bytes for AES-GCM');
      const ctBytes = B.fromBase64(sealed.ciphertext);
      const ss = k.impl.decapsulate(kemCt, sk.value);
      try {
        const isV2 = Number(sealed.v) === 2;
        const key = isV2
          ? await hkdfAesKey(ss, `cipherhood/pqc-seal/v2|${alg}`, kemCt)
          : await hkdfAesKey(ss, `cipherhood/pqc-seal/v1|${alg}`);
        const params: AesGcmParams = isV2
          ? { name: 'AES-GCM', iv: B.ab(iv), additionalData: B.ab(sealAad(alg, kemCt, iv)) }
          : { name: 'AES-GCM', iv: B.ab(iv) };
        return new Uint8Array(await crypto.subtle.decrypt(params, key, B.ab(ctBytes)));
      } catch {
        return fail('فشل الفتح — مفتاح خاطئ أو بيانات معدّلة', 'Open failed — wrong key or tampered data');
      } finally {
        ss.fill(0);
      }
    },
  },
  {
    id: 'pqc_pick',
    name: { ar: 'استخراج من حزمة PQC', en: 'Pick from PQC bundle' },
    desc: {
      ar: 'استخراج حقل (مفتاح عام، سر مشترك، توقيع…) أو «العرض العام» الآمن للمشاركة بعد حذف كل الأسرار.',
      en: 'Extract one field (public key, shared secret, signature…) or the share-safe “public view” with every secret removed.',
    },
    category: 'pqc',
    keywords: 'pick extract field public key share bundle استخراج مفتاح عام',
    args: [
      {
        key: 'field',
        label: { ar: 'الحقل', en: 'Field' },
        type: 'select',
        default: 'public',
        options: [
          opt('public', 'العرض العام (آمن للمشاركة)', 'Public view (share-safe)'),
          opt('publicKey', 'المفتاح العام', 'Public key'),
          opt('sharedSecret', 'السر المشترك', 'Shared secret'),
          opt('cipherText', 'النص المغلّف', 'Ciphertext'),
          opt('signature', 'التوقيع', 'Signature'),
          opt('secretKey', 'المفتاح السري ⚠️', 'Secret key ⚠️'),
        ],
      },
      { key: 'fmt', label: { ar: 'الصيغة', en: 'Format' }, type: 'select', default: 'hex', options: [opt('hex', 'ست عشري', 'Hex'), opt('base64', 'Base64', 'Base64'), opt('raw', 'بايتات خام', 'Raw bytes')] },
    ],
    run: (i, a) => {
      const b = parseBundle(i) ?? fail('المُدخل ليس حزمة PQC', 'Input is not a PQC bundle');
      const fld = String(a.field ?? 'public');
      if (!ALLOWED_PICK_FIELDS.has(fld)) fail(`حقل غير مسموح: ${fld}`, `Disallowed field: ${fld}`);
      if (fld === 'public') {
        const { secretKey: _s, sharedSecret: _ss, ...rest } = b;
        void _s;
        void _ss;
        return emit({ ...rest, kind: b.kind === 'kem-keypair' ? 'kem-public' : b.kind === 'sig-keypair' ? 'sig-public' : b.kind });
      }
      const v = hasOwn(b, fld) ? b[fld] : undefined;
      if (typeof v !== 'string' || !v) fail(`الحقل غير موجود: ${fld}`, `Field not present: ${fld}`);
      const bytes = B.fromBase64(v);
      return a.fmt === 'raw' ? bytes : a.fmt === 'base64' ? B.utf8(v) : B.utf8(B.toHex(bytes));
    },
  },
  {
    id: 'pqc_vault_key',
    name: { ar: 'مفتاح من الخزنة المحلية', en: 'Key from local vault' },
    desc: {
      ar: 'تحميل مفتاح محفوظ في خزنة المتصفح المحلية (بلا خوادم خارجية). رابط المشاركة يحمل المعرّف فقط دون المفتاح السري.',
      en: 'Load a key saved in the browser’s local vault (no external APIs). Share links carry only the key ID, never the secret key.',
    },
    category: 'pqc',
    keywords: 'vault storage local key load saved keystore خزنة محفوظات مفتاح محلي',
    noInput: true,
    args: [
      { key: 'keyId', label: { ar: 'معرّف المفتاح', en: 'Key ID' }, type: 'text', default: '', placeholder: 'k_...' },
      {
        key: 'view',
        label: { ar: 'النطاق', en: 'Expose' },
        type: 'select',
        default: 'keypair',
        options: [opt('keypair', 'زوج المفاتيح (محلي فقط)', 'Full keypair (local only)'), opt('public', 'العرض العام فقط', 'Public view only')],
      },
    ],
    run: async (_i, a) => {
      const keyId = String(a.keyId ?? '').trim();
      if (!keyId) fail('اختر مفتاحاً من الخزنة المحلية أو أدخل معرّفه', 'Select a key from the local vault or enter its ID');
      if (!vaultResolver) fail('الخزنة المحلية غير متاحة في هذه البيئة', 'Local key vault is not available in this runtime');
      const view = a.view === 'public' ? 'public' : 'keypair';
      const bundle = await vaultResolver(keyId, view);
      if (!bundle) fail(`المفتاح غير موجود في الخزنة المحلية: ${keyId}`, `Key not found in local vault: ${keyId}`);
      return emit(bundle);
    },
  },
];

export const SAMPLE_INVENTORY = `# nginx.conf — payments gateway
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384;
ssl_ecdh_curve X25519:prime256v1;

# sshd_config
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,ssh-rsa
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256

# auth service (Node.js)
const token = jwt.sign(payload, privateKey, { algorithm: 'RS256' });
const legacy = crypto.createHash('md5').update(pwd).digest('hex');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

# core banking export job
openssl enc -des-ede3-cbc -in export.csv -out export.enc
signing_key: RSA-2048   # HSM slot 3

# pilot — already migrated
tls_groups: X25519MLKEM768
code_signing: ML-DSA-65

-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZg0YpRrA7WU2xsknKuRpi6O8U9Ef
DsUVyQexicr6yyZZlBu6wg6TSX335SrOpgTyoza0I3mCA1vMbbm9vUZsAA==
-----END PUBLIC KEY-----
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3xytaVV8+SMhkoPeWmeV
epZ8SVrWx22yl3i0Z7DfbhFY2UUtMpgxFA6WcD0nhithxtGBAzsNfirGY0fl71zX
Ce/TQ9o7M9BCPqngwFAgX/I5TPct2c0SyBo15+ZjYh9xwtfViJn5K0dl5Y/ZSSqr
JhfiHS9016N5y7h1qZuHsyTjImKNrGM+76FKTdyLZ7i/QudlaxkjxoDr+hv+hAo7
sApfl6kchxJKSFXjfXD8GRtKXQDcq0YA/wTVN5wwxYi9t9BPcIdTfg8fInkbDkqf
8akjnuSawuUKUDk/ba+QKpbTvxTt+QdzfijeUL2SzlZyiBJEqEpcqsbSk33H3B+l
EwIDAQAB
-----END PUBLIC KEY-----
`;
