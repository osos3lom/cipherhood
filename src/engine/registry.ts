import type { Args, CategoryId, L, OpDef } from './types';
import { pqcOps } from './ops/pqc';
import { arabicOps } from './ops/arabic';
import { encodingOps } from './ops/encoding';
import { cipherOps } from './ops/cipher';
import { cryptoOps, hashOps } from './ops/hash';
import { dataOps, textOps } from './ops/text';
import { analysisOps, compressionOps, flowOps } from './ops/analysis';
import { fold } from './ops/arabic-core';

export type SemanticRole = 'encrypt' | 'cipher' | 'decrypt';

export const SEMANTIC_COLORS: Record<SemanticRole, string> = {
  encrypt: '#38bdf8', // Ice Blue — Secure · Protect · Lock
  cipher: '#a78bfa',  // Electric Violet — Algorithms · Complexity · Transformation
  decrypt: '#34d399', // Mint Green — Unlock · Recover · Reveal
};

const ENCRYPT_OPS = new Set([
  'aes_pass_encrypt',
  'pqc_kem_encaps',
  'pqc_seal',
  'pqc_sign',
  'to_base64',
  'to_hex',
  'to_base32',
  'to_base58',
  'to_binary',
  'to_decimal',
  'url_encode',
  'html_encode',
  'unicode_escape',
  'morse_encode',
  'compress',
  'defang',
]);

const DECRYPT_OPS = new Set([
  'aes_pass_decrypt',
  'pqc_kem_decaps',
  'pqc_open',
  'pqc_verify',
  'from_base64',
  'from_hex',
  'from_base32',
  'from_base58',
  'from_binary',
  'from_decimal',
  'url_decode',
  'html_decode',
  'unicode_unescape',
  'morse_decode',
  'decompress',
  'jwt_decode',
  'ar_keyboard',
  'url_parse',
]);

/** Semantic role for an operation (dynamic when an op switches between encrypt/decrypt). */
export function roleOfOp(opId: string, args?: Args): SemanticRole {
  if (opId === 'aes_raw') return args?.op === 'enc' ? 'encrypt' : 'decrypt';
  if (opId === 'ar_caesar' || opId === 'vigenere') return args?.mode === 'dec' ? 'decrypt' : 'encrypt';
  if (opId === 'ar_buckwalter') return args?.dir === 'from' ? 'decrypt' : 'encrypt';
  if (ENCRYPT_OPS.has(opId)) return 'encrypt';
  if (DECRYPT_OPS.has(opId)) return 'decrypt';
  return 'cipher';
}

export const colorOfOp = (opId: string, args?: Args): string => SEMANTIC_COLORS[roleOfOp(opId, args)];

/** Order here is the order of the palette: post-quantum first, then Arabic. */
export const CATEGORIES: { id: CategoryId; name: L; color: string }[] = [
  { id: 'pqc', name: { ar: 'ما بعد الكم', en: 'Post-quantum' }, color: '#38bdf8' },
  { id: 'arabic', name: { ar: 'العربية', en: 'Arabic' }, color: '#34d399' },
  { id: 'encoding', name: { ar: 'الترميز', en: 'Encoding' }, color: '#38bdf8' },
  { id: 'crypto', name: { ar: 'التشفير الكلاسيكي الحديث', en: 'Classical crypto' }, color: '#38bdf8' },
  { id: 'hash', name: { ar: 'التجزئة', en: 'Hashing' }, color: '#a78bfa' },
  { id: 'cipher', name: { ar: 'الشيفرات التاريخية', en: 'Historic ciphers' }, color: '#a78bfa' },
  { id: 'text', name: { ar: 'النصوص', en: 'Text' }, color: '#a78bfa' },
  { id: 'data', name: { ar: 'صيغ البيانات', en: 'Data formats' }, color: '#fb7185' },
  { id: 'compression', name: { ar: 'الضغط', en: 'Compression' }, color: '#34d399' },
  { id: 'analysis', name: { ar: 'التحليل', en: 'Analysis' }, color: '#fbbf24' },
  { id: 'flow', name: { ar: 'التدفق', en: 'Flow' }, color: '#64748b' },
];
export const CAT = Object.fromEntries(CATEGORIES.map((c) => [c.id, c])) as Record<CategoryId, (typeof CATEGORIES)[number]>;

export const ALL_OPS: OpDef[] = [...pqcOps, ...arabicOps, ...encodingOps, ...cryptoOps, ...hashOps, ...cipherOps, ...textOps, ...dataOps, ...compressionOps, ...analysisOps, ...flowOps];
export const OPS: Record<string, OpDef> = Object.fromEntries(ALL_OPS.map((o) => [o.id, o]));

export const defaultArgs = (op: OpDef): Args => Object.fromEntries(op.args.map((a) => [a.key, a.default]));

const HAY = new Map(ALL_OPS.map((o) => [o.id, fold(`${o.name.ar} ${o.name.en} ${o.keywords ?? ''} ${o.id.replace(/_/g, ' ')} ${CAT[o.category].name.ar} ${CAT[o.category].name.en}`)]));

/** Bilingual fuzzy search: Arabic is folded (no diacritics, unified alef/yaa/taa). */
export function searchOps(q: string): OpDef[] {
  const n = fold(q.trim());
  if (!n) return ALL_OPS;
  const tokens = n.split(/\s+/);
  return ALL_OPS.map((op) => {
    const hay = HAY.get(op.id)!;
    const ar = fold(op.name.ar);
    const en = op.name.en.toLowerCase();
    let s = 0;
    if (ar.startsWith(n) || en.startsWith(n)) s += 5;
    if (ar.includes(n) || en.includes(n)) s += 3;
    if (tokens.every((t) => hay.includes(t))) s += 2;
    else s += tokens.filter((t) => hay.includes(t)).length * 0.5;
    return { op, s };
  })
    .filter((x) => x.s >= 1)
    .sort((a, b) => b.s - a.s)
    .map((x) => x.op);
}
