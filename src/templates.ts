import type { Edge } from '@xyflow/react';
import type { L, Lang } from './engine/types';
import { l } from './engine/types';
import type { FlowData } from './engine/run';
import { OPS, defaultArgs } from './engine/registry';
import { type CHNode, COL, mkEdge, typeOf, uid } from './store';
import { SAMPLE_INVENTORY } from './engine/ops/pqc';
import { arToEnKeyboard, arabicCaesar } from './engine/ops/arabic-core';
import * as B from './engine/bytes';

type N = { k: string; c: number; r: number; d: FlowData };
export interface Template {
  id: string;
  group: 'pqc' | 'arabic' | 'classic';
  name: L;
  desc: L;
  nodes: N[];
  edges: [string, string][];
}

const inp = (text: string): FlowData => ({ kind: 'input', text });
const op = (opId: string, args: Record<string, unknown> = {}): FlowData => ({ kind: 'op', opId, args: { ...defaultArgs(OPS[opId]), ...args } });
const out = (label?: L): FlowData => ({ kind: 'output', label });

const KINDI_PLAIN = 'علم التعمية واستخراج المعمى بدأ عند العرب وكان الكندي اول من وصف تحليل تكرار الحروف لكسر الرسائل المشفرة';
const b64url = (o: object) => B.toBase64(B.utf8(JSON.stringify(o)), true);
const SAMPLE_JWT = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ sub: 'osama', name: 'أسامة', role: 'admin', iat: 1765180800, exp: 1765184400 })}.c2lnbmF0dXJlLW5vdC12ZXJpZmllZA`;

export const GROUPS: Record<Template['group'], L> = {
  pqc: l('ما بعد الكم — جاهزة للاستخدام', 'Post-quantum — ready to use'),
  arabic: l('العربية', 'Arabic'),
  classic: l('كلاسيكية', 'Classic'),
};

export const TEMPLATES: Template[] = [
  /* ---------------- Post-quantum (first, by design) ---------------- */
  {
    id: 'pqc-inventory',
    group: 'pqc',
    name: l('جرد التشفير وجاهزية الكم (CBOM)', 'Crypto inventory & PQ readiness (CBOM)'),
    desc: l('الصق إعدادات أو شيفرة أو شهادات PEM: تقرير مرتب بالأولوية + CBOM بصيغة CycloneDX 1.6 لسجل الجرد.', 'Paste configs, code or PEM certs: a prioritised report + a CycloneDX 1.6 CBOM for your inventory.'),
    nodes: [
      { k: 'in', c: 0, r: 0.5, d: inp(SAMPLE_INVENTORY) },
      { k: 'rep', c: 1, r: 0, d: op('pqc_scan', { format: 'report' }) },
      { k: 'o1', c: 2, r: 0, d: out(l('تقرير الجاهزية', 'Readiness report')) },
      { k: 'cb', c: 1, r: 1.6, d: op('pqc_scan', { format: 'cbom' }) },
      { k: 'o2', c: 2, r: 1.6, d: out(l('CBOM — CycloneDX 1.6', 'CBOM — CycloneDX 1.6')) },
    ],
    edges: [['in', 'rep'], ['rep', 'o1'], ['in', 'cb'], ['cb', 'o2']],
  },
  {
    id: 'pqc-kem',
    group: 'pqc',
    name: l('تبادل مفاتيح ML-KEM-768 بين طرفين', 'ML-KEM-768 key exchange (two parties)'),
    desc: l('أسماء تولّد مفاتيحها وترسل «العرض العام» فقط؛ باسل يغلّف سراً؛ أسماء تفك التغليف؛ والمقارنة تثبت تطابق السر.', 'Asma generates keys and shares only the public view; Basel encapsulates; Asma decapsulates; Compare proves both hold the same secret.'),
    nodes: [
      { k: 'kg', c: 0, r: 0.6, d: op('pqc_kem_keygen', { alg: 'ML-KEM-768' }) },
      { k: 'pub', c: 1, r: 0, d: op('pqc_pick', { field: 'public' }) },
      { k: 'enc', c: 2, r: 0, d: op('pqc_kem_encaps') },
      { k: 'dec', c: 3, r: 1.2, d: op('pqc_kem_decaps') },
      { k: 'ssB', c: 3, r: 0, d: op('pqc_pick', { field: 'sharedSecret', fmt: 'hex' }) },
      { k: 'ssA', c: 4, r: 1.2, d: op('pqc_pick', { field: 'sharedSecret', fmt: 'hex' }) },
      { k: 'cmp', c: 5, r: 0.6, d: op('compare') },
      { k: 'oB', c: 4, r: 0, d: out(l('سر باسل', 'Basel’s secret')) },
      { k: 'oC', c: 6, r: 0.6, d: out(l('النتيجة', 'Result')) },
    ],
    edges: [['kg', 'pub'], ['pub', 'enc'], ['enc', 'dec'], ['kg', 'dec'], ['enc', 'ssB'], ['dec', 'ssA'], ['ssB', 'cmp'], ['ssA', 'cmp'], ['ssB', 'oB'], ['cmp', 'oC']],
  },
  {
    id: 'pqc-sign',
    group: 'pqc',
    name: l('توقيع ML-DSA-65 وكشف التلاعب', 'ML-DSA-65 signing & tamper detection'),
    desc: l('توقيع عقد، ثم التحقق من النسخة الأصلية ومن نسخة عُدّل مبلغها — التلاعب يُكشف فوراً.', 'Sign a contract, then verify both the original and a copy with an altered amount — tampering is caught instantly.'),
    nodes: [
      { k: 'msg', c: 0, r: 0, d: inp('عقد توريد رقم ٢٠٢٦/٤٤\nالمورد: شركة المثال المحدودة\nالمبلغ: ٥٠٬٠٠٠ ريال سعودي\nتاريخ الاستحقاق: ٢٠٢٧/٠١/١٥') },
      { k: 'kg', c: 0, r: 1.25, d: op('pqc_sig_keygen', { alg: 'ML-DSA-65' }) },
      { k: 'pub', c: 1, r: 1.4, d: op('pqc_pick', { field: 'public' }) },
      { k: 'sig', c: 1, r: 0.3, d: op('pqc_sign') },
      { k: 'ver', c: 2, r: 0, d: op('pqc_verify') },
      { k: 'ok', c: 3, r: 0, d: out(l('النسخة الأصلية', 'Original')) },
      { k: 'tam', c: 1, r: 2.3, d: op('find_replace', { find: '٥٠٬٠٠٠', replace: '٩٠٬٠٠٠' }) },
      { k: 'ver2', c: 2, r: 2.1, d: op('pqc_verify') },
      { k: 'bad', c: 3, r: 2.1, d: out(l('النسخة المعدّلة', 'Tampered copy')) },
    ],
    edges: [['msg', 'sig'], ['kg', 'sig'], ['kg', 'pub'], ['msg', 'ver'], ['sig', 'ver'], ['pub', 'ver'], ['ver', 'ok'], ['msg', 'tam'], ['tam', 'ver2'], ['sig', 'ver2'], ['pub', 'ver2'], ['ver2', 'bad']],
  },
  {
    id: 'pqc-seal',
    group: 'pqc',
    name: l('تشفير هجين X25519+ML-KEM لمستلم', 'Hybrid X25519+ML-KEM encryption to a recipient'),
    desc: l('الأسلوب الموصى به الآن: هجين كلاسيكي+كمي ← HKDF ← AES-256-GCM. يفتح المستلم الرسالة ويُثبت التطابق.', 'The recommended pattern today: classical+PQ hybrid → HKDF → AES-256-GCM. The recipient opens it and equality is proven.'),
    nodes: [
      { k: 'msg', c: 0, r: 0, d: inp('رسالة سرية: موعد الإطلاق ٢٠٢٧/٠٣/٠١ — لا تُشارك.') },
      { k: 'kg', c: 0, r: 1.3, d: op('pqc_kem_keygen', { alg: 'X25519+ML-KEM-768' }) },
      { k: 'pub', c: 1, r: 1.3, d: op('pqc_pick', { field: 'public' }) },
      { k: 'seal', c: 2, r: 0.6, d: op('pqc_seal') },
      { k: 'oS', c: 3, r: -0.4, d: out(l('ما يُرسل عبر الشبكة', 'What travels over the wire')) },
      { k: 'open', c: 3, r: 1.3, d: op('pqc_open') },
      { k: 'cmp', c: 4, r: 0.6, d: op('compare') },
      { k: 'oC', c: 5, r: 0.6, d: out(l('النتيجة', 'Result')) },
    ],
    edges: [['kg', 'pub'], ['msg', 'seal'], ['pub', 'seal'], ['seal', 'oS'], ['seal', 'open'], ['kg', 'open'], ['msg', 'cmp'], ['open', 'cmp'], ['cmp', 'oC']],
  },
  {
    id: 'pqc-slh',
    group: 'pqc',
    name: l('SLH-DSA: توقيع احتياطي غير شبكي', 'SLH-DSA: non-lattice backup signature'),
    desc: l('توقيع قائم على التجزئة فقط (FIPS 205) — مرونة تشفيرية إن ظهرت هجمات على الخوارزميات الشبكية. قارن الأحجام.', 'Hash-based only (FIPS 205) — crypto-agility should lattice schemes weaken. Compare the sizes.'),
    nodes: [
      { k: 'msg', c: 0, r: 0, d: inp('firmware-v4.2.1.bin  sha256=9f2c…') },
      { k: 'kS', c: 0, r: 1.2, d: op('pqc_sig_keygen', { alg: 'SLH-DSA-SHA2-128f' }) },
      { k: 'kM', c: 0, r: 2.4, d: op('pqc_sig_keygen', { alg: 'ML-DSA-65' }) },
      { k: 'pS', c: 1, r: 1.2, d: op('pqc_pick', { field: 'public' }) },
      { k: 'pM', c: 1, r: 2.5, d: op('pqc_pick', { field: 'public' }) },
      { k: 'sS', c: 1, r: 0.3, d: op('pqc_sign') },
      { k: 'sM', c: 1, r: 1.85, d: op('pqc_sign') },
      { k: 'vS', c: 2, r: 0.6, d: op('pqc_verify') },
      { k: 'vM', c: 2, r: 2.0, d: op('pqc_verify') },
      { k: 'm', c: 3, r: 1.25, d: op('merge') },
      { k: 'o', c: 4, r: 1.25, d: out(l('النتيجة', 'Result')) },
    ],
    edges: [['msg', 'sS'], ['kS', 'sS'], ['kS', 'pS'], ['msg', 'sM'], ['kM', 'sM'], ['kM', 'pM'], ['msg', 'vS'], ['sS', 'vS'], ['pS', 'vS'], ['msg', 'vM'], ['sM', 'vM'], ['pM', 'vM'], ['vS', 'm'], ['vM', 'm'], ['m', 'o']],
  },

  /* ---------------- Arabic ---------------- */
  {
    id: 'ar-keyboard',
    group: 'arabic',
    name: l('إصلاح الكتابة بلوحة خاطئة', 'Fix text typed on the wrong layout'),
    desc: l('نص عربي كُتب واللوحة على الإنجليزية — يعود عربياً في خطوة.', 'Arabic typed on an English layout — restored in one step.'),
    nodes: [
      { k: 'in', c: 0, r: 0, d: inp(arToEnKeyboard('مرحبا كيف حالك اليوم')) },
      { k: 'kb', c: 1, r: 0, d: op('ar_keyboard') },
      { k: 'o', c: 2, r: 0, d: out() },
    ],
    edges: [['in', 'kb'], ['kb', 'o']],
  },
  {
    id: 'ar-kindi',
    group: 'arabic',
    name: l('هجوم الكندي: تحليل التكرار', 'Al-Kindi’s attack: frequency analysis'),
    desc: l('نص مشفر بشيفرة قيصر العربية؛ تحليل التكرار يكشف الإزاحة كما وصفه الكندي.', 'Arabic Caesar ciphertext; frequency analysis reveals the shift, as al-Kindi described.'),
    nodes: [
      { k: 'in', c: 0, r: 0.5, d: inp(arabicCaesar(KINDI_PLAIN, 3)) },
      { k: 'fq', c: 1, r: 0, d: op('frequency', { top: 8 }) },
      { k: 'o1', c: 2, r: 0, d: out(l('أكثر الحروف تكراراً', 'Most frequent letters')) },
      { k: 'dc', c: 1, r: 1.4, d: op('ar_caesar', { shift: 3, mode: 'dec' }) },
      { k: 'o2', c: 2, r: 1.4, d: out(l('النص المستعاد', 'Recovered text')) },
    ],
    edges: [['in', 'fq'], ['fq', 'o1'], ['in', 'dc'], ['dc', 'o2']],
  },
  {
    id: 'ar-tafqeet',
    group: 'arabic',
    name: l('تفقيط مبلغ فاتورة', 'Invoice amount in words'),
    desc: l('رقم واحد ← تفقيط بالريال، وأرقام مشرقية.', 'One number → riyal amount in words, and Eastern Arabic digits.'),
    nodes: [
      { k: 'in', c: 0, r: 0.5, d: inp('15750.50') },
      { k: 't', c: 1, r: 0, d: op('ar_tafqeet') },
      { k: 'o1', c: 2, r: 0, d: out() },
      { k: 'd', c: 1, r: 1.2, d: op('ar_digits', { to: 'arabic' }) },
      { k: 'o2', c: 2, r: 1.2, d: out() },
    ],
    edges: [['in', 't'], ['t', 'o1'], ['in', 'd'], ['d', 'o2']],
  },

  /* ---------------- Classic ---------------- */
  {
    id: 'ctf-layers',
    group: 'classic',
    name: l('تحدٍّ متعدد الطبقات (جرّب السحر)', 'Multi-layer CTF (try Magic)'),
    desc: l('حدد المُدخل واضغط «تطبيق» في لوحة السحر ليبني السلسلة.', 'Select the input and hit Apply in the Magic panel to build the chain.'),
    nodes: [
      { k: 'in', c: 0, r: 0, d: inp(B.toBase64(B.utf8(B.toHex(B.utf8('flag{sayfarhood_layers}'))))) },
      { k: 'o', c: 1, r: 0, d: out() },
    ],
    edges: [['in', 'o']],
  },
  {
    id: 'jwt',
    group: 'classic',
    name: l('فحص رمز JWT', 'Inspect a JWT'),
    desc: l('الترويسة والحمولة وأوقات الإصدار والانتهاء.', 'Header, payload, issue and expiry times.'),
    nodes: [
      { k: 'in', c: 0, r: 0, d: inp(SAMPLE_JWT) },
      { k: 'j', c: 1, r: 0, d: op('jwt_decode') },
      { k: 'o', c: 2, r: 0, d: out() },
    ],
    edges: [['in', 'j'], ['j', 'o']],
  },
  {
    id: 'iocs',
    group: 'classic',
    name: l('استخراج مؤشرات الاختراق وتعطيلها', 'Extract & defang IOCs'),
    desc: l('روابط وعناوين IP وبريد من تقرير حادثة — جاهزة للمشاركة بأمان.', 'URLs, IPs and emails from an incident note — safe to share.'),
    nodes: [
      { k: 'in', c: 0, r: 1, d: inp('تنبيه: رصدنا اتصالاً من 185.220.101.4 إلى https://login-secure-update.example.net/verify\nمرسل التصيد: it-support@examp1e-helpdesk.com\nخادم ثانٍ: 45.155.205.233') },
      { k: 'u', c: 1, r: 0, d: op('regex_extract', { preset: 'url' }) },
      { k: 'ip', c: 1, r: 1, d: op('regex_extract', { preset: 'ipv4' }) },
      { k: 'em', c: 1, r: 2, d: op('regex_extract', { preset: 'email' }) },
      { k: 'm', c: 2, r: 1, d: op('merge') },
      { k: 'df', c: 3, r: 1, d: op('defang') },
      { k: 'o', c: 4, r: 1, d: out() },
    ],
    edges: [['in', 'u'], ['in', 'ip'], ['in', 'em'], ['u', 'm'], ['ip', 'm'], ['em', 'm'], ['m', 'df'], ['df', 'o']],
  },
  {
    id: 'aes',
    group: 'classic',
    name: l('AES-GCM: تشفير ثم فك ومقارنة', 'AES-GCM round-trip with compare'),
    desc: l('تشفير بكلمة مرور، Base64، ثم فك والتحقق من التطابق.', 'Passphrase encrypt, Base64, decrypt and verify equality.'),
    nodes: [
      { k: 'in', c: 0, r: 0.5, d: inp('رسالة سرية: الاجتماع الساعة ٩ مساءً') },
      { k: 'enc', c: 1, r: 0, d: op('aes_pass_encrypt', { pass: 'cipherhood-demo', iter: 100000 }) },
      { k: 'b64', c: 2, r: 0, d: op('to_base64') },
      { k: 'o1', c: 3, r: -0.6, d: out() },
      { k: 'fb', c: 3, r: 0.6, d: op('from_base64') },
      { k: 'dec', c: 4, r: 0.6, d: op('aes_pass_decrypt', { pass: 'cipherhood-demo', iter: 100000 }) },
      { k: 'cmp', c: 5, r: 0.5, d: op('compare') },
      { k: 'o2', c: 6, r: 0.5, d: out() },
    ],
    edges: [['in', 'enc'], ['enc', 'b64'], ['b64', 'o1'], ['b64', 'fb'], ['fb', 'dec'], ['in', 'cmp'], ['dec', 'cmp'], ['cmp', 'o2']],
  },
];

export const DEFAULT_TEMPLATE = 'pqc-inventory';

export function buildTemplate(t: Template, lang: Lang): { nodes: CHNode[]; edges: Edge[] } {
  const dir = lang === 'ar' ? -1 : 1;
  const ids = new Map(t.nodes.map((n) => [n.k, uid()]));
  const nodes: CHNode[] = t.nodes.map((n) => ({
    id: ids.get(n.k)!,
    type: typeOf(n.d),
    position: { x: dir > 0 ? n.c * COL : -n.c * COL - 300, y: n.r * 230 },
    data: structuredClone(n.d),
  }));
  const edges = t.edges.map(([a, b]) => mkEdge(ids.get(a)!, ids.get(b)!));
  return { nodes, edges };
}
