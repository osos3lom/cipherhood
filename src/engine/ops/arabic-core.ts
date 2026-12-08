/* Pure Arabic text utilities (no DOM) — shared by ops, search and Magic. */

export const TASHKEEL_RE = /[ؐ-ًؚ-ٰٟۖ-ۜ۟-۪ۨ-ۭ]/g;
export const stripTashkeel = (s: string) => s.replace(TASHKEEL_RE, '');

export interface NormOpts {
  alef?: boolean;
  yaa?: boolean;
  taa?: boolean;
  hamza?: boolean;
  tatweel?: boolean;
  tashkeel?: boolean;
}

export function normalizeArabic(s: string, o: NormOpts): string {
  let r = s;
  if (o.tashkeel) r = stripTashkeel(r);
  if (o.tatweel) r = r.replace(/ـ/g, '');
  if (o.alef) r = r.replace(/[إأآٱ]/g, 'ا');
  if (o.yaa) r = r.replace(/ى/g, 'ي');
  if (o.taa) r = r.replace(/ة/g, 'ه');
  if (o.hamza) r = r.replace(/ؤ/g, 'و').replace(/ئ/g, 'ي');
  return r;
}

/** Search-friendly folding: lowercase, no diacritics, unified alef/yaa/taa. */
export const fold = (s: string) =>
  normalizeArabic(s.toLowerCase(), { alef: true, yaa: true, taa: true, hamza: true, tatweel: true, tashkeel: true });

/* ---------- Arabic (101) keyboard ↔ QWERTY ---------- */

export const EN2AR: Record<string, string> = {
  q: 'ض', w: 'ص', e: 'ث', r: 'ق', t: 'ف', y: 'غ', u: 'ع', i: 'ه', o: 'خ', p: 'ح', '[': 'ج', ']': 'د',
  a: 'ش', s: 'س', d: 'ي', f: 'ب', g: 'ل', h: 'ا', j: 'ت', k: 'ن', l: 'م', ';': 'ك', "'": 'ط',
  z: 'ئ', x: 'ء', c: 'ؤ', v: 'ر', b: 'لا', n: 'ى', m: 'ة', ',': 'و', '.': 'ز', '/': 'ظ', '`': 'ذ',
  Q: 'َ', W: 'ً', E: 'ُ', R: 'ٌ', T: 'لإ', Y: 'إ', A: 'ِ', S: 'ٍ', G: 'لأ', H: 'أ', J: 'ـ', K: '،',
  X: 'ْ', B: 'لآ', N: 'آ', P: '؛', '?': '؟',
};
const AR2EN: Record<string, string> = Object.fromEntries(Object.entries(EN2AR).map(([k, v]) => [v, k]));

export function enToArKeyboard(s: string): string {
  return Array.from(s, (c) => EN2AR[c] ?? (c >= 'A' && c <= 'Z' ? EN2AR[c.toLowerCase()] ?? c : c)).join('');
}

export function arToEnKeyboard(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const two = s.substr(i, 2);
    if (two.length === 2 && AR2EN[two]) {
      out += AR2EN[two];
      i++;
      continue;
    }
    out += AR2EN[s[i]] ?? s[i];
  }
  return out;
}

/* ---------- Buckwalter transliteration ---------- */

const BW: Record<string, string> = {
  ء: "'", آ: '|', أ: '>', ؤ: '&', إ: '<', ئ: '}', ا: 'A', ب: 'b', ة: 'p', ت: 't', ث: 'v', ج: 'j', ح: 'H', خ: 'x', د: 'd', ذ: '*',
  ر: 'r', ز: 'z', س: 's', ش: '$', ص: 'S', ض: 'D', ط: 'T', ظ: 'Z', ع: 'E', غ: 'g', ـ: '_', ف: 'f', ق: 'q', ك: 'k', ل: 'l', م: 'm',
  ن: 'n', ه: 'h', و: 'w', ى: 'Y', ي: 'y', 'ً': 'F', 'ٌ': 'N', 'ٍ': 'K', 'َ': 'a', 'ُ': 'u', 'ِ': 'i', 'ّ': '~', 'ْ': 'o', 'ٰ': '`', ٱ: '{',
};
const BW_REV: Record<string, string> = Object.fromEntries(Object.entries(BW).map(([k, v]) => [v, k]));
export const toBuckwalter = (s: string) => Array.from(s, (c) => BW[c] ?? c).join('');
export const fromBuckwalter = (s: string) => Array.from(s, (c) => BW_REV[c] ?? c).join('');

/* ---------- Abjad (حساب الجمل) ---------- */

export const ABJAD: Record<string, number> = {
  ا: 1, ب: 2, ج: 3, د: 4, ه: 5, و: 6, ز: 7, ح: 8, ط: 9, ي: 10, ك: 20, ل: 30, م: 40, ن: 50, س: 60, ع: 70, ف: 80, ص: 90,
  ق: 100, ر: 200, ش: 300, ت: 400, ث: 500, خ: 600, ذ: 700, ض: 800, ظ: 900, غ: 1000,
};

export function abjadValue(ch: string, taa: 'h' | 't'): number {
  const c = normalizeArabic(ch, { alef: true, yaa: true, hamza: true });
  if (c === 'ة') return taa === 't' ? 400 : 5;
  if (c === 'ء') return 1;
  return ABJAD[c] ?? 0;
}

/* ---------- Arabic Caesar ---------- */

export const AR_LETTERS = 'ابتثجحخدذرزسشصضطظعغفقكلمنهوي';

export function arabicCaesar(s: string, shift: number): string {
  const n = AR_LETTERS.length;
  return Array.from(s, (c) => {
    const k = AR_LETTERS.indexOf(c);
    return k < 0 ? c : AR_LETTERS[(((k + shift) % n) + n) % n];
  }).join('');
}

/* ---------- Digits ---------- */

export const toWesternDigits = (s: string) =>
  s.replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x660)).replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x6f0)).replace(/٫/g, '.').replace(/٬/g, ',');
export const toArabicDigits = (s: string) => s.replace(/[0-9]/g, (d) => String.fromCharCode(0x660 + Number(d)));
export const toPersianDigits = (s: string) => s.replace(/[0-9]/g, (d) => String.fromCharCode(0x6f0 + Number(d)));

/* ---------- Tafqeet (number → Arabic words) ---------- */

const ONES = ['', 'واحد', 'اثنان', 'ثلاثة', 'أربعة', 'خمسة', 'ستة', 'سبعة', 'ثمانية', 'تسعة'];
const TEENS = ['عشرة', 'أحد عشر', 'اثنا عشر', 'ثلاثة عشر', 'أربعة عشر', 'خمسة عشر', 'ستة عشر', 'سبعة عشر', 'ثمانية عشر', 'تسعة عشر'];
const TENS = ['', '', 'عشرون', 'ثلاثون', 'أربعون', 'خمسون', 'ستون', 'سبعون', 'ثمانون', 'تسعون'];
const HUNDREDS = ['', 'مائة', 'مائتان', 'ثلاثمائة', 'أربعمائة', 'خمسمائة', 'ستمائة', 'سبعمائة', 'ثمانمائة', 'تسعمائة'];
const SCALES: [string, string, string, string][] = [
  ['ألف', 'ألفان', 'آلاف', 'ألفاً'],
  ['مليون', 'مليونان', 'ملايين', 'مليوناً'],
  ['مليار', 'ملياران', 'مليارات', 'ملياراً'],
  ['تريليون', 'تريليونان', 'تريليونات', 'تريليوناً'],
];

function under1000(n: number, construct = false): string {
  const h = Math.floor(n / 100);
  const r = n % 100;
  const parts: string[] = [];
  if (h) parts.push(construct && h === 2 && r === 0 ? 'مائتا' : HUNDREDS[h]);
  if (r) {
    if (r < 10) parts.push(ONES[r]);
    else if (r < 20) parts.push(TEENS[r - 10]);
    else {
      const o = r % 10;
      const t = Math.floor(r / 10);
      parts.push(o ? `${ONES[o]} و${TENS[t]}` : TENS[t]);
    }
  }
  return parts.join(' و');
}

function scaled(n: number, s: [string, string, string, string]): string {
  if (n === 1) return s[0];
  if (n === 2) return s[1];
  const r = n % 100;
  if (r >= 3 && r <= 10) return `${under1000(n)} ${s[2]}`;
  if (r >= 11) return `${under1000(n)} ${s[3]}`;
  return `${under1000(n, true)} ${s[0]}`;
}

export function tafqeet(n: number): string {
  if (!Number.isFinite(n)) return '';
  n = Math.floor(Math.abs(n));
  if (n === 0) return 'صفر';
  const groups: number[] = [];
  while (n > 0) {
    groups.push(n % 1000);
    n = Math.floor(n / 1000);
  }
  const words: string[] = [];
  for (let g = groups.length - 1; g >= 0; g--) {
    const v = groups[g];
    if (!v) continue;
    words.push(g === 0 ? under1000(v) : scaled(v, SCALES[g - 1]));
  }
  return words.join(' و');
}
