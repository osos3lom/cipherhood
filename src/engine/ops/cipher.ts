import { type OpDef, fail, opt } from '../types';
import * as B from '../bytes';
import { T } from './encoding';
import { normalizeArabic } from './arabic-core';

const MORSE_EN: Record<string, string> = {
  A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....', I: '..', J: '.---', K: '-.-', L: '.-..', M: '--',
  N: '-.', O: '---', P: '.--.', Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-', Y: '-.--', Z: '--..',
  '.': '.-.-.-', ',': '--..--', '?': '..--..', "'": '.----.', '!': '-.-.--', '/': '-..-.', '(': '-.--.', ')': '-.--.-', '&': '.-...',
  ':': '---...', ';': '-.-.-.', '=': '-...-', '+': '.-.-.', '-': '-....-', _: '..--.-', '"': '.-..-.', $: '...-..-', '@': '.--.-.',
};
const MORSE_AR: Record<string, string> = {
  ا: '.-', ب: '-...', ت: '-', ث: '-.-.', ج: '.---', ح: '....', خ: '---', د: '-..', ذ: '--..', ر: '.-.', ز: '---.', س: '...', ش: '----',
  ص: '-..-', ض: '...-', ط: '..-', ظ: '-.--', ع: '.-.-', غ: '--.', ف: '..-.', ق: '--.-', ك: '-.-', ل: '.-..', م: '--', ن: '-.', ه: '..-..',
  و: '.--', ي: '..', ء: '.',
};
const MORSE_DIGITS: Record<string, string> = {
  '0': '-----', '1': '.----', '2': '..---', '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..', '9': '----.',
};
const invert = (m: Record<string, string>) => Object.fromEntries(Object.entries(m).map(([k, v]) => [v, k]));

export function morseEncode(s: string, lang: string): string {
  const table = { ...(lang === 'ar' ? MORSE_AR : MORSE_EN), ...MORSE_DIGITS };
  const src = lang === 'ar' ? normalizeArabic(s, { alef: true, yaa: true, taa: true, hamza: true, tatweel: true, tashkeel: true }) : s.toUpperCase();
  return src
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x660))
    .trim()
    .split(/\s+/)
    .map((w) => Array.from(w).map((c) => table[c]).filter(Boolean).join(' '))
    .filter(Boolean)
    .join(' / ');
}

export function morseDecode(s: string, lang: string): string {
  const table = invert({ ...(lang === 'ar' ? MORSE_AR : MORSE_EN), ...MORSE_DIGITS });
  return s
    .replace(/[·•∙]/g, '.')
    .replace(/[−–—_]/g, '-')
    .trim()
    .split(/\s*[/|]\s*|\s{3,}/)
    .map((w) => w.trim().split(/\s+/).filter(Boolean).map((c) => table[c] ?? '�').join(''))
    .join(' ');
}

const rotLatin = (s: string, n: number) =>
  s.replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + (((n % 26) + 26) % 26)) % 26) + base);
  });

export const AR_ALPHABET = 'ابتثجحخدذرزسشصضطظعغفقكلمنهوي';
const LAT = 'abcdefghijklmnopqrstuvwxyz';

export const cipherOps: OpDef[] = [
  {
    id: 'rot13',
    name: { ar: 'تدوير ROT13', en: 'ROT13' },
    desc: { ar: 'إزاحة الحروف اللاتينية بمقدار ثابت (13 افتراضياً).', en: 'Rotate Latin letters by a fixed amount (13 by default).' },
    category: 'cipher',
    keywords: 'rot13 rot caesar قيصر تدوير',
    args: [{ key: 'n', label: { ar: 'المقدار', en: 'Amount' }, type: 'number', default: 13 }],
    run: T((s, a) => rotLatin(s, Number(a.n) || 0)),
  },
  {
    id: 'rot47',
    name: { ar: 'تدوير ROT47', en: 'ROT47' },
    desc: { ar: 'تدوير كل محارف ASCII المطبوعة (33–126).', en: 'Rotate all printable ASCII (33–126).' },
    category: 'cipher',
    keywords: 'rot47',
    args: [],
    run: T((s) => s.replace(/[!-~]/g, (c) => String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94)))),
  },
  {
    id: 'atbash',
    name: { ar: 'أتباش', en: 'Atbash' },
    desc: { ar: 'عكس الأبجدية (أ↔ي، a↔z) — يعمل على العربية واللاتينية.', en: 'Mirror the alphabet (a↔z, ا↔ي) — Arabic and Latin.' },
    category: 'cipher',
    keywords: 'atbash mirror أتباش عكس',
    args: [{ key: 'alpha', label: { ar: 'الأبجدية', en: 'Alphabet' }, type: 'select', default: 'both', options: [opt('both', 'كلتاهما', 'Both'), opt('ar', 'العربية', 'Arabic'), opt('en', 'اللاتينية', 'Latin')] }],
    run: T((s, a) =>
      Array.from(s, (c) => {
        if (a.alpha !== 'en') {
          const k = AR_ALPHABET.indexOf(c);
          if (k >= 0) return AR_ALPHABET[AR_ALPHABET.length - 1 - k];
        }
        if (a.alpha !== 'ar') {
          const lo = LAT.indexOf(c.toLowerCase());
          if (lo >= 0) {
            const m = LAT[25 - lo];
            return c === c.toLowerCase() ? m : m.toUpperCase();
          }
        }
        return c;
      }).join(''),
    ),
  },
  {
    id: 'vigenere',
    name: { ar: 'فيجنير', en: 'Vigenère' },
    desc: { ar: 'شيفرة فيجنير متعددة الأبجديات للحروف اللاتينية.', en: 'Polyalphabetic Vigenère cipher on Latin letters.' },
    category: 'cipher',
    keywords: 'vigenere vigenère فيجنير',
    args: [
      { key: 'key', label: { ar: 'المفتاح', en: 'Key' }, type: 'text', default: 'KEY' },
      { key: 'mode', label: { ar: 'العملية', en: 'Mode' }, type: 'select', default: 'enc', options: [opt('enc', 'تشفير', 'Encrypt'), opt('dec', 'فك', 'Decrypt')] },
    ],
    run: T((s, a) => {
      const key = String(a.key).toLowerCase().replace(/[^a-z]/g, '');
      if (!key) fail('المفتاح يجب أن يحتوي حروفاً لاتينية', 'Key must contain Latin letters');
      let k = 0;
      return s.replace(/[a-z]/gi, (c) => {
        const shift = key.charCodeAt(k++ % key.length) - 97;
        return rotLatin(c, a.mode === 'dec' ? -shift : shift);
      });
    }),
  },
  {
    id: 'xor',
    name: { ar: 'XOR', en: 'XOR' },
    desc: { ar: 'XOR مع مفتاح متكرر (نص أو ست عشري).', en: 'XOR with a repeating key (text or hex).' },
    category: 'cipher',
    keywords: 'xor exclusive or أو الحصرية',
    args: [
      { key: 'key', label: { ar: 'المفتاح', en: 'Key' }, type: 'text', default: 'key' },
      { key: 'fmt', label: { ar: 'صيغة المفتاح', en: 'Key format' }, type: 'select', default: 'utf8', options: [opt('utf8', 'نص', 'Text'), opt('hex', 'ست عشري', 'Hex')] },
    ],
    run: (i, a) => {
      const key = a.fmt === 'hex' ? B.fromHex(String(a.key)) : B.utf8(String(a.key));
      if (!key.length) return i;
      const out = new Uint8Array(i.length);
      for (let k = 0; k < i.length; k++) out[k] = i[k] ^ key[k % key.length];
      return out;
    },
  },
  {
    id: 'morse_encode',
    name: { ar: 'إلى مورس', en: 'To Morse' },
    desc: { ar: 'شيفرة مورس — بجدول عربي أو دولي.', en: 'Morse code — Arabic or international table.' },
    category: 'cipher',
    keywords: 'morse مورس تلغراف',
    args: [{ key: 'lang', label: { ar: 'الجدول', en: 'Table' }, type: 'select', default: 'ar', options: [opt('ar', 'عربي', 'Arabic'), opt('en', 'دولي', 'International')] }],
    run: T((s, a) => morseEncode(s, a.lang)),
  },
  {
    id: 'morse_decode',
    name: { ar: 'من مورس', en: 'From Morse' },
    desc: { ar: 'فك شيفرة مورس (الكلمات مفصولة بـ /).', en: 'Decode Morse (words separated by /).' },
    category: 'cipher',
    keywords: 'morse مورس',
    args: [{ key: 'lang', label: { ar: 'الجدول', en: 'Table' }, type: 'select', default: 'ar', options: [opt('ar', 'عربي', 'Arabic'), opt('en', 'دولي', 'International')] }],
    run: T((s, a) => morseDecode(s, a.lang)),
  },
];
