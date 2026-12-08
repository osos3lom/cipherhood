import { type OpDef, fail, opt } from '../types';
import * as B from '../bytes';
import { T } from './encoding';
import {
  abjadValue,
  arToEnKeyboard,
  arabicCaesar,
  enToArKeyboard,
  fromBuckwalter,
  normalizeArabic,
  stripTashkeel,
  tafqeet,
  toArabicDigits,
  toBuckwalter,
  toPersianDigits,
  toWesternDigits,
} from './arabic-core';

export const arabicOps: OpDef[] = [
  {
    id: 'ar_keyboard',
    name: { ar: 'إصلاح لوحة المفاتيح', en: 'Fix keyboard layout' },
    desc: {
      ar: 'كتبت بالعربية واللوحة على الإنجليزية؟ «hgsghl» ← «السلام». يعمل في الاتجاهين.',
      en: 'Typed Arabic on an English layout? “hgsghl” → “السلام”. Works both ways.',
    },
    category: 'arabic',
    keywords: 'keyboard layout wrong language qwerty لوحة مفاتيح كيبورد لغة خطأ',
    args: [
      {
        key: 'dir',
        label: { ar: 'الاتجاه', en: 'Direction' },
        type: 'select',
        default: 'auto',
        options: [opt('auto', 'تلقائي', 'Auto'), opt('en2ar', 'إنجليزي ← عربي', 'EN → AR'), opt('ar2en', 'عربي ← إنجليزي', 'AR → EN')],
      },
    ],
    run: T((s, a) => {
      let dir = a.dir;
      if (dir === 'auto') {
        const ar = (s.match(/[؀-ۿ]/g) || []).length;
        const en = (s.match(/[A-Za-z]/g) || []).length;
        dir = ar > en ? 'ar2en' : 'en2ar';
      }
      return dir === 'ar2en' ? arToEnKeyboard(s) : enToArKeyboard(s);
    }),
  },
  {
    id: 'ar_strip_tashkeel',
    name: { ar: 'إزالة التشكيل', en: 'Strip diacritics (tashkeel)' },
    desc: { ar: 'حذف الحركات والتنوين والشدة، مع خيار حذف التطويل.', en: 'Remove harakat, tanween and shadda; optionally tatweel.' },
    category: 'arabic',
    keywords: 'tashkeel harakat diacritics تشكيل حركات تنوين شدة',
    args: [{ key: 'tatweel', label: { ar: 'حذف التطويل ـ', en: 'Remove tatweel ـ' }, type: 'bool', default: true }],
    run: T((s, a) => {
      const r = stripTashkeel(s);
      return a.tatweel ? r.replace(/ـ/g, '') : r;
    }),
  },
  {
    id: 'ar_normalize',
    name: { ar: 'توحيد الكتابة العربية', en: 'Normalize Arabic' },
    desc: { ar: 'توحيد أشكال الألف والياء والتاء المربوطة والهمزات — أساسي للبحث والمطابقة.', en: 'Unify alef, yaa, taa marbuta and hamza forms — essential for search & matching.' },
    category: 'arabic',
    keywords: 'normalize normalise alef hamza توحيد تطبيع ألف همزة',
    args: [
      { key: 'alef', label: { ar: 'أ إ آ ← ا', en: 'أ إ آ → ا' }, type: 'bool', default: true },
      { key: 'yaa', label: { ar: 'ى ← ي', en: 'ى → ي' }, type: 'bool', default: true },
      { key: 'taa', label: { ar: 'ة ← ه', en: 'ة → ه' }, type: 'bool', default: false },
      { key: 'hamza', label: { ar: 'ؤ ئ ← و ي', en: 'ؤ ئ → و ي' }, type: 'bool', default: false },
      { key: 'tashkeel', label: { ar: 'إزالة التشكيل', en: 'Strip tashkeel' }, type: 'bool', default: true },
    ],
    run: T((s, a) => normalizeArabic(s, { ...a, tatweel: true })),
  },
  {
    id: 'ar_digits',
    name: { ar: 'تحويل الأرقام', en: 'Convert digits' },
    desc: { ar: 'بين الأرقام العربية المشرقية (٠١٢) والغربية (012) والفارسية (۰۱۲).', en: 'Between Eastern Arabic (٠١٢), Western (012) and Persian (۰۱۲) digits.' },
    category: 'arabic',
    keywords: 'digits numerals numbers هندية أرقام عربية',
    args: [
      {
        key: 'to',
        label: { ar: 'إلى', en: 'To' },
        type: 'select',
        default: 'western',
        options: [opt('western', 'غربية 123', 'Western 123'), opt('arabic', 'مشرقية ١٢٣', 'Eastern Arabic ١٢٣'), opt('persian', 'فارسية ۱۲۳', 'Persian ۱۲۳')],
      },
    ],
    run: T((s, a) => {
      const w = toWesternDigits(s);
      return a.to === 'arabic' ? toArabicDigits(w) : a.to === 'persian' ? toPersianDigits(w) : w;
    }),
  },
  {
    id: 'ar_abjad',
    name: { ar: 'حساب الجُمَّل', en: 'Abjad numerals' },
    desc: { ar: 'القيمة العددية للحروف بالترتيب الأبجدي المشرقي (أبجد هوز…).', en: 'Numeric value of letters in the Mashriqi abjad order.' },
    category: 'arabic',
    keywords: 'abjad gematria جمل أبجد هوز حساب',
    args: [
      { key: 'mode', label: { ar: 'العرض', en: 'Show' }, type: 'select', default: 'words', options: [opt('total', 'المجموع', 'Total'), opt('words', 'لكل كلمة', 'Per word'), opt('letters', 'لكل حرف', 'Per letter')] },
      { key: 'taa', label: { ar: 'قيمة ة', en: 'Value of ة' }, type: 'select', default: 'h', options: [opt('h', 'كالهاء (5)', 'As ه (5)'), opt('t', 'كالتاء (400)', 'As ت (400)')] },
    ],
    run: T((s, a) => {
      const clean = stripTashkeel(s).replace(/ـ/g, '');
      const words = clean.split(/\s+/).filter((w) => /[ء-ي]/.test(w));
      const val = (w: string) => Array.from(w).reduce((n, c) => n + abjadValue(c, a.taa), 0);
      const total = words.reduce((n, w) => n + val(w), 0);
      if (a.mode === 'total') return String(total);
      if (a.mode === 'letters')
        return Array.from(clean)
          .filter((c) => abjadValue(c, a.taa) > 0)
          .map((c) => `${c} = ${abjadValue(c, a.taa)}`)
          .concat([`—`, `Σ = ${total}`])
          .join('\n');
      return words.map((w) => `${w} = ${val(w)}`).concat([`—`, `Σ = ${total}`]).join('\n');
    }),
  },
  {
    id: 'ar_buckwalter',
    name: { ar: 'نقحرة بكوالتر', en: 'Buckwalter transliteration' },
    desc: { ar: 'تحويل عربي↔لاتيني بلا فقد (معيار المعالجة اللغوية الحاسوبية).', en: 'Lossless Arabic↔ASCII transliteration (the NLP standard).' },
    category: 'arabic',
    keywords: 'buckwalter transliteration romanize نقحرة لاتيني',
    args: [{ key: 'dir', label: { ar: 'الاتجاه', en: 'Direction' }, type: 'select', default: 'to', options: [opt('to', 'عربي ← لاتيني', 'Arabic → Latin'), opt('from', 'لاتيني ← عربي', 'Latin → Arabic')] }],
    run: T((s, a) => (a.dir === 'from' ? fromBuckwalter(s) : toBuckwalter(s))),
  },
  {
    id: 'ar_caesar',
    name: { ar: 'قيصر العربية', en: 'Arabic Caesar' },
    desc: { ar: 'إزاحة على الأبجدية العربية ذات الـ28 حرفاً (أ ب ت ث…).', en: 'Shift over the 28-letter Arabic alphabet.' },
    category: 'arabic',
    keywords: 'caesar shift قيصر إزاحة تعمية',
    args: [
      { key: 'shift', label: { ar: 'الإزاحة', en: 'Shift' }, type: 'number', default: 3 },
      { key: 'mode', label: { ar: 'العملية', en: 'Mode' }, type: 'select', default: 'enc', options: [opt('enc', 'تشفير', 'Encrypt'), opt('dec', 'فك', 'Decrypt')] },
    ],
    run: T((s, a) => {
      const norm = normalizeArabic(s, { alef: true, yaa: true, hamza: true, tashkeel: true, tatweel: true });
      const k = Number(a.shift) || 0;
      return arabicCaesar(norm, a.mode === 'dec' ? -k : k);
    }),
  },
  {
    id: 'ar_tafqeet',
    name: { ar: 'التفقيط', en: 'Number to Arabic words' },
    desc: { ar: 'كتابة المبالغ بالحروف كما في الشيكات والفواتير السعودية.', en: 'Write amounts in Arabic words, as on Saudi cheques and invoices.' },
    category: 'arabic',
    keywords: 'tafqeet number words amount cheque تفقيط مبلغ كتابة الأرقام شيك فاتورة',
    args: [{ key: 'cur', label: { ar: 'العملة', en: 'Currency' }, type: 'select', default: 'sar', options: [opt('none', 'بدون', 'None'), opt('sar', 'ريال سعودي', 'Saudi riyal')] }],
    run: (i, a) => {
      const raw = toWesternDigits(B.text(i)).replace(/[,\s]/g, '').trim();
      if (!/^\d+(\.\d+)?$/.test(raw)) fail('أدخل رقماً صحيحاً أو عشرياً', 'Enter an integer or decimal number');
      const [intPart, frac = ''] = raw.split('.');
      const n = Number(intPart);
      if (n > 999_999_999_999_999) fail('الرقم أكبر من المدعوم', 'Number too large');
      const words = tafqeet(n);
      if (a.cur !== 'sar') {
        if (!frac) return B.utf8(words);
        return B.utf8(`${words} فاصلة ${Array.from(frac, (d) => (d === '0' ? 'صفر' : tafqeet(Number(d)))).join(' ')}`);
      }
      let halala = Math.round(Number(`0.${frac || '0'}`) * 100);
      let riyals = n;
      if (halala >= 100) {
        riyals += 1;
        halala -= 100;
      }
      let r = `فقط ${tafqeet(riyals)} ريال سعودي`;
      if (halala) r += ` و${tafqeet(halala)} هللة`;
      return B.utf8(`${r} لا غير`);
    },
  },
];
