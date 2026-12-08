import { type OpDef, fail, opt } from '../types';
import * as B from '../bytes';
import { T } from './encoding';
import { toWesternDigits } from './arabic-core';

const PRESETS: Record<string, string> = {
  url: String.raw`https?:\/\/[^\s"'<>]+`,
  email: String.raw`[\w.+-]+@[\w-]+(?:\.[\w-]+)+`,
  ipv4: String.raw`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`,
  domain: String.raw`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b`,
  hash: String.raw`\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})\b`,
  sa_phone: String.raw`(?:\+?966|0)5\d{8}\b`,
  sa_iban: String.raw`\bSA\d{2}[A-Z0-9]{20}\b`,
  arabic: String.raw`[ء-ي٠-٩ً-ٟ]+`,
};

const segmentWords = (s: string) => s.split(/(\s+)/);

export const textOps: OpDef[] = [
  {
    id: 'reverse',
    name: { ar: 'عكس', en: 'Reverse' },
    desc: { ar: 'عكس المحارف (مع الحفاظ على التشكيل والرموز التعبيرية) أو الكلمات أو الأسطر.', en: 'Reverse characters (keeping diacritics & emoji intact), words or lines.' },
    category: 'text',
    keywords: 'reverse flip عكس قلب',
    args: [{ key: 'by', label: { ar: 'حسب', en: 'By' }, type: 'select', default: 'chars', options: [opt('chars', 'المحارف', 'Characters'), opt('words', 'الكلمات', 'Words'), opt('lines', 'الأسطر', 'Lines')] }],
    run: T((s, a) => {
      if (a.by === 'lines') return s.split('\n').reverse().join('\n');
      if (a.by === 'words') return segmentWords(s).reverse().join('');
      return B.graphemes(s).reverse().join('');
    }),
  },
  {
    id: 'case',
    name: { ar: 'حالة الأحرف', en: 'Change case' },
    desc: { ar: 'تحويل الأحرف اللاتينية إلى كبيرة أو صغيرة أو عنوان.', en: 'Upper, lower or title case.' },
    category: 'text',
    keywords: 'upper lower title case كبيرة صغيرة',
    args: [{ key: 'to', label: { ar: 'إلى', en: 'To' }, type: 'select', default: 'upper', options: [opt('upper', 'كبيرة', 'UPPER'), opt('lower', 'صغيرة', 'lower'), opt('title', 'عنوان', 'Title')] }],
    run: T((s, a) => (a.to === 'lower' ? s.toLowerCase() : a.to === 'title' ? s.toLowerCase().replace(/\b\p{L}/gu, (c) => c.toUpperCase()) : s.toUpperCase())),
  },
  {
    id: 'whitespace',
    name: { ar: 'تنظيف المسافات', en: 'Clean whitespace' },
    desc: { ar: 'حذف المسافات أو دمجها أو تقليم الأسطر أو حذف الأسطر الفارغة والمحارف الخفية.', en: 'Remove/collapse spaces, trim lines, drop empty lines and invisible marks.' },
    category: 'text',
    keywords: 'whitespace trim spaces zero width مسافات فراغ',
    args: [
      {
        key: 'mode',
        label: { ar: 'النمط', en: 'Mode' },
        type: 'select',
        default: 'collapse',
        options: [
          opt('collapse', 'دمج المتكرر', 'Collapse'),
          opt('all', 'حذف الكل', 'Remove all'),
          opt('trim', 'تقليم الأسطر', 'Trim lines'),
          opt('empty', 'حذف الأسطر الفارغة', 'Drop empty lines'),
          opt('invisible', 'حذف المحارف الخفية', 'Strip invisible chars'),
        ],
      },
    ],
    run: T((s, a) => {
      switch (a.mode) {
        case 'all':
          return s.replace(/\s+/g, '');
        case 'trim':
          return s.split('\n').map((x) => x.trim()).join('\n');
        case 'empty':
          return s.split('\n').filter((x) => x.trim()).join('\n');
        case 'invisible':
          return s.replace(/[​-‏‪-‮⁠-⁤⁦-⁩﻿؜]/g, '');
        default:
          return s.replace(/[ \t]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim();
      }
    }),
  },
  {
    id: 'find_replace',
    name: { ar: 'بحث واستبدال', en: 'Find / Replace' },
    desc: { ar: 'استبدال نص عادي أو تعبير نمطي (يدعم $1 للمجموعات).', en: 'Replace plain text or a regular expression (supports $1 groups).' },
    category: 'text',
    keywords: 'find replace regex substitute بحث استبدال',
    args: [
      { key: 'find', label: { ar: 'ابحث عن', en: 'Find' }, type: 'text', default: '' },
      { key: 'replace', label: { ar: 'استبدل بـ', en: 'Replace' }, type: 'text', default: '' },
      { key: 'regex', label: { ar: 'تعبير نمطي', en: 'Regex' }, type: 'bool', default: false },
      { key: 'icase', label: { ar: 'تجاهل الحالة', en: 'Ignore case' }, type: 'bool', default: false },
    ],
    run: T((s, a) => {
      if (!a.find) return s;
      let re: RegExp;
      try {
        re = new RegExp(a.regex ? String(a.find) : String(a.find).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), `gu${a.icase ? 'i' : ''}`);
      } catch (e) {
        return fail(`تعبير نمطي غير صالح: ${(e as Error).message}`, `Invalid regex: ${(e as Error).message}`);
      }
      return s.replace(re, String(a.replace).replace(/\\n/g, '\n').replace(/\\t/g, '\t'));
    }),
  },
  {
    id: 'regex_extract',
    name: { ar: 'استخراج بالأنماط', en: 'Extract (regex)' },
    desc: { ar: 'استخراج الروابط والبريد وعناوين IP والبصمات وأرقام الجوال والآيبان السعودية…', en: 'Extract URLs, emails, IPs, hashes, Saudi mobile numbers & IBANs…' },
    category: 'text',
    keywords: 'extract regex ioc url email ip iban phone استخراج روابط بريد جوال آيبان',
    args: [
      {
        key: 'preset',
        label: { ar: 'النمط', en: 'Pattern' },
        type: 'select',
        default: 'url',
        options: [
          opt('url', 'روابط', 'URLs'),
          opt('email', 'بريد إلكتروني', 'Emails'),
          opt('ipv4', 'عناوين IPv4', 'IPv4'),
          opt('domain', 'نطاقات', 'Domains'),
          opt('hash', 'بصمات', 'Hashes'),
          opt('sa_phone', 'جوال سعودي', 'Saudi mobile'),
          opt('sa_iban', 'آيبان سعودي', 'Saudi IBAN'),
          opt('arabic', 'كلمات عربية', 'Arabic words'),
          opt('custom', 'مخصص', 'Custom'),
        ],
      },
      { key: 'pattern', label: { ar: 'نمط مخصص', en: 'Custom regex' }, type: 'text', default: '' },
      { key: 'unique', label: { ar: 'بلا تكرار', en: 'Unique' }, type: 'bool', default: true },
    ],
    run: T((s, a) => {
      const src = a.preset === 'custom' ? String(a.pattern) : PRESETS[a.preset];
      if (!src) return '';
      let re: RegExp;
      try {
        re = new RegExp(src, 'giu');
      } catch (e) {
        return fail(`تعبير نمطي غير صالح: ${(e as Error).message}`, `Invalid regex: ${(e as Error).message}`);
      }
      const input = a.preset === 'sa_phone' ? toWesternDigits(s) : s;
      let found = Array.from(input.matchAll(re), (m) => m[0]);
      if (a.unique) found = [...new Set(found)];
      return found.join('\n');
    }),
  },
  {
    id: 'sort_lines',
    name: { ar: 'ترتيب الأسطر', en: 'Sort lines' },
    desc: { ar: 'ترتيب أبجدي يراعي العربية، مع حذف المكرر اختيارياً.', en: 'Arabic-aware alphabetical sort, optional de-duplication.' },
    category: 'text',
    keywords: 'sort order unique dedupe ترتيب فرز تكرار',
    args: [
      { key: 'order', label: { ar: 'الترتيب', en: 'Order' }, type: 'select', default: 'asc', options: [opt('asc', 'تصاعدي', 'Ascending'), opt('desc', 'تنازلي', 'Descending')] },
      { key: 'unique', label: { ar: 'بلا تكرار', en: 'Unique' }, type: 'bool', default: false },
    ],
    run: T((s, a) => {
      let lines = s.split('\n');
      if (a.unique) lines = [...new Set(lines)];
      const col = new Intl.Collator(['ar', 'en'], { numeric: true });
      lines.sort(col.compare);
      if (a.order === 'desc') lines.reverse();
      return lines.join('\n');
    }),
  },
  {
    id: 'defang',
    name: { ar: 'تعطيل الروابط', en: 'Defang / Refang IOCs' },
    desc: { ar: 'جعل الروابط والعناوين غير قابلة للنقر (hxxp و[.]) لمشاركة مؤشرات الاختراق بأمان.', en: 'Make URLs/IPs unclickable (hxxp, [.]) for safely sharing IOCs.' },
    category: 'text',
    keywords: 'defang refang ioc threat intel hxxp تعطيل مؤشرات اختراق',
    args: [{ key: 'mode', label: { ar: 'العملية', en: 'Mode' }, type: 'select', default: 'defang', options: [opt('defang', 'تعطيل', 'Defang'), opt('refang', 'إعادة', 'Refang')] }],
    run: T((s, a) => {
      if (a.mode === 'refang') return s.replace(/\[\.\]|\(\.\)|\{\.\}/g, '.').replace(/hxxp/gi, (m) => (m[0] === 'H' ? 'HTTP' : 'http')).replace(/\[:\/\/\]/g, '://').replace(/\[:\]/g, ':').replace(/\[@\]/g, '@');
      const re = /\b(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?|\b\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+(?:\.[\w-]+)+/gi;
      return s.replace(re, (m) => m.replace(/^http/i, (h) => (h[0] === 'H' ? 'HXXP' : 'hxxp')).replace(/:\/\//, '[://]').replace(/\./g, '[.]').replace(/@/g, '[@]'));
    }),
  },
];

/* ---------- Data formats ---------- */

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, sortKeys((v as Record<string, unknown>)[k])]));
  return v;
}

const parseJson = (s: string) => {
  try {
    return JSON.parse(s);
  } catch (e) {
    return fail(`JSON غير صالح: ${(e as Error).message}`, `Invalid JSON: ${(e as Error).message}`);
  }
};

function fmtDate(d: Date) {
  const safe = (loc: string, o: Intl.DateTimeFormatOptions) => {
    try {
      return new Intl.DateTimeFormat(loc, o).format(d);
    } catch {
      return '—';
    }
  };
  const full: Intl.DateTimeFormatOptions = { dateStyle: 'full', timeStyle: 'long', timeZone: 'Asia/Riyadh' };
  return [
    `ISO 8601      ${d.toISOString()}`,
    `Unix (s)      ${Math.floor(d.getTime() / 1000)}`,
    `Unix (ms)     ${d.getTime()}`,
    `ميلادي        ${safe('ar-SA-u-ca-gregory-nu-arab', full)}`,
    `هجري (أم القرى) ${safe('ar-SA-u-ca-islamic-umalqura-nu-arab', { ...full, timeStyle: undefined })}`,
    `English       ${safe('en-GB', { dateStyle: 'full', timeStyle: 'long', timeZone: 'UTC' })}`,
  ].join('\n');
}

export const dataOps: OpDef[] = [
  {
    id: 'json_beautify',
    name: { ar: 'تنسيق JSON', en: 'JSON beautify' },
    desc: { ar: 'تنسيق JSON بمسافات بادئة مع خيار ترتيب المفاتيح — يحافظ على العربية كما هي.', en: 'Pretty-print JSON, optionally sorting keys — keeps Arabic unescaped.' },
    category: 'data',
    keywords: 'json pretty format beautify تنسيق',
    args: [
      { key: 'indent', label: { ar: 'المسافة', en: 'Indent' }, type: 'select', default: '2', options: [opt('2', '2', '2'), opt('4', '4', '4'), opt('tab', 'Tab', 'Tab')] },
      { key: 'sort', label: { ar: 'ترتيب المفاتيح', en: 'Sort keys' }, type: 'bool', default: false },
    ],
    run: T((s, a) => {
      const v = parseJson(s);
      return JSON.stringify(a.sort ? sortKeys(v) : v, null, a.indent === 'tab' ? '\t' : Number(a.indent));
    }),
  },
  {
    id: 'json_minify',
    name: { ar: 'ضغط JSON', en: 'JSON minify' },
    desc: { ar: 'إزالة المسافات من JSON.', en: 'Strip whitespace from JSON.' },
    category: 'data',
    keywords: 'json minify compact ضغط',
    args: [],
    run: T((s) => JSON.stringify(parseJson(s))),
  },
  {
    id: 'jwt_decode',
    name: { ar: 'فك JWT', en: 'JWT decode' },
    desc: { ar: 'عرض ترويسة وحمولة JWT مع أوقات الإصدار والانتهاء بالهجري والميلادي. لا يتحقق من التوقيع.', en: 'Show JWT header & payload with iat/exp in Hijri and Gregorian. Does not verify the signature.' },
    category: 'data',
    keywords: 'jwt token bearer auth رمز توكن',
    args: [],
    run: T((s) => {
      const parts = s.trim().replace(/^Bearer\s+/i, '').split('.');
      if (parts.length < 2) fail('ليس رمز JWT صالحاً', 'Not a valid JWT');
      const dec = (p: string) => parseJson(B.text(B.fromBase64(p)));
      const header = dec(parts[0]);
      const payload = dec(parts[1]);
      const now = Date.now() / 1000;
      const times: Record<string, string> = {};
      for (const k of ['iat', 'nbf', 'exp']) {
        if (typeof payload[k] === 'number') {
          const d = new Date(payload[k] * 1000);
          times[k] = `${d.toISOString()}${k === 'exp' ? (payload[k] < now ? '  ⛔ منتهي / expired' : '  ✅ صالح / valid') : ''}`;
        }
      }
      return JSON.stringify({ header, payload, times, signature: parts[2] ? `${parts[2].length} chars (unverified)` : 'none' }, null, 2);
    }),
  },
  {
    id: 'timestamp',
    name: { ar: 'الطابع الزمني ⇄ تاريخ', en: 'Timestamp ⇄ Date' },
    desc: { ar: 'تحويل Unix إلى تاريخ ميلادي وهجري (أم القرى) بتوقيت الرياض، أو العكس.', en: 'Unix time to Gregorian & Hijri (Umm al-Qura) in Riyadh time, or the reverse.' },
    category: 'data',
    keywords: 'timestamp unix epoch date hijri umm al qura تاريخ هجري طابع زمني',
    args: [],
    run: T((s) => {
      const v = toWesternDigits(s.trim());
      if (/^-?\d+(\.\d+)?$/.test(v)) {
        const n = Number(v);
        return fmtDate(new Date(Math.abs(n) < 1e11 ? n * 1000 : n));
      }
      const d = new Date(v);
      if (Number.isNaN(d.getTime())) fail('تعذّر فهم التاريخ', 'Could not parse the date');
      return fmtDate(d);
    }),
  },
  {
    id: 'url_parse',
    name: { ar: 'تحليل رابط', en: 'Parse URL' },
    desc: { ar: 'تفكيك الرابط إلى مكوناته ومعاملات الاستعلام (مع فك ترميزها).', en: 'Split a URL into parts and decoded query parameters.' },
    category: 'data',
    keywords: 'url parse query params رابط معاملات',
    args: [],
    run: T((s) => {
      let u: URL;
      try {
        u = new URL(s.trim());
      } catch {
        return fail('رابط غير صالح', 'Invalid URL');
      }
      const params: Record<string, string | string[]> = Object.create(null);
      u.searchParams.forEach((v, k) => {
        const prev = params[k];
        params[k] = prev === undefined ? v : Array.isArray(prev) ? [...prev, v] : [prev, v];
      });
      let path = u.pathname;
      try {
        path = decodeURIComponent(u.pathname);
      } catch {
        /* keep raw pathname if percent-encoding is malformed */
      }
      return JSON.stringify(
        { protocol: u.protocol, username: u.username || undefined, host: u.hostname, port: u.port || undefined, path, params, hash: u.hash || undefined },
        null,
        2,
      );
    }),
  },
];
