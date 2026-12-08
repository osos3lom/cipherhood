import { type OpDef, OpError, fail, opt } from '../types';
import * as B from '../bytes';

type Fmt = 'gzip' | 'deflate' | 'deflate-raw';
const MAX_DECOMPRESS_BYTES = 25 * 1024 * 1024;
const ALLOWED_FMTS = new Set<Fmt>(['gzip', 'deflate', 'deflate-raw']);

async function stream(i: Uint8Array, fmt: Fmt, mode: 'c' | 'd'): Promise<Uint8Array> {
  if (!ALLOWED_FMTS.has(fmt)) fail(`صيغة ضغط غير مدعومة: ${fmt}`, `Unsupported compression format: ${fmt}`);
  const s = new Blob([B.ab(i)]).stream().pipeThrough(mode === 'c' ? new CompressionStream(fmt as CompressionFormat) : new DecompressionStream(fmt as CompressionFormat));
  try {
    return await B.readStreamBounded(s as unknown as ReadableStream<Uint8Array>, MAX_DECOMPRESS_BYTES);
  } catch (e) {
    if (e instanceof OpError) throw e;
    return fail('فشل فك الضغط — الصيغة غير مطابقة أو البيانات تالفة', 'Decompression failed — wrong format or corrupted data');
  }
}

const fmtArg = {
  key: 'fmt',
  label: { ar: 'الصيغة', en: 'Format' },
  type: 'select' as const,
  default: 'gzip',
  options: [opt('gzip', 'Gzip', 'Gzip'), opt('deflate', 'Zlib', 'Zlib'), opt('deflate-raw', 'Deflate خام', 'Raw deflate')],
};

export const compressionOps: OpDef[] = [
  {
    id: 'compress',
    name: { ar: 'ضغط', en: 'Compress' },
    desc: { ar: 'ضغط Gzip أو Zlib أو Deflate خام (عبر CompressionStream في المتصفح).', en: 'Gzip, Zlib or raw Deflate (browser CompressionStream).' },
    category: 'compression',
    keywords: 'gzip zlib deflate compress zip ضغط',
    args: [fmtArg],
    run: (i, a) => stream(i, a.fmt, 'c'),
  },
  {
    id: 'decompress',
    name: { ar: 'فك الضغط', en: 'Decompress' },
    desc: { ar: 'فك Gzip أو Zlib أو Deflate خام.', en: 'Inflate Gzip, Zlib or raw Deflate.' },
    category: 'compression',
    keywords: 'gunzip inflate decompress unzip فك ضغط',
    args: [fmtArg],
    run: (i, a) => stream(i, a.fmt, 'd'),
  },
];

export const analysisOps: OpDef[] = [
  {
    id: 'entropy',
    name: { ar: 'الإنتروبيا', en: 'Entropy' },
    desc: { ar: 'إنتروبيا شانون بالبت لكل بايت — تكشف البيانات المشفرة أو المضغوطة.', en: 'Shannon entropy in bits/byte — spots encrypted or compressed data.' },
    category: 'analysis',
    keywords: 'entropy shannon randomness عشوائية إنتروبيا',
    args: [],
    run: (i) => {
      const e = B.entropy(i);
      const verdict = e > 7.5 ? 'مشفّر أو مضغوط على الأرجح · likely encrypted/compressed' : e > 5.5 ? 'ترميز أو ثنائي · encoded or binary' : 'نص عادي · plain text';
      return B.utf8(`${e.toFixed(4)} bits/byte\n${'█'.repeat(Math.round(e * 4)).padEnd(32, '░')}\n${verdict}`);
    },
  },
  {
    id: 'frequency',
    name: { ar: 'تحليل التكرار', en: 'Frequency analysis' },
    desc: { ar: 'تكرار المحارف — الأسلوب الذي وصفه الكندي لكسر الشيفرات في القرن التاسع.', en: 'Character frequency — the method al-Kindi described for codebreaking in the 9th century.' },
    category: 'analysis',
    keywords: 'frequency histogram kindi letter count تكرار الكندي',
    args: [
      { key: 'top', label: { ar: 'أعلى', en: 'Top' }, type: 'number', default: 15 },
      { key: 'letters', label: { ar: 'الحروف فقط', en: 'Letters only' }, type: 'bool', default: true },
    ],
    run: (i, a) => {
      const counts = new Map<string, number>();
      let total = 0;
      for (const g of B.graphemes(B.text(i))) {
        const base = g.normalize('NFC')[0];
        if (a.letters && !/\p{L}/u.test(base)) continue;
        counts.set(base, (counts.get(base) ?? 0) + 1);
        total++;
      }
      const rows = [...counts.entries()].sort((x, y) => y[1] - x[1]).slice(0, Math.max(1, Number(a.top) || 15));
      const max = rows[0]?.[1] ?? 1;
      return B.utf8(rows.map(([c, n]) => `${c}  ${'▇'.repeat(Math.max(1, Math.round((n / max) * 24)))} ${((n / total) * 100).toFixed(1)}%  (${n})`).join('\n'));
    },
  },
  {
    id: 'hexdump',
    name: { ar: 'تفريغ ست عشري', en: 'Hexdump' },
    desc: { ar: 'عرض الإزاحة والبايتات وASCII جنباً إلى جنب.', en: 'Offset, bytes and ASCII side by side.' },
    category: 'analysis',
    keywords: 'hexdump xxd dump تفريغ',
    args: [],
    run: (i) => B.utf8(B.hexdump(i, 1 << 16)),
  },
  {
    id: 'strings',
    name: { ar: 'استخراج النصوص', en: 'Extract strings' },
    desc: { ar: 'سلاسل ASCII والعربية القابلة للقراءة داخل بيانات ثنائية.', en: 'Readable ASCII and Arabic strings inside binary data.' },
    category: 'analysis',
    keywords: 'strings binary printable نصوص ثنائي',
    args: [{ key: 'min', label: { ar: 'أقل طول', en: 'Min length' }, type: 'number', default: 4 }],
    run: (i, a) => {
      const min = Math.max(2, Number(a.min) || 4);
      const s = new TextDecoder('utf-8', { fatal: false }).decode(i);
      const re = new RegExp(`[\\x20-\\x7E\\u0600-\\u06FF]{${min},}`, 'g');
      return B.utf8((s.match(re) ?? []).join('\n'));
    },
  },
  {
    id: 'file_type',
    name: { ar: 'كشف نوع الملف', en: 'Detect file type' },
    desc: { ar: 'التعرف على نوع الملف من «البايتات السحرية» في بدايته.', en: 'Identify the file type from its magic bytes.' },
    category: 'analysis',
    keywords: 'file type magic bytes mime signature نوع ملف',
    args: [],
    run: (i) => {
      const t = B.detectType(i);
      return B.utf8(t ? `${t.label}\nMIME: ${t.mime}\n.${t.ext}\nmagic: ${B.toHex(i.subarray(0, 8), ' ')}` : `غير معروف · unknown\nmagic: ${B.toHex(i.subarray(0, 8), ' ')}`);
    },
  },
  {
    id: 'stats',
    name: { ar: 'إحصاءات النص', en: 'Text statistics' },
    desc: { ar: 'البايتات والمحارف والكلمات والأسطر ونسبة العربية.', en: 'Bytes, characters, words, lines and Arabic share.' },
    category: 'analysis',
    keywords: 'count stats length words lines عدد إحصاء طول',
    args: [],
    run: (i) => {
      const s = B.text(i);
      const rows = [
        ['بايت · bytes', i.length],
        ['محارف · graphemes', B.graphemes(s).length],
        ['نقاط ترميز · code points', Array.from(s).length],
        ['كلمات · words', s.trim() ? s.trim().split(/\s+/).length : 0],
        ['أسطر · lines', s ? s.split('\n').length : 0],
        ['عربي · Arabic', `${Math.round(B.arabicRatio(s) * 100)}%`],
        ['إنتروبيا · entropy', B.entropy(i).toFixed(3)],
      ];
      return B.utf8(rows.map(([k, v]) => `${String(k).padEnd(26)} ${v}`).join('\n'));
    },
  },
];

export const flowOps: OpDef[] = [
  {
    id: 'merge',
    name: { ar: 'دمج الفروع', en: 'Merge branches' },
    desc: { ar: 'يدمج كل الفروع الموصولة بفاصل — ميزة لا توجد في الوصفات الخطية.', en: 'Joins every connected branch with a separator — impossible in a linear recipe.' },
    category: 'flow',
    keywords: 'merge join concat combine دمج ضم',
    multi: true,
    args: [{ key: 'sep', label: { ar: 'الفاصل', en: 'Separator' }, type: 'text', default: '\\n' }],
    runMulti: (inputs, a) => {
      const sep = B.utf8(String(a.sep).replace(/\\n/g, '\n').replace(/\\t/g, '\t'));
      const parts: Uint8Array[] = [];
      inputs.forEach((x, k) => {
        if (k) parts.push(sep);
        parts.push(x);
      });
      return B.concat(...parts);
    },
  },
  {
    id: 'compare',
    name: { ar: 'مقارنة', en: 'Compare' },
    desc: { ar: 'يتحقق من تطابق فرعين بايتاً ببايت ويحدد أول اختلاف.', en: 'Checks two branches are byte-identical and locates the first difference.' },
    category: 'flow',
    keywords: 'compare diff equal match verify مقارنة تطابق',
    multi: true,
    args: [],
    runMulti: (inputs) => {
      if (inputs.length < 2) fail('صِل فرعين على الأقل', 'Connect at least two branches');
      const [a, ...rest] = inputs;
      for (const [k, b] of rest.entries()) {
        if (!B.equal(a, b)) {
          let d = 0;
          while (d < a.length && d < b.length && a[d] === b[d]) d++;
          return B.utf8(`❌ غير متطابق · differ (#1 ↔ #${k + 2})\nأول اختلاف عند البايت · first difference at byte ${d}\n${a.length} ↔ ${b.length} bytes`);
        }
      }
      return B.utf8(`✅ متطابق · identical (${inputs.length} × ${a.length} bytes)`);
    },
  },
];
