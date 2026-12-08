import * as B from './bytes';
import { runOp } from './run';
import { parseBundle } from './ops/pqc';

export interface Step {
  opId: string;
  args: Record<string, unknown>;
}
export interface MagicResult {
  chain: Step[];
  output: Uint8Array;
  score: number;
}

interface Candidate {
  step: Step;
  test: (s: string, b: Uint8Array) => boolean;
}

const ascii = (s: string) => /^[\x09\x0a\x0d\x20-\x7e]*$/.test(s);

const CANDIDATES: Candidate[] = [
  { step: { opId: 'from_base64', args: {} }, test: (s) => { const c = s.replace(/\s/g, ''); return c.length >= 8 && c.length % 4 !== 1 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(c) && !/^\d+$/.test(c); } },
  { step: { opId: 'from_hex', args: {} }, test: (s) => /^(?:(?:0x|\\x)?[0-9a-fA-F]{2}[\s:,]*)+$/.test(s.trim()) && s.replace(/0x|\\x|[^0-9a-fA-F]/gi, '').length % 2 === 0 },
  { step: { opId: 'from_base32', args: {} }, test: (s) => { const c = s.replace(/\s/g, ''); return c.length >= 8 && /^[A-Z2-7]+=*$/.test(c); } },
  { step: { opId: 'from_base58', args: {} }, test: (s) => /^[1-9A-HJ-NP-Za-km-z]{8,}$/.test(s.trim()) },
  { step: { opId: 'from_binary', args: {} }, test: (s) => /^(?:[01]{8}\s*)+$/.test(s.trim()) },
  { step: { opId: 'from_decimal', args: {} }, test: (s) => /^\d{1,3}(?:[\s,]+\d{1,3}){2,}$/.test(s.trim()) },
  { step: { opId: 'url_decode', args: {} }, test: (s) => /%[0-9a-fA-F]{2}/.test(s) },
  { step: { opId: 'html_decode', args: {} }, test: (s) => /&(?:#\d+|#x[0-9a-f]+|[a-z]+);/i.test(s) },
  { step: { opId: 'unicode_unescape', args: {} }, test: (s) => /\\u[0-9a-fA-F]{4}|\\u\{|\\x[0-9a-fA-F]{2}/.test(s) },
  { step: { opId: 'decompress', args: { fmt: 'gzip' } }, test: (_, b) => b[0] === 0x1f && b[1] === 0x8b },
  { step: { opId: 'decompress', args: { fmt: 'deflate' } }, test: (_, b) => b.length > 2 && b[0] === 0x78 && ((b[0] << 8) | b[1]) % 31 === 0 },
  { step: { opId: 'morse_decode', args: { lang: 'en' } }, test: (s) => /^[.\-\s/|]+$/.test(s.trim()) && /[.-]/.test(s) },
  { step: { opId: 'morse_decode', args: { lang: 'ar' } }, test: (s) => /^[.\-\s/|]+$/.test(s.trim()) && /[.-]/.test(s) },
  { step: { opId: 'jwt_decode', args: {} }, test: (s) => /^(?:Bearer\s+)?eyJ[\w-]+\.eyJ[\w-]+\.?[\w-]*$/.test(s.trim()) },
  { step: { opId: 'rot13', args: { n: 13 } }, test: (s) => /[a-z]{3}/i.test(s) && ascii(s) },
  { step: { opId: 'ar_keyboard', args: { dir: 'en2ar' } }, test: (s) => s.length >= 3 && /^[a-z;',.\[\]`\s/]+$/.test(s) },
  { step: { opId: 'reverse', args: { by: 'chars' } }, test: (s) => s.length >= 6 && /[a-z]{3}/i.test(s) },
];

const EN_WORDS = /\b(?:the|and|flag|is|of|to|you|that|this|with|for|hello|secret|password|key|admin|user|data|from|are|be)\b/gi;
const AR_WORDS = /(?:^|\s)(?:ال\S+|في|من|على|إلى|عن|مع|هذا|هذه|كان|التي|الذي|مرحبا|السلام|كيف|حالك)(?=\s|$)/g;

export function score(b: Uint8Array): number {
  if (!b.length) return 0;
  if (parseBundle(b)) return 40;
  const r = B.readability(b);
  if (r < 0.9) return r * 30;
  const s = B.text(b);
  const lr = B.letterRatio(s);
  const words = s.trim().split(/\s+/).length || 1;
  const en = (s.match(EN_WORDS) || []).length / words;
  const arw = (s.match(AR_WORDS) || []).length / words;
  const flag = /\b(?:flag|ctf|htb)\{[^}]+\}/i.test(s) ? 25 : 0;
  const json = /^\s*[[{][\s\S]*[\]}]\s*$/.test(s) ? 10 : 0;
  return r * 40 + lr * 25 + Math.min(en, 1) * 25 + Math.min(arw, 1) * 30 + flag + json;
}

/** Breadth-first search over decoders, depth ≤ 4, keeping the best beam at each level. */
export async function magic(input: Uint8Array, maxDepth = 4, beam = 6): Promise<MagicResult[]> {
  const base = score(input);
  let frontier: MagicResult[] = [{ chain: [], output: input, score: base }];
  const all: MagicResult[] = [];
  const seen = new Set<string>([B.toHex(input.subarray(0, 64)) + input.length]);
  for (let depth = 0; depth < maxDepth; depth++) {
    const next: MagicResult[] = [];
    for (const node of frontier) {
      if (node.output.length > 2_000_000) continue;
      const s = B.isUtf8(node.output) ? B.text(node.output) : '';
      for (const c of CANDIDATES) {
        const prev = node.chain[node.chain.length - 1];
        if (prev && prev.opId === c.step.opId && ['rot13', 'reverse', 'ar_keyboard'].includes(c.step.opId)) continue;
        if (!c.test(s, node.output)) continue;
        try {
          const out = await runOp(c.step.opId, node.output, c.step.args);
          if (!out.length || B.equal(out, node.output)) continue;
          const key = B.toHex(out.subarray(0, 64)) + out.length;
          if (seen.has(key)) continue;
          seen.add(key);
          const sc = score(out) - (node.chain.length + 1) * 1.5;
          next.push({ chain: [...node.chain, c.step], output: out, score: sc });
        } catch {
          /* candidate did not apply */
        }
      }
    }
    next.sort((a, b) => b.score - a.score);
    all.push(...next);
    frontier = next.slice(0, beam);
    if (!frontier.length) break;
  }
  return all
    .filter((r) => r.score > base + 3 && r.score > 45)
    .sort((a, b) => b.score - a.score)
    .slice(0, 5);
}
