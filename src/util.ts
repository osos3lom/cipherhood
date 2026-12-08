import type { Edge } from '@xyflow/react';
import type { CHNode } from './store';
import * as B from './engine/bytes';
import { OPS } from './engine/registry';
import type { FlowData } from './engine/run';

const MAX_SHARE_DECOMPRESSED = 2 * 1024 * 1024;
export const MAX_INPUT_FILE_BYTES = 10 * 1024 * 1024;
export const MAX_IMPORT_JSON_BYTES = 2 * 1024 * 1024;
const MAX_NODES = 200;
const MAX_EDGES = 600;
const ALLOWED_NODE_TYPES = new Set(['chInput', 'chOp', 'chOutput']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** Detects pasted private keys or PQC secret bundles so they are never autosaved or leaked in share links. */
export function looksLikeSecretText(s: string): boolean {
  if (!s) return false;
  return /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(s) || /"(?:secretKey|sharedSecret)"\s*:\s*"[^"]+"/.test(s);
}

export interface FlowFile {
  app: 'cipherhood';
  version: 1;
  lang: 'ar' | 'en';
  nodes: Pick<CHNode, 'id' | 'type' | 'position' | 'data'>[];
  edges: Pick<Edge, 'id' | 'source' | 'target'>[];
}

function sanitizeDataForExport(data: FlowData, redactSecrets: boolean, redactSensitiveInputs: boolean): FlowData {
  if (data.kind === 'input' && redactSensitiveInputs) {
    if (looksLikeSecretText(data.text)) {
      return { kind: 'input', text: '' };
    }
    return data;
  }
  if (!redactSecrets || data.kind !== 'op') return data;
  if (!hasOwn(OPS, data.opId)) return data;
  const op = OPS[data.opId];
  const secretKeys = new Set(op.args.filter((a) => a.secret).map((a) => a.key));
  if (!secretKeys.size) return data;
  const args: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data.args ?? {})) {
    args[k] = secretKeys.has(k) ? '' : v;
  }
  return { ...data, args };
}

export function serialize(
  nodes: CHNode[],
  edges: Edge[],
  lang: 'ar' | 'en',
  opts?: { redactSecrets?: boolean; redactSensitiveInputs?: boolean },
): FlowFile {
  const redact = !!opts?.redactSecrets;
  const redactInputs = opts?.redactSensitiveInputs ?? redact;
  return {
    app: 'cipherhood',
    version: 1,
    lang,
    nodes: nodes.map(({ id, type, position, data }) => ({
      id,
      type,
      position: { x: Math.round(position.x), y: Math.round(position.y) },
      data: sanitizeDataForExport(data, redact, redactInputs),
    })),
    edges: edges.map(({ id, source, target }) => ({ id, source, target })),
  };
}

function sanitizeArgs(raw: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') out[k] = v;
  }
  return out;
}

export function deserialize(f: unknown): { nodes: CHNode[]; edges: Edge[]; lang: 'ar' | 'en' } | null {
  if (!f || typeof f !== 'object' || Array.isArray(f)) return null;
  const x = f as Partial<FlowFile>;
  if (x.app !== 'cipherhood' || !Array.isArray(x.nodes) || !Array.isArray(x.edges)) return null;
  if (x.nodes.length > MAX_NODES || x.edges.length > MAX_EDGES) return null;

  const nodes: CHNode[] = [];
  const validIds = new Set<string>();

  for (const raw of x.nodes) {
    if (!raw || typeof raw !== 'object') continue;
    const id = typeof raw.id === 'string' && raw.id.length > 0 && raw.id.length <= 64 ? raw.id : null;
    const pos = raw.position;
    if (!id || validIds.has(id) || !pos || typeof pos.x !== 'number' || typeof pos.y !== 'number' || !Number.isFinite(pos.x) || !Number.isFinite(pos.y)) continue;
    const rawData = raw.data as Record<string, unknown> | undefined;
    if (!rawData || typeof rawData !== 'object') continue;

    let data: FlowData | null = null;
    let type: string | null = null;

    if (rawData.kind === 'input') {
      type = 'chInput';
      const text = typeof rawData.text === 'string' ? rawData.text : '';
      let file: { name: string; size: number; b64: string } | undefined;
      if (rawData.file && typeof rawData.file === 'object') {
        const rf = rawData.file as Record<string, unknown>;
        if (typeof rf.name === 'string' && typeof rf.size === 'number' && Number.isFinite(rf.size) && typeof rf.b64 === 'string') {
          file = { name: rf.name.slice(0, 256), size: Math.max(0, rf.size), b64: rf.b64 };
        }
      }
      data = file ? { kind: 'input', text, file } : { kind: 'input', text };
    } else if (rawData.kind === 'op') {
      const opId = typeof rawData.opId === 'string' ? rawData.opId : '';
      if (!hasOwn(OPS, opId)) continue;
      type = 'chOp';
      data = {
        kind: 'op',
        opId,
        args: sanitizeArgs(rawData.args),
        ...(typeof rawData.disabled === 'boolean' ? { disabled: rawData.disabled } : {}),
      };
    } else if (rawData.kind === 'output') {
      type = 'chOutput';
      const view = rawData.view === 'hex' ? 'hex' : rawData.view === 'text' ? 'text' : undefined;
      let label: { ar: string; en: string } | undefined;
      if (rawData.label && typeof rawData.label === 'object') {
        const rl = rawData.label as Record<string, unknown>;
        if (typeof rl.ar === 'string' && typeof rl.en === 'string') label = { ar: rl.ar.slice(0, 128), en: rl.en.slice(0, 128) };
      }
      data = { kind: 'output', ...(view ? { view } : {}), ...(label ? { label } : {}) };
    }

    if (!data || !type || !ALLOWED_NODE_TYPES.has(type)) continue;
    validIds.add(id);
    nodes.push({ id, type, position: { x: pos.x, y: pos.y }, data });
  }

  const edges: Edge[] = [];
  const seenEdges = new Set<string>();
  for (const raw of x.edges) {
    if (!raw || typeof raw !== 'object') continue;
    const id = typeof raw.id === 'string' && raw.id.length > 0 && raw.id.length <= 64 ? raw.id : null;
    const source = typeof raw.source === 'string' ? raw.source : '';
    const target = typeof raw.target === 'string' ? raw.target : '';
    if (!id || !validIds.has(source) || !validIds.has(target) || source === target) continue;
    const pair = `${source}->${target}`;
    if (seenEdges.has(pair)) continue;
    seenEdges.add(pair);
    edges.push({ id, source, target, animated: true });
  }

  return {
    lang: x.lang === 'en' ? 'en' : 'ar',
    nodes,
    edges,
  };
}

export async function encodeShare(f: FlowFile): Promise<string> {
  const s = new Blob([JSON.stringify(f)]).stream().pipeThrough(new CompressionStream('deflate-raw'));
  return B.toBase64(new Uint8Array(await new Response(s).arrayBuffer()), true);
}

export async function decodeShare(s: string): Promise<unknown> {
  if (s.length > 512_000) throw new Error('Share payload too large');
  const bytes = B.fromBase64(s);
  const st = new Blob([B.ab(bytes)]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const raw = await B.readStreamBounded(st as unknown as ReadableStream<Uint8Array>, MAX_SHARE_DECOMPRESSED);
  return JSON.parse(B.text(raw));
}

export function downloadBytes(bytes: Uint8Array | string, name: string, mime = 'application/octet-stream') {
  const blob = new Blob([typeof bytes === 'string' ? bytes : B.ab(bytes)], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function readFileB64(file: File): Promise<string> {
  if (file.size > MAX_INPUT_FILE_BYTES) {
    return Promise.reject(new Error(`File exceeds ${MAX_INPUT_FILE_BYTES / 1048576} MB limit`));
  }
  return file.arrayBuffer().then((b) => B.toBase64(new Uint8Array(b)));
}

export async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fallback below */
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
