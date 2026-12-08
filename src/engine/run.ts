import type { Edge, Node } from '@xyflow/react';
import { OPS, defaultArgs } from './registry';
import { type L, type Lang, OpError } from './types';
import * as B from './bytes';

export type NodeStatus = 'ok' | 'error' | 'idle' | 'blocked' | 'bypassed';

export interface NodeResult {
  status: NodeStatus;
  bytes?: Uint8Array;
  error?: L;
  ms?: number;
  cached?: boolean;
}

export type FlowData =
  | { kind: 'input'; text: string; file?: { name: string; size: number; b64: string } }
  | { kind: 'op'; opId: string; args: Record<string, unknown>; disabled?: boolean; gen?: number }
  | { kind: 'output'; view?: 'text' | 'hex'; label?: L };

const EMPTY = new Uint8Array(0);
const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/* Per-node memo: if the exact same input buffer(s) and config come in, reuse the output buffer.
   Because outputs keep identity, the cache cascades — editing a node only re-runs what's downstream.
   Note: Never mutate cached Uint8Arrays in-place (.fill(0)) because React state and downstream nodes
   hold references to those same buffers; instead drop references cleanly so GC reclaims them. */
interface Memo {
  opId: string;
  inputs: Uint8Array[];
  cfg: string;
  result: NodeResult;
}
const memo = new Map<string, Memo>();
const inputMemo = new Map<string, { b64?: string; text?: string; bytes: Uint8Array }>();

/** Monotonic token used to abort stale overlapping runGraph() executions cleanly. */
let activeRunToken = 0;

export function clearNodeMemo(id: string) {
  memo.delete(id);
  inputMemo.delete(id);
}

/** Drop cached outputs for every pqc_vault_key node (called when vault keys are deleted or wiped). */
export function clearVaultMemo() {
  for (const [id, m] of memo.entries()) {
    if (m.opId === 'pqc_vault_key') memo.delete(id);
  }
}

export function clearAllMemo() {
  activeRunToken++;
  memo.clear();
  inputMemo.clear();
}

const sameInputs = (a: Uint8Array[], b: Uint8Array[]) => a.length === b.length && a.every((x, i) => x === b[i]);

function toL(e: unknown): L {
  if (e instanceof OpError) return e.l;
  const m = e instanceof Error ? e.message : String(e);
  return { ar: m, en: m };
}

export async function runGraph(nodes: Node[], edges: Edge[], lang: Lang): Promise<Record<string, NodeResult> | null> {
  const token = ++activeRunToken;
  const stale = () => token !== activeRunToken;

  const res: Record<string, NodeResult> = {};
  const ids = new Set(nodes.map((n) => n.id));
  const incoming = new Map<string, string[]>();
  const indeg = new Map<string, number>();
  for (const n of nodes) {
    incoming.set(n.id, []);
    indeg.set(n.id, 0);
  }
  for (const e of edges) {
    if (!ids.has(e.source) || !ids.has(e.target)) continue;
    incoming.get(e.target)!.push(e.source);
    indeg.set(e.target, indeg.get(e.target)! + 1);
  }
  const outgoing = new Map<string, string[]>();
  for (const e of edges) outgoing.set(e.source, [...(outgoing.get(e.source) ?? []), e.target]);

  const byId = new Map(nodes.map((n) => [n.id, n]));
  const queue = nodes.filter((n) => indeg.get(n.id) === 0).map((n) => n.id);
  const order: string[] = [];
  while (queue.length) {
    const id = queue.shift()!;
    order.push(id);
    for (const t of outgoing.get(id) ?? []) {
      if (!indeg.has(t)) continue;
      indeg.set(t, indeg.get(t)! - 1);
      if (indeg.get(t) === 0) queue.push(t);
    }
  }

  for (const id of order) {
    if (stale()) return null;
    const node = byId.get(id)!;
    const data = node.data as FlowData;
    const t0 = performance.now();
    try {
      if (data.kind === 'input') {
        let m = inputMemo.get(id);
        const same = data.file ? m?.b64 === data.file.b64 : m && m.b64 === undefined && m.text === data.text;
        if (!same) {
          m = data.file ? { b64: data.file.b64, bytes: B.fromBase64(data.file.b64) } : { text: data.text, bytes: B.utf8(data.text) };
          if (!stale()) inputMemo.set(id, m);
        }
        res[id] = { status: 'ok', bytes: m!.bytes, ms: 0 };
        continue;
      }

      const srcs = incoming.get(id) ?? [];
      const upstream = srcs.map((s) => res[s]);
      const op = data.kind === 'op' && hasOwn(OPS, data.opId) ? OPS[data.opId] : undefined;
      if (data.kind === 'op' && !op) throw new OpError(`عملية غير معروفة: ${data.opId}`, `Unknown operation: ${data.opId}`);

      if (!srcs.length && !op?.noInput) {
        res[id] = { status: 'idle' };
        continue;
      }
      if (upstream.some((u) => !u || u.status === 'error' || u.status === 'blocked')) {
        res[id] = { status: 'blocked' };
        continue;
      }
      if (upstream.some((u) => u.status === 'idle')) {
        res[id] = { status: 'idle' };
        continue;
      }
      const inputs = upstream.map((u) => u.bytes!) as Uint8Array[];

      if (data.kind === 'output') {
        res[id] = { status: 'ok', bytes: inputs[0], ms: 0 };
        continue;
      }
      if (data.kind !== 'op' || !op) continue;
      if (data.disabled) {
        memo.delete(id);
        res[id] = { status: 'bypassed', bytes: inputs[0] ?? EMPTY, ms: 0 };
        continue;
      }

      const args = { ...defaultArgs(op), ...data.args, __lang: lang };
      const cfg = `${data.opId}|${data.gen ?? 0}|${JSON.stringify(args)}`;
      const ins = inputs.length ? inputs : [EMPTY];
      const m = memo.get(id);
      if (m && m.cfg === cfg && sameInputs(m.inputs, ins)) {
        res[id] = { ...m.result, cached: true };
        continue;
      }
      let out: Uint8Array;
      if (op.runMulti) out = await op.runMulti(op.multi ? ins : [ins[0]], args);
      else out = await op.run!(ins[0], args);
      if (stale()) return null;
      const r: NodeResult = { status: 'ok', bytes: out, ms: performance.now() - t0 };
      memo.set(id, { opId: data.opId, inputs: ins, cfg, result: r });
      res[id] = r;
    } catch (e) {
      if (stale()) return null;
      res[id] = { status: 'error', error: toL(e), ms: performance.now() - t0 };
      memo.delete(id);
    }
  }

  if (stale()) return null;
  for (const n of nodes)
    if (!res[n.id]) res[n.id] = { status: 'error', error: { ar: 'حلقة في التدفق — أزل أحد الروابط', en: 'Cycle in the flow — remove a link' } };
  for (const k of memo.keys()) if (!ids.has(k)) memo.delete(k);
  for (const k of inputMemo.keys()) if (!ids.has(k)) inputMemo.delete(k);
  return res;
}

/** Run a single op outside the graph (used by Magic and templates). */
export async function runOp(opId: string, input: Uint8Array, args: Record<string, unknown> = {}, lang: Lang = 'ar'): Promise<Uint8Array> {
  if (!hasOwn(OPS, opId)) throw new OpError(`عملية غير معروفة: ${opId}`, `Unknown operation: ${opId}`);
  const op = OPS[opId];
  const a = { ...defaultArgs(op), ...args, __lang: lang };
  return op.runMulti ? op.runMulti([input], a) : op.run!(input, a);
}
