import { create } from 'zustand';
import { type Connection, type Edge, type EdgeChange, type Node, type NodeChange, type XYPosition, applyEdgeChanges, applyNodeChanges } from '@xyflow/react';
import type { L, Lang } from './engine/types';
import { OPS, defaultArgs } from './engine/registry';
import { type FlowData, type NodeResult, clearAllMemo, clearNodeMemo } from './engine/run';

export type CHNode = Node<FlowData>;
export type GlassMode = 'liquid' | 'frost' | 'solid';
export type ThemeMode = 'light' | 'dark';
export const NODE_TYPE = { input: 'chInput', op: 'chOp', output: 'chOutput' } as const;
export const COL = 360;

let seq = 0;
export const uid = (p = 'n') => `${p}${Date.now().toString(36)}${(seq++).toString(36)}`;
export const mkEdge = (source: string, target: string): Edge => ({ id: uid('e'), source, target, animated: true });
export const typeOf = (d: FlowData) => NODE_TYPE[d.kind];

let centerFn: () => XYPosition = () => ({ x: 0, y: 0 });
export const setCenterFn = (fn: () => XYPosition) => {
  centerFn = fn;
};

interface Toast {
  id: number;
  msg: L;
}

export interface ConfirmPrompt {
  msg: L;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
}

interface State {
  lang: Lang;
  glass: GlassMode;
  theme: ThemeMode;
  nodes: CHNode[];
  edges: Edge[];
  results: Record<string, NodeResult>;
  selectedId: string | null;
  cmdOpen: boolean;
  pendingPos: XYPosition | null;
  inspectorOpen: boolean;
  paletteOpen: boolean;
  toasts: Toast[];
  confirmPrompt: ConfirmPrompt | null;
  fitTick: number;
  vaultRev: number;
  layoutOnMeasure: boolean;

  onNodesChange: (c: NodeChange<CHNode>[]) => void;
  onEdgesChange: (c: EdgeChange[]) => void;
  onConnect: (c: Connection) => void;
  addOp: (opId: string, pos?: XYPosition) => string;
  addNode: (data: FlowData, pos?: XYPosition) => string;
  addVaultKeyNode: (keyId: string, view?: 'keypair' | 'public') => string;
  regenerateNode: (id: string) => void;
  insertChain: (steps: { opId: string; args: Record<string, unknown> }[], fromId: string) => void;
  updateData: (id: string, patch: Partial<FlowData>) => void;
  removeNode: (id: string) => void;
  bridgeBeforeDelete: (ids: string[]) => void;
  setLang: (l: Lang) => void;
  setGlass: (g: GlassMode) => void;
  setTheme: (t: ThemeMode) => void;
  setResults: (r: Record<string, NodeResult>) => void;
  loadFlow: (f: { nodes: CHNode[]; edges: Edge[] }, opts?: { layout?: boolean }) => void;
  clear: () => void;
  autoLayout: () => void;
  toast: (msg: L) => void;
  askConfirm: (p: ConfirmPrompt) => void;
  closeConfirm: () => void;
  bumpVault: (purgeResults?: boolean) => void;
  set: (p: Partial<State>) => void;
}

const dirOf = (lang: Lang) => (lang === 'ar' ? -1 : 1);
const widthOf = (n: CHNode) => n.measured?.width ?? (n.type === 'chInput' ? 320 : n.type === 'chOutput' ? 340 : 280);

export const useStore = create<State>((set, get) => ({
  lang: 'ar',
  glass: 'liquid',
  theme: 'light',
  nodes: [],
  edges: [],
  results: {},
  selectedId: null,
  cmdOpen: false,
  pendingPos: null,
  inspectorOpen: true,
  paletteOpen: true,
  toasts: [],
  confirmPrompt: null,
  fitTick: 0,
  vaultRev: 0,
  layoutOnMeasure: false,

  set: (p) => set(p),

  onNodesChange: (changes) => {
    const nodes = applyNodeChanges(changes, get().nodes);
    const patch: Partial<State> = { nodes };
    if (changes.some((c) => c.type === 'select' || c.type === 'remove')) patch.selectedId = nodes.find((n) => n.selected)?.id ?? null;
    set(patch);
  },

  onEdgesChange: (changes) => set({ edges: applyEdgeChanges(changes, get().edges) }),

  onConnect: (c) => {
    if (!c.source || !c.target || c.source === c.target) return;
    const target = get().nodes.find((n) => n.id === c.target);
    const td = target?.data;
    const multi = td?.kind === 'op' && !!OPS[td.opId]?.multi;
    let edges = get().edges;
    if (edges.some((e) => e.source === c.source && e.target === c.target)) return;
    if (!multi) edges = edges.filter((e) => e.target !== c.target);
    set({ edges: [...edges, mkEdge(c.source, c.target)] });
  },

  addNode: (data, pos) => {
    const s = get();
    const id = uid();
    const position = pos ?? s.pendingPos ?? centerFn();
    const nodes = s.nodes.map((n) => (n.selected ? { ...n, selected: false } : n));
    nodes.push({ id, type: typeOf(data), position, data, selected: true });
    set({ nodes, selectedId: id, pendingPos: null });
    return id;
  },

  /** Adds an op; if a node is selected it's wired in — appended, inserted before an Output, or branched. */
  addOp: (opId, pos) => {
    const s = get();
    const def = OPS[opId];
    if (!def) return '';
    const id = uid();
    const dir = dirOf(s.lang);
    const sel = s.nodes.find((n) => n.id === s.selectedId);
    let nodes = s.nodes.map((n) => (n.selected ? { ...n, selected: false } : n));
    let edges = [...s.edges];
    let position = pos ?? s.pendingPos ?? undefined;
    const NEW_W = 280;

    if (sel) {
      if (sel.type === 'chOutput') {
        const inc = edges.find((e) => e.target === sel.id);
        position ??= { ...sel.position };
        nodes = nodes.map((n) => (n.id === sel.id ? { ...n, position: { x: n.position.x + dir * COL, y: n.position.y } } : n));
        if (inc) {
          edges = edges.filter((e) => e.id !== inc.id);
          edges.push(mkEdge(inc.source, id));
        }
        edges.push(mkEdge(id, sel.id));
      } else {
        const outs = edges.filter((e) => e.source === sel.id);
        const onlyToOutput = outs.length === 1 && s.nodes.find((n) => n.id === outs[0].target)?.type === 'chOutput';
        if (onlyToOutput && !def.noInput) {
          const out = s.nodes.find((n) => n.id === outs[0].target)!;
          position ??= { ...out.position };
          nodes = nodes.map((n) => (n.id === out.id ? { ...n, position: { x: n.position.x + dir * COL, y: n.position.y } } : n));
          edges = edges.filter((e) => e.id !== outs[0].id);
          edges.push(mkEdge(sel.id, id), mkEdge(id, out.id));
        } else {
          position ??= {
            x: dir > 0 ? sel.position.x + widthOf(sel) + 80 : sel.position.x - NEW_W - 80,
            y: sel.position.y + outs.length * 200,
          };
          if (!def.noInput || def.multi) edges.push(mkEdge(sel.id, id));
        }
      }
    }
    position ??= centerFn();
    nodes.push({ id, type: 'chOp', position, data: { kind: 'op', opId, args: defaultArgs(def) }, selected: true });
    set({ nodes, edges, selectedId: id, pendingPos: null });
    return id;
  },

  insertChain: (steps, fromId) => {
    const s = get();
    const from = s.nodes.find((n) => n.id === fromId);
    if (!from || !steps.length) return;
    const dir = dirOf(s.lang);
    const nodes = s.nodes.map((n) => (n.selected ? { ...n, selected: false } : n));
    const edges = [...s.edges];
    let prev = from;
    let x = from.position.x + (dir > 0 ? widthOf(from) + 80 : -360);
    const y = from.position.y + 230;
    for (const st of steps) {
      const def = OPS[st.opId];
      const n: CHNode = { id: uid(), type: 'chOp', position: { x, y }, data: { kind: 'op', opId: st.opId, args: { ...defaultArgs(def), ...st.args } } };
      nodes.push(n);
      edges.push(mkEdge(prev.id, n.id));
      prev = n;
      x += dir * COL;
    }
    const out: CHNode = { id: uid(), type: 'chOutput', position: { x, y }, data: { kind: 'output' }, selected: true };
    nodes.push(out);
    edges.push(mkEdge(prev.id, out.id));
    set({ nodes, edges, selectedId: out.id, fitTick: s.fitTick + 1 });
  },

  updateData: (id, patch) =>
    set({ nodes: get().nodes.map((n) => (n.id === id ? { ...n, data: { ...n.data, ...patch } as FlowData } : n)) }),

  /** Keep the chain intact when a middle node is deleted (like removing a recipe step). */
  bridgeBeforeDelete: (ids) => {
    const { edges } = get();
    const add: Edge[] = [];
    for (const id of ids) {
      const ins = edges.filter((e) => e.target === id && !ids.includes(e.source));
      const outs = edges.filter((e) => e.source === id && !ids.includes(e.target));
      if (ins.length === 1) for (const o of outs) add.push(mkEdge(ins[0].source, o.target));
    }
    if (add.length) set({ edges: [...edges, ...add] });
  },

  addVaultKeyNode: (keyId, view = 'keypair') => {
    const id = get().addOp('pqc_vault_key');
    if (id) get().updateData(id, { args: { keyId, view } });
    return id;
  },

  regenerateNode: (id) => {
    clearNodeMemo(id);
    set({
      nodes: get().nodes.map((n) =>
        n.id === id && n.data.kind === 'op' ? { ...n, data: { ...n.data, gen: (n.data.gen ?? 0) + 1 } } : n,
      ),
    });
  },

  removeNode: (id) => {
    clearNodeMemo(id);
    get().bridgeBeforeDelete([id]);
    const { nodes, edges, selectedId } = get();
    set({ nodes: nodes.filter((n) => n.id !== id), edges: edges.filter((e) => e.source !== id && e.target !== id), selectedId: selectedId === id ? null : selectedId });
  },

  setLang: (lang) => {
    const s = get();
    if (lang === s.lang) return;
    // Mirror the canvas so flows always read in the language's direction (RTL ⇄ LTR).
    const nodes = s.nodes.map((n) => ({ ...n, position: { x: -n.position.x - widthOf(n), y: n.position.y } }));
    set({ lang, nodes, fitTick: s.fitTick + 1 });
  },

  setGlass: (glass) => set({ glass }),
  setTheme: (theme) => set({ theme }),
  setResults: (results) => set({ results }),
  loadFlow: ({ nodes, edges }, opts) => set({ nodes, edges, selectedId: null, results: {}, fitTick: get().fitTick + 1, layoutOnMeasure: !!opts?.layout }),
  clear: () => {
    clearAllMemo();
    try {
      localStorage.removeItem('cipherhood.flow.v1');
    } catch {
      /* ignore */
    }
    set({ nodes: [], edges: [], selectedId: null, results: {} });
  },

  autoLayout: () => {
    const { nodes, edges, lang } = get();
    const dir = dirOf(lang);
    const depth = new Map<string, number>(nodes.map((n) => [n.id, 0]));
    for (let pass = 0; pass < nodes.length; pass++) {
      let changed = false;
      for (const e of edges) {
        const d = (depth.get(e.source) ?? 0) + 1;
        if (depth.has(e.target) && d > depth.get(e.target)! && d < nodes.length + 1) {
          depth.set(e.target, d);
          changed = true;
        }
      }
      if (!changed) break;
    }
    const cols = new Map<number, CHNode[]>();
    for (const n of nodes) cols.set(depth.get(n.id)!, [...(cols.get(depth.get(n.id)!) ?? []), n]);
    const pos = new Map<string, XYPosition>();
    for (const [d, col] of cols) {
      col.sort((a, b) => a.position.y - b.position.y);
      const heights = col.map((n) => n.measured?.height ?? 180);
      const total = heights.reduce((a, b) => a + b, 0) + (col.length - 1) * 48;
      let y = -total / 2;
      col.forEach((n, k) => {
        pos.set(n.id, { x: dir > 0 ? d * COL : -d * COL - widthOf(n), y });
        y += heights[k] + 48;
      });
    }
    set({ nodes: nodes.map((n) => ({ ...n, position: pos.get(n.id) ?? n.position })), fitTick: get().fitTick + 1 });
  },

  toast: (msg) => {
    const id = Date.now() + Math.random();
    set({ toasts: [...get().toasts, { id, msg }] });
    setTimeout(() => set({ toasts: get().toasts.filter((t) => t.id !== id) }), 3200);
  },

  askConfirm: (confirmPrompt) => set({ confirmPrompt }),
  closeConfirm: () => set({ confirmPrompt: null }),
  bumpVault: (purgeResults = false) =>
    set((s) => ({
      vaultRev: s.vaultRev + 1,
      ...(purgeResults ? { results: {} } : {}),
    })),
}));

/** Fit-view padding that keeps nodes clear of the floating glass panels. */
export function fitPadding() {
  const s = useStore.getState();
  const start = s.paletteOpen ? 318 : 72;
  const end = s.inspectorOpen ? 352 : 72;
  const [left, right] = s.lang === 'ar' ? [end, start] : [start, end];
  return { top: '100px', bottom: '96px', left: `${left}px`, right: `${right}px` } as const;
}

export const useT = () => {
  const lang = useStore((s) => s.lang);
  return (x: L) => x[lang];
};
