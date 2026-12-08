import { Component, useEffect, useMemo, useRef, useState, type DragEvent, type MouseEvent, type ReactNode } from 'react';
import { Background, BackgroundVariant, ReactFlow, ReactFlowProvider, useNodesInitialized, useReactFlow, type Edge, type Node } from '@xyflow/react';
import { useShallow } from 'zustand/react/shallow';
import { Aurora, GlassFilters } from './components/Glass';
import { CommandPalette } from './components/CommandPalette';
import { ConfirmDialog, DRAG_MIME, Dock, Inspector, Palette, SecureContextBanner, TopBar, Toasts, loadFromHash } from './components/Panels';
import { nodeTypes } from './flow/nodes';
import { runGraph } from './engine/run';
import { type CHNode, fitPadding, setCenterFn, useStore, useT } from './store';
import { S } from './i18n/strings';
import { DEFAULT_TEMPLATE, TEMPLATES, buildTemplate } from './templates';
import { deserialize, readFileB64, serialize } from './util';
import { initBrowserVault, subscribeVault } from './vault';

initBrowserVault();
subscribeVault((ev) => {
  // Purge live canvas results immediately on delete/wipe/cross-tab sync; never flash canvas on save/rename.
  useStore.getState().bumpVault(ev === 'delete' || ev === 'wipe' || ev === 'sync');
});

const STORAGE_KEY = 'cipherhood.flow.v1';
const PREFS_KEY = 'cipherhood.prefs.v1';

function fileFingerprint(b64: string) {
  const n = b64.length;
  if (n <= 256) return b64;
  const q = n >> 2;
  return `${n}:${b64.slice(0, 64)}:${b64.slice(q, q + 32)}:${b64.slice(n >> 1, (n >> 1) + 32)}:${b64.slice(-64)}`;
}

/** Structural signature: changes on data/links, not on dragging. */
function signature(nodes: CHNode[], edges: Edge[], lang: string) {
  return JSON.stringify([
    lang,
    nodes.map((n) => [n.id, n.data.kind === 'input' && n.data.file ? { f: n.data.file.name, s: n.data.file.size, h: fileFingerprint(n.data.file.b64) } : n.data]),
    edges.map((e) => [e.source, e.target]),
  ]);
}

function useEngine() {
  const { nodes, edges, lang, vaultRev } = useStore(
    useShallow((s) => ({ nodes: s.nodes, edges: s.edges, lang: s.lang, vaultRev: s.vaultRev })),
  );
  const sig = useMemo(() => `${vaultRev}|${signature(nodes, edges, lang)}`, [nodes, edges, lang, vaultRev]);
  const runId = useRef(0);
  useEffect(() => {
    const id = ++runId.current;
    const h = setTimeout(async () => {
      const s = useStore.getState();
      const r = await runGraph(s.nodes as Node[], s.edges, s.lang);
      if (r && id === runId.current) useStore.getState().setResults(r);
    }, 90);
    return () => clearTimeout(h);
  }, [sig]);
}

function usePersistence() {
  const [ready, setReady] = useState(false);
  useEffect(() => {
    (async () => {
      try {
        const prefs = JSON.parse(localStorage.getItem(PREFS_KEY) ?? 'null');
        if (prefs?.glass) useStore.setState({ glass: prefs.glass });
        if (prefs?.theme === 'light' || prefs?.theme === 'dark') useStore.setState({ theme: prefs.theme });
      } catch {
        /* storage unavailable */
      }
      if (await loadFromHash()) return setReady(true);
      try {
        const saved = deserialize(JSON.parse(localStorage.getItem(STORAGE_KEY) ?? 'null'));
        if (saved && saved.nodes.length) {
          useStore.setState({ lang: saved.lang });
          useStore.getState().loadFlow(saved);
          return setReady(true);
        }
      } catch {
        /* ignore */
      }
      const tpl = TEMPLATES.find((x) => x.id === DEFAULT_TEMPLATE)!;
      useStore.getState().loadFlow(buildTemplate(tpl, useStore.getState().lang), { layout: true });
      setReady(true);
    })();
  }, []);

  useEffect(() => {
    if (!ready) return;
    let h: ReturnType<typeof setTimeout>;
    const unsub = useStore.subscribe((s, prev) => {
      if (s.nodes === prev.nodes && s.edges === prev.edges && s.lang === prev.lang && s.glass === prev.glass && s.theme === prev.theme) return;
      clearTimeout(h);
      h = setTimeout(() => {
        try {
          // Redact secret args (passphrases / raw symmetric keys) when autosaving flow layout.
          // Generated PQC keys are persisted separately and encrypted via src/vault.ts.
          const json = JSON.stringify(serialize(s.nodes, s.edges, s.lang, { redactSecrets: true }));
          if (json.length < 4_000_000) localStorage.setItem(STORAGE_KEY, json);
          localStorage.setItem(PREFS_KEY, JSON.stringify({ glass: s.glass, theme: s.theme }));
        } catch {
          /* quota or private mode */
        }
      }, 400);
    });
    return () => {
      unsub();
      clearTimeout(h);
    };
  }, [ready]);
}

function Canvas() {
  const t = useT();
  const rf = useReactFlow();
  const { nodes, edges, onNodesChange, onEdgesChange, onConnect, lang, glass, theme, fitTick } = useStore(
    useShallow((s) => ({ nodes: s.nodes, edges: s.edges, onNodesChange: s.onNodesChange, onEdgesChange: s.onEdgesChange, onConnect: s.onConnect, lang: s.lang, glass: s.glass, theme: s.theme, fitTick: s.fitTick })),
  );
  const [dropping, setDropping] = useState(false);

  useEngine();
  usePersistence();

  useEffect(() => {
    setCenterFn(() => rf.screenToFlowPosition({ x: window.innerWidth / 2 - 140, y: window.innerHeight / 2 - 90 }));
  }, [rf]);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
    document.title = lang === 'ar' ? 'سايفرهود · Cipherhood' : 'Cipherhood · سايفرهود';
  }, [lang]);
  useEffect(() => {
    document.body.dataset.glass = glass;
  }, [glass]);
  useEffect(() => {
    document.body.dataset.theme = theme;
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'dark' ? '#070B16' : '#F8FAFC');
  }, [theme]);
  // Templates are laid out once every node has a result rendered and a measured size.
  const measured = useNodesInitialized();
  const readyToLayout = useStore((s) => s.layoutOnMeasure && s.nodes.length > 0 && s.nodes.every((n) => n.measured?.height && s.results[n.id]));
  useEffect(() => {
    if (!measured || !readyToLayout) return;
    // First pass as soon as sizes exist, a settling pass once outputs have grown to full height.
    const h1 = setTimeout(() => useStore.getState().autoLayout(), 160);
    const h2 = setTimeout(() => {
      useStore.setState({ layoutOnMeasure: false });
      useStore.getState().autoLayout();
    }, 750);
    return () => {
      clearTimeout(h1);
      clearTimeout(h2);
    };
  }, [measured, readyToLayout]);

  useEffect(() => {
    if (!fitTick) return;
    const h = setTimeout(() => rf.fitView({ duration: 450, padding: fitPadding() }), 80);
    return () => clearTimeout(h);
  }, [fitTick, rf]);

  const onDragOver = (e: DragEvent) => {
    if (e.dataTransfer.types.includes(DRAG_MIME) || e.dataTransfer.types.includes('Files')) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
      setDropping(true);
    }
  };
  const onDrop = async (e: DragEvent) => {
    setDropping(false);
    const opId = e.dataTransfer.getData(DRAG_MIME);
    const pos = rf.screenToFlowPosition({ x: e.clientX - 140, y: e.clientY - 24 });
    if (opId) {
      e.preventDefault();
      useStore.getState().addOp(opId, pos);
      return;
    }
    const f = e.dataTransfer.files?.[0];
    if (f) {
      e.preventDefault();
      try {
        useStore.getState().addNode({ kind: 'input', text: '', file: { name: f.name, size: f.size, b64: await readFileB64(f) } }, pos);
      } catch {
        useStore.getState().toast(S.fileTooLarge);
      }
    }
  };
  const onDoubleClick = (e: MouseEvent) => {
    if (!(e.target as HTMLElement).classList.contains('react-flow__pane')) return;
    useStore.setState({ pendingPos: rf.screenToFlowPosition({ x: e.clientX - 140, y: e.clientY - 24 }), cmdOpen: true });
  };

  return (
    <div className={`canvas ${dropping ? 'dropping' : ''}`} onDragOver={onDragOver} onDragLeave={() => setDropping(false)} onDrop={onDrop} onDoubleClick={onDoubleClick} data-drop={t(S.dropHere)}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onConnect={onConnect}
        onBeforeDelete={async ({ nodes: del }) => {
          useStore.getState().bridgeBeforeDelete(del.map((n) => n.id));
          return true;
        }}
        isValidConnection={(c) => c.source !== c.target}
        deleteKeyCode={['Delete', 'Backspace']}
        zoomOnDoubleClick={false}
        minZoom={0.15}
        maxZoom={2}
        fitView
        fitViewOptions={{ padding: fitPadding() }}
        defaultEdgeOptions={{ animated: true }}
        proOptions={{ hideAttribution: false }}
        attributionPosition="bottom-left"
      >
        <Background variant={BackgroundVariant.Dots} gap={24} size={1.3} color={theme === 'dark' ? 'rgba(255,255,255,0.13)' : 'rgba(23,32,51,0.14)'} />
      </ReactFlow>
    </div>
  );
}

class ErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean }> {
  state = { hasError: false };
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (!this.state.hasError) return this.props.children;
    return (
      <div style={{ padding: 32, fontFamily: 'system-ui, sans-serif', maxWidth: 480, margin: '80px auto', textAlign: 'center' }}>
        <h2>حدث خطأ غير متوقع · Unexpected UI error</h2>
        <p>يمكنك إعادة تعيين التدفق بأمان دون فقدان مفاتيحك المحفوظة في الخزنة المحلية.</p>
        <button
          style={{ padding: '10px 18px', borderRadius: 10, cursor: 'pointer' }}
          onClick={() => {
            try {
              localStorage.removeItem(STORAGE_KEY);
            } catch {
              /* ignore */
            }
            location.reload();
          }}
        >
          إعادة التحميل · Reload
        </button>
      </div>
    );
  }
}

export default function App() {
  return (
    <ErrorBoundary>
      <ReactFlowProvider>
        <Aurora />
        <GlassFilters />
        <Canvas />
        <TopBar />
        <Palette />
        <Inspector />
        <Dock />
        <CommandPalette />
        <SecureContextBanner />
        <ConfirmDialog />
        <Toasts />
      </ReactFlowProvider>
    </ErrorBoundary>
  );
}
