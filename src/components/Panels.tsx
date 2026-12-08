import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { createPortal } from 'react-dom';
import { useReactFlow } from '@xyflow/react';
import {
  Check,
  ChevronDown,
  Command,
  Copy,
  Download,
  Droplets,
  KeyRound,
  LayoutGrid,
  LayoutTemplate,
  Link2,
  Maximize2,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Pencil,
  Plus,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  SquarePlus,
  Sun,
  Trash2,
  Upload,
  Wand2,
  ZoomIn,
  ZoomOut,
  FileOutput,
} from 'lucide-react';
import { Glass } from './Glass';
import { CATEGORIES, OPS, SEMANTIC_COLORS, type SemanticRole, colorOfOp, defaultArgs, roleOfOp, searchOps } from '../engine/registry';
import type { OpDef } from '../engine/types';
import * as B from '../engine/bytes';
import { type MagicResult, magic } from '../engine/magic';
import { runOp } from '../engine/run';
import { fitPadding, useStore, useT, type GlassMode } from '../store';
import { PQC_DEADLINES, S, UPGRADES } from '../i18n/strings';
import { GROUPS, TEMPLATES, buildTemplate } from '../templates';
import { MAX_IMPORT_JSON_BYTES, copyTextSafe, decodeShare, deserialize, downloadBytes, encodeShare, serialize } from '../util';
import { BUNDLE_TAG, KEMS, SIGS, parseBundle } from '../engine/ops/pqc';
import { type VaultMeta, deleteVaultKey, isVaultSessionOnly, listVaultKeys, renameVaultKey, saveVaultKey, subscribeVault, wipeVault } from '../vault';

const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

export const DRAG_MIME = 'application/x-cipherhood-op';

/* ---------------- Top bar ---------------- */

export function TopBar() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const glass = useStore((s) => s.glass);
  const theme = useStore((s) => s.theme);
  const { setLang, setGlass, setTheme, set, toast, clear, askConfirm } = useStore.getState();
  const fileRef = useRef<HTMLInputElement>(null);

  const share = async () => {
    const { nodes, edges, lang: curLang } = useStore.getState();
    const code = await encodeShare(serialize(nodes, edges, curLang, { redactSecrets: true, redactSensitiveInputs: true }));
    const url = `${location.origin}${location.pathname}#flow=${code}`;
    const ok = await copyTextSafe(url);
    toast(ok ? S.shareDone : S.copyFail);
  };
  const exportFlow = () => {
    const { nodes, edges, lang: curLang } = useStore.getState();
    downloadBytes(JSON.stringify(serialize(nodes, edges, curLang, { redactSecrets: true, redactSensitiveInputs: true }), null, 2), 'cipherhood-flow.json', 'application/json');
  };
  const importFlow = async (f: File) => {
    try {
      if (f.size > MAX_IMPORT_JSON_BYTES) throw new Error('Too large');
      const parsed = deserialize(JSON.parse(await f.text()));
      if (!parsed) throw new Error('Invalid');
      useStore.getState().loadFlow(parsed);
      if (parsed.lang !== useStore.getState().lang) useStore.setState({ lang: parsed.lang });
    } catch {
      toast(S.importFail);
    }
  };
  const glassNext: Record<GlassMode, GlassMode> = { liquid: 'frost', frost: 'solid', solid: 'liquid' };
  const glassLabel = { liquid: S.glassLiquid, frost: S.glassFrost, solid: S.glassSolid }[glass];

  return (
    <Glass className="topbar" strong>
      <div className="brand">
        <img src={`${import.meta.env.BASE_URL}logo.png`} alt="Cipherhood" width={36} height={36} />
        <div>
          <b>{lang === 'ar' ? 'سايفرهود' : 'Cipherhood'}</b>
          <span>{t(S.tagline)}</span>
        </div>
      </div>
      <div className="spacer" />
      <VaultMenu />
      <TemplatesMenu />
      <button className="tb" onClick={() => set({ cmdOpen: true })} title={t(S.cmdHint)}>
        <Command size={16} />
        <kbd>Ctrl K</kbd>
      </button>
      <button className="tb icon" onClick={share} title={t(S.share)}>
        <Link2 size={16} />
      </button>
      <button className="tb icon" onClick={exportFlow} title={t(S.exportFlow)}>
        <Download size={16} />
      </button>
      <button className="tb icon" onClick={() => fileRef.current?.click()} title={t(S.importFlow)}>
        <Upload size={16} />
      </button>
      <input
        ref={fileRef}
        type="file"
        accept=".json,application/json"
        hidden
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = '';
          if (f) void importFlow(f);
        }}
      />
      <button className="tb icon" onClick={() => askConfirm({ msg: S.clearConfirm, danger: true, onConfirm: clear })} title={t(S.clear)}>
        <Trash2 size={16} />
      </button>
      <button className="tb icon" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')} title={t(theme === 'light' ? S.themeDark : S.themeLight)}>
        {theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}
      </button>
      <button className="tb" onClick={() => setGlass(glassNext[glass])} title={t(S.glass)}>
        <Droplets size={16} />
        <span>{t(glassLabel)}</span>
      </button>
      <button className="tb lang" onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')}>
        {t(S.switchLang)}
      </button>
    </Glass>
  );
}

const ALL_VAULT_ALGS = [
  ...Object.keys(KEMS).map((alg) => ({ alg, opId: 'pqc_kem_keygen' as const, kind: 'KEM' })),
  ...Object.keys(SIGS).map((alg) => ({ alg, opId: 'pqc_sig_keygen' as const, kind: 'SIG' })),
];

function VaultMenu() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const [open, setOpen] = useState(false);
  const [keys, setKeys] = useState<VaultMeta[]>(() => listVaultKeys());
  const [genAlg, setGenAlg] = useState('ML-KEM-768');
  const [genLabel, setGenLabel] = useState('');
  const [busy, setBusy] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editLabel, setEditLabel] = useState('');
  const ref = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [anchor, setAnchor] = useState<DOMRect | null>(null);

  useEffect(() => subscribeVault(() => setKeys(listVaultKeys())), []);

  useEffect(() => {
    const close = (e: MouseEvent) => {
      const tgt = e.target as Node;
      if (ref.current?.contains(tgt) || menuRef.current?.contains(tgt)) return;
      setOpen(false);
      setEditingId(null);
    };
    const esc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        setEditingId(null);
      }
    };
    document.addEventListener('pointerdown', close);
    document.addEventListener('keydown', esc);
    return () => {
      document.removeEventListener('pointerdown', close);
      document.removeEventListener('keydown', esc);
    };
  }, []);

  const quickGenerate = async () => {
    if (busy) return;
    const spec = ALL_VAULT_ALGS.find((x) => x.alg === genAlg) ?? ALL_VAULT_ALGS[0];
    setBusy(true);
    try {
      const raw = await runOp(spec.opId, new Uint8Array(), { alg: spec.alg, seed: 'random' }, lang);
      const bundle = parseBundle(raw);
      if (!bundle) throw new Error('Invalid bundle');
      await saveVaultKey(bundle, genLabel);
      setGenLabel('');
      useStore.getState().toast(S.vaultSaved);
    } catch {
      useStore.getState().toast(S.vaultSaveFail);
    } finally {
      setBusy(false);
    }
  };

  const useKey = (keyId: string, view: 'keypair' | 'public') => {
    useStore.getState().addVaultKeyNode(keyId, view);
    setOpen(false);
  };

  const pubBundleJson = (k: VaultMeta) =>
    JSON.stringify(
      { $ch: BUNDLE_TAG, kind: k.kind === 'kem-keypair' ? 'kem-public' : 'sig-public', alg: k.alg, std: k.std, publicKey: k.publicKey },
      null,
      2,
    );

  const copyPub = async (k: VaultMeta) => {
    const ok = await copyTextSafe(pubBundleJson(k));
    useStore.getState().toast(ok ? S.copied : S.copyFail);
  };

  const downloadPub = (k: VaultMeta) => {
    const slug = k.alg.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    downloadBytes(pubBundleJson(k), `${slug}-${k.id}-public.json`, 'application/json');
  };

  const confirmDelete = (k: VaultMeta) => {
    setOpen(false);
    useStore.getState().askConfirm({
      msg: S.vaultDeleteConfirm,
      danger: true,
      onConfirm: () => deleteVaultKey(k.id),
    });
  };

  const commitRename = (keyId: string) => {
    if (editLabel.trim()) renameVaultKey(keyId, editLabel);
    setEditingId(null);
  };

  const wipe = () => {
    setOpen(false);
    useStore.getState().askConfirm({
      msg: S.vaultWipeConfirm,
      danger: true,
      onConfirm: async () => {
        await wipeVault();
        useStore.getState().toast(S.vaultWiped);
      },
    });
  };

  const effectiveW = typeof window !== 'undefined' ? Math.min(456, window.innerWidth - 24) : 456;
  const menuLeft =
    anchor && typeof window !== 'undefined'
      ? Math.max(12, Math.min(lang === 'ar' ? anchor.left : anchor.right - effectiveW, window.innerWidth - effectiveW - 12))
      : 12;

  return (
    <div className="menu-wrap" ref={ref}>
      <button
        className={`tb ${open ? 'on' : ''}`}
        onClick={(e) => {
          setAnchor(e.currentTarget.getBoundingClientRect());
          setOpen(!open);
        }}
        aria-label={t(S.vault)}
        title={t(S.vaultSub)}
      >
        <KeyRound size={16} />
        <span>{t(S.vault)}</span>
        {keys.length > 0 && <span className="count">{keys.length}</span>}
        <ChevronDown size={14} />
      </button>
      {open &&
        anchor &&
        createPortal(
          <Glass ref={menuRef} className="menu vault-menu" strong style={{ left: menuLeft, width: effectiveW }}>
            <div className="menu-group">
              <div className="menu-title">
                <Shield size={13} />
                {t(S.vault)}
                <span className="offline-pill">{t(S.offlineBadge)}</span>
              </div>
              <div className="vault-sub">{t(S.vaultSub)}</div>
              {isVaultSessionOnly() && <div className="vault-warn">{t(S.vaultSessionWarn)}</div>}

              <div className="vault-gen">
                <div className="vault-gen-row">
                  <select value={genAlg} onChange={(e) => setGenAlg(e.target.value)} aria-label="Algorithm">
                    {ALL_VAULT_ALGS.map((x) => (
                      <option key={x.alg} value={x.alg}>
                        {x.alg} ({x.kind})
                      </option>
                    ))}
                  </select>
                  <button className="va-btn primary" onClick={quickGenerate} disabled={busy}>
                    <Plus size={13} /> {t(S.vaultGenerate)}
                  </button>
                </div>
                <input
                  value={genLabel}
                  onChange={(e) => setGenLabel(e.target.value)}
                  placeholder={t(S.vaultLabelPh)}
                  dir="auto"
                  maxLength={64}
                  onKeyDown={(e) => e.key === 'Enter' && void quickGenerate()}
                />
              </div>

              {keys.length === 0 ? (
                <div className="empty">{t(S.vaultEmpty)}</div>
              ) : (
                <div className="vault-list">
                  {keys.map((k) => (
                    <div key={k.id} className="vault-item">
                      <div className="vault-head">
                        {editingId === k.id ? (
                          <div className="vault-edit">
                            <input
                              autoFocus
                              value={editLabel}
                              onChange={(e) => setEditLabel(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') commitRename(k.id);
                                if (e.key === 'Escape') setEditingId(null);
                              }}
                              onBlur={() => commitRename(k.id)}
                              maxLength={64}
                              dir="auto"
                            />
                            <button className="va-btn icon" onMouseDown={(e) => e.preventDefault()} onClick={() => commitRename(k.id)}>
                              <Check size={12} />
                            </button>
                          </div>
                        ) : (
                          <>
                            <b className="vault-label" dir="auto">
                              {k.label}
                            </b>
                            <button
                              className="ib"
                              title={t(S.vaultRename)}
                              onClick={() => {
                                setEditingId(k.id);
                                setEditLabel(k.label);
                              }}
                            >
                              <Pencil size={11} />
                            </button>
                          </>
                        )}
                        <span className="chip">{k.alg}</span>
                        <span className="chip dim">{k.kind === 'kem-keypair' ? 'KEM' : 'SIG'}</span>
                      </div>
                      <div className="vault-fp" dir="ltr">
                        {k.id} · sha256:{k.fingerprint} · {new Date(k.createdAt).toLocaleDateString(lang === 'ar' ? 'ar-SA' : 'en')}
                      </div>
                      <div className="vault-actions">
                        <button className="va-btn" onClick={() => useKey(k.id, 'keypair')}>
                          <KeyRound size={12} /> {t(S.vaultUseKeypair)}
                        </button>
                        <button className="va-btn" onClick={() => useKey(k.id, 'public')}>
                          <Shield size={12} /> {t(S.vaultUsePublic)}
                        </button>
                        <button className="va-btn icon" title={t(S.vaultCopyPub)} onClick={() => copyPub(k)}>
                          <Copy size={12} />
                        </button>
                        <button className="va-btn icon" title={t(S.vaultDownloadPub)} onClick={() => downloadPub(k)}>
                          <Download size={12} />
                        </button>
                        <button className="va-btn icon danger" title={t(S.vaultDelete)} onClick={() => confirmDelete(k)}>
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {keys.length > 0 && (
                <div className="vault-foot">
                  <button className="va-btn danger" onClick={wipe}>
                    <Trash2 size={12} /> {t(S.vaultWipe)}
                  </button>
                </div>
              )}
            </div>
          </Glass>,
          document.body,
        )}
    </div>
  );
}

function TemplatesMenu() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [anchor, setAnchor] = useState<DOMRect | null>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => {
      const tgt = e.target as Node;
      if (ref.current?.contains(tgt) || menuRef.current?.contains(tgt)) return;
      setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('pointerdown', close);
    document.addEventListener('keydown', esc);
    return () => {
      document.removeEventListener('pointerdown', close);
      document.removeEventListener('keydown', esc);
    };
  }, []);
  const load = (id: string) => {
    const tpl = TEMPLATES.find((x) => x.id === id)!;
    const { nodes, loadFlow, toast, askConfirm } = useStore.getState();
    const run = () => {
      loadFlow(buildTemplate(tpl, useStore.getState().lang), { layout: true });
      toast(S.templateLoaded);
    };
    setOpen(false);
    if (nodes.length > 2) askConfirm({ msg: S.replaceConfirm, onConfirm: run });
    else run();
  };
  return (
    <div className="menu-wrap" ref={ref}>
      <button
        className={`tb ${open ? 'on' : ''}`}
        onClick={(e) => {
          setAnchor(e.currentTarget.getBoundingClientRect());
          setOpen(!open);
        }}
      >
        <LayoutTemplate size={16} />
        <span>{t(S.templates)}</span>
        <ChevronDown size={14} />
      </button>
      {open &&
        anchor &&
        createPortal(
        <Glass
          ref={menuRef}
          className="menu"
          strong
          style={{ left: Math.max(12, Math.min(lang === 'ar' ? anchor.left : anchor.right - 420, window.innerWidth - 432)) }}
        >
          {(Object.keys(GROUPS) as (keyof typeof GROUPS)[]).map((g) => (
            <div key={g} className={`menu-group g-${g}`}>
              <div className="menu-title">
                {g === 'pqc' && <ShieldAlert size={13} />}
                {t(GROUPS[g])}
              </div>
              {TEMPLATES.filter((x) => x.group === g).map((x) => (
                <button key={x.id} className="menu-item" onClick={() => load(x.id)}>
                  <b>{t(x.name)}</b>
                  <span>{t(x.desc)}</span>
                </button>
              ))}
            </div>
          ))}
        </Glass>,
          document.body,
        )}
    </div>
  );
}

/* ---------------- Palette ---------------- */

export function Palette() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const open = useStore((s) => s.paletteOpen);
  const [q, setQ] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | SemanticRole>('all');
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const list = useMemo(() => {
    const matched = searchOps(q);
    return roleFilter === 'all' ? matched : matched.filter((o) => roleOfOp(o.id, defaultArgs(o)) === roleFilter);
  }, [q, roleFilter]);
  const groups = useMemo(() => CATEGORIES.map((c) => ({ c, ops: list.filter((o) => o.category === c.id) })).filter((g) => g.ops.length), [list]);
  const other = lang === 'ar' ? 'en' : 'ar';

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === '/' && !(e.target as HTMLElement).closest('input,textarea,select')) {
        e.preventDefault();
        document.getElementById('palette-search')?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  if (!open)
    return (
      <Glass className="palette-tab">
        <button className="tb icon" onClick={() => useStore.setState({ paletteOpen: true })} title={t(S.operations)}>
          <PanelLeftOpen size={18} className="flip-rtl" />
        </button>
      </Glass>
    );

  const item = (op: OpDef) => (
    <div
      key={op.id}
      className="pal-op"
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData(DRAG_MIME, op.id);
        e.dataTransfer.effectAllowed = 'copy';
      }}
      onClick={() => useStore.getState().addOp(op.id)}
      title={`${op.desc[lang]}\n— ${t(S.dragHint)}`}
      style={{ '--cat': colorOfOp(op.id, defaultArgs(op)) } as CSSProperties}
    >
      <span className="ch-dot" />
      <span className="pal-text">
        <span className="pal-name">{op.name[lang]}</span>
        {op.name[other] !== op.name[lang] && <span className="pal-sub">{op.name[other]}</span>}
      </span>
    </div>
  );

  return (
    <Glass className="palette" strong>
      <div className="pal-head">
        <b>{t(S.operations)}</b>
        <span className="count">{list.length}</span>
        <button className="ib" onClick={() => useStore.setState({ paletteOpen: false })}>
          <PanelLeftClose size={16} className="flip-rtl" />
        </button>
      </div>
      <label className="search">
        <Search size={15} />
        <input id="palette-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t(S.searchOps)} dir="auto" />
        <kbd>/</kbd>
      </label>
      <div className="mode-tabs" role="tablist" aria-label={t(S.operations)}>
        <button className={`mode-tab ${roleFilter === 'all' ? 'on' : ''}`} onClick={() => setRoleFilter('all')}>
          {t(S.roleAll)}
        </button>
        <button className={`mode-tab ${roleFilter === 'encrypt' ? 'on' : ''}`} data-role="encrypt" onClick={() => setRoleFilter('encrypt')}>
          <span className="mode-dot" />
          {t(S.roleEncrypt)}
        </button>
        <button className={`mode-tab ${roleFilter === 'cipher' ? 'on' : ''}`} data-role="cipher" onClick={() => setRoleFilter('cipher')}>
          <span className="mode-dot" />
          {t(S.roleCipher)}
        </button>
        <button className={`mode-tab ${roleFilter === 'decrypt' ? 'on' : ''}`} data-role="decrypt" onClick={() => setRoleFilter('decrypt')}>
          <span className="mode-dot" />
          {t(S.roleDecrypt)}
        </button>
      </div>
      <div className="pal-list nowheel">
        {groups.length === 0 && <div className="empty">{t(S.noResults)}</div>}
        {groups.map(({ c, ops }) => {
          const isClosed = !q && closed[c.id];
          return (
            <section key={c.id} className={`pal-cat cat-${c.id}`} style={{ '--cat': c.color } as CSSProperties}>
              <button className="pal-cat-head" onClick={() => setClosed({ ...closed, [c.id]: !closed[c.id] })}>
                <span className="ch-dot" />
                <span>{c.name[lang]}</span>
                {c.id === 'pqc' && <span className="new">FIPS 203·204·205</span>}
                <span className="count">{ops.length}</span>
                <ChevronDown size={14} className={isClosed ? 'rot' : ''} />
              </button>
              {!isClosed && <div className="pal-ops">{ops.map(item)}</div>}
            </section>
          );
        })}
      </div>
    </Glass>
  );
}

/* ---------------- Inspector ---------------- */

function daysUntil(iso: string) {
  return Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000);
}

function Welcome() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const d = daysUntil('2026-12-31T23:59:59+03:00');
  return (
    <div className="insp-body">
      <h3>{t(S.welcomeTitle)}</h3>
      <p className="muted">{t(S.welcomeBody)}</p>
      <div className="legend">
        <div className="legend-chip" style={{ '--cat': SEMANTIC_COLORS.encrypt } as CSSProperties}>
          <b>
            <span className="ch-dot" />
            {t(S.roleEncrypt)}
          </b>
          <span>{t(S.roleEncryptSub)}</span>
        </div>
        <div className="legend-chip" style={{ '--cat': SEMANTIC_COLORS.cipher } as CSSProperties}>
          <b>
            <span className="ch-dot" />
            {t(S.roleCipher)}
          </b>
          <span>{t(S.roleCipherSub)}</span>
        </div>
        <div className="legend-chip" style={{ '--cat': SEMANTIC_COLORS.decrypt } as CSSProperties}>
          <b>
            <span className="ch-dot" />
            {t(S.roleDecrypt)}
          </b>
          <span>{t(S.roleDecryptSub)}</span>
        </div>
      </div>
      <div className="pqc-clock">
        <div className="pqc-clock-head">
          <ShieldAlert size={15} />
          <b>{t(S.pqcTitle)}</b>
        </div>
        {d > 0 && (
          <div className="countdown">
            <span className="big">{lang === 'ar' ? d.toLocaleString('ar-SA') : d}</span>
            <span>{lang === 'ar' ? 'يوماً على موعد ساما لجرد التشفير' : 'days to SAMA’s crypto-inventory deadline'}</span>
          </div>
        )}
        <ul className="deadlines">
          {PQC_DEADLINES.map((x, k) => (
            <li key={k} className={x.soon ? 'soon' : ''}>
              <b>{t(x.date)}</b>
              <span>{t(x.what)}</span>
            </li>
          ))}
        </ul>
        <button
          className="cta"
          onClick={() => {
            const tpl = TEMPLATES.find((x) => x.id === 'pqc-inventory')!;
            const st = useStore.getState();
            const run = () => st.loadFlow(buildTemplate(tpl, useStore.getState().lang), { layout: true });
            if (st.nodes.length > 2) st.askConfirm({ msg: S.replaceConfirm, onConfirm: run });
            else run();
          }}
        >
          <Sparkles size={14} /> {t(TEMPLATES[0].name)}
        </button>
      </div>
      <h4>{t(S.upgradesTitle)}</h4>
      <ul className="ticks">
        {UPGRADES.map((u, k) => (
          <li key={k}>{t(u)}</li>
        ))}
      </ul>
      <h4>{t(S.shortcuts)}</h4>
      <ul className="keys">
        <li>
          <kbd>Ctrl K</kbd> {t(S.cmdHint)}
        </li>
        <li>
          <kbd>/</kbd> {t(S.searchOps)}
        </li>
        <li>
          <kbd>Delete</kbd> {t(S.deleteKey)}
        </li>
        <li>{t(S.dblClick)}</li>
        <li className="muted">{t(S.undoHint)}</li>
      </ul>
    </div>
  );
}

function MagicPanel({ id, bytes }: { id: string; bytes: Uint8Array }) {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const [res, setRes] = useState<MagicResult[] | null>(null);
  useEffect(() => {
    let alive = true;
    setRes(null);
    const h = setTimeout(() => magic(bytes).then((r) => alive && setRes(r)), 60);
    return () => {
      alive = false;
      clearTimeout(h);
    };
  }, [bytes]);
  const arrow = lang === 'ar' ? ' ← ' : ' → ';
  return (
    <div className="magic">
      <div className="sec-title">
        <Wand2 size={14} /> {t(S.magic)}
      </div>
      {!res && <div className="muted">{t(S.magicRunning)}</div>}
      {res && !res.length && <div className="muted">{t(S.magicNone)}</div>}
      {res?.map((r, k) => (
        <div key={k} className="magic-item">
          <div className="chain">{r.chain.map((s) => OPS[s.opId].name[lang]).join(arrow)}</div>
          <pre dir="auto">{B.looksBinary(r.output) ? B.toHex(r.output.subarray(0, 48), ' ') : B.text(r.output).slice(0, 160)}</pre>
          <button className="cta small" data-role="decrypt" onClick={() => useStore.getState().insertChain(r.chain, id)}>
            <Sparkles size={13} /> {t(S.apply)}
          </button>
        </div>
      ))}
    </div>
  );
}

export function Inspector() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const open = useStore((s) => s.inspectorOpen);
  const node = useStore((s) => s.nodes.find((n) => n.id === s.selectedId));
  const res = useStore((s) => (s.selectedId ? s.results[s.selectedId] : undefined));
  const bytes = open ? res?.bytes : undefined;
  const { ent, ft, read } = useMemo(
    () => ({
      ent: bytes ? B.entropy(bytes) : 0,
      ft: bytes ? B.detectType(bytes) : null,
      read: bytes ? B.readability(bytes) : 0,
    }),
    [bytes],
  );
  if (!open)
    return (
      <Glass className="inspector-tab">
        <button className="tb icon" onClick={() => useStore.setState({ inspectorOpen: true })} title={t(S.inspector)}>
          <PanelLeftOpen size={18} className="flip-ltr" />
        </button>
      </Glass>
    );

  const data = node?.data;
  const op = data?.kind === 'op' && hasOwn(OPS, data.opId) ? OPS[data.opId] : undefined;
  const role: SemanticRole | undefined =
    data?.kind === 'op' && op ? roleOfOp(data.opId, { ...defaultArgs(op), ...data.args }) : data?.kind === 'input' ? 'encrypt' : data?.kind === 'output' ? 'decrypt' : undefined;
  const roleLabel = role === 'encrypt' ? S.roleEncrypt : role === 'decrypt' ? S.roleDecrypt : S.roleCipher;
  const algKey = op?.category === 'pqc' && data?.kind === 'op' ? String(data.args.alg ?? '') : '';
  const pqcMeta = algKey ? (hasOwn(KEMS, algKey) ? KEMS[algKey] : hasOwn(SIGS, algKey) ? SIGS[algKey] : undefined) : undefined;

  return (
    <Glass className="inspector" strong>
      <div className="pal-head">
        <b>{node ? (op ? op.name[lang] : data?.kind === 'input' ? t(S.input) : t(S.output)) : t(S.inspector)}</b>
        {role && (
          <span className="role-pill" data-role={role}>
            <span className="mode-dot" />
            {t(roleLabel)}
          </span>
        )}
        <span className="spacer" />
        <button className="ib" onClick={() => useStore.setState({ inspectorOpen: false })}>
          <PanelLeftClose size={16} className="flip-ltr" />
        </button>
      </div>
      {!node ? (
        <Welcome />
      ) : (
        <div className="insp-body nowheel">
          {op && role && (
            <p className="muted" style={{ '--cat': SEMANTIC_COLORS[role] } as CSSProperties}>
              <span className="ch-dot inline" /> {op.desc[lang]}
            </p>
          )}
          {pqcMeta && (
            <div className="pqc-meta">
              <span className="chip">{pqcMeta.std}</span>
              <span className="chip">NIST L{pqcMeta.level}</span>
            </div>
          )}
          {bytes && (
            <div className="stats">
              <div>
                <span>{t(S.bytes)}</span>
                <b>{bytes.length.toLocaleString(lang === 'ar' ? 'ar-SA' : 'en')}</b>
              </div>
              <div>
                <span>{t(S.readability)}</span>
                <b>{Math.round(read * 100)}%</b>
              </div>
              <div className="wide">
                <span>{t(S.entropy)}</span>
                <div className="meter">
                  <i style={{ width: `${(ent / 8) * 100}%` }} />
                </div>
                <b>{ent.toFixed(2)}</b>
              </div>
              {ft && (
                <div className="wide">
                  <span>{t(S.fileType)}</span>
                  <b>{ft.label}</b>
                </div>
              )}
            </div>
          )}
          {bytes && bytes.length > 0 && bytes.length < 400_000 && <MagicPanel id={node.id} bytes={bytes} />}
        </div>
      )}
    </Glass>
  );
}

/* ---------------- Dock ---------------- */

export function Dock() {
  const t = useT();
  const rf = useReactFlow();
  const { addNode, autoLayout } = useStore.getState();
  return (
    <Glass className="dock" strong>
      <button className="tb icon" onClick={() => rf.zoomOut({ duration: 200 })} title={t(S.zoomOut)}>
        <ZoomOut size={17} />
      </button>
      <button className="tb icon" onClick={() => rf.zoomIn({ duration: 200 })} title={t(S.zoomIn)}>
        <ZoomIn size={17} />
      </button>
      <button className="tb icon" onClick={() => rf.fitView({ duration: 400, padding: fitPadding() })} title={t(S.fit)}>
        <Maximize2 size={17} />
      </button>
      <span className="sep" />
      <button className="tb icon" onClick={autoLayout} title={t(S.layout)}>
        <LayoutGrid size={17} />
      </button>
      <button className="tb" onClick={() => addNode({ kind: 'input', text: '' })}>
        <SquarePlus size={16} />
        <span>{t(S.addInput)}</span>
      </button>
      <button className="tb" onClick={() => addNode({ kind: 'output' })}>
        <FileOutput size={16} />
        <span>{t(S.addOutput)}</span>
      </button>
    </Glass>
  );
}

/* ---------------- Toasts ---------------- */

export function Toasts() {
  const t = useT();
  const toasts = useStore((s) => s.toasts);
  return (
    <div className="toasts">
      {toasts.map((x) => (
        <Glass key={x.id} className="toast" strong>
          {t(x.msg)}
        </Glass>
      ))}
    </div>
  );
}

/* ---------------- Confirm modal & Secure-context banner ---------------- */

export function ConfirmDialog() {
  const t = useT();
  const prompt = useStore((s) => s.confirmPrompt);
  const close = useStore((s) => s.closeConfirm);

  useEffect(() => {
    if (!prompt) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [prompt, close]);

  if (!prompt) return null;
  return (
    <div className="confirm-overlay" onPointerDown={(e) => e.target === e.currentTarget && close()}>
      <Glass className="confirm-card" strong>
        <p>{t(prompt.msg)}</p>
        <div className="confirm-actions">
          <button className="va-btn" onClick={close}>
            {t(S.cancelBtn)}
          </button>
          <button
            className={`va-btn ${prompt.danger ? 'danger' : 'primary'}`}
            onClick={() => {
              const fn = prompt.onConfirm;
              close();
              void fn();
            }}
          >
            {t(S.confirmBtn)}
          </button>
        </div>
      </Glass>
    </div>
  );
}

export function SecureContextBanner() {
  const t = useT();
  const [dismissed, setDismissed] = useState(false);
  const insecure = typeof crypto === 'undefined' || !crypto.subtle;
  if (!insecure || dismissed) return null;
  return (
    <div className="insecure-banner" role="alert">
      <ShieldAlert size={16} />
      <span>{t(S.insecureContextWarn)}</span>
      <button className="ib" onClick={() => setDismissed(true)} aria-label="Dismiss">
        ×
      </button>
    </div>
  );
}

/* ---------------- shared-flow bootstrap ---------------- */

export async function loadFromHash(): Promise<boolean> {
  const m = location.hash.match(/#flow=([\w-]+)/);
  if (!m) return false;
  try {
    const parsed = deserialize(await decodeShare(m[1]));
    if (!parsed) {
      useStore.getState().toast(S.shareLoadFail);
      return false;
    }
    history.replaceState(null, '', location.pathname);
    // Require explicit user confirmation before executing an externally shared flow.
    useStore.getState().askConfirm({
      msg: S.shareRunConfirm,
      onConfirm: () => {
        useStore.setState({ lang: parsed.lang });
        useStore.getState().loadFlow(parsed);
      },
    });
    return false;
  } catch {
    useStore.getState().toast(S.shareLoadFail);
    return false;
  }
}
