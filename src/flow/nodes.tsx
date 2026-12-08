import { memo, useEffect, useMemo, useRef, useState, type CSSProperties, type DragEvent } from 'react';
import { Handle, type NodeProps, Position } from '@xyflow/react';
import { BookmarkCheck, BookmarkPlus, Check, Copy, Download, Eye, EyeOff, FileUp, GitMerge, Power, RefreshCw, Sparkles, Trash2, X } from 'lucide-react';
import { Glass } from '../components/Glass';
import { CAT, OPS, SEMANTIC_COLORS, defaultArgs, roleOfOp } from '../engine/registry';
import type { ArgDef } from '../engine/types';
import * as B from '../engine/bytes';
import { parseBundle } from '../engine/ops/pqc';
import type { FlowData } from '../engine/run';
import { type CHNode, useStore, useT } from '../store';
import { S } from '../i18n/strings';
import { BundleCard, useImageUrl, viewOf } from './view';
import { copyTextSafe, downloadBytes, fmtBytes, readFileB64 } from '../util';
import { findVaultKeyByPublicKey, listVaultKeys, saveVaultKey, subscribeVault, type VaultMeta } from '../vault';

const KEYGEN_OPS = new Set(['pqc_kem_keygen', 'pqc_sig_keygen', 'aes_keygen']);

function useHandles() {
  const lang = useStore((s) => s.lang);
  return lang === 'ar' ? { inPos: Position.Right, outPos: Position.Left } : { inPos: Position.Left, outPos: Position.Right };
}

function Status({ id }: { id: string }) {
  const t = useT();
  const r = useStore((s) => s.results[id]);
  if (!r) return null;
  if (r.status === 'error') return <div className="ch-msg err">{t(r.error!)}</div>;
  if (r.status === 'idle') return <div className="ch-msg dim">{t(S.idle)}</div>;
  if (r.status === 'blocked') return <div className="ch-msg warn">{t(S.blocked)}</div>;
  return null;
}

function Preview({ id }: { id: string }) {
  const lang = useStore((s) => s.lang);
  const r = useStore((s) => s.results[id]);
  const t = useT();
  if (!r?.bytes || (r.status !== 'ok' && r.status !== 'bypassed')) return null;
  const v = viewOf(r.bytes, 600);
  if (v.kind === 'bundle') return <BundleCard bundle={v.bundle} lang={lang} />;
  return (
    <pre className={`ch-preview ${v.kind}`} dir="auto">
      {v.kind === 'empty' ? t(S.emptyOut) : v.text}
    </pre>
  );
}

function Foot({ id }: { id: string }) {
  const t = useT();
  const r = useStore((s) => s.results[id]);
  if (!r?.bytes) return null;
  return (
    <div className="ch-foot">
      <span>
        {fmtBytes(r.bytes.length)}
        {r.status === 'bypassed' && ` · ${t(S.bypassed)}`}
      </span>
      <span>{r.cached ? `⚡ ${t(S.cached)}` : r.ms !== undefined ? `${r.ms.toFixed(r.ms < 10 ? 1 : 0)} ${t(S.ms)}` : ''}</span>
    </div>
  );
}

export function ArgField({ def, value, onChange }: { def: ArgDef; value: unknown; onChange: (v: unknown) => void }) {
  const t = useT();
  const [reveal, setReveal] = useState(false);
  const v = value ?? def.default;
  let input;
  if (def.type === 'select')
    input = (
      <select className="nodrag" value={String(v)} onChange={(e) => onChange(e.target.value)}>
        {def.options!.map((o) => (
          <option key={o.value} value={o.value}>
            {t(o.label)}
          </option>
        ))}
      </select>
    );
  else if (def.type === 'bool')
    input = (
      <button type="button" className={`nodrag toggle ${v ? 'on' : ''}`} onClick={() => onChange(!v)} aria-pressed={!!v}>
        <i />
      </button>
    );
  else if (def.type === 'number')
    input = (
      <input
        className="nodrag"
        type="number"
        value={v === '' ? '' : Number(v)}
        onChange={(e) => onChange(e.target.value === '' ? '' : Number(e.target.value))}
        dir="ltr"
      />
    );
  else if (def.type === 'textarea') input = <textarea className="nodrag nowheel" rows={3} value={String(v)} onChange={(e) => onChange(e.target.value)} dir="auto" />;
  else if (def.secret)
    input = (
      <div className="secret-wrap nodrag">
        <input
          className="nodrag"
          type={reveal ? 'text' : 'password'}
          value={String(v)}
          placeholder={def.placeholder}
          onChange={(e) => onChange(e.target.value)}
          dir="auto"
          spellCheck={false}
          autoComplete="off"
        />
        <button type="button" className="nodrag ib" title={t(S.showSecret)} onClick={() => setReveal((x) => !x)}>
          {reveal ? <EyeOff size={13} /> : <Eye size={13} />}
        </button>
      </div>
    );
  else input = <input className="nodrag" value={String(v)} placeholder={def.placeholder} onChange={(e) => onChange(e.target.value)} dir="auto" spellCheck={false} />;
  return (
    <label className="ch-field">
      <span>{t(def.label)}</span>
      {input}
    </label>
  );
}

function VaultKeySelect({ def, value, onChange }: { def: ArgDef; value: unknown; onChange: (v: unknown) => void }) {
  const t = useT();
  const [keys, setKeys] = useState<VaultMeta[]>(() => listVaultKeys());
  useEffect(() => subscribeVault(() => setKeys(listVaultKeys())), []);
  const v = String(value ?? '');
  const hasCurrent = !v || keys.some((k) => k.id === v);
  return (
    <label className="ch-field">
      <span>{t(def.label)}</span>
      <select className="nodrag" value={v} onChange={(e) => onChange(e.target.value)}>
        <option value="">{t(S.vaultSelectKey)}</option>
        {!hasCurrent && (
          <option value={v}>
            {v} {t(S.vaultKeyMissing)}
          </option>
        )}
        {keys.map((k) => (
          <option key={k.id} value={k.id}>
            {k.label} · {k.alg}
          </option>
        ))}
      </select>
    </label>
  );
}

/* ---------------- Input ---------------- */

export const InputNode = memo(function InputNode({ id, data, selected }: NodeProps<CHNode>) {
  const d = data as Extract<FlowData, { kind: 'input' }>;
  const t = useT();
  const { outPos } = useHandles();
  const update = useStore((s) => s.updateData);
  const remove = useStore((s) => s.removeNode);
  const fileRef = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const bytes = d.file ? d.file.size : B.utf8(d.text).length;
  const lines = d.file ? 0 : d.text.split('\n').length;

  const takeFile = async (f: File) => {
    try {
      update(id, { file: { name: f.name, size: f.size, b64: await readFileB64(f) } });
    } catch {
      useStore.getState().toast(S.fileTooLarge);
    }
  };
  const onDrop = (e: DragEvent) => {
    const f = e.dataTransfer.files?.[0];
    setOver(false);
    if (!f) return;
    e.preventDefault();
    e.stopPropagation();
    void takeFile(f);
  };

  return (
    <div className={`ch-node input ${selected ? 'sel' : ''}`} style={{ '--cat': SEMANTIC_COLORS.encrypt } as CSSProperties}>
      <Glass className="ch-card">
        <header className="ch-head">
          <span className="ch-dot" />
          <b className="ch-title">{t(S.input)}</b>
          <button className="nodrag ib" title={t(S.loadFile)} onClick={() => fileRef.current?.click()}>
            <FileUp size={14} />
          </button>
          <button className="nodrag ib" title={t(S.remove)} onClick={() => remove(id)}>
            <Trash2 size={14} />
          </button>
          <input
            ref={fileRef}
            type="file"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              if (f) void takeFile(f);
            }}
          />
        </header>
        {d.file ? (
          <div className="file-chip">
            <FileUp size={14} />
            <span dir="auto">{d.file.name}</span>
            <small>{fmtBytes(d.file.size)}</small>
            <button className="nodrag ib" title={t(S.removeFile)} onClick={() => update(id, { file: undefined })}>
              <X size={13} />
            </button>
          </div>
        ) : (
          <textarea
            className={`nodrag nowheel ch-input ${over ? 'over' : ''}`}
            value={d.text}
            dir="auto"
            spellCheck={false}
            placeholder={t(S.inputPh)}
            onChange={(e) => update(id, { text: e.target.value })}
            onDragOver={(e) => {
              if (e.dataTransfer.types.includes('Files')) {
                e.preventDefault();
                setOver(true);
              }
            }}
            onDragLeave={() => setOver(false)}
            onDrop={onDrop}
          />
        )}
        <div className="ch-foot">
          <span>{fmtBytes(bytes)}</span>
          {!d.file && (
            <span>
              {lines} {t(S.lines)}
            </span>
          )}
        </div>
      </Glass>
      <Handle type="source" position={outPos} />
    </div>
  );
});

/* ---------------- Operation ---------------- */

export const OpNode = memo(function OpNode({ id, data, selected }: NodeProps<CHNode>) {
  const d = data as Extract<FlowData, { kind: 'op' }>;
  const lang = useStore((s) => s.lang);
  const t = useT();
  const { inPos, outPos } = useHandles();
  const update = useStore((s) => s.updateData);
  const remove = useStore((s) => s.removeNode);
  const regenerate = useStore((s) => s.regenerateNode);
  const toast = useStore((s) => s.toast);
  const vaultRev = useStore((s) => s.vaultRev);
  const res = useStore((s) => s.results[id]);
  const status = res?.status;
  const op = Object.prototype.hasOwnProperty.call(OPS, d.opId) ? OPS[d.opId] : undefined;
  const bundle = useMemo(() => (res?.status === 'ok' && res.bytes ? parseBundle(res.bytes) : null), [res]);
  const alreadySaved = useMemo(
    () => (bundle && (bundle.kind === 'kem-keypair' || bundle.kind === 'sig-keypair') ? !!findVaultKeyByPublicKey(bundle.publicKey) : false),
    [bundle, vaultRev],
  );
  if (!op) return <div className="ch-node op err">?</div>;
  const cat = CAT[op.category];
  const args = { ...defaultArgs(op), ...d.args };
  const role = roleOfOp(d.opId, args);
  const roleColor = SEMANTIC_COLORS[role];
  const other = lang === 'ar' ? 'en' : 'ar';
  const canSaveVault = !!bundle && (bundle.kind === 'kem-keypair' || bundle.kind === 'sig-keypair') && d.opId !== 'pqc_vault_key';
  const isKeygen = KEYGEN_OPS.has(d.opId);

  const saveToVault = async () => {
    if (!bundle) return;
    if (alreadySaved) {
      toast(S.vaultAlreadySaved);
      return;
    }
    try {
      await saveVaultKey(bundle);
      toast(S.vaultSaved);
    } catch {
      toast(S.vaultSaveFail);
    }
  };

  return (
    <div className={`ch-node op ${selected ? 'sel' : ''} ${d.disabled ? 'off' : ''} st-${status ?? 'none'} cat-${op.category} role-${role}`} style={{ '--cat': roleColor } as CSSProperties}>
      {!op.noInput || op.multi ? <Handle type="target" position={inPos} /> : null}
      <Glass className="ch-card">
        <header className="ch-head" title={op.desc[lang]}>
          <span className="ch-dot" />
          <div className="ch-names">
            <b className="ch-title">{op.name[lang]}</b>
            <span className="ch-sub">{op.name[other] !== op.name[lang] ? op.name[other] : cat.name[lang]}</span>
          </div>
          {op.multi && (
            <span className="badge" title={t(S.multiHint)}>
              <GitMerge size={12} />
            </span>
          )}
          {op.noInput && !op.multi && (
            <span className="badge" title={t(S.noInputHint)}>
              <Sparkles size={12} />
            </span>
          )}
          {isKeygen && (
            <button className="nodrag ib" title={t(S.regenKey)} onClick={() => regenerate(id)}>
              <RefreshCw size={13} />
            </button>
          )}
          {canSaveVault && (
            <button
              className={`nodrag ib ${alreadySaved ? 'saved' : ''}`}
              title={alreadySaved ? t(S.vaultAlreadySaved) : t(S.vaultSaveBtn)}
              onClick={saveToVault}
            >
              {alreadySaved ? <BookmarkCheck size={14} /> : <BookmarkPlus size={14} />}
            </button>
          )}
          <button className={`nodrag ib ${d.disabled ? 'active' : ''}`} title={t(S.bypass)} onClick={() => update(id, { disabled: !d.disabled })}>
            <Power size={14} />
          </button>
          <button className="nodrag ib" title={t(S.remove)} onClick={() => remove(id)}>
            <Trash2 size={14} />
          </button>
        </header>
        {op.args.length > 0 && (
          <div className="ch-args">
            {op.args.map((a) =>
              d.opId === 'pqc_vault_key' && a.key === 'keyId' ? (
                <VaultKeySelect key={a.key} def={a} value={args[a.key]} onChange={(v) => update(id, { args: { ...d.args, [a.key]: v } })} />
              ) : (
                <ArgField key={a.key} def={a} value={args[a.key]} onChange={(v) => update(id, { args: { ...d.args, [a.key]: v } })} />
              ),
            )}
          </div>
        )}
        <Status id={id} />
        <Preview id={id} />
        <Foot id={id} />
      </Glass>
      <Handle type="source" position={outPos} />
    </div>
  );
});

/* ---------------- Output ---------------- */

export const OutputNode = memo(function OutputNode({ id, data, selected }: NodeProps<CHNode>) {
  const d = data as Extract<FlowData, { kind: 'output' }>;
  const lang = useStore((s) => s.lang);
  const t = useT();
  const { inPos } = useHandles();
  const update = useStore((s) => s.updateData);
  const remove = useStore((s) => s.removeNode);
  const toast = useStore((s) => s.toast);
  const r = useStore((s) => s.results[id]);
  const [copied, setCopied] = useState(false);
  const bytes = r?.status === 'ok' ? r.bytes : undefined;
  const { url, ft } = useImageUrl(bytes);
  const force = d.view === 'hex' ? 'hex' : undefined;
  const v = useMemo(() => viewOf(bytes, 20000, force), [bytes, force]);
  const ent = useMemo(() => (bytes ? B.entropy(bytes) : 0), [bytes]);

  const copy = async () => {
    if (!bytes) return;
    const ok = await copyTextSafe(B.looksBinary(bytes) ? B.toHex(bytes) : B.text(bytes));
    if (!ok) {
      toast(S.copyFail);
      return;
    }
    setCopied(true);
    const hasSecret = v.kind === 'bundle' && (!!v.bundle.secretKey || !!v.bundle.sharedSecret);
    toast(hasSecret ? S.copiedSecretWarn : S.copied);
    setTimeout(() => setCopied(false), 1200);
  };
  const save = () => {
    if (!bytes) return;
    const isBundle = v.kind === 'bundle';
    const ext = ft?.ext ?? (isBundle ? 'json' : B.looksBinary(bytes) ? 'bin' : 'txt');
    const safeMime = ft?.mime === 'image/svg+xml' ? 'application/octet-stream' : ft?.mime ?? 'application/octet-stream';
    downloadBytes(bytes, `cipherhood-output.${ext}`, safeMime);
  };

  return (
    <div className={`ch-node output ${selected ? 'sel' : ''}`} style={{ '--cat': SEMANTIC_COLORS.decrypt } as CSSProperties}>
      <Handle type="target" position={inPos} />
      <Glass className="ch-card">
        <header className="ch-head">
          <span className="ch-dot" />
          <b className="ch-title">{d.label && typeof d.label === 'object' ? d.label[lang] : t(S.output)}</b>
          <div className="seg nodrag">
            <button className={d.view !== 'hex' ? 'on' : ''} onClick={() => update(id, { view: 'text' })}>
              {t(S.text)}
            </button>
            <button className={d.view === 'hex' ? 'on' : ''} onClick={() => update(id, { view: 'hex' })}>
              {t(S.hex)}
            </button>
          </div>
          <button className="nodrag ib" title={t(S.copy)} onClick={copy} disabled={!bytes}>
            {copied ? <Check size={14} /> : <Copy size={14} />}
          </button>
          <button className="nodrag ib" title={t(S.download)} onClick={save} disabled={!bytes}>
            <Download size={14} />
          </button>
          <button className="nodrag ib" title={t(S.remove)} onClick={() => remove(id)}>
            <Trash2 size={14} />
          </button>
        </header>
        <Status id={id} />
        {url && d.view !== 'hex' ? (
          <div className="img-out">
            <img src={url} alt={t(S.imagePreview)} />
          </div>
        ) : v.kind === 'bundle' ? (
          <div className="out-scroll nowheel nodrag">
            <BundleCard bundle={v.bundle} lang={lang} full />
          </div>
        ) : (
          <pre className={`ch-output nowheel nodrag ${v.kind}`} dir="auto">
            {v.kind === 'empty' ? (r?.status === 'ok' ? t(S.emptyOut) : '') : v.text}
          </pre>
        )}
        {bytes && (
          <div className="ch-foot">
            <span>
              {fmtBytes(bytes.length)} · H {ent.toFixed(2)}
            </span>
            <span>{ft?.label ?? ''}</span>
          </div>
        )}
      </Glass>
    </div>
  );
});

export const nodeTypes = { chInput: InputNode, chOp: OpNode, chOutput: OutputNode };
