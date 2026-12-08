import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { CornerDownLeft, Droplets, Languages, LayoutGrid, LayoutTemplate, Moon, Search, Sun } from 'lucide-react';
import { Glass } from './Glass';
import { colorOfOp, defaultArgs, searchOps } from '../engine/registry';
import { fold } from '../engine/ops/arabic-core';
import { useStore, useT } from '../store';
import { S } from '../i18n/strings';
import { TEMPLATES, buildTemplate } from '../templates';
import type { L } from '../engine/types';

interface Item {
  key: string;
  label: L;
  sub?: L;
  color?: string;
  icon?: React.ReactNode;
  run: () => void;
}

export function CommandPalette() {
  const t = useT();
  const lang = useStore((s) => s.lang);
  const theme = useStore((s) => s.theme);
  const open = useStore((s) => s.cmdOpen);
  const [q, setQ] = useState('');
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const close = () => useStore.setState({ cmdOpen: false, pendingPos: null });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        useStore.setState({ cmdOpen: !useStore.getState().cmdOpen });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (open) {
      setQ('');
      setIdx(0);
    }
  }, [open]);

  const items = useMemo<Item[]>(() => {
    const st = useStore.getState();
    const actions: Item[] = [
      { key: 'lang', label: { ar: 'التبديل إلى الإنجليزية', en: 'Switch to Arabic' }, icon: <Languages size={15} />, run: () => st.setLang(lang === 'ar' ? 'en' : 'ar') },
      { key: 'theme', label: S.theme, sub: theme === 'light' ? S.themeDark : S.themeLight, icon: theme === 'light' ? <Moon size={15} /> : <Sun size={15} />, run: () => st.setTheme(theme === 'light' ? 'dark' : 'light') },
      { key: 'layout', label: S.layout, icon: <LayoutGrid size={15} />, run: () => st.autoLayout() },
      { key: 'glass', label: S.glass, sub: { ar: 'سائل ← مُثلّج ← مُصمت', en: 'Liquid → Frost → Solid' }, icon: <Droplets size={15} />, run: () => st.setGlass(({ liquid: 'frost', frost: 'solid', solid: 'liquid' } as const)[st.glass]) },
      ...TEMPLATES.map((tp) => ({
        key: `tpl-${tp.id}`,
        label: tp.name,
        sub: { ar: `قالب · ${tp.desc.ar}`, en: `Template · ${tp.desc.en}` },
        icon: <LayoutTemplate size={15} />,
        run: () => st.loadFlow(buildTemplate(tp, lang), { layout: true }),
      })),
    ];
    const n = fold(q.trim());
    const acts = n ? actions.filter((a) => fold(`${a.label.ar} ${a.label.en} ${a.sub?.ar ?? ''} ${a.sub?.en ?? ''}`).includes(n)) : actions.slice(0, 3);
    const ops: Item[] = searchOps(q)
      .slice(0, 40)
      .map((op) => ({ key: op.id, label: op.name, sub: op.desc, color: colorOfOp(op.id, defaultArgs(op)), run: () => useStore.getState().addOp(op.id) }));
    return n ? [...ops, ...acts] : [...acts, ...ops];
  }, [q, lang, theme]);

  if (!open) return null;
  const pick = (it: Item) => {
    it.run();
    close();
  };

  return (
    <div className="cmd-overlay" onPointerDown={(e) => e.target === e.currentTarget && close()}>
      <Glass className="cmd" strong>
        <label className="search big">
          <Search size={18} />
          <input
            ref={inputRef}
            autoFocus
            value={q}
            dir="auto"
            placeholder={t(S.cmdPh)}
            onChange={(e) => {
              setQ(e.target.value);
              setIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') close();
              else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setIdx((i) => Math.min(i + 1, items.length - 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setIdx((i) => Math.max(i - 1, 0));
              } else if (e.key === 'Enter' && items[idx]) pick(items[idx]);
            }}
          />
        </label>
        <div className="cmd-list">
          {items.length === 0 && <div className="empty">{t(S.noResults)}</div>}
          {items.map((it, k) => (
            <button
              key={it.key}
              className={`cmd-item ${k === idx ? 'on' : ''}`}
              onMouseEnter={() => setIdx(k)}
              onClick={() => pick(it)}
              ref={(el) => {
                if (k === idx) el?.scrollIntoView({ block: 'nearest' });
              }}
              style={{ '--cat': it.color ?? '#94a3b8' } as CSSProperties}
            >
              {it.icon ?? <span className="ch-dot" />}
              <span className="cmd-text">
                <b>{t(it.label)}</b>
                {it.sub && <small>{t(it.sub)}</small>}
              </span>
              {k === idx && <CornerDownLeft size={14} className="flip-rtl" />}
            </button>
          ))}
        </div>
      </Glass>
    </div>
  );
}
