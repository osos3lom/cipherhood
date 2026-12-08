import { useEffect, useMemo, useState } from 'react';
import { KeyRound, Lock, ShieldCheck } from 'lucide-react';
import * as B from '../engine/bytes';
import { BUNDLE_TAG, KEMS, SIGS, parseBundle } from '../engine/ops/pqc';
import type { Lang } from '../engine/types';

export type View = { kind: 'empty' } | { kind: 'text'; text: string } | { kind: 'hex'; text: string } | { kind: 'bundle'; bundle: Record<string, string | undefined> };

export function viewOf(bytes: Uint8Array | undefined, max = 4000, force?: 'text' | 'hex'): View {
  if (!bytes || !bytes.length) return { kind: 'empty' };
  if (force !== 'hex' && force !== 'text') {
    const b = parseBundle(bytes);
    if (b) return { kind: 'bundle', bundle: b };
  }
  if (force === 'hex' || (force !== 'text' && B.looksBinary(bytes))) return { kind: 'hex', text: B.hexdump(bytes.subarray(0, max)) + (bytes.length > max ? `\n… +${bytes.length - max} B` : '') };
  const s = B.text(bytes.length > max * 4 ? bytes.subarray(0, max * 4) : bytes);
  return { kind: 'text', text: s.length > max ? `${s.slice(0, max)}…` : s };
}

const KIND: Record<string, { ar: string; en: string }> = {
  'kem-keypair': { ar: 'زوج مفاتيح KEM', en: 'KEM keypair' },
  'kem-public': { ar: 'مفتاح KEM عام', en: 'KEM public key' },
  'kem-encaps': { ar: 'نص مغلّف + سر', en: 'Ciphertext + secret' },
  'kem-decaps': { ar: 'سر مستعاد', en: 'Recovered secret' },
  'sig-keypair': { ar: 'زوج مفاتيح توقيع', en: 'Signing keypair' },
  'sig-public': { ar: 'مفتاح تحقق عام', en: 'Verification key' },
  signature: { ar: 'توقيع', en: 'Signature' },
  sealed: { ar: 'رسالة مختومة', en: 'Sealed message' },
};
const SECRET = new Set(['secretKey', 'sharedSecret']);
const SKIP = new Set(['$ch', 'alg', 'kind', 'std', 'bytes', 'messageSha256']);

const b64len = (s: string) => Math.floor((s.replace(/=+$/, '').length * 3) / 4);

export function BundleCard({ bundle, lang, full }: { bundle: Record<string, string | undefined>; lang: Lang; full?: boolean }) {
  const alg = bundle.alg ?? '';
  const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
  const meta = hasOwn(KEMS, alg) ? KEMS[alg] : hasOwn(SIGS, alg) ? SIGS[alg] : undefined;
  const fields = Object.entries(bundle).filter(([k, v]) => !SKIP.has(k) && typeof v === 'string');
  return (
    <div className="bundle">
      <div className="bundle-head">
        <ShieldCheck size={14} />
        <b>{alg}</b>
        <span className="chip">{KIND[bundle.kind ?? '']?.[lang] ?? bundle.kind}</span>
        {meta && <span className="chip dim">{meta.std} · L{meta.level}</span>}
      </div>
      <div className="bundle-fields">
        {fields.map(([k, v]) => (
          <div key={k} className={`bf ${SECRET.has(k) ? 'secret' : ''}`}>
            {SECRET.has(k) ? <Lock size={11} /> : <KeyRound size={11} />}
            <span className="bf-k">{k}</span>
            <span className="bf-v" dir="ltr">
              {full ? v : `${v!.slice(0, 18)}…`}
            </span>
            <span className="bf-n">{b64len(v!)} B</span>
          </div>
        ))}
        {bundle.messageSha256 && (
          <div className="bf">
            <span className="bf-k">sha256(msg)</span>
            <span className="bf-v" dir="ltr">
              {bundle.messageSha256.slice(0, 20)}…
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

export function useImageUrl(bytes: Uint8Array | undefined) {
  const ft = useMemo(() => (bytes ? B.detectType(bytes) : null), [bytes]);
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    if (!bytes || !B.isImage(ft)) {
      setUrl(null);
      return;
    }
    const u = URL.createObjectURL(new Blob([B.ab(bytes)], { type: ft!.mime }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [bytes, ft]);
  return { url, ft };
}

export { BUNDLE_TAG };
