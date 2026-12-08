export type Lang = 'ar' | 'en';

/** A bilingual label. Arabic is always listed first — Cipherhood is Arabic-first. */
export type L = { ar: string; en: string };
export const l = (ar: string, en: string): L => ({ ar, en });

export type ArgType = 'text' | 'textarea' | 'number' | 'select' | 'bool';

export interface ArgOption {
  value: string;
  label: L;
}

export interface ArgDef {
  key: string;
  label: L;
  type: ArgType;
  default: string | number | boolean;
  options?: ArgOption[];
  placeholder?: string;
  /** Masks input in UI and redacts from share links / exports by default. */
  secret?: boolean;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Args = Record<string, any>;

export type CategoryId =
  | 'pqc'
  | 'arabic'
  | 'encoding'
  | 'cipher'
  | 'crypto'
  | 'hash'
  | 'text'
  | 'data'
  | 'compression'
  | 'analysis'
  | 'flow';

export type Bytes = Uint8Array;
export type Out = Bytes | Promise<Bytes>;

export interface OpDef {
  id: string;
  name: L;
  desc: L;
  category: CategoryId;
  args: ArgDef[];
  /** Extra search terms (both languages, slang, abbreviations). */
  keywords?: string;
  /** Can run with nothing connected (e.g. key generation). */
  noInput?: boolean;
  /** Accepts several incoming links (bundles are merged). */
  multi?: boolean;
  /** Single-input operation. */
  run?: (input: Bytes, args: Args) => Out;
  /** Multi-input operation: receives every connected branch, in link order. */
  runMulti?: (inputs: Bytes[], args: Args) => Out;
}

export class OpError extends Error {
  l: L;
  constructor(ar: string, en: string) {
    super(en);
    this.l = { ar, en };
  }
}

export function fail(ar: string, en: string): never {
  throw new OpError(ar, en);
}

export const opt = (value: string, ar: string, en: string): ArgOption => ({ value, label: { ar, en } });
