/*
 * Local in-browser Key Vault (100% offline, zero external APIs).
 *
 * - Metadata + public keys + AES-256-GCM encrypted secret keys are stored in
 *   browser Web Storage (localStorage['cipherhood.vault.v1']).
 * - The AES-256-GCM wrapping key is generated as a non-extractable WebCrypto
 *   CryptoKey and stored in browser IndexedDB, so reading localStorage alone
 *   never exposes plaintext private keys, and AAD binds every secret key to its
 *   metadata and public key.
 * - Flows reference saved keys by keyId only, so share links (#flow=) and JSON
 *   flow exports never leak private keys.
 */
import * as B from './engine/bytes';
import { BUNDLE_TAG, type Bundle, setVaultResolver } from './engine/ops/pqc';
import { clearVaultMemo } from './engine/run';

const VAULT_STORAGE_KEY = 'cipherhood.vault.v1';
const IDB_NAME = 'cipherhood-key-vault';
const IDB_STORE = 'wrapping-keys';
const MASTER_KEY_ID = 'master-aes-gcm-v1';

export interface VaultMeta {
  id: string;
  label: string;
  alg: string;
  kind: 'kem-keypair' | 'sig-keypair';
  std?: string;
  publicKey: string;
  fingerprint: string;
  createdAt: string;
  sessionOnly?: boolean;
}

interface StoredVaultEntry extends VaultMeta {
  encSecret: { iv: string; ct: string };
}

export type VaultEvent = 'save' | 'rename' | 'delete' | 'wipe' | 'sync';

const listeners = new Set<(ev: VaultEvent) => void>();
const notify = (ev: VaultEvent) => listeners.forEach((fn) => fn(ev));
export function subscribeVault(fn: (ev: VaultEvent) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/* ---------- IndexedDB non-extractable wrapping key ---------- */

let cachedMaster: { key: CryptoKey; sessionOnly: boolean } | null = null;
const sessionEntries = new Map<string, StoredVaultEntry>();

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') return reject(new Error('IndexedDB unavailable'));
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) req.result.createObjectStore(IDB_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
}

function idbGet(db: IDBDatabase, key: string): Promise<CryptoKey | undefined> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const req = tx.objectStore(IDB_STORE).get(key);
    req.onsuccess = () => resolve(req.result as CryptoKey | undefined);
    req.onerror = () => reject(req.error);
  });
}

function idbPut(db: IDBDatabase, key: string, value: CryptoKey): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

function idbClear(db: IDBDatabase): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function getMasterKey(): Promise<{ key: CryptoKey; sessionOnly: boolean }> {
  if (cachedMaster) return cachedMaster;
  try {
    const db = await openDb();
    try {
      let key = await idbGet(db, MASTER_KEY_ID);
      if (!key) {
        key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        await idbPut(db, MASTER_KEY_ID, key);
      }
      cachedMaster = { key, sessionOnly: false };
      return cachedMaster;
    } finally {
      db.close();
    }
  } catch {
    // Fallback when IndexedDB is blocked: ephemeral in-memory non-extractable key (never writes plaintext secrets).
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    cachedMaster = { key, sessionOnly: true };
    return cachedMaster;
  }
}

/* ---------- Web Storage persistence ---------- */

function readEntries(): StoredVaultEntry[] {
  const list: StoredVaultEntry[] = [];
  try {
    const raw = localStorage.getItem(VAULT_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (
            item &&
            typeof item === 'object' &&
            typeof item.id === 'string' &&
            typeof item.alg === 'string' &&
            (item.kind === 'kem-keypair' || item.kind === 'sig-keypair') &&
            typeof item.publicKey === 'string' &&
            item.encSecret &&
            typeof item.encSecret.iv === 'string' &&
            typeof item.encSecret.ct === 'string'
          ) {
            list.push(item as StoredVaultEntry);
          }
        }
      }
    }
  } catch {
    /* storage unavailable or corrupted */
  }
  for (const s of sessionEntries.values()) list.push(s);
  return list;
}

function writePersistentEntries(entries: StoredVaultEntry[]) {
  // Propagate QuotaExceededError / SecurityError so callers never report a fake "Key saved" toast.
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(entries.filter((e) => !e.sessionOnly)));
}

export function isVaultSessionOnly(): boolean {
  return !!cachedMaster?.sessionOnly;
}

function entryAad(meta: Pick<VaultMeta, 'id' | 'alg' | 'kind' | 'publicKey'>): Uint8Array {
  return B.utf8(`cipherhood/vault/v1|${meta.id}|${meta.alg}|${meta.kind}|${meta.publicKey}`);
}

async function fingerprintOf(pubB64: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', B.ab(B.fromBase64(pubB64))));
  return B.toHex(digest.subarray(0, 8), ':');
}

function newKeyId(): string {
  const rnd = crypto.getRandomValues(new Uint8Array(6));
  return `k_${B.toHex(rnd)}`;
}

/* ---------- Public API ---------- */

export function listVaultKeys(): VaultMeta[] {
  return readEntries().map(({ encSecret: _enc, ...meta }) => {
    void _enc;
    return meta;
  });
}

export function findVaultKeyByPublicKey(publicKey: string | undefined): VaultMeta | null {
  if (!publicKey) return null;
  const hit = readEntries().find((e) => e.publicKey === publicKey);
  if (!hit) return null;
  const { encSecret: _enc, ...meta } = hit;
  void _enc;
  return meta;
}

export function renameVaultKey(keyId: string, label: string): void {
  const clean = label.trim().slice(0, 64);
  if (!clean) return;
  const sess = sessionEntries.get(keyId);
  if (sess) {
    sess.label = clean;
    notify('rename');
    return;
  }
  const existing = readEntries().filter((e) => !e.sessionOnly);
  const idx = existing.findIndex((e) => e.id === keyId);
  if (idx < 0) return;
  existing[idx] = { ...existing[idx], label: clean };
  writePersistentEntries(existing);
  notify('rename');
}

export async function saveVaultKey(bundle: Bundle, label?: string): Promise<VaultMeta> {
  if (bundle.$ch !== BUNDLE_TAG) throw new Error('Not a Cipherhood PQC bundle');
  if (bundle.kind !== 'kem-keypair' && bundle.kind !== 'sig-keypair') {
    throw new Error('Only full KEM or signing keypairs can be saved to the vault');
  }
  if (!bundle.alg || !bundle.publicKey || !bundle.secretKey) {
    throw new Error('Bundle is missing alg, publicKey, or secretKey');
  }

  // Deduplicate identical keypairs (same alg + publicKey) so double-clicking Save stays idempotent.
  const existingMatch = readEntries().find((e) => e.alg === bundle.alg && e.publicKey === bundle.publicKey);
  if (existingMatch) {
    const { encSecret: _enc, ...meta } = existingMatch;
    void _enc;
    return meta;
  }

  const { key: master, sessionOnly } = await getMasterKey();
  const id = newKeyId();
  const fingerprint = await fingerprintOf(bundle.publicKey);
  const createdAt = new Date().toISOString();
  const meta: VaultMeta = {
    id,
    label: (label?.trim() || `${bundle.alg} (${fingerprint.slice(0, 8)})`).slice(0, 64),
    alg: bundle.alg,
    kind: bundle.kind,
    std: bundle.std,
    publicKey: bundle.publicKey,
    fingerprint,
    createdAt,
    ...(sessionOnly ? { sessionOnly: true } : {}),
  };

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const secretBytes = B.fromBase64(bundle.secretKey);
  try {
    const aad = entryAad(meta);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: B.ab(iv), additionalData: B.ab(aad) }, master, B.ab(secretBytes)));
    const entry: StoredVaultEntry = {
      ...meta,
      encSecret: { iv: B.toBase64(iv), ct: B.toBase64(ct) },
    };
    if (sessionOnly) {
      sessionEntries.set(id, entry);
    } else {
      const existing = readEntries().filter((e) => !e.sessionOnly);
      existing.unshift(entry);
      writePersistentEntries(existing);
    }
    notify('save');
    return meta;
  } finally {
    secretBytes.fill(0);
  }
}

export async function loadVaultBundle(keyId: string, view: 'keypair' | 'public' = 'keypair'): Promise<Bundle | null> {
  const entry = readEntries().find((e) => e.id === keyId);
  if (!entry) return null;
  if (view === 'public') {
    return {
      $ch: BUNDLE_TAG,
      kind: entry.kind === 'kem-keypair' ? 'kem-public' : 'sig-public',
      alg: entry.alg,
      std: entry.std,
      publicKey: entry.publicKey,
    };
  }
  const { key: master } = await getMasterKey();
  const iv = B.fromBase64(entry.encSecret.iv);
  const ct = B.fromBase64(entry.encSecret.ct);
  const aad = entryAad(entry);
  try {
    const skBytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: B.ab(iv), additionalData: B.ab(aad) }, master, B.ab(ct)));
    const secretKey = B.toBase64(skBytes);
    skBytes.fill(0);
    return {
      $ch: BUNDLE_TAG,
      kind: entry.kind,
      alg: entry.alg,
      std: entry.std,
      publicKey: entry.publicKey,
      secretKey,
    };
  } catch {
    return null;
  }
}

export function deleteVaultKey(keyId: string): void {
  sessionEntries.delete(keyId);
  const next = readEntries().filter((e) => !e.sessionOnly && e.id !== keyId);
  try {
    writePersistentEntries(next);
  } catch {
    /* ignore deletion storage error */
  }
  clearVaultMemo();
  notify('delete');
}

/** Cryptographic erasure: removes all vault records, clears the IndexedDB wrapping key, and invalidates runtime caches. */
export async function wipeVault(): Promise<void> {
  sessionEntries.clear();
  try {
    localStorage.removeItem(VAULT_STORAGE_KEY);
  } catch {
    /* ignore */
  }
  cachedMaster = null;
  try {
    const db = await openDb();
    try {
      await idbClear(db);
    } finally {
      db.close();
    }
  } catch {
    /* ignore */
  }
  clearVaultMemo();
  notify('wipe');
}

let vaultInitialized = false;
export function initBrowserVault(): void {
  setVaultResolver(loadVaultBundle);
  if (vaultInitialized || typeof window === 'undefined') return;
  vaultInitialized = true;
  window.addEventListener('storage', (e) => {
    if (e.key === VAULT_STORAGE_KEY || e.key === null) {
      clearVaultMemo();
      notify('sync');
    }
  });
}
