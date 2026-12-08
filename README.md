<p align="center">
  <img src="public/logo.png" alt="Cipherhood · سايفرهود" width="128" height="128" />
</p>

<div dir="rtl" align="right">

# سايفرهود · Cipherhood


**🔗 النسخة الحية:** `https://osos3lom.github.io/cipherhood/`

## ما الجديد مقارنة بـ CyberChef

- **ما بعد الكم أولاً:** ‏ML-KEM ‏(FIPS 203)، ‏ML-DSA ‏(FIPS 204)، ‏SLH-DSA ‏(FIPS 205)، والهجين X25519+ML-KEM-768.
- **جرد التشفير:** يفحص الإعدادات والشيفرة وشهادات PEM، يرتّب النتائج بأولوية الهجرة، ويصدّر **CBOM بصيغة CycloneDX 1.6**.
- **تدفقات متفرعة:** مُدخل واحد ← عدة مسارات، مع عقد «دمج» و«مقارنة».
- **معاينة حية** لمخرج كل عقدة، مع تخزين مؤقت ذكي.
- **عمليات عربية:** إصلاح لوحة المفاتيح الخاطئة، التفقيط بالريال، حساب الجمل، إزالة التشكيل، التوحيد، الأرقام المشرقية، بكوالتر، قيصر ومورس العربيان، التاريخ الهجري.
- **السحر:** يكتشف الترميزات المتراكبة ويبني سلسلة العقد تلقائياً.
- **مشاركة** التدفق كاملاً برابط واحد، وتصدير/استيراد JSON، وحفظ تلقائي.

## القوالب الجاهزة

| ما بعد الكم | عربي | كلاسيكي |
|---|---|---|
| جرد التشفير وجاهزية الكم (CBOM) | إصلاح لوحة المفاتيح | تحدٍّ متعدد الطبقات (السحر) |
| تبادل مفاتيح ML-KEM-768 | هجوم الكندي: تحليل التكرار | فحص JWT |
| توقيع ML-DSA-65 وكشف التلاعب | تفقيط مبلغ فاتورة | استخراج مؤشرات الاختراق |
| تشفير هجين X25519+ML-KEM | | AES-GCM ذهاباً وإياباً |
| SLH-DSA احتياطي غير شبكي | | |

## التشغيل محلياً

</div>

```bash
npm install
npm run dev        # http://localhost:5173
npm test           # اختبارات محرك العمليات
npm run build      # نسخة الإنتاج في dist/
npm run preview    # معاينة نسخة الإنتاج
```

<div dir="rtl" align="right">

يتطلب Node.js ‏20.19+ أو 22.12+.

</div>

---

# Cipherhood


**🔗 Live:** `https://osos3lom.github.io/cipherhood/`


## Run locally

Requires Node.js 20.19+ or 22.12+.

```bash
npm install
npm run dev        # http://localhost:5173
npm test           # operation-engine tests
npm run build      # production build in dist/
npm run preview    # serve the production build
```

## Features

- **Post-quantum operations:** ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), SLH-DSA (FIPS 205), hybrid X25519+ML-KEM-768, KEM+AES-GCM *seal/open*, and a *public view* node that strips secret keys before anything is "sent".
- **Crypto inventory scanner:** finds RSA, ECDSA, ECDH/DH, EdDSA, 3DES/RC4, MD5/SHA-1 and old TLS in text, parses algorithm OIDs from PEM certificates, and outputs a prioritised readiness report or a **CycloneDX 1.6 CBOM**.
- **Branching flows:** one input → many paths; *Merge* and *Compare* nodes accept several links.
- **Live preview + caching:** each node shows its output; edits only re-run what's downstream.
- **Arabic-first:** RTL by default, the canvas mirrors when switching language, bilingual search that forgives hamza and diacritics, and Arabic operations (wrong-keyboard fix, tafqeet in SAR, abjad, tashkeel, normalization, digit systems, Buckwalter, Arabic Caesar and Morse, Hijri dates).
- **Magic:** detects stacked encodings and inserts the node chain for you.
- **Share, export, autosave:** a share link carries the whole flow in the URL *hash* (never sent to the server); JSON export/import; flows autosave in the browser.

### Templates

| Post-quantum | Arabic | Classic |
|---|---|---|
| Crypto inventory & PQ readiness (CBOM) | Fix wrong keyboard layout | Multi-layer CTF (Magic) |
| ML-KEM-768 key exchange | Al-Kindi frequency analysis | Inspect a JWT |
| ML-DSA-65 signing & tamper detection | Invoice amount in words | Extract & defang IOCs |
| Hybrid X25519+ML-KEM encryption | | AES-GCM round-trip |
| SLH-DSA non-lattice backup | | |

### Using it

| Action | How |
|---|---|
| Add an operation | Drag from the palette, click it, `Ctrl K`, or double-click the canvas |
| Wire nodes | Drag from an output dot to an input dot |
| Append to a chain | Select a node, then add an op; it's inserted before that node's Output |
| Remove a link | Click it and press `Delete` |
| Bypass a step | Power icon on the node |
| Files | Drop a file on the canvas or an Input node; images render in Output nodes |

## Project structure

```
.github/workflows/deploy.yml   CI: test → build → GitHub Pages
src/
  engine/                      pure, framework-free core (tested by scripts/engine-test.ts)
    ops/pqc.ts                 post-quantum ops, inventory scanner, CBOM export
    ops/arabic*.ts             Arabic-first ops
    ops/*.ts                   encoding, ciphers, hashing, text, data, compression, analysis, flow
    run.ts                     DAG executor with per-node memoisation
    magic.ts                   encoding auto-detection (beam search)
  flow/                        node components (React Flow)
  components/                  liquid-glass primitives, panels, command palette
  templates.ts                 ready-to-use flows (PQC first)
  i18n/strings.ts              bilingual UI strings
```

Built with React 19, Vite, [React Flow](https://reactflow.dev), Zustand and [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).

## Security notes

- **100% local & offline:** No external APIs, analytics, or CDN requests. Production builds inject a strict Content-Security-Policy (`connect-src 'none'; default-src 'self'; script-src 'self'; object-src 'none'`) and `no-referrer` policy. Serve locally over `http://localhost` / `http://127.0.0.1` or `https://` so browser WebCrypto (`crypto.subtle`) and IndexedDB are available.
- **Encrypted in-browser Key Vault:** Generated PQC keypairs saved to the Key Vault are stored locally in browser storage with secret keys encrypted via `AES-256-GCM` (with metadata/public-key AAD) using a non-extractable WebCrypto wrapping key in `IndexedDB`. Flows reference saved keys by `keyId` only, so share links and JSON flow exports never carry private keys.
- **Secret redaction & safe sharing:** Passphrases, raw symmetric/HMAC keys, and pasted PEM private keys / PQC secret bundles are automatically redacted from `localStorage` autosave, `#flow=` share links, and JSON flow exports. Opening a `#flow=` link requires explicit user confirmation before executing.
- **Lab & testing scope:** Cipherhood is designed for local key generation, testing, and cryptography learning. For production HSM/KMS workloads, use dedicated hardware-backed key management.
- **Deterministic seeding:** Key-generation nodes default to browser CSPRNG (`crypto.getRandomValues`). *Seed from input* derives deterministic seeds via domain-separated `HKDF-SHA-512` and is intended only for reproducible tests and demos.
- **Inventory scanner:** Matches algorithm patterns and parses ASN.1 DER OIDs from PEM blocks; treat its report and CycloneDX 1.6 CBOM as a first-pass inventory, not a formal audit.
