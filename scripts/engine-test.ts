import { clearNodeMemo, clearVaultMemo, runGraph, runOp } from '../src/engine/run';
import { magic } from '../src/engine/magic';
import * as B from '../src/engine/bytes';
import { BUNDLE_TAG, SAMPLE_INVENTORY, setVaultResolver } from '../src/engine/ops/pqc';
import { ALL_OPS, OPS, searchOps } from '../src/engine/registry';
import { deserialize, looksLikeSecretText, serialize } from '../src/util';

let fails = 0;
const ok = (name: string, cond: boolean, got?: unknown) => {
  if (!cond) {
    fails++;
    console.log('FAIL', name, got);
  } else {
    console.log('ok  ', name);
  }
};
const mustFail = async (name: string, fn: () => Promise<unknown> | unknown) => {
  try {
    await fn();
    fails++;
    console.log('FAIL', name, 'expected error, but succeeded');
  } catch {
    console.log('ok  ', name);
  }
};
const T = (s: string) => B.utf8(s);
const S = (b: Uint8Array) => B.text(b);
const r = async (id: string, s: string | Uint8Array, a = {}, lang: 'ar' | 'en' = 'ar') => runOp(id, typeof s === 'string' ? T(s) : s, a, lang);

(async () => {
  console.log('ops:', ALL_OPS.length);
  ok('md5 empty', S(await r('md5', '')) === 'd41d8cd98f00b204e9800998ecf8427e');
  ok('md5 abc', S(await r('md5', 'The quick brown fox jumps over the lazy dog')) === '9e107d9d372bb6826bd81d3542a419d6');
  ok('sha256', S(await r('sha256', 'abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  ok('crc32', S(await r('crc32', 'The quick brown fox jumps over the lazy dog')) === '414fa339');
  ok('b64 rt', S(await r('from_base64', await r('to_base64', 'مرحبا'))) === 'مرحبا');
  ok('b32', S(await r('to_base32', 'foobar')) === 'MZXW6YTBOI======');
  ok('b32 rt', S(await r('from_base32', 'MZXW6YTBOI======')) === 'foobar');
  ok('b58', S(await r('to_base58', 'hello world')) === 'StV1DL6CwTryKyV', S(await r('to_base58', 'hello world')));
  ok('b58 rt', S(await r('from_base58', 'StV1DL6CwTryKyV')) === 'hello world');
  ok('hex', S(await r('to_hex', 'AB', { delim: '0x' })) === '0x41, 0x42');
  ok('url', S(await r('url_decode', '%D8%B3+x')) === 'س x');
  ok('morse ar', S(await r('morse_decode', await r('morse_encode', 'سلام', { lang: 'ar' }), { lang: 'ar' })) === 'سلام');
  ok('morse en', S(await r('morse_encode', 'SOS', { lang: 'en' })) === '... --- ...');
  ok('keyboard', S(await r('ar_keyboard', 'hgsghl ugd;l')) === 'السلام عليكم');
  ok('keyboard rev', S(await r('ar_keyboard', 'لا', { dir: 'ar2en' })) === 'b');
  ok('tashkeel', S(await r('ar_strip_tashkeel', 'الشِّيفْرَةُ')) === 'الشيفرة');
  ok('abjad', S(await r('ar_abjad', 'أبجد', { mode: 'total' })) === '10');
  ok('caesar', S(await r('ar_caesar', await r('ar_caesar', 'سلام عليكم', { shift: 5 }), { shift: 5, mode: 'dec' })) === 'سلام عليكم');
  ok('tafqeet', S(await r('ar_tafqeet', '١٥٧٥٠٫٥٠')) === 'فقط خمسة عشر ألفاً وسبعمائة وخمسون ريال سعودي وخمسون هللة لا غير');
  ok('tafqeet carry .999', S(await r('ar_tafqeet', '1.999')) === 'فقط اثنان ريال سعودي لا غير', S(await r('ar_tafqeet', '1.999')));
  ok('tafqeet 2000', S(await r('ar_tafqeet', '2000', { cur: 'none' })) === 'ألفان');
  ok('tafqeet 3000000', S(await r('ar_tafqeet', '3000000', { cur: 'none' })) === 'ثلاثة ملايين');
  ok('tafqeet 200000', S(await r('ar_tafqeet', '200000', { cur: 'none' })) === 'مائتا ألف');
  ok('buckwalter', S(await r('ar_buckwalter', 'كتب')) === 'ktb');
  ok('digits', S(await r('ar_digits', '2026', { to: 'arabic' })) === '٢٠٢٦');
  ok('vigenere', S(await r('vigenere', 'ATTACKATDAWN', { key: 'LEMON' })) === 'LXFOPVEFRNHR');
  ok('gzip rt', S(await r('decompress', await r('compress', 'hello hello hello'))) === 'hello hello hello');

  // Modern WebCrypto + security checks (M-1, H-2)
  ok(
    'aes pass rt',
    S(await r('aes_pass_decrypt', await r('aes_pass_encrypt', 'سر', { pass: 'strong-pass', iter: 100000 }), { pass: 'strong-pass', iter: 100000 })) === 'سر',
  );
  await mustFail('aes pass rejects low iter (1)', () => r('aes_pass_encrypt', 'x', { pass: 'p', iter: 1 }));
  await mustFail('aes pass rejects DoS iter', () => r('aes_pass_encrypt', 'x', { pass: 'p', iter: 999999999 }));
  await mustFail('aes pass decrypt rejects empty pass', () => r('aes_pass_decrypt', new Uint8Array(64), { pass: '', iter: 100000 }));
  const gen = JSON.parse(S(await r('aes_keygen', new Uint8Array())));
  ok('aes keygen 256', gen.key.length === 64 && gen.iv.length === 24);
  ok(
    'aes raw GCM rt',
    S(await r('aes_raw', await r('aes_raw', 'hello', { op: 'enc', mode: 'AES-GCM', key: gen.key, iv: gen.iv }), { op: 'dec', mode: 'AES-GCM', key: gen.key, iv: gen.iv })) ===
      'hello',
  );
  await mustFail('aes raw GCM rejects non-12B IV', () => r('aes_raw', 'hello', { op: 'enc', mode: 'AES-GCM', key: gen.key, iv: '00112233' }));
  await mustFail('hmac rejects empty key', () => r('hmac', 'msg', { key: '' }));

  // Edge cases (L-2, M-2, H-3)
  ok('extract phone', S(await r('regex_extract', 'اتصل ٠٥٥١٢٣٤٥٦٧ أو +966501112222', { preset: 'sa_phone' })) === '0551234567\n+966501112222');
  ok('jwt', S(await r('jwt_decode', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig')).includes('"sub": "1"'));
  const parsedUrl = JSON.parse(S(await r('url_parse', 'https://example.com/a%ZZ?constructor=1&__proto__=2')));
  ok('url_parse prototype-safe', parsedUrl.params.constructor === '1' && !Array.isArray(parsedUrl.params.constructor), parsedUrl);
  ok('unicode_unescape safe out-of-range', S(await r('unicode_unescape', '\\u{FFFFFF} \\u0041')) === '\\u{FFFFFF} A');
  ok('html_decode pure JS', S(await r('html_decode', '&lt;script&gt;&#x41;')) === '<script>A');
  ok('svg blocked from isImage (H-3)', B.isImage(B.detectType(T('<svg><script>alert(1)</script></svg>'))) === false);

  // PQC core + security regressions (C-1, C-2, M-1, M-3)
  const kp = await r('pqc_kem_keygen', new Uint8Array());
  const pub = await r('pqc_pick', kp, { field: 'public' });
  ok('public view hides secret', !S(pub).includes('secretKey'));
  const enc = await OPS.pqc_kem_encaps.runMulti!([pub], {});
  const dec = await OPS.pqc_kem_decaps.runMulti!([enc, kp], {});
  ok('kem ss match', JSON.parse(S(enc)).sharedSecret === JSON.parse(S(dec)).sharedSecret);

  const hkp = await r('pqc_kem_keygen', new Uint8Array(), { alg: 'X25519+ML-KEM-768' });
  const msg = T('حوالة ٥٠٬٠٠٠ ريال');
  const sealed = await OPS.pqc_seal.runMulti!([msg, await r('pqc_pick', hkp, { field: 'public' })], {});
  const opened = await OPS.pqc_open.runMulti!([sealed, hkp], {});
  ok('seal/open hybrid v2', S(opened) === S(msg));

  // M-1: tampered sealed IV length or alg mismatch must fail
  const tamperedSealed = JSON.parse(S(sealed));
  tamperedSealed.iv = B.toBase64(new Uint8Array(8));
  await mustFail('pqc_open rejects non-12B IV', () => OPS.pqc_open.runMulti!([T(JSON.stringify(tamperedSealed)), hkp], {}));
  await mustFail('pqc_open rejects mismatched alg keypair', () => OPS.pqc_open.runMulti!([sealed, kp], {}));

  // C-2: signature verification MUST require trusted public key & ignore attacker-embedded publicKey
  for (const alg of ['ML-DSA-65', 'SLH-DSA-SHA2-128f']) {
    const skp = await r('pqc_sig_keygen', new Uint8Array(), { alg });
    const spub = await r('pqc_pick', skp, { field: 'public' });
    const sig = await OPS.pqc_sign.runMulti!([msg, skp], {});
    ok(`${alg} sig omits publicKey`, !JSON.parse(S(sig)).publicKey);
    await mustFail(`${alg} verify rejects missing trusted key`, () => OPS.pqc_verify.runMulti!([msg, sig], { __lang: 'en' }));
    ok(`${alg} verify with trusted pub`, S(await OPS.pqc_verify.runMulti!([msg, sig, spub], { __lang: 'en' })).startsWith('✅'));
    ok(`${alg} tamper caught`, S(await OPS.pqc_verify.runMulti!([T('حوالة ٩٠٬٠٠٠ ريال'), sig, spub], { __lang: 'en' })).startsWith('❌'));

    // Key-substitution attack test: attacker signs with their own key and injects their publicKey into sig bundle
    const attackerKp = await r('pqc_sig_keygen', new Uint8Array(), { alg });
    const attackerSigObj = JSON.parse(S(await OPS.pqc_sign.runMulti!([msg, attackerKp], {})));
    attackerSigObj.publicKey = JSON.parse(S(attackerKp)).publicKey;
    const forgedVer = S(await OPS.pqc_verify.runMulti!([msg, spub, T(JSON.stringify(attackerSigObj))], { __lang: 'en' }));
    ok(`${alg} blocks key-substitution bypass (C-2)`, forgedVer.startsWith('❌'), forgedVer);
  }

  // C-1: SLH-DSA-SHA2-256f deterministic seed must NOT leak SK.seed via publicKey ^ 1
  const slh256 = JSON.parse(S(await r('pqc_sig_keygen', T('test-seed'), { alg: 'SLH-DSA-SHA2-256f', seed: 'input' })));
  const slhPk = B.fromBase64(slh256.publicKey);
  const slhSk = B.fromBase64(slh256.secretKey);
  const leaked = Array.from(slhPk.subarray(0, 32)).every((b, i) => (b ^ 1) === slhSk[i]);
  ok('SLH-DSA-256f seed does NOT leak SK.seed in PK (C-1)', !leaked);
  const s1 = await r('pqc_kem_keygen', T('demo'), { seed: 'input' });
  const s2 = await r('pqc_kem_keygen', T('demo'), { seed: 'input' });
  ok('deterministic seed reproducible', S(s1) === S(s2));

  // Vault resolver test
  const kpObj = JSON.parse(S(kp));
  setVaultResolver(async (id, view) =>
    id === 'k_test' ? (view === 'public' ? { $ch: BUNDLE_TAG, kind: 'kem-public', alg: kpObj.alg, publicKey: kpObj.publicKey } : kpObj) : null,
  );
  const vPub = JSON.parse(S(await r('pqc_vault_key', new Uint8Array(), { keyId: 'k_test', view: 'public' })));
  ok('vault op exposes public view only when requested', vPub.kind === 'kem-public' && !vPub.secretKey);
  setVaultResolver(null);

  // M-3: scanner accuracy & CBOM
  const critWithPqc = S(await r('pqc_scan', 'SSLv3 and ML-KEM-768 and AES-256-ECB and AES-256-CBC', {}, 'en'));
  ok('scanner caps score when critical exists (M-3)', /Score: (?:[0-4]\d|\d)\/100/.test(critWithPqc), critWithPqc.split('\n')[2]);
  ok('scanner detects AES-ECB', critWithPqc.includes('AES-ECB'));
  const emptyScan = S(await r('pqc_scan', 'hello world nothing here', {}, 'en'));
  ok('scanner N/A on empty input', emptyScan.includes('Score: N/A'));
  const cb = JSON.parse(S(await r('pqc_scan', SAMPLE_INVENTORY, { format: 'cbom' })));
  ok('cbom valid', cb.bomFormat === 'CycloneDX' && cb.components.length > 5, cb.components.length);
  const mlDsaComp = cb.components.find((c: { 'bom-ref': string }) => c['bom-ref'] === 'crypto:pqc-sig');
  ok('cbom classifies ML-DSA as signature (not kem)', mlDsaComp?.cryptoProperties?.algorithmProperties?.primitive === 'signature', mlDsaComp);

  // H-1 & M-2: secret redaction & strict deserialization
  const exported = serialize(
    [{ id: 'n1', type: 'chOp', position: { x: 0, y: 0 }, data: { kind: 'op', opId: 'aes_pass_encrypt', args: { pass: 'TOP-SECRET', iter: 600000 } } }],
    [],
    'en',
    { redactSecrets: true },
  );
  ok('serialize redacts secret args (H-1)', (exported.nodes[0].data as { args: Record<string, unknown> }).args.pass === '');
  const safeDeser = deserialize({
    app: 'cipherhood',
    version: 1,
    lang: 'en',
    nodes: [
      { id: 'bad1', type: 'chOp', position: { x: 0, y: 0 }, data: { kind: 'op', opId: 'constructor', args: {} } },
      { id: 'good1', type: 'chInput', position: { x: 1, y: 2 }, data: { kind: 'input', text: 'hi' } },
    ],
    edges: [{ id: 'e1', source: 'bad1', target: 'good1' }],
  });
  ok('deserialize drops unknown/proto ops & dangling edges (M-2)', safeDeser?.nodes.length === 1 && safeDeser.edges.length === 0, safeDeser);

  // V-1 & V-2: vault memo invalidation, stale runGraph abort, and non-destructive buffer handling
  let vaultPresent = true;
  setVaultResolver(async (id) => (vaultPresent && id === 'k_live' ? kpObj : null));
  const vNodes = [{ id: 'vk1', type: 'chOp', position: { x: 0, y: 0 }, data: { kind: 'op', opId: 'pqc_vault_key', args: { keyId: 'k_live', view: 'keypair' } } }];
  const g1 = await runGraph(vNodes, [], 'en');
  ok('V-1 vault node runs ok', g1?.vk1?.status === 'ok' && !!g1.vk1.bytes?.length);
  const capturedBytes = g1!.vk1.bytes!;
  clearNodeMemo('vk1');
  ok('V-2 clearNodeMemo does not corrupt shared Uint8Array in place', capturedBytes.some((b) => b !== 0));
  await runGraph(vNodes, [], 'en');
  vaultPresent = false;
  clearVaultMemo();
  const g2 = await runGraph(vNodes, [], 'en');
  ok('V-1 wiped vault key fails immediately after clearVaultMemo', g2?.vk1?.status === 'error', g2?.vk1?.status);
  setVaultResolver(null);

  // V-2: overlapping runGraph aborts earlier stale run cleanly
  const slowNodes = [
    { id: 'i1', type: 'chInput', position: { x: 0, y: 0 }, data: { kind: 'input', text: 'hello' } },
    { id: 'e1', type: 'chOp', position: { x: 1, y: 0 }, data: { kind: 'op', opId: 'aes_pass_encrypt', args: { pass: 'pw1', iter: 100000 } } },
  ];
  const pSlow = runGraph(slowNodes, [{ id: 'ed1', source: 'i1', target: 'e1' }], 'en');
  const pFast = runGraph([{ id: 'i1', type: 'chInput', position: { x: 0, y: 0 }, data: { kind: 'input', text: 'fast' } }], [], 'en');
  const [rSlow, rFast] = await Promise.all([pSlow, pFast]);
  ok('V-2 stale concurrent runGraph returns null', rSlow === null && rFast?.i1?.status === 'ok', { rSlow: rSlow !== null, rFast: rFast?.i1?.status });

  // V-4: sensitive Input nodes redacted on share/autosave while normal inputs preserved
  const pemPriv = '-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----';
  ok('V-4 looksLikeSecretText detects PEM private key', looksLikeSecretText(pemPriv));
  const redactedFlow = serialize(
    [
      { id: 'in_sec', type: 'chInput', position: { x: 0, y: 0 }, data: { kind: 'input', text: pemPriv } },
      { id: 'in_ok', type: 'chInput', position: { x: 0, y: 1 }, data: { kind: 'input', text: 'hello world' } },
    ],
    [],
    'en',
    { redactSecrets: true, redactSensitiveInputs: true },
  );
  ok(
    'V-4 sensitive input redacted, normal input kept',
    (redactedFlow.nodes[0].data as { text: string }).text === '' && (redactedFlow.nodes[1].data as { text: string }).text === 'hello world',
  );

  // Magic & search
  const layered = B.utf8(B.toBase64(B.utf8(B.toHex(B.utf8('flag{sayfarhood_layers}')))));
  const m = await magic(layered);
  ok('magic layered', m[0] && S(m[0].output) === 'flag{sayfarhood_layers}');
  const mk = await magic(T('lvpfh ;dt phg;'));
  ok('magic keyboard', mk[0] && S(mk[0].output) === 'مرحبا كيف حالك');
  ok('search ar', searchOps('قاعده')[0]?.id.includes('base64') || searchOps('base64')[0]?.id === 'to_base64');
  ok('search pqc', searchOps('كمي')[0]?.category === 'pqc');

  console.log(fails ? `\n${fails} FAILED` : '\nALL PASSED');
  if (fails) process.exit(1);
})();
