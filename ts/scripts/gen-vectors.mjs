// Regenerates ../vectors/v1.json from fixed, documented seeds. Output is deterministic:
// running it twice must produce byte-identical files (CI checks this).
import { writeFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import * as m from '../dist/index.js';

const te = new TextEncoder();
const derive = (label, len) => {
  // SHA-256 counter mode over an ASCII label: "mithril-pqc/vectors/v1/<label>/<counter>"
  const out = new Uint8Array(len);
  for (let i = 0, o = 0; o < len; i++) {
    const h = sha256(te.encode(`mithril-pqc/vectors/v1/${label}/${i}`));
    out.set(h.subarray(0, Math.min(32, len - o)), o);
    o += 32;
  }
  return out;
};
const hex = m.toHex;

const cases = [
  { name: 'empty-plaintext-empty-aad', pt: 0, aad: 0 },
  { name: 'short-text', ptText: 'hello, post-quantum world', aadText: 'mithril-pqc test vector' },
  { name: 'one-byte', pt: 1, aad: 1 },
  { name: 'block-minus-one', pt: 15, aad: 0 },
  { name: 'one-block', pt: 16, aad: 16 },
  { name: 'block-plus-one', pt: 17, aad: 33 },
  { name: 'secret-32', pt: 32, aadText: 'custody/protected-blob' },
  { name: 'kib', pt: 1024, aad: 64 },
  { name: 'utf8', ptText: '耐量子暗号のテストベクタ 🔐', aadText: 'ja' },
];

const vectors = [];
for (const c of cases) {
  const seed = derive(`${c.name}/secret-key`, 32);
  const eseed = derive(`${c.name}/eseed`, 64);
  const plaintext = c.ptText !== undefined ? te.encode(c.ptText) : derive(`${c.name}/plaintext`, c.pt);
  const aad = c.aadText !== undefined ? te.encode(c.aadText) : derive(`${c.name}/aad`, c.aad);
  const kp = m.generateKeyPair(seed);
  // Cross-check the X-Wing layer against noble's independent X-Wing preset.
  const ref = xwing.encapsulate(kp.publicKey, eseed);
  const mine = m.kemEncapsulateDeterministic(kp.publicKey, eseed);
  if (hex(ref.cipherText) !== hex(mine.kemCiphertext) || hex(ref.sharedSecret) !== hex(mine.sharedSecret))
    throw new Error('X-Wing mismatch with @noble/post-quantum ml_kem768_x25519');
  if (hex(xwing.keygen(seed).publicKey) !== hex(kp.publicKey)) throw new Error('keygen mismatch');
  const envelope = m.sealDeterministic(plaintext, aad, kp.publicKey, eseed);
  if (hex(m.open(envelope, aad, kp.secretKey)) !== hex(plaintext)) throw new Error('roundtrip');
  vectors.push({
    name: c.name,
    secret_key: hex(seed),
    public_key: hex(kp.publicKey),
    fingerprint: m.fingerprintHex(kp.publicKey),
    eseed: hex(eseed),
    kem_ciphertext: hex(mine.kemCiphertext),
    // ML-KEM-768 component shared secret, so implementations without deterministic ML-KEM
    // encapsulation can still check the rest of seal() byte for byte.
    mlkem_shared_secret: hex(ml_kem768.encapsulate(kp.publicKey.subarray(0, 1184), eseed.subarray(0, 32)).sharedSecret),
    kem_shared_secret: hex(mine.sharedSecret),
    plaintext: hex(plaintext),
    aad: hex(aad),
    envelope: hex(envelope),
    envelope_json: m.envelopeToJson(envelope),
  });
}

// ---------------------------------------------------------------- negative cases
const base = vectors[1];
const env = m.fromHex(base.envelope);
const mut = (f) => { const e = Uint8Array.from(env); f(e); return hex(e); };
const H = m.HEADER_LENGTH, K = m.KEM_CIPHERTEXT_LENGTH;
const negative = [
  { name: 'version-2', envelope: mut((e) => (e[0] = 0x02)), error: 'unsupported' },
  { name: 'version-0', envelope: mut((e) => (e[0] = 0x00)), error: 'unsupported' },
  { name: 'algorithm-2', envelope: mut((e) => (e[1] = 0x02)), error: 'unsupported' },
  { name: 'kid-flipped', envelope: mut((e) => (e[2] ^= 0x01)), error: 'key_mismatch' },
  { name: 'mlkem-ciphertext-flipped', envelope: mut((e) => (e[H + 10] ^= 0x01)), error: 'decrypt' },
  { name: 'x25519-ciphertext-flipped', envelope: mut((e) => (e[H + 1088 + 5] ^= 0x01)), error: 'decrypt' },
  { name: 'x25519-ciphertext-zero-point', envelope: mut((e) => e.fill(0, H + 1088, H + K)), error: 'decrypt' },
  { name: 'aead-ciphertext-flipped', envelope: mut((e) => (e[H + K] ^= 0x80)), error: 'decrypt' },
  { name: 'tag-flipped', envelope: mut((e) => (e[e.length - 1] ^= 0x01)), error: 'decrypt' },
  { name: 'truncated-below-minimum', envelope: hex(env.subarray(0, H + K + 15)), error: 'format' },
  { name: 'truncated-tag', envelope: hex(env.subarray(0, env.length - 1)), error: 'decrypt' },
  { name: 'trailing-byte', envelope: hex(Uint8Array.from([...env, 0])), error: 'decrypt' },
  { name: 'empty', envelope: '', error: 'format' },
  { name: 'header-only', envelope: hex(env.subarray(0, H)), error: 'format' },
  { name: 'wrong-aad', envelope: base.envelope, aad: hex(te.encode('another context')), error: 'decrypt' },
  { name: 'empty-aad-instead-of-aad', envelope: base.envelope, aad: '', error: 'decrypt' },
  { name: 'wrong-secret-key', envelope: base.envelope, secret_key: vectors[0].secret_key, error: 'key_mismatch' },
].map((n) => ({ secret_key: base.secret_key, aad: base.aad, ...n }));

const j = base.envelope_json;
const negativeJson = [
  { name: 'json-extra-member', json: JSON.stringify({ ...j, x: 1 }), error: 'format' },
  { name: 'json-missing-ct', json: JSON.stringify({ v: 1, alg: j.alg, kid: j.kid, enc: j.enc }), error: 'format' },
  { name: 'json-version-2', json: JSON.stringify({ ...j, v: 2 }), error: 'unsupported' },
  { name: 'json-version-string', json: JSON.stringify({ ...j, v: '1' }), error: 'unsupported' },
  { name: 'json-unknown-alg', json: JSON.stringify({ ...j, alg: 'mpqc1-xwing768-hkdfsha256-chacha20poly1305' }), error: 'unsupported' },
  { name: 'json-kid-uppercase', json: JSON.stringify({ ...j, kid: j.kid.toUpperCase() }), error: 'format' },
  { name: 'json-kid-short', json: JSON.stringify({ ...j, kid: j.kid.slice(2) }), error: 'format' },
  { name: 'json-enc-padded', json: JSON.stringify({ ...j, enc: j.enc + '=' }), error: 'format' },
  { name: 'json-enc-standard-base64', json: JSON.stringify({ ...j, enc: j.enc.replace(/-/g, '+').replace(/_/g, '/') }), error: j.enc.match(/[-_]/) ? 'format' : 'decrypt' },
  { name: 'json-ct-noncanonical-tail', json: JSON.stringify({ ...j, ct: noncanonical(j.ct) }), error: 'format' },
  { name: 'json-ct-tampered', json: JSON.stringify({ ...j, ct: tamperB64(j.ct) }), error: 'decrypt' },
  { name: 'json-not-object', json: '[]', error: 'format' },
  { name: 'json-invalid', json: '{"v":1,', error: 'format' },
].map((n) => ({ secret_key: base.secret_key, aad: base.aad, ...n }));

function noncanonical(s) {
  // Change the unused low bits of the final character: decodes to the same bytes but is not canonical.
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  if (s.length % 4 === 0) throw new Error('need a partial final quantum');
  const last = A.indexOf(s[s.length - 1]);
  return s.slice(0, -1) + A[last | 1 | (s.length % 4 === 2 ? 0x0f : 0x03)];
}
function tamperB64(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  return A[(A.indexOf(s[0]) + 1) % 64] + s.slice(1);
}

const pk = m.fromHex(base.public_key);
const badPk = (f) => { const p = Uint8Array.from(pk); f(p); return hex(p); };
const negativeSeal = [
  { name: 'public-key-too-short', public_key: hex(pk.subarray(0, 1215)), error: 'invalid_key' },
  { name: 'public-key-too-long', public_key: hex(Uint8Array.from([...pk, 0])), error: 'invalid_key' },
  { name: 'x25519-zero-point', public_key: badPk((p) => p.fill(0, 1184)), error: 'invalid_key' },
  { name: 'x25519-order-one-point', public_key: badPk((p) => { p.fill(0, 1184); p[1184] = 1; }), error: 'invalid_key' },
  { name: 'mlkem-coefficient-out-of-range', public_key: badPk((p) => p.fill(0xff, 0, 3)), error: 'invalid_key' },
];

const out = {
  spec: 'mithril-pqc SPEC.md',
  spec_version: m.SPEC_VERSION,
  version: m.VERSION,
  alg_id: m.ALG_ID,
  alg: m.ALG_NAME,
  generator: 'ts/scripts/gen-vectors.mjs (seeds: SHA-256 counter mode over "mithril-pqc/vectors/v1/<case>/<field>/<i>")',
  vectors,
  negative_open: negative,
  negative_open_json: negativeJson,
  negative_seal: negativeSeal,
};
// Self-check every negative case before writing.
for (const n of negative) {
  try { m.open(m.fromHex(n.envelope), m.fromHex(n.aad), m.fromHex(n.secret_key)); throw new Error('accepted ' + n.name); }
  catch (e) { if (e.code !== n.error) throw new Error(`${n.name}: got ${e.code ?? e.message}, want ${n.error}`); }
}
for (const n of negativeJson) {
  try { m.openJson(n.json, m.fromHex(n.aad), m.fromHex(n.secret_key)); throw new Error('accepted ' + n.name); }
  catch (e) { if (e.code !== n.error) throw new Error(`${n.name}: got ${e.code ?? e.message}, want ${n.error}`); }
}
for (const n of negativeSeal) {
  try { m.seal(new Uint8Array(1), new Uint8Array(0), m.fromHex(n.public_key)); throw new Error('accepted ' + n.name); }
  catch (e) { if (e.code !== n.error) throw new Error(`${n.name}: got ${e.code ?? e.message}, want ${n.error}`); }
}
writeFileSync(new URL('../../vectors/v1.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${vectors.length} vectors, ${negative.length + negativeJson.length + negativeSeal.length} negative cases`);
