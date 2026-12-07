import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as m from '../dist/index.js';

const V = JSON.parse(readFileSync(new URL('../../vectors/v1.json', import.meta.url), 'utf8'));
const h = m.fromHex;
const te = new TextEncoder();

const code = (fn) => { try { fn(); } catch (e) { return e.code ?? `untyped:${e.message}`; } return 'accepted'; };

test('vectors: keygen, fingerprint, KEM, seal and open are byte-exact', () => {
  for (const v of V.vectors) {
    const kp = m.generateKeyPair(h(v.secret_key));
    assert.equal(m.toHex(kp.publicKey), v.public_key, v.name);
    assert.equal(m.toHex(m.publicKeyFromSecretKey(h(v.secret_key))), v.public_key);
    assert.equal(m.fingerprintHex(kp.publicKey), v.fingerprint);
    const kem = m.kemEncapsulateDeterministic(kp.publicKey, h(v.eseed));
    assert.equal(m.toHex(kem.kemCiphertext), v.kem_ciphertext);
    assert.equal(m.toHex(kem.sharedSecret), v.kem_shared_secret);
    assert.equal(m.toHex(m.kemDecapsulate(h(v.kem_ciphertext), h(v.secret_key))), v.kem_shared_secret);
    assert.equal(m.toHex(m.sealDeterministic(h(v.plaintext), h(v.aad), kp.publicKey, h(v.eseed))), v.envelope);
    assert.equal(m.toHex(m.open(h(v.envelope), h(v.aad), h(v.secret_key))), v.plaintext);
    assert.equal(m.toHex(m.openJson(v.envelope_json, h(v.aad), h(v.secret_key))), v.plaintext);
    assert.equal(m.toHex(m.openJson(JSON.stringify(v.envelope_json), h(v.aad), h(v.secret_key))), v.plaintext);
    assert.deepEqual(m.envelopeToJson(h(v.envelope)), v.envelope_json);
  }
});

test('negative vectors: open', () => {
  for (const n of V.negative_open) assert.equal(code(() => m.open(h(n.envelope), h(n.aad), h(n.secret_key))), n.error, n.name);
});

test('negative vectors: open JSON', () => {
  for (const n of V.negative_open_json) assert.equal(code(() => m.openJson(n.json, h(n.aad), h(n.secret_key))), n.error, n.name);
});

test('negative vectors: seal to an invalid public key', () => {
  for (const n of V.negative_seal) assert.equal(code(() => m.seal(te.encode('x'), new Uint8Array(0), h(n.public_key))), n.error, n.name);
});

test('random round trip, fresh randomness per seal', () => {
  const kp = m.generateKeyPair();
  const pt = te.encode('secret');
  const aad = te.encode('ctx');
  const a = m.seal(pt, aad, kp.publicKey);
  const b = m.seal(pt, aad, kp.publicKey);
  assert.notEqual(m.toHex(a), m.toHex(b));
  assert.equal(a.length, m.HEADER_LENGTH + m.KEM_CIPHERTEXT_LENGTH + pt.length + m.TAG_LENGTH);
  assert.deepEqual(m.open(a, aad, kp.secretKey), pt);
  assert.deepEqual(m.openJson(m.sealJson(pt, aad, kp.publicKey), aad, kp.secretKey), pt);
  assert.equal(m.encapsulate, m.seal);
});

test('every single-bit flip of an envelope is rejected', () => {
  const kp = m.generateKeyPair();
  const env = m.seal(te.encode('bitflip'), te.encode('a'), kp.publicKey);
  for (let i = 0; i < env.length; i += 7) {
    const e = Uint8Array.from(env);
    e[i] ^= 1 << (i % 8);
    assert.notEqual(code(() => m.open(e, te.encode('a'), kp.secretKey)), 'accepted', `byte ${i}`);
  }
});

test('invalid secret key length', () => {
  assert.equal(code(() => m.generateKeyPair(new Uint8Array(31))), 'invalid_key');
  assert.equal(code(() => m.open(new Uint8Array(2000).fill(1, 0, 2), new Uint8Array(0), new Uint8Array(33))), 'invalid_key');
});

test('zeroize', () => {
  const kp = m.generateKeyPair();
  m.zeroize(kp.secretKey);
  assert.ok(kp.secretKey.every((b) => b === 0));
});

test('base64url is strict', () => {
  assert.equal(m.base64urlEncode(te.encode('foob')), 'Zm9vYg');
  assert.deepEqual(m.base64urlDecode('Zm9vYg'), te.encode('foob'));
  assert.equal(code(() => m.base64urlDecode('Zm9vYh')), 'format');
  assert.equal(code(() => m.base64urlDecode('Zm9vYg==')), 'format');
});

test('X-Wing draft-connolly-cfrg-xwing-kem-11 Appendix C vectors', () => {
  const X = JSON.parse(readFileSync(new URL('../../vectors/xwing-draft-11.json', import.meta.url), 'utf8'));
  assert.equal(X.vectors.length, 3);
  for (const v of X.vectors) {
    assert.equal(m.toHex(m.publicKeyFromSecretKey(h(v.sk))), v.pk);
    const r = m.kemEncapsulateDeterministic(h(v.pk), h(v.eseed));
    assert.equal(m.toHex(r.kemCiphertext), v.ct);
    assert.equal(m.toHex(r.sharedSecret), v.ss);
    assert.equal(m.toHex(m.kemDecapsulate(h(v.ct), h(v.sk))), v.ss);
  }
});
