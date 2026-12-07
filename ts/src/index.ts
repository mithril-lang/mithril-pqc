/*! mithril-pqc - Apache-2.0 OR MIT */
/**
 * mithril-pqc v1: hybrid post-quantum envelope encryption.
 *
 *   KEM  : X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner), draft-connolly-cfrg-xwing-kem
 *   KDF  : HKDF-SHA-256 with mithril-pqc domain-separation labels
 *   AEAD : AES-256-GCM, key and nonce derived per envelope
 *
 * See SPEC.md in the repository root. This module composes vetted primitives from
 * the noble libraries; it does not implement any primitive itself.
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';

export const SPEC_VERSION = '1.0.0';
export const VERSION = 0x01;
export const ALG_ID = 0x01;
export const ALG_NAME = 'mpqc1-xwing768-hkdfsha256-aes256gcm';

export const SECRET_KEY_LENGTH = 32;
export const PUBLIC_KEY_LENGTH = 1216; // ML-KEM-768 ek (1184) || X25519 pk (32)
export const KEM_CIPHERTEXT_LENGTH = 1120; // ML-KEM-768 ct (1088) || X25519 ct (32)
export const KID_LENGTH = 16;
export const HEADER_LENGTH = 2 + KID_LENGTH;
export const TAG_LENGTH = 16;
export const MAX_PLAINTEXT_LENGTH = 2 ** 30;
export const MAX_AAD_LENGTH = 2 ** 30;

const enc = new TextEncoder();
const XWING_LABEL = Uint8Array.from([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]); // "\.//^\"
const HKDF_SALT = enc.encode('mithril-pqc/v1/hkdf-salt');
const HKDF_INFO = enc.encode('mithril-pqc/v1/aead-key-nonce');
const FP_LABEL = enc.encode('mithril-pqc/v1/fingerprint');

export type ErrorCode = 'format' | 'unsupported' | 'key_mismatch' | 'decrypt' | 'invalid_key' | 'limit';

/** Every failure raised by this library. `code` is stable across languages (SPEC.md §9). */
export class MpqcError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = 'MpqcError';
    this.code = code;
  }
}

export interface KeyPair {
  /** 32-byte X-Wing decapsulation seed. Keep secret; call zeroize() when done. */
  secretKey: Uint8Array;
  /** 1216-byte X-Wing encapsulation key. */
  publicKey: Uint8Array;
}

/** Overwrite a buffer with zeros. JavaScript cannot guarantee no other copies exist. */
export function zeroize(buf: Uint8Array | undefined): void {
  if (buf) buf.fill(0);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function isAllZero(b: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < b.length; i++) acc |= b[i]!;
  return acc === 0;
}

function bytes(x: unknown, name: string): Uint8Array {
  if (!(x instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  return x;
}

interface Expanded {
  dkM: Uint8Array;
  pkM: Uint8Array;
  skX: Uint8Array;
  pkX: Uint8Array;
}

function expand(secretKey: Uint8Array): Expanded {
  bytes(secretKey, 'secretKey');
  if (secretKey.length !== SECRET_KEY_LENGTH) throw new MpqcError('invalid_key', 'secret key must be 32 bytes');
  const expanded = shake256(secretKey, { dkLen: 96 });
  const { secretKey: dkM, publicKey: pkM } = ml_kem768.keygen(expanded.subarray(0, 64));
  const skX = expanded.slice(64, 96);
  const pkX = x25519.getPublicKey(skX);
  zeroize(expanded);
  return { dkM, pkM, skX, pkX };
}

/** Generate a key pair. `seed` (32 bytes) is for tests and key escrow; omit it to use the CSPRNG. */
export function generateKeyPair(seed?: Uint8Array): KeyPair {
  const secretKey = seed === undefined ? randomBytes(SECRET_KEY_LENGTH) : Uint8Array.from(bytes(seed, 'seed'));
  const e = expand(secretKey);
  const publicKey = concat(e.pkM, e.pkX);
  zeroize(e.dkM);
  zeroize(e.skX);
  return { secretKey, publicKey };
}

/** Derive the public key from a 32-byte secret key. */
export function publicKeyFromSecretKey(secretKey: Uint8Array): Uint8Array {
  const e = expand(secretKey);
  const pk = concat(e.pkM, e.pkX);
  zeroize(e.dkM);
  zeroize(e.skX);
  return pk;
}

function checkPublicKey(pk: Uint8Array): void {
  bytes(pk, 'publicKey');
  if (pk.length !== PUBLIC_KEY_LENGTH) throw new MpqcError('invalid_key', 'public key must be 1216 bytes');
}

/** 32-byte SHA-256 fingerprint of a public key (SPEC.md §6). */
export function fingerprint(publicKey: Uint8Array): Uint8Array {
  checkPublicKey(publicKey);
  return sha256(concat(FP_LABEL, publicKey));
}

/** Lower-case hex fingerprint, convenient for logs and key ids. */
export function fingerprintHex(publicKey: Uint8Array): string {
  return toHex(fingerprint(publicKey));
}

function combiner(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Uint8Array {
  return sha3_256(concat(ssM, ssX, ctX, pkX, XWING_LABEL));
}

function deriveKeyNonce(ss: Uint8Array, header: Uint8Array): { key: Uint8Array; nonce: Uint8Array; okm: Uint8Array } {
  const okm = hkdf(sha256, ss, HKDF_SALT, concat(HKDF_INFO, header), 44);
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32, 44), okm };
}

// ---------------------------------------------------------------- X-Wing KEM layer (SPEC.md §3)

export interface KemResult {
  /** 1120-byte X-Wing ciphertext: ML-KEM-768 ct || X25519 ephemeral public key. */
  kemCiphertext: Uint8Array;
  /** 32-byte X-Wing shared secret. Zeroize after use. */
  sharedSecret: Uint8Array;
}

/** X-Wing EncapsulateDerand. FOR TEST VECTORS ONLY: `eseed` must never repeat. */
export function kemEncapsulateDeterministic(recipientPublicKey: Uint8Array, eseed: Uint8Array): KemResult {
  checkPublicKey(recipientPublicKey);
  bytes(eseed, 'eseed');
  if (eseed.length !== 64) throw new TypeError('eseed must be 64 bytes');
  const pkM = recipientPublicKey.subarray(0, 1184);
  const pkX = recipientPublicKey.subarray(1184, 1216);
  let ctM: Uint8Array;
  let ssM: Uint8Array;
  try {
    const r = ml_kem768.encapsulate(pkM, eseed.subarray(0, 32));
    ctM = r.cipherText;
    ssM = r.sharedSecret;
  } catch {
    throw new MpqcError('invalid_key', 'ML-KEM encapsulation key check failed');
  }
  const ekX = eseed.slice(32, 64);
  const ctX = x25519.getPublicKey(ekX);
  let ssX: Uint8Array;
  try {
    ssX = x25519.getSharedSecret(ekX, pkX);
  } catch {
    ssX = new Uint8Array(32);
  }
  zeroize(ekX);
  if (isAllZero(ssX)) {
    zeroize(ssM);
    throw new MpqcError('invalid_key', 'X25519 public key is low order');
  }
  const sharedSecret = combiner(ssM, ssX, ctX, pkX);
  zeroize(ssM);
  zeroize(ssX);
  return { kemCiphertext: concat(ctM, ctX), sharedSecret };
}

/** X-Wing Encapsulate with fresh randomness. Most callers want seal() instead. */
export function kemEncapsulate(recipientPublicKey: Uint8Array): KemResult {
  const eseed = randomBytes(64);
  try {
    return kemEncapsulateDeterministic(recipientPublicKey, eseed);
  } finally {
    zeroize(eseed);
  }
}

function decapsulateExpanded(kemCt: Uint8Array, e: Expanded): Uint8Array {
  const ctM = kemCt.subarray(0, 1088);
  const ctX = kemCt.subarray(1088, 1120);
  const ssM = ml_kem768.decapsulate(ctM, e.dkM);
  let ssX: Uint8Array;
  try {
    ssX = x25519.getSharedSecret(e.skX, ctX);
  } catch {
    ssX = new Uint8Array(32);
  }
  if (isAllZero(ssX)) {
    zeroize(ssM);
    throw new MpqcError('decrypt', 'decryption failed');
  }
  const ss = combiner(ssM, ssX, ctX, e.pkX);
  zeroize(ssM);
  zeroize(ssX);
  return ss;
}

/** X-Wing Decapsulate. Returns the 32-byte shared secret. */
export function kemDecapsulate(kemCiphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
  bytes(kemCiphertext, 'kemCiphertext');
  if (kemCiphertext.length !== KEM_CIPHERTEXT_LENGTH) throw new MpqcError('format', 'KEM ciphertext must be 1120 bytes');
  const e = expand(secretKey);
  try {
    return decapsulateExpanded(kemCiphertext, e);
  } finally {
    zeroize(e.dkM);
    zeroize(e.skX);
  }
}

function header(kid: Uint8Array): Uint8Array {
  const h = new Uint8Array(HEADER_LENGTH);
  h[0] = VERSION;
  h[1] = ALG_ID;
  h.set(kid, 2);
  return h;
}

/**
 * Seal with caller-supplied encapsulation randomness (64 bytes: 32 ML-KEM coins || 32-byte
 * X25519 ephemeral secret). FOR TEST VECTORS ONLY: reusing `eseed` destroys security.
 */
export function sealDeterministic(
  plaintext: Uint8Array,
  aad: Uint8Array,
  recipientPublicKey: Uint8Array,
  eseed: Uint8Array,
): Uint8Array {
  bytes(plaintext, 'plaintext');
  bytes(aad, 'aad');
  bytes(eseed, 'eseed');
  checkPublicKey(recipientPublicKey);
  if (eseed.length !== 64) throw new TypeError('eseed must be 64 bytes');
  if (plaintext.length > MAX_PLAINTEXT_LENGTH) throw new MpqcError('limit', 'plaintext too long');
  if (aad.length > MAX_AAD_LENGTH) throw new MpqcError('limit', 'aad too long');

  const { kemCiphertext: kemCt, sharedSecret: ss } = kemEncapsulateDeterministic(recipientPublicKey, eseed);
  const h = header(fingerprint(recipientPublicKey).subarray(0, KID_LENGTH));
  const { key, nonce, okm } = deriveKeyNonce(ss, h);
  zeroize(ss);
  const ct = gcm(key, nonce, concat(h, kemCt, aad)).encrypt(plaintext);
  zeroize(okm);
  return concat(h, kemCt, ct);
}

/** Encrypt `plaintext` to `recipientPublicKey`, binding `aad` (not stored in the envelope). */
export function seal(plaintext: Uint8Array, aad: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
  const eseed = randomBytes(64);
  try {
    return sealDeterministic(plaintext, aad, recipientPublicKey, eseed);
  } finally {
    zeroize(eseed);
  }
}

/** Alias of `seal`, matching the name used by KEM-style APIs. */
export const encapsulate = seal;

/** Decrypt an envelope produced by `seal` in any mithril-pqc implementation. */
export function open(envelope: Uint8Array, aad: Uint8Array, secretKey: Uint8Array): Uint8Array {
  bytes(envelope, 'envelope');
  bytes(aad, 'aad');
  if (envelope.length < 2) throw new MpqcError('format', 'envelope too short');
  if (envelope[0] !== VERSION) throw new MpqcError('unsupported', `unsupported version ${envelope[0]}`);
  if (envelope[1] !== ALG_ID) throw new MpqcError('unsupported', `unsupported algorithm ${envelope[1]}`);
  if (envelope.length < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH)
    throw new MpqcError('format', 'envelope too short');
  if (envelope.length > HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + MAX_PLAINTEXT_LENGTH + TAG_LENGTH)
    throw new MpqcError('limit', 'envelope too long');
  if (aad.length > MAX_AAD_LENGTH) throw new MpqcError('limit', 'aad too long');

  const e = expand(secretKey);
  try {
    const pk = concat(e.pkM, e.pkX);
    const h = envelope.subarray(0, HEADER_LENGTH);
    const kid = fingerprint(pk).subarray(0, KID_LENGTH);
    let diff = 0;
    for (let i = 0; i < KID_LENGTH; i++) diff |= kid[i]! ^ h[2 + i]!;
    if (diff !== 0) throw new MpqcError('key_mismatch', 'envelope is addressed to a different key');

    const kemCt = envelope.subarray(HEADER_LENGTH, HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH);
    const ss = decapsulateExpanded(kemCt, e);
    const { key, nonce, okm } = deriveKeyNonce(ss, h);
    zeroize(ss);
    try {
      return gcm(key, nonce, concat(h, kemCt, aad)).decrypt(envelope.subarray(HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH));
    } catch {
      throw new MpqcError('decrypt', 'decryption failed');
    } finally {
      zeroize(okm);
    }
  } finally {
    zeroize(e.dkM);
    zeroize(e.skX);
  }
}

/** Alias of `open`. */
export const decapsulate = open;

// ---------------------------------------------------------------- JSON form (SPEC.md §5.2)

export interface JsonEnvelope {
  v: 1;
  alg: typeof ALG_NAME;
  kid: string;
  enc: string;
  ct: string;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function base64urlEncode(b: Uint8Array): string {
  let s = '';
  let i = 0;
  for (; i + 2 < b.length; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!;
  }
  const rem = b.length - i;
  if (rem === 1) {
    const n = b[i]! << 16;
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]!;
  } else if (rem === 2) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8);
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]!;
  }
  return s;
}

/** Strict, canonical base64url without padding. */
export function base64urlDecode(s: string): Uint8Array {
  if (typeof s !== 'string' || s.length % 4 === 1 || !/^[A-Za-z0-9_-]*$/.test(s))
    throw new MpqcError('format', 'invalid base64url');
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const c = s.slice(i, i + 4);
    let n = 0;
    for (let j = 0; j < 4; j++) n = (n << 6) | (j < c.length ? B64.indexOf(c[j]!) : 0);
    out[o++] = (n >> 16) & 255;
    if (c.length > 2) out[o++] = (n >> 8) & 255;
    if (c.length > 3) out[o++] = n & 255;
  }
  const res = out.subarray(0, o);
  if (base64urlEncode(res) !== s) throw new MpqcError('format', 'non-canonical base64url');
  return res;
}

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function fromHex(s: string): Uint8Array {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) throw new MpqcError('format', 'invalid hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** Convert a binary envelope to its JSON object form. */
export function envelopeToJson(envelope: Uint8Array): JsonEnvelope {
  bytes(envelope, 'envelope');
  if (envelope.length < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH) throw new MpqcError('format', 'envelope too short');
  if (envelope[0] !== VERSION || envelope[1] !== ALG_ID) throw new MpqcError('unsupported', 'unsupported envelope');
  return {
    v: 1,
    alg: ALG_NAME,
    kid: toHex(envelope.subarray(2, HEADER_LENGTH)),
    enc: base64urlEncode(envelope.subarray(HEADER_LENGTH, HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH)),
    ct: base64urlEncode(envelope.subarray(HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH)),
  };
}

/** Convert a JSON envelope (object or string) back to binary. Strict: exactly the five members. */
export function envelopeFromJson(json: JsonEnvelope | string): Uint8Array {
  let o: unknown;
  if (typeof json === 'string') {
    try {
      o = JSON.parse(json);
    } catch {
      throw new MpqcError('format', 'invalid JSON');
    }
  } else o = json;
  if (typeof o !== 'object' || o === null || Array.isArray(o)) throw new MpqcError('format', 'JSON envelope must be an object');
  const r = o as Record<string, unknown>;
  const keys = Object.keys(r).sort().join(',');
  if (keys !== 'alg,ct,enc,kid,v') throw new MpqcError('format', 'JSON envelope must have exactly v, alg, kid, enc, ct');
  if (r.v !== 1) throw new MpqcError('unsupported', 'unsupported version');
  if (r.alg !== ALG_NAME) throw new MpqcError('unsupported', 'unsupported algorithm');
  if (typeof r.kid !== 'string' || r.kid.length !== 2 * KID_LENGTH) throw new MpqcError('format', 'invalid kid');
  const kid = fromHex(r.kid);
  const kemCt = base64urlDecode(r.enc as string);
  if (kemCt.length !== KEM_CIPHERTEXT_LENGTH) throw new MpqcError('format', 'invalid enc length');
  const ct = base64urlDecode(r.ct as string);
  if (ct.length < TAG_LENGTH) throw new MpqcError('format', 'ct too short');
  return concat(header(kid), kemCt, ct);
}

/** seal() and return the JSON string form. */
export function sealJson(plaintext: Uint8Array, aad: Uint8Array, recipientPublicKey: Uint8Array): string {
  return JSON.stringify(envelopeToJson(seal(plaintext, aad, recipientPublicKey)));
}

/** open() a JSON envelope (string or object). */
export function openJson(json: JsonEnvelope | string, aad: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return open(envelopeFromJson(json), aad, secretKey);
}
