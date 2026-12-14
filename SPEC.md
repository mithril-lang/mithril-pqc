# mithril-pqc envelope specification

<!-- ontology-document: doc-spec -->

**Spec version 1.0.0** · wire version `0x01` · algorithm `0x01` (`mpqc1-xwing768-hkdfsha256-aes256gcm`)

This document defines one hybrid public-key encryption envelope and how to build it from
standard primitives. The TypeScript, Rust, Python and Java packages in this repository implement
it, and the files in [`vectors/`](vectors/) pin its exact bytes.

> **Not audited.** Neither this specification nor its implementations have had an independent
> security review. See [§12](#12-audit-status).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 / RFC 8174.

## 1. Overview

```
seal(plaintext, aad, pk):
  (kem_ct, ss)   = X-Wing.Encapsulate(pk)                         §3
  header         = 0x01 || 0x01 || kid(pk)                        §5, §6
  key || nonce   = HKDF-SHA-256(ss, salt, info || header, 44)     §4
  ct || tag      = AES-256-GCM(key, nonce, plaintext,
                               aad = header || kem_ct || aad)     §4
  return header || kem_ct || ct || tag
```

* A fresh KEM encapsulation is made for **every** envelope, so every envelope has its own AES
  key and nonce. There is no session state and no key or nonce reuse to manage.
* The application's `aad` is authenticated but **not stored**: the caller must present the
  same bytes to `open`.
* The secret key is the 32-byte X-Wing seed, and the public key is the 1216-byte X-Wing
  encapsulation key.

## 2. Primitives

| Purpose | Primitive | Reference |
|---|---|---|
| Post-quantum KEM | ML-KEM-768 | FIPS 203 |
| Classical KEM | X25519 | RFC 7748 |
| KEM combiner | SHA3-256 | FIPS 202 |
| Seed expansion | SHAKE256 | FIPS 202 |
| KDF | HKDF-SHA-256 | RFC 5869 |
| AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag | NIST SP 800-38D |
| Fingerprint | SHA-256 | FIPS 180-4 |

Implementations MUST take every primitive from a maintained cryptographic library. None is
implemented in this repository.

## 3. KEM: X-Wing

The KEM is **X-Wing as specified in [draft-connolly-cfrg-xwing-kem-11]** (September 2026),
§5.2–§5.5, unchanged:

```
expandDecapsulationKey(sk):              # sk: 32 bytes
  expanded = SHAKE256(sk, 96 bytes)
  (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
  sk_X = expanded[64:96]
  pk_X = X25519(sk_X, 9)
pk = pk_M (1184) || pk_X (32)            # 1216 bytes

EncapsulateDerand(pk, eseed):            # eseed: 64 random bytes
  ek_X = eseed[32:64];  ct_X = X25519(ek_X, 9);  ss_X = X25519(ek_X, pk_X)
  (ss_M, ct_M) = ML-KEM-768.Encaps_internal(pk_M, m = eseed[0:32])
  ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")   # label hex 5c2e2f2f5e5c
  ct = ct_M (1088) || ct_X (32)          # 1120 bytes

Decapsulate(ct, sk):
  ss_M = ML-KEM-768.Decaps(sk_M, ct_M); ss_X = X25519(sk_X, ct_X)
  ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
```

`vectors/xwing-draft-11.json` holds the draft's Appendix C vectors. All four implementations
pass them; Python checks key generation and decapsulation only (see §12).

### 3.1 Where mithril-pqc is stricter than X-Wing

| # | Rule | X-Wing draft-11 |
|---|---|---|
| K1 | `seal` MUST run the FIPS 203 §7.2 encapsulation-key check on `pk_M` (modulus check) and fail with `invalid_key`. | "may raise an error" |
| K2 | If the X25519 output `ss_X` is all zero (that is, `pk_X` or `ct_X` is a low-order point), `seal` fails with `invalid_key` and `open` fails with `decrypt`. | No check |

Neither rule changes the result for honestly generated keys and ciphertexts. K2 exists because
the X25519 APIs of BouncyCastle, OpenSSL and noble already refuse an all-zero result. Requiring
every implementation to refuse it keeps their behaviour identical.

### 3.2 Relation to other drafts

* X-Wing is the ML-KEM-768 + X25519 hybrid in the style that [draft-irtf-cfrg-hybrid-kems]
  (revision 12) generalises. mithril-pqc implements X-Wing directly and claims no conformance
  to the generic framework's other combiners or identifiers.
* This envelope is **not** HPKE (RFC 9180). It is a fixed single-shot construction with a
  smaller surface: one KEM, one KDF and one AEAD, with no modes, PSKs or exporters.

## 4. Key schedule and AEAD

```
salt   = "mithril-pqc/v1/hkdf-salt"                    (24 ASCII bytes)
info   = "mithril-pqc/v1/aead-key-nonce" || header     (29 + 18 bytes)
okm    = HKDF-SHA-256(IKM = ss, salt, info, L = 44)
key    = okm[0:32]
nonce  = okm[32:44]
gcm_aad = header || kem_ct || aad
ct||tag = AES-256-GCM-Encrypt(key, nonce, gcm_aad, plaintext)
```

* **Domain separation.** Every label begins with `mithril-pqc/v1/`, and the labels for different
  purposes never collide (`hkdf-salt`, `aead-key-nonce`, `fingerprint`). The header (version,
  algorithm and kid) is mixed into the key derivation. A future version or algorithm therefore
  derives unrelated keys even from the same `ss`.
* **Nonce handling.** The nonce is derived, never random and never a counter. Each
  `(key, nonce)` pair comes from a fresh 32-byte KEM secret, so the pair is used for exactly
  one encryption. No caller-visible nonce exists, and none can be misused.
* **AAD binding.** `gcm_aad` authenticates the header and the full KEM ciphertext in addition
  to the caller's `aad`. The header and `kem_ct` have fixed lengths, so the concatenation is
  unambiguous without length prefixes.

## 5. Envelope

### 5.1 Binary form

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `alg` = `0x01` (X-Wing / HKDF-SHA-256 / AES-256-GCM) |
| 2 | 16 | `kid` = first 16 bytes of `fingerprint(pk)` (§6) |
| 18 | 1120 | `kem_ct` = X-Wing ciphertext (`ct_M` ‖ `ct_X`) |
| 1138 | n + 16 | AES-GCM ciphertext ‖ 16-byte tag |

`header` = bytes 0–17. The total length is `1154 + len(plaintext)`.

### 5.2 JSON form

The JSON form is a JSON object with **exactly** these five members:

```json
{"v":1,"alg":"mpqc1-xwing768-hkdfsha256-aes256gcm","kid":"<32 lower-case hex>",
 "enc":"<base64url kem_ct>","ct":"<base64url ciphertext||tag>"}
```

* base64url follows RFC 4648 §5 **without padding**, and MUST be canonical: the unused low bits
  of the last character are zero, so re-encoding the decoded value gives the same string.
* `v` MUST be the JSON number `1`. `alg` MUST be the exact string shown. Any other value of
  either is `unsupported`.
* An extra or missing member, or a member of the wrong type, is `format`. Implementations
  SHOULD reject duplicate member names. Rust, Python and Java reject them; the TypeScript
  package uses `JSON.parse`, which keeps the last duplicate.
* The JSON form converts to the binary form losslessly. `open_json` is `open(binary(json))`.

### 5.3 Versioning

`version` changes only when the layout changes, and `alg` changes when any primitive or label
changes. A decoder MUST reject any `version` or `alg` it does not implement, and MUST NOT
attempt to decrypt such an envelope. There is no algorithm negotiation: the recipient's key
type determines the algorithm.

## 6. Keys

| Item | Encoding |
|---|---|
| Secret key | 32 raw bytes: the X-Wing seed `sk`. All other secret material is re-derived from it. |
| Public key | 1216 raw bytes: `pk_M ‖ pk_X`. |
| Fingerprint | `SHA-256("mithril-pqc/v1/fingerprint" ‖ pk)`, 32 bytes, shown as lower-case hex. |
| Key id (`kid`) | `fingerprint[0:16]`. |

Text encodings for keys, such as hex, base64url or PEM, are left to the application. Raw bytes
are the interoperable form. `open` recomputes the `kid` from the secret key and compares it in
constant time before decapsulating, which gives a clear `key_mismatch` error instead of a
generic decryption failure. The `kid` is not secret. It reveals which public key an envelope is
addressed to, and so links envelopes sent to the same recipient.

## 7. Operations

```
open(envelope, aad, sk):
  1. len < 2                                         -> format
  2. version != 0x01 or alg != 0x01                  -> unsupported
  3. len < 1154                                      -> format
  4. len > 1154 + 2^30, or len(aad) > 2^30           -> limit
  5. len(sk) != 32                                   -> invalid_key
  6. kid(publicKey(sk)) != envelope[2:18]  (const.)  -> key_mismatch
  7. ss = X-Wing.Decapsulate(kem_ct, sk); ss_X == 0  -> decrypt
  8. derive key, nonce; AES-GCM decrypt              -> decrypt on tag failure
```

`seal` rejects a public key whose length is not 1216 bytes, or that fails K1 or K2, with
`invalid_key`. It rejects a plaintext or `aad` longer than 2^30 bytes with `limit`.

ML-KEM decapsulation never fails: it uses implicit rejection. A tampered `ct_M` therefore
surfaces as `decrypt` at the AEAD step.

## 8. Misuse limits

| Limit | Value | Reason |
|---|---|---|
| Plaintext per envelope | ≤ 2^30 bytes (1 GiB) | Far below the GCM limit (2^36 − 32 bytes). Bounds memory, since `open` is not streaming. |
| AAD per envelope | ≤ 2^30 bytes | Same reason. |
| Envelopes per public key | No protocol limit | Each envelope uses a fresh KEM secret. ML-KEM-768 and X25519 have no practical per-key query limit. Rotate keys by policy, not for cryptographic wear-out. |
| `eseed` / deterministic APIs | Tests only | `sealDeterministic` and `kemEncapsulateDeterministic` with a repeated `eseed` reuse the AES key and nonce. That reveals the XOR of plaintexts and allows forgeries. |

Applications MUST NOT:

* use the envelope as a signature. Anyone who has `pk` can create an envelope, so the envelope
  authenticates nothing about the sender. Sign separately if the sender matters.
* assume `aad` is stored or recoverable. Store it yourself, or derive it from context, for
  example a record id.
* treat `kid` equality as proof of a key match. `kid` is 128 bits and serves only for routing
  and error reporting.

## 9. Error codes

Every implementation reports these codes, and the negative vectors in `vectors/v1.json` assert
them.

| Code | Meaning |
|---|---|
| `format` | Malformed envelope, JSON or encoding. |
| `unsupported` | Unknown `version` or `alg`, including in JSON. |
| `key_mismatch` | The envelope's `kid` does not match the secret key. |
| `decrypt` | Authentication failed: tampering, a wrong `aad`, or a low-order `ct_X`. |
| `invalid_key` | Wrong key length, a failed ML-KEM key check, or a low-order X25519 key. |
| `limit` | Size limit exceeded. |

The cases inside `decrypt` are deliberately indistinguishable.

## 10. Threat model

**In scope**

* An attacker who records envelopes today and later has a cryptographically relevant quantum
  computer ("harvest now, decrypt later"). Confidentiality holds while ML-KEM-768 is secure.
* A classical attacker who breaks ML-KEM-768. Confidentiality still holds while X25519 is
  secure, because the X-Wing combiner hashes both shared secrets.
* An active attacker who modifies, truncates, extends, re-labels (version, algorithm or kid)
  or re-targets envelopes, or who swaps the `aad`. Every such change is rejected (IND-CCA2
  plus INT-CTXT of the composition).
* Malformed or malicious public keys passed to `seal` (K1, K2).

**Out of scope**

* Sender authentication: see §8.
* Side channels below the library APIs. The underlying libraries aim for constant-time
  operation, but JavaScript, Python and JVM runtimes give no guarantees.
* Memory disclosure. Zeroization is best effort: Rust zeroizes on drop; Java and Python clear
  the buffers they own; JavaScript clears the arrays it allocates. Garbage-collected runtimes
  may keep copies.
* Compromise of the recipient's secret key. There is no forward secrecy for stored envelopes,
  so anyone who obtains `sk` can open every envelope sent to it.
* Replay. An envelope opens as often as it is presented. Bind freshness through `aad` if
  needed.
* Traffic analysis: envelope length reveals plaintext length, and `kid` reveals the recipient.

## 11. Test vectors

* `vectors/v1.json` is generated by `ts/scripts/gen-vectors.mjs` from documented seeds
  (SHA-256 counter mode over `mithril-pqc/vectors/v1/<case>/<field>/<i>`). CI regenerates it
  and fails on any byte difference. It contains:
  * 9 positive vectors: `secret_key`, `public_key`, `fingerprint`, `eseed`, `kem_ciphertext`,
    `mlkem_shared_secret`, `kem_shared_secret`, `plaintext`, `aad`, `envelope`, `envelope_json`.
  * 17 `negative_open`, 13 `negative_open_json` and 5 `negative_seal` cases, each with the
    expected error code.
* The generator cross-checks every vector against the independent X-Wing implementation in
  `@noble/post-quantum` (`ml_kem768_x25519`) before writing.
* `vectors/xwing-draft-11.json` contains the X-Wing draft's own vectors.
* The CI interop matrix (see `interop/README.md`) has each language seal fresh random envelopes
  that every other language must open.

## 12. Audit status

**mithril-pqc itself has not been audited**, and neither this specification nor any
implementation has had a third-party review. Use it at your own risk, and pin versions. The
table below records what each implementation's upstream libraries publicly state, as of
December 2026.

| Language | Library (version) | Used for | Public audit status |
|---|---|---|---|
| TypeScript | `@noble/post-quantum` 0.7.1 | ML-KEM-768 | **Not independently audited.** Self-audited by its author at 0.6.1 (Apr 2026), according to its README. |
| | `@noble/curves` 2.4.0 | X25519 | Audited by Trail of Bits at 2.3.0 (Aug 2026, full scope), and by Cure53 at 1.6.0 (Sep 2024, including the montgomery module). |
| | `@noble/hashes` 2.4.0 | SHA-2, SHA-3, SHAKE, HKDF | Audited by Cure53 at 1.0.0 (Jan 2022). |
| | `@noble/ciphers` 2.4.0 | AES-GCM | Audited by Cure53 at 1.0.0 (Sep 2024, full scope). |
| Rust | `ml-kem` 0.3.4 (RustCrypto) | ML-KEM-768 | **"Never been independently audited"**, according to its README. |
| | `x25519-dalek` 3 / `curve25519-dalek` 5 | X25519 | curve25519-dalek had a Quarkslab audit of an earlier version. 5.x is not separately audited. |
| | `aes-gcm` 0.11 | AES-GCM | NCC Group reviewed an earlier version (2020) and made no significant findings. |
| | `sha2`, `sha3`, `shake`, `hkdf` | Hashes, KDF | No published audit known. |
| Python | `cryptography` ≥ 51.0.1 (PyCA) | ML-KEM-768, X25519, HKDF, AES-GCM | Primitives run in the OpenSSL that the wheels bundle, which is OpenSSL 3.5 or later for ML-KEM. We know of no public third-party audit that covers OpenSSL's ML-KEM. |
| | `hashlib` | SHA3-256, SHAKE256, SHA-256 | CPython standard library (OpenSSL or HACL\*). |
| Java | BouncyCastle `bcprov-jdk18on` 1.87 | ML-KEM-768, X25519, SHA-3, SHAKE, HKDF | We know of no public third-party audit of these classes. BC's FIPS-certified module is a separate product (`bc-fips`) and is not used. |
| | JCA `AES/GCM/NoPadding` (JDK) | AES-GCM | JDK provider. |

**Library choices**

* **Rust: RustCrypto rather than `aws-lc-rs`.** The aws-lc-rs ML-KEM API is stable, but it does
  not expose ML-KEM `KeyGen_internal(d, z)` from a seed. X-Wing needs that to derive keys from
  its 32-byte seed. aws-lc-rs would also add a C/CMake build to every consumer. RustCrypto
  `ml-kem` offers `from_seed`, derandomised encapsulation for test vectors, the FIPS 203
  key check, and pure Rust code.
* **Python: `cryptography` rather than `pqcrypto`, `liboqs-python` or PyO3.** PyCA's
  `cryptography` is the de-facto standard, and it provides ML-KEM-768 with
  `MLKEM768PrivateKey.from_seed_bytes`. We require ≥ 51.0.1, the version tested. That gives one dependency, prebuilt wheels and an
  implementation independent of the Rust crate, which makes the interop tests meaningful.
  Trade-offs: no derandomised encapsulation, so Python checks `seal` byte-exactness by
  injecting the vector's ML-KEM output (`mlkem_shared_secret`); and builds of `cryptography`
  against a system OpenSSL older than 3.5 raise `UnsupportedAlgorithm`.
* **Java:** BouncyCastle for ML-KEM, X25519, SHA-3 and HKDF; the JCA for AES-GCM.
* **TypeScript:** the noble libraries are pure JavaScript with no dependencies. The
  `@noble/post-quantum` version is pinned at 0.7.1.

## 13. Changes

* **1.0.0** (2026-12): first version.

[draft-connolly-cfrg-xwing-kem-11]: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/
[draft-irtf-cfrg-hybrid-kems]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/
