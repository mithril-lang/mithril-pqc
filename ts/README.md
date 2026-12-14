# `@mithril-lang/pqc` (TypeScript / JavaScript)

<!-- ontology-document: doc-ts-readme -->

One implementation of [mithril-pqc](https://github.com/mithril-lang/mithril-pqc): hybrid
post-quantum envelope encryption (X-Wing = ML-KEM-768 + X25519, then HKDF-SHA-256 and
AES-256-GCM). It is wire-compatible with the TypeScript, Rust, Python and Java packages. See
[SPEC.md](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md).

> **Not audited.** See [SPEC.md §12](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md#12-audit-status).

## Install

```bash
echo "@mithril-lang:registry=https://npm.pkg.github.com" >> .npmrc
npm install @mithril-lang/pqc
```

## Use

```ts
import { generateKeyPair, seal, open, fingerprintHex } from "@mithril-lang/pqc";
const enc = new TextEncoder();
const { publicKey, secretKey } = generateKeyPair();
const envelope = seal(enc.encode("secret"), enc.encode("record:42"), publicKey);
const plaintext = open(envelope, enc.encode("record:42"), secretKey);
```

Built on `@noble/post-quantum` 0.7.1 (ML-KEM-768), `@noble/curves` (X25519), `@noble/hashes`
(SHA-3, SHAKE, HKDF) and `@noble/ciphers` (AES-GCM). Requires Node.js ≥ 20.19 (CI tests 20, 22 and 24). It is pure ESM with no native code.

License: Apache-2.0 OR MIT.
