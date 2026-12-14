# `mithril-pqc` (Rust)

<!-- ontology-document: doc-rust-readme -->

One implementation of [mithril-pqc](https://github.com/mithril-lang/mithril-pqc): hybrid
post-quantum envelope encryption (X-Wing = ML-KEM-768 + X25519, then HKDF-SHA-256 and
AES-256-GCM). It is wire-compatible with the TypeScript, Rust, Python and Java packages. See
[SPEC.md](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md).

> **Not audited.** See [SPEC.md §12](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md#12-audit-status).

## Install

```bash
cargo add mithril-pqc --git https://github.com/mithril-lang/mithril-pqc --tag v0.1.0
```

## Use

```rust
let kp = mithril_pqc::KeyPair::generate();
let env = mithril_pqc::seal(b"secret", b"record:42", kp.public_key())?;
let pt = mithril_pqc::open(&env, b"record:42", kp.secret_key())?;
```

Built on RustCrypto `ml-kem`, `x25519-dalek`, `sha3`/`shake`, `hkdf` and `aes-gcm`. The crate is
`#![forbid(unsafe_code)]`, and `SecretKey` zeroizes on drop. MSRV is 1.89.

License: Apache-2.0 OR MIT.
