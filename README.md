# mithril-pqc

<!-- ontology-document: doc-readme -->

Hybrid post-quantum envelope encryption with one wire format and four implementations:
**TypeScript, Rust, Python and Java**.

```
X-Wing KEM (ML-KEM-768 + X25519)  →  HKDF-SHA-256  →  AES-256-GCM
```

An envelope sealed by any of the four implementations opens in any of the others. CI enforces
this with fixed test vectors and a 4 × 4 interop matrix. The specification is in
[SPEC.md](SPEC.md) (spec 1.0.0, wire version 1).

> [!WARNING]
> **Not audited.** mithril-pqc has had no independent security review. It composes vetted
> libraries (noble, RustCrypto, PyCA `cryptography`, BouncyCastle) and implements no primitive
> itself, but some of those libraries are unaudited too. ML-KEM in particular is unaudited in
> `@noble/post-quantum` and RustCrypto `ml-kem`. See [SPEC.md §12](SPEC.md#12-audit-status).

## Why

* **Harvest-now-decrypt-later protection.** Data stays confidential if either ML-KEM-768 or
  X25519 remains unbroken.
* **No primitives of its own.** Each language uses established libraries; this repository adds
  only the X-Wing combiner, the key schedule and the format.
* **Hard to misuse.** Each envelope gets a fresh KEM secret, and the nonces are derived. There
  is no nonce, IV or salt for the caller to manage. The `aad` binds context, such as a record
  id, without being stored in the envelope.

## Packages

| Language | Directory | Package | Primitives from |
|---|---|---|---|
| TypeScript | [`ts/`](ts/) | `@mithril-lang/pqc` | `@noble/post-quantum` 0.7.1, `@noble/curves`, `@noble/hashes`, `@noble/ciphers` |
| Rust | [`rust/`](rust/) | `mithril-pqc` | `ml-kem`, `x25519-dalek`, `sha3`/`shake`, `hkdf`, `aes-gcm` (RustCrypto) |
| Python | [`python/`](python/) | `mithril-pqc` | `cryptography` ≥ 51 (ML-KEM-768, X25519, HKDF, AES-GCM) |
| Java | [`java/`](java/) | `io.github.mithril-lang:mithril-pqc` | BouncyCastle 1.87, with the JCA for AES-GCM |

Releases are published to **GitHub** first: npm and Maven on GitHub Packages, and Python wheels
and Rust crates as GitHub Release assets. See [RELEASING.md](RELEASING.md). Releases to
npmjs.com, PyPI, crates.io and Maven Central are prepared but not yet published.

## API

Every language has the same small API:

| Operation | TypeScript | Rust | Python | Java |
|---|---|---|---|---|
| Key pair | `generateKeyPair(seed?)` | `KeyPair::generate()` / `from_seed` | `generate_key_pair(seed=None)` | `MithrilPqc.generateKeyPair()` |
| Encrypt | `seal(pt, aad, pk)` (alias `encapsulate`) | `seal(pt, aad, &pk)` | `seal(pt, aad, pk)` | `MithrilPqc.seal(pt, aad, pk)` |
| Decrypt | `open(env, aad, sk)` (alias `decapsulate`) | `open(&env, aad, &sk)` | `open(env, aad, sk)` | `MithrilPqc.open(env, aad, sk)` |
| JSON form | `sealJson` / `openJson` | `seal_json` / `open_json` | `seal_json` / `open_json` | `sealJson` / `openJson` |
| Fingerprint | `fingerprintHex(pk)` | `pk.fingerprint_hex()` | `fingerprint_hex(pk)` | `MithrilPqc.fingerprintHex(pk)` |
| Raw KEM | `kemEncapsulate` / `kemDecapsulate` | `kem_encapsulate` / `kem_decapsulate` | `kem_encapsulate` / `kem_decapsulate` | `kemEncapsulate` / `kemDecapsulate` |
| Zeroize | `zeroize(buf)` | automatic on drop | `SecretKey.zeroize()`, or `with` | `SecretKey.close()` / `destroy()` |

Every error carries one of the codes `format`, `unsupported`, `key_mismatch`, `decrypt`,
`invalid_key` or `limit`. These codes are identical across languages.

```ts
import { generateKeyPair, seal, open } from '@mithril-lang/pqc';
const { publicKey, secretKey } = generateKeyPair();
const env = seal(new TextEncoder().encode('secret'), new TextEncoder().encode('record:42'), publicKey);
open(env, new TextEncoder().encode('record:42'), secretKey); // → 'secret' bytes
```

```rust
let kp = mithril_pqc::KeyPair::generate();
let env = mithril_pqc::seal(b"secret", b"record:42", kp.public_key())?;
assert_eq!(mithril_pqc::open(&env, b"record:42", kp.secret_key())?, b"secret");
```

```python
import mithril_pqc as pqc
kp = pqc.generate_key_pair()
env = pqc.seal(b"secret", b"record:42", kp.public_key)
assert pqc.open(env, b"record:42", kp.secret_key) == b"secret"
```

```java
KeyPair kp = MithrilPqc.generateKeyPair();
byte[] env = MithrilPqc.seal("secret".getBytes(UTF_8), "record:42".getBytes(UTF_8), kp.publicKey());
byte[] pt = MithrilPqc.open(env, "record:42".getBytes(UTF_8), kp.secretKey());
```

Sizes: secret key 32 B · public key 1216 B · envelope = 1154 B + plaintext.

## Development

Run heavy builds one at a time:

```bash
cd ts && npm ci && npm test
```

```bash
cd rust && cargo test
```

```bash
cd python && python -m venv .venv && .venv/bin/pip install -e ".[test]" && .venv/bin/pytest
```

```bash
cd java && mvn verify
```

```bash
interop/run.sh
```

`interop/run.sh` runs the local 4 × 4 interop matrix.

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow
[SECURITY.md](SECURITY.md); please do not open a public issue.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT),
at your option.

---

## 日本語

**mithril-pqc** は、耐量子（ポスト量子）ハイブリッド暗号のエンベロープ形式と、その
TypeScript / Rust / Python / Java 実装をまとめたモノレポです。

- **方式**: X-Wing（ML-KEM-768 + X25519）で鍵を共有し、HKDF-SHA-256 で鍵とノンスを導出して、AES-256-GCM で暗号化します。
- **相互運用**: どの言語で `seal` したデータも、他のすべての言語で `open` できます。CI が固定テストベクタと 4×4 の相互復号マトリクスで常に検証しています。
- **プリミティブは自作しない**: 各言語の実績あるライブラリ（noble、RustCrypto、PyCA cryptography、BouncyCastle）を組み合わせています。このリポジトリが実装しているのは、X-Wing の結合関数、鍵導出、データ形式だけです。
- **仕様**: [SPEC.md](SPEC.md)（spec 1.0.0、ワイヤ形式 v1）。採用したドラフトの版と、それより厳しくしている点も記載しています。
- **⚠️ 未監査**: 本ライブラリは第三者のセキュリティ監査を受けていません。依存ライブラリのうち `@noble/post-quantum` と RustCrypto の `ml-kem` も未監査です（詳細は SPEC.md §12）。
- **配布**: まず GitHub で公開します（GitHub Packages と GitHub Releases）。npm、PyPI、crates.io、Maven Central への公開は準備のみで、まだ公開していません（[RELEASING.md](RELEASING.md)）。
- **脆弱性の報告**: 公開 Issue には書かず、[SECURITY.md](SECURITY.md) の手順で連絡してください。
