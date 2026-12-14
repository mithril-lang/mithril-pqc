# `mithril-pqc` (Python)

<!-- ontology-document: doc-python-readme -->

One implementation of [mithril-pqc](https://github.com/mithril-lang/mithril-pqc): hybrid
post-quantum envelope encryption (X-Wing = ML-KEM-768 + X25519, then HKDF-SHA-256 and
AES-256-GCM). It is wire-compatible with the TypeScript, Rust, Python and Java packages. See
[SPEC.md](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md).

> **Not audited.** See [SPEC.md §12](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md#12-audit-status).

## Install

```bash
pip install https://github.com/mithril-lang/mithril-pqc/releases/download/v0.1.0/mithril_pqc-0.1.0-py3-none-any.whl
```

## Use

```python
import mithril_pqc as pqc
kp = pqc.generate_key_pair()
env = pqc.seal(b"secret", b"record:42", kp.public_key)
assert pqc.open(env, b"record:42", kp.secret_key) == b"secret"
```

Built on PyCA `cryptography` ≥ 51.0.1 (ML-KEM-768, X25519, HKDF, AES-GCM) and `hashlib` (SHA3-256,
SHAKE256). It needs a `cryptography` build whose OpenSSL supports ML-KEM (3.5 or later); the
official wheels qualify. Requires Python ≥ 3.10.

License: Apache-2.0 OR MIT.
