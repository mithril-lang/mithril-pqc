# Cross-language interop

<!-- ontology-document: doc-interop-readme -->

Each implementation has a small driver with two commands:

| Language | Driver |
|---|---|
| TypeScript | `ts/scripts/interop.mjs` |
| Rust | `rust/examples/interop.rs` |
| Python | `python/tests/interop.py` |
| Java | `java/src/test/java/io/github/mithril_lang/pqc/Interop.java` |

* `seal <dir>` writes `<dir>/<lang>.json`: five messages (empty, 1 byte, text, 1000 bytes, UTF-8),
  each sealed with **fresh randomness** in both binary and JSON form, to the public key of
  `vectors/v1.json` → `vectors[1]`.
* `open <dir>` opens every `*.json` in `<dir>` with that vector's secret key and exits non-zero
  on any failure.

`interop/run.sh` runs the full 4 × 4 matrix locally. CI does the same across separate jobs:
every language job uploads its `seal` output as an artifact, and the `interop` job matrix
downloads all four and runs `open` in each language (see `.github/workflows/ci.yml`).

The fixed test vectors in `vectors/v1.json` complement this: they pin exact bytes, while the
matrix proves that randomly sealed envelopes from one implementation open in all the others.
