# Contributing

<!-- ontology-document: doc-contributing -->

Thank you for helping. Because this is cryptographic code, the bar for changes is
deliberately high.

## Ground rules

1. **No new primitives.** Never implement ML-KEM, X25519, SHA-3, HKDF, AES or similar here.
   Use a maintained library and record it in SPEC.md §12.
2. **The spec comes first.** Any change to bytes on the wire starts as a SPEC.md change, with a
   new `alg` or `version` (SPEC.md §5.3), new vectors, and implementations in all four
   languages in the same pull request.
3. **Vectors are generated, never hand-edited.** Run `cd ts && npm run gen-vectors`. CI
   regenerates `vectors/v1.json` and fails on any difference.
4. **Keep the APIs identical.** A feature added in one language is added in all four, with
   the same error codes.
5. **Pin dependencies.** Lockfiles (`package-lock.json`, `Cargo.lock`) are committed. GitHub
   Actions are pinned by commit SHA.
6. Security issues go through [SECURITY.md](SECURITY.md), never through public issues.

## Running the tests

Run heavy builds sequentially:

```bash
(cd ts && npm ci && npm test)
(cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)
(cd python && python -m pip install -e ".[test]" && python -m pytest)
(cd java && mvn verify)
interop/run.sh   # 4 × 4 cross-language matrix
```

## Pull requests

* Add tests: unit tests, and both positive and negative vectors where the format is affected.
* Explain the security reasoning in the description.
* Contributions are dual-licensed under Apache-2.0 OR MIT, as stated in the README.
