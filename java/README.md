# `io.github.mithril-lang:mithril-pqc` (Java)

<!-- ontology-document: doc-java-readme -->

One implementation of [mithril-pqc](https://github.com/mithril-lang/mithril-pqc): hybrid
post-quantum envelope encryption (X-Wing = ML-KEM-768 + X25519, then HKDF-SHA-256 and
AES-256-GCM). It is wire-compatible with the TypeScript, Rust, Python and Java packages. See
[SPEC.md](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md).

> **Not audited.** See [SPEC.md §12](https://github.com/mithril-lang/mithril-pqc/blob/main/SPEC.md#12-audit-status).

## Install

Add the GitHub Packages repository `https://maven.pkg.github.com/mithril-lang/mithril-pqc`
(reading it needs a token with `read:packages`), then:

```xml
<dependency>
  <groupId>io.github.mithril-lang</groupId>
  <artifactId>mithril-pqc</artifactId>
  <version>0.1.0</version>
</dependency>
```

## Use

```java
import io.github.mithril_lang.pqc.*;
KeyPair kp = MithrilPqc.generateKeyPair();
byte[] env = MithrilPqc.seal(pt, aad, kp.publicKey());
try (SecretKey sk = kp.secretKey()) { byte[] out = MithrilPqc.open(env, aad, sk); }
```

Built on BouncyCastle `bcprov-jdk18on` 1.87 (ML-KEM-768, X25519, SHA-3, SHAKE, HKDF) and the JCA
`AES/GCM/NoPadding`. Requires Java 17 or later. Errors are thrown as the unchecked `MpqcException`,
whose `code()` gives the error code.

License: Apache-2.0 OR MIT.
