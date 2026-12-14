# Security policy

<!-- ontology-document: doc-security -->

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub's private vulnerability reporting:
<https://github.com/mithril-lang/mithril-pqc/security/advisories/new>
(Security tab → "Report a vulnerability").

Please include:

* the affected package(s) and version(s), or commit
* a description of the issue and its impact
* steps or a proof of concept to reproduce it. For a format-level issue, a failing entry in the
  style of `vectors/v1.json` is ideal.

What to expect:

* an acknowledgement within 5 working days
* an initial assessment within 14 days
* a fix, a GitHub Security Advisory, and a CVE if one is warranted. We coordinate disclosure
  with you and credit you unless you prefer otherwise. Our default embargo is 90 days.

If the problem is in an upstream library (`@noble/*`, RustCrypto, PyCA `cryptography` /
OpenSSL, BouncyCastle), please also report it to that project. We will help coordinate.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (spec 1.0.0) | ✅ |

## Scope and caveats

* mithril-pqc is **not audited**. See [SPEC.md §12](SPEC.md#12-audit-status) for the audit
  status of each underlying library.
* The threat model, including what is out of scope (sender authentication, side channels in
  managed runtimes, replay), is in [SPEC.md §10](SPEC.md#10-threat-model).
* The `*Deterministic` / `eseed` APIs exist only to reproduce test vectors. Calling them with
  a repeated `eseed` is a misuse, not a vulnerability.
