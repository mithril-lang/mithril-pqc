# Releasing

<!-- ontology-document: doc-releasing -->

## 1. GitHub (the current registry)

Workflow: `.github/workflows/release-github.yml`. It needs only `GITHUB_TOKEN`; no external
accounts.

1. Bump the version in `ts/package.json` (then run `npm install` to update the lockfile),
   `rust/Cargo.toml` (then `cargo update -p mithril-pqc`), `python/pyproject.toml`,
   `python/src/mithril_pqc/__init__.py` (`__version__`) and `java/pom.xml`.
2. Merge to `main` with CI green.
3. Tag and push the tag: `git tag v0.1.0 && git push origin v0.1.0`

The workflow then:

* runs all tests and builds the npm tarball, the Rust `.crate`, the Python sdist and wheel, and
  the Java jar with its sources and javadoc jars
* writes `SHA256SUMS` and GitHub build-provenance attestations, which you can check with
  `gh attestation verify <file> --repo mithril-lang/mithril-pqc`
* creates the GitHub Release with every file attached
* publishes `@mithril-lang/pqc` to `npm.pkg.github.com`
* publishes `io.github.mithril-lang:mithril-pqc` to `maven.pkg.github.com/mithril-lang/mithril-pqc`

Consumers:

```bash
# npm (GitHub Packages needs a token with read:packages, even for public packages)
echo "@mithril-lang:registry=https://npm.pkg.github.com" >> .npmrc
npm install @mithril-lang/pqc

# Python, from the release asset
pip install https://github.com/mithril-lang/mithril-pqc/releases/download/v0.1.0/mithril_pqc-0.1.0-py3-none-any.whl

# Rust, from git
cargo add mithril-pqc --git https://github.com/mithril-lang/mithril-pqc --tag v0.1.0
```

Maven: add the repository `https://maven.pkg.github.com/mithril-lang/mithril-pqc`. GitHub
Packages requires a token with `read:packages`, even for public packages.

## 2. Public registries (optional, later; not yet published)

Workflow: `.github/workflows/release-registries.yml`. Run it manually on a release tag and
choose the registries. Each one needs a one-time setup by an org owner:

| Registry | One-time setup | Secrets |
|---|---|---|
| **npmjs.com** | Create the npm org `mithril-lang` (or choose another name). Publish once by hand, or create the package, then add a **Trusted Publisher**: GitHub Actions, repo `mithril-lang/mithril-pqc`, workflow `release-registries.yml`, environment `npm`. | none (OIDC); provenance is automatic |
| **PyPI** | Create a **pending trusted publisher** for project `mithril-pqc`: owner `mithril-lang`, repo `mithril-pqc`, workflow `release-registries.yml`, environment `pypi`. | none (OIDC) |
| **crates.io** | Log in with GitHub, create an API token scoped to `publish-new` and `publish-update` for `mithril-pqc`, and store it as an environment secret. crates.io trusted publishing can replace the token after the first publish. | `CARGO_REGISTRY_TOKEN` in environment `crates-io` |
| **Maven Central** | Create a Sonatype **Central Portal** account. Verify the namespace `io.github.mithril-lang`, which Central verifies through a temporary public repository under the GitHub org. Generate a portal user token. Create a GPG signing key and publish its public part to `keys.openpgp.org`. | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD` (portal token), `MAVEN_GPG_PRIVATE_KEY` (ASCII-armoured), `MAVEN_GPG_PASSPHRASE`, all in environment `maven-central` |

For each repository environment (`npm`, `pypi`, `crates-io`, `maven-central`), create it
under Settings → Environments, and add required reviewers and a tag-only deployment rule
(`v*`). Maven Central uploads use `autoPublish=false`, so a deployment must be released by hand
in the Central Portal.
