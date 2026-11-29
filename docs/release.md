# Release process

Releases are entirely tag-driven. Ordinary pushes and pull requests never
publish anything.

## One-time setup

1. In crates.io account settings, enable **Trusted Publishing** for the GitHub
   repository `dolukadehiterstut/rmap` and the workflow file `release.yml`.
2. No API token is stored in GitHub secrets. The workflow requests a short-lived
   OIDC token via `rust-lang/crates-io-auth-action@v1` (`id-token: write`) and
   Cargo publishes with that token only after validation succeeds.

## Cutting a release

```bash
# 1. Update Cargo.toml, Cargo.lock, CHANGELOG.md and packaging versions.
# 2. Verify locally.
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release --locked
cargo package --list
cargo publish --dry-run --locked

# 3. Commit and push, then tag the exact version.
git tag vX.Y.Z
git push origin main
git push origin vX.Y.Z
```

The `v*` tag triggers three jobs:

1. **validate** — the tag must equal `Cargo.toml`'s `package.version`; fmt,
   clippy, tests, release build, `cargo package --list` and a publish dry run
   must pass.
2. **build** — optimized binaries for `x86_64-unknown-linux-gnu`,
   `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and
   `aarch64-apple-darwin`. Each artifact is
   `rmap-<version>-<target>.tar.gz` with a `<archive>.sha256` file containing
   the SHA256 digest and archive filename.
3. **release** — downloads the artifacts, verifies every checksum, creates the
   GitHub Release from the matching `CHANGELOG.md` section, attaches binaries
   and checksums, then publishes the crate to crates.io with OIDC.

Windows is unsupported and has no release artifact.

## Retries and duplicates

- If the GitHub Release already exists, creation is skipped rather than
  overwriting it; upload it manually if an artifact is missing.
- If crates.io reports the version is already published, the publish step treats
  it as success so a retry of the workflow is safe.
- Any other publish failure fails the job. Re-run the workflow only after fixing
  the cause; validation runs again from scratch.

## Packaging after a release

Download the official `rmap-<version>-x86_64-unknown-linux-gnu.tar.gz` and its
`.sha256` from the GitHub Release, copy the digest into
`packaging/aur/PKGBUILD` and regenerate `packaging/aur/.SRCINFO` with
`makepkg --printsrcinfo`. Never use a locally built binary's checksum: it will
not match the GitHub artifact. See [aur.md](aur.md).
