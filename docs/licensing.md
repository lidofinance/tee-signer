# Licence packaging

The root `LICENSE` applies to first-party code and documentation unless a file
states otherwise. Third-party dependencies, vendored sources and imported test
fixtures keep their existing licences and attribution notices. Preserve those
notices when copying or redistributing them.

`scripts/build-runner.sh` writes `<binary>.licenses/` beside each runner and host
tool. Distribute this directory with the binary, including in release archives.
The cloud image builders copy the runner's bundle to `/licenses` and verify the
files against the build context. The bundle contains:

- `LICENSE`: this project's Apache-2.0 licence.
- `THIRD_PARTY_NOTICES`: licence, notice, copyright and patent files from the
  binary's Go modules, the Go standard library's vendored dependencies, blst when
  linked, the native hashtree library when its bindings are linked, and the Rust
  crates of `trusted-time/rust/Cargo.lock` for NTS builds.
- `RUST_STANDARD_LIBRARY.html`: the standard library's copyright and licence
  notices from the pinned Rust toolchain, for NTS builds.

The notice collector uses the binary's Go build information and cached module
sources, without fetching from the network. It fails if a dependency has no
notice files or requires a separate native-code review. Some upstream notice
sets cover more code than the binary uses; the bundle is not an audit scope list.
Build with the same Go toolchain used to collect the notices. If a packaged Go
toolchain stores `LICENSE` elsewhere, set `GO_LICENSE_DIR` to its directory.

The `github.com/pk910/hashtree-bindings` module links a prebuilt `libhashtree.a`
whose upstream notices are not in the module. `third_party/notices/hashtree`
pins them for one OffchainLabs/hashtree commit, with the Intel licence that the
hashtree sources cite. The collector adds them when the module's
`lib/HASHTREE_VERSION` names that commit and fails otherwise. It also fails if
a pinned file differs from the sha256 the collector holds for it, and it applies
the same checks when another module replaces hashtree-bindings. After a module
update, review the notices of the new commit and pin them as that folder's
`README.md` describes.

When distributing a binary built another way, generate the bundle explicitly:

```sh
python3 scripts/bundle-licenses.py build/x86_64/bin/runner-aws
```

Review additional components supplied by your build environment or overlay.
`SIGNER_EXTRA_LICENSE_DIR` adds licence and notice files from a distributor's
directory to the bundle. In particular, the static GNU/Linux builds also link
the C runtime and may link compiler runtime code. Their notices and any source
or relinking materials required by their terms must accompany a binary release;
collecting application dependency notices alone does not satisfy those duties.
The Nitro EIF also contains the kernel and bootstrap from the pinned Nitro CLI
blobs, whose redistribution terms and corresponding source need a separate
release review. These components are not Go modules or Rust crates.

Adding notice files to an image changes its digest and, for Nitro, its enclave
measurements. Rebuild and approve the resulting image through the normal image
process.
