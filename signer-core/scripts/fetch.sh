#!/usr/bin/env bash
# Fetches pinned third-party code and test vectors. Safe to re-run.
#   signer-core/third_party/blst is vendored: this script only checks it
#   signer-core/vectors/consensus-specs/<ver>/          ssz_static subset
#   signer-core/vectors/consensus-spec-tests/<ver>/     bls/sign subset
#   signer-core/vectors/slashing-protection-interchange-tests/
# Usage: fetch.sh [--no-vectors]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

WANT_VECTORS=1
[ "${1:-}" = "--no-vectors" ] && WANT_VECTORS=0

check_blst

[ "$WANT_VECTORS" = 1 ] || exit 0

git_checkout_pinned "$SPIT_REPO" "$SPIT_DIR" "$SPIT_TAG" "$SPIT_COMMIT"

# extract_subset <releases-url> <repo> <version> <asset> <sha256> <name> <key> <folder> <pattern>...
# Downloads one release asset and extracts only the given paths into
# vectors/<repo>/<version>. All of them lie under <folder> there. A stamp
# file per subset keeps re-runs cheap. Its name carries the start of the
# tarball sha256 and <key>: after a change of either, the script checks the
# tarball again, removes <folder> and extracts it anew.
extract_subset() {
  local releases="$1" repo="$2" ver="$3" asset="$4" sha="$5" name="$6" key="$7" folder="$8"
  shift 8
  local out="$VECTORS_DIR/$repo/$ver"
  local tarball="$VECTORS_DIR/downloads/$ver/$asset"
  local stamp="$out/.extracted-$name-${sha:0:16}-$key"
  [ -f "$stamp" ] && { log "$ver $name already extracted"; return 0; }
  download_verified "$releases/$ver/$asset" "$tarball" "$sha"
  rm -rf "${out:?}/${folder:?}"
  rm -f "$out/.extracted-$name" "$out/.extracted-$name-"*
  mkdir -p "$out"
  log "extracting $name from $ver/$asset"
  # The v1.5.0 tarballs were packed on macOS: skip AppleDouble files and
  # silence the xattr header warnings.
  tar --warning=no-unknown-keyword --no-same-owner --exclude='._*' -xzf "$tarball" -C "$out" \
    --wildcards "$@"
  touch "$stamp"
}

# The key is a hash of the container list, so a changed SSZ_CONTAINERS
# extracts again and leaves no folder of a container taken off the list.
ssz_key="$(printf '%s' "$SSZ_CONTAINERS" | sha256sum | cut -c1-12)"
ssz_patterns=()
for c in $SSZ_CONTAINERS; do ssz_patterns+=("tests/minimal/*/ssz_static/$c/*"); done
extract_subset "$CS_RELEASES" consensus-specs "$CS_SSZ_VERSION" "$CS_SSZ_ASSET" "$CS_SSZ_SHA256" \
  ssz_static "$ssz_key" tests/minimal "${ssz_patterns[@]}"
extract_subset "$CST_RELEASES" consensus-spec-tests "$CST_BLS_VERSION" "$CST_BLS_ASSET" "$CST_BLS_SHA256" \
  bls_sign all tests/general/phase0/bls/sign 'tests/general/phase0/bls/sign/*'

log "vectors ready in $VECTORS_DIR"
