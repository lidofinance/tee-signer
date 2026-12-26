# shellcheck shell=bash disable=SC2034 # sourced; variables are used by the callers
# Shared settings for signer-core scripts. Source it, do not run it.
# Pinned versions of everything the scripts download live here.

CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$CORE_DIR/.." && pwd)"
# blst is vendored in signer-core/third_party/blst (blst.sha256 lists its files).
THIRD_PARTY="$CORE_DIR/third_party"
# The test vectors are not in the repo: scripts/fetch.sh downloads them at
# their pins. VECTORS_DIR may name a copy fetched before (offline runs).
VECTORS_DIR="${VECTORS_DIR:-$CORE_DIR/vectors}"

# supranational/blst (vendored, see check_blst)
BLST_REPO="https://github.com/supranational/blst.git"
BLST_TAG="v0.3.17"
BLST_COMMIT="54e6e55674722fc2797ebb4bbb71b26d881eb4b8"
BLST_DIR="$THIRD_PARTY/blst"

# Spec test vectors.
# ssz_static comes from the minimal.tar.gz asset of the ethereum/consensus-specs
# release v1.7.0-beta.5 (sha256 = the digest GitHub publishes for the asset).
# ethereum/consensus-spec-tests stopped at v1.6.0-beta.0; later vectors ship
# as assets of the consensus-specs releases. Check that releases page for a
# newer pin, not the consensus-spec-tests one.
CS_RELEASES="https://github.com/ethereum/consensus-specs/releases/download"
CS_SSZ_VERSION="v1.7.0-beta.5"
CS_SSZ_ASSET="minimal.tar.gz"
CS_SSZ_SHA256="d27cebe9faf09dc688abd6fd046434b45a13687e3b2c7bae18fe750ac58f3bc5"
CS_SSZ_DIR="$VECTORS_DIR/consensus-specs/$CS_SSZ_VERSION/tests/minimal"
# Signers on a public network use the mainnet preset. It changes the roots of
# AggregateAndProof (from Electra on) and ContributionAndProof. Those cases of
# the same release are in the repo (tests/data/ssz_static_mainnet/README.md),
# so no script downloads mainnet.tar.gz.
SSZ_MAINNET_DATA="$CORE_DIR/tests/data/ssz_static_mainnet"
CS_SSZ_MAINNET_DIR="$SSZ_MAINNET_DATA/tests/mainnet"
# The consensus-specs general.tar.gz has no phase0/bls/sign, and neither has
# consensus-spec-tests v1.6.0-beta.0, so the BLS sign vectors come from
# consensus-spec-tests v1.5.0, the newest release that has them. GitHub
# publishes no digest for v1.5.0 assets; that sha256 was recorded on first
# download.
CST_RELEASES="https://github.com/ethereum/consensus-spec-tests/releases/download"
CST_BLS_VERSION="v1.5.0"
CST_BLS_ASSET="general.tar.gz"
CST_BLS_SHA256="708f8325edc15e567496bdbcc375128b696760e5147dd8bf619de726e4628985"
CST_BLS_DIR="$VECTORS_DIR/consensus-spec-tests/$CST_BLS_VERSION/tests/general/phase0/bls/sign"

# eth-clients/slashing-protection-interchange-tests (EIP-3076)
SPIT_REPO="https://github.com/eth-clients/slashing-protection-interchange-tests.git"
SPIT_TAG="v5.3.0"
SPIT_COMMIT="bb7900688eecd287d8723154faac6addb5e63336"
SPIT_DIR="$VECTORS_DIR/slashing-protection-interchange-tests"

# Containers the core implements that also have ssz_static vectors. Each
# needs a runner in tests/test_ssz_static.c: the test fails on a container
# directory it has no runner for.
SSZ_CONTAINERS="Checkpoint AttestationData BeaconBlockHeader VoluntaryExit ForkData SigningData PayloadAttestationData ProposerPreferences AggregateAndProof ContributionAndProof SyncAggregatorSelectionData ExecutionPayloadEnvelope"
# The number of ssz_static cases per preset, fork and container at the pins
# above. test_ssz_static fails on any other number.
SSZ_COUNTS="$CORE_DIR/tests/data/ssz_static_counts.txt"

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  x86_64|amd64) HOST_ARCH=x86_64 ;;
  aarch64|arm64) HOST_ARCH=aarch64 ;;
  *) echo "unsupported architecture: $HOST_ARCH" >&2; exit 1 ;;
esac

# check_blst: the vendored blst is the pinned release, file for file.
check_blst() {
  (cd "$BLST_DIR" && sha256sum --quiet -c "$THIRD_PARTY/blst.sha256") ||
    { echo "signer-core/third_party/blst differs from blst.sha256 (blst $BLST_TAG, $BLST_COMMIT)" >&2; return 1; }
}

log() { printf '[signer-core] %s\n' "$*" >&2; }

# git_checkout_pinned <url> <dir> <tag> <commit>
# Clones or updates <dir> so that HEAD is exactly <commit>.
git_checkout_pinned() {
  local url="$1" dir="$2" tag="$3" commit="$4"
  if [ ! -d "$dir/.git" ]; then
    rm -rf "$dir"
    mkdir -p "$(dirname "$dir")"
    git clone --quiet "$url" "$dir"
  fi
  if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" != "$commit" ]; then
    git -C "$dir" fetch --quiet --tags origin
    # The directory is managed by this script, so discard any partial checkout.
    git -C "$dir" -c advice.detachedHead=false checkout --quiet --force "$commit"
  fi
  if [ -n "$(git -C "$dir" status --porcelain --untracked-files=no)" ]; then
    git -C "$dir" reset --quiet --hard "$commit"
  fi
  local got
  got="$(git -C "$dir" rev-parse HEAD)"
  if [ "$got" != "$commit" ]; then
    echo "$dir: expected $commit ($tag), got $got" >&2
    return 1
  fi
  log "$(basename "$dir") at $tag ($commit)"
}

# download_verified <url> <dest> <sha256>
download_verified() {
  local url="$1" dest="$2" sha="$3"
  mkdir -p "$(dirname "$dest")"
  if [ -f "$dest" ] && echo "$sha  $dest" | sha256sum -c --status; then
    log "cached $(basename "$dest")"
    return 0
  fi
  log "downloading $url"
  curl -fsSL --retry 5 --retry-delay 5 -o "$dest.part" "$url"
  if ! echo "$sha  $dest.part" | sha256sum -c --status; then
    echo "sha256 mismatch for $url" >&2
    rm -f "$dest.part"
    return 1
  fi
  mv "$dest.part" "$dest"
}
