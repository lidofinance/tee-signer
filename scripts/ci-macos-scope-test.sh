#!/usr/bin/env bash
# Self-test of scripts/ci-macos-scope.sh: run=1 for ALL, for an empty value
# and for a list with signer-admin, run=0 for none and for other modules,
# and an error when the input has no CI_MODULES line. Runs under bash 3.2 too.
set -euo pipefail
SCOPE="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ci-macos-scope.sh}"
fails=0
# expect <output, or fail> <input>
expect() {
  local got
  got="$(printf '%s' "$2" | bash "$SCOPE" 2>/dev/null)" || got=fail
  if [ "$got" != "$1" ]; then
    echo "ci-macos-scope self-test: input '$2': got $got, want $1" >&2
    fails=$((fails + 1))
  fi
}
nl='
'
expect run=1 "CI_MODULES=ALL${nl}CI_TESTS=1${nl}"
expect run=1 "CI_MODULES=signer-admin${nl}"
expect run=1 "FUZZ_MODULES=x${nl}CI_MODULES=gateway signer-admin tests${nl}"
expect run=1 "CI_MODULES=${nl}CI_TESTS=1${nl}"
expect run=0 "CI_MODULES=none${nl}"
expect run=0 "CI_MODULES=gateway web3signer-api${nl}"
expect run=0 "CI_MODULES=signer-admin-x${nl}"
expect fail "CI_TESTS=1${nl}"
expect fail ""
expect fail "XCI_MODULES=ALL${nl}"
[ "$fails" = 0 ] || { echo "ci-macos-scope self-test: $fails cases failed" >&2; exit 1; }
echo "ci-macos-scope self-test: passed"
