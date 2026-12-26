#!/usr/bin/env bash
# Whether the macos job of .github/workflows/ci.yml has work. Reads the
# lines of scripts/ci-scope.sh on stdin and prints run=1 or run=0 for
# $GITHUB_OUTPUT:
#
#   bash scripts/ci-scope.sh | bash scripts/ci-macos-scope.sh
#
# run=1 when CI_MODULES is ALL, is empty (every module, as for
# scripts/test-modules.sh) or lists signer-admin; run=0 for none and for a
# list without signer-admin. No CI_MODULES line is an error, so a change of
# ci-scope.sh's output cannot turn the macOS tests off unseen. Runs under
# bash 3.2. Self-test: scripts/ci-macos-scope-test.sh.
set -euo pipefail
found=0 m=""
while IFS= read -r line; do
  case "$line" in
    CI_MODULES=*) found=1 m="${line#CI_MODULES=}" ;;
  esac
done
[ "$found" = 1 ] || { echo "ci-macos-scope: no CI_MODULES line in the input (scripts/ci-scope.sh)" >&2; exit 1; }
case " $m " in
  "  " | " ALL " | *" signer-admin "*) echo run=1 ;;
  *) echo run=0 ;;
esac
