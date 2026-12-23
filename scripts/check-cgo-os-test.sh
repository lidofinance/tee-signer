#!/usr/bin/env bash
# Self-test of scripts/check-cgo-os.sh on small made-up trees: a "#cgo" line
# for another OS passes only in a file that Linux does not compile, in every
# form cgo reads it, and a tree without Go files is an error. Offline; runs
# under bash 3.2 too.
set -euo pipefail
CHECK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-cgo-os.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0 n=0
# expect <pass|fail> <what> <file name> <line of the file>
expect() {
  local got dir
  n=$((n + 1))
  dir="$tmp/$n"
  mkdir -p "$dir/pkg"
  printf 'package pkg\n\n/*\n#cgo CFLAGS: -I.\n*/\nimport "C"\n' >"$dir/pkg/base.go"
  [ -z "$3" ] || printf 'package pkg\n\n%s\nimport "C"\n' "$4" >"$dir/pkg/$3"
  if bash "$CHECK" "$dir" >"$tmp/out" 2>&1; then got=pass; else got=fail; fi
  if [ "$got" != "$1" ]; then
    echo "check-cgo-os self-test: $2: got $got, want $1" >&2
    sed 's/^/  /' "$tmp/out" >&2
    fails=$((fails + 1))
  fi
}
block() { printf '/*\n%s\n*/' "$1"; }

expect pass "no OS in any line" "" ""
expect pass "linux lines" x.go "$(block '#cgo linux,amd64 LDFLAGS: -lfoo')"
expect pass "arch only" x.go "$(block '#cgo arm64 CFLAGS: -DX')"
expect fail "darwin in a shared file" x.go "$(block '#cgo darwin LDFLAGS: -lfoo')"
expect fail "darwin,arm64" x.go "$(block '#cgo darwin,arm64 LDFLAGS: -lfoo')"
expect fail "tab after #cgo" x.go "$(block "#cgo	darwin	LDFLAGS: -lfoo")"
expect fail "two systems" x.go "$(block '#cgo darwin freebsd LDFLAGS: -lfoo')"
expect fail "line comment preamble" x.go '// #cgo darwin LDFLAGS: -lfoo'
expect fail "line comment without a space" x.go '//#cgo darwin LDFLAGS: -lfoo'
expect fail "on the opening line of the block" x.go '/* #cgo darwin LDFLAGS: -lfoo */'
expect fail "not linux" x.go "$(block '#cgo !linux LDFLAGS: -lfoo')"
expect fail "pkg-config" x.go "$(block '#cgo darwin pkg-config: foo')"
expect fail "windows" x.go "$(block '#cgo windows LDFLAGS: -lfoo')"
expect fail "the OS in the middle of the name" x_darwin_helpers.go "$(block '#cgo darwin LDFLAGS: -lfoo')"
expect fail "a file named after the OS alone" darwin.go "$(block '#cgo darwin LDFLAGS: -lfoo')"
expect fail "a linux file" x_linux.go "$(block '#cgo darwin LDFLAGS: -lfoo')"
expect pass "a darwin file" x_darwin.go "$(block '#cgo amd64 LDFLAGS: -lfoo')"
expect pass "a darwin file that names darwin" x_darwin.go "$(block '#cgo darwin,amd64 LDFLAGS: -lfoo')"
expect pass "a darwin arm64 file" x_darwin_arm64.go "$(block '#cgo darwin LDFLAGS: -lfoo')"
expect pass "a darwin test file" x_darwin_test.go "$(block '#cgo darwin LDFLAGS: -lfoo')"
expect pass "a windows file with not linux" x_windows.go "$(block '#cgo !linux LDFLAGS: -lfoo')"
expect pass "the word in a flag, not in the constraint" x.go "$(block '#cgo LDFLAGS: -L/opt/darwin -lfoo')"
expect pass "the word in Go code" x.go 'var darwin = "#cgo is not at the start here"'

# third_party/ is skipped, and a tree without Go files is an error.
n=$((n + 1)); mkdir -p "$tmp/$n/third_party/blst" "$tmp/$n/pkg"
printf 'package pkg\n' >"$tmp/$n/pkg/a.go"
printf 'package blst\n\n// #cgo darwin LDFLAGS: -lfoo\nimport "C"\n' >"$tmp/$n/third_party/blst/b.go"
bash "$CHECK" "$tmp/$n" >"$tmp/out" 2>&1 || { echo "check-cgo-os self-test: third_party: got fail, want pass" >&2; fails=$((fails + 1)); }
n=$((n + 1)); mkdir -p "$tmp/$n"
if bash "$CHECK" "$tmp/$n" >"$tmp/out" 2>&1; then
  echo "check-cgo-os self-test: a tree without Go files: got pass, want fail" >&2; fails=$((fails + 1))
fi
if bash "$CHECK" "$tmp/missing" >"$tmp/out" 2>&1; then
  echo "check-cgo-os self-test: a missing folder: got pass, want fail" >&2; fails=$((fails + 1))
fi

[ "$fails" = 0 ] || { echo "check-cgo-os self-test: $fails of $((n + 1)) cases failed" >&2; exit 1; }
echo "check-cgo-os self-test: $((n + 1)) cases passed"
