#!/usr/bin/env bash
# Tree guard: a "#cgo" line for an operating system other than Linux sits in
# a Go file that the Linux build does not compile: name_<os>.go,
# name_<os>_<arch>.go, or one of these with _test before .go.
#
# Why: the runner binaries embed the line numbers of the Go files they are
# built from. A darwin line added to a file that the Linux build also
# compiles moves the lines below it, and with them every runner binary and
# image measurement. In a file of its own it changes no Linux build input.
#
# A line counts in every form cgo reads: in a /* */ block, also on its
# opening line, and after "//". It is for another system when its
# constraint, the words before the variable name (LDFLAGS:, pkg-config:),
# names one, or says "!linux". Only the file name counts as proof that
# Linux skips the file, not a //go:build line.
#
#   scripts/check-cgo-os.sh [dir]        default: this repo
#
# Reads the sources only. third_party/ folders are skipped. A tree without
# Go files is an error. Self-test: scripts/check-cgo-os-test.sh.
set -euo pipefail
ROOT="$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd)"
cd "$ROOT"
list="$(mktemp)"
trap 'rm -f "$list"' EXIT
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git ls-files -co --exclude-standard -- '*.go'
else
  find . -type f -name '*.go' -not -path './.git/*' -not -path './build/*' | sed 's|^\./||'
fi | awk '!/(^|\/)third_party\// && !seen[$0]++' >"$list"
[ -s "$list" ] || { echo "check-cgo-os: no Go file under $ROOT" >&2; exit 1; }
fail=0
while IFS= read -r f; do
  [ -f "$f" ] || continue
  awk -v FILE="$f" '
    BEGIN {
      n = split("aix android darwin dragonfly freebsd illumos ios js netbsd openbsd plan9 solaris wasip1 windows", a, " ")
      for (i = 1; i <= n; i++) os[a[i]] = 1
      n = split("386 amd64 arm arm64 loong64 mips mips64 mips64le mipsle ppc64 ppc64le riscv64 s390x wasm", a, " ")
      for (i = 1; i <= n; i++) arch[a[i]] = 1
      # The OS in the file name, as go build reads it: the last word, or the
      # one before a last word that is an architecture, after a first word.
      base = FILE
      sub(/^.*\//, "", base); sub(/\.go$/, "", base); sub(/_test$/, "", base)
      n = split(base, p, "_")
      fos = ""
      if (n >= 3 && (p[n] in arch) && (p[n - 1] in os)) fos = p[n - 1]
      else if (n >= 2 && (p[n] in os)) fos = p[n]
    }
    {
      l = $0
      sub(/^[ \t]*/, "", l)
      if (l ~ /^\/[\/*]/) { l = substr(l, 3); sub(/^[ \t]*/, "", l) }
      if (l !~ /^#cgo[ \t]/) next
      l = substr(l, 5)
      if (!match(l, /[A-Za-z_-]+:/)) next
      n = split(substr(l, 1, RSTART - 1), w, /[^A-Za-z0-9_!]+/)
      for (i = 1; i <= n; i++) {
        t = w[i]; what = ""
        if (t == "!linux") what = "not Linux (!linux)"
        else { gsub(/!/, "", t); if (t in os) what = t }
        if (what != "" && fos == "") {
          printf "check-cgo-os: %s:%d has a #cgo line for %s in a file that Linux compiles; move it to a file named for that system (name_darwin.go)\n", FILE, NR, what
          bad = 1
        }
      }
    }
    END { exit bad }
  ' "$f" >&2 || fail=1
done <"$list"
[ "$fail" = 0 ] || exit 1
echo "check-cgo-os: clean ($(wc -l <"$list" | tr -d ' ') Go files)"
