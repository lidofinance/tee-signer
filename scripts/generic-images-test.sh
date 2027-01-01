#!/usr/bin/env bash
# Offline test of scripts/generic-images.sh check FILE. The recorded values
# of a build pass and a differing value fails. FILE is data: check accepts
# only the names and value formats that build writes, each name once, and
# refuses any other line before it compares. FILE can come from another
# party (a release's published fingerprints-<chain>.txt), so no line of it
# may become part of a sed program, run a command or write a file.
#
# The script runs from a copy of itself and the two common.sh files it
# sources, in a temporary folder whose build/ holds fake build outputs. No
# image is built and nothing outside that folder is written. The case with
# sed's e command needs GNU sed and is skipped, with a line saying so,
# without it. The case with the w flag runs with any sed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS  $*"; }
bad() { fail=$((fail + 1)); echo "FAIL  $*"; }

R="$T/repo"
mkdir -p "$R/scripts" "$R/platform-azure/deploy"
cp "$ROOT/scripts/generic-images.sh" "$ROOT/scripts/common.sh" "$R/scripts/"
cp "$ROOT/platform-azure/deploy/common.sh" "$R/platform-azure/deploy/"
mkdir -p "$R/release"
cp "$ROOT/release/image-variant.py" "$R/release/"

# Fake outputs of a mainnet build of the default variant.
B="$R/build"
mkdir -p "$B/nitro" "$B/aarch64/bin" "$B/x86_64/bin" "$B/azure" "$B/gcp"
printf '{"Measurements": {"HashAlgorithm": "Sha384 { ... }", "PCR0": "%s", "PCR1": "%s", "PCR2": "%s"}}\n' \
  "$(printf 'a%.0s' {1..96})" "$(printf 'b%.0s' {1..96})" "$(printf 'c%.0s' {1..96})" >"$B/nitro/build-enclave-aarch64.json"
for f in aarch64/bin/runner-aws aarch64/bin/hostagent aarch64/bin/forwarder aarch64/bin/udprelay x86_64/bin/runner-azure x86_64/bin/runner-gcp; do
  echo "fake $f" >"$B/$f"
done
echo "sha256:$(printf '1%.0s' {1..64})" >"$B/azure/runner.digest"
sha() { sha256sum <"$1" | cut -d' ' -f1; }
# oci_tar FILE REDIRECT: a GCP OCI archive whose image config has the
# label log_redirect REDIRECT and GOTRACEBACK=none in its Env; prints the
# manifest digest (as in
# release/release-test.sh).
oci_tar() {
  python3 -I - "$1" "$2" <<'PYEOF'
import hashlib, io, json, sys, tarfile
out, redirect = sys.argv[1], sys.argv[2]
blobs = {}
def add(obj):
    data = json.dumps(obj).encode()
    d = hashlib.sha256(data).hexdigest()
    blobs[d] = data
    return "sha256:" + d
cfg = add({"config": {"Env": ["GOTRACEBACK=none"], "Labels": {"tee.launch_policy.log_redirect": redirect}}})
man = add({"schemaVersion": 2, "config": {"digest": cfg}, "layers": []})
index = json.dumps({"schemaVersion": 2, "manifests": [{"digest": man}]}).encode()
with tarfile.open(out, "w") as t:
    for name, data in [("index.json", index)] + [("blobs/sha256/" + d, b) for d, b in blobs.items()]:
        i = tarfile.TarInfo(name)
        i.size = len(data)
        t.addfile(i, io.BytesIO(data))
print(man)
PYEOF
}
# fake_variant test|prod: the GCP archive and the one Azure policy of that
# variant, as release/image-variant.py reads them (test: log_redirect
# always, allow_stdio_access true; both: GOTRACEBACK=none).
fake_variant() {
  local redirect=always stdio=true
  [ "$1" = test ] || redirect=never stdio=false
  oci_tar "$B/gcp/runner.oci.tar" "$redirect" >"$B/gcp/runner.digest"
  mkdir -p "$B/azure/signer-1"
  echo 'containers := [{"allow_stdio_access":'"$stdio"',"env_rules":[{"pattern":"GOTRACEBACK=none"}]}]' >"$B/azure/signer-1/policy.rego"
  sha "$B/azure/signer-1/policy.rego" >"$B/azure/policy.sha256"
}
fake_variant test
# write_fp: the fingerprints of the fake build, as build writes them.
write_fp() {
  echo "# generic images, as generic-images.sh build writes them"
  echo "nitro.PCR0 $(printf 'a%.0s' {1..96})"
  echo "nitro.PCR1 $(printf 'b%.0s' {1..96})"
  echo "nitro.PCR2 $(printf 'c%.0s' {1..96})"
  echo "nitro.runner $(sha "$B/aarch64/bin/runner-aws")"
  echo "parent.hostagent $(sha "$B/aarch64/bin/hostagent")"
  echo "parent.forwarder $(sha "$B/aarch64/bin/forwarder")"
  echo "parent.udprelay $(sha "$B/aarch64/bin/udprelay")"
  echo "azure.image sha256:$(printf '1%.0s' {1..64})"
  echo "azure.cce_policy $(cat "$B/azure/policy.sha256")"
  echo "azure.runner $(sha "$B/x86_64/bin/runner-azure")"
  echo "gcp.image $(cat "$B/gcp/runner.digest")"
  echo "gcp.runner $(sha "$B/x86_64/bin/runner-gcp")"
}
write_fp >"$T/fp.txt"

# check FILE [NAME=VALUE...]: generic-images.sh check FILE on the fake
# build, with the settings given; output in $T/out.
check() { local f="$1"; shift; env -u CHAIN -u CHAIN_JSON -u DVT -u IMAGE_VARIANT -u SIGNER_BUILD_OVERLAY_DIR "$@" bash "$R/scripts/generic-images.sh" check "$f" >"$T/out" 2>&1; }
show() { sed 's/^/      /' "$T/out"; }

if check "$T/fp.txt" && [ "$(grep -c '^ok ' "$T/out")" = 12 ]; then
  ok "check: the recorded values of the build, ok for each of the 12"
else
  bad "check: the recorded values of the build do not pass"; show
fi
sed "s/^parent.forwarder .*/parent.forwarder $(printf '0%.0s' {1..64})/" "$T/fp.txt" >"$T/fp-diff.txt"
if ! check "$T/fp-diff.txt" && grep -q "^FAIL  parent.forwarder '" "$T/out" && [ "$(grep -c '^ok ' "$T/out")" = 11 ]; then
  ok "check: one differing value fails, with its name"
else
  bad "check: a differing value of parent.forwarder"; show
fi

# A name that is not a sed-safe word must not reach a sed program. With
# sed's w flag the name x//w<dir>/w would write the file "<dir>/w /p", here
# in a folder "w " made for it.
mkdir "$T/w "
{ cat "$T/fp.txt"; echo "x//w$T/w 00"; } >"$T/fp-w.txt"
rc=0
check "$T/fp-w.txt" || rc=$?
if [ ! -e "$T/w /p" ] && [ "$rc" != 0 ]; then
  ok "check: a name with sed's w flag writes no file and fails"
else
  bad "check: a name in FILE is run as sed code: the w flag wrote $T/w /p (exit $rc)"; show
fi
# The same with GNU sed's e command: the name runs a shell command.
if sed --version 2>/dev/null | grep -q GNU; then
  # shellcheck disable=SC2016 # ${IFS} is for the shell that sed's e starts
  { cat "$T/fp.txt"; echo 'x//;etouch${IFS}'"$T"'/e-ran;# 00'; } >"$T/fp-e.txt"
  rc=0
  check "$T/fp-e.txt" || rc=$?
  if [ ! -e "$T/e-ran" ] && [ "$rc" != 0 ]; then
    ok "check: a name with sed's e command runs nothing and fails"
  else
    bad "check: a name in FILE is run as sed code: the e command ran touch (exit $rc)"; show
  fi
else
  echo "skip  check: sed's e command (sed is not GNU sed)"
fi

# Lines that build never writes are refused, and so is a file that leaves a
# name out or gives one twice.
refuse() { # refuse DESCRIPTION FILE
  if ! check "$2" && grep -q 'generic-images: ' "$T/out" && ! grep -q '^ok ' "$T/out"; then
    ok "check: refuses $1 before it compares"
  else
    bad "check: does not refuse $1"; show
  fi
}
{ cat "$T/fp.txt"; echo "nitro.PCR3 $(printf 'a%.0s' {1..96})"; } >"$T/fp-unknown.txt"
refuse "an unknown name" "$T/fp-unknown.txt"
sed 's/^nitro.PCR1 .*/nitro.PCR1 abc/' "$T/fp.txt" >"$T/fp-short.txt"
refuse "a PCR value that is not 96 hex digits" "$T/fp-short.txt"
sed 's/^azure.image sha256:/azure.image /' "$T/fp.txt" >"$T/fp-digest.txt"
refuse "an image digest without sha256:" "$T/fp-digest.txt"
sed 's/^gcp.runner .*/& extra/' "$T/fp.txt" >"$T/fp-extra.txt"
refuse "a line with a third word" "$T/fp-extra.txt"
sed '/^parent.udprelay /d' "$T/fp.txt" >"$T/fp-missing.txt"
refuse "a file without one of the names" "$T/fp-missing.txt"
{ cat "$T/fp.txt"; grep '^gcp.image ' "$T/fp.txt"; } >"$T/fp-twice.txt"
refuse "a name given twice" "$T/fp-twice.txt"
sed 's/^azure.cce_policy .*/azure.cce_policy none/' "$T/fp.txt" >"$T/fp-none.txt"
mv "$B/azure/policy.sha256" "$B/azure/policy.sha256.bak"
if check "$T/fp-none.txt" && [ "$(grep -c '^ok ' "$T/out")" = 12 ]; then
  ok "check: azure.cce_policy none, as build writes it without a policy"
else
  bad "check: azure.cce_policy none"; show
fi
mv "$B/azure/policy.sha256.bak" "$B/azure/policy.sha256"

# en_US.UTF-8 for the locale case: the system's, or one built here with
# localedef when the system has the locale sources but not the locale.
if [ "$(LC_ALL=en_US.UTF-8 locale charmap 2>/dev/null)" != UTF-8 ] && command -v localedef >/dev/null; then
  mkdir -p "$T/loc"
  localedef -i en_US -f UTF-8 "$T/loc/en_US.UTF-8" >/dev/null 2>&1 && export LOCPATH="$T/loc"
fi
# The format checks hold in any locale: check sets LC_ALL=C. In
# en_US.UTF-8 [0-9a-f] would match an Arabic-Indic digit (U+0663, written
# here as its bytes). Skipped when that locale cannot be had.
if [ "$(LC_ALL=en_US.UTF-8 locale charmap 2>/dev/null)" = UTF-8 ]; then
  sed "s/^nitro.PCR0 ./nitro.PCR0 $(printf '\xd9\xa3')/" "$T/fp.txt" >"$T/fp-locale.txt"
  if ! check "$T/fp-locale.txt" LC_ALL=en_US.UTF-8 && grep -q 'nitro.PCR0 value is not in the format' "$T/out" && ! grep -q '^ok ' "$T/out"; then
    ok "check: refuses a non-ASCII digit in en_US.UTF-8 before it compares"
  else
    bad "check: a non-ASCII digit in en_US.UTF-8"; show
  fi
else
  echo "skip  check: a non-ASCII digit in en_US.UTF-8 (no such locale)"
fi

# A release's fingerprints-<chain>.txt (release/release-build.sh) adds the
# lane lines variant, build_variant, commit and chain after the 12 names;
# releases before build_variant existed have the other three. chain,
# variant and build_variant must name the build that check runs on (CHAIN,
# IMAGE_VARIANT, DVT); a commit other than the checked-out one gives a note
# only; a lane line that is not there is not asked for. The fake repo gets
# a commit of its own, so check has a commit to compare.
git -C "$R" init -q
git -C "$R" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -q --allow-empty -m test
HEAD_COMMIT="$(git -C "$R" rev-parse HEAD)"
OTHER_COMMIT="$(printf 'ab%.0s' {1..20})"
lane() { printf 'variant test
build_variant default
commit %s
chain mainnet
' "$HEAD_COMMIT"; }
lane_out() { grep -E '^[^ ]+ +(variant|build_variant|commit|chain) ' "$T/out" || true; }
{ cat "$T/fp.txt"; lane; } >"$T/fp-release.txt"
if check "$T/fp-release.txt" && [ "$(grep -c '^ok ' "$T/out")" = 16 ]; then
  ok "check: a release file of this build, ok for the 12 and the four lane lines"
else
  bad "check: a release file whose lane lines match the build"; show
fi
if check "$T/fp.txt" && [ -z "$(lane_out)" ]; then
  ok "check: a file without lane lines, nothing said about them"
else
  bad "check: a file without lane lines"; show
fi
# A release file without build_variant (v0.1.0-rc.2) is of a default
# lane, as release/measurements.py reads it.
{ cat "$T/fp.txt"; lane | grep -v '^build_variant '; } >"$T/fp-release-old.txt"
if check "$T/fp-release-old.txt" && [ "$(grep -c '^ok ' "$T/out")" = 16 ] && grep -q '^ok    build_variant default' "$T/out"; then
  ok "check: a release file without build_variant is of a default lane"
else
  bad "check: a release file without build_variant"; show
fi
{ cat "$T/fp.txt"; lane | grep -v '^commit '; } >"$T/fp-release-nocommit.txt"
if check "$T/fp-release-nocommit.txt" && [ "$(grep -c '^ok ' "$T/out")" = 15 ] && ! grep -q 'commit' "$T/out"; then
  ok "check: a release file without commit, nothing said about it"
else
  bad "check: a release file without commit"; show
fi
# mismatch DESCRIPTION NAME FILE [NAME=VALUE...]: check fails, the 12
# values are ok and the lane line NAME is the one FAIL line.
mismatch() {
  local d="$1" n="$2" f="$3"; shift 3
  if ! check "$f" "$@" && [ "$(grep -c '^ok ' "$T/out")" = 15 ] && [ "$(grep -c '^FAIL ' "$T/out")" = 1 ] && grep -q "^FAIL  $n " "$T/out"; then
    ok "check: fails on $d"
  else
    bad "check: does not fail on $d"; show
  fi
}
sed 's/^chain mainnet/chain hoodi/' "$T/fp-release.txt" >"$T/fp-lane-hoodi.txt"
mismatch "chain hoodi in the file, a mainnet build" chain "$T/fp-lane-hoodi.txt"
# variant is read from the images (release/image-variant.py), not from
# IMAGE_VARIANT: the same test images pass as test and fail as prod under
# either setting, and prod images the other way round.
sed 's/^variant test/variant prod/' "$T/fp-release.txt" >"$T/fp-lane-prod.txt"
for setting in test prod; do
  if check "$T/fp-release.txt" IMAGE_VARIANT=$setting && [ "$(grep -c '^ok ' "$T/out")" = 16 ]; then
    ok "check: variant test in the file, test images, IMAGE_VARIANT=$setting"
  else
    bad "check: variant test in the file, test images, IMAGE_VARIANT=$setting"; show
  fi
  mismatch "variant prod in the file, test images, IMAGE_VARIANT=$setting" variant "$T/fp-lane-prod.txt" IMAGE_VARIANT=$setting
done
fake_variant prod
{ write_fp; lane | sed 's/^variant test/variant prod/'; } >"$T/fp-prod.txt"
{ write_fp; lane; } >"$T/fp-prod-as-test.txt"
if check "$T/fp-prod.txt" && [ "$(grep -c '^ok ' "$T/out")" = 16 ]; then
  ok "check: variant prod in the file, prod images, IMAGE_VARIANT unset"
else
  bad "check: variant prod in the file, prod images"; show
fi
mismatch "variant test in the file, prod images, IMAGE_VARIANT=test" variant "$T/fp-prod-as-test.txt" IMAGE_VARIANT=test
fake_variant test
sed 's/^build_variant default/build_variant dvt/' "$T/fp-release.txt" >"$T/fp-lane-dvt.txt"
mismatch "build_variant dvt in the file, DVT unset" build_variant "$T/fp-lane-dvt.txt"
# DVT=1 on dvt outputs equal to the default ones: a release file without
# build_variant is of a default lane and fails; a file without lane lines
# (v0.1.0-rc.1, or a plain build) says nothing about lanes.
for f in aarch64/bin/runner-aws x86_64/bin/runner-azure x86_64/bin/runner-gcp; do cp "$B/$f" "$B/$f-dvt"; done
for dir in nitro gcp azure; do cp -r "$B/$dir" "$B/$dir-dvt"; done
mismatch "a release file without build_variant, DVT=1" build_variant "$T/fp-release-old.txt" DVT=1
if check "$T/fp.txt" DVT=1 && [ -z "$(lane_out)" ] && [ "$(grep -c '^ok ' "$T/out")" = 12 ]; then
  ok "check: a file without lane lines, DVT=1, nothing said about lanes"
else
  bad "check: a file without lane lines, DVT=1"; show
fi
sed "s/^commit .*/commit $OTHER_COMMIT/" "$T/fp-release.txt" >"$T/fp-lane-commit-other.txt"
if check "$T/fp-lane-commit-other.txt" && [ "$(grep -c '^ok ' "$T/out")" = 15 ] && grep -q "^note  commit $OTHER_COMMIT" "$T/out" && ! grep -q '^FAIL ' "$T/out"; then
  ok "check: another commit in the file, a note and exit 0"
else
  bad "check: another commit in the file"; show
fi
# A tree without .git inside another repo: HEAD there is the outer
# repo's, not this tree's, so the commit is unknown and never ok.
mkdir -p "$T/outer"
cp -r "$R" "$T/outer/repo"
rm -rf "$T/outer/repo/.git"
git -C "$T/outer" init -q
git -C "$T/outer" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -q --allow-empty -m outer
OUTER_COMMIT="$(git -C "$T/outer" rev-parse HEAD)"
sed "s/^commit .*/commit $OUTER_COMMIT/" "$T/fp-release.txt" >"$T/fp-lane-outer.txt"
if env -u CHAIN -u CHAIN_JSON -u DVT -u IMAGE_VARIANT -u SIGNER_BUILD_OVERLAY_DIR bash "$T/outer/repo/scripts/generic-images.sh" check "$T/fp-lane-outer.txt" >"$T/out" 2>&1 &&
  ! grep -q '^ok    commit' "$T/out" && grep -q "^note  commit $OUTER_COMMIT, not the checked-out commit unknown" "$T/out"; then
  ok "check: a tree without .git inside another repo, commit unknown"
else
  bad "check: a tree without .git takes the outer repo's HEAD"; show
fi
rm -rf "$T/outer"
sed 's/^variant test/variant debug/' "$T/fp-release.txt" >"$T/fp-lane-variant.txt"
refuse "a lane variant other than test or prod" "$T/fp-lane-variant.txt"
sed 's/^build_variant default/build_variant fast/' "$T/fp-release.txt" >"$T/fp-lane-bv.txt"
refuse "a build_variant other than default or dvt" "$T/fp-lane-bv.txt"
sed 's/^commit .*/commit abc123/' "$T/fp-release.txt" >"$T/fp-lane-commit.txt"
refuse "a commit that is not 40 hex digits" "$T/fp-lane-commit.txt"
sed 's/^chain mainnet/chain sepolia/' "$T/fp-release.txt" >"$T/fp-lane-chain.txt"
refuse "a chain this repo does not build" "$T/fp-lane-chain.txt"
{ cat "$T/fp-release.txt"; echo "chain mainnet"; } >"$T/fp-lane-twice.txt"
refuse "a lane line given twice" "$T/fp-lane-twice.txt"

# ---- the links of the offline namespace (offline_links, scripts/common.sh) --
# The text is what "ip -o link" prints in a new network namespace. mac is
# the output in the build shell on Docker Desktop for macOS, whose kernel
# has the tunnel modules built in.
links() { bash -c '. "$1/scripts/common.sh" && offline_links' _ "$R" >"$T/out" 2>&1; }
lo='1: lo: <LOOPBACK> mtu 65536 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00'
mac="$lo"'
2: tunl0@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ipip 0.0.0.0 brd 0.0.0.0
3: gre0@NONE: <NOARP> mtu 1476 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/gre 0.0.0.0 brd 0.0.0.0
4: gretap0@NONE: <BROADCAST,MULTICAST> mtu 1462 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff
5: erspan0@NONE: <BROADCAST,MULTICAST> mtu 1450 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff
6: ip_vti0@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ipip 0.0.0.0 brd 0.0.0.0
7: ip6_vti0@NONE: <NOARP> mtu 1428 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/tunnel6 :: brd :: permaddr 1e03:6d38:c8a8::
8: sit0@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/sit 0.0.0.0 brd 0.0.0.0
9: ip6tnl0@NONE: <NOARP> mtu 1452 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/tunnel6 :: brd :: permaddr 76d8:a6c9:91b6::
10: ip6gre0@NONE: <NOARP> mtu 1448 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/gre6 :: brd :: permaddr eec0:3c31:f55b::'
links_ok() { # links_ok DESCRIPTION TEXT
  if printf '%s\n' "$2" | links; then ok "links: $1"; else bad "links: $1 is refused"; show; fi
}
links_refused() { # links_refused DESCRIPTION LINK TEXT: refused with a message that names LINK
  if printf '%s\n' "$3" | links; then
    bad "links: $1 is accepted"
  elif grep -q "link $2\$" "$T/out"; then
    ok "links: $1 is refused"
  else
    bad "links: $1 is refused without naming $2"; show
  fi
}
links_ok "lo alone" "$lo"
links_ok "lo and the kernel's fallback tunnels (Docker Desktop for macOS)" "$mac"
links_refused "lo and eth0" eth0@if7 "$lo"'
2: eth0@if7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default\    link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff link-netnsid 0'
links_refused "a fallback tunnel that is up" tunl0@NONE "$lo"'
2: tunl0@NONE: <NOARP,UP,LOWER_UP> mtu 1480 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/ipip 0.0.0.0 brd 0.0.0.0'
links_refused "an unknown name that is down, with @NONE" tun9@NONE "$lo"'
2: tun9@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ipip 0.0.0.0 brd 0.0.0.0'
links_refused "a fallback name on another device" gre0@eth0 "$lo"'
2: gre0@eth0: <NOARP> mtu 1476 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/gre 0.0.0.0 brd 0.0.0.0'
links_refused "a name that ends in lo" foo-lo "$lo"'
2: foo-lo: <BROADCAST,NOARP> mtu 1500 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff'
links_refused "a name that starts with a fallback name" tunl0x@NONE "$lo"'
2: tunl0x@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ipip 0.0.0.0 brd 0.0.0.0'
links_refused "a fallback tunnel with the UP flag and state DOWN" gretap0@NONE "$lo"'
2: gretap0@NONE: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1462 qdisc noqueue state DOWN mode DEFAULT group default qlen 1000\    link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff'
links_refused "a fallback tunnel with state DOWN only later in the line" sit0@NONE "$lo"'
2: sit0@NONE: <NOARP> mtu 1480 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/sit 0.0.0.0 brd 0.0.0.0\    alias x state DOWN y'
links_refused "a fallback tunnel without a flags field" tunl0@NONE "$lo"'
2: tunl0@NONE: mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ipip 0.0.0.0 brd 0.0.0.0'
# A last line without a newline is read too.
if printf '%s\n%s' "$lo" '2: eth0@if7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default' | links; then
  bad "links: a last line without a newline is accepted"
elif grep -q 'link eth0@if7$' "$T/out"; then
  ok "links: a last line without a newline is refused"
else
  bad "links: a last line without a newline is refused without naming eth0@if7"; show
fi
if printf '' | links; then
  bad "links: no output of ip is accepted"
elif grep -q 'shows no lo' "$T/out"; then
  ok "links: no output of ip is refused"
else
  bad "links: no output of ip is refused without saying that lo is missing"; show
fi

echo "generic-images-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
