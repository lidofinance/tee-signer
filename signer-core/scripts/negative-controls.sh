#!/usr/bin/env bash
# Shows the tests catch real bugs: builds copies of the core with one
# deliberate bug each and checks that the matching suite now fails.
# Mutants are built under build/mutants/ and never touch src/.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

BUILD="$CORE_DIR/build/$HOST_ARCH"
BLST_LIB="$BUILD/blst/libblst.a"
[ -f "$BLST_LIB" ] || make -C "$CORE_DIR" -j"$(nproc)" blst >/dev/null
[ -f "$BUILD/eip3076.txt" ] || { echo "run scripts/test.sh first" >&2; exit 1; }

status=0
# mutant <name> <file> <sed expression> <test binary> <test args...>
mutant() {
  local name="$1" file="$2" expr="$3" bin="$4"
  shift 4
  local dir="$CORE_DIR/build/mutants/$name"
  rm -rf "$dir"
  mkdir -p "$dir"
  cp -r "$CORE_DIR/src" "$CORE_DIR/include" "$CORE_DIR/tests" "$CORE_DIR/Makefile" "$dir/"
  sed -i -e "$expr" "$dir/$file"
  if cmp -s "$dir/$file" "$CORE_DIR/$file"; then
    echo "ERROR mutant $name: sed changed nothing in $file"
    status=1
    return
  fi
  if ! make -C "$dir" -j"$(nproc)" BUILD=out MARKFORMAT_DIR="$CORE_DIR/../markformat" BLST_SRC="$BLST_DIR" BLST_LIB="$BLST_LIB" "out/$bin" >"$dir/build.log" 2>&1; then
    echo "ERROR mutant $name: does not build (build/mutants/$name/build.log)"
    status=1
    return
  fi
  if "$dir/out/$bin" "$@" >"$dir/run.log" 2>&1; then
    echo "MISSED mutant $name: $bin still passes"
    status=1
  else
    echo "CAUGHT mutant $name: $bin fails ($(grep -E '^(SSZ_STATIC|BLS_SIGN|EIP3076|UNIT|restart property)' "$dir/run.log" | head -2 | tr '\n' ';'))"
  fi
}

# fuzz_mutant <name> <file> <sed expression> <target> <seconds>: the fuzz
# target built from the mutant must crash within <seconds>, from an empty
# corpus (fuzz/regress holds an input that catches it at once; this shows
# the oracle finds it without one).
fuzz_mutant() {
  local name="$1" file="$2" expr="$3" t="$4" secs="$5" start end
  local dir="$CORE_DIR/build/mutants/$name"
  rm -rf "$dir"
  mkdir -p "$dir/corpus"
  cp -r "$CORE_DIR/src" "$CORE_DIR/include" "$CORE_DIR/tests" "$CORE_DIR/fuzz" "$CORE_DIR/Makefile" "$dir/"
  sed -i -e "$expr" "$dir/$file"
  if cmp -s "$dir/$file" "$CORE_DIR/$file"; then
    echo "ERROR mutant $name: sed changed nothing in $file"
    status=1
    return
  fi
  if ! make -C "$dir" -j"$(nproc)" BUILD=out MARKFORMAT_DIR="$CORE_DIR/../markformat" BLST_SRC="$BLST_DIR" BLST_LIB="$BLST_LIB" \
    FUZZ_DRIVER="$REPO_ROOT/devkit/cfuzz/driver.c" "out/fuzz/fuzz_$t" >"$dir/build.log" 2>&1; then
    echo "ERROR mutant $name: does not build (build/mutants/$name/build.log)"
    status=1
    return
  fi
  start=$(date +%s)
  if "$dir/out/fuzz/fuzz_$t" -max_total_time="$secs" -timeout=60 -artifact_prefix="$dir/" \
    "$dir/corpus" >"$dir/run.log" 2>&1; then
    echo "MISSED mutant $name: fuzz_$t ran ${secs}s without a crash"
    status=1
  else
    end=$(date +%s)
    echo "CAUGHT mutant $name: fuzz_$t crashed after $((end - start))s ($(grep -m1 -oE 'FUZZ ORACLE== [^ ]+' "$dir/run.log" | cut -d' ' -f3))"
  fi
}

mutant ssz-index src/ssz.c 's/chunk_u64(c\[1\], v->index);/chunk_u64(c[1], v->index + 1);/' \
  test_ssz_static minimal "$CS_SSZ_DIR" "$SSZ_COUNTS"
# The Gloas containers against the spec vectors: a wrong field in
# ProposerPreferences, a wrong field in the ExecutionPayload of an envelope,
# and a Gloas Attestation with three active fields instead of four.
mutant preferences-gas-limit src/ssz.c 's/chunk_u64(c\[4\], v->target_gas_limit);/chunk_u64(c[4], v->target_gas_limit + 1);/' \
  test_ssz_static minimal "$CS_SSZ_DIR" "$SSZ_COUNTS"
mutant envelope-slot-number src/ssz.c 's/chunk_u64(c\[18\], v->slot_number);/chunk_u64(c[18], v->slot_number + 1);/' \
  test_ssz_static minimal "$CS_SSZ_DIR" "$SSZ_COUNTS"
mutant gloas-aggregate-active-fields src/typed.c 's/active\[CHUNK\] = {0x0f}/active[CHUNK] = {0x07}/' \
  test_ssz_static minimal "$CS_SSZ_DIR" "$SSZ_COUNTS"
# The sync committee containers against the spec vectors: two fields in the
# wrong order in SyncCommitteeContribution and in SyncAggregatorSelectionData.
mutant contribution-field-order src/typed.c 's/chunk_u64(c_fields\[0\], out->slot);/chunk_u64(c_fields[0], out->subcommittee_index);/; s/chunk_u64(c_fields\[2\], out->subcommittee_index);/chunk_u64(c_fields[2], out->slot);/' \
  test_ssz_static minimal "$CS_SSZ_DIR" "$SSZ_COUNTS"
mutant sync-selection-field-order src/typed.c 's/chunk_u64(fields\[0\], slot);/chunk_u64(fields[0], subcommittee_index);/; s/chunk_u64(fields\[1\], subcommittee_index);/chunk_u64(fields[1], slot);/' \
  test_ssz_static minimal "$CS_SSZ_DIR" "$SSZ_COUNTS"
# The mainnet preset against the mainnet vectors: a wrong committee size
# (AggregateAndProof) and a wrong sync committee size (ContributionAndProof).
mutant mainnet-preset-committee-size src/typed.c 's/SC_PRESET_MAINNET = {2048, 64, 512, 4}/SC_PRESET_MAINNET = {4096, 64, 512, 4}/' \
  test_ssz_static mainnet "$CS_SSZ_MAINNET_DIR" "$SSZ_COUNTS"
mutant mainnet-preset-sync-committee-size src/typed.c 's/SC_PRESET_MAINNET = {2048, 64, 512, 4}/SC_PRESET_MAINNET = {2048, 64, 256, 4}/' \
  test_ssz_static mainnet "$CS_SSZ_MAINNET_DIR" "$SSZ_COUNTS"
mutant ssz-pubkey-padding src/ssz.c 's/chunk_bytes(c\[1\], b + 32, 16);/memcpy(c[1], b + 16, 32);/' \
  test_unit "$CORE_DIR/tests/data"
mutant bls-dst src/bls.c 's/SSWU_RO_POP_/SSWU_RO_NUL_/' \
  test_bls_sign "$CST_BLS_DIR"
mutant no-surround-check src/slashing.c 's/if (source_epoch < st->ram.source_epoch)/if (0)/' \
  test_eip3076 "$BUILD/eip3076.txt"
mutant restart-forgets-source src/slashing.c 's/st->ram = st->committed;/st->ram = st->committed; st->ram.source_epoch = 0;/' \
  test_unit "$CORE_DIR/tests/data"
mutant window-source-too-low src/slashing.c 's/next.source_epoch = s_hi;/next.source_epoch = source_epoch ? source_epoch - 1 : 0;/' \
  test_unit "$CORE_DIR/tests/data"
mutant exit-index-ignored src/policy.c 's/return SC_ERR_POLICY_INDEX;/return SC_OK;/' \
  test_unit "$CORE_DIR/tests/data"
mutant repeat-any-root src/signer.c 's/memcmp(last, root, SC_ROOT_LEN) == 0/memcmp(last, root, 0) == 0/' \
  test_unit "$CORE_DIR/tests/data"
# An import that keeps the repeat roots: a resend of a vote or block that
# the imported history covers would skip the marks.
mutant import-keeps-repeat-roots src/signer.c 's/memset(&v->repeat, 0, sizeof v->repeat);/(void)v;/' \
  test_unit "$CORE_DIR/tests/data"
# The same for the Gloas roots: a resend of a PTC vote or an envelope.
mutant import-keeps-gloas-roots src/signer.c 's/v->gloas \&= ~(G_PTC_ROOT | G_ENVELOPE_ROOT);//' \
  test_unit "$CORE_DIR/tests/data"
mutant device-window-source-too-low src/slashing.c 's/s_hi = source;/s_hi = source ? source - 1 : 0;/' \
  test_unit "$CORE_DIR/tests/data"
# The two ways the device mark's source bound rose above the signed source
# before the non-finality fix: a source window, and a cover that sets the
# bound to epoch - 1 (as the cover did then: in its check and its raise).
mutant device-source-window src/slashing.c 's/s_hi = source;/s_hi = sc_min64(sc_sat_add(source, ahead->source_epochs), next.target_epoch);/' \
  test_unit "$CORE_DIR/tests/data"
mutant cover-raises-source src/slashing.c 's/epoch <= device->target_epoch/epoch <= device->target_epoch \&\& (epoch ? epoch - 1 : 0) <= device->source_epoch/; s/ctx, epoch, 0, 0);/ctx, epoch, 1, epoch ? epoch - 1 : 0);/' \
  test_unit "$CORE_DIR/tests/data"
# sc_sign_root: any domain type accepted, and any RANDAO root accepted.
mutant root-any-domain src/signer.c 's/^    if (i == n)$/    if (0)/' \
  test_unit "$CORE_DIR/tests/data"
mutant root-randao-unchecked src/signer.c 's/if (memcmp(want, object_root, SC_ROOT_LEN) != 0)/if (0)/' \
  test_unit "$CORE_DIR/tests/data"
# sc_sign_root: the Gloas domain types (envelope, PTC vote, proposer
# preferences) back among the bare-root domains.
mutant root-gloas-domains src/signer.c 's|{0x09, 0, 0, 0}, /\* DOMAIN_CONTRIBUTION_AND_PROOF \*/|& {0x0b, 0, 0, 0}, {0x0c, 0, 0, 0}, {0x0d, 0, 0, 0},|' \
  test_unit "$CORE_DIR/tests/data"
# sc_signer_set_schedule: no margin epoch, activate_at ignored, sums that
# wrap, and the Gloas state left out of the comparison.
mutant schedule-no-margin src/signer.c 's/s->cfg.max_epochs_ahead), 1);/s->cfg.max_epochs_ahead), 0);/' \
  test_unit "$CORE_DIR/tests/data"
mutant schedule-ignores-activate-at src/signer.c 's/sc_max64(activate_at, now)/sc_max64(activate_at * 0, now)/' \
  test_unit "$CORE_DIR/tests/data"
mutant schedule-wrapping-sum src/signer.c 's/limit = sc_sat_add(sc_sat_add(limit, s->cfg.max_epochs_ahead), 1);/limit = limit + s->cfg.max_epochs_ahead + 1;/' \
  test_unit "$CORE_DIR/tests/data"
mutant schedule-ignores-gloas src/signer.c 's/return cfg->gloas_scheduled && epoch/return 0 \&\& epoch/' \
  test_unit "$CORE_DIR/tests/data"
# A set with activate_at: the clock reading of a signing call left out, or
# the trusted clock also left out for activate_at 0.
mutant set-ignores-signing-clock src/signer.c 's/return sc_max64(activate_at, s->sign_now);/return activate_at;/' \
  test_unit "$CORE_DIR/tests/data"
mutant set-signing-clock-at-zero src/signer.c 's/if (apply \&\& activate_at)/if (apply)/' \
  test_unit "$CORE_DIR/tests/data"
# Every other set and check: sign_now left out, so a clock that steps back
# below a reading a signing call made reopens the epochs it signed. The unit
# tests and the config fuzz target must both catch it.
mutant rule-ignores-signing-clock src/signer.c \
  's/return sc_max64(sc_max64(activate_at, now), s->sign_now);/return sc_max64(activate_at, now);/' \
  test_unit "$CORE_DIR/tests/data"
fuzz_mutant fuzz-rule-ignores-signing-clock src/signer.c \
  's/return sc_max64(sc_max64(activate_at, now), s->sign_now);/return sc_max64(activate_at, now);/' \
  config 60
exit $status
