# Mainnet preset ssz_static cases

`tests/mainnet` holds 60 ssz_static cases (240 files) of the
ethereum/consensus-specs release v1.7.0-beta.5, unchanged, at their paths in
the release asset `mainnet.tar.gz`
(sha256 `b11803f2fbbf5a01910c06d37e7001f32e8ce9c16d52ee78d2cb60ddfe52d775`,
the digest GitHub publishes for the asset). consensus-specs is under CC0 1.0.

They are the cases of the containers in `SSZ_CONTAINERS` whose root differs
between the minimal and the mainnet preset:

- AggregateAndProof of electra, fulu, gloas and heze (`committee_bits` and
  the bit list limit).
- ContributionAndProof of altair to heze (the subcommittee bit vector).

`scripts/test.sh` checks the files against `SHA256SUMS` and runs
`test_ssz_static mainnet` on them. `tests/data/ssz_static_counts.txt` names
their number per fork and container.

## Updating

When the pin in `scripts/common.sh` moves, download `mainnet.tar.gz` of the
new release, compare its sha256 with the digest on the release page, and run
in this folder:

```sh
rm -rf tests
tar -xzf mainnet.tar.gz --no-same-permissions --wildcards \
  'tests/mainnet/*/ssz_static/ContributionAndProof/*' \
  'tests/mainnet/electra/ssz_static/AggregateAndProof/*' \
  'tests/mainnet/fulu/ssz_static/AggregateAndProof/*' \
  'tests/mainnet/gloas/ssz_static/AggregateAndProof/*' \
  'tests/mainnet/heze/ssz_static/AggregateAndProof/*'
find tests -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
```

Add the AggregateAndProof folder of every later fork. To find the cases that
depend on the preset, extract all containers of `SSZ_CONTAINERS` from
`mainnet.tar.gz` and run `test_ssz_static minimal` on `tests/mainnet`: the
cases that fail are the ones to keep. Then set the mainnet lines of
`tests/data/ssz_static_counts.txt` and this file's digest.
