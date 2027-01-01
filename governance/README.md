# governance

> Provided as is, without warranty.

The setup and the approver rules: the setup format, approver sets, signed updates, time locks and signature contexts (`setupwire`), the chain of a runner's build (`runnerchain`), and the approved orders for share import (`importorder`). The runner checks every one of these inside the TEE. The human form of setups and updates (`setuptext`), the text that operators write and approvers read, is for the operator tools only: no runner links it (`scripts/check-deps.sh`, `scripts/check-imports.sh`).

Chain configs the setups and image builds use are in [chains/](chains). The real-cloud test procedure of the generic images is [docs/setup-phase-cloud-test.md](docs/setup-phase-cloud-test.md).

## Add a fork to a chain file

When a chain publishes the epoch of its next fork, add the fork to `chains/NAME.source.json` and build the chain file again. For Heze the open value is HEZE_FORK_EPOCH: no public network has one yet. Never commit a guess.

1. In `chains/NAME.source.json`, set `source.commit`, `source.commit_title` and `source.read_on` to the upstream commit that schedules the fork.
2. Under `config`, add `HEZE_FORK_VERSION` and `HEZE_FORK_EPOCH` as that commit has them, as strings. Mainnet's version is `0x08000000`.
3. Add `"HEZE"` at the end of `forks`.
4. Compare `gas_limit_max` with the `GAS_LIMIT_SCHEDULE` of the same config.
5. Run `chains/chain.sh build NAME`. The diff of `chains/NAME.json` must be one more entry in `forks`. `gloas_fork_epoch` stays.
6. Run `chains/chain.sh check-source NAME CONFIG_YAML GVR_FILE` against the upstream files.
7. Add the new `fork_schedule` line to `platform-aws/deploy/setup.template.conf`, `platform-azure/deploy/setup.template.conf` and `platform-gcp/deploy/setup.template.conf`. `scripts/chain-test.sh` compares all three with the chain file.
8. Update the tests that name the last fork: `scripts/chain-test.sh` and `signer-admin/cmd/setup-tool/main_test.go`.
9. Update the chain values in `gateway/README.md` and the open values in `docs/upgrade.md`.

The pinned chains are mainnet and Hoodi. The runner images hold no chain file. Their measurements stay the same. Running signers get the fork by an open update ([docs/upgrade.md](../docs/upgrade.md#heze-the-fork-after-gloas)).

## Setup format changes

A runner image reads one setup format (`setupwire.FormatVersion`), now 6. Format 6 moved the deposit fields into `deposit_policy` (with a list of withdrawal credentials), added `time_policy`, `deposit_policy` and `exit_policy` to the locked group, `revoked_client_certs` and `time_servers` to the open group, and `project_number` to the GCP key release. CONFIG_UPDATE went to version 2, and the change rules (`setupwire.Update.Decide`, changes.go) pick a fast path or the wait per changed field. Format 5 had added `sealing_key_release.kms_key_creation_date`. Later, still format 6, `required_features` became the last locked leaf; format 6 setups made before it do not decode and must be encoded and approved again. Each format change means every setup is encoded again and approved again. Steps: [docs/upgrade.md](../docs/upgrade.md#a-new-setup-format), "A new setup format".

Module path `github.com/lidofinance/tee-signer/governance`, with its own `go.mod`. It uses other modules of this repo only through their public packages (`scripts/check-imports.sh`).

Test it on its own from the repo root: `scripts/test-modules.sh governance`.
