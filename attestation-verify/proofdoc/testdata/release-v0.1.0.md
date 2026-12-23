0.1.0, on main at `00c108e7`.

Since rc.3:
- #243 hardening: ContributionAndProof length check, AWS decrypt wipes plaintext on bad padding; doc notes
- #244 on Azure and GCP, a share write that failed locally but may be in the state copy no longer leaves the signer with no keys after a restart
- #245 a revoked client certificate is refused in every DER encoding
- #246 the Nitro lock check counts an `AWS_RAM` key policy
- #247 Hoodi chain file has Gloas at epoch 143616; `setup-tool check -chain` warns about a setup without the fork, and refuses it from the update deadline on (fork epoch − `max_sign_epochs_ahead_of_clock` − 1, epoch 143613 on Hoodi)
- #248 Gloas PTC votes, payload envelopes and proposer preferences sign only as typed messages, also with `allow_unverified_nonslashable_signing` on

Before upgrading, read [docs/upgrade.md](docs/upgrade.md):
- AWS with a locked key (#246): the runner now lists the key's policies, so the parent role needs `kms:ListKeyPolicies`. A key created locked before 0.1.0 cannot get it, and on mainnet the runner does not start on such a key. Move that signer as a new signer with a new key. The policy template and both Terraform modules grant the permission to new keys.
- Moving keys to a new signer: keep the old setup's chain timing and the same or a higher `max_sign_epochs_ahead_of_clock`, or import the keys with their slashing history (EIP-3076 interchange). See `docs/upgrade.md`, "When this works".
- Hoodi (#247): Gloas starts at epoch 143616 (2026-12-15 19:12 UTC).
  - Running signer: send an open config update with the fork (version `0x80000910`, `gloas_fork_epoch: 143616`) before epoch 143613. After that, the signer refuses it.
  - Gateway: add the same to the `chain` part of `gateway.yml` (example in `gateway/README.md`).
  - New setup: the new chain file already has the fork.
  - Redeploying a GCP or Azure signer that already has the update: the setup file still shows no fork, so set `SETUP_HAS_FORK_UPDATE=1` for `deploy.sh`, or pass `-has-fork-update` to `setup-tool check`.
- Client certificates (#245): a revoked client certificate could still connect if it was sent in another encoding. It cannot any more.
  - Side effect: the runner now refuses a client certificate that its CA signed with anything other than RSA, Ed25519 or ECDSA (P-224, P-256, P-384, P-521). This also applies when nothing is revoked. Check your client CA before the upgrade.
  - Your `revoked_client_certs` entries keep working. For a new entry, use the fingerprint of the issued certificate file (see `signer-protocol/docs/protocol.md`, "Client roles").
- Bare roots (#248): the runner refuses root types 7, 8 and 9 (PTC vote, payload envelope, proposer preferences) with `POLICY_DOMAIN`, with `allow_unverified_nonslashable_signing` on or off. These messages sign only as typed kinds. The gateway already uses the typed kinds.

All measurements are new except Nitro PCR1 and the parent tools forwarder and udprelay.

HEALTH reports `0.1.0` (mainnet build) and `0.1.0+hoodi` (hoodi build).

## Measurements

### mainnet, prod images

Azure `STDIO=disable`, GCP `log_redirect=never`.

```
allowed_image_measurements = nitro 0x9fa44a567c194b28f2c95a2c154644a7f541ab1a222acb1efdebd9f18b54931ad73ffa9fc292197b6727c54e8cb8e549 0x745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8 0x3221ddb0325210a22e03d55f61df70631d0fe8cd3caabfc2a835b1fae51b10e718355447d440f96d48291c8a3110c213
allowed_image_measurements = azure 0x82e1d062c06fb52c9a174c796ae225679a8d5d0717c995a34686fab0b8fde7e4
allowed_image_measurements = gcp 0xbf92b785408f5fd8a20025c1d673672c1c3ebd6e7cec27a0b9e3aef4a9cf9095
```

| Image | Value |
|---|---|
| Nitro PCR0 (aarch64 EIF) | `9fa44a567c194b28f2c95a2c154644a7f541ab1a222acb1efdebd9f18b54931ad73ffa9fc292197b6727c54e8cb8e549` |
| Nitro PCR1 | `745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8` |
| Nitro PCR2 | `3221ddb0325210a22e03d55f61df70631d0fe8cd3caabfc2a835b1fae51b10e718355447d440f96d48291c8a3110c213` |
| Azure image digest | `sha256:2ef2889f51c34cc48b625fec2ba364afe63a6080778149faa475d4e414c11348` |
| Azure CCE policy sha256 | `82e1d062c06fb52c9a174c796ae225679a8d5d0717c995a34686fab0b8fde7e4` |
| GCP image digest | `sha256:bf92b785408f5fd8a20025c1d673672c1c3ebd6e7cec27a0b9e3aef4a9cf9095` |
| runner-aws (linux-arm64) | `2867803d73433512e49e8aab70863a8528b462c526fa2a4f5fdb0f5e71ab69eb` |
| runner-azure (linux-amd64) | `5df1099f6111239a3777cc5a09ca4c71b7635eea9023d3de192cea3a2447e537` |
| runner-gcp (linux-amd64) | `2b38a069b350c22746f1130ab5bee48deed37cbe040c89efadf7338c7e67b784` |

### hoodi, prod images

Azure `STDIO=disable`, GCP `log_redirect=never`.

```
allowed_image_measurements = nitro 0xd7c85b629171eaddf62ebe2ddcc4f9675d8c213c9d5a1c8ee6aac295bd23a826f559d290e0c8432876caf8c24bfcb2eb 0x745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8 0x2b0dd5ff1450eb3fce457a8879961d7165e5c163cc9b8827a3edb8653da6c2ed72b75a1e160aa74dd8eb953486ec66d1
allowed_image_measurements = azure 0xb7a76714c10923f1836ebac37f51dbea0df371bd3d4a2480c0825cf60b4804e8
allowed_image_measurements = gcp 0x36bb604187f39c356beb20810c60f9de852c9d61ab8fbd71f384291c7762bdd7
```

### hoodi, test images

Azure `STDIO=enable`, GCP `log_redirect=always`: the operator can read
the runner's logs. Same runners and Nitro EIF as hoodi prod. Test images
exist for hoodi only; a mainnet build is prod only.

```
allowed_image_measurements = nitro 0xd7c85b629171eaddf62ebe2ddcc4f9675d8c213c9d5a1c8ee6aac295bd23a826f559d290e0c8432876caf8c24bfcb2eb 0x745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8 0x2b0dd5ff1450eb3fce457a8879961d7165e5c163cc9b8827a3edb8653da6c2ed72b75a1e160aa74dd8eb953486ec66d1
allowed_image_measurements = azure 0x1a01cd2c0e2f41978995731875c3be429a0dd38e01958ea82b3944625e7f9810
allowed_image_measurements = gcp 0x292ac972520b5264db464debde4e1557b63b70eb6df985e60e0ad92116002343
```

| Image | hoodi prod | hoodi test |
|---|---|---|
| Nitro PCR0 | `d7c85b629171eaddf62ebe2ddcc4f9675d8c213c9d5a1c8ee6aac295bd23a826f559d290e0c8432876caf8c24bfcb2eb` | same |
| Nitro PCR1 | `745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8` | same |
| Nitro PCR2 | `2b0dd5ff1450eb3fce457a8879961d7165e5c163cc9b8827a3edb8653da6c2ed72b75a1e160aa74dd8eb953486ec66d1` | same |
| Azure image digest | `sha256:20f07584c3c413c08d9835d241c28e646809a0548453eaadefa1f12903864cda` | same |
| Azure CCE policy sha256 | `b7a76714c10923f1836ebac37f51dbea0df371bd3d4a2480c0825cf60b4804e8` | `1a01cd2c0e2f41978995731875c3be429a0dd38e01958ea82b3944625e7f9810` |
| GCP image digest | `sha256:36bb604187f39c356beb20810c60f9de852c9d61ab8fbd71f384291c7762bdd7` | `sha256:292ac972520b5264db464debde4e1557b63b70eb6df985e60e0ad92116002343` |
| runner-aws-hoodi (linux-arm64) | `e7ee7a6b72090b4d12d6975aa6f061710d0a28b1fd200d926aa47a7a2a1dd0bb` | same |
| runner-azure-hoodi (linux-amd64) | `3571a209b1c16efa357a7f959fa524161a3ef621543d0ba263e604be44c02153` | same |
| runner-gcp-hoodi (linux-amd64) | `87d98aa19b35e05de534a8d12bf20cb8440323da3850502b531d265204233da9` | same |

### mainnet, prod, dvt images

Same settings as mainnet prod, built with `DVT=1`.

```
allowed_image_measurements = nitro 0x47e967606f75838a47049dbaaeb39b7a07a136260b1422646400d087046dba71946afaaecf2c6bdcbe8a3726cbd74540 0x745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8 0x496d4b427a3f8265336338365b84460c37351add69fadf8ead79ca3813b7b807ec6b507766644e620acb1a69d09e568d
allowed_image_measurements = azure 0x70bd39d6b2b5528618141fb16a4c41b23e2f4e0822149b8de0ced57926f4e9d3
allowed_image_measurements = gcp 0xc8edebd01bb00b944f93bec10f254885c869904c8dc736ec89cd6f1f2ed32f7f
```

| Image | Value |
|---|---|
| Azure image digest | `sha256:294d8a7560ad8e2e757df17fbd1ce6aa423a42cb33f1b6a81b0c5b0561d533d4` |
| runner-aws-dvt (linux-arm64) | `531af2ca3a1eb6605d0564b3d8db1c949ac55e3d9e0bb8544a32efc90eed5dd0` |
| runner-azure-dvt (linux-amd64) | `a0edc7dc0e7094a6d3870ab16f1e39fbdc2c11d384ee22145a0d457de191a8dc` |
| runner-gcp-dvt (linux-amd64) | `89964b88fd1fee786fa92c037d3ee2c3815cf16640472d93cd797a9f2d970085` |

### hoodi, dvt images

Built with `DVT=1`. Prod and test as for the default hoodi images.

```
# prod
allowed_image_measurements = nitro 0xb77318809fd83a8557aa5bbd97a2f1557d66b2e86e8d3f4c367e6637e832c92a3a5ff7421a2e1e7c193db93b805cee71 0x745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8 0x8e45a9f70e1cfb270ab179cc8a60737c407aa0a3f5273e740d020ad908cc78b32e75bfb4c82658ea3c74dc35af3355c2
allowed_image_measurements = azure 0xabbc5b4424f79a2c509568db19766de7abc8d22ffde98d018ef1716f038d7526
allowed_image_measurements = gcp 0x3dbe68e80b16f6f8eaf3aa0dcb397890dda0be11bfa10b9c8e7869a84f233a85
# test
allowed_image_measurements = nitro 0xb77318809fd83a8557aa5bbd97a2f1557d66b2e86e8d3f4c367e6637e832c92a3a5ff7421a2e1e7c193db93b805cee71 0x745004eab9a0fb4a67973b261c6e7fa5418dc870292927591574385649338e54686cdeb659f3c6c2e72ba11aba2158a8 0x8e45a9f70e1cfb270ab179cc8a60737c407aa0a3f5273e740d020ad908cc78b32e75bfb4c82658ea3c74dc35af3355c2
allowed_image_measurements = azure 0xf239c5025eaceb922be1e9d1baf06e8863f0d5a3c221c44155dec1b9c357d258
allowed_image_measurements = gcp 0xee52fb3b7177811055c68ceabe5fed3f77d50a61ff112d855c5217b00fd1d3e8
```

| Image | hoodi prod dvt | hoodi test dvt |
|---|---|---|
| Azure image digest | `sha256:d59e5914b5d9e5a65687c8cff95f2ed284f1076f08906dcd3327759a9493c48b` | same |
| runner-aws-hoodi-dvt (linux-arm64) | `8204566ec5bddb9ac2208d82a16d6ba0b7aabec3b094d247734d7ec34fc00973` | same |
| runner-azure-hoodi-dvt (linux-amd64) | `9f8a0719621f6e8692db3593cabaf77143651266541277ada5a739dd22d28908` | same |
| runner-gcp-hoodi-dvt (linux-amd64) | `5ed4f0ab7b54d5c3892bb29189667f3440df5a47564c71ef2992f6cd89a2930e` | same |

### Nitro parent tools (both chains, default and dvt)

| Binary (linux-arm64) | sha256 |
|---|---|
| hostagent | `ed6d764e1b61497bf299143e30910b72dbf80ddef111fbb0467c16dc56bf55e1` |
| forwarder | `9bbc1a3b034cd6e70fcecf9af6ebf1144650bd27167dbc1bdd0836efbf298f30` |
| udprelay | `ded3f8a5f35f89ddf6acc07376af1cd435eb2c4fb47b07cbf6c5f96982e258fd` |

## How it was built

By hand with `release/release-build.sh`, each lane twice from clean checkouts; `release/compare.sh` found them identical. Builder unchanged since rc.3. BuildKit v0.35.1 and docker/dockerfile 1.29.0 pinned by digest (#232). `az confcom` 2.3.0, in a network namespace with only loopback. Host: WSL2 Ubuntu 24.04, Docker Desktop 29.9.3 with the containerd image store.

## Rebuild

On an x86_64 Linux host. `release/release-build.sh` checks the host first
and names the fix for anything missing: Docker with the containerd image
store and buildx, Docker Hub access, qemu-user-static,
binutils-aarch64-linux-gnu, `az` with `confcom` 2.3.0
(`platform-azure/deploy/deploy.sh confcom-install`), jq, python3 and any
Go. On Ubuntu 24.04 also allow user namespaces for the Azure policy step:
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. Leave
`BUILDKIT_BUILDER` unset: the lane makes its own builder.

```sh
git clone https://github.com/lidofinance/tee-signer && cd tee-signer
git checkout v0.1.0
for spec in mainnet:prod hoodi:prod hoodi:test; do
  [ ! -d build ] || { chmod -R u+w build && rm -rf build; }
  CHAIN=${spec%%:*} IMAGE_VARIANT=${spec#*:} release/release-build.sh "$HOME/v010/${spec/:/-}"
done
grep -v '^#' "$HOME/v010/mainnet-prod/fingerprints-mainnet.txt"
python3 -I release/measurements.py --tag v0.1.0 \
  --commit "$(git rev-parse HEAD)" --chain mainnet --variant prod \
  "$HOME/v010/mainnet-prod/fingerprints-mainnet.txt" | jq -r '.images[].setup_line'
```

For the dvt images run the same loop with `DVT=1`. Each lane needs a new or empty output folder outside the checkout. Then
compare your `fingerprints-<chain>.txt` lines (comments aside) with the
tables above, or two build folders with `release/compare.sh A B`.


