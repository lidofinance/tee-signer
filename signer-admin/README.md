# signer-admin

> Provided as is, without warranty.

Operator tools, outside the TEE: `signer-admin` (drafts and signs setup updates and orders, `approver` and its agents), `cluster` (setups of a signer group), the admin client (`remote/admin`), and the key lifecycle tools: `share-import`, `setup-tool`, `identity-check` and `proof-check`. `signer-admin attest-proof` and `proof-verify` make and check an [attestation proof](#attestation-proof) for someone who cannot connect to the signers. `fakerunner` is a test runner for the tools.

The runner checks everything these tools send. None of them holds a validator key, except `signer-admin split`, the offline dealer of [Splitting existing keys](#splitting-existing-keys).

`signer-admin exit` signs a voluntary exit. Only the admin role may sign one, so the signing client cannot. It sends the exit to the signers of `cluster.json` in turn with each signer's admin connection file, keeps the first t partial signatures that verify under their share keys (t and the share indices come from the split file of `import-draft`; a cluster of one single-mode signer needs none), combines them, checks the result under the validator key and writes the beacon API body. It posts nothing. To broadcast:

```
signer-admin exit -cluster cluster.json -split split.json -pubkey 0x... -index 123 -epoch 0 -out exit.json
curl -X POST -H 'Content-Type: application/json' --data @exit.json http://BEACON:5052/eth/v1/beacon/pool/voluntary_exits
```

`-pubkey` is the validator key. For a dv_share cluster that is the group key (`distributed_public_key`): each dv_share signer lists its share under the share's own key and signs with it, and `exit` refuses a share key with a message that names its share index and group key. For the Obol exit flow see [Exits of dv_share keys](#exits-of-dv_share-keys).

Every setup file says `signing_mode`: `threshold` (the signers hold shares of t-of-n splits, n >= 2), `single` (one signer holds whole keys) or `dv_share` (each signer holds one share of each validator of a Charon cluster, [below](#charon-shares-signing_mode--dv_share)). One key is held by one runner: `signer-admin setup` refuses `single` with more than one signer and `threshold` with one, every tool that reads `cluster.json` refuses a single-mode cluster of more than one signer, and `import-draft` refuses a split file that gives one share index to two signers, or a split that does not fit the target's mode, as its runner does. `signer-admin setup` refuses a single-mode file whose signer is on GCP: that signer would hold keys alone (1 of 1), which is unsafe there (Cloud KMS has no lock on the key release rule). `-allow-gcp-unsafe-single-key` accepts the risk in the setup of such a one-signer GCP file and prints a WARNING line (a threshold file, or a signer that is not on GCP, refuses the flag); so does the key `sealing_key_release.unsafe_single_key_accepted = true` in the signer's section, which `setup-tool encode` warns about too. On mainnet the setup also needs `sealing_key_release.no_lock_accepted = true`, or it is refused: without it the runner would not start. `signer-admin import-draft` refuses a `not_after` more than 7 days from now: a runner takes shares under an order until its `not_after`, so keep it short. It drafts a 1 of 1 order to a GCP signer only with `-allow-gcp-unsafe-single-key`, and `show` prints the warning to each approver. Why, and what it means: [platform-gcp/deploy/README.md](../platform-gcp/deploy/README.md#setup), "Setup". A single-mode file whose signer is on Azure is refused too, without `-allow-azure-unsafe-single-key`: the operator tools ask for the same acceptance as on GCP, and on Azure the runner does not enforce it. Such a signer puts the whole validator key under one cloud account; use a threshold setup whose signers have separate administrators, or accept it with the flag. The flag writes nothing into the setup (an Azure setup has no key for it, and the runner applies no such rule), so it is asked for again where a whole key moves: `import-draft`, `assemble` of an import order, `import` and `share-import` need it for a single-mode Azure signer, and `setup-tool encode` and `check` for its setup; `show` and `sign` print the WARNING line without it. A threshold or dv_share file, or a signer that is not on Azure, refuses the flag. A signer that already runs 1 of 1 on Azure needs no flag for `status`, `pin`, `probe`, `show`, config updates, exits and the proof commands: [platform-azure/deploy/README.md](../platform-azure/deploy/README.md#single-node-signer), "Single-node signer".

Module path `github.com/lidofinance/tee-signer/signer-admin`, with its own `go.mod`. It uses other modules of this repo only through their public packages (`scripts/check-imports.sh`).

Test it on its own from the repo root: `scripts/test-modules.sh signer-admin`.

## Image pin

The verifier of a cloud runner trusts the image that the signer's `cloud.json` pins (`nitro_pcrs` PCR0 to PCR2, `cce_policy_sha256` or `gcp_image_digest`), signed by the key source the file names. Any runner image attests to its own measurement, and whoever hands over the file can name a key source of their own. So before the tools connect, they hold `cloud.json` to the signer's setup (`cluster.CheckConn`):

- The pin must be on the approved list: the setup's `allowed_image_measurements`, or that of the last signed locked update in the `updates` folder. The tools walk the chain from the setup: each update names the one before as `prev_hash`, has a higher version, and carries the signatures of the approvers of the one before. Copies of one update count as one; two different updates that replace the same version stop the tools, so remove the one that was not pushed. A file that does not decode or does not chain gets a warning, once per run, and the chain stops before it.
- An update comes into force on a runner at the later of its `activate_at` and its arrival plus the wait of its time lock. `push` refuses a locked update whose `activate_at` is earlier than now plus the wait, less 5 minutes (`setupwire.PushSlack`), so a pushed update comes into force within 5 minutes after its `activate_at`. Draft with a `-margin` that covers the time from draft to push. An image that an update adds counts from its `activate_at` plus 5 minutes on. An image that the last update drops counts until its `activate_at`, so `push` does not lock out the signers still on it. An update with `activate_at` 0 never lets its added images count, and its dropped images are off at once; `draft` always sets one.
- `setup_sha256` must be the hash of the setup. When `cloud.json` has none, the tools pin that hash on the connection.
- The trust anchor must be the setup's: the verifier of the setup's platform (`dev` only for a dev platform setup), `maa_host` equal to the setup's `maa_endpoint`, the default `compliance_status`, no `gcp_issuer` and no `gcp_jwks_file`, and `mainnet` set exactly when the setup's chain is a prod chain. `maa_host` is a host name with an optional port, as in `sharedweu.weu.attest.azure.net`. The tools compare it with `maa_endpoint` in lower case, without `https://` and a trailing slash; the port must match exactly.
- So a prod-chain `cloud.json` of a cloud signer needs `"mainnet": true`, and then Azure and Nitro signers also need `key_release_sha256` (runnerclient). Older files may lack both.

Every command that reads a member of `cluster.json` runs the check. When the cluster's `updates` folder does not exist, they warn once. When a runner reports a higher locked version than the `updates` folder reaches, the tools print a warning: copy the missing signed updates there. `import -conn` and `share-import` need `-setup`, the runner's setup file, for any verifier but `dev`, and take `-updates`, the cluster's `updates` folder; a named folder that does not exist is refused. With a cloud verifier they also need `-order`, an import order whose target and cluster are those of the `-setup` file, so a runner of another setup refuses the share. They print the locked version the check used, or, without `-updates`, that they checked against the setup's own list, locked version 0. `proof-check` runs the check when the signer's folder holds the setup file (`setup`) and, optionally, an `updates` folder; its result says `pin: listed` or `pin: unchecked`, with the setup (`pin_setup`) and locked version (`pin_locked_version`) it checked against. The tools read the attestation section of `cloud.json` strictly, so a misspelled key stops them. Keep the signed file of every locked update in the `updates` folder; `push` puts it there after it has pushed to every signer.

## Attestation proof

A proof file shows someone who cannot connect to the signers what they run and which keys they hold. Three commands, no new runner image:

```
# the challenger (for example Lido)
signer-admin proof-challenge -out challenge.json

# the operator, with any client certificate (attest-only is enough)
signer-admin attest-proof -cluster cluster.json -challenge challenge.json -orders orders/ -split split.json -out proof.json

# the challenger
signer-admin proof-verify -challenge challenge.json -proof proof.json -keys keys.txt -layout layout.txt -release v0.1.0 [-release v0.1.0-rc.3] [-measurements FILE]
```

`proof-challenge` writes a random 32-byte nonce and a time window (`-expiry`, default 24h). It does not replace an existing file.

`attest-proof` connects to each signer of `cluster.json` with the usual checks ([Image pin](#image-pin)), sends IDENTITY and ATTEST with the nonce and PUBLIC_KEYS, and stores the raw answers. It then adds what belongs to these signers, and nothing else:

- the public form of each signer's setup, from the setup files `cluster.json` names: the policy values with their salts and `platform_commitment`, the salted hash of the private part;
- `-orders DIR` (needed when a signer holds keys): the signed import orders whose target is one of these setups. Left out, with a note: an order that names a key its signer does not hold, a second copy, and a copy whose approver signatures do not verify when a complete copy is there. A `dv_share` signer lists share keys, so its orders are matched through `-split`: an order stays in only if each validator it names has commitments in a split file, with the hash the order names, whose value at the order's share index is a share key the signer holds;
- from the cluster's `updates` folder: the bodies, without signatures, of the locked updates on each signer's chain, from the version in force back to the setup, and of a locked update that waits. Updates of another cluster, open updates and updates that are on no signer's chain are left out;
- `-split FILE` (repeat it; needed for keys that are split): the commitments of the keys the signers hold, from a split file of `split` or `dv-split`, not its signer names. Keys that a single-mode signer holds whole need none. Two files that give a held key different commitments are refused, with the key and both files.

The folders may hold the files of other clusters. Each file that is left out or skipped is printed with the reason, by its name: a file that does not read, a symbolic link (not followed), a file of another cluster.

Before it writes the proof, the command runs `proof-verify`'s own checks on it, as far as they need nothing from the challenger: each signer's locked history is there, its orders carry valid approver signatures and name every key it holds, and each key has commitments that fit its share key. It does not check what needs the challenger's files (published images, `-keys`, `-layout`). If a check fails it writes no file and says which signer and which part: a missing order, a missing split file, the signed update of the locked version in force, on AWS one of an earlier version, on a prod chain the one that waits, or an earlier one that an order's signatures need. It also refuses an expired challenge and writes nothing if one signer fails. [What the proof reveals](#what-the-proof-reveals) lists what is in the file. It uses 3 of the 4 fresh attestations a minute that an attest-only certificate gets per signer.

### What the challenger brings

`proof-verify` needs two files that the challenger writes from its own records. Without them the proof would decide what it has to show.

- `-keys FILE`: the operator's validator public keys, as the staking module lists them. One `0x` key per line. The file does not say which signer or cluster holds a key. The proof must show that.
- `-layout FILE`: the clusters the operator declared, one per line. `3-of-4` (or `cluster 3-of-4`) is a t-of-n cluster of the operator's own signers, `single` is one signer that holds whole keys, `dv_share 5-of-7` is a signer that holds one share of validators split among several operators. The proof can show such a cluster but not prove it, see below. No cluster IDs. Two clusters of one shape are two lines.

`#` starts a comment in both files.

### What it checks

`proof-verify` trusts nothing in the proof until a cloud signature covers it. For each signer:

- the IDENTITY document is signed by AWS (the pinned Nitro root), one of Microsoft's shared MAA providers or Google, and bound to your nonce and to every identity field. An edited field breaks it. The 19 shared MAA providers are listed by exact host name. `-maa-host` accepts one more host. A signer whose token comes from that host gets a WARN line that names it, because the owner of that provider sets its attestation policy. A host that no token uses prints no warning;
- each document is checked at its own time (the Nitro timestamp, the token's `iat`), which the cloud signed, and that time must be inside the challenge window. This holds for the IDENTITY document and for the ATTEST document. No time written in the file is used;
- the image measurement is published. `-release TAG` reads the `allowed_image_measurements` lines of that release's notes on GitHub for `-chain` (default `mainnet`). Only the sections headed exactly `CHAIN, prod images` and `CHAIN, prod, dvt images` count, and for a chain other than mainnet also `CHAIN, test images` and `CHAIN, dvt images`. Repeat `-release` for more releases. `-measurements FILE` reads a file of the same form, headings included. The list is the union of all of them, and it serves three checks: the image a signer runs, the list in force and the image history. So `-release` must name every release whose images a locked version listed, back to the setup. A release added for the history also passes a signer that still runs it: the "image" and "allowed images" lines name the release, so an old one shows;
- `key_release_hash` is not zero (AWS, Azure). A prod-chain runner starts only on a locked key rule. GCP has no lock, and the report says so;
- the image history. A runner on AWS holds the images its key policy names to `allowed_image_measurements` only at its start, so a policy can still name an image that a later locked update dropped. The check therefore reads every locked version from the one in force back to the setup, on every platform, and names a version that allowed an unpublished image. On AWS both are a FAIL: a version that allowed an unpublished image, and a version whose body is not in the proof, since one of the hidden lists may be the one the key policy was held to. On Azure and GCP, where the key rule names no image list, both are a WARN: they weigh the same so that leaving a body out never gives a better result than showing it. The list in force fails on an unpublished image on every platform. On a chain that is not prod the runner only logs a warning for a policy image outside the list, and the line says that the policy's images are not checked by the runner;
- a locked update that waits is checked like the group in force (fee recipients, allowed images, withdrawal credentials, unverified signing), from the body with its attested hash. A bad value is a FAIL that names the pending version and the time it takes effect. Without the body it is a FAIL on a prod chain and a WARN elsewhere;
- the ATTEST document binds the key list, so the validator keys and share keys in the report are the ones loaded in that enclave;
- a public setup in the file gives the attested `setup_hash` (policy root and commitment, hashed as the runner does). An edited value gives another hash and fails. From it, and from the update body whose hash is the attested locked hash if the group changed: the chain, the fee recipients (exactly `-fee-recipient`, default Lido's mainnet EL rewards vault), the withdrawal credentials (0x01 or 0x02 of `-withdrawal-address`, default Lido's withdrawal vault), every allowed image published, `allow_unverified_nonslashable_signing` false. It prints the approver count, `signing_mode` and `slashing_log_min_lock_days`;
- the import orders for that setup carry valid signatures of an approver set of the locked group, and name exactly the keys the signer holds. The set is the one in force, or an earlier one of the attested update chain, so an order signed before an approver rotation still counts. For that the proof must hold the bodies of all locked updates back to the setup.

Then, over the whole file, the key rule. A signer counts for it only if its attestation, its documents' times, its image, its key list and its setup passed.

- Signers with one `cluster_id` (from their attested setups) are one cluster.
- A key's threshold t is the number of its commitments. Each share key a signer shows must be the value of the key's commitments at a share index. That index is the signer's, whatever an order says. Commitments with a zero top coefficient are refused, so t cannot be raised on paper.
- Each cluster must match one line of `-layout` with its kind and t, and each line one cluster. n comes from that line, never from the proof. On a prod chain a declared t-of-n must have 2t - n >= 2.
- A key of `-keys` is proven when exactly one cluster holds it and every share index 1 to n is shown by exactly one signer of that cluster. A signer left out is a missing share index, a FAIL that names the index and counts the keys. A key held in two clusters is a FAIL.
- A key of `-keys` that is not proven is a FAIL that lists it. `-allow-unproven` makes it a WARN, for a migration in progress. A key the signers hold that is not in `-keys` is an INFO line.
- `dv_share` keys are shown, never proven. A `dv_share` runner lists a share under the share's own key, so the attestation covers the share key and not the validator key. The commitments in the proof are all that ties the share to a validator and gives t, and the operator writes them: from a validator key, any share key and a random point it can make commitments that fit. So a key of `-keys` that only a `dv_share` cluster shows gets a WARN line, "shown, not proven", and is not in the proven count. The report gives three counts: proven, shown but not proven, missing or failed. The last line of a passing result repeats them whenever a key is not proven, so a pass cannot be read as "every key proven". A failed result ends with the number of failed checks, and the counts are in the "Clusters and keys" block above it. In the per-signer part a `dv_share` signer's keys are printed as share keys (`share_pubkeys` in the JSON), not as validator keys. A `dv_share` cluster changes nothing for a key that a threshold or single cluster lists: such a key is proven or failed by that cluster alone. The match of a `dv_share` cluster to its `-layout` line rests on the same commitments and is reported as not proven. The other share indices are with other operators and are not asked for.

The file gives a signer no name. The report calls them `signer 1`, `signer 2` by their place in the file, with the share index found for each.

Each line says OK, FAIL, WARN or INFO. Any FAIL gives a non-zero exit. A WARN does not, so read the counts in the last line: a result can be OK with keys that are shown and not proven. A failed result is also printed to stderr, as `signer-admin: proof-verify: RESULT: FAIL (N checks failed)`, so it shows when the report goes to a file or a pager. `-json` prints the report as JSON.

The report prints values of the proof file and of the cloud documents. Each stays on its own line, and a character that is not printable is written as an escape such as `\n` or `\u001b`. A value longer than 1024 bytes is cut in the text report and ends with `... (cut, N bytes)`, and runs of spaces in it print as one; `-json` has the whole value. A long line can still wrap on a terminal, so a row in the middle of the report may begin with text from the file. Only the last line and the exit status give the result. Script against the exit status or `-json`, not against the text.

A proof file may have at most 1024 signers, 1024 setups, 4096 updates, 65536 orders and 1048576 commitment lists, with 1048576 commitments in all; a file with more is refused before it is read. Entries of one list that fail in the same way get 8 lines and a count. A runner that the file shows a second time fails at that line and is not checked further. `-jwks ISSUER=FILE` uses a saved key set for MAA or Google tokens and fetches nothing.

### What the proof reveals

The operator sends the file, so it should know what is in it.

In the file:

- the cloud's own documents, as the cloud signed them. Nobody can cut fields out of them. A Nitro document names the EC2 instance ID of the parent and, through its certificates, the region. It also carries PCR3, the SHA-384 hash of the ARN of the parent's IAM role, without a salt. The ARN is the AWS account ID and the role name, so a reader who knows or guesses the role name (the default is `signer-parent`) can try the account IDs until the hash fits. Count the account ID and the role as disclosed. A Google token names the project ID and number, the zone, the VM name and ID, the service account email and the image reference with its registry path, digest (`image_digest`) and ID (`image_id`). Its audience (`aud`) is the setup's `attest_audience`. It also carries the container's arguments (`submods.container.args`) and its environment (`submods.container.env`), which holds `HOSTNAME`, the container's host name. An MAA token names the attestation provider;
- from each signer: the setup state (hashes, config versions, number of keys), its HPKE import key and the hash of its TLS key, both made new at every start, and the validator keys with the share keys;
- each signer's setup in its public form: `cluster_id`, the chain, the safety values, and both config groups with their salts. The locked group has the approver public keys, fee recipients and allowed images. The open group has the fork schedule, the hashes of revoked client certificates and the added time servers, as the setup set them. With the salts a reader can prove these values to others;
- the signed import orders for these signers: validator keys, the split, commitment hashes and approver signatures;
- the bodies of the locked updates on the signers' chains: every locked value of each version, with its salts;
- with `-split`, the commitments of each key the signers hold;
- the time the tool asked each signer, and the verifier name (`aws-nitro`, `azure-maa`, `gcp-cs`).

Not in the file:

- the setup's private part: signer name, client CA, store and vault names, KMS key ID. Only `platform_commitment`, a salted hash of it, is there. The cloud documents still show two things of it: a Google token's `aud` is `attest_audience`, and on AWS the account ID in the key's ARN is the one PCR3 leads to when the key is in the parent's account;
- the addresses and ports the tool connects to;
- client certificates and keys;
- the signer names of `cluster.json` and of the split file;
- anything of another cluster whose files lie in the same folders;
- key shares or any other secret.

The cloud documents still tie a signer to an AWS account and instance or a GCP project, and a Google token carries the container's host name. An operator that will not share that cannot give this proof. `attest-proof` prints a note about PCR3 when a signer is on AWS.

For a new AWS node, a `parent_role_name` with a random suffix keeps the account ID from being found this way. Do not rename the role of a running node: the name is in PCR3, and the key policy names PCR3.

### What a passing report does not show

- Before and after. Every document carries its own time, inside the challenge window, and the report says nothing about another time. Repeat it, for example monthly and after every image change.
- Copies. The keys are loaded in these signers. A backup, or a signer outside the proof that holds a copy, does not show.
- A wrong `-keys` or `-layout`. They are the challenger's own. If the layout says 3-of-4 and the operator runs five signers, the fifth does not show.
- That a `dv_share` key is held. It is only shown: the link from the signer's share key to the validator, and the threshold, are the operator's word. The other shares are with other operators.
- Who holds the approver keys. The operator's approvers signed the setup and the orders. No import order is attested by hash: the state's order slot is for a pending handover order and is zero on this image. An order decides neither t nor n.
- The open config group's rules. The proof holds the open group as the setup set it, and the report prints it at open version 0 (fork schedule, number of revoked client certificates, added time servers) without judging it. After an open update the values in force are not in the proof, and neither are those of an open update that waits. The setup's private part is not in the proof either, so nothing of it is checked.
- MAA and Google change their signing keys: verify soon after the proof was made, or keep the key set of that day.

## Admin certificate

An admin certificate that t signers accept can exit every key they hold, and nothing else gates an exit ([protocol.md](../signer-protocol/docs/protocol.md), "Client roles"). To protect it:

- Keep the admin CA key and the admin certificates offline after the split and import. Bring them out only to send an approver-signed import or config update, or to make an exit.
- Issue short-lived admin leaves. `issue-client-cert -role admin -valid D` sets the validity the operator chooses, up to the issuer's own expiry; without `-valid` a leaf gets 24h.
- Prefer one client root per signer, each held by a different person, so one admin certificate cannot reach t signers. To exit, each holder runs this on their own machine with their own admin certificate:

  ```
  signer-admin exit -cluster cluster.json -signers NAME -split split.json -pubkey 0x... -index 123 -epoch 0 -partial-out NAME.json
  ```

  Anyone then combines t of these files, with no certificate or network:

  ```
  signer-admin exit-combine -split split.json -pubkey 0x... -index 123 -epoch 0 -out exit.json NAME1.json NAME2.json
  ```

  The partial files are not secret.
- A signer accepts admin chains from every root in its `allowed_client_ca` list. Pin on each signer only roots whose keys its own holder controls. Keep any root that all signers share offline, like an admin key. A setup file that sets `allowed_client_ca` once, before the first `[signer NAME]` section, gives every signer the same root.
- The roots of `allowed_client_ca` are part of the setup, and no update changes them. The runner checks every certificate of a client chain, the root too, against its trusted clock, and takes a root only from its `NotBefore` to its `NotAfter`. A signer with no valid root takes no client, for signing or administration; once every root has expired, the way back is a new setup and a new import of every share. `signer-admin setup` and `setup-tool encode` print each root's `not_before` and `not_after`. They warn when the roots do not cover the next 730 days without a gap (`setup -client-ca-days N` sets another period, 0 turns the warning off), and when no root is valid yet. `setup-tool check` and `signer-admin status` warn on stderr when the roots cover less than 180 days. The tools compare with the clock of the machine they run on, not with the runner's clock, and the warning prints that time. The warnings refuse nothing. A setup takes up to 4 roots: pin a second one with a later expiry when the setup is made, move the clients to it before the first one ends, and test an admin connection under it.
- The runner refuses a client whose chain holds an entry of the `revoked_client_certs` list in force (open group): the SHA-256 of a certificate's issued file (the `openssl x509 -fingerprint -sha256` fingerprint) or of its TBSCertificate (leaf, intermediate or CA), which also refuses every other DER of that certificate that the runner's parser takes (list the TBSCertificate hash if the issuer may write a DER that is not the shortest, see protocol.md), or of a public key's DER SubjectPublicKeyInfo, which revokes every certificate of that key ([protocol.md](../signer-protocol/docs/protocol.md), "Client roles"). To revoke, list the hash in an open config update (`draft -group open`, then `sign`, `assemble` and `push`). It needs the usual approver count and no wait: a runner applies it when it takes the update, and closes open connections of that chain. The list holds at most 128 entries. Dropping an entry needs every approver in force, and the runner refuses a drop until one change delay after an approver removal. If an admin root key leaks, revoke its public key. The runner checks the list on every frame, HEALTH and CONFIG_UPDATE included, so this also refuses the signing clients under that root. A signer that pins only that root then takes no request over TLS: no further config update reaches it, no update can drop the entry, and it needs a new setup. `allowed_client_ca` is fixed in the setup, so a new admin root needs a new setup and a new import.
- A pre-signed voluntary exit exits its key without the signer and stays valid for good (EIP-7044). Keep only a few of them loaded in the validator ejector, not one for every key. The TEE signer does not change the usual ejector advice.

## Approver keys

The signers count approver keys, not people. Any `approvals_needed` keys of the list in force change the config, bring in a new approver list and sign import orders. A person or a device that holds that many keys does all of this alone, and no tool can see who holds a key. Two limits still hold then: a locked update comes into force only after the change delay, and an update that drops an entry of `revoked_client_certs` needs every approver. Give each key to another person, on a device of its own. `setup` and the `draft` of a rotation print this as a reminder.

## Splitting existing keys

`signer-admin split` splits EIP-2335 keystores t of n for the sealed import. It is a trusted dealer: it decrypts each whole key, so run it on an offline machine.

```
signer-admin split -keystores DIR -password-file FILE -t T -n N -signers NAME,... [-chain mainnet|hoodi|devnet|ci-test] [-expect FILE] [-allow-swap] -out DIR
```

- `-keystores` is a folder of `keystore-*.json` with the kdf `scrypt` (n*r*p at most 2^24) or `pbkdf2` (c at most 2^24). All keystores share the one password in `-password-file`, which must be printable ASCII, in a file of mode 0600.
- `-signers` lists the signer names of `cluster.json` in share index order, 1 to n. n is at most 8, the most the gateway serves.
- t and n must pass the threshold rule of `-chain` (default mainnet), as `import-draft` checks it. On a prod chain a split needs 2t - n >= 2 (`governance/setupwire/threshold.go`). 2 of 2 passes but stops signing when any signer is down; 3 of 4 is the smallest that keeps signing with one signer down. Signers upgrade one at a time ([docs/upgrade.md](../docs/upgrade.md#rules), "Rules"). A larger margin (n - t >= 2, for example 4 of 6) lets one signer be upgraded or restarted while another is down; with n - t = 1, a second fault during an upgrade stops signing. The prod rule keeps a slashable pair out against one faulty or rogue signer, not two ([signer-protocol/docs/protocol.md](../signer-protocol/docs/protocol.md#key-rule-lock)).
- For a single-node signer, `-t 1 -n 1 -signers NAME` writes each whole key as the share of index 1. The signer's setup must say `signing_mode = single`; on GCP it must also accept the risk (`sealing_key_release.unsafe_single_key_accepted`), and `import-draft` needs `-allow-gcp-unsafe-single-key`. On Azure `setup`, `import-draft`, `assemble` and `import` need `-allow-azure-unsafe-single-key`. `split` itself reads no setup and knows no platform, so it asks for neither. It misses duties for the restart floor of every restart ([docs/upgrade.md](../docs/upgrade.md#downtime-per-signer), "Downtime per signer"), about 20 to 25 minutes on mainnet.
- With `-expect`, a file of one `0x` pubkey per line, split takes exactly these keys in that order and refuses any other. Without it, split takes every keystore in the folder and prints the list.
- `-out` must be a new folder on tmpfs (Linux; for a Mac see [On macOS](#on-macos)). Swap must be off (`swapoff -a`): split refuses to run when `/proc/swaps` lists a swap device or cannot be read, because tmpfs pages and the heap can reach the swap disk. `-allow-swap` goes on with a warning, for zram or an encrypted swap device. On macOS split checks that swap is encrypted instead.
- split turns core dumps off (`RLIMIT_CORE` 0, not dumpable) and locks its memory in RAM when the locked memory limit is unlimited (root, or `ulimit -l unlimited`); otherwise it warns and runs unlocked. Do not suspend or hibernate the machine while split runs or while the tmpfs folder exists: hibernation writes RAM to disk whatever `/proc/swaps` says.

split checks each keystore's checksum and that the secret gives the keystore's pubkey. It checks each share against the Feldman commitments and that t shares recover each key, then reads its outputs back with the readers of `import-draft` and `import`. It writes:

- `OUT/split.json`: t, n, each signer's share index and each key's Feldman commitments. Public.
- `OUT/shares/NAME/shares.txt`: the signer's share of each key, mode 0600. Secret.
- `OUT/manifest.json`: t, n, the share indices, every share pubkey and the sha256 of `split.json`. Public.

Any t of the `shares.txt` files are the whole keys, so they never travel together and never sit on an online machine longer than one import. Per signer NAME, one at a time:

1. `signer-admin import-draft -cluster cluster.json -signer NAME -split OUT/split.json -out import.bin` (the split file is public; copy it off the dealer machine with the manifest).
2. The approvers check it with `signer-admin show` and sign it with `signer-admin sign -expect-sha256 HEX`, where HEX is the direct form's sha256 that `show` printed.
3. `signer-admin assemble -out import.signed import.bin SIG...`
4. On the dealer machine, copy only `OUT/shares/NAME/shares.txt` to removable media, nothing else of `OUT/shares`. Shares leave the dealer in plaintext only here, one signer's file at a time; signer-admin seals online only, to the runner's per-boot import key.
5. On the machine that runs `import` for NAME (it needs the admin connection and the network), copy the file from the media into a new tmpfs folder (`mount -t tmpfs none DIR`), mode 0600, and run `signer-admin import -cluster cluster.json -signer NAME -order import.signed -shares DIR/shares.txt -commitments split.json`. `import` refuses a file whose shares are not the order's share index, before it sends anything, so a wrong NAME stops here. It also turns core dumps off; keep swap off on this machine too.
   When a request fails, `import` says what that request did and then what the runner holds. It never says that a key is not in the runner: a refusal is an answer to one request, and the runner can hold the key from an earlier one.

   - `refused, this request stored nothing`, with the runner's reason: a wrong share, split or order, a missing role, `max_keys`, the image check, a key that is loaded already.
   - `may be imported`: the answer leaves open whether the runner stored the shares. That is the case when the runner gives no answer (a timeout, a closed connection), when it answers with a storage error, that it stored the shares and could not load them, that its store holds records it did not load, or that another request is adding the same key (a first try that timed out can still run), and for any answer the tool does not know.
   - Then `import` reads the runner's key list and prints `loaded in this runner` for each key of a failed or unsent request that the list holds, and `maybe imported ...: not in the runner's key list` for the others whose request left the result open. A stored record that is not loaded is not on the list.

   In a batch import the shares after a failed request were not sent; one share per request (a runner without the batch message) goes on with the next share. A shares file that names a key twice is refused before anything is sent.

   For every share that did not end as imported and that the key list does not show:

   - These shares belong to this signer only. Keep the shares file, give the shares to no other signer and start no other signer that holds them. In a threshold cluster the other signers still take their own shares of the same keys: the rule is about this signer's shares file.
   - To finish here, remove the reason the runner gave (for a `maybe imported` share the runner's log has `imported share blocked until a restart` or the reason of the refusal), restart the runner if a share is `maybe imported`, and run the same `import` again with `-skip-loaded`: it leaves out the keys the runner holds and sends the rest. The import is done when it ends with no `maybe imported`, `refused` or `not sent` line.
   - The stored records load at a start of the runner. A record that still does not load stays in the store, the start log has the line `some stored shares did not load`, and the key list lacks the key: that key is not proven absent.
   - A batch sent again while its records are stored and not loaded is answered `its share record is stored already`. `import` prints `was not written`: the runner wrote nothing, and sending again changes nothing. Remove the reason and restart first.
   - If the shares must go to another signer after all (the runner is full, or it was the wrong one), follow [Shares that must go to another signer](#shares-that-must-go-to-another-signer) first.

   Slow stores can outlast the default `-timeout` of 30s; a longer one makes a lost answer rarer. `share-import` prints the same for its one share.
6. Right after the import succeeds, delete the file: `umount DIR` for the tmpfs folder, and `shred -u` the copy on the media (shred overwrites in place, which works on a plain filesystem on a flash stick or a hard disk; an SSD or a journaling or copy-on-write filesystem may keep old blocks, so treat such media as still holding the share and keep or destroy it as a secret).

After the last signer, delete `OUT` on the dealer machine (`umount` its tmpfs) and do not reboot into a hibernation image that was made while it existed.

### Shares that must go to another signer

A share that one runner may hold must not be loaded in another signer while the first one can still load it: the first runner loads a stored record at a later start, the two signers have separate mark logs, and nothing stops both from signing with the same share. The tools cannot check this. Before such a share goes to another signer, all of this holds:

1. Stop the first runner and keep it from starting ([docs/upgrade.md](../docs/upgrade.md), the stop steps of each platform). A request that timed out can still write while the runner runs.
2. A runner keeps its shares in its state store (`-state-dir`), and on Azure and GCP also in the state copy (`-state-store`, [durable-state.md](../slashing-log/docs/durable-state.md#the-state-copy), "The state copy"), which a start restores into the store. Neither may hold a record of the keys:
   - Without a state copy (AWS, where the store is the state folder on the parent instance): list the names under `shares/` in the state store. A record is named `shares/` and the 96 hex digits of the key the runner lists the share under, without `0x`: the validator key, or for a dv_share key the share's own key. No such name for a key means the runner stored nothing of it.
   - With a state copy: the copy is a log of sealed commits and chunks under `state/`, with no object per key, and a locked or versioned bucket keeps every object. An operator cannot check it for a key. The only way is to retire the signer: stop it for good, so that no runner starts on this store or this copy again, and remove what opens them where the platform allows it (the sealing key or its release).
3. If a record of a key is there, the key stays with this runner: its mark log vouches for the stored records, and a start with a vouched record missing loads no key. Finish the import here, or move the whole signer as a new signer ([docs/upgrade.md](../docs/upgrade.md)). A record that never loads is handled as [protocol.md](../signer-protocol/docs/protocol.md), "Room", says.
4. If the first runner ever had the key loaded, or that cannot be ruled out, it may have signed with it. Then import the share in the other signer only with the key's signing history: an EIP-3076 interchange exported from the validator client's slashing protection after the stop (`import -interchange FILE`).

Start the first runner again only after step 2 or 3 is settled for every key.

### On macOS

`split` and `import` also run on a Mac, Apple silicon or Intel. The steps above stay the same; this section lists what differs. Build with the Xcode command line tools and Go: `make admin` in the repo root writes `build/<arch>/bin/signer-admin`. No other part of this repo builds on macOS. The linker warns `ignoring duplicate libraries: '-lblst'`: each Go package that uses blst names it, and the warning is harmless.

Prepare the offline Mac:

- Turn FileVault on (System Settings, Privacy & Security). `fdesetup status` must print `FileVault is On.` macOS encrypts swap by itself. Sleep can write the RAM to the disk as a hibernation image, and only FileVault protects that image with your password. signer-admin does not check FileVault.
- Turn Wi-Fi and Bluetooth off and unplug the network cable.
- Keep the Mac awake while split runs and while the RAM disk exists. Plug in the charger, keep the lid open and run `caffeinate -i` in a second terminal. `caffeinate -i` stops idle sleep only: closing the lid, the power button or an empty battery still put the Mac to sleep.
- Turn the hibernation image off for the session, so that a sleep writes no RAM to the disk. `pmset -g custom` prints the settings of both power sources (`Battery Power` and `AC Power`): note `hibernatemode`, `standby` and `autopoweroff` of each. Then run `sudo pmset -a hibernatemode 0 standby 0 autopoweroff 0` and `sudo rm -f /var/vm/sleepimage`. `standby` and `autopoweroff` make a sleeping Mac write the image later, so they go off too. When the RAM disk is gone, set the noted values back, per source: `sudo pmset -b hibernatemode 3 standby 1 autopoweroff 1` for the battery and the same with `-c` for the charger, with your values in place of these. Apple does not support changing the hibernation settings (`man pmset`), so check them again with `pmset -g custom` after each step.

macOS has no tmpfs mount for this. Make a RAM disk and pass a new folder on it as `-out`:

```
dev=$(diskutil image attach --noMount ram://2097152 | awk '{print $1}')
diskutil erasevolume APFS split $dev
signer-admin split ... -out /Volumes/split/out
```

`ram://` takes the size in 512-byte sectors; 2097152 is 1 GiB. For `import`, copy the shares file from the media to such a RAM disk too. When you are done, eject the RAM disk, which frees its memory: `diskutil eject $dev`.

If your macOS has no `diskutil image attach` (`man diskutil` lists the `image` verb where it exists), replace the first line and the eject:

```
dev=$(hdiutil attach -nomount ram://2097152 | awk '{print $1}')
hdiutil detach $dev
```

The tests of this repo run on macOS 15; the CI log prints which form attached the RAM disk.

What signer-admin does on macOS, and what it does not:

- `split` and `import` turn core dumps off (`RLIMIT_CORE` 0) and stop if they cannot.
- They do not lock memory: macOS has no `mlockall`. They read from the kernel whether swap is encrypted (`vm.swapusage`) and print one line: a note when it is, a warning when it is not.
- macOS has no supported way to turn swap off, so `split` checks that swap is encrypted instead, which is the default. It refuses to run when the kernel says swap is not encrypted, or when it cannot read that (`vm.swapusage`). `-allow-swap` goes on with a warning. `import` has no such check and only prints the line above.
- `split` refuses an `-out` that is not on a RAM disk: the volume's disk, or for APFS its physical store, must be an image attached from `ram://` (`hdiutil info`). A USB stick, an external disk or a disk image file is refused. So is a `ram://` image attached with a shadow file (`hdiutil attach -shadow`), because the writes go to that file.
- `split` and `import` set `PT_DENY_ATTACH`, which blocks a debugger's attach (lldb, ptrace). Started under a debugger, they end at that point without a message. Root can still read the process memory by other means, so use a machine and an account that run nothing else.

macOS has no `shred`, and overwriting a file in place does not erase it on APFS or on flash media. Treat removable media that held a shares file as a secret: keep it locked away or destroy it.

## Charon shares (signing_mode = dv_share)

A signer behind an Obol Charon node holds that node's share of each distributed validator. Charon's validator client asks for each share under the share's own key, and the aggregates and sync contributions it sends carry the selection proof the cluster combined, which verifies under the validator's group key. A setup with `signing_mode = dv_share` serves such shares: the runner signs under the share key and checks those selection proofs against the group key. Marks, floors and every other rule apply to the share key as for any key.

The group key comes from the import, never from a request. `dv-split` reads the cluster lock and writes the split file:

```
signer-admin dv-split -lock cluster-lock.json -signers NAME=INDEX[,NAME=INDEX...] [-out split.json]
```

- For each validator it takes `distributed_public_key` (the group key) and `public_shares` (share index i + 1 at position i), computes the t commitments of the split from the first t public shares (t is the lock's `threshold`), and checks that commitment 0 is the group key and that every one of the n public shares is the commitments' value at its index. A lock that fails any check writes nothing.
- `-signers` gives each dv_share signer of `cluster.json` the Charon share index it holds: its operator's position in the lock, from 1.
- dv-split does not check the lock's signatures or `lock_hash` yet. The admin vouches for the file; the approvers sign the commitments hash that `import-draft` puts in the order for each group key.

Before they sign an import order for a dv_share signer, the approvers check each group key the order names: it is a validator on chain, or it comes from a cluster lock they trust. The runner cannot tell a Charon split from one made up for the purpose. Anyone who holds a whole validator key can make up a split in which that key is the share at the order's index, with a group key no cluster uses. A dv_share runner that takes it serves the whole key under its own key and signs alone for that validator, without the single-mode rules: no GCP acceptance, no one-signer cluster check. On a prod chain `import-draft` also runs a chain check on the admin's side (below); it does not replace the approvers' check.

Then per signer, as for a split: `import-draft -split split.json -lock cluster-lock.json`, the approvers `show` and `sign`, `assemble`, and `import -order import.signed -commitments split.json -shares FILE`. The shares file may name each share by its own key, as for a single-mode import (`0x<share pubkey> <validator index> 0x<share secret>`): `import` files each share of the order's index under its group key and says how many it filed. The shares file may also name each share by its group key, as for a threshold import. `-interchange` looks each share up under its own key, the key a Charon validator client's slashing protection file uses, and `-skip-loaded` leaves out the shares the runner lists under their own key. A runner holds one share of each group key: it refuses a second one. It also refuses a key that is the group key of a share it holds, and a share whose group key is a key it holds, so it never holds a validator key next to a share of it. Two shares of one validator under two made-up group keys it cannot see: the approvers check the group keys.

For a dv_share signer `import-draft` needs `-lock`: each validator of the split file must be one of the lock's, with the commitments dv-split makes from it, so the signer's share is the lock's public share at its index.

The chain check then looks up each share key and group key of the order, on a beacon node (`-beacon URL`) or in a file of `chain-export` (`-chain-file chain.json`). A share key that is a validator is refused: a whole key would go in as a share. A group key that is unknown, not active or slashed gets a warning, except as below on a prod chain. A status that is not a validator status of the beacon API is refused, from the node or in the file. A node must serve the setup's chain (same `genesis_validators_root` and `genesis_fork_version`) and be current, or the check fails: `/eth/v1/node/syncing` says `is_syncing`, `is_optimistic` and `el_offline` false, and the head slot, timed from `genesis_time` and `SECONDS_PER_SLOT`, started at most 15 minutes before the machine's clock. A node that lost its peers or its execution client can still say `is_syncing` false while its head falls behind, and does not know the validators deposited since.

- On a prod chain (mainnet, or any chain the chain table does not list) the chain check is required. Without `-beacon` or `-chain-file` `import-draft` refuses, `-yes` does not replace the check, and every group key of the order must be a validator on chain that is not slashed or exited (`active_exiting` still passes). A `-beacon` error there says the check is required instead of offering to drop `-beacon`. Deposit a new cluster's validators before the import.
- On a non-prod chain the check is optional, and without it `import-draft` says the lookup was skipped. When no chain check backs the keys (no check, or one that does not find every group key), `import-draft` asks once on the terminal to confirm that they are shares from a Charon cluster, not whole validator keys, and writes the order only on `y` or `yes`. `-yes` confirms without the question, for scripts.

To draft on a machine without network, export the chain data on a machine with a beacon node and carry the file over:

```
signer-admin chain-export -beacon URL -lock cluster-lock.json -out chain.json
```

The file lists every group key and public share of the lock with the node's status for it (`not_found` for a key the node does not know), the chain's `genesis_validators_root` and `genesis_fork_version`, the node's head slot and epoch, the start of the head slot (`head_time`), and the time of the export. It holds public keys only. chain-export refuses a node that `-beacon` would refuse, so the head time is at most 15 minutes before the export. `import-draft -chain-file chain.json` refuses a file of another chain (either genesis value differs from the setup's), a file that does not list every key of the order, and a file whose head time or export time is more than 24 hours old or more than 5 minutes ahead of the drafting machine's clock. The age counts from the head time: a file exported today from a node stalled yesterday is stale. It also refuses a file of format 1, which has no head time. A key that became a validator after the head is not in the file, so export again for a later draft.

The chain check trusts the beacon node or the file. It does not replace the approvers' check of each group key: a beacon node can only say that a key is a validator, not that the cluster is the one the operator runs. The lock's `lock_hash` and the operators' signatures are not checked.

The runner checks the share against the order's commitments at the order's share index (`share_pubkey` must be their value there, and commitment 0 is the group key), seals the group key into the share record and lists the share under its own key in PUBLIC_KEYS. The gateway sees a whole key. The group key check only stops aggregates and contributions with a selection proof the group did not make; none of these messages is slashable.

The split must pass the chain's threshold rule as for threshold mode: on mainnet (and any chain the chain table does not list) 2t - n >= 2, so Charon's 3 of 4, 5 of 7 and 7 of 10 pass and a 2-of-3 cluster is refused.

The gateway serves a dv_share key as a whole key (PUBLIC_KEYS lists `pubkey` = `share_pubkey`): its whole-key check takes `signing_mode = dv_share` as it takes `single` ([gateway/README.md](../gateway/README.md)). A gateway older than that refuses the keys. A builder registration of a dv_share key may name the share key or the group key (a Charon validator client registers the group key); the gateway leaves that check to the runner, which knows the group key, and applies its fee recipient allowlist as for any key.

The tee-signer cluster of a dv_share setup may have any number of signers, since the other shares of each split sit in other operators' signers. A dv_share setup on GCP needs no `unsafe_single_key_accepted`, and one on Azure no `-allow-azure-unsafe-single-key`: the signer holds one share, not the key, as long as the approvers checked each group key before they signed its order (above).

### From signing_mode = single

A signer that holds Charon shares as whole keys under `signing_mode = single` signs attestations and blocks, but refuses every aggregate and sync contribution: their selection proof is the group's, not the share's. To move it:

1. Write a setup that says `signing_mode = dv_share` and run `signer-admin setup`. It is a new setup, with a new `setup_sha256`; the approvers check and approve it as any new setup.
2. Start the runner on it with new stores, or remove the old share records (`shares/...` in the encrypted state store) first. Records sealed under the old setup do not open under the new one. A runner that lists records it cannot open takes no import but one batch that holds every listed key. dv_share records have the same names (the share keys), so an `import` of all of them works only while they fit one batch (1024 shares and one frame); with more, remove the old records.
3. `signer-admin dv-split -lock cluster-lock.json -signers NAME=INDEX -out split.json`.
4. `import-draft -lock cluster-lock.json [-beacon URL | -chain-file chain.json] [-yes]`, approvals and `assemble` as above. On a prod chain `-beacon` or `-chain-file` is required.
5. `signer-admin import -cluster cluster.json -signer NAME -order import.signed -commitments split.json -shares FILE [-interchange FILE]`, with the shares file of the single-mode import.

Each key starts with the restart floor of the import, so the signer misses the duties of a restart.

### Exits of dv_share keys

A distributed validator exits with t partial exits, each signed with one operator's share. In an Obol cluster the Obol API stores the partials, and each operator's `charon exit fetch` combines t of them into the full exits that its validator ejector reads. Operators with keystores keep using `lido-dv-exit` or `charon exit sign`. An operator whose share sits in a dv_share signer signs its partials with its admin certificate and posts them from its Charon host. Both kinds of operators can be in one cluster: all partials meet in the Obol API.

The commands below come with the build tag `dvt`. `make admin DVT=1` builds `build/<arch>/bin/signer-admin-dvt` (after `make core DVT=1`); `make admin` builds the default `signer-admin`, which does not have them.

A partial exit needs the validator index, so the steps repeat for each deposit batch, once the deposits are on chain:

1. On a machine with a beacon node, no certificate needed:

   ```
   signer-admin dv-indices -lock cluster-lock.json -beacon URL -out indices.json
   ```

   It checks that the node is synced and on the lock's chain (`fork_version`), and writes the index of each validator of the lock that the node knows, in the form of the beacon API's `GET /eth/v1/beacon/states/head/validators` answer. A saved answer of that endpoint works as the file too.

2. On the admin machine, with the signer's admin connection file:

   ```
   signer-admin dv-exit -cluster cluster.json -signer NAME -split split.json -lock cluster-lock.json -indices indices.json -pubkeys batch.txt [-epoch E] -out NAME-exits.json
   ```

   - `-split` is the file of `dv-split`; it gives NAME's share index. The lock must be the one the split came from.
   - `-pubkeys` names the batch, one group key per line; `-all` instead takes every validator of the lock. Without one of them `dv-exit` refuses. Every validator of the batch needs an index, or nothing is signed. A share key in the list is refused with its share index and group key.
   - After every check, before the first signature, `dv-exit` prints the batch: the count, the signer and its share index, the epoch, the lock hash, the chain and each validator's index and key. It signs only when you type `yes`, on a new connection, so a long wait at the question does not run into the signer's idle timeout. `-yes` skips the question for scripts; without `-yes`, a stdin that is not a terminal is refused. `-check` runs every check, prints the batch and stops: nothing is signed or written, and `-out` is not needed. A partial exit stays valid at every later epoch and the Obol API keeps what it gets, so check the batch before you answer.
   - `-epoch` defaults to 194048 on mainnet and 256 on Hoodi, the epochs Obol's Lido node setup gives `lido-dv-exit`. Every operator of the cluster must use the same epoch: the Obol API keeps the first epoch it gets for a validator. The signer signs in its chain's `voluntary_exit_fork_version` domain, the Capella one (EIP-7044), which is the domain Charon and the Obol API use at any epoch.
   - The setup of NAME must say `signing_mode = dv_share`, and the signer must list each share under the share's own key. `dv-exit` checks every share before it signs anything, then checks each partial under its share key. A partial the signer refuses is reported; the others are written and the command exits non-zero.
   - `-beacon URL` instead of `-indices` asks a node of the signer's chain.
   - The output holds the Obol API's `partial_exits` and `share_idx`, with the lock hash and the domain's values. It is not secret.

3. Copy the file to the Charon host and post it there:

   ```
   signer-admin dv-exit-post -lock .charon/cluster-lock.json -enr-key .charon/charon-enr-private-key NAME-exits.json
   ```

   Before it sends anything it checks: the file's `lock_hash` is the lock's; each public key is a validator of the lock; each partial verifies under the lock's public share at `share_idx` in the chain's exit domain; the ENR key belongs to operator `share_idx` of the lock. It then signs the request with the ENR key, as `charon exit sign` does, and sends `POST /exp/partial_exits/{lock_hash}` to `-api` (default `https://api.obol.tech/v1`, the address Charon uses).

   - The exit domain: on mainnet and Hoodi the tool knows it from the lock's `fork_version`. For another chain it refuses unless `-domain` (its voluntary exit domain), or `-fork-version` (the chain's Capella fork version) with `-genesis-root` (its genesis validators root), names it, and the files must agree with what you give.
   - The key file must have mode 0600 and belong to the user who runs the tool; the tool reads it on that host only and never prints it. Run the tool as the user that owns the key, the one Charon runs as (for example `sudo -u USER signer-admin dv-exit-post ...`), not as root, and do not chown the key: Charon must still read it.
   - `-api` takes https, or http to a host whose every address is a loopback one. The tool resolves the name again when it connects and connects only to such an address. It follows no redirect. An error answer of the API is cut to 200 characters, without control characters, before it is printed.
   - The tool does not recompute the lock's `lock_hash`: Charon's hash covers the whole lock in a layout that changes with the lock's version. The Obol API checks each partial against the public shares of the cluster with that hash.

   Before it signs the request it prints the batch: the count, `share_idx`, the lock hash, the URL, the chain and each validator's index, epoch and key. It posts only when you type `yes`; `-yes` and `-check` work as for `dv-exit`.

4. Once t operators have posted, each operator fetches the full exits on its Charon host into the folder its validator ejector reads (`./validator-ejector` in Obol's Lido node setup):

   ```
   charon exit fetch --all --fetched-exit-path ./validator-ejector --lock-file .charon/cluster-lock.json --private-key-file .charon/charon-enr-private-key --beacon-node-endpoints URL
   ```

   `charon exit fetch` writes `exit-<pubkey>.json`, the beacon API body the ejector reads, with mode 0600; make the files readable by the user the ejector runs as.

Security: after step 4 every operator's ejector folder holds the full exit of every validator of the cluster, as in the stock Obol and Lido flow. Whoever can read one operator's folder can exit all of those validators, so the stored exits are 1 of n whatever t is. The signer keeps the share and the partial signing behind the admin certificate, but does not change this part. The advice above to keep only a few pre-signed exits does not fit this flow.
