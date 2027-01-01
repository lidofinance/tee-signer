# Upgrade a running cluster

How to move a running signer cluster to a new runner image on the same
setups, mark logs and stores, one signer at a time, without a new share
import.

## When this works

This procedure keeps each signer's sealing key, so the cloud's key rule
must be able to name a second image:

- GCP: always. The WIF condition takes two digests (`PREV_IMAGE_DIGEST`).
- AWS: only with `key_policy_locked = false`. A locked key policy never
  changes. A key created locked before the parent role got
  `kms:ListKeyPolicies` cannot get it, and a runner that lists the key's
  policies (the `AWS_RAM` check) does not start on such a key on
  mainnet. Move that signer as a new signer with a new key, as below.
- Azure: only with `KEY_IMMUTABLE=false`, which non-prod chains alone
  allow. An immutable release policy names one image.

A mainnet signer on AWS or Azure therefore moves as a new signer: a new
setup, key and mark log, and the shares imported again
([slashing-log/docs/durable-state.md](../slashing-log/docs/durable-state.md#a-new-image),
"A new image"). On AWS the new key and parent come from `target/main.tf`
([platform-aws/deploy/README.md](../platform-aws/deploy/README.md#files),
"Files"). The Azure steps are in
[platform-azure/deploy/README.md](../platform-azure/deploy/README.md#a-new-image-for-a-running-signer),
"A new image for a running signer". The old and the new signer then have
separate mark logs, so nothing stops both from signing with the same
share. Before the import, stop the old signer and keep it from starting
again:

- AWS with the service: `sudo systemctl disable --now signer-runner`.
- AWS by hand: `nitro-cli terminate-enclave --all`, then
  `pkill -x 'hostagent|forwarder|udprelay|vsock-proxy'`.
- On AWS `nitro-cli describe-enclaves` must then print no enclave.
- Azure: stop the old group (`az container stop`), and delete it after
  the import.

Import with an EIP-3076 interchange exported from the validator client's
slashing protection after that stop. Without one, the import sets each key's source floor at
the clock's restart floor epoch
([slashing-log/docs/marklog.md](../slashing-log/docs/marklog.md#source-gate),
"Source gate"). The order and the rules below still apply.

The new setup must keep the slot schedule in force on the old signer:
the same `genesis_time`, `seconds_per_slot`, `slots_per_epoch` and slot
time changes. A config update can change `slot_time_changes`, so compare
with the list in force there, not only with the old setup. The new
setup's `max_sign_epochs_ahead_of_clock` must also be no lower than the
old setup's. The new signer starts a new mark log, and its restart floor
is its own clock epoch plus its own `max_sign_epochs_ahead_of_clock`
plus 1. The old signer signed up to its clock epoch plus its own value.
So with another schedule or a lower value the floor can sit below what
the old signer signed. If the schedule differs or the value is lower,
import only with an interchange that holds the key's signing history.

## A new setup format

A runner image reads one setup format (`setup_format_version`) and
refuses the others, and the format is part of `setup_hash`. So across a
format change no signer can move on its old setup: each one moves as a
new signer, as above.

Format 6 is the current one. A format 6 image refuses format 5 setups.
It changed:

- Locked group: `min_activation_balance`, `max_effective_balance`,
  `withdrawal_credentials` and `allowed_deposit_amounts` moved into
  `deposit_policy` (`deposit_policy.min_activation_balance` and so on),
  with a list of withdrawal credentials in place of one. New are
  `time_policy` (`time_policy.protocol`, `time_policy.max_bound_ms`,
  `time_policy.max_sample_bound_ms`) and `exit_policy` (empty).
- Locked group, added after the first format 6 setups: `required_features`
  (a list, empty by default). A runner refuses a setup or update that
  names a feature it does not have; this image has none. The format number
  stayed 6, but format 6 setups and updates made before this field do not
  decode on this image: encode and approve every setup again, as for a new
  format (the Hoodi signers get new setups). While a locked group that
  names a feature this image does not have is in force, the runner signs
  nothing and refuses every update; the fix is a newer image.
- Open group: new are `revoked_client_certs` (hashes of client
  certificates or public keys the runner refuses) and `time_servers` (NTS
  catalog IDs the clock dials besides the image's default set, at most
  10).
- GCP key release: new `sealing_key_release.project_number`, required on
  a prod chain. With it, `wif_provider` names that project number and
  `kms_key` the project ID, the only form Cloud KMS takes
  (platform-gcp/deploy/README.md, "Setup").
- The clock's protocol, bounds and servers come from the setup. An image
  command no longer sets `-clock-protocol`, `-nts-max-bound`,
  `-nts-max-sample-bound` or `-nts-terms-confirmed`, and a cloud runner
  with a setup refuses to start when one of them, or its variable, is set.
- CONFIG_UPDATE is version 2. Each changed field has a class
  (`setupwire.Update.Decide`): a tightening is in force at once with the
  usual count, a loosening waits the change delay (so does any change of
  `approvals_needed` or the change delay, and an empty image list), and a
  few loosenings
  (an image added, NTS to NTP, a higher time bound, a dropped revocation)
  are in force at once when every approver signs (break-glass). Within one
  change delay after an update that removed an approver, break-glass is
  not available. After any change of the approver set, break-glass adds
  no image until the new set has been in force for the images minimum
  (or the change delay, when that is longer). `attestation-verify/docs/attestation-statement.md` has
  the full rules.

Format 5 added `sealing_key_release.kms_key_creation_date` (AWS-KMS-02),
required for Nitro on a prod chain.

1. Build `signer-admin` and `setup-tool` from the new commit.
2. Rewrite each setup file for format 6: rename the four deposit fields
   to their `deposit_policy.` names, and add `time_policy.*` with the
   protocol and bounds the image command gave before (defaults: `nts`,
   100 and 100). Move the IDs of `-nts-terms-confirmed` to
   `time_servers`. On GCP, add `sealing_key_release.project_number`, and
   keep `kms_key` by project ID: Cloud KMS refuses a key name with the
   project number. `setup-tool show` on an encoded
   setup prints every field with a note, as a check.
3. Nitro on a prod chain: check the key's CloudTrail history
   ([platform-aws/deploy/README.md](../platform-aws/deploy/README.md#setup),
   "Setup", the bullet "The setup pins the key's creation"). Then add
   `sealing_key_release.kms_key_creation_date = <terraform output
   kms_key_creation_date>` to the signer's section. A key that fails the
   check needs a new locked key (`target/main.tf`).
   Nitro off prod: the date is optional. A key made with
   `key_policy_locked = false` fails the CloudTrail check by design, so
   skip the check. Pinning the date still binds the setup to that key.
4. Set `setup_format_version = 6` and run
   `signer-admin setup -out DIR FILE`. It prints each new `setup_sha256`.
5. The approvers read each setup with `setup-tool show FILE` and approve
   its `setup_sha256`.
6. Put the new setups in force one signer at a time, as new signers:
   stop the old signer and start the new one on its setup (above, and
   "Rules" below). No locked update comes first: a locked update applies under
   the old setup_hash, and each new setup lists the new image in its own
   `allowed_image_measurements`. Drop the four clock flags from the
   image command of the new image.
7. Import the shares again under new import orders. An import order names
   the setup_hash of its target (`target_setup_hash`), so no order signed
   for the old setup works on the new one: `approvals_needed` approvers
   sign a new order for each signer, then `assemble` and `import`
   ([signer-admin/README.md](../signer-admin/README.md#splitting-existing-keys),
   "Splitting existing keys", steps 1 to 4).

## A chain schedules a fork

A setup holds the fork schedule it was made with. When the chain
schedules a fork later, every running signer gets it by an open update
and every gateway by its config. No new runner image, key or share import
is needed. The gateway itself needs a newer release before Gloas (step 3).

Mainnet: Gloas starts at epoch 505600 (2027-01-26 14:40:23 UTC) with fork
version `0x07000000`. Hoodi got Gloas the same way at epoch 143616. The
steps below are for mainnet Gloas and work with the tools of v0.1.0.

### Dates

| What | Latest time (UTC) | How it is computed |
| --- | --- | --- |
| Step 1, locked update drafted, `change_delay_seconds` 2592000 (30 days, the most) | 2026-12-27 13:50, past | in force by 2027-01-26 14:00, less the delay, less 10 min |
| Step 1, the same with 604800 (7 days) | 2027-01-19 13:50 | as above |
| Step 1, the same with 172800 (48 hours, the default and the least on mainnet) | 2027-01-24 13:50 | as above |
| Step 2, open update drafted, `max_sign_epochs_ahead_of_clock` 2 | 2027-01-26 14:11:11 | fork - 3 epochs - 10 min |
| Step 3, gateway started again | 2027-01-26 14:00 | 40 min before the fork; requests for its first epoch come early |

The 10 minutes are the default `draft -margin`. An epoch is 6 minutes 24
seconds. Step 1 is only a check for most operators, so do it now. Nothing
changes before the fork epoch, so do steps 2 and 3 days ahead. With a
delay of 30 days a locked update is too late now. Set the validator client
or the beacon node to a listed address, and to a gas limit in the range.

For another `max_sign_epochs_ahead_of_clock` (1 to 16) the open update
must be drafted before fork - (value + 1) epochs - 10 minutes: 14:17:35
for 1, 12:41:35 for 16.

### What you need

- `signer-admin` and `setup-tool`.
- `cluster.json` with every signer of the cluster, each `cloud.json` with
  an admin client certificate. A threshold cluster has one `cluster.json`
  for all its signers and gets one update. A single signer has its own
  and gets its own update. The commands are the same.
- `approvals_needed` approver keys, as key files or `openpgp:KEYGRIP`.
- The `updates` folder next to `cluster.json`, with the signed file of
  every update in force.

See where the signers are. All must be up:

```sh
signer-admin probe -cluster cluster.json
signer-admin status -cluster cluster.json
```

`probe` prints `admin: the role check passed (BAD_REQUEST)` for each
signer. Each `status` line shows `locked=vN/HASH open=vN/HASH`, the same
on every signer.

In the commands below SETUP is the binary setup file of one signer, the
`setup` entry of that signer in `cluster.json`. Every signer of a cluster
has the same locked and open values, so any one of them serves. In
`updates/locked-vN-HASH.signed` and `updates/open-vN-HASH.signed`, N and
HASH are the ones `status` prints for that group.

### 1. Check what the signer starts to check at Gloas

Before the fork a proposed block reaches the signer as its header, so the
signer never sees the fee recipient of a block your node builds. From the
fork on it signs the payload envelope of a self-built block and the
proposer preferences, and refuses both when their fee recipient is not in
the setup's `allowed_fee_recipients` (`SC_ERR_POLICY_FEE_RECIPIENT`). The
block is signed, the payload is never revealed, and the proposal loses its
payload. Preferences with a gas limit outside `builder_gas_limit_min` to
`builder_gas_limit_max` are refused too (`SC_ERR_POLICY_GAS_LIMIT`).
Builder registrations already pass both checks today, so a fee recipient
your validator clients register with through the signer is fine.

`builder_gas_limit_max` must be at least 200000000, the gas limit the
chain schedules from epoch 505600 (`GAS_LIMIT_SCHEDULE`). A setup made
from `setup-tool chain-lines governance/chains/mainnet.json` has that
value. The sample setups have 60000000. A setup made from them passes
every check today and refuses preferences with a higher target after the
fork. Blocks, envelopes and attestations still sign. Raising the value
is a locked update with the same wait as a new fee recipient.

The values in force on the signer, with locked version 0 in `status`:

```sh
setup-tool show SETUP | grep -E '^(allowed_fee_recipients|builder_gas_limit_min|builder_gas_limit_max|allowed_builder_request_auth_data_roots|change_delay_seconds|approvals_needed|max_sign_epochs_ahead_of_clock) = '
```

With a locked version above 0, the first six come from the update in
force:

```sh
signer-admin show updates/locked-vN-HASH.signed | grep -E '^(allowed_fee_recipients|builder_gas_limit_min|builder_gas_limit_max|allowed_builder_request_auth_data_roots|change_delay_seconds|approvals_needed) = '
```

No `change_delay_seconds` line means 172800.

What your validator clients use, per validator key, from the keymanager
API of each validator client:

```sh
curl -s -H "Authorization: Bearer TOKEN" http://VC_HOST:PORT/eth/v1/validator/PUBKEY/feerecipient
curl -s -H "Authorization: Bearer TOKEN" http://VC_HOST:PORT/eth/v1/validator/PUBKEY/gas_limit
```

They print `"ethaddress":"0x..."` and `"gas_limit":"..."`. Also read the
default fee recipient in the start options of each validator client and
each beacon node: a node uses its own default for a proposer no client
prepared.

Every address found this way must be an `allowed_fee_recipients` line
(the case of the hex digits does not matter), and every gas limit must lie
in the range. If one does not:

- Set the validator client or beacon node to a listed address. This needs
  no signer change and no wait.
- Or add the address by a locked update. `approvals_needed` approvers of
  the set in force sign it. It waits `change_delay_seconds`, and no number
  of signatures shortens that. It must be in force before 2027-01-26
  14:00 UTC, because clients sign the preferences of the first Gloas
  epochs before the fork. The Dates table gives the latest draft time.

The locked update. Write `locked.conf` with every line of the locked group
in force. With locked version 0:

```sh
setup-tool show SETUP | sed -n '/^# locked:/,/^# open:/p' | grep ' = ' > locked.conf
```

With a locked version above 0:

```sh
signer-admin show updates/locked-vN-HASH.signed | sed -n '/^# locked:/,/^# salts:/p' | grep ' = ' > locked.conf
```

Then add the address, draft and show. For a gas limit, change the
`builder_gas_limit_max` line of `locked.conf` in place of the `echo`:

```sh
echo 'allowed_fee_recipients = ADDRESS' >> locked.conf
signer-admin draft -cluster cluster.json -group locked -out locked.bin locked.conf
signer-admin show -active locked.bin.active locked.bin
```

The diff `draft` prints must be only the line
`+ allowed_fee_recipients = ADDRESS`, in lower case. For a gas limit it
is the old `builder_gas_limit_max` line with a `-` and the new one with a
`+`. Stop at any other line with a `-`: it takes a value in force away. `draft`, the approvers' tools
and the signers accept an update that drops an allowed address or an
allowed image no signer runs, and it takes effect after the delay.
`draft` also prints the wait and `activate_at`. Each approver checks the
`show` output and notes the sha256 on its line
`signing message, direct form:`.

`push` refuses a locked update more than 15 minutes after its draft (the
10 minute margin plus 5). When the approvers sign in different places
and need longer, draft with a longer margin, for example
`draft -margin 6h`. `activate_at` moves by as much, so count the margin
into the dates above in place of the 10 minutes.

Then each approver signs, and you assemble and push:

```sh
signer-admin sign -key KEY -expect-sha256 HEX locked.bin
signer-admin assemble -active locked.bin.active -out locked.signed locked.bin locked.bin.*.sig
signer-admin push -cluster cluster.json locked.signed
signer-admin status -cluster cluster.json
```

`status` shows `pending=locked:vN/HASH@TIME` until TIME, then
`locked=vN/HASH`. Read the values back:

```sh
signer-admin show updates/locked-vN-HASH.signed | grep -E '^(allowed_fee_recipients|body_sha256) '
```

It prints every allowed address and `body_sha256`, which begins with the
HASH that `status` prints for every signer.

A wrong locked update that is still pending is replaced by a new one:
correct `locked.conf`, remove `locked.bin*` and `locked.signed`, and run the
same commands again from `draft`.
`draft` gives it the next version and prints
`supersedes the pending locked version N`. Once every signer accepted it,
the earlier one never comes into force, and the wait starts again from
the new push.

An external builder that asks for signed request authentication
(`BUILDER_REQUEST_AUTH`) is refused unless
`allowed_builder_request_auth_data_roots` lists the data root, also by a
locked update. The other checks that start at Gloas need no setting: the
signer signs an envelope only for its own self-built block of that slot,
one envelope and one PTC vote per slot.

### 2. The open update on the signers

The runner takes a fork only while it cannot yet have signed for the
fork's first epoch. With T the later of the update's `activate_at` (draft
time plus `draft -margin`) and the runner's clock when the update
arrives, it needs

    epoch(T) + max_sign_epochs_ahead_of_clock + 1 < fork epoch

With the value 2, T must be before 2027-01-26 14:21:11 UTC. Later,
`draft` stops with "the fork rule refuses this update" (its hint to use a
smaller `-margin` does not help then), and a runner answers a file
drafted earlier with `SC_ERR_SCHEDULE`. This is for good: a wrong or
missing update can be replaced by another open update only before that
time.

1. Write `open-gloas.conf`: the open group in force and the two new
   lines. With `open=v0` in `status`:

   ```sh
   setup-tool show SETUP | sed -n '/^# open:/,/^# salts:/p' | grep ' = ' > open-gloas.conf
   echo 'fork_schedule = 505600 0x07000000' >> open-gloas.conf
   echo 'gloas_fork_epoch = 505600' >> open-gloas.conf
   ```

   With an open version above 0, take the lines from the update in force
   instead:

   ```sh
   signer-admin show updates/open-vN-HASH.signed | sed -n '/^# open:/,/^# salts:/p' | grep ' = ' > open-gloas.conf
   echo 'fork_schedule = 505600 0x07000000' >> open-gloas.conf
   echo 'gloas_fork_epoch = 505600' >> open-gloas.conf
   ```

   For a setup with no revoked certificates and no added time servers
   the file is:

   ```
   fork_schedule = 74240 0x01000000
   fork_schedule = 144896 0x02000000
   fork_schedule = 194048 0x03000000
   fork_schedule = 269568 0x04000000
   fork_schedule = 364032 0x05000000
   fork_schedule = 411392 0x06000000
   fork_schedule = 505600 0x07000000
   gloas_fork_epoch = 505600
   ```

   Keep every `revoked_client_certs` and `time_servers` line. A missing
   `time_servers` line is dropped by the update. A missing
   `revoked_client_certs` line makes every signer refuse the push unless
   every approver signed.

2. Draft and show:

   ```sh
   signer-admin draft -cluster cluster.json -group open -out update.bin open-gloas.conf
   signer-admin show -active update.bin.active update.bin
   ```

   The diff must be exactly these two lines, and nothing with a `-`:

   ```
   + fork_schedule = 505600 0x07000000
   + gloas_fork_epoch = 505600
   ```

   `draft` and the runner also take a wrong version, a wrong later epoch
   and a file without `gloas_fork_epoch`. A signer with the fork line and
   no `gloas_fork_epoch` signs blocks and attestations after the fork and
   refuses envelopes, PTC votes, preferences and aggregates. So each
   approver checks both lines here and notes the sha256 on the line
   `signing message, direct form:`.

3. Each approver signs, `approvals_needed` of them:

   ```sh
   signer-admin sign -key KEY -expect-sha256 HEX update.bin
   ```

4. Assemble and push:

   ```sh
   signer-admin assemble -active update.bin.active -out update.signed update.bin update.bin.*.sig
   signer-admin push -cluster cluster.json update.signed
   ```

   Each signer answers `accepted: open vN/HASH pending, effective TIME`.
   TIME is the draft time plus the margin. The signers keep signing.

5. After TIME, check what every signer holds:

   ```sh
   signer-admin status -cluster cluster.json
   signer-admin show updates/open-vN-HASH.signed | grep -E '^(fork_schedule|gloas_fork_epoch|body_sha256) '
   ```

   Every `status` line shows the same `open=vN/HASH` and no
   `pending=open:`.
   For that N and HASH the second command prints exactly:

   ```
   fork_schedule = 74240 0x01000000
   fork_schedule = 144896 0x02000000
   fork_schedule = 194048 0x03000000
   fork_schedule = 269568 0x04000000
   fork_schedule = 364032 0x05000000
   fork_schedule = 411392 0x06000000
   fork_schedule = 505600 0x07000000
   gloas_fork_epoch = 505600
   body_sha256 HASH...
   ```

   `body_sha256` begins with the HASH of `status`. The hash covers the
   values, and `status` reads it attested from each signer, so each
   signer holds these lines. If a line differs or is missing, draft a
   corrected update at once: it works only before the time above. Remove
   `update.bin*` and `update.signed` first.

A signer that was down gets the same `update.signed` by another `push`,
before that time only. Signers that have it answer `known`.

### 3. The gateway

The gateway needs two things before Gloas: the two lines below in
`gateway.yml`, and the version v0.1.2. v0.1.0 and v0.1.1 refuse a payload
envelope over 10 MiB, which Gloas allows. Write the lines first. Then
install v0.1.2 with the steps of
["1. Update the gateway"](#1-update-the-gateway) below. Its start is then
the only restart.

In `gateway.yml`, under `chain`, add the fork as the last line of `forks`
and set `gloas_fork_epoch`. Both are needed:

```yaml
chain:
  forks:
    # the lines you have, up to Fulu
    - {epoch: 411392, version: "0x06000000"}  # Fulu
    - {epoch: 505600, version: "0x07000000"}  # Gloas
  gloas_fork_epoch: 505600
```

Then start v0.1.2 as step 1 below says. If v0.1.2 runs already, start it
again: it reads the file at its start only. Check the file it started with:

```sh
grep -n 505600 gateway.yml
```

It prints two lines, the fork line and `gloas_fork_epoch: 505600`. The
gateway does not start with `gloas_fork_epoch` and no fork line at that
epoch. It does start with the fork line alone. It then signs blocks and
attestations after the fork, answers 412 with "Gloas is not in the
configured chain (chain.gloas_fork_epoch)" to envelopes, PTC votes and
preferences, and hashes aggregates in the old form, which the signers
refuse.

### 4. If something was missed

A signer takes requests up to `max_sign_epochs_ahead_of_clock` epochs
ahead, and clients ask early for selection proofs and RANDAO reveals, so
the refusals below can start that many epochs before the fork.

- A gateway without the two lines answers 400 `Bad Request` to requests
  that name the new fork version. The reason, "not in the configured fork
  schedule", is in its log (`msg="bad request"`, level INFO). Add the
  lines and start it again. This works at any time, also after the fork.
- A signer without the update refuses those requests with
  `DOMAIN_MISMATCH`, and the Gloas kinds with `SC_ERR_POLICY_FORK`. It
  signs none of them, so its duties are missed and nothing slashable
  follows. A threshold cluster keeps signing while t signers have the
  update.
- Past the time of step 2 such a signer cannot take the update. It moves
  as a new signer: a new setup with the fork, a new mark log and the
  shares imported again ("When this works" above, and "A signer that
  moves after the fork update" below).
- A fee recipient that is not allowed: set the validator client to an
  allowed one, which works at once.

Validator registrations, deposits and voluntary exits sign under fixed
fork versions (genesis, and `voluntary_exit_fork_version`), so a signer
without the update still signs them.

### 5. New setups and redeploys

#### A signer that moves after the fork update

This is for every member of a threshold cluster that moves as a new
signer once the others hold the fork by update: a signer that missed
step 2, and any later move to a new image on AWS with a locked key or on
Azure. The new setup has the fork in its own open group, so it does not
start from the values the old members started from, and `cluster.json`
refuses it next to them ("start from different open groups", or
"different cluster_id" for setups of a new `signer-admin setup` run). No
tool option changes that, and one signed update cannot serve both: an
update names the cluster and the update before it.

The path that works, run with the tools of v0.1.0 and of this checkout:

1. Add the two fork lines to the cluster's setup file and run
   `signer-admin setup -out DIR FILE` over the whole file. It writes a
   setup for every member under a new `cluster_id`. Use the moved
   signer's; the others wait until their signers move.
2. Give the new setups their own folder with their own `cluster.json`
   and `updates`. List the members that have moved, or list all and name
   the moved ones with `-signers`.
3. `pin`, `status`, `import-draft`, `sign`, `assemble` and `import` work
   on that file as on any other. The same approvers sign the import
   order, and the split file is the old one. The moved signer keeps its
   name and share index.
4. In the old `cluster.json`, remove the moved signer or pass `-signers`
   with the ones still in it. `draft` stops when a listed signer does
   not answer.
5. The gateway takes the moved signer's new `setup_sha256` and image
   values in its `signers.nodes` entry. It does not compare the setups
   of its nodes, and shares of old and new members sign together.
6. From then on every config update is drafted, signed and pushed once
   per `cluster.json`, with the same lines. A signer refuses the other
   file's update ("for another cluster_id").

When every member has moved, the old `cluster.json` is empty and the new
one is the cluster. A move before the time of step 2 can still use a
setup without the fork and take the open update afterwards. It ends in
its own `cluster.json` all the same when its setup comes from a new
`signer-admin setup` run or lists another image.

#### Checkouts

Whether a checkout has the fork:

```sh
jq .gloas_fork_epoch governance/chains/mainnet.json
```

prints `505600`, or `null` for a checkout without it. v0.1.0 and
v0.1.1-rc.1 print `null`. The chain file is not an input of the runner
images, and the change that added the fork touched no file that is, so a
checkout with the fork builds the runner images of v0.1.0, with the same
measurements, until a later change to the runner. A release's notes list
its measurements.

- A new signer from a checkout without the fork: make the setup and
  deploy as before, then send the open update of step 2. This path ends
  at the time of step 2. `setup-tool check` of such a checkout gives no
  warning after it, the deploy and the import pass, and the signer can
  never take the fork. Such a checkout also refuses a setup that has the
  fork ("the setup is not of this chain"), in `setup-tool check -chain`
  and so in the GCP and Azure `deploy.sh`. The AWS `parent-run.sh` does
  not check the setup; run `setup-tool check -platform nitro -chain
  governance/chains/mainnet.json SETUP` by hand.
- A new signer from a checkout with the fork: `setup-tool chain-lines
  governance/chains/mainnet.json` prints the schedule with the fork, and
  the setup needs no update. After the time of step 2 this is the only
  way.
- An older setup checked by a checkout with the fork: `setup-tool check
  -chain` passes it with a warning that names the setup's deadline epoch,
  fork - `max_sign_epochs_ahead_of_clock` - 1 (505597 for the value 2).
  From that epoch on it refuses the setup, because a signer made from it
  could not take the fork.
- Redeploying a GCP or Azure signer that holds the update, from that
  epoch on, with a checkout that has the fork: its setup file still shows
  no fork, so set `SETUP_HAS_FORK_UPDATE=1` for `deploy.sh`, or pass
  `-has-fork-update` to `setup-tool check`. Say it only for a signer
  whose step 2 check passed. With a checkout without the fork a redeploy
  works as before.

## Heze, the fork after Gloas

Heze follows Gloas. Validators still sign with BLS keys under the same
domain types. Three things change for a cluster:

- The fork version is new. Every signer and every gateway needs the fork.
- Validator clients name the fork `HEZE` in their requests. The gateways
  v0.1.0 and v0.1.1 refuse that name.
- The execution requests of a self-built payload have two more lists.
  Only a gateway with Heze support hashes them.

The runner image stays. v0.1.0 and v0.1.1 sign every duty at Heze once
they hold the fork. No new image, key or share import is needed. The
tools of v0.1.0 make the update.

> **Open values.** Mainnet has no Heze epoch yet. consensus-specs v1.7.4
> has fork version `0x08000000` and no epoch. The core developers named
> 2027-01-27 as a tentative date. Write the published epoch wherever this
> section says HEZE_EPOCH. Do not draft an update with a guess.

The gateway v0.1.2 is the first release with Heze support.

### Dates for Heze

| What | Latest time | How it is computed |
| --- | --- | --- |
| Step 1, gateway v0.1.2 runs | 2027-01-26 14:00 UTC, 40 min before Gloas | v0.1.0 and v0.1.1 answer 413 to a payload envelope over 10 MiB, possible from Gloas on |
| Step 2, open update drafted, `max_sign_epochs_ahead_of_clock` 1 | fork - 22 min 48 s | fork - 2 epochs - 10 min |
| Step 2, the same with 2 | fork - 29 min 12 s | fork - 3 epochs - 10 min |
| Step 2, the same with 16 | fork - 1 h 58 min 48 s | fork - 17 epochs - 10 min |
| Step 3, gateway started again with the Heze line | 40 min before Heze | requests for its first epoch come early |

Print the mainnet times, with your epoch and your
`max_sign_epochs_ahead_of_clock` (GNU `date`):

```sh
E=HEZE_EPOCH
A=2
date -u -d @$((1606824023 + E * 384))
date -u -d @$((1606824023 + (E - A - 1) * 384 - 600))
```

The first line is the fork. The second is the latest draft.

### One update or two

Send the Gloas update now. Do not wait for the Heze epoch.

- Two updates: Gloas first, then Heze. The runner takes the Heze update
  before Gloas and between the two forks. Its latest time counts from
  Heze only.
- One update with both forks: possible while the Gloas update is not yet
  sent. Its latest time is the one of Gloas: 2027-01-26 14:17:35 UTC for
  the value 1, 14:11:11 for 2, 12:41:35 for 16. Add the Heze line after
  the two Gloas lines. The diff then has three lines.

If the Heze epoch moves after you sent it, send another open update with
the new epoch. The latest time counts from the earlier of the two epochs.

### 1. Update the gateway

Do this step days before Gloas, not only before Heze. From Gloas on a
proposer that builds its own block sends the whole payload to the gateway.
v0.1.0 and v0.1.1 take at most 10 MiB. They answer 413 to a larger
envelope, and the proposal loses its payload. v0.1.2 takes 24 MiB. The Heze
updates of the signers and of `gateway.yml` (steps 2 and 3) can follow
later.

Only the gateway changes. The signers keep running.

1. Keep the gateway file that runs now. You need it for the way back.
2. Build the new one. The release has no built files and no gateway image.
   The build needs Go 1.26 and gcc:

   ```sh
   git clone --branch v0.1.2 https://github.com/lidofinance/tee-signer tee-signer-v0.1.2
   tee-signer-v0.1.2/gateway/scripts/build.sh
   ```

   It writes `tee-signer-v0.1.2/gateway/bin/gateway`.
3. Use the `gateway.yml` you have. On mainnet, first add the two Gloas
   lines ("3. The gateway" above) if they are missing. v0.1.2 signs the
   duties before Heze as v0.1.1 does. A test network with two or more fork
   versions at its Gloas epoch needs `chain.heze_fork_epoch` first. Without
   it the gateway does not start, and the error says what to set. Mainnet
   and Hoodi do not need it.
4. Choose a time when none of your validators proposes a block in this
   epoch or the next. Requests fail from the stop of the old gateway until
   the new one has the key list of its signers. In a test on one machine
   this took less than 0.1 s. With remote signers it takes longer. An
   attestation that falls into the gap can be missed.
5. Stop the old gateway. Start the new one:

   ```sh
   tee-signer-v0.1.2/gateway/bin/gateway -config gateway.yml
   ```

   The log shows `signer attested` for each signer, then `listening`. If a
   service starts your gateway, put the new path in the service file before
   you start it again. With the old path there, the next reboot starts the
   old gateway.
6. Check which gateway runs. It does not print its version, so send it a
   body of 11 MB. No signer sees it. Use the address of your gateway, and
   `https` or `http` as your validator client does. With TLS:

   ```sh
   head -c 11000000 /dev/zero | tr '\0' ' ' | curl -s -o /dev/null -w '%{http_code}\n' \
     --cacert server-ca.pem --cert vc.pem --key vc-key.pem \
     -H 'Content-Type: application/json' --data-binary @- https://127.0.0.1:19000/api/v1/eth2/sign/0x00
   ```

   Without TLS (`access: local`):

   ```sh
   head -c 11000000 /dev/zero | tr '\0' ' ' | curl -s -o /dev/null -w '%{http_code}\n' \
     -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:19000/api/v1/eth2/sign/0x00
   ```

   v0.1.2 runs if you see both:

   - the command prints `400`,
   - the gateway log has a new line with
     `msg="bad request" identifier=0x00`.

   `400` without that line proves nothing. A gateway with TLS answers 400
   to plain `http` in every version, and a proxy can answer 400 by itself.
   `413` means that v0.1.0 or v0.1.1 still runs, or that a proxy in front
   of the gateway stops large bodies. The proxy must pass 24 MiB. `000`
   means that `curl` got no answer: check the scheme, the address and the
   certificates.

The way back: stop v0.1.2 and start the old file with the same
`gateway.yml`. In a service file, put the old path back too. If
`chain.heze_fork_epoch` is in `gateway.yml`, remove that line first. v0.1.0
and v0.1.1 do not know it and do not start with it. From Gloas on the old
gateway has its limit of 10 MiB again. Do not go back after Heze: the old
gateway then signs no blocks and no payload envelopes, and for some clients
it refuses more duties (the table in step 4 below).

### 2. The Heze update on the signers

This is the open update of Gloas once more, with one new line and its own
file names. Never use the names of the Gloas update again. `assemble` would
find the old signatures, and `push` could send the old update.

1. Wait until `status` shows no `pending=open:`. A new open update
   replaces a pending one.
2. Write `open-heze.conf` from the update in force, and add one line:

   ```sh
   signer-admin show updates/open-vN-HASH.signed | sed -n '/^# open:/,/^# salts:/p' | grep ' = ' > open-heze.conf
   echo 'fork_schedule = HEZE_EPOCH 0x08000000' >> open-heze.conf
   ```

   A signer at `open=v0` has no such update. Its setup file holds the
   values. If it was made with the Gloas line, use this in place of the
   first command:

   ```sh
   setup-tool show SETUP | sed -n '/^# open:/,/^# salts:/p' | grep ' = ' > open-heze.conf
   ```

   Check that the file has `fork_schedule = 505600 0x07000000` and
   `gloas_fork_epoch = 505600`. Leave `gloas_fork_epoch` as it is. The
   setup has no key for the Heze epoch.
3. Draft and show:

   ```sh
   signer-admin draft -cluster cluster.json -group open -out heze.bin open-heze.conf
   signer-admin show -active heze.bin.active heze.bin
   ```

   The diff must be exactly this line, and nothing with a `-`:

   ```
   + fork_schedule = HEZE_EPOCH 0x08000000
   ```

   Each approver checks it and notes the sha256 on the line
   `signing message, direct form:`.
4. Each approver signs, `approvals_needed` of them:

   ```sh
   signer-admin sign -key KEY -expect-sha256 HEX heze.bin
   ```

5. Assemble and push:

   ```sh
   signer-admin assemble -active heze.bin.active -out heze.signed heze.bin heze.bin.*.sig
   signer-admin push -cluster cluster.json heze.signed
   ```

   Each signer answers `accepted: open vN/HASH pending, effective TIME`. N
   is higher than `status` showed before. `known: open vN/HASH` with the
   N from before means that this is the old update, and the signers did not
   get the Heze line.
6. After TIME, check that the Heze update is in force:

   ```sh
   signer-admin status -cluster cluster.json
   signer-admin show updates/open-vN-HASH.signed | grep -E '^(fork_schedule|gloas_fork_epoch|body_sha256) '
   ```

   Every `status` line shows the new `open=vN/HASH` and no
   `pending=open:`. For that N and HASH the second command prints
   `fork_schedule = HEZE_EPOCH 0x08000000` after the Gloas line, and a
   `body_sha256` that begins with HASH. If a signer came back without the
   Gloas line (step 4 below), `status` over the whole `cluster.json` prints
   `DIFFERS:open` and ends with an error.

To draft the update again, remove `heze.bin*` and `heze.signed` first. A
signer that was down gets the same `heze.signed` by another `push`, before
the latest time of step 2. Signers that have it answer `known`.

A new signer needs the Heze line too. `setup-tool chain-lines` prints it
once `governance/chains/mainnet.json` of your checkout has the fork. A
signer made from an older checkout needs the open update, before the same
latest time. After that time only a setup with the Heze line works. See
"5. New setups and redeploys" above.

### 3. The Heze line in the gateway

Add one line to `chain.forks` in `gateway.yml`:

```yaml
chain:
  forks:
    # the lines you have, up to Gloas
    - {epoch: 505600, version: "0x07000000"}      # Gloas
    - {epoch: HEZE_EPOCH, version: "0x08000000"}  # Heze
  gloas_fork_epoch: 505600
```

Leave `gloas_fork_epoch` as it is. Do not set `heze_fork_epoch`: it is
for test networks with two or more fork versions at the Gloas epoch. Start
the gateway again.

### 4. If a Heze step was missed

What each request gets from the Heze epoch on:

| Duty | Gateway v0.1.0 or v0.1.1, with the Heze line | Gateway v0.1.2 without the Heze line | Signers without the Heze line |
| --- | --- | --- | --- |
| Block | 400 | 400 | `DOMAIN_MISMATCH` |
| Payload envelope | 400, or 412 for an envelope without a fork name | 400 | `DOMAIN_MISMATCH` |
| Aggregate | 400 for Lodestar, Prysm, Nimbus; signs for Lighthouse, Teku, Grandine | 400 | `DOMAIN_MISMATCH` |
| PTC vote, proposer preferences | 400 for Lodestar, Prysm, Teku; signs for Lighthouse, Grandine, Nimbus | 400 | `DOMAIN_MISMATCH` |
| Attestation, RANDAO, selection proofs, sync committee duties | signs | 400 | `DOMAIN_MISMATCH` |
| Builder request authentication | 400 for Lodestar, Prysm, Teku; signs for the others | signs | signs |
| Validator registration | signs | signs | signs |

A gateway v0.1.0 or v0.1.1 without the Heze line answers as
v0.1.2 without it, with one difference: builder request
authentication gets 400 for Lodestar, Prysm and Teku.

The preferences for a proposal in the first Heze epoch fail one epoch
earlier:

- Any gateway without the Heze line answers 400. The clients name the
  fork of the proposal in these requests.
- v0.1.0 and v0.1.1 with the Heze line answer 400 to Lodestar, Prysm and
  Teku.
- Signers without the Heze line refuse with `DOMAIN_MISMATCH`.

Nothing slashable follows from a missed step. The duties are missed.

- Old gateway: install v0.1.2. This works also after the fork.
- Gateway without the line: add it and start the gateway again. This
  works also after the fork.
- Signer without the line, before the time of step 2: push the update.
- Signer without the line, after that time: keep it running. It signs
  every duty before Heze. It refuses requests for a slot from Heze on, also
  the ones that come early, such as the preferences one epoch before. From
  Heze on it signs nothing but registrations, exits and builder request
  authentication. To sign at Heze it must move as a new signer ("4. If
  something was missed" above).

A threshold cluster signs while t signers have the update.

A signer that missed the Gloas update can still come back at Heze without
a new setup. Before the time of step 2 it takes an update without the
Gloas line:

```
+ fork_schedule = HEZE_EPOCH 0x08000000
+ gloas_fork_epoch = HEZE_EPOCH
```

It misses the duties between the two forks and signs all of them from
Heze on. Its gateway needs both fork lines as above.

When other signers of the same `cluster.json` have the Gloas line, name
only the signers that missed it, in `draft` and in `push`. Write
`open-heze-NAME.conf` from what that signer has in force, and add the two
lines above. Show, sign and assemble as in step 2, with these file names:

```sh
signer-admin draft -cluster cluster.json -signers NAME -group open -out heze-NAME.bin open-heze-NAME.conf
signer-admin push -cluster cluster.json -signers NAME heze-NAME.signed
```

From then on these signers have their own chain of updates. Draft, sign
and push every later open or locked update twice: once with `-signers`
for them, and once with `-signers` for the others. `status` over the
whole `cluster.json` prints `DIFFERS:open` and ends with an error. Use
`-signers` there too. This ends when they move to a new setup.

The table rests on the request forms the clients had at the end of
December 2026. The tests of this repo check the columns for
v0.1.2 and for the signers. The column for v0.1.0 and v0.1.1 is
from a run of the same test on the source of these two releases. No test
in the repo repeats it.

Nimbus did not yet ask a remote signer for a Heze envelope. Without it a
payload that Nimbus builds itself is not revealed. Check the release
notes of your client.

### 5. Test networks

Hoodi and Sepolia have no published Heze epoch and version yet. The steps
are the same. Take both values from the network's `metadata/config.yaml`
([Hoodi](https://github.com/eth-clients/hoodi/blob/main/metadata/config.yaml)).
For the times above use the network's genesis time: 1742213400 for Hoodi.
On Hoodi, Gloas is in force since epoch 143616, and Heze needs one update.
Do step 1, the gateway update, there now.

## A new image withdraws a time server

A new image's NTS catalog may withdraw an entry, or drop an alt host's
Nitro port. If the `time_servers` in force name it, the runner on that
image starts (the starting values skip the entry with a warning), but the
clock refuses the values in force, and the runner signs nothing until an
open update names a list the new catalog takes. So send that open update
first, under the old image (usual count, no wait), then roll out the new
image. `signer-admin draft` and `show` check a list against the catalog
of the signer-admin build, which should be the new image's.

## A cloud moves to a new TLS root

The runner trusts a few roots per cloud, listed in
`platform/cloudroots`. If a cloud moves its KMS, STS, Key Vault, MAA or
storage endpoints to a root outside that list, those calls fail at the
TLS handshake: mark writes stop, so the signer stops signing, and it
cannot start again. Clouds announce such moves months ahead. Add the
root's PEM, its SHA-256 and its source to `platform/cloudroots`, and roll
out the new image as below before the move.

For Azure the list is the roots Microsoft's "Azure Certificate Authority
details" page names, except DigiCert Global Root CA (G1): no chain the
runner sees ends there, and the Mozilla list no longer has it. If an Azure
endpoint the runner calls moves to G1, add it.

## From rc.2: long store outages end a signer

From rc.3 a running runner that writes no mark log record for half of
`slashing_log_min_lock_days` stops writing until a restart. The restart
runs the age check, which stops it unless a newer record landed (a
create the host held back past the bound can still land). The signer
then needs a new setup and a re-import, as one stopped that long always
did. Three outages stop the records, though the store itself may work:
the store out of reach, a read of the store's lock that fails (for
example a 403 from the management API), and a trusted clock that fails.
Each counts toward the bound. Set
`slashing_log_min_lock_days` so that half of it is longer than any such
outage you plan for, and alert on
`tee_signer_mark_log_written_timestamp_seconds`
([tooling/health-exporter/README.md](../tooling/health-exporter/README.md)).

## From rc.2: at least 7 lock days on prod chains

From rc.3 `setup-tool encode` and `signer-admin setup` refuse a setup of
a prod chain (mainnet, or genesis values no row of the chain table
matches) with `slashing_log_min_lock_days` below 7. Half of it is the
longest store, lock read or clock outage a running signer survives (see
above). Non-prod chains (Hoodi, devnets of the chain table) still take
1. The setup format stays 6. A prod setup encoded before this rule keeps
starting: the runner logs a warning at start and HEALTH says
`lock_days_warning`, and `setup-tool check`, which the deploy scripts
run, prints a WARNING and passes. Make the next setup of such a signer
with 7 days or more.

## Client certificate files: at most three certificates

From this release the runner refuses, in the TLS handshake, a client
certificate list that no client chain of the role model has: more than
three certificates (leaf, intermediate, root), a certificate over 8 KiB,
or a key other than ECDSA P-256 or P-384, Ed25519, or RSA of 2048 to 4096
bits. A copy of a CA certificate of `allowed_client_ca` after the leaf
does not count. On a refusal the client sees only the TLS alert `bad
certificate`; the runner log names the reason
([protocol.md](../signer-protocol/docs/protocol.md), "Client roles").

A deployment that pins an intermediate may run two CAs below it: the
client file then holds the leaf, its issuing CA and the CA above that,
and leaves out the pinned intermediate, which the client tools would
count (example chain in protocol.md, "Client roles").
`signer-admin issue-client-cert` does not make this file; put it
together by hand.

Certificates from `signer-admin issue-client-cert` and
`scripts/make-test-ca.sh` fit. `issue-client-cert` checks the file with
the runner's rule. Under an intermediate issuer outside the bounds it
issues nothing, also when that intermediate is pinned. A root issuer is
not in the file, so its key does not matter. Before the rollout, count
the certificates and read the key kinds in every client file that
reaches a runner: the gateway's `signers.client_cert`, signer-admin
connection files, and any other client. Upgrade the client tools first
(step 2): the new gateway and signer-admin refuse such a file at start
and name the bound.

## Rules

- Keep t of n signers up. Switch one signer at a time, and finish it
  (signing again) before the next one goes down.
- On a prod chain a split needs 2t - n >= 2
  (`governance/setupwire/threshold.go`). 2 of 2 passes but stops signing
  when any signer is down; 3 of 4 is the smallest that keeps signing with
  one signer down. A larger margin (n - t >= 2, for example 4 of 6) lets
  one signer be upgraded or restarted while another is down, and t still
  sign. With n - t = 1 (3 of 4, 4 of 5), a second fault during a
  one-at-a-time upgrade stops signing until one of the two is back.
  Safety against a slashable pair comes from the overlap 2t - n: the
  prod rule holds against one faulty or rogue signer, not two
  (signer-protocol/docs/protocol.md, "Key rule lock").
- Never run the old and the new image of one signer at the same time.
  They share one mark log; the second writer finds a record it did not
  write and stops.
- Same setup format only: put the locked update that lists the new
  images in force on every signer before the first switch. Across a
  format change the new setups list them ("A new setup format").

## Client credentials when a signer gets a new setup

A signer that moves as a new signer (a new setup format, an immutable key
on Azure, a replaced parent or project, a move to another cloud) trusts
the client CA of its new setup and nothing of the old signer's config log.
A setup copied from the old one keeps the old `allowed_client_ca`, and its
open group starts again at version 0. Every client certificate issued
under that CA then opens the new signer too, on any machine that still
holds one, and the hashes that open updates had added to
`revoked_client_certs` on the old signer are gone. So renew the client
credentials as part of each such move.

The steps keep the root. They cover every certificate below an
intermediate. They do not cover a leaf that the root signed itself
(`signer-admin issue-client-cert -role ...` with the root as `-ca-cert`):
no intermediate stands between it and the root, so revoking the
intermediates leaves it valid. Before you start, go through the record
of what the root has signed:

- the root signed intermediates only: follow the steps;
- the root signed leaves too, and the record has each of them: follow
  the steps, and in step 3 also list every such leaf that has not
  expired, and test one of them in step 4;
- there is no complete record: do not keep the root. Use a new one (the
  paragraph after the steps).

1. Issue a new signing intermediate under the pinned root, and from it
   new leaves for the gateway (`signers.client_cert`), the health
   exporter and every other client. Do the same for the admin CA and the
   admin leaves. The root's key stays offline
   ([platform-aws/deploy/README.md](../platform-aws/deploy/README.md),
   "Client certificates, the clock and the CA"; the chain rules there
   hold on every platform).
2. Give the clients the new files before the first signer moves. The old
   and the new signers both chain them to the root, and the gateway
   reads a renewed pair without a restart, so one certificate serves the
   cluster through the whole switch.
3. In each new setup, list in `revoked_client_certs`:
   - the SubjectPublicKeyInfo hash of each old intermediate, which
     refuses every certificate below that key;
   - the certificate fingerprint of every leaf that the root signed
     itself and that has not expired;
   - every entry in force on the old signer: the list of its setup and
     the lists of the open updates it took since.

   ```sh
   # an intermediate: the hash of its public key
   openssl x509 -in old-signing-ca.pem -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum
   # a leaf signed by the root: the certificate's fingerprint, without the colons
   openssl x509 -in root-signed-leaf.pem -noout -fingerprint -sha256
   ```
4. Before the new signer gets its shares, connect to it with one
   certificate of each kind: an old leaf under each old intermediate, a
   leaf that the root signed itself if there is one, a new signing leaf
   and a new admin leaf. Each old leaf must still be valid, or the test
   proves nothing: `signer-admin` refuses an expired file itself
   (`client_cert: expired on ...`), and the signer answers
   `bad certificate` for an expired chain too. So issue a fresh leaf
   from each old intermediate for this test, before step 5 destroys its
   key, and check the dates of a leaf that the root signed. Put the certificate and its key in the signer's
   connection file and run
   `signer-admin probe -cluster cluster.json -signers NAME`, which
   changes nothing on the signer. It prints one of three lines:
   - `... remote error: tls: bad certificate ...`: the signer refused
     the certificate. Every old certificate must give this line;
   - `not admin: the runner refuses admin messages from this certificate
     (FORBIDDEN); ...`, exit 1: the signer accepted the certificate, with the
     signing or the attest-only role. A new signing leaf must give this
     line. An old leaf that gives it is still accepted: add it to
     `revoked_client_certs` and make the setup again;
   - `admin: the role check passed`: accepted with the admin role. A new
     admin leaf must give this line.

   Only then import.
5. Destroy the old leaves' keys and the old intermediates' keys. A new
   intermediate needs a new key: one made from an old key matches the
   revoked hash.

A signer that has not moved yet still accepts the old certificates,
until it moves or stops. If an old key may have been copied, revoke it
on those signers now with an open update (last paragraph of this
section).

Use a new root, not only new intermediates, when the root's key or an
admin CA's key may have been exposed, and when no complete record says
which certificates the old root has signed. A setup names 1 to 4 roots, and a
client holds one certificate, so a new root needs a plan for the switch:
either every signer of the cluster moves in one window, or the new
setups name both roots and a later setup drops the old one.

A signer that stays on its setup (an in-place image upgrade with a locked
update) keeps its config log and its revoked hashes. There, revoke and
renew with an open update at any time (`signer-protocol/docs/protocol.md`,
"Client roles").

## Downtime per signer

An estimate: the stop and start time of the platform (minutes) plus the
restart floor. The floor epoch is the clock epoch at start plus
`max_sign_epochs_ahead_of_clock` plus 1, so 3 epochs when it is 2. A
restarted runner refuses votes with a target up to the floor epoch or a
source below it, so its first vote also waits until the chain justifies
the floor epoch. On a chain with 12 s slots and 32 slots per epoch that is
about 20 to 25 minutes, and longer while the chain does not justify. On
Azure and GCP the runner logs `restart from the mark log` once, with
`clock_epoch` and `floor_epoch`, and `runner started` shows
`floor_margin`. A log that still holds a source gate logs `source gate
dropped` at a start where its source has reached the gate's floor. An AWS
enclave outside debug mode has no console, so there count it from the
start time.

A single-node signer (1 of 1) has no other signer to cover this time:
it misses its duties for the whole downtime of every restart, upgrades
included.

## Order

### 1. Build, push and publish the measurements

Build the images from a tagged commit and publish their measurements:
PCR0 to PCR2 (AWS), the CCE policy hash (Azure), the image digest (GCP).
A second build from the same commit must give the same values. Each
platform README says how: AWS
["PCRs of the image"](../platform-aws/deploy/README.md#pcrs-of-the-image),
Azure ["Steps"](../platform-azure/deploy/README.md#steps)
(`build-image.sh`, then `deploy.sh policy N`), GCP
["The image digest"](../platform-gcp/deploy/README.md#the-image-digest).

On Azure and GCP set a new `IMAGE_TAG` before `build-image.sh`, then run
`deploy.sh image-push` with it, so the running image keeps its tag in the
registry. On AWS the EIF goes to the parent instead (see "AWS").

Image variants. A release has the default images and, built only on
request (`DVT=1 release/release-build.sh`), the dvt images, whose names
and measurement files carry `-dvt` (`build_variant dvt` in the
fingerprints). Each variant runs its own signing modes only. A dvt image
runs only a setup with `signing_mode = dv_share` and refuses a threshold
or single setup at start ("this image is a DVT build and runs only
dv_share setups"); a default image runs threshold and single setups and
refuses dv_share. List the measurements of the variant the setup needs in
`allowed_image_measurements`: a dvt measurement in a threshold or single
setup leaves that signer with an image that does not start. HEALTH's
`variant` shows which one runs.

### 2. Upgrade the client tools first

Check the merged pull requests since your current build for wire or
attestation changes. When there is one, rebuild `signer-admin`, the
gateway and any monitoring built on `attestation-verify/runnerclient`
from the new commit before you switch a runner. Example: the TLS chain mark grew from 4 to 36
bytes (#135). Clients built before it refuse a new runner ("chain mark
that does not read as 4 bytes"); clients built after it read both.

### 3. Locked update that lists both images

Without it the new image keeps its shares sealed: the runner checks its
own image against `allowed_image_measurements` in force before it unseals
anything ([signer-protocol/docs/protocol.md](../signer-protocol/docs/protocol.md#image-check),
"Image check").

You need:

- `approvals_needed` approver keys, as key files or `openpgp:KEYGRIP`.
- `cluster.json` with every signer. Each signer's `cloud.json` names an
  admin client certificate: `signer-admin probe -cluster cluster.json`
  passes for each.
- The `updates` folder of `cluster.json` with the signed file of the
  locked update in force, when its version is above 0. `push` keeps a
  copy there.

Then:

1. Write FILE: every key of the locked group as the setup file has it,
   with the changes of later locked updates, not only the image lines.
   List two `allowed_image_measurements` lines per kind, old and new:
   `allowed_image_measurements = gcp 0x...` and so on.
2. `signer-admin draft -cluster cluster.json -group locked -out update.bin FILE`
   reads the active values from every member, prints the diff and
   `activate_at`. Pick a `-margin` that covers the time to sign and push
   (steps 3 to 6): `push` refuses an update whose `activate_at` is more
   than 5 minutes earlier than now plus the wait.
3. `signer-admin show update.bin`: each approver checks the values and
   notes the sha256 on the `signing message, direct form:` line, not
   `body_sha256`.
4. Each approver: `signer-admin sign -key KEY -expect-sha256 HEX update.bin`.
5. `signer-admin assemble -out update.signed update.bin SIG...`
6. `signer-admin push -cluster cluster.json update.signed`
7. Wait for `activate_at`. `signer-admin status -cluster cluster.json`
   shows it as `pending=locked:vN/...@TIME`. It is now plus the wait plus
   the `draft -margin` (default 10 minutes). For a new image the wait is
   at least the images minimum (7 days in the mainnet build, 7 minutes
   in a non-prod build). Every approver can sign a new image in with no
   wait (break-glass), but only once the approver set has been in force
   for that long: after a rotation or a removal such an update waits as
   any other. On a prod chain the change delay never drops below the build's
   default time lock.
8. `signer-admin status -cluster cluster.json` shows `locked=vN/...` with
   the new version and no `pending=` on every signer.

`draft` refuses a locked update that lists no image of a signer's
platform (#132). It does not check the image a signer runs now, so keep
the old measurements listed until every signer has switched.

### 4. Each signer, one at a time

1. Key rule switch: let the old and the new image get the key. Without
   it the new image gets no sealing key.
2. List pins: a signing client that takes a list of measurements gets
   old and new now.
3. Check that the other signers are up and signing (step 8 says what to
   look for).
4. Stop the old runner. Downtime starts.
5. Start the new image on the same setup and store.
6. Check the start (see the platform section).
7. One-value pins: `runnerclient` (`signer-admin`, the gateway, other
   tools on it) pins one value per signer: `nitro_pcrs`,
   `cce_policy_sha256` or `gcp_image_digest`. Set the new value now, in
   every place that holds it, on every machine:
   - `signer-admin` and the tools that read its connection files: every
     copy of that signer's `cloud.json`. The tools check the pin: the
     new image must be on the approved list, so the signed file of the
     step 3 update must be in the `updates` folder, and 5 minutes must
     have passed since its `activate_at` (`push` makes the update come
     into force by then). They refuse a pin that no list names, and an
     image that a later update dropped once that update's `activate_at`
     has passed
     ([signer-admin/README.md](../signer-admin/README.md#image-pin),
     "Image pin").
   - The gateway: `signers.nodes[].attestation` of that signer in
     `gateway.yml`. The gateway does not read `cloud.json`, and reads
     `gateway.yml` at its start only, so start it again
     ([gateway/README.md](../gateway/README.md#configuration),
     "Configuration").

   Until you do, that client refuses the signer with
   `measurement mismatch`.
8. Check the signer:
   - `signer-admin status -cluster cluster.json -signers NAME` prints
     `NAME setup=... locked=vN/...`: the signer's setup hash (first 8
     hex digits), the locked version of step 3, no `pending=`.
   - `signer-admin probe -cluster cluster.json -signers NAME` prints
     `admin: the role check passed (BAD_REQUEST)`. BAD_REQUEST is the
     expected answer to the empty probe.
   - After the restart floor it signs: HEALTH `ready` is true,
     `validators` equals the number of keys, and `stats.signatures` and
     the mark log's `record` rise.
     `signer-admin/cmd/proof-check -once` writes these to its `-out` file.
9. Key rule final: the new image only. This closes the way back to the
   old image.
10. List pins: the new value only.

Then the next signer.

### 5. Later: drop the old images

Optional, after every key rule is final: a second locked update without
the old images, signed and pushed as in step 3.

## Platforms

### AWS

[platform-aws/deploy/README.md](../platform-aws/deploy/README.md)

- Key rule switch: in Terraform set `pcr0..pcr2` to the new image and
  `prev_pcrs` to the old one. The plan must change the key policy only.
  Final: `prev_pcrs = null`.
- Before the stop, put the new EIF, `hostagent`, `forwarder`, `udprelay`
  and the files of `platform-aws/deploy/` in a new folder on the parent.
  `nitro-cli describe-eif` on that EIF must print the published PCR0 to
  PCR2. Do not copy them to `/opt/signer-runner` while the service runs:
  the service restarts on any failure and would start the new EIF before
  step 4.4, and a running program cannot be overwritten.
- Before the stop, on a parent whose `/opt/signer-runner` still belongs
  to `ec2-user`: give the folder and its files to root with the in-place
  steps of the README
  (["Restarts"](../platform-aws/deploy/README.md#restarts)), and get a
  clean `check` there. They need no restart.
- Stop (4.4): `sudo systemctl stop signer-runner`. Then install the new
  files into `/opt/signer-runner` as root (`sudo install -o root -g root`,
  mode 755 for the programs and scripts, 644 for the EIF and the setup).
  `sudo -u ec2-user /opt/signer-runner/parent-service.sh check` must end
  with `the service user can read and run them` before the start.
- Start (4.5): `sudo systemctl start signer-runner`, with the same `SETUP`
  and `STATE_DIR` in `/etc/signer-runner/parent.env`. A parent that still
  runs `parent-run.sh` by hand moves to the service in the same downtime
  (README, ["Restarts"](../platform-aws/deploy/README.md#restarts)).
- Check the start: the enclave sends no log lines to the parent, so look
  for `parent-service: running` in `journalctl -u signer-runner`, the new
  PCRs in `nitro-cli describe-enclaves`, and no new line in
  `$STATE_DIR/last-exit.txt` (`STATE_DIR` from `parent.env`). Then the
  checks of step 4.8.

### Azure

[platform-azure/deploy/README.md](../platform-azure/deploy/README.md)

The signer's build folder is `$OUT/<group name>` (`deploy.sh plan` prints
`$OUT`). `key-create` left `key.policy.sha256` and `skr-policy.json`
there with the hash of the image it was run for. No later step updates
them, so build each key rule from the live release policy.

- Key rule switch: read the live policy, check that it names the running
  hash alone, add a second `anyOf` entry with the new hash and set it on
  the key:

  ```sh
  key=<key name>
  hosts='[.anyOf[].allOf[] | select(.claim == "x-ms-sevsnpvm-hostdata") | .equals] | join(" ")'
  az keyvault key show --vault-name "$VAULT" -n "$key" -o json | jq -r .releasePolicy.encodedPolicy >live.json
  jq -r "$hosts" live.json   # the running hash alone
  jq --arg h <new hash> '.anyOf += [.anyOf[0]
    | .allOf |= map(if .claim == "x-ms-sevsnpvm-hostdata" then .equals = $h else . end)]' \
    live.json >switch.json
  az keyvault key set-attributes --vault-name "$VAULT" -n "$key" --policy @switch.json
  ```

  Then `az keyvault key show` must give both hashes.
- Key rule final (4.9): read the live policy again and keep the new hash
  alone, in its own file:

  ```sh
  az keyvault key show --vault-name "$VAULT" -n "$key" -o json | jq -r .releasePolicy.encodedPolicy >live.json
  jq --arg h <new hash> '.anyOf |= map(select(any(.allOf[];
    .claim == "x-ms-sevsnpvm-hostdata" and .equals == $h)))' live.json >final.json
  jq -r "$hosts" final.json   # the new hash alone
  az keyvault key set-attributes --vault-name "$VAULT" -n "$key" --policy @final.json
  ```

- Stop and start: `group-deploy` reads `key.policy.sha256` first and
  ignores `EXPECT_POLICY_SHA256` while that file exists, so move it aside.
  Then run `EXPECT_POLICY_SHA256=<new hash> deploy.sh group-deploy N` with
  the new `runner.digest` from step 1 and the same settings as the running
  group's deploy: `CHAIN`, `RG`, `VAULT`, `ACR_NAME`, `SETUP_FILE_N`,
  `GROUP_NAME_N`, `KEY_NAME_N` or `KEY_NAME_PREFIX`, `IDENTITY_NAME_N`,
  `LOCATION_N`, `MAA_ENDPOINT_N`, `SUBNET_ID_N`, `LOG_WORKSPACE_ID` and
  `LOG_WORKSPACE_KEY_FILE`, `NETWORK`, `STDIO` and `SUBSCRIPTION_ID`, each
  where the first deploy set it. `group-deploy` rebuilds the whole group
  from these: a missing `SUBNET_ID_N` or `LOG_WORKSPACE_ID` drops the
  private IP or the log workspace, and another identity gets no key. ACI
  restarts the group in place; the private IP may stay the same, but
  check it and update any record that points to it.
- Check the start: `az container logs -g "$RG" -n <group> --container-name runner`
  shows `image check: this image is on allowed_image_measurements in force`,
  `runner started` with the expected `config_sha256` (the setup hash), and
  `mark log ready` with `shares_stored` equal to the number of keys.
- Never deploy a second group with the same setup while the first runs.

### GCP

[platform-gcp/deploy/README.md](../platform-gcp/deploy/README.md)

- Key rule switch: `PREV_IMAGE_DIGEST=<running digest> deploy.sh provider-update`
  with the new image. Final: `deploy.sh provider-update` without
  `PREV_IMAGE_DIGEST`.
- Stop and start on the same VM, which keeps its disk and internal IP.
  On its `Image` line `deploy.sh plan` prints the new reference, REPO@DIGEST:

  ```sh
  gcloud compute instances stop "$VM" --zone="$ZONE" --project="$PROJECT_ID"
  gcloud compute instances add-metadata "$VM" --zone="$ZONE" --project="$PROJECT_ID" \
    --metadata='^~^tee-image-reference=<REPO@DIGEST>~tee-restart-policy=OnFailure'
  gcloud compute instances start "$VM" --zone="$ZONE" --project="$PROJECT_ID"
  ```

  A VM made by an older script may have another `tee-restart-policy`; this
  sets it to `OnFailure` too. The README's route after a rebuild
  (`vm-delete`, `vm-create`) makes a new VM. It keeps the shares only
  when the setup has a state copy; without one they need a new import.
- Check the start: `deploy.sh logs` shows the same lines as on Azure.
