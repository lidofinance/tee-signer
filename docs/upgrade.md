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
