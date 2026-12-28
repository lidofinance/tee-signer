#!/usr/bin/env bash
# platform-aws/deploy/main.tf under `terraform test` with a mock AWS
# provider, in the pinned Terraform image. No AWS account is used.
#
#   defaults   the names of one node per account (role signer-parent, group
#              and instance signer-node), the key's description, no key
#              tags, four egress rules, no key pair, no termination or stop
#              protection (the key is not locked), an OS shutdown stops
#              the instance, no force_destroy
#   protection disable_api_termination and disable_api_stop reach the
#              instance of a node whose key is not locked
#   protection_termination_only, protection_stop_only
#              each variable sets its own attribute and not the other
#   key_pair   ssh_public_key makes signer-node-operator-node-1, the
#              instance's key pair (a state of its own: a new instance)
#   key_pair_later
#              ssh_public_key on the running node of "defaults" makes the
#              key pair and leaves the instance's key_name (no replacement)
#   names      parent_role_name, security_group_name and _description,
#              instance_name, key_description and key_tags reach their
#              resources; node_key names the record writer and the key
#              pair; extra_egress adds its rule after the four
#   prev_pcrs  the key policy takes both images' PCR0 and PCR2 as lists and
#              one PCR1 as a string when the two are equal
#   locked     key_policy_locked = true makes the key at enclave_locked with
#              the lockout check bypassed and none at enclave; the key's
#              creation date reaches the kms_key_creation_date output;
#              the instance has termination and stop protection
#   locked_unprotected_*
#              with key_policy_locked, disable_api_termination = false and
#              disable_api_stop = false are refused
#   locked_pcr_change
#              a new pcr0 leaves the locked key's policy as it was
#   imds       the parent is made with IMDSv2 required and a PUT response hop
#              limit of 1
#   lock_floor with key_policy_locked, mark_min_lock_days under 7 is refused
#              unless mark_short_lock_days accepts it; 7 passes, and so does
#              a lower value without key_policy_locked
#   mark_bucket the bucket policy refuses puts under fewer days of retention
#              than mark_min_lock_days + 1, or none, and writes under marks/
#              and config/ by anyone but the writer user, and lifecycle
#              rules on the bucket by anyone; the writer may read the rules
#   min_days_* mark_min_lock_days refuses 0 and a part day, and is
#              required with mark_bucket
#
# platform-aws/deploy/target/main.tf, in its own folder and state:
#
#   target_defaults
#              an unlocked target's parent has no termination or stop
#              protection, an OS shutdown stops it, no force_destroy
#   target_protection
#              both variables reach the target's parent
#   target_protection_termination_only, target_protection_stop_only
#              each variable sets its own attribute and not the other
#   target_locked
#              key_policy_locked = true makes the key at target_locked and
#              protects the parent from termination and stop
#   target_locked_unprotected_*
#              with key_policy_locked, false for either is refused
#
# Before the cases, both files must require hashicorp/aws 6.8.0 or later:
# an older provider turns termination protection off before it terminates.
#
# The provider comes from TF_PLUGIN_DIR (a folder with
# registry.terraform.io/hashicorp/aws/...), or terraform init downloads it
# into build/tf-test/.terraform (and build/tf-test-target/.terraform) once,
# as in tf-validate.sh.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
dir="$BUILD/tf-test"
tdir="$BUILD/tf-test-target"
mkdir -p "$dir/tests" "$tdir/tests"
# The mock tests do not read the provider constraint, so check it as text.
for f in platform-aws/deploy/main.tf platform-aws/deploy/target/main.tf; do
  floor=$(sed -n 's|.*source = "hashicorp/aws", version = ">= \([0-9][0-9.]*\)".*|\1|p' "$ROOT/$f")
  [ -n "$floor" ] || { echo "aws-tf-test: $f has no 'version = \">= X\"' for hashicorp/aws" >&2; exit 1; }
  [ "$(printf '%s\n' 6.8.0 "$floor" | sort -V | head -n1)" = 6.8.0 ] || { echo "aws-tf-test: $f allows hashicorp/aws $floor, below 6.8.0" >&2; exit 1; }
done
cp "$ROOT/platform-aws/deploy/main.tf" "$dir/main.tf"
cp "$ROOT/platform-aws/deploy/target/main.tf" "$tdir/main.tf"
plug=()
if [ -n "${TF_PLUGIN_DIR:-}" ]; then
  [ -d "$TF_PLUGIN_DIR/registry.terraform.io" ] || { echo "TF_PLUGIN_DIR=$TF_PLUGIN_DIR has no registry.terraform.io folder" >&2; exit 1; }
  plug=(-v "$TF_PLUGIN_DIR:/plugins:ro")
fi
# With a local provider nothing needs the network.
net=()
[ ${#plug[@]} -eq 0 ] || net=(--network none)
# tfin runs terraform in the folder it is given first.
tfin() {
  local d=$1
  shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e TF_IN_AUTOMATION=1 ${plug[@]+"${plug[@]}"} ${net[@]+"${net[@]}"} \
    -v "$d:/w" -w /w "$TERRAFORM_IMAGE" "$@"
}

h() { printf '%096d' "$1"; } # a 96-digit PCR value
cat >"$dir/tests/main.tftest.hcl" <<EOF
mock_provider "aws" {
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-00000000000000000" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/parent" }
  }
  mock_resource "aws_iam_user" {
    defaults = { arn = "arn:aws:iam::111122223333:user/writer" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-west-1:111122223333:key/00000000-0000-4000-8000-000000000000" }
  }
  mock_data "aws_kms_key" {
    defaults = { creation_date = "2026-11-05T16:14:45Z" }
  }
}

variables {
  ami_id            = "ami-00000000000000000"
  subnet_id         = "subnet-00000000000000000"
  pcr0              = "$(h 1)"
  pcr1              = "$(h 2)"
  pcr2              = "$(h 3)"
  pcr3              = "$(h 4)"
  admin_role_arn    = "arn:aws:iam::111122223333:role/admin"
  key_policy_locked = false
}

run "defaults" {
  command = apply
  assert {
    condition     = aws_iam_role.parent.name == "signer-parent" && aws_iam_instance_profile.parent.name == "signer-parent" && aws_iam_role.parent.description == null
    error_message = "parent role and profile are not signer-parent"
  }
  assert {
    condition     = aws_security_group.node.name == "signer-node" && aws_security_group.node.description == "Managed by Terraform" && aws_instance.node.tags["Name"] == "signer-node"
    error_message = "security group or instance name changed"
  }
  assert {
    condition     = aws_kms_key.enclave[0].description == "signer-runner sealing key, enclave-only" && length(coalesce(aws_kms_key.enclave[0].tags, {})) == 0
    error_message = "key description or tags changed"
  }
  assert {
    condition     = length(aws_security_group.node.egress) == 4 && length(aws_security_group.node.ingress) == 0
    error_message = "egress is not 443, 4460, 123 and 4123, or there is an ingress rule"
  }
  assert {
    condition     = jsondecode(aws_kms_key.enclave[0].policy).Statement[2].Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR0"] == "$(h 1)"
    error_message = "PCR0 is not the one value"
  }
  assert {
    condition     = length(aws_key_pair.operator) == 0 && output.key_pair_name == null
    error_message = "a key pair without ssh_public_key"
  }
  assert {
    condition     = !aws_instance.node.disable_api_termination && !aws_instance.node.disable_api_stop
    error_message = "a parent whose key is not locked is protected by default"
  }
  assert {
    condition     = aws_instance.node.instance_initiated_shutdown_behavior == "stop"
    error_message = "an OS shutdown on the parent is not set to stop the instance"
  }
  assert {
    condition     = aws_instance.node.force_destroy != true
    error_message = "force_destroy is set: a delete would turn both protections off"
  }
}

run "protection" {
  command = plan
  variables {
    disable_api_termination = true
    disable_api_stop        = true
  }
  assert {
    condition     = aws_instance.node.disable_api_termination && aws_instance.node.disable_api_stop
    error_message = "disable_api_termination or disable_api_stop does not reach the instance"
  }
}

run "protection_termination_only" {
  command = plan
  variables {
    disable_api_termination = true
    disable_api_stop        = false
  }
  assert {
    condition     = aws_instance.node.disable_api_termination && !aws_instance.node.disable_api_stop
    error_message = "disable_api_termination does not set its own attribute alone"
  }
}

run "protection_stop_only" {
  command = plan
  variables {
    disable_api_termination = false
    disable_api_stop        = true
  }
  assert {
    condition     = !aws_instance.node.disable_api_termination && aws_instance.node.disable_api_stop
    error_message = "disable_api_stop does not set its own attribute alone"
  }
}

run "key_pair" {
  command   = apply
  state_key = "key_pair"
  variables {
    ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0000000000000000000000000000000000000000000 op"
  }
  assert {
    condition     = aws_key_pair.operator[0].key_name == "signer-node-operator-node-1" && aws_instance.node.key_name == "signer-node-operator-node-1" && output.key_pair_name == "signer-node-operator-node-1"
    error_message = "the key pair is not signer-node-operator-node-1, or not the instance's"
  }
}

run "key_pair_later" {
  command = plan
  variables {
    ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0000000000000000000000000000000000000000000 op"
  }
  assert {
    condition     = aws_key_pair.operator[0].key_name == "signer-node-operator-node-1" && aws_instance.node.key_name != "signer-node-operator-node-1"
    error_message = "a key pair set on a running node changes the instance's key_name (which replaces it)"
  }
}

run "names" {
  command = apply
  variables {
    parent_role_name           = "node-a-parent"
    parent_role_description    = "parent of node a"
    security_group_name        = "node-a"
    security_group_description = "node a parent"
    instance_name              = "node-a"
    key_description            = "node a sealing key"
    key_tags                   = { node = "a" }
    node_key                   = "node-a"
    ssh_public_key             = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0000000000000000000000000000000000000000000 op"
    extra_egress = [{
      description = "entry"
      protocol    = "udp"
      from_port   = 0
      to_port     = 65535
      cidr_blocks = ["0.0.0.0/0"]
    }]
  }
  assert {
    condition     = aws_iam_role.parent.name == "node-a-parent" && aws_iam_instance_profile.parent.name == "node-a-parent" && aws_iam_role.parent.description == "parent of node a"
    error_message = "parent_role_name or its description not used"
  }
  assert {
    condition     = aws_security_group.node.name == "node-a" && aws_security_group.node.description == "node a parent" && aws_instance.node.tags["Name"] == "node-a"
    error_message = "security group or instance names not used"
  }
  assert {
    condition     = aws_kms_key.enclave[0].description == "node a sealing key" && aws_kms_key.enclave[0].tags["node"] == "a"
    error_message = "key_description or key_tags not used"
  }
  assert {
    condition     = aws_key_pair.operator[0].key_name == "signer-node-operator-node-a" && aws_iam_user.record_writer.name == "signer-record-writer-node-a"
    error_message = "node_key does not name the key pair and the record writer"
  }
  assert {
    condition     = length(aws_security_group.node.egress) == 5 && anytrue([for r in aws_security_group.node.egress : r.description == "entry" && r.protocol == "udp" && r.to_port == 65535])
    error_message = "extra_egress rule missing"
  }
}

run "prev_pcrs" {
  command = apply
  variables {
    prev_pcrs = { pcr0 = "$(h 5)", pcr1 = "$(h 2)", pcr2 = "$(h 6)" }
  }
  assert {
    condition = (jsondecode(aws_kms_key.enclave[0].policy).Statement[2].Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR0"] == ["$(h 1)", "$(h 5)"]
      && jsondecode(aws_kms_key.enclave[0].policy).Statement[2].Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR1"] == "$(h 2)"
    && jsondecode(aws_kms_key.enclave[0].policy).Statement[2].Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR2"] == ["$(h 3)", "$(h 6)"])
    error_message = "prev_pcrs not in the key policy as lists"
  }
}

run "locked" {
  command = apply
  variables {
    key_policy_locked = true
  }
  assert {
    condition     = length(aws_kms_key.enclave) == 0 && length(aws_kms_key.enclave_locked) == 1 && aws_kms_key.enclave_locked[0].bypass_policy_lockout_safety_check
    error_message = "a locked key is not at enclave_locked with the lockout check bypassed"
  }
  assert {
    condition     = jsondecode(aws_kms_key.enclave_locked[0].policy).Statement[2].Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR0"] == "$(h 1)"
    error_message = "PCR0 is not in the locked key's policy"
  }
  assert {
    condition     = output.kms_key_creation_date == "2026-11-05T16:14:45Z"
    error_message = "kms_key_creation_date is not the key's creation date"
  }
  assert {
    condition     = aws_instance.node.disable_api_termination && aws_instance.node.disable_api_stop
    error_message = "the parent of a locked key is not protected from termination and stop"
  }
}

run "locked_unprotected_termination" {
  command = plan
  variables {
    key_policy_locked       = true
    disable_api_termination = false
  }
  expect_failures = [var.disable_api_termination]
}

run "locked_unprotected_stop" {
  command = plan
  variables {
    key_policy_locked = true
    disable_api_stop  = false
  }
  expect_failures = [var.disable_api_stop]
}

run "locked_pcr_change" {
  command = plan
  variables {
    key_policy_locked = true
    pcr0              = "$(h 7)"
  }
  assert {
    condition     = jsondecode(aws_kms_key.enclave_locked[0].policy).Statement[2].Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR0"] == "$(h 1)"
    error_message = "a plan writes the policy of the locked key"
  }
}

run "mark_bucket" {
  command = apply
  variables {
    mark_bucket        = "signer-marks"
    mark_min_lock_days = 30
  }
  assert {
    condition = (one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st.Condition.NumericLessThan["s3:object-lock-remaining-retention-days"] if st.Sid == "ShortRetention"]) == 31
    && one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st.Condition.Null["s3:object-lock-remaining-retention-days"] if st.Sid == "NoRetention"]) == "true")
    error_message = "the bucket policy does not refuse puts with short or no retention"
  }
  assert {
    condition = (one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st if st.Sid == "OnlyWriterWrites"]) == {
      Sid       = "OnlyWriterWrites"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention", "s3:ReplicateObject", "s3:ReplicateDelete"]
      Resource  = ["arn:aws:s3:::signer-marks/marks/*", "arn:aws:s3:::signer-marks/config/*"]
      Condition = { StringNotEquals = { "aws:PrincipalArn" = "arn:aws:iam::111122223333:user/writer" } }
    })
    error_message = "the bucket policy does not deny writes under marks/ and config/ to every principal but the writer"
  }
  assert {
    condition = (one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st if st.Sid == "NoLifecycleRules"]) == {
      Sid       = "NoLifecycleRules"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutLifecycleConfiguration"
      Resource  = "arn:aws:s3:::signer-marks"
    })
    error_message = "the bucket policy does not deny lifecycle rules to every principal"
  }
  assert {
    condition     = contains(one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st.Action if st.Sid == "EnclaveWriterListsAndChecksTheLock"]), "s3:GetLifecycleConfiguration")
    error_message = "the writer cannot read the lifecycle rules for the lock check"
  }
}

run "min_days_zero" {
  command = plan
  variables {
    mark_bucket        = "signer-marks"
    mark_min_lock_days = 0
  }
  expect_failures = [var.mark_min_lock_days]
}

run "imds" {
  command = plan
  assert {
    condition     = aws_instance.node.metadata_options[0].http_tokens == "required" && aws_instance.node.metadata_options[0].http_put_response_hop_limit == 1
    error_message = "the parent is not made with IMDSv2 required and a hop limit of 1"
  }
}

run "lock_floor_locked" {
  command = plan
  variables {
    key_policy_locked  = true
    mark_bucket        = "signer-marks"
    mark_min_lock_days = 6
  }
  expect_failures = [var.mark_min_lock_days]
}

run "lock_floor_locked_7" {
  command = plan
  variables {
    key_policy_locked  = true
    mark_bucket        = "signer-marks"
    mark_min_lock_days = 7
  }
  assert {
    condition     = one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st.Condition.NumericLessThan["s3:object-lock-remaining-retention-days"] if st.Sid == "ShortRetention"]) == 8
    error_message = "7 lock days with a locked key do not reach the bucket policy"
  }
}

run "lock_floor_accepted" {
  command = plan
  variables {
    key_policy_locked    = true
    mark_bucket          = "signer-marks"
    mark_min_lock_days   = 3
    mark_short_lock_days = true
  }
  assert {
    condition     = one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st.Condition.NumericLessThan["s3:object-lock-remaining-retention-days"] if st.Sid == "ShortRetention"]) == 4
    error_message = "mark_short_lock_days does not keep 3 lock days with a locked key"
  }
}

run "lock_floor_unlocked" {
  command = plan
  variables {
    mark_bucket        = "signer-marks"
    mark_min_lock_days = 1
  }
  assert {
    condition     = one([for st in jsondecode(aws_s3_bucket_policy.marks[0].policy).Statement : st.Condition.NumericLessThan["s3:object-lock-remaining-retention-days"] if st.Sid == "ShortRetention"]) == 2
    error_message = "1 lock day without key_policy_locked is not taken"
  }
}

run "min_days_missing" {
  command = plan
  variables {
    mark_bucket = "signer-marks"
  }
  expect_failures = [var.mark_min_lock_days]
}

run "min_days_frac" {
  command = plan
  variables {
    mark_bucket        = "signer-marks"
    mark_min_lock_days = 1.5
  }
  expect_failures = [var.mark_min_lock_days]
}
EOF

cat >"$tdir/tests/main.tftest.hcl" <<EOF
mock_provider "aws" {
  mock_data "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/signer-parent" }
  }
  mock_data "aws_iam_instance_profile" {
    defaults = { name = "signer-parent" }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-00000000000000000" }
  }
  mock_data "aws_security_group" {
    defaults = { id = "sg-00000000000000000" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-west-1:111122223333:key/00000000-0000-4000-8000-000000000001" }
  }
  mock_data "aws_kms_key" {
    defaults = { creation_date = "2026-11-05T16:14:45Z" }
  }
}

variables {
  instance          = true
  ami_id            = "ami-00000000000000000"
  subnet_id         = "subnet-00000000000000000"
  pcr0              = "$(h 1)"
  pcr1              = "$(h 2)"
  pcr2              = "$(h 3)"
  pcr3              = "$(h 4)"
  admin_role_arn    = "arn:aws:iam::111122223333:role/admin"
  key_pair_name     = ""
  key_policy_locked = false
}

run "target_defaults" {
  command = plan
  assert {
    condition     = !aws_instance.target[0].disable_api_termination && !aws_instance.target[0].disable_api_stop
    error_message = "a target parent whose key is not locked is protected by default"
  }
  assert {
    condition     = aws_instance.target[0].instance_initiated_shutdown_behavior == "stop"
    error_message = "an OS shutdown on the target parent is not set to stop the instance"
  }
  assert {
    condition     = aws_instance.target[0].force_destroy != true
    error_message = "force_destroy is set: a delete would turn both protections off"
  }
}

run "target_protection" {
  command = plan
  variables {
    disable_api_termination = true
    disable_api_stop        = true
  }
  assert {
    condition     = aws_instance.target[0].disable_api_termination && aws_instance.target[0].disable_api_stop
    error_message = "disable_api_termination or disable_api_stop does not reach the target parent"
  }
}

run "target_protection_termination_only" {
  command = plan
  variables {
    disable_api_termination = true
    disable_api_stop        = false
  }
  assert {
    condition     = aws_instance.target[0].disable_api_termination && !aws_instance.target[0].disable_api_stop
    error_message = "disable_api_termination does not set its own attribute alone"
  }
}

run "target_protection_stop_only" {
  command = plan
  variables {
    disable_api_termination = false
    disable_api_stop        = true
  }
  assert {
    condition     = !aws_instance.target[0].disable_api_termination && aws_instance.target[0].disable_api_stop
    error_message = "disable_api_stop does not set its own attribute alone"
  }
}

run "target_locked" {
  command = plan
  variables {
    key_policy_locked = true
  }
  assert {
    condition     = length(aws_kms_key.target) == 0 && length(aws_kms_key.target_locked) == 1
    error_message = "a locked target key is not at target_locked"
  }
  assert {
    condition     = aws_instance.target[0].disable_api_termination && aws_instance.target[0].disable_api_stop
    error_message = "the target parent of a locked key is not protected from termination and stop"
  }
}

run "target_locked_unprotected_termination" {
  command = plan
  variables {
    key_policy_locked       = true
    disable_api_termination = false
  }
  expect_failures = [var.disable_api_termination]
}

run "target_locked_unprotected_stop" {
  command = plan
  variables {
    key_policy_locked = true
    disable_api_stop  = false
  }
  expect_failures = [var.disable_api_stop]
}
EOF

for d in "$dir" "$tdir"; do
  if [ ! -d "$d/.terraform/providers" ]; then
    if [ ${#plug[@]} -gt 0 ]; then
      tfin "$d" init -backend=false -input=false -no-color -plugin-dir=/plugins >/dev/null
    else
      tfin "$d" init -backend=false -input=false -no-color >/dev/null
    fi
  fi
  tfin "$d" test -no-color
done
echo "aws-tf-test: all cases as expected"
