#!/usr/bin/env bash
# terraform validate on platform-aws/deploy/main.tf and platform-aws/deploy/target/main.tf (the
# second parent and key of a second signer), in the pinned Terraform
# image. No AWS account is used and nothing is planned or applied. The
# provider is downloaded once into build/tf*/.terraform (terraform init) and
# reused. TF_PLUGIN_DIR (a folder with registry.terraform.io/hashicorp/aws/...,
# for example another checkout's build/tf/.terraform/providers) installs it
# from there instead, with no download.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

validate() { # validate SRC DIR
  local src="$1" dir="$2" plug=()
  mkdir -p "$dir"
  cp "$src" "$dir/main.tf"
  if [ -n "${TF_PLUGIN_DIR:-}" ]; then
    [ -d "$TF_PLUGIN_DIR/registry.terraform.io" ] || { echo "TF_PLUGIN_DIR=$TF_PLUGIN_DIR has no registry.terraform.io folder" >&2; exit 1; }
    plug=(-v "$TF_PLUGIN_DIR:/plugins:ro")
  fi
  tf() {
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e TF_IN_AUTOMATION=1 ${plug[@]+"${plug[@]}"} \
      -v "$dir:/w" -w /w "$TERRAFORM_IMAGE" "$@"
  }
  if [ ! -d "$dir/.terraform/providers" ]; then
    if [ -n "${TF_PLUGIN_DIR:-}" ]; then
      tf init -backend=false -input=false -no-color -plugin-dir=/plugins >/dev/null
    else
      tf init -backend=false -input=false -no-color
    fi
  fi
  echo "${src#"$ROOT"/}:"
  tf validate -no-color
  tf version -json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print("terraform", d["terraform_version"], d.get("provider_selections"))'
}

# launch_only FILE: the parent's instance has IMDSv2 required and a PUT
# response hop limit of 1, and its lifecycle ignores a later change of the
# key pair and of the hop limit only. Ignoring the whole metadata_options
# block would hide a change of http_tokens from the plan.
launch_only() {
  local f="$1" line
  for line in '    http_tokens = "required" # IMDSv2, used by the host agent' \
    '    http_put_response_hop_limit = 1' \
    '    ignore_changes = [key_name, metadata_options[0].http_put_response_hop_limit]'; do
    [ "$(grep -c -x -F -- "$line" "$f")" = 1 ] || { echo "${f#"$ROOT"/}: not exactly one line '$line'" >&2; return 1; }
  done
  [ "$(grep -c 'ignore_changes *=.*metadata_options' "$f")" = 1 ] || { echo "${f#"$ROOT"/}: another ignore_changes names metadata_options" >&2; return 1; }
}
# TF_LAUNCH_ONLY_FILE: check that one file and stop (the self-test of the
# check, without Terraform).
if [ -n "${TF_LAUNCH_ONLY_FILE:-}" ]; then launch_only "$TF_LAUNCH_ONLY_FILE"; exit; fi
launch_only "$ROOT/platform-aws/deploy/main.tf"
launch_only "$ROOT/platform-aws/deploy/target/main.tf"

validate "$ROOT/platform-aws/deploy/main.tf" "$BUILD/tf"
validate "$ROOT/platform-aws/deploy/target/main.tf" "$BUILD/tf-target"
