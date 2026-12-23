#!/usr/bin/env bash
# The files that pin images by digest, which `make check-deps` checks and `make update-deps`
# moves to each tag's digest now. Sourced, not executed. The caller sets `repo_root`.
# shellcheck disable=SC2034  # read by the scripts that source this

: "${repo_root:?}"
image_pin_files=(
    "$repo_root/deployment/compose/compose.yaml"
    "$repo_root/deployment/compose/env.example"
    "$repo_root/deployment/opentofu-aws/ecs.tf"
    "$repo_root/scripts/make/release-image.sh"
)
