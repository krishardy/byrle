#!/usr/bin/env bash
# Build the GuardDog detector service's image from container/Containerfile.guarddog, which
# `make start-guarddog` runs.
#
# Usage: guarddog-image.sh [IMAGE]   (default localhost/byrle-guarddog:3.2.0)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-localhost/byrle-guarddog:3.2.0}"

podman build --tag "$image" --file "$repo_root/container/Containerfile.guarddog" \
    "$repo_root/container"
podman run --rm --pull=never --entrypoint guarddog "$image" --version
