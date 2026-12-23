#!/usr/bin/env bash
# Start the GuardDog detector service that `make guarddog-image` builds, detached, as the
# container byrle-guarddog, published on 127.0.0.1:GUARDDOG_PORT (default 8090), for byrle
# on the host. It replaces a container of that name.
#
# The shared key is kept in $XDG_STATE_HOME/byrle/detector-key, mode 0600, and made there the
# first time. The container is given it and the forward proxies, and no other variable of
# the host's. It mounts nothing of the host's but the named volume byrle-guarddog-cache,
# which holds GuardDog's lists of popular packages, and has no capabilities.
# See docs/engineering_decisions/0150-detector-services.md.
set -euo pipefail

image="${BYRLE_GUARDDOG_IMAGE:-localhost/byrle-guarddog:3.2.0}"
port="${GUARDDOG_PORT:-8090}"
state="${XDG_STATE_HOME:-$HOME/.local/state}/byrle"
key_file="$state/detector-key"

if [[ ! -s "$key_file" ]]; then
    mkdir -p "$state"
    chmod 700 "$state"
    (umask 077 && od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$key_file")
fi
BYRLE_DETECTOR_KEY="$(cat "$key_file")"
export BYRLE_DETECTOR_KEY

forwarded=(--env BYRLE_DETECTOR_KEY)
for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy; do
    if [[ -n "${!name:-}" ]]; then
        forwarded+=(--env "$name")
    fi
done

podman run --detach --replace --name byrle-guarddog --pull=never --quiet \
    --publish "127.0.0.1:$port:8000" \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,size=1g \
    --volume byrle-guarddog-cache:/var/cache/guarddog \
    --cap-drop=all --security-opt=no-new-privileges \
    --pids-limit=256 --memory=2g \
    "${forwarded[@]}" \
    "$image" >/dev/null

for _ in $(seq 60); do
    if curl --silent --fail --max-time 2 "http://127.0.0.1:$port/health" >/dev/null; then
        cat <<MSG
GuardDog answers on http://127.0.0.1:$port. For byrle:

  export BYRLE_DETECTORS='guarddog=http://127.0.0.1:$port'
  export BYRLE_DETECTOR_KEY="\$(cat $key_file)"

  logs:  podman logs -f byrle-guarddog
  stop:  podman stop byrle-guarddog
MSG
        exit 0
    fi
    sleep 1
done
echo "byrle-guarddog did not answer /health within 60 seconds:" >&2
podman logs --tail 20 byrle-guarddog >&2
exit 1
