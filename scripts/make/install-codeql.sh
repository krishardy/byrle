#!/usr/bin/env bash
# Install the pinned CodeQL bundle for Linux x86_64 into $CODEQL_DEST (default
# ~/.local/share/codeql), linked as codeql in $CODEQL_BIN (default ~/.local/bin), for
# `make codeql`. The archive is
# checked against its sha256 first. `make check-deps` reports a newer bundle than the pin.
#
#   make install-codeql
set -euo pipefail

# shellcheck source=scripts/make/lib/codeql.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/codeql.sh"

dest="${CODEQL_DEST:-$HOME/.local/share/codeql}"
bin="${CODEQL_BIN:-$HOME/.local/bin}"
if [[ "$(uname -s)-$(uname -m)" != Linux-x86_64 ]]; then
    echo "no pinned CodeQL bundle for $(uname -s) $(uname -m)"
    exit 1
fi
for tool in curl tar; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "$tool is not installed."
        exit 1
    fi
done

if [[ -f "$dest/$codeql_version" && -x "$dest/codeql/codeql" ]]; then
    echo "CodeQL $codeql_version is in $dest"
    exit 0
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -sSfL -o "$work/$codeql_asset" \
    "https://github.com/github/codeql-action/releases/download/$codeql_version/$codeql_asset"
echo "$codeql_sha256  $work/$codeql_asset" | sha256sum -c --quiet
mkdir -p "$work/unpacked"
tar -xzf "$work/$codeql_asset" -C "$work/unpacked"
rm -rf "$dest"
mkdir -p "$dest" "$bin"
mv "$work/unpacked/codeql" "$dest/codeql"
touch "$dest/$codeql_version"
ln -sf "$dest/codeql/codeql" "$bin/codeql"
echo "CodeQL $codeql_version installed in $dest, linked as $bin/codeql"
