#!/usr/bin/env bash
# The CodeQL bundle `make install-codeql` installs: the CLI and the standard query packs
# for every language, the same bundle GitHub's code scanning runs. The sha256 is the
# release asset's digest. Sourced, not executed.
# shellcheck disable=SC2034  # read by the scripts that source this

codeql_version="codeql-bundle-v2.27.7"
codeql_asset="codeql-bundle-linux64.tar.gz"
codeql_sha256="3305b7323394d5a0e31b1804bdb6869ecb79417d14b8a7d1ae66e5fdc347ff60"
