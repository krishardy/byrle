#!/usr/bin/env bash
# CodeQL, run locally with the query suites GitHub's code scanning runs on this repository,
# for `make sast`. A result .codeql-allow does not list fails the run, and each is printed
# as file:line, rule, message.
#
# CODEQL_LANGUAGES, default rust,python,actions, is the languages scanned. Each is
# extracted without a build (`--build-mode=none`), as GitHub's default setup does for them.
# The databases and one SARIF file per language are kept in target/codeql/, and the same
# files without the allowed results in target/codeql/upload/, which
# .github/workflows/codeql.yml uploads. Each has the category GitHub's default setup gives
# its language, `/language:<language>`.
#
# CODEQL_RAM, default 8192, is the megabytes the analysis may use. CodeQL's own choice on a
# 30 GB machine was a 1032 MB heap, and the Rust queries ran out of it.
#
# Code under `#[cfg(test)]` is not extracted (`cargo_cfg_overrides=-test`). Tests hold
# passwords, nonces and untrusted JSON on purpose, and 54 of 56 results were there.
#
# The scan reads a copy of the files git tracks or would add, in target/codeql/src. The
# Rust extractor does not read `paths-ignore`, and on the checkout itself it extracted
# .tmp/ and its copies of src/.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

if ! command -v codeql >/dev/null 2>&1; then
    echo "codeql is not installed. Run 'make install-codeql'."
    exit 1
fi

languages="${CODEQL_LANGUAGES:-rust,python,actions}"
ram="${CODEQL_RAM:-8192}"
out="$repo_root/target/codeql"
rm -rf "$out"
src="$out/src"
mkdir -p "$src"
# A tracked file deleted from the working tree is in the list and is skipped.
git ls-files -z --cached --others --exclude-standard \
    | tar --null --ignore-failed-read --warning=no-failed-read -T - -cf - \
    | tar -xf - -C "$src"

echo "--- database: $languages"
codeql database create "$out/db" --db-cluster --language="$languages" \
    --build-mode=none --source-root "$src" \
    --extractor-option rust.cargo_cfg_overrides=-test \
    --threads=0 --ram="$ram" --quiet

sarifs=()
IFS=, read -ra each <<<"$languages"
for language in "${each[@]}"; do
    echo "--- analyze: $language"
    codeql database analyze "$out/db/$language" \
        "codeql/$language-queries:codeql-suites/$language-code-scanning.qls" \
        --format=sarif-latest --output="$out/$language.sarif" \
        --sarif-category="/language:$language" \
        --threads=0 --ram="$ram" --quiet
    sarifs+=("$out/$language.sarif")
done

"$repo_root/scripts/make/lib/codeql_results.py" "$repo_root/.codeql-allow" "$src" \
    "$out/upload" "${sarifs[@]}"
