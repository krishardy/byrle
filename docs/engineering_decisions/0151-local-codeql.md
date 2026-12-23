# `make codeql` runs GitHub's code scanning queries locally, in `make sast`

- **Number:** 0151
- **Status:** Implemented 2026-12-23, with `make sast` failing on 56 results (see Measured). `scripts/make/codeql.sh` (`make codeql`),
  `scripts/make/install-codeql.sh` (`make install-codeql`), `scripts/make/lib/codeql.sh`,
  `scripts/make/lib/codeql_results.py`.

## Context

GitHub's CodeQL default setup reported `rust/cleartext-logging` on `src/env.rs`: "This
operation writes `.secret()` to a log file". CodeQL treats a call to a function named
`secret` as a source of sensitive data. Its results were visible only on GitHub, after a
push.

## Decision

`make sast` runs `make codeql` after semgrep, trufflehog and trivy.

`make codeql` builds one database for each of `rust`, `python` and `actions`, without a
build (`--build-mode=none`), and runs each language's `code-scanning` suite, the suite the
default setup runs. Any result fails the run. Each is printed as file:line, rule id and
message. The SARIF files are kept in `target/codeql/`. The results this leaves are under
Measured.

The database is made from a copy of the files `git ls-files --cached --others
--exclude-standard` lists, in `target/codeql/src`. The Rust extractor does not read a
configuration's `paths-ignore`. Run on the checkout, it extracted the ignored `.tmp/`,
which held copies of `src/proxy.rs`, and reported 8 results there.

`CODEQL_RAM`, default 8192, is the megabytes passed as `--ram`. Without it CodeQL chose a
1032 MB heap on a 30 GB machine, and the Rust queries failed with `OutOfMemoryError`.

`make install-codeql` installs the pinned bundle, `codeql-bundle-linux64.tar.gz`, checked
against its sha256, into `~/.local/share/codeql`, linked as `~/.local/bin/codeql`. The
`.tar.zst` asset is smaller, but needs `zstd`. `make dev-setup` runs the installer where
`codeql` is missing. `make check-deps` reports a newer bundle.

## Measured

On 2026-12-23, `07b8564` plus this change, CodeQL 2.27.7, 22 threads: 5m35s for all three
languages, 4m57s for `rust` alone. 187 Rust files were extracted without error and 6 with
errors: the 5 files of `spikes/config-format`, whose manifest the extractor could not load,
and `src/env.rs`, where one `panic!` expansion failed.

The `src/env.rs` alert was an assert message in
`help_lists_what_the_binary_reads_and_nothing_else` that prints `{var}`, a `Var`'s name. Its
sources were the six constants built with `.secret()`. Printing `var.name` instead kept the
alert. The builder is now `.shown_as_set()`, which is what its doc comment says it does, and
the alert is gone.

Reading the alert's sources found that `Env::text` copied a value that is not UTF-8 into
`EnvError`, which prints it, for a secret too. `EnvError::new` now keeps `(not shown)` for a
secret, and a URL without its password for `BYRLE_DATABASE_URL`. CodeQL did not report that
path.

After both changes, 56 results remain, all Rust. `make codeql`, and so `make sast`, fails on
them until each is fixed or listed as reviewed:

| Rule | Results |
|---|---|
| `rust/hard-coded-cryptographic-value` | 38 |
| `rust/unsafe-deserialization` | 10 |
| `rust/cleartext-logging` | 7 |
| `rust/non-https-url` | 1 |

Most are in `#[cfg(test)]` modules: passwords and nonces written in tests, and assert
messages.
