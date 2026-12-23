# `make codeql` runs GitHub's code scanning queries locally, in `make sast`

- **Number:** 0151
- **Status:** Implemented 2026-12-23. `.codeql-allow`, `.github/workflows/codeql.yml`,
  `scripts/make/codeql.sh` (`make codeql`),
  `scripts/make/install-codeql.sh` (`make install-codeql`), `scripts/make/lib/codeql.sh`,
  `scripts/make/lib/codeql_results.py`, `scripts/make/ci-setup.sh` (`JOB=codeql`).
- **Amends:** [ci-gates](0044-ci-gates.md): CodeQL runs in CI, in its own workflow.

## Context

GitHub's CodeQL default setup reported `rust/cleartext-logging` on `src/env.rs`: "This
operation writes `.secret()` to a log file". CodeQL treats a call to a function named
`secret` as a source of sensitive data. Its results were visible only on GitHub, after a
push.

## Decision

`make sast` runs `make codeql` after semgrep, trufflehog and trivy.

`make codeql` builds one database for each of `rust`, `python` and `actions`, without a
build (`--build-mode=none`), and runs each language's `code-scanning` suite, the suite the
default setup runs. A result `.codeql-allow` does not list fails the run. Each is printed
as file:line, rule id and message. The SARIF files are kept in `target/codeql/`.

Code under `#[cfg(test)]` is not extracted: the Rust extractor is given
`cargo_cfg_overrides=-test`. Tests hold passwords, nonces and untrusted JSON on purpose.
The bundle has no Rust query that reads suppression comments, so a result cannot be
suppressed in the source.

A `.codeql-allow` entry is `<rule id> <path>: <text of the flagged line>`, with its reason
on the line above, as `.trufflehog-allow` gives one. A result is allowed only when all three
match, so an entry still matches after its line moves and stops matching when the line
changes. An entry that matches nothing is printed.

GitHub's default setup cannot be given extractor options or the allowlist, so
`.github/workflows/codeql.yml` takes its place. On each push to `main` and each pull request
it runs `make ci-setup JOB=codeql` and `make codeql`, and uploads `target/codeql/upload/`
with `github/codeql-action/upload-sarif`. That directory holds each language's SARIF
without the results `.codeql-allow` lists, with the category the default setup uses,
`/language:<language>`. The upload runs when `make codeql` fails on a result, so the result
is shown on GitHub. It is skipped for a pull request from a fork, whose token cannot write
security events. GitHub refuses the upload while the default setup is on, so the default
setup has to be turned off in the repository's code security settings.

The workflow has no weekly scan, which the default setup has. The bundle is pinned, so a
scan of the same commit gives the same results.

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

After both changes, 56 results remained, all Rust:

| Rule | Results | In `#[cfg(test)]` code |
|---|---|---|
| `rust/hard-coded-cryptographic-value` | 38 | 38 |
| `rust/unsafe-deserialization` | 10 | 10 |
| `rust/cleartext-logging` | 7 | 5 |
| `rust/non-https-url` | 1 | 1 |

The `rust/non-https-url` result is at `src/service.rs:166`, but its only source is the test
URL `http://{addr}/upload-here` in `src/analysis/virustotal.rs`. With `-test`, 2 results are
left: `src/main.rs:307` and `:308`, which print an account command's stdout and stderr. The
sources are the outcomes of `create_account`, `disable_account`, `set_password` and
`list_accounts`, matched by name. None prints a password, and both are in `.codeql-allow`.

Removing either entry, or changing the text of one, fails the run.

With `-test`, all three languages took 4m30s, and 188 Rust files were extracted without
error and 5, those of `spikes/config-format`, with errors.
