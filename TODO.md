# byrle — Staged TODO

Stages are sequential. Each has an exit criterion; do not start the next stage until it
is met. Within a stage, `[!]` marks items that block the exit criterion.

Legend: `[ ]` todo · `[~]` in progress · `[x]` done · `[!]` blocks stage exit

A stage carries a **Status** line: `closed` once its exit criterion is met and every item
in it is closed or moved, `open` for the one being worked on, and nothing for a stage not
started.

---

## Ad-hoc

Items that I've added that are not stage-bound.

1. [x] Look at the witchcraft binary collection (from edrazine) and look into integrating wsolver into a fuzzing and formal analysis process of the compiled binary.
   Closed 2026-10-18 as out of scope.
2. [x] Add make dev-setup, which will install dev dependencies for this project.
   Done: `scripts/make/dev-setup.sh` installs clippy, rustfmt, cargo-audit and kani,
   and reports whether npm is present. Re-runnable; skips what is already installed.
   `make lint` and `make verify` added at the same time, per CLAUDE.md Finalization.
   `make verify` exits nonzero while no `#[kani::proof]` harnesses exist, so a green
   verify never means "nothing is proved".
3a. [x] Add shellcheck to dev-setup, and wire it into `make lint`.
   Installed via pipx using `shellcheck-py`, which ships the real binary in a platform
   wheel, so it needs no root and behaves the same on Linux and macOS; falls back to
   pip3, then to distro instructions. `make lint` now lints Rust *and* shell, over every
   tracked `*.sh` rather than a hardcoded list. It **requires** shellcheck rather than
   skipping when absent: per CLAUDE.md every recipe is a thin wrapper around a script,
   so real logic lives in shell, and a lint run that quietly covers half the codebase
   while reporting success is the failure worth avoiding.
   Verified after `make dev-setup` installed it: `make lint` is green over 9 scripts.
   It found three real parse errors first, all self-inflicted and worth knowing about: a
   comment whose first word is `shellcheck` is read as a directive and fails SC1073, so
   prose about the tool has to start with another word.
   Note: this widens `make lint` beyond the "(runs clippy)" description in CLAUDE.md.
3. [x] Add make sast, which runs semgrep on the project.
   Done: `scripts/make/sast.sh`. Rulesets are pinned (`p/rust`, `p/secrets`, `p/bash`)
   rather than using `--config=auto`, which resolves rules by uploading a project
   fingerprint to semgrep.dev, and `--metrics=off`: a tool selling "no mandatory
   outbound calls to us" should not quietly make its own. `p/bash` is included because
   `scripts/make/*.sh` is real code that clippy cannot see. `SEMGREP_RULES` points at
   local rules for an offline run.
   NOT verified end to end: semgrep is not installed here, so only the missing-tool
   path was exercised. Run `make dev-setup` then `make sast` to confirm.
4. [x] Add make check-deps, which checks for out of date or vulnerable dependencies.
   Done: `scripts/make/check-deps.sh`, covering both the main crate and the committed
   config-format spike, which sits outside the workspace and pulls four YAML parsers.
   Vulnerable fails the check; merely-outdated reports without failing, because a
   target that is red every week stops being read. `CHECK_DEPS_STRICT=1` fails on
   outdated too and adds `--deny warnings`, making unmaintained crates disqualifying,
   which is the same standard that ruled out `serde_yml` in plan §5.
   Verified end to end after `make dev-setup`: both halves run. cargo-audit flags
   RUSTSEC-2026-0249 (see below).
   Resolved: the spike is audited for vulnerabilities and not checked for freshness. Its
   `Cargo.lock` records the versions the config-format spike ran against; bumping it to
   clear a report would replace that record with versions nobody tested. A vulnerability
   in it still has to be known, so the audit half keeps it.
5. [x] Add trufflehog to make sast.
   Done. `make sast` now runs semgrep then trufflehog, aggregating both rather than
   stopping at the first failure. Two scans: the working tree, and git history, because
   a credential committed and later deleted is gone from the tree and still in the
   repository. `--no-update` stops trufflehog's version phone-home, matching the
   `--metrics=off` choice for semgrep. Credential *verification* is left on and is a
   different thing from telemetry: it authenticates a candidate against the service that
   issued it, which is what separates live credentials from noise. `TRUFFLEHOG_NO_VERIFY=1`
   disables it.
   Three bugs found by running it rather than by reading it:
   - `p/bash` is a 404, as are `p/sh` and `p/shell`. Shell rules live at `r/bash`, the
     registry namespace, which is now in the config: 7 rules, of which curl-pipe-bash
     and ifs-tampering are the ones shellcheck does not already cover. Confirmed by
     planting the patterns; without it the other three packs match nothing whatsoever
     in a shell file, so the earlier coverage claim was wrong.
   - `local rc=$?` captures `local`'s own status, not the command's, so every failure
     was reported as "exited 0". Fixed in both places.
   - semgrep flagged `std::env::args()` in `examples/osv_conformance.rs`. False positive:
     the rule guards against deriving identity from argv. Suppressed at the site with a
     reason, and the marker has to sit on the line immediately above the finding.
   Verified: semgrep runs its rules over the tracked files and the suppression works.
   trufflehog verified too, now running as a native binary on the PATH.
   It previously ran as a wrapper around `docker run -v "$PWD:/pwd"`, and that made the
   working-tree pass worthless without anyone noticing: the image's working directory is
   `/usr/bin`, so `trufflehog filesystem .` scanned the scanner's own binaries, a
   constant 3383 chunks, and reported clean on a repository it never opened. Both passes
   now name the path explicitly, from `TRUFFLEHOG_REPO_ROOT`, which the Makefile sets to
   `$(CURDIR)` and which can be pointed at a mount point for a containerised install.
   `--fail-on-scan-errors` is set so an unreadable path fails instead of passing with
   zero findings. It does not catch a readable path that is the wrong directory, which
   is the case that bit us; naming the path rather than using `.` is what covers that.
   Scanning the real repository required excluding build output: `/target/` holds 2GB of
   `.rmeta`/`.rlib` artifacts with upstream crates' doc examples compiled in, producing
   hundreds of findings about other people's documentation. Patterns are in
   `.trufflehog-exclude`, kept in the repository so a containerised run can see them.
   Three controls, all passing: a planted GitHub PAT fails the target, a bogus
   `TRUFFLEHOG_REPO_ROOT` fails it, and a clean tree passes. Working tree 352 chunks,
   history 174.
6. [x] Split make sast into make trufflehog and make semgrep, and change the sast
   target to use semgrep and trufflehog as prerequisites.
   Done. `scripts/make/sast.sh` is gone, replaced by `semgrep.sh` and `trufflehog.sh`;
   `sast` is now `sast: semgrep trufflehog` with no recipe of its own. Each scanner is
   runnable alone, and each still passes through extra arguments.
   Behaviour change worth knowing: make stops at the first failing prerequisite, so a
   semgrep failure now means trufflehog does not run, where the single script used to
   run both and report once. `make -k sast` restores the old behaviour. trufflehog's
   own two passes still both run and report together, since that aggregation is inside
   its script.
   Env vars are named after the target that owns them: `TRUFFLEHOG_NO_VERIFY` and
   `TRUFFLEHOG_SKIP_HISTORY`, alongside the existing `SEMGREP_RULES`. They were briefly
   `SAST_*`, which stopped naming anything once `sast` became a prerequisite list rather
   than a script.
   Verified: each target alone, `make sast` running both, fail-fast skipping trufflehog
   when semgrep fails, and `make -k sast` running both anyway.
7. [x] In the policy file sample, npm install_scripts setting would be set per package, not set for the entire ecosystem.
8. [x] Make sure that semgrep is logged in during the `make semgrep` run.
   `make semgrep` now refuses to run without a token, the way `make lint` refuses to run
   without shellcheck, and for the same reason: **measured on this repository, same 79
   files and same pinned packs, 57 rules anonymous against 103 logged in.** An anonymous
   scan covers roughly half as much, passes, and says nothing in its output about which of
   the two you got.
   The token is found the way semgrep finds it (`semgrep/app/auth.py`): `SEMGREP_APP_TOKEN`
   first, then the settings file at `SEMGREP_SETTINGS_FILE`, else
   `$XDG_CONFIG_HOME/.semgrep/settings.yml` when that directory exists, else
   `~/.semgrep/settings.yml`. The leading dot under XDG_CONFIG_HOME is semgrep's own doing
   (`semgrep/env.py`), and looking in `~/.semgrep` alone misses a real login, which is what
   happened on the first attempt here.
   A logged-out settings file still carries `api_token`, written as `null`, so the value is
   checked rather than the key.
   `semgrep login` is never invoked by the script: with no token and a TTY it prompts and
   waits, which would hang a build.
   Logging in sends no findings anywhere. Only `semgrep ci` uploads results
   (`semgrep/commands/ci.py`); this runs `semgrep scan`, which has no upload path. What the
   token changes is which rules the registry serves, and rule fetching already contacts
   semgrep.dev either way.
   `SEMGREP_ALLOW_ANONYMOUS=1` runs without one and says what it costs. `make dev-setup`
   reports login state, so it is part of setting a machine up rather than a surprise on the
   first scan.

9. [x] **`purl` 0.1.6 pulls `smartstring` 1.0.1, flagged RUSTSEC-2026-0249 as
   unmaintained.** Found by `make check-deps`. `packageurl` stays disqualified on
   correctness. Done 2026-09-29: `smartstring` is an optional default feature of `purl` that
   only changes string storage, so `purl` is built with `default-features = false`, which
   also drops `phf` and `unicase`. `cargo audit --deny warnings` is clean.
   `CHECK_DEPS_STRICT=1` still fails, now only on outdated crates: `clap`, `cvss`,
   `serde-saphyr` and `sqlx`.

11. [x] **`cargo build --release` does not compile.** `src/lib.rs` gates `pub mod audit` on
   `#[cfg(debug_assertions)]` (since `95c52b0`), and `src/proxy.rs:58` uses `crate::audit`
   unconditionally, so a release build fails with `could not find audit in the crate root`.
   `src/audit.rs` gives no reason for the gate.
    - Done 2026-09-13: the gate was never meant for `audit`. `95c52b0` put it on
      `pub mod defer`; `d648995` inserted `pub mod audit;` between the attribute and
      `defer`, so `audit` was gated and `defer` was compiled into every build. The gate is
      back on `defer`. The release binary has no `byrle::defer` symbols (the debug one has
      44) and does not list `BYRLE_DEFER_TEST` in `--help`. `make lint` now also runs
      clippy with `--release`.
12. [x] In make semgrep, also report on any semgrep exceptions (file, line # and line text)
    - Done 2026-09-13: after the scan, `==> exceptions` lists each finding a `nosemgrep`
      comment suppresses (file, line, rule, line text), comments that suppress nothing, and
      every path not scanned with semgrep's reason. A second pass with `--disable-nosem`,
      5s with rules cached; `scripts/make/lib/semgrep_exceptions.py`. The exit status is
      the scan's.
    - Found: `tests/postgres.rs` is not scanned. With no `.semgrepignore`, semgrep's
      built-in ignore list skips `tests/`.
13. [x] In the code, policy, documentation, etc. change from "CVE" to "VulnAdvisory". (Has CVE should instead be Has Vulnerability, etc.)
    - Decided 2026-09-13: the policy key `cve_ids` becomes `vuln_advisory_ids`, before the
      v1 schema is frozen. `max_cvss` keeps its name: CVSS is the scoring system.
    - Done 2026-09-13: the key, `Rule::VulnAdvisoryIds`, doc comments, the policy flow chart
      and the docs where CVE meant a vulnerability advisory. Kept where a CVE id is meant
      literally: KEV's `cveID`, NVD's join on CVE id, the measured CVE-id counts, and CVE
      ids used as test data.
14. [x] Do NOT use TEXT records for everything in the database schema. Use appropriately sized VARCHARS, date, datetime, etc. fields. Only use TEXT where the length is possibly unbounded. IDs should NEVER be TEXT, they should be serial or UUID.
    - Decided 2026-09-13: this covers publisher ids too. `advisory.id` (`GHSA-...`,
      `MAL-...`) becomes a sized VARCHAR column with a unique index beside a surrogate key,
      and joins use the surrogate key.
    - Decided 2026-09-13: `0001_intel.sql` and `0002_ranges.sql` are rewritten rather than
      followed by a new migration. A value longer than its column fails the refresh.
    - Done 2026-09-13: every table is keyed by a `BIGINT` identity; `advisory.publisher_id`
      and `intel_snapshot.digest` are sized unique columns; timestamps are `TIMESTAMPTZ`;
      `advisory.summary` is the only `TEXT`. See
      [intel-schema-keys-and-types](docs/engineering_decisions/0031-intel-schema-keys-and-types.md).
      A database that applied the old migrations has to be dropped and refreshed.
15. [x] Evaluate command line parsers for Rust, and migrate to the selected one.
    - Decided 2026-09-13: clap 4.6.6, default features off, derive. 4 crates added, against
      lexopt's 1 and default clap's 11.
    - Done 2026-09-13: parsing is `src/cli.rs`, unit-tested; help pinned by
      `tests/fixtures/cli/`. Fixed in passing: `--as-of 2026-01-01` was a usage error, a
      repeated `--as-of` and unknown flags were ignored, `explain --help` was read as a purl,
      `--version` was an unknown command. See
      [cli-parser-clap](docs/engineering_decisions/0032-cli-parser-clap.md).
16. [x] The environment variables, defaults, usage info, loading and parsing should be extracted into a central environment variable module. You should not have any environment variable name in more than one place in the application.
    - Decided 2026-09-13: every mention counts, messages and doc comments included; a value
      that does not parse refuses to start; test-only variables are covered; defaults move
      into the module.
    - Done 2026-09-13: `src/env.rs`. `a_variable_name_appears_only_in_this_module` fails on a
      name anywhere else in `src/`, `tests/` or `examples/`. `--help` renders from the same
      constants. See [environment-variables](docs/engineering_decisions/0033-environment-variables.md).
17. [x] Search for duplicate code or duplicate strings throughout the application and catalog them for later consolidation.
    - Added a rule to CLAUDE.md
    - Done 2026-09-13: [duplication-catalogue](docs/duplication-catalogue.md), 14 production
      Rust, 6 script and 12 test-helper entries, none consolidated yet. `make duplicates`
      re-runs the scan: 30 repeated blocks of 8+ lines, 37 repeated literals of 16+
      characters touching production code.
18. [x] Add a `make smoke-python` makefile task that runs a smoke test on the python
    dependency managers.
    Done: `scripts/make/smoke-python.sh`, the PyPI half of `smoke-npm.sh` and asserting the
    same kinds of thing: pip installs through the proxy, every transitive distribution had
    its index read, every one reached a purl at the version on disk, every file's digest was
    known before the fetch and verified, one version's wheel and sdist get different answers
    under `install_scripts: block`, and uv does the same with its own resolver.
    It was marked done before the target existed; it exists now.
    Two isolation flags are load-bearing and both were measured, not assumed.
    `PIP_CONFIG_FILE=/dev/null`, because a configured `extra-index-url` is queried alongside
    the proxy and serves its own file URLs: with the operator's own pip.conf in place, an
    install through the proxy fetched every file from the other index and the proxy saw no
    `/packages/` request at all. `UV_NO_CONFIG=1` for uv, for the same reason.
    Two controls, both failing the way they should: with `BYRLE_REWRITE_ARTIFACTS=0`, pip
    takes every file from files.pythonhosted.org and step 3 reports all five distributions
    installed but never normalized. With `install_scripts: allow`, step 5 reports the sdist
    installed although install scripts are blocked.
    One bug in the script itself, found by running a control rather than reading it: under
    `set -e` a `grep` in a command substitution that matches nothing exits 1 and kills the
    script with no diagnosis, which is exactly the case each check exists to report. Both
    are `|| true` now.
19. [x] Are `make smoke-npm` and `make smoke-clients` still both needed?
    Yes. Neither subsumes the other, and the overlap is one row out of five.
    `smoke-clients` is the only check covering pnpm, yarn 1, yarn 4 and bun. Four clients
    with no coverage anywhere else, and the only live check on
    `docs/engineering_decisions/0018-packument-tarball-url-rewriting.md`: every one of them
    except npm fetches `dist.tarball` from the host the packument names, so an artifact
    count of zero for any of them means the rewrite stopped working.
    `smoke-npm` is the only check on the purl at the version on disk, the scoped name's
    percent-encoding, `skipped=0` on every packument, the digest being known *before* the
    fetch, no offsite artifact against the real registry, `npm ci` verifying every artifact
    although it requests no packuments, and policy filtering on resolution while refusing a
    pinned fetch with the artifact never fetched.
    The overlap is npm's own row in `smoke-clients`, which is a weaker form of `smoke-npm`
    steps 1 and 4. It stays: it is the baseline the other four are compared against, and
    without it the table says nothing.
    Runtime is not a reason to merge: 11s and 8s, against 17s for `make smoke-python`.
    What was actually wrong was the naming, once `smoke-python` existed. "clients" read as
    all clients when it means the npm ecosystem's five, and `smoke-python` covers both
    questions in one target because PyPI has two clients that agree. `make help` now says
    which ecosystem each one is about. The target is not renamed: `smoke-clients` appears in
    a dozen records of past runs in this file, plus README.md and `inspect.sh`, and
    rewriting those to chase a name costs more than it buys.
    Also found: `scripts/make/dev-setup.sh` knew nothing about Python. Without uv,
    `make smoke-python` passes having checked one client instead of two, which is the
    failure this repo already refuses to accept for shellcheck. It now reports python3 and
    installs uv through pipx.
20. [x] main.rs is still NPM focused, especially in the comments. Generalize the comments and code.
    Done 2026-09-29: the code already served each row of `ecosystem::TABLE`; the module
    documentation said Stage 1, npm and no policy engine, and now says what the binary does.
21. Optional ecosystem modules through Cargo features: moved to Stage 4.5 on 2026-10-11.
22. [x] Log-capture tests failed now and then: `a_document_with_every_version_refused_is_reported`
    about once in 50 runs, and two new timing tests on 4 of 8 full-suite runs. Each test
    set a per-thread default subscriber, and tracing caches a callsite's interest for the
    whole process from the thread that first reaches it. Fixed 2026-09-28: one global
    subscriber with a dynamic filter routes each event to the capturing thread's buffer.
    Replaced 2026-09-29 (`4e9a798`): tests install no tracing subscriber, and capture reads
    the `log` records `test_support` routes to the capturing thread.
    A `filter_fn` was tried first and failed 6 tests on every run: it is cacheable, and
    caches "never" the same way. 50 of 50 full-suite runs passed after the fix.
23. [x] Keep only three kinds of source comment. Raised 2026-09-28. Done 2026-09-29: see
    `docs/engineering_decisions/0078-source-comments.md`.
    - Function signature documentation: up to 2 lines on what the function does, 1 line
      per parameter, 1 line per error type, and 1 line for the return value.
    - Environment variable documentation, 1 line each.
    - Module documentation (`//!`), up to 4 lines per module.

    Every other comment goes. A comment that explains non-obvious behaviour marks a
    function to refactor until the behaviour is obvious from the code. Measured
    2026-09-28 over `src/`, 50,873 lines: 866 `//` lines, 5,148 `///` lines and 1,189 `//!`
    lines. The reasoning those comments carry belongs in `docs/engineering_decisions/`.
24. [x] Set a maximum code complexity, enforce it in `make lint`, and refactor every function
    over it. Raised 2026-09-28, done 2026-09-29: `scripts/make/lint.sh` denies both lints over
    the library and binaries. clippy has two lints for it:
    `clippy::cognitive_complexity`, threshold `cognitive-complexity-threshold` in
    `clippy.toml`, default 25; and `clippy::too_many_lines`, `too-many-lines-threshold`,
    default 100. The defaults are the thresholds, decided 2026-09-28. Over them that day:

    | Function | Cognitive complexity | Lines |
    |---|---|---|
    | `startup::proxy`: done 2026-09-29, now 3 and 56, split into nine helpers | 102 | 170 |
    | `proxy::decide_artifact`: done 2026-09-28, now 7 and 41, split into `Deciding` | 82 | 252 |
    | `analysis::run::Analyser::analyse`: done 2026-09-28, split by timed phase | 57 | |
    | `analysis::run::Analyser::attest`: done 2026-09-28, split by timed phase | 52 | |
    | `ecosystem::npm::rewrite::rewrite_packument`: done 2026-09-29, now 2 and 7, split into two warnings, `filtered` and `repointed` | 49 | |
    | `proxy::handle`: done 2026-09-28, now 7 and 47, split into `Exchange` | 44 | 224 |
    | `startup::report_policy`: done 2026-09-29, now 15 | 40 | |
    | `ecosystem::pypi::rewrite::rewrite_index`: done 2026-09-29, now 9 and 22, split into `filtered` and `repointed` | 39 | |
    | `intel::postgres::PgIntel::replace`: done 2026-09-29, now 8 and 23, split into `write_source`, `write_advisories`, `record_snapshot` and `record_ingestions` | 30 | 108 |
    | `proxy::dated_by_host`: done 2026-09-29, now 11 and 23, the HEAD request moved to `head_last_modified` | 26 | |
    | `policy::diff::run`: done 2026-09-29, now 8 and 62, split into `Comparison::read`, `Comparison::compare`, `listed`, `open_store` and `decide_under` | | 199 |
    | `explain::run`: done 2026-09-29, now 3 and 11, split into `answer`, `consulted` and `package_answer` | | 125 |
    | `intel::refresh::run::run`: done 2026-09-29, now 9 and 71, split into `Setup::read` and `load` | | 121 |
    | `doctor::run`: done 2026-09-29, now 5 and 42, one function per group of findings | | 115 |
    | `policy::vers::vers`: done 2026-09-29, now 2 and 41, split into `in_order` and `spans` | | 112 |
    | `policy::decide::run`: done 2026-09-29, now 5 and 53, the denial, cooldown, KEV and CVSS checks in their own functions | | 112 |

    Measured with `cargo clippy --lib -- -A clippy::all -W clippy::cognitive_complexity -W
    clippy::too_many_lines`. Pairs with item 23: a comment explaining non-obvious behaviour
    is the same signal.

25. [x] Make every log line structured. Raised 2026-09-28, done the same day
    ([structured-logs](docs/engineering_decisions/0076-structured-logs.md)).
    - `BYRLE_LOG_FORMAT=json` writes JSON Lines, every field a key.
    - Every message is a fixed string. 19 of 114 log calls with a message had put a value
      into it, 11 of them in `startup.rs`; none do now. The first count, 13 of 93, missed
      messages split across lines.

26. [x] Reach the 100% unit coverage floor. Raised 2026-09-29, when `make coverage` moved
    from 95 to 100. The library was then at 96.42% of regions (1,796 missed), 96.96% of
    functions (116) and 97.67% of lines (747). The largest gaps are in `proxy.rs`,
    `doctor.rs`, `startup.rs`, `policy/diff.rs` and `env.rs`. `doctor::run` had no test.
    Test code is not counted from 2026-09-29: `make coverage` runs on a pinned nightly with
    `coverage(off)` on every `#[cfg(test)]` item
    ([coverage-counts-library-code-only](docs/engineering_decisions/0077-coverage-counts-library-code-only.md)).
    Counting library code only, after `doctor`, `env`, `explain` and `policy diff` reached
    100%: 92.53% of regions (962 missed), 96.99% of functions (55), 95.46% of lines (553).
    Done 2026-09-29: 12,855 regions, 1,855 functions and 12,268 lines, none missed. Two
    arrangements were needed beyond tests, both in the decision record: test logs are
    captured through `log` so every log call's `log` branch runs, and a generic function
    with branches has one non-generic core.

27. [x] Decide whether `byrle doctor` checks `bun.lock` for the proxy's address. Raised
    2026-09-29. Done 2026-09-29: bun 1.4.2 writes the artifact URL for every registry but
    registry.npmjs.org, where it writes `""`. `doctor` now reads `bun.lock`, and warns when
    it records no URL, since that means it was resolved from npmjs.org. See
    [doctor-lockfile-urls](docs/engineering_decisions/0082-doctor-lockfile-urls.md).

28. [x] Read `bun.lock` `lockfileVersion` 2. Raised 2026-09-29. bun 1.4.2 writes version 2,
    or 3 while `overrides` holds a scoped rule, and `npm::lockfile::bun` refused anything
    above 1. Done 2026-09-29: versions 2 and 3 change no `packages` entry, per bun's own
    source, so 0 to 3 are read. Fixtures `bun-1.4` and `bun-1.4-overrides` hold one of each.
    See [policy-diff-lockfiles](docs/engineering_decisions/0037-policy-diff-lockfiles.md).

29. [x] Say when a stream an ecosystem lists did not load. Raised 2026-09-29. With
    `MAL-2026-16369` past the 1 MiB record ceiling, `byrle refresh` did not load `osv/npm`
    and exited 1, and `/-/byrle/ready` answered 200, because `datadog/npm` alone counts as
    covering npm for `match` and `malware`. A fresh store then held no OSV npm advisories,
    and `known_malware` let `clinstestpackage` through. Only the refresh's own output said
    so. Readiness, `byrle status` and `byrle doctor` could report a listed stream missing
    from the snapshot, or one whose last load is older than the others.
    Done 2026-09-29: a listed stream the snapshot does not hold is a gap, unless its latest
    refresh recorded it as not configured. A gap answers the ecosystem's packages 503 and
    makes readiness 503 with the gaps listed; `doctor` reports it as a problem. See
    [uncovered-ecosystem-fails-closed](docs/engineering_decisions/0048-uncovered-ecosystem-fails-closed.md).

30. [x] Find why `make smoke-npm` step 4 failed once. Raised 2026-10-12: `FAIL: 69 tarballs
    fetched but only 70 had a digest from their packument`, so one tarball request logged
    `artifact requested, digest known` and was neither deferred nor proxied. 1 failure in 7
    runs; the 6 passing runs logged no `upstream request failed` or `upstream body failed
    mid-stream`. The failed run's log was lost. `upstream request failed`
    (`src/proxy.rs:2431`) logs no `proxied` line, so a transient registry error fits, but
    it is not confirmed. The Stage 4.9 audit item for upstream unreachable and non-2xx
    would record it.
    Closed 2026-10-13 as a temporary network fluke, as the user asked if it did not
    recur: 10 runs in a row passed, each with 69 tarballs, all with a known digest and
    verified. A recurrence is now in the audit log as `upstream-unreachable` or
    `upstream-status`.

31. [x] Add a VirusTotal check on artifacts. Raised 2026-10-12. Done 2026-10-13: the
    built-in `virustotal` detector's rule `virustotal_detected`, a report-only signal rather
    than a flag, decided with the user. `hash` by default, `upload` from public registries
    only, off without `BYRLE_VIRUSTOTAL_API_KEY`
    ([virustotal](docs/engineering_decisions/0104-virustotal.md)).
32. [x] Artifact analysis: store the analysis feature vector and the disposition. Raised
    2026-10-12. Done 2026-10-13: `artifact_decision`, a row per pinned artifact decision
    with its features and disposition, and the view `artifact_disposition`, the latest per
    digest. Read by `byrle artifact show` and `byrle artifact export`. Decided with the
    user ([artifact-decisions](docs/engineering_decisions/0105-artifact-decisions.md)).
33. [x] Delete `artifact_decision` rows older than a retention period. Raised 2026-10-12.
    Done 2026-10-13: `BYRLE_DECISION_RETENTION_DAYS`, 365 by default, a variable apart from
    `BYRLE_LOG_RETENTION_DAYS`, decided by the user. Deleted at startup and daily
    ([artifact-decisions](docs/engineering_decisions/0105-artifact-decisions.md)).
34. [x] Audit a 401 and a 503 `account-store`. Raised 2026-10-12 from admin-plan §3, decided
    by the user 2026-10-13. Done 2026-10-13: `unauthorized` and `account-store` lines, with
    no account, on a metadata or artifact request
    ([audit-log](docs/engineering_decisions/0087-audit-log.md)).
35. [x] A detector run past its timeout leaves its own children running. `kill_on_drop`
    kills the process byrle started, not what it started: in
    `a_command_past_its_timeout_is_killed` the fake's `sleep 30` outlives the kill. A
    detector that starts others, as GuardDog starts semgrep, would leave them past the
    timeout. Start each detector in its own process group and kill the group. Raised
    2026-10-14. The same test failed twice in full runs, "process <pid> still runs", and
    passed 30 runs alone, 30 under 20 busy loops, and 5 full runs. Done 2026-10-14: each
    detector leads its own process group, and a run that ends without byrle reaping it, by
    timeout or output past the cap, is ended with `libc::killpg`, the user's choice of
    killpg. The test checks the fake's `sleep 30` is gone too
36. [x] Rename `make smoke-clients` to `make smoke-npm-clients`: it checks pnpm, yarn and bun,
    the npm ecosystem's other clients, as `smoke-cargo`, `smoke-go` and `smoke-python` each
    name their ecosystem. Kept apart from `smoke-npm`, which requires npm, where
    `smoke-clients` skips a client that is not installed. Raised 2026-10-16. Touches
    `Makefile`, `dev-setup.sh`, `coverage.sh`, `inspect.sh`, `project_plan.md` and
    `duplication-catalogue.md`. Done 2026-10-18: the target and
    `scripts/make/smoke-npm-clients.sh`, and every reference outside this file's history,
    `src/main.rs`, `src/proxy.rs`, the README and 0018 among them.
37. [x] In `policy.yaml`'s `packages`, rename `vuln_advisory_ids` to `ignored_vuln_advisory_ids`.
    Raised 2026-10-16. [policy-schema-v1-frozen](docs/engineering_decisions/0030-policy-schema-v1-frozen.md)
    closes `version: 1` to a renamed key, so the new name is `version: 2`'s.
    Done 2026-10-18 in `version: 1` itself, as the user asked, and 0030 amended: a file
    with the old name is refused as an unknown key, naming the new one.
38. In `policy.yaml`'s `packages`, when more than one entry matches a package, apply the
    union of their `set` blocks, in order from entry 0 to n. Raised 2026-10-16. Today one
    whole entry applies, the most specific by strict subset containment
    (`decide::most_specific_match`), and two entries that overlap and neither contains the
    other are refused at load, `PolicyError::Overlapping`
    ([policy-tier-resolution](docs/engineering_decisions/0023-policy-tier-resolution.md)).
    Done 2026-10-19: [every-matching-entry-applies](docs/engineering_decisions/0117-every-matching-entry-applies.md).
    Each key takes the last matching entry's value; ids add up; overlaps load; `policy
    check` reports an entry that never applies and one that sets a key back.
39. Terraform deployment scripts for dev, staging and prod. Raised 2026-10-16. Done in a
    separate repository, `byrle-deploy`, not this one. Replaced 2026-11-15 by #56, in this
    repository.
40. End-to-end tests run against each environment after a deployment. Raised 2026-10-16.
    Done in `byrle-deploy`, with #39.
41. A byrle CLI a remote user runs against a deployed byrle, for analysis commands such as
    `byrle explain`, without the proxy's policy file, environment or intel store on their
    own machine. Raised 2026-10-17.
    Planned 2026-10-19 in [remote-cli-plan](docs/remote-cli-plan.md), decided in
    [remote-analysis-commands](docs/engineering_decisions/0118-remote-analysis-commands.md).
    Done 2026-10-19: with `BYRLE_REMOTE_URL` and a `reader`'s `BYRLE_TOKEN`, explain,
    artifact show and export, intel history, status, and policy check and diff ask the
    console.
42. Next phase, after the Maven adapter: no outright blocks. Every rule a version is refused
    by today (`denials`, `cooldown_days`, `max_cvss`, `kev`, `install_scripts`, `yanked`,
    `deprecated`, `provenance`, known malware) becomes a weighted signal in the risk score,
    and a version is refused when its score reaches a threshold. Today `signal_weights`
    sums to a `risk_score` that no verdict reads. Raised 2026-10-17. Starts with a plan:
    one threshold or one per dimension, whether known malware and `denials` reach it
    alone, whether the proxy's own refusals (no strong digest, a digest mismatch, an
    origin not served) stay outside the score, a `version: 2` schema past
    [policy-schema-v1-frozen](docs/engineering_decisions/0030-policy-schema-v1-frozen.md),
    and what candidate weights refuse over the npm, PyPI, cargo, Go and Maven measurements.
    First item: replace the "dropped" rule for Maven signatures and npm provenance (any
    attested version among the 64 before it) with a surprise score. P(unsigned) =
    (weighted unsigned + 1) / (weighted total + 2) over earlier versions, newest weighted
    most; the signal is -log2 P. Half-life and weight are measured on Central and npm
    histories first. `gradle-versions-plugin` 0.52.0 is the case: signed 0.1 to 0.4, 0.11
    and 0.11.1, unsigned for the 44 versions since, and refused today as
    `Dropped { previous: 0.11.1 }`.
    Decided 2026-10-17. Planned 2026-10-18 in [risk-score-plan](docs/risk-score-plan.md):
    every refusal, the proxy's own integrity refusals included, a signal; one
    `risk_threshold`; known malware and `denials` weighing it by default; `version: 1`
    changed.
    Done 2026-10-18, `4ac8570` to `7175030`: every refusal a signal under the threshold,
    100. `no_strong_digest` weighs 0, `provenance_dropped` half the threshold beside
    `provenance_surprise`, a quarter of it per bit, and gradle-versions-plugin 0.52.0 is
    served with no exception.
43. The PyPI index keeps a version whose files are on an origin the proxy does not serve:
    `pypi/mod.rs:165` passes no `refuse_unservable`, as npm's rewrite does, so only the
    pinned fetch is refused. Raised 2026-10-18.
    Done 2026-10-19: `rewrite_index` removes a version with a file on an origin the
    proxy neither serves nor allows, under the same rule as npm's packument.
44. Go's `@latest` is 404 for a module with no versions: `Latest::names_none`
    (`go/inspect.rs:90`) is `all()` over the records, true for none. Raised 2026-10-18.
    Done 2026-10-19: `names_none` is false for no records. Not reachable before: `wire::latest`
    builds one record, and a module with no tagged version answers a pseudo-version.
45. A request path `classify_path` cannot read is `RequestTarget::Other` and forwarded
    unread, so a PyPI `.tgz` sdist or an npm tarball not named `<name>-<version>.tgz` is
    served with no decision. Raised 2026-10-19. Planned in
    [unrecognised-paths-plan](docs/unrecognised-paths-plan.md), decision 0119.
    Done 2026-10-19: any other path is `RequestTarget::Unrecognised` and refused, and
    each smoke fails on one.
46. The PR pre-merge checks refuse a pull request with a commit that has no
    `Signed-off-by:` line. Raised 2026-10-19. Done 2026-10-19: CI's `signed-off` job runs
    `make signed-off` on each pull request, refusing a commit, but a merge, with no
    sign-off naming its author's email.
47. `compose.yaml`, `Containerfile` and `Containerfile.release` move from the repository
    root to `container/`. Raised 2026-10-19. Done 2026-10-19: each build's context is
    still the repository root, where `.dockerignore` stays. Not run here: no podman,
    docker or trivy on this machine.
48. A performance review of the Postgres schema and migrations: which data types or
    structures could change to make queries faster or rows smaller, such as `TEXT` where
    a bounded type would do. Raised 2026-10-19.
    Reviewed 2026-10-19 in [postgres-review](docs/postgres-review.md). Sections 1 to 4 done
    2026-10-19, decision 0121. Closed 2026-10-26: section 5's smaller types are not worth
    a migration at today's sizes.
    A disposition by version reads every decision; a package's intel is one row per
    affected version; a refresh rewrites every row; three indexes are never read.
49. Full logic flow diagrams: every entry point, each request to a backend, how the risk
    vector is built, the risk score, the decision and the response. Raised 2026-10-19.
    Done 2026-10-19: [logic-flow](docs/logic-flow.md), and `request-flow.md` corrected
    against the code at `3ade87d`.
50. [x] Step-wise security reviews of each step in #49's diagrams. For each step: is it
    vulnerable, what does abnormal data do there, can a malicious package be coaxed
    through, and can malicious input make a score ignored or overridden. After #49.
    Raised 2026-10-19.
    Reviewed 2026-10-26. Done 2026-11-08: [security-review](docs/security-review.md), every
    finding resolved.
51. `make strip-claude`, `make unsigned` and `make signed-off` become one `make
    commit-fixup`. It rewinds to the oldest failing commit and fixes each commit from there
    forward. Raised 2026-10-20. Done 2026-10-20: per commit it removes the Claude credit
    lines, adds the author's sign-off, then signs. CI's `signed-off` job runs it with
    `CHECKS=sign-off`.
52. Documentation of what each signal means: for every `signal_weights` key, what fires
    it, what it says about the version, an example of its detail, and why its default
    weight is what it is. Raised 2026-10-29.
53. [x] `byrle explain` and `byrle policy diff` date a Go version by its record, as the proxy
    does since decision 0125. They pass `before: None` to `Clients::version_of` today, so
    they read the `.info` `Time`, and `explain` reports a backdated version as allowed
    while the proxy refuses it. Their clients are built from the environment, which names
    no index or checksum database, so their tests cannot keep off the network. Add a
    setting for both: a `BYRLE_*` URL for the index, and for the checksum database a
    `GOSUMDB`-style name, key and URL. Raised 2026-10-30.
    Neither reads a file's first sighting either, which dates an undated pinned fetch
    since decision 0129, so both report an undated version as having no date. Added
    2026-11-03.
    Done 2026-11-08: [dates-reported](docs/engineering_decisions/0137-dates-reported.md).
    Both call the proxy's `dating::date`, pass a cooldown start, read a first sighting
    without recording one, and print every date read and the one used. The Go tests set the
    index and checksum database through `Clients::with`, so no setting was added.
54. [x] Opengrep for SAST: add it to `make sast` beside semgrep or in its place, with a
    `scripts/make/opengrep.sh`, the same rules and `// nosemgrep:` suppressions, and a CI
    step. Raised 2026-11-05.
    Done 2026-11-13: [opengrep-trial](docs/engineering_decisions/0138-opengrep-trial.md).
    Tried in `make sast` and removed from it. `make opengrep` stays, sharing
    `scripts/make/lib/semgrep_scan.sh` with `make semgrep`. No CI step: CI runs no
    `make sast` job.
55. [x] Check in CI that each commit in a pull request is signed with a valid signature.
    Raised 2026-11-14. Done 2026-11-14:
    [pr-commit-signatures](docs/engineering_decisions/0139-pr-commit-signatures.md). The
    `signatures` job runs `make pr-signatures`, which fails on a commit GitHub did not verify.
56. Deployment scripts in `deployment/`, one directory per target. Raised 2026-11-15.
    [deployment-targets](docs/engineering_decisions/0140-deployment-targets.md).
    - [ ] `deployment/compose/`: Docker Compose or Podman Compose, with the release image,
          Postgres 18 and nginx on TLS. Started 2026-11-15: `compose.yaml`, `env.example`,
          the nginx template, a systemd timer for `refresh`, and `make smoke-compose`.
          Left: run `make smoke-compose` with Docker and with Podman, and add it to CI.
    - [ ] For the user: pin `BYRLE_IMAGE` in `deployment/compose/env.example` by digest.
          Run `docker buildx imagetools inspect ghcr.io/krishardy/byrle:0.1.0` on a machine
          that reaches ghcr.io and set `ghcr.io/krishardy/byrle:0.1.0@sha256:<its Digest:>`.
          ghcr.io answered the egress proxy of the machine that pinned the others with 403.
          `make check-deps` reports it as not pinned until then. Raised 2026-11-16.
    - [ ] `deployment/ansible/`: byrle directly on a host, from the release tarball, with
          a systemd unit, Postgres, nginx and the refresh timer. Started 2026-11-16: the
          `byrle` role, `site.yml`, and `make ansible-check`, which passes ansible-lint's
          production profile. Left: run it against Debian 13 and Ubuntu 26.04 hosts, in
          a test that CI can run.
    - [ ] `deployment/opentofu-aws/`: byrle on AWS, with RDS for Postgres. Started
          2026-11-16: ECS Fargate, RDS, an ALB with ACM, EFS for the logs, EventBridge
          Scheduler for `refresh`, and `make opentofu-check`, which passes `tofu validate`.
          Left: apply it to an AWS account; check that ECS Exec runs `byrle` in the
          distroless image; check that RDS offers Postgres 18; add `make opentofu-check`
          to CI.

57. Close the GitHub Actions path to a release that verifies. Raised 2026-11-24.
    [release-trust](docs/engineering_decisions/0141-release-trust.md).
    - [x] The verify command names `release.yml`, the version's tag and GitHub-hosted
          runners. Done 2026-11-24.
    - [x] No third-party action in `release.yml`: `make release-image` builds and pushes
          the image. `ci.yml`'s token reads only. Done 2026-11-24. Left: its first run, on
          the next tag.
    - [ ] For the user, in the repository's settings: a `v*` tag ruleset that lets only
          the owner create one; a `release` environment with the owner as required
          reviewer, then named by the `release` and `image` jobs; Actions allowed only
          `actions/*` and `Swatinem/rust-cache`; default workflow permissions read-only.
    - [ ] Measure whether `make release-binary` is reproducible: build v0.1.0 on another
          machine and compare with the release's `.sha256` files. If it is, publish the
          sums only after an independent rebuild matches, signed with the owner's key.

58. [x] To byrle explain, add --java, --python, --go, --cargo options (ecosystem-specific dependency lookups, similar to --npm)
    Done 2026-11-26: [printed-versions](docs/engineering_decisions/0149-printed-versions.md).
    `explain`, `artifact show` and `artifact reanalyse` (alias `reanalyze`) take each.

59. [ ] Separate, well-scoped read-only, read-write and admin database users. Raised
    2026-11-26. Each action uses the user its access needs, chosen through a database
    connection broker interface. Today every action connects as the one role in
    `BYRLE_DATABASE_URL`.

60. [x] Run each external tool a detector calls, such as GuardDog, as a microservice
    container. Raised 2026-11-26. The caller sends a shared key that authenticates it to
    the service, with the data the call needs. Today `container/guarddog-byrle.sh` starts
    a container per scan with `podman run`
    ([guarddog-container](docs/engineering_decisions/0146-guarddog-container.md)). When
    byrle itself runs in a container, as the release image does, that needs a container
    runtime inside byrle's container (Docker-in-Docker). A service container beside byrle's
    is reached over the network instead.
    Done 2026-11-26: [detector-services](docs/engineering_decisions/0150-detector-services.md).
    `BYRLE_DETECTORS=guarddog=http://<host>:8000` with `BYRLE_DETECTOR_KEY`; `make
    start-guarddog` on the host, `--profile guarddog` in `deployment/compose`.

## Architecture Refactor

Not stage-bound. From a review of the source on 2026-09-17, at `4753bb2`. Every item here
was measured rather than read off the code, and the measurement is what states the size of
the problem.

Two groups. The first is code that gives a wrong answer today; the second is structure that
makes the first kind easy to write. Within each, ordered by what breaks first.

The binding is not uniform, and the parts that are clean are worth naming so they are not
disturbed: `record`, `policy`, `route`, `origin` and `lockfile` are all ecosystem-neutral.
`policy check` accepts `match: { ecosystem: pypi, name: "requests" }`, and `lockfile.rs`
reads npm formats only but says so and refuses:

```text
byrle policy diff: requirements.txt: a lockfile is read only under one of these
names: package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock
```

That is the failure mode every item below should be brought to.

### Wrong answers

- [x] **Every intel stream is npm-only, so a PyPI package is evaluated against an empty
      advisory set and the audit says it was checked.**

      | Stream | npm binding |
      |---|---|
      | OSV | `NPM_BUNDLE = .../osv-vulnerabilities/npm/all.zip`, stream `osv/npm` |
      | Datadog | `MANIFEST = .../samples/npm/manifest.json`, stream `datadog/npm`, plus `ecosystem: Ecosystem::Npm` in `providers/datadog.rs` |
      | GitHub | `securityVulnerabilities(ecosystem: NPM, ...)` in the query, and `ecosystem: NPM.to_owned()` three times in `providers/github.rs` |
      | KEV | `Scope::Served`, which follows `ecosystem::TABLE` |

      The data exists upstream. Both answered 206 to a range request:
      `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` and
      `.../DataDog/malicious-software-packages-dataset/main/samples/pypi/manifest.json`.

      The failure mode is worse than missing data. `postgres.rs:406` selects
      `FROM (SELECT digest FROM intel_snapshot ...)` and `LEFT JOIN`s the advisories, so a
      `pypi` lookup with npm intel loaded returns a snapshot with no rows. `intel_for` gets
      `Ok(Some(empty))`, the policy reads "nothing known", and
      `audit::Event::pinned(...).with_intel_snapshot(...)` records the decision as having
      consulted that snapshot. A PyPI package with a known vulnerability is allowed and the
      audit trail says it was checked.

      Fixing the streams is the larger half; making an unserved ecosystem fail closed
      rather than empty is the half that matters first.

      - [x] Fail closed. A package whose ecosystem has no `match` or no `malware` stream in
            the snapshot is answered 503 and no decision is written.
            [uncovered-ecosystem-fails-closed](docs/engineering_decisions/0048-uncovered-ecosystem-fails-closed.md).
      - [x] Load PyPI's streams: step 4 below. Done 2026-09-19.

- [x] **`Ecosystem::ALL` is still `[Npm]`, so nothing reports the gap above.**
      Closed by step 3 below: `Ecosystem::ALL` is gone and `intel::served` reads
      `ecosystem::TABLE`. `doctor` and the startup log now report
      `` `pypi` is served with no stream providing match `` and the same for malware. The
      audit-trail defect in the item above is not changed by this.
      `identity.rs:64`, with the comment "PyPI joins this when the proxy serves `/simple/`".
      It does now: the proxy routes it, rewrites its index, verifies its files and enforces
      policy on them.
      `intel::served()` reads `ALL`, and `Capabilities::uncovered_by` would report
      `pypi has no stream providing Match` the moment PyPI is in it. The mechanism is built
      and correct; it is not being fed. Adding PyPI to `ALL` without the streams above turns
      a silent gap into a reported one, which is the right order.

- [x] **`publish_times_for` asks npm whatever the ecosystem is, and the answer is wrong.**
      Closed by step 2 below: the row's `publish_times` is `Record` for PyPI and
      `FullPackument` for npm, and `ecosystem::Clients::publish_times` fetches only for
      the second.
      `0047-adapter-interface.md` lists this as the one per-ecosystem question that does not
      dispatch at all. `proxy.rs` calls `proxy.registry.publish_times(key)`
      unconditionally, and `npm::Client::packument_url` builds `{npm registry}/{name}` from
      the name alone.
      Measured live with `cooldown_days: 3650` and `pip install idna`:

      ```text
      INFO publish times read from the full packument purl=pkg:pypi/idna versions=1 fetch_ms=467
      INFO refused by policy ... claimed_purl=pkg:pypi/idna@3.19 action="quarantine"
           reasons=["cooldown_days: published too recently"]
      ```

      `versions=1` is npm's `idna@0.0.1`, confirmed against registry.npmjs.org. A PyPI
      cooldown decision read npm's publish time for a different package.
      The fetch is also unnecessary: `pypi::normalize` already sets `published_at` from the
      index's `upload-time`, so PyPI needs no second request at all.
      Do not fix it with a fifth match arm. Four sites is a list someone maintains; the
      mechanism has to make a sixth impossible to add in silence. `intel_for` is the shape
      that works, keying on `key.ecosystem().as_str()` rather than on which client the
      proxy happens to hold.

- [x] **`explain` asks npm about any purl and answers as if it knew.**
      Fixed: `explain` and `policy diff` fetch through `ecosystem::Clients`, which asks the
      key's own registry. `explain 'pkg:pypi/idna@3.10'` under `cooldown_days: 36500`
      reports `published 2024-09-15`, PyPI's upload time.

      ```text
      $ byrle explain 'pkg:pypi/requests@2.34.2'
      byrle explain: the registry does not publish pkg:pypi/requests@2.34.2
      ```

      `main.rs:451` builds an `npm::Client` unconditionally. That package exists; npm was
      asked. `policy diff` does the same at `main.rs:303`, but it is reached only through a
      lockfile the reader already refused, so it is not observable there yet.

- [x] **`doctor` checks five npm clients and no Python ones.**
      Its output covers npm, pnpm, yarn and bun registries and caches. It says nothing about
      pip or uv. Both failure modes it exists to catch were hit by hand on 2026-09-16: a
      configured `extra-index-url` served every file while the proxy saw no `/packages/`
      request, and pip's wheel cache supplies an install without asking any index.
      `scripts/make/smoke-python.sh` works around both with `PIP_CONFIG_FILE=/dev/null` and
      `--no-cache-dir`, which is a test making up for a check that does not exist.
      Fixed 2026-09-19: `doctor` checks pip's and uv's index, extra indexes and cache:
      [doctor-python-clients](docs/engineering_decisions/0053-doctor-python-clients.md).

- [x] **Two smaller ecosystem assumptions.**
      Fixed: `doctor::looks_like_a_registry` was
      `origin == crate::npm::DEFAULT_REGISTRY`, so a `files.pythonhosted.org` origin in a
      lockfile read as a stale proxy address rather than as a public registry. It now reads
      every row's `always_reachable`.
      `cargo doc` has four unresolved links to `crate::npm::rewrite_artifact_origins` and
      `crate::npm::PackageMetadata::bypassing_origins`, left behind when those moved to
      `origin` and `record`. Nothing gates rustdoc warnings, which is why they survived.
      Fixed 2026-09-19: sixteen public and two private documentation warnings, and `make
      lint` now runs `cargo doc --document-private-items` with warnings as errors.

- [x] **`byrle refresh` had no timeout, so a stalled download blocked it indefinitely.**
      On 2026-09-17 a refresh sat for 12 minutes with its TLS connection established,
      nothing queued and `rchar` unchanged over 10 s, while `curl` fetched the same
      215,141,389-byte `npm/all.zip` in 9 s. The attempt after it failed with
      `reading .../npm/all.zip: error decoding response body` and loaded nothing, because
      `osv/npm` is `Required`.
      Fixed: `refresh::http_client` sets a 10 s connect timeout and a 30 s read timeout,
      and `fetch_stream` fetches a stream three times, 2 s apart, when the failure is one
      another attempt could get past. `0043-stream-descriptor-table.md` holds the values and
      why each is what it is.

### Structure

- [x] **Each ecosystem should be a module directory with the same file structure.**
      Closed 2026-09-19: all five steps are done.

      Reached in five steps, each one gated on `smoke-npm`, `smoke-python` and
      `smoke-clients`. The table is the interface; the directories are what fills it.

      | Step | What | State |
      |---|---|---|
      | 1 | `ecosystem::Registry` holding the fields that already dispatch, npm and pypi filling them | `[x]` |
      | 2 | add `publish_times` and `streams` to the descriptor | `[x]` |
      | 3 | point `Ecosystem::ALL` at the table | `[x]` |
      | 4 | fetch PyPI's OSV, Datadog and GHSA streams | `[x]` |
      | 5 | split `npm.rs` and `pypi.rs` into directories with matching file names | `[x]` |

      Steps 2 to 4 are what close the **Wrong answers** items above; step 1 only makes the
      omissions visible, which is why `0047-adapter-interface.md` lists the questions that still
      match on `Ecosystem` and why each does. Three remain after step 2.

      Step 4's parts:

      - [x] OSV `PyPI/all.zip`: `osv::parse` keeps only `MAL-` and `GHSA-` ids, so PyPI's
            `PYSEC-` records would be skipped as `OtherPublisher`. On 2026-09-18 the bundle
            held 7,253 non-withdrawn `PYSEC-` records, 491 of them with no `GHSA-`
            counterpart in either direction, 428 of those with a CVE alias. Keep `PYSEC-`
            as non-malware, and treat a `PYSEC-`/`GHSA-` pair as
            [alias-matching](docs/engineering_decisions/0039-alias-matching.md) treats one. The
            PyPA Advisory Database is CC-BY-4.0, attribution owed, as `GHSA-` is:
            [advisory-stream-licences](docs/engineering_decisions/0024-advisory-stream-licences.md).
            The 7 `OSV-` (OSS-Fuzz) records need their own decision.
      - [x] Datadog `samples/pypi/manifest.json`: 1,834 names, 7 not in PEP 503 form, which
            `Affected::new` now normalises.
      - [x] GitHub `securityVulnerabilities(ecosystem: PIP)`: names such as `GitPython` and
            `jupyter_server`, also normalised by `Affected::new`.

      Done 2026-09-19. Each stream is its own source, and a stream that does not load keeps
      its last load while the others load: `0043-stream-descriptor-table.md`. A live
      `byrle refresh` against Postgres with no `BYRLE_GITHUB_TOKEN`:

      | Stream | Result |
      |---|---|
      | `osv/npm` | 221,356 malware, 7,077 scored vulnerabilities |
      | `osv/pypi` | 11,733 malware, 10,565 scored and 2,736 unscored vulnerabilities, 36 nothing storable |
      | `datadog/npm`, `datadog/pypi`, `cisa/kev` | loaded |
      | `github/npm`, `github/pypi` | not loaded, token unset; the rest loaded |

      A second refresh with `~/.config/byrle/env` sourced loaded all seven streams in
      279 s: `github/npm` 7,078 advisories over 101 pages, `github/pypi` 6,078 over 114, and
      every `github/pypi` name in PEP 503 form (`GitPython` stored as `gitpython`).

      `byrle explain 'pkg:pypi/requests@2.19.0'` blocks on `GHSA-x84v-xcm2-53pg` 7.5, and
      `pip install requests==2.19.0` through the proxy finds no matching distribution: the
      index lists 2.31.0 and later.

      Step 5 landed out of order, at the operator's request. It moved no `match` arm, so
      steps 2 to 4 are unchanged by it.

      Step 3 removed `Ecosystem::ALL` rather than deriving it: `intel::served` was its only
      reader. PyPI's row has `streams: &[]`, so every snapshot now reports two PyPI gaps and
      the `Ok` branch of `doctor::check_readiness` is reachable only once step 4 lists a
      PyPI stream.

      Each directory is `mod.rs`, `paths.rs`, `wire.rs`, `normalize.rs`, `transport.rs` and
      `error.rs`, and both have `rewrite.rs`.

      What still names npm or PyPI outside `src/ecosystem/`, after the moves on
      2026-09-17:

      | Where | What | Why it stayed |
      |---|---|---|
      | `proxy.rs` | `handle`'s `match document`, each arm one call into the ecosystem module | each picks a reader per document kind |
      | `intel/providers/` | npm-only stream bindings | the directory is per **provider**, and step 4 makes each provider read more than npm rather than moving the file |
      | `doctor.rs` | finding text naming `npm ci` and "every client except npm" | measured npm behaviour, reported as such |
      | `env.rs` | `BYRLE_UPSTREAM_NPM`, `BYRLE_MAX_METADATA_BYTES` and the other variable names | configuration an operator sets |
      | `identity.rs`, `route.rs` | `Ecosystem::Npm`, `Ecosystem::PyPI`, `DocumentKind::Packument`, `DocumentKind::SimpleIndex` | the enums that name each ecosystem and its document |

- [x] **npm and PyPI code outside `src/ecosystem/`, found 2026-09-18 at `6b43f92`.**
      Closed 2026-09-19 at `6973b3c`. Non-test code only.

      | Found | Now |
      |---|---|
      | a simple index was not filtered by policy or intel | filtered like a packument, by `pypi::rewrite::rewrite_index` ([pypi-index-filtering](docs/engineering_decisions/0050-pypi-index-filtering.md)) |
      | versions and ranges read as SemVer for every ecosystem | read by the ecosystem's `VersionOrder`, PEP 440 for PyPI ([pep440-version-order](docs/engineering_decisions/0051-pep440-version-order.md)) |
      | npm's `@scope/name` split applied to every ecosystem's names and purls | each row's `split_name`; `split_encoded_scope` is gone |
      | selectors and denials compared names and versions as strings | read the ecosystem's way, and take a VERS range ([policy-version-ranges](docs/engineering_decisions/0052-policy-version-ranges.md)) |
      | a policy purl no package can have loaded and matched nothing | refused at load, by `identity::key_from_purl` |
      | intel rows stored names as each source wrote them | stored as the ecosystem compares names, by `Affected::new` and `Ranged::new` |
      | npm and PyPI upstreams passed around as a pair | `Upstreams`, one base per row, and `upstreams` in `/-/byrle/health` |
      | the cooldown cost warning described npm for every policy | names each ecosystem `PublishTimeSource::cost` gives a cost for |
      | `BYRLE_DEFER_TEST` scopes `packument` and `tarball`; `make retry-matrix` npm-only | `metadata` and `artifact`; pip and uv measured too |
      | setup lines, npm's `undefined`, duplicate `"npm"` constants | `Registry::setup`, `RegistryQuery::unset`, `Ecosystem::Npm.as_str()` |
      | OSV's `PYSEC-` records would be skipped | moved into step 4 above |

      Kept as they are: `HOME`, `BUN_INSTALL_CACHE_DIR`, `NPM_CORPUS` and `NPM_CORPUS_FULL`
      in `env.rs`, because
      [environment-variables](docs/engineering_decisions/0033-environment-variables.md) puts
      every variable there; `record.rs`, because `DocumentDetail` holds for both and
      `Provenance`'s PyPI shape waits for PEP 740 in the provenance item below.

- [x] **An unscored `PYSEC-` record blocks a version its scored `GHSA-` alias allows.**
      `max_cvss` refuses a non-malware advisory with no score, and aliases are matched, not
      merged ([alias-matching](docs/engineering_decisions/0039-alias-matching.md)). In the
      `osv/pypi` load of 2026-09-19, 2,731 `PYSEC-` records have no score, and 2,583 of them
      have a scored `GHSA-` alias in the same stream. `PYSEC-2018-28` and
      `GHSA-x84v-xcm2-53pg` are CVE-2018-18074 twice; only the second carries 7.5. A version
      whose `GHSA-` score is under `max_cvss` is still refused through its `PYSEC-` twin.
      `explain 'pkg:pypi/requests@2.19.0'` lists `PYSEC-2018-28` and `PYSEC-2023-74` as
      unscored beside `GHSA-x84v-xcm2-53pg` 7.5.
      Fixed 2026-09-19: an unscored vulnerability takes the highest score of a direct alias
      in the same stream at load. In the PyPI bundle, 2,583 take one and 153 stay unscored:
      [alias-matching](docs/engineering_decisions/0039-alias-matching.md).

- [x] **`handle` was 644 lines, 12 returns and 8 mutable locals.** Now 225, 10 and 1.

      | Measure | Before | After `decide_artifact` | After `negotiate` | After `filtered_document` |
      |---|---|---|---|---|
      | lines | 644 | 468 | 396 | 225 (2026-09-20) |
      | `return` statements | 12 | 10 | 10 | 10 |
      | `let mut` | 8 | 2 | 1 | 1 |

      What is left in `handle`: health and readiness, defer, classification, the upstream
      request, and the choice between streaming, verifying and buffering.
      - [x] The artifact branch is `decide_artifact`, returning `ArtifactStep::Answer` or
            `ArtifactStep::Fetch`. `expected_digest`, `artifact_purl` and `artifact_origin`
            were set in that branch and read up to 300 lines later; they are now
            `ArtifactFetch`'s fields. `unservable_origin` and `policy_refusal` no longer
            leave it. Mutation testing found two paths no test reached: the verifier's
            purl and a HEAD for an artifact. Both have tests.
      - [x] Encoding and document negotiation. `negotiate` returns a `Negotiation`
            (`encoding`, `read_metadata`, `rewrite_base`, `rewriting`, `full_document`),
            `upstream_headers` builds the upstream request's headers from it, and
            `report_uninspected` writes the `UNINSPECTED` line. Each has tests that call it
            directly. The `UNINSPECTED` test reads the log through a `tracing`
            subscriber, because `make smoke-clients` greps for that line.
      - [x] The metadata branch. `filtered_document` decodes, reads, asks intel, filters
            by policy and rewrites, returning `DocumentStep::Answer` or
            `DocumentStep::Forward`. `revalidated` handles a 304, `metadata_slot` the
            semaphore and `upstream_response_headers` the hop-by-hop filter. Mutation
            testing found the `waited_ms > 0` guard on the slot's DEBUG line untested; it
            has a test now.

- [x] **`Proxy` was 19 fields and 15 builders, cloned per request.** Now 5 fields: the
      15 set by builders are in `Config`, behind one `Arc`, beside the 4 that change while
      serving (`store`, `verified`, `coverage`, `metadata_slots`). The builders'
      signatures are unchanged, so no caller or test changed.
      axum's `State` extractor calls `Proxy::clone()` for every request
      (`FromRef` for `T: Clone`). That clone copied two `Vec<String>`, an `Upstreams` and
      an `Option<String>`; it is now five reference counts. The saving is not measured,
      and is small beside the upstream request each one makes.
      The reason this item gave, that helpers could take only what they use, did not hold:
      `decide_artifact` and `filtered_document` each read both halves. They are called
      without a socket anyway, since the `handle` split.

- [x] **The request pipeline is tested through sockets rather than as functions.**
      61 of 83 tests in `proxy.rs` bind a TCP port, and 2,809 of its 4,858 lines are tests.
      Mutation testing says what that costs. Before `uninspected()` was extracted as a pure
      function (`b31f50a`), **12 mutants of the two `UNINSPECTED` guards survived** with the
      HTTP tests already in place; after, 0. The same run found a dead
      `RequestTarget::Artifact` arm in `upstream_url` that no socket test could reach.
      A decision reachable only through a socket is a decision `cargo mutants` cannot reach
      either. Extracting each one as a function is what made them measurable, and the same
      move is available for the rest of the pipeline.
      - [x] Headers sent upstream: 7 socket tests are one table test over `negotiate` and
            `upstream_headers`, `what_each_request_sends_upstream`. Every mutant of the two
            functions is caught by the unit tests alone.
      - [x] Decisions: 14 socket tests of policy, intel, audit and coverage call
            `decide_artifact` and `filtered_document` directly, through `offline()`, whose
            upstreams refuse connections, and `hold()`, which fills the store. `fetched()`
            requires a digest, so a test whose store missed cannot pass by fetching
            unverified. Two stay on sockets: `a_denied_version_is_refused_on_a_pinned_fetch_before_the_artifact_is_fetched`,
            for the `npm ci` path that fetches metadata first, and
            `a_packument_the_proxy_cannot_decide_on_is_answered_with_a_503`, for `handle`
            returning the metadata branch's answer.
            cargo-mutants over the decision functions found 7 survivors that HEAD had too:
            the resolution event's strongest action, the "refuses every version" warning
            and `with_max_records`. Each has a test now, and the strongest action is
            `std::cmp::max_by_key`, since `>` and `>=` were the same on distinct strengths.
      - [x] Rewriting, origins, refusal status, public base, health: 15 socket tests are
            9 tests of `filtered_document`, `decide_artifact`, `negotiate`,
            `upstream_headers`, `finish`, `metadata_slot` and `Proxy::health`.
      - [x] What stays on sockets: 26 tests of how `handle` wires the pieces to real HTTP.
            Forwarding a failed or oversized body, 502, status passthrough, 304 round
            trips, deferral, the cooldown's full-document fetch, the `npm ci` path that
            fetches metadata first, concurrency, and which paths are forwarded unread.
            reqwest makes real requests, so these need an upstream to answer them.
      2026-09-20: 26 of 70 tests bind a port, from 59 of 82.

- [x] **The cache budgets are counted in units that no longer predict memory.**
      Measured per record with `examples/record_memory.rs`: 906 to 959 bytes for npm, 1,115
      to 1,397 for PyPI. `DEFAULT_MAX_RECORDS = 50_000` is 45 to 70 MB, and `env.rs` says so.
      The `publish_times` cache is removed
      ([no-metadata-cache](docs/engineering_decisions/0056-no-metadata-cache.md)).

- [x] **A deprecated npm version is logged, and `deprecated: block` refuses one.** Default
      `allow` ([yanked-files](docs/engineering_decisions/0057-yanked-files.md)). The audit log
      says which checks removed a version, so a deprecation reaches it through the check;
      a version nothing refuses is not recorded as deprecated.

- [x] **A yanked PyPI file is not a policy input.** Closed 2026-09-20: `yanked: block` is a
      policy setting, a version whose every file is yanked is removed from the index, and a
      pinned fetch of a yanked file answers 403
      ([yanked-files](docs/engineering_decisions/0057-yanked-files.md)).
      `wire::Entry::yanked` read an absent key as a yank, which nothing had noticed because
      nothing read the field.

## Stage 1 — Pass-through proxy (transport)

**Status: closed.** Exit met; every item closed or moved.

**Goal:** installs work through us, and every package is correctly identified. **No
policy at all.** This stage is falsifiable on its own: if the normalizer produces a
wrong PURL you find out here, rather than debugging a wrong verdict later and not
knowing whether the bug is in identity or in evaluation.

**npm only, concretely.** No adapter trait, no plugin surface, no generalization for
hypothetical ecosystems. The abstraction is extracted in Stage 3 against two real
implementations.

- [x] Language: **Rust** (decided)
- [x] Review Datadog supply-chain-firewall — **done, see plan §2.** CLI wrapper, not a
      proxy; different architecture, not a positioning threat. GuardDog integration is
      the reusable idea (Stage 4 detector interface).
- [x] Reverse-proxy registry endpoint between npm and registry.npmjs.org. axum catch-all,
      reqwest upstream, bodies streamed through verbatim with `Content-Encoding` intact
      (reqwest's `gzip` feature is deliberately off, so nothing is decompressed behind our
      back). Upstream failure maps to 502, per §5. Run it with `make run`.
- [x] rustls + platform verifier for the **upstream** connection, with a custom CA bundle.
      reqwest 0.13's default `rustls` feature pulls `rustls-platform-verifier` 0.7, so the
      upstream leg validates against the OS trust store. Inbound stays plain HTTP on
      loopback, per decision #3.
      - [x] `BYRLE_CA_BUNDLE` points at a PEM bundle, for a private registry with an
            internal CA or a corporate TLS-inspecting middlebox. `src/tls.rs`.
            `add_root_certificate` is deprecated in reqwest 0.13.5; the replacements are
            `tls_certs_merge` and `tls_certs_only`.
      - [x] `BYRLE_CA_BUNDLE_EXCLUSIVE=1` trusts **only** the bundle, dropping every
            public root. Worth having on its own terms: it pins the upstream, so a
            compromise of any of the hundreds of public CAs cannot be used to impersonate
            the registry. Verified with a self-signed CA against registry.npmjs.org:
            merged the request succeeds, exclusive it fails at the handshake and the proxy
            answers 502, which is the right code since the upstream is unreachable.
      - [x] Every misconfiguration refuses to start rather than falling back to the
            platform roots without saying so: a missing file, a file with no certificates,
            and a bundle the TLS backend rejects. All three name the file.
      - [x] **Finding: a `CERTIFICATE` block whose base64 decodes to something that is not
            a certificate parses cleanly.** `from_pem_bundle` reports one certificate and
            the failure only appears when the client is built, where it would otherwise
            read as "failed to build HTTP client" with no mention of the file.
            `tls::build` maps it to an error naming the bundle.
      - [x] **Finding: an empty bundle parses as zero certificates rather than failing.**
            So does a file containing only a private key, which is the likely mistake.
            Both would fail quietly: merging nothing changes nothing, and trusting nothing
            exclusively rejects every connection at the handshake, which reads as a
            network fault. `TrustError::Empty` refuses both.
- [x] Serve `npm install lodash` successfully through the proxy. Covered by `make smoke-npm`.
- [x] Block one hardcoded package name with HTTP 403, proving interception. Throwaway, and
      kept deliberately awkward: it was env-only (`BYRLE_BLOCK`), with no config file
      behind it, so it could not quietly become a feature. **Removed in Stage 2**, which
      replaced it with the policy engine. `make smoke-npm` 6/6 now proves interception
      against a real denial instead.
- [x] Confirm transitive deps are also intercepted, not just top-level. `npm install
      express` pulls 66 packages and every one was fetched through the proxy at both the
      metadata and tarball leg. The block test goes further: `ms` is blocked while
      installing `debug`, so it fires on a package the user never named, on the packument
      request, with no tarball fetched.
- [x] **Finding: npm needs no packument rewriting.** The open question behind this stage.
      `dist.tarball` is an absolute `registry.npmjs.org` URL, but npm resolves tarballs
      against the *configured* registry and ignores it, so we are a pass-through. Recorded
      in plan §4. Re-check per client; yarn and pnpm are untested.
- [x] **Finding: the lockfile-verification mitigation in §7 does not work for npm.**
      npm normalizes `resolved` back to the canonical registry URL with both `--registry`
      and `.npmrc`, so a lockfile cannot evidence that the proxy was used. Plan §7
      corrected. The anti-bypass control has to come from somewhere else.
- [x] PURL as internal identity type. `src/identity.rs`: `PackageKey` (versionless, the
      advisory lookup key) and `PackageRef` (key + concrete version, what a verdict is
      about). Built on the `purl` crate from phylum-dev, chosen over `packageurl` because
      `packageurl` lowercases npm names per spec, which loses malware matches. Validated
      against OSV's whole npm corpus, not just unit tests: `cargo run --example
      osv_conformance`. Four findings recorded in plan §4.
      - [x] **Do not lowercase npm names**, despite purl-spec requiring it. 112 uppercase
            names in OSV, all case-preserved, mostly `MAL-` malware records. Also four
            names that differ only by case (`OpenClaw`/`Openclaw`/`openclaw`), so
            case-insensitive keying merges distinct packages.
      - [x] **Key on parsed components, never the purl string.** OSV writes scoped
            packages both as `%40antv/algorithm` (16,904) and `%40antv%2Falgorithm` (855)
            and they parse differently. Caught by the corpus check, invisible to the
            handwritten tests.
      - [x] **Identity comes from the packument `name`**, not the request path.
- [x] **`make check-deps` could not fetch the advisory database at all**, so the
      security half had not been running on this machine. A global
      `url.ssh://git@github.com/.insteadof https://github.com/` with no key makes
      `cargo audit`'s git fetch fail on credentials, which reads as noise and fails the
      whole target.
      - [x] It now probes once, and on a fetch failure downloads the database as a tarball
            over plain HTTPS, where no git configuration applies. 1,243 advisories loaded,
            both manifests scanned.
      - [x] Cached under `target/` so `cargo clean` clears it, refreshed daily. A database
            a week old is worse than useless, because it reports success.
      - [x] The probe is gated on whether a local database is in use, not on the argument
            list being empty: strict mode adds `--deny warnings`, which made the first
            version skip the fallback and fail exactly as before.
- [x] Feed the identity type into the proxy. Every request path is classified by
      `npm::classify_path` into a `PackageKey`, the throwaway block compares keys rather
      than strings (so `/@babel%2fcore` and `/@babel/core` are one package), and every
      log line carries a purl.
- [x] Common package record schema. `src/record.rs`: `PackageRecord`, carrying identity
      (a `PackageRef`), publish time, maintainers, repository, has-install-scripts and
      the script bodies, provenance, and the artifact with its digests. Types only; the
      packument-to-record mapping belongs to the normalizer item below.
      - [x] **Finding: the abbreviated packument is missing most of what Tier 1 needs.**
            npm installs request `application/vnd.npm.install-v1+json`, and a
            pass-through proxy sees only what the client asked for. Publish time,
            maintainers, repository and the `scripts` bodies are all full-packument only,
            so **cooldown cannot be enforced from what npm requests**. At Stage 1 those
            fields are `None` on every record. Closing that is fetch-path work, not a
            schema gap.
      - [x] Every such field is `Option`, qualified by a `detail: DocumentDetail` on the
            record. `None` + `Abbreviated` means not fetched; `None` + `Full` means the
            registry does not publish it. A cooldown rule that cannot tell those apart
            reads a missing timestamp as "old enough" and fails open. Deriving that
            distinction is Stage 2 work, against the rule that consumes it.
      - [x] `has_install_scripts` is a plain `bool`, not an `Option`. Abbreviated sets
            `hasInstallScript: true` and omits the key otherwise; the full packument
            never carries that key and needs `scripts` read for preinstall/install/
            postinstall. Verified equivalent across 24,852 version pairs from 47
            packages, no disagreement.
      - [x] `dist.shasum` (SHA-1) is a separate field from `dist.integrity` (SRI
            sha512), not an entry in a shared digest list. SHA-1 is collision-broken and
            should not be reachable by code that thinks it is handling the strong one.
      - [x] `repository` is polymorphic in npm, an object or a shorthand string. The
            normalizer hand-writes that `Deserialize` (`deserialize_any` +
            `visit_str`/`visit_map`); `#[serde(untagged)]` silently defeats
            unknown-field rejection (plan §5). The string form is rare and real: 5 of
            24,852 versions, `bower@1.8.11` through `1.8.14` and `rimraf@1.0.0`.
            `Repository` also gained a `directory` field, which monorepo packages set
            (`@babel/traverse` reports `packages/babel-traverse`) and source diffing
            needs to compare the right tree.
- [x] npm transport + normalizer, written concretely. `src/ecosystem/npm/`: private wire types
      mirroring npm's JSON, `normalize_packument()` into `Vec<PackageRecord>`, and a
      `Client` that fetches either document from a registry. No adapter abstraction, per
      the note below.
      - [x] Unknown fields are **ignored** here and rejected in the policy loader. A
            registry adding a field must never break an install; a typo in an operator's
            policy must never disable a rule. Both are deliberate and stated in the
            module docs so neither gets "fixed" into the other.
      - [x] Versions that cannot be normalized land in `NormalizedPackument::skipped`
            with a reason rather than being dropped. A version that disappears between
            the registry and the policy engine is a version nothing gates.
      - [x] Three error kinds kept separate: `FetchError::Transport`,
            `FetchError::Status` and `NormalizeError`. A document shape we failed to
            model is our gap, not an upstream outage, so it must not become a 502.
      - [x] **Finding: `dist.integrity` is not universal.** Two of 24,852 versions lack
            it, both published in 2012 (`event-stream@0.9.1`, `vue@0.8.6`), leaving
            collision-broken SHA-1 as the only digest npm offers. `Artifact::integrity`
            stays `Option` and the fetch path has to handle a version with no strong
            digest. Every version did carry `dist.tarball` and `dist.shasum`.
      - [x] **Finding: `hasInstallScript` is never present and `false`.** 901 of 24,852
            versions carry it, all `true`; absence means no install script. The
            abbreviated and full documents agreed on `has_install_scripts` across all
            24,852 pairs, which raises the earlier 860-pair check by 29x.
      - [x] Corpus check in the tests, gated behind `BYRLE_NPM_CORPUS` /
            `BYRLE_NPM_CORPUS_FULL`, plus two `#[ignore]`d live tests against
            registry.npmjs.org covering the scoped-name URL round trip and the 404 path.
      - [x] Wired into the proxy. `src/proxy.rs` buffers packument responses, decodes a
            scratch copy, normalizes it, and forwards the **original encoded bytes**
            unchanged. Tarballs still stream. Normalizing happens before forwarding, not
            in a spawned task: Stage 2 has to decide before forwarding anyway, and a
            background task would make the smoke assertions racy.
            - [x] The proxy moved out of `main.rs` into the library so it can be tested
                  against a fake registry. `main.rs` is now 53 lines of startup.
            - [x] Outbound `Accept-Encoding` is narrowed to gzip-or-identity on packument
                  requests, whichever the client accepts. **registry.npmjs.org serves
                  brotli whenever br is offered**, and npm 9.9.4 offers `gzip,deflate`.
                  Narrowing means one decompressor instead of three, and the client still
                  gets an encoding it asked for. A client accepting neither keeps its own
                  header and its body is not read.
            - [x] `DocumentDetail` comes from the response `Content-Type`, not the
                  request. npm asks with `application/vnd.npm.install-v1+json; q=1.0,
                  application/json; q=0.8, */*`, which names both and settles nothing.
                  Measured across 18 responses (6 packages, scoped and unscoped, three
                  Accept headers): exactly the two media types, no `charset` parameter.
                  A response with any other type is forwarded unread, so a mirror that
                  labels packuments differently would be observed by nothing.
            - [x] Decompression is capped (`BYRLE_MAX_METADATA_BYTES`, default 64 MiB)
                  against a zip bomb. Over the cap the body is forwarded whole and not
                  parsed: an install must not fail on what the proxy could not inspect.
            - [x] Measured parse cost: 2 ms for lodash (117 versions), 7 ms for
                  @babel/core (230), 252 ms for the full typescript packument (3,822
                  versions, 15.7 MB decoded).
            - [x] `make smoke-npm` gained a third assertion: every installed package, at
                  the version on disk, appears as a purl in the log, and no packument had
                  a skipped version. 69 packages, 71 packuments, 0 skipped. Checked that
                  it bites by crippling the size cap.
      - [x] **Finding: a tarball path does not always spell the version the packument
            does.** 38 of 24,852 tarball URLs differ: every `express` prerelease before
            3.0.0 and every `grunt` prerelease before 0.4.0 drops the hyphen, so
            `express@3.0.0-rc1` is served at `express-3.0.0rc1.tgz`.
            `RequestTarget::Tarball` therefore carries `claimed_version`, not a
            `PackageRef`. Resolving it needs the packument record, which is the
            `dist.integrity`-before-fetch item below.
      - [x] Make the packument tarball URL rewriting a feature flag. Global, not per
            client: `BYRLE_REWRITE_ARTIFACTS=0` turns it off for every client at once,
            which keeps one behaviour for the ecosystem rather than a user-agent table to
            maintain. The proxy warns at startup when it is off, because pnpm, yarn and
            bun then fetch artifacts without it seeing them, and `make smoke-clients`
            fails in that state, which is how the flag is tested.
- [x] Unit test coverage tooling, for the CLAUDE.md floor. `make coverage` runs
      cargo-llvm-cov over the **library** with
      `--fail-under-lines/-functions/-regions 100`, raised from 95 on 2026-09-29 (item
      26); `COVERAGE_FLOOR` overrides it. The library was at 97.5%
      lines, 97.0% regions, 98.0% functions when the tooling landed. `src/main.rs` is printed
      for reference and is not part of the floor: it is startup wiring, covered by
      `make smoke-npm` and `make smoke-clients` running real clients through the binary.
      - [x] The network and corpus tests are compiled out under `cfg(coverage)`, which
            cargo-llvm-cov sets. They do not run in a coverage build, and counting the
            body of a test that cannot run reports a gap that is not one. `cargo test`
            still lists them as ignored, so gating them changed nothing about the suite.
      - [x] `PackageKey::from_registry_name` had an unreachable error arm for an empty
            bare name: the leading empty check and the empty-`rest` check in the scoped
            arm already cover it. Now a `debug_assert!`, because a branch no input can
            reach looks like a hole in the tests forever.
      - [x] **`src/main.rs` was at 0% over 128 lines.** The proxy moved into
            `src/proxy.rs` in the library, which is what the floor measures.
- [x] **`npm ci` requests no packuments at all**, so every artifact was unverified on the
      standard CI path. Measured through the proxy: 69 tarballs, zero packument requests,
      zero digests known. `npm ci` reads `resolved` and `integrity` from
      `package-lock.json` and goes straight to the tarball.
      - [x] Fixed by `proxy::lookup_or_fetch`: on a tarball whose package has no record,
            the proxy fetches the packument itself before forwarding. One mechanism
            closes four gaps: `npm ci`, the 304 case below, a restarted proxy, and an
            evicted entry.
      - [x] Cost measured on the same install: 66 packuments fetched on the proxy's own
            behalf, mean 56 ms and max 236 ms each, 3.7 s of fetch time in total across
            concurrent requests. Wall clock for the install was unchanged at about 1 s.
            Afterwards 69 of 69 tarballs had a known digest and all 69 verified.
      - [x] `make smoke-npm` gained a fifth step covering it, with a fresh proxy and a
            fresh npm cache so the only way a digest can be known is the proxy fetching
            the packument itself.
- [x] **A warm npm cache sends `If-None-Match` and the registry answers 304 with
      no body, so the proxy observes no packument at all.** The resolved graph is fully
      visible only on a cold cache today. The proxy logs the skip and the ETag rather
      than treating an empty body as a parse failure, but Stage 2 cannot gate on a record
      it never saw. The fix is the `npm::Client` already built: on a 304 for a package
      with no cached record, fetch the packument on the proxy's own behalf. Pairs with
      the conditional requests item below.
      - [x] Confirmed both halves against real software: registry.npmjs.org answers 304
            to a matching `If-None-Match`, and npm 9.9.4 sends one once its cached entry
            passes `max-age` (300 s for a packument). Inside that window npm does not ask
            at all, which is the separate cache-bypass item.
      - [x] Closed for the tarball path by `proxy::lookup_or_fetch`, which fetches the
            packument when there is no record.
      - [x] Closed for the packument request too. A 304 carries no body, so when the
            proxy holds no records for that package it fetches the packument itself
            before the artifact requests arrive, rather than one lazy fetch at a time.
            The `held` field on the "not modified" log line says which happened.
      - [x] It only fetches when nothing is held. A 304 revalidates a body **this** proxy
            produced, since only tags it issued are forwarded, so when the records are
            still there they were taken when that body was first served. The case that
            needed closing is a restarted proxy or an evicted entry.
      - [x] Verified against real npm: warm client cache, proxy restarted at the same
            address, `--prefer-online`. The registry answered 304, the proxy logged
            `held=false` and fetched the document itself in 21 ms, 117 versions, and the
            install completed.
- [x] Memory under concurrency, measured. `BYRLE_MAX_CONCURRENT_METADATA` (default 8)
      bounds how many packuments are decoded and rewritten at once.
      - [x] Realistic load is fine. A six-package install pulling typescript, eslint,
            webpack, react, @angular/core and @types/node: 165 packuments, peak 127 MB,
            and the limit never engaged. Install time unchanged at 15 s.
      - [x] Adversarial load was not. 24 simultaneous requests for the largest full
            packuments peaked at **1,348 MB** while the encoded bodies totalled 27.6 MB,
            roughly 56 MB per request in flight, with nothing bounding how many there
            were. The cost is the decoded copy plus the JSON value tree the rewrite walks.
      - [x] **The slot is taken after the body is buffered, not before it is read.** With
            the acquire before the read, waiting held the upstream response open until it
            timed out: 18 of 24 concurrent requests failed with "error decoding response
            body". Regression test at a limit of one.
- [x] Rewrite artifact URLs by targeted byte replacement instead of building a
      `serde_json::Value`. The value tree was the dominant allocation.
      - [x] **Peak RSS on 24 simultaneous large packuments: 1,436 MB to 472 MB**, median
            223 MB to 97 MB. The concurrency limit now barely matters (472 MB at 8 against
            456 MB unbounded), because the per-request allocation is small enough that
            allocator retention is small too. The limit stays: it bounds live memory,
            which is the invariant, and it costs nothing when it never engages.
      - [x] The rewrite takes the artifact URLs found during normalisation, so the
            document is not parsed a second time. Each is replaced wherever it appears as
            a complete quoted string. `serde_json`'s `preserve_order` feature is no longer
            needed and has been dropped.
      - [x] **It catches `_resolved`**, an npm internal field repeating `dist.tarball`
            verbatim, which the `dist.tarball`-only rewrite left pointing at the origin
            registry.
      - [x] The output is byte-identical to the upstream apart from the URLs. Checked
            across the corpus: all 94 documents, both kinds, rewrite to the origin they
            already name and come back byte for byte, with every artifact URL found.
      - [x] A URL that cannot be found fails the whole rewrite rather than half of it
            landing, which would send some artifacts to the proxy and leave others
            pointing at the registry.
- [x] Packument size on the proxy's own fetches. `npm::Client` now asks for gzip and
      decodes it with the same decoder the request path uses, under the same ceiling.
      reqwest's `gzip` feature stays off crate-wide so bodies can be forwarded byte for
      byte, which is why this has to be explicit.
      - [x] Measured over the 69 packages of an `express` tree: 1.59 MB uncompressed
            against 0.52 MB gzipped, a 67% saving. `npm ci` makes this request once per
            package because it asks for no packuments of its own, so this is the primary
            CI path.
      - [x] A body past the ceiling is a `FetchError::Undecodable`, not a normalisation
            failure: the bytes never became a document to model.
      - [x] `DEFAULT_MAX_METADATA_BYTES` moved to `http`, where the decoder is, so the
            proxy's own fetches and the bodies it forwards read one value.
- [x] Conditional requests (ETag / If-None-Match) so pass-through stays cheap. A
      rewritten packument gets an `ETag` marked with the proxy's own address, and only a
      tag issued here revalidates. See
      `docs/engineering_decisions/0018-packument-tarball-url-rewriting.md`.
      - [x] The 304 response carries the marked tag, not the upstream's one it relays.
            Four requests for lodash before: 200 (68,970 bytes), 304, 200, 304, because
            the client stored the upstream tag off the 304 and it was dropped next time.
            After: 200, then 304 every time.
      - [x] While rewriting, `If-None-Match` is the only conditional forwarded.
            `If-Match`, `If-Modified-Since`, `If-Unmodified-Since` and `If-Range` are
            dropped: a 304 earned by a date says nothing about which proxy rewrote the
            body the client holds.
      - [x] Measured against real clients over two installs with a warm cache: yarn 4 is
            the only one of the five that revalidates, and it sends `If-Modified-Since`
            alongside `If-None-Match`. Its second run got a 304, saving 247,067 bytes.
            npm, pnpm, yarn 1 and bun sent no conditional at all, serving the second
            install from their own caches.

### Spikes and decisions (do these first)
- [x] **SPIKE: config format, done. See plan §5.** Decision: **YAML via `serde-saphyr`**
      (`default-features = false`, `features = ["deserialize"]`; `include`/`include_fs`
      stay off). Fallback `serde_norway`. Ran the real §5.5 policy in both formats plus
      16 malformed variants through one shared `deny_unknown_fields` schema.
      Key finding: the plan's premise was stale. `serde-saphyr` is 1.2.0, not 0.0.10,
      dropped `saphyr` for its own `granit-parser`, and has zero `unsafe` in both crates,
      so pure-Rust no longer implies TOML. YAML then wins on readability and error
      quality. All four candidates clean under `cargo audit`.
      Two assumptions falsified: alias bombs are refused by all three YAML crates (not a
      discriminator), and the Norway problem dissolves under a type-directed parser
      rather than under `serde_norway`.
- [x] **Schema constraint from the spike: never `#[serde(untagged)]`** on polymorphic
      rule fields. Carried into the Stage 2 loader, where `ScriptRule` hand-writes
      `Deserialize` with `deserialize_any` + `visit_str`/`visit_map`, delegating the map
      arm so the struct's own `deny_unknown_fields` applies. Applies to every polymorphic
      rule field; `install_scripts` is the only one today, since `cooldown` is always a
      table.
      - [x] **Correction to how this was written down.** Untagged does not silently accept
            a typo'd key: it refuses, in both formats. What it destroys is the diagnosis.
            The error says only "data did not match any variant" and puts the caret on the
            line *above* the typo, which reads as the correct line being wrong. Measured
            twice, by the spike's `poly` binary and again by the loader's own test.
            A test asserting the key appears anywhere in the message does not discriminate
            either, because the error carries a source-context snippet that quotes the
            offending line under both.
- [x] **HTTP stack: axum server-side, reqwest upstream.** Hyper's client is a
      connection, not a client — pooling/redirects/DNS/TLS would all be ours.
- [x] **Narrow upstream-fetch trait: DEFERRED, confirmed Sept 2026.** The plan had
      recorded it as day-one work from a conversation summary nobody had agreed to.
      Decided against: Stage 1 holds to its own rule and calls reqwest concretely, with
      the boundary extracted in Stage 2/3 against real callers, exactly as the adapter
      trait is. The "both shapes are already known" argument did not survive review, and
      it is weakest for the method that matters most: a single body-stream signature has
      to serve all three §5 fetch branches (stream, buffer, defer), none of which exist
      yet, so it would be designed against zero callers.
- [x] **Testing strategy: HTTP-level fixtures.** Decided by doing. Real registry
      responses, trimmed to one version, live in `tests/fixtures/npm/` with a README
      explaining what property each one covers and how to refresh them. Both the
      abbreviated and full document are kept per package, because the difference between
      them is exactly what the record schema had to model. This pairs with the two
      corpus-scale checks already in place, `make smoke-npm` against a real npm client
      and `cargo run --example osv_conformance` against OSV's full npm bundle.
- [x] **Name: `waharoa`.** Registry half done: all four exact-name lookups return 404
      (crates.io, npm, PyPI, the GitHub org), with known-existing controls returning 200
      in the same run to prove the probe works. The name is free.
      Cultural consultation is a **pre-release** gate rather than a Stage 1 one, and has
      moved to Stage 7. Nothing in Stage 1 depends on the answer: the name appears in a
      binary nobody outside this repository runs, and renaming before release costs a
      find-and-replace. Blocking transport work on a human conversation would have stalled
      the stage for a cost that does not arrive until launch.
- [x] Shipped policy template must declare a floor for **every** supported ecosystem.
      Moot: there is no floor tier, and no per-ecosystem configuration at all. See
      `docs/engineering_decisions/0023-policy-tier-resolution.md`. `examples/policy.yaml` is
      the config-format spike's artifact and is rewritten against the new shape as part
      of the Stage 2 deletions.

### Fetch path and status codes
- [x] Read `dist.integrity` from the packument, artifact digest known **before** the
      tarball is fetched. `src/store.rs` holds records from packuments already seen and
      the tarball request looks its own up. Measured on `express + @babel/code-frame`:
      73 of 73 tarballs had a digest from a packument seen earlier in the same run.
      - [x] Three lookup outcomes, not two: `Found`, `NoSuchVersion` (the packument was
            read and does not name this version), `Unknown` (no packument observed).
            `NoSuchVersion` is reachable from a real `npm install express@3.0.0-rc1`,
            whose tarball is served at `express-3.0.0rc1.tgz`.
      - [x] Bounded by total record count (`BYRLE_MAX_RECORDS`, default 50,000),
            evicting least recently used. A four-package install touches 167 packuments
            and 9,690 records; the largest single packument is typescript at 3,822. A
            packument bigger than the whole budget is still kept, because the tarball
            request that follows it is the reason to store anything.
- [x] `[!]` Cache hit, stream through. `src/verified.rs`, keyed by artifact content
      digest, consulted before the fetch and recorded when the bytes match. Moved forward
      from Stage 5, which keeps the analysis the cache will eventually hold.
      - [x] **A hit does not skip verification.** A hit says these bytes were verified on
            an *earlier* request; the bytes arriving now come from upstream on this one
            and could differ. Skipping the hash would mean a registry that served correct
            bytes once could serve anything afterwards and have it forwarded unchecked,
            which is what `VerifyingStream` exists to catch. §5's table says a hit streams
            through, and streaming through is what verification already does.
      - [x] So in Stage 1 both arms behave identically, because nothing analyses and
            nothing defers. What exists is the branch, the key, the counts and the log
            line. Stage 5 fills in what a hit means.
      - [x] A digest is recorded only when bytes have been hashed against it. A mismatch
            records nothing: that would be recording the attack, and the next request for
            the same digest would read as already seen.
      - [x] Bounded by count, least recently used first, `BYRLE_MAX_VERIFIED`, default
            50,000. An entry is an algorithm and a digest, so the budget is a few MB.
      - [x] `artifacts_verified` is reported at `/-/byrle/health`. Verified against the
            real registry: two requests for lodash 4.17.21, `cache="miss"` then
            `cache="hit"` on the same sha512, one entry held.
- [x] Stream the body through a hashing wrapper, and verify what arrives against the
      packument's claim. `src/integrity.rs` parses SRI and hashes incrementally;
      `proxy::VerifyingStream` forwards chunks while hashing them. No mid-stream branch
      into buffering: the digest is known before the fetch.
      - [x] **The last chunk is held back until the digest matches.** Two problems, one
            fix. Forwarding every chunk as it arrives means the client already holds a
            complete, correct-length body when the check fails; and hyper stops polling a
            body once `Content-Length` is satisfied, so the end of the stream is never
            reached and the check never runs at all. Measured on a real tarball fetch:
            all 318,961 bytes forwarded, zero verifications. Holding one chunk keeps
            hyper polling and keeps the artifact incomplete until it passes.
      - [x] **reqwest ends a body with an empty chunk.** It displaced the held chunk and
            released the whole artifact before the comparison. An empty chunk no longer
            counts as "the next chunk arrived". This defeated the hold-back silently, and
            only a byte-level trace found it.
      - [x] **npm's reaction to a mismatch, measured.** Served a tampered tarball through
            the proxy to a real `npm install`: ECONNRESET / "socket hang up", two retries
            with roughly 10 s then 60 s backoff, then the install failed. Nothing was
            written to `node_modules`. So it fails closed, and costs the client about 70
            seconds to do it. Relevant to the `Retry-After` work below.
      - [x] SHA-1 is not verifiable through `integrity`. Two versions in 24,852 publish
            only `dist.shasum`; those artifacts are forwarded unverified and logged,
            rather than checked with a collision-broken hash.
      - [x] SRI multiple-hash and `?options` forms are handled although npm emits
            neither, and the strongest algorithm wins. Zero of 24,852 versions use them,
            so no fixture would ever cover it.
- [x] **A registry can point `dist.tarball` at a host the proxy does not front, and the
      artifact is then fetched directly.** npm rewrites that URL to the configured
      registry only when it names the default registry host. Tested with a controlled
      registry serving the same package both ways: `https://registry.npmjs.org/...` came
      through the proxy, another origin did not, and the proxy saw no tarball request at
      all. This corrects an earlier finding in plan §4 that said npm ignores the host
      outright.
      - [x] `npm::bypassing_origin` reports the origin a client will go to directly, or
            `None` when the request will reach the proxy. The configured upstream and the
            default registry both count as reachable, so a private registry serving its
            own artifacts is not flagged. Scheme and port are part of the origin, so an
            http downgrade and a different port are both reported.
      - [x] Checked at packument time, which is the only moment it is visible: by the
            time the artifact is fetched the request has already gone elsewhere. Logged
            as a warning with the origins and a version count, plus `offsite_versions` on
            the normalize line.
      - [x] No false positives: silent across 67 packuments in a real install and all
            24,852 artifact URLs in the corpus test, and it fires on a controlled
            registry publishing to another origin.
      - [x] Three states, not two. `BYRLE_ALLOW_DIRECT_ORIGINS` names origins the
            proxy does not serve and permits anyway, so the client fetches those
            artifacts directly. Before it, the only escape from a refusal was
            `BYRLE_REFUSE_UNSERVABLE=0`, which trades one origin's exemption for every
            origin's. An allowed origin is reported on every packument that uses it: an
            accepted gap that stops being reported outlives the reason it was added.
      - [x] **Only `dist.tarball` needs the policy, for npm.** pacote resolves
            `dist.attestations.url` against the configured registry rather than using it
            as written (`lib/registry.js`: `new URL(...).pathname` joined to
            `this.registry`, commented "Always fetch attestations from the current
            registry host"), so that host is discarded unconditionally and cannot route a
            client anywhere. `homepage`, `repository.url` and `bugs.url` are not fetched
            during an install.
      - [x] Rechecked per client: `make offsite-urls`. A registry serves a working
            package whose `dist.attestations.url`, `dist.signatures`, `homepage`,
            `repository.url` and `bugs.url` all point at a second server that answers 404
            and logs what it was asked for.
            **All five clients installed and none of them made a single request to it.**
            So of the packument fields that carry a URL and could plausibly be fetched
            during an install, `dist.tarball` is the one that routes it, for every client
            rather than for npm alone. Manual target, like `make retry-matrix`; nothing
            runs it automatically.
            Measured fields only: a packument has other URL-bearing fields that this does
            not put a recorder behind.
            - [x] `npm audit signatures` asks the **configured registry** for
                  `/-/npm/v1/keys` and never contacts the host the packument named. It
                  stops at `EMISSINGSIGNATUREKEY` before the attestations fetch, because
                  the fixture has no real signing key, so this narrows where npm looks
                  without settling what it does with a valid one. Source is still the
                  basis for that half.
- [x] `[!]` Status-code split: **502** upstream unreachable/malformed · **503** we are
      not ready (mirror warming, all requests) · **429** we are ready but this one
      artifact is under analysis. The split is decided and each code now has a home.
      - [x] 502 is implemented and tested, for every request kind. The
            `BYRLE_CA_BUNDLE_EXCLUSIVE` handshake failure exercises it against a real
            registry as well.
      - [x] 503 landed in Stage 2, on the intel store: a store with no snapshot, or one
            that errors, answers 503 on both paths with nothing fetched.
      - [x] 429 is in Stage 4, under the analysis cost tier. It had no cause here:
            nothing held an artifact long enough to defer one.
- [x] `[!]` Never 4xx-that-reads-as-a-block for a not-ready state (same rule as cold
      start). Held by a test that enumerates the statuses the proxy produces of its own
      accord: 502 for an unreachable upstream on every request kind, 200 for health, and
      one 4xx, the policy refusal. Codes forwarded from upstream are the registry's answer
      and are covered separately.
      - [x] The refusal status cannot be seated outside 400..=599: `RefusalStatus` is only
            built by `parse`, which refuses anything else, or by `default`, which is 403.
            That is why there is no configuration surface for a not-ready state to acquire
            a 4xx through.
- [x] `[!]` Test real client retry behavior early. Done: `make retry-matrix`, five
      clients against a deferral the proxy is told to produce (`BYRLE_DEFER_TEST`, debug
      builds only). Full tables in
      `docs/engineering_decisions/0021-deferral-status-codes.md`.
      - [x] **429 is terminal for yarn 1 and bun; 503 is not.** Both stop after one 429
            and retry a 503. npm, pnpm and yarn 4 make no distinction between the codes.
            Five clients out of five retry 503; three retry 429. This is the evidence for
            "unknown user-agent falls back to 503" below.
      - [x] **Only yarn 4 honours `Retry-After`.** npm and pnpm back off 10s then 60s
            regardless of the header, yarn 1 uses 3s, bun retries six times inside 0.2s
            with no delay at all.
      - [x] **The plan's mitigation aimed at the wrong quantity.** Tuning `Retry-After`
            into npm's window does nothing, because npm ignores the header. What decides
            the outcome is total patience, and the ordering is inverted: npm and pnpm wait
            70s, yarn 1 12s on a packument and 0s on a tarball, yarn 4 3.2s, bun 0.2s.
      - [x] **An 8-second warm-up** is waited out by npm, pnpm and yarn 1, and fails
            yarn 4 and bun.
      - [x] yarn 1 is the only client that varies by request kind: it retries a 503
            packument five times and gives up on a 503 tarball after one.
- [x] Test with npm, yarn, and pnpm, noting where behaviour diverges. `make
      smoke-clients` measures packuments, artifacts and verifications per client.
      - [x] **Finding: pnpm and yarn fetch artifacts directly, bypassing the proxy.**
            Both use the absolute `dist.tarball` URL; npm rewrites it to the configured
            registry. Proven with a controlled registry naming a host where the package
            does not exist: npm installed, pnpm gave `ERR_PNPM_FETCH_404` and yarn a 404,
            both on `https://registry.npmjs.org/...`. Against the real registry the same
            thing shows up as silence: installing `express`, npm sent 67 packuments and
            69 tarballs, pnpm sent 66 packuments and zero tarballs and still installed.
      - [x] So digest verification and all of Stage 3 do not apply to pnpm or yarn.
            Metadata policy still does, since both fetch packuments through the proxy.
            Recorded in README as an honest limit.
      - [x] **Decided: rewrite `dist.tarball` for every client**, reversing plan §4.
            Uniform rather than per-client, so there is one behaviour for the ecosystem
            instead of a user-agent table that would have to be maintained. All three
            clients now fetch artifacts through the proxy and all are digest-verified.
            - [x] Only the origin changes, and only to one the proxy already fronts. An
                  artifact elsewhere is left alone: rewriting it would mean the proxy
                  fetching from an arbitrary host for a client.
            - [x] Release-build cost on the largest packument (typescript, 8.7 MB): 36 ms
                  parse, 1.6 ms rewrite, 10 ms serialise, 18 ms gzip. `Compression::fast`
                  rather than `default` is 18 ms against 117 ms for 2.06 MB against
                  1.69 MB. `serde_json` `preserve_order` keeps key order, so the document
                  differs only in the URLs.
            - [x] Signatures unaffected: pacote signs `${mani._id}:${mani._integrity}`
                  (`lib/registry.js`), which does not cover the URL. `dist.integrity` is
                  never touched.
            - [x] `Content-Length`, `Content-Encoding` and `ETag` are set to describe the
                  body the proxy sends, and the `ETag` carries a tag derived from the
                  proxy's address.
            - [x] **Only a tag this proxy issued at this address may revalidate.** A 304
                  authorises the client to serve what it cached, which is safe only for a
                  body the proxy produced here. Found by testing the upgrade path:
                  enabling rewriting at an address that previously ran without it, npm
                  sent the upstream's own tag, the registry answered 304, and the client
                  kept its unrewritten copy. Harmless for npm, which re-derives artifact
                  URLs from the configured registry, and a silent bypass for pnpm and
                  yarn, which use the URL as written. Costs one packument re-fetch when a
                  client with a warm cache first meets a rewriting proxy.
            - [x] Lockfiles, measured: npm and yarn record the proxy address; pnpm omits
                  the URL and derives it from the configured registry, so its lockfiles
                  become registry-independent. `BYRLE_PROXY_URL` pins the address.
            - [x] **The recorded address is load-bearing.** A lockfile written through a
                  proxy on one port, then `npm ci` against a proxy on another, fails
                  outright: npm goes to the address in `resolved` and does not fall back
                  to the registry given on the command line. The proxy warns at startup
                  when `BYRLE_PROXY_URL` is unset, and the README says so.
            - [x] `make smoke-clients` asserts every client fetches and verifies
                  artifacts. Checked that it bites with `BYRLE_REWRITE_ARTIFACTS=0`.
- [x] **Refuse artifacts whose origin is not in the proxy configuration.** Tier 3 in
      `docs/engineering_decisions/0019-enforcement-tiers.md`, built before any network-level
      interception: it closes the gap those tiers are wanted for and needs no CA, no root,
      no trust-store changes and nothing per machine. On by default;
      `BYRLE_REFUSE_UNSERVABLE=0` forwards them instead.
      - [x] Filter, do not block the document, per decision #4
            (`0013-quarantine-filter-metadata.md`). A package can have one old version on
            another origin and every current version on the registry; refusing the
            document would break an install that filtering leaves working.
      - [x] **Filtering is the only control that works here.** The client fetches
            `dist.tarball` from whatever host it names, so refusing the artifact request
            never happens: the request goes somewhere else. The packument is the last
            point the version is visible.
      - [x] A `dist-tags` entry naming a removed version is dropped too, or it resolves to
            nothing and the resolver cannot fall back.
      - [x] Structural, so unlike the URL rewrite it parses the document. That cost is
            paid only when there is something to remove, which no real npmjs.org packument
            has been: 0 of 24,852 artifact URLs measured were off-origin.
      - [x] **Bug found by running it: when nothing survives, the filtered body still has
            to win.** Returning "nothing to rewrite" forwarded the original, putting every
            refused version straight back into the document. An empty `versions` map is
            the right answer.
      - [x] Operator-configured origins. `BYRLE_ARTIFACT_ORIGINS` is a comma-separated
            list of additional origins the proxy fronts, for a registry that publishes
            artifacts somewhere else, a CDN in front of a private registry being the case
            to expect. The upstream and the default registry are always included. Zero of
            24,852 artifact URLs measured on registry.npmjs.org needed one.
            - [x] `ReachableOrigins` is now one source of truth for two questions that
                  must never disagree: which artifact URLs get rewritten, and which are
                  reported as fetched directly. They were separate before, one taking a
                  slice and the other hardcoding the default registry.
            - [x] An origin that is not an http or https URL with a host is an error at
                  startup rather than being dropped. An operator who names an origin and
                  has it silently ignored would believe those artifacts are covered.
            - [x] **The record now decides where an artifact is fetched from.** Rewriting
                  points the client at the proxy, so the proxy has to know where that
                  stood for. Only origins the operator added are fetched from directly:
                  a packument naming the default registry still routes to the upstream,
                  because a private mirror publishes registry.npmjs.org URLs and is the
                  reason the proxy was pointed at it. Fetching from npmjs.org would go
                  around the mirror.
            - [x] The record lookup moved to before the request is sent, which is what
                  plan §5 asks for anyway: the digest is known before the artifact is
                  fetched, not after its headers arrive.
      - [x] The refusal status is configurable by (ecosystem, client), defaulting to 403.
            `BYRLE_REFUSAL_STATUS="default=403,npm/pnpm=451"`. Clients bucket status
            codes rather than reading them, so an operator who finds one mishandling 403
            can say so without waiting for a release.
            - [x] The client is the **first token** of the user-agent, never a substring.
                  Measured: `pnpm/10.33.0 npm/? ...` and `yarn/1.22.22 npm/? ...` both
                  contain `npm/`, so searching for "npm" matches all three.
            - [x] An unrecognised or absent user-agent gets the default. That differs from
                  the not-ready codes in §5, where an unknown client falls back to the more
                  widely retried option: a denial is meant to be terminal, so there is
                  nothing to retry toward.
            - [x] Anything outside 400..=599 is refused: a denial answering 2xx is not a
                  denial and a 3xx would send the client somewhere. 5xx is accepted because
                  an operator may need it, and warned about at startup because §5 reserves
                  5xx for the proxy not being ready.
            - [x] One mechanism for every denial, so the throwaway block uses it too and
                  Stage 2's engine has somewhere to plug in.
- [x] Enforcement tier 3 is done here (origin refusal, above). **Tiers 4 and 5 moved
      to Stage 5**, with the client measurements they rest on.
- [x] `make inspect`: one packument request and one artifact request as each of npm, pnpm
      and yarn, with the headers those clients actually send, printed beside what the
      registry served directly. For looking, where `make smoke-clients` asserts. It hashes
      the artifact itself rather than trusting the proxy's report, so the check is
      independent of the thing being checked.
      - [x] Client request headers captured from npm 9.9.4, pnpm 10.33.0 and yarn 1.22.22
            against a recording server rather than guessed. **pnpm offers `br`**, which is
            what the outbound encoding narrowing exists for: the registry would serve
            brotli and the proxy could not decode it.
      - [x] **yarn 1 asks for `application/json` and gets the full packument**, where npm
            and pnpm ask for the abbreviated one. Which document arrived is what qualifies
            every absent field on a record, so the script names it.
- [x] nvm's latest stable node for every target that runs a package manager, via
      `scripts/make/lib/node.sh`. Without it the node in play was whatever the shell's
      profile resolved, which on a machine with both nvm and asdf was not stable between
      invocations: this repository saw node 16 and node 24 from the same PATH minutes
      apart. That decides behaviour, not just versions, since yarn 2+ is skipped entirely
      on node 16.
      - [x] "Latest stable" is `nvm version node`, nvm's own answer, rather than the
            highest directory name.
      - [x] The helper sets `BYRLE_NODE` rather than printing. A caller capturing its
            output with `$(...)` runs it in a subshell and the new PATH dies with it,
            which is what happened first time: npm stayed at 9.9.4.
      - [x] **corepack is no longer bundled.** Node shipped it from 16.9 until it was
            unbundled in 25, so the latest node has none. dev-setup installs it, and on
            failure retries against registry.npmjs.org and says which of the two
            registries rejected it, because the usual cause is the configured registry
            rather than corepack.
      - [x] All five clients pass on this machine under node v25.8.0 with corepack 0.34.7.
      - [x] `make lint` now runs `shellcheck -x`, so the shared helper is checked in the
            context that sources it rather than reported as unreadable.
- [x] First kani harnesses, so `make verify` passes on merit rather than vacuously.
      `http::is_zero_qvalue` is total and true for exactly the five zero forms RFC 9110
      §12.4.2 allows, over every string up to five bytes from `{0 . 1 a}`. Verified in
      4 seconds.
      - [x] **What is provable is narrower than it looks.** Kani reasons about
            allocation-free code over small domains. `classify_path` exhausted 14 GB and
            was killed; `encoding_to_request` did not finish on three arbitrary bytes in
            two minutes, because it lowercases each token and a heap allocation inside a
            symbolic loop does not scale. The allocation-free decision inside it verifies
            in seconds.
      - [x] The proof compares the function against an explicit list of the zero forms,
            not against a restatement of its own implementation.
      - [x] Writing it replaced `parse::<f32>()` with an explicit grammar check, which is
            better on its own terms: the input is attacker-controlled, comparing against
            zero is the only question asked, and float parsing brings rounding and NaN to
            a decision that has neither.
      - [x] Nine harnesses, `make verify`, 2m01s. Each was checked against a mutation of
            the thing it claims, because a proof that passes vacuously reads as coverage:
            - `http`: `is_zero_qvalue` matches RFC 9110 §12.4.2 exactly, over five bytes
              of `{0 . 1 a}`; an absent `Accept-Encoding` means identity.
            - `integrity`: `Ord` on `Algorithm` is ordering by digest length, which is
              what makes `Sri::parse` pick the strongest hash on offer. Reordering the
              variants would silently prefer the weakest, and every single-algorithm
              fixture would still pass. Also that the name mapping round-trips and every
              algorithm names one of the three real digest lengths.
            - `refusal`: a client name is one lowercase token, carrying no delimiter and
              nothing after one, and a user-agent of only delimiters has no client at all.
              This is the rule the per-client table rests on: `pnpm/10.33.0 npm/? ...`
              and `yarn/1.22.22 npm/? ...` both contain `npm/`. The two cost 53s and 34s
              of the run because `client_name` allocates; the rest are milliseconds.
            - `defer`: a bounded deferral that has lifted never comes back, over every
              scope and every pair of times in order, and an unbounded one never lifts.
              A deferral that came back would turn away a client that had already
              retried successfully.
      - [x] Out of reach, recorded so it is not attempted again: the `ETag` round-trip,
            because `base_tag` hashes with SHA-256, and `encoding_to_request`, which
            lowercases each token and did not complete on three arbitrary bytes in two
            minutes.
      - [x] Paid, Stage 2: the §5.5 action lattice and per-parameter monotonicity, now
            twelve harnesses in `src/policy/strictness.rs`. The whole set is 21.
- [x] Bypass measurements taken here (five clients, `dist.tarball` handling,
      lockfile contents). **The open detection work moved to Stage 5**, carrying
      those findings with it.
- [x] Cache bypass confirmed, per client rather than assumed to work like npm's. Measured
      by installing the same package twice through the proxy with one cache, and counting
      what the proxy saw the second time:
      | Client | Second install |
      |---|---|
      | npm 11, pnpm 10, bun 1.3 | nothing reached the proxy |
      | yarn 1, yarn 4 | the packument did, the artifact did not |
      So the artifact bypass is universal and, for three of the five, so is the metadata
      one. §7 records it as a bypass vector; this is the evidence.
      - [x] `byrle doctor` checks all four caches it can locate, not just npm's, and
            describes the two behaviours separately because they are different exposures.
      - [x] Each client gets the command that actually clears its cache.
            `npm cache clean --force` is not it for bun or pnpm.
      - [x] Presence and location are reported rather than a count. Every client lays its
            cache out differently, so one number would mean packages for one and files for
            another: the same yarn cache is 12,983 entries or 749,073 files depending on
            which you count.
      - [x] **Which cache is in play is a per-directory question.** `pnpm store path`
            answers with a store on the project's own filesystem, so it is
            `/tmp/.pnpm-store` in a directory under `/tmp` and the user's store elsewhere.
            Doctor already says which directory it checked from.
- [x] `byrle doctor`. `src/doctor.rs` holds the checks as pure functions; the binary
      reads the files and asks each package manager for its own resolved configuration,
      since the effective registry comes from a project `.npmrc`, then the user's, then
      the global one, and only the client knows which won.
      - [x] Effective client registry for npm, pnpm and yarn.
      - [x] Lockfile evidence, newly possible because artifact URLs are rewritten: npm and
            yarn record the proxy address in `resolved`, so a lockfile shows whether the
            proxy produced it. pnpm omits the URL when it matches the configured registry,
            which is reported as "not evidence either way" rather than as a fault.
      - [x] A lockfile naming **both** the proxy and somewhere else is a `PROBLEM` rather
            than a warning: part of that install does not go through the proxy, and only
            the other part is examined.
      - [x] The public URL check catches the failure measured earlier: `npm ci` fetches
            the address in the lockfile and does not fall back, so a lockfile pinned to a
            proxy address that is no longer served fails the build. `registry.npmjs.org`
            in a lockfile is reported by the client-config check instead, not as a stale
            proxy address.
      - [x] npm cache entry count, since a warm cache is served without consulting the
            registry at all (§7).
      - [x] An unknown subcommand exits 2 rather than falling through to the proxy, and
            `byrle help` lists every environment variable.
      - [x] Whether the proxy is reachable and answering. `GET /-/byrle/health` is
            answered by the proxy itself rather than forwarded, so a client can tell a
            byrle from any other registry.
            - [x] Under `/-/`, the registry's own namespace, where a package name can
                  never live. Everything else under it still goes upstream.
            - [x] It reports the settings that decide what gets examined: the public
                  base, artifact rewriting, the refusal, the served and allowed-direct
                  origins, and what the store holds. Doctor warns on each one that
                  reduces coverage, so a proxy that is running and not looking is
                  reported rather than passing.
            - [x] A mismatch between the address the proxy writes into artifact URLs and
                  the address doctor reached it on is a warning, because the first is
                  what lockfiles record.
            - [x] No secrets: the CA bundle, any upstream credentials and the throwaway
                  block are all absent.
            - [x] **`reqwest::blocking` cannot be used here.** It builds a second tokio
                  runtime, and dropping one inside an async context panics. Doctor runs
                  in the same runtime as everything else, so the fetch is async and the
                  `blocking` feature is not enabled.

**Exit:** a real `npm install` completes through the proxy with the full transitive
graph correctly normalized to PURLs, and the hardcoded block fires before the tarball
is fetched. Leave it running for a week and trust it.

---

## Stage 2 — Decision layer (policy + intel)

**Status: closed 2026-09-16.** Exit met and re-verified live; every item closed or moved
to the stage that can finish it. See the exit record at the end of this stage.

**Goal:** the policy engine and its semantics, on top of a transport you already trust.
The spec gets frozen here.

- [x] `[!]` Pick `serde_yaml` replacement before writing the loader (it is archived).
      Decided by the Stage 1 spike: **`serde-saphyr`**, `default-features = false`,
      `features = ["deserialize"]`, `include`/`include_fs` permanently off, fallback
      `serde_norway`. See `docs/engineering_decisions/0001-config-format-yaml-serde-saphyr.md`.

### Policy engine

The design changed after most of this was built. See
`docs/engineering_decisions/0023-policy-tier-resolution.md`, which supersedes plan §5 and §5.5.
What the old design called tiers is now: global settings, per-package exceptions, and a
decision vector. What was built and then removed is listed at the end of this section, so
the record of why it went survives the deletion.

- [x] `[!]` Pick `serde_yaml` replacement. `serde-saphyr`, `default-features = false`,
      `features = ["deserialize"]`, `include`/`include_fs` permanently off, fallback
      `serde_norway`. See `docs/engineering_decisions/0001-config-format-yaml-serde-saphyr.md`.
- [x] `[!]` YAML loader with **hard error on unknown keys**. `src/policy.rs`,
      `deny_unknown_fields` on every struct, refused at four depths.
      - [x] Never `#[serde(untagged)]` on a polymorphic field. It refuses a typo'd key but
            names neither the key nor the right line; a hand-written `Deserialize` that
            delegates keeps the diagnosis. Measured in both formats by the spike's `poly`
            binary and again by the loader's own test.
            No polymorphic field survives the redesign, so nothing uses it today. The
            measurement stands for the next one.
- [x] `[!]` `version` field; refuse to start on unrecognized version. Read by a probe
      before the body is parsed, so a version 2 document is refused by its version rather
      than by whichever version 1 key it happens to be missing.
- [x] `[!]` Action lattice: `allow < quarantine < block`. Three values, not four: `warn`
      left when provenance became a recorded attribute rather than an action.
      - [x] `Action::strength` is the **combiner**: the disposition is `max` over the
            decision vector. Under the old short-circuit design no two actions were ever
            combined, so the lattice did no work.
- [x] `[!]` Per-parameter monotonicity declarations. One table, `direction_of`, rather
      than a direction at each use site, so a parameter cannot be compared one way in one
      place and the other way in another. `cooldown_days` higher is stricter, `max_cvss`
      lower is stricter, proved mirror images over every pair of values.
- [x] `[!]` Loosening detection, including the incomparable case. Kept, and now serves the
      `packages` tier alone: an entry may only loosen, so tightening has to be detected to
      refuse it.
      - [x] `Strictness::Unset` for a setting nothing above had set, which is neither
            `Same` nor `NotApplicable`.
- [x] `[!]` N/A handling. **More load-bearing after the redesign, not less.**
      `install_scripts` is a global setting asked of every ecosystem, and Go has no install
      step to ask about, so it reports not-applicable rather than a violation.
      `merge::applies` already computes it and its Go test already covers it; that function
      survives the deletion of the rest of `merge.rs`.
- [x] `[!]` **The decision vector.** `src/policy/decide.rs`. Every check runs and appends
      one result; the disposition is the strongest action in the vector.
      - [x] Four results: `passed`, `failed`, `excepted`, `not_applicable`. Three of the
            four contribute `allow` and are distinguished anyway.
      - [x] `excepted` carries the entry that excused the check, so `exceptions_used`
            names the entries doing work and an entry that never appears is dead.
      - [x] `reasons()` returns the failing checks strongest first, because the one that
            will not lapse is the one to act on.
      - [x] A lapsed exception does not match at all, which is what makes an expiry do
            something.
      - [x] Mutation-checked five ways. The most-specific-wins test did not discriminate
            at first: the narrow entry was written last, so "narrowest wins" and "last
            wins" gave the same answer. It now asserts both orders and a package the
            narrow entry does not name.
      - The short circuit in front of expensive analysis moved to Stage 4, under the
        analysis cost tier: there is no expensive analysis to put it in front of yet.
- [x] An entry that changes nothing is **valid**: it warns at load and `doctor` flags it.
      Almost always a selector that no longer matches what it was written for, but not a
      reason to refuse a policy. Startup, `doctor` and `policy check` read one
      `policy::check::Report`.
- [x] List-valued rules replace rather than union. True by construction: the merge takes
      one side or the other and never combines. No setting is list-valued except
      `cve_ids`, which is a set of exceptions rather than a rule value.
- [x] Golden-file tests. The seven merge fixtures in `tests/fixtures/policy/` were
      deleted with the merge: every one of them was a policy in a schema that no longer
      parses. Recreated against the rendered decision vector:
      `tests/fixtures/explain/decisions.txt`, 22 cases covering every state each check can
      reach, the narrowest entry winning, a lapsed entry, and an exception that shortens a
      wait and not enough. `tests/fixtures/explain/policy.txt` pins `explain --policy`,
      `examples/policy.yaml` included. `BYRLE_BLESS=1` rewrites both.

#### Built, then removed by the redesign

Not failures, and not dead ends either: each was built to the plan as it stood, and three
of them produced findings that outlived the code.

- **The global -> ecosystem merge** (`merge.rs`). There are no per-ecosystem settings, so
  there is nothing to merge. `applies` and `RuleValues` survive; the rest goes.
- **`loosens_global` with required `reason` + `expires`, and its expiry check.** Nothing
  acknowledges, because nothing warns at the ecosystem tier. The finding survives: an
  acknowledgment flag without both fields is worse than no mechanism, since it silences
  the warning and records neither.
- **The floor** (`FloorRules`, `check_floors`, `check_enabled`, the startup failure). Which
  checks may be excepted is fixed by the decision chart rather than configured.
- **`provenance_required`.** Measured at 81% of a real dependency tree lacking provenance
  against 0% carrying an install script, which is what made it a signal rather than a gate.
  Stage 1 already records it.
- **`ScriptDetail` and `ScriptRule`'s hand-written `Deserialize`.** Polymorphic only to
  carry the acknowledgment. A `packages` entry carries its own `reason` and `expires` at
  entry level.
- **`Action::Warn`.**

### The checks

Each is a setting, an exception shape, and an intel source. None exists yet.

- [x] `[!]` `denials`, explicitly forbidden packages. Exact version, no exception.
      Decided in `decide.rs`, turned into a refusal in `policy/enforce.rs`, and enforced by
      the proxy on both paths with `enforce::artifact`:
      `a_denied_version_is_refused_on_a_pinned_fetch_before_the_artifact_is_fetched` and
      `a_denied_version_is_absent_from_the_packument_the_client_receives` in
      `src/proxy.rs`, and `make smoke-npm` step 6 with the real registry.
      - [x] **Matched by parsing the purl, not by comparing the written form.**
            `pkg:npm/%40babel/core@1.0.0` and `pkg:npm/@babel/core@1.0.0` are the same
            package, and the first is what this codebase's own `Display` emits and what
            OSV publishes. String comparison made a denial spelled the canonical way never
            fire, while the same spelling in a `packages` selector matched, because
            `selector::decompose` was already parsing. Denials now use it too.
      - [x] **A denial naming no version does not load.** It would match nothing and read
            as a package that had been dealt with. `PolicyError::DenialNeedsAVersion` says
            what to write instead.
      - [x] **Enforced on a pinned artifact fetch**, verified against the real registry:
            403 with the reason for the denied version, 200 for another version of the
            same package.
      - [x] `[!]` **Resolution-path filtering**, so a refused version is dropped from the
            packument and the resolver picks a clean one. A 200 with fewer versions, never
            a 4xx. Shares one pass with the origin filter, because both remove from the
            same `versions` map and both leave a `dist-tags` entry pointing at nothing.
      - [x] **The throwaway hardcoded block is gone.** `make smoke-npm` 6/6 proves
            interception against a real denial, both halves of decision #4 at once:
            filtered on resolution, 403 on the pinned fetch, artifact never fetched.
- [x] `[!]` Known malware. Not configurable and not exceptable: behaviour, not policy.
      Read from the intel store (`Facts::with_intel`). Verified live against
      registry.npmjs.org: `--hiljson` filtered from its packument and its tarball refused
      403 with `known_malware: reported as malware`, `lodash` served.
      `docs/engineering_decisions/0026-intel-in-decisions.md`.
- [x] `[!]` `cooldown_days`, the age threshold. Produces `quarantine`, which lapses on its
      own, and is a **packument filter** rather than an artifact refusal: Stage 1's
      `npm::filter_unservable_versions` is the mechanism.
      The check is done and tested in `decide.rs`, and `npm::publish_times` supplies the
      fact. Persisting that store across restarts moved to Stage 5, beside the packument
      store it sits next to.
      - [x] **The publish time is not in the document the proxy fetches.** npm sends
            `time` only in the full packument. `npm install` asks for the abbreviated one
            and so does `fetch_and_store`, so `published` is `None` for every record this
            build holds. `decide` treats an unknown publish date as not old enough, which
            is the right direction and makes `cooldown_days` fail every package rather
            than pass it. Held by
            `asking_for_cooldown_on_an_abbreviated_record_fails_every_package`: lodash
            4.17.21, published 2021 and years past any cooldown, quarantines on the
            abbreviated record and passes on the full one.
      - [x] **A cooldown of zero did not turn the check off.** `is_some_and` short
            circuits on a missing publish date, so `cooldown_days: 0`, which is how an
            operator disables the check, still failed every package the registry published
            no time for. Zero days of waiting is satisfied by everything.
      - [x] **A cooldown is enforced on both paths**, verified against the real registry:
            a 10-year cooldown leaves 11 of ms's 32 versions in the packument, and a
            pinned fetch of 2.1.3 answers 403 "held by policy".
      - [x] **An unanswerable check is dropped and reported, never silently passed.**
            `enforce::unenforceable` drops `cooldown_days` when the record cannot answer
            it, and startup says which settings are configured and inert. Without the
            drop, configuring any policy refused every artifact.
      - [x] `[!]` **Fetch the full packument for its `time` map, gated on the policy
            using a cooldown.** `npm::publish_times` parses only the map rather than
            normalising, because building 3,823 records for typescript to read one field
            per version is the part worth not doing. Cached per package, bounded at 1,024.
            The cache is removed: a version published after it was filled had no time, and
            the cooldown was dropped for it. A cooldown policy now asks for the full
            packument on the client's request ([no-metadata-cache](docs/engineering_decisions/0056-no-metadata-cache.md)).
      - [x] **There is no cheaper source.** `?fields=time` returns the whole document
            unchanged and `/<package>/time` is a 404, both checked against
            registry.npmjs.org. Full against abbreviated, measured on eight packages:
            lodash 3.6x, express 2.4x, eslint 1.7x, debug 2.6x, ms 3.1x, @babel/traverse
            1.9x, react 2.4x, typescript 1.8x (8.7 MB to 15.7 MB). The 32 MB packument
            ceiling already allows for that.
      - [x] **Policy filtering was coupled to `BYRLE_REWRITE_ARTIFACTS`.** Filtering a
            refused version is a policy question and repointing artifact URLs is a
            transport one. `0019-enforcement-tiers.md` says rewriting is correctly turned off
            once the proxy terminates TLS, which silently stopped the filtering with it.
            Verified in both modes: 11 of ms's 32 versions survive a 10-year cooldown
            either way.
- [x] `[!]` `kev`. `block` or `allow`. Logic in `decide.rs`; the source is CISA's catalogue,
      loaded as `cisa/kev` ([kev-stream](docs/engineering_decisions/0040-kev-stream.md)).
      CISA's catalogue is ecosystem-agnostic because it has no package identifier at all,
      so `kev` is a property of an **advisory**, not of a package, and the engine reads it
      off `Advisory`.
      - [x] A `cve_ids` exception does not reach the KEV answer. The engine reads the
            advisories as they came, never the filtered list, so a KEV'd advisory needs
            both exceptions to pass: the id for its score, `kev: allow` for its
            exploitation. Excepting by id says an advisory is not reachable from this
            code; it says nothing about whether it is being exploited.
      - [x] An exploited advisory still contributes its score, so excusing one does not
            excuse the other. Both are separate results in the vector.
      - [x] "None at all" and "all of them excused" stay distinct, so an exception that
            never had an exploited advisory to excuse is not recorded as having worked.
      - [x] The source itself: a set lookup over CVE ids the advisory stream produced.
            CISA's catalogue, loaded as `cisa/kev`, marks 13 stored npm records exploited.
            [kev-stream](docs/engineering_decisions/0040-kev-stream.md).
- [x] `[!]` `max_cvss`. A number, not a severity band: bands are not stable across CVSS
      versions, where the same score falls in different ones under v2 and v3. Exceptions
      are per CVE id (`cve_ids`), not per package, which is the only exception keyed by
      something other than the package. Decided in `decide.rs`
      (`the_cvss_threshold_allows_what_is_at_or_below_it`), scored from OSV in `osv.rs`,
      and enforced by the proxy with `enforce::artifact`:
      `an_advisory_over_max_cvss_is_refused_on_a_pinned_fetch` and
      `an_advisory_over_max_cvss_is_filtered_from_the_packument_and_one_at_it_is_not` in
      `src/proxy.rs`. Live: `lodash@4.17.21` refused 403 on `max_cvss`. The unscored
      advisories are the `[?]` item under the intel streams.
- [x] `[!]` `install_scripts`. `block` or `allow`. Global setting, asked of every
      ecosystem, reporting not-applicable where the ecosystem has no install step.
      Not-applicable reaching a proxy path moved to Stage 3, which is where a second
      ecosystem exists to report it for.
      Enforced by the proxy on both paths: `an_install_script_is_refused_on_a_pinned_fetch_under_block`
      and `an_install_script_is_filtered_from_the_packument_under_block_only` in
      `src/proxy.rs`, over esbuild 0.28.2, which carries `hasInstallScript`. Measured to be
      silent in normal operation: 0 of 138 packages in a real `express + eslint` tree
      declare one.

### Package tier

- [x] `[!]` `Denial` type with **no** `expires` field. The field does not exist, so
      `deny_unknown_fields` refuses a denial that carries one: an expiring denial is
      unrepresentable rather than discouraged.
- [x] `[!]` Unified `packages` tier; `exceptions` block removed.
- [x] `[!]` `ecosystem` required on every package selector. Not an `Option` in `Selector`.
- [x] `[!]` Loosening requires `reason` + `expires`; no warning emitted. A warning per
      entry would be noise; a required field cannot be ignored the way a warning can.
- [x] `[!]` `expires` ceiling of 90 days from today, configurable. Both the ceiling and
      the day it counts from are arguments, so `policy check --as-of` can ask what a
      policy would be judged as on another day.
- [x] `[!]` `permanent: true` as explicit alternative, requires `reason`. An entry
      carrying both `expires` and `permanent` is refused.
- [x] `[!]` Specificity as strict subset containment, not a score. The vocabulary is
      restricted at load to keep it decidable: a name is `*`, `prefix*` or a literal, a
      version is exact or absent.
      - [x] `purl` and `name`/`version` canonicalised before comparison, since they denote
            one set through different fields.
- [x] `[!]` Incomparable overlaps and exact duplicates are load-time errors, and separate
      ones: a duplicate is comparable and still wrong.
- [x] `[!]` **An entry that tightens is a load-time error.** The refusal names where a
      stricter rule does belong: the global settings, or `denials` for a single package.
- [x] `[!]` Loosening measured against the **global settings**, not a merge.
- [x] `cve_ids`, the per-CVE exception. The only exception keyed by something other than
      the package. Narrower than raising `max_cvss`, which would apply to every advisory
      the package acquires later.
- [x] `explain` shows the decision vector: every check, its result, and for an `excepted`
      one the entry and expiry that excused it. `explain::decision` takes the policy, and
      `max_cvss` names its advisories from `decide::over_max_cvss`, the split the check
      itself made.
      - [x] **A cooldown exception that let a package through was recorded `pass`.** The flow
            chart has `RECORD_cooldown_EXCEPTED`. `decide` compared only against the wait
            that applied, so `@mycompany/*` with `cooldown_days: 0` never reached
            `exceptions_used`, the audit log or `explain`. It is now `Excepted` when the
            global wait fails and the entry's passes.
      - [x] **`explain`, the audit log and `policy diff` took the verdict from every check,
            unenforced ones included.** With no publish times, `explain` printed
            `verdict: quarantine`, the audit line recorded `quarantine`, and the proxy
            served the package. All three now use `enforce::enforced`, the vector the
            proxy acts on.
- [x] `policy check` flags permanently-shadowed selectors. After load refuses duplicates
      and unordered overlaps, one shape is left: `has_install_scripts: true` and `false`
      entries below an entry that sets neither. Reported as "never wins" when neither
      expires, and "shadowed through <date>" when one does. See
      [policy-check](docs/engineering_decisions/0034-policy-check.md).
- [x] `policy check` lists `permanent: true` entries separately
- [x] `policy check` and `doctor` flag entries that change nothing. `--strict` exits 1 on
      an entry that changes nothing or never wins.
- [x] Tests: a denial cannot be undone by any exception. `Check::exceptable` is false
      for it, and a test puts a matching exception beside a denial and checks both hold.
- [x] Tests: known malware cannot be excepted, whatever the policy file says.
- [x] Shipped config template that loads and passes its own rules. `examples/policy.yaml`,
      checked from both sides: it parses, and it satisfies the package-tier rules.

### `byrle policy diff`

- [x] `[!]` Evaluate two policies against a real package set. `src/policy/diff.rs`,
      `byrle policy diff <from> <to>`.
- [x] `[!]` Pin `--snapshot` so policy changes are not conflated with intel changes.
      `byrle refresh` keeps each snapshot in `BYRLE_SNAPSHOT_DIR`
      (`src/intel/snapshot_dir.rs`, `BYRLE_SNAPSHOT_LIMIT` 30 by default), and
      `policy diff --snapshot <id>` reads one through `SnapshotIntel`
      (`src/intel/snapshot_intel.rs`) instead of Postgres. See
      `docs/engineering_decisions/0036-snapshot-identity.md`.
- [x] `policy diff --snapshot` peaked at 468 MB for npm, where Postgres took 28 MB. Rows are
      now decoded one at a time and only the audit log's packages are kept: 103 MB. See
      docs/engineering_decisions/0036-snapshot-identity.md.
- [x] `[!]` Package set from lockfiles **and** from the audit log. The audit log is read
      (`audit::packages`): a `pinned` line lists one version, a `resolution` line lists
      every version it removed. `--lockfile <path>`, repeatable, adds each lockfile's
      registry versions (`src/lockfile.rs`): `package-lock.json`, `npm-shrinkwrap.json`,
      `yarn.lock` v1, `pnpm-lock.yaml` 9 and `bun.lock`. See
      `docs/engineering_decisions/0037-policy-diff-lockfiles.md`.
- [x] `[!]` Report transitions both directions, grouped with counts. **Compares decision
      vectors, not verdicts.** Two policies can both answer `block` for different reasons,
      and comparing verdicts reports no change there. Held by
      `two_policies_that_both_block_for_different_reasons_still_show_the_move`.
- [x] `[!]` Nonzero exit on any loosening transition (CI gate). The exit code is the OR of
      1 for a loosening and 2 for a tightening, and 4 alone for an error. Verified: 0, 1, 2,
      3 and 4 live. See `docs/engineering_decisions/0038-policy-diff-dates-and-exit-bits.md`.
      - [x] **A check that stops being enforced is a loosening.** The written policy did
            not loosen, but the package now installs. The gate exists to stop a change
            slipping something through, so that is what it reports.
      - [x] **Incomparable fails the gate too.** §5.5 is fail loud when tightening cannot
            be proven, and a diff that cannot be decided is that case.
      - [x] Reuses `Strictness` and the `allow < quarantine < block` lattice rather than
            inventing a second notion of looser.
- [x] `--as-of <date>` for time-dependent verdicts. Verified to change the answer: with
      cooldowns straddling ms's age, 1 package moves today and 5 by 2027-06-01. Replaced by
      `--from-date` and `--to-date`, one per policy, each `YYYY-MM-DD` or `+<days>d`.
- [x] Scheduled-job recipe: `policy diff policy.yaml policy.yaml --to-date +30d`. Exit 2 is
      an entry lapsing, 1 a package passing its cooldown. Live: an entry expiring
      2026-09-30 tightened `@babel/helper-validator-identifier`, exit 2.
- [x] A packument that could not be read was skipped with a message and not counted, so a
      run where every read failed printed `0 packages evaluated`, `nothing moved`, and exited
      0. Seen with `BYRLE_UPSTREAM` set to `nope`, `ftp://x` and `http://`. Now a failed
      read, a 404 included, is counted and ORs 4 into the exit, and so does a run that judged
      none of the versions listed: exit 4 for `nope`. Publish times that cannot be read count
      the same, and `explain` exits 1 for them.
- [x] `BYRLE_UPSTREAM` was read as text. `policy diff` and `explain` sent every request
      to `nope`, and the proxy panicked on it, exit 101. `env::Env::upstream` now refuses a
      value that is not an http or https URL with a host: exit 2, and 4 for `policy diff`.

### Intel — advisory streams
- [x] `[!]` **Verify each stream's data license before implementing it.** Done for every
      stream in the plan, and for Datadog, which is Apache-2.0. Aikido needs a commercial
      account and is deferred to post-v1.
      `docs/engineering_decisions/0024-advisory-stream-licences.md`.
      - [x] **OSV's per-source licences read, 2026-09-13**, at
            <https://google.github.io/osv.dev/data/>. All 17 native sources are permissive.
            Four reach npm. OpenSSF Malicious Packages (Apache-2.0, `MAL-`) and GitHub
            Advisory Database (CC-BY-4.0, `GHSA-`) are 228,949 of the 228,951 npm
            advisories measured, and the other 2 are below. **For npm, attribution is owed
            on GHSA text and nothing else that is stored.** Ubuntu's CC-BY-SA-4.0 is the only share-alike term and is
            an OS source, so it cannot reach an npm verdict; revisit if a Linux-
            distribution ecosystem is ever added.
      - [x] **OSV records carry no licence field**, checked against a live record. OSV
            aggregates, so the terms are whichever source produced the record and the id
            prefix is the only hint: `GHSA-` is CC-BY-4.0 and needs attribution, `MAL-` is
            unstated. We redistribute nothing, so what attaches is attribution in what we
            **display**: a verdict quoting a GHSA summary is quoting CC-BY-4.0 text.
      - [x] GitHub Advisory data is CC-BY-4.0, attribution required.
      - [x] **OSSF Malicious Packages and CISA KEV read by a person, 2026-09-13.** OSSF is
            Apache-2.0 on the data and not only the tooling, which settles the `MAL-`
            records and clears the first stream in the build order. CISA KEV is CC0 1.0,
            an explicit dedication rather than the 17 USC 105 inference recorded before,
            and owes no attribution.
      - [x] The 2 npm advisories that are neither `MAL-` nor `GHSA-`, read 2026-09-15.
            `EEF-CVE-2026-56812` is from the Erlang Ecosystem Foundation CNA (CC-BY-4.0),
            and `GSD-2022-1000008` from the Global Security Database (CC0 1.0). Both are
            skipped. The EEF record's npm `phoenix` ranges are the same as
            `GHSA-63mc-hw7g-86rr`'s, which is loaded. The GSD record lists `faker.js` with
            no version or range, so it would store nothing; `GHSA-5w9c-rv96-fr7g` lists
            `faker` 6.6.6.
      - [x] The prefix-to-licence mapping is npm-only. npm's four prefixes are four
            sources: `MAL-`, `GHSA-`, `EEF-` and `GSD-`. No code decides an obligation from
            a prefix: `osv::parse` reads `MAL-` and `GHSA-` records and skips the rest.
      - [x] **NVD is public domain, 2026-09-13.** It compiles from other sources and
            asserts no licence of its own. What we take from it is CVSS scores, which are
            NIST's own analysis rather than text carried from a source.
      - [x] **Aikido Intel requires a commercial account**, 2026-09-13. Its public
            endpoint returned an empty body because there is no unauthenticated access to
            have. Deferred to post-v1; see below. Every stream that remains in the plan is
            now licence-cleared.
- [x] **Measured what each stream is worth**, which reorders the plan's list.
      - [x] **The npm advisory database is a malware database.** Of 228,951 npm advisories
            in OSV, 221,548 (96.8%) are `MAL-` records and 7,401 are `GHSA-`. So
            `known_malware` has 221,548 records to match against and `max_cvss` has 6,041,
            two orders of magnitude apart. The plan lists OSV first for coverage; the
            stronger reason is that it is the malware feed.
      - [x] **KEV has no package identifier**, across all 1,709 entries, and is operating
            systems and appliances: Microsoft 388, Cisco 97, Apple 94. It can never
            originate a finding, only escalate a CVE another stream found, so it is
            `enrich` like NVD. Type-enforced in `src/intel.rs`: `EnrichStream` returns
            `Enrichment`, which has no conversion to `Finding`.
      - [x] **13 npm CVE ids appear in KEV**, out of 6,032. The check is still worth
            having, because it is a set lookup over ids the CVE step already produced, but
            it goes last.
- [x] `[!]` Advisory stream interface (fetch / refresh / normalize). `src/intel/stream.rs`
      declares one `Stream` per stream in `ALL`, holding source, stream name, URL, byte
      ceiling, `Requirement`, `Grant`s and a `parse` shim returning `Parsed { payload, tally }`.
      `Payload::Advisories` encodes through `load::encode` and `Payload::Exploited` through
      `load::encode_exploited`. `byrle refresh` loops over `ALL`, and `intel::capabilities_of`
      reads the grants rather than matching on stream names, so neither holds a per-stream
      branch. Fetching stays in `byrle refresh`: a fetch is network I/O, and everything a
      descriptor holds is decidable from the bytes.
      Mirroring is not part of this item; it is tracked under "Local mirrors for all streams"
      below.
- [x] `[!]` Per-ecosystem capability matrix: `match` / `enrich` / `malware` (`src/intel.rs`,
      `Capabilities::grant` / `has` / `providers`). A grant is per stream per ecosystem, so
      NVD can hold `match` for Maven and only `enrich` for npm.
- [x] `[!]` Type-enforce that `enrich` records cannot originate a finding. `Finding` and
      `Enrichment` are separate types with no conversion between them, and `EnrichStream`
      returns the second. A `compile_fail` doctest holds the property; adding
      `From<Enrichment> for Finding` makes it fail.
- [x] `[!]` `malware` capability gated separately. `Capability::Malware` is not implied by
      `Match`, and `MalwareStream` is its own trait returning `bool` rather than a finding.
- [x] Startup warning + `doctor` check: ecosystem enabled with no `match`-capable stream.
      `intel::capabilities_of` declares `osv/npm` (match, malware) and `cisa/kev` (enrich),
      keyed by the stream a snapshot records, and `LoadedSnapshot::gaps` checks every
      served ecosystem (now each row of `ecosystem::TABLE`). Warned at startup and by `doctor`. No refresh writes a snapshot with
      a gap today. [nvd-role-and-stream-capabilities](docs/engineering_decisions/0008-nvd-role-and-stream-capabilities.md).
- [x] `[?]` Decide whether an ecosystem with `match` but no `malware` stream is also a
      startup warning. Decided 2026-09-15: yes. `LoadedSnapshot::gaps` reports `match` gaps
      then `malware` gaps, at startup and in `doctor`. `known_malware` is the one check with
      no exception, and it never fires without a `malware` stream.
- [x] Explicit severity precedence config (enrich may escalate `max_cvss`, never originate).
      Settled as a rule rather than config: an enrichment may raise a score and may set
      `exploited`, never the reverse, so the result does not depend on the order streams
      are read in. `Score` records which stream supplied it, for `explain` only.
- [x] Bridge `intel::Finding` to `policy::decide::Advisory`. `Facts::with_intel` groups the
      stored `Record`s by advisory id into one `Advisory` carrying `sources`, every stream
      that reported it, sorted and once each. Two signal streams holding one advisory is
      corroboration, not two vulnerabilities.
      `PackageIntel::for_version` keyed its dedupe on the advisory id alone, which was the
      same key while every stream used its own id space. With `github/npm` publishing the
      `GHSA-` ids OSV imports, the second stream's record was dropped at lookup and never
      reached the decision vector. It now keys on `(source, advisory_id)`.
      Where streams disagree on a score the highest stands, the direction `max_cvss` reads.
      Exploitation from either stream marks the advisory. Held by
      `two_streams_reporting_one_advisory_are_one_advisory_naming_both`.
- [x] `[!]` Common advisory record schema with alias set (CVE, GHSA, OSV, MAL IDs). One
      `advisory` row per `publisher_id` whatever the source, with its other ids in
      `advisory_alias` (`migrations/0001_intel.sql`), read back as `store::Record`: id,
      aliases, source, score, band, exploited, malware. OSV's `MAL-` and `GHSA-` records and
      Datadog's records are stored in it. KEV marks a row exploited by its id or an alias
      (`migrations/0003_exploited.sql`).
      [osv-malware-load](docs/engineering_decisions/0027-osv-malware-load.md),
      [alias-matching](docs/engineering_decisions/0039-alias-matching.md).
- [x] `[!]` OSV.dev stream, lookup by PURL. npm `MAL-` and `GHSA-` records parse
      (`src/intel/osv.rs`) and load (`PgIntel::replace_source`): all 221,217 non-withdrawn
      `MAL-` and all 7,052 `GHSA-`, with 10,357 range rows evaluated at lookup
      (`src/intel/range.rs`). `byrle refresh` fetches and loads them.
      `docs/engineering_decisions/0027-osv-malware-load.md`,
      `docs/engineering_decisions/0029-osv-ranges-and-scores.md`.
      - [x] 24 `GHSA-` records stored nothing and 4 stored part: their ranges held versions
            such as `13.0` and `2026.04.1`. `range::padded` reads them as osv.dev does,
            `13.0.0` and `2026.4.1`, and they are stored padded: nothing storable 24 to 0,
            ranges 10,326 to 10,357. None is a published version.
      - [x] A packument version that is not SemVer is in no range. None was seen: 0 in 103
            packages. `3.0.0rc1` is `express`'s tarball name; its packument lists `3.0.0-rc1`.
- [x] `[!]` Choose the OSV fetch: `npm/all.zip`, read from memory with `zip` (`deflate-flate2`
      only). 228,951 single-record GETs was the alternative. `npm/modified_id.csv`, which
      lists every record's modified time, is left for an incremental refresh.
- [x] `[!]` `byrle refresh`: fetch, parse, `replace_source`, snapshot id from the bundle.
      Live against Postgres 17: 220,684 advisories and 232,677 affected rows in 46.6s on a
      debug build. A second run upserts the same snapshot id.
- [x] `[!]` Wire the intel store into `Facts` (`known_malware`, `Intel::Consulted`) in the
      proxy, `explain` and `policy diff`. One `Intel::package` query per package.
      `enforce::artifact` and `enforce::unenforceable` take the intel state from the caller.
- [x] `[!]` `Advisory::cvss` is `f64`, so an unscored advisory is left out of `advisories`.
      Decided 2026-09-15:
      - [x] A record with no CVSS vector is scored at the top of its `database_specific`
            severity band: LOW 3.9, MODERATE 6.9, HIGH 8.9, CRITICAL 10.0. 689 npm `GHSA-`
            records, none in the KEV catalogue. The band is stored (`advisory.severity_band`,
            rows format 2) and `explain` prints `8.9 from band HIGH`. A vector that does not
            parse is not replaced by the band.
            [osv-ranges-and-scores](docs/engineering_decisions/0029-osv-ranges-and-scores.md).
      - [x] A non-malware advisory with no score at all is ingested with `cvss` NULL and
            refused by `max_cvss` until a policy entry gives it a score. The override key is
            added to policy `version: 1`, which the user unfroze for it since nothing is
            deployed. 0 npm records need one today. `kev` reads exploitation whatever the score.
            `Advisory::cvss` is `Option<f64>`. The key is `advisory_scores`, matched by id or
            alias, used only while the advisory has no stored score, and lapsed on `expires`.
            `explain` prints `GHSA-... unscored` and `7.5 from advisory_scores[0]`.
            [osv-ranges-and-scores](docs/engineering_decisions/0029-osv-ranges-and-scores.md).
- [x] `explain --policy` reported `kev` and `max_cvss` as enforced once the store answered.
      `max_cvss` now has 6,340 scored records to read. `kev` is reported
      `unenforced, no exploitation stream`, in `explain --policy` and in every decision.
- [x] `cve_ids` names a CVE, and OSV stores a GitHub advisory under its `GHSA-` id.
      `Advisory::is_named` matches the id or any alias. 5,972 of 7,052 `GHSA-` records carry
      a CVE alias.
- [x] `explain` printed every scored advisory against the version under a failed
      `max_cvss`, including ones under the threshold and ones a `cve_ids` exception excused.
      Live: `lodash@4.17.21` with `max_cvss: 7.0` and `cve_ids: [CVE-2021-23337]` printed
      `GHSA-f23m-r3pf-42rh 6.5, GHSA-r5fr-rjxr-66jc 8.1, GHSA-xxjr-mmjv-4gpg 7.9`, and only
      the 7.9 blocked it. It now prints the advisories over the threshold that count, then
      the ones the entry excused.
- [x] The snapshot id hashes the bundle bytes only. The malware-only loader and this one
      stored different rows from the same bundle under the same id,
      `sha256:cf3822e6036d97297ed303a25fd3330eab20d13671495aea49b5c435f0c3392f`.
      The id is now a hash over every source's stored rows (`load::encode`,
      `load::snapshot_id`, `intel_source`). Live: two refreshes of one bundle recorded
      `sha256:225131ada035512e110d0c18f027cb1832a200dfc231df294931e518d36c40b9` and one
      `intel_snapshot` row. See `docs/engineering_decisions/0036-snapshot-identity.md`.
- [x] `[!]` Alias reconciliation. Aliases are matched, and records are not merged.
      `Finding` carries its aliases and `enriched_by` applies an enrichment naming the id or
      any alias, so a KEV entry keyed on a CVE reaches the `GHSA-` record carrying it:
      `a_kev_entry_reaches_an_osv_finding_through_its_alias_and_only_through_it`.
      `intel::is_named` is the one match, also used by `vuln_advisory_ids` exceptions.
      Merging was dropped: 31 groups of stored npm records share ids by aliases, and
      GitHub links a fix bypass to the advisory it bypasses that way, as separate bugs with
      separate fixed versions (lodash `GHSA-xxjr-mmjv-4gpg` and `GHSA-f23m-r3pf-42rh`). One
      vulnerability never fires three rules: `decide` gives each check one result.
      [alias-matching](docs/engineering_decisions/0039-alias-matching.md).
- [x] `[!]` GitHub Advisory stream (GraphQL, token auth), loaded as `github/npm`. OSV and
      GitHub are both **signal streams**: each is checked independently, each records what it holds, and the full set
      is judged once at `Evaluate_Decision_Vector`. Two streams reporting one vulnerability is
      corroboration, which is what `datadog/npm` already does beside `osv/npm`.
      Overlap measured 2026-09-16: 7,056 not-withdrawn npm advisories on GitHub, 7,055 in the
      bundle, 7,053 in both, 3 GitHub only, 2 OSV only. `GHSA-4j66-8f4r-3pjx` is withdrawn on
      GitHub and live in OSV's bundle.
      Live: all 7,056 stored under source `github`, beside 228,330 `osv` and 48,316
      `datadog` rows, and all three advisories OSV lacks are among them.
      [github-advisory-signal-stream](docs/engineering_decisions/0045-github-advisory-signal-stream.md).
      - [x] `UNIQUE (source, publisher_id)` in place of the global unique on `publisher_id`,
            migration 0006. GitHub publishes the same `GHSA-` ids OSV imports, so the second
            stream to load one failed. `PgIntel::replace` already read keys back per source,
            so the migration was the whole change.
      - [x] `Stream` gains a `transport`: GHSA is a POST with `Authorization: bearer` and
            cursor pagination, where `fetch` is one unauthenticated GET. `fetch_graphql`
            concatenates the pages into one JSON array, so `parse: fn(&[u8])` is unchanged
            and `ceiling` bounds the whole array.
      - [x] The token in `src/env.rs` as `env::GITHUB_TOKEN`, with
            `tests/fixtures/cli/help.txt` regenerated. The stream is `Optional`: without a
            token the other three still load and the refresh exits 1.
      - [x] Severity band for the advisories with no CVSS score, through `osv::band_ceiling`,
            so both streams score one advisory alike. GitHub writes `0.0` for an advisory it
            has not scored, which is not a CVSS 0.0.
      - [x] **Exclusive lower bounds.** `Interval.introduced: Option<V>` became
            `start: Start<V>`, `First` / `Introduced(v)` / `After(v)`, mirroring `End`, so an
            excluded bound with no version is unrepresentable rather than refused at runtime.
            `contains` asks `v > from` for `After`. Migration 0007 adds
            `advisory_range.introduced_excluded`, a CHECK that an excluded bound names a
            version, and the column joins the uniqueness index: `>= 1.0.0, < 2.0.0` and
            `> 1.0.0, < 2.0.0` are different intervals.
            Held by `an_excluded_lower_bound_does_not_cover_its_own_version`.
- [x] OSSF Malicious Packages stream (licence-cleared: Apache-2.0). Loaded as `osv/npm`: OSV
      imports the repository, and all 221,217 non-withdrawn `MAL-` records in `npm/all.zip`
      (2026-09-13) give it as `affected[].database_specific.source`, such as
      `https://github.com/ossf/malicious-packages/blob/main/osv/malicious/npm/cxp-jquery/MAL-2021-1.json`.
      The repository's copy of `MAL-2021-1` has the same id, origins and `modified`; OSV adds
      `purl` and `source`. No separate stream. [advisory-stream-licences](docs/engineering_decisions/0024-advisory-stream-licences.md).
- [x] Datadog malicious-packages (licence-cleared: Apache-2.0). Not ingested by OSSF: no
      `MAL-` record lists it as an origin. Every npm manifest entry is loaded as one
      `DATADOG-npm-<name>` malware record, source `datadog`, stream `datadog/npm` (`match`,
      `malware` for npm), beside OSV's records. `byrle refresh` prints each package Datadog
      flags at every version and OSV's malware records only at some. A failed fetch keeps the
      last Datadog load and exits 1. [datadog-stream](docs/engineering_decisions/0041-datadog-stream.md),
      [advisory-stream-licences](docs/engineering_decisions/0024-advisory-stream-licences.md).
- [x] CISA KEV stream (licence-cleared: CC0 1.0, nothing owed). `enrich`-only, joined on
      exact CVE ID or an alias. Source `cisa/kev` in `exploited_cve`, loaded by `byrle
      refresh` in the same transaction as OSV; a failed fetch keeps the last KEV load and
      exits 1; kept snapshot files carry the rows as `byrle intel exploited 1`. Loaded
      2026-09-15: 1,710 CVE ids mark 13 stored npm `GHSA-` records exploited, all 13 scored.
      [kev-stream](docs/engineering_decisions/0040-kev-stream.md).
      - [x] `explain --policy` reads whether `cisa/kev` is loaded from the newest snapshot's
            streams, and `PgIntel::package` from `intel_source`. A refresh records a stream
            for every source it loads, so both agree today. Read one of them for both.
            Sources: `LoadedSnapshot` carries them (`/-/byrle/ready` too) and
            `exploitation_loaded` reads them for `explain --policy` and `SnapshotIntel`. A
            kept snapshot records no streams. [kev-stream](docs/engineering_decisions/0040-kev-stream.md).
- [x] Withdrawal propagation. A full load replaces every row a source held, so a withdrawn
      or deleted record is gone after the next load (`a_refresh_replaces_what_the_source_held`).
      Every stream loads in full and none loads incrementally, so there is nothing further to
      do. An incremental refresh would have to delete withdrawn ids itself, and gets this item
      back if one is ever built.
      Upstream propagation is a separate matter and is measured: `GHSA-4j66-8f4r-3pjx` is
      withdrawn on GitHub and live in OSV's bundle, which the two streams now show side by
      side.

### Intel storage
- [x] **Decided: sqlx over Postgres, no ORM.**
      `docs/engineering_decisions/0025-storage-sqlx-postgres.md`. SeaORM's stated justification
      was one codebase for two backends and there is one backend; it is built on sqlx, so
      dropping it removes a dependency rather than swapping one.
- [x] `[!]` Lookup path as `sqlx::query_as!`, checked against the real schema at compile
      time. `PgIntel::lookup` and `PgIntel::snapshot` in `src/intel/postgres.rs`.
- [x] `[!]` Migrations as plain `.sql` under `sqlx::migrate!`. `migrations/0001_intel.sql`.
- [x] `[!]` `cargo sqlx prepare` writes `.sqlx/`, checked in, so a contributor builds with
      no database. `make sqlx-prepare` wraps it. `env -u DATABASE_URL cargo build` succeeds.
- [x] `[!]` CI runs `cargo sqlx prepare --check` so the offline cache cannot drift from the
      migrations. A stale cache must be a CI failure, not a runtime surprise.
      `.github/workflows/ci.yml` runs it as the `sqlx` job, beside `make lint` and `make test`.
      Each job is one `make` target, so what CI checks is what a contributor runs.
      `make sqlx-prepare` starts its own Postgres, so the workflow has no `services:` block.
      `sqlx-cli`'s pin moved to `scripts/make/lib/sqlx-cli.sh`, which `dev-setup.sh` and the
      workflow both call, rather than being written a second time in the YAML.
      `make coverage`, `make verify`, `make test-integration`, `make mutants` and `make sast`
      are not gated; [ci-gates](docs/engineering_decisions/0044-ci-gates.md) says why, and says
      what is still unproven until the first push.
- [x] Add sqlx to `Cargo.toml` and run it through `make check-deps`. Held at 0.8, with
      RUSTSEC-2023-0071 ignored only while `rsa` is not compiled:
      `docs/engineering_decisions/0028-sqlx-0-8-and-rsa-advisory.md`.
- [x] `sqlx-cli` goes in `scripts/make/dev-setup.sh`, not an ad-hoc `cargo install`.
      Pinned to 0.8. An installed CLI of another minor is replaced.
- [x] `[!]` Repository trait in front of storage. Justified by test isolation now, not
      portability: the 95% unit floor excludes corpus and live tests, so everything above
      the storage seam has to be testable with no database. `Intel` in `src/intel/store.rs`.
- [x] `[!]` `make test-integration`: start a Postgres container, run the tests that need
      a database, tear it down. Thin wrapper around `scripts/make/test-integration.sh` per
      CLAUDE.md. 9 tests.
- [x] `scripts/make/test-integration.sh` and `scripts/make/sqlx-prepare.sh` wait on
      `pg_isready`, which answers during initdb's temporary server, before the real one
      accepts connections. Both failed on 2026-09-13 with `expected to read 5 bytes, got 0
      bytes at EOF` and passed on rerun. It will be a CI flake.
      Fixed 2026-09-14: both source `scripts/make/lib/postgres.sh`, which runs
      `pg_isready -h 127.0.0.1`. Measured on one container start: the socket check passed at
      643 ms while TCP got `no response`, and TCP passed at 868 ms, after the temporary
      server shut down.
- [x] `the_only_4xx_this_proxy_produces_is_a_policy_refusal` (`src/proxy.rs`) binds a port,
      drops the listener and expects the port to refuse connections. Failed once on
      2026-09-14 while coverage, lint, kani and the integration tests ran at once, and
      passed 3 of 3 alone. Another process can take the freed port. It will be a CI flake.
      Fixed: it and the two other tests that freed a port use
      `util::test_support::closing_server`, which keeps the port bound and closes each
      connection unanswered.
- [x] `src/intel/postgres.rs` joins the live-test exclusion. Decided 2026-09-16: it speaks to
      a real database and nothing else, its tests are `tests/postgres.rs` under
      `make test-integration`, and CLAUDE.md excludes live tests from the floor. It had grown
      to 290 lines at 0%. `scripts/make/coverage.sh` ignores it for the floor and prints its
      figure beside `main.rs`, so it is visible rather than excluded quietly. The floor reads
      98.30% lines without it.
- [x] `[!]` Tests that do not need a database must not require the container. Without
      `BYRLE_TEST_DATABASE_URL`, `tests/postgres.rs` returns early from every test.
- [x] `[!]` Bulk refresh via `COPY FROM STDIN` (`PgCopyIn`). CSV rather than binary; see
      `docs/engineering_decisions/0027-osv-malware-load.md`.
- [x] `[!]` Atomic refresh. One source's rows are deleted and copied in one transaction
      rather than a temp-table swap. `a_failed_refresh_leaves_the_previous_load_in_place`,
      mutation-tested.
- [x] `[!]` Cold start fails closed with **503, never 403** + readiness endpoint with %.
      503 is built: a store with no snapshot, or one that errors, answers 503 on both paths.
      `GET /-/byrle/ready` answers 503 in exactly those cases and reports the snapshot and
      each stream's digest. No percentage: a refresh is one transaction, so there is no
      partial load to measure. See
      [readiness-endpoint](docs/engineering_decisions/0035-readiness-endpoint.md).

### Carried from Stage 1

Findings Stage 1 recorded as notes on completed work, which name the decision layer as
where they get resolved.

- [x] A document that does not normalise is no longer rewritten either, since the
      URLs come from the records. Without records there is nothing to gate on
      anyway, and it is logged `UNINSPECTED`, but it does mean an unmodellable
      document loses artifact visibility as well as metadata.
      Accepted 2026-09-16: this is the behaviour the decision layer wants. Rewriting a
      document the engine cannot read would point artifacts at a proxy that has no records
      to judge them by, which is visibility without enforcement. `UNINSPECTED` is the
      report, and the item below counts how often it fires.
- [x] Forwarding a packument unrewritten now means every artifact for that package
      is fetched wherever the document says, which for pnpm and yarn is not through
      the proxy. Every such path logs `UNINSPECTED`: unreadable client encodings, no
      `Host` and no configured base, over the size cap, undecodable, unnormalizable,
      unserializable, and per-version artifacts on another origin. Stage 1 forwards
      in all of them. **Stage 2 has to decide whether that stays acceptable.**
      Decided 2026-09-16: it stays, and rewriting is not the mechanism that fixes it.
      `0019-enforcement-tiers.md` already records that URL rewriting is turned off once the
      proxy terminates TLS, which is the recommended deployment, so a decision layer
      resting on rewriting would rest on the tier nobody is told to run. Tier 4 and 5 in
      Stage 5 are where an artifact is reached whatever the document says.
      What this stage owes is that a forward is never silent, and it is not: every path
      above logs `UNINSPECTED`, and `doctor` warns on each setting that reduces coverage.

### Deferral status codes

Moved from Stage 1, where the client behaviour was measured but nothing could produce
a deferral: there was no mirror to warm and nothing analysing. See
`docs/engineering_decisions/0021-deferral-status-codes.md`.

503 is the only one of the three this stage could give a cause, and it has one. Everything
that shapes a **429** moved to Stage 4 with the code itself: which code each client is
given, the bounded wait bun needs, the machine-readable reason and digest, and logging
whether a client returned inside the window. None of them can be settled before something
defers.

- [x] `[!]` Implement 503. Carried from Stage 1, where the split was decided (**502**
      upstream unreachable or malformed, **503** we are not ready, **429** this one
      artifact is under analysis) and only 502 could be built: there was no mirror to warm
      and nothing analysing, so implementing either of the others meant inventing the
      trigger. The intel store gave 503 a cause. 429 moved to Stage 4, under the analysis
      cost tier, which is the detector that holds an artifact long enough to defer one.
      - [x] 503 when the intel store holds no snapshot or errors, on the packument and the
            artifact path, with nothing fetched:
            `a_store_that_cannot_answer_is_a_503_on_both_paths_and_nothing_is_fetched`. The
            body is plain text and there is no `Retry-After`.
            [intel-in-decisions](docs/engineering_decisions/0026-intel-in-decisions.md).
### Observability
- [x] `[!]` Ingestion history log for auditing: every time a vulnerability or malware feed is
      ingested, append an entry. Requested 2026-09-15. `intel_ingestion` (migration 0004)
      gets one row per stream per refresh, never updated or pruned: source, stream, bundle
      sha256, etag and `last-modified`, rows digest, snapshot, when, and the error for a
      stream that did not load. Loaded streams are written in the load's transaction; a
      refresh that loaded nothing writes its streams in their own. `byrle intel history
      [--limit N]` prints them newest first. [ingestion-history](docs/engineering_decisions/0042-ingestion-history.md).
- [x] `[!]` JSON Lines audit log: `src/audit.rs`, `BYRLE_AUDIT_LOG`. A separate sink,
      not a tracing layer: tracing output is diagnostic and free to change shape, this is
      what `policy diff` parses.
      - [x] **The unit is a request, not a version.** A packument request evaluates every
            version, and typescript has 3,823. A resolution event names the versions it
            removed and the checks that removed them; per-version reasoning is `explain`.
      - [x] **Allowed decisions are recorded too.** A log holding only refusals cannot
            answer "was this ever evaluated", which is what `policy diff` needs a package
            set for.
      - [x] **Unenforceable checks are named**, so an unenforced `cooldown_days` does not
            read as a passed one.
      - [x] **`intel_snapshot` names the snapshot a decision was reached against**, and is
            absent when no store was consulted.
      - [x] Serialised from `Decision`, not from the refusal message, so the record and
            the text the client reads cannot drift.
      - [x] A write failure warns once and never fails an install. Refusing to open at
            startup is different: an operator who asked for a log and silently did not get
            one would believe decisions were being recorded.
- [x] `[!]` `byrle explain --policy`. Settings as loaded, plus which checks can fire.
      A check that is off and a check with no fact source are different states, and
      reading the file cannot tell them apart.
- [x] `[!]` `byrle explain <purl>`. The whole decision vector, not the verdict alone:
      a refusal naming only the strongest reason hides that two others fired and that a
      third was never asked. Five states, none collapsed into another: `pass`, `FAIL`,
      `excepted`, `n/a`, `unenforced`.
      - [x] Asks the same engine the proxy does, so explain and a refusal cannot disagree.
      - [x] Fetches from the upstream registry, not through a running proxy. Explain is a
            question about the policy, and needing the proxy up to ask it is the wrong
            dependency.
      - [x] **`Facts::intel` records whether a stream was asked at all.** An empty
            advisory list with `known_malware` false meant two different things: a package
            nothing is known against, or a build with nothing to ask. `explain` showed
            `known_malware`, `kev` and `max_cvss` as `pass` while `explain --policy` said
            they were unenforced. They now report `unenforced` everywhere, the audit log
            included.

**Exit:** a real package blocked for a real reason, with `explain` naming the rule that
fired; npm enforcing against OSV with a real policy file; `explain` correct across every
merge and loosening case in all tiers; policy schema declared frozen.

| Exit clause | State, 2026-09-13 |
|---|---|
| a real package blocked for a real reason, `explain` naming the rule | done: `lodash@4.17.21` refused on `max_cvss`, `--hiljson@0.0.1-security` on `known_malware`, both live |
| npm enforcing against OSV with a real policy file | done: live against the full `npm/all.zip` load |
| `explain` correct across every merge and loosening case | done: `tests/fixtures/explain/decisions.txt`, 22 cases. "Merge" now means global settings and the narrowest matching `packages` entry: there is no per-ecosystem tier |
| policy schema declared frozen | done: `docs/engineering_decisions/0030-policy-schema-v1-frozen.md`, held by `the_version_1_key_set_is_closed` |

**Met, 2026-09-16.** Re-verified live against the store as it stands, four streams and
migrations 0006 and 0007, rather than on the 2026-09-13 table above:

```text
pkg:npm/lodash@4.17.21          max_cvss        FAIL block  over max_cvss 6.9: GHSA-r5fr-rjxr-66jc 8.1, GHSA-xxjr-mmjv-4gpg 7.9
pkg:npm/--hiljson@0.0.1-security known_malware  FAIL block  reported as malware; this has no exception
pkg:npm/vant@2.13.3             known_malware   FAIL block  reported as malware; this has no exception
                                install_scripts FAIL block  declares an install script
```

Every item this stage held is closed or in the stage that can finish it. Nothing was
deleted: what moved says where it went and why, and the receiving item says where it came
from. The four the stage decided rather than built are the two `UNINSPECTED` notes, the
`postgres.rs` coverage exclusion, and withdrawal propagation.

| Moved to | What |
|---|---|
| Stage 3 | `byrle status`, range resolution and the install-script count that waits on it, not-applicable reaching a proxy path |
| Stage 4 | 429 and everything that shapes one: per-client code, bounded wait, machine-readable reason, deferral logging |
| Stage 5 | local mirrors, query-on-clean, sqlx 0.9, CI lockfile verification, persisting the publish-time store |
| Stage 7 | stream authoring guide |
| Deferred | five items needing a policy surface beyond frozen v1, and NVD |

---

## Stage 3 — Second ecosystem (PyPI)

**Status: closed 2026-10-01.** Exit met: PyPI enforcing, the adapter interface
extracted from two working implementations and documented, and npm passing every Stage 1
and Stage 2 test. Every item closed or moved.

**Goal:** **extract** the adapter interface, using npm and PyPI as the two shapes to
design against. The interface is an output of this stage, not an input. If PyPI forces
changes to the core, that is the finding — make it now, not after five adapters exist.

- [x] Defer: single binary vs. workspace crates. Decided 2026-09-20: one library crate and
      one binary ([one-crate](docs/engineering_decisions/0058-one-crate.md)). The adapter
      interface is four exhaustive `match`es over `Ecosystem`, so a crate per ecosystem
      would need dependency edges in both directions, and an incremental rebuild is 2.8s,
      so there is no build time to buy back.
- [x] Provenance and attestation fetching for PyPI, which has its own metadata shape.
      PEP 740 puts the bundle's URL in the index itself, `provenance` in the JSON form and
      `data-provenance` in the HTML one, so reading it costs no request. It fills
      `record::Provenance::attestation_url`, the field npm's `dist.attestations.url`
      fills, and the proxy counts them per document: `provenance_files_listed=12` for
      `attrs` on a real run
      ([pypi-provenance](docs/engineering_decisions/0061-pypi-provenance.md)).
      Fetching the bundle is Stage 4's provenance item: the publisher identity and the
      predicate type are inside it, and it needs sigstore to mean anything.
- [x] `[!]` PEP 503 simple-index transport, written concretely first. `src/ecosystem/pypi/` reads
      PEP 691 JSON: name normalisation, the index URL, and one project's files with version,
      kind, hash, upload time and yank state. Standalone on purpose, sharing nothing with
      `src/ecosystem/npm/`: the interface is an output of this stage.
      [pypi-simple-index](docs/engineering_decisions/0046-pypi-simple-index.md).
      - [x] Read the shape from the live index rather than the PEPs alone, 2026-09-16.
      - [x] Parse checked against nine real projects, 12,164 files, not fixtures alone:
            `examples/pypi_index.rs`.
      - [x] `pypi::Client` fetches one project's index, the same shape as `npm::Client`
            and sharing no code with it: an `http`, a base, a byte ceiling. Verified live
            against nine projects, where records equal versions for every one.
      - [x] Serve `/simple/<name>/` on the proxy. `route::classify` picks the ecosystem
            from the path, `upstream_url` sends each request to the right host, and
            `rewrite_index` points every file at the proxy. pip 26.1.1 installs `requests`
            through it: 5 index pages, 2,937 file URLs rewritten, 10 `/packages/` requests
            arriving. Records are stored, so an artifact request finds its digest: all
            five wheels verified.
      - [x] HTML fallback for an index that does not serve PEP 691 JSON. `pypi::html`
            reads the PEP 503 page into the same `Project`, so it is filtered, rewritten
            and stored like the JSON one
            ([pep-503-html-index](docs/engineering_decisions/0060-pep-503-html-index.md)).
            Measured: before, a policy refusing every version removed nothing from an
            HTML index and no `/packages/` request reached the proxy; after, pip is told
            `No matching distribution found` and an allowed file is fetched through the
            proxy and verified. Four public indexes serve only HTML, whatever `Accept`
            asks for: download.pytorch.org, pypi.nvidia.com, www.piwheels.org, data.pyg.org.
      - [x] `cooldown_days` against a PEP 503 index. No PEP defines an HTML attribute for
            the publish time, and of five indexes counted 2026-09-21 only
            download.pytorch.org writes `data-upload-time`. A pinned fetch now asks the
            file host: a `HEAD`, and `Last-Modified`, which was within 4 seconds of PyPI's
            own upload time on six files. The resolution filter still cannot answer it, so
            an index whose pages carry no dates is filtered by every other check and holds
            a too-new version at the artifact request.
      - [x] Startup and `policy check` reported `cooldown_days` as enforced whatever the
            index serves. `byrle doctor` now asks the configured index with a `HEAD` and
            reports its form, and the proxy says so once per document it reads with no
            dates in it. Measured against the real indexes: pypi.org reads `ok ... serves
            PEP 691 JSON`, www.piwheels.org reads `WARN ... cooldown_days is answered on
            the artifact request rather than while filtering the index`.
- [x] `[!]` Extract the adapter interface (transport + normalizer) from the two working
      implementations — refactor, not upfront design. It is three shared modules (`route`,
      `origin`, `record::PackageMetadata`) and four exhaustive matches, not a trait. See
      `docs/engineering_decisions/0047-adapter-interface.md`.
- [x] `[!]` Reimplement npm and PyPI on the extracted interface, behavior unchanged. The
      extraction was the reimplementation: each piece moved out of `npm` as PyPI needed it,
      with `make smoke-npm` and `make smoke-clients` green at every step.
- [x] `[!]` Handle the backtracking resolver's traffic shape (metadata fetched for
      versions never installed — do not treat as install intent). Measured with
      `pip install boto3 'botocore<1.34' s3transfer`: 7 indexes, 4,885 versions held, 679
      PEP 658 probes, 7 artifacts fetched. Nothing treated a probe as intent, and the log
      proves it: 679 probes, 7 record lookups, 7 policy decisions. Two things read as intent
      and no longer do: the two per-document counts are now named `..._listed`, and a probe
      logs at DEBUG, which took that install from 731 log lines to 52 with every index and
      artifact line kept. See `docs/engineering_decisions/0047-adapter-interface.md`.
- [x] `[!]` PyPI normalizer to the common record. `pypi::normalize` gives a
      `PackageMetadata`, one `PackageRecord` per version, each holding every file that
      version offers. The proxy stores it, so an artifact request finds its digest and the
      policy decides about the file that was asked for. Three of the four
      candidate core changes turned out not to be changes: the sha256 hex converts to SRI
      through `integrity::Algorithm::Sha256`, `DocumentDetail::Full` already means what a
      simple index is, and a yank is an upstream signal rather than a decision here.
      - [x] **The one real divergence: a record holds one artifact and a PyPI version has
            several files.** Closed: `PackageRecord::artifacts` is a `Vec`, `Artifact` gained
            `filename` and `runs_install_scripts`, and `narrowed_to` gives the record for one
            file. Nothing under `src/policy/` reads `artifact`, so the change stopped at the
            normalisers, the store and the proxy's artifact path.
      - [x] `PackumentDetail::Abbreviated`/`Full` was npm vocabulary, 88 uses. It is now
            `record::DocumentDetail`, and the record's field is `detail`.
            `NormalizedPackument` was the same problem and is now
            `record::PackageMetadata`.
      - [x] `Ecosystem::PyPI` exists. `Ecosystem::ALL` held npm alone as the served set
            `doctor` and `/-/byrle/ready` report on, until the architecture refactor
            replaced it with `ecosystem::TABLE`.
- [x] `[!]` sdist vs. wheel distinction for install-script semantics. `Kind` and
      `Project::only_sdist` give the version-level answer: a version offering a wheel is not
      an install-script version, and one offering only an sdist leaves a resolver no choice.
      Wired to the `install_scripts` check through `Artifact::runs_install_scripts` and
      `PackageRecord::narrowed_to`, which `proxy::handle` calls before it builds `Facts`. A
      version cleared because it offers a wheel no longer serves its sdist on that basis.
- [x] pip and uv both verified, by `make smoke-python`. pip 26.1.1 and uv 0.12.5 each
      install `requests` through the proxy, every request arrives, and all five files verify
      against the digest the index published. With `install_scripts: block`,
      `pip install --no-binary :all: idna` is refused 403 at the sdist while the wheel of the
      same version is served. Ad-hoc #18 has the isolation flags and the controls.
- [x] Ecosystem-namespaced predicates degrade loudly (report N/A, never silent pass).
      Closed 2026-09-20 by two checks that are not applicable on an ecosystem the proxy
      serves: `yanked` on npm, which has no yank, and `deprecated` on PyPI, which has no
      deprecation marker. `merge::applies` answers for both, `Outcome::NotApplicable` is
      its own state in the decision vector, and `explain` prints it with its reason:

      ```
      $ byrle explain pkg:npm/lodash@4.17.21
        install_scripts  pass
        yanked           n/a               no meaning for npm
        deprecated       pass

      $ byrle explain pkg:pypi/requests@2.32.3
        yanked           pass
        deprecated       n/a               no meaning for pypi
      ```

      `n/a`, `pass` and `unenforced` are three states, not two. The audit log records a
      decision rather than the per-check table, so a not-applicable check is absent from
      it: `explain` is where per-check states are read.
- [x] `byrle status`: adapter maturity and intel coverage as separate axes, per
      ecosystem. `src/status.rs`, every line read from `ecosystem::TABLE` or the loaded
      snapshot, so a row added to the table reports itself. The adapter axis is the
      upstream, the media types read, where publish times come from, the version order,
      which checks have no meaning here, the clients `doctor` checks and the lockfiles
      read; the intel axis is the streams listed, which of them the snapshot loaded, and
      which capabilities have none. A golden file holds the whole report.
      It reported something on its first run: no lockfile written by a Python client is
      read, so `policy diff` has no package set for that ecosystem beyond the audit log.

- [x] **No lockfile written by a Python client is read.** `uv.lock`, `poetry.lock` and a
      pinned `requirements.txt` are read by `src/ecosystem/pypi/lockfile.rs`, against files
      uv 0.12.5 and poetry 2.2.1 wrote on 2026-09-21. Only a registry's packages are kept:
      uv's `source = { git = ... }` and `{ virtual = "." }` are not, and poetry's
      `[package.source]` counts only `type = "legacy"`, another index. A
      `requirements.txt` with lines and no `==` pin is refused rather than read as a
      project with no dependencies.
      `byrle policy diff --lockfile uv.lock` now answers for a Python project: measured,
      6 packages evaluated and `pkg:pypi/idna@3.10 allow -> block` under a denial.

- [x] `Pipfile.lock` is read, against what pipenv 2024.4.1 wrote on 2026-09-21. Its
      `default` and `develop` entries carry `version` as an `==` pin; one from git carries
      `git` and `ref` and no version. `policy diff --lockfile Pipfile.lock` evaluates 5
      packages for the fixture project. No Python lockfile is listed as unread now.
- [x] **Range resolution, and the install-script count that waits on it.** Decided
      2026-09-20: nothing in byrle resolves a range or a tag
      ([no-range-resolution](docs/engineering_decisions/0059-no-range-resolution.md)).
      - [x] Range resolution lives in the normalizer, never in the engine. It lives in
            neither: every caller is given a version already. A resolver in the proxy is
            the substitution decision #4 refuses, because it would pick a version the
            client did not ask for and break the integrity hash its lockfile records.
            `dist-tags.latest` stays the string the registry published, and a tag naming a
            refused version is dropped rather than repointed.
      - [x] `versions_with_install_scripts` counted every version in the document. The
            installed version's own answer is on the artifact request's line, which names
            a file: `has_install_scripts=true` for `x-3.0.tar.gz` and `false` for the wheel
            of the same version, held by
            `an_artifact_request_logs_the_answer_for_the_file_it_names`. The document's
            count is `install_script_versions_listed`, the rename PyPI got and npm missed.
- [x] Document every core change this stage forced.
      `docs/engineering_decisions/0046-pypi-simple-index.md` holds the five candidates and what
      each turned out to be; `0047-adapter-interface.md` holds what the two implementations
      turned out to share.

**Exit:** PyPI enforcing; adapter interface extracted from two working implementations
and documented; npm still passes every Stage 1 and Stage 2 test after the refactor.

---

## Stage 4 — Differentiators

**Status: closed 2026-10-01.** Exit met 2026-09-26: all Tier 1 controls shipped, with false
positives measured over 311 versions. Every item closed or moved.

**Goal:** the intel-independent controls. This is the launch story, not stages 1–3.

- [x] `[!]` **Cooldown / quarantine** — hold versions published within N days.
      `cooldown_days`, decided in `decide.rs` against the record's publish time.
- [x] `[!]` Resolution path: filter quarantined versions from metadata. Built for the
      packument and the simple index by `proxy::policy_refused_versions` and each
      ecosystem's rewrite. A sparse index waits for Stage 6's cargo adapter.
- [x] `[!]` Pinned path: hard fail with the rule that fired and the quarantine lift date.
      `cooldown_days: published too recently, installable on 2026-10-12`, from the publish
      date and the wait that applied.
- [x] `[!]` Surface filtering in response header, audit log, and `explain`.
      `x-byrle-filtered-versions` and `x-byrle-filtered-checks` on the response, a
      `resolution` event in the audit log, and `explain`'s per-check reasons
      ([quarantine-filter-metadata](docs/engineering_decisions/0013-quarantine-filter-metadata.md)).
- [x] `policy check` flags cooldown waivers whose underlying cooldown already elapsed.
      `byrle policy check --fetch` dates each waiver's version at its registry and lists
      the ones the global wait now admits anyway. Offline without the flag
      ([policy-check](docs/engineering_decisions/0034-policy-check.md)).
- [x] `[!]` **Lifecycle script policy** — npm pre/postinstall, Python sdist `setup.py`
      — cheap tier, buffers inline.
      - [x] The reader: `src/analysis.rs` takes `package.json` out of a tarball and looks
            for a `setup.py` at the root of an sdist, bounded at 4 MiB a member, with
            `Claim` naming whether the artifact keeps the metadata's claim
            ([install-scripts-from-the-artifact](docs/engineering_decisions/0062-install-scripts-from-the-artifact.md)).
            Verified against the published `bufferutil` 4.1.0, `node-gyp-build` 4.8.4 and
            `six` 1.17.0.
      - [x] The spool: `src/spool.rs` writes an artifact to a file deleted when the
            request ends, bounded by `BYRLE_MAX_ARTIFACT_BYTES`. The proxy locks
            `BYRLE_SPOOL_DIR` at startup and removes the spool files left in it
            ([artifact-spool](docs/engineering_decisions/0064-artifact-spool.md)).
      - [x] Wire it into the artifact path. An npm tarball or PyPI sdist with no stored
            analysis is analysed in the background (`src/analysis/run.rs`), and answered
            503 `artifact-analysis` only when the answer depends on it. A script the
            artifact declares is added to the claim, and never removed from it; an
            unreadable archive, or one with no strong digest, counts as running scripts;
            a digest mismatch is a 502. An `undeclared` claim is logged whatever the
            policy says ([artifact-spool](docs/engineering_decisions/0064-artifact-spool.md)).
- [x] `[!]` **Provenance enforcement** — sigstore / npm provenance verification.
      `provenance: block` refuses a failed verification, dropped provenance, or a changed
      repository or workflow, against the version published before
      ([provenance-check](docs/engineering_decisions/0066-provenance-check.md)).
  - [x] The policy engine: `provenance` in `version: 1`, `Check::Provenance`,
        `decide::Provenance`. Reported unenforced until something supplies the fact.
  - [x] Verify attestations in the analysis job with `sigstore-verify`, this version's and
        the previous version's, each against its published digest. A 5xx, 429 or refused
        connection stores nothing.
  - [x] Decide dropped provenance on resolution, from metadata alone, and fetch the full
        packument for publish times when `provenance: block`.
  - [x] PyPI: PEP 740, rebuilt as a Sigstore bundle by `ecosystem::pypi::attestation` and
        fetched from `/integrity/` on the index's host. The requested file against its
        own attestation, and against the previous version as a whole.
  - [x] `[!]` Validate `sigstore-rs` maturity first; cosign shell-out as fallback.
        `sigstore` 0.14.0 verified none of npm's two attestations or a PEP 740 one, and
        skips the log's inclusion proof. `sigstore-verify` 0.13.0, from
        `sigstore/sigstore-rust`, verified all three
        ([sigstore-verifier](docs/engineering_decisions/0065-sigstore-verifier.md)). No cosign.
- [x] `[!]` **Declare an analysis cost tier for every content detector.** Deleted instead,
      2026-09-26: `analysis::Tier` decided whether a request waited for a detector, and
      none does since every detector runs in the background. The short circuit in front
      of expensive analysis moves to source diffing, the first expensive detector.
  - [x] The not-ready half is decided and implemented: 503 always, with `Retry-After: 1`
        and `x-byrle-not-ready` naming the case
        ([deferral-status-codes](docs/engineering_decisions/0021-deferral-status-codes.md)).
        Of seven clients measured, all seven retry a 503 and two stop on a 429.
  - [x] An artifact under analysis is 503 too, `x-byrle-not-ready: artifact-analysis`,
        decided 2026-09-26. Since 2026-09-27 under any policy: nothing is served until
        its analysis has finished. An artifact with no strong digest, or whose metadata
        does not list its version, is refused; one whose metadata the registry did not
        give is a 502. 429 is not used, there is no per-client code and no bounded
        internal wait. yarn 1 and bun fail the first fetch of every novel artifact.
  - [x] An artifact refused for having no strong digest is audited with the action the
        policy decided and `answered: refused`, and no reason. A request refused because
        the metadata names neither its version nor its file, or answered 502 because the
        registry gave none, has no audit line. Settle with observe mode's audit field.
        Done 2026-09-29: `answered` names each: `unservable`, `no-strong-digest`,
        `not-listed`, `no-metadata`. The last two have no `action`, and `audit verify` and
        `policy diff` skip them ([audit-log](docs/engineering_decisions/0087-audit-log.md)).
  - [x] `byrle warm --lockfile` asks a running proxy for every artifact a lockfile
        locks, so bun and yarn 1 install them on the first try. Done 2026-09-28
        ([warm](docs/engineering_decisions/0074-warm.md)).
  - [x] A separate process watches each upstream registry for newly published versions
        and starts their analysis, so the artifact is analysed before a client asks for
        it. The artifact analysis is the slowest step, and every novel artifact is
        deferred until it finishes. Raised 2026-09-27. Done 2026-09-29, in the daemon
        rather than a separate process, for the packages it has served
        ([watcher](docs/engineering_decisions/0089-watcher.md)).
  - [x] The artifact digest in the deferral's header and body: `x-byrle-digest`.
  - [x] Log every deferral, with a count per digest, and `returned after a deferral` with
        `after_ms` when a request finds the analysis stored, which turns the compatibility
        table into evidence. A digest that never returns is a client that gave up.
- [x] **Registry tarball vs. git source diffing** — expensive tier (git clone, ~tens of s)
  - [x] Short circuit, moved from the cost tier: the job diffs only when the cheap checks
        have not already refused the version. A `block` is not compared; a `quarantine`
        is, since it lapses. See
        `docs/engineering_decisions/0023-policy-tier-resolution.md`, "Where the short circuit
        survives".
  - [x] Resolve repo URL and matching tag from package metadata: `gitHead`, then tags,
        from GitHub's archive ([source-diff](docs/engineering_decisions/0091-source-diff.md)).
        Tier-1 set: 182 of 271 versions by `gitHead`, 25 by tag.
  - [x] Normalize for expected build artifacts and packaging noise: the package's own
        publishable `package.json` in a monorepo, line endings, Markdown and optional
        dependencies apart.
  - [x] Measure the false-positive rate on the tier-1 set and a set with install scripts:
        lifecycle scripts and dependencies added, 0 of 207 and 0 of 473; lifecycle files,
        2 of the 5 that name one; differing files, 6 of 207 and 3 of 473.
  - [x] Decide which findings become checks: a weak signal, in the analysis tier. npm
        done; `BYRLE_SOURCE_ARCHIVES` names the archive host or turns it off.
  - [x] PyPI: wheels and sdists, the repository from their own metadata. 33 of 34 of
        each compared; differing files 9 of 33 sdists, 1 of 33 wheels.
- [x] Metadata heuristics, report only
      ([metadata-heuristics](docs/engineering_decisions/0090-metadata-heuristics.md)): new
      package, new publisher, no repository, and a name one edit from a served package.
      Logged, audited as `signals` and printed by `explain`.
  - [x] Measure each signal's rate on packages intel never marks malicious: new publisher
        60 of 694 npm versions, 12 of them moves to trusted publishing; near name 12, 6
        pairs of real packages; no repository 1; new package 0.
  - [x] Decide whether any becomes a policy key: none. Each stays a signal, an input to a
        risk score.
- [x] A risk score per package version, from its signals: the metadata heuristics and the
      source comparison. Report only, like the signals it is made of. Each kind weighs 1
      unless the policy's `signal_weights` says otherwise; logged, audited as
      `risk_score`, printed by `explain`.
- [x] Pluggable detector interface for third-party/commercial feeds
      ([detectors](docs/engineering_decisions/0092-detectors.md)): a `Detector` trait, report
      only, and a command adapter configured by `BYRLE_DETECTORS`.
  - [x] Evaluate **GuardDog** (Datadog, OSS heuristic scanner) as a first-party detector:
        by name, every rule a signal of weight 1. On 694 npm versions a rule fired on 400,
        a `threat-*` rule on 28.
  - [x] Moved to Stage 5: measure GuardDog's two email-domain rules.
  - [x] Put the metadata heuristics and the source comparison behind the `Detector` trait.
        Done 2026-10-01: `Detector<S>` reads a subject, and each caller decides when it
        runs and what it stores. `metadata` reads the held document on each decision and
        stores nothing; `source` reads the comparison the analyser stored by artifact
        digest. Every signal is a detector's rule, and `signal_weights` is one map keyed by
        rule, with the built-in rules named alone as before
        ([detectors](docs/engineering_decisions/0092-detectors.md#the-detectors-built-in)).
- [x] Benchmark each control against known 2025–26 incidents (shai-hulud, tinycolor,
      chalk, nx, eslint-config-prettier) and publish the results
      ([incident-benchmark](docs/engineering_decisions/0068-incident-benchmark.md)). A 7-day
      cooldown covers every incident, whose versions were live for hours.
      `install_scripts: block` covers Shai-Hulud, Nx and eslint-config-prettier, not chalk
      or xrpl, which ran on import. `provenance: block` fires only where earlier versions
      were attested, and missed every version after the first in a burst: Nx 6 of 19.
      Decided: compare with the version just before, every version in
      `provenance_window_days`, 7 by default, and the most recent attested version
      however old: Nx 17 of 19, eslint-config-prettier 6 of 6.

**Exit:** all Tier 1 controls shipped with measured false-positive rates.
Measured 2026-09-26 over 311 versions in five dependency sets
([tier-1-false-positives](docs/engineering_decisions/0067-tier-1-false-positives.md)):
`cooldown_days: 7` refused 35 (11%), `install_scripts: block` 1, `provenance: block` 1.
`vite`'s 38.9 MB full packument exceeds `BYRLE_MAX_METADATA_BYTES`, so its cooldown and
dropped-provenance checks were unenforceable until the default was raised to 64 MiB.

---

## Stage 4.5: Rename and optional ecosystems

- [x] Rename the project from `waharoa` to `byrle`. Decided by the user 2026-10-01. Moved
      from Stage 7 on 2026-10-11. It makes the Stage 7 cultural consultation moot. The name
      is in the crate and binary, the `WAHAROA_*` environment variables, the `x-waharoa-*`
      headers, the `waharoa.*` log fields, `/-/waharoa/` paths, the `waharoa-detector-`
      scratch directories, the docs and `docs/engineering_decisions/0011-project-name-waharoa.md`.
      Done 2026-10-11. Migrations and the record of the old name keep `waharoa`
      ([project-name-byrle](docs/engineering_decisions/0094-project-name-byrle.md#rename)).
  - [x] Registry check on `byrle`, 2026-10-11: crates.io, npm and PyPI return 404. The
        GitHub handle is a user account created 2021-11-11 with no public repositories
        ([project-name-byrle](docs/engineering_decisions/0094-project-name-byrle.md)).
  - [x] Choose the GitHub home, since the `byrle` handle is taken. Decided by the user
        2026-10-11: `github.com/krishardy/byrle`.
- [x] Make each ecosystem an optional module, pluggable through Cargo features in
      `Cargo.toml`, so a build carries only the ecosystems it serves. Raised 2026-09-26 while
      `ecosystem::npm::attestation` was added: each adapter now owns an attestation reader as
      well as its metadata formats. Moved from Ad-hoc #21 on 2026-10-11.
      Closed 2026-10-11 without doing it: every build keeps every ecosystem
      ([no-ecosystem-features](docs/engineering_decisions/0095-no-ecosystem-features.md)).

**Exit:** every item in this stage is done.

---

## Stage 4.8: Sign, smoke test and push

1. [x] Sign all commits. Re-signing rewrites every commit hash, so it is done before the
       first push. Done 2026-10-12 with key `14CE930D240263F7`. `make unsigned` lists
       unsigned commits, and `SIGN=1` signs them.
2. [x] Smoke test the proxy against live workloads. Done 2026-10-12: `smoke-proxy`,
       `smoke-npm`, `smoke-python`, `smoke-clients` and `smoke-tls-front` pass. Fixed on
       the way: nginx temp paths when not root, and `lib/token.sh` under shellcheck.
       Caddy removed ([tls-front-nginx](docs/engineering_decisions/0100-tls-front-nginx.md)).
       `smoke-npm` failed once in 7 runs (Ad-hoc #30).
3. [x] Git push. Done 2026-10-12: `main` at `9c79f0c` on `github.com/krishardy/byrle`.

**Exit:** every item in this stage is done.

---

## Stage 4.9: Admin, monitoring and configuration APIs and web interface

**Goal:** an admin logs in and sees what the proxy retrieved, refused and failed, who asked
for it, and how it is configured. Plan: [admin-plan](docs/admin-plan.md).

### Decisions (do these first)

- [x] Q1: the proxy requires a token by default, one per user, in Artifactory's forms.
      Decided 2026-10-11 ([account-identification](docs/engineering_decisions/0054-account-identification.md#required-by-default)).
- [x] Q2: at `BYRLE_CONSOLE_URL`'s path, on the proxy's listener or `BYRLE_CONSOLE_LISTEN`.
      Decided 2026-10-11, revised the same day
      ([console-listener](docs/engineering_decisions/0096-console-listener.md)).
- [x] Q3: Rust, HTML from `maud`, for now. Decided 2026-10-11
      ([console-web-interface](docs/engineering_decisions/0098-console-web-interface.md)).
- [x] Q4: `argon2` 0.6.0, and `jsonwebtoken` 11.1.0 on `aws_lc_rs` with the OIDC flow
      written here. Decided 2026-10-11
      ([console-login-crates](docs/engineering_decisions/0097-console-login-crates.md)).
- [x] Q5: logs are files, rotated daily, bzip2 from 3 days old, 365 days. Decided
      2026-10-11, revised by the user 2026-10-12: bzip2 rather than gzip, and the 3 newest
      days uncompressed ([log-rotation](docs/engineering_decisions/0099-log-rotation.md)).

### Build

- [x] `[!]` `BYRLE_PROXY_URL` and `BYRLE_CONSOLE_URL`, each giving where its part answers;
      `BYRLE_CONSOLE_LISTEN` optional. Asked for by the user 2026-10-11: the two may share a
      host and port, and are never at the same path. `BYRLE_PUBLIC_URL` renamed
      `BYRLE_PROXY_URL`. Done 2026-10-11: `src/mount.rs`, `src/console.rs`; the console
      answers `api/v1/health` so far
      ([console-listener](docs/engineering_decisions/0096-console-listener.md)).
- [x] `[!]` Accounts and proxy tokens: migration `0015_accounts.sql`; `byrle account
      create|disable|list` and `byrle token create|revoke|list`. A token is `byrle_` and 32
      random bytes, base64url, printed once; the store keeps its SHA-256. Done 2026-10-11:
      `src/account.rs`, `src/account/postgres.rs`, tested against Postgres in
      `tests/postgres.rs`
- [x] `[!]` 401 without a token, `BYRLE_REQUIRE_TOKEN=0` to turn it off (plan §4.1).
      `byrle doctor`, the smoke scripts and `docs/quickstart.md` send a token. Done
      2026-10-11: `src/account/gate.rs`; 503 `account-store` when the store cannot answer;
      `byrle warm` sends `BYRLE_TOKEN`; doctor warns when tokens are off, and needs none
      itself since it asks only health and ready. `make smoke-npm` step 10 and `make
      smoke-python` step 9 install with a token. The other scripts run with
      `BYRLE_REQUIRE_TOKEN=0`
- [x] `[!]` Measure npm's `_auth` (Basic) on metadata and artifact requests. Done
      2026-10-11, under a path, with bun, pip and uv beside it: every request carried the
      token ([account-identification](docs/engineering_decisions/0054-account-identification.md#through-the-proxy-under-a-path-measured))
- [x] `[!]` The audit log gains `account`, and the five failure cases nothing records today:
      503 `intel-store`, 503 `no-stream-for-ecosystem`, upstream unreachable, upstream
      non-2xx, and a body cut short on a digest mismatch (plan §3). Done 2026-10-12:
      `intel-store`, `no-stream-for-ecosystem`, `upstream-unreachable`, `upstream-status`
      with `upstream_status`, and `cut-short`. A decision to serve is written once the
      upstream answers ([audit-log](docs/engineering_decisions/0087-audit-log.md))
- [x] `[!]` Rotation at UTC midnight, bzip2 from 3 days old, `BYRLE_LOG_RETENTION_DAYS`;
      `policy diff` and `audit verify` read the compressed files. Done 2026-10-12:
      `src/rotation.rs`, for the audit log. `audit verify` names each line `<file>:<line>`
      ([log-rotation](docs/engineering_decisions/0099-log-rotation.md))
- [x] `[!]` Migrations for the plan §4.3 index tables, `served_version` and
      `failure_count`. Done 2026-10-13: `migrations/0019_usage.sql`. `served_version` is a
      table of its own, not read from `artifact_decision`, and is not deleted, decided by
      the user 2026-10-13. `account_role`, `account_password`, `account_oidc` and `session`
      come with the items below that use them
- [x] `[!]` The proxy writes `served_version` and `failure_count` through a bounded queue
      that never fails or delays an install, and counts the rows it drops. Done 2026-10-13:
      `src/usage.rs` beside each audit line, `usage_unrecorded` on health. The queue is
      `src/util/batched.rs`, shared with `artifact_decision`
- [x] `[!]` Accounts, roles and permissions; every API handler declares a permission, and
      a test fails on one that does not. Done 2026-10-13: `Role` and `Permission` in
      `src/account/role.rs`, `migrations/0020_account_role.sql`. Every console route is in
      `console::routes::ROUTES` with a guard: `Public`, `Authenticated` or
      `Needs(Permission)`. A test lists the four without a permission, and checks every
      other answers 401 with no credential and 403 to a non-admin by session and token.
      `GET api/v1/accounts` needs `accounts.read`
- [x] `[!]` Password login (Argon2id), sessions, CSRF, a login rate limit. Migrations for
      `account_password` and `session`. Done 2026-10-13: `byrle account password`;
      `POST api/v1/login` and `logout`, `GET api/v1/session`; 8-hour sessions; 5 failures
      per account and 20 per address in 15 minutes, the address through `BYRLE_RP_KEY`
      as the user decided ([console-login](docs/engineering_decisions/0106-console-login.md)).
      Values confirmed by the user, each a `BYRLE_*` variable
- [x] `[!]` The account event log (plan §4.5). Done 2026-10-13: `src/account/events.rs`,
      `BYRLE_ACCOUNT_EVENT_LOG`; `byrle account` and `byrle token` append their changes,
      and the console its logins and logouts, rotating the file as the audit log is
- [x] `[!]` `byrle account create --role admin`, for the first admin. Done 2026-10-13;
      `--role` repeats
- [x] `[!]` Accounts identified on requests by proxy token, per
      [account-identification](docs/engineering_decisions/0054-account-identification.md).
      Moved from Stage 8 on 2026-10-11. Done: `src/account/gate.rs` reads `Bearer`,
      `Basic` with the token's own account as the username, and `X-Byrle-Token`;
      `make smoke-console` installs with each account's token, 2026-10-13
- [x] `[!]` API: dependencies retrieved (R3). Done 2026-10-13: `GET api/v1/dependencies`,
      `served_version` a page at a time
- [x] `[!]` The API described by an OpenAPI document. Asked for by the user 2026-10-13.
      Done 2026-10-13: generated by `utoipa` 6.0.0, served at `GET api/v1/openapi.json`
      ([console-openapi](docs/engineering_decisions/0107-console-openapi.md))
- [x] `[!]` API: alerts for versions served before a malware advisory was loaded (R4).
      Done 2026-10-13: `GET api/v1/alerts`, when the console asks; first loaded is the
      advisory's `cached`. Nothing runs after each refresh until Stage 8's email
- [x] `[!]` API: requests refused as malicious, and versions removed from metadata as
      malicious (R5). Done 2026-10-13: `GET api/v1/requests?answered=refused&check=known_malware`,
      and `path=resolution` for those removed from metadata
- [x] `[!]` API: failure counts by case and interval (R6). Done 2026-10-13:
      `GET api/v1/metrics/failures`, `failure_count` by hour
- [x] `[!]` API: configuration, with secrets removed (R7). Done 2026-10-13:
      `GET api/v1/config`, needing `config.read`
- [x] `[!]` API: account event log (R8). Done 2026-10-13: `GET api/v1/events`
- [x] `[!]` API: request log with accounts (R9). Done 2026-10-13: `GET api/v1/requests`
      and `GET api/v1/logs/{day}`, read from the audit log and its rotated files by
      `console::logs::page`
- [x] `[!]` API and page: status of the proxy listener, its readiness, the database and the
      index queue, and `GET health` without credentials (R10, plan §4.9). API done
      2026-10-13: `GET api/v1/status`, and `GET api/v1/health` reports the same checks.
      The page `status` came with the web interface the same day
- [x] `[!]` Web interface over each endpoint: `maud` pages, forms, SVG charts. Done
      2026-10-13: layout, home, login and logout forms, and pages for status, failures
      (a chart of failures by hour and case), dependencies, alerts, requests, events,
      configuration and accounts
- [x] `[!]` OIDC login: discovery, `state`, `nonce`, PKCE, code exchange, key refetch, and
      `iss`, `aud`, `exp`, `nonce` and a configured algorithm list checked. Migration for
      `account_oidc`. Done 2026-10-13: `src/console/oidc.rs`, through `oidc/login` and
      `oidc/callback`, tested against a provider served in the tests. An identity logs in
      as the account `byrle account link` links it to, the user's choice A, which may
      change ([console-login](docs/engineering_decisions/0106-console-login.md))
- [x] `[!]` `docs/threat-model.md` console section (plan §5). Done 2026-10-13: "The
      console", and "Default exposure" now says a token is required
- [x] Docs: the console in `docs/quickstart.md`, and an endpoint reference. Done
      2026-10-13: quickstart §11, and `docs/console-api.md`, which a test holds to the
      routes; the OpenAPI document gives each parameter and body

**Exit:** an admin logs in by password and, separately, through an OIDC provider. After a
real `npm install` and `pip install` through the proxy, each with its own user's token,
each of R3 to R9 shows those requests with the account that made them. A request without a
token is answered 401. A package given a test `MAL-` advisory after it was installed
appears as an alert. The status page shows the proxy `down` while its listener is closed,
and `degraded` while the intel store holds no snapshot. An account without the `admin`
role gets 403 from every endpoint except `GET health`.

- [x] Exit tested by `make smoke-console`, 2026-10-13, through Dex v2.46.0 and test OSV
      bundles served on loopback with `BYRLE_STREAM_URLS`. It checks each clause but the
      proxy `down` while its listener is closed: the proxy and console share one process.
      That clause is `the_status_page_shows_the_proxy_down_once_its_listener_closes` in
      `src/console/pages.rs`, which serves a test proxy, closes its listener, and reads
      the status page, as the user asked 2026-10-13

## Stage 5 — Hardening

**Goal:** make it something a real team will run in blocking mode.

- [ ] Enforcement tiers 4 and 5, recorded in
      `docs/engineering_decisions/0019-enforcement-tiers.md`. Both are later than tier 3.
      - [ ] A hosts-file or DNS override needs TLS termination, so it is decision #3
            wearing different clothes rather than a separate option. `dist.tarball` is
            always https, so anything intercepting the URL as written needs a CA.
      - [x] **Settled: pre-issued leaf certificates, no CA key on the proxy.** The
            registry domains are known in advance, so certificates for them are issued out
            of band by whatever CA the organisation already has trusted, and only the
            leaves and their keys go on the proxy. A leaf key signs nothing, and
            ordinary chain validation is all any client has to do, so nothing on the
            recommended path rests on an untested assumption.
            See `docs/engineering_decisions/0020-terminating-tls-certificates.md`.
      - [ ] Implement it. Per-ecosystem configuration naming the certificate and key
            files, with the domains read from each certificate's SANs rather than
            configured separately, so the two cannot disagree and startup can report
            exactly which names the proxy answers for. rustls resolves by SNI.
      - [ ] **Report incomplete coverage at startup.** The domains are sets, not one per
            ecosystem: PyPI serves metadata on `pypi.org` and artifacts on
            `files.pythonhosted.org` (verified Sept 2026), and crates.io uses `crates.io`,
            `index.crates.io` and `static.crates.io`. A certificate for the metadata host
            and not the artifact host reproduces the pnpm failure already measured, seeing
            the package and never the bytes.
      - [ ] In this mode artifact URL rewriting is unnecessary and
            `BYRLE_REWRITE_ARTIFACTS=0` is correct: `dist.tarball` already names a host
            the proxy answers for, so lockfiles keep the origin registry's URLs and the
            `npm ci` failure measured earlier does not arise.
      - [ ] Onramp (Stage 2): mint certificates on the fly from an **unconstrained** CA
            key held by the proxy. Name constraints are not used and no work is done on
            them, so this is what it looks like: a key on the proxy that can sign for any
            name, and a compromise of it impersonates anything to every client trusting
            that CA, browsers included. Documented as the less secure option, which is
            what it is, and the reason pre-issued leaves are the recommended path.
      - [ ] Leaf keys on the proxy are worth what a compromise of them buys: impersonating
            those domains to anything on a machine trusting the CA, browsers included.
            Check file permissions at startup, never log them, and make loading from a
            secrets manager possible rather than requiring files on disk.
      - [ ] Node has three trust stores to satisfy: the OS store, `NODE_EXTRA_CA_CERTS`,
            and npm's `cafile` and `strict-ssl`.
      - [ ] `HTTPS_PROXY` without termination shows a hostname and nothing else: no
            package, no version. Useless for policy, worth having as a signal that
            something is talking to a registry we do not front.
      - [ ] Only tier 5, no direct egress, covers the non-terminal install paths in §7
            (IDE extensions, MCP servers). Tiers 1 to 3 are not in their path at all.

- [x] Self-detection of bypass: a packument served with no artifact request following it
      is the signature of the pnpm behaviour, and would have caught it without anyone
      looking. Noisy, since a client may already hold the artifact or resolve a version it
      does not install, so a heuristic rather than a check. Counted per client over
      10-minute windows, logged at INFO and kept in `/-/byrle/health`, beside the
      certain signals ([bypass-self-detection](docs/engineering_decisions/0069-bypass-self-detection.md)).
      - [x] A tarball answered 304 is never hashed, because `VerifyingStream` runs over
            a body and a 304 has none. Safe when the client cached those bytes through
            this proxy, which is the only way it holds a copy it did not fetch directly.
            Same family as the item above, one layer down. Logged and counted as
            `artifacts_revalidated`. It found a defect: a 404 was hashed and cut off.
      - [x] A dependency specified as a git or http(s) URL rather than a version range
            is fetched from wherever it names, by every client, and never touches a
            packument at all. That is a different path from `dist.tarball` and the origin
            policy does not see it. Not measured; `make offsite-urls` covers the fields
            inside a packument, not the specifiers in a manifest. Read from the packument's
            `dependencies`, `optionalDependencies` and `peerDependencies`, reported as
            `BYPASS` on the artifact request. PyPI refuses such uploads.
      - [x] yarn 2+ and bun tested. Both added to `make dev-setup` as optional, and to
            `make smoke-clients`, which now covers five clients.
            - [x] **Both use `dist.tarball` as written**, like pnpm and yarn 1. npm is the
                  only one of the five that rewrites, which is the argument for the proxy
                  doing it for all of them rather than per client. yarn 4.9.1 goes
                  further and records the off-registry URL in its lockfile as
                  `__archiveUrl`.
            - [x] **Lockfiles: bun records the proxy address, yarn 4 does not.** yarn 4
                  writes `resolution: "lodash@npm:4.18.1"` with no URL when it matches
                  the configured registry, the way pnpm does, so its lockfiles stay
                  portable. bun writes the full URL into `bun.lock`.
            - [x] **yarn 2+ does not identify itself.** Its user-agent is
                  `got (https://github.com/sindresorhus/got)`, the HTTP library's default.
                  A refusal rule written `npm/yarn` does not match it; its client name is
                  `got`.
            - [x] **Every client has a cache that skips the proxy.** Measured: bun and
                  yarn 4 both installed successfully having asked the proxy for nothing.
                  bun needs `--cache-dir`; yarn 4 needs `globalFolder` and
                  `enableMirror: false`, not just `enableGlobalCache: false`, because it
                  copies out of its global mirror otherwise.
            - [x] yarn 2+ is selected by a project rather than installed, so
                  `make smoke-clients` sets up corepack shims in its own directory and a
                  `packageManager` field, leaving the yarn on PATH alone. It needs node 18
                  or later, since corepack calls `URL.canParse`, and is skipped with that
                  reason on anything older.
            - [ ] yarn 2+ is skipped on this machine, where the default node is 16. It
                  passes under node 24.
- [x] **The bound caps live memory, and RSS barely moves: 1,501 MB unbounded against
      1,436 MB at 8, and still 882 MB at 1.** Peak RSS is dominated by glibc holding
      freed allocations rather than by what is live. `MALLOC_ARENA_MAX=1` cuts the
      peak to 919 MB and raises the median from 223 MB to 703 MB, so it trades one
      for the other rather than fixing it. The real lever is allocating less per
      packument.
      Superseded in part: that lever was pulled in Stage 1 (artifact URLs
      rewritten by targeted byte replacement rather than a `serde_json::Value` tree),
      which took peak RSS on 24 simultaneous large packuments from 1,436 MB to 472 MB.
      What is left here is whether the remaining retention is worth chasing.
      Measured as deployed 2026-10-14 with `make memory`: a cooldown sent every filtered
      packument through a `serde_json::Value` tree, 1,181 MB on 24 large documents. Now
      read as slices, 700 MB, idle 499 MB. `MALLOC_ARENA_MAX=2` cut idle by about 40%
      before the change; not set
      ([default-ceilings](docs/engineering_decisions/0085-default-ceilings.md#as-deployed-2026-10-14)).
      Done 2026-10-19: with mimalloc, idle RSS held the peak, since a page was purged only when
      the thread that freed it allocated again. `BYRLE_ALLOCATOR_PURGE_DELAY_MS`, default 0,
      returns it at once: idle 410 to 67 MB after 8 vite documents, 336 to 101 MB after the
      24 largest, no change in `make bench`
      ([allocator-purge-delay](docs/engineering_decisions/0120-allocator-purge-delay.md)).
- [ ] The store is per-process and dies with the proxy. It also holds the whole
      `NormalizedPackument`, not just what the fetch path needs, which makes the
      concurrency-memory item worse rather than better. Measured RSS after an
      `express + @babel/code-frame` install holding 70 packuments and 2,576
      records: 25 MB.
- [x] The publish-time store is per-process too. Removed 2026-09-19: a cooldown policy asks
      npm for the full packument on each metadata request, and nothing is kept
      ([no-metadata-cache](docs/engineering_decisions/0056-no-metadata-cache.md)).
- [x] `byrle doctor` should check that the configured public URL resolves
      and matches what lockfiles in the project record. This is the failure
      an operator will actually hit. The lockfile comparison was already
      `check_lockfile`. A proxy that does not answer now reports whether its host
      resolves on this machine, and to what, with the error's causes.
- [x] CI lockfile verification: every resolved URL in a project's lockfile points at the
      proxy. `byrle lockfile verify`
      ([lockfile-verify](docs/engineering_decisions/0093-lockfile-verify.md)): npm, yarn, pnpm,
      bun and uv lockfiles; exit 1 for an artifact from elsewhere, 2 for one with no URL.
  - [x] Git and file dependencies, which bypass the proxy and the readers leave out. Done
      2026-10-01: from elsewhere, unless a path inside the project. Moved from Stage 2, where it predated any CI. The parser is built
      (`src/lockfile.rs` reads `resolved` for npm, pnpm, yarn and bun), and this is the
      check a team runs to catch an install that bypassed the proxy. It sits beside the
      doctor item above, which is the same comparison from the other end.
- [ ] **Local mirrors for every stream**, so a refresh does not tell each upstream which
      packages this organisation asks about. Moved from Stage 2: nothing about it is
      needed to make a decision, and it is a deployment property of a team running the
      proxy in blocking mode. Begun 2026-10-13: `BYRLE_STREAM_URLS` fetches any stream from
      a mirror instead of its origin; running one is left to the operator
      ([intel-distribution-fetch-from-origin](docs/engineering_decisions/0005-intel-distribution-fetch-from-origin.md)).
  - [ ] Query-on-clean live OSV fallback, opt-in, default fail-open, is the same tradeoff
        from the other side: asking OSV about one package leaks that package. It stays
        opt-in and documented, and a mirror is the answer for anyone who cannot accept it.
- [x] Move to sqlx 0.9 once a kani release bundles rustc 1.94 or later. Done 2026-11-13 with
      kani 0.68.0: `Cargo.toml` is on 0.9, `make verify` passes, `.sqlx/` is regenerated and
      `make test-integration` passes 61 of 61. Steps are in
      `docs/engineering_decisions/0028-sqlx-0-8-and-rsa-advisory.md`. Moved from Stage 2: it
      waits on an upstream release, and RUSTSEC-2023-0071 is accepted meanwhile only while
      `rsa` is not compiled.

- [x] `[!]` Analysis cache keyed by **tarball content digest** (install-script presence,
      source diff, capability analysis — permanently valid). Metadata always passes
      through to upstream; no binary caching.
      The key and the hit/miss branch landed in Stage 1 (`src/verified.rs`), which records
      which digests have been fetched and verified. What is left here is the analysis the
      entry carries, and persistence: the Stage 1 cache is per-process and holds a digest
      and nothing else.
      Done 2026-09-27. `artifact_analysis` carries the install scripts and
      `artifact_attestation` the verified identity, both by digest, in Postgres with
      `BYRLE_DATABASE_URL` and shared between proxies; without it, in process. Each row
      is read back only by the reader or verifier that wrote it, so "permanently valid"
      holds per reader ([artifact-analysis-store](docs/engineering_decisions/0063-artifact-analysis-store.md)).
      Source diff and capability analysis will be stored the same way when they exist.
- [x] `[!]` Reproducible verdicts: same policy + same intel snapshot = same result
      Done 2026-09-27. Each pinned audit line records the date, the policy digest, the
      build, the reader, the verifier and every fact the engine read. `byrle audit verify`
      decides each line again and exits 1 when one differs. Resolution lines are not
      replayed ([reproducible-verdicts](docs/engineering_decisions/0070-reproducible-verdicts.md)).
- [x] `[!]` `byrle policy check --strict`: nonzero exit on unacknowledged loosening
      Closed 2026-09-27 without new code. Schema v1 refuses a loosening entry with neither
      `expires` nor `permanent: true`, so none is unacknowledged. `policy diff` sets exit
      bit 1 on a loosening, which is the CI gate for a weakening change. `--strict` exits 1
      on dead entries ([policy-check](docs/engineering_decisions/0034-policy-check.md)).
- [x] `[!]` Observe mode: one environment variable switches the whole proxy between enforce
      and observe. Enforce is the default. Decided 2026-09-27, replacing "warn mode as the
      shipped default" ([observe-mode](docs/engineering_decisions/0071-observe-mode.md)).
      Done 2026-09-28: `BYRLE_MODE=observe` serves what the policy refuses, logs it at
      WARN, and audits it with `answered: served`.
- [x] Latency budget and benchmarks on a large lockfile (cold and warm cache)
  - [x] Benchmarks: `make bench`. Measured 2026-09-28: through an analysed proxy, npm
        207 packages 9.7 s against 9.4 s direct, PyPI 18 packages 11.6 s against 9.0 s
        ([latency-benchmarks](docs/engineering_decisions/0075-latency-benchmarks.md)).
  - [x] Set a latency budget: how much an install through the proxy may add over the
        same install direct, for an analysed proxy and for a cold one, and whether
        `make bench` fails over it. Set by the user 2026-10-13: analysed at most 1.5
        times direct, cold at most 2 times, a filled client cache at most 1 s over;
        since 2026-10-14 the first two may instead be 3 s over direct, whichever is larger;
        `make bench` exits 1 over it. Measured as deployed: analysed npm 1.25 times and
        PyPI 1.38; cold npm 1.64 and PyPI 1.45
        ([latency-benchmarks](docs/engineering_decisions/0075-latency-benchmarks.md#budget)).
  - [x] `byrle warm` took 100.8 s where a cold `npm ci` took 20.1 s: it warmed every
        platform's optional packages, and fetched every metadata document through the
        client path. Done 2026-09-28: npm artifacts are asked for by the lockfile's path,
        for this machine's platform by default, in 16.9 s
        ([warm](docs/engineering_decisions/0074-warm.md)).
- [x] Provenance identity refusals of release channels and moved repositories. Found
      2026-10-13 by `make bench`: the defaults refused `@rolldown/pluginutils@1.0.1` and
      `scikit-learn@1.9.1`. Done 2026-10-13: an identity passes once an attested version
      from it is `provenance_window_days` old, searched through `BYRLE_PROVENANCE_HISTORY`
      established versions; 382 of 30,261 npm versions refused, from 2,339
      ([provenance-check](docs/engineering_decisions/0066-provenance-check.md))
- [ ] ACME / Let's Encrypt support; document fronting with nginx
  - [x] Fronting with nginx: `docs/fronting-tls.md`, run against the proxy by `make
        smoke-tls-front`, 2026-09-29. Caddy was removed 2026-10-12
        ([tls-front-nginx](docs/engineering_decisions/0100-tls-front-nginx.md)).
  - [ ] ACME: the nginx configuration reads certbot's certificate paths. certbot is not
        run: the test has no public name. Nothing in byrle itself speaks ACME.
- [x] Honor `HTTPS_PROXY` for upstream traffic
      Done 2026-09-28. reqwest already read it, and `HTTP_PROXY` and `NO_PROXY`. Added:
      the variables in `--help`, the proxy in effect in the startup log, and `make
      smoke-proxy` ([upstream-forward-proxy](docs/engineering_decisions/0072-upstream-forward-proxy.md)).
- [x] Proxy-unavailable behavior + documented break-glass path
      Done 2026-09-28. `docs/break-glass.md`: per-client commands for installing past a
      proxy that is down, measured for npm and uv, and releasing a refused package with a
      policy exception and `SIGHUP`, which now reloads the policy
      ([policy-reload](docs/engineering_decisions/0073-policy-reload.md)).
- [x] Our own releases published with provenance attestations. Workflow done 2026-10-14:
      `.github/workflows/release.yml` builds static musl x86_64 and aarch64 binaries and an image
      on ghcr.io from them, each attested with `actions/attest-build-provenance`, on a `v*`
      tag matching `Cargo.toml`
      ([release-provenance](docs/engineering_decisions/0108-release-provenance.md)). Left: push
      the first tag, and check its attestations with `gh attestation verify`. Done 2026-10-14:
      v0.1.0, static musl x86_64 and aarch64, and `ghcr.io/krishardy/byrle:0.1.0`; the
      user checked the attestations
- [x] `SECURITY.md`, disclosure policy, threat model doc
  - [x] Threat model: `docs/threat-model.md`, 2026-09-28.
  - [x] `SECURITY.md`, 2026-09-28. Reports go to GitHub private vulnerability reporting
        or vltbcnsec@gmail.com. No fixed response time, disclosure when a fix ships,
        latest release only.
- [ ] Measure GuardDog's two email-domain rules, `potentially_compromised_email_domain` and
      `unclaimed_maintainer_email_domain`, once the sandbox has a SOCKS5 proxy allowing
      WHOIS, TCP port 43. Moved from Stage 4 on 2026-10-01. Checked that day: the only
      egress is `egress-proxy:3128`, and `whois.verisign-grs.com` does not resolve.
- [ ] Get one external team running it in blocking mode; fix what they hit. Runbook written
      2026-10-14 for v0.1.0: [runbook](docs/runbook.md). Left: a team, and what they send
      back

**Exit:** an external team runs it enforcing for two weeks without disabling it.

---

## Stage 6 — More ecosystems (cargo, Go, Maven)

Plan for cargo and the adapter interface before it: [cargo-plan](docs/cargo-plan.md),
2026-10-14. Its decisions Q1 to Q6 come first.

- [x] cargo: sparse index transport adapter. Done 2026-10-14, [cargo-plan](docs/cargo-plan.md)
      step 2: `src/ecosystem/cargo/`, `config.json`, index files filtered, downloads
      verified against `cksum`.
- [x] cargo: source replacement configuration + onboarding docs. Done 2026-10-14,
      cargo-plan steps 5 and 7: `[source.crates-io] replace-with` in `docs/quickstart.md`, and
      `byrle doctor` reads `~/.cargo/config.toml`.
- [x] cargo: `build.rs` mapped to install-script semantics. Done 2026-10-14, cargo-plan
      step 3: a build script or `proc-macro` read from the `.crate` is refused under
      `install_scripts: block`. `make smoke-cargo` 8/8 on 2026-10-16.
- [x] Go adapter (`GOPROXY`). Moved from Deferred / post-v1 on 2026-09-27. The checksum DB
      already covers tamper-evidence. Done 2026-10-16, [go-plan](docs/go-plan.md) steps 1
      to 7: `make smoke-go` 6/6, and smoke-npm, smoke-python and smoke-cargo pass.
- [x] Maven adapter (`settings.xml` mirror). Moved from Deferred / post-v1 on 2026-09-27.
      Done 2026-10-18, [maven-plan](docs/maven-plan.md) steps 1 to 9, the Gradle plugin
      portal and Gradle's lockfiles included: `make smoke-maven` 7/7, and smoke-npm,
      smoke-python, smoke-cargo and smoke-go pass.
- [ ] Declare the adapter interface stable and document it for contributors

**Exit:** five protocols on one unchanged interface.

---

## Stage 7 — Launch

- [x] `[!]` README with per-ecosystem maturity tiers stated prominently
      Done 2026-09-29: npm and PyPI `enforcing`, cargo, Go and Maven not built, each tier
      defined in the README.
- [x] `[!]` Quickstart per ecosystem (npm, PyPI, cargo)
  - [x] npm and PyPI: `docs/quickstart.md`, 2026-09-29, each step run against the binary.
  - [x] cargo, with Stage 6. Done 2026-10-14, cargo-plan step 7.
- [x] `[!]` Policy reference doc with every rule and its monotonicity direction
      Done 2026-09-28: `docs/policy-reference.md`, its example checked by `policy check`.
- [x] License: **Apache-2.0** (decided)
- [ ] `[!]` Add LICENSE, DCO sign-off in CONTRIBUTING, trademark note
  - [x] `LICENSE`, Apache-2.0, and `license` in `Cargo.toml`. 2026-09-28.
  - [x] `CONTRIBUTING.md` with the DCO 1.1 and `git commit -s`. 2026-09-28.
  - [x] A check that every commit is signed off. 2026-10-19, ad-hoc #46: `make signed-off`,
        on pull requests in CI.
  - [ ] The trademark note.
- [x] `[!]` README: document known bypass vectors honestly (plan §7)
      Done 2026-09-29: the README summarises them and links `docs/threat-model.md`.
- [x] Name availability check across npm, PyPI, crates.io, GitHub. Done in Stage 1: all
      four exact-name lookups return 404, with known-existing controls returning 200 in
      the same run.
- [x] `[!]` **Cultural consultation on the name `waharoa`.** An informal consultation, for
      a first reaction to the name, was held in September 2026. The person consulted was not enthusiastic about the name, was concerned that the
      project has no Māori developers, and suggested something akin to Kaitiaki, which is
      heavily overloaded. A te reo Māori name would have to be asked for; that may be
      revisited if the project gains support and local Māori engineers become involved.
      The project is renamed to `byrle`, the rename item in Stage 4.5
      ([project-name-waharoa](docs/engineering_decisions/0011-project-name-waharoa.md#consultation-result)).
      Original item: a human conversation, not a
      lookup, and the remaining gate on the name. Moved here from Stage 1 because it
      blocks release rather than development: until then the name appears only in a binary
      nobody outside this repository runs. If the answer is no, the rename is a
      find-and-replace plus the registry check above run again on the new name, so do this
      early enough in the stage that a rename is not competing with the announcement.
      See the plan header.
- [ ] Migration guide from Socket Firewall Free / pkggate
- [ ] CONTRIBUTING.md, adapter authoring guide, detector authoring guide, and a stream
      authoring guide for third-party advisory sources. The last moved from Stage 2: it
      documents `intel::stream::Stream` and the capability grants for someone outside this
      repository, which is a launch concern rather than a decision-layer one.
      [stream-descriptor-table](docs/engineering_decisions/0043-stream-descriptor-table.md)
- [ ] OSV mirror distribution plan (plan §10.6)
- [ ] Announce: OpenSSF slack, HN, relevant ecosystem security channels

---

## Stage 8 — Reporting (accounts and notifications)

**Goal:** a user with an account can see what they have installed through the proxy, and is
told by email when something they installed turns out to be malicious or vulnerable.

- Accounts, and requests naming them: moved to Stage 4.9 on 2026-10-11
  ([admin-plan](docs/admin-plan.md) §6).
- [ ] A list of every dependency the user has installed: purl, version, first and last
      install, and the verdict at the time. Built from Stage 4.9's `request_log`.
- [ ] Email when a dependency the user installed gets a new malware advisory: a `MAL-`
      record or a Datadog entry that a refresh loaded and the previous snapshot did not
      hold, matched against the user's installed versions. The matching is built in
      Stage 4.9 as console alerts.
- [ ] Email when a dependency the user installed gets a new critical or high vulnerability:
      a new advisory scored 7.0 or above, or banded `HIGH` or `CRITICAL`, matched the same
      way.

Decided 2026-09-19:
[reporting-accounts-and-notifications](docs/engineering_decisions/0055-reporting-accounts-and-notifications.md).

| Question | Decided |
|---|---|
| How a request names its account | a token per account, sent as each client sends a registry credential |
| Where accounts and installs live | new tables in the intel Postgres |
| How email is sent | an outbox table an external mailer reads and marks sent |
| What is new for an account | a notification not yet written for that (account, advisory, version); existing matches recorded as sent when the account is created |

- [x] The proxy forwards a client's `Authorization` header upstream: `is_hop_by_hop` does
      not list it. A token sent to the proxy reaches registry.npmjs.org or pypi.org.
      Fixed 2026-09-19: `proxy::handle` drops it.
- [ ] A credential for a private upstream, in the proxy's configuration. Until 2026-09-19 a
      private registry behind the proxy was reached with whatever `Authorization` the client
      sent; the proxy no longer forwards it, so an upstream that needs a credential is not
      reachable until this exists.

- [ ] File upstream issues asking npm / pip / uv / cargo to honor `429` + `Retry-After`.
      Moved from Ad-hoc item 10 on 2026-09-29. Four of five npm-ecosystem clients ignore
      `Retry-After`, and two treat 429 as terminal: see
      `docs/engineering_decisions/0021-deferral-status-codes.md`. A proxy rate-limiting is a
      real scenario on its own, so the patch stands without byrle.

**Exit:** a user who installed a package through the proxy is emailed within one refresh of
a malware or critical/high advisory for the version they installed.

---

## Deferred / post-v1

- [ ] `[!]` Offline / air-gapped mode with pinnable intel snapshots. Moved from Stage 5 on
      2026-09-27. A pinned verdict already records every advisory it read, so
      `byrle audit verify` does not need a kept snapshot
      ([reproducible-verdicts](docs/engineering_decisions/0070-reproducible-verdicts.md)).

- [ ] **Everything that needs a policy surface beyond schema v1.** Five Stage 2 items with
      one cause: the v1 key set is closed and held by `the_version_1_key_set_is_closed`, so
      none of them can be configured without a v2.
      [policy-schema-v1-frozen](docs/engineering_decisions/0030-policy-schema-v1-frozen.md).
  - [ ] Per-stream enable/disable.
  - [ ] Per-stream refresh scheduling, rate limits and API key config. `byrle refresh`
        loads every stream in `intel::stream::ALL` on each run and reads one token from the
        environment.
  - [ ] Plugin-declared capabilities, operator-overridable, promotion harder than demotion.
        `intel::capabilities_of` reads the grants this build declares and an operator cannot
        change them.
  - [ ] Configurable severity precedence when streams disagree on CVSS. Today the highest
        score stands, the direction `max_cvss` reads, set in `Facts::with_intel`.
  - [ ] Configurable fail-open/fail-closed on stream unavailability. Closed is built and is
        the default anyone would want; the setting is what is missing.
- [ ] **NVD stream**, three Stage 2 items with one subject. Licence-cleared: public domain,
      nothing owed. `enrich`-only for npm and PyPI, joined on exact CVE id, because NVD is
      keyed by CPE and cannot be asked about a package.
      [nvd-role-and-stream-capabilities](docs/engineering_decisions/0008-nvd-role-and-stream-capabilities.md).
  - [ ] Its enrichment runs as a background job, never on the hot path.
  - [ ] Revisit the `match` capability when the Stage 6 Maven adapter is scoped, where CPE
        coverage is stronger.
  - [ ] Deferred rather than staged: `enrich` has no implemented producer, so NVD would be
        the first, and CISA's KEV catalogue already exercises the same seam at lower cost.
- [ ] **AI agent profiles** — stricter policy for agent-initiated installs
- [ ] Rate limiting on novel package introduction
- [ ] Approval-request flow as an alternative to hard block
- [ ] Rego escape hatch for complex org policies
- [ ] Install-time sandboxing
- [ ] Hosted intel service (only if there is clear demand and it stays optional)
- [ ] **Aikido Intel stream.** Requires a commercial account, so it is not a free public
      feed and cannot be a dependency of the launch. Revisit after launch, when there is a
      running project to approach them about sponsorship with. It was the highest-value
      non-OSV addition in the original list; what replaces it is OSSF's 221,548 npm malware
      records, which are measured rather than claimed.
