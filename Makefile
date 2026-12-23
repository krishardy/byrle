.PHONY: help dev-setup build clean lint semgrep opengrep trufflehog trivy codeql sast test test-integration coverage mutants mutants-status release-check release-binary release-image-context verify sqlx-prepare check-deps update-deps smoke-npm smoke-python smoke-cargo smoke-go smoke-maven smoke-npm-clients smoke-proxy smoke-tls-front smoke-compose ansible-check opentofu-check smoke-console bench memory retry-matrix offsite-urls inspect spike-config duplicates commit-fixup pr-signatures install-shellcheck install-opengrep install-codeql install-java install-gradle ci-setup start-dev-db start-dev-server reset-dev-db guarddog-image start-guarddog

help:
	@echo "byrle targets:"
	@echo "  dev-setup      install development dependencies"
	@echo "  build          build the byrle binary (release profile)"
	@echo "  clean          remove target/, the spike's target/, dist/ and __pycache__"
	@echo "  lint           rustfmt, clippy and shellcheck, warnings as errors"
	@echo "  semgrep        pattern-based static analysis"
	@echo "  opengrep       semgrep's rules run by opengrep, not part of sast"
	@echo "  trufflehog     credential scanning (working tree and git history)"
	@echo "  trivy          container/Containerfile misconfigurations and dev image vulnerabilities"
	@echo "  codeql         CodeQL with GitHub code scanning's queries, rust, python and actions"
	@echo "  sast           semgrep + trufflehog + trivy + codeql"
	@echo "  test           unit tests"
	@echo "  test-integration  tests needing a real Postgres, in a container or local cluster"
	@echo "  sqlx-prepare   regenerate .sqlx/, the offline query cache"
	@echo "  coverage       unit test coverage, failing under the CLAUDE.md floor"
	@echo "  mutants        mutation testing of the Rust changed since BASE (default HEAD), with a Postgres"
	@echo "  mutants-status how far the current or last mutants run is, and what it missed"
	@echo "  release-check  whether TAG names the version in Cargo.toml"
	@echo "  release-binary a release tarball for this machine in dist/, with its sha256"
	@echo "  release-image-context  unpack dist/ tarballs for container/Containerfile.release"
	@echo "  release-image  build and push the release image from dist/image; TAG=, REPO="
	@echo "  verify         formal verification (kani)"
	@echo "  check-deps     vulnerable and out-of-date dependencies"
	@echo "  update-deps    update Cargo.lock within the manifest's constraints, and pinned image digests"
	@echo "  start-dev-db   start the development Postgres in podman-compose, on 127.0.0.1:DEV_DB_PORT"
	@echo "  start-dev-server  start-dev-db, then byrle on the host with cargo run, in the foreground"
	@echo "  reset-dev-db   delete the development Postgres and its volume, then start-dev-db"
	@echo "  guarddog-image build the GuardDog detector service's image"
	@echo "  start-guarddog start the GuardDog detector service on 127.0.0.1:GUARDDOG_PORT (8090)"
	@echo "  smoke-npm      what the proxy does, checked with npm"
	@echo "  smoke-python   what the proxy does for PyPI, checked with pip and uv"
	@echo "  smoke-cargo    what the proxy does for crates.io, checked with cargo"
	@echo "  smoke-go       what the proxy does for Go modules, checked with go on TLS"
	@echo "  smoke-maven    what the proxy does for Maven, checked with mvn and Gradle on TLS"
	@echo "  smoke-npm-clients  whether npm's other four clients route artifacts through it"
	@echo "  smoke-proxy    whether upstream traffic honours HTTP_PROXY, HTTPS_PROXY and NO_PROXY"
	@echo "  smoke-tls-front  the proxy behind nginx on TLS, checked with npm and pip"
	@echo "  smoke-compose  deployment/compose up with a local CA, checked through nginx;"
	@echo "                 BYRLE_IMAGE=<image>, COMPOSE=<command>"
	@echo "  ansible-check  syntax-check and ansible-lint deployment/ansible, with pinned versions"
	@echo "  opentofu-check  tofu fmt and validate deployment/opentofu-aws, with a pinned OpenTofu"
	@echo "  smoke-console    the Stage 4.9 exit test: installs, the console API, alerts, Dex login"
	@echo "  bench          install times through the proxy against direct, for npm and uv"
	@echo "  memory         the proxy's peak, median and idle RSS under install and document loads"
	@echo "  retry-matrix   what each client does when the proxy defers a request"
	@echo "  offsite-urls   which packument URLs each client fetches as written"
	@echo "  inspect        show one request per client, for looking at by eye"
	@echo "  spike-config   re-run the config-format spike (plan §5, decision #11)"
	@echo "  duplicates     repeated code blocks and string literals (docs/duplication-catalogue.md)"
	@echo "  commit-fixup   list unpushed commits that credit Claude, are unsigned or not signed off;"
	@echo "                 FIX=1 [KEY=<id>] rewrites them; BASE=<commit>, ALL=1, CHECKS=<names>"
	@echo "  pr-signatures  PR=<number> [REPO=<owner>/<name>]: each commit in a pull request has a"
	@echo "                 signature GitHub verified"
	@echo "  install-shellcheck  the pinned shellcheck into ~/.local/bin, or SHELLCHECK_DEST"
	@echo "  install-opengrep    the pinned opengrep into ~/.local/bin, or OPENGREP_DEST"
	@echo "  install-codeql the pinned CodeQL bundle into ~/.local/share/codeql, or CODEQL_DEST"
	@echo "  install-java   the pinned JDK and Maven into ~/.local, linked in ~/.local/bin"
	@echo "  install-gradle the pinned Gradle into ~/.local, linked in ~/.local/bin"
	@echo "  ci-setup       the tools CI job JOB=lint|test|sqlx|codeql needs"

# The repository path as trufflehog sees it, which is the real path for a native
# binary. Override it if trufflehog runs in a container, where the repository is
# visible at the mount point rather than at its host path:
#   make trufflehog TRUFFLEHOG_REPO_ROOT=/pwd
TRUFFLEHOG_REPO_ROOT ?= $(CURDIR)

# The development database's role, password, database and host port, for start-dev-db,
# start-dev-server and reset-dev-db. Postgres reads the first three only when it creates
# its volume; see container/compose.yaml.
DEV_DB_USER ?= byrle
DEV_DB_PASSWORD ?= byrle
DEV_DB_NAME ?= byrle
DEV_DB_PORT ?= 5433
DEV_DB_ARGS = $(DEV_DB_USER) $(DEV_DB_PASSWORD) $(DEV_DB_NAME) $(DEV_DB_PORT)

# Recipes stay one-line wrappers; the logic lives in scripts/make/<target>.sh
dev-setup:
	@scripts/make/dev-setup.sh

build:
	@scripts/make/build.sh

clean:
	@scripts/make/clean.sh

lint:
	@scripts/make/lint.sh

semgrep:
	@scripts/make/semgrep.sh

opengrep:
	@scripts/make/opengrep.sh

trufflehog:
	@TRUFFLEHOG_REPO_ROOT='$(TRUFFLEHOG_REPO_ROOT)' scripts/make/trufflehog.sh

# Prerequisites, so each scanner is runnable on its own. Make stops at the first
# failing prerequisite; use `make -k sast` to run all of them regardless.
trivy:
	@scripts/make/trivy.sh

codeql:
	@scripts/make/codeql.sh

sast: semgrep trufflehog trivy codeql

test:
	@cargo test

test-integration:
	@scripts/make/test-integration.sh

sqlx-prepare:
	@scripts/make/sqlx-prepare.sh $(ARGS)

coverage:
	@scripts/make/coverage.sh

mutants:
	@scripts/make/mutants.sh $(BASE)

mutants-status:
	@scripts/make/mutants-status.py

release-check:
	@scripts/make/release-check.sh $(TAG)

release-binary:
	@scripts/make/release-binary.sh

release-image-context:
	@scripts/make/release-image-context.sh

release-image:
	@TAG="$(TAG)" REPO="$(REPO)" scripts/make/release-image.sh

verify:
	@scripts/make/verify.sh

check-deps:
	@scripts/make/check-deps.sh

update-deps:
	@scripts/make/update-deps.sh

start-dev-db:
	@scripts/make/start-dev-db.sh $(DEV_DB_ARGS)

start-dev-server: start-dev-db
	@scripts/make/start-dev-server.sh $(DEV_DB_ARGS)

reset-dev-db:
	@scripts/make/reset-dev-db.sh $(DEV_DB_ARGS)

guarddog-image:
	@scripts/make/guarddog-image.sh

start-guarddog:
	@scripts/make/start-guarddog.sh

smoke-npm:
	@scripts/make/smoke-npm.sh

smoke-python:
	@scripts/make/smoke-python.sh

smoke-cargo:
	@scripts/make/smoke-cargo.sh

smoke-go:
	@scripts/make/smoke-go.sh

smoke-maven:
	@scripts/make/smoke-maven.sh

smoke-npm-clients:
	@scripts/make/smoke-npm-clients.sh

smoke-proxy:
	@scripts/make/smoke-proxy.sh

smoke-tls-front:
	@scripts/make/smoke-tls-front.sh

smoke-compose:
	@scripts/make/smoke-compose.sh

ansible-check:
	@scripts/make/ansible-check.sh

opentofu-check:
	@scripts/make/opentofu-check.sh

smoke-console:
	@scripts/make/smoke-console.sh

bench:
	@scripts/make/bench.sh

memory:
	@scripts/make/memory.sh

retry-matrix:
	@scripts/make/retry-matrix.sh

offsite-urls:
	@scripts/make/offsite-urls.sh

inspect:
	@scripts/make/inspect.sh

spike-config:
	@scripts/make/spike-config.sh

duplicates:
	@scripts/make/duplicates.py

commit-fixup:
	@FIX="$(FIX)" KEY="$(KEY)" BASE="$(BASE)" ALL="$(ALL)" CHECKS="$(CHECKS)" scripts/make/commit-fixup.sh

pr-signatures:
	@PR="$(PR)" REPO="$(REPO)" scripts/make/pr-signatures.py

install-shellcheck:
	@scripts/make/install-shellcheck.sh

install-opengrep:
	@scripts/make/install-opengrep.sh

install-codeql:
	@scripts/make/install-codeql.sh

install-java:
	@scripts/make/install-java.sh

install-gradle:
	@scripts/make/install-gradle.sh

ci-setup:
	@scripts/make/ci-setup.sh $(JOB)
