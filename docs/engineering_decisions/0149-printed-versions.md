# `explain` and `artifact` take a version as each ecosystem's clients print it

- **Number:** 0149
- **Status:** Implemented 2026-11-26. `src/ecosystem.rs` (`Printed`,
  `Registry::printed_purl`), each adapter's `paths.rs` (`printed`), `src/cli.rs`.
- **Amends:** [explain-by-npm-name](0143-explain-by-npm-name.md), which added `--npm`.

## Decision

`byrle explain`, `byrle artifact show` and `byrle artifact reanalyse` take one version, with
`--purl` or with one ecosystem's flag, as its client prints the version in an error:

| Flag | Takes | Example | Purl |
|---|---|---|---|
| `--npm` | `name@version` | `@babel/core@7.0.0` | `pkg:npm/%40babel/core@7.0.0` |
| `--python` | `name==version`, extras dropped | `requests[socks]==2.32.3` | `pkg:pypi/requests@2.32.3` |
| `--cargo` | `name@version` or `name v<version>` | `` `serde v1.0.200` `` | `pkg:cargo/serde@1.0.200` |
| `--go` | `module@version` | `golang.org/x/text@v0.14.0` | `pkg:golang/golang.org/x/text@v0.14.0` |
| `--java` | `groupId:artifactId:version`, with Maven's packaging and classifier between, dropped | `org.slf4j:slf4j-api:jar:2.0.13` | `pkg:maven/org.slf4j/slf4j-api@2.0.13` |

Whitespace, cargo's backticks and a trailing `.` or `:` are dropped first: npm and Gradle end
a sentence after the version, and go a clause.

Each flag takes one version, not a range:

| Flag | Refused |
|---|---|
| `--npm`, `--cargo` | anything `semver::Version` does not parse, such as `^4.0.0` |
| `--python` | `===`, a wildcard, a range, anything PEP 440 does not parse |
| `--go` | a version without `v`, `latest` |
| `--java` | a range `[1.0,2.0)`, Gradle's `2.+` and `latest.release`, a property `${v}` |

`artifact reanalyze` is an alias of `artifact reanalyse`.

## How

Each adapter's `Registry::printed` has the flag's wording for an error and a `split`, which
returns the name and version in what the client printed. `Registry::printed_purl` trims,
splits, and builds the purl with `PackageKey::from_registry_name`, so a name the ecosystem
refuses is refused here too. `src/cli.rs` names each ecosystem once, in its flag's value
parser, which the `only_the_adapters_name_an_ecosystem` test allows.
