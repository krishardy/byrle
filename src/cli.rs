//! The command line: which command runs, and its arguments.
//!
//! See `docs/engineering_decisions/0032-cli-parser-clap.md`.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, PartialEq, Parser)]
#[command(
    name = "byrle",
    version,
    about = "Dependency firewall",
    after_help = crate::env::help()
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum Command {
    /// Run the proxy in the foreground
    Daemon,
    /// Check whether this machine installs through the proxy
    Doctor,
    /// What this build does for each ecosystem, and which streams cover it
    Status,
    /// Why a package is allowed or refused
    Explain(Explain),
    /// Work with the audit log
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Read what the intel store records
    #[command(subcommand)]
    Intel(IntelCommand),
    /// Work with policy files
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Work with lockfiles
    #[command(subcommand)]
    Lockfile(LockfileCommand),
    #[command(
        about = "Ask a running proxy for every artifact a lockfile locks, so each is \
                       analysed before a client asks for it. The exit code is the OR of 1 for \
                       a failure and 2 for an artifact still being analysed, and 4 on its own \
                       for an error"
    )]
    Warm(Warm),
    #[command(about = format!(
        "Load OSV, GitHub, CISA KEV and Datadog intel into the Postgres at {}",
        crate::env::DATABASE_URL
    ))]
    Refresh(Refresh),
    /// Create, list and disable accounts; set passwords; link OIDC identities
    #[command(subcommand)]
    Account(AccountCommand),
    /// Create, list and revoke the proxy tokens that identify an account on each request
    #[command(subcommand)]
    Token(TokenCommand),
    /// Print what each artifact was decided on, and what was decided
    #[command(subcommand)]
    Artifact(ArtifactCommand),
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum ArtifactCommand {
    #[command(
        about = "The latest decision on each artifact named: its features and its disposition, \
                       as a list, or as JSON Lines with -o json. Exits 1 when none is recorded"
    )]
    Show(ShowArtifact),
    /// Every decision recorded, oldest first, as JSON Lines
    Export(ExportDecisions),
    #[command(
        about = "Delete what was found in each artifact named, so the proxy analyses it again \
                       on its next fetch: install scripts, source, attestations, signatures, \
                       VirusTotal and each detector. Decisions are kept. Exits 1 when nothing \
                       is recorded on it"
    )]
    #[command(visible_alias = "reanalyze")]
    Reanalyse(ReanalyseArtifact),
}

#[derive(Debug, Default, PartialEq, Args)]
pub struct ReanalyseArtifact {
    #[command(flatten)]
    pub target: ArtifactTarget,
}

#[derive(Debug, Default, PartialEq, Args)]
pub struct ShowArtifact {
    #[command(flatten)]
    pub target: ArtifactTarget,
    /// How each decision is printed: a list to read, or the JSON line the store keeps
    #[arg(short, long, value_enum, default_value_t = Output::Text)]
    pub output: Output,
}

/// How `artifact show` prints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Output {
    #[default]
    Text,
    Json,
}

/// `artifact show --digest <digest>`, `--purl <purl>` or one ecosystem's flag, exactly one.
#[derive(Debug, Default, PartialEq, Args)]
#[group(required = true, multiple = false)]
pub struct ArtifactTarget {
    /// One artifact's digest, for example sha512-...
    #[arg(long, value_name = "DIGEST", value_parser = boxed(crate::analysis::decision::Artifact::digest))]
    pub digest: Option<Boxed>,
    /// One package version, for example pkg:npm/ms@2.1.3. A PyPI version has one artifact per file
    #[arg(long, value_name = "PURL", value_parser = boxed(crate::analysis::decision::Artifact::version))]
    pub purl: Option<Boxed>,
    /// One npm package version as npm prints it, for example @babel/core@7.0.0
    #[arg(long, value_name = "NAME@VERSION", value_parser = boxed(artifact_of(npm_purl)))]
    pub npm: Option<Boxed>,
    /// One PyPI version as pip and uv print it, for example requests==2.32.3
    #[arg(long, value_name = "NAME==VERSION", value_parser = boxed(artifact_of(python_purl)))]
    pub python: Option<Boxed>,
    /// One crate version as cargo prints it, for example serde@1.0.200 or "serde v1.0.200"
    #[arg(long, value_name = "NAME@VERSION", value_parser = boxed(artifact_of(cargo_purl)))]
    pub cargo: Option<Boxed>,
    /// One Go module version as go prints it, for example golang.org/x/text@v0.14.0
    #[arg(long, value_name = "MODULE@VERSION", value_parser = boxed(artifact_of(go_purl)))]
    pub go: Option<Boxed>,
    /// One Maven version as mvn and Gradle print it, for example org.slf4j:slf4j-api:jar:2.0.13
    #[arg(long, value_name = "GROUP:ARTIFACT:VERSION", value_parser = boxed(artifact_of(java_purl)))]
    pub java: Option<Boxed>,
}

impl ArtifactTarget {
    /// The artifact asked about, from whichever argument was given.
    pub fn artifact(&self) -> &crate::analysis::decision::Artifact {
        [
            &self.digest,
            &self.purl,
            &self.npm,
            &self.python,
            &self.cargo,
            &self.go,
            &self.java,
        ]
        .into_iter()
        .find_map(Option::as_deref)
        .expect("clap requires one of them")
    }
}

#[derive(Debug, PartialEq, Args)]
pub struct ExportDecisions {
    /// The first day, YYYY-MM-DD, UTC
    #[arg(long, value_parser = crate::analysis::decision::day)]
    pub since: Option<String>,
    /// The last day, YYYY-MM-DD, UTC, included
    #[arg(long, value_parser = crate::analysis::decision::day)]
    pub until: Option<String>,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum AccountCommand {
    /// Create an account
    Create(AccountCreate),
    /// Disable an account. Its tokens stop working
    Disable(AccountName),
    /// Set an account's console password, read from the first line of stdin
    Password(AccountName),
    /// Let an OIDC identity log in to the console as an account
    Link(AccountLink),
    /// List every account
    List,
}

#[derive(Debug, PartialEq, Args)]
pub struct AccountCreate {
    /// 1 to 64 of a-z, 0-9, `.`, `_` and `-`
    #[arg(value_parser = crate::account::Name::parse)]
    pub name: crate::account::Name,
    /// A role it holds, such as `admin`. Repeat for more than one
    #[arg(long = "role", value_parser = crate::account::Role::parse)]
    pub roles: Vec<crate::account::Role>,
}

#[derive(Debug, PartialEq, Args)]
pub struct AccountLink {
    /// The account it logs in as
    #[arg(value_parser = crate::account::Name::parse)]
    pub name: crate::account::Name,
    /// The provider's issuer URL, as the console is configured with
    #[arg(long)]
    pub issuer: String,
    /// The identity's `sub` at the provider
    #[arg(long)]
    pub subject: String,
}

#[derive(Debug, PartialEq, Args)]
pub struct AccountName {
    /// 1 to 64 of a-z, 0-9, `.`, `_` and `-`
    #[arg(value_parser = crate::account::Name::parse)]
    pub name: crate::account::Name,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum TokenCommand {
    /// Create a token and print it on stdout. It is shown once
    Create(TokenName),
    /// Revoke a token
    Revoke(TokenName),
    /// List tokens, without the tokens themselves
    List(TokenList),
}

#[derive(Debug, PartialEq, Args)]
pub struct TokenName {
    /// The account the token belongs to
    #[arg(value_parser = crate::account::Name::parse)]
    pub account: crate::account::Name,
    /// The token's name, unique within the account, such as the machine it is for
    #[arg(value_parser = crate::account::Name::parse)]
    pub name: crate::account::Name,
}

#[derive(Debug, PartialEq, Args)]
pub struct TokenList {
    /// Only this account's tokens
    #[arg(value_parser = crate::account::Name::parse)]
    pub account: Option<crate::account::Name>,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum AuditCommand {
    #[command(
        about = "Decide each pinned line again from the inputs it recorded. The exit \
                       code is the OR of 1 for a line that decides differently, 2 for one that \
                       cannot be decided again, and 4 on its own for an error"
    )]
    Verify(Verify),
}

#[derive(Debug, PartialEq, Args)]
pub struct Verify {
    /// The audit log. The files rotated from it are read too, oldest first
    pub log: PathBuf,
    /// A policy file a line may have been decided under, matched by digest
    #[arg(long, required = true)]
    pub policy: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Args)]
pub struct Refresh {
    #[arg(
        long,
        value_name = "STREAM",
        value_parser = clap::builder::PossibleValuesParser::new(
            crate::intel::stream::all().iter().map(|declared| declared.stream)
        ),
        help = "Load this stream even when it parses to under half the rows stored for it. \
                Repeatable"
    )]
    pub force: Vec<String>,
}

#[derive(Debug, PartialEq, Args)]
pub struct Warm {
    /// A lockfile whose artifacts to ask for. Repeatable
    #[arg(long, value_name = "PATH", required = true)]
    pub lockfile: Vec<PathBuf>,
    /// The proxy to ask [default: the proxy URL, or the listen address]
    #[arg(long, value_name = "URL")]
    pub proxy: Option<String>,
    #[arg(
        long,
        value_name = "PLATFORM",
        value_parser = crate::lockfile::Target::parse,
        help = "Ask only for artifacts that install on this platform, <os>-<cpu> or \
                <os>-<cpu>-<libc> in npm's names, such as linux-x64. Repeatable [default: \
                this machine's]"
    )]
    pub platform: Vec<crate::lockfile::Target>,
    /// Ask for every platform's artifacts
    #[arg(long, conflicts_with = "platform")]
    pub all_platforms: bool,
    /// Stop asking for an artifact still being analysed after this long
    #[arg(long, value_name = "SECONDS", default_value_t = crate::warm::DEFAULT_DEADLINE.as_secs())]
    pub deadline: u64,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum IntelCommand {
    /// Each stream every `byrle refresh` loaded or did not, newest first
    History(History),
}

#[derive(Debug, PartialEq, Args)]
pub struct History {
    /// Most entries to print
    #[arg(long, default_value_t = DEFAULT_HISTORY_LIMIT, value_parser = clap::value_parser!(u32).range(1..))]
    pub limit: u32,
}

/// How many entries `intel history` prints unless told.
pub const DEFAULT_HISTORY_LIMIT: u32 = 20;

/// `explain --policy`, `--purl <purl>` or one ecosystem's flag, exactly one.
#[derive(Debug, Default, PartialEq, Args)]
#[group(required = true, multiple = false)]
pub struct Explain {
    #[arg(long, help = format!(
        "The policy in {} as loaded, and which checks can fire",
        crate::env::POLICY
    ))]
    pub policy: bool,
    /// One package version, for example pkg:npm/lodash@4.17.21
    #[arg(long, value_name = "PURL")]
    pub purl: Option<String>,
    /// One npm package version as npm prints it, for example @babel/core@7.0.0
    #[arg(long, value_name = "NAME@VERSION", value_parser = npm_purl)]
    pub npm: Option<String>,
    /// One PyPI version as pip and uv print it, for example requests==2.32.3
    #[arg(long, value_name = "NAME==VERSION", value_parser = python_purl)]
    pub python: Option<String>,
    /// One crate version as cargo prints it, for example serde@1.0.200 or "serde v1.0.200"
    #[arg(long, value_name = "NAME@VERSION", value_parser = cargo_purl)]
    pub cargo: Option<String>,
    /// One Go module version as go prints it, for example golang.org/x/text@v0.14.0
    #[arg(long, value_name = "MODULE@VERSION", value_parser = go_purl)]
    pub go: Option<String>,
    /// One Maven version as mvn and Gradle print it, for example org.slf4j:slf4j-api:jar:2.0.13
    #[arg(long, value_name = "GROUP:ARTIFACT:VERSION", value_parser = java_purl)]
    pub java: Option<String>,
}

impl Explain {
    /// The purl asked about: `--purl` as given, or an ecosystem's flag's as a purl. `None`
    /// for `--policy`.
    pub fn purl(&self) -> Option<&str> {
        [
            &self.purl,
            &self.npm,
            &self.python,
            &self.cargo,
            &self.go,
            &self.java,
        ]
        .into_iter()
        .find_map(Option::as_deref)
    }
}

/// Each ecosystem flag's argument, one version as its clients print it, as a purl
/// (0143-explain-by-npm-name.md, 0149-printed-versions.md).
fn npm_purl(spec: &str) -> Result<String, String> {
    printed(crate::identity::Ecosystem::Npm, spec)
}

fn python_purl(spec: &str) -> Result<String, String> {
    printed(crate::identity::Ecosystem::PyPI, spec)
}

fn cargo_purl(spec: &str) -> Result<String, String> {
    printed(crate::identity::Ecosystem::Cargo, spec)
}

fn go_purl(spec: &str) -> Result<String, String> {
    printed(crate::identity::Ecosystem::Go, spec)
}

fn java_purl(spec: &str) -> Result<String, String> {
    printed(crate::identity::Ecosystem::Maven, spec)
}

/// `spec` as `ecosystem`'s clients print a version, as a purl.
fn printed(ecosystem: crate::identity::Ecosystem, spec: &str) -> Result<String, String> {
    crate::ecosystem::of(ecosystem).printed_purl(spec)
}

/// `purl`'s parse, then the version its purl names, for `artifact`'s flags.
fn artifact_of(
    purl: fn(&str) -> Result<String, String>,
) -> impl Fn(&str) -> Result<crate::analysis::decision::Artifact, String> + Clone + Send + Sync + 'static
{
    move |spec| purl(spec).and_then(|purl| crate::analysis::decision::Artifact::version(&purl))
}

/// An artifact `artifact`'s flags parse, boxed so [`Command`] stays small.
type Boxed = Box<crate::analysis::decision::Artifact>;

/// `parse`, its artifact boxed.
fn boxed(
    parse: impl Fn(&str) -> Result<crate::analysis::decision::Artifact, String>
    + Clone
    + Send
    + Sync
    + 'static,
) -> impl Fn(&str) -> Result<Boxed, String> + Clone + Send + Sync + 'static {
    move |spec| parse(spec).map(Box::new)
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum LockfileCommand {
    #[command(
        about = "Check that every artifact a lockfile locks is fetched through the proxy, for \
                       a CI job. The exit code is the OR of 1 for an artifact from elsewhere, 2 \
                       for one whose lockfile records no URL, and 4 on its own for an error"
    )]
    Verify(VerifyLockfile),
}

#[derive(Debug, PartialEq, Args)]
pub struct VerifyLockfile {
    /// A lockfile to verify. Repeatable
    #[arg(long, value_name = "PATH", required = true)]
    pub lockfile: Vec<PathBuf>,
    /// The proxy's address, as lockfiles record it [default: the proxy URL]
    #[arg(long, value_name = "URL")]
    pub proxy: Option<String>,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum PolicyCommand {
    #[command(
        about = "Load a policy as the proxy does, and list the package entries that \
                       do nothing. Exits 1 if it is refused"
    )]
    Check(Check),
    #[command(
        about = "Compare two policies over the audit log's and lockfiles' packages. \
                       The exit code is the OR of 1 for a loosening, 2 for a tightening, and 4 \
                       on its own for an error"
    )]
    Diff(Diff),
}

#[derive(Debug, PartialEq, Args)]
pub struct Check {
    /// The policy file
    pub path: PathBuf,
    /// Judge the policy as of this date [default: today, UTC]
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub as_of: Option<jiff::civil::Date>,
    /// Also exit 1 when an entry changes nothing or never applies
    #[arg(long)]
    pub strict: bool,
    #[arg(
        long,
        help = "Ask each registry when the versions cooldown waivers name were published, and \
                report the waivers their version no longer needs"
    )]
    pub fetch: bool,
}

#[derive(Debug, Clone, PartialEq, Args)]
pub struct Diff {
    #[arg(help = format!(
        "The policy in force; with {} set, the policy that would replace the deployment's",
        crate::env::REMOTE_URL
    ))]
    pub from: PathBuf,
    #[arg(help = format!(
        "The policy that would replace it; not given with {} set",
        crate::env::REMOTE_URL
    ))]
    pub to: Option<PathBuf>,
    #[arg(
        long,
        value_name = "DATE",
        value_parser = when,
        help = "Judge <FROM> as of this date, YYYY-MM-DD or +<days>d [default: today, UTC]"
    )]
    pub from_date: Option<When>,
    #[arg(
        long,
        value_name = "DATE",
        value_parser = when,
        help = "Judge <TO> as of this date, YYYY-MM-DD or +<days>d [default: today, UTC]"
    )]
    pub to_date: Option<When>,
    /// Judge both against this kept intel snapshot, not the store's latest load
    #[arg(long, value_name = "ID")]
    pub snapshot: Option<String>,
    /// Compare over this lockfile's packages too. Repeatable
    #[arg(long, value_name = "PATH")]
    pub lockfile: Vec<PathBuf>,
}

/// A date given to `policy diff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    On(jiff::civil::Date),
    /// `+<days>d`.
    DaysFromToday(u32),
}

/// As [`when`] reads it.
impl std::fmt::Display for When {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::On(date) => write!(f, "{date}"),
            Self::DaysFromToday(days) => write!(f, "+{days}d"),
        }
    }
}

impl When {
    /// The date this is, when today is `today`. Past the last date jiff has, that date.
    pub fn date(self, today: jiff::civil::Date) -> jiff::civil::Date {
        match self {
            Self::On(date) => date,
            Self::DaysFromToday(days) => jiff::Span::new()
                .try_days(i64::from(days))
                .map_or(jiff::civil::Date::MAX, |span| today.saturating_add(span)),
        }
    }
}

pub fn when(value: &str) -> Result<When, String> {
    let parsed = match value.strip_prefix('+').and_then(|v| v.strip_suffix('d')) {
        Some(days) => days.parse().ok().map(When::DaysFromToday),
        None => value.parse().ok().map(When::On),
    };
    parsed.ok_or_else(|| format!("`{value}` is neither YYYY-MM-DD nor +<days>d"))
}

/// The exit code for a command line clap refused or answered.
///
/// A refused command line that starts `policy diff` exits
/// [`ERROR`](crate::policy::diff::ERROR), because 2 is that command's tightening bit. Every
/// other command line exits what clap gives: 0 for help and version, 2 for a refusal.
pub fn exit_code(error: &clap::Error, args: &[std::ffi::OsString]) -> u8 {
    let code = u8::try_from(error.exit_code()).unwrap_or(crate::policy::diff::ERROR);
    let words: Vec<&str> = args
        .iter()
        .skip(1)
        .take(2)
        .filter_map(|a| a.to_str())
        .collect();
    if code != 0 && words == ["policy", "diff"] {
        crate::policy::diff::ERROR
    } else {
        code
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("byrle").chain(args.iter().copied()))
    }

    fn diff(args: &[&str]) -> Result<Diff, clap::Error> {
        match parse(args)?.command {
            Command::Policy(PolicyCommand::Diff(diff)) => Ok(diff),
            other => panic!("{args:?} parsed as {other:?}"),
        }
    }

    /// A date is written as `when` reads it.
    #[test]
    fn a_policy_diff_date_is_written_as_it_is_read() {
        for given in ["2026-10-19", "+3d"] {
            assert_eq!(when(given).unwrap().to_string(), given);
        }
    }

    /// `account` and `token` take names, and refuse one that is not a name before
    /// anything reaches a store.
    #[test]
    fn account_and_token_commands_parse_their_names() {
        let name = |s: &str| crate::account::Name::parse(s).unwrap();
        assert_eq!(
            parse(&["account", "create", "ci"]).unwrap().command,
            Command::Account(AccountCommand::Create(AccountCreate {
                name: name("ci"),
                roles: Vec::new()
            }))
        );
        assert_eq!(
            parse(&["account", "disable", "ci"]).unwrap().command,
            Command::Account(AccountCommand::Disable(AccountName { name: name("ci") }))
        );
        assert_eq!(
            parse(&["account", "password", "ci"]).unwrap().command,
            Command::Account(AccountCommand::Password(AccountName { name: name("ci") }))
        );
        assert_eq!(
            parse(&[
                "account",
                "link",
                "alice",
                "--issuer",
                "https://idp.example",
                "--subject",
                "u-1"
            ])
            .unwrap()
            .command,
            Command::Account(AccountCommand::Link(AccountLink {
                name: name("alice"),
                issuer: "https://idp.example".into(),
                subject: "u-1".into(),
            }))
        );
        assert_eq!(
            parse(&["account", "list"]).unwrap().command,
            Command::Account(AccountCommand::List)
        );
        let token = TokenName {
            account: name("ci"),
            name: name("runner-1"),
        };
        assert_eq!(
            parse(&["token", "create", "ci", "runner-1"])
                .unwrap()
                .command,
            Command::Token(TokenCommand::Create(token))
        );
        assert!(matches!(
            parse(&["token", "revoke", "ci", "runner-1"])
                .unwrap()
                .command,
            Command::Token(TokenCommand::Revoke(_))
        ));
        assert_eq!(
            parse(&["token", "list"]).unwrap().command,
            Command::Token(TokenCommand::List(TokenList { account: None }))
        );
        assert_eq!(
            parse(&["token", "list", "ci"]).unwrap().command,
            Command::Token(TokenCommand::List(TokenList {
                account: Some(name("ci"))
            }))
        );
        assert_eq!(
            parse(&["account", "create", "alice", "--role", "admin"])
                .unwrap()
                .command,
            Command::Account(AccountCommand::Create(AccountCreate {
                name: name("alice"),
                roles: vec![crate::account::Role::Admin]
            }))
        );
        let refused = stops(
            &["account", "create", "alice", "--role", "root"],
            ErrorKind::ValueValidation,
        );
        assert!(refused.to_string().contains("is not a role"), "{refused}");
        let refused = stops(&["account", "create", "Alice"], ErrorKind::ValueValidation);
        assert!(refused.to_string().contains("is not a name"), "{refused}");
        let refused = stops(
            &["artifact", "show", "--purl", "ms"],
            ErrorKind::ValueValidation,
        );
        assert!(
            refused.to_string().contains("is not a purl with a version"),
            "{refused}"
        );
        let refused = stops(&["explain", "--npm", "ms"], ErrorKind::ValueValidation);
        assert!(
            refused
                .to_string()
                .contains("`ms` is not an npm name@version"),
            "{refused}"
        );
        let refused = stops(
            &["artifact", "export", "--until", "yesterday"],
            ErrorKind::ValueValidation,
        );
        assert!(refused.to_string().contains("is not a day"), "{refused}");
    }

    /// Assert `args` ends parsing early with `kind`, and hand back the error.
    fn stops(args: &[&str], kind: ErrorKind) -> clap::Error {
        match parse(args) {
            Err(e) => {
                assert_eq!(e.kind(), kind, "{args:?}: {e}");
                e
            }
            Ok(parsed) => panic!("{args:?} parsed as {parsed:?}"),
        }
    }

    #[test]
    fn the_definition_is_one_clap_accepts() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_command_prints_the_help_and_exits_2() {
        let refused = stops(&[], ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand);
        assert_eq!(refused.exit_code(), 2);
    }

    #[test]
    fn each_command_parses_to_its_arguments() {
        assert_eq!(parse(&["daemon"]).expect("parses").command, Command::Daemon);
        assert_eq!(parse(&["doctor"]).expect("parses").command, Command::Doctor);
        assert_eq!(
            parse(&["refresh"]).expect("parses").command,
            Command::Refresh(Refresh { force: vec![] })
        );
        assert_eq!(
            parse(&["refresh", "--force", "osv/npm", "--force", "cisa/kev"])
                .expect("parses")
                .command,
            Command::Refresh(Refresh {
                force: vec!["osv/npm".to_owned(), "cisa/kev".to_owned()]
            })
        );
        assert!(
            parse(&["refresh", "--force", "osv/nowhere"]).is_err(),
            "only a declared stream can be forced"
        );
        assert_eq!(
            parse(&["intel", "history"]).expect("parses").command,
            Command::Intel(IntelCommand::History(History { limit: 20 }))
        );
        assert_eq!(
            parse(&["intel", "history", "--limit", "1"])
                .expect("parses")
                .command,
            Command::Intel(IntelCommand::History(History { limit: 1 }))
        );
        let ms = crate::analysis::decision::Artifact::Version {
            ecosystem: "npm".into(),
            name: "ms".into(),
            version: "2.1.3".into(),
        };
        let digest = format!("sha512-{}", "A".repeat(86) + "==");
        let version = |purl: &str| crate::analysis::decision::Artifact::version(purl).unwrap();
        for (flag, value, shown) in [
            ("--purl", "pkg:npm/ms@2.1.3", ms.clone()),
            ("--npm", "ms@2.1.3.", ms),
            (
                "--python",
                "requests==2.32.3",
                version("pkg:pypi/requests@2.32.3"),
            ),
            (
                "--cargo",
                "serde@1.0.200",
                version("pkg:cargo/serde@1.0.200"),
            ),
            (
                "--go",
                "golang.org/x/text@v0.14.0",
                version("pkg:golang/golang.org/x/text@v0.14.0"),
            ),
            (
                "--java",
                "org.slf4j:slf4j-api:2.0.13",
                version("pkg:maven/org.slf4j/slf4j-api@2.0.13"),
            ),
            (
                "--digest",
                digest.as_str(),
                crate::analysis::decision::Artifact::Digest(digest.clone()),
            ),
        ] {
            let Command::Artifact(ArtifactCommand::Show(show)) =
                parse(&["artifact", "show", flag, value])
                    .expect("parses")
                    .command
            else {
                panic!("{flag} is artifact show");
            };
            assert_eq!(show.target.artifact(), &shown, "{flag}");
            assert_eq!(show.output, Output::Text, "{flag}");
        }
        for (spelling, flag, value, purl) in [
            ("reanalyse", "--npm", "ms@2.1.3", "pkg:npm/ms@2.1.3"),
            (
                "reanalyze",
                "--go",
                "golang.org/x/text@v0.14.0",
                "pkg:golang/golang.org/x/text@v0.14.0",
            ),
        ] {
            let Command::Artifact(ArtifactCommand::Reanalyse(reanalyse)) =
                parse(&["artifact", spelling, flag, value])
                    .expect("parses")
                    .command
            else {
                panic!("artifact {spelling}");
            };
            assert_eq!(reanalyse.target.artifact(), &version(purl), "{spelling}");
        }
        for (args, output) in [
            (["artifact", "show", "-o", "json"], Output::Json),
            (["artifact", "show", "--output", "text"], Output::Text),
        ] {
            let args: Vec<&str> = args.into_iter().chain(["--npm", "ms@2.1.3"]).collect();
            let Command::Artifact(ArtifactCommand::Show(show)) =
                parse(&args).expect("parses").command
            else {
                panic!("{args:?} is artifact show");
            };
            assert_eq!(show.output, output, "{args:?}");
        }
        assert_eq!(
            parse(&["artifact", "export", "--since", "2026-10-01"])
                .expect("parses")
                .command,
            Command::Artifact(ArtifactCommand::Export(ExportDecisions {
                since: Some("2026-10-01".into()),
                until: None,
            }))
        );
        assert_eq!(
            parse(&["explain", "--policy"]).expect("parses").command,
            Command::Explain(Explain {
                policy: true,
                ..Explain::default()
            })
        );
        assert_eq!(
            parse(&["explain", "--purl", "pkg:npm/lodash@4.17.21"])
                .expect("parses")
                .command,
            Command::Explain(Explain {
                purl: Some("pkg:npm/lodash@4.17.21".to_owned()),
                ..Explain::default()
            })
        );
        assert_eq!(
            parse(&["explain", "--npm", "@babel/core@7.0.0"])
                .expect("parses")
                .command,
            Command::Explain(Explain {
                npm: Some("pkg:npm/%40babel/core@7.0.0".to_owned()),
                ..Explain::default()
            })
        );
        for (args, purl) in [
            (["explain", "--npm", "a@1.0.0"], Some("pkg:npm/a@1.0.0")),
            (
                ["explain", "--python", "requests==2.32.3"],
                Some("pkg:pypi/requests@2.32.3"),
            ),
            (
                ["explain", "--cargo", "serde v1.0.200"],
                Some("pkg:cargo/serde@1.0.200"),
            ),
            (
                ["explain", "--go", "golang.org/x/text@v0.14.0"],
                Some("pkg:golang/golang.org/x/text@v0.14.0"),
            ),
            (
                ["explain", "--java", "org.slf4j:slf4j-api:jar:2.0.13"],
                Some("pkg:maven/org.slf4j/slf4j-api@2.0.13"),
            ),
            (
                ["explain", "--purl", "pkg:npm/b@1.0.0"],
                Some("pkg:npm/b@1.0.0"),
            ),
            (["explain", "--policy", "--"], None),
        ] {
            let args: Vec<&str> = args.into_iter().filter(|a| *a != "--").collect();
            let Command::Explain(explain) = parse(&args).expect("parses").command else {
                panic!("{args:?} is explain");
            };
            assert_eq!(explain.purl(), purl, "{args:?}");
        }
        assert_eq!(
            diff(&["policy", "diff", "a.yaml", "b.yaml"]).expect("parses"),
            Diff {
                from: "a.yaml".into(),
                to: Some("b.yaml".into()),
                from_date: None,
                to_date: None,
                snapshot: None,
                lockfile: Vec::new(),
            }
        );
        assert_eq!(
            parse(&[
                "policy",
                "check",
                "p.yaml",
                "--strict",
                "--as-of",
                "2026-01-01"
            ])
            .expect("parses")
            .command,
            Command::Policy(PolicyCommand::Check(Check {
                path: "p.yaml".into(),
                as_of: Some(jiff::civil::date(2026, 1, 1)),
                strict: true,
                fetch: false,
            }))
        );
    }

    #[test]
    fn audit_verify_takes_a_log_and_one_or_more_policies() {
        assert_eq!(
            parse(&[
                "audit", "verify", "a.jsonl", "--policy", "p.yaml", "--policy", "q.yaml"
            ])
            .expect("parses")
            .command,
            Command::Audit(AuditCommand::Verify(Verify {
                log: "a.jsonl".into(),
                policy: vec!["p.yaml".into(), "q.yaml".into()],
            }))
        );
        assert!(parse(&["audit", "verify", "a.jsonl"]).is_err());
    }

    /// The hand-written parser answered `--as-of 2026-01-01` with a usage error, although its
    /// usage line spelled it that way, and read only `--as-of=2026-01-01`.
    #[test]
    fn a_value_is_taken_with_a_space_or_an_equals_sign() {
        let date = When::On(jiff::civil::date(2026, 1, 1));
        for args in [
            ["policy", "diff", "a", "b", "--from-date", "2026-01-01"].as_slice(),
            &["policy", "diff", "a", "b", "--from-date=2026-01-01"],
            &["policy", "diff", "--from-date", "2026-01-01", "a", "b"],
        ] {
            assert_eq!(
                diff(args).expect("parses").from_date,
                Some(date),
                "{args:?}"
            );
        }
    }

    #[test]
    fn a_date_is_a_calendar_date_or_days_after_today() {
        let today = jiff::civil::date(2026, 9, 14);
        for (given, expected) in [
            ("2026-01-01", jiff::civil::date(2026, 1, 1)),
            ("+30d", jiff::civil::date(2026, 10, 14)),
            ("+0d", today),
        ] {
            let parsed = diff(&["policy", "diff", "a", "b", "--to-date", given]).expect(given);
            assert_eq!(
                parsed.to_date.expect(given).date(today),
                expected,
                "{given}"
            );
            assert_eq!(parsed.from_date, None);
        }
        assert_eq!(
            When::DaysFromToday(u32::MAX).date(today),
            jiff::civil::Date::MAX
        );
        for bad in ["30d", "+30", "+-3d", "+d", "tomorrow", "2026-13-01"] {
            let e = stops(
                &["policy", "diff", "a", "b", "--from-date", bad],
                ErrorKind::ValueValidation,
            );
            assert!(
                e.to_string()
                    .contains(&format!("`{bad}` is neither YYYY-MM-DD nor +<days>d")),
                "{e}"
            );
        }
    }

    #[test]
    fn a_malformed_policy_diff_exits_its_error_bit_and_other_commands_exit_2() {
        let code = |args: &[&str]| {
            let argv: Vec<std::ffi::OsString> = std::iter::once("byrle")
                .chain(args.iter().copied())
                .map(Into::into)
                .collect();
            let e = Cli::try_parse_from(&argv).expect_err("answered or refused");
            exit_code(&e, &argv)
        };
        let error = crate::policy::diff::ERROR;
        assert_eq!(code(&["policy", "diff"]), error);
        assert_eq!(
            code(&["policy", "diff", "--lockfile", "x", "a", "b", "c"]),
            error
        );
        assert_eq!(
            code(&["policy", "diff", "a", "b", "--as-of", "2026-01-01"]),
            error
        );
        assert_eq!(code(&["policy", "diff", "--help"]), 0);
        assert_eq!(code(&["policy", "check"]), 2);
        assert_eq!(code(&["policy", "dif", "a", "b"]), 2);
        assert_eq!(code(&["doctr"]), 2);
        assert_eq!(code(&["--version"]), 0);
    }

    #[test]
    fn a_snapshot_id_is_taken_as_given() {
        let parsed = diff(&["policy", "diff", "a", "b", "--snapshot", "sha256:x"]).expect("parses");
        assert_eq!(parsed.snapshot.as_deref(), Some("sha256:x"));
    }

    #[test]
    fn a_lockfile_can_be_given_more_than_once() {
        let parsed = diff(&[
            "policy",
            "diff",
            "a",
            "b",
            "--lockfile",
            "app/package-lock.json",
            "--lockfile",
            "yarn.lock",
        ])
        .expect("parses");
        assert_eq!(
            parsed.lockfile,
            [
                PathBuf::from("app/package-lock.json"),
                PathBuf::from("yarn.lock")
            ]
        );
        assert!(
            diff(&["policy", "diff", "a", "b"])
                .expect("parses")
                .lockfile
                .is_empty()
        );
    }

    /// Each of these the hand-written parser accepted, ignored or misread.
    #[test]
    fn a_malformed_command_line_is_refused_with_the_reason() {
        for (args, kind) in [
            (["doctr"].as_slice(), ErrorKind::InvalidSubcommand),
            (&["--bogus"], ErrorKind::UnknownArgument),
            (
                &["policy", "diff", "a", "b", "--bogus"],
                ErrorKind::UnknownArgument,
            ),
            (&["policy", "diff"], ErrorKind::MissingRequiredArgument),
            (
                &["policy", "diff", "a", "b", "c"],
                ErrorKind::UnknownArgument,
            ),
            (
                &[
                    "policy",
                    "diff",
                    "a",
                    "b",
                    "--to-date=2026-01-01",
                    "--to-date=2026-01-02",
                ],
                ErrorKind::ArgumentConflict,
            ),
            (
                &["policy", "diff", "a", "b", "--from-date", "nope"],
                ErrorKind::ValueValidation,
            ),
            (
                &["policy", "diff", "a", "b", "--as-of", "2026-01-01"],
                ErrorKind::UnknownArgument,
            ),
            (&["explain"], ErrorKind::MissingRequiredArgument),
            (&["explain", "--polcy"], ErrorKind::UnknownArgument),
            (
                &["explain", "--policy", "--purl", "pkg:npm/a@1.0.0"],
                ErrorKind::ArgumentConflict,
            ),
            (
                &["explain", "--purl", "pkg:npm/a@1.0.0", "--npm", "a@1.0.0"],
                ErrorKind::ArgumentConflict,
            ),
            (&["explain", "pkg:npm/a@1.0.0"], ErrorKind::UnknownArgument),
            (
                &["explain", "--go", "a.b/c@v1.0.0", "--java", "a:b:1.0"],
                ErrorKind::ArgumentConflict,
            ),
            (&["explain", "--python", "a>=1"], ErrorKind::ValueValidation),
            (
                &["artifact", "show", "--cargo", "serde@^1"],
                ErrorKind::ValueValidation,
            ),
            (
                &[
                    "artifact",
                    "reanalyze",
                    "--java",
                    "a:b:1.0",
                    "--npm",
                    "a@1.0.0",
                ],
                ErrorKind::ArgumentConflict,
            ),
            (&["explain", "--npm", "lodash"], ErrorKind::ValueValidation),
            (
                &["explain", "--npm", "lodash@^4.0.0"],
                ErrorKind::ValueValidation,
            ),
            (&["artifact", "show"], ErrorKind::MissingRequiredArgument),
            (
                &["artifact", "reanalyse"],
                ErrorKind::MissingRequiredArgument,
            ),
            (
                &["artifact", "show", "pkg:npm/ms@2.1.3"],
                ErrorKind::UnknownArgument,
            ),
            (
                &[
                    "artifact",
                    "show",
                    "--purl",
                    "pkg:npm/a@1.0.0",
                    "--npm",
                    "a@1.0.0",
                ],
                ErrorKind::ArgumentConflict,
            ),
            (
                &["artifact", "show", "--npm", "ms"],
                ErrorKind::ValueValidation,
            ),
            (
                &["artifact", "show", "--digest", "pkg:npm/ms@2.1.3"],
                ErrorKind::ValueValidation,
            ),
            (
                &["artifact", "show", "--purl", "sha512-x"],
                ErrorKind::ValueValidation,
            ),
            (
                &["artifact", "show", "--npm", "ms@1.0.0", "-o", "yaml"],
                ErrorKind::InvalidValue,
            ),
            (&["doctor", "extra"], ErrorKind::UnknownArgument),
            (&["policy", "check"], ErrorKind::MissingRequiredArgument),
            (&["policy", "check", "a", "b"], ErrorKind::UnknownArgument),
            (
                &["intel", "history", "--limit", "0"],
                ErrorKind::ValueValidation,
            ),
            (
                &["intel", "history", "--limit", "many"],
                ErrorKind::ValueValidation,
            ),
            (&["intel", "histroy"], ErrorKind::InvalidSubcommand),
        ] {
            stops(args, kind);
        }
    }

    #[test]
    fn help_and_version_are_answered_rather_than_read_as_arguments() {
        for (args, kind) in [
            (["--help"].as_slice(), ErrorKind::DisplayHelp),
            (&["help"], ErrorKind::DisplayHelp),
            (&["explain", "--help"], ErrorKind::DisplayHelp),
            (&["policy", "diff", "-h"], ErrorKind::DisplayHelp),
            (&["--version"], ErrorKind::DisplayVersion),
        ] {
            stops(args, kind);
        }
        assert_eq!(
            stops(&["--help"], ErrorKind::DisplayHelp).exit_code(),
            0,
            "help exits 0, where every refusal above exits 2"
        );
        assert_eq!(
            stops(&["doctr"], ErrorKind::InvalidSubcommand).exit_code(),
            2
        );
    }

    /// Debug builds, which is what `cargo test` compiles, show [`crate::env::DEFER_TEST`]
    /// too.
    #[test]
    fn the_help_renders_as_the_golden_files_say() {
        for (args, name) in [
            (["--help"].as_slice(), "help.txt"),
            (&["explain", "--help"], "explain.txt"),
            (&["audit", "verify", "--help"], "audit-verify.txt"),
            (&["intel", "history", "--help"], "intel-history.txt"),
            (&["policy", "check", "--help"], "policy-check.txt"),
            (&["policy", "diff", "--help"], "policy-diff.txt"),
            (&["warm", "--help"], "warm.txt"),
            (&["account", "--help"], "account.txt"),
            (&["token", "--help"], "token.txt"),
            (&["token", "create", "--help"], "token-create.txt"),
            (&["artifact", "--help"], "artifact.txt"),
            (&["artifact", "show", "--help"], "artifact-show.txt"),
            (
                &["artifact", "reanalyse", "--help"],
                "artifact-reanalyse.txt",
            ),
            (&["artifact", "export", "--help"], "artifact-export.txt"),
        ] {
            let help = stops(args, ErrorKind::DisplayHelp);
            crate::golden::assert_matches("cli", name, &help.render().to_string());
        }
    }
}
