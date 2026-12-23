//! Every environment variable byrle reads: its name, default, help text and parsing.
//!
//! No variable name appears anywhere else in the Rust code. An empty value is unset.
//! See 0033-environment-variables.md and 0085-default-ceilings.md in docs/engineering_decisions.

#[cfg(debug_assertions)]
use crate::defer::DeferTest;
use crate::mount::Mount;
use crate::refusal::RefusalStatus;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// One environment variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Var {
    pub name: &'static str,
    /// Written after the name in `--help`, such as `=0` for a flag that is on by default.
    shown: &'static str,
    /// Wrapped by hand, because clap's `wrap_help` feature is off.
    help: &'static [&'static str],
    default: Default,
    kind: Kind,
    secret: Secret,
}

/// What a registry API variable such as [`CRATES_API`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiSetting {
    /// Unset: the registry's own API, when the upstream is the registry's own index.
    Unset,
    /// `off`: no API is asked.
    Off,
    /// The API at this URL.
    At(String),
}

/// How much of a value the console's `GET config` shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Secret {
    /// All of it.
    No,
    /// Only that it is set.
    Whole,
    /// A URL without its password.
    Password,
}

/// One runtime variable as the console shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct Setting {
    pub name: &'static str,
    /// As set, a secret as `set` and a URL without its password. Absent when unset.
    pub value: Option<String>,
    /// What applies when it is unset, when that is a value.
    pub default: Option<String>,
}

impl fmt::Display for Var {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Configures the proxy or a command. Listed in `--help`.
    Runtime,
    /// Read only by a debug build, and listed only in a debug build's `--help`.
    Debug,
    /// Read by tests, never by the binary.
    Test,
    /// Another program's variable.
    External,
}

/// How a default is shown in `--help`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Default {
    None,
    Text(&'static str),
    Number(u64),
    /// In MiB when it divides evenly.
    Bytes(usize),
}

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

/// Default ceiling on a metadata document, buffered and decompressed.
pub const DEFAULT_MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;

/// Default record store budget, in records rather than bytes.
pub const DEFAULT_MAX_RECORDS: usize = 50_000;

/// Default verified-artifact budget, in artifacts.
pub const DEFAULT_MAX_VERIFIED: usize = 50_000;

/// Default ceiling on how many metadata documents are decoded and rewritten at once.
pub const DEFAULT_MAX_CONCURRENT_METADATA: usize = 8;

/// Default ceiling on how many artifacts are analysed, and spool files exist, at once.
pub const DEFAULT_MAX_CONCURRENT_ANALYSES: usize = 8;

/// The `Retry-After` of a file whose claim is checked, which mvn waits between 4 tries.
pub const DEFAULT_CLAIM_RETRY_AFTER: u64 = 2;

/// Default ceiling on how many client names a traffic window counts before `other`.
pub const DEFAULT_MAX_TRAFFIC_CLIENTS: usize = 256;

/// Default seconds between the watcher's passes over the packages the proxy has served.
pub const DEFAULT_WATCH_INTERVAL_SECONDS: u64 = 900;
pub const DEFAULT_WATCH_MAX_VERSIONS: usize = 4;
/// Default ceiling on the indexes asked to find which project a PyPI file belongs to.
pub const DEFAULT_MAX_INDEXES_PER_FILE: usize = 4;
pub const DEFAULT_ALLOCATOR_PURGE_DELAY_MS: usize = 0;

/// Default ceiling on one artifact written to the spool.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 1 << 30;

/// §5.5's ceiling on how far ahead a package entry may be dated.
pub const DEFAULT_EXPIRY_CEILING_DAYS: i64 = 90;

/// Default for [`MAX_DIFF_VERSIONS`].
pub const DEFAULT_MAX_DIFF_VERSIONS: usize = 10_000;

/// The default number of days an audit log file is kept.
pub const DEFAULT_LOG_RETENTION_DAYS: u32 = 365;

/// The default number of days an artifact decision is kept.
pub const DEFAULT_DECISION_RETENTION_DAYS: u32 = 365;

/// The default fewest characters of a console password: NIST SP 800-63B-4's for a sole factor.
pub const DEFAULT_PASSWORD_MIN_CHARS: u32 = 15;

/// The default Argon2id memory, in KiB: the `argon2` crate's 19 MiB.
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 19 * 1024;

/// The default Argon2id passes.
pub const DEFAULT_ARGON2_PASSES: u32 = 2;

/// The default algorithms an OIDC ID token may be signed with.
pub const DEFAULT_OIDC_ALGORITHMS: &str = "RS256,ES256";

/// The default seconds past its `exp` an OIDC ID token is still taken.
pub const DEFAULT_OIDC_LEEWAY_SECONDS: u32 = 60;

/// The default hours a console session lasts.
pub const DEFAULT_SESSION_HOURS: u32 = 8;

/// The default minutes failed logins are counted over.
pub const DEFAULT_LOGIN_WINDOW_MINUTES: u32 = 15;

/// The default failed logins per account in the window before more are refused unchecked.
pub const DEFAULT_LOGIN_FAILURES_PER_ACCOUNT: u32 = 5;

/// The default failed logins per address in the window before more are refused unchecked.
pub const DEFAULT_LOGIN_FAILURES_PER_ADDRESS: u32 = 20;

/// The default number of snapshot manifests kept: a month of daily refreshes.
pub const DEFAULT_SNAPSHOT_LIMIT: usize = 30;

/// What §5 says a policy denial is: 403 means policy denied you.
pub const DEFAULT_REFUSAL_STATUS: u16 = 403;

pub const DEFAULT_LOG_FILTER: &str = "byrle=info";

pub const LISTEN: Var = runtime("BYRLE_LISTEN", "", &["address to listen on"])
    .with_default(Default::Text(DEFAULT_LISTEN));
/// Defaults to npm's public registry.
pub const UPSTREAM_NPM: Var = runtime("BYRLE_UPSTREAM_NPM", "", &["npm registry to forward to"])
    .with_default(Default::Text(crate::ecosystem::npm::DEFAULT_REGISTRY));
pub const UPSTREAM_PYPI: Var = runtime(
    "BYRLE_UPSTREAM_PYPI",
    "",
    &["PyPI simple index to forward to"],
)
.with_default(Default::Text(crate::ecosystem::pypi::INDEX));
pub const UPSTREAM_CARGO: Var = runtime(
    "BYRLE_UPSTREAM_CARGO",
    "",
    &["cargo sparse index to forward to"],
)
.with_default(Default::Text(crate::ecosystem::cargo::INDEX));
pub const UPSTREAM_GO: Var = runtime("BYRLE_UPSTREAM_GO", "", &["Go module proxy to forward to"])
    .with_default(Default::Text(crate::ecosystem::go::PROXY));
pub const UPSTREAM_MAVEN: Var = runtime(
    "BYRLE_UPSTREAM_MAVEN",
    "",
    &["Maven repository to forward to"],
)
.with_default(Default::Text(crate::ecosystem::maven::REPOSITORY));
pub const UPSTREAM_GRADLE_PLUGINS: Var = runtime(
    "BYRLE_UPSTREAM_GRADLE_PLUGINS",
    "",
    &["Gradle plugin portal to forward to"],
)
.with_default(Default::Text(crate::ecosystem::maven::PORTAL));
pub const PROXY_URL: Var = runtime(
    "BYRLE_PROXY_URL",
    "",
    &[
        "URL package managers use for the proxy. Its path is",
        "where the proxy answers, and it is written into artifact",
        "URLs, and therefore into lockfiles. Defaults to each",
        "request's own Host at /, which is rarely what you want.",
    ],
);
pub const CONSOLE_URL: Var = runtime(
    "BYRLE_CONSOLE_URL",
    "",
    &[
        "URL of the admin console. Its path is where the console",
        "answers, and is never the proxy's. Unset, there is no console",
    ],
);
pub const CONSOLE_LISTEN: Var = runtime(
    "BYRLE_CONSOLE_LISTEN",
    "",
    &[
        "address the console listens on. Unset, it shares",
        "BYRLE_LISTEN, and neither path may contain the other",
    ],
);
pub const PASSWORD_MIN_CHARS: Var = runtime(
    "BYRLE_PASSWORD_MIN_CHARS",
    "",
    &["fewest characters a console password may have"],
)
.with_default(Default::Number(DEFAULT_PASSWORD_MIN_CHARS as u64));
pub const ARGON2_MEMORY_KIB: Var = runtime(
    "BYRLE_ARGON2_MEMORY_KIB",
    "",
    &["memory, in KiB, each new password hash takes"],
)
.with_default(Default::Number(DEFAULT_ARGON2_MEMORY_KIB as u64));
pub const ARGON2_PASSES: Var = runtime(
    "BYRLE_ARGON2_PASSES",
    "",
    &["passes over that memory each new password hash makes"],
)
.with_default(Default::Number(DEFAULT_ARGON2_PASSES as u64));
pub const SESSION_HOURS: Var = runtime(
    "BYRLE_SESSION_HOURS",
    "",
    &["hours a console session lasts from login"],
)
.with_default(Default::Number(DEFAULT_SESSION_HOURS as u64));
pub const LOGIN_WINDOW_MINUTES: Var = runtime(
    "BYRLE_LOGIN_WINDOW_MINUTES",
    "",
    &["minutes failed console logins are counted over"],
)
.with_default(Default::Number(DEFAULT_LOGIN_WINDOW_MINUTES as u64));
pub const LOGIN_FAILURES_PER_ACCOUNT: Var = runtime(
    "BYRLE_LOGIN_FAILURES_PER_ACCOUNT",
    "",
    &[
        "failed logins to one account in the window before",
        "more are refused unchecked",
    ],
)
.with_default(Default::Number(DEFAULT_LOGIN_FAILURES_PER_ACCOUNT as u64));
pub const LOGIN_FAILURES_PER_ADDRESS: Var = runtime(
    "BYRLE_LOGIN_FAILURES_PER_ADDRESS",
    "",
    &[
        "failed logins from one address, or IPv6 /64, in the",
        "window before more are refused unchecked",
    ],
)
.with_default(Default::Number(DEFAULT_LOGIN_FAILURES_PER_ADDRESS as u64));
pub const OIDC_ISSUER: Var = runtime(
    "BYRLE_OIDC_ISSUER",
    "",
    &[
        "the OIDC provider console logins may use, https or",
        "loopback. With BYRLE_OIDC_CLIENT_ID and its secret",
    ],
);
pub const OIDC_CLIENT_ID: Var = runtime(
    "BYRLE_OIDC_CLIENT_ID",
    "",
    &["this console's client id at BYRLE_OIDC_ISSUER"],
);
pub const OIDC_CLIENT_SECRET: Var = runtime(
    "BYRLE_OIDC_CLIENT_SECRET",
    "",
    &["this console's client secret at BYRLE_OIDC_ISSUER"],
)
.shown_as_set();
pub const OIDC_ALGORITHMS: Var = runtime(
    "BYRLE_OIDC_ALGORITHMS",
    "",
    &[
        "algorithms an ID token may be signed with, by",
        "comma; no shared-secret one such as HS256",
    ],
)
.with_default(Default::Text(DEFAULT_OIDC_ALGORITHMS));
pub const OIDC_LEEWAY_SECONDS: Var = runtime(
    "BYRLE_OIDC_LEEWAY_SECONDS",
    "",
    &["seconds past its exp an ID token is still taken"],
)
.with_default(Default::Number(DEFAULT_OIDC_LEEWAY_SECONDS as u64));
pub const RP_KEY: Var = runtime(
    "BYRLE_RP_KEY",
    "",
    &[
        "key nginx sends as X-Byrle-RP-Key, at least 32",
        "bytes. With it, X-Forwarded-For names the client.",
        "Make one with `openssl rand -hex 32`",
    ],
)
.shown_as_set();
pub const REQUIRE_TOKEN: Var = runtime(
    "BYRLE_REQUIRE_TOKEN",
    "=0",
    &[
        "answer requests that carry no proxy token. Unset, each",
        "request needs one, and BYRLE_DATABASE_URL is required,",
        "since accounts and tokens are kept there",
    ],
);
pub const TOKEN: Var = runtime(
    "BYRLE_TOKEN",
    "",
    &[
        "proxy token `byrle warm` and the remote commands send, from",
        "`byrle token create`",
    ],
)
.shown_as_set();
pub const REMOTE_URL: Var = runtime(
    "BYRLE_REMOTE_URL",
    "",
    &[
        "a deployed byrle's console URL, which explain, artifact, intel",
        "history, status and policy check and diff then ask",
    ],
);
pub const ARTIFACT_ORIGINS: Var = runtime(
    "BYRLE_ARTIFACT_ORIGINS",
    "",
    &["comma-separated origins this proxy also serves"],
);
pub const ALLOW_DIRECT_ORIGINS: Var = runtime(
    "BYRLE_ALLOW_DIRECT_ORIGINS",
    "",
    &[
        "comma-separated origins the proxy does not serve and",
        "permits anyway, fetched directly and unexamined",
    ],
);
pub const REWRITE_ARTIFACTS: Var = runtime(
    "BYRLE_REWRITE_ARTIFACTS",
    "=0",
    &[
        "do not point artifact URLs at the proxy. pnpm and",
        "yarn then fetch artifacts without the proxy seeing",
        "them.",
    ],
);
pub const CA_BUNDLE: Var = runtime(
    "BYRLE_CA_BUNDLE",
    "",
    &["PEM bundle for the upstream connection"],
);
pub const CA_BUNDLE_EXCLUSIVE: Var = runtime(
    "BYRLE_CA_BUNDLE_EXCLUSIVE",
    "=1",
    &["trust only that bundle, not the public roots"],
);
pub const MAX_METADATA_BYTES: Var = runtime(
    "BYRLE_MAX_METADATA_BYTES",
    "",
    &["ceiling on a metadata document"],
)
.with_default(Default::Bytes(DEFAULT_MAX_METADATA_BYTES));
pub const MAX_RECORDS: Var = runtime("BYRLE_MAX_RECORDS", "", &["package records held in memory"])
    .with_default(Default::Number(DEFAULT_MAX_RECORDS as u64));
pub const MAX_VERIFIED: Var = runtime(
    "BYRLE_MAX_VERIFIED",
    "",
    &["verified artifact digests remembered"],
)
.with_default(Default::Number(DEFAULT_MAX_VERIFIED as u64));
pub const CLAIM_RETRY_AFTER: Var = runtime(
    "BYRLE_CLAIM_RETRY_AFTER",
    "",
    &["seconds a client is told to wait while a file's claim is checked"],
)
.with_default(Default::Number(DEFAULT_CLAIM_RETRY_AFTER));
pub const PROVENANCE_HISTORY: Var = runtime(
    "BYRLE_PROVENANCE_HISTORY",
    "",
    &[
        "attested versions older than provenance_window_days",
        "a version's identity is looked for in, most recent first",
    ],
)
.with_default(Default::Number(
    crate::analysis::attestation::DEFAULT_HISTORY as u64,
));
pub const DATABASE_URL: Var = runtime(
    "BYRLE_DATABASE_URL",
    "",
    &[
        "Postgres holding intel from `byrle refresh`. With a",
        "policy, known_malware is enforced from it, and a",
        "store that cannot answer is a 503",
    ],
)
.url_with_password();
pub const STREAM_URLS: Var = runtime(
    "BYRLE_STREAM_URLS",
    "",
    &[
        "stream=url pairs, by comma, fetching a stream from a",
        "mirror: osv/npm=https://mirror.example/npm/all.zip.",
        "https, or http to loopback; others keep their own",
    ],
);
pub const GITHUB_TOKEN: Var = runtime(
    "BYRLE_GITHUB_TOKEN",
    "",
    &[
        "token `byrle refresh` reads GitHub's Advisory",
        "Database with. Unset, that one stream does not load",
        "and the others still do",
    ],
)
.shown_as_set();
pub const SNAPSHOT_DIR: Var = runtime(
    "BYRLE_SNAPSHOT_DIR",
    "",
    &[
        "directory `byrle refresh` keeps each snapshot in,",
        "for `policy diff --snapshot`. Unset, none is kept",
    ],
);
pub const SNAPSHOT_LIMIT: Var = runtime(
    "BYRLE_SNAPSHOT_LIMIT",
    "",
    &["most snapshots kept there; a refresh removes older ones"],
)
.with_default(Default::Number(DEFAULT_SNAPSHOT_LIMIT as u64));
pub const POLICY: Var = runtime(
    "BYRLE_POLICY",
    "",
    &[
        "path to a policy file. Loaded, validated and",
        "enforced. Startup reports which checks can fire",
    ],
);
pub const AUDIT_LOG: Var = runtime(
    "BYRLE_AUDIT_LOG",
    "",
    &[
        "path for one JSON line per policy decision,",
        "appended. Renamed with its date at UTC midnight;",
        "files 3 days old and older are compressed with",
        "bzip2. Refuses to start if it cannot be opened",
    ],
);
pub const ACCOUNT_EVENT_LOG: Var = runtime(
    "BYRLE_ACCOUNT_EVENT_LOG",
    "",
    &[
        "path for one JSON line per change to an account,",
        "its roles, tokens or password, and per console",
        "login and logout. Rotated as BYRLE_AUDIT_LOG is",
    ],
);
pub const LOG_RETENTION_DAYS: Var = runtime(
    "BYRLE_LOG_RETENTION_DAYS",
    "",
    &["days a rotated audit or account event log file is kept"],
)
.with_default(Default::Number(DEFAULT_LOG_RETENTION_DAYS as u64));
pub const DECISION_RETENTION_DAYS: Var = runtime(
    "BYRLE_DECISION_RETENTION_DAYS",
    "",
    &["days an artifact decision is kept in the analysis store"],
)
.with_default(Default::Number(DEFAULT_DECISION_RETENTION_DAYS as u64));
pub const EXPIRY_CEILING_DAYS: Var = runtime(
    "BYRLE_EXPIRY_CEILING_DAYS",
    "",
    &["how many days ahead a `packages` entry may be dated"],
)
.with_default(Default::Number(DEFAULT_EXPIRY_CEILING_DAYS as u64));
pub const MAX_DIFF_VERSIONS: Var = runtime(
    "BYRLE_MAX_DIFF_VERSIONS",
    "",
    &["package versions a remote `policy diff` may send"],
)
.with_default(Default::Number(DEFAULT_MAX_DIFF_VERSIONS as u64));
pub const MAX_CONCURRENT_METADATA: Var = runtime(
    "BYRLE_MAX_CONCURRENT_METADATA",
    "",
    &["metadata documents decoded at once"],
)
.with_default(Default::Number(DEFAULT_MAX_CONCURRENT_METADATA as u64));
pub const SPOOL_DIR: Var = runtime(
    "BYRLE_SPOOL_DIR",
    "",
    &[
        "directory an artifact is written to while it is",
        "analysed. Locked; spool files left in it are removed",
        "at startup (default byrle-spool in the OS temp dir)",
    ],
);
pub const MAX_ARTIFACT_BYTES: Var = runtime(
    "BYRLE_MAX_ARTIFACT_BYTES",
    "",
    &["ceiling on an artifact written to the spool"],
)
.with_default(Default::Bytes(DEFAULT_MAX_ARTIFACT_BYTES as usize));
pub const MAX_CONCURRENT_ANALYSES: Var = runtime(
    "BYRLE_MAX_CONCURRENT_ANALYSES",
    "",
    &["artifacts analysed at once"],
)
.with_default(Default::Number(DEFAULT_MAX_CONCURRENT_ANALYSES as u64));
pub const MAX_TRAFFIC_CLIENTS: Var = runtime(
    "BYRLE_MAX_TRAFFIC_CLIENTS",
    "",
    &["client names counted apart in a traffic window"],
)
.with_default(Default::Number(DEFAULT_MAX_TRAFFIC_CLIENTS as u64));
pub const WATCH_INTERVAL: Var = runtime(
    "BYRLE_WATCH_INTERVAL",
    "",
    &[
        "seconds between checks of served packages for new versions to analyse",
        "before a client asks for them; 0 turns it off",
    ],
)
.with_default(Default::Number(DEFAULT_WATCH_INTERVAL_SECONDS));
pub const WATCH_MAX_VERSIONS: Var = runtime(
    "BYRLE_WATCH_MAX_VERSIONS",
    "",
    &[
        "new versions of one package the watcher analyses in one pass, the highest",
        "in version order; a client's request analyses any other",
    ],
)
.with_default(Default::Number(DEFAULT_WATCH_MAX_VERSIONS as u64));
pub const MAX_INDEXES_PER_FILE: Var = runtime(
    "BYRLE_MAX_INDEXES_PER_FILE",
    "",
    &[
        "indexes asked, one at a time, for the project a file fetched by a path naming",
        "none belongs to, when its name fits several: PyPI's foo-1.0-1.tar.gz",
    ],
)
.with_default(Default::Number(DEFAULT_MAX_INDEXES_PER_FILE as u64));
pub const ALLOCATOR_PURGE_DELAY_MS: Var = runtime(
    "BYRLE_ALLOCATOR_PURGE_DELAY_MS",
    "",
    &[
        "milliseconds the allocator keeps freed memory before returning it to the",
        "system; 0 returns it at once",
    ],
)
.with_default(Default::Number(DEFAULT_ALLOCATOR_PURGE_DELAY_MS as u64));
pub const SOURCE_ARCHIVES: Var = runtime(
    "BYRLE_SOURCE_ARCHIVES",
    "",
    &[
        "host of the GitHub archives each artifact is compared with, the source",
        "its metadata names; off turns the comparison off",
    ],
)
.with_default(Default::Text(crate::analysis::source::ARCHIVES));
pub const REFUSAL_STATUS: Var = runtime(
    "BYRLE_REFUSAL_STATUS",
    "",
    &[
        "status a refusal answers with, per client, e.g.",
        "\"default=403,npm/pnpm=451\"",
    ],
)
.with_default(Default::Number(DEFAULT_REFUSAL_STATUS as u64));
pub const REFUSE_UNSERVABLE: Var = runtime(
    "BYRLE_REFUSE_UNSERVABLE",
    "=0",
    &[
        "forward versions whose artifacts this proxy cannot",
        "see, instead of removing them from the metadata",
    ],
);
pub const MODE: Var = runtime(
    "BYRLE_MODE",
    "",
    &["\"observe\" serves what the policy refuses and logs it"],
)
.with_default(Default::Text("enforce"));
pub const FORWARD_HTTPS: Var = runtime(
    "HTTPS_PROXY",
    "",
    &[
        "forward proxy for upstream https; the lowercase name",
        "is read too",
    ],
);
pub const FORWARD_HTTP: Var = runtime(
    "HTTP_PROXY",
    "",
    &[
        "forward proxy for upstream http; the lowercase name",
        "is read too",
    ],
);
pub const FORWARD_EXCEPT: Var = runtime(
    "NO_PROXY",
    "",
    &[
        "hosts fetched without the forward proxy, comma-separated;",
        "the lowercase name is read too",
    ],
);
pub const FORWARD_HTTPS_LOWER: Var = other(Kind::External, "https_proxy", &["as HTTPS_PROXY"]);
pub const FORWARD_HTTP_LOWER: Var = other(Kind::External, "http_proxy", &["as HTTP_PROXY"]);
pub const FORWARD_EXCEPT_LOWER: Var = other(Kind::External, "no_proxy", &["as NO_PROXY"]);
pub const DETECTORS: Var = runtime(
    "BYRLE_DETECTORS",
    "",
    &[
        "detectors run on each version served, separated by `;`: `name=url`, a detector",
        "service asked with BYRLE_DETECTOR_KEY, or `name=command argument...`, whose",
        "{ecosystem}, {name} and {version} are replaced. A command is given PATH, HOME, SOCKS",
        "and the forward proxies, and nothing else",
    ],
);
pub const DETECTOR_KEY: Var = runtime(
    "BYRLE_DETECTOR_KEY",
    "",
    &[
        "the shared key, at least 32 characters, sent as `Authorization: Bearer` to each",
        "detector BYRLE_DETECTORS names by an http or https URL",
    ],
)
.shown_as_set();
pub const DETECTOR_SOCKS: Var = other(
    Kind::External,
    "SOCKS",
    &["a SOCKS5 proxy, host:port, passed to detectors"],
);
pub const VIRUSTOTAL_API_KEY: Var = runtime(
    "BYRLE_VIRUSTOTAL_API_KEY",
    "",
    &[
        "key each artifact's SHA-256 is looked up on VirusTotal with, a report-only",
        "signal. Unset, VirusTotal is not asked",
    ],
)
.shown_as_set();
pub const VIRUSTOTAL_MODE: Var = runtime(
    "BYRLE_VIRUSTOTAL_MODE",
    "",
    &[
        "\"upload\" also sends VirusTotal an artifact it does not know, when it came from",
        "a public registry",
    ],
)
.with_default(Default::Text("hash"));
pub const VIRUSTOTAL_URL: Var = runtime("BYRLE_VIRUSTOTAL_URL", "", &["VirusTotal's API"])
    .with_default(Default::Text(crate::analysis::virustotal::API));
pub const VIRUSTOTAL_PER_MINUTE: Var = runtime(
    "BYRLE_VIRUSTOTAL_PER_MINUTE",
    "",
    &["requests to VirusTotal a minute; the public API allows 4"],
)
.with_default(Default::Number(
    crate::analysis::virustotal::PUBLIC_PER_MINUTE as u64,
));
pub const VIRUSTOTAL_PER_DAY: Var = runtime(
    "BYRLE_VIRUSTOTAL_PER_DAY",
    "",
    &["requests to VirusTotal a day; the public API allows 500"],
)
.with_default(Default::Number(
    crate::analysis::virustotal::PUBLIC_PER_DAY as u64,
));
pub const CRATES_API: Var = runtime(
    "BYRLE_CRATES_API",
    "",
    &[
        "crates.io's API, asked who published each cargo version, a report-only signal.",
        "Unset, crates.io's when the cargo upstream is crates.io's index; off asks nothing",
    ],
);
pub const CRATES_API_INTERVAL_MS: Var = runtime(
    "BYRLE_CRATES_API_INTERVAL_MS",
    "",
    &["milliseconds between requests to the crates API; crates.io asks for 1000"],
)
.with_default(Default::Number(
    crate::analysis::detector::trustpub::DEFAULT_INTERVAL_MS,
));
pub const LOG_FORMAT: Var = runtime(
    "BYRLE_LOG_FORMAT",
    "",
    &["\"json\" writes one OpenTelemetry log record per line"],
)
.with_default(Default::Text("text"));
pub const LOG_FILTER: Var = runtime("RUST_LOG", "", &["log filter, in tracing's syntax"])
    .with_default(Default::Text(DEFAULT_LOG_FILTER));
pub const DEFER_TEST: Var = Var {
    kind: Kind::Debug,
    ..runtime(
        "BYRLE_DEFER_TEST",
        "",
        &[
            "DEBUG BUILDS ONLY: answer every matching request with",
            "a deferral instead of fetching, so client retry",
            "behaviour can be measured. `<status>:<seconds|none>:",
            "<metadata|artifact|all>[:<seconds>]`, e.g.",
            "\"429:1:artifact\" or \"503:1:all:8\"",
        ],
    )
};

pub const BLESS: Var = other(
    Kind::Test,
    "BYRLE_BLESS",
    &["rewrite golden files instead of comparing against them"],
);
pub const NPM_CORPUS: Var = other(
    Kind::Test,
    "BYRLE_NPM_CORPUS",
    &["directory of abbreviated packuments for the ignored corpus test"],
);
pub const NPM_CORPUS_FULL: Var = other(
    Kind::Test,
    "BYRLE_NPM_CORPUS_FULL",
    &["directory of full packuments for the ignored corpus test"],
);
pub const PYPI_CORPUS: Var = other(
    Kind::Test,
    "BYRLE_PYPI_CORPUS",
    &["directory of simple indexes, .json and .html, for the ignored corpus test"],
);
pub const TEST_DATABASE_URL: Var = other(
    Kind::Test,
    "BYRLE_TEST_DATABASE_URL",
    &["Postgres the integration tests run against, set by `make test-integration`"],
);
pub const TEST_SCHEMA_PER_PROCESS: Var = other(
    Kind::Test,
    "BYRLE_TEST_SCHEMA_PER_PROCESS",
    &["1 suffixes each integration test's schema with the process id, set by `make mutants`"],
);
pub const HOME_DIR: Var = other(
    Kind::External,
    "HOME",
    &["the user's home directory, under which bun keeps its default cache"],
);
pub const BUN_CACHE: Var = other(
    Kind::External,
    "BUN_INSTALL_CACHE_DIR",
    &["where bun keeps its cache, when set"],
);
pub const CARGO_DIR: Var = other(
    Kind::External,
    "CARGO_HOME",
    &["where cargo keeps its configuration and cache, when set"],
);
pub const GRADLE_DIR: Var = other(
    Kind::External,
    "GRADLE_USER_HOME",
    &["where Gradle keeps its init scripts and cache, when set"],
);
pub const MVNW_BASE: Var = other(
    Kind::External,
    "MVNW_REPOURL",
    &["the repository `./mvnw` downloads mvn from in place of its properties' own"],
);
pub const MVNW_USER: Var = other(
    Kind::External,
    "MVNW_USERNAME",
    &["the username `./mvnw` sends with its download, read by doctor only for being set"],
);
pub const MVNW_SECRET: Var = other(
    Kind::External,
    "MVNW_PASSWORD",
    &["the password `./mvnw` sends with its download, read by doctor only for being set"],
);
pub const MVN_ADDED: Var = other(
    Kind::External,
    "MAVEN_ARGS",
    &["arguments mvn adds to its own, read by doctor for `-s`, `-gs` and `maven.repo.local`"],
);
pub const CONFIG_HOME: Var = other(
    Kind::External,
    "XDG_CONFIG_HOME",
    &["the user's configuration directory, where uv looks for `uv/uv.toml`"],
);
pub const UV_DEFAULT: Var = other(
    Kind::External,
    "UV_DEFAULT_INDEX",
    &["the index uv installs from"],
);
pub const UV_OLDER_INDEX: Var = other(
    Kind::External,
    "UV_INDEX_URL",
    &["the index uv installs from, under its older name"],
);
pub const UV_EXTRAS: Var = other(
    Kind::External,
    "UV_EXTRA_INDEX_URL",
    &["indexes uv also asks, separated by spaces"],
);
pub const UV_NAMED: Var = other(
    Kind::External,
    "UV_INDEX",
    &["named indexes uv also asks, separated by spaces"],
);
pub const UV_NO_FILES: Var = other(
    Kind::External,
    "UV_NO_CONFIG",
    &["set, uv reads no configuration file"],
);
pub const UV_FILE: Var = other(
    Kind::External,
    "UV_CONFIG_FILE",
    &["the one configuration file uv reads, when set"],
);

/// Every variable, in the order `--help` lists them.
pub const ALL: [Var; 101] = [
    LISTEN,
    UPSTREAM_NPM,
    UPSTREAM_PYPI,
    UPSTREAM_CARGO,
    UPSTREAM_GO,
    UPSTREAM_MAVEN,
    UPSTREAM_GRADLE_PLUGINS,
    PROXY_URL,
    CONSOLE_URL,
    CONSOLE_LISTEN,
    RP_KEY,
    OIDC_ISSUER,
    OIDC_CLIENT_ID,
    OIDC_CLIENT_SECRET,
    OIDC_ALGORITHMS,
    OIDC_LEEWAY_SECONDS,
    PASSWORD_MIN_CHARS,
    ARGON2_MEMORY_KIB,
    ARGON2_PASSES,
    SESSION_HOURS,
    LOGIN_WINDOW_MINUTES,
    LOGIN_FAILURES_PER_ACCOUNT,
    LOGIN_FAILURES_PER_ADDRESS,
    REQUIRE_TOKEN,
    TOKEN,
    REMOTE_URL,
    ARTIFACT_ORIGINS,
    ALLOW_DIRECT_ORIGINS,
    REWRITE_ARTIFACTS,
    CA_BUNDLE,
    CA_BUNDLE_EXCLUSIVE,
    MAX_METADATA_BYTES,
    MAX_RECORDS,
    MAX_VERIFIED,
    PROVENANCE_HISTORY,
    CLAIM_RETRY_AFTER,
    DATABASE_URL,
    STREAM_URLS,
    GITHUB_TOKEN,
    SNAPSHOT_DIR,
    SNAPSHOT_LIMIT,
    POLICY,
    AUDIT_LOG,
    ACCOUNT_EVENT_LOG,
    LOG_RETENTION_DAYS,
    DECISION_RETENTION_DAYS,
    EXPIRY_CEILING_DAYS,
    MAX_DIFF_VERSIONS,
    MAX_CONCURRENT_METADATA,
    SPOOL_DIR,
    MAX_ARTIFACT_BYTES,
    MAX_CONCURRENT_ANALYSES,
    MAX_TRAFFIC_CLIENTS,
    WATCH_INTERVAL,
    WATCH_MAX_VERSIONS,
    MAX_INDEXES_PER_FILE,
    ALLOCATOR_PURGE_DELAY_MS,
    SOURCE_ARCHIVES,
    DETECTORS,
    DETECTOR_KEY,
    DETECTOR_SOCKS,
    VIRUSTOTAL_API_KEY,
    VIRUSTOTAL_MODE,
    VIRUSTOTAL_URL,
    VIRUSTOTAL_PER_MINUTE,
    VIRUSTOTAL_PER_DAY,
    CRATES_API,
    CRATES_API_INTERVAL_MS,
    REFUSAL_STATUS,
    REFUSE_UNSERVABLE,
    MODE,
    FORWARD_HTTPS,
    FORWARD_HTTP,
    FORWARD_EXCEPT,
    FORWARD_HTTPS_LOWER,
    FORWARD_HTTP_LOWER,
    FORWARD_EXCEPT_LOWER,
    LOG_FORMAT,
    LOG_FILTER,
    DEFER_TEST,
    BLESS,
    NPM_CORPUS,
    NPM_CORPUS_FULL,
    PYPI_CORPUS,
    TEST_DATABASE_URL,
    TEST_SCHEMA_PER_PROCESS,
    HOME_DIR,
    BUN_CACHE,
    CARGO_DIR,
    MVN_ADDED,
    MVNW_BASE,
    MVNW_USER,
    MVNW_SECRET,
    GRADLE_DIR,
    CONFIG_HOME,
    UV_DEFAULT,
    UV_OLDER_INDEX,
    UV_EXTRAS,
    UV_NAMED,
    UV_NO_FILES,
    UV_FILE,
];

const fn runtime(name: &'static str, shown: &'static str, help: &'static [&'static str]) -> Var {
    Var {
        name,
        shown,
        help,
        default: Default::None,
        kind: Kind::Runtime,
        secret: Secret::No,
    }
}

const fn other(kind: Kind, name: &'static str, help: &'static [&'static str]) -> Var {
    Var {
        kind,
        ..runtime(name, "", help)
    }
}

impl Var {
    const fn with_default(self, default: Default) -> Var {
        Var { default, ..self }
    }

    /// A value `GET config` shows only as set.
    const fn shown_as_set(self) -> Var {
        Var {
            secret: Secret::Whole,
            ..self
        }
    }

    /// A URL `GET config` shows without its password.
    const fn url_with_password(self) -> Var {
        Var {
            secret: Secret::Password,
            ..self
        }
    }

    /// `value` as `GET config` shows it.
    fn shown_value(&self, value: &str) -> String {
        match self.secret {
            Secret::No => value.to_owned(),
            Secret::Whole => "set".to_owned(),
            Secret::Password => reqwest::Url::parse(value)
                .ok()
                .filter(|url| url.has_host())
                .map_or_else(
                    || "set, and not a URL with a host".to_owned(),
                    |mut url| {
                        let _ = url.set_password(None);
                        url.to_string()
                    },
                ),
        }
    }

    /// The default, when it is text.
    pub fn default_text(&self) -> Option<&'static str> {
        match self.default {
            Default::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Whether `--help` lists it: what this build of the binary reads.
    fn listed(&self) -> bool {
        match self.kind {
            Kind::Runtime => true,
            Kind::Debug => cfg!(debug_assertions),
            Kind::Test | Kind::External => false,
        }
    }

    fn default_shown(&self) -> Option<String> {
        match self.default {
            Default::None => None,
            Default::Text(text) => Some(text.to_owned()),
            Default::Number(n) => Some(n.to_string()),
            Default::Bytes(n) if n.is_multiple_of(1 << 20) => Some(format!("{} MiB", n >> 20)),
            Default::Bytes(n) => Some(format!("{n} bytes")),
        }
    }
}

/// The variables the binary reads, as `--help` shows them after the commands.
pub fn help() -> String {
    let mut out = String::from("Proxy configuration, all through the environment:\n");
    for var in ALL.iter().filter(|var| var.listed()) {
        let label = format!("{}{}", var.name, var.shown);
        let last = var.help.len() - 1;
        for (i, line) in var.help.iter().enumerate() {
            let default = match (i == last, var.default_shown()) {
                (true, Some(shown)) => format!(" (default {shown})"),
                _ => String::new(),
            };
            let label = if i == 0 { label.as_str() } else { "" };
            out.push_str(&format!("\n  {label:<34}{line}{default}"));
        }
    }
    out
}

/// A variable whose value could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvError {
    /// The variable's name, not the [`Var`], which would make every `Result` larger.
    pub var: &'static str,
    pub value: String,
    pub reason: String,
}

impl EnvError {
    /// A secret's value is not kept, and a URL's password is removed, since the error is printed.
    fn new(var: Var, value: String, reason: impl ToString) -> Self {
        let value = match var.secret {
            Secret::No => value,
            Secret::Whole => "(not shown)".to_owned(),
            Secret::Password => var.shown_value(&value),
        };
        Self {
            var: var.name,
            value,
            reason: reason.to_string(),
        }
    }
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: `{}` {}", self.var, self.value, self.reason)
    }
}

impl std::error::Error for EnvError {}

/// The environment, read through a lookup so tests can supply their own.
pub struct Env<L> {
    lookup: L,
}

/// An environment whose lookup is chosen at runtime: the process's own, or one a test holds.
pub type Process = Env<Box<dyn Fn(&str) -> Option<OsString> + Send + Sync>>;

/// The process environment.
pub fn process() -> Process {
    Env::from_lookup(Box::new(|name: &str| std::env::var_os(name)))
}

impl<L: Fn(&str) -> Option<OsString>> Env<L> {
    pub fn from_lookup(lookup: L) -> Self {
        Self { lookup }
    }

    /// The value, with empty treated as unset.
    /// Whether `var` holds anything, readable or not.
    pub fn is_set(&self, var: Var) -> bool {
        !matches!(self.text(var), Ok(None))
    }

    fn text(&self, var: Var) -> Result<Option<String>, EnvError> {
        match (self.lookup)(var.name) {
            None => Ok(None),
            Some(raw) => match raw.into_string() {
                Ok(value) if value.is_empty() => Ok(None),
                Ok(value) => Ok(Some(value)),
                Err(raw) => Err(EnvError::new(
                    var,
                    raw.to_string_lossy().into_owned(),
                    "is not UTF-8",
                )),
            },
        }
    }

    fn text_or(&self, var: Var, default: &str) -> Result<String, EnvError> {
        Ok(self.text(var)?.unwrap_or_else(|| default.to_owned()))
    }

    fn path(&self, var: Var) -> Result<Option<PathBuf>, EnvError> {
        Ok(self.text(var)?.map(PathBuf::from))
    }

    fn parsed<T>(
        &self,
        var: Var,
        default: T,
        parse: impl Fn(&str) -> Option<T>,
        expected: &str,
    ) -> Result<T, EnvError> {
        match self.text(var)? {
            None => Ok(default),
            Some(value) => parse(&value).ok_or_else(|| EnvError::new(var, value, expected)),
        }
    }

    fn count(&self, var: Var, default: usize) -> Result<usize, EnvError> {
        self.parsed(var, default, |v| v.parse().ok(), "is not a whole number")
    }

    /// A whole number above 0, or `default` when `var` is unset.
    fn above_zero<T: std::str::FromStr + std::default::Default + PartialOrd>(
        &self,
        var: Var,
        default: T,
    ) -> Result<T, EnvError> {
        let parse = |v: &str| v.parse().ok().filter(|n| n > &T::default());
        self.parsed(var, default, parse, "is not a whole number above 0")
    }

    fn flag(&self, var: Var, default: bool) -> Result<bool, EnvError> {
        let parse = |v: &str| match v {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
        self.parsed(var, default, parse, "is not 0 or 1")
    }

    fn list(&self, var: Var) -> Result<Vec<String>, EnvError> {
        Ok(self
            .text(var)?
            .unwrap_or_default()
            .split(',')
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .collect())
    }

    pub fn listen(&self) -> Result<String, EnvError> {
        self.text_or(LISTEN, DEFAULT_LISTEN)
    }

    /// Where each ecosystem's requests are forwarded: the row's `upstream` variable, or its
    /// default. Each is an http or https URL with a host, kept with its path.
    pub fn upstreams(&self) -> Result<crate::ecosystem::Upstreams, EnvError> {
        let mut upstreams = crate::ecosystem::Upstreams::defaults();
        for repository in crate::ecosystem::Repository::all() {
            if let Some(value) = self.text(repository.upstream())? {
                upstreams = upstreams.with(repository, &upstream(repository.upstream(), value)?);
            }
        }
        Ok(upstreams)
    }

    /// [`PROXY_URL`], checked as [`Mount::from_url`] checks it.
    pub fn proxy_url(&self) -> Result<Option<String>, EnvError> {
        Ok(self.url_and_mount(PROXY_URL)?.map(|(url, _)| url))
    }

    /// Where a client on this machine reaches the proxy: [`PROXY_URL`] without its trailing
    /// `/`, or `http://` and [`LISTEN`].
    pub fn proxy_base(&self) -> Result<String, EnvError> {
        match self.proxy_url()? {
            Some(url) => Ok(url.trim_end_matches('/').to_owned()),
            None => Ok(format!("http://{}", self.listen()?)),
        }
    }

    /// The path the proxy answers at: [`PROXY_URL`]'s, or the root when it is unset.
    pub fn proxy_mount(&self) -> Result<Mount, EnvError> {
        Ok(self
            .url_and_mount(PROXY_URL)?
            .map_or(Mount::ROOT, |(_, mount)| mount))
    }

    /// [`CONSOLE_URL`] and its path. `None` when there is no console.
    pub fn console_url(&self) -> Result<Option<(String, Mount)>, EnvError> {
        self.url_and_mount(CONSOLE_URL)
    }

    /// [`REMOTE_URL`] and its path. `None` when the commands run on this machine.
    pub fn remote_url(&self) -> Result<Option<(String, Mount)>, EnvError> {
        self.url_and_mount(REMOTE_URL)
    }

    /// [`CONSOLE_LISTEN`]. `None` when the console shares [`LISTEN`].
    pub fn console_listen(&self) -> Result<Option<String>, EnvError> {
        self.text(CONSOLE_LISTEN)
    }

    /// A whole number from `min` to `max` in `var`, or `default`.
    fn within(&self, var: Var, default: u32, min: u32, max: u32) -> Result<u32, EnvError> {
        self.parsed(
            var,
            default,
            |v| v.parse().ok().filter(|n| (min..=max).contains(n)),
            &format!("is not a whole number from {min} to {max}"),
        )
    }

    /// The console's password hasher, at [`ARGON2_MEMORY_KIB`] and [`ARGON2_PASSES`].
    pub fn password_hasher(&self) -> Result<crate::account::password::Hasher, EnvError> {
        Ok(crate::account::password::Hasher::with_cost(
            self.within(ARGON2_MEMORY_KIB, DEFAULT_ARGON2_MEMORY_KIB, 8, u32::MAX)?,
            self.within(ARGON2_PASSES, DEFAULT_ARGON2_PASSES, 1, u32::MAX)?,
        ))
    }

    pub fn password_min_chars(&self) -> Result<usize, EnvError> {
        let most = crate::account::password::MAX_BYTES as u32;
        self.within(PASSWORD_MIN_CHARS, DEFAULT_PASSWORD_MIN_CHARS, 1, most)
            .map(|n| n as usize)
    }

    /// The console's session length and limits on failed logins.
    pub fn login_limits(&self) -> Result<crate::console::login::Limits, EnvError> {
        let hours = self.within(SESSION_HOURS, DEFAULT_SESSION_HOURS, 1, 8760)?;
        let minutes = self.within(
            LOGIN_WINDOW_MINUTES,
            DEFAULT_LOGIN_WINDOW_MINUTES,
            1,
            525_600,
        )?;
        Ok(crate::console::login::Limits {
            session: jiff::SignedDuration::from_hours(i64::from(hours)),
            window: std::time::Duration::from_secs(u64::from(minutes) * 60),
            per_account: self.within(
                LOGIN_FAILURES_PER_ACCOUNT,
                DEFAULT_LOGIN_FAILURES_PER_ACCOUNT,
                1,
                u32::MAX,
            )? as usize,
            per_address: self.within(
                LOGIN_FAILURES_PER_ADDRESS,
                DEFAULT_LOGIN_FAILURES_PER_ADDRESS,
                1,
                u32::MAX,
            )? as usize,
        })
    }

    /// The OIDC provider, when [`OIDC_ISSUER`], [`OIDC_CLIENT_ID`] and [`OIDC_CLIENT_SECRET`]
    /// are set; none of them set is none. One or two set is refused, naming one unset.
    pub fn oidc(&self) -> Result<Option<crate::console::oidc::Settings>, EnvError> {
        let given = [
            (OIDC_ISSUER, self.text(OIDC_ISSUER)?),
            (OIDC_CLIENT_ID, self.text(OIDC_CLIENT_ID)?),
            (OIDC_CLIENT_SECRET, self.text(OIDC_CLIENT_SECRET)?),
        ];
        if given.iter().all(|(_, value)| value.is_none()) {
            return Ok(None);
        }
        if let Some((unset, _)) = given.iter().find(|(_, value)| value.is_none()) {
            return Err(EnvError::new(
                *unset,
                String::new(),
                "is unset, and the other OIDC settings are set",
            ));
        }
        let [issuer, client_id, client_secret] = given.map(|(_, value)| value.unwrap_or_default());
        crate::console::oidc::trusted(&issuer)
            .map_err(|why| EnvError::new(OIDC_ISSUER, issuer.clone(), why))?;
        let listed = self.text_or(OIDC_ALGORITHMS, DEFAULT_OIDC_ALGORITHMS)?;
        let algorithms = crate::console::oidc::algorithms(&listed)
            .map_err(|why| EnvError::new(OIDC_ALGORITHMS, listed.clone(), why))?;
        Ok(Some(crate::console::oidc::Settings {
            issuer,
            client_id,
            client_secret,
            algorithms,
            leeway: u64::from(self.within(
                OIDC_LEEWAY_SECONDS,
                DEFAULT_OIDC_LEEWAY_SECONDS,
                0,
                300,
            )?),
        }))
    }

    /// [`RP_KEY`]. A key too short is refused without showing it.
    pub fn rp_key(&self) -> Result<Option<crate::reverse_proxy::RpKey>, EnvError> {
        self.text(RP_KEY)?
            .map(|key| {
                crate::reverse_proxy::RpKey::parse(&key)
                    .map_err(|why| EnvError::new(RP_KEY, key, why))
            })
            .transpose()
    }

    fn url_and_mount(&self, var: Var) -> Result<Option<(String, Mount)>, EnvError> {
        let Some(url) = self.text(var)? else {
            return Ok(None);
        };
        match Mount::from_url(&url) {
            Ok(mount) => Ok(Some((url, mount))),
            Err(reason) => Err(EnvError::new(var, url, reason)),
        }
    }

    pub fn artifact_origins(&self) -> Result<Vec<String>, EnvError> {
        self.list(ARTIFACT_ORIGINS)
    }

    pub fn allow_direct_origins(&self) -> Result<Vec<String>, EnvError> {
        self.list(ALLOW_DIRECT_ORIGINS)
    }

    pub fn rewrite_artifacts(&self) -> Result<bool, EnvError> {
        self.flag(REWRITE_ARTIFACTS, true)
    }

    pub fn ca_bundle(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(CA_BUNDLE)
    }

    pub fn ca_bundle_exclusive(&self) -> Result<bool, EnvError> {
        self.flag(CA_BUNDLE_EXCLUSIVE, false)
    }

    pub fn max_metadata_bytes(&self) -> Result<usize, EnvError> {
        self.count(MAX_METADATA_BYTES, DEFAULT_MAX_METADATA_BYTES)
    }

    pub fn max_records(&self) -> Result<usize, EnvError> {
        self.count(MAX_RECORDS, DEFAULT_MAX_RECORDS)
    }

    pub fn max_verified(&self) -> Result<usize, EnvError> {
        self.count(MAX_VERIFIED, DEFAULT_MAX_VERIFIED)
    }

    /// At least one: [`crate::analysis::attestation::from_metadata`] reads the most recent
    /// attested version for dropped provenance.
    pub fn claim_retry_after(&self) -> Result<u64, EnvError> {
        Ok(self.above_zero(CLAIM_RETRY_AFTER, DEFAULT_CLAIM_RETRY_AFTER as usize)? as u64)
    }

    pub fn provenance_history(&self) -> Result<usize, EnvError> {
        self.above_zero(
            PROVENANCE_HISTORY,
            crate::analysis::attestation::DEFAULT_HISTORY,
        )
    }

    pub fn allocator_purge_delay_ms(&self) -> Result<usize, EnvError> {
        self.count(ALLOCATOR_PURGE_DELAY_MS, DEFAULT_ALLOCATOR_PURGE_DELAY_MS)
    }

    pub fn max_diff_versions(&self) -> Result<usize, EnvError> {
        self.count(MAX_DIFF_VERSIONS, DEFAULT_MAX_DIFF_VERSIONS)
    }

    pub fn max_concurrent_metadata(&self) -> Result<usize, EnvError> {
        self.count(MAX_CONCURRENT_METADATA, DEFAULT_MAX_CONCURRENT_METADATA)
    }

    /// At least one: a window counting no name apart counts every client as `other`.
    pub fn max_traffic_clients(&self) -> Result<usize, EnvError> {
        self.above_zero(MAX_TRAFFIC_CLIENTS, DEFAULT_MAX_TRAFFIC_CLIENTS)
    }

    /// How long the watcher waits between passes. `None` when it is off.
    pub fn watch_interval(&self) -> Result<Option<std::time::Duration>, EnvError> {
        let seconds = self.parsed(
            WATCH_INTERVAL,
            DEFAULT_WATCH_INTERVAL_SECONDS,
            |v| v.parse().ok(),
            "is not a whole number of seconds",
        )?;
        Ok((seconds > 0).then(|| std::time::Duration::from_secs(seconds)))
    }

    /// Where source archives are fetched from, or `None` when the comparison is off.
    pub fn source_archives(&self) -> Result<Option<String>, EnvError> {
        Ok(match self.text(SOURCE_ARCHIVES)? {
            Some(off) if off == "off" => None,
            value => Some(value.unwrap_or_else(|| crate::analysis::source::ARCHIVES.to_owned())),
        })
    }

    /// Each detector's spec, `name=command argument...`. Empty when none is set.
    pub fn detectors(&self) -> Result<Vec<String>, EnvError> {
        Ok(self
            .text(DETECTORS)?
            .map(|specs| {
                specs
                    .split(';')
                    .map(str::trim)
                    .filter(|spec| !spec.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// The key each detector service is asked with, `None` when it is not set.
    pub fn detector_key(&self) -> Result<Option<String>, EnvError> {
        self.text(DETECTOR_KEY)
    }

    /// All a detector is given of this environment: `PATH`, `HOME`, `SOCKS` and the forward
    /// proxies, those that are set. Nothing else, so no credential reaches it.
    pub fn detector_environment(&self) -> Vec<(String, OsString)> {
        let passed = [
            DETECTOR_SOCKS,
            FORWARD_HTTPS,
            FORWARD_HTTP,
            FORWARD_EXCEPT,
            FORWARD_HTTPS_LOWER,
            FORWARD_HTTP_LOWER,
            FORWARD_EXCEPT_LOWER,
        ]
        .map(|var| var.name);
        ["PATH", "HOME"]
            .into_iter()
            .chain(passed)
            .filter_map(|name| Some((name.to_owned(), (self.lookup)(name)?)))
            .collect()
    }

    pub fn max_concurrent_analyses(&self) -> Result<usize, EnvError> {
        self.count(MAX_CONCURRENT_ANALYSES, DEFAULT_MAX_CONCURRENT_ANALYSES)
    }

    /// At least one: a watcher analysing none would be off, which an interval of 0 says.
    pub fn watch_max_versions(&self) -> Result<usize, EnvError> {
        self.above_zero(WATCH_MAX_VERSIONS, DEFAULT_WATCH_MAX_VERSIONS)
    }

    /// At least one: the index the filename's last `-` names is asked today.
    pub fn max_indexes_per_file(&self) -> Result<usize, EnvError> {
        self.above_zero(MAX_INDEXES_PER_FILE, DEFAULT_MAX_INDEXES_PER_FILE)
    }

    /// [`crate::spool::default_dir`] when unset.
    pub fn spool_dir(&self) -> Result<PathBuf, EnvError> {
        Ok(self
            .path(SPOOL_DIR)?
            .unwrap_or_else(crate::spool::default_dir))
    }

    /// At least one byte: a ceiling of none would refuse every artifact.
    pub fn max_artifact_bytes(&self) -> Result<u64, EnvError> {
        self.above_zero(MAX_ARTIFACT_BYTES, DEFAULT_MAX_ARTIFACT_BYTES)
    }

    /// Whether a proxy request needs a token. On unless [`REQUIRE_TOKEN`] is `0`.
    pub fn require_token(&self) -> Result<bool, EnvError> {
        self.flag(REQUIRE_TOKEN, true)
    }

    /// The token `byrle warm` sends the proxy.
    pub fn token(&self) -> Result<Option<String>, EnvError> {
        self.text(TOKEN)
    }

    pub fn database_url(&self) -> Result<Option<String>, EnvError> {
        self.text(DATABASE_URL)
    }

    /// The GitHub Advisory stream's token. `None` leaves that stream unloaded.
    /// [`STREAM_URLS`], by stream. Each stream is one this build fetches, named once, and
    /// each URL is https, or http to loopback.
    pub fn stream_urls(&self) -> Result<std::collections::BTreeMap<String, String>, EnvError> {
        let Some(listed) = self.text(STREAM_URLS)? else {
            return Ok(std::collections::BTreeMap::new());
        };
        let refused = |why: String| EnvError::new(STREAM_URLS, listed.clone(), why);
        let mut urls = std::collections::BTreeMap::new();
        for pair in listed
            .split(',')
            .map(str::trim)
            .filter(|pair| !pair.is_empty())
        {
            let (stream, url) = pair
                .split_once('=')
                .ok_or_else(|| refused(format!("`{pair}` is not stream=url")))?;
            let (stream, url) = (stream.trim(), url.trim());
            crate::intel::stream::by_stream(stream)
                .ok_or_else(|| refused(format!("`{stream}` is not a stream this build fetches")))?;
            crate::http::trusted(url).map_err(refused)?;
            if urls.insert(stream.to_owned(), url.to_owned()).is_some() {
                return Err(refused(format!("`{stream}` is named twice")));
            }
        }
        Ok(urls)
    }

    pub fn github_token(&self) -> Result<Option<String>, EnvError> {
        self.text(GITHUB_TOKEN)
    }

    /// How VirusTotal is asked. `None` when no key is set, which leaves it off.
    pub fn virustotal(&self) -> Result<Option<crate::analysis::virustotal::Settings>, EnvError> {
        use crate::analysis::virustotal::{
            API, Mode, PUBLIC_ORIGINS, PUBLIC_PER_DAY, PUBLIC_PER_MINUTE, Settings,
        };
        let Some(key) = self.text(VIRUSTOTAL_API_KEY)? else {
            return Ok(None);
        };
        let positive = |v: &str| v.parse::<u32>().ok().filter(|n| *n > 0);
        let above_0 = "is not a whole number above 0";
        let base = self.text_or(VIRUSTOTAL_URL, API)?;
        if crate::http::trusted(&base).is_err() {
            let why = "is not an https URL, or http to loopback";
            return Err(EnvError::new(VIRUSTOTAL_URL, base, why));
        }
        Ok(Some(Settings {
            key,
            mode: self.parsed(
                VIRUSTOTAL_MODE,
                Mode::Hash,
                Mode::parse,
                "is not `hash` or `upload`",
            )?,
            base,
            per_minute: self.parsed(VIRUSTOTAL_PER_MINUTE, PUBLIC_PER_MINUTE, positive, above_0)?,
            per_day: self.parsed(VIRUSTOTAL_PER_DAY, PUBLIC_PER_DAY, positive, above_0)?,
            uploads_from: PUBLIC_ORIGINS.map(str::to_owned).to_vec(),
        }))
    }

    /// What [`CRATES_API`] says, and the gap between requests to the API.
    pub fn crates_api(&self) -> Result<(ApiSetting, std::time::Duration), EnvError> {
        let setting = match self.text(CRATES_API)? {
            None => ApiSetting::Unset,
            Some(off) if off == "off" => ApiSetting::Off,
            Some(api) => ApiSetting::At(api),
        };
        let interval = self.parsed(
            CRATES_API_INTERVAL_MS,
            crate::analysis::detector::trustpub::DEFAULT_INTERVAL_MS,
            |v| v.parse().ok(),
            "is not a whole number of milliseconds",
        )?;
        Ok((setting, std::time::Duration::from_millis(interval)))
    }

    pub fn snapshot_dir(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(SNAPSHOT_DIR)
    }

    /// At least one: keeping none would remove the snapshot the refresh just wrote.
    pub fn snapshot_limit(&self) -> Result<usize, EnvError> {
        self.above_zero(SNAPSHOT_LIMIT, DEFAULT_SNAPSHOT_LIMIT)
    }

    pub fn policy(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(POLICY)
    }

    pub fn audit_log(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(AUDIT_LOG)
    }

    /// Every runtime variable, set or not, for `GET config`. A value that is not UTF-8 is
    /// shown as such.
    pub fn settings(&self) -> Vec<Setting> {
        ALL.iter()
            .filter(|var| var.kind == Kind::Runtime)
            .map(|var| Setting {
                name: var.name,
                value: match self.text(*var) {
                    Ok(value) => value.map(|value| var.shown_value(&value)),
                    Err(_) => Some("set, and not UTF-8".to_owned()),
                },
                default: var.default_shown(),
            })
            .collect()
    }

    pub fn account_event_log(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(ACCOUNT_EVENT_LOG)
    }

    pub fn log_retention_days(&self) -> Result<u32, EnvError> {
        self.parsed(
            LOG_RETENTION_DAYS,
            DEFAULT_LOG_RETENTION_DAYS,
            |v| v.parse().ok().filter(|days| *days > 0),
            "is not a whole number of days above 0",
        )
    }

    pub fn decision_retention_days(&self) -> Result<u32, EnvError> {
        self.parsed(
            DECISION_RETENTION_DAYS,
            DEFAULT_DECISION_RETENTION_DAYS,
            |v| v.parse().ok().filter(|days| *days > 0),
            "is not a whole number of days above 0",
        )
    }

    pub fn expiry_ceiling_days(&self) -> Result<i64, EnvError> {
        self.parsed(
            EXPIRY_CEILING_DAYS,
            DEFAULT_EXPIRY_CEILING_DAYS,
            |v| v.parse::<u32>().ok().map(i64::from),
            "is not a whole number of days",
        )
    }

    pub fn refusal_status(&self) -> Result<RefusalStatus, EnvError> {
        let value = self.text(REFUSAL_STATUS)?.unwrap_or_default();
        RefusalStatus::parse(&value).map_err(|e| EnvError::new(REFUSAL_STATUS, value, e))
    }

    pub fn refuse_unservable(&self) -> Result<bool, EnvError> {
        self.flag(REFUSE_UNSERVABLE, true)
    }

    pub fn mode(&self) -> Result<crate::refusal::Mode, EnvError> {
        self.parsed(
            MODE,
            crate::refusal::Mode::Enforce,
            crate::refusal::Mode::parse,
            "is not `enforce` or `observe`",
        )
    }

    /// The forward proxy settings reqwest reads, each name before its lowercase form.
    pub fn upstream_proxy(&self) -> Result<crate::http::UpstreamProxy, EnvError> {
        let first = |upper: Var, lower: Var| -> Result<Option<String>, EnvError> {
            Ok(self.text(upper)?.or(self.text(lower)?))
        };
        Ok(crate::http::UpstreamProxy {
            https: first(FORWARD_HTTPS, FORWARD_HTTPS_LOWER)?,
            http: first(FORWARD_HTTP, FORWARD_HTTP_LOWER)?,
            direct: first(FORWARD_EXCEPT, FORWARD_EXCEPT_LOWER)?,
        })
    }

    pub fn log_format(&self) -> Result<crate::logging::Format, EnvError> {
        self.parsed(
            LOG_FORMAT,
            crate::logging::Format::Text,
            crate::logging::Format::parse,
            "is not `text` or `json`",
        )
    }

    pub fn log_filter(&self) -> Result<String, EnvError> {
        self.text_or(LOG_FILTER, DEFAULT_LOG_FILTER)
    }

    #[cfg(debug_assertions)]
    pub fn defer_test(&self) -> Result<Option<DeferTest>, EnvError> {
        match self.text(DEFER_TEST)? {
            None => Ok(None),
            Some(value) => DeferTest::parse(&value)
                .map(Some)
                .map_err(|e| EnvError::new(DEFER_TEST, value, e)),
        }
    }

    pub fn bless(&self) -> bool {
        matches!(self.text(BLESS), Ok(Some(_)))
    }

    pub fn npm_corpus(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(NPM_CORPUS)
    }

    pub fn npm_corpus_full(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(NPM_CORPUS_FULL)
    }

    pub fn pypi_corpus(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(PYPI_CORPUS)
    }

    pub fn test_database_url(&self) -> Result<Option<String>, EnvError> {
        self.text(TEST_DATABASE_URL)
    }

    pub fn test_schema_per_process(&self) -> Result<bool, EnvError> {
        self.flag(TEST_SCHEMA_PER_PROCESS, false)
    }

    pub fn home(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(HOME_DIR)
    }

    pub fn bun_install_cache_dir(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(BUN_CACHE)
    }

    pub fn cargo_home(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(CARGO_DIR)
    }

    pub fn gradle_user_home(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(GRADLE_DIR)
    }

    pub fn mvnw_repository(&self) -> Result<Option<String>, EnvError> {
        self.text(MVNW_BASE)
    }

    /// Whether `./mvnw` is given both a username and a password to send.
    pub fn mvnw_credentials(&self) -> Result<bool, EnvError> {
        Ok(self.text(MVNW_USER)?.is_some() && self.text(MVNW_SECRET)?.is_some())
    }

    pub fn maven_args(&self) -> Result<Option<String>, EnvError> {
        self.text(MVN_ADDED)
    }

    /// A variable a client's configuration names, such as `${env.TOKEN}` in mvn's
    /// `settings.xml`. `None` when unset, empty or not UTF-8.
    pub fn referenced(&self, name: &str) -> Option<String> {
        (self.lookup)(name)
            .and_then(|raw| raw.into_string().ok())
            .filter(|value| !value.is_empty())
    }

    pub fn xdg_config_home(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(CONFIG_HOME)
    }

    /// uv's index settings from the environment, which beat its configuration files.
    pub fn uv_indexes(&self) -> Result<crate::ecosystem::pypi::clients::UvVars, EnvError> {
        Ok(crate::ecosystem::pypi::clients::UvVars {
            default_index: self.text(UV_DEFAULT)?,
            index_url: self.text(UV_OLDER_INDEX)?,
            extra_index_url: self.text(UV_EXTRAS)?,
            index: self.text(UV_NAMED)?,
        })
    }

    /// Whether uv is told to read no configuration file.
    pub fn uv_no_config(&self) -> Result<bool, EnvError> {
        Ok(self.text(UV_NO_FILES)?.is_some())
    }

    pub fn uv_config_file(&self) -> Result<Option<PathBuf>, EnvError> {
        self.path(UV_FILE)
    }
}

/// `value` for `var`, refused unless it is an http or https URL with a host.
fn upstream(var: Var, value: String) -> Result<String, EnvError> {
    match crate::origin::normalise_origin(&value) {
        Ok(_) => Ok(value),
        Err(e) => Err(EnvError::new(
            var,
            value,
            format!("is not usable: {}", e.reason),
        )),
    }
}

/// Environments other modules' tests read, built here so no variable name is written there.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod testing {
    use std::collections::HashMap;
    use std::ffi::OsString;

    use super::{BUN_CACHE, Env, HOME_DIR, Process, Var};

    /// An environment holding exactly `pairs`. Each variable is named by its `Var`, so no
    /// name is written outside this module.
    pub fn with(pairs: &[(Var, &str)]) -> Process {
        let map: HashMap<&'static str, OsString> = pairs
            .iter()
            .map(|(var, value)| (var.name, OsString::from(value)))
            .collect();
        Env::from_lookup(Box::new(move |name: &str| map.get(name).cloned()))
    }

    /// `pairs`, and `unreadable` set to bytes that are not UTF-8, which reading it refuses.
    pub fn with_unreadable(pairs: &[(Var, &str)], unreadable: Var) -> Process {
        use std::os::unix::ffi::OsStringExt;
        let set = with(pairs);
        Env::from_lookup(Box::new(move |name: &str| {
            if name == unreadable.name {
                Some(OsString::from_vec(vec![0x66, 0xff]))
            } else {
                (set.lookup)(name)
            }
        }))
    }

    /// bun's cache variable at `/bun`, and the home directory at `/home/u`.
    pub fn bun_cache_and_home() -> Process {
        with(&[(BUN_CACHE, "/bun"), (HOME_DIR, "/home/u")])
    }

    /// Only the home directory, at `/home/u`.
    pub fn home_only() -> Process {
        with(&[(HOME_DIR, "/home/u")])
    }

    /// Nothing set.
    pub fn empty() -> Process {
        with(&[])
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::identity::Ecosystem;

    use super::testing::with;

    /// The proxy's and the console's URLs give their paths, and one that cannot name a
    /// path is refused under its own name.
    #[test]
    fn each_url_gives_its_path_and_a_bad_one_is_refused_by_name() {
        let env = with(&[
            (PROXY_URL, "https://h/registry/"),
            (CONSOLE_URL, "https://h/admin"),
            (CONSOLE_LISTEN, "127.0.0.1:9090"),
        ]);
        assert_eq!(
            env.proxy_url().unwrap().as_deref(),
            Some("https://h/registry/")
        );
        assert_eq!(env.proxy_base().unwrap(), "https://h/registry");
        assert_eq!(env.proxy_mount().unwrap().to_string(), "/registry/");
        let (url, mount) = env.console_url().unwrap().unwrap();
        assert_eq!(
            (url.as_str(), mount.to_string().as_str()),
            ("https://h/admin", "/admin/")
        );
        assert_eq!(
            env.console_listen().unwrap().as_deref(),
            Some("127.0.0.1:9090")
        );

        let key = "k".repeat(crate::reverse_proxy::MIN_KEY_BYTES);
        assert!(with(&[(RP_KEY, &key)]).rp_key().unwrap().is_some());
        assert_eq!(with(&[]).rp_key().unwrap(), None);
        let short = with(&[(RP_KEY, "short-key")]).rp_key().unwrap_err();
        assert_eq!(
            (short.var, short.value.as_str()),
            (RP_KEY.name, "(not shown)")
        );
        assert!(!short.to_string().contains("short-key"), "{short}");

        let bad = with(&[(PROXY_URL, "https://user:pw@h/")]);
        for refused in [
            bad.proxy_url().unwrap_err(),
            bad.proxy_mount().unwrap_err(),
            bad.proxy_base().unwrap_err(),
        ] {
            assert_eq!(refused.var, PROXY_URL.name);
            assert_eq!(refused.reason, "carries credentials");
        }
        let unread = super::testing::with_unreadable(&[], LISTEN);
        assert_eq!(unread.proxy_base().unwrap_err().var, LISTEN.name);
    }

    #[test]
    fn unset_is_the_default() {
        let env = with(&[]);
        assert_eq!(env.listen().unwrap(), DEFAULT_LISTEN);
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::Npm),
            crate::ecosystem::npm::DEFAULT_REGISTRY
        );
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::PyPI),
            crate::ecosystem::pypi::INDEX
        );
        assert_eq!(env.proxy_url().unwrap(), None);
        assert!(env.artifact_origins().unwrap().is_empty());
        assert!(env.allow_direct_origins().unwrap().is_empty());
        assert!(env.rewrite_artifacts().unwrap());
        assert!(env.require_token().unwrap());
        assert_eq!(env.token().unwrap(), None);
        assert_eq!(env.ca_bundle().unwrap(), None);
        assert!(!env.ca_bundle_exclusive().unwrap());
        assert_eq!(
            env.max_metadata_bytes().unwrap(),
            DEFAULT_MAX_METADATA_BYTES
        );
        assert_eq!(env.max_records().unwrap(), DEFAULT_MAX_RECORDS);
        assert_eq!(env.max_verified().unwrap(), DEFAULT_MAX_VERIFIED);
        assert_eq!(
            env.max_concurrent_metadata().unwrap(),
            DEFAULT_MAX_CONCURRENT_METADATA
        );
        assert_eq!(env.max_diff_versions().unwrap(), DEFAULT_MAX_DIFF_VERSIONS);
        assert_eq!(env.spool_dir().unwrap(), crate::spool::default_dir());
        assert_eq!(
            env.max_concurrent_analyses().unwrap(),
            DEFAULT_MAX_CONCURRENT_ANALYSES
        );
        assert_eq!(
            env.watch_max_versions().unwrap(),
            DEFAULT_WATCH_MAX_VERSIONS
        );
        assert_eq!(
            env.max_indexes_per_file().unwrap(),
            DEFAULT_MAX_INDEXES_PER_FILE
        );
        assert_eq!(
            env.watch_interval().unwrap(),
            Some(std::time::Duration::from_secs(
                DEFAULT_WATCH_INTERVAL_SECONDS
            ))
        );
        assert_eq!(
            env.max_traffic_clients().unwrap(),
            DEFAULT_MAX_TRAFFIC_CLIENTS
        );
        assert_eq!(
            env.source_archives().unwrap().as_deref(),
            Some(crate::analysis::source::ARCHIVES)
        );
        assert_eq!(
            env.max_artifact_bytes().unwrap(),
            DEFAULT_MAX_ARTIFACT_BYTES
        );
        assert_eq!(env.database_url().unwrap(), None);
        assert_eq!(env.proxy_mount().unwrap(), Mount::ROOT);
        assert_eq!(
            env.proxy_base().unwrap(),
            format!("http://{DEFAULT_LISTEN}")
        );
        assert_eq!(env.console_url().unwrap(), None);
        assert_eq!(env.console_listen().unwrap(), None);
        assert_eq!(env.snapshot_dir().unwrap(), None);
        assert_eq!(env.snapshot_limit().unwrap(), DEFAULT_SNAPSHOT_LIMIT);
        assert_eq!(
            env.provenance_history().unwrap(),
            crate::analysis::attestation::DEFAULT_HISTORY
        );
        assert_eq!(env.policy().unwrap(), None);
        assert_eq!(env.audit_log().unwrap(), None);
        assert_eq!(env.account_event_log().unwrap(), None);
        assert_eq!(
            env.log_retention_days().unwrap(),
            DEFAULT_LOG_RETENTION_DAYS
        );
        assert_eq!(
            env.decision_retention_days().unwrap(),
            DEFAULT_DECISION_RETENTION_DAYS
        );
        assert_eq!(
            env.expiry_ceiling_days().unwrap(),
            DEFAULT_EXPIRY_CEILING_DAYS
        );
        assert_eq!(
            env.refusal_status().unwrap().default_status(),
            DEFAULT_REFUSAL_STATUS
        );
        assert!(env.refuse_unservable().unwrap());
        assert_eq!(env.mode().unwrap(), crate::refusal::Mode::Enforce);
        assert_eq!(env.log_format().unwrap(), crate::logging::Format::Text);
        assert_eq!(env.log_filter().unwrap(), DEFAULT_LOG_FILTER);
        #[cfg(debug_assertions)]
        assert_eq!(env.defer_test().unwrap(), None);
        assert!(!env.bless());
        assert_eq!(env.npm_corpus().unwrap(), None);
        assert_eq!(env.npm_corpus_full().unwrap(), None);
        assert_eq!(env.pypi_corpus().unwrap(), None);
        assert_eq!(env.test_database_url().unwrap(), None);
        assert!(!env.test_schema_per_process().unwrap());
        assert_eq!(env.home().unwrap(), None);
        assert_eq!(env.bun_install_cache_dir().unwrap(), None);
    }

    /// `BYRLE_LISTEN=` used to be bound as the empty address, and failed there.
    #[test]
    fn empty_is_unset() {
        let env = with(&[(LISTEN, ""), (MAX_RECORDS, ""), (POLICY, ""), (BLESS, "")]);
        assert_eq!(env.listen().unwrap(), DEFAULT_LISTEN);
        assert_eq!(env.max_records().unwrap(), DEFAULT_MAX_RECORDS);
        assert_eq!(env.policy().unwrap(), None);
        assert!(!env.bless());
    }

    #[test]
    fn a_set_value_is_parsed_to_its_type() {
        let env = with(&[
            (LISTEN, "0.0.0.0:9000"),
            (UPSTREAM_NPM, "https://registry.example"),
            (UPSTREAM_PYPI, "https://mirror.example/simple"),
            (PROXY_URL, "https://proxy.example"),
            (ARTIFACT_ORIGINS, " https://a.example, ,https://b.example "),
            (ALLOW_DIRECT_ORIGINS, "https://c.example"),
            (REWRITE_ARTIFACTS, "0"),
            (REQUIRE_TOKEN, "0"),
            (TOKEN, "byrle_t"),
            (CA_BUNDLE, "/etc/ca.pem"),
            (CA_BUNDLE_EXCLUSIVE, "1"),
            (MAX_METADATA_BYTES, "1024"),
            (MAX_RECORDS, "10"),
            (MAX_VERIFIED, "20"),
            (CLAIM_RETRY_AFTER, "5"),
            (MAX_CONCURRENT_METADATA, "2"),
            (MAX_DIFF_VERSIONS, "7"),
            (SPOOL_DIR, "/var/spool/byrle"),
            (MAX_ARTIFACT_BYTES, "4096"),
            (MAX_CONCURRENT_ANALYSES, "3"),
            (WATCH_MAX_VERSIONS, "2"),
            (MAX_INDEXES_PER_FILE, "3"),
            (MAX_TRAFFIC_CLIENTS, "12"),
            (PROVENANCE_HISTORY, "9"),
            (DATABASE_URL, "postgres://db"),
            (SNAPSHOT_DIR, "/var/lib/byrle"),
            (SNAPSHOT_LIMIT, "7"),
            (POLICY, "policy.yaml"),
            (AUDIT_LOG, "audit.jsonl"),
            (ACCOUNT_EVENT_LOG, "events.jsonl"),
            (LOG_RETENTION_DAYS, "30"),
            (DECISION_RETENTION_DAYS, "90"),
            (EXPIRY_CEILING_DAYS, "30"),
            (REFUSAL_STATUS, "default=451"),
            (REFUSE_UNSERVABLE, "0"),
            (MODE, "observe"),
            (LOG_FORMAT, "json"),
            (LOG_FILTER, "debug"),
            (BLESS, "1"),
            (NPM_CORPUS, "abbrev"),
            (NPM_CORPUS_FULL, "full"),
            (PYPI_CORPUS, "simple"),
            (TEST_DATABASE_URL, "postgres://test"),
            (TEST_SCHEMA_PER_PROCESS, "1"),
            (HOME_DIR, "/home/u"),
            (BUN_CACHE, "/cache"),
        ]);
        assert_eq!(env.listen().unwrap(), "0.0.0.0:9000");
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::Npm),
            "https://registry.example"
        );
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::PyPI),
            "https://mirror.example/simple"
        );
        assert_eq!(
            env.proxy_url().unwrap().as_deref(),
            Some("https://proxy.example")
        );
        assert_eq!(
            env.artifact_origins().unwrap(),
            ["https://a.example", "https://b.example"]
        );
        assert_eq!(env.allow_direct_origins().unwrap(), ["https://c.example"]);
        assert!(!env.rewrite_artifacts().unwrap());
        assert!(!env.require_token().unwrap());
        assert_eq!(env.token().unwrap().as_deref(), Some("byrle_t"));
        assert_eq!(env.ca_bundle().unwrap(), Some(PathBuf::from("/etc/ca.pem")));
        assert!(env.ca_bundle_exclusive().unwrap());
        assert_eq!(env.max_metadata_bytes().unwrap(), 1024);
        assert_eq!(env.max_records().unwrap(), 10);
        assert_eq!(env.max_verified().unwrap(), 20);
        assert_eq!(env.claim_retry_after().unwrap(), 5);
        assert_eq!(env.max_concurrent_metadata().unwrap(), 2);
        assert_eq!(env.max_diff_versions().unwrap(), 7);
        assert_eq!(env.spool_dir().unwrap(), PathBuf::from("/var/spool/byrle"));
        assert_eq!(env.max_artifact_bytes().unwrap(), 4096);
        assert_eq!(env.max_concurrent_analyses().unwrap(), 3);
        assert_eq!(env.watch_max_versions().unwrap(), 2);
        assert_eq!(env.max_indexes_per_file().unwrap(), 3);
        assert_eq!(env.max_traffic_clients().unwrap(), 12);
        assert_eq!(env.provenance_history().unwrap(), 9);
        assert_eq!(
            env.database_url().unwrap().as_deref(),
            Some("postgres://db")
        );
        assert_eq!(
            env.snapshot_dir().unwrap(),
            Some(PathBuf::from("/var/lib/byrle"))
        );
        assert_eq!(env.snapshot_limit().unwrap(), 7);
        assert_eq!(env.policy().unwrap(), Some(PathBuf::from("policy.yaml")));
        assert_eq!(env.audit_log().unwrap(), Some(PathBuf::from("audit.jsonl")));
        assert_eq!(
            env.account_event_log().unwrap(),
            Some(PathBuf::from("events.jsonl"))
        );
        assert_eq!(env.expiry_ceiling_days().unwrap(), 30);
        assert_eq!(env.log_retention_days().unwrap(), 30);
        assert_eq!(env.decision_retention_days().unwrap(), 90);
        assert_eq!(env.refusal_status().unwrap().default_status(), 451);
        assert!(!env.refuse_unservable().unwrap());
        assert_eq!(env.mode().unwrap(), crate::refusal::Mode::Observe);
        assert_eq!(env.log_format().unwrap(), crate::logging::Format::Json);
        assert_eq!(env.log_filter().unwrap(), "debug");
        assert!(env.bless());
        assert_eq!(env.npm_corpus().unwrap(), Some(PathBuf::from("abbrev")));
        assert_eq!(env.npm_corpus_full().unwrap(), Some(PathBuf::from("full")));
        assert_eq!(env.pypi_corpus().unwrap(), Some(PathBuf::from("simple")));
        assert_eq!(
            env.test_database_url().unwrap().as_deref(),
            Some("postgres://test")
        );
        assert!(env.test_schema_per_process().unwrap());
        assert_eq!(env.home().unwrap(), Some(PathBuf::from("/home/u")));
        assert_eq!(
            env.bun_install_cache_dir().unwrap(),
            Some(PathBuf::from("/cache"))
        );
    }

    /// Each name is read before its lowercase form, which is used when it is unset: the
    /// order reqwest reads them in.
    #[test]
    fn the_forward_proxy_is_read_uppercase_first() {
        let env = with(&[
            (FORWARD_HTTPS, "http://upper:3128"),
            (FORWARD_HTTPS_LOWER, "http://lower:3128"),
            (FORWARD_HTTP_LOWER, "http://lower:8080"),
            (FORWARD_EXCEPT_LOWER, "internal.example"),
        ]);
        assert_eq!(
            env.upstream_proxy().unwrap(),
            crate::http::UpstreamProxy {
                https: Some("http://upper:3128".to_owned()),
                http: Some("http://lower:8080".to_owned()),
                direct: Some("internal.example".to_owned()),
            }
        );
        assert_eq!(
            with(&[]).upstream_proxy().unwrap(),
            crate::http::UpstreamProxy::default()
        );
    }

    #[test]
    fn a_value_that_does_not_parse_is_an_error_naming_the_variable_and_the_value() {
        let env = with(&[
            (MAX_RECORDS, "5O000"),
            (MAX_METADATA_BYTES, "-1"),
            (MAX_VERIFIED, "1e6"),
            (MAX_CONCURRENT_METADATA, "eight"),
            (MAX_DIFF_VERSIONS, "many"),
            (EXPIRY_CEILING_DAYS, "-5"),
            (LOG_RETENTION_DAYS, "0"),
            (DECISION_RETENTION_DAYS, "0"),
            (CA_BUNDLE_EXCLUSIVE, "yes"),
            (REWRITE_ARTIFACTS, "false"),
            (REFUSE_UNSERVABLE, "no"),
            (MODE, "warn"),
            (LOG_FORMAT, "logfmt"),
            (SNAPSHOT_LIMIT, "0"),
            (CLAIM_RETRY_AFTER, "0"),
            (MAX_ARTIFACT_BYTES, "0"),
            (MAX_TRAFFIC_CLIENTS, "0"),
            (PROVENANCE_HISTORY, "0"),
        ]);
        let cases: [(Result<(), EnvError>, &str); 18] = [
            (
                env.max_records().map(drop),
                "BYRLE_MAX_RECORDS: `5O000` is not a whole number",
            ),
            (
                env.max_metadata_bytes().map(drop),
                "BYRLE_MAX_METADATA_BYTES: `-1` is not a whole number",
            ),
            (
                env.max_verified().map(drop),
                "BYRLE_MAX_VERIFIED: `1e6` is not a whole number",
            ),
            (
                env.max_concurrent_metadata().map(drop),
                "BYRLE_MAX_CONCURRENT_METADATA: `eight` is not a whole number",
            ),
            (
                env.max_diff_versions().map(drop),
                "BYRLE_MAX_DIFF_VERSIONS: `many` is not a whole number",
            ),
            (
                env.expiry_ceiling_days().map(drop),
                "BYRLE_EXPIRY_CEILING_DAYS: `-5` is not a whole number of days",
            ),
            (
                env.ca_bundle_exclusive().map(drop),
                "BYRLE_CA_BUNDLE_EXCLUSIVE: `yes` is not 0 or 1",
            ),
            (
                env.rewrite_artifacts().map(drop),
                "BYRLE_REWRITE_ARTIFACTS: `false` is not 0 or 1",
            ),
            (
                env.refuse_unservable().map(drop),
                "BYRLE_REFUSE_UNSERVABLE: `no` is not 0 or 1",
            ),
            (
                env.mode().map(drop),
                "BYRLE_MODE: `warn` is not `enforce` or `observe`",
            ),
            (
                env.log_format().map(drop),
                "BYRLE_LOG_FORMAT: `logfmt` is not `text` or `json`",
            ),
            (
                env.snapshot_limit().map(drop),
                "BYRLE_SNAPSHOT_LIMIT: `0` is not a whole number above 0",
            ),
            (
                env.max_artifact_bytes().map(drop),
                "BYRLE_MAX_ARTIFACT_BYTES: `0` is not a whole number above 0",
            ),
            (
                env.claim_retry_after().map(drop),
                "BYRLE_CLAIM_RETRY_AFTER: `0` is not a whole number above 0",
            ),
            (
                env.max_traffic_clients().map(drop),
                "BYRLE_MAX_TRAFFIC_CLIENTS: `0` is not a whole number above 0",
            ),
            (
                env.provenance_history().map(drop),
                "BYRLE_PROVENANCE_HISTORY: `0` is not a whole number above 0",
            ),
            (
                env.log_retention_days().map(drop),
                "BYRLE_LOG_RETENTION_DAYS: `0` is not a whole number of days above 0",
            ),
            (
                env.decision_retention_days().map(drop),
                "BYRLE_DECISION_RETENTION_DAYS: `0` is not a whole number of days above 0",
            ),
        ];
        for (result, expected) in cases {
            assert_eq!(result.expect_err(expected).to_string(), expected);
        }
    }

    /// Both upstreams are refused the same way unless an http or https URL with a host,
    /// and the message names the variable.
    #[test]
    fn an_upstream_is_an_http_or_https_url_with_a_host() {
        for (value, reason) in [
            ("nope", "not a URL"),
            ("http://", "not a URL"),
            ("ftp://x", "scheme is not http or https"),
            ("file:///tmp", "no host"),
        ] {
            let npm = with(&[(UPSTREAM_NPM, value)]).upstreams().expect_err(value);
            assert_eq!(
                npm.to_string(),
                format!("BYRLE_UPSTREAM_NPM: `{value}` is not usable: {reason}")
            );
            let pypi = with(&[(UPSTREAM_PYPI, value)])
                .upstreams()
                .expect_err(value);
            assert_eq!(
                pypi.to_string(),
                format!("BYRLE_UPSTREAM_PYPI: `{value}` is not usable: {reason}")
            );
        }
        let mirror = "https://artifacts.example/api/npm/npm-remote/";
        assert_eq!(
            with(&[(UPSTREAM_NPM, mirror)])
                .upstreams()
                .unwrap()
                .get(Ecosystem::Npm),
            mirror.trim_end_matches('/'),
            "the path is kept, and the trailing slash dropped as the proxy drops it"
        );
        let index = "https://artifacts.example/api/pypi/pypi-remote/simple";
        assert_eq!(
            with(&[(UPSTREAM_PYPI, index)])
                .upstreams()
                .unwrap()
                .get(Ecosystem::PyPI),
            index
        );
    }

    /// One ecosystem's upstream does not move the other's.
    #[test]
    fn the_two_upstreams_are_set_independently() {
        let env = with(&[(UPSTREAM_NPM, "https://registry.example")]);
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::Npm),
            "https://registry.example"
        );
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::PyPI),
            crate::ecosystem::pypi::INDEX
        );

        let env = with(&[(UPSTREAM_PYPI, "https://mirror.example/simple")]);
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::Npm),
            crate::ecosystem::npm::DEFAULT_REGISTRY
        );
        assert_eq!(
            env.upstreams().unwrap().get(Ecosystem::PyPI),
            "https://mirror.example/simple"
        );
    }

    #[test]
    fn a_parser_of_its_own_reports_its_reason_under_the_variable() {
        let env = with(&[(REFUSAL_STATUS, "npm=403"), (DEFER_TEST, "nope")]);
        let refusal = env.refusal_status().expect_err("malformed");
        assert_eq!(refusal.var, REFUSAL_STATUS.name);
        assert!(
            refusal
                .to_string()
                .starts_with("BYRLE_REFUSAL_STATUS: `npm=403` "),
            "{refusal}"
        );
        #[cfg(debug_assertions)]
        {
            let defer = env.defer_test().expect_err("malformed");
            assert!(
                defer.to_string().starts_with("BYRLE_DEFER_TEST: `nope` "),
                "{defer}"
            );
        }
    }

    #[test]
    fn a_debug_build_reads_a_well_formed_deferral() {
        #[cfg(debug_assertions)]
        assert!(
            with(&[(DEFER_TEST, "429:1:artifact")])
                .defer_test()
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_utf8_is_an_error() {
        use std::os::unix::ffi::OsStringExt;
        let env = Env::from_lookup(|_: &str| Some(OsString::from_vec(vec![0x66, 0xff])));
        assert_eq!(
            env.policy().expect_err("not UTF-8").to_string(),
            "BYRLE_POLICY: `f\u{fffd}` is not UTF-8"
        );
        assert!(!env.bless());
    }

    /// A secret's value is not written in its error, and a URL's password is removed.
    #[cfg(unix)]
    #[test]
    fn a_secret_that_is_not_utf8_is_not_shown() {
        use std::os::unix::ffi::OsStringExt;
        let env = Env::from_lookup(|name: &str| {
            let mut value = match name {
                "BYRLE_DATABASE_URL" => b"postgres://u:hunter2@db/x".to_vec(),
                _ => b"hunter2".to_vec(),
            };
            value.push(0xff);
            Some(OsString::from_vec(value))
        });
        let shown = [
            env.github_token().expect_err("not UTF-8"),
            env.token().expect_err("not UTF-8"),
            env.database_url().expect_err("not UTF-8"),
        ]
        .map(|e| e.to_string());
        assert_eq!(
            shown,
            [
                "BYRLE_GITHUB_TOKEN: `(not shown)` is not UTF-8",
                "BYRLE_TOKEN: `(not shown)` is not UTF-8",
                "BYRLE_DATABASE_URL: `postgres://u@db/x%EF%BF%BD` is not UTF-8",
            ]
        );
    }

    /// The allocator returns freed memory at once unless told a delay in milliseconds.
    #[test]
    fn the_allocator_purge_delay_is_milliseconds_and_0_by_default() {
        let delay = |value: &str| {
            testing::with(&[(ALLOCATOR_PURGE_DELAY_MS, value)]).allocator_purge_delay_ms()
        };
        assert_eq!(testing::with(&[]).allocator_purge_delay_ms().unwrap(), 0);
        assert_eq!(delay("1000").unwrap(), 1000);
        assert_eq!(
            delay("1s").unwrap_err().to_string(),
            "BYRLE_ALLOCATOR_PURGE_DELAY_MS: `1s` is not a whole number"
        );
    }

    /// The watcher waits the given seconds, is off at 0, and refuses anything else.
    #[test]
    fn the_watch_interval_is_seconds_and_0_is_off() {
        let interval = |value: &str| testing::with(&[(WATCH_INTERVAL, value)]).watch_interval();
        assert_eq!(
            interval("60").unwrap(),
            Some(std::time::Duration::from_secs(60))
        );
        assert_eq!(interval("0").unwrap(), None);
        assert_eq!(
            interval("15m").unwrap_err().to_string(),
            "BYRLE_WATCH_INTERVAL: `15m` is not a whole number of seconds"
        );
    }

    /// No key leaves VirusTotal off; with one, each setting has the public API's default
    /// and refuses what does not parse.
    #[test]
    fn the_crates_api_setting_and_interval_parse() {
        use std::time::Duration;
        for (vars, read) in [
            (vec![], (ApiSetting::Unset, Duration::from_millis(1000))),
            (
                vec![(CRATES_API, "off")],
                (ApiSetting::Off, Duration::from_millis(1000)),
            ),
            (
                vec![
                    (CRATES_API, "https://api.mirror.example"),
                    (CRATES_API_INTERVAL_MS, "250"),
                ],
                (
                    ApiSetting::At("https://api.mirror.example".to_owned()),
                    Duration::from_millis(250),
                ),
            ),
        ] {
            assert_eq!(testing::with(&vars).crates_api().unwrap(), read);
        }
        assert!(
            testing::with(&[(CRATES_API_INTERVAL_MS, "soon")])
                .crates_api()
                .is_err()
        );
        assert!(
            testing::with_unreadable(&[], CRATES_API)
                .crates_api()
                .is_err()
        );
    }

    #[test]
    fn virustotal_is_off_without_a_key_and_its_settings_parse() {
        use crate::analysis::virustotal::{API, Mode, PUBLIC_ORIGINS};
        assert_eq!(testing::with(&[]).virustotal().unwrap(), None);
        let on = testing::with(&[(VIRUSTOTAL_API_KEY, "k")])
            .virustotal()
            .unwrap()
            .unwrap();
        assert_eq!(
            (on.key.as_str(), on.mode, on.base.as_str()),
            ("k", Mode::Hash, API)
        );
        assert_eq!((on.per_minute, on.per_day), (4, 500));
        assert_eq!(on.uploads_from, PUBLIC_ORIGINS.map(str::to_owned).to_vec());
        let set = testing::with(&[
            (VIRUSTOTAL_API_KEY, "k"),
            (VIRUSTOTAL_MODE, "upload"),
            (VIRUSTOTAL_URL, "http://127.0.0.1:9"),
            (VIRUSTOTAL_PER_MINUTE, "1000"),
            (VIRUSTOTAL_PER_DAY, "300000"),
        ])
        .virustotal()
        .unwrap()
        .unwrap();
        assert_eq!(
            (set.mode, set.base.as_str()),
            (Mode::Upload, "http://127.0.0.1:9")
        );
        assert_eq!((set.per_minute, set.per_day), (1000, 300_000));
        let refused = |var, value| {
            testing::with(&[(VIRUSTOTAL_API_KEY, "k"), (var, value)])
                .virustotal()
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refused(VIRUSTOTAL_URL, "http://vt.test"),
            "BYRLE_VIRUSTOTAL_URL: `http://vt.test` is not an https URL, or http to loopback"
        );
        assert_eq!(
            refused(VIRUSTOTAL_MODE, "all"),
            "BYRLE_VIRUSTOTAL_MODE: `all` is not `hash` or `upload`"
        );
        assert_eq!(
            refused(VIRUSTOTAL_PER_MINUTE, "0"),
            "BYRLE_VIRUSTOTAL_PER_MINUTE: `0` is not a whole number above 0"
        );
        assert_eq!(
            refused(VIRUSTOTAL_PER_DAY, "-1"),
            "BYRLE_VIRUSTOTAL_PER_DAY: `-1` is not a whole number above 0"
        );
        assert!(
            testing::with_unreadable(&[], VIRUSTOTAL_API_KEY)
                .virustotal()
                .is_err()
        );
        let url = testing::with_unreadable(&[(VIRUSTOTAL_API_KEY, "k")], VIRUSTOTAL_URL);
        assert!(url.virustotal().is_err());
    }

    /// Detectors are split on `;`, blanks dropped, and a detector is given PATH, HOME, SOCKS
    /// and the forward proxies that are set, nothing else.
    #[test]
    fn detectors_are_listed_and_given_little_of_the_environment() {
        let set = testing::with(&[
            (DETECTORS, " a=x ; ;b=y {name}"),
            (DETECTOR_SOCKS, "socks.test:1080"),
            (FORWARD_HTTPS, "http://proxy.test:3128"),
            (GITHUB_TOKEN, "secret"),
        ]);
        assert_eq!(set.detectors().unwrap(), ["a=x", "b=y {name}"]);
        let given: Vec<String> = set
            .detector_environment()
            .into_iter()
            .map(|(name, value)| format!("{name}={}", value.to_string_lossy()))
            .collect();
        assert_eq!(
            given,
            [
                "SOCKS=socks.test:1080",
                "HTTPS_PROXY=http://proxy.test:3128"
            ]
        );
        assert_eq!(
            testing::with(&[]).detectors().unwrap(),
            Vec::<String>::new()
        );
        assert!(
            testing::with_unreadable(&[], DETECTORS)
                .detectors()
                .is_err()
        );
    }

    /// A mirror replaces GitHub's archive host, and `off` turns the comparison off.
    #[test]
    fn source_archives_name_a_host_or_are_off() {
        let archives = |value: &str| {
            testing::with(&[(SOURCE_ARCHIVES, value)])
                .source_archives()
                .unwrap()
        };
        assert_eq!(
            archives("https://mirror.test").as_deref(),
            Some("https://mirror.test")
        );
        assert_eq!(archives("off"), None);
        assert!(
            testing::with_unreadable(&[], SOURCE_ARCHIVES)
                .source_archives()
                .is_err()
        );
    }

    #[test]
    fn process_reads_the_real_environment() {
        assert!(
            process().listen().is_ok(),
            "`process` answers without panicking; no variable here is named PATH"
        );
    }

    #[test]
    fn a_default_is_shown_in_the_unit_it_is_read_in() {
        assert_eq!(
            MAX_METADATA_BYTES.default_shown().as_deref(),
            Some("64 MiB")
        );
        assert_eq!(
            MAX_METADATA_BYTES
                .with_default(Default::Bytes(1000))
                .default_shown()
                .as_deref(),
            Some("1000 bytes")
        );
        assert_eq!(MAX_RECORDS.default_shown().as_deref(), Some("50000"));
        assert_eq!(REFUSAL_STATUS.default_shown().as_deref(), Some("403"));
        assert_eq!(PROXY_URL.default_shown(), None);
    }

    #[test]
    fn help_lists_what_the_binary_reads_and_nothing_else() {
        let help = help();
        for var in ALL {
            let listed = help.contains(&format!("  {}", var.name));
            assert_eq!(listed, var.listed(), "{var}");
        }
        assert!(LISTEN.listed() && LOG_FILTER.listed());
        assert_eq!(DEFER_TEST.listed(), cfg!(debug_assertions));
        assert!(!BLESS.listed() && !TEST_DATABASE_URL.listed() && !HOME_DIR.listed());
    }

    /// The rule item 16 set: a name written anywhere but here is a second place to change.
    #[test]
    fn a_variable_name_appears_only_in_this_module() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for dir in ["src", "tests", "examples"] {
            crate::util::test_support::rust_files(&root.join(dir), &mut files);
        }
        let this = root.join("src/env.rs");
        files.retain(|f| *f != this);
        let found = named_outside(root, &files);
        assert!(found.is_empty(), "{found:#?}");

        let text = std::fs::read_to_string(&this).expect("readable");
        for (i, _) in text.match_indices("BYRLE_") {
            let name: String = text[i..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            assert!(
                name == "BYRLE_" || ALL.iter().any(|var| var.name == name),
                "{name} is written in env.rs but is not in ALL"
            );
        }
    }

    /// Each line of `files` that writes a variable's name, as `path:line: name` with the path
    /// under `root`.
    fn named_outside(root: &std::path::Path, files: &[PathBuf]) -> Vec<String> {
        let mut found = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(file).expect("readable");
            for (number, line) in text.lines().enumerate() {
                let named = ALL
                    .iter()
                    .map(|var| var.name)
                    .chain(["BYRLE_"])
                    .filter(|name| contains_name(line, name));
                for name in named {
                    let path = file.strip_prefix(root).unwrap_or(file);
                    found.push(format!("{}:{}: {name}", path.display(), number + 1));
                }
            }
        }
        found
    }

    /// The check above finds a name, and a prefix of one it does not know.
    #[test]
    fn a_name_written_elsewhere_is_found() {
        let root = crate::util::test_support::tempdir("env-named-outside");
        let file = root.join("elsewhere.rs");
        let name = LISTEN.name;
        std::fs::write(&file, format!("fn a() {{}}\nlet _ = \"{name}\";\n")).unwrap();
        assert_eq!(
            named_outside(&root, std::slice::from_ref(&file)),
            [
                format!("elsewhere.rs:2: {name}"),
                "elsewhere.rs:2: BYRLE_".to_owned()
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The login settings default to the values the user confirmed on 2026-10-13, take
    /// any value in their range, and refuse one outside it, at each end.
    #[test]
    fn the_login_settings_are_read_within_their_ranges() {
        let defaults = with(&[]);
        assert_eq!(defaults.password_min_chars().unwrap(), 15);
        let limits = defaults.login_limits().unwrap();
        assert_eq!(limits.session, jiff::SignedDuration::from_hours(8));
        assert_eq!(limits.window, std::time::Duration::from_secs(900));
        assert_eq!((limits.per_account, limits.per_address), (5, 20));
        let hash = defaults
            .password_hasher()
            .unwrap()
            .hash("correct horse battery");
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );

        let set = with(&[
            (PASSWORD_MIN_CHARS, "1024"),
            (ARGON2_MEMORY_KIB, "8"),
            (ARGON2_PASSES, "1"),
            (SESSION_HOURS, "8760"),
            (LOGIN_WINDOW_MINUTES, "1"),
            (LOGIN_FAILURES_PER_ACCOUNT, "1"),
            (LOGIN_FAILURES_PER_ADDRESS, "3"),
        ]);
        assert_eq!(set.password_min_chars().unwrap(), 1024);
        let limits = set.login_limits().unwrap();
        assert_eq!(limits.session, jiff::SignedDuration::from_hours(8760));
        assert_eq!(limits.window, std::time::Duration::from_secs(60));
        assert_eq!((limits.per_account, limits.per_address), (1, 3));
        let hash = set.password_hasher().unwrap().hash("x");
        assert!(hash.starts_with("$argon2id$v=19$m=8,t=1,p=1$"), "{hash}");

        let refused = |var: Var, value: &str, read: fn(&Process) -> Option<EnvError>| {
            let error = read(&with(&[(var, value)])).expect(var.name);
            assert_eq!(error.var, var.name);
            assert!(
                error.reason.starts_with("is not a whole number from"),
                "{error}"
            );
        };
        refused(PASSWORD_MIN_CHARS, "0", |e| e.password_min_chars().err());
        refused(PASSWORD_MIN_CHARS, "1025", |e| e.password_min_chars().err());
        refused(ARGON2_MEMORY_KIB, "7", |e| e.password_hasher().err());
        refused(ARGON2_PASSES, "0", |e| e.password_hasher().err());
        refused(SESSION_HOURS, "0", |e| e.login_limits().err());
        refused(SESSION_HOURS, "8761", |e| e.login_limits().err());
        refused(LOGIN_WINDOW_MINUTES, "0", |e| e.login_limits().err());
        refused(LOGIN_WINDOW_MINUTES, "525601", |e| e.login_limits().err());
        refused(LOGIN_FAILURES_PER_ACCOUNT, "0", |e| e.login_limits().err());
        refused(LOGIN_FAILURES_PER_ADDRESS, "0", |e| e.login_limits().err());
        refused(LOGIN_FAILURES_PER_ADDRESS, "many", |e| {
            e.login_limits().err()
        });
    }

    /// The builders that mark a secret, run here as well as when the constants are built.
    #[test]
    fn a_variable_is_marked_secret_or_a_url_with_a_password() {
        let (whole, url) = (LISTEN.shown_as_set(), LISTEN.url_with_password());
        assert_eq!(
            (whole.secret, url.secret),
            (Secret::Whole, Secret::Password)
        );
    }

    /// Every runtime variable is listed, set or not, with its default; a secret is only
    /// `set`, a database URL loses its password, and other programs' variables are left out.
    #[test]
    fn the_settings_show_each_runtime_variable_without_its_secrets() {
        let settings = with(&[
            (LISTEN, "0.0.0.0:9000"),
            (GITHUB_TOKEN, "ghp_secret"),
            (RP_KEY, "0123456789abcdef0123456789abcdef"),
            (DATABASE_URL, "postgres://byrle:hunter2@db:5432/byrle"),
        ])
        .settings();
        let shown = |var: Var| {
            settings
                .iter()
                .find(|s| s.name == var.name)
                .unwrap()
                .clone()
        };
        assert_eq!(shown(LISTEN).value.as_deref(), Some("0.0.0.0:9000"));
        assert_eq!(shown(LISTEN).default.as_deref(), Some(DEFAULT_LISTEN));
        assert_eq!(shown(GITHUB_TOKEN).value.as_deref(), Some("set"));
        assert_eq!(shown(RP_KEY).value.as_deref(), Some("set"));
        assert_eq!(
            shown(DATABASE_URL).value.as_deref(),
            Some("postgres://byrle@db:5432/byrle")
        );
        assert_eq!(shown(POLICY).value, None);
        for left_out in [BLESS, UV_NAMED] {
            assert!(
                !settings.iter().any(|s| s.name == left_out.name),
                "{left_out}"
            );
        }
        for unparsed in ["byrle:hunter2@db/byrle", "not a url"] {
            let settings = with(&[(DATABASE_URL, unparsed)]).settings();
            let shown = settings
                .iter()
                .find(|s| s.name == DATABASE_URL.name)
                .unwrap();
            assert_eq!(
                shown.value.as_deref(),
                Some("set, and not a URL with a host"),
                "{unparsed}"
            );
        }
        let unreadable = testing::with_unreadable(&[], LISTEN).settings();
        let unreadable = unreadable.iter().find(|s| s.name == LISTEN.name).unwrap();
        assert_eq!(unreadable.value.as_deref(), Some("set, and not UTF-8"));
    }

    /// OIDC is all three of issuer, client id and secret, or none; the algorithms and the
    /// leeway default, and a list with a shared-secret algorithm is refused.
    #[test]
    fn oidc_is_its_three_settings_or_none() {
        assert_eq!(with(&[]).oidc().unwrap(), None);
        let all = [
            (OIDC_ISSUER, "https://idp.example/realm"),
            (OIDC_CLIENT_ID, "byrle"),
            (OIDC_CLIENT_SECRET, "s3cret"),
        ];
        let read = with(&all).oidc().unwrap().unwrap();
        assert_eq!(
            (read.issuer.as_str(), read.client_id.as_str()),
            ("https://idp.example/realm", "byrle")
        );
        assert_eq!(read.client_secret, "s3cret");
        assert_eq!(
            read.algorithms,
            [
                jsonwebtoken::Algorithm::RS256,
                jsonwebtoken::Algorithm::ES256
            ]
        );
        assert_eq!(read.leeway, 60);
        for missing in 0..3 {
            let partial: Vec<(Var, &str)> = all
                .iter()
                .enumerate()
                .filter(|(n, _)| *n != missing)
                .map(|(_, pair)| *pair)
                .collect();
            let refused = with(&partial).oidc().unwrap_err();
            assert_eq!(refused.var, all[missing].0.name, "{refused}");
            assert!(refused.reason.contains("is unset"), "{refused}");
        }
        let with_also = |extra: (Var, &'static str)| {
            let mut pairs = all.to_vec();
            pairs.push(extra);
            with(&pairs).oidc()
        };
        let plain = with_also((OIDC_ISSUER, "http://idp.example/realm")).unwrap_err();
        assert_eq!(plain.var, OIDC_ISSUER.name);
        let shared = with_also((OIDC_ALGORITHMS, "RS256,HS256")).unwrap_err();
        assert_eq!(shared.var, OIDC_ALGORITHMS.name);
        assert_eq!(
            with_also((OIDC_LEEWAY_SECONDS, "300"))
                .unwrap()
                .unwrap()
                .leeway,
            300
        );
        assert_eq!(
            with_also((OIDC_LEEWAY_SECONDS, "301")).unwrap_err().var,
            OIDC_LEEWAY_SECONDS.name
        );
        assert_eq!(
            with_also((OIDC_ALGORITHMS, "ES256"))
                .unwrap()
                .unwrap()
                .algorithms,
            [jsonwebtoken::Algorithm::ES256]
        );
        for var in [
            OIDC_ISSUER,
            OIDC_CLIENT_ID,
            OIDC_CLIENT_SECRET,
            OIDC_ALGORITHMS,
        ] {
            let unread = testing::with_unreadable(&all, var).oidc().unwrap_err();
            assert_eq!(unread.var, var.name);
        }
    }

    /// Each stream named is one this build fetches, once, from an https URL or loopback.
    #[test]
    fn a_mirror_is_named_for_a_stream_this_build_fetches() {
        assert!(with(&[]).stream_urls().unwrap().is_empty());
        let urls = with(&[(
            STREAM_URLS,
            " osv/npm=https://mirror.example/npm/all.zip , osv/pypi=http://127.0.0.1:9/p.zip,",
        )])
        .stream_urls()
        .unwrap();
        assert_eq!(urls["osv/npm"], "https://mirror.example/npm/all.zip");
        assert_eq!(urls["osv/pypi"], "http://127.0.0.1:9/p.zip");
        for (value, said) in [
            ("osv/npm", "is not stream=url"),
            (
                "osv/gem=https://m.example/",
                "is not a stream this build fetches",
            ),
            ("osv/npm=http://mirror.example/", "is not an https URL"),
            (
                "osv/npm=https://a.example/,osv/npm=https://b.example/",
                "is named twice",
            ),
        ] {
            let refused = with(&[(STREAM_URLS, value)]).stream_urls().unwrap_err();
            assert_eq!(refused.var, STREAM_URLS.name);
            assert!(refused.reason.contains(said), "{value}: {refused}");
        }
        let unread = testing::with_unreadable(&[], STREAM_URLS)
            .stream_urls()
            .unwrap_err();
        assert_eq!(unread.var, STREAM_URLS.name);
    }

    /// Every accessor refuses a value that is not UTF-8, naming its variable.
    #[test]
    fn an_unreadable_variable_is_refused_by_its_accessor() {
        use testing::with_unreadable;

        type Read = fn(&Process) -> Option<EnvError>;
        let cases: [(Var, Read); 20] = [
            (EXPIRY_CEILING_DAYS, |e| e.expiry_ceiling_days().err()),
            (LOG_RETENTION_DAYS, |e| e.log_retention_days().err()),
            (DECISION_RETENTION_DAYS, |e| {
                e.decision_retention_days().err()
            }),
            (ARTIFACT_ORIGINS, |e| e.artifact_origins().err()),
            (UPSTREAM_NPM, |e| e.upstreams().err()),
            (SPOOL_DIR, |e| e.spool_dir().err()),
            (REFUSAL_STATUS, |e| e.refusal_status().err()),
            (FORWARD_HTTPS, |e| e.upstream_proxy().err()),
            (FORWARD_HTTPS_LOWER, |e| e.upstream_proxy().err()),
            (FORWARD_HTTP, |e| e.upstream_proxy().err()),
            (FORWARD_HTTP_LOWER, |e| e.upstream_proxy().err()),
            (FORWARD_EXCEPT, |e| e.upstream_proxy().err()),
            (FORWARD_EXCEPT_LOWER, |e| e.upstream_proxy().err()),
            (DEFER_TEST, |e| e.defer_test().err()),
            (UV_DEFAULT, |e| e.uv_indexes().err()),
            (UV_OLDER_INDEX, |e| e.uv_indexes().err()),
            (UV_EXTRAS, |e| e.uv_indexes().err()),
            (UV_NAMED, |e| e.uv_indexes().err()),
            (GITHUB_TOKEN, |e| e.github_token().err()),
            (RP_KEY, |e| e.rp_key().err()),
        ];
        for (var, read) in cases {
            let error = read(&with_unreadable(&[], var)).expect(var.name);
            assert_eq!(error.var, var.name);
        }
        assert_eq!(
            testing::with(&[(GITHUB_TOKEN, "t")])
                .github_token()
                .unwrap(),
            Some("t".to_owned())
        );
    }

    /// The constructors every variable is declared with, run rather than evaluated by the
    /// compiler.
    #[test]
    fn a_variable_is_built_with_its_kind_and_no_default() {
        let built = runtime("BUILT_AT_RUNTIME", "<shown>", &["help"]);
        assert_eq!(
            (built.name, built.shown, built.kind, built.default_text()),
            ("BUILT_AT_RUNTIME", "<shown>", Kind::Runtime, None)
        );
        let other = other(Kind::External, "BUILT", &["help"]);
        assert_eq!((other.kind, other.shown), (Kind::External, ""));
        assert_eq!(MAX_RECORDS.default_text(), None, "a number");
    }

    /// `name` in `line` with no identifier character on either side. `BYRLE_` matches as a
    /// prefix, so a name missing from `ALL` is found too.
    fn contains_name(line: &str, name: &str) -> bool {
        let identifier = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
        line.match_indices(name).any(|(i, _)| {
            let before = line[..i].chars().next_back();
            let after = line[i + name.len()..].chars().next();
            !before.is_some_and(identifier)
                && (name.ends_with('_') || !after.is_some_and(identifier))
        })
    }
}
