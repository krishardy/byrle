//! Detectors that report findings about a package version, as signals that refuse nothing.
//! Built in: metadata, source, VirusTotal, `trustpub`, `signing` and `archive`. Others are
//! services asked about a version by name, GuardDog first, or commands run on it.
//! See docs/engineering_decisions/0092-detectors.md and 0150-detector-services.md.

pub mod archive;
pub mod guarddog;
pub mod metadata;
pub mod service;
pub mod signing;
pub mod source;
pub mod trustpub;
pub mod virustotal;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The detectors whose rules a policy may weight, and those rules.
pub const KNOWN: [(&str, &[&str]); 10] = [
    (crate::policy::decide::NAME, &crate::policy::decide::RULES),
    (
        crate::policy::decide::PROXY,
        &crate::policy::decide::PROXY_RULES,
    ),
    (metadata::NAME, &metadata::RULES),
    (crate::signal::ADVISORY, &crate::signal::ADVISORY_RULES),
    (source::NAME, &source::RULES),
    (virustotal::NAME, &virustotal::RULES),
    (trustpub::NAME, &trustpub::RULES),
    (signing::NAME, &signing::RULES),
    (archive::NAME, &archive::RULES),
    (guarddog::NAME, &guarddog::WEIGHED),
];

/// The detectors built in, whose rules a policy names without the detector's name.
pub const BUILT_IN: [&str; 9] = [
    crate::policy::decide::NAME,
    crate::policy::decide::PROXY,
    metadata::NAME,
    source::NAME,
    virustotal::NAME,
    trustpub::NAME,
    signing::NAME,
    archive::NAME,
    crate::signal::ADVISORY,
];

/// The rules of the detectors built in, as a policy names them.
pub const BUILT_IN_RULES: [&str; 36] = joined(
    &joined::<17>(
        &crate::policy::decide::RULES,
        &crate::policy::decide::PROXY_RULES,
    ),
    &joined::<19>(
        &joined::<14>(
            &joined::<13>(
                &joined::<11>(
                    &joined::<9>(
                        &joined::<8>(&metadata::RULES, &source::RULES),
                        &virustotal::RULES,
                    ),
                    &trustpub::RULES,
                ),
                &signing::RULES,
            ),
            &archive::RULES,
        ),
        &crate::signal::ADVISORY_RULES,
    ),
);

/// `a` then `b`, in an array of their length together.
const fn joined<const N: usize>(a: &[&'static str], b: &[&'static str]) -> [&'static str; N] {
    assert!(a.len() + b.len() == N);
    let mut out = [""; N];
    let mut i = 0;
    while i < N {
        out[i] = if i < a.len() { a[i] } else { b[i - a.len()] };
        i += 1;
    }
    out
}

/// The name `signal_weights` gives `detector`'s `rule`: the rule alone for a detector
/// built in, else `detector.rule`.
pub fn key(detector: &str, rule: &str) -> String {
    if BUILT_IN.contains(&detector) {
        rule.to_owned()
    } else {
        format!("{detector}.{rule}")
    }
}

/// Whether `key` names a rule of a detector [`KNOWN`] lists, as [`key`] writes it.
pub fn knows(key: &str) -> bool {
    KNOWN
        .iter()
        .any(|(detector, rules)| rules.iter().any(|rule| self::key(detector, rule) == key))
}

/// The rule a command's run fires when its `errors` names any rule that could not run.
pub const ERROR_RULE: &str = "error";

/// How long one run of a command may take before it is killed.
pub const TIMEOUT: Duration = Duration::from_secs(300);

/// The most a command may print on either stream before it is killed.
pub const MAX_OUTPUT_BYTES: usize = 16 << 20;

/// The longest detail kept for a finding, in characters.
const MAX_DETAIL: usize = 500;

/// What one run of a detector found about a version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// Each rule that fired, and what it said.
    pub findings: Vec<Finding>,
    /// Each rule that could not run, and why, such as a lookup the network refused.
    pub errors: Vec<Finding>,
}

/// One rule, and what it said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub detail: String,
}

/// The version a detector is asked about, and the repository it was served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub repository: crate::ecosystem::Repository,
    pub name: String,
    pub version: String,
}

/// A run in flight, boxed so the analyser can hold a `dyn Detector`.
pub type Detecting<'a> = Pin<Box<dyn Future<Output = Result<Detection, String>> + Send + 'a>>;

/// Something that reports findings about a package version, read from `S`.
pub trait Detector<S: ?Sized = Target>: Send + Sync {
    /// Its name, which prefixes its rules in `signal_weights` unless it is built in.
    fn name(&self) -> &str;

    /// Its version. A result another version wrote is not read back.
    fn version(&self) -> &str;

    /// Whether it is run on versions served from `at`.
    fn reads(&self, _at: crate::ecosystem::Repository) -> bool {
        true
    }

    /// How long one run takes, when a version's download answers 503 until this detector's
    /// result is stored. `None` when it is not waited for.
    fn awaited(&self) -> Option<std::time::Duration> {
        None
    }

    /// The variable that configures it, `None` when none does.
    fn configured_by(&self) -> Option<crate::env::Var> {
        None
    }

    /// Run it on `subject`: a [`Target`] for a command, what the proxy holds for one built
    /// in. Each caller decides when it runs and whether its result is stored.
    /// Errors when it could not run at all, which stores nothing.
    fn detect<'a>(&'a self, subject: &'a S) -> Detecting<'a>;
}

/// The result of `detecting` when it answers on its first poll, as the detectors built in
/// do, so a caller holding a lock need not wait. `None` from one that would wait.
pub fn at_once(mut detecting: Detecting<'_>) -> Option<Result<Detection, String>> {
    match detecting
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

/// What a detector built in found about `subject`, by its name. Nothing when it would wait
/// or could not run, which none built in does.
pub fn built_in<S: ?Sized>(detector: &dyn Detector<S>, subject: &S) -> (String, Detection) {
    let detection = at_once(detector.detect(subject))
        .and_then(Result::ok)
        .unwrap_or_default();
    (detector.name().to_owned(), detection)
}

/// The detector `spec` describes, `name=url` for a [`service::Remote`] asked with `key`, or
/// `name=program argument...` for a [`Command`] given `environment`. Errors when the spec
/// does not parse, a service has no key, or the detector does not say its version.
pub async fn configured(
    spec: &str,
    environment: Vec<(String, OsString)>,
    connection: &crate::service::Connection,
    key: Option<&str>,
) -> Result<std::sync::Arc<dyn Detector>, String> {
    let (name, rest) = named(spec)?;
    let rest = rest.trim();
    if !rest.starts_with("http://") && !rest.starts_with("https://") {
        return Ok(std::sync::Arc::new(
            Command::configured(spec, environment).await?,
        ));
    }
    let key = key.ok_or_else(|| {
        format!(
            "`{name}` is a service, which is asked with {}, and it is not set",
            crate::env::DETECTOR_KEY
        )
    })?;
    let remote = service::Remote::configured(name, rest, key, connection).await?;
    Ok(std::sync::Arc::new(remote))
}

/// The name in `spec`, `name=rest`, and the rest. Errors when there is no `=`, or the name
/// is not a-z, 0-9 and `-`, or is a detector built in.
fn named(spec: &str) -> Result<(&str, &str), String> {
    let (name, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("`{spec}` is not name=command or name=url"))?;
    let name = name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!("`{name}` is not a detector name: a-z, 0-9 and -"));
    }
    if BUILT_IN.contains(&name) {
        return Err(format!("`{name}` is the name of a detector built in"));
    }
    Ok((name, rest))
}

/// A detector that is a command printing GuardDog's JSON, run as 0092-detectors.md says.
#[derive(Debug, Clone)]
pub struct Command {
    name: String,
    version: String,
    program: PathBuf,
    args: Vec<String>,
    environment: Vec<(String, OsString)>,
    timeout: Duration,
    /// Where each run's directory is made: the system's temporary directory.
    scratch: PathBuf,
}

/// What a command printed, and whether it exited 0.
struct Output {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Command {
    /// The detector `spec` describes, as `name=program argument...`, with the version that
    /// `program --version` prints last. It is given `environment` and nothing else.
    /// Errors when the spec does not parse, or the program does not print a version.
    pub async fn configured(
        spec: &str,
        environment: Vec<(String, OsString)>,
    ) -> Result<Self, String> {
        let (name, command) = named(spec)?;
        let mut words = command.split_whitespace();
        let program = PathBuf::from(
            words
                .next()
                .ok_or_else(|| format!("`{spec}` names no program"))?,
        );
        let mut detector = Self {
            name: name.to_owned(),
            version: String::new(),
            program,
            args: words.map(str::to_owned).collect(),
            environment,
            timeout: TIMEOUT,
            // nosemgrep: rust.lang.security.temp-dir.temp-dir
            scratch: std::env::temp_dir(),
        };
        let printed = detector.run(&["--version".to_owned()]).await?;
        let version = String::from_utf8_lossy(&printed.stdout)
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .map(str::to_owned);
        detector.version = match (printed.success, version) {
            (true, Some(version)) => version,
            _ => {
                return Err(format!(
                    "{} --version printed no version: {}",
                    detector.program.display(),
                    tail(&printed.stderr)
                ));
            }
        };
        Ok(detector)
    }

    /// The same detector, killed after `timeout` in place of [`TIMEOUT`].
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Run the program with `args` in a new directory, randomly named, 0700, and refused if it
    /// exists; removed after. Errors when it cannot start, prints too much, or outlasts the
    /// timeout, all of which kill it.
    async fn run(&self, args: &[String]) -> Result<Output, String> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).expect("the operating system supplies random bytes");
        let directory = self
            .scratch
            .join(format!("byrle-detector-{}", crate::util::hex(&random)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|e| format!("{}: {e}", directory.display()))?;
        let mut command = tokio::process::Command::new(&self.program);
        command
            .args(args)
            .env_clear()
            .envs(self.environment.iter().map(|(name, value)| (name, value)))
            .current_dir(&directory)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        let program = self.program.display();
        let ran = match command.spawn() {
            Err(e) => Err(format!("{program} did not start: {e}")),
            Ok(mut child) => {
                let leader = child.id().expect("a child just spawned has a pid");
                let mut reaped = false;
                let running = async {
                    let mut stdout = child.stdout.take().expect("stdout is piped");
                    let mut stderr = child.stderr.take().expect("stderr is piped");
                    let (stdout, stderr) =
                        tokio::try_join!(read_capped(&mut stdout), read_capped(&mut stderr))
                            .map_err(|e| format!("{program}: {e}"))?;
                    let success = child.wait().await.is_ok_and(|status| status.success());
                    reaped = true;
                    Ok(Output {
                        success,
                        stdout,
                        stderr,
                    })
                };
                let ran = tokio::time::timeout(self.timeout, running)
                    .await
                    .unwrap_or_else(|_| {
                        Err(format!(
                            "{program} ran past {} seconds",
                            self.timeout.as_secs_f32()
                        ))
                    });
                if !reaped {
                    kill_group(leader);
                }
                ran
            }
        };
        let _ = std::fs::remove_dir_all(&directory);
        ran
    }
}

impl Detector for Command {
    fn name(&self) -> &str {
        &self.name
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn detect<'a>(&'a self, target: &'a Target) -> Detecting<'a> {
        Box::pin(async move {
            for value in [&target.name, &target.version] {
                if value.starts_with('-') {
                    return Err(format!("`{value}` could be read as an option"));
                }
            }
            let args: Vec<String> = self
                .args
                .iter()
                .map(|arg| {
                    arg.replace("{ecosystem}", target.repository.ecosystem().as_str())
                        .replace("{name}", &target.name)
                        .replace("{version}", &target.version)
                })
                .collect();
            let printed = self.run(&args).await?;
            if !printed.success {
                return Err(format!(
                    "{} did not exit 0; it said {}",
                    self.name,
                    tail(&printed.stderr)
                ));
            }
            detection(&printed.stdout)
                .map_err(|e| format!("{}: {e}; it said {}", self.name, tail(&printed.stderr)))
        })
    }
}

/// SIGKILL to the process group `leader` leads, while the leader is unreaped so its id is
/// not reused: a detector's own children die with it. `killpg` reads no memory.
fn kill_group(leader: u32) {
    let group = libc::pid_t::try_from(leader).expect("a pid fits a pid_t");
    unsafe { libc::killpg(group, libc::SIGKILL) };
}

/// Read `stream` to its end, or to where it can no longer be read.
/// Errors past [`MAX_OUTPUT_BYTES`].
async fn read_capped(stream: &mut (dyn AsyncRead + Unpin + Send)) -> Result<Vec<u8>, String> {
    let mut read = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return Ok(read);
        }
        if read.len() + n > MAX_OUTPUT_BYTES {
            return Err(format!("printed more than {MAX_OUTPUT_BYTES} bytes"));
        }
        read.extend_from_slice(&chunk[..n]);
    }
}

/// The findings and errors in a detector's JSON output.
/// Errors when it is not a JSON object.
fn detection(stdout: &[u8]) -> Result<Detection, String> {
    #[derive(Deserialize)]
    struct Printed {
        #[serde(default)]
        results: BTreeMap<String, serde_json::Value>,
        #[serde(default)]
        errors: BTreeMap<String, serde_json::Value>,
    }
    let printed: Printed = serde_json::from_slice(stdout)
        .map_err(|e| format!("its output is not the JSON a detector prints: {e}"))?;
    let fired = |value: &serde_json::Value| match value {
        serde_json::Value::Null | serde_json::Value::Bool(false) => false,
        serde_json::Value::String(text) => !text.is_empty(),
        serde_json::Value::Array(items) => !items.is_empty(),
        serde_json::Value::Object(fields) => !fields.is_empty(),
        _ => true,
    };
    let finding = |(rule, value): (String, serde_json::Value)| Finding {
        rule,
        detail: detail(&value),
    };
    Ok(Detection {
        findings: printed
            .results
            .into_iter()
            .filter(|(_, value)| fired(value))
            .map(finding)
            .collect(),
        errors: printed.errors.into_iter().map(finding).collect(),
    })
}

/// `value` as text, a string as it is and anything else as JSON, cut at [`MAX_DETAIL`].
fn detail(value: &serde_json::Value) -> String {
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    text.chars().take(MAX_DETAIL).collect()
}

/// The last line `stderr` printed that is not blank, or `nothing` when there is none.
fn tail(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .unwrap_or("nothing")
        .chars()
        .take(MAX_DETAIL)
        .collect()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod tests {
    use super::*;

    /// A fake detector: its version is 9.9.9, and a scan answers by the name it is given.
    pub(crate) const FAKE: &str = r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "fake detector"; echo "9.9.9"; exit 0; fi
case "$3" in
  quiet) echo '{"results":{"r":null,"f":false,"s":"","a":[],"o":{}}}' ;;
  loud) echo '{"results":{"a":{"x":1},"b":["y"],"c":"text","n":3},"errors":{"e":"boom"}}' ;;
  env) printf '{"results":{"env":"%s","cwd":"%s"}}' "$(env | sort | tr '\n' ' ')" "$(pwd)" ;;
  slow) sleep 30 & echo "$$ $!" > "$4"; wait ;;
  flood) head -c 20000000 /dev/zero | tr '\0' 'x' ;;
  garbage) echo "not json" ; echo "it went wrong" >&2 ;;
  failed) echo '{"results":{}}' ; echo "no such package" >&2 ; exit 3 ;;
esac
"#;

    /// `script` written to an executable file in a directory of `label`'s own, and run once.
    /// Another test's fork can hold the file open for writing just after it is written, which
    /// refuses an exec with "Text file busy"; once one run starts, none can.
    pub(crate) fn installed(label: &str, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = crate::util::test_support::tempdir(label).join("detector");
        std::fs::write(&path, script).expect("writes");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmods");
        for _ in 0..100 {
            match std::process::Command::new(&path).arg("--version").output() {
                Err(e) if e.raw_os_error() == Some(26) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => break,
            }
        }
        path
    }

    async fn fake(label: &str) -> Command {
        let path = installed(label, FAKE);
        Command::configured(
            &format!(
                "fake={} scan {{ecosystem}} {{name}} {{version}}",
                path.display()
            ),
            vec![("PATH".to_owned(), OsString::from("/usr/bin:/bin"))],
        )
        .await
        .expect("configures")
    }

    fn target(name: &str) -> Target {
        Target {
            repository: crate::ecosystem::Repository::of(crate::identity::Ecosystem::Npm),
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
        }
    }

    #[test]
    fn a_rule_is_known_only_as_a_known_detectors() {
        assert!(knows("guarddog.threat-process-hooks"));
        assert!(knows("guarddog.bundled_binary"));
        assert!(knows("guarddog.error"));
        assert!(knows("guarddog.whois_error"));
        assert!(
            !knows("error"),
            "a command's rule is named with its detector"
        );
        assert!(!knows("guarddog.threat-proces-hooks"), "misspelt");
        assert!(!knows("other.threat-process-hooks"));
        assert!(!knows("threat-process-hooks"));
        assert!(
            guarddog::RULES.windows(2).all(|pair| pair[0] < pair[1]),
            "sorted"
        );
        assert!(knows("new_package"), "a rule built in is named alone");
        assert!(knows("source_differing"));
        assert!(!knows("metadata.new_package"));
        assert_eq!(key("source", "source_differing"), "source_differing");
        assert_eq!(key("guarddog", "bundled_binary"), "guarddog.bundled_binary");
        assert_eq!(BUILT_IN_RULES[..12], crate::policy::decide::RULES);
        assert_eq!(BUILT_IN_RULES[12..17], crate::policy::decide::PROXY_RULES);
        assert_eq!(BUILT_IN_RULES[17..21], metadata::RULES);
        assert_eq!(BUILT_IN_RULES[21..25], source::RULES);
        assert_eq!(BUILT_IN_RULES[25..26], virustotal::RULES);
        assert_eq!(BUILT_IN_RULES[26..28], trustpub::RULES);
        assert_eq!(BUILT_IN_RULES[28..30], signing::RULES);
        assert_eq!(BUILT_IN_RULES[30..31], archive::RULES);
        assert_eq!(BUILT_IN_RULES[31..], crate::signal::ADVISORY_RULES);
        assert!(knows("provenance_dropped"), "a check's rule is built in");
        assert!(knows("signing_key_new"));
        assert!(knows("virustotal_detected"));
        assert!(knows("trustpub_dropped"));
        assert_eq!(joined::<3>(&["a"], &["b", "c"]), ["a", "b", "c"]);
    }

    /// A detector reads every ecosystem and holds no download unless it says otherwise.
    #[test]
    fn a_detector_reads_every_ecosystem_and_is_not_awaited_by_default() {
        struct Plain;
        impl Detector for Plain {
            fn name(&self) -> &str {
                "plain"
            }
            fn version(&self) -> &str {
                "1"
            }
            fn detect<'a>(&'a self, _: &'a Target) -> Detecting<'a> {
                Box::pin(std::future::ready(Ok(Detection::default())))
            }
        }
        assert!(
            Plain.reads(crate::ecosystem::Repository::of(
                crate::identity::Ecosystem::Npm
            )) && Plain.reads(crate::ecosystem::Repository::of(
                crate::identity::Ecosystem::Cargo
            ))
        );
        assert_eq!(Plain.awaited(), None);
        let target = Target {
            repository: crate::ecosystem::Repository::of(crate::identity::Ecosystem::Npm),
            name: "x".to_owned(),
            version: "1".to_owned(),
        };
        assert_eq!(
            at_once(Plain.detect(&target)),
            Some(Ok(Detection::default()))
        );
    }

    /// A detector built in answers on the first poll. One that would wait gives `None`.
    #[test]
    fn only_a_detection_ready_on_the_first_poll_is_read_at_once() {
        let ready: Detecting<'_> = Box::pin(std::future::ready(Ok(Detection::default())));
        assert_eq!(at_once(ready), Some(Ok(Detection::default())));
        let waiting: Detecting<'_> = Box::pin(std::future::pending());
        assert_eq!(at_once(waiting), None);
    }

    /// The version is the last line `--version` prints, and a scan's rules that found
    /// something are findings, its errors errors, each detail cut to its length.
    #[tokio::test]
    async fn a_command_reports_the_rules_that_fired() {
        let detector = fake("detector-loud").await;
        assert_eq!((detector.name(), detector.version()), ("fake", "9.9.9"));
        assert_eq!(
            detector.detect(&target("quiet")).await,
            Ok(Detection::default())
        );
        let loud = detector.detect(&target("loud")).await.expect("runs");
        let rules: Vec<(&str, &str)> = loud
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.detail.as_str()))
            .collect();
        assert_eq!(
            rules,
            [
                ("a", r#"{"x":1}"#),
                ("b", r#"["y"]"#),
                ("c", "text"),
                ("n", "3")
            ]
        );
        assert_eq!(
            loud.errors,
            [Finding {
                rule: "e".to_owned(),
                detail: "boom".to_owned()
            }]
        );
        assert_eq!(
            detail(&serde_json::json!("x".repeat(600))).len(),
            MAX_DETAIL
        );
    }

    /// Only the environment it was given reaches it, and it runs in a directory of its own
    /// that is removed after.
    #[tokio::test]
    async fn a_command_is_given_its_environment_alone() {
        let detector = fake("detector-env").await;
        let seen = detector.detect(&target("env")).await.expect("runs");
        let said = |rule: &str| {
            seen.findings
                .iter()
                .find(|f| f.rule == rule)
                .map(|f| f.detail.clone())
                .expect("printed")
        };
        let env = said("env");
        assert!(env.contains("PATH=/usr/bin:/bin"), "{env}");
        let leaked: Vec<String> = std::env::vars()
            .map(|(name, _)| name)
            .filter(|name| !["PATH", "PWD", "OLDPWD", "SHLVL", "_"].contains(&name.as_str()))
            .filter(|name| {
                env.contains(&format!(" {name}=")) || env.starts_with(&format!("{name}="))
            })
            .collect();
        assert_eq!(leaked, Vec::<String>::new(), "{env}");
        let cwd = said("cwd");
        assert!(cwd.contains("byrle-detector-"), "{cwd}");
        assert!(!std::path::Path::new(&cwd).exists(), "removed after: {cwd}");
    }

    /// An option-like value is refused before anything runs. Output that is not JSON, or a
    /// run that did not exit 0, says what stderr printed. Too much output is refused.
    #[tokio::test]
    async fn what_a_command_cannot_answer_is_an_error() {
        let detector = fake("detector-errors").await;
        let dashed = detector.detect(&target("--help")).await.unwrap_err();
        assert_eq!(dashed, "`--help` could be read as an option");
        let mut version = target("x");
        version.version = "-1".to_owned();
        assert!(detector.detect(&version).await.is_err());
        let garbage = detector.detect(&target("garbage")).await.unwrap_err();
        assert!(
            garbage.starts_with("fake: its output is not the JSON")
                && garbage.ends_with("it said it went wrong"),
            "{garbage}"
        );
        let failed = detector.detect(&target("failed")).await.unwrap_err();
        assert_eq!(failed, "fake did not exit 0; it said no such package");
        let mut unwritable = detector.clone();
        unwritable.scratch = PathBuf::from("/nonexistent/scratch");
        let error = unwritable.detect(&target("quiet")).await.unwrap_err();
        assert!(
            error.starts_with("/nonexistent/scratch/byrle-detector-"),
            "{error}"
        );
        let flood = detector.detect(&target("flood")).await.unwrap_err();
        assert!(flood.contains("printed more than"), "{flood}");
        assert_eq!(tail(b"\n  \n"), "nothing");
    }

    /// A run past its timeout is killed with the processes it started: none is left.
    #[tokio::test]
    async fn a_command_past_its_timeout_is_killed() {
        let detector = fake("detector-slow")
            .await
            .with_timeout(Duration::from_millis(500));
        let pidfile = crate::util::test_support::tempdir("detector-slow-pid").join("pid");
        let mut slow = target("slow");
        slow.version = pidfile.display().to_string();
        let error = detector.detect(&slow).await.unwrap_err();
        assert!(error.contains("ran past 0.5 seconds"), "{error}");
        let pids = std::fs::read_to_string(&pidfile).expect("the script wrote its pids");
        let gone = |pid: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_or(true, |stat| stat.split_whitespace().nth(2) == Some("Z"))
        };
        for pid in pids.split_whitespace() {
            for _ in 0..40 {
                if gone(pid) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(gone(pid), "process {pid} still runs, of {pids}");
        }
    }

    /// A spec naming an http or https URL is a service, asked with the key; any other is a
    /// command. A service without a key is refused before it is asked.
    #[tokio::test]
    async fn a_url_is_a_service_and_anything_else_a_command() {
        let connection = crate::service::Connection::default();
        let key = "test-key-test-key-test-key-test-";
        let about = r#"{"version":"3.2.0","ecosystems":["npm"]}"#;
        let addr =
            crate::util::test_support::scripted(vec![crate::util::test_support::Answer::body(
                about,
            )])
            .await;
        let service = configured(
            &format!("svc= http://{addr}"),
            Vec::new(),
            &connection,
            Some(key),
        )
        .await
        .expect("a service");
        assert_eq!((service.name(), service.version()), ("svc", "3.2.0"));
        let path = installed("detector-dispatch", FAKE);
        let command = configured(
            &format!("cmd={}", path.display()),
            Vec::new(),
            &connection,
            None,
        )
        .await
        .expect("a command");
        assert_eq!((command.name(), command.version()), ("cmd", "9.9.9"));
        for (spec, said) in [
            (
                "svc=https://host.test",
                format!(
                    "is asked with {}, and it is not set",
                    crate::env::DETECTOR_KEY
                ),
            ),
            ("Bad=https://host.test", "is not a detector name".to_owned()),
        ] {
            let error = configured(spec, Vec::new(), &connection, None)
                .await
                .err()
                .expect("refused");
            assert!(error.contains(&said), "{spec}: {error}");
        }
        let short = configured("svc=https://host.test", Vec::new(), &connection, Some("k"))
            .await
            .err()
            .expect("refused");
        assert!(short.contains("fewer than"), "{short}");
    }

    /// Each spec that cannot be a detector is refused, and so is a program that prints no
    /// version or does not start.
    #[tokio::test]
    async fn a_spec_that_is_not_a_detector_is_refused() {
        let silent = installed("detector-silent", "#!/bin/sh\nexit 1\n");
        let silent = format!("silent={}", silent.display());
        for (spec, said) in [
            ("no equals sign", "is not name=command or name=url"),
            ("Bad=prog", "is not a detector name"),
            ("=prog", "is not a detector name"),
            ("metadata=prog", "is the name of a detector built in"),
            ("source=prog", "is the name of a detector built in"),
            ("name=", "names no program"),
            ("name=/nonexistent/program", "did not start"),
            (silent.as_str(), "printed no version"),
        ] {
            let error = Command::configured(spec, Vec::new()).await.unwrap_err();
            assert!(error.contains(said), "{spec}: {error}");
        }
    }
}
