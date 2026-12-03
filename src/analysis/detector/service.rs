//! A detector that is a service on the network, such as GuardDog in a container of its own
//! beside byrle's, asked over HTTP with a shared key. byrle starts no container to run it.
//! See docs/engineering_decisions/0150-detector-services.md.

use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde::{Deserialize, Serialize};

use super::{Detecting, Detector, MAX_OUTPUT_BYTES, TIMEOUT, Target};

/// The headers a detector service is sent: the shared key, and a scan's type.
pub const SERVICE: crate::service::Declared = crate::service::Declared {
    name: "detector service",
    headers: &["authorization", "content-type"],
};

/// The fewest characters a shared key may have.
pub const MIN_KEY_CHARS: usize = 32;

/// What `GET /version` answers.
#[derive(Debug, Deserialize)]
struct About {
    /// The tool's version, as its `--version` prints it last.
    version: String,
    /// The ecosystems it scans, as byrle names them, such as `npm` and `pypi`.
    ecosystems: Vec<String>,
}

/// What `POST /scan` is sent: the version asked about.
#[derive(Debug, Serialize)]
struct Scan<'a> {
    ecosystem: &'a str,
    name: &'a str,
    version: &'a str,
}

/// A detector service, asked `GET /version` and `POST /scan` with `Authorization: Bearer`.
#[derive(Debug, Clone)]
pub struct Remote {
    name: String,
    version: String,
    ecosystems: Vec<String>,
    url: String,
    authorization: HeaderValue,
    http: crate::service::Service,
    timeout: Duration,
}

impl Remote {
    /// The detector `name` at `url`, an http or https URL, asked with `key`, with the version
    /// and ecosystems its `/version` answers. Errors when the URL or key cannot be used, or
    /// the service does not answer its version.
    pub async fn configured(
        name: &str,
        url: &str,
        key: &str,
        connection: &crate::service::Connection,
    ) -> Result<Self, String> {
        let parsed = reqwest::Url::parse(url)
            .ok()
            .filter(|parsed| matches!(parsed.scheme(), "http" | "https"))
            .filter(|_| !url.contains(char::is_whitespace));
        if parsed.is_none() {
            return Err(format!("`{url}` is not an http or https URL"));
        }
        if key.chars().count() < MIN_KEY_CHARS {
            return Err(format!(
                "{} has fewer than {MIN_KEY_CHARS} characters",
                crate::env::DETECTOR_KEY
            ));
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| format!("{} is not visible ASCII", crate::env::DETECTOR_KEY))?;
        authorization.set_sensitive(true);
        let mut remote = Self {
            name: name.to_owned(),
            version: String::new(),
            ecosystems: Vec::new(),
            url: url.trim_end_matches('/').to_owned(),
            authorization,
            http: crate::service::Service::new(SERVICE, connection),
            timeout: TIMEOUT,
        };
        let asked = remote.http.get(format!("{}/version", remote.url));
        let answered = remote.ask(asked).await?;
        let about: About = serde_json::from_slice(&answered)
            .map_err(|e| format!("{name}: its /version is not understood: {e}"))?;
        let version = about.version.trim();
        if version.is_empty() {
            return Err(format!("{name}: its /version names no version"));
        }
        remote.version = version.to_owned();
        remote.ecosystems = about.ecosystems;
        Ok(remote)
    }

    /// The same detector, given up on after `timeout` in place of [`TIMEOUT`].
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The body `asking` is answered with, read to [`MAX_OUTPUT_BYTES`]. Errors when it is not
    /// sent, not a success, or longer.
    async fn ask(&self, asking: crate::service::Asking) -> Result<Vec<u8>, String> {
        let name = &self.name;
        let mut response = asking
            .header(AUTHORIZATION, self.authorization.clone())
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|e| format!("{name}: not answered: {}", e.without_url()))?;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| format!("{name}: its body was not read: {}", e.without_url()))?
        {
            if body.len() + chunk.len() > MAX_OUTPUT_BYTES {
                return Err(format!(
                    "{name}: answered more than {MAX_OUTPUT_BYTES} bytes"
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let status = response.status();
        if !status.is_success() {
            return Err(format!(
                "{name} answered {}: {}",
                status.as_u16(),
                super::tail(&body)
            ));
        }
        Ok(body)
    }
}

impl Detector for Remote {
    fn name(&self) -> &str {
        &self.name
    }

    fn version(&self) -> &str {
        &self.version
    }

    /// Only the ecosystems its `/version` names.
    fn reads(&self, at: crate::ecosystem::Repository) -> bool {
        let ecosystem = at.ecosystem().as_str();
        self.ecosystems.iter().any(|named| named == ecosystem)
    }

    fn detect<'a>(&'a self, target: &'a Target) -> Detecting<'a> {
        Box::pin(async move {
            let scan = Scan {
                ecosystem: target.repository.ecosystem().as_str(),
                name: &target.name,
                version: &target.version,
            };
            let body = serde_json::to_vec(&scan).expect("a scan serialises");
            let asked = self
                .http
                .post(format!("{}/scan", self.url))
                .header(CONTENT_TYPE, "application/json")
                .body(body);
            let answered = self.ask(asked).await?;
            super::detection(&answered).map_err(|e| format!("{}: {e}", self.name))
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::util::test_support::{Answer, recorded, scripted, stalling_server};

    /// A key no scanner reads as a credential, of [`MIN_KEY_CHARS`].
    const KEY: &str = "test-key-test-key-test-key-test-";

    const ABOUT: &str = r#"{"version":"3.2.0","ecosystems":["npm","pypi"]}"#;

    async fn remote(addr: std::net::SocketAddr) -> Result<Remote, String> {
        Remote::configured(
            "guarddog",
            &format!("http://{addr}/"),
            KEY,
            &crate::service::Connection::default(),
        )
        .await
    }

    fn target(ecosystem: crate::identity::Ecosystem) -> Target {
        Target {
            repository: crate::ecosystem::Repository::of(ecosystem),
            name: "express".to_owned(),
            version: "5.3.0".to_owned(),
        }
    }

    fn text(request: &[u8]) -> String {
        String::from_utf8_lossy(request).into_owned()
    }

    /// Its version and ecosystems come from `/version`, and a scan posts the version asked
    /// about with the key, reading the findings from the JSON answered.
    #[tokio::test]
    async fn a_service_is_asked_its_version_then_each_scan() {
        let (addr, requests) = recorded(vec![
            Answer::body(ABOUT),
            Answer::body(r#"{"results":{"bundled_binary":["a.node"],"typosquatting":null}}"#),
        ])
        .await;
        let detector = remote(addr).await.expect("configures");
        assert_eq!((detector.name(), detector.version()), ("guarddog", "3.2.0"));
        let npm = target(crate::identity::Ecosystem::Npm);
        assert!(detector.reads(npm.repository));
        assert!(!detector.reads(crate::ecosystem::Repository::of(
            crate::identity::Ecosystem::Maven
        )));
        let found = detector.detect(&npm).await.expect("scans");
        assert_eq!(
            found.findings,
            [super::super::Finding {
                rule: "bundled_binary".to_owned(),
                detail: r#"["a.node"]"#.to_owned(),
            }]
        );
        let requests = requests.lock().expect("request lock").clone();
        let (version, scan) = (text(&requests[0]), text(&requests[1]));
        assert!(version.starts_with("GET /version "), "{version}");
        assert!(scan.starts_with("POST /scan "), "{scan}");
        for request in [&version, &scan] {
            let bearer = format!("authorization: Bearer {KEY}");
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains(&bearer.to_ascii_lowercase()),
                "{request}"
            );
        }
        assert!(
            scan.ends_with(r#"{"ecosystem":"npm","name":"express","version":"5.3.0"}"#),
            "{scan}"
        );
    }

    /// A URL, key or `/version` that cannot be used is refused at startup.
    #[tokio::test]
    async fn a_service_that_cannot_be_used_is_refused() {
        let connection = crate::service::Connection::default();
        for (url, key, said) in [
            ("ftp://host/", KEY, "is not an http or https URL"),
            ("not a url", KEY, "is not an http or https URL"),
            ("http://host/ x", KEY, "is not an http or https URL"),
            ("http://host/", "short", "has fewer than 32 characters"),
            (
                "http://host/",
                "test-key-test-key-test-key-test-\n",
                "is not visible ASCII",
            ),
        ] {
            let error = Remote::configured("g", url, key, &connection)
                .await
                .unwrap_err();
            assert!(error.contains(said), "{url} {key:?}: {error}");
        }
        for (answer, said) in [
            (Answer::Status(401), "guarddog answered 401: nothing"),
            (
                Answer::body("[]"),
                "guarddog: its /version is not understood",
            ),
            (
                Answer::body(r#"{"version":" ","ecosystems":[]}"#),
                "guarddog: its /version names no version",
            ),
            (Answer::Close, "guarddog: not answered"),
            (
                Answer::Body {
                    bytes: b"{}".to_vec(),
                    declared: Some(64),
                },
                "guarddog: its body was not read",
            ),
        ] {
            let error = remote(scripted(vec![answer]).await).await.unwrap_err();
            assert!(error.starts_with(said), "{error}");
        }
    }

    /// A scan answered with an error, output that is not a detector's, too much of it, or
    /// nothing in time is an error, which stores nothing.
    #[tokio::test]
    async fn a_scan_the_service_cannot_answer_is_an_error() {
        let npm = target(crate::identity::Ecosystem::Npm);
        for (answer, said) in [
            (Answer::Status(502), "guarddog answered 502: nothing"),
            (
                Answer::body("not json"),
                "guarddog: its output is not the JSON a detector prints",
            ),
            (
                Answer::Chunked(vec![b' '; MAX_OUTPUT_BYTES + 1]),
                "guarddog: answered more than",
            ),
        ] {
            let addr = scripted(vec![Answer::body(ABOUT), answer]).await;
            let detector = remote(addr).await.expect("configures");
            let error = detector.detect(&npm).await.unwrap_err();
            assert!(error.starts_with(said), "{error}");
        }
        let (addr, _) = recorded(vec![Answer::body(ABOUT)]).await;
        let mut detector = remote(addr).await.expect("configures");
        detector.url = format!("http://{}", stalling_server().await);
        let slow = detector.with_timeout(Duration::from_millis(200));
        let error = slow.detect(&npm).await.unwrap_err();
        assert!(
            error.starts_with("guarddog: its body was not read"),
            "{error}"
        );
    }
}
