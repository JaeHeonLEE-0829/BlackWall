//! The minimal HTTP abstraction the feed sync and the updater run on.
//!
//! BlackWall only ever performs two kinds of request — a conditional `GET` (feed snapshot,
//! release manifest, signature, rule bundle) and a form-encoded `POST` (abuse.ch Tier 2
//! queries) — so the transport is a three-field struct instead of an HTTP stack.
//!
//! That has two deliberate consequences:
//!
//! * **Every code path is testable without a network.** [`MockTransport`] replays canned
//!   responses (a `304`, a tampered body, a bad signature) and records exactly which
//!   headers a request carried, which is how the tests prove the `Auth-Key` is only ever
//!   sent to abuse.ch endpoints.
//! * **The crate keeps no TLS dependency.** `rustls`/`ring` compile C and assembly, and the
//!   `linux-cross-check` job type-checks every target from Linux with no MSVC toolchain, so
//!   a TLS stack would break the build far away from its cause. The production transport is
//!   wired in the installer milestone (see `docs/KNOWLEDGE`/`PROGRESS.md` `[PENDING]`); the
//!   HTTP semantics this layer defines (`If-None-Match`, `304`, `ETag`, auth header) are
//!   already the real ones and are covered by tests here.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;

use crate::IntelError;

/// HTTP method of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// Conditional or plain fetch.
    Get,
    /// Form-encoded query (abuse.ch API).
    Post,
}

/// One request. `Debug` never prints the secret header.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Absolute URL.
    pub url: String,
    /// Method.
    pub method: HttpMethod,
    /// Value for `If-None-Match` (the stored ETag), when re-validating a cached feed.
    pub if_none_match: Option<String>,
    /// `Auth-Key` header value; only ever set for abuse.ch endpoints.
    pub auth_key: Option<String>,
    /// `Content-Type` for a POST body.
    pub content_type: Option<String>,
    /// Request body.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// A plain `GET`.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            method: HttpMethod::Get,
            if_none_match: None,
            auth_key: None,
            content_type: None,
            body: Vec::new(),
        }
    }

    /// A form-encoded `POST`.
    pub fn post_form(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            url: url.into(),
            method: HttpMethod::Post,
            if_none_match: None,
            auth_key: None,
            content_type: Some("application/x-www-form-urlencoded".to_string()),
            body: body.into(),
        }
    }

    /// Adds the cached ETag as `If-None-Match`.
    pub fn with_etag(mut self, etag: Option<&str>) -> Self {
        self.if_none_match = etag.map(str::to_string);
        self
    }

    /// Adds the abuse.ch `Auth-Key` header (Tier 2 only).
    pub fn with_auth_key(mut self, key: Option<&str>) -> Self {
        self.auth_key = key.map(str::to_string);
        self
    }

    /// `true` when `url` starts with `prefix` (used to scope the secret header).
    pub fn url_starts_with(&self, prefix: &str) -> bool {
        self.url.starts_with(prefix)
    }
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("url", &self.url)
            .field("method", &self.method)
            .field("if_none_match", &self.if_none_match)
            .field(
                "auth_key",
                &self.auth_key.as_ref().map(|_| "***redacted***"),
            )
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// One response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// `ETag` header, when the server sent one.
    pub etag: Option<String>,
    /// Response body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// A `200 OK` with `body`.
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            etag: None,
            body: body.into(),
        }
    }

    /// A `304 Not Modified` carrying the (unchanged) ETag.
    pub fn not_modified(etag: Option<&str>) -> Self {
        Self {
            status: 304,
            etag: etag.map(str::to_string),
            body: Vec::new(),
        }
    }

    /// `true` for `304`.
    pub fn is_not_modified(&self) -> bool {
        self.status == 304
    }

    /// `true` for a 2xx status.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Parses the body as JSON.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, IntelError> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    /// Renders the body as text (diagnostics only; never logged for a secret response).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// Performs HTTP requests. Implementations must be thread-safe (the service shares one).
pub trait HttpTransport: Send + Sync {
    /// Executes one request.
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError>;
}

/// Replays canned responses and records every request it saw.
///
/// Used by every unit test of the sync and updater; also the seam a future TLS transport
/// plugs into without touching either.
#[derive(Default)]
pub struct MockTransport {
    responses: Mutex<VecDeque<Result<HttpResponse, IntelError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    /// Builds a transport that answers the given responses in order.
    pub fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into_iter().map(Ok).collect()),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Builds a transport whose first answer is an error (network failure paths).
    pub fn failing(error: IntelError) -> Self {
        let mut queue = VecDeque::new();
        queue.push_back(Err(error));
        Self {
            responses: Mutex::new(queue),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Every request received so far, in order.
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.requests
            .lock()
            .expect("mock transport poisoned")
            .clone()
    }
}

impl HttpTransport for MockTransport {
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        self.requests
            .lock()
            .expect("mock transport poisoned")
            .push(request.clone());
        self.responses
            .lock()
            .expect("mock transport poisoned")
            .pop_front()
            .unwrap_or_else(|| Ok(HttpResponse::default()))
    }
}

/// An offline "release server": serves files from a directory, with ETags.
///
/// This is what makes the updater's check → fetch → verify → stage → swap pipeline
/// exercisable end to end in a test or a CI job without a network, and it keeps the exact
/// ETag/`304` semantics the GitHub Releases API uses.
#[derive(Debug, Clone)]
pub struct FsTransport {
    root: PathBuf,
}

impl FsTransport {
    /// Serves `url`s from `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Publishes `body` under `url`, with an ETag the next conditional request will match.
    pub fn publish(
        &self,
        url: &str,
        etag: Option<&str>,
        body: impl AsRef<[u8]>,
    ) -> Result<(), IntelError> {
        let (body_path, etag_path) = self.paths(url);
        if let Some(parent) = body_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&body_path, body)?;
        match etag {
            Some(etag) => std::fs::write(etag_path, etag)?,
            None => {
                let _ = std::fs::remove_file(etag_path);
            }
        }
        Ok(())
    }

    fn paths(&self, url: &str) -> (PathBuf, PathBuf) {
        let mut name = String::with_capacity(url.len());
        for character in url.chars() {
            if character.is_ascii_alphanumeric() {
                name.push(character);
            } else {
                name.push('_');
            }
        }
        let body = self.root.join(format!("{name}.body"));
        let etag = self.root.join(format!("{name}.etag"));
        (body, etag)
    }
}

impl HttpTransport for FsTransport {
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        let (body_path, etag_path) = self.paths(&request.url);
        if !body_path.is_file() {
            return Ok(HttpResponse {
                status: 404,
                etag: None,
                body: Vec::new(),
            });
        }
        let etag = std::fs::read_to_string(&etag_path).ok();
        if let (Some(cached), Some(current)) = (&request.if_none_match, &etag) {
            if cached == current {
                return Ok(HttpResponse::not_modified(Some(current)));
            }
        }
        Ok(HttpResponse {
            status: 200,
            etag,
            body: std::fs::read(&body_path)?,
        })
    }
}

/// Reads a whole file, or `Ok(None)` when it does not exist.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, IntelError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Serializable summary of a request for audit logs (never contains the secret header).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestAudit {
    /// URL.
    pub url: String,
    /// Method as text.
    pub method: &'static str,
    /// Whether a conditional header was sent.
    pub conditional: bool,
    /// Whether a secret header was attached.
    pub authenticated: bool,
}

impl From<&HttpRequest> for RequestAudit {
    fn from(request: &HttpRequest) -> Self {
        Self {
            url: request.url.clone(),
            method: match request.method {
                HttpMethod::Get => "GET",
                HttpMethod::Post => "POST",
            },
            conditional: request.if_none_match.is_some(),
            authenticated: request.auth_key.is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_secret_header() {
        let request = HttpRequest::get("https://mb-api.abuse.ch/api/v1/")
            .with_auth_key(Some("super-secret-auth-key-value"));
        let rendered = format!("{request:?}");
        assert!(!rendered.contains("super-secret"), "{rendered}");
        assert!(rendered.contains("***redacted***"), "{rendered}");
        let audit = RequestAudit::from(&request);
        assert!(audit.authenticated);
        assert!(!format!("{audit:?}").contains("super-secret"));
    }

    #[test]
    fn a_conditional_request_carries_its_etag() {
        let request = HttpRequest::get("https://example.test/feed").with_etag(Some("\"v1\""));
        assert_eq!(request.if_none_match.as_deref(), Some("\"v1\""));
        assert!(RequestAudit::from(&request).conditional);
        assert!(!RequestAudit::from(&request).authenticated);
    }

    #[test]
    fn mock_transport_records_requests_and_replays_in_order() {
        let transport = MockTransport::new(vec![
            HttpResponse::not_modified(Some("\"v1\"")),
            HttpResponse::ok(b"second".to_vec()),
        ]);
        let first = transport
            .get(&HttpRequest::get("https://example.test/a"))
            .expect("first");
        assert!(first.is_not_modified());
        let second = transport
            .get(&HttpRequest::get("https://example.test/b"))
            .expect("second");
        assert_eq!(second.text(), "second");
        let requests = transport.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url, "https://example.test/a");
    }

    #[test]
    fn mock_transport_can_report_a_network_failure() {
        let transport = MockTransport::failing(IntelError::Transport("offline".to_string()));
        let err = transport
            .get(&HttpRequest::get("https://example.test/x"))
            .expect_err("must fail");
        assert!(matches!(err, IntelError::Transport(_)));
    }

    #[test]
    fn fs_transport_honours_if_none_match() {
        let dir = std::env::temp_dir().join(format!(
            "bw_transport_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let transport = FsTransport::new(&dir);
        let url = "https://github.com/o/r/releases/latest/download/feed.json";
        transport
            .publish(url, Some("\"etag-1\""), b"payload")
            .expect("publish");

        let fresh = transport.get(&HttpRequest::get(url)).expect("fresh");
        assert_eq!(fresh.status, 200);
        assert_eq!(fresh.body, b"payload".to_vec());
        assert_eq!(fresh.etag.as_deref(), Some("\"etag-1\""));

        let cached = transport
            .get(&HttpRequest::get(url).with_etag(Some("\"etag-1\"")))
            .expect("cached");
        assert!(cached.is_not_modified());
        assert!(cached.body.is_empty());

        let stale = transport
            .get(&HttpRequest::get(url).with_etag(Some("\"etag-0\"")))
            .expect("stale");
        assert_eq!(stale.status, 200);

        let missing = transport
            .get(&HttpRequest::get("https://github.com/o/r/missing.json"))
            .expect("missing");
        assert_eq!(missing.status, 404);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_json_body_parses_into_the_expected_type() {
        #[derive(serde::Deserialize)]
        struct Payload {
            ok: bool,
        }
        let response = HttpResponse::ok(br#"{"ok":true}"#.to_vec());
        let payload: Payload = response.json().expect("parse");
        assert!(payload.ok);
        assert!(HttpResponse::ok(b"not json".to_vec())
            .json::<Payload>()
            .is_err());
    }
}
