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
use std::time::Duration;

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

/// Lets a caller pass one transport behind a reference or a box.
///
/// The program updater chooses its transport at run time (`TLS` for a release URL, a folder
/// for an offline VM), which means `Box<dyn HttpTransport>` at the seam; without these two
/// impls every caller would need its own enum or a generic wrapper.
impl<T: HttpTransport + ?Sized> HttpTransport for &T {
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        (**self).get(request)
    }
}

impl<T: HttpTransport + ?Sized> HttpTransport for Box<T> {
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        (**self).get(request)
    }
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
///
/// Two layouts are served, because two callers need different things:
///
/// * **a real folder** — `url`'s last path segment names a file in `root`
///   (`…/blackwall-app-manifest.json` → `<root>/blackwall-app-manifest.json`). This is what
///   `blackwall-svc --app-update-url C:\Releases\0.2.0` points at: a directory somebody
///   filled with the assets a release would carry, which is the whole point of an offline VM
///   check. An optional `<file>.etag` sidecar supplies the `ETag`.
/// * **a published mirror** — [`FsTransport::publish`] writes `<sanitized-url>.body`, which is
///   how the unit tests lay out a release without inventing file names. A real file with the
///   same last segment wins, so a test can mix both.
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

    /// The plain file a URL names (`<root>/<last segment>`), when the name is safe.
    ///
    /// The last segment is the only part used, and `..`, `/`, `:` and an empty name are
    /// refused: a URL is attacker-controlled the moment a mirror answers, and
    /// `…/../../Windows/System32/evil.dll` must not be able to name a file outside `root`.
    fn plain_path(&self, url: &str) -> Option<PathBuf> {
        let last = url.rsplit('/').next()?;
        if last.is_empty()
            || last == "."
            || last == ".."
            || last.contains('\\')
            || last.contains(':')
            || last.starts_with('.')
        {
            return None;
        }
        let candidate = self.root.join(last);
        (candidate.parent() == Some(self.root.as_path())).then_some(candidate)
    }

    /// The `ETag` sidecar of a plain file (`<file>.etag`), when it exists.
    fn plain_etag(&self, plain: &Path) -> Option<String> {
        let name = plain.file_name()?.to_string_lossy().to_string();
        std::fs::read_to_string(self.root.join(format!("{name}.etag"))).ok()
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
        if let Some(plain) = self.plain_path(&request.url) {
            if plain.is_file() {
                let etag = self.plain_etag(&plain);
                if let (Some(cached), Some(current)) = (&request.if_none_match, &etag) {
                    if cached == current {
                        return Ok(HttpResponse::not_modified(Some(current)));
                    }
                }
                return Ok(HttpResponse {
                    status: 200,
                    etag,
                    body: std::fs::read(&plain)?,
                });
            }
        }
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
    fn fs_transport_serves_a_plain_release_folder() {
        let dir = std::env::temp_dir().join(format!(
            "bw_transport_plain_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("blackwall-app-manifest.json"), b"{\"schema\":1}").expect("write");
        std::fs::write(dir.join("blackwall-app-manifest.json.etag"), b"\"r1\"").expect("etag");
        let transport = FsTransport::new(&dir);

        // The last segment of the URL names the file: a folder somebody filled with release
        // assets, which is what `--app-update-url <DIR>` points at.
        let url = format!("{}/blackwall-app-manifest.json", dir.display());
        let fresh = transport.get(&HttpRequest::get(url.clone())).expect("get");
        assert_eq!(fresh.status, 200);
        assert_eq!(fresh.text(), "{\"schema\":1}");
        assert_eq!(fresh.etag.as_deref(), Some("\"r1\""));

        let cached = transport
            .get(&HttpRequest::get(url.clone()).with_etag(Some("\"r1\"")))
            .expect("get");
        assert!(cached.is_not_modified());

        // A name that tries to leave the folder is not served at all.
        let escaped = transport
            .get(&HttpRequest::get(format!(
                "{}/../etc/passwd",
                dir.display()
            )))
            .expect("get");
        assert_eq!(escaped.status, 404);

        let missing = transport
            .get(&HttpRequest::get(format!("{}/nope.msi", dir.display())))
            .expect("get");
        assert_eq!(missing.status, 404);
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

// ---------------------------------------------------------------------------------------
// URL parsing
// ---------------------------------------------------------------------------------------

/// The four facts an HTTP client needs from a URL.
///
/// Hand-rolled instead of pulling in `url`/`http`: the sync only ever builds absolute
/// `https://` URLs of its own, so a small parser with tests is cheaper than another
/// dependency in a binary whose size is a product constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// `https` (TLS) vs. plain `http`.
    pub secure: bool,
    /// Host name or IP literal (without brackets for IPv6).
    pub host: String,
    /// Effective port (443/80 when the URL omits it).
    pub port: u16,
    /// Path plus query, always starting with `/`.
    pub path: String,
}

impl ParsedUrl {
    /// Parses an absolute `http://` or `https://` URL.
    pub fn parse(url: &str) -> Result<Self, IntelError> {
        let (secure, rest) = match url.split_once("://") {
            Some(("https", rest)) => (true, rest),
            Some(("http", rest)) => (false, rest),
            Some((scheme, _)) => {
                return Err(IntelError::Transport(format!(
                    "unsupported URL scheme '{scheme}' in {url}"
                )))
            }
            None => return Err(IntelError::Transport(format!("URL is not absolute: {url}"))),
        };

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let path_and_query = &rest[authority_end..];
        if authority.is_empty() {
            return Err(IntelError::Transport(format!("URL has no host: {url}")));
        }

        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port))
                if !host.is_empty()
                    && !port.is_empty()
                    && port.chars().all(|character| character.is_ascii_digit()) =>
            {
                let port = port
                    .parse::<u16>()
                    .map_err(|_| IntelError::Transport(format!("bad port in {url}")))?;
                (host.to_string(), port)
            }
            _ => (authority.to_string(), if secure { 443 } else { 80 }),
        };
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(IntelError::Transport(format!("bad host in {url}")));
        }

        let path = if path_and_query.is_empty() {
            "/".to_string()
        } else if path_and_query.starts_with('/') {
            path_and_query.to_string()
        } else {
            format!("/{path_and_query}")
        };

        Ok(Self {
            secure,
            host,
            port,
            path,
        })
    }

    /// `host:port`, for logs.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

// ---------------------------------------------------------------------------------------
// Retry with backoff
// ---------------------------------------------------------------------------------------

/// How many times one request is attempted, and how long to wait between attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts, including the first one. `1` disables retrying.
    pub attempts: u32,
    /// Delay before the second attempt; doubles per attempt, capped at two seconds.
    pub backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 3,
            backoff: Duration::from_millis(250),
        }
    }
}

impl RetryPolicy {
    /// Delay before attempt `attempt` (1-based): `backoff * 2^(attempt-1)`, capped.
    pub fn delay_before(&self, attempt: u32) -> Duration {
        if attempt <= 1 {
            return Duration::ZERO;
        }
        let doublings = (attempt - 2).min(4);
        self.backoff
            .saturating_mul(1u32 << doublings)
            .min(Duration::from_secs(2))
    }
}

/// Counters a sync reports, so "offline" is observable instead of silent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TransportStats {
    /// Requests that eventually succeeded.
    pub requests: u64,
    /// Individual attempts, including retries.
    pub attempts: u64,
    /// Requests that exhausted their attempts.
    pub failures: u64,
    /// Attempts that were retried after a transport error.
    pub retries: u64,
    /// Last transport error text.
    pub last_error: Option<String>,
}

/// Wraps another transport with retry-with-backoff and attempt accounting.
///
/// Only *transport* failures are retried. An HTTP `404`/`500` is an answer from the
/// server, and retrying it in a tight loop would be rude and pointless; the updater and the
/// sync each decide what a status code means.
pub struct RetryingTransport<T: HttpTransport> {
    inner: T,
    policy: RetryPolicy,
    stats: Mutex<TransportStats>,
}

impl<T: HttpTransport> RetryingTransport<T> {
    /// Wraps `inner` with the default policy (3 attempts, 250 ms doubling).
    pub fn new(inner: T) -> Self {
        Self::with_policy(inner, RetryPolicy::default())
    }

    /// Wraps `inner` with an explicit policy.
    pub fn with_policy(inner: T, policy: RetryPolicy) -> Self {
        Self {
            inner,
            policy: RetryPolicy {
                attempts: policy.attempts.max(1),
                backoff: policy.backoff,
            },
            stats: Mutex::new(TransportStats::default()),
        }
    }

    /// Snapshot of the counters.
    pub fn stats(&self) -> TransportStats {
        self.stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default()
    }

    /// The wrapped transport, for tests that assert on recorded requests.
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: HttpTransport> HttpTransport for RetryingTransport<T> {
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        let mut attempt = 1u32;
        loop {
            {
                let mut stats = self.stats.lock().expect("transport stats poisoned");
                stats.attempts += 1;
            }
            match self.inner.get(request) {
                Ok(response) => {
                    let mut stats = self.stats.lock().expect("transport stats poisoned");
                    stats.requests += 1;
                    return Ok(response);
                }
                Err(err) => {
                    let mut stats = self.stats.lock().expect("transport stats poisoned");
                    stats.last_error = Some(err.to_string());
                    if attempt >= self.policy.attempts {
                        stats.failures += 1;
                        return Err(err);
                    }
                    stats.retries += 1;
                    drop(stats);
                    let delay = self.policy.delay_before(attempt + 1);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    attempt += 1;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Real TLS transport
// ---------------------------------------------------------------------------------------

/// Default per-request timeout for the feed sync and the updater.
pub const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on a response body.
///
/// `app_update::MAX_APP_MSI_BYTES` is defined as this value, so the largest package a manifest
/// may pin is always one this transport can deliver.
pub const MAX_TLS_BODY_BYTES: usize = 32 * 1024 * 1024;
/// User agent sent with every request.
pub const TLS_USER_AGENT: &str = concat!("BlackWall/", env!("CARGO_PKG_VERSION"));

/// The production HTTP transport.
///
/// On Windows this is WinHTTP (`winhttp.dll`), which uses Schannel for TLS and the system
/// certificate store for validation. That choice is deliberate (KH-024): `rustls` pulls in
/// `ring`, which compiles C and assembly and therefore cannot be type-checked for
/// `x86_64-pc-windows-msvc` on the Linux `linux-cross-check` job, while WinHTTP is a
/// first-party DLL with zero build-time cost.
///
/// On other hosts the transport reports itself unavailable; tests, CI and the offline
/// installer path use [`MockTransport`] or [`FsTransport`] instead of pretending to have a
/// network.
#[derive(Debug, Clone)]
pub struct TlsHttpTransport {
    user_agent: String,
    timeout: Duration,
    max_body: usize,
}

impl Default for TlsHttpTransport {
    fn default() -> Self {
        Self {
            user_agent: TLS_USER_AGENT.to_string(),
            timeout: DEFAULT_TLS_TIMEOUT,
            max_body: MAX_TLS_BODY_BYTES,
        }
    }
}

impl TlsHttpTransport {
    /// Production settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the per-request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(100));
        self
    }

    /// Overrides the user agent (tests, corporate proxies).
    pub fn with_user_agent(mut self, agent: impl Into<String>) -> Self {
        self.user_agent = agent.into();
        self
    }

    /// Per-request timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Upper bound on a response body.
    pub fn max_body(&self) -> usize {
        self.max_body
    }

    /// `true` when this build can perform TLS requests on this host.
    pub const fn is_supported() -> bool {
        cfg!(windows)
    }
}

/// Removes characters that would let a value inject a second header line.
///
/// Only WinHTTP writes headers on this host (the Linux build has no TLS transport), so the
/// helper is unused outside Windows even though its test runs everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
fn sanitize_header_value(value: &str) -> String {
    value
        .chars()
        .filter(|character| *character != '\r' && *character != '\n' && !character.is_control())
        .take(1024)
        .collect()
}

#[cfg(windows)]
impl HttpTransport for TlsHttpTransport {
    fn get(&self, request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        winhttp::send(self, request)
    }
}

#[cfg(not(windows))]
impl HttpTransport for TlsHttpTransport {
    fn get(&self, _request: &HttpRequest) -> Result<HttpResponse, IntelError> {
        Err(IntelError::Transport(
            "the TLS transport is Windows-only (WinHTTP/Schannel); use FsTransport or MockTransport on this host"
                .to_string(),
        ))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod winhttp {
    //! Minimal WinHTTP client: open → connect → request → send → receive → read.

    use std::ffi::c_void;

    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
        WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_CUSTOM,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

    use super::{sanitize_header_value, HttpRequest, HttpResponse, TlsHttpTransport};
    use crate::transport::{HttpMethod, ParsedUrl};
    use crate::IntelError;

    /// Owns one WinHTTP handle and always closes it.
    struct Handle(*mut c_void);

    impl Handle {
        fn check(self, what: &str) -> Result<Self, IntelError> {
            if self.0.is_null() {
                Err(IntelError::Transport(format!("{what} returned no handle")))
            } else {
                Ok(self)
            }
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from WinHTTP and is owned by this guard.
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn wide_zero(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn transport_error(what: &str, err: windows::core::Error) -> IntelError {
        IntelError::Transport(format!("winhttp {what} failed: {err}"))
    }

    pub fn send(
        transport: &TlsHttpTransport,
        request: &HttpRequest,
    ) -> Result<HttpResponse, IntelError> {
        let url = ParsedUrl::parse(&request.url)?;
        let agent = wide_zero(&transport.user_agent);
        // SAFETY: `agent` is a NUL-terminated UTF-16 string that outlives the call.
        let session = Handle(unsafe {
            WinHttpOpen(
                PCWSTR(agent.as_ptr()),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        })
        .check("WinHttpOpen")?;

        let timeout = transport.timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: valid session handle; the four timeouts are plain integers.
        unsafe {
            WinHttpSetTimeouts(session.0, timeout, timeout, timeout, timeout)
                .map_err(|err| transport_error("WinHttpSetTimeouts", err))?;
        }

        let host = wide_zero(&url.host);
        // SAFETY: `host` is NUL-terminated and outlives the call.
        let connection =
            Handle(unsafe { WinHttpConnect(session.0, PCWSTR(host.as_ptr()), url.port, 0) })
                .check("WinHttpConnect")?;

        let verb = wide_zero(match request.method {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        });
        let path = wide_zero(&url.path);
        let flags = if url.secure {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        // SAFETY: all strings are NUL-terminated and outlive the call; no accept types.
        let handle = Handle(unsafe {
            WinHttpOpenRequest(
                connection.0,
                PCWSTR(verb.as_ptr()),
                PCWSTR(path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                flags,
            )
        })
        .check("WinHttpOpenRequest")?;

        let mut headers = String::new();
        if let Some(etag) = &request.if_none_match {
            headers.push_str(&format!(
                "If-None-Match: {}\r\n",
                sanitize_header_value(etag)
            ));
        }
        if let Some(key) = &request.auth_key {
            // The value is only ever attached to an abuse.ch URL by the caller; the CRLF
            // filter is the last line of defence against header injection.
            headers.push_str(&format!("Auth-Key: {}\r\n", sanitize_header_value(key)));
        }
        if let Some(content_type) = &request.content_type {
            headers.push_str(&format!(
                "Content-Type: {}\r\n",
                sanitize_header_value(content_type)
            ));
        }
        headers.push_str("Accept: */*\r\n");
        headers.push_str("Connection: close\r\n");

        let headers_wide = wide(&headers);
        // SAFETY: length is passed in UTF-16 code units, which is what WinHTTP expects.
        unsafe {
            WinHttpAddRequestHeaders(
                handle.0,
                &headers_wide,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
            .map_err(|err| transport_error("WinHttpAddRequestHeaders", err))?;
        }

        let body = &request.body;
        let optional: Option<*const c_void> = if body.is_empty() {
            None
        } else {
            Some(body.as_ptr() as *const c_void)
        };
        // SAFETY: the body pointer is valid for `body.len()` bytes for the whole call.
        unsafe {
            WinHttpSendRequest(
                handle.0,
                None,
                optional,
                body.len() as u32,
                body.len() as u32,
                0,
            )
            .map_err(|err| transport_error("WinHttpSendRequest", err))?;
        }

        // SAFETY: `lpreserved` must be null.
        unsafe {
            WinHttpReceiveResponse(handle.0, std::ptr::null_mut())
                .map_err(|err| transport_error("WinHttpReceiveResponse", err))?;
        }

        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        // SAFETY: the output buffer matches the declared size.
        unsafe {
            WinHttpQueryHeaders(
                handle.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut status as *mut u32 as *mut c_void),
                &mut status_len,
                std::ptr::null_mut(),
            )
            .map_err(|err| transport_error("WinHttpQueryHeaders(status)", err))?;
        }

        let etag = query_header(handle.0, "ETag");

        let mut body_out: Vec<u8> = Vec::new();
        loop {
            let mut available: u32 = 0;
            // SAFETY: `available` is a valid out-parameter.
            unsafe {
                WinHttpQueryDataAvailable(handle.0, &mut available)
                    .map_err(|err| transport_error("WinHttpQueryDataAvailable", err))?;
            }
            if available == 0 {
                break;
            }
            if body_out.len() + available as usize > transport.max_body() {
                return Err(IntelError::Transport(format!(
                    "response body exceeds the {} byte cap",
                    transport.max_body()
                )));
            }
            let mut chunk = vec![0u8; available as usize];
            let mut read: u32 = 0;
            // SAFETY: the buffer is `available` bytes and `read` is a valid out-parameter.
            unsafe {
                WinHttpReadData(
                    handle.0,
                    chunk.as_mut_ptr() as *mut c_void,
                    available,
                    &mut read,
                )
                .map_err(|err| transport_error("WinHttpReadData", err))?;
            }
            if read == 0 {
                break;
            }
            chunk.truncate(read as usize);
            body_out.extend_from_slice(&chunk);
        }

        Ok(HttpResponse {
            status: u16::try_from(status).unwrap_or(0),
            etag,
            body: body_out,
        })
    }

    /// Reads one response header by name (`WINHTTP_QUERY_CUSTOM`).
    fn query_header(handle: *mut c_void, name: &str) -> Option<String> {
        let name_wide = wide_zero(name);
        let mut buffer = vec![0u16; 256];
        let mut size = (buffer.len() * std::mem::size_of::<u16>()) as u32;
        // SAFETY: the buffer and its declared byte size match `buffer.len()` u16s.
        let result = unsafe {
            WinHttpQueryHeaders(
                handle,
                WINHTTP_QUERY_CUSTOM,
                PCWSTR(name_wide.as_ptr()),
                Some(buffer.as_mut_ptr() as *mut c_void),
                &mut size,
                std::ptr::null_mut(),
            )
        };
        if result.is_err() {
            return None;
        }
        let characters = ((size as usize) / std::mem::size_of::<u16>()).min(buffer.len());
        let text = String::from_utf16_lossy(&buffer[..characters]);
        let trimmed = text.trim_matches('\0').trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn urls_are_split_into_the_four_facts_a_client_needs() {
        let url = ParsedUrl::parse("https://mb-api.abuse.ch/api/v1/").expect("parse");
        assert!(url.secure);
        assert_eq!(url.host, "mb-api.abuse.ch");
        assert_eq!(url.port, 443);
        assert_eq!(url.path, "/api/v1/");
        assert_eq!(url.authority(), "mb-api.abuse.ch:443");

        let port = ParsedUrl::parse("http://127.0.0.1:1/feed.json?x=1").expect("parse");
        assert!(!port.secure);
        assert_eq!(port.host, "127.0.0.1");
        assert_eq!(port.port, 1);
        assert_eq!(port.path, "/feed.json?x=1");

        let bare = ParsedUrl::parse("https://example.test").expect("parse");
        assert_eq!(bare.path, "/");
        assert_eq!(bare.port, 443);

        let ipv6 = ParsedUrl::parse("https://[::1]:8443/x").expect("parse");
        assert_eq!(ipv6.host, "[::1]");
        assert_eq!(ipv6.port, 8443);

        let no_slash = ParsedUrl::parse("https://example.test?q=1").expect("parse");
        assert_eq!(no_slash.path, "/?q=1");
    }

    #[test]
    fn bad_urls_are_rejected_with_a_reason() {
        assert!(ParsedUrl::parse("ftp://example.test/x").is_err());
        assert!(ParsedUrl::parse("example.test/x").is_err());
        assert!(ParsedUrl::parse("https:///path").is_err());
        assert!(ParsedUrl::parse("https://example.test:99999/x").is_err());
    }

    #[test]
    fn header_values_cannot_inject_a_second_header() {
        let sanitized = sanitize_header_value("v1\r\nAuth-Key: stolen");
        assert_eq!(sanitized, "v1Auth-Key: stolen");
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(sanitize_header_value(&"a".repeat(4_000)).len() <= 1024);
    }

    #[test]
    fn the_retry_policy_doubles_and_caps() {
        let policy = RetryPolicy {
            attempts: 5,
            backoff: Duration::from_millis(100),
        };
        assert_eq!(policy.delay_before(1), Duration::ZERO);
        assert_eq!(policy.delay_before(2), Duration::from_millis(100));
        assert_eq!(policy.delay_before(3), Duration::from_millis(200));
        assert_eq!(policy.delay_before(4), Duration::from_millis(400));
        assert_eq!(policy.delay_before(9), Duration::from_millis(1_600));
        let huge = RetryPolicy {
            attempts: 40,
            backoff: Duration::from_secs(1),
        };
        assert_eq!(huge.delay_before(40), Duration::from_secs(2), "capped");
    }

    /// Fails `failures` times, then answers 200.
    struct FlakyTransport {
        failures: Mutex<u32>,
        attempts: Mutex<u32>,
    }

    impl FlakyTransport {
        fn new(failures: u32) -> Self {
            Self {
                failures: Mutex::new(failures),
                attempts: Mutex::new(0),
            }
        }

        fn attempts(&self) -> u32 {
            *self.attempts.lock().expect("attempts")
        }
    }

    impl HttpTransport for FlakyTransport {
        fn get(&self, _request: &HttpRequest) -> Result<HttpResponse, IntelError> {
            *self.attempts.lock().expect("attempts") += 1;
            let mut remaining = self.failures.lock().expect("failures");
            if *remaining > 0 {
                *remaining -= 1;
                return Err(IntelError::Transport("connection reset".to_string()));
            }
            Ok(HttpResponse::ok(b"ok".to_vec()))
        }
    }

    #[test]
    fn retrying_transport_recovers_from_transient_failures() {
        let transport = RetryingTransport::with_policy(
            FlakyTransport::new(2),
            RetryPolicy {
                attempts: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let response = transport
            .get(&HttpRequest::get("https://example.test/feed"))
            .expect("third attempt succeeds");
        assert_eq!(response.status, 200);
        let stats = transport.stats();
        assert_eq!(stats.attempts, 3);
        assert_eq!(stats.retries, 2);
        assert_eq!(stats.requests, 1);
        assert_eq!(stats.failures, 0);
        assert!(stats
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("connection reset"));
        assert_eq!(transport.inner().attempts(), 3);
    }

    #[test]
    fn retrying_transport_gives_up_after_the_policy() {
        let transport = RetryingTransport::with_policy(
            FlakyTransport::new(9),
            RetryPolicy {
                attempts: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let err = transport
            .get(&HttpRequest::get("https://example.test/feed"))
            .expect_err("must fail");
        assert!(matches!(err, IntelError::Transport(_)));
        let stats = transport.stats();
        assert_eq!(stats.attempts, 2);
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.retries, 1);
        assert_eq!(stats.requests, 0);
    }

    #[test]
    fn a_retry_of_zero_is_treated_as_one_attempt() {
        let transport = RetryingTransport::with_policy(
            FlakyTransport::new(9),
            RetryPolicy {
                attempts: 0,
                backoff: Duration::from_millis(1),
            },
        );
        assert!(transport
            .get(&HttpRequest::get("https://example.test/feed"))
            .is_err());
        assert_eq!(transport.stats().attempts, 1);
    }

    #[test]
    fn the_tls_transport_reports_its_host_support_honestly() {
        let transport = TlsHttpTransport::new().with_timeout(Duration::from_millis(5));
        assert_eq!(
            transport.timeout(),
            Duration::from_millis(100),
            "clamped up"
        );
        assert_eq!(TlsHttpTransport::is_supported(), cfg!(windows));
        if !cfg!(windows) {
            let err = transport
                .get(&HttpRequest::get("https://example.test/"))
                .expect_err("no TLS stack on this host");
            assert!(err.to_string().contains("Windows-only"), "{err}");
        }
        assert_eq!(TlsHttpTransport::default().user_agent, TLS_USER_AGENT);
    }
}
