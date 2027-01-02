//! Blocking, origin-bound transport for Drive API v3 with hardened TLS/OAuth,
//! unified rate-limit backoff, 401 refresh retry on safe quota reads, and
//! same-origin resumable session routing.
use super::writes::{RESUMABLE_CHUNK_SIZE, RESUMABLE_THRESHOLD};
use cloudsync_base::storage_config::Config;
use anyhow::{anyhow, bail, ensure, Context, Result};
use cloudsync_transfer_io::connection_security::{ConnectionSecurity, CONNECTION_SECURITY_OPTION_KEYS};
use cloudsync_transfer_io::http_security::{reqwest12_builder, send_read12_observed};
use cloudsync_transfer_io::http::{Response,RequestIo};
use tokio::sync::Mutex;
use reqwest::{
    Client as Http, RequestBuilder,
    header::{HeaderMap, RETRY_AFTER},
    Method, StatusCode, Url,
};
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use std::{
    io::Read,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const DRIVE: &str = "https://www.googleapis.com";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const JSON_LIMIT: u64 = 16 * 1024 * 1024;
const ERROR_BODY_LIMIT: u64 = 64 * 1024;
const MAX_RETRY_AFTER_SECS: u64 = 60;
const DEFAULT_MAX_RETRIES: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RetryPolicy {
    /// Idempotent reads: retry 429, retryable 403 (`*RateLimitExceeded`,
    /// `backendError`, `internalError`), 5xx, and transport errors.
    Read,
    /// Single-shot mutations: retry only statuses where Drive did not commit
    /// (`429` and `403 *RateLimitExceeded`). Never replay mutations on `502`,
    /// `503`, `401`, `412`, `409`, non-rate-limit `403`, or transport errors.
    Write,
}

/// Deserializes sensitive token fields directly into `Zeroizing<String>` so a
/// partial JSON decode error never drops plaintext secret material unzeroized.
struct SecretString(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(|s| Self(Zeroizing::new(s)))
    }
}

struct Refresh {
    #[cfg(test)]
    endpoint: String,
    client_id: Zeroizing<String>,
    client_secret: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    cached: Option<(Instant, Zeroizing<String>)>,
}

enum Credentials {
    Access(Zeroizing<String>),
    Offline(Mutex<Refresh>),
}

pub(super) struct Client {
    http: Http,
    connection_security: ConnectionSecurity,
    credentials: Credentials,
    base: String,
    backoff_base: Duration,
    max_retries: usize,
    resumable_threshold: u64,
    resumable_chunk_size: usize,
}

fn transport(policy: ConnectionSecurity) -> reqwest::ClientBuilder {
    cloudsync_base::storage_config::initialize_tls();
    reqwest12_builder(policy)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
}

fn credentials(config: &Config) -> Result<Credentials> {
    ensure!(
        config.backend == "google-drive",
        "expected google-drive storage"
    );
    ensure!(
        config
            .options
            .keys()
            .all(|k| matches!(k.as_str(), "root_id" | "drive_id" | "extension_map") || k.starts_with("transform_") || CONNECTION_SECURITY_OPTION_KEYS.contains(&k.as_str()))
            && config
                .options
                .get("root_id")
                .is_some_and(|s| super::valid_id(s))
            && config
                .options
                .get("drive_id")
                .is_none_or(|s| super::valid_id(s)),
        "Google Drive requires options.root_id and accepts only an optional drive_id"
    );
    let vars = &config.credentials;
    let auth_keys: Vec<&String> = vars.keys().filter(|k| !k.starts_with("transform_")).collect();
    let read = |key: &str| -> Result<Zeroizing<String>> {
        let name = vars
            .get(key)
            .with_context(|| format!("missing Google Drive credential reference for {key}"))?;
        ensure!(
            !name.is_empty()
                && name.bytes().enumerate().all(|(i, b)| {
                    b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                }),
            "expected an environment variable name for Google Drive {key}"
        );
        let value = Zeroizing::new(
            std::env::var(name)
                .map_err(|_| anyhow!("missing Google Drive credential for {key}"))?,
        );
        ensure!(
            !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()),
            "invalid Google Drive credential for {key}"
        );
        Ok(value)
    };
    if auth_keys.len() == 1 && vars.contains_key("access_token") {
        return Ok(Credentials::Access(read("access_token")?));
    }
    ensure!(auth_keys.len() == 3 && ["client_id", "client_secret", "refresh_token"].iter().all(|key| vars.contains_key(*key)),
        "Google Drive credentials must reference access_token or client_id, client_secret and refresh_token");
    Ok(Credentials::Offline(Mutex::new(Refresh {
        #[cfg(test)]
        endpoint: TOKEN.into(),
        client_id: read("client_id")?,
        client_secret: read("client_secret")?,
        refresh_token: read("refresh_token")?,
        cached: None,
    })))
}

fn request_error(err: reqwest::Error) -> anyhow::Error {
    // Request URLs and response content can contain authentication material.
    if err.is_timeout() {
        anyhow!("Google Drive request timed out")
    } else {
        anyhow!("Google Drive request failed")
    }
}

fn send_raw_request(req: RequestBuilder) -> Result<Response> {
    req.send_io().map_err(request_error)
}

fn backoff_for(base: Duration, attempt: usize, retry_after: Option<Duration>) -> Duration {
    #[cfg(test)]
    let cap = Duration::from_millis(50);
    #[cfg(not(test))]
    let cap = Duration::from_secs(MAX_RETRY_AFTER_SECS);
    if let Some(delay) = retry_after {
        return delay.min(cap);
    }
    let factor = 1u32.checked_shl(attempt.min(5) as u32).unwrap_or(32);
    let exp = base.saturating_mul(factor);
    let jitter_cap = (base.as_millis() as u64 / 4).max(1);
    let jitter_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.subsec_nanos() as u64) % jitter_cap)
        .unwrap_or(0);
    exp.saturating_add(Duration::from_millis(jitter_ms)).min(cap)
}

impl Refresh {
    fn invalidate(&mut self) {
        self.cached = None;
    }

    fn access_token(&mut self, http: &Http, backoff_base: Duration) -> Result<&str> {
        #[derive(Deserialize)]
        struct Token {
            access_token: SecretString,
            token_type: String,
            expires_in: u64,
        }
        let start = Instant::now();
        if self
            .cached
            .as_ref()
            .is_none_or(|(expiry, _)| start >= *expiry)
        {
            // Drop and zeroize any expired access token before refreshing.
            self.cached = None;
            #[cfg(test)]
            let endpoint = &self.endpoint;
            #[cfg(not(test))]
            let endpoint = TOKEN;
            #[cfg(not(test))]
            ensure!(
                endpoint == TOKEN && endpoint.starts_with("https://"),
                "Google Drive OAuth token endpoint requires HTTPS"
            );
            let mut attempt = 0usize;
            let response = loop {
                let request = http.post(endpoint).timeout(Duration::from_secs(30)).form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", self.client_id.as_str()),
                    ("client_secret", self.client_secret.as_str()),
                    ("refresh_token", self.refresh_token.as_str()),
                ]);
                let resp = send_raw_request(request).context("Google Drive OAuth refresh failed")?;
                let status = resp.status();
                if status.is_success() {
                    break resp;
                }
                if matches!(
                    status,
                    StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
                ) && attempt < DEFAULT_MAX_RETRIES
                {
                    let delay = backoff_for(backoff_base, attempt, parse_retry_after(resp.headers()));
                    drop(resp);
                    cloudsync_transfer_io::sleep(delay);
                    attempt += 1;
                    continue;
                }
                bail!(
                    "Google Drive OAuth refresh failed: Google Drive returned HTTP {}",
                    status.as_u16()
                );
            };
            let token: Token = json(response)?;
            let access = token.access_token.0;
            ensure!(
                token.token_type.eq_ignore_ascii_case("bearer")
                    && !access.is_empty()
                    && access.bytes().all(|b| b.is_ascii_graphic())
                    && token.expires_in > 0,
                "invalid Google Drive OAuth token response"
            );
            // Refresh early, before starting a new request. Never replay a write on 401.
            let seconds = token.expires_in.saturating_sub(60);
            let expiry = start
                .checked_add(Duration::from_secs(seconds))
                .context("invalid Google Drive token lifetime")?;
            self.cached = Some((expiry, access));
        }
        Ok(self.cached.as_ref().unwrap().1.as_str())
    }
}

impl Client {
    #[inline]
    pub(super) fn history_transport_advertisement(&self)->cloudsync_base::remote_history::HistoryTransportAdvertisement{cloudsync_base::remote_history::HistoryTransportAdvertisement::documented_drive_api()}
    #[inline]
    pub(super) fn recycle_advertisement(&self)->cloudsync_base::remote_recycle::RecycleAdvertisement{
        use cloudsync_base::remote_recycle::{NativeRecyclePresence::Present,RecycleOpEvidence::{Advertised,Unknown},RecycleAdvertisement,RecycleOperations};
        RecycleAdvertisement{native_presence:Present,operations:RecycleOperations{
            send:Advertised,list:Advertised,preview:Advertised,restore:Advertised,permanent_delete:Advertised,purge:Unknown,
        }}
    }
    pub(super) fn new(config: &Config) -> Result<Self> {
        let connection_security = config.connection_security()?;
        let credentials = credentials(config)?;
        Ok(Self {
            http: transport(connection_security)
                .https_only(true)
                .build()
                .map_err(|_| anyhow!("cannot initialize Google Drive HTTPS client"))?,
            connection_security,
            credentials,
            base: DRIVE.into(),
            backoff_base: Duration::from_secs(1),
            max_retries: DEFAULT_MAX_RETRIES,
            resumable_threshold: RESUMABLE_THRESHOLD,
            resumable_chunk_size: RESUMABLE_CHUNK_SIZE,
        })
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub(super) fn for_test(base: &str) -> Self {
        let base = base.trim_end_matches('/');
        assert!(base
            .strip_prefix("http://127.0.0.1:")
            .is_some_and(|p| p.parse::<u16>().is_ok()));
        Self {
            http: transport(ConnectionSecurity::default()).no_proxy().build().unwrap(),
            connection_security: ConnectionSecurity::default(),
            credentials: Credentials::Access(Zeroizing::new("test-token".into())),
            base: base.into(),
            backoff_base: Duration::from_millis(5),
            max_retries: DEFAULT_MAX_RETRIES,
            resumable_threshold: RESUMABLE_THRESHOLD,
            resumable_chunk_size: RESUMABLE_CHUNK_SIZE,
        }
    }

    #[cfg(test)]
    pub(super) fn for_test_offline(base: &str, initial_token: Option<&str>) -> Self {
        let base = base.trim_end_matches('/');
        assert!(base
            .strip_prefix("http://127.0.0.1:")
            .is_some_and(|p| p.parse::<u16>().is_ok()));
        let cached = initial_token.map(|token| {
            (
                Instant::now() + Duration::from_secs(3600),
                Zeroizing::new(token.into()),
            )
        });
        Self {
            http: transport(ConnectionSecurity::default()).no_proxy().build().unwrap(),
            connection_security: ConnectionSecurity::default(),
            credentials: Credentials::Offline(Mutex::new(Refresh {
                endpoint: format!("{base}/token"),
                client_id: Zeroizing::new("test-client-id".into()),
                client_secret: Zeroizing::new("test-client-secret".into()),
                refresh_token: Zeroizing::new("test-refresh-token".into()),
                cached,
            })),
            base: base.into(),
            backoff_base: Duration::from_millis(5),
            max_retries: DEFAULT_MAX_RETRIES,
            resumable_threshold: RESUMABLE_THRESHOLD,
            resumable_chunk_size: RESUMABLE_CHUNK_SIZE,
        }
    }

    #[cfg(test)]
    pub(super) fn set_resumable_params(&mut self, threshold: u64, chunk_size: usize) {
        assert!(chunk_size > 0);
        self.resumable_threshold = threshold;
        self.resumable_chunk_size = chunk_size;
    }

    pub(super) fn resumable_threshold(&self) -> u64 {
        self.resumable_threshold
    }

    pub(super) fn resumable_chunk_size(&self) -> usize {
        self.resumable_chunk_size
    }

    pub(super) fn max_retries(&self) -> usize {
        self.max_retries
    }

    fn authorize(&self, req: RequestBuilder) -> Result<RequestBuilder> {
        Ok(match &self.credentials {
            Credentials::Access(token) => req.bearer_auth(token.as_str()),
            Credentials::Offline(state) => {
                let mut refresh = cloudsync_transfer_io::wait(state.lock());
                req.bearer_auth(refresh.access_token(&self.http, self.backoff_base)?)
            }
        })
    }

    pub(super) fn request(&self, method: Method, route: &str) -> Result<RequestBuilder> {
        #[cfg(not(test))]
        ensure!(
            self.base == DRIVE && self.base.starts_with("https://"),
            "Google Drive client requires HTTPS origin"
        );
        ensure!(
            (route.starts_with("/drive/v3/") || route.starts_with("/upload/drive/v3/"))
                && route.bytes().all(|b| b.is_ascii_graphic())
                && !route.contains(['\\', '#', '%', '?', '@'])
                && !route.split('/').any(|p| matches!(p, "." | "..")),
            "invalid Google Drive API route"
        );
        self.authorize(self.http.request(method, format!("{}{route}", self.base)))
    }

    /// Validate a resumable upload `Location` URI against the client's exact
    /// origin (`scheme`, `host`, `port`) and `/upload/drive/v3/` path prefix.
    pub(super) fn validate_session_uri(&self, uri: &str) -> Result<Url> {
        let base = Url::parse(&self.base).map_err(|_| anyhow!("invalid Google Drive base URL"))?;
        let target = Url::parse(uri).map_err(|_| anyhow!("invalid Google Drive session URI"))?;
        #[cfg(not(test))]
        ensure!(
            target.scheme() == "https",
            "Google Drive resumable session URI requires HTTPS"
        );
        ensure!(
            target.scheme() == base.scheme()
                && target.host_str() == base.host_str()
                && target.port_or_known_default() == base.port_or_known_default()
                && target.username().is_empty()
                && target.password().is_none()
                && target.fragment().is_none()
                && target.path().starts_with("/upload/drive/v3/")
                && !target.path().contains('\\')
                && !target.path().split('/').any(|p| matches!(p, "." | "..")),
            "Google Drive resumable session URI escaped allowed origin"
        );
        Ok(target)
    }

    pub(super) fn session_request(&self, method: Method, session_uri: &str) -> Result<RequestBuilder> {
        let target = self.validate_session_uri(session_uri)?;
        self.authorize(self.http.request(method, target))
    }

    pub(super) fn backoff_delay(&self, attempt: usize, retry_after: Option<Duration>) -> Duration {
        backoff_for(self.backoff_base, attempt, retry_after)
    }

    pub(super) fn send_raw(&self, req: RequestBuilder) -> Result<Response> {
        send_raw_request(req)
    }

    pub(super) fn invalidate_cached_token(&self) {
        if let Credentials::Offline(state) = &self.credentials {
            cloudsync_transfer_io::wait(state.lock()).invalidate();
        }
    }

    fn send_with_retry_inner(
        &self,
        policy: RetryPolicy,
        allow_not_found: bool,
        allow_401_refresh: bool,
        mut build: impl FnMut() -> Result<RequestBuilder>,
    ) -> Result<Option<Response>> {
        let mut refreshed_on_401 = false;
        let mut attempt = 0usize;
        loop {
            let req = build()?;
            let mut redirect_observed = false;
            let sent = if policy == RetryPolicy::Read {
                let request = req.build().map_err(request_error)?;
                cloudsync_transfer_io::wait(send_read12_observed(
                    &self.http, request, self.connection_security, &[], &mut redirect_observed,
                )).map(Response::from).map_err(request_error)
            } else {
                // Resumable 308 / write responses and OAuth POST are protocol
                // operations, not replayable generic redirects.
                self.send_raw(req)
            };
            let response = match sent {
                Ok(resp) => resp,
                Err(err) => {
                    if policy == RetryPolicy::Read && !redirect_observed && attempt < self.max_retries {
                        cloudsync_transfer_io::sleep(self.backoff_delay(attempt, None));
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            };
            let status = response.status();
            if status.is_success() {
                return Ok(Some(response));
            }
            // A redirected failure is not authoritative missing-object evidence,
            // nor may it refresh and rebuild the initial credentialed request.
            if redirect_observed {
                bail!("Google Drive redirected read failed: HTTP {}", status.as_u16());
            }
            if allow_not_found && status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if status == StatusCode::UNAUTHORIZED {
                if allow_401_refresh && policy == RetryPolicy::Read && !refreshed_on_401 {
                    if let Credentials::Offline(state) = &self.credentials {
                        let mut refresh = cloudsync_transfer_io::wait(state.lock());
                        refresh.invalidate();
                        refreshed_on_401 = true;
                        continue;
                    }
                } else {
                    self.invalidate_cached_token();
                }
            }
            let retry_after = parse_retry_after(response.headers());
            let retryable = match status {
                StatusCode::TOO_MANY_REQUESTS => true,
                StatusCode::FORBIDDEN => is_retryable_403(response, policy == RetryPolicy::Read),
                StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT => policy == RetryPolicy::Read,
                _ => false,
            };
            if retryable && attempt < self.max_retries {
                cloudsync_transfer_io::sleep(self.backoff_delay(attempt, retry_after));
                attempt += 1;
                continue;
            }
            bail!("Google Drive returned HTTP {}", status.as_u16());
        }
    }

    /// Execute a request with unified Google Drive v3 rate-limit & transient
    /// failure handling (`429`, `403 *RateLimitExceeded`, `401` token refresh
    /// on idempotent reads, and `5xx`/IO on idempotent reads), honoring
    /// `Retry-After` (seconds + HTTP-date) and redacting error bodies. Never
    /// replays mutations on `502`/`503`/`401`/`412`/`409` or non-rate-limit
    /// `403` (but still invalidates cached OAuth tokens on any `401`).
    pub(super) fn send_with_retry(
        &self,
        policy: RetryPolicy,
        build: impl FnMut() -> Result<RequestBuilder>,
    ) -> Result<Response> {
        Ok(self
            .send_with_retry_inner(policy, false, policy == RetryPolicy::Read, build)?
            .expect("success response"))
    }

    /// Like `send_with_retry(RetryPolicy::Read, ...)`, but returns `Ok(None)`
    /// on HTTP 404 Not Found without leaking diagnostics.
    pub(super) fn send_optional_read(
        &self,
        build: impl FnMut() -> Result<RequestBuilder>,
    ) -> Result<Option<Response>> {
        self.send_with_retry_inner(RetryPolicy::Read, true, true, build)
    }

    /// Execute a safe, idempotent read-only GET request. When offline OAuth
    /// credentials are configured and Drive returns HTTP 401, invalidate the
    /// cached access token, refresh once, and retry once. Also retries bounded
    /// rate-limit / transient 5xx responses. Never use for writes.
    pub(super) fn get_with_refresh(&self, route: &str, query: &[(&str, &str)]) -> Result<Response> {
        Ok(self
            .send_with_retry_inner(RetryPolicy::Read, false, true, || {
                Ok(self.request(Method::GET, route)?.query(query))
            })?
            .expect("success response"))
    }
}

pub(super) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS)));
    }
    let target = parse_http_date(raw)?;
    let delta = target
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO);
    Some(delta.min(Duration::from_secs(MAX_RETRY_AFTER_SECS)))
}

// RFC 7231 IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
fn parse_http_date(s: &str) -> Option<SystemTime> {
    let (_, rest) = s.split_once(", ")?;
    let mut parts = rest.split_ascii_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month: u32 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let iso = format!("{year:04}-{month:02}-{day:02}T{time}Z");
    super::parse_rfc3339(&iso)
}

/// Inspect a Drive v3 403 JSON error envelope internally without ever
/// exposing response bytes in diagnostics.
pub(super) fn is_retryable_403(response: Response, allow_backend_errors: bool) -> bool {
    #[derive(Deserialize)]
    struct Envelope {
        error: Option<ErrorBody>,
    }
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        errors: Vec<ErrorDetail>,
    }
    #[derive(Deserialize)]
    struct ErrorDetail {
        #[serde(default)]
        reason: String,
    }
    let mut body = Zeroizing::new(Vec::new());
    if response
        .take(ERROR_BODY_LIMIT + 1)
        .read_to_end(&mut body)
        .is_err()
        || body.len() as u64 > ERROR_BODY_LIMIT
    {
        return false;
    }
    let Ok(parsed) = serde_json::from_slice::<Envelope>(&body) else {
        return false;
    };
    parsed.error.is_some_and(|e| {
        e.errors.iter().any(|d| match d.reason.as_str() {
            "rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded" => true,
            "backendError" | "internalError" => allow_backend_errors,
            _ => false,
        })
    })
}

pub(super) fn json<T: DeserializeOwned>(response: Response) -> Result<T> {
    ensure!(
        response.content_length().is_none_or(|n| n <= JSON_LIMIT),
        "Google Drive metadata exceeds response limit"
    );
    let mut body = Zeroizing::new(Vec::new());
    response
        .take(JSON_LIMIT + 1)
        .read_to_end(&mut body)
        .map_err(|_| anyhow!("failed to read Google Drive metadata"))?;
    ensure!(
        body.len() as u64 <= JSON_LIMIT,
        "Google Drive metadata exceeds response limit"
    );
    serde_json::from_slice(&body).map_err(|_| anyhow!("invalid Google Drive JSON response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    #[ignore = "requires owned two-origin TLS fixture and independent receipt validation"]
    fn owned_tls_connection_security_matrix_google_drive() {
        use crate::connection_security_tests::{OwnedFixture, DUMMY_COOKIE, DUMMY_TOKEN};
        let fixture = OwnedFixture::from_environment();
        fixture.generic_matrix(|security, trusted, write, route| {
            // Use the actual production builder and retry path; only test-owned
            // endpoint/CA/token injection differs from deployment.
            let mut builder = transport(security).no_proxy().https_only(true);
            if trusted { builder = builder.add_root_certificate(fixture.certificate()); }
            let client = Client {
                http: builder.build().unwrap(),
                connection_security: security,
                credentials: Credentials::Access(Zeroizing::new(DUMMY_TOKEN.into())),
                base: fixture.origin.clone(),
                backoff_base: Duration::from_millis(5),
                max_retries: 3,
                resumable_threshold: RESUMABLE_THRESHOLD,
                resumable_chunk_size: RESUMABLE_CHUNK_SIZE,
            };
            let policy = if write { RetryPolicy::Write } else { RetryPolicy::Read };
            let method = if write { Method::PUT } else { Method::GET };
            let path = format!("/drive/v3{route}");
            if route == "/redirect-404" {
                assert!(client.send_optional_read(|| Ok(client.request(method.clone(), &path)?
                    .header(reqwest::header::COOKIE, DUMMY_COOKIE))).is_err());
                return false;
            }
            client.send_with_retry(policy, || {
                let req = client.request(method.clone(), &path)?.header(reqwest::header::COOKIE, DUMMY_COOKIE);
                Ok(if write { req.body("owned") } else { req })
            }).is_ok()
        });
    }

    #[test]
    fn rejects_unsafe_configuration_before_connecting() {
        let mut config = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "google-drive".into(),
            options: [("root_id".into(), "root".into())].into(),
            credentials: [("access_token".into(), "literal.secret".into())].into(),
        };
        let error = credentials(&config).err().unwrap().to_string();
        assert!(error.contains("environment variable") && !error.contains("literal"));
        config
            .options
            .insert("endpoint".into(), "http://example.org".into());
        assert!(credentials(&config)
            .err()
            .unwrap()
            .to_string()
            .contains("root_id"));
        config.options.remove("endpoint");
        let policy = ConnectionSecurity { allow_cross_domain_redirects: true, ..ConnectionSecurity::default() };
        policy.write_options(&mut config.options);
        assert_eq!(config.connection_security().unwrap(), policy);
        assert!(credentials(&config).err().unwrap().to_string().contains("environment variable"));
        config
            .credentials
            .insert("refresh_token".into(), "REFRESH".into());
        assert!(credentials(&config)
            .err()
            .unwrap()
            .to_string()
            .contains("client_id"));
    }

    // One request only. No connection is ever opened to Google by these tests.
    fn fixture(reply: &'static str) -> (String, thread::JoinHandle<String>) {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", socket.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let (mut stream, _) = socket.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).unwrap(), 0);
            }
            let size = request
                .to_ascii_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map(|v| v.parse().unwrap())
                .unwrap_or(0);
            let mut body = vec![0; size];
            reader.read_exact(&mut body).unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            request + std::str::from_utf8(&body).unwrap()
        });
        (base, handle)
    }

    fn fixture_many(replies: Vec<String>) -> (String, thread::JoinHandle<Vec<String>>) {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", socket.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let mut requests = Vec::with_capacity(replies.len());
            for reply in replies {
                let (mut stream, _) = socket.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut request).unwrap(), 0);
                }
                let size = request
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map(|v| v.parse().unwrap())
                    .unwrap_or(0);
                let mut body = vec![0; size];
                reader.read_exact(&mut body).unwrap();
                stream.write_all(reply.as_bytes()).unwrap();
                requests.push(request + std::str::from_utf8(&body).unwrap());
            }
            requests
        });
        (base, handle)
    }

    #[test]
    fn refreshes_by_form_and_reuses_token_in_auth_header() {
        let (base, server) = fixture(concat!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
            r#"{"access_token":"fresh","token_type":"Bearer","expires_in":3600}"#
        ));
        let mut client = Client::for_test(&base);
        client.credentials = Credentials::Offline(Mutex::new(Refresh {
            endpoint: format!("{base}/token"),
            client_id: Zeroizing::new("app".into()),
            client_secret: Zeroizing::new("secret+".into()),
            refresh_token: Zeroizing::new("refresh/".into()),
            cached: None,
        }));
        for _ in 0..2 {
            let request = client
                .request(Method::GET, "/drive/v3/files")
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(request.headers()["authorization"], "Bearer fresh");
            assert!(!request.url().as_str().contains("fresh"));
        }
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /token HTTP/1.1"));
        assert!(request.ends_with("grant_type=refresh_token&client_id=app&client_secret=secret%2B&refresh_token=refresh%2F"));
    }

    #[test]
    fn rejects_redirect_and_redacts_response_and_url() {
        let (base, server) = fixture(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: /private\r\nConnection: close\r\n\r\nprivate"
        );
        let client = Client::for_test(&base);
        assert!(client.request(Method::GET, "https://example.org").is_err());
        let err = client
            .send_with_retry(RetryPolicy::Write, || {
                client.request(Method::PATCH, "/upload/drive/v3/files/private")
            })
            .unwrap_err()
            .to_string();
        assert_eq!(err, "Google Drive returned HTTP 307");
        assert!(server
            .join()
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer test-token"));
    }

    #[test]
    fn malformed_metadata_does_not_leak_response_values() {
        let (base, server) = fixture("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n\"private\"");
        let client = Client::for_test(&base);
        let response = client
            .send_with_retry(RetryPolicy::Read, || {
                client.request(Method::GET, "/drive/v3/files")
            })
            .unwrap();
        assert_eq!(
            json::<u64>(response).unwrap_err().to_string(),
            "invalid Google Drive JSON response"
        );
        server.join().unwrap();
    }

    #[test]
    fn concurrent_refresh_serializes_under_lock_and_issues_single_token_request() {
        let (base, server) = fixture(concat!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
            r#"{"access_token":"shared-fresh","token_type":"Bearer","expires_in":3600}"#
        ));
        let mut client = Client::for_test(&base);
        client.credentials = Credentials::Offline(Mutex::new(Refresh {
            endpoint: format!("{base}/token"),
            client_id: Zeroizing::new("app".into()),
            client_secret: Zeroizing::new("secret".into()),
            refresh_token: Zeroizing::new("refresh".into()),
            cached: None,
        }));
        let client = std::sync::Arc::new(client);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let c = std::sync::Arc::clone(&client);
                thread::spawn(move || {
                    let req = c
                        .request(Method::GET, "/drive/v3/files")
                        .unwrap()
                        .build()
                        .unwrap();
                    req.headers()["authorization"].to_str().unwrap().to_owned()
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), "Bearer shared-fresh");
        }
        assert!(server.join().unwrap().starts_with("POST /token HTTP/1.1"));
    }

    #[test]
    fn clears_expired_cached_token_on_refresh_failure() {
        let (base, server) = fixture("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nsecret");
        let mut client = Client::for_test(&base);
        client.credentials = Credentials::Offline(Mutex::new(Refresh {
            endpoint: format!("{base}/token"),
            client_id: Zeroizing::new("app".into()),
            client_secret: Zeroizing::new("secret".into()),
            refresh_token: Zeroizing::new("refresh".into()),
            cached: Some((Instant::now(), Zeroizing::new("expired-token".into()))),
        }));
        let err = client
            .request(Method::GET, "/drive/v3/files")
            .err()
            .unwrap()
            .to_string();
        assert!(!err.contains("expired-token") && !err.contains("secret"));
        if let Credentials::Offline(state) = &client.credentials {
            assert!(cloudsync_transfer_io::wait(state.lock()).cached.is_none());
        } else {
            panic!("expected offline credentials");
        }
        server.join().unwrap();
    }

    #[test]
    fn retries_429_and_503_on_idempotent_requests_and_respects_retry_after() {
        let (base, server) = fixture_many(vec![
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nConnection: close\r\n\r\nrate-limited".into(),
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nbackend-busy".into(),
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n42".into(),
        ]);
        let client = Client::for_test(&base);
        let response = client
            .send_with_retry(RetryPolicy::Read, || {
                client.request(Method::GET, "/drive/v3/files")
            })
            .unwrap();
        assert_eq!(json::<u64>(response).unwrap(), 42);
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn mutation_retries_429_but_never_retries_503() {
        let (base, server) = fixture_many(vec![
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nConnection: close\r\n\r\nlimit".into(),
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n7".into(),
        ]);
        let client = Client::for_test(&base);
        let response = client
            .send_with_retry(RetryPolicy::Write, || {
                Ok(client.request(Method::POST, "/drive/v3/files")?.body("{}"))
            })
            .unwrap();
        assert_eq!(json::<u64>(response).unwrap(), 7);
        assert_eq!(server.join().unwrap().len(), 2);

        let (base, server) = fixture_many(vec![
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nunavailable".into(),
        ]);
        let client = Client::for_test(&base);
        let err = client
            .send_with_retry(RetryPolicy::Write, || {
                Ok(client
                    .request(Method::PATCH, "/drive/v3/files/abc")?
                    .body("{}"))
            })
            .unwrap_err()
            .to_string();
        assert_eq!(err, "Google Drive returned HTTP 503");
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn rejects_oversized_json_and_unsafe_routes() {
        let client = Client::for_test("http://127.0.0.1:1");
        for bad in [
            "/drive/v3/files?alt=media",
            "/drive/v3/files@evil.test",
            "/drive/v3/files\r\nX-Inject: 1",
            "/drive/v3/files with space",
        ] {
            assert!(client.request(Method::GET, bad).is_err(), "accepted {bad:?}");
        }
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            JSON_LIMIT + 1
        );
        let (base, server) = fixture_many(vec![header]);
        let client = Client::for_test(&base);
        let response = client
            .send_with_retry(RetryPolicy::Read, || {
                client.request(Method::GET, "/drive/v3/files")
            })
            .unwrap();
        assert!(json::<u64>(response)
            .unwrap_err()
            .to_string()
            .contains("response limit"));
        server.join().unwrap();
    }

    #[test]
    fn session_uri_validation_enforces_same_origin_and_upload_prefix() {
        let client = Client::for_test("http://127.0.0.1:4321");
        assert!(client
            .validate_session_uri(
                "http://127.0.0.1:4321/upload/drive/v3/files?uploadType=resumable&upload_id=abc"
            )
            .is_ok());
        for bad in [
            "https://127.0.0.1:4321/upload/drive/v3/files?upload_id=abc",
            "http://127.0.0.1:9999/upload/drive/v3/files?upload_id=abc",
            "http://evil.example/upload/drive/v3/files?upload_id=abc",
            "http://127.0.0.1:4321/drive/v3/files",
            "http://127.0.0.1:4321/upload/drive/v3/../evil",
            "http://user@127.0.0.1:4321/upload/drive/v3/files",
            "http://127.0.0.1:4321/upload/drive/v3/files#frag",
        ] {
            assert!(
                client.validate_session_uri(bad).is_err(),
                "should reject session URI: {bad}"
            );
        }
    }

    #[test]
    fn retry_after_parses_seconds_and_http_date_and_caps_maximum() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, "7".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), Some(Duration::from_secs(7)));
        headers.insert(RETRY_AFTER, "9999".parse().unwrap());
        assert_eq!(
            parse_retry_after(&headers),
            Some(Duration::from_secs(MAX_RETRY_AFTER_SECS))
        );
        headers.insert(RETRY_AFTER, "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), Some(Duration::ZERO));
        headers.insert(RETRY_AFTER, "not-a-date".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), None);
    }

    #[test]
    fn retry_after_delay_is_clamped() {
        let (base, server) = fixture(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 999999\r\nConnection: close\r\n\r\n",
        );
        let client = Client::for_test(&base);
        let response = client
            .send_raw(client.request(Method::GET, "/drive/v3/files").unwrap())
            .unwrap();
        assert_eq!(
            parse_retry_after(response.headers()),
            Some(Duration::from_secs(MAX_RETRY_AFTER_SECS))
        );
        server.join().unwrap();
    }

    #[test]
    fn credentials_accepts_preprocessor_and_extension_map_keys() {
        let env_name = "CLOUDSYNC_GD_TRANSFORM_KEY_TEST_TOKEN";
        unsafe { std::env::set_var(env_name, "ya29.fake-test-token"); }
        let mut opts = std::collections::BTreeMap::new();
        opts.insert("root_id".into(), "root_folder_123".into());
        opts.insert("transform_compress".into(), "zstd".into());
        opts.insert("transform_encrypt".into(), "true".into());
        opts.insert(
            "transform_rules".into(),
            r#"[{"kind":"directory","path":"Docs","patch":{"compress":"zstd"}}]"#.into(),
        );
        opts.insert("extension_map".into(), "exe,msi".into());
        let mut creds = std::collections::BTreeMap::new();
        creds.insert("access_token".into(), env_name.into());
        creds.insert("transform_crypt_password".into(), "UNUSED_GD_TRANSFORM_KEY_ENV".into());
        let cfg = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "google-drive".into(),
            options: opts,
            credentials: creds,
        };
        let res = credentials(&cfg);
        unsafe { std::env::remove_var(env_name); }
        assert!(res.is_ok(), "Google Drive must accept transform_* and extension_map keys: {:?}", res.err());
    }
}
