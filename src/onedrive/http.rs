//! Keep Graph's bearer token and preauthenticated content URLs in separate requests.
use super::auth::Auth;
use anyhow::{anyhow, ensure, Context, Result};
use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    header::{AUTHORIZATION, RETRY_AFTER},
    Method, StatusCode, Url,
};
use serde::de::DeserializeOwned;
use std::{
    collections::HashMap,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const GRAPH: &str = "https://graph.microsoft.com/v1.0";
pub(super) const MAX_META_JSON: u64 = 4 * 1024 * 1024;
pub(super) const MAX_PAGE_JSON: u64 = 64 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const DRAIN_LIMIT: u64 = 64 * 1024;

pub(super) struct Http {
    client: Client,
    auth: Auth,
    can_refresh: bool,
    base: Url,
}

fn absolute(value: &str) -> Result<Url> {
    // URL parsing otherwise silently strips some control characters and normalizes
    // backslashes. Never include the source URL (which can contain secrets) in errors.
    ensure!(
        !value.contains(['\\', ' ']) && !value.chars().any(char::is_control),
        "invalid OneDrive URL"
    );
    let url = Url::parse(value).context("invalid OneDrive URL")?;
    ensure!(
        url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid OneDrive URL"
    );
    Ok(url)
}

pub(super) fn read_json_bounded<T: DeserializeOwned>(
    response: Response,
    limit: u64,
    err_msg: &'static str,
) -> Result<T> {
    let mut bytes = Zeroizing::new(Vec::new());
    response
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!(err_msg))?;
    ensure!(bytes.len() as u64 <= limit, "{err_msg}");
    serde_json::from_slice(&bytes).map_err(|_| anyhow!(err_msg))
}

fn is_public_https_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || !lower.contains('.')
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".localdomain")
        || lower.starts_with('.')
        || lower.contains("..")
    {
        return false;
    }
    lower.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

impl Http {
    pub(super) fn new(options: &HashMap<String, String>) -> Result<Self> {
        let base = absolute(GRAPH)?;
        #[cfg(test)]
        let base = if let Some(endpoint) = options.get("test_endpoint") {
            let url = absolute(endpoint)?;
            ensure!(
                url.scheme() == "http"
                    && url.host_str() == Some("127.0.0.1")
                    && url.path() == "/v1.0"
                    && url.query().is_none(),
                "expected loopback Graph fixture"
            );
            url
        } else {
            base
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(Duration::from_secs(15))
            .tcp_keepalive(Some(TCP_KEEPALIVE));
        #[cfg(not(test))]
        let client = client.https_only(true);
        #[cfg(test)]
        let client = client.no_proxy();
        Ok(Self {
            client: client.build().context("initialize OneDrive HTTP client")?,
            auth: Auth::new(options)?,
            can_refresh: options.contains_key("refresh_token")
                || options.contains_key("device_login"),
            base,
        })
    }

    fn graph_url(&self, value: &str) -> Result<Url> {
        let url = absolute(value)?;
        ensure!(
            url.origin() == self.base.origin() && url.path().starts_with("/v1.0/"),
            "untrusted Microsoft Graph URL"
        );
        Ok(url)
    }

    pub(super) fn validate_link(&self, link: &str) -> Result<()> {
        self.graph_url(link).map(|_| ())
    }

    pub(super) fn request(
        &self,
        method: Method,
        path: &str,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let url = if path.starts_with('/') {
            ensure!(!path.starts_with("//"), "invalid Microsoft Graph path");
            self.graph_url(&format!("{}{path}", self.base))?
        } else {
            // Graph pagination and delta links are opaque. Preserve the entire query.
            self.graph_url(path)?
        };
        self.send(method, url, true, Some(REQUEST_TIMEOUT), configure)
    }

    fn external_url(&self, signed_url: &str) -> Result<Url> {
        let url = absolute(signed_url)?;
        #[cfg(test)]
        if url.origin() == self.base.origin() {
            return Ok(url);
        }
        ensure!(
            url.scheme() == "https"
                && url.port().is_none_or(|p| p == 443)
                && is_public_https_host(&url),
            "OneDrive content requires a public HTTPS host"
        );
        Ok(url)
    }

    pub(super) fn validate_external(&self, signed_url: &str) -> Result<()> {
        self.external_url(signed_url).map(|_| ())
    }

    /// The service supplies these URLs in a redirect or an upload session.
    /// They carry their own authorization, including when the host matches Graph.
    pub(super) fn external(
        &self,
        method: Method,
        signed_url: &str,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let url = self.external_url(signed_url)?;
        self.send(method, url, false, Some(REQUEST_TIMEOUT), configure)
    }

    /// Streaming downloads rely on the client's idle read timeout rather than
    /// a fixed total timeout so large files can finish over slower links.
    pub(super) fn external_stream(
        &self,
        method: Method,
        signed_url: &str,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let url = self.external_url(signed_url)?;
        self.send(method, url, false, None, configure)
    }

    fn send(
        &self,
        method: Method,
        url: Url,
        graph: bool,
        timeout: Option<Duration>,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let mut can_refresh = graph && self.can_refresh;
        let mut stale_generation = None;
        let mut retries = 0;
        loop {
            let mut builder = self.client.request(method.clone(), url.clone());
            if let Some(limit) = timeout {
                builder = builder.timeout(limit);
            }
            builder = configure(builder);
            let mut generation = None;
            if graph {
                let (token, gen) = self.auth.token(&self.client, stale_generation)?;
                builder = builder.bearer_auth(token.as_str());
                generation = Some(gen);
                stale_generation = None;
            }
            let mut request = builder.build().map_err(reqwest::Error::without_url)?;
            if graph {
                ensure!(
                    request.url().origin() == self.base.origin(),
                    "unexpected Graph origin"
                );
            } else {
                request.headers_mut().remove(AUTHORIZATION);
            }
            let response = self
                .client
                .execute(request)
                .map_err(reqwest::Error::without_url)
                .context("OneDrive HTTP request failed")?;
            let idempotent = method == Method::GET || method == Method::HEAD;
            match response.status() {
                StatusCode::UNAUTHORIZED if can_refresh => {
                    can_refresh = false;
                    stale_generation = generation;
                    drain_for_reuse(response);
                    continue;
                }
                StatusCode::TOO_MANY_REQUESTS => {}
                // Do not replay mutations after ambiguous failures.
                StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
                    if idempotent => {}
                _ => return Ok(response),
            }
            let Some(delay) = retry_delay(response.headers(), retries) else {
                return Ok(response);
            };
            drain_for_reuse(response);
            std::thread::sleep(delay);
            retries += 1;
        }
    }
}

fn drain_for_reuse(response: Response) {
    let _ = std::io::copy(&mut response.take(DRAIN_LIMIT), &mut std::io::sink());
}

// Parse RFC 9110 IMF-fixdate (e.g. "Wed, 21 Oct 2026 07:28:00 GMT") to Unix seconds.
fn parse_http_date(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.split_ascii_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" || !parts[0].ends_with(',') {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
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
    let year: i64 = parts[3].parse().ok()?;
    let mut hms = parts[4].split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let min: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;
    if hms.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 31,
    };
    if day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

fn retry_delay(headers: &reqwest::header::HeaderMap, retries: u32) -> Option<Duration> {
    retry_delay_at(headers, retries, SystemTime::now())
}

fn retry_delay_at(
    headers: &reqwest::header::HeaderMap,
    retries: u32,
    now: SystemTime,
) -> Option<Duration> {
    if retries >= 3 {
        return None;
    }
    let mut all = headers.get_all(RETRY_AFTER).iter();
    let header = all.next();
    if all.next().is_some() {
        return None;
    }
    let seconds = match header {
        Some(value) => {
            let text = value.to_str().ok()?.trim();
            if let Ok(secs) = text.parse::<u64>() {
                secs
            } else {
                let target = parse_http_date(text)?;
                let now_secs = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
                u64::try_from(target.saturating_sub(now_secs).max(0)).ok()?
            }
        }
        None => 1 << retries,
    };
    // Return control to the sync loop rather than retrying before Retry-After.
    (seconds <= 30).then(|| Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
    };

    #[test]
    fn continuation_must_stay_on_graph() {
        let http = Http::new(&HashMap::from([("access_token".into(), "fixture".into())])).unwrap();
        let link = "https://graph.microsoft.com/v1.0/drives/a/root/delta?token=b%2Bc%3D%3D";
        assert_eq!(http.graph_url(link).unwrap().as_str(), link);
        for bad in [
            "/me/drive",
            "//other.test/v1.0/drives",
            "http://graph.microsoft.com/v1.0/drives",
            "https://graph.microsoft.com.evil.test/v1.0/drives",
            "https://user@graph.microsoft.com/v1.0/drives",
            "https://graph.microsoft.com:444/v1.0/drives",
            "https://graph.microsoft.com/v1.0/%2E%2E/beta/drives",
            "https://graph.microsoft.com/v1.0/drives#fragment",
        ] {
            assert!(http.validate_link(bad).is_err());
        }
        let err = http
            .external(Method::GET, "http://example.org/path?secret", |r| r)
            .unwrap_err();
        assert!(!format!("{err:?}").contains("secret"));
        for ssrf in [
            "https://127.0.0.1/path?secret=1",
            "https://[::1]/path?secret=1",
            "https://169.254.169.254/latest/meta-data/?secret=1",
            "https://10.0.0.1/path",
            "https://192.168.1.1/path",
            "https://localhost/path",
            "https://sub.localhost/path",
            "https://printer.local/path",
            "https://metadata.google.internal/path",
            "https://intranet/path",
            "https://contoso.sharepoint.com:8443/path?secret=1",
            "http://contoso.sharepoint.com/path?secret=1",
        ] {
            let err = http.validate_external(ssrf).unwrap_err();
            assert!(!format!("{err:?}").contains("secret"), "{ssrf}");
        }
        for valid in [
            "https://contoso-my.sharepoint.com/personal/doc?tempauth=abc",
            "https://contoso.sharepoint.com:443/download",
            "https://public.bn.files.1drv.com/y4mtest",
        ] {
            assert!(http.validate_external(valid).is_ok(), "{valid}");
        }
    }

    #[test]
    fn backoff_honors_bounds_and_retry_after() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(retry_delay(&headers, 2), Some(Duration::from_secs(4)));
        headers.insert(RETRY_AFTER, "9".parse().unwrap());
        assert_eq!(retry_delay(&headers, 1), Some(Duration::from_secs(9)));
        assert_eq!(retry_delay(&headers, 3), None);
        headers.insert(RETRY_AFTER, "300".parse().unwrap());
        assert_eq!(retry_delay(&headers, 0), None);
        // HTTP-date Retry-After parsing
        let base = UNIX_EPOCH + Duration::from_secs(1_792_567_680); // Wed, 21 Oct 2026 07:28:00 GMT
        headers.insert(RETRY_AFTER, "Wed, 21 Oct 2026 07:28:12 GMT".parse().unwrap());
        assert_eq!(retry_delay_at(&headers, 0, base), Some(Duration::from_secs(12)));
        headers.insert(RETRY_AFTER, "Wed, 21 Oct 2026 07:27:50 GMT".parse().unwrap());
        assert_eq!(retry_delay_at(&headers, 0, base), Some(Duration::from_secs(0)));
        headers.insert(RETRY_AFTER, "Wed, 21 Oct 2026 07:29:00 GMT".parse().unwrap());
        assert_eq!(retry_delay_at(&headers, 0, base), None);
        // Duplicate Retry-After headers are rejected
        headers.insert(RETRY_AFTER, "1".parse().unwrap());
        headers.append(RETRY_AFTER, "2".parse().unwrap());
        assert_eq!(retry_delay_at(&headers, 0, base), None);
    }

    #[test]
    fn bounded_json_rejects_oversize_and_5xx_only_retries_idempotent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let http = Http::new(&HashMap::from([
            ("access_token".into(), "fixture".into()),
            ("test_endpoint".into(), format!("{origin}/v1.0")),
        ]))
        .unwrap();
        let server = std::thread::spawn(move || {
            for (expected_method, reply, body) in [
                ("get", "502 Bad Gateway\r\nRetry-After: 0", "bad gw"),
                ("get", "200 OK", "{\"ok\":\"secret_payload_overflow\"}"),
                ("post", "503 Service Unavailable\r\nRetry-After: 0", "busy"),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let first = BufReader::new(&socket)
                    .lines()
                    .next()
                    .unwrap()
                    .unwrap()
                    .to_ascii_lowercase();
                assert!(first.starts_with(expected_method), "{first}");
                write!(
                    socket,
                    "HTTP/1.1 {reply}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let resp = http.request(Method::GET, "/me/drive", |r| r).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let err = read_json_bounded::<serde_json::Value>(resp, 8, "oversize test").unwrap_err();
        assert!(!format!("{err:#}").contains("secret_payload_overflow"));
        let post_resp = http.request(Method::POST, "/me/drive", |r| r).unwrap();
        assert_eq!(post_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        server.join().unwrap();
    }

    #[test]
    fn throttling_retries_and_redirect_is_explicit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let http = Http::new(&HashMap::from([
            ("access_token".into(), "fixture".into()),
            ("test_endpoint".into(), format!("{origin}/v1.0")),
        ]))
        .unwrap();
        let server = std::thread::spawn(move || {
            for (index, reply) in [
                "429 Too Many Requests\r\nRetry-After: 0".to_owned(),
                format!("302 Found\r\nLocation: {origin}/download?token=signed"),
                "200 OK".to_owned(),
            ]
            .into_iter()
            .enumerate()
            {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let headers = BufReader::new(&socket)
                    .lines()
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase();
                if index < 2 {
                    assert!(headers.starts_with("get /v1.0/me/drive "));
                    assert!(headers.contains("\nauthorization: bearer fixture"));
                } else {
                    assert!(headers.starts_with("get /download?token=signed "));
                    assert!(!headers.contains("authorization:"));
                }
                write!(
                    socket,
                    "HTTP/1.1 {reply}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        let response = http.request(Method::GET, "/me/drive", |r| r).unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        let url = response.headers()[reqwest::header::LOCATION]
            .to_str()
            .unwrap();
        let response = http
            .external(Method::GET, url, |r| r.bearer_auth("accidental"))
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        server.join().unwrap();
    }
}
