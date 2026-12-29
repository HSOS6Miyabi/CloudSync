//! Keep Graph's bearer token and preauthenticated content URLs in separate requests.
use super::auth::Auth;
use anyhow::{ensure, Context, Result};
use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    header::{AUTHORIZATION, RETRY_AFTER},
    Method, StatusCode, Url,
};
use std::{collections::HashMap, time::Duration};

const GRAPH: &str = "https://graph.microsoft.com/v1.0";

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
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300));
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
        self.send(method, url, true, configure)
    }

    /// The service supplies these URLs in a redirect or an upload session.
    /// They carry their own authorization, including when the host matches Graph.
    pub(super) fn external(
        &self,
        method: Method,
        signed_url: &str,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let url = absolute(signed_url)?;
        let secure = url.scheme() == "https";
        #[cfg(test)]
        let secure = secure || url.origin() == self.base.origin();
        ensure!(secure, "OneDrive content requires HTTPS");
        self.send(method, url, false, configure)
    }

    fn send(
        &self,
        method: Method,
        url: Url,
        graph: bool,
        configure: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response> {
        let mut can_refresh = graph && self.can_refresh;
        let mut refresh = false;
        let mut retries = 0;
        loop {
            let mut builder = configure(self.client.request(method.clone(), url.clone()));
            if graph {
                let token = zeroize::Zeroizing::new(self.auth.token(&self.client, refresh)?);
                builder = builder.bearer_auth(token.as_str());
                refresh = false;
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
            match response.status() {
                StatusCode::UNAUTHORIZED if can_refresh => {
                    can_refresh = false;
                    refresh = true;
                    continue;
                }
                StatusCode::TOO_MANY_REQUESTS => {}
                // Do not replay mutations after ambiguous failures.
                StatusCode::SERVICE_UNAVAILABLE
                    if method == Method::GET || method == Method::HEAD => {}
                _ => return Ok(response),
            }
            let Some(delay) = retry_delay(response.headers(), retries) else {
                return Ok(response);
            };
            drop(response);
            std::thread::sleep(delay);
            retries += 1;
        }
    }
}

fn retry_delay(headers: &reqwest::header::HeaderMap, retries: u32) -> Option<Duration> {
    if retries >= 3 {
        return None;
    }
    let seconds = match headers.get(RETRY_AFTER) {
        Some(value) => value.to_str().ok()?.trim().parse::<u64>().ok()?,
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
