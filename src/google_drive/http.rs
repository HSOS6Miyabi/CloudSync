//! Blocking, origin-bound transport for Drive API v3.
use crate::remote_store::Config;
use anyhow::{anyhow, ensure, Context, Result};
use reqwest::{
    blocking::{Client as Http, RequestBuilder, Response},
    Method,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::{
    io::Read,
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const DRIVE: &str = "https://www.googleapis.com";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const JSON_LIMIT: u64 = 16 * 1024 * 1024;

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
    credentials: Credentials,
    base: String,
}

fn transport() -> reqwest::blocking::ClientBuilder {
    crate::remote_store::initialize_tls();
    Http::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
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
            .all(|k| matches!(k.as_str(), "root_id" | "drive_id"))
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
    if vars.len() == 1 && vars.contains_key("access_token") {
        return Ok(Credentials::Access(read("access_token")?));
    }
    ensure!(vars.len() == 3 && ["client_id", "client_secret", "refresh_token"].iter().all(|key| vars.contains_key(*key)),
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

impl Refresh {
    fn invalidate(&mut self) {
        self.cached = None;
    }

    fn access_token(&mut self, http: &Http) -> Result<&str> {
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
            token_type: String,
            expires_in: u64,
        }
        let start = Instant::now();
        if self
            .cached
            .as_ref()
            .is_none_or(|(expiry, _)| start >= *expiry)
        {
            #[cfg(test)]
            let endpoint = &self.endpoint;
            #[cfg(not(test))]
            let endpoint = TOKEN;
            let request = http.post(endpoint).timeout(Duration::from_secs(30)).form(&[
                ("grant_type", "refresh_token"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("refresh_token", self.refresh_token.as_str()),
            ]);
            let token: Token = json(send(request).context("Google Drive OAuth refresh failed")?)?;
            let access = Zeroizing::new(token.access_token);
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
    pub(super) fn new(config: &Config) -> Result<Self> {
        let credentials = credentials(config)?;
        Ok(Self {
            http: transport()
                .https_only(true)
                .build()
                .map_err(|_| anyhow!("cannot initialize Google Drive HTTPS client"))?,
            credentials,
            base: DRIVE.into(),
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(base: &str) -> Self {
        let base = base.trim_end_matches('/');
        assert!(base
            .strip_prefix("http://127.0.0.1:")
            .is_some_and(|p| p.parse::<u16>().is_ok()));
        Self {
            http: transport().no_proxy().build().unwrap(),
            credentials: Credentials::Access(Zeroizing::new("test-token".into())),
            base: base.into(),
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
            http: transport().no_proxy().build().unwrap(),
            credentials: Credentials::Offline(Mutex::new(Refresh {
                endpoint: format!("{base}/token"),
                client_id: Zeroizing::new("test-client-id".into()),
                client_secret: Zeroizing::new("test-client-secret".into()),
                refresh_token: Zeroizing::new("test-refresh-token".into()),
                cached,
            })),
            base: base.into(),
        }
    }

    /// Execute a safe, idempotent read-only GET request. When offline OAuth
    /// credentials are configured and Drive returns HTTP 401, invalidate the
    /// cached access token, refresh once, and retry once. Never use for writes.
    pub(super) fn get_with_refresh(&self, route: &str, query: &[(&str, &str)]) -> Result<Response> {
        let mut retried = false;
        loop {
            let req = self.request(Method::GET, route)?.query(query);
            let response = req.send().map_err(|err| {
                if err.is_timeout() {
                    anyhow!("Google Drive request timed out")
                } else {
                    anyhow!("Google Drive request failed")
                }
            })?;
            if response.status() == reqwest::StatusCode::UNAUTHORIZED && !retried {
                if let Credentials::Offline(state) = &self.credentials {
                    let mut refresh = state
                        .lock()
                        .map_err(|_| anyhow!("Google Drive credentials unavailable"))?;
                    refresh.invalidate();
                    retried = true;
                    continue;
                }
            }
            ensure!(
                response.status().is_success(),
                "Google Drive returned HTTP {}",
                response.status().as_u16()
            );
            return Ok(response);
        }
    }

    pub(super) fn request(&self, method: Method, route: &str) -> Result<RequestBuilder> {
        ensure!(
            (route.starts_with("/drive/v3/") || route.starts_with("/upload/drive/v3/"))
                && !route.contains(['\\', '#', '%'])
                && !route.split('/').any(|p| matches!(p, "." | "..")),
            "invalid Google Drive API route"
        );
        let req = self.http.request(method, format!("{}{route}", self.base));
        Ok(match &self.credentials {
            Credentials::Access(token) => req.bearer_auth(token.as_str()),
            Credentials::Offline(state) => {
                let mut refresh = state
                    .lock()
                    .map_err(|_| anyhow!("Google Drive credentials unavailable"))?;
                req.bearer_auth(refresh.access_token(&self.http)?)
            }
        })
    }
}

// No provider error body, URL, query or request headers should reach diagnostics.
pub(super) fn send(req: RequestBuilder) -> Result<Response> {
    let response = req.send().map_err(|err| {
        if err.is_timeout() {
            anyhow!("Google Drive request timed out")
        } else {
            anyhow!("Google Drive request failed")
        }
    })?;
    ensure!(
        response.status().is_success(),
        "Google Drive returned HTTP {}",
        response.status().as_u16()
    );
    Ok(response)
}

pub(super) fn json<T: DeserializeOwned>(response: Response) -> Result<T> {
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
    fn rejects_unsafe_configuration_before_connecting() {
        let mut config = Config {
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
        let req = client
            .request(Method::PATCH, "/upload/drive/v3/files/private")
            .unwrap();
        assert_eq!(
            send(req).unwrap_err().to_string(),
            "Google Drive returned HTTP 307"
        );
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
        let response = send(client.request(Method::GET, "/drive/v3/files").unwrap()).unwrap();
        assert_eq!(
            json::<u64>(response).unwrap_err().to_string(),
            "invalid Google Drive JSON response"
        );
        server.join().unwrap();
    }
}
