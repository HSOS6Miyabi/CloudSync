//! Microsoft delegated grants. Tokens are opaque, including on personal drives.
use anyhow::{anyhow, bail, ensure, Context, Result};
use cloudsync_transfer_io::http::{Response,RequestIo};
use tokio::sync::Mutex;
use reqwest::{
    Client,
    header::RETRY_AFTER,
    StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_REFRESH_RETRIES: u32 = 3;
const MAX_TOKEN_CACHE_BYTES: u64 = 64 * 1024;
const TOKEN_STAGE_PREFIX: &str = ".onedrive-v1-stage-";

pub(super) struct Auth {
    endpoint: String,
    client_id: Option<String>,
    client_secret: Option<Zeroizing<String>>,
    tokens: Mutex<Tokens>,
}

struct Tokens {
    pending_device: bool,
    access: Option<Zeroizing<String>>,
    refresh: Option<Zeroizing<String>>,
    refresh_at: Option<Instant>,
    generation: u64,
    source_refresh_hash: Option<String>,
    token_cache: Option<PathBuf>,
    rotated: bool,
}

#[derive(Serialize, Deserialize)]
struct PersistedToken {
    endpoint: String,
    client_id: String,
    source_refresh_hash: String,
    refresh_token: String,
}

impl Drop for PersistedToken {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

fn source_hash(refresh: Option<&str>, pending_device: bool) -> Option<String> {
    if let Some(tok) = refresh {
        Some(cloudsync_base::model::digest(tok.as_bytes()))
    } else if pending_device {
        Some("device_login".to_owned())
    } else {
        None
    }
}

fn persist_rotated_refresh_token(
    path: &Path,
    endpoint: &str,
    client_id: &str,
    source_refresh_hash: &str,
    refresh_token: &str,
) -> Result<()> {
    let parent = path.parent().context("missing OneDrive token cache directory")?;
    let record = PersistedToken {
        endpoint: endpoint.to_owned(),
        client_id: client_id.to_owned(),
        source_refresh_hash: source_refresh_hash.to_owned(),
        refresh_token: refresh_token.to_owned(),
    };
    let payload = Zeroizing::new(
        serde_json::to_vec(&record).map_err(|_| anyhow!("cannot serialize OneDrive token cache"))?,
    );
    let mut stage = tempfile::Builder::new()
        .prefix(TOKEN_STAGE_PREFIX)
        .tempfile_in(parent)
        .map_err(|_| anyhow!("cannot stage OneDrive token cache"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o600));
    }
    stage
        .as_file_mut()
        .write_all(&payload)
        .map_err(|_| anyhow!("cannot write OneDrive token cache"))?;
    stage
        .as_file()
        .sync_all()
        .map_err(|_| anyhow!("cannot sync OneDrive token cache"))?;
    stage
        .persist(path)
        .map_err(|_| anyhow!("cannot persist OneDrive token cache"))?;
    let _ = cloudsync_base::model::sync_dir(parent);
    Ok(())
}

fn load_persisted_refresh_token(
    path: &Path,
    endpoint: &str,
    client_id: &str,
    expected_source_hash: &str,
) -> Option<Zeroizing<String>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_CACHE_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_CACHE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_TOKEN_CACHE_BYTES {
        return None;
    }
    let mut record: PersistedToken = serde_json::from_slice(&bytes).ok()?;
    if record.endpoint != endpoint
        || record.client_id != client_id
        || record.source_refresh_hash != expected_source_hash
        || !valid_token(&record.refresh_token)
    {
        return None;
    }
    Some(Zeroizing::new(std::mem::take(&mut record.refresh_token)))
}

#[derive(Deserialize)]
struct DeviceCode {
    device_code: String,
    user_code: String,
    interval: Option<u64>,
    expires_in: u64,
}

impl Drop for DeviceCode {
    fn drop(&mut self) {
        self.device_code.zeroize();
        self.user_code.zeroize();
    }
}

#[derive(Deserialize)]
struct PollError {
    error: String,
}

fn poll_delay(error: &str, interval: Duration) -> Result<Duration> {
    match error {
        "authorization_pending" => Ok(interval),
        "slow_down" => Ok(interval.saturating_add(Duration::from_secs(5))),
        "expired_token" => bail!("OneDrive sign-in expired"),
        "access_denied" | "authorization_declined" => bail!("OneDrive sign-in declined"),
        _ => bail!("OneDrive sign-in failed. Check app registration and tenant policy"),
    }
}

// Neither OAuth error descriptions nor malformed fields are safe to log.
fn parse<T: DeserializeOwned>(response: Response) -> Result<T> {
    let mut bytes = Zeroizing::new(Vec::new());
    const LIMIT: u64 = 1024 * 1024;
    response
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("cannot read OneDrive token response"))?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "oversize OneDrive token response"
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid OneDrive token response"))
}

#[derive(Deserialize)]
struct Grant {
    token_type: String,
    access_token: String,
    expires_in: u64,
    refresh_token: Option<String>,
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(refresh) = &mut self.refresh_token {
            refresh.zeroize();
        }
    }
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic())
}

impl Auth {
    pub(super) fn new(options: &HashMap<String, String>) -> Result<Self> {
        let tenant = options.get("tenant").map_or("common", String::as_str);
        ensure!(
            matches!(tenant, "common" | "consumers" | "organizations")
                || (tenant.len() == 36 && uuid::Uuid::parse_str(tenant).is_ok()),
            "OneDrive tenant must be common, consumers, organizations or a tenant GUID"
        );
        let secret = |key: &str| options.get(key).cloned().map(Zeroizing::new);
        let access = secret("access_token");
        let refresh = secret("refresh_token");
        let client_id = options.get("client_id").cloned();
        let client_secret = secret("client_secret");
        let pending_device = options.contains_key("device_login");
        if pending_device {
            ensure!(
                access.is_none() && refresh.is_none() && client_secret.is_none(),
                "OneDrive --sign-in requires a public app with no configured credentials"
            );
        } else {
            ensure!(
                access.is_some() || refresh.is_some(),
                "OneDrive requires access_token, refresh_token or --sign-in"
            );
        }
        for token in access.iter().chain(refresh.iter()) {
            ensure!(valid_token(token), "invalid OneDrive token");
        }
        if let Some(id) = client_id.as_deref() {
            ensure!(valid_token(id), "invalid OneDrive client_id");
        }
        if refresh.is_some() || pending_device {
            ensure!(
                client_id.as_deref().is_some_and(valid_token),
                "OneDrive refresh_token and --sign-in require client_id"
            );
        }
        if let Some(secret) = &client_secret {
            ensure!(
                refresh.is_some() && !secret.trim().is_empty(),
                "OneDrive client_secret must be nonempty and requires refresh_token"
            );
        }
        let endpoint = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");
        #[cfg(test)]
        let endpoint = if let Some(test_endpoint) = options.get("test_token_endpoint") {
            let url = reqwest::Url::parse(test_endpoint)
                .map_err(|_| anyhow!("invalid OneDrive test token endpoint"))?;
            ensure!(
                url.scheme() == "http"
                    && url.host_str() == Some("127.0.0.1")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "expected loopback token fixture"
            );
            test_endpoint.clone()
        } else {
            endpoint
        };
        let initial_source_hash = source_hash(refresh.as_deref().map(String::as_str), pending_device);
        let token_cache = options
            .get("token_cache_path")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from);
        let auth = Self {
            endpoint,
            client_id,
            client_secret,
            tokens: Mutex::new(Tokens {
                pending_device,
                access,
                refresh,
                refresh_at: None,
                generation: 0,
                source_refresh_hash: initial_source_hash,
                token_cache: None,
                rotated: false,
            }),
        };
        if let Some(cache_path) = token_cache {
            auth.attach_token_cache(cache_path);
        }
        Ok(auth)
    }

    /// Attach a workspace-scoped token cache file for persisting Entra/OneDrive
    /// rotated refresh tokens atomically across daemon restarts.
    pub(super) fn attach_token_cache(&self, path: PathBuf) {
        let mut tokens = cloudsync_transfer_io::wait(self.tokens.lock());
        tokens.token_cache = Some(path.clone());
        let (Some(client_id), Some(src_hash)) = (
            self.client_id.as_deref(),
            tokens.source_refresh_hash.as_deref(),
        ) else {
            return;
        };
        if tokens.rotated {
            if let Some(refresh) = tokens.refresh.as_deref() {
                if let Err(err) = persist_rotated_refresh_token(
                    &path,
                    &self.endpoint,
                    client_id,
                    src_hash,
                    refresh.as_str(),
                ) {
                    eprintln!("OneDrive rotated refresh token persistence failed: {err}");
                }
            }
        } else if let Some(persisted) =
            load_persisted_refresh_token(&path, &self.endpoint, client_id, src_hash)
        {
            tokens.refresh = Some(persisted);
            tokens.pending_device = false;
        }
    }

    pub(super) fn invalidate_access(&self) {
        let mut tokens = cloudsync_transfer_io::wait(self.tokens.lock());
        if tokens.refresh.is_some() || tokens.pending_device {
            tokens.access = None;
            tokens.refresh_at = None;
        }
    }

    /// Use the Graph client's no-redirect policy also for confidential POSTs.
    /// Pass `stale_generation` from a prior 401 so concurrent callers share a
    /// single refresh instead of racing refresh-token rotation.
    pub(super) fn token(
        &self,
        client: &Client,
        stale_generation: Option<u64>,
    ) -> Result<(Zeroizing<String>, u64)> {
        // Serialize exchanges so a concurrent request cannot lose a rotated grant.
        let mut tokens = cloudsync_transfer_io::wait(self.tokens.lock());
        let now = Instant::now();
        let force_refresh = stale_generation == Some(tokens.generation);
        if !force_refresh && tokens.refresh_at.is_none_or(|at| now < at) {
            if let Some(token) = &tokens.access {
                return Ok((
                    Zeroizing::new(token.as_str().to_owned()),
                    tokens.generation,
                ));
            }
        }
        tokens.access = None;
        // A declined or expired interactive attempt must not trigger another prompt.
        let (issued, mut grant) = if std::mem::take(&mut tokens.pending_device) {
            self.device_grant(client)?
        } else {
            let refresh = tokens.refresh.as_ref().context(
                "OneDrive access unavailable. Sign in again or configure refresh_token and client_id",
            )?;
            (now, self.refresh_grant(client, refresh)?)
        };
        ensure!(
            grant.token_type.eq_ignore_ascii_case("bearer")
                && valid_token(&grant.access_token)
                && grant.refresh_token.as_deref().is_none_or(valid_token)
                && grant.expires_in > 0,
            "invalid OneDrive token response"
        );
        let lifetime = grant.expires_in - (grant.expires_in / 10).min(60);
        tokens.refresh_at = Some(
            issued
                .checked_add(Duration::from_secs(lifetime))
                .context("invalid OneDrive token lifetime")?,
        );
        if let Some(rotated) = grant.refresh_token.take() {
            let rotated = Zeroizing::new(rotated);
            if let (Some(cache_path), Some(client_id), Some(src_hash)) = (
                tokens.token_cache.as_deref(),
                self.client_id.as_deref(),
                tokens.source_refresh_hash.as_deref(),
            ) {
                if let Err(err) = persist_rotated_refresh_token(
                    cache_path,
                    &self.endpoint,
                    client_id,
                    src_hash,
                    rotated.as_str(),
                ) {
                    eprintln!("OneDrive rotated refresh token persistence failed: {err}");
                }
            }
            tokens.refresh = Some(rotated);
            tokens.rotated = true;
        }
        let access = Zeroizing::new(std::mem::take(&mut grant.access_token));
        let returned = Zeroizing::new(access.as_str().to_owned());
        tokens.access = Some(access);
        tokens.generation = tokens.generation.wrapping_add(1);
        Ok((returned, tokens.generation))
    }

    fn refresh_grant(&self, client: &Client, refresh: &str) -> Result<Grant> {
        // Omitting scope preserves the permissions of the original Graph grant.
        let mut form = vec![
            ("grant_type", "refresh_token"),
            (
                "client_id",
                self.client_id
                    .as_deref()
                    .context("missing OneDrive client_id")?,
            ),
            ("refresh_token", refresh),
        ];
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.as_str()));
        }
        #[cfg(test)]
        let (base_delay, cap_delay) = (Duration::from_millis(5), Duration::from_millis(50));
        #[cfg(not(test))]
        let (base_delay, cap_delay) = (Duration::from_secs(1), Duration::from_secs(30));

        let mut attempt = 0u32;
        loop {
            match client
                .post(&self.endpoint)
                .timeout(Duration::from_secs(30))
                .form(&form)
                .send_io()
            {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        return parse(response);
                    }
                    if matches!(
                        status,
                        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
                    ) && attempt < MAX_REFRESH_RETRIES
                    {
                        let retry_after = response
                            .headers()
                            .get(RETRY_AFTER)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|raw| cloudsync_base::sync_runtime::parse_retry_after(raw, cap_delay));
                        let delay = cloudsync_base::sync_runtime::jittered_backoff(
                            base_delay,
                            attempt,
                            retry_after,
                            cap_delay,
                        );
                        drop(response);
                        cloudsync_transfer_io::sleep(delay);
                        attempt += 1;
                        continue;
                    }
                    bail!(
                        "OneDrive token exchange returned HTTP {}. Check app credentials and sign-in",
                        status.as_u16()
                    );
                }
                Err(err) => {
                    let transient = err.is_timeout() || err.is_connect() || err.is_request();
                    if transient && attempt < MAX_REFRESH_RETRIES {
                        let delay = cloudsync_base::sync_runtime::jittered_backoff(
                            base_delay,
                            attempt,
                            None,
                            cap_delay,
                        );
                        cloudsync_transfer_io::sleep(delay);
                        attempt += 1;
                        continue;
                    }
                    return Err(anyhow!("OneDrive token exchange failed"));
                }
            }
        }
    }

    fn device_grant(&self, client: &Client) -> Result<(Instant, Grant)> {
        let id = self
            .client_id
            .as_deref()
            .context("missing OneDrive client_id")?;
        let start = Instant::now();
        let device_endpoint = format!(
            "{}/devicecode",
            self.endpoint
                .strip_suffix("/token")
                .context("invalid OneDrive token endpoint")?
        );
        let response = client
            .post(&device_endpoint)
            .timeout(Duration::from_secs(30))
            .form(&[
                ("client_id", id),
                ("scope", "offline_access Files.ReadWrite"),
            ])
            .send_io()
            .map_err(|_| anyhow!("cannot start OneDrive sign-in"))?;
        ensure!(
            response.status().is_success(),
            "OneDrive sign-in returned HTTP {}. Check public client registration",
            response.status().as_u16()
        );
        let mut challenge: DeviceCode = parse(response)?;
        let device = Zeroizing::new(std::mem::take(&mut challenge.device_code));
        let code = Zeroizing::new(std::mem::take(&mut challenge.user_code));
        let mut interval = Duration::from_secs(challenge.interval.unwrap_or(5).max(1));
        let lifetime = Duration::from_secs(challenge.expires_in.min(900));
        ensure!(
            valid_token(&device)
                && (1..=32).contains(&code.len())
                && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && lifetime > start.elapsed().saturating_add(interval),
            "invalid or expired OneDrive sign-in challenge"
        );
        // Do not echo remote messages, arbitrary URLs, or the private device code.
        eprintln!("https://microsoft.com/devicelogin  {}", code.as_str());
        loop {
            ensure!(
                lifetime > start.elapsed().saturating_add(interval),
                "OneDrive sign-in expired"
            );
            cloudsync_transfer_io::sleep(interval);
            let issued = Instant::now();
            let remaining = lifetime.saturating_sub(issued.duration_since(start));
            ensure!(!remaining.is_zero(), "OneDrive sign-in expired");
            let response = client
                .post(&self.endpoint)
                .timeout(remaining.min(Duration::from_secs(30)))
                .form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("client_id", id),
                    ("device_code", device.as_str()),
                ])
                .send_io();
            let response = match response {
                Ok(response) => response,
                Err(err) if err.is_timeout() => {
                    interval = interval.saturating_mul(2);
                    continue;
                }
                Err(_) => bail!("OneDrive sign-in polling failed"),
            };
            if response.status().is_success() {
                return Ok((issued, parse(response)?));
            }
            interval = poll_delay(&parse::<PollError>(response)?.error, interval)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    fn options(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    }

    fn client() -> Client {
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    fn reply(listener: &TcpListener, path: &str, expected: &str, status: &str, body: &str) {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut input = BufReader::new(&stream);
        let mut first = String::new();
        input.read_line(&mut first).unwrap();
        assert_eq!(first, format!("POST /{path} HTTP/1.1\r\n"));
        let mut length = None;
        for line in input.by_ref().lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut form = vec![0; length.unwrap()];
        input.read_exact(&mut form).unwrap();
        assert_eq!(String::from_utf8(form).unwrap(), expected);
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    }

    #[test]
    fn sign_in_requires_public_client_and_stops_on_denial() {
        assert!(Auth::new(&options(&[("device_login", "true")])).is_err());
        for key in ["access_token", "refresh_token", "client_secret"] {
            assert!(Auth::new(&options(&[
                ("client_id", "app"),
                ("device_login", "true"),
                (key, "secret")
            ]))
            .is_err());
        }
        let interval = Duration::from_secs(5);
        assert_eq!(
            poll_delay("authorization_pending", interval).unwrap(),
            interval
        );
        assert_eq!(
            poll_delay("slow_down", interval).unwrap(),
            Duration::from_secs(10)
        );
        for error in ["expired_token", "authorization_declined", "unexpected"] {
            assert!(poll_delay(error, interval).is_err());
        }
    }

    #[test]
    fn device_login_is_lazy_and_transitions_to_refresh() {
        let mut auth =
            Auth::new(&options(&[("client_id", "app"), ("device_login", "true")])).unwrap();
        assert!(cloudsync_transfer_io::wait(auth.tokens.lock()).pending_device);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        auth.endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            reply(
                &listener,
                "devicecode",
                "client_id=app&scope=offline_access+Files.ReadWrite",
                "200 OK",
                r#"{"device_code":"private","user_code":"TEST123","interval":1,"expires_in":60}"#,
            );
            let form = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=app&device_code=private";
            reply(
                &listener,
                "token",
                form,
                "400 Bad Request",
                r#"{"error":"authorization_pending"}"#,
            );
            reply(
                &listener,
                "token",
                form,
                "200 OK",
                r#"{"access_token":"a1","token_type":"Bearer","expires_in":3600,"refresh_token":"r"}"#,
            );
            reply(
                &listener,
                "token",
                "grant_type=refresh_token&client_id=app&refresh_token=r",
                "200 OK",
                r#"{"access_token":"a2","token_type":"Bearer","expires_in":3600}"#,
            );
        });
        let client = client();
        let (first, gen1) = auth.token(&client, None).unwrap();
        assert_eq!(first.as_str(), "a1");
        let (second, gen2) = auth.token(&client, Some(gen1)).unwrap();
        assert_eq!(second.as_str(), "a2");
        assert_ne!(gen1, gen2);
        // A concurrent caller reporting the already-superseded generation reuses a2.
        let (deduped, gen3) = auth.token(&client, Some(gen1)).unwrap();
        assert_eq!(deduped.as_str(), "a2");
        assert_eq!(gen3, gen2);
        server.join().unwrap();
    }

    #[test]
    fn access_only_and_invalid_options() {
        let auth = Auth::new(&options(&[("access_token", "opaque")])).unwrap();
        let client = client();
        let (tok, gen0) = auth.token(&client, None).unwrap();
        assert_eq!(tok.as_str(), "opaque");
        assert!(auth.token(&client, Some(gen0)).is_err());
        assert_eq!(
            auth.endpoint,
            "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        );
        assert!(Auth::new(&options(&[])).is_err());
        assert!(Auth::new(&options(&[("refresh_token", "r")])).is_err());
        assert!(Auth::new(&options(&[("access_token", "b\r\nx: y")])).is_err());
        assert!(Auth::new(&options(&[("access_token", "a"), ("client_id", "bad id")])).is_err());
        for tenant in [
            "consumers",
            "organizations",
            "00000000-0000-0000-0000-000000000001",
        ] {
            assert!(Auth::new(&options(&[("access_token", "a"), ("tenant", tenant)])).is_ok());
        }
        for tenant in ["", "../test", "common?sensitive", "@example.com"] {
            assert!(Auth::new(&options(&[("access_token", "a"), ("tenant", tenant)])).is_err());
        }
    }

    #[test]
    fn exchange_caches_rotates_refreshes_and_redacts() {
        let mut auth = Auth::new(&options(&[
            ("client_id", "app"),
            ("client_secret", "s+/="),
            ("refresh_token", "r&1"),
        ]))
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        auth.endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for (token, status, body) in [
                (
                    "r%261",
                    "200 OK",
                    r#"{"access_token":"a1","token_type":"Bearer","expires_in":3600,"refresh_token":"r2"}"#,
                ),
                (
                    "r2",
                    "200 OK",
                    r#"{"access_token":"a2","token_type":"Bearer","expires_in":3600}"#,
                ),
                (
                    "r2",
                    "400 Bad Request",
                    r#"{"error_description":"sensitive"}"#,
                ),
                ("r2", "200 OK", r#"{"expires_in":"sensitive"}"#),
            ] {
                let expected = format!(
                    "grant_type=refresh_token&client_id=app&refresh_token={token}\
                     &client_secret=s%2B%2F%3D"
                );
                reply(&listener, "token", &expected, status, body);
            }
        });
        let client = client();
        let (t1, g1) = auth.token(&client, None).unwrap();
        assert_eq!(t1.as_str(), "a1");
        let (t1_cached, g1_cached) = auth.token(&client, None).unwrap();
        assert_eq!(t1_cached.as_str(), "a1");
        assert_eq!(g1, g1_cached);
        let (t2, g2) = auth.token(&client, Some(g1)).unwrap();
        assert_eq!(t2.as_str(), "a2");
        assert_ne!(g1, g2);
        // Stale generation from before rotation must not trigger another refresh.
        let (t2_dedup, g2_dedup) = auth.token(&client, Some(g1)).unwrap();
        assert_eq!(t2_dedup.as_str(), "a2");
        assert_eq!(g2, g2_dedup);
        cloudsync_transfer_io::wait(auth.tokens.lock()).refresh_at = Some(Instant::now());
        for _ in 0..2 {
            let err = auth.token(&client, None).unwrap_err();
            assert!(!format!("{err:#}").contains("sensitive"));
        }
        server.join().unwrap();
    }

    #[test]
    fn rotated_refresh_token_persists_atomically_and_retries_429_503() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("onedrive-token.json");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());

        let server = std::thread::spawn(move || {
            let expected1 = "grant_type=refresh_token&client_id=app&refresh_token=r1";
            // First refresh hits 429 then 503 then succeeds with rotated refresh_token=r2.
            reply(&listener, "token", expected1, "429 Too Many Requests", "{}");
            reply(&listener, "token", expected1, "503 Service Unavailable", "{}");
            reply(
                &listener,
                "token",
                expected1,
                "200 OK",
                r#"{"access_token":"a1","token_type":"Bearer","expires_in":3600,"refresh_token":"r2"}"#,
            );
            // Second process restart with same original configured r1 MUST send persisted r2.
            let expected2 = "grant_type=refresh_token&client_id=app&refresh_token=r2";
            reply(
                &listener,
                "token",
                expected2,
                "200 OK",
                r#"{"access_token":"a2","token_type":"Bearer","expires_in":3600,"refresh_token":"r3"}"#,
            );
        });

        let client = client();
        let mut auth1 = Auth::new(&options(&[
            ("client_id", "app"),
            ("refresh_token", "r1"),
        ]))
        .unwrap();
        auth1.endpoint = endpoint.clone();
        auth1.attach_token_cache(cache_path.clone());
        let (tok1, _) = auth1.token(&client, None).unwrap();
        assert_eq!(tok1.as_str(), "a1");
        assert!(cache_path.is_file());

        // Simulate daemon restart with the original configured refresh_token=r1.
        let mut auth2 = Auth::new(&options(&[
            ("client_id", "app"),
            ("refresh_token", "r1"),
        ]))
        .unwrap();
        auth2.endpoint = endpoint;
        auth2.attach_token_cache(cache_path.clone());
        let (tok2, _) = auth2.token(&client, None).unwrap();
        assert_eq!(tok2.as_str(), "a2");

        // Verify persisted cache now holds r3 and ignores mismatched source tokens.
        let saved = fs::read_to_string(&cache_path).unwrap();
        assert!(saved.contains("\"r3\""));
        server.join().unwrap();
    }
}
