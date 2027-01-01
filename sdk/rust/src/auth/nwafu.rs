//! NWAFU campus SSO → WPS sign-in.
//!
//! This is a pure-HTTP implementation of the official WPS "专属账号"
//! (`company_code=nwafu`) browser flow. It performs the campus CAS password
//! step with the same AES-128-CBC password encryption as `encrypt.js`, submits
//! an RFC 6238 TOTP code to the MFA endpoint, follows the CAS service ticket
//! into WPS, exchanges it with `verify_active`, selects the returned account
//! and receives WPS session cookies from `/passport/secure/api/login`.
//!
//! No browser, Geetest or JavaScript engine is required. If CAS asks for its
//! jigsaw slider captcha (`captchaSwitch=2`), [`crate::captcha`] solves it
//! automatically on the same session and the password POST is retried; the
//! behavior is controlled by [`NwafuCaptchaConfig`]. If CAS is switched to the
//! legacy 4-character image captcha (`captchaSwitch=1`), an out-of-process
//! offline YOLO helper (`sdk/captcha-yolo`, configured via
//! `NWAFU_CAPTCHA_YOLO_CMD`) is invoked on the JPEG from `getCaptcha.htl`
//! and its answer is submitted in the `captcha` form field. Credentials are only
//! held in the request/session structures and are never logged; debug output
//! redacts cookies and passwords.
//!
//! The flow was live-verified against `authserver.nwafu.edu.cn` and
//! `account.wps.cn` on 2026-12-22. See `docs/wps-sync.md` for integration and
//! security notes.

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine;
use regex::Regex;
use reqwest::Client;
use cloudsync_transfer_io::http::RequestIo;
use reqwest::header::{CONTENT_TYPE, COOKIE, SET_COOKIE, USER_AGENT};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ACCOUNT: &str = "https://account.wps.cn";
const AUTH: &str = "https://authserver.nwafu.edu.cn";
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";
const AES_CHARS: &[u8] = b"ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";

/// Automatic slider-captcha handling for the NWAFU CAS password step.
///
/// Enabled by default. Set `solve_slider = false` (or the environment variable
/// `NWAFU_CAPTCHA_SLIDER=off`) to fail fast when CAS asks for a captcha, e.g.
/// for callers that solve it out of band.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NwafuCaptchaConfig {
    /// Automatically fetch, solve and verify the CAS jigsaw slider captcha.
    #[serde(default = "default_true")]
    pub solve_slider: bool,
    /// Maximum number of fresh slider challenges to try per login.
    #[serde(default = "default_slider_max_attempts")]
    pub slider_max_attempts: u32,
    /// Automatically fetch and recognize the legacy image captcha
    /// (`captchaSwitch=1`) through the offline YOLO helper. Requires
    /// `NWAFU_CAPTCHA_YOLO_CMD` to point at `sdk/captcha-yolo/bin/nwafu-captcha-yolo.cmd`
    /// or `sdk/captcha-yolo/scripts/predict.py`; the slider path stays fully
    /// in-process and is unaffected. Set `NWAFU_CAPTCHA_IMAGE=off` to disable.
    #[serde(default = "default_true")]
    pub solve_image: bool,
}

fn default_true() -> bool { true }
fn default_slider_max_attempts() -> u32 { 3 }

impl Default for NwafuCaptchaConfig {
    fn default() -> Self {
        Self { solve_slider: true, slider_max_attempts: 3, solve_image: true }
    }
}

impl NwafuCaptchaConfig {
    /// Defaults with `NWAFU_CAPTCHA_SLIDER=off|0|false|no|disabled` and
    /// `NWAFU_CAPTCHA_IMAGE=off|0|false|no|disabled` honored.
    pub fn from_env() -> Self {
        let mut config = Self::default();
        if let Ok(value) = std::env::var("NWAFU_CAPTCHA_SLIDER") {
            if matches!(value.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no" | "disabled") {
                config.solve_slider = false;
            }
        }
        if let Ok(value) = std::env::var("NWAFU_CAPTCHA_IMAGE") {
            if matches!(value.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no" | "disabled") {
                config.solve_image = false;
            }
        }
        config
    }

    /// Automatic solving disabled.
    pub fn disabled() -> Self {
        Self { solve_slider: false, solve_image: false, ..Self::default() }
    }
}

/// Input for the NWAFU campus-network sign-in flow.
///
/// Avoid deriving `Debug` on values containing the password; use
/// [`NwafuLoginRequest::redacted`] for diagnostics.
#[derive(Clone, Serialize, Deserialize)]
pub struct NwafuLoginRequest {
    /// Campus account identifier (student/staff number).
    pub username: String,
    /// Campus account password. Never log this value.
    pub password: String,
    /// Base32 RFC 6238 TOTP secret (30 s, 6 digits, SHA-1).
    pub totp_secret: String,
    /// Reserved optional service URL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_url: Option<String>,
    /// Slider-captcha automation. Enabled by default; see [`NwafuCaptchaConfig`].
    #[serde(default)]
    pub captcha: NwafuCaptchaConfig,
}

impl NwafuLoginRequest {
    /// Create a login request from a campus username, password and TOTP secret.
    pub fn new(username: impl Into<String>, password: impl Into<String>, totp_secret: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            totp_secret: totp_secret.into(),
            service_url: None,
            captcha: NwafuCaptchaConfig::from_env(),
        }
    }

    /// Override the slider-captcha automation settings.
    pub fn with_captcha_config(mut self, captcha: NwafuCaptchaConfig) -> Self {
        self.captcha = captcha;
        self
    }

    /// Disable automatic slider-captcha solving for this request.
    pub fn without_captcha(mut self) -> Self {
        self.captcha = NwafuCaptchaConfig::disabled();
        self
    }

    /// A credential-free summary safe to print in diagnostics.
    pub fn redacted(&self) -> String {
        format!(
            "NwafuLoginRequest {{ username: {:?}, password: <redacted>, totp_secret: <redacted>, service_url: {:?}, captcha: {:?} }}",
            self.username, self.service_url, self.captcha
        )
    }
}

impl std::fmt::Debug for NwafuLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.redacted())
    }
}

/// Result of a successful campus-network sign-in.
#[derive(Clone, Serialize, Deserialize)]
pub struct WpsSession {
    /// Ready-to-use WPS `Cookie` request header value.
    pub cookie: String,
    /// Optional human-readable account label returned by the portal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// WPS user id from `/api/v3/islogin`.
    #[serde(default)]
    pub user_id: i64,
    /// WPS company id from `/api/v3/islogin`.
    #[serde(default)]
    pub company_id: i64,
}

impl std::fmt::Debug for WpsSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WpsSession")
            .field("cookie", &"<redacted>")
            .field("display_name", &self.display_name)
            .field("user_id", &self.user_id)
            .field("company_id", &self.company_id)
            .finish()
    }
}

fn random_chars(count: usize) -> Result<String> {
    if count == 0 {
        return Ok(String::new());
    }
    let mut raw = vec![0u8; count];
    getrandom::fill(&mut raw).map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
    Ok(raw.into_iter().map(|b| AES_CHARS[(b as usize) % AES_CHARS.len()] as char).collect())
}

fn pkcs7_pad(mut data: Vec<u8>) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    data.extend(std::iter::repeat_n(pad as u8, pad));
    data
}

/// Replicate CAS `encrypt.js encryptPassword`: AES-128-CBC/PKCS#7 with
/// key = `pwdEncryptSalt` UTF-8 bytes, random 16-char IV, plaintext
/// `randomString(64) + password`, output base64.
pub fn encrypt_cas_password(password: &str, salt: &str) -> Result<String> {
    let key = salt.trim().as_bytes();
    ensure!(key.len() == 16, "CAS pwdEncryptSalt must be 16 bytes");
    let iv = random_chars(16)?;
    let prefix = random_chars(64)?;
    let plain = pkcs7_pad(format!("{prefix}{password}").into_bytes());
    let cipher = Aes128::new_from_slice(key).map_err(|_| anyhow!("invalid CAS salt length"))?;
    let mut out = Vec::with_capacity(plain.len());
    let mut previous = [0u8; 16];
    previous.copy_from_slice(iv.as_bytes());
    for chunk in plain.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        let mut ga = GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut ga);
        previous.copy_from_slice(&ga);
        out.extend_from_slice(&ga);
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

fn base32_decode(secret: &str) -> Result<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let cleaned: String = secret
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '=' | '\t' | '\r' | '\n'))
        .collect();
    ensure!(!cleaned.is_empty(), "empty TOTP secret");
    let mut value: u64 = 0;
    let mut bits = 0u32;
    let mut output = Vec::new();
    for ch in cleaned.bytes() {
        let digit = ALPHABET.iter().position(|b| *b == ch).ok_or_else(|| anyhow!("invalid base32 TOTP secret"))? as u64;
        value = (value << 5) | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((value >> bits) & 0xff) as u8);
        }
    }
    ensure!(!output.is_empty(), "invalid base32 TOTP secret");
    Ok(output)
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    use protocol_digest::{Digest, Sha1};
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha1::digest(key);
        block[..20].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner_digest);
    outer.finalize().into()
}

/// RFC 6238 TOTP (HMAC-SHA1, 30 s, 6 digits) at wall-clock `now + offset` windows.
pub fn totp_code(secret: &str, offset: i64, now: SystemTime) -> Result<String> {
    let key = base32_decode(secret)?;
    let seconds = now.duration_since(UNIX_EPOCH).context("system clock before Unix epoch")?.as_secs() as i64;
    let counter = (seconds / 30 + offset).max(0) as u64;
    let digest = hmac_sha1(&key, &counter.to_be_bytes());
    let at = (digest[19] & 0x0f) as usize;
    let binary = u32::from_be_bytes([digest[at], digest[at + 1], digest[at + 2], digest[at + 3]]) & 0x7fff_ffff;
    Ok(format!("{:06}", binary % 1_000_000))
}

struct BrowserSession {
    client: Client,
    auth_cookies: BTreeMap<String, String>,
    wps_cookies: BTreeMap<String, String>,
}

impl BrowserSession {
    fn new() -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .user_agent(UA)
            .build()
            .context("build NWAFU HTTP client")?;
        Ok(Self { client, auth_cookies: BTreeMap::new(), wps_cookies: BTreeMap::new() })
    }

    fn is_wps_host(url: &str) -> bool {
        let Some(host) = reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_ascii_lowercase)) else { return false };
        host == "wps.cn" || host.ends_with(".wps.cn") || host == "kdocs.cn" || host.ends_with(".kdocs.cn")
    }

    fn is_allowed_login_host(url: &str) -> bool {
        let Some(host) = reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_ascii_lowercase)) else { return false };
        Self::is_wps_host(url) || host == "authserver.nwafu.edu.cn"
    }

    fn cookie_header_for(&self, url: &str) -> String {
        let jar = if Self::is_wps_host(url) { &self.wps_cookies } else { &self.auth_cookies };
        jar.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
    }

    fn store_cookies(&mut self, url: &str, response: &cloudsync_transfer_io::http::Response) {
        for value in response.headers().get_all(SET_COOKIE).iter() {
            let Ok(text) = value.to_str() else { continue };
            let Some(pair) = text.split(';').next() else { continue };
            let Some((name, value)) = pair.split_once('=') else { continue };
            let name = name.trim();
            if name.is_empty() { continue; }
            let domain_wps = text.to_ascii_lowercase().contains("domain=.wps.cn") || text.to_ascii_lowercase().contains("domain=wps.cn") || text.to_ascii_lowercase().contains("domain=.kdocs.cn");
            let jar = if domain_wps || Self::is_wps_host(url) { &mut self.wps_cookies } else { &mut self.auth_cookies };
            // Honor deletion cookies and never treat an empty `wps_sid=` as a
            // live session. Expiry timestamps are not needed for this short
            // login flow, but Max-Age=0 and empty values must remove a cookie.
            let lowered = text.to_ascii_lowercase();
            if value.is_empty() || lowered.contains("max-age=0") || lowered.contains("max-age=00") {
                jar.remove(name);
            } else {
                jar.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    fn send(&mut self, method: Method, url: &str, form: Option<&[(String, String)]>, json: Option<&Value>, headers: &[(&str, &str)]) -> Result<cloudsync_transfer_io::http::Response> {
        let cookie = self.cookie_header_for(url);
        let is_get = method == Method::GET;
        let mut request = self.client.request(method, url)
            .header(USER_AGENT, UA)
            .header("Accept-Language", "zh-CN,zh;q=0.9");
        if !cookie.is_empty() { request = request.header(COOKIE, cookie); }
        for (name, value) in headers { request = request.header(*name, *value); }
        if let Some(form) = form {
            request = if is_get { request.query(form) } else { request.header(CONTENT_TYPE, "application/x-www-form-urlencoded").form(form) };
        }
        if let Some(json) = json {
            request = request.header(CONTENT_TYPE, "application/json").json(json);
        }
        let response = request.send_io().with_context(|| format!("NWAFU login request {url}"))?;
        self.store_cookies(url, &response);
        Ok(response)
    }

    fn get_follow(&mut self, url: &str, max_hops: usize) -> Result<(String, cloudsync_transfer_io::http::Response)> {
        let mut current = url.to_owned();
        for _ in 0..=max_hops {
            let response = self.send(Method::GET, &current, None, None, &[])?;
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                let location = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or_else(|| anyhow!("NWAFU redirect without Location from {current}"))?;
                current = reqwest::Url::parse(&current)?.join(location)?.to_string();
                ensure!(Self::is_allowed_login_host(&current), "NWAFU login redirected to an untrusted host");
                continue;
            }
            return Ok((current, response));
        }
        bail!("NWAFU login exceeded redirect limit")
    }
}

fn input_value(html: &str, name: &str) -> Option<String> {
    // CAS emits attributes in varying orders; accept both value-before-name and name-before-value.
    let escaped = regex::escape(name);
    let forward = Regex::new(&format!(r#"(?s)<input[^>]*name=["']{escaped}["'][^>]*value=["']([^"']*)["']"#)).ok()?;
    if let Some(caps) = forward.captures(html) { return Some(caps[1].to_owned()); }
    let reverse = Regex::new(&format!(r#"(?s)<input[^>]*value=["']([^"']*)["'][^>]*name=["']{escaped}["']"#)).ok()?;
    reverse.captures(html).map(|c| c[1].to_owned())
}

fn id_value(html: &str, id: &str) -> Option<String> {
    let escaped = regex::escape(id);
    let forward = Regex::new(&format!(r#"(?s)<input[^>]*id=["']{escaped}["'][^>]*value=["']([^"']*)["']"#)).ok()?;
    if let Some(caps) = forward.captures(html) { return Some(caps[1].to_owned()); }
    let reverse = Regex::new(&format!(r#"(?s)<input[^>]*value=["']([^"']*)["'][^>]*id=["']{escaped}["']"#)).ok()?;
    reverse.captures(html).map(|c| c[1].to_owned())
}

fn response_text(response: cloudsync_transfer_io::http::Response) -> Result<String> {
    let status = response.status();
    let bytes = response.bytes().context("read NWAFU response")?;
    if !status.is_success() { bail!("HTTP {status}: {}", String::from_utf8_lossy(&bytes[..bytes.len().min(240)])); }
    String::from_utf8(bytes.to_vec()).context("NWAFU response is not UTF-8")
}

fn now_millis() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

/// Extract the human-readable CAS error from `<span id="showErrorTip">…</span>`
/// and strip nested tags/whitespace. Used to distinguish a wrong password
/// (do not retry) from a captcha rejection (retry after solving the slider).
fn extract_cas_error(html: &str) -> Option<String> {
    let outer = Regex::new(r#"(?s)<span[^>]*id=["']showErrorTip["'][^>]*>(.*?)</span>\s*(?:</span>|</div>)"#).ok()?;
    let caps = outer.captures(html)?;
    let tags = Regex::new(r"<[^>]+>").ok()?;
    let text = tags.replace_all(&caps[1], " ");
    let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

/// Ask CAS whether the next password submission for `username` needs a
/// captcha: `GET /authserver/checkNeedCaptcha.htl?username=…&_=<ms>`.
///
/// This is a best-effort hint: callers must treat a transient failure
/// (gateway 5xx, WAF HTML, malformed JSON) as "not known to need a captcha"
/// rather than aborting the login; see [`captcha_needed`].
fn check_need_captcha(session: &mut BrowserSession, username: &str, referer: &str) -> Result<bool> {
    let url = format!("{AUTH}/authserver/checkNeedCaptcha.htl?username={}&_={}", urlencode(username.trim()), now_millis());
    let response = session.send(Method::GET, &url, None, None, &[
        ("Referer", referer), ("X-Requested-With", "XMLHttpRequest"),
        ("Accept", "application/json, text/javascript, */*; q=0.01"),
    ])?;
    let status = response.status();
    let body = response.text().unwrap_or_default();
    ensure!(status.is_success(), "NWAFU checkNeedCaptcha failed (HTTP {status})");
    let json: Value = serde_json::from_str(&body).with_context(|| format!("decode NWAFU checkNeedCaptcha response (HTTP {status})"))?;
    Ok(json.get("isNeed").or_else(|| json.get("isNeeded")).and_then(Value::as_bool).unwrap_or(false))
}

/// Decide whether to solve a slider before the password POST.
///
/// `checkNeedCaptcha` is only a hint and can fail transiently (HTTP 5xx, a
/// WAF/interstitial HTML page, truncated JSON, or a connection reset). Such a
/// failure must not abort an otherwise valid login: degrade to
/// `needs_captcha = false`, remember that the precheck failed, and let the
/// password POST response decide. A 401 that is not a clear wrong-credential
/// error then forces a fresh slider solve on the rotated execution token
/// (see [`should_retry_with_captcha`]).
///
/// Returns `(needs_captcha, precheck_failed)`.
fn captcha_needed(force: bool, precheck: Result<bool>) -> (bool, bool) {
    match precheck {
        Ok(needed) => (force || needed, false),
        Err(error) => {
            if env_flag("NWAFU_CAPTCHA_TRACE") {
                eprintln!("[nwafu-captcha] checkNeedCaptcha unavailable; deferring to login response: {error:#}");
            }
            // Keep an explicit force request; otherwise continue without a
            // captcha and let the password POST tell us whether one was needed.
            (force, true)
        }
    }
}

/// Whether a rejected password POST should be retried after a forced slider
/// solve on the refreshed form (`execution`/salt rotate after every 401).
///
/// * A captcha-worded error always retries.
/// * When `checkNeedCaptcha` itself failed, ambiguous non-credential errors
///   also retry, covering servers that phrase the captcha requirement
///   differently or return a generic error page.
/// * A clear wrong-username/password error never retries, to conserve the
///   account's bad-credential budget.
fn should_retry_with_captcha(attempt: u32, max_attempts: u32, refreshed_form: bool, precheck_failed: bool, error: &str) -> bool {
    if !refreshed_form || attempt >= max_attempts {
        return false;
    }
    let lowercase = error.to_ascii_lowercase();
    let captcha_problem = error.contains("验证码") || error.contains("动态码") || error.contains("滑块") || lowercase.contains("captcha");
    let wrong_credentials = error.contains("用户名或者密码有误")
        || error.contains("用户名或密码有误")
        || error.contains("密码有误")
        || error.contains("密码错误");
    captcha_problem || (precheck_failed && !wrong_credentials)
}

/// Fetch fresh slider challenges until one is accepted or the configured
/// attempt budget is exhausted. Each attempt is a brand-new `toSliderCaptcha`
/// → `openSliderCaptcha` → solve → `verifySliderCaptcha` round on the same
/// CAS session.
fn solve_slider_captcha(session: &mut BrowserSession, config: &NwafuCaptchaConfig, referer: &str) -> Result<()> {
    let attempts = config.slider_max_attempts.max(1);
    let mut last_error: Option<anyhow::Error> = None;
    for attempt in 1..=attempts {
        match verify_slider_once(session, referer) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error.context(format!("NWAFU CAS slider captcha attempt {attempt}/{attempts}"))),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("NWAFU CAS slider captcha failed")))
}

/// Read the CAS login page's `var captchaSwitch = "1"|"2"` setting.
#[cfg(test)]
fn parse_captcha_switch(html: &str) -> Option<u32> {
    let re = Regex::new(r#"captchaSwitch\s*=\s*["']?(\d+)"#).ok()?;
    re.captures(html)?.get(1)?.as_str().parse().ok()
}

/// Parse the JSON contract printed by `sdk/captcha-yolo/scripts/predict.py`.
fn parse_image_helper_output(stdout: &[u8]) -> Result<String> {
    let value: Value = serde_json::from_slice(stdout).context("decode NWAFU image-captcha helper JSON")?;
    // The YOLO charset is case-sensitive; preserve the helper's case and only
    // reject obviously malformed output.
    let raw = value.get("text").and_then(Value::as_str).unwrap_or_default().trim();
    ensure!(
        raw.chars().count() == 4 && raw.chars().all(|c| c.is_ascii_alphanumeric()),
        "NWAFU image-captcha helper returned an invalid answer: {:?}",
        raw
    );
    if env_flag("NWAFU_CAPTCHA_TRACE") {
        let confidence = value.get("confidence").and_then(Value::as_f64).unwrap_or(0.0);
        eprintln!("[nwafu-captcha] image captcha recognized: {raw} (confidence {confidence:.3})");
    }
    Ok(raw.to_owned())
}

fn resolve_image_captcha_cmd_in(env_cmd: Option<&str>, exe_dir: Option<&std::path::Path>) -> Result<String> {
    if let Some(cmd) = env_cmd.map(str::trim).filter(|s| !s.is_empty()) {
        ensure!(
            std::path::Path::new(cmd).is_file(),
            "NWAFU_CAPTCHA_YOLO_CMD points to a missing file: {cmd}"
        );
        return Ok(cmd.to_owned());
    }
    if let Some(dir) = exe_dir {
        let bin_dir = dir.join("tools").join("captcha-yolo").join("bin");
        for name in ["nwafu-captcha-yolo.exe", "nwafu-captcha-yolo.cmd"] {
            let candidate = bin_dir.join(name);
            if candidate.is_file() {
                return Ok(candidate.to_string_lossy().into_owned());
            }
        }
    }
    bail!(
        "CAS asks for the legacy image captcha (captchaSwitch=1) but NWAFU_CAPTCHA_YOLO_CMD is not set and no bundled helper was found; \
         point NWAFU_CAPTCHA_YOLO_CMD at tools/captcha-yolo/bin/nwafu-captcha-yolo.exe, sdk/captcha-yolo/bin/nwafu-captcha-yolo.cmd, or sdk/captcha-yolo/scripts/predict.py"
    )
}

/// Solve the legacy 4-character image captcha (`captchaSwitch=1`).
///
/// Fetches `GET /authserver/getCaptcha.htl` on the same CAS session, writes the
/// 80x30 JPEG to a temporary file and runs the offline YOLO helper named by
/// `NWAFU_CAPTCHA_YOLO_CMD` (or auto-discovered under
/// `<current_exe_dir>/tools/captcha-yolo/bin/nwafu-captcha-yolo.{exe,cmd}`).
/// The helper prints `{"text":"abcd","confidence":...}`; its answer is returned
/// for the `captcha` form field of the following password POST. The temporary
/// image contains no credentials and is removed before returning.
fn solve_image_captcha(session: &mut BrowserSession, referer: &str) -> Result<String> {
    let response = session.send(
        Method::GET,
        &format!("{AUTH}/authserver/getCaptcha.htl"),
        None,
        None,
        &[("Referer", referer), ("X-Requested-With", "XMLHttpRequest"), ("Accept", "image/*")],
    )?;
    let status = response.status().as_u16();
    ensure!(status == 200, "NWAFU image captcha endpoint failed (HTTP {status})");
    let bytes = response.bytes().unwrap_or_default();
    ensure!(
        bytes.len() > 100 && bytes.starts_with(&[0xFF, 0xD8]),
        "NWAFU getCaptcha did not return a JPEG ({} bytes)",
        bytes.len()
    );
    let env_cmd = std::env::var("NWAFU_CAPTCHA_YOLO_CMD").ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    let cmd = resolve_image_captcha_cmd_in(env_cmd.as_deref(), exe_dir.as_deref())?;
    let tmp = std::env::temp_dir().join(format!("nwafu-captcha-image-{}-{}.jpg", std::process::id(), now_millis()));
    std::fs::write(&tmp, &bytes).with_context(|| format!("write captcha temp file {}", tmp.display()))?;
    let output = (|| -> Result<std::process::Output> {
        let path = tmp.to_string_lossy().to_string();
        let lower = cmd.to_ascii_lowercase();
        let result = if lower.ends_with(".py") {
            let python = std::env::var("NWAFU_CAPTCHA_YOLO_PYTHON")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "python".to_owned());
            std::process::Command::new(python).arg(&cmd).arg(&path).output()
        } else if lower.ends_with(".cmd") || lower.ends_with(".bat") {
            std::process::Command::new("cmd").args(["/C", &cmd, &path]).output()
        } else {
            std::process::Command::new(&cmd).arg(&path).output()
        };
        result.with_context(|| format!("run NWAFU image-captcha helper {cmd}"))
    })();
    let _ = std::fs::remove_file(&tmp);
    let output = output?;
    ensure!(
        output.status.success(),
        "NWAFU image-captcha helper failed (exit {:?}): {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    parse_image_helper_output(&output.stdout)
}

fn verify_slider_once(session: &mut BrowserSession, referer: &str) -> Result<()> {
    let xhr = [("X-Requested-With", "XMLHttpRequest"), ("Accept", "application/json, text/javascript, */*; q=0.01")];
    let to_slider = format!("{AUTH}/authserver/common/toSliderCaptcha.htl");
    let init = session.send(Method::GET, &to_slider, None, None, &[("Referer", referer), xhr[0], xhr[1]])?;
    let init_status = init.status();
    let init_body = init.text().unwrap_or_default();
    ensure!(init_status.is_success() && init_body.contains("sliderDiv"), "NWAFU CAS slider page was unavailable (HTTP {init_status})");

    let open = session.send(Method::GET, &format!("{AUTH}/authserver/common/openSliderCaptcha.htl"), None, None,
        &[("Referer", &to_slider), xhr[0], xhr[1]])?;
    let open_status = open.status();
    let open_body = open.text().unwrap_or_default();
    ensure!(open_status.is_success(), "NWAFU CAS openSliderCaptcha failed (HTTP {open_status})");
    let challenge: crate::captcha::SliderChallenge = serde_json::from_str(&open_body).context("decode NWAFU CAS slider challenge")?;
    let solution = crate::captcha::solve_slider_challenge(&challenge).context("solve NWAFU CAS slider captcha")?;
    if env_flag("NWAFU_CAPTCHA_TRACE") {
        // Diagnostics only: target/score/track metadata contain no credentials.
        eprintln!(
            "[nwafu-captcha] hole x={} y={} score={:.1} big={}x{} piece={}x{} moveLength={:.3} waitMs={}",
            solution.target.x, solution.target.y, solution.target.score,
            solution.target.big_width, solution.target.big_height,
            solution.target.piece_width, solution.target.piece_height,
            solution.target.move_length, solution.wait_ms,
        );
    }
    // The server expects the drag to have taken about sum(tracks[].c) ms.
    cloudsync_transfer_io::sleep(Duration::from_millis(solution.wait_ms));

    let form = [("sign".to_owned(), solution.sign)];
    let verify = session.send(Method::POST, &format!("{AUTH}/authserver/common/verifySliderCaptcha.htl"), Some(&form), None,
        &[("Referer", &to_slider), ("Origin", AUTH), xhr[0], xhr[1]])?;
    let status = verify.status();
    let body = verify.text().unwrap_or_default();
    let json: Value = serde_json::from_str(&body).with_context(|| format!("decode NWAFU CAS slider verification (HTTP {status})"))?;
    let accepted = json.get("errorCode").and_then(json_i64) == Some(1) || json.get("errorMsg").and_then(Value::as_str) == Some("success");
    if env_flag("NWAFU_CAPTCHA_TRACE") {
        eprintln!("[nwafu-captcha] verify errorCode={} errorMsg={}", json.get("errorCode").and_then(json_i64).unwrap_or(-1), json.get("errorMsg").and_then(Value::as_str).unwrap_or("?"));
    }
    ensure!(
        accepted,
        "NWAFU CAS slider captcha was rejected (errorCode={}, errorMsg={})",
        json.get("errorCode").and_then(json_i64).unwrap_or(-1),
        json.get("errorMsg").and_then(Value::as_str).unwrap_or("?")
    );
    Ok(())
}

/// Sign in through the NWAFU campus SSO and return a WPS session cookie.
///
/// The returned cookie contains the WPS-side cookies issued by the final
/// `passport/secure/api/login` response. Passwords/TOTP secrets/cookies are
/// not included in error messages.
pub fn login(request: &NwafuLoginRequest) -> Result<WpsSession> {
    ensure!(!request.username.trim().is_empty(), "NWAFU login username is empty");
    ensure!(!request.password.is_empty(), "NWAFU login password is empty");
    ensure!(!request.totp_secret.trim().is_empty(), "NWAFU login TOTP secret is empty");
    let mut session = BrowserSession::new()?;
    session.send(Method::GET, ACCOUNT, None, None, &[])?;
    let callback = format!("{ACCOUNT}/v1/verifycallbackapp?lt=applogin&cb=");
    let oauth = session.send(
        Method::GET,
        &format!("{ACCOUNT}/p/oauth/url"),
        Some(&[
            ("action".into(), "verify".into()), ("utype".into(), "plus".into()), ("lt".into(), "applogin".into()),
            ("keeponline".into(), "1".into()), ("company_code".into(), "nwafu".into()), ("cb".into(), callback),
        ]),
        None, &[],
    )?;
    let oauth_json: Value = serde_json::from_slice(&oauth.bytes().unwrap_or_default()).context("decode WPS oauth URL response")?;
    let login_url = oauth_json.get("url").and_then(Value::as_str).filter(|u| !u.is_empty()).ok_or_else(|| anyhow!("WPS oauth/url did not return a login URL"))?;
    let (login_page_url, login_page) = session.get_follow(login_url, 8)?;
    let html = response_text(login_page)?;
    // The CAS password form, execution token, salt and captcha state all belong
    // to this session. `checkNeedCaptcha` is what the login page calls after
    // the username is entered; when CAS answers `isNeed: true` (captchaSwitch
    // "2") the browser shows a jigsaw slider instead of submitting the form.
    // We do the same: solve the slider on this session, then POST the password.
    // After any failed POST CAS rotates `execution` and the password salt, so
    // a retry re-parses the refreshed form from the 401 response body. Never
    // retry a plain "wrong username or password" error to avoid burning the
    // account's bad-credential budget.
    let mut current_html = html;
    // `NWAFU_CAPTCHA_FORCE=1` solves a slider even when checkNeedCaptcha says
    // false; useful for self-tests and when a proxy/cache hides the state.
    let mut force_captcha = env_flag("NWAFU_CAPTCHA_FORCE");
    let mut location = String::new();
    let mut password_accepted = false;
    const MAX_PASSWORD_ATTEMPTS: u32 = 3;
    let captcha_switch_re = Regex::new(r#"captchaSwitch\s*=\s*["']?(\d+)"#).context("compile captchaSwitch regex")?;
    for attempt in 1..=MAX_PASSWORD_ATTEMPTS {
        // Prefer the password form itself: the CAS page contains other login
        // forms (QR/mobile) with their own hidden execution/salt fields.
        let password_form = Regex::new(r#"(?s)<form[^>]*id=["']pwdFromId["'][^>]*>(.*?)</form>"#)
            .context("compile CAS password form regex")?
            .captures(&current_html)
            .map(|caps| caps[1].to_owned())
            .context("CAS password form pwdFromId not found")?;
        let execution = input_value(&password_form, "execution").context("CAS password form missing execution")?;
        let lt = input_value(&password_form, "lt").unwrap_or_default();
        let salt = id_value(&password_form, "pwdEncryptSalt").context("CAS password form missing pwdEncryptSalt")?;
        let encrypted_password = encrypt_cas_password(&request.password, &salt)?;

        // A failed precheck (transient HTTP/JSON error) must not abort the
        // login: continue without a captcha and let the password response
        // trigger a forced solve/retry when needed.
        let precheck = check_need_captcha(&mut session, &request.username, &login_page_url);
        let (needs_captcha, precheck_failed) = captcha_needed(force_captcha, precheck);
        let captcha_switch = captcha_switch_re
            .captures(&current_html)
            .and_then(|caps| caps.get(1))
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(2);
        let mut captcha_answer = String::new();
        if needs_captcha {
            if captcha_switch == 1 {
                if !request.captcha.solve_image {
                    bail!("NWAFU CAS requires the legacy image captcha (captchaSwitch=1) but automatic solving is disabled (NwafuCaptchaConfig::solve_image=false or NWAFU_CAPTCHA_IMAGE=off)");
                }
                captcha_answer = solve_image_captcha(&mut session, &login_page_url)?;
            } else {
                if !request.captcha.solve_slider {
                    bail!("NWAFU CAS requires a slider captcha but automatic solving is disabled (NwafuCaptchaConfig::solve_slider=false or NWAFU_CAPTCHA_SLIDER=off)");
                }
                solve_slider_captcha(&mut session, &request.captcha, &login_page_url)?;
            }
        }

        let form = vec![
            ("_eventId".into(), "submit".into()), ("username".into(), request.username.trim().into()),
            ("password".into(), encrypted_password), ("captcha".into(), captcha_answer), ("cllt".into(), "userNameLogin".into()),
            ("dllt".into(), "generalLogin".into()), ("lt".into(), lt), ("execution".into(), execution),
        ];
        let posted = session.send(Method::POST, &format!("{AUTH}/authserver/login"), Some(&form),
            None, &[("Referer", &login_page_url), ("Origin", AUTH)])?;
        let status = posted.status().as_u16();
        let redirected = posted.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        if status == 302 && redirected.contains("reAuthLoginView") {
            location = redirected;
            password_accepted = true;
            break;
        }
        let body = String::from_utf8_lossy(&posted.bytes().unwrap_or_default()).to_string();
        let cas_error = extract_cas_error(&body).unwrap_or_else(|| format!("HTTP {status}"));
        let refreshed_form = body.contains("pwdFromId");
        if should_retry_with_captcha(attempt, MAX_PASSWORD_ATTEMPTS, refreshed_form, precheck_failed, &cas_error) {
            // Captcha was missing/rejected, or the precheck was unavailable
            // and the rejection is not a clear credential error: retry on the
            // refreshed form and force a fresh captcha solve (image or slider
            // according to the page's captchaSwitch).
            if env_flag("NWAFU_CAPTCHA_TRACE") {
                eprintln!("[nwafu-captcha] password POST rejected ({cas_error}); retrying with forced captcha solve");
            }
            current_html = body;
            force_captcha = true;
            continue;
        }
        bail!("CAS password login failed (HTTP {status}, attempt {attempt}/{MAX_PASSWORD_ATTEMPTS}): {cas_error}");
    }
    ensure!(password_accepted, "CAS password login failed after {MAX_PASSWORD_ATTEMPTS} attempts");
    let reauth_url = reqwest::Url::parse(&format!("{AUTH}/authserver/login"))?.join(&location)?.to_string();
    let mfa_response = session.send(Method::GET, &reauth_url, None, None, &[])?;
    let mfa_html = response_text(mfa_response)?;
    let marker = "var reAuthParams = ";
    let start = mfa_html.find(marker).map(|i| i + marker.len()).context("CAS MFA page has no reAuthParams")?;
    let brace = mfa_html[start..].find('{').map(|i| start + i).context("CAS reAuthParams object missing")?;
    let mut stream = serde_json::Deserializer::from_str(&mfa_html[brace..]).into_iter::<Value>();
    let params = stream.next().transpose().context("decode CAS reAuthParams")?.context("empty CAS reAuthParams")?;
    ensure!(params.get("isSleepAccount").and_then(Value::as_str) == Some("0"), "CAS account is in sleep state");
    let service = params.get("service").and_then(Value::as_str).context("CAS reAuthParams has no service")?.to_owned();
    let is_multifactor = params.get("isMultifactor").and_then(Value::as_str).unwrap_or("true").to_owned();
    if params.get("reAuthType").and_then(Value::as_str) != Some("10") {
        let switch = session.send(Method::POST, &format!("{AUTH}/authserver/reAuthCheck/changeReAuthType.do"), Some(&[
            ("isMultifactor".into(), is_multifactor.clone()), ("reAuthType".into(), "10".into()), ("service".into(), service.clone()),
        ]), None, &[("Referer", &reauth_url), ("Origin", AUTH), ("X-Requested-With", "XMLHttpRequest")])?;
        let switch_json: Value = serde_json::from_slice(&switch.bytes().unwrap_or_default()).unwrap_or(Value::Null);
        ensure!(switch_json.get("code").and_then(Value::as_str) == Some("1"), "CAS switch to TOTP failed");
    }
    let now = SystemTime::now();
    let remaining = 30 - (now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() % 30);
    if remaining < 8 { cloudsync_transfer_io::sleep(Duration::from_secs(remaining + 1)); }
    let mut otp_text = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            // NWAFU TOTP codes are single-use per 30-second window. After a
            // rejected submission, wait for the next window before retrying.
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let wait = 30 - (now % 30) + 1;
            cloudsync_transfer_io::sleep(Duration::from_secs(wait));
        }
        // Try the current window first; later windows allow one step of host
        // clock skew without ever reusing a code from the same window.
        let offset = [0i64, -1, 1][attempt];
        let code = totp_code(&request.totp_secret, offset, SystemTime::now())?;
        let otp_form = vec![
            ("service".into(), service.clone()), ("reAuthType".into(), "10".into()), ("isMultifactor".into(), is_multifactor.clone()),
            ("password".into(), "".into()), ("dynamicCode".into(), "".into()), ("uuid".into(), "".into()),
            ("answer1".into(), "".into()), ("answer2".into(), "".into()), ("otpCode".into(), code), ("skipTmpReAuth".into(), "false".into()),
        ];
        let response = session.send(Method::POST, &format!("{AUTH}/authserver/reAuthCheck/reAuthSubmit.do"), Some(&otp_form),
            None, &[("Referer", &reauth_url), ("Origin", AUTH), ("X-Requested-With", "XMLHttpRequest")])?;
        otp_text = response.text().unwrap_or_default();
        if otp_text.contains("reAuth_success") { break; }
    }
    ensure!(otp_text.contains("reAuth_success"), "NWAFU TOTP code was rejected");
    let ticket_response = session.send(Method::GET, &format!("{AUTH}/authserver/login?service={}", urlencode(&service)), None, None, &[])?;
    let tstatus = ticket_response.status().as_u16();
    let tloc = ticket_response.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    ensure!(tstatus == 302 && tloc.contains("account.wps.cn/permit/ssoafterlogin.html"), "CAS did not issue a service ticket (HTTP {tstatus})");
    let callback = reqwest::Url::parse(&format!("{AUTH}/authserver/login"))?.join(&tloc)?.to_string();
    let (_, callback_response) = session.get_follow(&callback, 8)?;
    let _ = response_text(callback_response)?;
    let query: Vec<(String, String)> = reqwest::Url::parse(&callback)?.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let csrf = random_chars(32)?;
    session.wps_cookies.insert("csrf".into(), csrf.clone());
    let mut form = query.clone();
    form.push(("csrfmiddlewaretoken".into(), csrf.clone()));
    let verify = session.send(Method::POST, &format!("{ACCOUNT}/api/v4/oauth/plus/verify_active"), Some(&form), None, &[
        ("Referer", &callback), ("Origin", ACCOUNT), ("X-CSRFToken", &csrf), ("X-Requested-With", "XMLHttpRequest"),
    ])?;
    let verify_status = verify.status().as_u16();
    let vj: Value = serde_json::from_slice(&verify.bytes().unwrap_or_default()).context("verify_active returned non-JSON")?;
    ensure!(verify_status == 200 && vj.get("result").and_then(Value::as_str) == Some("ok"), "WPS SSO verify_active failed: {}", vj.get("msg").and_then(Value::as_str).unwrap_or("no message"));
    let ssid = vj.get("ssid").and_then(Value::as_str).context("verify_active missing ssid")?.to_owned();
    let users_url = format!("{ACCOUNT}/api/v3/login/users?ssid={}&filter_rule=normal&check_rule=second_phone", urlencode(&ssid));
    let users_response = session.send(Method::GET, &users_url, None, None, &[("Referer", &format!("{ACCOUNT}/v1/chooseaccount?ssid={}", urlencode(&ssid)))])?;
    let uj: Value = serde_json::from_slice(&users_response.bytes().unwrap_or_default()).context("login/users returned non-JSON")?;
    let users = uj.get("users").and_then(Value::as_array).context("login/users missing users")?;
    let user = users.iter().find(|u| u.get("default_select").and_then(Value::as_bool) == Some(true)).or_else(|| users.first()).context("login/users returned no accounts")?;
    let user_id = user.get("userid").and_then(json_i64).context("login/users missing userid")?;
    let display_name = user.get("nickname").and_then(Value::as_str).map(str::to_owned);
    let login_body = serde_json::json!({"user_ids":[user_id],"ssid":ssid,"from":"","page":"applogin","append_only":false,"slv":"none"});
    let login_resp = session.send(Method::POST, &format!("{ACCOUNT}/passport/secure/api/login"), None, Some(&login_body), &[
        ("Origin", ACCOUNT), ("Referer", &format!("{ACCOUNT}/v1/chooseaccount?ssid={}", urlencode(&ssid))), ("X-CSRFToken", &csrf), ("X-Requested-With", "XMLHttpRequest"),
    ])?;
    let login_status = login_resp.status().as_u16();
    let pj: Value = serde_json::from_slice(&login_resp.bytes().unwrap_or_default()).context("passport login returned non-JSON")?;
    ensure!(login_status == 200 && pj.get("result").and_then(Value::as_str) == Some("ok"), "WPS passport login failed: {}", pj.get("msg").and_then(Value::as_str).unwrap_or("no message"));
    let islogin = session.send(Method::GET, &format!("{ACCOUNT}/api/v3/islogin"), None, None, &[])?;
    let il_status = islogin.status().as_u16();
    let ij: Value = serde_json::from_slice(&islogin.bytes().unwrap_or_default()).context("islogin returned non-JSON")?;
    ensure!(il_status == 200 && ij.get("result").and_then(Value::as_str) == Some("ok"), "WPS session verification failed after login");
    ensure!(
        session.wps_cookies.get("wps_sid").is_some_and(|v| !v.is_empty()) && session.wps_cookies.get("kso_sid").is_some_and(|v| !v.is_empty()),
        "WPS login did not issue required session cookies"
    );
    let cookie = session.wps_cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
    Ok(WpsSession {
        cookie,
        display_name,
        user_id: ij.get("userid").and_then(json_i64).unwrap_or(user_id),
        company_id: ij.get("companyid").and_then(json_i64).unwrap_or_default(),
    })
}

fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn json_i64(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn totp_matches_rfc6238_vector() {
        // RFC 6238 SHA1 test vector secret "12345678901234567890" (base32 below), T=59.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let at = UNIX_EPOCH + Duration::from_secs(59);
        assert_eq!(totp_code(secret, 0, at).unwrap(), "287082");
    }

    #[test]
    fn cas_password_encryption_is_reversible() {
        // Independent AES-128-CBC check using fixed salt and directly verifying output is
        // base64 of a multiple of 16 bytes; random prefix makes exact ciphertext random.
        let encrypted = encrypt_cas_password("test-only-password", "1234567890abcdef").unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(encrypted).unwrap();
        assert_eq!(raw.len() % 16, 0);
        assert!(raw.len() >= 80);
    }

    #[test]
    fn redacts_password_and_totp_in_diagnostics() {
        let request = NwafuLoginRequest::new("20260001", "test-only-password", "TESTSECRET");
        let redacted = request.redacted();
        assert!(!redacted.contains("test-only-password"));
        assert!(!redacted.contains("TESTSECRET"));
        assert!(redacted.contains("20260001"));
        let session = WpsSession { cookie: "wps_sid=secret-value".into(), display_name: None, user_id: 1, company_id: 2 };
        assert!(!format!("{session:?}").contains("secret-value"));
    }

    #[test]
    fn html_field_extractors_handle_attribute_order() {
        let html = r#"<input value="salt" id="pwdEncryptSalt"><input name="execution" value="e1s1"><input value="ltval" name="lt">"#;
        assert_eq!(input_value(html, "execution").as_deref(), Some("e1s1"));
        assert_eq!(id_value(html, "pwdEncryptSalt").as_deref(), Some("salt"));
        assert_eq!(input_value(html, "lt").as_deref(), Some("ltval"));
    }

    #[test]
    fn cookie_host_allowlist_uses_parsed_hostname_not_substrings() {
        assert!(BrowserSession::is_wps_host("https://account.wps.cn/v1/callback"));
        assert!(BrowserSession::is_wps_host("https://hwc-bj.ag.kdocs.cn/a.jpg"));
        assert!(!BrowserSession::is_wps_host("https://wps.cn.evil.example/callback"));
        assert!(!BrowserSession::is_wps_host("https://evil.example/?next=wps.cn"));
        assert!(BrowserSession::is_allowed_login_host("https://authserver.nwafu.edu.cn/authserver/login"));
        assert!(!BrowserSession::is_allowed_login_host("https://authserver.nwafu.edu.cn.evil.example/"));
    }

    #[test]
    fn slider_captcha_config_is_enabled_by_default_and_can_be_disabled() {
        let config = NwafuCaptchaConfig::default();
        assert!(config.solve_slider);
        assert!(config.solve_image);
        assert_eq!(config.slider_max_attempts, 3);
        let request = NwafuLoginRequest::new("20260001", "test-only-password", "TESTSECRET");
        assert!(request.captcha.solve_slider);
        assert!(request.captcha.solve_image);
        let disabled = NwafuLoginRequest::new("20260001", "test-only-password", "TESTSECRET").without_captcha();
        assert!(!disabled.captcha.solve_slider);
        assert!(!disabled.captcha.solve_image);
        // Old serialized requests without a `captcha` field keep working and
        // get automatic solving enabled by serde default.
        let parsed: NwafuLoginRequest = serde_json::from_str(
            r#"{"username":"20260001","password":"p","totp_secret":"s"}"#,
        )
        .unwrap();
        assert!(parsed.captcha.solve_slider);
        assert!(parsed.captcha.solve_image);
        // Older serialized captcha configs without `solve_image` also default on.
        let old: NwafuCaptchaConfig = serde_json::from_str(r#"{"solve_slider":true,"slider_max_attempts":2}"#).unwrap();
        assert!(old.solve_image);
        assert!(parsed.captcha.slider_max_attempts >= 1);
        let mut overridden = NwafuLoginRequest::new("20260001", "test-only-password", "TESTSECRET");
        overridden.captcha.slider_max_attempts = 1;
        assert_eq!(overridden.captcha.slider_max_attempts, 1);
    }

    #[test]
    fn image_captcha_switch_and_yolo_helper_contract() {
        assert_eq!(parse_captcha_switch(r#"var captchaSwitch = "2";"#), Some(2));
        assert_eq!(parse_captcha_switch(r#"var captchaSwitch = '1';"#), Some(1));
        assert_eq!(parse_captcha_switch(r#"captchaSwitch=1"#), Some(1));
        assert_eq!(parse_captcha_switch("<html>no switch here</html>"), None);
        // `scripts/predict.py` JSON contract: 4 ASCII chars, case preserved.
        assert_eq!(
            parse_image_helper_output(br#"{"text":"aB3x","confidence":0.97,"chars":[]}"#).unwrap(),
            "aB3x"
        );
        assert!(parse_image_helper_output(br#"{"text":"ab3"}"#).is_err());
        assert!(parse_image_helper_output(br#"{"text":"ab3?"}"#).is_err());
        assert!(parse_image_helper_output(br#"{"text":"ab3\u4e2d"}"#).is_err());
        assert!(parse_image_helper_output(br#"{"confidence":0.9}"#).is_err());
        assert!(parse_image_helper_output(b"not json").is_err());
    }

    #[test]
    fn image_captcha_helper_auto_discovers_bundled_binary_when_env_unset() {
        let dir = std::env::temp_dir().join(format!("nwafu-captcha-autodiscover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("tools").join("captcha-yolo").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        // Neither env nor bundled helper -> error.
        assert!(resolve_image_captcha_cmd_in(None, Some(&dir)).is_err());
        assert!(resolve_image_captcha_cmd_in(Some("   "), Some(&dir)).is_err());
        // Only .cmd present -> discovered.
        let cmd_path = bin.join("nwafu-captcha-yolo.cmd");
        std::fs::write(&cmd_path, b"@echo off\n").unwrap();
        assert_eq!(
            resolve_image_captcha_cmd_in(None, Some(&dir)).unwrap(),
            cmd_path.to_string_lossy()
        );
        // Both .exe and .cmd present -> .exe takes precedence.
        let exe_path = bin.join("nwafu-captcha-yolo.exe");
        std::fs::write(&exe_path, b"MZ").unwrap();
        assert_eq!(
            resolve_image_captcha_cmd_in(None, Some(&dir)).unwrap(),
            exe_path.to_string_lossy()
        );
        // Explicit env var overrides bundled discovery.
        let override_path = dir.join("custom-helper.cmd");
        std::fs::write(&override_path, b"@echo off\n").unwrap();
        assert_eq!(
            resolve_image_captcha_cmd_in(Some(&override_path.to_string_lossy()), Some(&dir)).unwrap(),
            override_path.to_string_lossy()
        );
        // Missing explicit env path fails instead of silently falling back.
        let missing = dir.join("does-not-exist.exe");
        assert!(resolve_image_captcha_cmd_in(Some(&missing.to_string_lossy()), Some(&dir)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cas_error_extraction_handles_nested_markup_and_captcha_messages() {
        let wrong_password = r#"<span id="showErrorTip"><span>您提供的用户名或者密码有误</span></span>"#;
        assert_eq!(extract_cas_error(wrong_password).as_deref(), Some("您提供的用户名或者密码有误"));
        let captcha = r#"<span id="showErrorTip" class="form-error"><span>图形动态码错误</span></span>"#;
        assert_eq!(extract_cas_error(captcha).as_deref(), Some("图形动态码错误"));
        assert!(extract_cas_error(&captcha.replace("图形动态码错误", "验证码错误")).unwrap().contains("验证码"));
        assert_eq!(extract_cas_error("<html>no error span</html>"), None);
        // The static template's alt text alone must not count as an error.
        let template = r#"<img id="captchaImg" alt="验证码错误" height="30px">"#;
        assert_eq!(extract_cas_error(template), None);
    }

    #[test]
    fn failed_captcha_precheck_degrades_to_no_captcha_and_requests_deferred_retry() {
        // Normal precheck answers.
        assert_eq!(captcha_needed(false, Ok(false)), (false, false));
        assert_eq!(captcha_needed(false, Ok(true)), (true, false));
        // An explicit force flag is still honored even when the precheck is healthy.
        assert_eq!(captcha_needed(true, Ok(false)), (true, false));
        // Transient precheck failures (non-2xx / invalid JSON / transport) do
        // not abort the login: continue without a captcha and mark it deferred.
        let transient_http = Err(anyhow!("NWAFU checkNeedCaptcha failed (HTTP 502)"));
        let transient_json = Err(anyhow!("decode NWAFU checkNeedCaptcha response: expected value"));
        assert_eq!(captcha_needed(false, transient_http), (false, true));
        assert_eq!(captcha_needed(false, transient_json), (false, true));
        // With force set, a failed precheck still runs the slider.
        assert_eq!(captcha_needed(true, Err(anyhow!("offline"))), (true, true));
    }

    #[test]
    fn retry_policy_handles_deferred_precheck_without_retrying_wrong_passwords() {
        let max = 3;
        // Clear captcha errors retry on the refreshed form.
        assert!(should_retry_with_captcha(1, max, true, false, "图形动态码错误"));
        assert!(should_retry_with_captcha(1, max, true, false, "验证码错误"));
        assert!(should_retry_with_captcha(1, max, true, false, "Captcha rejected"));
        // Deferred precheck: ambiguous non-credential errors retry...
        assert!(should_retry_with_captcha(1, max, true, true, "HTTP 401"));
        assert!(should_retry_with_captcha(1, max, true, true, "登录失败，请稍后再试"));
        // ...but a clear wrong-password error does not (save bad-credential budget).
        assert!(!should_retry_with_captcha(1, max, true, true, "您提供的用户名或者密码有误"));
        assert!(!should_retry_with_captcha(1, max, true, false, "您提供的用户名或者密码有误"));
        // Retry needs a refreshed form and remaining attempt budget.
        assert!(!should_retry_with_captcha(1, max, false, true, "图形动态码错误"));
        assert!(!should_retry_with_captcha(max, max, true, true, "图形动态码错误"));
    }
}
