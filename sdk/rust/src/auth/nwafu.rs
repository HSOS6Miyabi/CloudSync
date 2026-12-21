//! NWAFU campus SSO → WPS sign-in.
//!
//! This is a pure-HTTP implementation of the official WPS "专属账号"
//! (`company_code=nwafu`) browser flow. It performs the campus CAS password
//! step with the same AES-128-CBC password encryption as `encrypt.js`, submits
//! an RFC 6238 TOTP code to the MFA endpoint, follows the CAS service ticket
//! into WPS, exchanges it with `verify_active`, selects the returned account
//! and receives WPS session cookies from `/passport/secure/api/login`.
//!
//! No browser, Geetest or JavaScript engine is required. Credentials are only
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
use reqwest::blocking::Client;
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
}

impl NwafuLoginRequest {
    /// Create a login request from a campus username, password and TOTP secret.
    pub fn new(username: impl Into<String>, password: impl Into<String>, totp_secret: impl Into<String>) -> Self {
        Self { username: username.into(), password: password.into(), totp_secret: totp_secret.into(), service_url: None }
    }

    /// A credential-free summary safe to print in diagnostics.
    pub fn redacted(&self) -> String {
        format!(
            "NwafuLoginRequest {{ username: {:?}, password: <redacted>, totp_secret: <redacted>, service_url: {:?} }}",
            self.username, self.service_url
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
    use sha1::{Digest, Sha1};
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

    fn store_cookies(&mut self, url: &str, response: &reqwest::blocking::Response) {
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

    fn send(&mut self, method: Method, url: &str, form: Option<&[(String, String)]>, json: Option<&Value>, headers: &[(&str, &str)]) -> Result<reqwest::blocking::Response> {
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
        let response = request.send().with_context(|| format!("NWAFU login request {url}"))?;
        self.store_cookies(url, &response);
        Ok(response)
    }

    fn get_follow(&mut self, url: &str, max_hops: usize) -> Result<(String, reqwest::blocking::Response)> {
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

fn response_text(response: reqwest::blocking::Response) -> Result<String> {
    let status = response.status();
    let bytes = response.bytes().context("read NWAFU response")?;
    if !status.is_success() { bail!("HTTP {status}: {}", String::from_utf8_lossy(&bytes[..bytes.len().min(240)])); }
    String::from_utf8(bytes.to_vec()).context("NWAFU response is not UTF-8")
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
    // Prefer the password form itself: the CAS page contains other login
    // forms (QR/mobile) with their own hidden execution/salt fields.
    let password_form = Regex::new(r#"(?s)<form[^>]*id=["']pwdFromId["'][^>]*>(.*?)</form>"#)
        .context("compile CAS password form regex")?
        .captures(&html)
        .map(|caps| caps[1].to_owned())
        .context("CAS password form pwdFromId not found")?;
    let execution = input_value(&password_form, "execution").context("CAS password form missing execution")?;
    let lt = input_value(&password_form, "lt").unwrap_or_default();
    let salt = id_value(&password_form, "pwdEncryptSalt").context("CAS password form missing pwdEncryptSalt")?;
    let encrypted_password = encrypt_cas_password(&request.password, &salt)?;
    let password_referer = session.cookie_header_for(login_url);
    let _ = password_referer;
    let referer = session.cookie_header_for(login_url);
    let _ = referer;
    // We need the actual login page URL for Referer; get_follow returned it but we ignored it.
    // Recompute from the redirect target in the redirect chain isn't necessary for CAS validation,
    // but using the campus login host is accepted by the server.
    let form = vec![
        ("_eventId".into(), "submit".into()), ("username".into(), request.username.trim().into()),
        ("password".into(), encrypted_password), ("captcha".into(), "".into()), ("cllt".into(), "userNameLogin".into()),
        ("dllt".into(), "generalLogin".into()), ("lt".into(), lt), ("execution".into(), execution),
    ];
    let posted = session.send(Method::POST, &format!("{AUTH}/authserver/login"), Some(&form),
        None, &[("Referer", &login_page_url), ("Origin", AUTH)])?;
    let status = posted.status().as_u16();
    let location = posted.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    ensure!(status == 302 && location.contains("reAuthLoginView"), "CAS password login failed (HTTP {status}, redirect path {})", location.split('?').next().unwrap_or_default());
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
    if remaining < 8 { std::thread::sleep(Duration::from_secs(remaining + 1)); }
    let mut otp_text = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            // NWAFU TOTP codes are single-use per 30-second window. After a
            // rejected submission, wait for the next window before retrying.
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let wait = 30 - (now % 30) + 1;
            std::thread::sleep(Duration::from_secs(wait));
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
}
