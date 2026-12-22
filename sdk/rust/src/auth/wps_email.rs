//! WPS native email/password sign-in through the bundled browser helper.
//!
//! WPS protects its native email/password login with a Geetest v4 slide whose
//! `w` token is produced by obfuscated browser JavaScript. The SDK therefore
//! treats the helper in `tools/wps-email-login/` as a credential source: it
//! receives [`WPS_EMAIL`](WpsEmailLoginRequest::email) and
//! [`WPS_PASSWORD`](WpsEmailLoginRequest::password) through the environment
//! (never argv), writes the raw `Cookie` header to a caller-private temporary
//! file (`--cookie-out`), and prints a single JSON summary on stdout. The
//! helper is either a packaged `wps-email-login.exe` (run directly) or the
//! Node.js `wps-email-login.mjs` entry point (run with `node`).
//!
//! [`WpsClient::from_config`](crate::WpsClient::from_config) resolves
//! `wps_email` / `wps_password` (inline options, environment-variable
//! references, or the `WPS_EMAIL` / `WPS_PASSWORD` environment fallback) and
//! calls [`login`] once when no reusable session exists. Failed `grant_token`
//! renewals and auth errors are recovered by calling the helper once more;
//! successful cookies are persisted to `wps-session.json` under a stable key
//! derived from the email address and account base. Passwords and cookie
//! values are never logged. Like the NWAFU flow, the helper is not invoked
//! repeatedly in a tight loop: one request attempts at most one full re-login.
//!
//! Configuration keys:
//!
//! | option | credential env reference | fallback env | meaning |
//! | --- | --- | --- | --- |
//! | `wps_email` | `credentials.wps_email` | `WPS_EMAIL` | WPS account email |
//! | `wps_password` | `credentials.wps_password` | `WPS_PASSWORD` | WPS password (secret) |
//! | `wps_email_helper` | `credentials.wps_email_helper` | `CLOUDSYNC_WPS_EMAIL_HELPER` | helper `.exe`/`.mjs`/`.js` path (optional) |
//! | `wps_email_headless` | `credentials.wps_email_headless` | `CLOUDSYNC_WPS_EMAIL_HEADLESS` | `false` passes `--headed` (default `true`) |
//! | `wps_email_timeout_secs` | `credentials.wps_email_timeout_secs` | `CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS` | process timeout, 5–900 s (default 240) |
//!
//! When the helper is not configured explicitly it is looked up as
//! `wps-email-login.exe` / `wps-email-login.mjs` beside the current executable,
//! in `tools/wps-email-login` relative to the executable directory and nearby
//! ancestors, and finally in the repository's `tools/wps-email-login`
//! directory. The current working directory is deliberately **not** searched:
//! the helper receives the plaintext `WPS_PASSWORD`, so a helper dropped into
//! an untrusted working directory must be selected explicitly via
//! `wps_email_helper` / `CLOUDSYNC_WPS_EMAIL_HELPER`. `CLOUDSYNC_NODE` may
//! point at a specific `node` executable.
//!
//! The helper needs Node.js 20+ and an installed Chrome or Edge for the `.mjs`
//! entry point; a packaged `.exe` is self-contained. It has no Python
//! requirement (the former Pillow/numpy CV step is implemented in pure
//! JavaScript). Diagnostics from the browser/CV solver go to stderr; the
//! helper's own wait is 45 s per browser attempt and it tries a headed fallback
//! once after a headless failure. WPS may still challenge unusual accounts/IPs
//! or serve another captcha type — those failures are reported, never retried
//! in a loop by this module. Helper stderr/stdout diagnostics embedded in
//! errors are redacted (password, email and cookie/token-like `key=value`
//! patterns) and truncated.

use crate::config::WpsConfig;
use anyhow::{bail, ensure, Context, Result};
use regex::Regex;
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Default upper bound for a single helper process, including its own retries.
pub const DEFAULT_HELPER_TIMEOUT: Duration = Duration::from_secs(240);
const MIN_HELPER_TIMEOUT_SECS: u64 = 5;
const MAX_HELPER_TIMEOUT_SECS: u64 = 900;
const HELPER_ENV: &str = "CLOUDSYNC_WPS_EMAIL_HELPER";
const HEADLESS_ENV: &str = "CLOUDSYNC_WPS_EMAIL_HEADLESS";
const TIMEOUT_ENV: &str = "CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS";
const COOKIE_MAX_BYTES: usize = 64 * 1024;
const PROCESS_OUTPUT_LIMIT: usize = 256 * 1024;
/// Files accepted inside the helper directory, in preference order.
const HELPER_ENTRIES: &[&str] = &[
    "wps-email-login.exe",
    "wps-email-login.mjs",
    "wps-email-login.js",
    "wps-email-login.cjs",
    "wps-email-login.cmd",
    "wps-email-login.bat",
    "wps-email-login",
];

/// Credentials and execution options for one WPS native email/password login.
///
/// `Debug`/`redacted` never reveal the password. Clone the request to reuse it
/// for automatic re-login.
#[derive(Clone)]
pub struct WpsEmailLoginRequest {
    /// WPS account email (username).
    pub email: String,
    /// WPS account password. Never log this value.
    pub password: String,
    /// Optional explicit helper path (`.exe`, `.mjs`, `.js`, ...). Accepts a
    /// directory containing `wps-email-login.*`.
    pub helper: Option<PathBuf>,
    /// Run the helper headlessly (default `true`); `false` passes `--headed`.
    pub headless: bool,
    /// Upper bound for the helper process, including its internal retries.
    pub timeout: Duration,
}

impl WpsEmailLoginRequest {
    /// Create a request using the default timeout and headless mode. The helper
    /// is located automatically unless [`Self::with_helper`] is used.
    pub fn new(email: impl Into<String>, password: impl Into<String>) -> Self {
        Self { email: email.into(), password: password.into(), helper: None, headless: true, timeout: DEFAULT_HELPER_TIMEOUT }
    }

    /// Use an explicit helper executable/script instead of auto-discovery.
    pub fn with_helper(mut self, helper: impl Into<PathBuf>) -> Self {
        self.helper = Some(helper.into());
        self
    }

    /// Choose headless (`true`, default) or headed (`false`) browser mode.
    pub fn with_headless(mut self, headless: bool) -> Self {
        self.headless = headless;
        self
    }

    /// Override the helper process timeout (default 240 s).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Credential-free summary safe for diagnostics.
    pub fn redacted(&self) -> String {
        format!(
            "WpsEmailLoginRequest {{ email: {:?}, password: <redacted>, helper: {:?}, headless: {}, timeout: {:?} }}",
            self.email, self.helper, self.headless, self.timeout
        )
    }
}

impl std::fmt::Debug for WpsEmailLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.redacted())
    }
}

/// Result of a successful native WPS email/password sign-in.
#[derive(Clone)]
pub struct WpsEmailSession {
    /// Ready-to-use WPS `Cookie` request header value.
    pub cookie: String,
    /// Account email reported by the helper (or the configured email).
    pub email: String,
    /// WPS user id from `/api/v3/islogin` (0 when not reported).
    pub user_id: i64,
    /// Login mode reported by WPS, e.g. `email:n***o@nwafu.edu.cn`.
    pub login_mode: String,
}

impl std::fmt::Debug for WpsEmailSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WpsEmailSession")
            .field("cookie", &"<redacted>")
            .field("email", &self.email)
            .field("user_id", &self.user_id)
            .field("login_mode", &self.login_mode)
            .finish()
    }
}

/// Run the browser helper once and return its fresh WPS session cookie.
///
/// The password is passed only through the helper process environment; the
/// cookie is read from an isolated temporary file and removed with the
/// temporary directory. The helper's stdout must be a JSON object with
/// `"result":"ok"` (the bundled helper prints exactly one such line).
pub fn login(request: &WpsEmailLoginRequest) -> Result<WpsEmailSession> {
    ensure!(!request.email.trim().is_empty(), "WPS email login requires a non-empty wps_email");
    ensure!(!request.password.trim().is_empty(), "WPS email login requires a non-empty wps_password");
    let helper = resolve_helper(request.helper.as_deref())?;
    let temp = tempfile::tempdir().context("create temporary directory for WPS email login helper")?;
    let cookie_path = temp.path().join("wps-email-cookie.txt");
    let mut command = helper_command(&helper, &cookie_path, request)?;
    let started = Instant::now();
    let output = run_helper(&mut command, &helper, request)?;
    let elapsed = started.elapsed();
    let stderr_tail = redact_diagnostics(&tail_text(&output.stderr, 2000), &request.email, &request.password);
    if !output.status.success() {
        let code = output.status.code().map(|code| code.to_string()).unwrap_or_else(|| "terminated".to_owned());
        bail!(
            "WPS email login helper {} failed (exit {code}){}",
            helper.display(),
            if stderr_tail.is_empty() { String::new() } else { format!(": {stderr_tail}") }
        );
    }
    let stdout_text = String::from_utf8_lossy(&output.stdout);
    let summary = parse_helper_summary(&stdout_text, &request.email, &request.password)?;
    let result = summary.get("result").and_then(Value::as_str).unwrap_or_default();
    if result != "ok" {
        bail!(
            "WPS email login helper did not return result=ok (got {result:?}){}",
            if stderr_tail.is_empty() { String::new() } else { format!(": {stderr_tail}") }
        );
    }
    let cookie = read_cookie_file(&cookie_path)?;
    let user_id = summary
        .get("userid")
        .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
        .unwrap_or(0);
    let email = summary
        .get("email")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| request.email.clone());
    let login_mode = summary.get("loginmode").and_then(Value::as_str).unwrap_or_default().to_owned();
    // Safe diagnostics: no email password, no cookie value.
    eprintln!(
        "[wps-email] native email/password login helper succeeded in {:.1}s (cookie bytes: {}, user id: {})",
        elapsed.as_secs_f64(),
        cookie.len(),
        user_id
    );
    Ok(WpsEmailSession { cookie, email, user_id, login_mode })
}

/// Stable `wps-session.json` key material for credential-only email login.
///
/// The namespace keeps email sessions separate from cookie-seeded and NWAFU
/// sessions. Emails are compared case-insensitively; the account base is kept
/// so different WPS deployments do not share a session file entry.
pub(crate) fn session_source(email: &str, account_base: &str) -> String {
    format!("wps-email-login-v1:{}:{}", email.trim().to_ascii_lowercase(), account_base.trim_end_matches('/'))
}

/// Resolve `wps_email` / `wps_password` and helper options from a [`WpsConfig`].
///
/// Each value accepts (in order) a credential environment-variable reference
/// (`credentials.<key>`), an inline option (`options.<key>`), then the
/// documented environment fallback. Email credentials take precedence over
/// NWAFU credentials when both are complete. A partial email credential set
/// errors when email is the selected mode; [`crate::WpsClient`] ignores it
/// when a higher-precedence cookie or a complete NWAFU configuration is
/// selected.
pub(crate) fn resolve<C: WpsConfig + ?Sized>(config: &C) -> Result<Option<WpsEmailLoginRequest>> {
    fn field<C: WpsConfig + ?Sized>(config: &C, key: &str, env_fallback: &str) -> Result<Option<String>> {
        if let Some(name) = config.credential(key) {
            let value = std::env::var(name).with_context(|| format!("missing WPS email credential environment variable {name}"))?;
            if !value.trim().is_empty() {
                return Ok(Some(value));
            }
        }
        if let Some(value) = config.option(key).filter(|value| !value.trim().is_empty()) {
            return Ok(Some(value.to_owned()));
        }
        Ok(std::env::var(env_fallback).ok().filter(|value| !value.trim().is_empty()))
    }

    let email = field(config, "wps_email", "WPS_EMAIL")?;
    let password = field(config, "wps_password", "WPS_PASSWORD")?;
    if email.is_none() && password.is_none() {
        return Ok(None);
    }
    let email = email.context("WPS email login requires wps_email")?;
    let password = password.context("WPS email login requires wps_password")?;
    let email = email.trim().to_owned();
    ensure!(!email.is_empty(), "WPS email login requires a non-empty wps_email");
    ensure!(!password.trim().is_empty(), "WPS email login requires a non-empty wps_password");
    let helper = field(config, "wps_email_helper", HELPER_ENV)?.map(PathBuf::from);
    let headless = match field(config, "wps_email_headless", HEADLESS_ENV)? {
        Some(value) => parse_bool(&value, "wps_email_headless")?,
        None => true,
    };
    let timeout = match field(config, "wps_email_timeout_secs", TIMEOUT_ENV)? {
        Some(value) => {
            let secs: u64 = value
                .trim()
                .parse()
                .with_context(|| format!("WPS option wps_email_timeout_secs must be an integer number of seconds (got {:?})", value.trim()))?;
            ensure!(
                (MIN_HELPER_TIMEOUT_SECS..=MAX_HELPER_TIMEOUT_SECS).contains(&secs),
                "WPS option wps_email_timeout_secs must be between {MIN_HELPER_TIMEOUT_SECS} and {MAX_HELPER_TIMEOUT_SECS} seconds"
            );
            Duration::from_secs(secs)
        }
        None => DEFAULT_HELPER_TIMEOUT,
    };
    let mut request = WpsEmailLoginRequest::new(email, password).with_headless(headless).with_timeout(timeout);
    if let Some(helper) = helper {
        request = request.with_helper(helper);
    }
    Ok(Some(request))
}

fn parse_bool(value: &str, key: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("WPS option {key} must be true or false (got {:?})", value.trim()),
    }
}

/// Locate the bundled helper.
///
/// Explicit `wps_email_helper` (or `CLOUDSYNC_WPS_EMAIL_HELPER`) wins and is an
/// error when missing. Otherwise the helper is searched beside the current
/// executable, in `tools/wps-email-login` relative to the executable directory
/// and nearby ancestors, then in the repository `tools/wps-email-login`
/// directory. The current working directory (and its ancestors) is
/// intentionally not searched: auto-running a helper from an untrusted working
/// directory would expose `WPS_PASSWORD`. A directory may be supplied instead
/// of a file; the first `wps-email-login.*` entry inside is used.
pub fn resolve_helper(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return resolve_explicit_helper(path, "wps_email_helper");
    }
    if let Some(raw) = std::env::var_os(HELPER_ENV).filter(|value| !value.is_empty()) {
        return resolve_explicit_helper(Path::new(&raw), HELPER_ENV);
    }
    let exe = std::env::current_exe().ok();
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dirs = helper_search_dirs(exe.as_deref(), manifest_dir);
    let mut seen = Vec::new();
    for dir in dirs {
        if seen.contains(&dir) {
            continue;
        }
        seen.push(dir.clone());
        if let Some(helper) = find_helper_entry(&dir) {
            return Ok(canonical_or_absolute(helper));
        }
    }
    bail!(
        "WPS email login helper not found: set options.wps_email_helper (or {HELPER_ENV}) to wps-email-login.exe/.mjs, \
         or place the helper in tools/wps-email-login beside the executable (the current directory is not auto-searched)"
    )
}

/// Auto-discovery directories, in trust order: executable-adjacent first, then
/// the compile-time repository helper. The current working directory is not
/// included (a helper there receives the plaintext password via environment).
fn helper_search_dirs(exe: Option<&Path>, manifest_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = exe.and_then(Path::parent) {
        dirs.push(parent.to_path_buf());
        dirs.push(parent.join("tools").join("wps-email-login"));
        dirs.push(parent.join("wps-email-login"));
        // Installed layouts such as `bin/cloudsync.exe` + `tools/...` beside
        // the install/bin directory; keep this close to the executable rather
        // than walking up arbitrary ancestors.
        for ancestor in parent.ancestors().skip(1).take(3) {
            dirs.push(ancestor.join("tools").join("wps-email-login"));
        }
    }
    dirs.push(manifest_dir.join("../../tools/wps-email-login"));
    dirs.push(manifest_dir.join("tools/wps-email-login"));
    dirs
}

fn resolve_explicit_helper(path: &Path, source: &str) -> Result<PathBuf> {
    let metadata = fs::metadata(path).with_context(|| format!("WPS email login helper from {source} was not found at {}", path.display()))?;
    let helper = if metadata.is_dir() {
        find_helper_entry(path).with_context(|| format!("WPS email login helper directory from {source} has no wps-email-login.exe/.mjs: {}", path.display()))?
    } else {
        path.to_path_buf()
    };
    ensure!(helper.is_file(), "WPS email login helper from {source} is not a regular file: {}", helper.display());
    Ok(canonical_or_absolute(helper))
}

fn find_helper_entry(dir: &Path) -> Option<PathBuf> {
    HELPER_ENTRIES.iter().map(|name| dir.join(name)).find(|candidate| candidate.is_file())
}

fn canonical_or_absolute(path: PathBuf) -> PathBuf {
    fs::canonicalize(&path).unwrap_or(path)
}

#[cfg(windows)]
fn cmd_compatible_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
fn cmd_compatible_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn helper_command(helper: &Path, cookie_path: &Path, request: &WpsEmailLoginRequest) -> Result<Command> {
    let extension = helper.extension().and_then(|value| value.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let mut command = match extension.as_str() {
        "mjs" | "js" | "cjs" => {
            let node = std::env::var_os("CLOUDSYNC_NODE").filter(|value| !value.is_empty()).unwrap_or_else(|| OsString::from("node"));
            let mut command = Command::new(node);
            command.arg(helper);
            command
        }
        "cmd" | "bat" => {
            let mut command = Command::new(if cfg!(windows) { "cmd.exe" } else { "cmd" });
            // cmd.exe does not understand the `\\?\` verbatim prefix that
            // `fs::canonicalize` adds on Windows.
            command.arg("/D").arg("/C").arg(cmd_compatible_path(helper));
            command
        }
        _ => Command::new(helper),
    };
    command.arg("--cookie-out").arg(cookie_path);
    if !request.headless {
        command.arg("--headed");
    }
    // Credentials go through the environment only: never argv, never a file.
    command.env("WPS_EMAIL", &request.email).env("WPS_PASSWORD", &request.password);
    command.env("WPS_HEADLESS", if request.headless { "1" } else { "0" });
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(command)
}

struct HelperOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_helper(command: &mut Command, helper: &Path, request: &WpsEmailLoginRequest) -> Result<HelperOutput> {
    let timeout = request.timeout;
    let mut child = command.spawn().with_context(|| {
        format!(
            "spawn WPS email login helper {} (Node.js 20+ is required for .mjs/.js helpers; or use a packaged wps-email-login.exe)",
            helper.display()
        )
    })?;
    let stdout = child.stdout.take().context("capture WPS email login helper stdout")?;
    let stderr = child.stderr.take().context("capture WPS email login helper stderr")?;
    let stdout_capture = capture_pipe(stdout);
    let stderr_capture = capture_pipe(stderr);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().context("wait for WPS email login helper")? {
            Some(status) => break Some(status),
            None if Instant::now() >= deadline => break None,
            None => thread::sleep(Duration::from_millis(40)),
        }
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    // Give the pipe readers a bounded grace period. A helper may spawn a
    // browser (or a batch file a child process) that inherits the pipes and
    // keeps them open after the direct process exits or is killed; timeouts
    // must stay bounded even then.
    let grace = if status.is_some() { Duration::from_millis(1500) } else { Duration::from_millis(250) };
    let grace_deadline = Instant::now() + grace;
    for capture in [&stdout_capture, &stderr_capture] {
        capture.wait(grace_deadline.saturating_duration_since(Instant::now()));
    }
    let stdout = stdout_capture.snapshot();
    let stderr = stderr_capture.snapshot();
    let Some(status) = status else {
        let tail = redact_diagnostics(&tail_text(&stderr, 1200), &request.email, &request.password);
        bail!(
            "WPS email login helper timed out after {:.1}s{}",
            timeout.as_secs_f64(),
            if tail.is_empty() { String::new() } else { format!(": {tail}") }
        );
    };
    Ok(HelperOutput { status, stdout, stderr })
}

/// A pipe drained on a background thread into a bounded shared buffer.
struct PipeCapture {
    data: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Receiver<()>,
}

impl PipeCapture {
    fn snapshot(&self) -> Vec<u8> {
        self.data.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    fn wait(&self, timeout: Duration) {
        let _ = self.done.recv_timeout(timeout);
    }
}

/// Drain a child pipe completely (so the child can never block on a full pipe)
/// while retaining only a bounded prefix for diagnostics/JSON parsing.
fn capture_pipe<R: Read + Send + 'static>(mut reader: R) -> PipeCapture {
    let data = Arc::new(Mutex::new(Vec::new()));
    let (done, receiver) = mpsc::channel();
    let shared = data.clone();
    thread::spawn(move || {
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let mut kept = shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if kept.len() < PROCESS_OUTPUT_LIMIT {
                        let take = (PROCESS_OUTPUT_LIMIT - kept.len()).min(count);
                        kept.extend_from_slice(&buffer[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        let _ = done.send(());
    });
    PipeCapture { data, done: receiver }
}

fn tail_text(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_owned()
    } else {
        trimmed.chars().skip(count - max_chars).collect()
    }
}

fn parse_helper_summary(stdout: &str, email: &str, password: &str) -> Result<Value> {
    let trimmed = stdout.trim();
    ensure!(!trimmed.is_empty(), "WPS email login helper produced no JSON output");
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        ensure!(value.is_object(), "WPS email login helper JSON output is not an object");
        return Ok(value);
    }
    // The contract is exactly one JSON object on stdout; tolerate diagnostics
    // accidentally printed before it by parsing the last non-empty line.
    let last = trimmed.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("").trim();
    match serde_json::from_str::<Value>(last) {
        Ok(value) if value.is_object() => Ok(value),
        _ => {
            let preview: String = redact_diagnostics(&trimmed.chars().take(300).collect::<String>(), email, password);
            bail!("WPS email login helper returned invalid JSON output: {preview}")
        }
    }
}

/// Mask secrets in helper diagnostics before they are embedded in an error or
/// log line. Mirrors the Go SDK: replace the known password/email strings, then
/// mask cookie/token-like `key=value` pairs and `password=...`/`email=...`/
/// `cookie: ...` patterns that may come from helper logs or page text.
fn redact_diagnostics(text: &str, email: &str, password: &str) -> String {
    let mut text = text.trim().to_owned();
    if !password.is_empty() {
        text = text.replace(password, "***");
    }
    if !email.is_empty() {
        text = text.replace(email, "<email>");
    }
    let cookie_re = Regex::new(r#"(?i)\b(wps_sid|kso_sid|rtk_p|rtk|itk|csrf|_ku|cv|uid|sid|token|ticket|authorization)=([^;\s"'&]+)"#).expect("valid cookie redaction regex");
    text = cookie_re.replace_all(&text, "$1=***").into_owned();
    let keyed_re = Regex::new(r#"(?i)\b(password|passwd|pwd|email|e-mail|cookie|set-cookie|token|ticket|authorization)\s*[:=]\s*[^\s,;'"]+"#)
        .expect("valid keyed redaction regex");
    keyed_re.replace_all(&text, "$1=***").into_owned()
}

fn read_cookie_file(path: &Path) -> Result<String> {
    let metadata = fs::metadata(path).context("WPS email login helper did not write the --cookie-out cookie file")?;
    ensure!(metadata.is_file(), "WPS email login cookie output is not a regular file");
    ensure!(
        metadata.len() > 0 && metadata.len() <= COOKIE_MAX_BYTES as u64,
        "WPS email login helper wrote an empty or oversized cookie file ({} bytes)",
        metadata.len()
    );
    let raw = fs::read_to_string(path).context("read WPS email login cookie output")?;
    let cookie = raw.trim();
    ensure!(!cookie.is_empty(), "WPS email login helper wrote an empty cookie");
    ensure!(
        !cookie.chars().any(|character| character == '\r' || character == '\n' || character == '\0' || character.is_control()),
        "WPS email login cookie output contains control characters (expected one raw Cookie header)"
    );
    ensure!(cookie.len() <= COOKIE_MAX_BYTES, "WPS email login cookie is too large");
    ensure!(
        !cookie.to_ascii_lowercase().starts_with("cookie:"),
        "WPS email login cookie output must be the raw Cookie header value without a 'Cookie:' prefix"
    );
    let mut has_wps_sid = false;
    let mut pairs = 0usize;
    for segment in cookie.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (name, value) = segment
            .split_once('=')
            .context("WPS email login cookie output contains a malformed cookie pair without '='")?;
        let name = name.trim();
        let value = value.trim();
        ensure!(!name.is_empty(), "WPS email login cookie output contains an empty cookie name");
        ensure!(
            name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')),
            "WPS email login cookie output contains an invalid cookie name"
        );
        ensure!(
            !value.chars().any(|character| character.is_whitespace() || character.is_control()),
            "WPS email login cookie value contains whitespace or control characters"
        );
        pairs += 1;
        if name == "wps_sid" {
            ensure!(!value.is_empty(), "WPS email login cookie output has an empty wps_sid cookie");
            has_wps_sid = true;
        }
    }
    ensure!(pairs > 0, "WPS email login cookie output does not contain any cookie pairs");
    ensure!(has_wps_sid, "WPS email login cookie output is missing a non-empty wps_sid cookie");
    Ok(cookie.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    const ENV_KEYS: &[&str] = &["WPS_EMAIL", "WPS_PASSWORD", HELPER_ENV, HEADLESS_ENV, TIMEOUT_ENV];

    fn with_clean_env<T>(run: impl FnOnce() -> T) -> T {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let saved: Vec<(&str, Option<OsString>)> = ENV_KEYS.iter().map(|key| (*key, std::env::var_os(key))).collect();
        for key in ENV_KEYS {
            std::env::remove_var(key);
        }
        let result = run();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        result
    }

    #[test]
    fn config_requires_both_email_and_password() {
        with_clean_env(|| {
            let email_only = Config::wps().with_option("wps_email", "user@example.test");
            assert!(resolve(&email_only).unwrap_err().to_string().contains("wps_password"));
            let password_only = Config::wps().with_option("wps_password", "pw");
            assert!(resolve(&password_only).unwrap_err().to_string().contains("wps_email"));
            assert!(resolve(&Config::wps()).unwrap().is_none());
        });
    }

    #[test]
    fn config_resolves_inline_credentials_and_helper_options() {
        with_clean_env(|| {
            let config = Config::wps()
                .with_option("wps_email", " User@Example.Test ")
                .with_option("wps_password", "p@ss word;not-trimmed ")
                .with_option("wps_email_helper", "C:/tools/wps-email-login/wps-email-login.mjs")
                .with_option("wps_email_headless", "false")
                .with_option("wps_email_timeout_secs", "30");
            let request = resolve(&config).unwrap().unwrap();
            assert_eq!(request.email, "User@Example.Test");
            assert_eq!(request.password, "p@ss word;not-trimmed ");
            assert_eq!(request.helper.as_deref(), Some(Path::new("C:/tools/wps-email-login/wps-email-login.mjs")));
            assert!(!request.headless);
            assert_eq!(request.timeout, Duration::from_secs(30));
            assert!(!request.redacted().contains("p@ss word"));
            assert!(!format!("{request:?}").contains("p@ss word"));
        });
    }

    #[test]
    fn config_resolves_credential_environment_references() {
        with_clean_env(|| {
            let email_var = "CLOUDSYNC_TEST_WPS_EMAIL_REF";
            let password_var = "CLOUDSYNC_TEST_WPS_PASSWORD_REF";
            std::env::set_var(email_var, "ref@example.test");
            std::env::set_var(password_var, "ref-secret");
            let mut config = Config::wps()
                .with_option("wps_password", "inline-should-not-win")
                .with_option("wps_email_helper", "unused");
            config.credentials.insert("wps_email".into(), email_var.into());
            config.credentials.insert("wps_password".into(), password_var.into());
            let request = resolve(&config).unwrap().unwrap();
            assert_eq!(request.email, "ref@example.test");
            assert_eq!(request.password, "ref-secret");
            std::env::remove_var(email_var);
            std::env::remove_var(password_var);
        });
    }

    #[test]
    fn config_falls_back_to_wps_email_environment() {
        with_clean_env(|| {
            std::env::set_var("WPS_EMAIL", "env@example.test");
            std::env::set_var("WPS_PASSWORD", "env-secret");
            let request = resolve(&Config::wps()).unwrap().unwrap();
            assert_eq!(request.email, "env@example.test");
            assert_eq!(request.password, "env-secret");
            assert!(request.helper.is_none());
            assert!(request.headless);
        });
    }

    #[test]
    fn config_rejects_invalid_headless_and_timeout_values() {
        with_clean_env(|| {
            let bad_bool = Config::wps()
                .with_option("wps_email", "a@b.test")
                .with_option("wps_password", "pw")
                .with_option("wps_email_headless", "sometimes");
            assert!(resolve(&bad_bool).unwrap_err().to_string().contains("wps_email_headless"));
            let bad_timeout = Config::wps()
                .with_option("wps_email", "a@b.test")
                .with_option("wps_password", "pw")
                .with_option("wps_email_timeout_secs", "not-a-number");
            assert!(resolve(&bad_timeout).unwrap_err().to_string().contains("wps_email_timeout_secs"));
            let too_small = Config::wps()
                .with_option("wps_email", "a@b.test")
                .with_option("wps_password", "pw")
                .with_option("wps_email_timeout_secs", "1");
            assert!(resolve(&too_small).unwrap_err().to_string().contains("between"));
            let disabled = Config::wps()
                .with_option("wps_email", "a@b.test")
                .with_option("wps_password", "pw")
                .with_option("wps_email_headless", "0");
            assert!(!resolve(&disabled).unwrap().unwrap().headless);
        });
    }

    #[test]
    fn session_source_is_stable_and_keyed_by_email() {
        let a = session_source(" User@Example.Test ", "https://account.wps.cn/");
        assert_eq!(a, "wps-email-login-v1:user@example.test:https://account.wps.cn");
        assert_eq!(a, session_source("user@example.test", "https://account.wps.cn"));
        assert_ne!(a, session_source("other@example.test", "https://account.wps.cn"));
        assert_ne!(a, session_source("user@example.test", "https://account.other.test"));
        assert!(!a.starts_with("nwafu-login-v1:"));
    }

    #[test]
    fn helper_environment_override_is_used_and_missing_paths_are_errors() {
        with_clean_env(|| {
            let dir = tempfile::tempdir().unwrap();
            let helper = dir.path().join("wps-email-login.mjs");
            fs::write(&helper, "// mock").unwrap();
            std::env::set_var(HELPER_ENV, &helper);
            let resolved = resolve_helper(None).unwrap();
            assert_eq!(resolved, fs::canonicalize(&helper).unwrap());
            std::env::set_var(HELPER_ENV, dir.path().join("missing.mjs"));
            assert!(resolve_helper(None).unwrap_err().to_string().contains("not found"));
            assert!(resolve_helper(Some(&dir.path().join("missing.mjs"))).unwrap_err().to_string().contains("wps_email_helper"));
            let explicit_dir = resolve_helper(Some(dir.path())).unwrap();
            assert_eq!(explicit_dir, fs::canonicalize(&helper).unwrap());
        });
    }

    #[test]
    fn helper_diagnostics_are_redacted_before_embedding() {
        let email = "user@example.test";
        let password = "pw-UNIQUE-9f3c;not-in-argv";
        let raw = "login failed email=user@example.test password=pw-UNIQUE-9f3c;not-in-argv wps_sid=leaked-cookie-token; kso_sid=leaked-kso; rtk=leak-rtk; token=leaked-token Cookie: wps_sid=another-cookie";
        let redacted = redact_diagnostics(raw, email, password);
        assert!(!redacted.contains(password), "{redacted}");
        assert!(!redacted.contains(email), "{redacted}");
        for secret in ["leaked-cookie-token", "leaked-kso", "leak-rtk", "leaked-token", "another-cookie"] {
            assert!(!redacted.contains(secret), "{secret} leaked: {redacted}");
        }
        assert!(redacted.contains("password=***"), "{redacted}");
        assert!(redacted.contains("email=***"), "{redacted}");
        assert!(redacted.contains("wps_sid=***"), "{redacted}");
        assert!(redacted.contains("kso_sid=***"), "{redacted}");
        assert!(redacted.contains("token=***"), "{redacted}");
        assert!(redacted.contains("login failed"), "harmless context should survive: {redacted}");
    }

    #[test]
    fn cookie_output_must_be_raw_parseable_cookie_header_with_nonempty_wps_sid() {
        let dir = tempfile::tempdir().unwrap();
        let check = |name: &str, raw: &str| -> Result<String> {
            let path = dir.path().join(name);
            fs::write(&path, raw).unwrap();
            read_cookie_file(&path)
        };
        assert_eq!(check("valid", " wps_sid=abc; kso_sid=kso; exp=64800 \n").unwrap(), "wps_sid=abc; kso_sid=kso; exp=64800");
        assert!(check("empty", "").unwrap_err().to_string().contains("empty"));
        assert!(check("missing-sid", "foo=bar; kso_sid=x").unwrap_err().to_string().contains("wps_sid"));
        assert!(check("empty-sid", "wps_sid=; kso_sid=x").unwrap_err().to_string().contains("wps_sid"));
        assert!(check("prefix", "Cookie: wps_sid=abc; kso_sid=x").unwrap_err().to_string().contains("Cookie:"));
        assert!(check("malformed", "wps_sid=abc; broken").unwrap_err().to_string().contains("without '='"));
        assert!(check("empty-name", "=abc; wps_sid=abc").unwrap_err().to_string().contains("empty cookie name"));
        assert!(check("bad-name", "wps sid=abc; wps_sid=abc").unwrap_err().to_string().contains("invalid cookie name"));
        assert!(check("newline", "wps_sid=abc\nkso_sid=x").unwrap_err().to_string().contains("control characters"));
        assert!(check("space-value", "wps_sid=abc; kso_sid=two words").unwrap_err().to_string().contains("whitespace"));
    }

    #[test]
    fn helper_auto_discovery_is_executable_and_repository_only() {
        let dirs = helper_search_dirs(Some(Path::new("/opt/cloudsync/bin/cloudsync")), Path::new("/repo/sdk/rust"));
        assert!(dirs.contains(&PathBuf::from("/opt/cloudsync/bin")));
        assert!(dirs.contains(&PathBuf::from("/opt/cloudsync/bin/tools/wps-email-login")));
        assert!(dirs.contains(&PathBuf::from("/opt/cloudsync/tools/wps-email-login")));
        assert!(dirs.iter().any(|dir| dir == Path::new("/repo/tools/wps-email-login") || dir == Path::new("/repo/sdk/rust/../../tools/wps-email-login")));
        let cwd = std::env::current_dir().unwrap();
        let unrelated_cwd = if cwd == Path::new("/repo/sdk/rust") { None } else { Some(cwd) };
        if let Some(cwd) = unrelated_cwd {
            assert!(!dirs.iter().any(|dir| dir.starts_with(&cwd)), "working directory must not be auto-searched: {dirs:?}");
        }
    }
}
