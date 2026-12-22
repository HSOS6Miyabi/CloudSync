//! Mock-helper and mock-WPS tests for the WPS native email/password flow.
//!
//! No real credentials, browser, network or Node.js dependency is required:
//! the helper is a platform script (Windows `.cmd`, Unix `sh`) that follows
//! the real helper's contract (environment credentials, `--cookie-out`, one
//! JSON line on stdout). A Node-only test additionally verifies the
//! `.mjs` dispatch path and is skipped when `node` is unavailable.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use wps365_sdk::auth::wps_email::{login, WpsEmailLoginRequest};
use wps365_sdk::{Config, WpsClient};

const EMAIL: &str = "user@example.test";
const PASSWORD: &str = "pw-UNIQUE-9f3c;not-in-argv";
const INITIAL_COOKIE: &str = "wps_sid=initial-cookie; kso_sid=mock-kso";
const RELOGIN_COOKIE: &str = "wps_sid=relogin-cookie; kso_sid=mock-kso";

#[derive(Default)]
struct Seen {
    requests: Mutex<Vec<(String, String)>>,
}

impl Seen {
    fn record(&self, path: &str, headers: &str) {
        self.requests.lock().unwrap().push((path.to_owned(), headers.to_owned()));
    }
    fn paths(&self) -> Vec<String> {
        self.requests.lock().unwrap().iter().map(|(path, _)| path.clone()).collect()
    }
    fn count(&self, path: &str) -> usize {
        self.requests.lock().unwrap().iter().filter(|(seen, _)| seen == path).count()
    }
    fn headers_for(&self, path: &str) -> Vec<String> {
        self.requests.lock().unwrap().iter().filter(|(seen, _)| seen == path).map(|(_, headers)| headers.clone()).collect()
    }
}

fn respond(mut stream: TcpStream, status: &str, body: &str) {
    let head = format!("HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// Mock WPS account server: only the relogin cookie is accepted. `grant_token`
/// always fails, forcing the e-mail helper re-login path.
fn start_mock() -> (String, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock WPS server");
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let state = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming().take(64) {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => {
                        request.extend_from_slice(&buf[..count]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let head_text = String::from_utf8_lossy(&request).to_string();
    let header_end = head_text.find("\r\n\r\n").map(|index| index + 4).unwrap_or(head_text.len());
            let content_length = head_text
                .lines()
                .find_map(|line| line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.trim().parse::<usize>().ok()))
                .unwrap_or(0);
            let mut body = request[header_end.min(request.len())..].to_vec();
            while body.len() < content_length {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => body.extend_from_slice(&buf[..count]),
                    Err(_) => break,
                }
            }
            if body.len() > content_length {
                body.truncate(content_length);
            }
            let headers_text = head_text.split("\r\n\r\n").next().unwrap_or("").to_owned();
            let first = headers_text.lines().next().unwrap_or("");
            let target = first.split_whitespace().nth(1).unwrap_or("/");
            let path = target.split('?').next().unwrap_or(target).to_owned();
            state.record(&path, &headers_text);
            match path.as_str() {
                "/api/v3/islogin" => {
                    if headers_text.to_ascii_lowercase().contains("wps_sid=relogin-cookie") {
                        respond(
                            stream,
                            "200 OK",
                            r#"{"result":"ok","companyid":619603640,"userid":42,"account_num":1,"loginmode":"email:u***r@example.test"}"#,
                        );
                    } else {
                        respond(stream, "200 OK", r#"{"result":"TokenInvalid","msg":"mock cookie rejected"}"#);
                    }
                }
                "/passport/secure/api/grant_token" => {
                    // Keep the first refresh attempt in flight long enough for
                    // concurrent callers to observe the same generation.
                    thread::sleep(Duration::from_millis(300));
                    respond(stream, "200 OK", r#"{"result":"InvalidGrant","msg":"mock renewal rejected"}"#);
                }
                _ => respond(stream, "404 Not Found", r#"{"result":"notFound","msg":"mock route"}"#),
            }
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), seen)
}

fn config_for(base: &str, helper: &Path) -> Config {
    Config::wps()
        .with_option("drive_base", base)
        .with_option("account_base", base)
        .with_option("wps_email", EMAIL)
        .with_option("wps_password", PASSWORD)
        .with_option("wps_email_helper", helper.to_string_lossy().as_ref())
}

fn helper_calls(dir: &Path) -> usize {
    fs::read_to_string(dir.join("helper-calls.txt")).map(|text| text.lines().filter(|line| !line.is_empty()).count()).unwrap_or(0)
}

fn write_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
}

fn write_stateful_helper(dir: &Path) -> PathBuf {
    let calls = dir.join("helper-calls.txt").to_string_lossy().into_owned();
    let flag = dir.join("helper-seen.flag").to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        let script = dir.join("mock-wps-email-login.cmd");
        let body = format!(
            "@echo off\r\nsetlocal enabledelayedexpansion\r\nset \"out=\"\r\n:parse\r\nif \"%~1\"==\"\" goto run\r\nif \"%~1\"==\"--cookie-out\" (\r\n  set \"out=%~2\"\r\n  shift\r\n  shift\r\n  goto parse\r\n)\r\nshift\r\ngoto parse\r\n:run\r\nif \"%out%\"==\"\" exit /b 2\r\n>> \"{calls}\" echo call\r\nif exist \"{flag}\" goto second\r\necho seen> \"{flag}\"\r\n> \"%out%\" echo {INITIAL_COOKIE}\r\necho {{\"result\":\"ok\",\"email\":\"{EMAIL}\",\"userid\":42,\"loginmode\":\"email:u***r@example.test\",\"cookie_bytes\":{}}}\r\nexit /b 0\r\n:second\r\n> \"%out%\" echo {RELOGIN_COOKIE}\r\necho {{\"result\":\"ok\",\"email\":\"{EMAIL}\",\"userid\":42,\"loginmode\":\"email:u***r@example.test\",\"cookie_bytes\":{}}}\r\nexit /b 0\r\n",
            INITIAL_COOKIE.len(),
            RELOGIN_COOKIE.len()
        );
        write_file(&script, &body);
        script
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("wps-email-login-mock.sh");
        let body = format!(
            "#!/bin/sh\nout=\nwhile [ $# -gt 0 ]; do case \"$1\" in --cookie-out) out=\"$2\"; shift 2;; *) shift;; esac; done\n[ -n \"$out\" ] || exit 2\nprintf 'call\\n' >> '{calls}'\nif [ -f '{flag}' ]; then\n  printf '%s' '{RELOGIN_COOKIE}' > \"$out\"\nelse\n  printf seen > '{flag}'\n  printf '%s' '{INITIAL_COOKIE}' > \"$out\"\nfi\nprintf '%s\\n' '{{\"result\":\"ok\",\"email\":\"{EMAIL}\",\"userid\":42,\"loginmode\":\"email:u***r@example.test\",\"cookie_bytes\":60}}'\n"
        );
        write_file(&script, &body);
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script
    }
}

#[derive(Clone, Copy)]
enum MockMode {
    Fail,
    MultiLineCookie,
    NoCookie,
    BadJson,
    Sleep,
}

/// Platform-native helper script for direct `login()` error/timeout tests.
fn write_simple_helper(dir: &Path, name: &str, mode: MockMode) -> PathBuf {
    #[cfg(windows)]
    {
        let script = dir.join(format!("{name}.cmd"));
        let body = match mode {
            MockMode::Fail => "@echo off\r\necho MOCK_AUTH_FAILURE: email=user@example.test password=pw-UNIQUE-9f3c;not-in-argv wps_sid=leaked-cookie-token; kso_sid=leaked-kso; rtk=leak-rtk; token=leaked-token 1>&2\r\nexit /b 3\r\n".to_owned(),
            MockMode::MultiLineCookie => "@echo off\r\nsetlocal enabledelayedexpansion\r\nset \"out=\"\r\n:parse\r\nif \"%~1\"==\"\" goto run\r\nif \"%~1\"==\"--cookie-out\" (\r\n  set \"out=%~2\"\r\n  shift\r\n  shift\r\n  goto parse\r\n)\r\nshift\r\ngoto parse\r\n:run\r\n> \"%out%\" echo wps_sid=multi-line-cookie\r\n>> \"%out%\" echo kso_sid=injected-second-line\r\necho {\"result\":\"ok\",\"email\":\"user@example.test\",\"userid\":1,\"loginmode\":\"email:test\"}\r\nexit /b 0\r\n".to_owned(),
            MockMode::NoCookie => "@echo off\r\necho {\"result\":\"ok\",\"email\":\"user@example.test\",\"userid\":1,\"loginmode\":\"email:test\"}\r\nexit /b 0\r\n".to_owned(),
            MockMode::BadJson => "@echo off\r\nsetlocal enabledelayedexpansion\r\nset \"out=\"\r\n:parse\r\nif \"%~1\"==\"\" goto run\r\nif \"%~1\"==\"--cookie-out\" (\r\n  set \"out=%~2\"\r\n  shift\r\n  shift\r\n  goto parse\r\n)\r\nshift\r\ngoto parse\r\n:run\r\n> \"%out%\" echo wps_sid=bad-json-cookie\r\necho definitely-not-json email=user@example.test password=pw-UNIQUE-9f3c;not-in-argv token=leaked-token\r\nexit /b 0\r\n".to_owned(),
            MockMode::Sleep => "@echo off\r\nping -n 7 127.0.0.1 >nul\r\nexit /b 0\r\n".to_owned(),
        };
        write_file(&script, &body);
        script
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join(format!("{name}.sh"));
        let body = match mode {
            MockMode::Fail => "#!/bin/sh\necho 'MOCK_AUTH_FAILURE: email=user@example.test password=pw-UNIQUE-9f3c;not-in-argv wps_sid=leaked-cookie-token; kso_sid=leaked-kso; rtk=leak-rtk; token=leaked-token' >&2\nexit 3\n".to_owned(),
            MockMode::MultiLineCookie => "#!/bin/sh\nout=\nwhile [ $# -gt 0 ]; do case \"$1\" in --cookie-out) out=\"$2\"; shift 2;; *) shift;; esac; done\nprintf 'wps_sid=multi-line-cookie\\nkso_sid=injected-second-line' > \"$out\"\nprintf '%s\\n' '{\"result\":\"ok\",\"email\":\"user@example.test\",\"userid\":1,\"loginmode\":\"email:test\"}'\n".to_owned(),
            MockMode::NoCookie => "#!/bin/sh\nprintf '%s\\n' '{\"result\":\"ok\",\"email\":\"user@example.test\",\"userid\":1,\"loginmode\":\"email:test\"}'\n".to_owned(),
            MockMode::BadJson => "#!/bin/sh\nout=\nwhile [ $# -gt 0 ]; do case \"$1\" in --cookie-out) out=\"$2\"; shift 2;; *) shift;; esac; done\nprintf 'wps_sid=bad-json-cookie' > \"$out\"\nprintf 'definitely-not-json email=user@example.test password=pw-UNIQUE-9f3c;not-in-argv token=leaked-token\\n'\n".to_owned(),
            MockMode::Sleep => "#!/bin/sh\nsleep 5\n".to_owned(),
        };
        write_file(&script, &body);
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script
    }
}

#[test]
fn native_email_login_reuses_session_then_relogins_and_retries_auth_error() {
    let (base, seen) = start_mock();
    let dir = tempfile::tempdir().unwrap();
    let helper = write_stateful_helper(dir.path());
    let state_dir = dir.path().join("state");
    let config = config_for(&base, &helper);

    // Initial credential login: no session exists, so the helper runs once.
    let client = WpsClient::from_config(&config, Some(&state_dir)).expect("initial helper login");
    assert_eq!(helper_calls(dir.path()), 1);
    assert_eq!(client.cookie_header(), INITIAL_COOKIE);
    let session_path = state_dir.join("wps-session.json");
    let session: Value = serde_json::from_str(&fs::read_to_string(&session_path).unwrap()).unwrap();
    assert_eq!(session["cookie"], INITIAL_COOKIE);
    let expected_source = format!("wps-email-login-v1:{EMAIL}:{base}");
    assert_eq!(session["source_hash"], blake3::hash(expected_source.as_bytes()).to_hex().as_str());
    assert!(!session["cookie"].as_str().unwrap().contains("password"));

    // The first islogin is rejected with TokenInvalid. grant_token also fails,
    // so the client invokes the helper a second time and retries the request.
    let info = client.login_info().expect("login_info after automatic email re-login");
    assert_eq!(info.result, "ok");
    assert_eq!(info.userid, 42);
    assert_eq!(info.companyid, 619603640);
    assert_eq!(helper_calls(dir.path()), 2);
    assert_eq!(client.cookie_header(), RELOGIN_COOKIE);
    let session: Value = serde_json::from_str(&fs::read_to_string(&session_path).unwrap()).unwrap();
    assert_eq!(session["cookie"], RELOGIN_COOKIE);

    assert_eq!(seen.paths(), vec!["/api/v3/islogin", "/passport/secure/api/grant_token", "/api/v3/islogin"]);
    let islogin = seen.headers_for("/api/v3/islogin");
    assert_eq!(islogin.len(), 2);
    assert!(islogin[0].to_ascii_lowercase().contains("cookie: wps_sid=initial-cookie"));
    assert!(islogin[1].to_ascii_lowercase().contains("cookie: wps_sid=relogin-cookie"));
    assert!(seen.headers_for("/passport/secure/api/grant_token")[0].to_ascii_lowercase().contains("cookie: wps_sid=initial-cookie"));

    // A second client (new process analog) reuses the persisted session and
    // calls no helper and no grant_token: only the final islogin above and
    // this one hit the server after the initial flow.
    let modified_before = fs::metadata(&session_path).unwrap().modified().unwrap();
    let started = Instant::now();
    let second = WpsClient::from_config(&config, Some(&state_dir)).expect("reuse persisted email session");
    assert_eq!(helper_calls(dir.path()), 2);
    assert_eq!(second.cookie_header(), RELOGIN_COOKIE);
    let info = second.login_info().expect("login_info with reused session");
    assert_eq!(info.userid, 42);
    assert_eq!(helper_calls(dir.path()), 2);
    assert!(started.elapsed() < Duration::from_secs(5), "session reuse must not launch the browser helper");
    assert_eq!(fs::metadata(&session_path).unwrap().modified().unwrap(), modified_before, "session reuse must not rewrite wps-session.json");
    assert_eq!(seen.count("/api/v3/islogin"), 3);
    assert!(seen.headers_for("/api/v3/islogin")[2].to_ascii_lowercase().contains("cookie: wps_sid=relogin-cookie"));
}

#[test]
fn failed_grant_token_triggers_one_email_relogin() {
    let (base, seen) = start_mock();
    let dir = tempfile::tempdir().unwrap();
    let helper = write_stateful_helper(dir.path());
    let state_dir = dir.path().join("state");
    let config = config_for(&base, &helper);
    let client = WpsClient::from_config(&config, Some(&state_dir)).expect("initial helper login");
    assert_eq!(helper_calls(dir.path()), 1);
    assert_eq!(client.cookie_header(), INITIAL_COOKIE);

    // Explicit renewal: grant_token is rejected once and the helper runs once.
    client.refresh_session().expect("refresh_session falls back to email helper");
    assert_eq!(helper_calls(dir.path()), 2);
    assert_eq!(client.cookie_header(), RELOGIN_COOKIE);
    assert_eq!(seen.paths(), vec!["/passport/secure/api/grant_token"]);
    let session: Value = serde_json::from_str(&fs::read_to_string(state_dir.join("wps-session.json")).unwrap()).unwrap();
    assert_eq!(session["cookie"], RELOGIN_COOKIE);
}

#[test]
fn native_email_credentials_take_precedence_over_nwafu_and_cookie_wins_over_both() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_stateful_helper(dir.path());
    let helper_text = helper.to_string_lossy().into_owned();
    let base = "http://127.0.0.1:9";

    // Both credential modes configured: the native email helper is used and
    // NWAFU (which would require network/TOTP) is never started.
    let email_and_nwafu = Config::wps()
        .with_option("drive_base", base)
        .with_option("account_base", base)
        .with_option("wps_email", EMAIL)
        .with_option("wps_password", PASSWORD)
        .with_option("wps_email_helper", &helper_text)
        .with_option("nwafu_username", "20260001")
        .with_option("nwafu_password", "nwafu-pw")
        .with_option("nwafu_totp_secret", "BASE32SECRET");
    let client = WpsClient::from_config(&email_and_nwafu, None).expect("email login should win over NWAFU");
    assert_eq!(helper_calls(dir.path()), 1);
    assert_eq!(client.cookie_header(), INITIAL_COOKIE);

    // An explicit cookie always wins: the helper is not invoked.
    let cookie_and_email = Config::wps()
        .with_option("cookie", "wps_sid=explicit-cookie; kso_sid=explicit-kso")
        .with_option("wps_email", EMAIL)
        .with_option("wps_password", PASSWORD)
        .with_option("wps_email_helper", &helper_text);
    let client = WpsClient::from_config(&cookie_and_email, None).expect("explicit cookie should win");
    assert_eq!(helper_calls(dir.path()), 1);
    assert_eq!(client.cookie_header(), "wps_sid=explicit-cookie; kso_sid=explicit-kso");
}

#[test]
fn partial_lower_precedence_credentials_do_not_mask_a_selected_mode() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_stateful_helper(dir.path());
    let helper_text = helper.to_string_lossy().into_owned();

    // Complete email + partial NWAFU leftover -> email helper is selected.
    let email_with_partial_nwafu = Config::wps()
        .with_option("wps_email", EMAIL)
        .with_option("wps_password", PASSWORD)
        .with_option("wps_email_helper", &helper_text)
        .with_option("nwafu_username", "student-without-password");
    let client = WpsClient::from_config(&email_with_partial_nwafu, None).expect("partial NWAFU must not mask complete email");
    assert_eq!(client.cookie_header(), INITIAL_COOKIE);
    assert_eq!(helper_calls(dir.path()), 1);

    // Explicit cookie + partial email + partial NWAFU -> cookie mode, no helper.
    let cookie_with_partials = Config::wps()
        .with_option("cookie", "wps_sid=cookie-wins; kso_sid=kso-wins")
        .with_option("wps_email", EMAIL)
        .with_option("wps_email_helper", &helper_text)
        .with_option("nwafu_username", "student-without-password");
    let client = WpsClient::from_config(&cookie_with_partials, None).expect("partial lower credentials must not mask cookie");
    assert_eq!(client.cookie_header(), "wps_sid=cookie-wins; kso_sid=kso-wins");
    assert_eq!(helper_calls(dir.path()), 1);

    // Missing explicit cookie env var -> error, no fallthrough to email/helper.
    let missing_cookie_env = "CLOUDSYNC_TEST_MISSING_COOKIE_ENV_INTEGRATION_4bec";
    std::env::remove_var(missing_cookie_env);
    let missing_cookie = Config::wps()
        .with_option("wps_email", EMAIL)
        .with_option("wps_password", PASSWORD)
        .with_option("wps_email_helper", &helper_text)
        .with_cookie_env(missing_cookie_env);
    let error = WpsClient::from_config(&missing_cookie, None).err().expect("missing explicit cookie env must error");
    let message = format!("{error:#}");
    assert!(message.contains("missing WPS credential environment variable") && message.contains(missing_cookie_env), "{message}");
    assert_eq!(helper_calls(dir.path()), 1, "cookie error must be reported before running the email helper");
}

#[test]
fn concurrent_refresh_attempts_share_one_grant_and_one_helper_login() {
    let (base, seen) = start_mock();
    let dir = tempfile::tempdir().unwrap();
    let helper = write_stateful_helper(dir.path());
    let state_dir = dir.path().join("state");
    let config = config_for(&base, &helper);
    let client = Arc::new(WpsClient::from_config(&config, Some(&state_dir)).expect("initial helper login"));
    assert_eq!(helper_calls(dir.path()), 1);

    let workers = 6;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::new();
    for _ in 0..workers {
        let client = client.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            client.refresh_session()
        }));
    }
    for handle in handles {
        handle.join().expect("refresh thread").expect("concurrent refresh should succeed");
    }

    assert_eq!(helper_calls(dir.path()), 2, "concurrent expiry must trigger exactly one helper re-login");
    assert_eq!(seen.count("/passport/secure/api/grant_token"), 1, "concurrent expiry must trigger exactly one grant_token");
    assert_eq!(client.cookie_header(), RELOGIN_COOKIE);
}

#[test]
fn email_credentials_accept_env_references_and_partial_sets_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_stateful_helper(dir.path());
    let email_var = "CLOUDSYNC_TEST_WPS_EMAIL_INTEGRATION";
    let password_var = "CLOUDSYNC_TEST_WPS_PASSWORD_INTEGRATION";
    std::env::set_var(email_var, EMAIL);
    std::env::set_var(password_var, PASSWORD);

    let config = Config::wps()
        .with_option("wps_email_helper", helper.to_string_lossy().as_ref())
        .with_wps_email_from_env(email_var, password_var);
    let client = WpsClient::from_config(&config, None).expect("email env references");
    assert_eq!(client.cookie_header(), INITIAL_COOKIE);
    assert_eq!(helper_calls(dir.path()), 1);

    let email_only = Config::wps().with_option("wps_email", EMAIL).with_option("wps_password", "").with_option("wps_email_helper", helper.to_string_lossy().as_ref());
    let error = WpsClient::from_config(&email_only, None).err().expect("partial credentials must fail");
    let message = format!("{error:#}");
    assert!(message.contains("wps_password") || message.contains("WPS_EMAIL"), "{message}");
    std::env::remove_var(email_var);
    std::env::remove_var(password_var);
}

#[test]
fn helper_failures_are_reported_without_leaking_the_password() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_simple_helper(dir.path(), "failing-helper", MockMode::Fail);
    let request = WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&helper);
    let error = login(&request).expect_err("failing helper must be an error");
    let message = format!("{error:#}");
    assert!(message.contains("MOCK_AUTH_FAILURE"), "{message}");
    assert!(message.contains("exit 3"), "{message}");
    assert!(message.contains("failed"), "{message}");
    assert!(!message.contains(PASSWORD), "password leaked into error: {message}");
    assert!(!message.contains(EMAIL), "email leaked into error: {message}");
    for secret in ["leaked-cookie-token", "leaked-kso", "leak-rtk", "leaked-token"] {
        assert!(!message.contains(secret), "{secret} leaked into error: {message}");
    }
    assert!(message.contains("password=***"), "password pattern must be redacted: {message}");
    assert!(message.contains("email=***"), "email pattern must be redacted: {message}");
    assert!(message.contains("wps_sid=***"), "cookie pattern must be redacted: {message}");
    assert!(message.contains("kso_sid=***"), "cookie pattern must be redacted: {message}");

    // Contract violations are rejected instead of storing a bad cookie.
    let multiline = write_simple_helper(dir.path(), "multiline-helper", MockMode::MultiLineCookie);
    let error = format!("{:#}", login(&WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&multiline)).expect_err("multi-line cookie must fail"));
    assert!(error.contains("control characters"), "{error}");
    assert!(!error.contains("multi-line-cookie"), "cookie leaked into error: {error}");

    let no_cookie = write_simple_helper(dir.path(), "no-cookie-helper", MockMode::NoCookie);
    let error = format!("{:#}", login(&WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&no_cookie)).expect_err("missing cookie file must fail"));
    assert!(error.contains("cookie") && error.contains("did not write"), "{error}");

    let bad_json = write_simple_helper(dir.path(), "bad-json-helper", MockMode::BadJson);
    let error = format!("{:#}", login(&WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&bad_json)).expect_err("bad JSON must fail"));
    assert!(error.contains("invalid JSON"), "{error}");
    assert!(!error.contains("bad-json-cookie"), "cookie leaked into error: {error}");
    assert!(!error.contains(PASSWORD) && !error.contains(EMAIL) && !error.contains("leaked-token"), "stdout preview leaked secrets: {error}");
    assert!(error.contains("password=***") && error.contains("email=***") && error.contains("token=***"), "stdout preview must be redacted: {error}");

    let missing = dir.path().join("does-not-exist.mjs");
    let error = format!("{:#}", login(&WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&missing)).expect_err("missing helper must fail"));
    assert!(error.contains("not found"), "{error}");
}

#[test]
fn helper_timeout_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_simple_helper(dir.path(), "sleeping-helper", MockMode::Sleep);
    let request = WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&helper).with_timeout(Duration::from_millis(500));
    let started = Instant::now();
    let error = login(&request).expect_err("sleeping helper must time out");
    let elapsed = started.elapsed();
    let message = format!("{error:#}");
    assert!(message.contains("timed out"), "{message}");
    assert!(elapsed >= Duration::from_millis(400), "returned too early: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(4), "timeout not bounded: {elapsed:?}");
}

#[cfg(windows)]
#[test]
fn windows_cmd_helper_in_a_directory_with_spaces_is_supported() {
    let root = tempfile::tempdir().unwrap();
    let spaced = root.path().join("helper dir with spaces");
    fs::create_dir_all(&spaced).unwrap();
    let helper = write_stateful_helper(&spaced);
    let session = login(&WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&helper)).expect("helper path with spaces");
    assert_eq!(session.cookie, INITIAL_COOKIE);
    assert_eq!(helper_calls(&spaced), 1);
}

fn node_available() -> bool {
    Command::new("node").arg("--version").output().map(|output| output.status.success()).unwrap_or(false)
}

#[test]
fn node_mjs_helper_receives_credentials_only_through_env_and_uses_isolated_cookie_file() {
    if !node_available() {
        eprintln!("skipping Node .mjs helper test: node not found on PATH");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("mock-wps-email-login.mjs");
    let script_body = [
        "import fs from 'node:fs';",
        "const args = process.argv.slice(2);",
        "const outIndex = args.indexOf('--cookie-out');",
        "const out = outIndex >= 0 ? args[outIndex + 1] : '';",
        "fs.writeFileSync(process.argv[1] + '.log.json', JSON.stringify({ args, email: process.env.WPS_EMAIL, password: process.env.WPS_PASSWORD, headless: process.env.WPS_HEADLESS }));",
        "if (!out || !process.env.WPS_EMAIL || !process.env.WPS_PASSWORD) { console.error('mock missing env or cookie-out'); process.exit(2); }",
        "fs.writeFileSync(out, 'wps_sid=node-cookie; kso_sid=node-kso');",
        "console.log(JSON.stringify({ result: 'ok', email: process.env.WPS_EMAIL, userid: 77, loginmode: 'email:n***e@example.test', cookie_bytes: 36 }));",
        "console.error('mock diagnostics on stderr are harmless');",
    ]
    .join("\n");
    write_file(&script, &script_body);

    let request = WpsEmailLoginRequest::new(EMAIL, PASSWORD).with_helper(&script).with_headless(false);
    let session = login(&request).expect("node mock helper login");
    assert_eq!(session.cookie, "wps_sid=node-cookie; kso_sid=node-kso");
    assert_eq!(session.user_id, 77);
    assert_eq!(session.email, EMAIL);
    assert_eq!(session.login_mode, "email:n***e@example.test");
    assert!(!format!("{session:?}").contains("node-cookie"), "session Debug must redact the cookie");

    let log: Value = serde_json::from_str(&fs::read_to_string(dir.path().join("mock-wps-email-login.mjs.log.json")).unwrap()).unwrap();
    let args: Vec<String> = log["args"].as_array().unwrap().iter().map(|value| value.as_str().unwrap().to_owned()).collect();
    assert!(args.iter().any(|arg| arg == "--headed"), "headless=false must pass --headed: {args:?}");
    let out_index = args.iter().position(|arg| arg == "--cookie-out").expect("--cookie-out argument");
    let cookie_path = PathBuf::from(&args[out_index + 1]);
    assert!(!cookie_path.exists(), "temporary cookie file must be removed after the cookie is read");
    assert!(!args.iter().any(|arg| arg.contains(PASSWORD)), "password must not be passed in argv: {args:?}");
    assert!(!args.iter().any(|arg| arg == EMAIL), "email must not be passed in argv: {args:?}");
    assert_eq!(log["email"], EMAIL);
    assert_eq!(log["password"], PASSWORD);
    assert_eq!(log["headless"], "0");
}
