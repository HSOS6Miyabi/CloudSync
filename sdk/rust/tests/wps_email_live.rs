//! Opt-in live test for WPS native email/password login.
//!
//! Performs at most **one** real helper login (one browser/GeeTest solve),
//! then verifies that a second client reuses `wps-session.json` without
//! invoking the helper again. Credentials come from `WPS_EMAIL` /
//! `WPS_PASSWORD` (never stored in the repository). The helper is discovered
//! automatically in `tools/wps-email-login`; set `CLOUDSYNC_WPS_EMAIL_HELPER`
//! to override its path.
//!
//! ```powershell
//! $env:WPS_EMAIL = '<account email>'
//! $env:WPS_PASSWORD = '<account password>'
//! cargo test -p wps365-sdk --test wps_email_live -- --ignored --nocapture
//! ```
//!
//! WPS may rate-limit/risk-control repeated logins: run this only when needed.

use std::fs;
use std::time::{Duration, Instant};

use wps365_sdk::{Config, WpsClient};

#[test]
#[ignore = "performs one real WPS native email/password browser-helper login; set WPS_EMAIL and WPS_PASSWORD"]
fn live_native_email_login_then_session_reuse_without_second_login() {
    let email_set = std::env::var("WPS_EMAIL").map(|value| !value.trim().is_empty()).unwrap_or(false);
    let password_set = std::env::var("WPS_PASSWORD").map(|value| !value.trim().is_empty()).unwrap_or(false);
    if !email_set || !password_set {
        eprintln!("skipping live WPS email login: WPS_EMAIL and WPS_PASSWORD must be set");
        return;
    }

    let state = tempfile::tempdir().expect("temporary WPS state directory");
    let session_path = state.path().join("wps-session.json");

    // Config::wps() with no inline credentials exercises the WPS_EMAIL /
    // WPS_PASSWORD environment fallback; no helper path exercises auto-discovery
    // of tools/wps-email-login beside the repository. The helper is invoked
    // exactly once here because the fresh state directory has no session.
    let config = Config::wps();
    let started = Instant::now();
    let client = WpsClient::from_config(&config, Some(state.path())).expect("initial live WPS email/password login through the helper");
    let initial_elapsed = started.elapsed();
    let first_cookie = client.cookie_header();
    let cookie_count = first_cookie.split(';').filter(|part| !part.trim().is_empty()).count();
    assert!(first_cookie.contains('='), "helper must return a raw Cookie header");
    assert!(first_cookie.to_ascii_lowercase().contains("wps_sid="), "helper cookie must include wps_sid");

    let info = client.login_info().expect("WPS islogin after the helper login");
    assert_eq!(info.result, "ok");
    assert!(info.userid > 0, "islogin must report a WPS user id: {info:?}");
    assert!(info.loginmode.starts_with("email"), "unexpected loginmode from WPS islogin: {:?}", info.loginmode);

    let session: serde_json::Value = serde_json::from_str(&fs::read_to_string(&session_path).expect("wps-session.json must be persisted")).expect("valid session JSON");
    assert_eq!(session["cookie"], first_cookie.as_str());
    assert_eq!(
        session["source_hash"],
        blake3::hash(format!("wps-email-login-v1:{}:https://account.wps.cn", std::env::var("WPS_EMAIL").unwrap().trim().to_ascii_lowercase()).as_bytes()).to_hex().as_str()
    );
    let modified = fs::metadata(&session_path).unwrap().modified().unwrap();

    eprintln!(
        "[live] initial native email/password helper login: {:.1}s, userid={}, companyid={}, loginmode={:?}, cookie_bytes={}, cookies={}, persisted={}",
        initial_elapsed.as_secs_f64(),
        info.userid,
        info.companyid,
        info.loginmode,
        first_cookie.len(),
        cookie_count,
        session_path.display()
    );

    // A second client with the same state directory must reuse the persisted
    // cookie: construction stays fast, the helper is not launched, and nothing
    // is rewritten. WPS islogin through this client proves the cookie is live.
    let started = Instant::now();
    let second = WpsClient::from_config(&config, Some(state.path())).expect("second client must reuse persisted session");
    assert_eq!(second.cookie_header(), first_cookie);
    let info2 = second.login_info().expect("WPS islogin with the reused session cookie");
    let reuse_elapsed = started.elapsed();
    assert_eq!(info2.userid, info.userid);
    assert_eq!(info2.result, "ok");
    assert!(reuse_elapsed < Duration::from_secs(5), "second client took {reuse_elapsed:?}; it should reuse wps-session.json without launching the helper");
    assert_eq!(fs::metadata(&session_path).unwrap().modified().unwrap(), modified, "session reuse must not rewrite wps-session.json");

    eprintln!(
        "[live] second client reused persisted session without helper login: {:.2}s, userid={}, loginmode={:?}",
        reuse_elapsed.as_secs_f64(),
        info2.userid,
        info2.loginmode
    );
}
