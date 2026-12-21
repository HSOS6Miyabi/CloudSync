//! Headless NWAFU campus-login CLI example.
//!
//! Reads `NWAFU_USERNAME`, `NWAFU_PASSWORD`, `NWAFU_TOTP_SECRET` from the
//! environment and prints a credential-free summary. With `WPS_COOKIE_OUT`
//! set, writes the raw WPS Cookie header to that file for other tools.

use anyhow::Result;
use wps365_sdk::auth::nwafu::{login, NwafuLoginRequest};

fn main() -> Result<()> {
    let request = NwafuLoginRequest::new(
        std::env::var("NWAFU_USERNAME").unwrap_or_default(),
        std::env::var("NWAFU_PASSWORD").unwrap_or_default(),
        std::env::var("NWAFU_TOTP_SECRET").unwrap_or_default(),
    );
    let session = login(&request)?;
    if let Ok(path) = std::env::var("WPS_COOKIE_OUT") {
        if !path.trim().is_empty() {
            std::fs::write(&path, &session.cookie)?;
        }
    }
    let summary = serde_json::json!({
        "result": "ok",
        "user_id": session.user_id,
        "company_id": session.company_id,
        "display_name": session.display_name,
        "cookie_bytes": session.cookie.len(),
    });
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}
