//! Authentication helpers.
//!
//! WPS operations authenticate with a `Cookie` header. A caller can supply a
//! cookie captured from a signed-in WPS session (see [`crate::Config`]) or use
//! the native WPS session renewal in [`crate::WpsClient`].
//!
//! Two automatic login flows are available:
//!
//! * [`wps_email`] — WPS native email/password login through the bundled
//!   browser helper (Geetest v4 is solved by the helper). Configure
//!   `wps_email` / `wps_password`; see [`crate::Config`].
//! * [`nwafu`] — pure-HTTP campus-network (NWAFU) SSO password + TOTP login.
//!   Its public items are re-exported here; it never contains real credentials.
//!
//! When both credential sets are complete, native email/password login takes
//! precedence over NWAFU. An explicit cookie always takes precedence over both.
//! Partial lower-precedence credentials are ignored when a higher mode is
//! selected or another complete credential mode exists; a missing/empty env
//! var named by `credentials.cookie` is an error and does not fall through.

/// NWAFU (Northwest A&F University) campus-network WPS sign-in.
///
/// [`nwafu::login`] performs the official WPS NWAFU SSO + TOTP flow and returns
/// a ready-to-use cookie. [`crate::WpsClient::from_config`] also invokes it on
/// demand when configured with `nwafu_*` credentials and retries it when WPS
/// session renewal fails. Public items are re-exported from `auth` as well.
pub mod nwafu;

pub use nwafu::*;

/// WPS native email/password login through the bundled browser helper.
///
/// [`wps_email::login`] runs the helper with credentials in its environment
/// and returns a fresh WPS session cookie. [`crate::WpsClient::from_config`]
/// invokes it when no reusable `wps-session.json` cookie exists and again once
/// when `grant_token` renewal or an authenticated request fails.
pub mod wps_email;

pub use wps_email::{WpsEmailLoginRequest, WpsEmailSession};
