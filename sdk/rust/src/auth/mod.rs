//! Authentication helpers.
//!
//! WPS operations authenticate with a `Cookie` header. A caller can supply a
//! cookie captured from a signed-in WPS session (see [`crate::Config`]) or use
//! the native WPS session renewal in [`crate::WpsClient`].
//!
//! The [`nwafu`] submodule implements the pure-HTTP campus-network (NWAFU)
//! SSO password + TOTP login flow that obtains a WPS cookie automatically.
//! Its public items are re-exported here; it never contains real credentials.

/// NWAFU (Northwest A&F University) campus-network WPS sign-in.
///
/// [`nwafu::login`] performs the official WPS NWAFU SSO + TOTP flow and returns
/// a ready-to-use cookie. [`crate::WpsClient::from_config`] also invokes it on
/// demand when configured with `nwafu_*` credentials and retries it when WPS
/// session renewal fails. Public items are re-exported from `auth` as well.
pub mod nwafu;

pub use nwafu::*;
