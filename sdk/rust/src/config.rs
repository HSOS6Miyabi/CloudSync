//! Configuration accepted by the SDK.
//!
//! The SDK only needs three things from a host application's storage
//! configuration: the backend name, string options and credential environment
//! variable names. Implement [`WpsConfig`] for an existing configuration type
//! to pass it directly to [`crate::WpsClient::from_config`] or
//! [`crate::ops::inspect`], or use the ready-made [`Config`] type.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

/// Minimal view of a storage configuration required by the WPS SDK.
///
/// `credentials` holds *names of environment variables*, never secret values.
pub trait WpsConfig {
    /// Storage backend name; must be `"wps"` for WPS operations.
    fn backend(&self) -> &str;
    /// Read a non-secret option such as `drive_base`, `account_base`,
    /// `plus_base`, `scope` or `folders`.
    fn option(&self, key: &str) -> Option<&str>;
    /// Read the name of the environment variable holding a credential.
    fn credential(&self, key: &str) -> Option<&str>;
}

/// Standalone configuration for the WPS SDK.
///
/// ```no_run
/// use wps365_sdk::Config;
///
/// let config = Config::wps()
///     .with_option("scope", "folders")
///     .with_option("folders", "12345:0");
/// let client = wps365_sdk::WpsClient::from_config(&config, None)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
///
/// A cookie can be supplied either as an inline option (`options.cookie`) or,
/// preferably, through an environment variable named by `credentials.cookie`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub backend: String,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, String>,
}

impl Config {
    /// Create a configuration for the `wps` backend.
    pub fn wps() -> Self {
        Self { backend: "wps".into(), ..Self::default() }
    }

    /// Set a non-secret option, builder style.
    pub fn with_option(mut self, key: &str, value: &str) -> Self {
        self.options.insert(key.into(), value.into());
        self
    }

    /// Name the environment variable holding the WPS Cookie header.
    /// The variable is read when the client is constructed.
    pub fn with_cookie_env(mut self, variable: &str) -> Self {
        self.credentials.insert("cookie".into(), variable.into());
        self
    }

    /// Enable WPS native email/password login with inline credentials
    /// (`wps_email`, `wps_password`). Prefer
    /// [`Self::with_wps_email_from_env`] for configuration files so the
    /// password is not persisted. When both email and NWAFU credentials are
    /// configured, native email/password login takes precedence.
    pub fn with_wps_email(mut self, email: &str, password: &str) -> Self {
        self.options.insert("wps_email".into(), email.into());
        self.options.insert("wps_password".into(), password.into());
        self
    }

    /// Reference WPS email/password through environment variables
    /// (`credentials.wps_email` / `credentials.wps_password`). Without these,
    /// the `WPS_EMAIL` / `WPS_PASSWORD` environment variables are a fallback.
    pub fn with_wps_email_from_env(mut self, email_env: &str, password_env: &str) -> Self {
        self.credentials.insert("wps_email".into(), email_env.into());
        self.credentials.insert("wps_password".into(), password_env.into());
        self
    }

    /// Set the optional WPS email-login helper path (`.exe` or `.mjs`; a
    /// directory containing `wps-email-login.*` is also accepted). Without it,
    /// `CLOUDSYNC_WPS_EMAIL_HELPER` and auto-discovery are used.
    pub fn with_wps_email_helper(mut self, helper: impl AsRef<Path>) -> Self {
        self.options.insert("wps_email_helper".into(), helper.as_ref().to_string_lossy().into_owned());
        self
    }

    /// Enable the transparent compress-then-encrypt pipeline using the values
    /// in `transform` (writes `transform_*` options).
    ///
    /// Passwords are written inline by this helper; for configuration files
    /// prefer [`Self::with_transform_secrets_from_env`] so only environment
    /// variable names are persisted.
    pub fn with_transform(mut self, transform: &crate::transform::TransformConfig) -> Self {
        for (key, value) in transform.to_options() {
            self.options.insert(key, value);
        }
        self
    }

    /// Reference crypt secrets through environment variables (recommended):
    /// `transform_crypt_password` names `password_env`, and optionally
    /// `transform_crypt_password2` names `password2_env` (the OpenList/rclone
    /// salt). Credential references take precedence over inline options.
    pub fn with_transform_secrets_from_env(mut self, password_env: &str, password2_env: Option<&str>) -> Self {
        self.credentials.insert("transform_crypt_password".into(), password_env.into());
        match password2_env {
            Some(name) => {
                self.credentials.insert("transform_crypt_password2".into(), name.into());
            }
            None => {
                self.credentials.remove("transform_crypt_password2");
            }
        }
        self
    }

    /// Load a JSON configuration file.
    pub fn read(path: &Path) -> Result<Self> {
        ensure!(std::fs::metadata(path)?.len() <= 1024 * 1024, "storage configuration is too large");
        let config: Self = serde_json::from_reader(File::open(path).context("open WPS configuration")?)?;
        ensure!(config.backend == "wps", "WPS configuration requires backend 'wps'");
        Ok(config)
    }
}

impl WpsConfig for Config {
    fn backend(&self) -> &str {
        &self.backend
    }
    fn option(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }
    fn credential(&self, key: &str) -> Option<&str> {
        self.credentials.get(key).map(String::as_str)
    }
}
