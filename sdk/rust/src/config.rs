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
