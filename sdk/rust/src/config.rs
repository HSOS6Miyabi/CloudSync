//! Configuration accepted by the SDK.
//!
//! The SDK only needs three things from a host application's storage
//! configuration: the backend name, string options and credential environment
//! variable names. Implement [`WpsConfig`] for an existing configuration type
//! to pass it directly to [`crate::WpsClient::from_config`] or
//! [`crate::ops::inspect`], or use the ready-made [`Config`] type.

use anyhow::{ensure, Context, Result};
use cloudsync_transfer_io::connection_security::{ConnectionSecurity, CONNECTION_SECURITY_OPTION_KEYS};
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
    /// `plus_base`, `scope`, `folders` or the four shared connection security
    /// options (canonical `true`/`false` strings). The ordinary HTTP connection
    /// follows only same-origin anonymous redirects by default; TLS is verified.
    fn option(&self, key: &str) -> Option<&str>;
    /// Read the name of the environment variable holding a credential.
    fn credential(&self, key: &str) -> Option<&str>;
}

/// Shared policy admission for standalone and host-provided configurations.
/// A policy value is never loaded from the credentials namespace.
pub(crate) fn connection_security_for_config<C:WpsConfig+?Sized>(config:&C)->Result<ConnectionSecurity>{
    ensure!(CONNECTION_SECURITY_OPTION_KEYS.iter().all(|key|config.credential(key).is_none()),
        "connection security choices belong to non-secret storage options");
    Ok(ConnectionSecurity::from_lookup(|key|config.option(key))?)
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
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub backend: String,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Options can contain legacy inline tokens or passwords. Never print values.
        f.debug_struct("Config")
            .field("backend", &self.backend)
            .field("option_keys", &self.options.keys().collect::<Vec<_>>())
            .field("credential_keys", &self.credentials.keys().collect::<Vec<_>>())
            .finish()
    }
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

    /// Enable the legacy transparent compress-then-encrypt pipeline.
    /// Historical behavior: insert the supplied options, preserving existing
    /// references and inline values. References take precedence when resolved.
    /// The serialized options may contain plaintext values; callers requiring
    /// reference-only options can explicitly select the methods below.
    pub fn with_transform(mut self,transform:&crate::transform::TransformConfig)->Self{
        for (key,value) in transform.to_options(){self.options.insert(key,value);}
        self
    }
    /// Add the V2 recipe, using the same explicit option-map semantics.
    pub fn with_transform_v2(mut self,transform:&crate::transform::TransformConfigV2)->Self{
        for (key,value) in transform.to_options(){self.options.insert(key,value);}
        self
    }
    /// Explicit opt-in: do not retain or reintroduce duplicate inline secrets
    /// when the caller has selected corresponding credential references.
    pub fn with_transform_without_duplicate_inline_secrets(self,transform:&crate::transform::TransformConfig)->Self{
        self.with_transform_reference_options(transform.to_options())
    }
    pub fn with_transform_v2_without_duplicate_inline_secrets(self,transform:&crate::transform::TransformConfigV2)->Self{
        self.with_transform_reference_options(transform.to_options())
    }
    fn with_transform_reference_options(mut self,options:std::collections::BTreeMap<String,String>)->Self{
        let referenced=self.credentials.get("transform_crypt_password").is_some_and(|v|!v.trim().is_empty());
        let referenced_salt=referenced||self.credentials.get("transform_crypt_password2").is_some_and(|v|!v.trim().is_empty());
        if referenced{self.options.remove("transform_crypt_password");}
        if referenced_salt{self.options.remove("transform_crypt_password2");}
        for (key,value) in options{
            if (referenced&&key=="transform_crypt_password")||(referenced_salt&&key=="transform_crypt_password2"){continue;}
            self.options.insert(key,value);
        }
        self
    }

    /// Set legacy credential-reference names. Existing inline options are
    /// retained; explicit credential references retain their original
    /// resolution precedence. A missing salt reference permits the historical
    /// inline salt fallback. This does not sanitize serialized configuration.
    pub fn with_transform_secrets_from_env(mut self,password_env:&str,password2_env:Option<&str>)->Self{
        self.credentials.insert("transform_crypt_password".into(),password_env.into());
        match password2_env{
            Some(name)=>{self.credentials.insert("transform_crypt_password2".into(),name.into());}
            None=>{self.credentials.remove("transform_crypt_password2");}
        }
        self
    }
    /// Explicit opt-in: remove the existing inline passwords before setting
    /// references. A missing salt reference means no inline salt fallback.
    pub fn with_transform_secrets_from_env_only(mut self,password_env:&str,password2_env:Option<&str>)->Self{
        self.options.remove("transform_crypt_password");
        self.options.remove("transform_crypt_password2");
        self.with_transform_secrets_from_env(password_env,password2_env)
    }

    /// Load a JSON configuration file.
    pub fn read(path: &Path) -> Result<Self> {
        ensure!(std::fs::metadata(path)?.len() <= 1024 * 1024, "storage configuration is too large");
        let config: Self = serde_json::from_reader(File::open(path).context("open WPS configuration")?)?;
        ensure!(config.backend == "wps", "WPS configuration requires backend 'wps'");
        connection_security_for_config(&config)?;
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
