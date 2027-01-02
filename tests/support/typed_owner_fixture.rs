//! Shared synthetic typed-owner fixture helpers for integration tests.
//!
//! Every helper routes through real production CLI flags or
//! `RegisteredWorkspaceRoute` qualification entrypoints with isolated temporary
//! registry directories; no legacy fallback or production gate is bypassed.

#![allow(dead_code)]

use anyhow::Result;
use cloudsync::{
    model::Workspace,
    processor_family::ProcessorFamily,
    processor_family_gate::{RegisteredWorkspaceRoute, VerifiedProcessorFamily},
    remote_store::Config,
};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub fn prepare_isolated_registry_root(app: &Path) -> Result<()> {
    fs::create_dir_all(app)?;
    #[cfg(target_os = "macos")]
    fs::create_dir_all(app.join("Library").join("Application Support"))?;
    Ok(())
}

pub fn apply_isolated_registry_env(cmd: &mut Command, app: &Path) {
    cmd.env("LOCALAPPDATA", app)
        .env("APPDATA", app)
        .env("XDG_STATE_HOME", app)
        .env("HOME", app)
        .env_remove("CLOUDSYNC_DESKTOP_PROFILE");
}

pub fn apply_typed_profile_args(cmd: &mut Command, profile: &str, family: &str, enroll: bool) {
    cmd.args(["--desktop-profile", profile, "--processor-family", family]);
    if enroll {
        cmd.arg("--enroll-processor-family");
    }
}

pub fn workspace_registration_path(app: &Path, profile: &str) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        app.join("Library")
            .join("Application Support")
            .join("CloudSync")
            .join("Workspaces")
            .join(format!("{profile}.json"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        app.join("CloudSync")
            .join("Workspaces")
            .join(format!("{profile}.json"))
    }
}

pub struct ScopedRegistryEnv {
    local_app_data: Option<OsString>,
    app_data: Option<OsString>,
    xdg_state_home: Option<OsString>,
    home: Option<OsString>,
}

impl ScopedRegistryEnv {
    pub fn set(app: &Path) -> Result<Self> {
        prepare_isolated_registry_root(app)?;
        let saved = Self {
            local_app_data: std::env::var_os("LOCALAPPDATA"),
            app_data: std::env::var_os("APPDATA"),
            xdg_state_home: std::env::var_os("XDG_STATE_HOME"),
            home: std::env::var_os("HOME"),
        };
        std::env::set_var("LOCALAPPDATA", app);
        std::env::set_var("APPDATA", app);
        std::env::set_var("XDG_STATE_HOME", app);
        std::env::set_var("HOME", app);
        Ok(saved)
    }
}

impl Drop for ScopedRegistryEnv {
    fn drop(&mut self) {
        let restore = |key: &str, val: Option<OsString>| {
            if let Some(prev) = val {
                std::env::set_var(key, prev);
            } else {
                std::env::remove_var(key);
            }
        };
        restore("LOCALAPPDATA", self.local_app_data.take());
        restore("APPDATA", self.app_data.take());
        restore("XDG_STATE_HOME", self.xdg_state_home.take());
        restore("HOME", self.home.take());
    }
}

pub fn enroll_typed_config_workspace(
    profile: &str,
    root: &Path,
    state: &Path,
    mode: &str,
    cloud: bool,
    family: ProcessorFamily,
    config: &Config,
) -> Result<(Workspace, VerifiedProcessorFamily)> {
    RegisteredWorkspaceRoute::preflight(profile, root, state, mode, cloud, family, config, true)?
        .open(config)
}

pub fn reopen_typed_config_workspace(
    profile: &str,
    root: &Path,
    state: &Path,
    mode: &str,
    cloud: bool,
    family: ProcessorFamily,
    config: &Config,
) -> Result<(Workspace, VerifiedProcessorFamily)> {
    RegisteredWorkspaceRoute::preflight(profile, root, state, mode, cloud, family, config, false)?
        .open(config)
}

pub fn enroll_typed_native_client_workspace(
    profile: &str,
    root: &Path,
    state: &Path,
    endpoint: &str,
    cloud: bool,
) -> Result<(Workspace, VerifiedProcessorFamily)> {
    RegisteredWorkspaceRoute::preflight_native_client(profile, root, state, endpoint, cloud, true)?
        .open_native_client(endpoint)
}
