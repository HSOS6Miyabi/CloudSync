//! End-to-end subprocess and library acceptance tests for Google Drive
//! synchronization, CLI guardrails, storage-test read-only enforcement,
//! Direct mode rejection, shared-storage destination binding, secret-safe
//! fail-closed credential handling, storage-usage reporting, and ordinary
//! non-cloud workspace registry enforcement.
//!
//! All tests are strictly offline and hermetic: no production HTTPS settings
//! are weakened, no real Google API requests are made, and every subprocess
//! runs with isolated temp `LOCALAPPDATA` / `APPDATA` directories.

#[path = "support/typed_owner_fixture.rs"]
mod typed_owner_fixture;

use cloudsync::remote_store::OpenStore;
use anyhow::Result;
use cloudsync::{
    google_drive::{test_connection, Drive},
    processor_family::ProcessorFamily,
    remote_store::Config,
    vfs_mount::capacity::UsageReport,
    workspaces::{check_google_drive_storage, Registry},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::{Command, Output},
    sync::Mutex,
};

static LOCALAPPDATA_LOCK: Mutex<()> = Mutex::new(());

fn cloudsync_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cloudsync")
}

fn base_cmd(cwd: &Path, app_dir: &Path) -> Command {
    let _ = typed_owner_fixture::prepare_isolated_registry_root(app_dir);
    let mut cmd = Command::new(cloudsync_bin());
    cmd.current_dir(cwd).env_remove("CLOUDSYNC_TOKEN");
    typed_owner_fixture::apply_isolated_registry_env(&mut cmd, app_dir);
    cmd
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn gdrive_access_config_json(root_id: &str, token_env: &str) -> Value {
    json!({
        "backend": "google-drive",
        "processor_family":"cloudsync",
        "options": {
            "root_id": root_id
        },
        "credentials": {
            "access_token": token_env
        }
    })
}

fn gdrive_offline_config_json(
    root_id: &str,
    client_id_env: &str,
    client_secret_env: &str,
    refresh_token_env: &str,
) -> Value {
    json!({
        "backend": "google-drive",
        "processor_family":"cloudsync",
        "options": {
            "root_id": root_id
        },
        "credentials": {
            "client_id": client_id_env,
            "client_secret": client_secret_env,
            "refresh_token": refresh_token_env
        }
    })
}

fn assert_output_contains_no_secrets(output: &Output, secrets: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in secrets {
        assert!(
            !stdout.contains(secret),
            "stdout leaked secret `{secret}`: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "stderr leaked secret `{secret}`: {stderr}"
        );
    }
}

#[test]
fn google_drive_cli_help_documents_flags_defaults_and_opt_in_deletions() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    fs::create_dir(&app)?;

    let top = base_cmd(tmp.path(), &app).arg("--help").output()?;
    assert!(
        top.status.success(),
        "cloudsync --help failed: {}",
        String::from_utf8_lossy(&top.stderr)
    );
    let top_help = String::from_utf8_lossy(&top.stdout);
    assert!(
        top_help.contains("google-drive"),
        "top-level --help should list google-drive subcommand:\n{top_help}"
    );

    let out = base_cmd(tmp.path(), &app)
        .args(["google-drive", "--help"])
        .output()?;
    assert!(
        out.status.success(),
        "cloudsync google-drive --help failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    for required in [
        "--root",
        "--state",
        "--storage",
        "--once",
        "--interval",
        "--delete-local",
        "--delete-remote",
        "[default: 60]",
    ] {
        assert!(
            help.contains(required),
            "google-drive --help missing `{required}`:\n{help}"
        );
    }
    assert!(
        help.contains("Drive") && help.contains("trash"),
        "google-drive --help should explain opt-in Drive deletion semantics:\n{help}"
    );
    Ok(())
}

#[test]
fn google_drive_cli_interval_bounds_enforced_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let storage = tmp.path().join("drive.json");
    fs::create_dir(&app)?;
    fs::create_dir(&root)?;
    let missing_env = "CLOUDSYNC_TEST_GDRIVE_INTERVAL_MISSING_TOKEN";
    write_json(&storage, &gdrive_access_config_json("folder1", missing_env))?;

    for bad_interval in ["0", "86401", "-1", "abc"] {
        let out = base_cmd(tmp.path(), &app)
            .env_remove(missing_env)
            .args(["google-drive", "--desktop-profile", "gdrive-interval-bad", "--root"])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .arg("--storage")
            .arg(&storage)
            .args(["--once", "--interval", bad_interval])
            .output()?;
        assert!(
            !out.status.success(),
            "interval `{bad_interval}` must be rejected"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        if matches!(bad_interval, "0" | "86401") {
            assert!(
                stderr.contains("1..=86400"),
                "expected 1..=86400 range message for --interval {bad_interval}, got:\n{stderr}"
            );
        }
        assert!(
            !state.exists(),
            "rejected interval `{bad_interval}` must not create state dir"
        );
        assert!(
            !app.join("CloudSync").join("Workspaces").exists(),
            "rejected interval `{bad_interval}` must not create workspace registry"
        );
    }

    // Both inclusive boundary values (1 and 86400) must pass CLI parsing and
    // proceed to credential resolution rather than failing interval validation.
    for valid_boundary in ["1", "86400"] {
        let mut cmd = base_cmd(tmp.path(), &app);
        typed_owner_fixture::apply_typed_profile_args(
            &mut cmd,
            "gdrive-interval-boundary",
            "cloudsync",
            true,
        );
        let out = cmd
            .env_remove(missing_env)
            .args(["google-drive", "--root"])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .arg("--storage")
            .arg(&storage)
            .args(["--once", "--interval", valid_boundary])
            .output()?;
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("missing Google Drive credential for access_token"),
            "valid boundary --interval {valid_boundary} should pass CLI parsing and fail on missing credential, got:\n{stderr}"
        );
        assert!(
            !stderr.contains("1..=86400"),
            "valid boundary --interval {valid_boundary} must not trigger interval range error:\n{stderr}"
        );
        assert!(
            !state.exists(),
            "failed credential lookup for boundary --interval {valid_boundary} must not create state dir"
        );
    }
    Ok(())
}

#[test]
fn google_drive_config_inside_workspace_rejected_by_library_and_cli() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("workspace");
    let nested_dir = root.join("sub").join("nested");
    let state = tmp.path().join("state");
    fs::create_dir(&app)?;
    fs::create_dir_all(&nested_dir)?;

    let outside_cfg = tmp.path().join("drive.json");
    let inside_direct_cfg = root.join("drive.json");
    let inside_nested_cfg = nested_dir.join("drive.json");
    let missing_env = "CLOUDSYNC_TEST_GDRIVE_INSIDE_MISSING_TOKEN";
    let cfg_val = gdrive_access_config_json("folder1", missing_env);
    write_json(&outside_cfg, &cfg_val)?;
    write_json(&inside_direct_cfg, &cfg_val)?;
    write_json(&inside_nested_cfg, &cfg_val)?;

    // Library checks
    check_google_drive_storage(&root, &outside_cfg)?;

    let direct_err = check_google_drive_storage(&root, &inside_direct_cfg)
        .unwrap_err()
        .to_string();
    assert!(
        direct_err.contains("keep Google Drive storage configuration outside the workspace"),
        "unexpected direct inside-workspace error: {direct_err}"
    );

    let nested_err = check_google_drive_storage(&root, &inside_nested_cfg)
        .unwrap_err()
        .to_string();
    assert!(
        nested_err.contains("keep Google Drive storage configuration outside the workspace"),
        "unexpected nested inside-workspace error: {nested_err}"
    );

    let file_as_root = tmp.path().join("not-a-dir.txt");
    fs::write(&file_as_root, b"x")?;
    let file_root_err = check_google_drive_storage(&file_as_root, &outside_cfg)
        .unwrap_err()
        .to_string();
    assert!(
        file_root_err.contains("Google Drive workspace must be an existing directory"),
        "unexpected file-as-root error: {file_root_err}"
    );
    assert!(check_google_drive_storage(&tmp.path().join("does-not-exist"), &outside_cfg).is_err());

    // Subprocess CLI checks for both top-level and nested config inside --root.
    for cfg_path in [&inside_direct_cfg, &inside_nested_cfg] {
        let out = base_cmd(tmp.path(), &app)
            .env_remove(missing_env)
            .args([
                "google-drive",
                "--desktop-profile",
                "gdrive-inside-reject",
                "--root",
            ])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .arg("--storage")
            .arg(cfg_path)
            .arg("--once")
            .output()?;
        assert!(
            !out.status.success(),
            "config inside workspace ({}) must be rejected by CLI",
            cfg_path.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("keep Google Drive storage configuration outside the workspace"),
            "unexpected CLI stderr for {}: {stderr}",
            cfg_path.display()
        );
        assert!(
            !state.exists(),
            "inside-workspace rejection must not create state dir"
        );
        assert!(
            !app.join("CloudSync").join("Workspaces").join("gdrive-inside-reject.json").exists(),
            "inside-workspace rejection must not register desktop profile"
        );
    }
    Ok(())
}

#[test]
fn google_drive_cli_rejects_non_google_drive_backends_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let local_store_dir = tmp.path().join("local-store");
    fs::create_dir(&app)?;
    fs::create_dir(&root)?;
    fs::create_dir(&local_store_dir)?;

    let configs = [
        (
            "local.json",
            json!({
                "backend": "local",
                "processor_family":"cloudsync",
                "options": { "root": local_store_dir },
                "credentials": {}
            }),
        ),
        (
            "s3.json",
            json!({
                "backend": "s3",
                "processor_family":"cloudsync",
                "options": { "endpoint": "https://s3.invalid", "bucket": "b" },
                "credentials": {}
            }),
        ),
        (
            "wps.json",
            json!({
                "backend": "wps",
                "processor_family":"cloudsync",
                "options": { "space_id": "1" },
                "credentials": {}
            }),
        ),
        (
            "onedrive.json",
            json!({
                "backend": "onedrive",
                "processor_family":"cloudsync",
                "options": { "drive_id": "drive1" },
                "credentials": {}
            }),
        ),
    ];

    for (name, val) in configs {
        let cfg_path = tmp.path().join(name);
        write_json(&cfg_path, &val)?;

        let out = base_cmd(tmp.path(), &app)
            .args([
                "google-drive",
                "--desktop-profile",
                "gdrive-wrong-backend",
                "--root",
            ])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .arg("--storage")
            .arg(&cfg_path)
            .arg("--once")
            .output()?;
        assert!(
            !out.status.success(),
            "non-google-drive config `{name}` must be rejected"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("configured backend differs from cloud drive command"),
            "unexpected stderr for `{name}`:\n{stderr}"
        );
        assert!(
            !state.exists(),
            "wrong backend `{name}` must not create state dir"
        );
        assert!(
            !app.join("CloudSync").join("Workspaces").join("gdrive-wrong-backend.json").exists(),
            "wrong backend `{name}` must not register desktop profile"
        );

        let parsed = Config::read(&cfg_path)?;
        let open_err = Drive::open(&parsed).err().expect("Drive::open must fail").to_string();
        assert!(
            open_err.contains("expected google-drive storage"),
            "Drive::open error for `{name}`: {open_err}"
        );
        let probe_err = test_connection(&parsed).unwrap_err().to_string();
        assert!(
            probe_err.contains("expected google-drive storage"),
            "test_connection error for `{name}`: {probe_err}"
        );
    }
    Ok(())
}

#[test]
fn google_drive_storage_test_write_rejected_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let storage = tmp.path().join("drive.json");
    fs::create_dir(&app)?;
    let token_env = "CLOUDSYNC_TEST_GDRIVE_WRITE_PROBE_TOKEN";
    let canary_secret = "ya29.canary-secret-write-test-987654321";
    write_json(&storage, &gdrive_access_config_json("folder1", token_env))?;

    // 1. Without credentials set — proves read-only check fails before credential/network access.
    let out_missing = base_cmd(tmp.path(), &app)
        .env_remove(token_env)
        .args(["storage-test", "--storage"])
        .arg(&storage)
        .arg("--write")
        .output()?;
    assert!(!out_missing.status.success());
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(
        stderr_missing.contains("Google Drive storage-test is read-only. Omit --write."),
        "unexpected stderr without env:\n{stderr_missing}"
    );
    assert!(!String::from_utf8_lossy(&out_missing.stdout).contains("passed"));

    // 2. With credentials set — still fails closed immediately and never leaks secret.
    let out_present = base_cmd(tmp.path(), &app)
        .env(token_env, canary_secret)
        .args(["storage-test", "--storage"])
        .arg(&storage)
        .arg("--write")
        .output()?;
    assert!(!out_present.status.success());
    let stderr_present = String::from_utf8_lossy(&out_present.stderr);
    assert!(
        stderr_present.contains("Google Drive storage-test is read-only. Omit --write."),
        "unexpected stderr with env:\n{stderr_present}"
    );
    assert_output_contains_no_secrets(&out_present, &[canary_secret]);
    assert!(!String::from_utf8_lossy(&out_present.stdout).contains("passed"));
    Ok(())
}

#[test]
fn google_drive_storage_test_saved_card_modes_rejected_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let drive_cfg = tmp.path().join("drive.json");
    let local_dir = tmp.path().join("local-store");
    let local_cfg = tmp.path().join("local.json");
    fs::create_dir(&app)?;
    fs::create_dir(&local_dir)?;

    let token_env = "CLOUDSYNC_TEST_GDRIVE_SAVED_CARD_TOKEN";
    let canary_secret = "ya29.canary-saved-card-secret-112233";
    write_json(&drive_cfg, &gdrive_access_config_json("folder1", token_env))?;
    write_json(
        &local_cfg,
        &json!({
            "backend": "local",
            "processor_family":"cloudsync",
            "options": { "root": local_dir },
            "credentials": {}
        }),
    )?;

    let write_cases = [
        (
            &drive_cfg,
            true,
            "google-drive",
            "Saved Google Drive card requires read-only Google Drive verification",
        ),
        (
            &drive_cfg,
            true,
            "other",
            "Saved storage card does not authorize WPS or Google Drive writes",
        ),
        (
            &drive_cfg,
            true,
            "wps",
            "Saved WPS card requires read-only WPS verification",
        ),
        // Cross-backend and unknown saved-card modes without --write must also fail closed.
        (
            &drive_cfg,
            false,
            "wps",
            "Saved WPS card requires read-only WPS verification",
        ),
        (
            &drive_cfg,
            false,
            "other",
            "Saved storage card does not authorize WPS or Google Drive writes",
        ),
        (
            &local_cfg,
            false,
            "google-drive",
            "Saved Google Drive card requires read-only Google Drive verification",
        ),
        (&drive_cfg, false, "bogus-mode", "Unknown saved storage card mode"),
    ];

    for (cfg, write, mode, expected_err) in write_cases {
        let mut cmd = base_cmd(tmp.path(), &app);
        cmd.env(token_env, canary_secret)
            .args(["storage-test", "--storage"])
            .arg(cfg);
        if write {
            cmd.arg("--write");
        }
        cmd.args(["--saved-card-mode", mode]);
        let out = cmd.output()?;
        assert!(
            !out.status.success(),
            "storage-test (write={write}, mode={mode}) must fail closed"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "expected `{expected_err}` for write={write}, mode={mode}, got:\n{stderr}"
        );
        assert_output_contains_no_secrets(&out, &[canary_secret]);
        assert!(
            !app.join("CloudSync").join("Workspaces").exists(),
            "saved-card storage-test must never create workspace registry"
        );
    }

    // Read-only google-drive saved card with matching backend passes the saved-card
    // guard and fails cleanly on missing credential without creating workspace state.
    let readonly_missing = base_cmd(tmp.path(), &app)
        .env_remove(token_env)
        .args(["storage-test", "--storage"])
        .arg(&drive_cfg)
        .args(["--saved-card-mode", "google-drive"])
        .output()?;
    assert!(!readonly_missing.status.success());
    let stderr = String::from_utf8_lossy(&readonly_missing.stderr);
    assert!(
        stderr.contains("missing Google Drive credential for access_token"),
        "read-only google-drive saved card should pass guard and fail on missing credential:\n{stderr}"
    );
    assert!(!app.join("CloudSync").join("Workspaces").exists());
    Ok(())
}

#[test]
fn direct_mode_rejects_google_drive_config_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("root");
    let storage = tmp.path().join("drive.json");
    fs::create_dir(&app)?;
    fs::create_dir(&root)?;

    let token_env = "CLOUDSYNC_TEST_GDRIVE_DIRECT_REJECT_TOKEN";
    let canary_secret = "ya29.canary-direct-reject-secret-445566";
    // Use an explicit folder ID (not "root") to prove Direct rejection happens
    // specifically because google-drive is forbidden in Direct mode.
    write_json(
        &storage,
        &gdrive_access_config_json("folder_explicit_123", token_env),
    )?;

    // 0. Omitting --desktop-profile must fail closed at the Direct profile gate.
    let state0 = tmp.path().join("state0");
    let out0 = base_cmd(tmp.path(), &app)
        .env(token_env, canary_secret)
        .args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state0)
        .arg("--storage")
        .arg(&storage)
        .args(["--initialize", "--once"])
        .output()?;
    assert!(!out0.status.success());
    let stderr0 = String::from_utf8_lossy(&out0.stderr);
    assert!(
        stderr0.contains("registered profile required for Direct workspace"),
        "expected missing Direct profile rejection, got:\n{stderr0}"
    );
    assert_output_contains_no_secrets(&out0, &[canary_secret]);

    // 1. Typed Direct mode (--initialize --once)
    let state1 = tmp.path().join("state1");
    let mut cmd1 = base_cmd(tmp.path(), &app);
    typed_owner_fixture::apply_typed_profile_args(&mut cmd1, "gdrive-direct-reject-1", "cloudsync", true);
    let out1 = cmd1
        .env(token_env, canary_secret)
        .args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state1)
        .arg("--storage")
        .arg(&storage)
        .args(["--initialize", "--once"])
        .output()?;
    assert!(!out1.status.success());
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        stderr1.contains("use the native google-drive command for Google Drive synchronization"),
        "expected native google-drive Direct rejection, got:\n{stderr1}"
    );
    assert_output_contains_no_secrets(&out1, &[canary_secret]);

    // 2. Desktop-profile Direct mode must not publish a workspace registration.
    let state2 = tmp.path().join("state2");
    let mut cmd2 = base_cmd(tmp.path(), &app);
    typed_owner_fixture::apply_typed_profile_args(&mut cmd2, "gdrive-direct-reject", "cloudsync", true);
    let out2 = cmd2
        .env(token_env, canary_secret)
        .args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state2)
        .arg("--storage")
        .arg(&storage)
        .args(["--initialize", "--once"])
        .output()?;
    assert!(!out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("use the native google-drive command for Google Drive synchronization"),
        "expected native google-drive Direct rejection with desktop profile, got:\n{stderr2}"
    );
    assert!(
        !typed_owner_fixture::workspace_registration_path(&app, "gdrive-direct-reject").exists(),
        "rejected Direct google-drive launch must not commit desktop profile registration"
    );
    assert_output_contains_no_secrets(&out2, &[canary_secret]);

    // 3. Direct bidirectional mode must also reject google-drive fail-closed.
    let state3 = tmp.path().join("state3");
    let mut cmd3 = base_cmd(tmp.path(), &app);
    typed_owner_fixture::apply_typed_profile_args(&mut cmd3, "gdrive-direct-reject-3", "cloudsync", true);
    let out3 = cmd3
        .env(token_env, canary_secret)
        .args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state3)
        .arg("--storage")
        .arg(&storage)
        .args(["--initialize", "--sync-bidirectional", "--once"])
        .output()?;
    assert!(!out3.status.success());
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        stderr3.contains("Direct bidirectional synchronization requires Local, S3, WebDAV or SFTP storage")
            || stderr3.contains("use the native google-drive command for Google Drive synchronization"),
        "expected fail-closed Direct bidirectional rejection for google-drive, got:\n{stderr3}"
    );
    assert_output_contains_no_secrets(&out3, &[canary_secret]);
    Ok(())
}

#[test]
fn google_drive_shared_storage_root_alias_and_destination_fingerprint() -> Result<()> {
    let make_cfg = |root_id: Option<&str>, drive_id: Option<&str>, cred_var: &str| {
        let mut options = BTreeMap::new();
        if let Some(id) = root_id {
            options.insert("root_id".to_string(), id.to_string());
        }
        if let Some(d) = drive_id {
            options.insert("drive_id".to_string(), d.to_string());
        }
        let mut credentials = BTreeMap::new();
        credentials.insert("access_token".to_string(), cred_var.to_string());
        Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "google-drive".to_string(),
            options,
            credentials,
        }
    };

    // "root" alias, empty root_id, and missing root_id are rejected for shared storage.
    for bad_root in [Some("root"), Some(""), None] {
        let cfg = make_cfg(bad_root, None, "CLOUDSYNC_TEST_GDRIVE_ROOT_ALIAS_TOKEN");
        let fp_err = cfg.destination_fingerprint().unwrap_err().to_string();
        assert!(
            fp_err.contains("Google Drive shared storage requires an explicit folder ID"),
            "unexpected destination_fingerprint error for root_id={bad_root:?}: {fp_err}"
        );
        let open_err = cfg
            .open()
            .err()
            .expect("Config::open must reject non-explicit root_id")
            .to_string();
        assert!(
            open_err.contains("Google Drive shared storage requires an explicit folder ID"),
            "unexpected Config::open error for root_id={bad_root:?}: {open_err}"
        );
    }

    // Explicit folder IDs are bound to folder + optional drive_id, independent of credentials.
    let alpha_a = make_cfg(Some("folder_alpha_1"), None, "TOKEN_ENV_A");
    let alpha_b = make_cfg(Some("folder_alpha_1"), None, "TOKEN_ENV_B");
    let beta = make_cfg(Some("folder_beta_2"), None, "TOKEN_ENV_A");
    let shared_1 = make_cfg(Some("folder_alpha_1"), Some("shared_drive_1"), "TOKEN_ENV_A");
    let shared_2 = make_cfg(Some("folder_alpha_1"), Some("shared_drive_2"), "TOKEN_ENV_A");

    let fp_alpha_a = alpha_a.destination_fingerprint()?;
    let fp_alpha_b = alpha_b.destination_fingerprint()?;
    let fp_beta = beta.destination_fingerprint()?;
    let fp_shared_1 = shared_1.destination_fingerprint()?;
    let fp_shared_2 = shared_2.destination_fingerprint()?;

    assert_eq!(
        fp_alpha_a, fp_alpha_b,
        "destination_fingerprint must be independent of credential env var names"
    );
    assert_ne!(fp_alpha_a, fp_beta, "different root_id must change fingerprint");
    assert_ne!(
        fp_alpha_a, fp_shared_1,
        "adding drive_id must change fingerprint"
    );
    assert_ne!(
        fp_shared_1, fp_shared_2,
        "different drive_id must change fingerprint"
    );
    Ok(())
}

#[test]
fn google_drive_missing_and_invalid_credentials_fail_closed_without_leaking_secrets() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir(&app)?;
    fs::create_dir(&root)?;

    // 1. Missing access_token env var via CLI google-drive & storage-test
    let missing_access_env = "CLOUDSYNC_TEST_GDRIVE_UNSET_ACCESS_TOKEN";
    let access_cfg = tmp.path().join("access.json");
    write_json(
        &access_cfg,
        &gdrive_access_config_json("folder1", missing_access_env),
    )?;

    let mut sync_cmd = base_cmd(tmp.path(), &app);
    typed_owner_fixture::apply_typed_profile_args(&mut sync_cmd, "gdrive-missing-cred", "cloudsync", true);
    let out_sync = sync_cmd
        .env_remove(missing_access_env)
        .args(["google-drive", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&access_cfg)
        .arg("--once")
        .output()?;
    assert!(!out_sync.status.success());
    let stderr_sync = String::from_utf8_lossy(&out_sync.stderr);
    assert!(
        stderr_sync.contains("missing Google Drive credential for access_token"),
        "unexpected missing-cred stderr:\n{stderr_sync}"
    );
    assert!(!state.exists());
    assert!(
        !typed_owner_fixture::workspace_registration_path(&app, "gdrive-missing-cred").exists()
    );

    // 2. Partial offline OAuth credentials: client_id + client_secret populated
    // with canary secrets while refresh_token is unset. None of the secrets may leak.
    let cid_env = "CLOUDSYNC_TEST_GDRIVE_CID";
    let csec_env = "CLOUDSYNC_TEST_GDRIVE_CSEC";
    let rtok_env = "CLOUDSYNC_TEST_GDRIVE_UNSET_REFRESH";
    let cid_secret = "canary-client-id-secret-alpha99";
    let csec_secret = "canary-client-secret-beta88";
    let offline_cfg = tmp.path().join("offline.json");
    write_json(
        &offline_cfg,
        &gdrive_offline_config_json("folder1", cid_env, csec_env, rtok_env),
    )?;

    let out_offline = base_cmd(tmp.path(), &app)
        .env(cid_env, cid_secret)
        .env(csec_env, csec_secret)
        .env_remove(rtok_env)
        .args(["storage-test", "--storage"])
        .arg(&offline_cfg)
        .output()?;
    assert!(!out_offline.status.success());
    let stderr_offline = String::from_utf8_lossy(&out_offline.stderr);
    assert!(
        stderr_offline.contains("missing Google Drive credential for refresh_token"),
        "unexpected partial-offline stderr:\n{stderr_offline}"
    );
    assert_output_contains_no_secrets(&out_offline, &[cid_secret, csec_secret]);

    // 3. Invalid whitespace-containing token value must be rejected without echoing the value.
    let bad_token_secret = "bad secret token value 777";
    let out_bad_val = base_cmd(tmp.path(), &app)
        .env(missing_access_env, bad_token_secret)
        .args(["storage-test", "--storage"])
        .arg(&access_cfg)
        .output()?;
    assert!(!out_bad_val.status.success());
    let stderr_bad_val = String::from_utf8_lossy(&out_bad_val.stderr);
    assert!(
        stderr_bad_val.contains("invalid Google Drive credential for access_token"),
        "unexpected invalid-credential stderr:\n{stderr_bad_val}"
    );
    assert_output_contains_no_secrets(&out_bad_val, &[bad_token_secret, "777"]);

    // 4. Literal secret placed directly in JSON instead of an env var name must
    // fail closed and never echo the literal secret.
    let literal_secret = "ya29.literal-secret-must-not-leak-555";
    let literal_cfg = tmp.path().join("literal.json");
    write_json(
        &literal_cfg,
        &gdrive_access_config_json("folder1", literal_secret),
    )?;
    let out_literal = base_cmd(tmp.path(), &app)
        .args(["storage-test", "--storage"])
        .arg(&literal_cfg)
        .output()?;
    assert!(!out_literal.status.success());
    let stderr_literal = String::from_utf8_lossy(&out_literal.stderr);
    assert!(
        stderr_literal.contains("expected an environment variable name for Google Drive access_token"),
        "unexpected literal-secret stderr:\n{stderr_literal}"
    );
    assert_output_contains_no_secrets(&out_literal, &[literal_secret, "literal-secret"]);

    // 5. Mixed / empty credentials map rejected fail-closed.
    let mixed_cfg = tmp.path().join("mixed.json");
    write_json(
        &mixed_cfg,
        &json!({
            "backend": "google-drive",
            "processor_family":"cloudsync",
            "options": { "root_id": "folder1" },
            "credentials": {
                "access_token": missing_access_env,
                "refresh_token": rtok_env
            }
        }),
    )?;
    let out_mixed = base_cmd(tmp.path(), &app)
        .args(["storage-test", "--storage"])
        .arg(&mixed_cfg)
        .output()?;
    assert!(!out_mixed.status.success());
    let stderr_mixed = String::from_utf8_lossy(&out_mixed.stderr);
    assert!(
        stderr_mixed.contains(
            "Google Drive credentials must reference access_token or client_id, client_secret and refresh_token"
        ),
        "unexpected mixed-credentials stderr:\n{stderr_mixed}"
    );

    // 6. Production HTTPS origin binding: unknown endpoint override options
    // (`endpoint`, `test_endpoint`) are rejected fail-closed before connecting.
    for forbidden_opt in ["endpoint", "test_endpoint"] {
        let override_cfg = tmp.path().join(format!("override-{forbidden_opt}.json"));
        write_json(
            &override_cfg,
            &json!({
                "backend": "google-drive",
                "processor_family":"cloudsync",
                "options": {
                    "root_id": "folder1",
                    forbidden_opt: "http://127.0.0.1:8080"
                },
                "credentials": {
                    "access_token": missing_access_env
                }
            }),
        )?;
        let out_override = base_cmd(tmp.path(), &app)
            .env(missing_access_env, "dummy-token-no-connect")
            .args(["storage-test", "--storage"])
            .arg(&override_cfg)
            .output()?;
        assert!(
            !out_override.status.success(),
            "forbidden option `{forbidden_opt}` must be rejected"
        );
        let stderr_override = String::from_utf8_lossy(&out_override.stderr);
        assert!(
            stderr_override.contains(
                "Google Drive requires options.root_id and accepts only an optional drive_id"
            ),
            "unexpected stderr for forbidden option `{forbidden_opt}`:\n{stderr_override}"
        );
        assert_output_contains_no_secrets(&out_override, &["dummy-token-no-connect"]);
    }
    Ok(())
}

#[test]
fn google_drive_storage_usage_reports_honest_json_when_credentials_unavailable() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("workspace");
    let storage = tmp.path().join("drive.json");
    fs::create_dir(&app)?;
    fs::create_dir_all(root.join("nested"))?;
    fs::write(root.join("a.bin"), vec![0x41u8; 1_234])?;
    fs::write(root.join("nested").join("b.bin"), vec![0x42u8; 5_678])?;
    let expected_workspace_bytes = 1_234u64 + 5_678u64;

    let missing_env = "CLOUDSYNC_TEST_GDRIVE_USAGE_MISSING_TOKEN";
    write_json(&storage, &gdrive_access_config_json("folder1", missing_env))?;

    // 1. Without --root: honest unknown remote quota, all byte fields null, exit 0.
    let out = base_cmd(tmp.path(), &app)
        .env_remove(missing_env)
        .args(["storage-usage", "--storage"])
        .arg(&storage)
        .arg("--json")
        .output()?;
    assert!(
        out.status.success(),
        "storage-usage --storage <drive.json> --json failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: UsageReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.version, 1);
    assert_eq!(report.backend, "google-drive");
    assert_eq!(report.state, "unknown");
    assert_eq!(report.source, "none");
    assert_eq!(report.total_bytes, None);
    assert_eq!(report.used_bytes, None);
    assert_eq!(report.free_bytes, None);
    assert_eq!(report.percent_used, None);
    assert_eq!(report.workspace_bytes, None);
    assert_eq!(report.error, None);
    assert!(!report.detail.is_empty());

    // 2. With --root: reports honest local workspace_bytes while keeping remote quota null.
    let out_with_root = base_cmd(tmp.path(), &app)
        .env_remove(missing_env)
        .args(["storage-usage", "--storage"])
        .arg(&storage)
        .arg("--root")
        .arg(&root)
        .arg("--json")
        .output()?;
    assert!(
        out_with_root.status.success(),
        "storage-usage --storage <drive.json> --root <dir> --json failed: stderr={}",
        String::from_utf8_lossy(&out_with_root.stderr)
    );
    let report_with_root: UsageReport = serde_json::from_slice(&out_with_root.stdout)?;
    assert_eq!(report_with_root.version, 1);
    assert_eq!(report_with_root.backend, "google-drive");
    assert_eq!(report_with_root.state, "unknown");
    assert_eq!(report_with_root.source, "none");
    assert_eq!(report_with_root.total_bytes, None);
    assert_eq!(report_with_root.used_bytes, None);
    assert_eq!(report_with_root.free_bytes, None);
    assert_eq!(report_with_root.percent_used, None);
    assert_eq!(
        report_with_root.workspace_bytes,
        Some(expected_workspace_bytes)
    );
    assert_eq!(report_with_root.error, None);
    assert!(!report_with_root.detail.is_empty());
    Ok(())
}

#[test]
fn google_drive_workspace_registry_ordinary_non_cloud_and_overlap_guards() -> Result<()> {
    let _env_guard = LOCALAPPDATA_LOCK.lock().unwrap();
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let outer = tmp.path().join("outer");
    let root = outer.join("gdrive-root");
    let nested = root.join("nested");
    let state = tmp.path().join("gdrive-state");
    let second_root = tmp.path().join("second-root");
    let second_state = tmp.path().join("second-state");
    fs::create_dir(&app)?;
    fs::create_dir_all(&nested)?;
    fs::create_dir(&second_root)?;
    let inside_file = nested.join("doc.txt");
    fs::write(&inside_file, b"hello drive")?;

    let _scoped_app = typed_owner_fixture::ScopedRegistryEnv::set(&app)?;
    let reg = Registry::user()?;

    let gdrive_cfg = Config {
        processor_family: ProcessorFamily::CloudSync,
        restic_native_compression: None,
        restic_repository_format: None,
        cloudsync_checksum_compatibility_seed: None,
        backend: "google-drive".to_string(),
        options: BTreeMap::from([("root_id".to_string(), "folder_work_1".to_string())]),
        credentials: BTreeMap::from([(
            "access_token".to_string(),
            "CLOUDSYNC_TEST_GDRIVE_REG_TOKEN".to_string(),
        )]),
    };
    let gdrive_cfg_second = Config {
        processor_family: ProcessorFamily::CloudSync,
        restic_native_compression: None,
        restic_repository_format: None,
        cloudsync_checksum_compatibility_seed: None,
        backend: "google-drive".to_string(),
        options: BTreeMap::from([("root_id".to_string(), "folder_work_2".to_string())]),
        credentials: BTreeMap::from([(
            "access_token".to_string(),
            "CLOUDSYNC_TEST_GDRIVE_REG_TOKEN".to_string(),
        )]),
    };
    let local_remote = tmp.path().join("local-remote");
    fs::create_dir(&local_remote)?;
    let direct_cfg = Config {
        processor_family: ProcessorFamily::CloudSync,
        restic_native_compression: None,
        restic_repository_format: None,
        cloudsync_checksum_compatibility_seed: None,
        backend: "local".to_string(),
        options: BTreeMap::from([("root".to_string(), local_remote.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let wps_cfg = Config {
        processor_family: ProcessorFamily::CloudSync,
        restic_native_compression: None,
        restic_repository_format: None,
        cloudsync_checksum_compatibility_seed: None,
        backend: "wps".to_string(),
        options: BTreeMap::from([("space_id".to_string(), "1".to_string())]),
        credentials: BTreeMap::new(),
    };

    // 1. google-drive with cloud = true must be rejected fail-closed.
    let cloud_err = typed_owner_fixture::enroll_typed_config_workspace(
        "gdrive-cloud",
        &root,
        &state,
        "google-drive",
        true,
        ProcessorFamily::CloudSync,
        &gdrive_cfg,
    )
    .err()
    .expect("google-drive cloud=true must fail")
    .to_string();
    assert!(
        cloud_err.contains("invalid fresh processor family registration")
            || cloud_err.contains("invalid desktop profile"),
        "expected invalid registration error for google-drive cloud=true, got: {cloud_err}"
    );
    assert!(
        reg.list()?.is_empty(),
        "rejected cloud=true registration must leave registry empty"
    );

    // 2. Registering google-drive as an ordinary non-cloud workspace succeeds
    //    through the real typed owner enrollment entrypoint, and reopens cleanly.
    {
        let (_ws, verified) = typed_owner_fixture::enroll_typed_config_workspace(
            "gdrive-work",
            &root,
            &state,
            "google-drive",
            false,
            ProcessorFamily::CloudSync,
            &gdrive_cfg,
        )?;
        assert!(verified.was_fresh_enrollment());
    }
    {
        let (_ws, reopened) = typed_owner_fixture::reopen_typed_config_workspace(
            "gdrive-work",
            &root,
            &state,
            "google-drive",
            false,
            ProcessorFamily::CloudSync,
            &gdrive_cfg,
        )?;
        assert!(!reopened.was_fresh_enrollment());
    }
    // Foreign profile or mismatched destination config must be rejected against existing owner.
    assert!(
        typed_owner_fixture::reopen_typed_config_workspace(
            "gdrive-foreign",
            &root,
            &state,
            "google-drive",
            false,
            ProcessorFamily::CloudSync,
            &gdrive_cfg,
        )
        .is_err(),
        "foreign profile must be rejected"
    );
    assert!(
        typed_owner_fixture::reopen_typed_config_workspace(
            "gdrive-work",
            &root,
            &state,
            "google-drive",
            false,
            ProcessorFamily::CloudSync,
            &gdrive_cfg_second,
        )
        .is_err(),
        "mismatched destination config must be rejected"
    );

    let records = reg.list()?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].profile, "gdrive-work");
    assert_eq!(records[0].mode, "google-drive");
    assert!(!records[0].cloud);

    // 3. Library selection and real CLI `shell-lookup` see the ordinary google-drive workspace.
    let sel = reg.select(&inside_file)?;
    assert_eq!(sel.workspace.profile, "gdrive-work");
    assert_eq!(sel.workspace.mode, "google-drive");
    assert!(!sel.workspace.cloud);
    assert_eq!(sel.relative, "nested/doc.txt");

    let lookup_out = base_cmd(tmp.path(), &app)
        .args(["shell-lookup", "--path"])
        .arg(&inside_file)
        .output()?;
    assert!(
        lookup_out.status.success(),
        "shell-lookup failed: {}",
        String::from_utf8_lossy(&lookup_out.stderr)
    );
    let lookup_json: Value = serde_json::from_slice(&lookup_out.stdout)?;
    assert_eq!(lookup_json["workspace"]["profile"], "gdrive-work");
    assert_eq!(lookup_json["workspace"]["mode"], "google-drive");
    assert_eq!(lookup_json["workspace"]["cloud"], false);
    assert_eq!(lookup_json["relative"], "nested/doc.txt");

    // 4. Overlapping workspace registrations must be rejected across modes and nesting.
    let overlap_cases = [
        ("other-same-root-wps", root.as_path(), tmp.path().join("s1"), "wps", Some(&wps_cfg)),
        (
            "other-same-root-direct",
            root.as_path(),
            tmp.path().join("s2"),
            "direct",
            Some(&direct_cfg),
        ),
        (
            "other-same-root-gdrive",
            root.as_path(),
            tmp.path().join("s3"),
            "google-drive",
            Some(&gdrive_cfg_second),
        ),
        (
            "other-child-root",
            nested.as_path(),
            tmp.path().join("s4"),
            "native",
            None,
        ),
        (
            "other-parent-root",
            outer.as_path(),
            tmp.path().join("s5"),
            "google-drive",
            Some(&gdrive_cfg_second),
        ),
        (
            "other-same-state",
            second_root.as_path(),
            state.clone(),
            "google-drive",
            Some(&gdrive_cfg_second),
        ),
    ];
    for (profile, cand_root, cand_state, mode, cfg_opt) in overlap_cases {
        let err = match cfg_opt {
            Some(cfg) => typed_owner_fixture::enroll_typed_config_workspace(
                profile,
                cand_root,
                &cand_state,
                mode,
                false,
                ProcessorFamily::CloudSync,
                cfg,
            ),
            None => typed_owner_fixture::enroll_typed_native_client_workspace(
                profile,
                cand_root,
                &cand_state,
                "https://sync.example.com",
                false,
            ),
        }
        .err()
        .expect("overlapping enrollment must fail")
        .to_string();
        assert!(
            err.contains("overlaps desktop profile gdrive-work"),
            "overlap case `{profile}` expected overlap error, got: {err}"
        );
    }

    // 5. A truly disjoint second google-drive workspace succeeds.
    {
        let (_ws, verified) = typed_owner_fixture::enroll_typed_config_workspace(
            "gdrive-second",
            &second_root,
            &second_state,
            "google-drive",
            false,
            ProcessorFamily::CloudSync,
            &gdrive_cfg_second,
        )?;
        assert!(verified.was_fresh_enrollment());
    }
    assert_eq!(reg.list()?.len(), 2);

    // 6. A tampered on-disk record claiming google-drive with cloud = true must
    // be rejected fail-closed by both Registry::list() and `cloudsync shell-lookup`.
    let record_path = typed_owner_fixture::workspace_registration_path(&app, "gdrive-work");
    let mut tampered: Value = serde_json::from_slice(&fs::read(&record_path)?)?;
    tampered["cloud"] = json!(true);
    write_json(&record_path, &tampered)?;

    let tampered_err = reg.list().unwrap_err().to_string();
    assert!(
        tampered_err.contains("workspace registration gdrive-work is unreadable or invalid; retained"),
        "tampered cloud=true google-drive record must fail list(): {tampered_err}"
    );
    let tampered_cli = base_cmd(tmp.path(), &app)
        .args(["shell-lookup", "--path"])
        .arg(&inside_file)
        .output()?;
    assert!(!tampered_cli.status.success());
    let tampered_stderr = String::from_utf8_lossy(&tampered_cli.stderr);
    assert!(
        tampered_stderr.contains("workspace registration gdrive-work is unreadable or invalid; retained"),
        "tampered cloud=true google-drive record must fail shell-lookup:\n{tampered_stderr}"
    );
    Ok(())
}
