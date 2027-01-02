//! Offline end-to-end subprocess and public-API acceptance suite for OneDrive.
//!
//! Security boundary verified by this suite:
//! - In `crates/drives/src/onedrive/mod.rs` and `crates/drives/src/onedrive/http.rs`, loopback `test_endpoint`
//!   and inline `access_token` in `options` are gated strictly behind `#[cfg(test)]`
//!   inside the `cloudsync` crate.
//! - Neither the compiled `cloudsync.exe` binary nor integration tests linked
//!   against `libcloudsync` enable `cfg(test)` inside `cloudsync`, so production
//!   HTTPS enforcement (`https://graph.microsoft.com/v1.0`) is never weakened.
//! - Protocol-level loopback Microsoft Graph sync/delta/upload/download flows live
//!   in `crates/drives/src/onedrive/wire_tests.rs` (unit tests); this integration suite verifies
//!   every offline `cloudsync.exe` CLI contract, fail-closed security guard,
//!   storage-usage JSON honesty, secret non-leakage, and public library validation.

use cloudsync::remote_store::OpenStore;
use anyhow::Result;
use cloudsync::{
    onedrive::Drive,
    remote_store::{
        direct_s3_pack_split::{qualify_direct_pack_split_store, DirectPackSplitSupport},
        Config,
    },
    vfs_mount::capacity::UsageReport,
    workspaces::check_onedrive_storage,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const MISSING_ACCESS_ENV: &str = "CS_OD_E2E_MISSING_ACCESS_TOKEN_9F2A";
const MISSING_REFRESH_ENV: &str = "CS_OD_E2E_MISSING_REFRESH_TOKEN_9F2A";
const SECRET_CANARY_1: &str = "CANARY_UNRELATED_SECRET_ALPHA_77419";
const SECRET_CANARY_2: &str = "CANARY_CLOUDSYNC_TOKEN_BETA_88520";

fn cloudsync_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cloudsync")
}

fn write_json(path: &Path, value: &serde_json::Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn combined_output(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn make_onedrive_config_json(access_env: &str) -> serde_json::Value {
    json!({
        "backend": "onedrive",
        "processor_family":"cloudsync",
        "options": {
            "account_type": "auto",
            "drive_id": "drive-acceptance-001"
        },
        "credentials": {
            "access_token": access_env
        }
    })
}

fn isolated_cmd(local_app_data: &Path) -> Command {
    let mut cmd = Command::new(cloudsync_bin());
    cmd.env("LOCALAPPDATA", local_app_data)
        .env_remove(MISSING_ACCESS_ENV)
        .env_remove(MISSING_REFRESH_ENV);
    cmd
}

#[test]
fn cli_onedrive_help_and_alias_expose_documented_flags_and_defaults() -> Result<()> {
    let tmp = tempfile::tempdir()?;

    for subcmd in ["onedrive", "one-drive"] {
        let out = isolated_cmd(tmp.path()).args([subcmd, "--help"]).output()?;
        assert!(
            out.status.success(),
            "`cloudsync {subcmd} --help` failed: {}",
            combined_output(&out)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for expected in [
            "--root",
            "--state",
            "--storage",
            "--sign-in",
            "--initialize",
            "--once",
            "--interval",
            "60",
            "--delete-local",
            "--delete-remote",
        ] {
            assert!(
                stdout.contains(expected),
                "help output for `{subcmd}` missing `{expected}`:\n{stdout}"
            );
        }
    }

    // `--interval 0` must be rejected by clap range validation before touching network or disk.
    let bad_interval = isolated_cmd(tmp.path())
        .args([
            "onedrive",
            "--root",
            "r",
            "--state",
            "s",
            "--storage",
            "c.json",
            "--interval",
            "0",
        ])
        .output()?;
    assert!(
        !bad_interval.status.success(),
        "`--interval 0` should be rejected: {}",
        combined_output(&bad_interval)
    );
    let stderr = String::from_utf8_lossy(&bad_interval.stderr);
    assert!(
        stderr.contains("interval") || stderr.contains("not in"),
        "expected interval validation error, got:\n{stderr}"
    );
    Ok(())
}

#[test]
fn cli_rejects_storage_config_inside_workspace_root() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(root.join("nested"))?;

    for storage in [
        root.join("storage.json"),
        root.join("nested").join("storage.json"),
    ] {
        write_json(&storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;
        let out = isolated_cmd(tmp.path())
            .args([
                "onedrive",
                "--root",
                root.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
                "--storage",
                storage.to_str().unwrap(),
                "--once",
            ])
            .output()?;
        assert!(
            !out.status.success(),
            "storage inside root ({}) must fail closed",
            storage.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("keep OneDrive configuration outside the workspace and index"),
            "unexpected stderr for {}:\n{stderr}",
            storage.display()
        );
    }

    assert!(
        !state.exists(),
        "rejected config-inside-root launch must not create state directory"
    );
    Ok(())
}

#[test]
fn cli_rejects_storage_config_inside_state_and_overlapping_state_root() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(state.join("sub"))?;

    // 1. storage.json inside --state (direct and nested).
    for storage in [
        state.join("storage.json"),
        state.join("sub").join("storage.json"),
    ] {
        write_json(&storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;
        let out = isolated_cmd(tmp.path())
            .args([
                "onedrive",
                "--root",
                root.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
                "--storage",
                storage.to_str().unwrap(),
                "--once",
            ])
            .output()?;
        assert!(
            !out.status.success(),
            "storage inside state ({}) must fail closed",
            storage.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("keep OneDrive configuration outside the workspace and index"),
            "unexpected stderr for {}:\n{stderr}",
            storage.display()
        );
    }

    // 2. External valid storage.json, but state overlaps root (equal, inside root, ancestor of root).
    let external_storage = tmp.path().join("external-onedrive.json");
    write_json(
        &external_storage,
        &make_onedrive_config_json(MISSING_ACCESS_ENV),
    )?;
    let existing_nested_state = root.join("existing-state");
    fs::create_dir_all(&existing_nested_state)?;
    let proposed_nested_state = root.join("proposed-state").join("deep");

    for bad_state in [
        root.clone(),
        existing_nested_state.clone(),
        proposed_nested_state.clone(),
        tmp.path().to_path_buf(),
    ] {
        let out = isolated_cmd(tmp.path())
            .args([
                "onedrive",
                "--root",
                root.to_str().unwrap(),
                "--state",
                bad_state.to_str().unwrap(),
                "--storage",
                external_storage.to_str().unwrap(),
                "--once",
            ])
            .output()?;
        assert!(
            !out.status.success(),
            "overlapping state ({}) must fail closed",
            bad_state.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("OneDrive requires a separate external state directory"),
            "unexpected stderr for state {}:\n{stderr}",
            bad_state.display()
        );
    }

    assert!(
        !proposed_nested_state.exists(),
        "rejected state-inside-root launch must not create state directory"
    );
    assert!(
        !root.join("onedrive-v1.json").exists(),
        "rejected launch must not write an index inside workspace root"
    );

    // 3. --root pointing to a regular file rather than a directory.
    let file_root = tmp.path().join("not-a-dir.txt");
    fs::write(&file_root, b"plain file")?;
    let disjoint_state = tmp.path().join("disjoint-state");
    let out = isolated_cmd(tmp.path())
        .args([
            "onedrive",
            "--root",
            file_root.to_str().unwrap(),
            "--state",
            disjoint_state.to_str().unwrap(),
            "--storage",
            external_storage.to_str().unwrap(),
            "--once",
        ])
        .output()?;
    assert!(!out.status.success(), "file root must fail closed");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("OneDrive requires a separate external state directory"),
        "unexpected stderr for file root:\n{stderr}"
    );
    Ok(())
}

#[test]
fn cli_desktop_profile_rejects_unsafe_or_interactive_flags_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let local_app_data = tmp.path().join("appdata");
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    let storage = tmp.path().join("onedrive.json");
    fs::create_dir_all(&local_app_data)?;
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;
    write_json(&storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;

    let cases: &[&[&str]] = &[
        &["--delete-remote"],
        &["--delete-local"],
        &["--sign-in"],
        &["--initialize"],
        &["--delete-local", "--delete-remote"],
        &["--sign-in", "--initialize"],
    ];

    for extra_flags in cases {
        let mut args = vec![
            "--desktop-profile",
            "p1",
            "onedrive",
            "--root",
            root.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            storage.to_str().unwrap(),
            "--once",
        ];
        args.extend_from_slice(extra_flags);
        let out = isolated_cmd(&local_app_data).args(&args).output()?;
        assert!(
            !out.status.success(),
            "desktop profile with {:?} must fail closed",
            extra_flags
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Desktop OneDrive requires configured credentials and non-deleting sync"),
            "unexpected stderr for desktop flags {:?}:\n{stderr}",
            extra_flags
        );
    }

    // Even without forbidden flags, missing credentials must still fail closed and not register p1.
    let out = isolated_cmd(&local_app_data)
        .args([
            "--desktop-profile",
            "p1",
            "onedrive",
            "--root",
            root.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            storage.to_str().unwrap(),
            "--once",
        ])
        .output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("missing OneDrive credential for access_token"),
        "expected missing credential failure, got:\n{stderr}"
    );
    assert!(
        !local_app_data
            .join("CloudSync")
            .join("Workspaces")
            .join("p1.json")
            .exists(),
        "failed desktop launch must not publish a workspace registration"
    );
    assert!(
        !state.join("onedrive-v1.json").exists(),
        "failed desktop launch must not create OneDrive index"
    );
    Ok(())
}

#[test]
fn cli_storage_test_saved_card_mode_onedrive_enforces_readonly_and_backend_binding() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let od_storage = tmp.path().join("onedrive.json");
    let local_storage = tmp.path().join("local.json");
    let local_root = tmp.path().join("local-root");
    fs::create_dir_all(&local_root)?;
    write_json(&od_storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;
    write_json(
        &local_storage,
        &json!({
            "backend": "local",
            "processor_family":"cloudsync",
            "options": { "root": local_root.to_str().unwrap() }
        }),
    )?;

    // 1. Saved OneDrive card with --write MUST be rejected fail-closed.
    let out_write = isolated_cmd(tmp.path())
        .args([
            "storage-test",
            "--storage",
            od_storage.to_str().unwrap(),
            "--write",
            "--saved-card-mode",
            "onedrive",
        ])
        .output()?;
    assert!(
        !out_write.status.success(),
        "saved-card-mode onedrive --write must fail closed"
    );
    let stderr_write = String::from_utf8_lossy(&out_write.stderr);
    assert!(
        stderr_write.contains("Saved OneDrive card requires read-only OneDrive verification"),
        "unexpected stderr:\n{stderr_write}"
    );

    // 2. Saved OneDrive card pointing to a non-OneDrive config MUST be rejected fail-closed.
    let out_mismatch = isolated_cmd(tmp.path())
        .args([
            "storage-test",
            "--storage",
            local_storage.to_str().unwrap(),
            "--saved-card-mode",
            "onedrive",
        ])
        .output()?;
    assert!(
        !out_mismatch.status.success(),
        "saved-card-mode onedrive with local config must fail closed"
    );
    let stderr_mismatch = String::from_utf8_lossy(&out_mismatch.stderr);
    assert!(
        stderr_mismatch.contains("Saved OneDrive card requires read-only OneDrive verification"),
        "unexpected stderr:\n{stderr_mismatch}"
    );

    // 3. Saved WPS card pointing to an OneDrive config MUST be rejected fail-closed.
    let out_wps = isolated_cmd(tmp.path())
        .args([
            "storage-test",
            "--storage",
            od_storage.to_str().unwrap(),
            "--saved-card-mode",
            "wps",
        ])
        .output()?;
    assert!(!out_wps.status.success());
    let stderr_wps = String::from_utf8_lossy(&out_wps.stderr);
    assert!(
        stderr_wps.contains("Saved WPS card requires read-only WPS verification"),
        "unexpected stderr:\n{stderr_wps}"
    );

    // 4. Unknown saved-card-mode MUST be rejected fail-closed.
    let out_unknown = isolated_cmd(tmp.path())
        .args([
            "storage-test",
            "--storage",
            od_storage.to_str().unwrap(),
            "--saved-card-mode",
            "bogus-mode",
        ])
        .output()?;
    assert!(!out_unknown.status.success());
    let stderr_unknown = String::from_utf8_lossy(&out_unknown.stderr);
    assert!(
        stderr_unknown.contains("Unknown saved storage card mode"),
        "unexpected stderr:\n{stderr_unknown}"
    );
    Ok(())
}

#[test]
fn cli_storage_test_saved_card_mode_other_rejects_onedrive() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let od_storage = tmp.path().join("onedrive.json");
    write_json(&od_storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;

    for extra in [&["--write"][..], &[][..]] {
        let mut args = vec![
            "storage-test",
            "--storage",
            od_storage.to_str().unwrap(),
            "--saved-card-mode",
            "other",
        ];
        args.extend_from_slice(extra);
        let out = isolated_cmd(tmp.path()).args(&args).output()?;
        assert!(
            !out.status.success(),
            "saved-card-mode other (extra={:?}) must reject OneDrive",
            extra
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Use the OneDrive connection test for this configuration"),
            "unexpected stderr for extra={:?}:\n{stderr}",
            extra
        );
    }
    Ok(())
}

#[test]
fn cli_missing_credential_env_fails_closed_without_leaking_unrelated_env() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;

    let access_cfg = tmp.path().join("onedrive-access.json");
    write_json(&access_cfg, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;

    let refresh_cfg = tmp.path().join("onedrive-refresh.json");
    write_json(
        &refresh_cfg,
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": { "client_id": "public-app-id" },
            "credentials": { "refresh_token": MISSING_REFRESH_ENV }
        }),
    )?;

    let invocations: Vec<(&str, Vec<&str>, &str)> = vec![
        (
            "onedrive-access",
            vec![
                "onedrive",
                "--root",
                root.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
                "--storage",
                access_cfg.to_str().unwrap(),
                "--once",
            ],
            "missing OneDrive credential for access_token",
        ),
        (
            "storage-test-direct",
            vec!["storage-test", "--storage", access_cfg.to_str().unwrap()],
            "missing OneDrive credential for access_token",
        ),
        (
            "storage-test-saved-card",
            vec![
                "storage-test",
                "--storage",
                access_cfg.to_str().unwrap(),
                "--saved-card-mode",
                "onedrive",
            ],
            "missing OneDrive credential for access_token",
        ),
        (
            "onedrive-refresh",
            vec![
                "onedrive",
                "--root",
                root.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
                "--storage",
                refresh_cfg.to_str().unwrap(),
                "--once",
            ],
            "missing OneDrive credential for refresh_token",
        ),
    ];

    for (label, args, expected_err) in invocations {
        let out = isolated_cmd(tmp.path())
            .args(&args)
            .env("UNRELATED_SECRET_CANARY", SECRET_CANARY_1)
            .env("CLOUDSYNC_TOKEN", SECRET_CANARY_2)
            .output()?;
        assert!(
            !out.status.success(),
            "case `{label}` must fail closed when credential env var is missing"
        );
        let all = combined_output(&out);
        assert!(
            all.contains(expected_err),
            "case `{label}` expected `{expected_err}`, got:\n{all}"
        );
        assert!(
            !all.contains(SECRET_CANARY_1) && !all.contains(SECRET_CANARY_2),
            "case `{label}` leaked unrelated environment secret:\n{all}"
        );
    }
    Ok(())
}

#[test]
fn cli_storage_usage_onedrive_reports_honest_json_when_token_missing() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let od_storage = tmp.path().join("onedrive.json");
    write_json(&od_storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;

    // 1. Without --root: honest unknown/error UsageReport JSON, no fabricated bytes, no leaked secrets.
    let out = isolated_cmd(tmp.path())
        .args([
            "storage-usage",
            "--storage",
            od_storage.to_str().unwrap(),
            "--json",
        ])
        .env("UNRELATED_SECRET_CANARY", SECRET_CANARY_1)
        .env("CLOUDSYNC_TOKEN", SECRET_CANARY_2)
        .output()?;
    let all = combined_output(&out);
    assert!(
        !all.contains(SECRET_CANARY_1) && !all.contains(SECRET_CANARY_2),
        "storage-usage leaked unrelated environment secret:\n{all}"
    );
    let report: UsageReport = serde_json::from_slice(&out.stdout).map_err(|e| {
        anyhow::anyhow!("storage-usage did not emit valid UsageReport JSON ({e}):\n{all}")
    })?;
    assert_eq!(report.version, 1);
    assert_eq!(report.backend, "onedrive");
    assert!(
        matches!(report.state.as_str(), "unknown" | "error"),
        "expected honest unknown or error state, got: {:?}",
        report
    );
    assert_eq!(
        out.status.success(),
        !report.is_error(),
        "exit status must align with UsageReport::is_error(): {report:?}"
    );
    assert_eq!(report.total_bytes, None, "must never fabricate total_bytes");
    assert_eq!(report.used_bytes, None, "must never fabricate used_bytes");
    assert_eq!(report.free_bytes, None, "must never fabricate free_bytes");
    assert_eq!(report.percent_used, None);
    assert_eq!(report.workspace_bytes, None);

    // 2. With --root: local workspace_bytes is reported accurately while remote quota stays null.
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(workspace.join("docs"))?;
    fs::write(workspace.join("a.bin"), vec![0x11u8; 2048])?;
    fs::write(workspace.join("docs").join("b.bin"), vec![0x22u8; 512])?;
    let expected_workspace = 2048u64 + 512u64;

    let out_with_root = isolated_cmd(tmp.path())
        .args([
            "storage-usage",
            "--storage",
            od_storage.to_str().unwrap(),
            "--root",
            workspace.to_str().unwrap(),
            "--json",
        ])
        .env("UNRELATED_SECRET_CANARY", SECRET_CANARY_1)
        .output()?;
    let report_with_root: UsageReport = serde_json::from_slice(&out_with_root.stdout)?;
    assert_eq!(report_with_root.version, 1);
    assert_eq!(report_with_root.backend, "onedrive");
    assert!(matches!(
        report_with_root.state.as_str(),
        "unknown" | "error"
    ));
    assert_eq!(report_with_root.workspace_bytes, Some(expected_workspace));
    assert_eq!(report_with_root.total_bytes, None);
    assert_eq!(report_with_root.used_bytes, None);
    assert_eq!(report_with_root.free_bytes, None);
    Ok(())
}

#[test]
fn cli_production_binary_rejects_test_endpoint_and_inline_secrets() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;

    let forbidden_cases = [
        ("test_endpoint", "http://127.0.0.1:45678/v1.0"),
        ("access_token", "INLINE_ACCESS_SECRET_DO_NOT_ECHO_111"),
        ("refresh_token", "INLINE_REFRESH_SECRET_DO_NOT_ECHO_222"),
        ("client_secret", "INLINE_CLIENT_SECRET_DO_NOT_ECHO_333"),
        ("endpoint", "http://127.0.0.1:45678/v1.0"),
    ];

    for (key, value) in forbidden_cases {
        let cfg_path = tmp.path().join(format!("bad-{key}.json"));
        write_json(
            &cfg_path,
            &json!({
                "backend": "onedrive",
                "processor_family":"cloudsync",
                "options": {
                    key: value,
                    "drive_id": "drive-1"
                },
                "credentials": {}
            }),
        )?;

        for args in [
            vec![
                "onedrive",
                "--root",
                root.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
                "--storage",
                cfg_path.to_str().unwrap(),
                "--once",
            ],
            vec!["storage-test", "--storage", cfg_path.to_str().unwrap()],
        ] {
            let out = isolated_cmd(tmp.path()).args(&args).output()?;
            assert!(
                !out.status.success(),
                "production binary must reject options.{key} in {args:?}"
            );
            let all = combined_output(&out);
            assert!(
                all.contains("unknown OneDrive option or inline secret"),
                "unexpected output for options.{key}:\n{all}"
            );
            assert!(
                !all.contains(value),
                "rejection for options.{key} echoed sensitive option value:\n{all}"
            );
        }
    }
    Ok(())
}

#[test]
fn cli_onedrive_sign_in_and_auth_option_guards_fail_closed_offline() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;

    let run = |cfg: &serde_json::Value,
               extra_args: &[&str],
               extra_env: &[(&str, &str)]|
     -> Result<Output> {
        let cfg_path = tmp.path().join("case.json");
        write_json(&cfg_path, cfg)?;
        let mut cmd = isolated_cmd(tmp.path());
        cmd.args([
            "onedrive",
            "--root",
            root.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--once",
        ])
        .args(extra_args);
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        Ok(cmd.output()?)
    };

    // 1. --sign-in rejects configured credentials.
    let out = run(
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": { "client_id": "public-app" },
            "credentials": { "access_token": "CS_OD_TMP_TOKEN" }
        }),
        &["--sign-in"],
        &[("CS_OD_TMP_TOKEN", "opaque")],
    )?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("omit credentials when using --sign-in"),
        "{}",
        combined_output(&out)
    );

    // 2. --sign-in requires client_id.
    let out = run(
        &json!({ "backend": "onedrive", "processor_family":"cloudsync", "options": {}, "credentials": {} }),
        &["--sign-in"],
        &[],
    )?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("OneDrive refresh_token and --sign-in require client_id"),
        "{}",
        combined_output(&out)
    );

    // 3. No credentials and no --sign-in fails closed.
    let out = run(
        &json!({ "backend": "onedrive", "processor_family":"cloudsync", "options": {}, "credentials": {} }),
        &[],
        &[],
    )?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("OneDrive requires access_token, refresh_token or --sign-in"),
        "{}",
        combined_output(&out)
    );

    // 4. refresh_token without client_id fails closed.
    let out = run(
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": {},
            "credentials": { "refresh_token": "CS_OD_REFRESH_TMP" }
        }),
        &[],
        &[("CS_OD_REFRESH_TMP", "refresh-opaque")],
    )?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("OneDrive refresh_token and --sign-in require client_id"),
        "{}",
        combined_output(&out)
    );

    // 5. client_secret without refresh_token fails closed.
    let out = run(
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": { "client_id": "app" },
            "credentials": {
                "access_token": "CS_OD_ACC_TMP",
                "client_secret": "CS_OD_SEC_TMP"
            }
        }),
        &[],
        &[
            ("CS_OD_ACC_TMP", "opaque"),
            ("CS_OD_SEC_TMP", "secret-val"),
        ],
    )?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("OneDrive client_secret must be nonempty and requires refresh_token"),
        "{}",
        combined_output(&out)
    );

    // 6. Control-character / CRLF token injection fails closed without echoing raw token.
    let injected_token = "bad-token\r\nX-Injected: evil-header-991";
    let out = run(
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": {},
            "credentials": { "access_token": "CS_OD_BAD_TOKEN" }
        }),
        &[],
        &[("CS_OD_BAD_TOKEN", injected_token)],
    )?;
    assert!(!out.status.success());
    let all = combined_output(&out);
    assert!(all.contains("invalid OneDrive token"), "{all}");
    assert!(
        !all.contains("evil-header-991"),
        "invalid token value must not be echoed:\n{all}"
    );

    // 7. Invalid tenant fails closed before any network attempt.
    for bad_tenant in ["", "../evil", "common?sensitive=1", "@example.com"] {
        let out = run(
            &json!({
                "backend": "onedrive",
                "processor_family":"cloudsync",
                "options": { "tenant": bad_tenant },
                "credentials": { "access_token": "CS_OD_ACC_TMP" }
            }),
            &[],
            &[("CS_OD_ACC_TMP", "opaque")],
        )?;
        assert!(!out.status.success(), "tenant `{bad_tenant}` must fail");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("OneDrive tenant must be"),
            "tenant `{bad_tenant}`: {}",
            combined_output(&out)
        );
    }

    // 8. Wrong backend config passed to `cloudsync onedrive` fails closed.
    let out = run(
        &json!({
            "backend": "local",
            "processor_family":"cloudsync",
            "options": { "root": tmp.path().join("other").to_str().unwrap() }
        }),
        &[],
        &[],
    )?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("expected onedrive backend"),
        "{}",
        combined_output(&out)
    );
    Ok(())
}

#[test]
fn cli_direct_command_rejects_onedrive_backend_fail_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    let storage = tmp.path().join("onedrive.json");
    fs::create_dir_all(&root)?;
    write_json(&storage, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;

    let out = isolated_cmd(tmp.path())
        .args([
            "direct",
            "--root",
            root.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            storage.to_str().unwrap(),
            "--initialize",
            "--once",
        ])
        .output()?;
    assert!(
        !out.status.success(),
        "`cloudsync direct` must reject OneDrive backend"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("use the native onedrive command for OneDrive synchronization"),
        "unexpected stderr:\n{stderr}"
    );
    Ok(())
}

#[test]
fn lib_check_onedrive_storage_enforces_disjoint_root_state_and_config() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("RootDir");
    let state = tmp.path().join("StateDir");
    let proposed_state = tmp.path().join("ProposedState").join("sub");
    fs::create_dir_all(root.join("inner"))?;
    fs::create_dir_all(state.join("inner"))?;

    let outside_cfg = tmp.path().join("onedrive.json");
    let root_cfg = root.join("onedrive.json");
    let root_nested_cfg = root.join("inner").join("onedrive.json");
    let state_cfg = state.join("onedrive.json");
    let state_nested_cfg = state.join("inner").join("onedrive.json");
    for p in [
        &outside_cfg,
        &root_cfg,
        &root_nested_cfg,
        &state_cfg,
        &state_nested_cfg,
    ] {
        fs::write(p, b"{}")?;
    }

    // Disjoint existing state and disjoint not-yet-created state both succeed.
    check_onedrive_storage(&root, &state, &outside_cfg)?;
    check_onedrive_storage(&root, &proposed_state, &outside_cfg)?;

    // Config inside root or state fails closed.
    for bad_cfg in [&root_cfg, &root_nested_cfg, &state_cfg, &state_nested_cfg] {
        let err = check_onedrive_storage(&root, &state, bad_cfg)
            .expect_err("config inside root or state must fail");
        assert!(
            err.to_string()
                .contains("keep OneDrive configuration outside the workspace and index"),
            "unexpected error for {}: {err:#}",
            bad_cfg.display()
        );
    }

    // Overlapping root and state fail closed.
    for bad_state in [
        root.clone(),
        root.join("index"),
        root.join("inner"),
        tmp.path().to_path_buf(),
    ] {
        let err = check_onedrive_storage(&root, &bad_state, &outside_cfg)
            .expect_err("overlapping root/state must fail");
        assert!(
            err.to_string()
                .contains("OneDrive requires a separate external state directory"),
            "unexpected error for {}: {err:#}",
            bad_state.display()
        );
    }

    // On Windows, case-alternate paths must still be detected as overlapping.
    #[cfg(windows)]
    {
        let lower_root = PathBuf::from(root.to_string_lossy().to_lowercase());
        let upper_state = PathBuf::from(root.join("INDEX").to_string_lossy().to_uppercase());
        assert!(check_onedrive_storage(&lower_root, &upper_state, &outside_cfg).is_err());
        let upper_cfg = PathBuf::from(root_cfg.to_string_lossy().to_uppercase());
        assert!(check_onedrive_storage(&lower_root, &state, &upper_cfg).is_err());
    }
    Ok(())
}

#[test]
fn lib_remote_store_config_onedrive_read_fingerprint_and_open_guards() -> Result<()> {
    let tmp = tempfile::tempdir()?;

    // 1. Valid JSON round-trip via Config::read.
    let valid_path = tmp.path().join("valid-onedrive.json");
    write_json(&valid_path, &make_onedrive_config_json(MISSING_ACCESS_ENV))?;
    let mut config = Config::read(&valid_path)?;
    assert_eq!(config.backend, "onedrive");
    assert_eq!(
        config.options.get("drive_id").map(String::as_str),
        Some("drive-acceptance-001")
    );
    assert_eq!(
        config.credentials.get("access_token").map(String::as_str),
        Some(MISSING_ACCESS_ENV)
    );

    // 2. Unknown top-level JSON field rejected (#[serde(deny_unknown_fields)]).
    let unknown_field_path = tmp.path().join("unknown-field.json");
    write_json(
        &unknown_field_path,
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": {},
            "credentials": {},
            "unexpected_top_level": true
        }),
    )?;
    assert!(Config::read(&unknown_field_path).is_err());

    // 3. Oversized (> 1 MiB) configuration file rejected.
    let huge_path = tmp.path().join("huge.json");
    fs::write(&huge_path, vec![b' '; 1024 * 1024 + 16])?;
    let huge_err = Config::read(&huge_path)
        .err()
        .expect("oversized config must fail");
    assert!(huge_err
        .to_string()
        .contains("storage configuration is too large"));

    // 4. destination_fingerprint requires explicit non-empty drive_id and ignores credential rotation.
    let fp1 = config.destination_fingerprint()?;
    config
        .credentials
        .insert("access_token".into(), "ROTATED_TOKEN_ENV_VAR".into());
    assert_eq!(
        fp1,
        config.destination_fingerprint()?,
        "credential env rotation must preserve destination_fingerprint"
    );

    config
        .options
        .insert("root".into(), "Projects/Q4".into());
    assert_ne!(
        fp1,
        config.destination_fingerprint()?,
        "changing root must change destination_fingerprint"
    );

    config.options.remove("root");
    config
        .options
        .insert("drive_id".into(), "drive-acceptance-002".into());
    assert_ne!(
        fp1,
        config.destination_fingerprint()?,
        "changing drive_id must change destination_fingerprint"
    );

    // 5. Missing or whitespace drive_id fails both destination_fingerprint() and Config::open() offline.
    for bad_drive in [None, Some(""), Some("   ")] {
        let mut cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::new(),
            credentials: BTreeMap::from([("access_token".into(), MISSING_ACCESS_ENV.into())]),
        };
        if let Some(v) = bad_drive {
            cfg.options.insert("drive_id".into(), v.into());
        }
        let fp_err = cfg
            .destination_fingerprint()
            .expect_err("missing/blank drive_id must fail destination_fingerprint");
        assert!(fp_err
            .to_string()
            .contains("OneDrive shared storage requires an explicit drive_id"));
        let open_err = cfg
            .open()
            .err()
            .expect("missing/blank drive_id must fail Config::open offline");
        assert!(open_err
            .to_string()
            .contains("OneDrive shared storage requires an explicit drive_id"));
    }
    Ok(())
}

#[test]
fn lib_onedrive_drive_open_and_sign_in_validate_options_and_reject_test_endpoint() -> Result<()> {
    // 1. Integration tests link libcloudsync without cfg(test): test_endpoint and inline secrets
    //    must be rejected before any network call.
    for (key, value) in [
        ("test_endpoint", "http://127.0.0.1:8080/v1.0"),
        ("access_token", "inline-token"),
        ("refresh_token", "inline-refresh"),
        ("client_secret", "inline-secret"),
        ("unknown_key", "value"),
    ] {
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::from([(key.into(), value.into())]),
            credentials: BTreeMap::new(),
        };
        let err = Drive::open(&cfg)
            .err()
            .expect("forbidden option must fail");
        assert!(
            err.to_string()
                .contains("unknown OneDrive option or inline secret"),
            "options.{key}: {err:#}"
        );
    }

    // 2. Wrong backend rejected.
    let wrong_backend = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::new(),
        credentials: BTreeMap::new(),
    };
    assert!(Drive::open(&wrong_backend)
        .err()
        .unwrap()
        .to_string()
        .contains("expected onedrive backend"));

    // 3. Invalid account_type rejected.
    for bad_type in ["", "enterprise", "PERSONAL"] {
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::from([("account_type".into(), bad_type.into())]),
            credentials: BTreeMap::new(),
        };
        assert!(
            Drive::open(&cfg)
                .err()
                .unwrap()
                .to_string()
                .contains("invalid OneDrive account_type"),
            "account_type={bad_type:?}"
        );
    }

    // 4. Unsafe root path components rejected.
    for bad_root in [
        "..",
        "a/../b",
        "a\\b",
        "desktop.ini",
        "~$draft.docx",
        ".lock",
        "_vti_cnf",
        " leading-space",
        "NUL.txt",
        ".CloudSync-Work",
    ] {
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::from([("root".into(), bad_root.into())]),
            credentials: BTreeMap::new(),
        };
        assert!(
            Drive::open(&cfg)
                .err()
                .unwrap()
                .to_string()
                .contains("unsafe or unsupported OneDrive name"),
            "root={bad_root:?}"
        );
    }

    // 5. Invalid drive_id rejected.
    for bad_id in ["", "..", ".", "a/b", "a\\b", "a%2fb", "x?query", "x#frag"] {
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::from([("drive_id".into(), bad_id.into())]),
            credentials: BTreeMap::new(),
        };
        assert!(
            Drive::open(&cfg)
                .err()
                .unwrap()
                .to_string()
                .contains("invalid OneDrive ID"),
            "drive_id={bad_id:?}"
        );
    }

    // 6. Invalid credential mappings rejected.
    for (cred_key, env_name) in [
        ("password", "SOME_ENV"),
        ("access_token", ""),
        ("access_token", "BAD=ENV"),
        ("refresh_token", "BAD\0ENV"),
    ] {
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::new(),
            credentials: BTreeMap::from([(cred_key.into(), env_name.into())]),
        };
        assert!(
            Drive::open(&cfg)
                .err()
                .unwrap()
                .to_string()
                .contains("invalid OneDrive credential mapping"),
            "credential ({cred_key:?}, {env_name:?})"
        );
    }

    // 7. Missing credential env var fails cleanly without network.
    let missing_cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::from([("drive_id".into(), "drive-1".into())]),
        credentials: BTreeMap::from([("access_token".into(), MISSING_ACCESS_ENV.into())]),
    };
    let missing_err = Drive::open(&missing_cfg).err().unwrap();
    assert!(missing_err
        .to_string()
        .contains("missing OneDrive credential for access_token"));

    // 8. Drive::sign_in rejects configured credentials and missing client_id offline.
    let sign_in_with_creds = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::from([("client_id".into(), "public-app".into())]),
        credentials: BTreeMap::from([("access_token".into(), MISSING_ACCESS_ENV.into())]),
    };
    assert!(Drive::sign_in(&sign_in_with_creds)
        .err()
        .unwrap()
        .to_string()
        .contains("omit credentials when using --sign-in"));

    let sign_in_no_client = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::new(),
        credentials: BTreeMap::new(),
    };
    assert!(Drive::sign_in(&sign_in_no_client)
        .err()
        .unwrap()
        .to_string()
        .contains("OneDrive refresh_token and --sign-in require client_id"));
    Ok(())
}

#[test]
fn lib_direct_pack_split_qualify_local_baseline_and_onedrive_non_bypass() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let local_root = tmp.path().join("local-store");
    fs::create_dir_all(&local_root)?;

    let local_cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), local_root.to_str().unwrap().into())]),
        credentials: BTreeMap::new(),
    };
    let local_store = local_cfg.open()?;
    let row = qualify_direct_pack_split_store(&local_store, "local-baseline");
    assert_eq!(row.backend_scheme, "local");
    assert!(row.ordinary_sync_preserved);
    assert!(!row.implicit_raw_fallback);
    assert!(matches!(
        row.support,
        DirectPackSplitSupport::SupportedLocalAtomicBaseline { .. }
    ));

    // Confirm Config::open cannot forge a Store::OneDrive via loopback test_endpoint
    // outside unit tests (preserving production HTTPS-only Microsoft Graph security).
    let forged_od = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::from([
            ("drive_id".into(), "drive-1".into()),
            ("test_endpoint".into(), "http://127.0.0.1:9999/v1.0".into()),
            ("access_token".into(), "forged".into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let err = forged_od
        .open()
        .err()
        .expect("forged test_endpoint Store::OneDrive must fail closed");
    assert!(err
        .to_string()
        .contains("unknown OneDrive option or inline secret"));
    Ok(())
}
