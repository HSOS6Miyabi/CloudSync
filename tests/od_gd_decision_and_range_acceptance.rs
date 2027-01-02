//! Offline integration acceptance tests for OneDrive and Google Drive shared
//! transfer limits, desktop decision/capability event contracts, CLI transfer
//! flag validation, and fail-closed production HTTPS boundaries.
//!
//! Security boundary note (matching `onedrive_e2e_acceptance.rs` and
//! `google_drive_e2e_acceptance.rs`):
//! - Loopback endpoints (`test_endpoint`, `test_token_endpoint`,
//!   `Client::for_test*`) and inline credentials are gated strictly behind
//!   `#[cfg(test)]` inside the `cloudsync` crate so production HTTPS
//!   enforcement (`graph.microsoft.com` / `www.googleapis.com`) is never
//!   weakened.
//! - Full loopback wire-protocol tests covering multi-page pagination
//!   (`@odata.nextLink` / `nextPageToken`), cursor preservation across pending
//!   decisions, same-name replacement identity/version checks, 403 permission
//!   denial, overlapping parallel `206` Range downloads, `200` Range-ignored
//!   fallback, native Google Docs export boundaries, and real Windows named-pipe
//!   5-choice conflict & missing-item review live inside the crate unit test
//!   suites:
//!   - `crates/drives/src/onedrive/wire_tests.rs` (`onedrive::wire_tests::`)
//!   - `crates/drives/src/google_drive/tests.rs` (`google_drive::tests::`)

use anyhow::Result;
use cloudsync::{
    google_drive::{test_connection as gdrive_test_connection, Drive as GDrive},
    onedrive::Drive as OneDrive,
    remote_store::Config,
    sync_protocol::{decode_frame, encode_frame, EventKind},
    transfer::{Capabilities, Limits, Method},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::{Command, Output},
};

const MISSING_OD_ENV: &str = "CS_OD_GD_DECISION_MISSING_OD_TOKEN";
const MISSING_GD_ENV: &str = "CS_OD_GD_DECISION_MISSING_GD_TOKEN";

fn cloudsync_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cloudsync")
}

fn isolated_cmd(local_app_data: &Path) -> Command {
    let mut cmd = Command::new(cloudsync_bin());
    cmd.env("LOCALAPPDATA", local_app_data)
        .env("APPDATA", local_app_data)
        .env_remove(MISSING_OD_ENV)
        .env_remove(MISSING_GD_ENV);
    cmd
}

fn combined_output(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

#[test]
fn transfer_limits_curve_and_capability_serialization_match_v9_contract() -> Result<()> {
    // Default curve from docs/TRANSFER-AND-EXPLORER-V9-ZH.md:
    // F=4, T=8, B=32 MiB, G=4.
    let default = Limits::default();
    default.validate()?;
    assert_eq!(default.files, 4);
    assert_eq!(default.threads_per_file, 8);
    assert_eq!(default.threshold_mib, 32);
    assert_eq!(default.growth, 4);

    let cases = [
        (0u64, 1usize),
        (1 << 20, 1),
        ((32 << 20) - 1, 1),
        (32 << 20, 2),
        (100 << 20, 2),
        (128 << 20, 3),
        (512 << 20, 4),
        (1000 << 20, 4),
        (2048 << 20, 5),
        (10_000 << 20, 6),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            default.threads_for(bytes),
            expected,
            "default curve mismatch for {bytes} bytes"
        );
    }

    // Custom curve: B=8 MiB, G=2, T=4.
    let custom = Limits {
        files: 4,
        threads_per_file: 4,
        threshold_mib: 8,
        growth: 2,
    };
    custom.validate()?;
    assert_eq!(custom.threads_for((8 << 20) - 1), 1);
    assert_eq!(custom.threads_for(8 << 20), 2);
    assert_eq!(custom.threads_for(16 << 20), 3);
    assert_eq!(custom.threads_for(32 << 20), 4);
    assert_eq!(custom.threads_for(1024 << 20), 4);

    // Bounds validation fails closed.
    for bad in [
        Limits { files: 0, ..default },
        Limits { files: 9, ..default },
        Limits { threads_per_file: 0, ..default },
        Limits { threads_per_file: 17, ..default },
        Limits { threshold_mib: 0, ..default },
        Limits { threshold_mib: 4097, ..default },
        Limits { growth: 1, ..default },
        Limits { growth: 17, ..default },
    ] {
        assert!(bad.validate().is_err(), "expected invalid limits: {bad:?}");
    }

    // Both OneDrive and Google Drive advertise ordered-session upload and
    // verified-ranges download with independent file parallelism.
    let cap = Capabilities {
        files: true,
        upload: Method::OrderedSession,
        download: Method::VerifiedRanges,
    };
    let encoded = serde_json::to_value(cap)?;
    assert_eq!(
        encoded,
        json!({
            "files": true,
            "upload": "ordered-session",
            "download": "verified-ranges"
        })
    );
    Ok(())
}

#[test]
fn cli_onedrive_and_google_drive_enforce_parallel_transfer_flag_bounds() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let app = tmp.path().join("app");
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&app)?;
    fs::create_dir_all(&root)?;

    let od_cfg = tmp.path().join("od.json");
    write_json(
        &od_cfg,
        &json!({
            "backend": "onedrive",
            "processor_family":"cloudsync",
            "options": { "drive_id": "drive-001" },
            "credentials": { "access_token": MISSING_OD_ENV }
        }),
    )?;
    let gd_cfg = tmp.path().join("gd.json");
    write_json(
        &gd_cfg,
        &json!({
            "backend": "google-drive",
            "processor_family":"cloudsync",
            "options": { "root_id": "folder-001" },
            "credentials": { "access_token": MISSING_GD_ENV }
        }),
    )?;

    let invalid_flags: &[(&str, &str)] = &[
        ("--parallel-files", "0"),
        ("--parallel-files", "9"),
        ("--file-threads", "0"),
        ("--file-threads", "17"),
        ("--thread-threshold-mib", "0"),
        ("--thread-threshold-mib", "4097"),
        ("--thread-growth", "1"),
        ("--thread-growth", "17"),
    ];

    for (subcmd, cfg) in [("onedrive", &od_cfg), ("google-drive", &gd_cfg)] {
        for &(flag, val) in invalid_flags {
            let out = isolated_cmd(&app)
                .args([
                    subcmd,
                    "--root",
                    root.to_str().unwrap(),
                    "--state",
                    state.to_str().unwrap(),
                    "--storage",
                    cfg.to_str().unwrap(),
                    "--once",
                    flag,
                    val,
                ])
                .output()?;
            assert!(
                !out.status.success(),
                "{subcmd} must reject {flag} {val}"
            );
            assert!(
                !state.exists(),
                "rejected {flag} {val} for {subcmd} must not create state dir"
            );
        }

        // Valid limits pass CLI validation and fail cleanly on missing credential.
        let out = isolated_cmd(&app)
            .args([
                subcmd,
                "--root",
                root.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--once",
                "--parallel-files",
                "4",
                "--file-threads",
                "8",
                "--thread-threshold-mib",
                "16",
                "--thread-growth",
                "4",
            ])
            .output()?;
        assert!(!out.status.success());
        let expected_err = if subcmd == "onedrive" {
            "missing OneDrive credential for access_token"
        } else {
            "missing Google Drive credential for access_token"
        };
        let all = combined_output(&out);
        assert!(
            all.contains(expected_err),
            "{subcmd} expected `{expected_err}`, got:\n{all}"
        );
    }
    Ok(())
}

#[test]
fn csae_decision_and_capability_frames_roundtrip_without_unsafe_options() -> Result<()> {
    // 1. Paginated conflict-items-v1 + terminal conflict-held-v1 with
    //    `can_local: false` so WinUI hides keep_latest / keep_local when
    //    conditional replacement is unsupported.
    let page_payload = json!({
        "provider": "cloudsync",
        "code": "conflict-items-v1",
        "payload": {
            "signal": "sig-both",
            "offset": 0,
            "items": [{
                "path": "docs/report.docx",
                "local_time": 1_700_000_010u64,
                "remote_time": 1_700_000_010u64,
                "local_size": 120u64,
                "remote_size": 128u64,
                "can_local": false
            }]
        }
    });
    let held_payload = json!({
        "provider": "cloudsync",
        "code": "conflict-held-v1",
        "payload": {
            "signal": "sig-both",
            "latest": "sig-latest",
            "remote": "sig-remote",
            "local": "sig-local",
            "offset": 0,
            "count": 1,
            "items": [{
                "path": "docs/report.docx",
                "local_time": 1_700_000_010u64,
                "remote_time": 1_700_000_010u64,
                "local_size": 120u64,
                "remote_size": 128u64,
                "can_local": false
            }]
        }
    });

    for payload in [&page_payload, &held_payload] {
        let bytes = serde_json::to_vec(payload)?;
        let frame = encode_frame(EventKind::ProviderNotice, &bytes)?;
        let (kind, decoded) = decode_frame(&frame)?;
        assert_eq!(kind, EventKind::ProviderNotice);
        let parsed: Value = serde_json::from_slice(&decoded)?;
        assert_eq!(parsed, *payload);
        assert_eq!(parsed["payload"]["items"][0]["can_local"], false);
    }

    // 2. Missing-item repair-held-v1 with blocked reasons preserved.
    let repair_payload = json!({
        "provider": "cloudsync",
        "code": "repair-held-v1",
        "payload": {
            "signal": "sig-restore",
            "apply": "sig-apply",
            "verify": "",
            "uploads": 0,
            "offset": 0,
            "count": 3,
            "items": [
                { "path": "a.txt", "file": true, "children": 0, "online": false, "blocked": "" },
                { "path": "changed.txt", "file": true, "children": 0, "online": false, "blocked": "changed" },
                { "path": "dir", "file": false, "children": 2, "online": false, "blocked": "nonempty" }
            ]
        }
    });
    let frame = encode_frame(
        EventKind::ProviderNotice,
        &serde_json::to_vec(&repair_payload)?,
    )?;
    let (kind, decoded) = decode_frame(&frame)?;
    assert_eq!(kind, EventKind::ProviderNotice);
    let parsed: Value = serde_json::from_slice(&decoded)?;
    assert_eq!(parsed["payload"]["items"][1]["blocked"], "changed");
    assert_eq!(parsed["payload"]["items"][2]["blocked"], "nonempty");

    // 3. Transfer capabilities notice matching OrderedSession + VerifiedRanges.
    let cap_payload = json!({
        "provider": "cloudsync",
        "code": "transfer-capabilities-v1",
        "payload": {
            "files": true,
            "upload": "ordered-session",
            "download": "verified-ranges"
        }
    });
    let frame = encode_frame(
        EventKind::ProviderNotice,
        &serde_json::to_vec(&cap_payload)?,
    )?;
    let (kind, decoded) = decode_frame(&frame)?;
    assert_eq!(kind, EventKind::ProviderNotice);
    let parsed: Value = serde_json::from_slice(&decoded)?;
    assert_eq!(parsed["payload"]["upload"], "ordered-session");
    assert_eq!(parsed["payload"]["download"], "verified-ranges");
    Ok(())
}

#[test]
fn production_library_blocks_loopback_overrides_for_both_drivers() {
    let od = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::from([
            ("drive_id".into(), "d1".into()),
            ("test_endpoint".into(), "http://127.0.0.1:12345/v1.0".into()),
            ("access_token".into(), "inline-secret-canary".into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let od_err = OneDrive::open(&od).err().expect("OneDrive must reject test_endpoint");
    let od_msg = format!("{od_err:#}");
    assert!(od_msg.contains("unknown OneDrive option or inline secret"));
    assert!(!od_msg.contains("inline-secret-canary"));

    let gd = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "google-drive".into(),
        options: BTreeMap::from([
            ("root_id".into(), "folder1".into()),
            ("test_endpoint".into(), "http://127.0.0.1:12345".into()),
        ]),
        credentials: BTreeMap::from([("access_token".into(), MISSING_GD_ENV.into())]),
    };
    let gd_err = GDrive::open(&gd).err().expect("Google Drive must reject test_endpoint");
    assert!(format!("{gd_err:#}")
        .contains("Google Drive requires options.root_id and accepts only an optional drive_id"));
    assert!(gdrive_test_connection(&gd).is_err());
}
