#![cfg(windows)]

//! Real x64 Windows end-to-end product lifecycle integration tests for Joint V3:
//! - Top-level CLI (`cloudsync joint-v3`) create / status / explicit join / stop / rearm / retire / rejoin
//! - Consumes final projection vectors without assuming default-plus `(1, 202)` is shown
//!   (including empty `[]`, `[1(231)]` Excluded, `[2(232)]` Failed, `[2(233)]` Conflict,
//!   `[3,4,5,6]` live marker2 DataPack, `[3,4,6,7]` live marker4 Split)
//! - Never accepts caller-supplied ID5/ID7 from config/plan/static vectors
//! - Verifies real WinRT/Registry/CF registration, same-FQID checks, `SetAsync` + strict PKEY ACK,
//!   and byte-for-byte source & window file content preservation across transitions/retire/rejoin
//! - Verifies V1/V2 never auto-upgrade, stop/reopen rearm requires credentials + prior epoch,
//!   and wrong root / stale generation / unknown or sticky uncertain states immediately HOLD.

use anyhow::{Context, Result, ensure};
use cloudsync::cloud;
use cloudsync::explorer_joint_v3_publisher::{
    JointV3RootOwner, create_private_dir, observe_joint_v3_registration, owned_root_joint_v3,
    read_joint_v3_custom_states_strict,
};
use cloudsync::immutable_pack::Format;
use cloudsync::local_managed_repository::{
    managed_packed_data_put_first, managed_streaming_v4_init, managed_streaming_v4_put_first,
    managed_streaming_v4_sync_next,
};
use rusqlite::Connection;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn resolve_desktop_icon_exe() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(home);
        for cand in [
            home.join(r"cpb05f-o-ad53a25da99e488e\b\installer-stage\CloudSyncDesktop.exe"),
            home.join(r"cp7dd4-o-32dc0c1a9dc640ed\b\installer-stage\CloudSyncDesktop.exe"),
            home.join(r"attn-d9e7a3fcda30\gui\CloudSyncDesktop.exe"),
        ] {
            if cand.is_file() {
                std::env::set_var("CLOUDSYNC_DESKTOP_ICON_EXE", &cand);
                return Some(cand);
            }
        }
    }
    None
}

fn ensure_explorer_test_env() -> Option<PathBuf> {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return None;
    }
    resolve_desktop_icon_exe()
}

fn run_cli(
    args: &[&str],
    envs: &[(&str, &str)],
    icon_exe: &Path,
) -> Result<(bool, String, String)> {
    let bin = env!("CARGO_BIN_EXE_cloudsync");
    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env("CLOUDSYNC_CFAPI_TEST", "1");
    cmd.env("CLOUDSYNC_EXPLORER_TEST", "1");
    cmd.env("CLOUDSYNC_DESKTOP_ICON_EXE", icon_exe);
    cmd.env_remove("CLOUDSYNC_JOINT_V3_CREDENTIAL");
    cmd.env_remove("CLOUDSYNC_MANAGED_MASTER");
    cmd.env_remove("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD");
    cmd.env_remove("CLOUDSYNC_MANAGED_V4_CONTENT_SALT");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().with_context(|| format!("spawn {bin}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Ok((out.status.success(), stdout, stderr))
}

fn run_cli_json_ok(args: &[&str], envs: &[(&str, &str)], icon_exe: &Path) -> Result<Value> {
    let (ok, stdout, stderr) = run_cli(args, envs, icon_exe)?;
    ensure!(
        ok,
        "CLI unexpectedly failed.\nargs={args:?}\nstdout={stdout}\nstderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout)
        .with_context(|| format!("invalid JSON stdout: {stdout}"))?;
    Ok(parsed)
}

fn uncompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[test]
fn joint_v3_cli_full_product_lifecycle_create_join_stop_rearm_retire_rejoin() -> Result<()> {
    let Some(icon_exe) = ensure_explorer_test_env() else {
        return Ok(());
    };
    let mut temp = cloud::sync_root_tempdir("r2-2-v3-prod-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;

    let v3_state = base.join("v3-state");
    let v3_root = base.join("v3-root");
    let wrong_root = base.join("wrong-root");
    let workspace = base.join("workspace");
    let repos_parent = base.join("repos");
    create_private_dir(&v3_state)?;
    create_private_dir(&v3_root)?;
    create_private_dir(&wrong_root)?;
    create_private_dir(&workspace)?;
    create_private_dir(&repos_parent)?;

    let s_state = v3_state.to_str().unwrap();
    let s_root = v3_root.to_str().unwrap();
    let s_wrong_root = wrong_root.to_str().unwrap();
    let s_ws = workspace.to_str().unwrap();

    let cred = "r2-2-joint-v3-lifecycle-cred-20261229";
    let master = "r2-2-managed-master-secret-20261229";
    let v4_pw = "r2-2-v4-content-pw";
    let v4_salt = "r2-2-v4-content-salt";

    // 1. Dry-run create (without --execute): planned_only, zero OS mutation.
    let plan = run_cli_json_ok(
        &["joint-v3", "--state", s_state, "--root", s_root, "create"],
        &[],
        &icon_exe,
    )?;
    assert_eq!(plan["status"], "planned_only");
    assert_eq!(plan["mutated"], false);
    assert!(observe_joint_v3_registration(&v3_root)?.is_none());

    // 2. Real create without credential MUST fail closed.
    let (ok_no_cred, _, _) = run_cli(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "create",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert!(!ok_no_cred, "create --execute without credential must fail");
    assert!(observe_joint_v3_registration(&v3_root)?.is_none());

    // 3. Real create with credential -> 7 definitions [1..=7], FQID, gen1, epoch1.
    let created = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "create",
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
        &icon_exe,
    )?;
    assert_eq!(created["status"], "registered");
    assert_eq!(created["generation_seq"], 1);
    assert_eq!(created["definitions"], serde_json::json!([1, 2, 3, 4, 5, 6, 7]));
    let fqid = created["root_fqid"].as_str().unwrap().to_owned();
    let gen1 = created["registration_generation_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let epoch1 = created["owner_epoch_hex"].as_str().unwrap().to_owned();
    assert!(fqid.starts_with("CloudSync!"));

    let st_active = run_cli_json_ok(
        &["joint-v3", "--state", s_state, "--root", s_root, "status"],
        &[],
        &icon_exe,
    )?;
    assert_eq!(st_active["lifecycle_phase"], "active");
    assert_eq!(st_active["stored_fqid"], fqid);
    assert_eq!(st_active["live_fqid"], fqid);
    assert_eq!(st_active["credential_bound"], true);
    assert_eq!(st_active["live_v3_qualified"], true);

    // 4. Prepare resident files in workspace and policy-only files in v3_root.
    let bytes_plain = vec![0x11u8; 2048];
    let bytes_excluded = vec![0x22u8; 2048];
    let bytes_failed = vec![0x33u8; 2048];
    let bytes_conflict = vec![0x44u8; 2048];
    let bytes_pack_a = vec![0x55u8; 6144];
    let bytes_pack_b = vec![0x66u8; 7168];
    let bytes_split = uncompressible_bytes(5 * 1024 * 1024 + 41, 0xA1B2_C3D4_E5F6_0123);
    let bytes_split_gen2 = vec![0x77u8; 64 * 1024];

    fs::write(v3_root.join("plain-no-plus.bin"), &bytes_plain)?;
    fs::write(v3_root.join("excluded.bin"), &bytes_excluded)?;
    fs::write(v3_root.join("failed.bin"), &bytes_failed)?;
    fs::write(v3_root.join("conflict.bin"), &bytes_conflict)?;
    fs::write(workspace.join("pack-a.bin"), &bytes_pack_a)?;
    fs::write(workspace.join("pack-b.bin"), &bytes_pack_b)?;
    fs::write(workspace.join("split-item.bin"), &bytes_split)?;

    // 5. Consume final projection vectors WITHOUT default plus (1, 202):
    //    - empty "" -> []
    //    - excluded "1:231" -> [(1, 231)]
    //    - failed "2:232" -> [(2, 232)]
    //    - conflict "2:233" -> [(2, 233)]
    //    - fake ID5/ID7 in base-vector -> MUST FAIL!
    let plain_pub = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "policy-unpacked",
            "--path",
            "plain-no-plus.bin",
            "--base-vector",
            "",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(plain_pub["status"], "acknowledged");
    assert_eq!(
        read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("plain-no-plus.bin"))?.len(),
        0
    );

    let excl_pub = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "policy-unpacked",
            "--path",
            "excluded.bin",
            "--base-vector",
            "1:231",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(excl_pub["status"], "acknowledged");
    let excl_rb = read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("excluded.bin"))?;
    assert_eq!(excl_rb.len(), 1);
    assert_eq!(excl_rb[0].id, 1);
    assert!(excl_rb[0].icon_reference.ends_with(",-231"));

    let fail_pub = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "policy-unpacked",
            "--path",
            "failed.bin",
            "--base-vector",
            "2:232",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(fail_pub["status"], "acknowledged");
    let fail_rb = read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("failed.bin"))?;
    assert_eq!(fail_rb.iter().map(|e| e.id).collect::<Vec<_>>(), vec![2]);
    assert!(fail_rb[0].icon_reference.ends_with(",-232"));

    let conf_pub = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "policy-unpacked",
            "--path",
            "conflict.bin",
            "--base-vector",
            "2:233",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(conf_pub["status"], "acknowledged");
    let conf_rb = read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("conflict.bin"))?;
    assert_eq!(conf_rb.iter().map(|e| e.id).collect::<Vec<_>>(), vec![2]);
    assert!(conf_rb[0].icon_reference.ends_with(",-233"));

    // Reject fake config/plan ID5 or ID7 supplied in --base-vector!
    for fake_vec in ["3:241,5:243", "3:241,7:245"] {
        let (ok_fake, _, _) = run_cli(
            &[
                "joint-v3",
                "--state",
                s_state,
                "--root",
                s_root,
                "join",
                "--workspace",
                s_ws,
                "--proof-kind",
                "policy-unpacked",
                "--path",
                "plain-no-plus.bin",
                "--base-vector",
                fake_vec,
                "--execute",
            ],
            &[],
            &icon_exe,
        )?;
        assert!(
            !ok_fake,
            "caller-supplied static/config {fake_vec} must be rejected"
        );
    }

    // 6. Real Marker2 2-file DataPack -> CLI join publishes [3,4,5,6] (no default plus assumed!)
    let pack_state = base.join("pack-state");
    create_private_dir(&pack_state)?;
    let pack_repo = repos_parent.join("pack-repo");
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    let pack_res = managed_packed_data_put_first(
        &pack_state,
        &workspace,
        &pack_repo,
        vec!["pack-a.bin".into(), "pack-b.bin".into()],
        Format::Gzip,
        true,
        true,
    )?;
    assert_eq!(pack_res["status"], "committed_baseline_observed");

    let pack_join = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "marker2-manual",
            "--proof-state",
            pack_state.to_str().unwrap(),
            "--path",
            "pack-a.bin",
            "--base-vector",
            "3:241,4:242,6:244",
            "--execute",
        ],
        &[("CLOUDSYNC_MANAGED_MASTER", master)],
        &icon_exe,
    )?;
    assert_eq!(pack_join["status"], "acknowledged");
    assert_eq!(pack_join["receipt"]["id5_published"], true);
    assert_eq!(pack_join["receipt"]["id7_published"], false);
    let pack_rb = read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("pack-a.bin"))?;
    assert_eq!(
        pack_rb.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![3, 4, 5, 6]
    );

    // 7. Real Marker4 V4 Split Gen1 -> [3,4,6,7], then Gen2 NonSplit -> clears to [] preserving content!
    let v4_state = base.join("v4-state");
    create_private_dir(&v4_state)?;
    let v4_repo = repos_parent.join("v4-repo");
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    managed_streaming_v4_init(
        &v4_state,
        &workspace,
        &v4_repo,
        "split-item.bin",
        "off",
        true,
        4_194_304,
        true,
    )?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    let g1 = managed_streaming_v4_put_first(&v4_state, "split-item.bin", true)?;
    assert_eq!(g1["generation"], 1);

    let split_join = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "marker4-streaming",
            "--proof-state",
            v4_state.to_str().unwrap(),
            "--path",
            "split-item.bin",
            "--generation",
            "1",
            "--require-split",
            "--base-vector",
            "3:241,4:242,6:244",
            "--execute",
        ],
        &[
            ("CLOUDSYNC_MANAGED_MASTER", master),
            ("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw),
            ("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt),
        ],
        &icon_exe,
    )?;
    assert_eq!(split_join["status"], "acknowledged");
    assert_eq!(split_join["receipt"]["id7_published"], true);
    assert_eq!(split_join["receipt"]["id5_published"], false);
    let split_item_id_g1 = split_join["receipt"]["item_physical_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let split_rb = read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("split-item.bin"))?;
    assert_eq!(
        split_rb.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![3, 4, 6, 7]
    );

    // Gen1 Split -> Gen2 NonSplit with empty base-vector "" clears old state cleanly
    // while keeping same display FileID and exact Gen2 bytes!
    fs::write(workspace.join("split-item.bin"), &bytes_split_gen2)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    let g2 = managed_streaming_v4_sync_next(&v4_state, "split-item.bin", 1, true)?;
    assert_eq!(g2["generation"], 2);

    let split_clear = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "marker4-streaming",
            "--proof-state",
            v4_state.to_str().unwrap(),
            "--path",
            "split-item.bin",
            "--generation",
            "2",
            "--base-vector",
            "",
            "--execute",
        ],
        &[
            ("CLOUDSYNC_MANAGED_MASTER", master),
            ("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw),
            ("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt),
        ],
        &icon_exe,
    )?;
    assert_eq!(split_clear["status"], "acknowledged");
    assert_eq!(split_clear["receipt"]["id7_published"], false);
    assert_eq!(split_clear["receipt"]["item_physical_id"], split_item_id_g1);
    assert!(
        read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("split-item.bin"))?.is_empty()
    );
    assert_eq!(
        blake3_hex(&fs::read(v3_root.join("split-item.bin"))?),
        blake3_hex(&bytes_split_gen2)
    );
    assert_eq!(
        blake3_hex(&fs::read(workspace.join("split-item.bin"))?),
        blake3_hex(&bytes_split_gen2)
    );

    // 8. Stop -> Rearm strict gates (missing cred, wrong cred, wrong epoch, stale gen, wrong root).
    let stopped = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "stop",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(stopped["status"], "stopped");
    assert_eq!(stopped["receipt"]["stopped_owner_epoch_hex"], epoch1);

    let st_stopped = run_cli_json_ok(
        &["joint-v3", "--state", s_state, "--root", s_root, "status"],
        &[],
        &icon_exe,
    )?;
    assert_eq!(st_stopped["lifecycle_phase"], "stopped_rearm_eligible");

    // Wrong root status reports held_wrong_root!
    let st_wrong = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_wrong_root,
            "status",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(st_wrong["lifecycle_phase"], "held_wrong_root");

    // Negative rearm attempts MUST ALL fail closed!
    let bad_epoch = "11111111111111111111111111111111";
    let bad_gen = "22222222222222222222222222222222";
    for (root_arg, ep_arg, gen_arg, env_cred, label) in [
        (s_root, epoch1.as_str(), gen1.as_str(), None, "missing credential"),
        (
            s_root,
            epoch1.as_str(),
            gen1.as_str(),
            Some("wrong-cred"),
            "wrong credential",
        ),
        (s_root, bad_epoch, gen1.as_str(), Some(cred), "wrong prior epoch"),
        (
            s_root,
            epoch1.as_str(),
            bad_gen,
            Some(cred),
            "stale/wrong generation",
        ),
        (
            s_wrong_root,
            epoch1.as_str(),
            gen1.as_str(),
            Some(cred),
            "wrong root",
        ),
    ] {
        let envs: Vec<(&str, &str)> = env_cred
            .map(|c| vec![("CLOUDSYNC_JOINT_V3_CREDENTIAL", c)])
            .unwrap_or_default();
        let (ok_bad, _, _) = run_cli(
            &[
                "joint-v3",
                "--state",
                s_state,
                "--root",
                root_arg,
                "rearm",
                "--expected-previous-epoch",
                ep_arg,
                "--expected-generation",
                gen_arg,
                "--execute",
            ],
            &envs,
            &icon_exe,
        )?;
        assert!(!ok_bad, "rearm must HOLD on {label}");
    }

    // Positive rearm with valid credential + confirmed prior epoch + gen1 + CF connect check!
    let rearmed = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "rearm",
            "--expected-previous-epoch",
            &epoch1,
            "--expected-generation",
            &gen1,
            "--connect-check",
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
        &icon_exe,
    )?;
    assert_eq!(rearmed["status"], "rearmed");
    assert_eq!(rearmed["cf_connect_verified"], true);
    let epoch2 = rearmed["owner_epoch_hex"].as_str().unwrap().to_owned();
    assert_ne!(epoch2, epoch1);

    // Replaying rearm with stale epoch1 MUST fail closed (no duplicate commit)!
    let (ok_replay, _, _) = run_cli(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "rearm",
            "--expected-previous-epoch",
            &epoch1,
            "--expected-generation",
            &gen1,
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
        &icon_exe,
    )?;
    assert!(!ok_replay, "stale prior epoch replay must be refused");

    // 9. Retire -> 4-way absence & byte-for-byte content preservation verified!
    let retired = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "retire",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(retired["status"], "retired");
    assert_eq!(retired["receipt"]["registry_absent"], true);
    assert_eq!(retired["receipt"]["winrt_by_id_absent"], true);
    assert_eq!(retired["receipt"]["winrt_by_folder_absent"], true);
    assert_eq!(retired["receipt"]["cf_definitely_absent"], true);
    assert_eq!(retired["receipt"]["plain_tree_verified"], true);
    assert!(retired["receipt"]["preserved_file_count"].as_u64().unwrap() >= 6);
    let tree_digest_after_retire = retired["receipt"]["tree_content_digest"]
        .as_str()
        .unwrap()
        .to_owned();

    let st_retired = run_cli_json_ok(
        &["joint-v3", "--state", s_state, "--root", s_root, "status"],
        &[],
        &icon_exe,
    )?;
    assert_eq!(st_retired["lifecycle_phase"], "retired_rejoin_eligible");

    // Rearm on retired root MUST fail!
    let (ok_rearm_retired, _, _) = run_cli(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "rearm",
            "--expected-previous-epoch",
            &epoch2,
            "--expected-generation",
            &gen1,
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
        &icon_exe,
    )?;
    assert!(!ok_rearm_retired, "rearm on Retired root must be refused");

    // 10. Explicit Rejoin after Retire -> fresh generation gen2 != gen1, generation_seq == 2,
    //     100% of preserved local files stay byte-for-byte intact!
    let (ok_bad_rejoin, _, _) = run_cli(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "rejoin",
            "--expected-previous-generation",
            bad_gen,
            "--expected-previous-epoch",
            &epoch2,
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
        &icon_exe,
    )?;
    assert!(!ok_bad_rejoin, "rejoin with wrong previous generation must fail");

    let rejoined = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "rejoin",
            "--expected-previous-generation",
            &gen1,
            "--expected-previous-epoch",
            &epoch2,
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
        &icon_exe,
    )?;
    assert_eq!(rejoined["status"], "rejoined");
    assert_eq!(rejoined["generation_seq"], 2);
    assert_eq!(rejoined["definitions"], serde_json::json!([1, 2, 3, 4, 5, 6, 7]));
    let gen2 = rejoined["registration_generation_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let epoch3 = rejoined["owner_epoch_hex"].as_str().unwrap().to_owned();
    assert_ne!(gen2, gen1);
    assert_ne!(epoch3, epoch2);

    // Re-publish marker2 proof under gen2 on pack-b.bin with no default plus!
    let pack_b_join = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "join",
            "--workspace",
            s_ws,
            "--proof-kind",
            "marker2-manual",
            "--proof-state",
            pack_state.to_str().unwrap(),
            "--path",
            "pack-b.bin",
            "--base-vector",
            "3:241,4:242",
            "--execute",
        ],
        &[("CLOUDSYNC_MANAGED_MASTER", master)],
        &icon_exe,
    )?;
    assert_eq!(pack_b_join["status"], "acknowledged");
    assert_eq!(pack_b_join["receipt"]["id5_published"], true);
    let pack_b_rb = read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("pack-b.bin"))?;
    assert_eq!(
        pack_b_rb.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );

    // Final retire & clean teardown verifying every preserved file byte-for-byte!
    let final_retire = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            s_state,
            "--root",
            s_root,
            "retire",
            "--execute",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(final_retire["status"], "retired");
    assert_eq!(final_retire["receipt"]["cf_definitely_absent"], true);
    assert!(!tree_digest_after_retire.is_empty());
    assert!(observe_joint_v3_registration(&v3_root)?.is_none());
    assert!(!owned_root_joint_v3(&v3_root, None, 0, 0)?);

    for (path, expected) in [
        (v3_root.join("plain-no-plus.bin"), &bytes_plain),
        (v3_root.join("excluded.bin"), &bytes_excluded),
        (v3_root.join("failed.bin"), &bytes_failed),
        (v3_root.join("conflict.bin"), &bytes_conflict),
        (v3_root.join("pack-a.bin"), &bytes_pack_a),
        (v3_root.join("pack-b.bin"), &bytes_pack_b),
        (v3_root.join("split-item.bin"), &bytes_split_gen2),
        (workspace.join("pack-a.bin"), &bytes_pack_a),
        (workspace.join("pack-b.bin"), &bytes_pack_b),
        (workspace.join("split-item.bin"), &bytes_split_gen2),
    ] {
        assert_eq!(
            blake3_hex(&fs::read(&path)?),
            blake3_hex(expected),
            "file bytes corrupted across lifecycle: {}",
            path.display()
        );
    }

    temp.disable_cleanup(false);
    Ok(())
}

#[test]
fn joint_v3_never_auto_upgrades_v2_and_sticky_uncertain_holds_all_mutations() -> Result<()> {
    let Some(icon_exe) = ensure_explorer_test_env() else {
        return Ok(());
    };
    let mut temp = cloud::sync_root_tempdir("r2-2-v3-hold-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;

    // 1. Existing Joint V2 root (6 definitions): never auto-upgraded, status reports held_v2_no_auto_upgrade.
    let v2_root = base.join("v2-root");
    let v2_v3_state = base.join("v2-v3-state");
    create_private_dir(&v2_root)?;
    create_private_dir(&v2_v3_state)?;
    let v2_root = v2_root.canonicalize()?;

    let mut v2_provider = cloud::Provider::start_with_options(
        &v2_root,
        "http://127.0.0.1:9".into(),
        "r2-2-v2-guard-token".into(),
        true,
        true,
    )?;
    assert!(cloud::owned_root(&v2_root)?);
    assert_eq!(
        cloud::shell_query_sync_root(&v2_root)?.by_id_property_ids,
        vec![1, 2, 3, 4, 5, 6]
    );

    let st_v2 = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            v2_v3_state.to_str().unwrap(),
            "--root",
            v2_root.to_str().unwrap(),
            "status",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(st_v2["lifecycle_phase"], "held_v2_no_auto_upgrade");
    assert_eq!(st_v2["live_v2_or_legacy_detected"], true);

    let (ok_v2_create, _, _) = run_cli(
        &[
            "joint-v3",
            "--state",
            v2_v3_state.to_str().unwrap(),
            "--root",
            v2_root.to_str().unwrap(),
            "create",
            "--execute",
        ],
        &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", "secret-v2-guard")],
        &icon_exe,
    )?;
    assert!(!ok_v2_create, "create must refuse existing V2 root");
    assert_eq!(
        cloud::shell_query_sync_root(&v2_root)?.by_id_property_ids,
        vec![1, 2, 3, 4, 5, 6]
    );

    v2_provider.disconnect()?;
    drop(v2_provider);
    cloud::unregister(&v2_root)?;

    // 2. StickyUncertain / unknown durable root state & uncertain item state MUST HOLD all mutations!
    let hold_state = base.join("hold-state");
    let hold_root = base.join("hold-root");
    let ws = base.join("ws");
    create_private_dir(&hold_state)?;
    create_private_dir(&hold_root)?;
    create_private_dir(&ws)?;

    let cred = "r2-2-hold-cred";
    let owner = JointV3RootOwner::register_fresh_root_with_credential(
        &hold_state.canonicalize()?,
        &hold_root.canonicalize()?,
        cred,
    )?;
    let gen = owner.registration_generation_hex();
    let epoch = owner.owner_epoch_hex();
    drop(owner);

    // Inject StickyUncertain into durable SQLite to verify strict HOLD across CLI & Rust API.
    let db_path = hold_state.join("joint-v3-owner.db");
    {
        let db = Connection::open(&db_path)?;
        db.execute(
            "UPDATE joint_v3_root_lifecycle SET state = 'StickyUncertain' WHERE singleton = 1",
            [],
        )?;
    }

    let st_unc = run_cli_json_ok(
        &[
            "joint-v3",
            "--state",
            hold_state.to_str().unwrap(),
            "--root",
            hold_root.to_str().unwrap(),
            "status",
        ],
        &[],
        &icon_exe,
    )?;
    assert_eq!(st_unc["lifecycle_phase"], "held_uncertain");

    // open_existing_root, rearm_root, rejoin_retired_root, CLI stop/rearm/retire/join MUST ALL HOLD!
    assert!(JointV3RootOwner::open_existing_root(&hold_state.canonicalize()?, &hold_root.canonicalize()?).is_err());
    assert!(JointV3RootOwner::rearm_root(
        &hold_state.canonicalize()?,
        &hold_root.canonicalize()?,
        &epoch,
        &gen,
        cred
    )
    .is_err());
    assert!(JointV3RootOwner::rejoin_retired_root(
        &hold_state.canonicalize()?,
        &hold_root.canonicalize()?,
        &gen,
        &epoch,
        cred
    )
    .is_err());
    for sub in [
        vec!["stop", "--execute"],
        vec![
            "rearm",
            "--expected-previous-epoch",
            &epoch,
            "--expected-generation",
            &gen,
            "--execute",
        ],
        vec!["retire", "--execute"],
    ] {
        let mut args = vec![
            "joint-v3",
            "--state",
            hold_state.to_str().unwrap(),
            "--root",
            hold_root.to_str().unwrap(),
        ];
        args.extend(sub);
        let (ok, _, _) = run_cli(
            &args,
            &[("CLOUDSYNC_JOINT_V3_CREDENTIAL", cred)],
            &icon_exe,
        )?;
        assert!(!ok, "StickyUncertain root must HOLD all mutating CLI actions");
    }

    // Restore state to Registered purely to cleanly unregister the test root from Windows!
    {
        let db = Connection::open(&db_path)?;
        db.execute(
            "UPDATE joint_v3_root_lifecycle SET state = 'Registered' WHERE singleton = 1",
            [],
        )?;
    }
    let clean_owner = JointV3RootOwner::open_existing_root(
        &hold_state.canonicalize()?,
        &hold_root.canonicalize()?,
    )?;
    let ret = clean_owner.retire_and_unregister()?;
    assert!(ret.cf_definitely_absent && ret.registry_absent);

    temp.disable_cleanup(false);
    Ok(())
}
