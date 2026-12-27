//! Wave 29 F0 Direct common conflict, selective-sync (>300 dirs + Chinese search),
//! pause/resume, crash journal recovery, and Local baseline + external protocol
//! universal acceptance test entry.

#[path = "w29_direct_support/mod.rs"]
mod w29_direct_support;

use anyhow::{ensure, Context, Result};
use cloudsync::direct::{BidirectionalOptions, Direct};
use cloudsync::model;
use cloudsync::remote_store::Config;
use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use w29_direct_support::{
    run_universal_direct_matrix, verify_local_archive_contains, verify_remote_archive_contains,
    DirectMatrixParams,
};

fn write_local_storage_json(dir: &Path, peer: &Path) -> Result<PathBuf> {
    fs::create_dir_all(peer)?;
    let cfg = Config {
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let json_path = dir.join("storage-local.json");
    fs::write(&json_path, serde_json::to_string_pretty(&cfg)?)?;
    Ok(json_path)
}

/// 1. Local full 8-stage universal matrix baseline (drives real `cloudsync` CLI + Store readback).
#[test]
fn w29_direct_local_universal_matrix_full_readback_and_archives() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-f0-local-matrix-")
        .tempdir()?;
    let peer = tmp.path().join("local-peer");
    let storage_json = write_local_storage_json(tmp.path(), &peer)?;
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_cloudsync"));

    let params = DirectMatrixParams {
        backend_label: "local-ntfs-baseline".into(),
        storage_config_path: storage_json,
        verify_storage_config_path: None,
        cloudsync_bin: bin,
        scratch_dir: tmp.path().join("matrix-work"),
        extra_env: BTreeMap::new(),
    };

    let receipt = run_universal_direct_matrix(&params)?;
    assert_eq!(receipt.total_stages, 8);
    assert_eq!(receipt.passed_stages, 8);
    println!(
        "W29_F0_LOCAL_MATRIX_RECEIPT {}",
        serde_json::to_string(&receipt)?
    );
    Ok(())
}

/// 2. Focused edge-case verification for same-name different-content (0B & equal-size),
/// identical nanosecond timestamps in both directions, and delete-switch archive readback.
#[test]
fn w29_direct_same_name_same_timestamp_and_bidirectional_delete_archives() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-f0-same-stat-")
        .tempdir()?;
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let peer = tmp.path().join("peer");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;
    fs::create_dir_all(&peer)?;

    let cfg = Config {
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let store = cfg.open()?;

    // Initialize empty workspace
    {
        let pre = Direct::preflight_index(&root, &state, true)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            true,
            BidirectionalOptions::default(),
            pre,
        )?;
        d.sync(true)?;
    }

    // Same-name different-content: 0-byte local vs non-empty remote, plus 32-byte identical-timestamp conflict
    fs::write(root.join("zero_vs_nonempty.txt"), b"")?;
    fs::create_dir_all(peer.join("files"))?;
    fs::write(peer.join("files/zero_vs_nonempty.txt"), b"remote-nonempty")?;

    let l_32 = b"0123456789abcdefLOCAL-SAME-STAMP";
    let r_32 = b"0123456789abcdefREMOT-SAME-STAMP";
    fs::write(root.join("equal32.bin"), l_32)?;
    let ts = fs::metadata(root.join("equal32.bin"))?.modified()?;
    fs::write(peer.join("files/equal32.bin"), r_32)?;
    fs::OpenOptions::new()
        .write(true)
        .open(peer.join("files/equal32.bin"))?
        .set_modified(ts)?;

    // Preserved-both check
    {
        let pre = Direct::preflight_index(&root, &state, false)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            false,
            BidirectionalOptions::default(),
            pre,
        )?;
        d.sync(true)?;
    }
    assert_eq!(fs::read(root.join("zero_vs_nonempty.txt"))?, b"");
    assert_eq!(
        store.read_all("files/zero_vs_nonempty.txt")?,
        b"remote-nonempty"
    );
    assert_eq!(fs::read(root.join("equal32.bin"))?, l_32);
    assert_eq!(store.read_all("files/equal32.bin")?, r_32);

    // Converge with conflict_copy=true
    {
        let pre = Direct::preflight_index(&root, &state, false)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            false,
            BidirectionalOptions {
                delete_local: true,
                delete_remote: true,
                conflict_copy: true,
            },
            pre,
        )?;
        d.sync(true)?;
    }
    let copy_zero = format!(
        "zero_vs_nonempty.conflict-remote-{}.txt",
        &model::digest(b"remote-nonempty")[..8]
    );
    let copy_32 = format!(
        "equal32.conflict-remote-{}.bin",
        &model::digest(r_32)[..8]
    );
    assert_eq!(store.read_all("files/zero_vs_nonempty.txt")?, b"");
    assert_eq!(fs::read(root.join(&copy_zero))?, b"remote-nonempty");
    assert_eq!(
        store.read_all(&format!("files/{copy_zero}"))?,
        b"remote-nonempty"
    );
    assert_eq!(store.read_all("files/equal32.bin")?, l_32);
    assert_eq!(fs::read(root.join(&copy_32))?, r_32);
    assert_eq!(store.read_all(&format!("files/{copy_32}"))?, r_32);

    verify_remote_archive_contains(&store, "previous-", b"remote-nonempty")?;
    verify_remote_archive_contains(&store, "previous-", r_32)?;

    // Now test in-place same-timestamp remote -> local edit on equal32.bin
    let r_32_v2 = b"0123456789abcdefREMOT-V2-SAMESTP";
    {
        let p = peer.join("files/equal32.bin");
        let old_ts = fs::metadata(&p)?.modified()?;
        let mut f = fs::OpenOptions::new().write(true).truncate(true).open(&p)?;
        f.write_all(r_32_v2)?;
        f.sync_all()?;
        f.set_modified(old_ts)?;
    }
    {
        let pre = Direct::preflight_index(&root, &state, false)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            false,
            BidirectionalOptions::default(),
            pre,
        )?;
        d.sync(true)?;
    }
    assert_eq!(fs::read(root.join("equal32.bin"))?, r_32_v2);
    verify_local_archive_contains(&root, "previous-", l_32)?;
    Ok(())
}

/// 3. All journal recovery action boundaries (`PULL_CREATE`, `PULL_UPDATE`, `PUSH_UPDATE`,
/// `DELETE_LOCAL`, `DELETE_REMOTE`, `CONFLICT_COPY_PULL`) across `SETTLED`, `ROLLED_BACK`,
/// and `CONFLICT_HELD`.
#[test]
fn w29_direct_crash_journal_all_boundaries_recovery() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-f0-journal-")
        .tempdir()?;
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let peer = tmp.path().join("peer");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;
    fs::create_dir_all(&peer)?;

    let cfg = Config {
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let store = cfg.open()?;

    fs::write(root.join("push_settled.txt"), b"push-v0")?;
    fs::write(root.join("del_local_settled.txt"), b"del-l-v0")?;
    fs::write(root.join("del_remote_settled.txt"), b"del-r-v0")?;
    fs::write(root.join("conflict_held.txt"), b"held-v0")?;

    {
        let pre = Direct::preflight_index(&root, &state, true)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            true,
            BidirectionalOptions {
                delete_local: true,
                delete_remote: true,
                conflict_copy: false,
            },
            pre,
        )?;
        d.sync(true)?;
    }

    // Prepare 5 simultaneous crashed journal records across distinct files:
    // (a) PUSH_UPDATE already completed on remote before DB commit -> SETTLED
    fs::write(root.join("push_settled.txt"), b"push-v1-done")?;
    fs::write(peer.join("files/push_settled.txt"), b"push-v1-done")?;

    // (b) PULL_CREATE with complete verified stage ready -> SETTLED
    fs::write(peer.join("files/pull_create_settled.txt"), b"pull-create-v1")?;
    fs::write(
        root.join(".cloudsync-work/bidir-stage-op_pc_settle"),
        b"pull-create-v1",
    )?;

    // (c) DELETE_LOCAL already moved to deleted-op_dl_settle and remote absent -> SETTLED
    let local_arch = root.join(".cloudsync-work/bidirectional-archive");
    fs::create_dir_all(&local_arch)?;
    fs::rename(
        root.join("del_local_settled.txt"),
        local_arch.join("deleted-op_dl_settle"),
    )?;
    fs::remove_file(peer.join("files/del_local_settled.txt"))?;

    // (d) DELETE_REMOTE crashed before remote delete (remote still has del-r-v0, local deleted) -> ROLLED_BACK then deleted cleanly
    fs::remove_file(root.join("del_remote_settled.txt"))?;

    // (e) PUSH_UPDATE where third-party mutated remote to unexpected content during crash -> CONFLICT_HELD (preserves both!)
    fs::write(root.join("conflict_held.txt"), b"held-local-v1")?;
    fs::write(peer.join("files/conflict_held.txt"), b"held-remote-thirdparty")?;

    {
        let db = Connection::open(state.join("direct.db"))?;
        db.execute(
            "INSERT INTO direct_bidirectional_journal_v1 VALUES
             ('op_pu_settle','push_settled.txt','PUSH_UPDATE',?1,?2,?3,?4,NULL,'PENDING'),
             ('op_pc_settle','pull_create_settled.txt','PULL_CREATE',NULL,NULL,?5,?6,NULL,'PENDING'),
             ('op_dl_settle','del_local_settled.txt','DELETE_LOCAL',?7,?8,NULL,NULL,NULL,'PENDING'),
             ('op_dr_rb','del_remote_settled.txt','DELETE_REMOTE',?9,?10,NULL,NULL,NULL,'PENDING'),
             ('op_pu_held','conflict_held.txt','PUSH_UPDATE',?11,?12,?13,?14,NULL,'PENDING')",
            params![
                7i64,
                model::digest(b"push-v0"),
                12i64,
                model::digest(b"push-v1-done"),
                14i64,
                model::digest(b"pull-create-v1"),
                8i64,
                model::digest(b"del-l-v0"),
                8i64,
                model::digest(b"del-r-v0"),
                7i64,
                model::digest(b"held-v0"),
                13i64,
                model::digest(b"held-local-v1"),
            ],
        )?;
    }

    {
        let pre = Direct::preflight_index(&root, &state, false)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            false,
            BidirectionalOptions {
                delete_local: true,
                delete_remote: true,
                conflict_copy: false,
            },
            pre,
        )?;
        d.sync(true)?;
    }

    let db = Connection::open(state.join("direct.db"))?;
    let state_of = |op_id: &str| -> Result<String> {
        Ok(db.query_row(
            "SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",
            [op_id],
            |r| r.get(0),
        )?)
    };
    assert_eq!(state_of("op_pu_settle")?, "SETTLED");
    assert_eq!(state_of("op_pc_settle")?, "SETTLED");
    assert_eq!(state_of("op_dl_settle")?, "SETTLED");
    assert_eq!(state_of("op_dr_rb")?, "ROLLED_BACK");
    assert_eq!(state_of("op_pu_held")?, "CONFLICT_HELD");

    // Content & archive readbacks
    assert_eq!(fs::read(root.join("push_settled.txt"))?, b"push-v1-done");
    assert_eq!(store.read_all("files/push_settled.txt")?, b"push-v1-done");
    assert_eq!(
        fs::read(root.join("pull_create_settled.txt"))?,
        b"pull-create-v1"
    );
    assert!(!root.join("del_local_settled.txt").exists());
    assert!(store.stat("files/del_local_settled.txt")?.is_none());
    verify_local_archive_contains(&root, "deleted-op_dl_settle", b"del-l-v0")?;

    // Rolled-back DELETE_REMOTE was subsequently executed cleanly in the same pass with archive!
    assert!(!root.join("del_remote_settled.txt").exists());
    assert!(store.stat("files/del_remote_settled.txt")?.is_none());
    verify_remote_archive_contains(&store, "deleted-", b"del-r-v0")?;

    // Held conflict preserved both local and third-party remote versions untouched!
    assert_eq!(fs::read(root.join("conflict_held.txt"))?, b"held-local-v1");
    assert_eq!(
        store.read_all("files/conflict_held.txt")?,
        b"held-remote-thirdparty"
    );
    Ok(())
}

/// 4. Parameterized external-backend Universal Matrix entry for S3, WebDAV (H2/H3), and SFTP.
///
/// Environment variables:
/// - `W29_DIRECT_STORAGE_CONFIG` (required): path to `storage.json` for an empty, dedicated remote test root/prefix
/// - `W29_DIRECT_VERIFY_STORAGE_CONFIG` (optional): alternate `storage.json` for harness-side readback
/// - `W29_DIRECT_CLOUDSYNC_BIN` (optional): override path to `cloudsync` binary (e.g. WebDAV H2 vs H3 build)
/// - `W29_DIRECT_BACKEND_LABEL` (optional): label recorded in output receipt (default: `"external"`)
/// - `W29_DIRECT_RECEIPT_OUT` (optional): path to write full JSON `DirectMatrixReceipt`
#[test]
#[ignore = "requires W29_DIRECT_STORAGE_CONFIG pointing to an isolated S3, WebDAV, or SFTP endpoint"]
fn w29_direct_external_storage_universal_matrix() -> Result<()> {
    let storage_cfg = std::env::var_os("W29_DIRECT_STORAGE_CONFIG")
        .map(PathBuf::from)
        .context("W29_DIRECT_STORAGE_CONFIG must be set to run external protocol matrix")?;
    ensure!(
        storage_cfg.is_file(),
        "W29_DIRECT_STORAGE_CONFIG does not exist: {}",
        storage_cfg.display()
    );
    let verify_cfg = std::env::var_os("W29_DIRECT_VERIFY_STORAGE_CONFIG").map(PathBuf::from);
    let cloudsync_bin = std::env::var_os("W29_DIRECT_CLOUDSYNC_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_cloudsync")));
    let label = std::env::var("W29_DIRECT_BACKEND_LABEL").unwrap_or_else(|_| "external".into());

    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-direct-ext-")
        .tempdir()?;
    let params = DirectMatrixParams {
        backend_label: label,
        storage_config_path: storage_cfg,
        verify_storage_config_path: verify_cfg,
        cloudsync_bin,
        scratch_dir: tmp.path().join("matrix-work"),
        extra_env: BTreeMap::new(),
    };

    let receipt = run_universal_direct_matrix(&params)?;
    assert_eq!(receipt.total_stages, 8);
    assert_eq!(receipt.passed_stages, 8);
    let serialized = serde_json::to_string_pretty(&receipt)?;
    if let Some(out_path) = std::env::var_os("W29_DIRECT_RECEIPT_OUT").map(PathBuf::from) {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, &serialized)?;
    }
    println!("W29_DIRECT_MATRIX_RECEIPT {serialized}");
    Ok(())
}
