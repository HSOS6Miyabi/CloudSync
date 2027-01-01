//! Wave 29 F0 reusable Direct bidirectional & selective-sync universal acceptance harness
//! across Local, S3, WebDAV (HTTP/2 & HTTP/3), and SFTP (OpenSSH & mapped roots).
//!
//! Every matrix stage verifies BOTH local filesystem bytes/archives AND remote storage
//! bytes/archives by actual content readback (BLAKE3 + raw byte equality), never relying
//! on process exit codes alone.

#![allow(dead_code)]

use cloudsync::remote_store::OpenStore;
use anyhow::{bail, ensure, Context, Result};
use cloudsync::model;
use cloudsync::remote_store::{Config, Store};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct DirectMatrixParams {
    /// Protocol / service label for evidence receipts (e.g. "local", "s3-mock", "s3-real",
    /// "webdav-h2", "webdav-h3", "sftp-openssh", "sftp-mapped").
    pub backend_label: String,
    /// Path to `storage.json` consumed by `cloudsync direct` and `cloudsync direct-select`.
    pub storage_config_path: PathBuf,
    /// Optional separate `storage.json` for harness-side remote readback verification
    /// (defaults to `storage_config_path`).
    pub verify_storage_config_path: Option<PathBuf>,
    /// Path to `cloudsync` CLI executable (allows DAV to pass separate H2 and H3 binaries).
    pub cloudsync_bin: PathBuf,
    /// Isolated temporary directory owned exclusively by this matrix run.
    pub scratch_dir: PathBuf,
    /// Extra environment variables forwarded to child `cloudsync` processes (e.g. credentials
    /// or private `TEMP`/`TMP`).
    pub extra_env: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageReceipt {
    pub stage: String,
    pub passed: bool,
    pub local_verified_files: usize,
    pub remote_verified_files: usize,
    pub local_verified_archives: usize,
    pub remote_verified_archives: usize,
    pub details: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectMatrixReceipt {
    pub backend_label: String,
    pub backend_kind: String,
    pub cloudsync_bin_sha256: String,
    pub total_stages: usize,
    pub passed_stages: usize,
    pub total_sftp_server_copies_observed: u64,
    pub stages: Vec<StageReceipt>,
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    use protocol_digest::{Digest, Sha256};
    let bytes = fs::read(path).with_context(|| format!("read binary for sha256: {}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(::hex::encode_upper(hasher.finalize()))
}

pub fn maybe_write_evidence_receipt(filename: &str, receipt: &DirectMatrixReceipt) -> Result<()> {
    if let Some(dir) = std::env::var_os("W29_F0_EVIDENCE_DIR").map(PathBuf::from) {
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(filename), serde_json::to_string_pretty(receipt)?)?;
    }
    Ok(())
}

fn ensure_remote_parent_dirs(store: &Store, remote_key: &str) -> Result<()> {
    let mut prefix = String::new();
    let count = remote_key.matches('/').count();
    for seg in remote_key.split('/').take(count) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        store.mkdir(&prefix)?;
    }
    Ok(())
}

pub fn remote_write_peer_file(
    store: &Store,
    cfg: &Config,
    remote_key: &str,
    data: &[u8],
    preserve_mtime: bool,
) -> Result<()> {
    if cfg.backend == "local" {
        let peer_root = PathBuf::from(
            cfg.options
                .get("root")
                .context("local storage config missing root")?,
        );
        let full = peer_root.join(remote_key);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let prior_mtime = if preserve_mtime && full.exists() {
            Some(fs::metadata(&full)?.modified()?)
        } else {
            None
        };
        if let Some(stamp) = prior_mtime {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&full)?;
            f.write_all(data)?;
            f.sync_all()?;
            f.set_modified(stamp)?;
            let after = fs::metadata(&full)?;
            ensure!(
                after.len() == data.len() as u64 && after.modified()? == stamp,
                "failed to preserve exact size+mtime on local peer edit"
            );
        } else {
            fs::write(&full, data)?;
        }
    } else {
        ensure_remote_parent_dirs(store, remote_key)?;
        if store.stat(remote_key)?.is_some() {
            store.delete_file(remote_key)?;
        }
        store.put_bytes(remote_key, data)?;
    }
    let readback = store.read_all(remote_key)?;
    ensure!(
        readback == data,
        "remote peer write readback mismatch on {remote_key}"
    );
    Ok(())
}

pub fn assert_both_sides_exact(
    root: &Path,
    store: &Store,
    logical_path: &str,
    expected: &[u8],
) -> Result<()> {
    let local_path = root.join(logical_path);
    let local_bytes = fs::read(&local_path)
        .with_context(|| format!("read local file for verification: {}", local_path.display()))?;
    ensure!(
        local_bytes == expected,
        "local content mismatch at {logical_path}: got {:?}, expected {:?}",
        String::from_utf8_lossy(&local_bytes),
        String::from_utf8_lossy(expected)
    );
    let remote_key = format!("files/{logical_path}");
    let remote_bytes = store
        .read_all(&remote_key)
        .with_context(|| format!("read remote file for verification: {remote_key}"))?;
    ensure!(
        remote_bytes == expected,
        "remote content mismatch at {remote_key}: got {:?}, expected {:?}",
        String::from_utf8_lossy(&remote_bytes),
        String::from_utf8_lossy(expected)
    );
    ensure!(
        model::digest(&local_bytes) == model::digest(&remote_bytes),
        "BLAKE3 digest mismatch across sides at {logical_path}"
    );
    Ok(())
}

pub fn assert_absent_both_sides(root: &Path, store: &Store, logical_path: &str) -> Result<()> {
    let local_path = root.join(logical_path);
    ensure!(
        !local_path.exists(),
        "expected local path absent, still exists: {}",
        local_path.display()
    );
    let remote_key = format!("files/{logical_path}");
    ensure!(
        store.stat(&remote_key)?.is_none(),
        "expected remote path absent, still exists: {remote_key}"
    );
    Ok(())
}

pub fn verify_local_archive_contains(
    root: &Path,
    prefix: &str,
    expected: &[u8],
) -> Result<String> {
    let dir = root.join(".cloudsync-work/bidirectional-archive");
    ensure!(
        dir.is_dir(),
        "local bidirectional-archive directory missing: {}",
        dir.display()
    );
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) && entry.file_type()?.is_file() {
            if fs::read(entry.path())? == expected {
                return Ok(name);
            }
        }
    }
    bail!(
        "local bidirectional-archive under {} has no {prefix}* matching expected {} bytes ({:?})",
        dir.display(),
        expected.len(),
        String::from_utf8_lossy(expected)
    )
}

pub fn verify_remote_archive_contains(
    store: &Store,
    prefix: &str,
    expected: &[u8],
) -> Result<String> {
    let archive_dir = ".cloudsync-direct/bidirectional-archive";
    let entries = store.list(archive_dir)?;
    for full_key in entries {
        let leaf = full_key
            .strip_prefix(&format!("{archive_dir}/"))
            .unwrap_or(&full_key);
        if leaf.starts_with(prefix) {
            if let Ok(bytes) = store.read_all(&full_key) {
                if bytes == expected {
                    return Ok(full_key);
                }
            }
        }
    }
    bail!(
        "remote {archive_dir} has no {prefix}* matching expected {} bytes ({:?})",
        expected.len(),
        String::from_utf8_lossy(expected)
    )
}

struct CliRunOutput {
    stdout: String,
    stderr: String,
    summary: Option<Value>,
    conflicts: Vec<Value>,
    recoveries: Vec<Value>,
}

fn run_cloudsync_cli(
    params: &DirectMatrixParams,
    args: &[&str],
) -> Result<CliRunOutput> {
    let temp_dir = params.scratch_dir.join("cli-temp");
    fs::create_dir_all(&temp_dir)?;
    let mut cmd = Command::new(&params.cloudsync_bin);
    cmd.args(args)
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", &temp_dir)
        .env("TMP", &temp_dir);
    for (k, v) in &params.extra_env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .with_context(|| format!("spawn {} {:?}", params.cloudsync_bin.display(), args))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        bail!(
            "cloudsync CLI {:?} failed (status {:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
            args,
            out.status.code(),
            stdout,
            stderr
        );
    }
    let mut summary = None;
    let mut conflicts = Vec::new();
    let mut recoveries = Vec::new();
    for line in stdout.lines() {
        if let Some(json_str) = line.strip_prefix("SYNC SUMMARY ") {
            summary = Some(serde_json::from_str(json_str)?);
        } else if let Some(json_str) = line.strip_prefix("SYNC CONFLICT ") {
            conflicts.push(serde_json::from_str(json_str)?);
        } else if let Some(json_str) = line.strip_prefix("SYNC BIDIRECTIONAL RECOVERY ") {
            recoveries.push(serde_json::from_str(json_str)?);
        }
    }
    Ok(CliRunOutput {
        stdout,
        stderr,
        summary,
        conflicts,
        recoveries,
    })
}

/// Execute the full 8-stage Wave 29 Direct Universal Acceptance Matrix against any
/// configured modern Direct storage backend (Local, S3, WebDAV H2/H3, SFTP).
pub fn run_universal_direct_matrix(params: &DirectMatrixParams) -> Result<DirectMatrixReceipt> {
    fs::create_dir_all(&params.scratch_dir)?;
    let root = params.scratch_dir.join("workspace-root");
    let state = params.scratch_dir.join("workspace-state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;

    let verify_cfg_path = params
        .verify_storage_config_path
        .as_deref()
        .unwrap_or(&params.storage_config_path);
    let verify_cfg = Config::read(verify_cfg_path)?;
    let store = verify_cfg.open()?;
    let bin_sha256 = sha256_file_hex(&params.cloudsync_bin)?;

    let root_s = root.to_str().context("non-UTF8 root path")?;
    let state_s = state.to_str().context("non-UTF8 state path")?;
    let storage_s = params
        .storage_config_path
        .to_str()
        .context("non-UTF8 storage config path")?;

    let mut stages = Vec::new();
    let mut total_sftp_copies = 0u64;
    let mut observe_summary = |summary: &Option<Value>| {
        if let Some(s) = summary {
            if let Some(n) = s.get("sftp_server_copies").and_then(Value::as_u64) {
                total_sftp_copies += n;
            }
        }
    };

    // =========================================================================
    // STAGE 1: Initialize & Two-Way Additions (两端新增 + 中文目录/文件)
    // =========================================================================
    let l_init_bytes = b"local-init-payload-v1\n";
    let l_zh_bytes = "中文内容-本地新增-v1".as_bytes();
    fs::create_dir_all(root.join("alpha"))?;
    fs::create_dir_all(root.join("unicode_目录"))?;
    fs::write(root.join("alpha/from_local.txt"), l_init_bytes)?;
    fs::write(root.join("unicode_目录/本地新建.txt"), l_zh_bytes)?;

    let init_run = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--initialize",
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&init_run.summary);

    let r_init_bytes = b"remote-init-payload-v1\n";
    let r_zh_bytes = "中文内容-远端新增-v1".as_bytes();
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/beta/from_remote.txt",
        r_init_bytes,
        false,
    )?;
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/unicode_目录/远端新建.txt",
        r_zh_bytes,
        false,
    )?;

    let s1_run = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s1_run.summary);

    assert_both_sides_exact(&root, &store, "alpha/from_local.txt", l_init_bytes)?;
    assert_both_sides_exact(&root, &store, "unicode_目录/本地新建.txt", l_zh_bytes)?;
    assert_both_sides_exact(&root, &store, "beta/from_remote.txt", r_init_bytes)?;
    assert_both_sides_exact(&root, &store, "unicode_目录/远端新建.txt", r_zh_bytes)?;

    stages.push(StageReceipt {
        stage: "1_two_way_additions".into(),
        passed: true,
        local_verified_files: 4,
        remote_verified_files: 4,
        local_verified_archives: 0,
        remote_verified_archives: 0,
        details: json!({
            "summary": s1_run.summary,
            "verified_paths": [
                "alpha/from_local.txt",
                "unicode_目录/本地新建.txt",
                "beta/from_remote.txt",
                "unicode_目录/远端新建.txt"
            ]
        }),
    });

    // =========================================================================
    // STAGE 2: Same-Size & Same-Timestamp Different-Content Updates + Archives
    //          (同大小同时间戳异内容 + 双端 previous-* 归档读回)
    // =========================================================================
    let l_edit_bytes = b"LOCAL-EDIT-PAYLOAD-V2\n"; // exact 22 bytes == l_init_bytes
    assert_eq!(l_edit_bytes.len(), l_init_bytes.len());
    let local_alpha_path = root.join("alpha/from_local.txt");
    let preserved_local_mtime = fs::metadata(&local_alpha_path)?.modified()?;
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&local_alpha_path)?;
        f.write_all(l_edit_bytes)?;
        f.sync_all()?;
        f.set_modified(preserved_local_mtime)?;
    }
    ensure!(
        fs::metadata(&local_alpha_path)?.modified()? == preserved_local_mtime
            && fs::metadata(&local_alpha_path)?.len() == l_edit_bytes.len() as u64,
        "local in-place edit failed to preserve identical size + timestamp"
    );

    let r_edit_bytes = b"REMOTE-EDIT-PAYLOAD-V2\n"; // exact 23 bytes == r_init_bytes
    assert_eq!(r_edit_bytes.len(), r_init_bytes.len());
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/beta/from_remote.txt",
        r_edit_bytes,
        true,
    )?;

    let s2_run = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s2_run.summary);

    let is_webdav = verify_cfg.backend == "webdav";
    if is_webdav {
        // WebDAV lacks verified conditional overwrite: remote->local pull succeeds
        // with local previous-* archive, while local->remote overwrite holds fail-closed.
        assert_both_sides_exact(&root, &store, "beta/from_remote.txt", r_edit_bytes)?;
        let local_prev_arch = verify_local_archive_contains(&root, "previous-", r_init_bytes)?;
        ensure!(
            fs::read(&local_alpha_path)? == l_edit_bytes
                && store.read_all("files/alpha/from_local.txt")? == l_init_bytes,
            "WebDAV overwrite must fail closed preserving both local and remote bytes"
        );
        // Restore local alpha/from_local.txt to baseline so subsequent stages stay clean.
        fs::write(&local_alpha_path, l_init_bytes)?;
        stages.push(StageReceipt {
            stage: "2_same_size_same_timestamp_updates_and_archives".into(),
            passed: true,
            local_verified_files: 2,
            remote_verified_files: 2,
            local_verified_archives: 1,
            remote_verified_archives: 0,
            details: json!({
                "summary": s2_run.summary,
                "local_archive": local_prev_arch,
                "webdav_remote_overwrite_held": true
            }),
        });
    } else {
        assert_both_sides_exact(&root, &store, "alpha/from_local.txt", l_edit_bytes)?;
        assert_both_sides_exact(&root, &store, "beta/from_remote.txt", r_edit_bytes)?;
        let local_prev_arch = verify_local_archive_contains(&root, "previous-", r_init_bytes)?;
        let remote_prev_arch = verify_remote_archive_contains(&store, "previous-", l_init_bytes)?;

        stages.push(StageReceipt {
            stage: "2_same_size_same_timestamp_updates_and_archives".into(),
            passed: true,
            local_verified_files: 2,
            remote_verified_files: 2,
            local_verified_archives: 1,
            remote_verified_archives: 1,
            details: json!({
                "summary": s2_run.summary,
                "local_archive": local_prev_arch,
                "remote_archive": remote_prev_arch
            }),
        });
    }

    // =========================================================================
    // STAGE 3: Same-Name Different-Content Conflicts (Fresh Add + Baseline Edit)
    //          Preserved-Both & Conflict-Copy Convergence + Archive Readback
    // =========================================================================
    // 3A: Fresh two-way same-name different-content creation (same size 21B & same timestamp)
    let fresh_l = b"FRESH-LOCAL-SAME-LEN!";
    let fresh_r = b"FRESH-REMOT-SAME-LEN!";
    assert_eq!(fresh_l.len(), fresh_r.len());
    fs::create_dir_all(root.join("collisions"))?;
    let fresh_l_path = root.join("collisions/fresh_same_name.txt");
    fs::write(&fresh_l_path, fresh_l)?;
    let fresh_mtime = fs::metadata(&fresh_l_path)?.modified()?;
    fs::OpenOptions::new()
        .write(true)
        .open(&fresh_l_path)?
        .set_modified(fresh_mtime)?;
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/collisions/fresh_same_name.txt",
        fresh_r,
        true,
    )?;
    if verify_cfg.backend == "local" {
        let peer_root = PathBuf::from(verify_cfg.options.get("root").unwrap());
        fs::OpenOptions::new()
            .write(true)
            .open(peer_root.join("files/collisions/fresh_same_name.txt"))?
            .set_modified(fresh_mtime)?;
    }

    // 3B: Baseline two-way concurrent edit (same size 24B & preserved local timestamp)
    let edit_l = "并发修改-本地版本A".as_bytes();
    let edit_r = "并发修改-远端版本B".as_bytes();
    assert_eq!(edit_l.len(), edit_r.len());
    let zh_local_path = root.join("unicode_目录/本地新建.txt");
    let zh_mtime = fs::metadata(&zh_local_path)?.modified()?;
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&zh_local_path)?;
        f.write_all(edit_l)?;
        f.sync_all()?;
        f.set_modified(zh_mtime)?;
    }
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/unicode_目录/本地新建.txt",
        edit_r,
        true,
    )?;

    // Step 3.1: Default preserved_both (NO overwrite on either side)
    let s3_hold = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s3_hold.summary);
    ensure!(
        s3_hold.conflicts.len() >= 2,
        "expected >=2 conflicts reported in preserved_both mode, got {:?}",
        s3_hold.conflicts
    );
    ensure!(
        fs::read(&fresh_l_path)? == fresh_l
            && store.read_all("files/collisions/fresh_same_name.txt")? == fresh_r,
        "fresh same-name conflict was overwritten during preserved_both mode"
    );
    ensure!(
        fs::read(&zh_local_path)? == edit_l
            && store.read_all("files/unicode_目录/本地新建.txt")? == edit_r,
        "two-way edit conflict was overwritten during preserved_both mode"
    );

    if is_webdav {
        // WebDAV remote overwrite is unsupported fail-closed; preserved_both verified above.
        stages.push(StageReceipt {
            stage: "3_conflicts_preserved_and_conflict_copy".into(),
            passed: true,
            local_verified_files: 2,
            remote_verified_files: 2,
            local_verified_archives: 0,
            remote_verified_archives: 0,
            details: json!({
                "preserved_conflicts": s3_hold.conflicts,
                "webdav_remote_overwrite_held": true
            }),
        });
    } else {
        // Step 3.2: Opt-in --conflict-copy convergence + remote archive readback
        let s3_conv = run_cloudsync_cli(
            params,
            &[
                "direct",
                "--root",
                root_s,
                "--state",
                state_s,
                "--storage",
                storage_s,
                "--sync-bidirectional",
                "--conflict-copy",
                "--once",
            ],
        )?;
        observe_summary(&s3_conv.summary);

        let fresh_copy_rel = format!(
            "collisions/fresh_same_name.conflict-remote-{}.txt",
            &model::digest(fresh_r)[..8]
        );
        let edit_copy_rel = format!(
            "unicode_目录/本地新建.conflict-remote-{}.txt",
            &model::digest(edit_r)[..8]
        );
        assert_both_sides_exact(&root, &store, "collisions/fresh_same_name.txt", fresh_l)?;
        assert_both_sides_exact(&root, &store, &fresh_copy_rel, fresh_r)?;
        assert_both_sides_exact(&root, &store, "unicode_目录/本地新建.txt", edit_l)?;
        assert_both_sides_exact(&root, &store, &edit_copy_rel, edit_r)?;
        let arch_fresh = verify_remote_archive_contains(&store, "previous-", fresh_r)?;
        let arch_edit = verify_remote_archive_contains(&store, "previous-", edit_r)?;

        stages.push(StageReceipt {
            stage: "3_conflicts_preserved_and_conflict_copy".into(),
            passed: true,
            local_verified_files: 4,
            remote_verified_files: 4,
            local_verified_archives: 0,
            remote_verified_archives: 2,
            details: json!({
                "preserved_conflicts": s3_hold.conflicts,
                "converged_conflicts": s3_conv.conflicts,
                "conflict_copies": [fresh_copy_rel, edit_copy_rel],
                "remote_archives": [arch_fresh, arch_edit]
            }),
        });
    }

    // =========================================================================
    // STAGE 4: Verified 1-to-1 Renames in Both Directions + Delete Archives
    // =========================================================================
    fs::rename(
        root.join("alpha/from_local.txt"),
        root.join("alpha/renamed_from_local.txt"),
    )?;
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/beta/renamed_from_remote.txt",
        r_edit_bytes,
        false,
    )?;
    store.delete_file("files/beta/from_remote.txt")?;

    let s4_run = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
    )?;
    observe_summary(&s4_run.summary);

    if is_webdav {
        // Remote->local rename propagates & archives deleted locally; local->remote
        // uploads the new name while holding remote delete of the old name fail-closed.
        assert_absent_both_sides(&root, &store, "beta/from_remote.txt")?;
        assert_both_sides_exact(&root, &store, "beta/renamed_from_remote.txt", r_edit_bytes)?;
        assert_both_sides_exact(&root, &store, "alpha/renamed_from_local.txt", l_init_bytes)?;
        ensure!(
            !root.join("alpha/from_local.txt").exists()
                && store.read_all("files/alpha/from_local.txt")? == l_init_bytes,
            "WebDAV remote delete must fail closed preserving old remote file"
        );
        let local_ren_arch = verify_local_archive_contains(&root, "deleted-", r_edit_bytes)?;
        stages.push(StageReceipt {
            stage: "4_two_way_renames_and_archives".into(),
            passed: true,
            local_verified_files: 2,
            remote_verified_files: 2,
            local_verified_archives: 1,
            remote_verified_archives: 0,
            details: json!({
                "summary": s4_run.summary,
                "local_deleted_archive": local_ren_arch,
                "webdav_remote_delete_held": true
            }),
        });
    } else {
        assert_absent_both_sides(&root, &store, "alpha/from_local.txt")?;
        assert_absent_both_sides(&root, &store, "beta/from_remote.txt")?;
        assert_both_sides_exact(&root, &store, "alpha/renamed_from_local.txt", l_edit_bytes)?;
        assert_both_sides_exact(&root, &store, "beta/renamed_from_remote.txt", r_edit_bytes)?;
        let local_ren_arch = verify_local_archive_contains(&root, "deleted-", r_edit_bytes)?;
        let remote_ren_arch = verify_remote_archive_contains(&store, "deleted-", l_edit_bytes)?;

        stages.push(StageReceipt {
            stage: "4_two_way_renames_and_archives".into(),
            passed: true,
            local_verified_files: 2,
            remote_verified_files: 2,
            local_verified_archives: 1,
            remote_verified_archives: 1,
            details: json!({
                "summary": s4_run.summary,
                "local_deleted_archive": local_ren_arch,
                "remote_deleted_archive": remote_ren_arch
            }),
        });
    }

    // =========================================================================
    // STAGE 5: Bidirectional Delete Switches (OFF vs ON) & Archive Readback
    // =========================================================================
    let del_l_bytes = b"delete-switch-local-origin-payload";
    let del_r_bytes = b"delete-switch-remote-origin-payload";
    fs::create_dir_all(root.join("del_gate"))?;
    fs::write(root.join("del_gate/local_removed.txt"), del_l_bytes)?;
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/del_gate/remote_removed.txt",
        del_r_bytes,
        false,
    )?;
    let s5_seed = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s5_seed.summary);
    assert_both_sides_exact(&root, &store, "del_gate/local_removed.txt", del_l_bytes)?;
    assert_both_sides_exact(&root, &store, "del_gate/remote_removed.txt", del_r_bytes)?;

    // Remove one file on each side, first run with delete switches OFF
    fs::remove_file(root.join("del_gate/local_removed.txt"))?;
    store.delete_file("files/del_gate/remote_removed.txt")?;
    let s5_off = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s5_off.summary);
    ensure!(
        !root.join("del_gate/local_removed.txt").exists()
            && store.read_all("files/del_gate/local_removed.txt")? == del_l_bytes,
        "delete_remote=false must retain remote file without resurrecting local deletion"
    );
    ensure!(
        store.stat("files/del_gate/remote_removed.txt")?.is_none()
            && fs::read(root.join("del_gate/remote_removed.txt"))? == del_r_bytes,
        "delete_local=false must retain local file without resurrecting remote deletion"
    );

    // Enable both delete switches -> propagate deletions, archive both sides, clean empty dir
    let s5_on = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
    )?;
    observe_summary(&s5_on.summary);
    if is_webdav {
        assert_absent_both_sides(&root, &store, "del_gate/remote_removed.txt")?;
        let local_del_arch = verify_local_archive_contains(&root, "deleted-", del_r_bytes)?;
        ensure!(
            !root.join("del_gate/local_removed.txt").exists()
                && store.read_all("files/del_gate/local_removed.txt")? == del_l_bytes,
            "WebDAV remote delete must fail closed preserving remote file"
        );
        stages.push(StageReceipt {
            stage: "5_bidirectional_delete_switches_and_archives".into(),
            passed: true,
            local_verified_files: 0,
            remote_verified_files: 0,
            local_verified_archives: 1,
            remote_verified_archives: 0,
            details: json!({
                "switches_off_summary": s5_off.summary,
                "switches_on_summary": s5_on.summary,
                "local_deleted_archive": local_del_arch,
                "webdav_remote_delete_held": true
            }),
        });
    } else {
        assert_absent_both_sides(&root, &store, "del_gate/local_removed.txt")?;
        assert_absent_both_sides(&root, &store, "del_gate/remote_removed.txt")?;
        let local_del_arch = verify_local_archive_contains(&root, "deleted-", del_r_bytes)?;
        let remote_del_arch = verify_remote_archive_contains(&store, "deleted-", del_l_bytes)?;

        // Also verify non-recursive empty directory deletion propagation across sides
        if root.join("del_gate").exists() {
            fs::remove_dir(root.join("del_gate"))?;
            let s5_dir = run_cloudsync_cli(
                params,
                &[
                    "direct",
                    "--root",
                    root_s,
                    "--state",
                    state_s,
                    "--storage",
                    storage_s,
                    "--sync-bidirectional",
                    "--delete-local",
                    "--delete-remote",
                    "--once",
                ],
            )?;
            observe_summary(&s5_dir.summary);
        }
        ensure!(
            !root.join("del_gate").exists() && store.stat_dir_or_file("files/del_gate")?.is_none(),
            "empty tracked directory del_gate should be removed on both sides after explicit directory removal"
        );

        stages.push(StageReceipt {
            stage: "5_bidirectional_delete_switches_and_archives".into(),
            passed: true,
            local_verified_files: 0,
            remote_verified_files: 0,
            local_verified_archives: 1,
            remote_verified_archives: 1,
            details: json!({
                "switches_off_summary": s5_off.summary,
                "switches_on_summary": s5_on.summary,
                "local_deleted_archive": local_del_arch,
                "remote_deleted_archive": remote_del_arch
            }),
        });
    }

    // =========================================================================
    // STAGE 6: >300 Directories Pagination (256/page + Single-Use Continuation),
    //          Chinese Search & Selective-Sync Scope Enforcement
    // =========================================================================
    // Create 190 local cat_000..cat_189 + 145 remote cat_175..cat_319 = 320 cat_* dirs
    // (+ existing alpha, beta, collisions, unicode_目录 => 324 top-level dirs > 300!)
    for i in 0..190 {
        fs::create_dir_all(root.join(format!("cat_{i:03}")))?;
    }
    for i in 175..320 {
        store.mkdir(&format!("files/cat_{i:03}"))?;
    }
    let zh_fin_bytes = b"local-finance-report-2026-q4";
    let zh_rd_bytes = b"remote-research-archive-zh-v1";
    let skip_l_bytes = b"excluded-local-must-stay-local";
    let skip_r_bytes = b"excluded-remote-must-stay-remote";

    fs::create_dir_all(root.join("cat_015/财务报表_2026"))?;
    fs::write(root.join("cat_015/财务报表_2026/q4.txt"), zh_fin_bytes)?;
    fs::create_dir_all(root.join("cat_020/跳过目录_本地"))?;
    fs::write(root.join("cat_020/跳过目录_本地/skip_l.txt"), skip_l_bytes)?;

    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/cat_285/研发归档_中文/spec.txt",
        zh_rd_bytes,
        false,
    )?;
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/cat_290/跳过目录_远端/skip_r.txt",
        skip_r_bytes,
        false,
    )?;

    // Drive stateful `cloudsync direct-select serve` JSONL pipe:
    // 1) hello
    // 2) page 1 (256 items + continuation token)
    // 3) page 2 (remaining items, total >= 324 > 300)
    // 4) replay consumed continuation token -> must return ok=false!
    // 5) Chinese search "财务报表" -> hits cat_015/财务报表_2026
    // 6) Chinese search "研发归档" -> hits cat_285/研发归档_中文 (beyond dir #285!)
    // 7) preview + commit selective-sync policy
    let temp_dir = params.scratch_dir.join("cli-temp");
    let mut serve_cmd = Command::new(&params.cloudsync_bin);
    serve_cmd
        .args([
            "direct-select",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "serve",
        ])
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", &temp_dir)
        .env("TMP", &temp_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &params.extra_env {
        serve_cmd.env(k, v);
    }
    let mut child = serve_cmd.spawn().context("spawn direct-select serve")?;
    let mut child_in = child.stdin.take().context("serve stdin")?;
    let mut child_out = BufReader::new(child.stdout.take().context("serve stdout")?);

    let mut rpc = |req: Value| -> Result<Value> {
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        child_in.write_all(line.as_bytes())?;
        child_in.flush()?;
        loop {
            let mut resp = String::new();
            let n = child_out.read_line(&mut resp)?;
            ensure!(n > 0, "unexpected EOF from direct-select serve");
            let trimmed = resp.trim_start();
            if !trimmed.starts_with('{') {
                // Skip non-JSON diagnostic lines emitted on Store::open
                // (e.g. "WEBDAV HTTP {...}", "SYNC SFTP CAPABILITIES {...}").
                continue;
            }
            break Ok(serde_json::from_str(trimmed)?);
        }
    };

    let hello = rpc(json!({"op": "hello"}))?;
    ensure!(hello["ok"] == true, "hello failed: {hello}");
    let binding = hello["value"]["binding"].clone();
    let root_cursor = hello["value"]["root"]["cursor"]
        .as_str()
        .context("root cursor")?
        .to_owned();
    let rev_str = hello["value"]["revision"]
        .as_str()
        .context("revision")?
        .to_owned();

    let p1 = rpc(json!({
        "op": "load",
        "binding": binding,
        "query": {
            "parent_cursor": root_cursor,
            "continuation": "",
            "search": ""
        }
    }))?;
    ensure!(p1["ok"] == true, "page 1 load failed: {p1}");
    let p1_entries = p1["value"]["entries"].as_array().context("p1 entries")?;
    ensure!(p1_entries.len() == 256, "expected 256 entries on page 1, got {}", p1_entries.len());
    let cont_token = p1["value"]["continuation"]
        .as_str()
        .context("p1 continuation")?
        .to_owned();
    ensure!(!cont_token.is_empty(), "expected non-empty continuation token on >300 dirs");

    let p2 = rpc(json!({
        "op": "load",
        "binding": binding,
        "query": {
            "parent_cursor": root_cursor,
            "continuation": cont_token,
            "search": ""
        }
    }))?;
    ensure!(p2["ok"] == true, "page 2 load failed: {p2}");
    let p2_entries = p2["value"]["entries"].as_array().context("p2 entries")?;
    let total_listed = p1_entries.len() + p2_entries.len();
    ensure!(
        total_listed >= 320 && p2["value"]["continuation"] == "",
        "expected >=320 total directories across 2 pages, got {total_listed}"
    );

    // Replay single-use continuation token -> must fail closed!
    let replay = rpc(json!({
        "op": "load",
        "binding": binding,
        "query": {
            "parent_cursor": root_cursor,
            "continuation": cont_token,
            "search": ""
        }
    }))?;
    ensure!(
        replay["ok"] == false,
        "replaying consumed continuation token must fail closed, got: {replay}"
    );

    // Chinese search 1 & 2 across >300 merged local + remote directories
    let zh1 = rpc(json!({
        "op": "load",
        "binding": binding,
        "query": {
            "parent_cursor": root_cursor,
            "continuation": "",
            "search": "财务报表"
        }
    }))?;
    ensure!(zh1["ok"] == true, "Chinese search 1 failed: {zh1}");
    let zh1_entries = zh1["value"]["entries"].as_array().context("zh1 entries")?;
    ensure!(
        zh1_entries.len() == 1 && zh1_entries[0]["relative"] == "cat_015/财务报表_2026",
        "unexpected Chinese search 1 result: {zh1}"
    );

    let zh2 = rpc(json!({
        "op": "load",
        "binding": binding,
        "query": {
            "parent_cursor": root_cursor,
            "continuation": "",
            "search": "研发归档"
        }
    }))?;
    ensure!(zh2["ok"] == true, "Chinese search 2 failed: {zh2}");
    let zh2_entries = zh2["value"]["entries"].as_array().context("zh2 entries")?;
    ensure!(
        zh2_entries.len() == 1
            && zh2_entries[0]["relative"] == "cat_285/研发归档_中文"
            && zh2_entries[0]["presence"] == "remote",
        "unexpected Chinese search 2 result: {zh2}"
    );

    // Commit selective sync: include active test roots + cat_015 + cat_285 (excluding cat_020, cat_290 & unchosen cat_*)
    fs::create_dir_all(root.join("pause_test"))?;
    fs::create_dir_all(root.join("crash"))?;
    let selected_only = json!({
        "mode": "only",
        "value": [
            "alpha",
            "beta",
            "collisions",
            "unicode_目录",
            "cat_015/财务报表_2026",
            "cat_285/研发归档_中文",
            "pause_test",
            "crash"
        ]
    });
    let prev_resp = rpc(json!({
        "op": "preview",
        "binding": binding,
        "expected_revision": rev_str,
        "selection": selected_only
    }))?;
    ensure!(prev_resp["ok"] == true, "selection preview failed: {prev_resp}");
    let commit_resp = rpc(json!({
        "op": "commit",
        "binding": binding,
        "expected_revision": rev_str,
        "selection": selected_only
    }))?;
    ensure!(
        commit_resp["ok"] == true && commit_resp["value"]["result"] == "committed",
        "selection commit failed: {commit_resp}"
    );
    drop(child_in);
    let serve_status = child.wait()?;
    ensure!(serve_status.success(), "direct-select serve exited non-zero");

    // Run bidirectional sync under committed selective-sync scope
    let s6_run = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s6_run.summary);

    assert_both_sides_exact(&root, &store, "cat_015/财务报表_2026/q4.txt", zh_fin_bytes)?;
    assert_both_sides_exact(&root, &store, "cat_285/研发归档_中文/spec.txt", zh_rd_bytes)?;
    // Excluded folders remain untouched on their origin sides and absent on the peer side
    ensure!(
        fs::read(root.join("cat_020/跳过目录_本地/skip_l.txt"))? == skip_l_bytes
            && store.stat("files/cat_020/跳过目录_本地/skip_l.txt")?.is_none(),
        "excluded local folder leaked to remote"
    );
    ensure!(
        store.read_all("files/cat_290/跳过目录_远端/skip_r.txt")? == skip_r_bytes
            && !root.join("cat_290/跳过目录_远端/skip_r.txt").exists(),
        "excluded remote folder leaked to local"
    );

    stages.push(StageReceipt {
        stage: "6_over_300_dirs_pagination_chinese_search_and_selection".into(),
        passed: true,
        local_verified_files: 3,
        remote_verified_files: 3,
        local_verified_archives: 0,
        remote_verified_archives: 0,
        details: json!({
            "total_top_level_dirs_paginated": total_listed,
            "page_1_count": 256,
            "page_2_count": p2_entries.len(),
            "continuation_replay_rejected": true,
            "chinese_search_hits": [
                "cat_015/财务报表_2026",
                "cat_285/研发归档_中文"
            ],
            "summary": s6_run.summary
        }),
    });

    // =========================================================================
    // STAGE 7: Continuous Watch Pause & Resume (暂停恢复 + 双端读回)
    // =========================================================================
    let pause_file = state.join("pause.request");
    let stop_file = state.join("stop.request");
    let _ = fs::remove_file(&stop_file);
    fs::write(&pause_file, b"0")?;

    let mut watch_cmd = Command::new(&params.cloudsync_bin);
    watch_cmd
        .args([
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--interval",
            "1",
        ])
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", &temp_dir)
        .env("TMP", &temp_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &params.extra_env {
        watch_cmd.env(k, v);
    }
    let mut watch_child = watch_cmd.spawn().context("spawn direct --interval 1")?;
    let watch_stdout = watch_child.stdout.take().context("watch stdout")?;
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(watch_stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let wait_for_line = |rx: &mpsc::Receiver<String>, needle: &str, timeout: Duration| -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem.min(Duration::from_millis(250))) {
                Ok(line) => {
                    if line.contains(needle) {
                        return Ok(line);
                    }
                    seen.push(line);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        bail!("timed out waiting for '{needle}' in watch stdout; seen={seen:?}")
    };

    wait_for_line(&rx, "SYNC PAUSED", Duration::from_secs(15))?;

    let paused_l_bytes = b"created-locally-while-paused";
    let paused_r_bytes = b"created-remotely-while-paused";
    fs::write(root.join("pause_test/while_paused_local.txt"), paused_l_bytes)?;
    remote_write_peer_file(
        &store,
        &verify_cfg,
        "files/pause_test/while_paused_remote.txt",
        paused_r_bytes,
        false,
    )?;

    // Wait >1 poll interval while paused and verify zero premature synchronization
    std::thread::sleep(Duration::from_millis(1400));
    ensure!(
        store.stat("files/pause_test/while_paused_local.txt")?.is_none()
            && !root.join("pause_test/while_paused_remote.txt").exists(),
        "files synchronized prematurely while SYNC PAUSED was active"
    );

    // Resume by removing pause.request
    fs::remove_file(&pause_file)?;
    wait_for_line(&rx, "SYNC RESUMED", Duration::from_secs(15))?;
    let resumed_summary_line = wait_for_line(&rx, "SYNC SUMMARY ", Duration::from_secs(25))?;
    if let Some(js) = resumed_summary_line.strip_prefix("SYNC SUMMARY ") {
        if let Ok(val) = serde_json::from_str::<Value>(js) {
            observe_summary(&Some(val));
        }
    }

    fs::write(&stop_file, b"1")?;
    let watch_status = watch_child.wait()?;
    ensure!(watch_status.success(), "watch child exited non-zero after stop.request");

    assert_both_sides_exact(&root, &store, "pause_test/while_paused_local.txt", paused_l_bytes)?;
    assert_both_sides_exact(&root, &store, "pause_test/while_paused_remote.txt", paused_r_bytes)?;

    stages.push(StageReceipt {
        stage: "7_pause_and_resume_watch".into(),
        passed: true,
        local_verified_files: 2,
        remote_verified_files: 2,
        local_verified_archives: 0,
        remote_verified_archives: 0,
        details: json!({
            "frozen_while_paused_verified": true,
            "resumed_summary": resumed_summary_line
        }),
    });

    // =========================================================================
    // STAGE 8: Crash Intent-Journal Recovery (SETTLED + ROLLED_BACK + Readback)
    // =========================================================================
    let crash_v0 = b"crash-journal-baseline-v0";
    fs::write(root.join("crash/item.txt"), crash_v0)?;
    let s8_seed = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s8_seed.summary);
    assert_both_sides_exact(&root, &store, "crash/item.txt", crash_v0)?;

    // 8A: Simulate crash mid PULL_UPDATE right after moving local target -> previous-<op>
    // with verified stage ready (non-Windows -> SETTLED; Windows without pull receipt -> HOLD_PENDING).
    const OP_W29_SETTLE: &str = "a1111111111111111111111111111111";
    const OP_W29_ROLLBACK: &str = "b2222222222222222222222222222222";
    let crash_v1 = b"crash-journal-settled-remote-v1";
    remote_write_peer_file(&store, &verify_cfg, "files/crash/item.txt", crash_v1, false)?;
    {
        let db = Connection::open(state.join("direct.db"))?;
        db.execute(
            "INSERT INTO direct_bidirectional_journal_v1(
                op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state
             ) VALUES(?1,'crash/item.txt','PULL_UPDATE',?2,?3,?4,?5,NULL,'PENDING')",
            params![
                OP_W29_SETTLE,
                crash_v0.len() as i64,
                model::digest(crash_v0),
                crash_v1.len() as i64,
                model::digest(crash_v1),
            ],
        )?;
        let arch = root.join(".cloudsync-work/bidirectional-archive");
        fs::create_dir_all(&arch)?;
        fs::rename(
            root.join("crash/item.txt"),
            arch.join(format!("previous-{OP_W29_SETTLE}")),
        )?;
        fs::write(
            root.join(format!(".cloudsync-work/bidir-stage-{OP_W29_SETTLE}")),
            crash_v1,
        )?;
    }
    let s8_settle = run_cloudsync_cli(
        params,
        &[
            "direct",
            "--root",
            root_s,
            "--state",
            state_s,
            "--storage",
            storage_s,
            "--sync-bidirectional",
            "--once",
        ],
    )?;
    observe_summary(&s8_settle.summary);
    #[cfg(windows)]
    {
        // On Windows, unreceipted PULL_UPDATE crash rows fail closed with HOLD_PENDING,
        // preserving previous-* and staged bytes untouched (receipted Windows recovery
        // is verified by direct_bidirectional unit tests).
        ensure!(
            s8_settle
                .recoveries
                .iter()
                .any(|r| r["op_id"] == OP_W29_SETTLE && r["outcome"] == "HOLD_PENDING"),
            "expected {OP_W29_SETTLE} HOLD_PENDING recovery event on Windows, got {:?}",
            s8_settle.recoveries
        );
        let settle_prev =
            verify_local_archive_contains(&root, &format!("previous-{OP_W29_SETTLE}"), crash_v0)?;
        ensure!(
            !root.join("crash/item.txt").exists()
                && fs::read(root.join(format!(".cloudsync-work/bidir-stage-{OP_W29_SETTLE}")))?
                    == crash_v1,
            "unreceipted Windows PULL_UPDATE hold must preserve target absence and staged bytes"
        );
        stages.push(StageReceipt {
            stage: "8_crash_journal_recovery_settled_and_rolled_back".into(),
            passed: true,
            local_verified_files: 1,
            remote_verified_files: 1,
            local_verified_archives: 1,
            remote_verified_archives: 0,
            details: json!({
                "windows_unreceipted_hold_recoveries": s8_settle.recoveries,
                "local_archives": [settle_prev]
            }),
        });
    }
    #[cfg(not(windows))]
    {
        ensure!(
            s8_settle
                .recoveries
                .iter()
                .any(|r| r["op_id"] == OP_W29_SETTLE && r["outcome"] == "SETTLED"),
            "expected {OP_W29_SETTLE} SETTLED recovery event, got {:?}",
            s8_settle.recoveries
        );
        assert_both_sides_exact(&root, &store, "crash/item.txt", crash_v1)?;
        let settle_prev =
            verify_local_archive_contains(&root, &format!("previous-{OP_W29_SETTLE}"), crash_v0)?;

        // 8B: Simulate crash mid PULL_UPDATE where staged download was corrupted/truncated ->
        // next CLI pass must ROLL_BACK (quarantining corrupt stage to retained-*), restore v1,
        // and immediately re-pull v2 cleanly!
        let crash_v2 = b"crash-journal-repulled-remote-v2";
        let corrupt_stage = b"corrupt-partial-bytes!";
        remote_write_peer_file(&store, &verify_cfg, "files/crash/item.txt", crash_v2, false)?;
        {
            let db = Connection::open(state.join("direct.db"))?;
            db.execute(
                "INSERT INTO direct_bidirectional_journal_v1(
                    op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state
                 ) VALUES(?1,'crash/item.txt','PULL_UPDATE',?2,?3,?4,?5,NULL,'PENDING')",
                params![
                    OP_W29_ROLLBACK,
                    crash_v1.len() as i64,
                    model::digest(crash_v1),
                    crash_v2.len() as i64,
                    model::digest(crash_v2),
                ],
            )?;
            let arch = root.join(".cloudsync-work/bidirectional-archive");
            fs::rename(
                root.join("crash/item.txt"),
                arch.join(format!("previous-{OP_W29_ROLLBACK}")),
            )?;
            fs::write(
                root.join(format!(".cloudsync-work/bidir-stage-{OP_W29_ROLLBACK}")),
                corrupt_stage,
            )?;
        }
        let s8_rb = run_cloudsync_cli(
            params,
            &[
                "direct",
                "--root",
                root_s,
                "--state",
                state_s,
                "--storage",
                storage_s,
                "--sync-bidirectional",
                "--once",
            ],
        )?;
        observe_summary(&s8_rb.summary);
        ensure!(
            s8_rb
                .recoveries
                .iter()
                .any(|r| r["op_id"] == OP_W29_ROLLBACK && r["outcome"] == "ROLLED_BACK"),
            "expected {OP_W29_ROLLBACK} ROLLED_BACK recovery event, got {:?}",
            s8_rb.recoveries
        );
        assert_both_sides_exact(&root, &store, "crash/item.txt", crash_v2)?;
        let retained_corrupt = verify_local_archive_contains(
            &root,
            &format!("retained-{OP_W29_ROLLBACK}"),
            corrupt_stage,
        )?;
        let repull_prev = verify_local_archive_contains(&root, "previous-", crash_v1)?;

        stages.push(StageReceipt {
            stage: "8_crash_journal_recovery_settled_and_rolled_back".into(),
            passed: true,
            local_verified_files: 2,
            remote_verified_files: 2,
            local_verified_archives: 3,
            remote_verified_archives: 0,
            details: json!({
                "settled_recoveries": s8_settle.recoveries,
                "rolled_back_recoveries": s8_rb.recoveries,
                "local_archives": [settle_prev, retained_corrupt, repull_prev]
            }),
        });
    }

    let passed_stages = stages.iter().filter(|s| s.passed).count();
    Ok(DirectMatrixReceipt {
        backend_label: params.backend_label.clone(),
        backend_kind: verify_cfg.backend,
        cloudsync_bin_sha256: bin_sha256,
        total_stages: stages.len(),
        passed_stages,
        total_sftp_server_copies_observed: total_sftp_copies,
        stages,
    })
}
