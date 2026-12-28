//! Work Package P3 integration & live online acceptance suite:
//! 1. Exact original-object recycle & restore (same-name multi-generation files &
//!    directories, CLI `wps-recycle`, active target-conflict refusal vs WPS wire
//!    silent `(1)` auto-rename, repeat-restore refusal & journal non-replay).
//! 2. Multi-endpoint A/B delete & edit concurrency, concurrent dual delete, and
//!    same-name cross-generation isolation.
//! 3. Rapid upload switch (`enable_rapid_upload=true` vs `enable_rapid_upload=false`)
//!    across direct (`< 20 MiB`) and real multipart block (`>= 20 MiB`,
//!    `wps-block-session-<blake3>.json` schema v2 with `>= 2` parts & ETags)
//!    uploads, byte readback SHA-1/SHA-256/BLAKE3 consistency, and unconfirmed
//!    revision / block journal failure-retention & non-replay invariants.

use anyhow::{ensure, Context, Result};
use cloudsync::remote_store::Config as CsConfig;
use cloudsync::wps::{WpsClient, WpsSync};
use serde_json::{json, Value};
use sha1::Digest as _;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SMALL_DIRECT_SIZE: usize = 2 * 1024 * 1024 + 137;
const LARGE_MULTIPART_SIZE: usize = 21 * 1024 * 1024 + 37;

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = sha1::Sha1::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn deterministic_stream(seed_label: &str, len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(seed_label.as_bytes());
    let mut out = vec![0u8; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn wait_until_absent(client: &WpsClient, group: i64, parent: i64, target_id: i64) -> bool {
    for _ in 0..25 {
        if let Ok(children) = client.list_children(group, parent) {
            if !children.iter().any(|f| f.id == target_id) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(350));
    }
    false
}

fn delete_tree_recursive(client: &WpsClient, group: i64, folder_id: i64) {
    if let Ok(children) = client.list_children(group, folder_id) {
        for item in children {
            if item.is_folder() {
                delete_tree_recursive(client, group, item.id);
            }
            let _ = client.delete_node(group, item.id);
        }
    }
    let _ = client.delete_node(group, folder_id);
}

fn verify_block_session_journal(
    state_dir: &Path,
    group: i64,
    parent: i64,
    name: &str,
    data: &[u8],
    expected_id: i64,
    expected_ver: i64,
) -> Result<(PathBuf, usize, Vec<Value>)> {
    let size = data.len() as u64;
    let s1 = sha1_hex(data);
    let s256 = sha256_hex(data);
    let key = serde_json::to_vec(&json!([group, parent, name, size, s1, s256]))?;
    let journal_path = state_dir.join(format!(
        "wps-block-session-{}.json",
        blake3::hash(&key).to_hex()
    ));
    let bytes = fs::read(&journal_path)
        .with_context(|| format!("missing multipart block journal {}", journal_path.display()))?;
    ensure!(bytes.ends_with(b"\n"), "incomplete multipart block journal");
    let rows: Vec<Value> = bytes[..bytes.len() - 1]
        .split(|b| *b == b'\n')
        .map(serde_json::from_slice)
        .collect::<serde_json::Result<_>>()?;
    let mut iter = rows.iter().enumerate();
    let mut next_phase = |phase: &str, count: usize| -> Result<&Value> {
        let (idx, row) = iter.next().context("missing multipart journal phase")?;
        ensure!(
            row["schema"] == 2
                && row["sequence"] == json!(idx)
                && row["observed_parts"] == json!(count)
                && row["phase"] == phase,
            "unexpected multipart journal record at {idx}: expected phase={phase}, got {}",
            row["phase"]
        );
        Ok(row)
    };
    let expected_scope = json!({
        "group_id": group,
        "parent_id": parent,
        "name": name,
        "size": size,
        "sha1": s1,
        "sha256": s256,
    });
    ensure!(
        next_phase("create-armed", 0)?["scope"] == expected_scope,
        "multipart block journal scope mismatch"
    );
    next_phase("created", 0)?;

    let mut parts = 0usize;
    let mut covered = 0u64;
    let mut observed_parts_summary = Vec::new();
    while covered < size {
        ensure!(parts < 10_000, "excess multipart count");
        for ph in ["part-ticket-armed", "part-send-armed"] {
            ensure!(
                next_phase(ph, parts)?["next_part"] == json!(parts + 1),
                "unexpected next_part in {ph}"
            );
        }
        parts += 1;
        let rec = next_phase("part-observed", parts)?;
        let etag = rec["part"]["etag"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing storage ETag in part-observed")?;
        ensure!(rec["part"]["part_number"] == json!(parts), "part_number mismatch");
        let part_len = rec["part_size"].as_u64().context("missing part_size")?;
        ensure!(part_len > 0 && part_len <= size - covered, "invalid part_size");
        covered += part_len;
        observed_parts_summary.push(json!({
            "part_number": parts,
            "part_size": part_len,
            "has_nonempty_etag": !etag.is_empty(),
            "etag_len": etag.len(),
        }));
    }
    ensure!(parts >= 2, "multipart upload must have >= 2 parts, got {parts}");
    for ph in [
        "merge-ticket-armed",
        "merge-send-armed",
        "commit-armed",
        "commit-response-seen",
    ] {
        next_phase(ph, parts)?;
    }
    let commit_obs = next_phase("commit-identity-observed", parts)?;
    ensure!(
        commit_obs["file_id"] == json!(expected_id)
            && commit_obs["version"] == json!(expected_ver)
            && iter.next().is_none(),
        "multipart commit identity mismatch in block journal"
    );
    Ok((journal_path, parts, observed_parts_summary))
}

fn count_block_session_files(state_dir: &Path) -> Result<usize> {
    let mut n = 0usize;
    for entry in fs::read_dir(state_dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with("wps-block-session-") && name.ends_with(".json") {
                n += 1;
            }
        }
    }
    Ok(n)
}

fn read_baseline_row(state_dir: &Path, logical_path: &str) -> Result<Option<Value>> {
    let db = rusqlite::Connection::open(state_dir.join("wps-sync.db"))?;
    use rusqlite::OptionalExtension;
    let raw: Option<String> = db
        .query_row(
            "SELECT data FROM wps_base WHERE path=?1",
            [logical_path],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|s| serde_json::from_str(&s).map_err(Into::into))
        .transpose()
}

#[test]
fn offline_p3_wps_recycle_cli_parse_and_refusal_contract() {
    let exe = env!("CARGO_BIN_EXE_cloudsync");
    let help = Command::new(exe)
        .args(["wps-recycle", "--help"])
        .output()
        .expect("run cloudsync wps-recycle --help");
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("list") && stdout.contains("qualify") && stdout.contains("restore"));
}

#[test]
#[ignore = "requires live WPS StorageConfig + DPAPI env secret"]
fn live_wps_p3_full_acceptance() {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_cloudsync"));
    let exe_bytes = fs::read(&exe).expect("read cloudsync.exe binary");
    let exe_sha256 = sha256_hex(&exe_bytes).to_ascii_uppercase();
    let exe_size = exe_bytes.len();
    drop(exe_bytes);

    let storage_path = PathBuf::from(
        std::env::var("CLOUDSYNC_P3_STORAGE_JSON").expect("CLOUDSYNC_P3_STORAGE_JSON required"),
    );
    let base_cfg = CsConfig::read(&storage_path).expect("read WPS StorageConfig");
    assert_eq!(base_cfg.backend, "wps");
    let folders_str = base_cfg
        .options
        .get("folders")
        .expect("options.folders required")
        .clone();
    let (group_str, container_str) = folders_str
        .split_once(':')
        .expect("group:folder in options.folders");
    let group_id: i64 = group_str.parse().expect("group_id");
    let container_id: i64 = container_str.parse().expect("container_id");

    let temp = tempfile::tempdir().expect("tempdir");
    let mut direct_cfg = base_cfg.clone();
    direct_cfg
        .options
        .insert("enable_rapid_upload".into(), "false".into());
    let admin_client =
        WpsClient::from_config(&direct_cfg, Some(temp.path())).expect("build live WpsClient");

    let before_container_ids: BTreeSet<i64> = admin_client
        .list_children(group_id, container_id)
        .expect("list initial container children")
        .into_iter()
        .map(|f| f.id)
        .collect();

    let run_nonce = uuid::Uuid::new_v4().simple().to_string();
    let root_folder_name = format!("CloudSync-Acceptance-{run_nonce}");
    let root_folder = admin_client
        .create_folder(group_id, container_id, &root_folder_name)
        .expect("create isolated P3 acceptance folder");
    let root_folder_id = root_folder.id;

    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let outcome = (|| -> Result<Value> {
        // =====================================================================
        // SCENARIO 1: Exact Original-Object Recycle & Restore (CLI + SDK)
        // =====================================================================
        let s1_dir = admin_client.create_folder(group_id, root_folder_id, "s1-recycle")?;
        let s1_id = s1_dir.id;

        // 1.1 Same-name multi-generation files ("same-name-report.txt")
        let f_gen1_v1 = format!("P3-S1 file Gen1 v1 nonce={run_nonce}\n").into_bytes();
        let f_gen1_v2 =
            format!("P3-S1 file Gen1 v2 TARGET ORIGINAL OBJECT nonce={run_nonce}\n").into_bytes();
        let f_gen2_v1 =
            format!("P3-S1 file Gen2 v1 YOUNGER SIBLING GENERATION nonce={run_nonce} extra\n")
                .into_bytes();

        let p_tmp = temp.path().join("s1_payload.bin");
        fs::write(&p_tmp, &f_gen1_v1)?;
        let f1_c = admin_client
            .upload_file(group_id, s1_id, "same-name-report.txt", &p_tmp, None)?
            .context("f1 v1")?;
        fs::write(&p_tmp, &f_gen1_v2)?;
        let f1_u = admin_client
            .upload_file(group_id, s1_id, "same-name-report.txt", &p_tmp, Some(&f1_c))?
            .context("f1 v2")?;
        ensure!(f1_u.id == f1_c.id && f1_u.fver == 2, "f1 expected fver=2");
        let f1_meta_before = admin_client.observe_commit_metadata_exact(group_id, f1_u.id)?;
        admin_client.delete_node_once_acknowledged(group_id, f1_u.id)?;
        ensure!(wait_until_absent(&admin_client, group_id, s1_id, f1_u.id));

        fs::write(&p_tmp, &f_gen2_v1)?;
        let f2_c = admin_client
            .upload_file(group_id, s1_id, "same-name-report.txt", &p_tmp, None)?
            .context("f2 v1")?;
        ensure!(f2_c.id != f1_u.id && f2_c.fver == 1, "f2 distinct generation");
        admin_client.delete_node_once_acknowledged(group_id, f2_c.id)?;
        ensure!(wait_until_absent(&admin_client, group_id, s1_id, f2_c.id));

        // 1.2 Same-name multi-generation directories ("same-name-folder" + "nested-spec.txt")
        let d1 = admin_client.create_folder(group_id, s1_id, "same-name-folder")?;
        let d1_c_v1 = format!("P3-S1 DirGen1 child v1 {run_nonce}\n").into_bytes();
        let d1_c_v2 = format!("P3-S1 DirGen1 child v2 TARGET SUBTREE {run_nonce}\n").into_bytes();
        fs::write(&p_tmp, &d1_c_v1)?;
        let d1_child_1 = admin_client
            .upload_file(group_id, d1.id, "nested-spec.txt", &p_tmp, None)?
            .context("d1 child v1")?;
        fs::write(&p_tmp, &d1_c_v2)?;
        let d1_child_2 = admin_client
            .upload_file(
                group_id,
                d1.id,
                "nested-spec.txt",
                &p_tmp,
                Some(&d1_child_1),
            )?
            .context("d1 child v2")?;
        ensure!(d1_child_2.id == d1_child_1.id && d1_child_2.fver == 2);
        admin_client.delete_node_once_acknowledged(group_id, d1.id)?;
        ensure!(wait_until_absent(&admin_client, group_id, s1_id, d1.id));

        let d2 = admin_client.create_folder(group_id, s1_id, "same-name-folder")?;
        ensure!(d2.id != d1.id);
        let d2_c_v1 =
            format!("P3-S1 DirGen2 child v1 YOUNGER DIR GENERATION {run_nonce}\n").into_bytes();
        fs::write(&p_tmp, &d2_c_v1)?;
        let d2_child = admin_client
            .upload_file(group_id, d2.id, "nested-spec.txt", &p_tmp, None)?
            .context("d2 child")?;
        admin_client.delete_node_once_acknowledged(group_id, d2.id)?;
        ensure!(wait_until_absent(&admin_client, group_id, s1_id, d2.id));

        std::thread::sleep(Duration::from_secs(2));

        // Invoke compiled `cloudsync.exe wps-recycle list` scoped to (group_id, s1_id)
        let list_out = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "list",
                "--group",
                &group_id.to_string(),
                "--parent",
                &s1_id.to_string(),
            ])
            .output()?;
        ensure!(
            list_out.status.success(),
            "wps-recycle list failed: {}",
            String::from_utf8_lossy(&list_out.stderr)
        );
        let list_json: Value = serde_json::from_slice(&list_out.stdout)?;
        ensure!(
            list_json["matched_count"] == json!(4),
            "expected 4 recycle entries under s1_id, got {}",
            list_json["matched_count"]
        );

        // Invoke compiled `cloudsync.exe wps-recycle restore` for File Gen1 (fver=2)
        let f1_sha1 = sha1_hex(&f_gen1_v2);
        let f1_journal = temp.path().join("f1-restore-intent.jsonl");
        let restore_f1_cmd = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "restore",
                "--group",
                &group_id.to_string(),
                "--file",
                &f1_u.id.to_string(),
                "--parent",
                &s1_id.to_string(),
                "--name",
                "same-name-report.txt",
                "--kind",
                "file",
                "--version",
                "2",
                "--size",
                &f_gen1_v2.len().to_string(),
                "--sha1",
                &f1_sha1,
                "--intent-journal",
                f1_journal.to_str().unwrap(),
                "--verify-bytes",
                "true",
            ])
            .output()?;
        ensure!(
            restore_f1_cmd.status.success(),
            "wps-recycle restore f1 failed: {}",
            String::from_utf8_lossy(&restore_f1_cmd.stderr)
        );
        let restore_f1_json: Value = serde_json::from_slice(&restore_f1_cmd.stdout)?;
        ensure!(
            restore_f1_json["outcome"] == json!("verified")
                && restore_f1_json["observed_file_id"] == json!(f1_u.id)
                && restore_f1_json["observed_version"] == json!(2)
                && restore_f1_json["observed_name"] == json!("same-name-report.txt")
                && restore_f1_json["same_path_recycle_candidates_before"] == json!(2)
                && restore_f1_json["byte_readback"]["sha256"] == json!(sha256_hex(&f_gen1_v2))
                && restore_f1_json["byte_readback"]["blake3"] == json!(blake3_hex(&f_gen1_v2)),
            "f1 restore receipt mismatch: {restore_f1_json}"
        );

        // Invoke compiled `cloudsync.exe wps-recycle restore` for Directory DirGen1
        let d1_journal = temp.path().join("d1-restore-intent.jsonl");
        let restore_d1_cmd = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "restore",
                "--group",
                &group_id.to_string(),
                "--file",
                &d1.id.to_string(),
                "--parent",
                &s1_id.to_string(),
                "--name",
                "same-name-folder",
                "--kind",
                "folder",
                "--version",
                "1",
                "--size",
                "0",
                "--intent-journal",
                d1_journal.to_str().unwrap(),
            ])
            .output()?;
        ensure!(
            restore_d1_cmd.status.success(),
            "wps-recycle restore d1 failed: {}",
            String::from_utf8_lossy(&restore_d1_cmd.stderr)
        );
        let restore_d1_json: Value = serde_json::from_slice(&restore_d1_cmd.stdout)?;
        ensure!(
            restore_d1_json["outcome"] == json!("verified")
                && restore_d1_json["observed_file_id"] == json!(d1.id)
                && restore_d1_json["observed_name"] == json!("same-name-folder")
                && restore_d1_json["same_path_recycle_candidates_before"] == json!(2),
            "d1 restore receipt mismatch: {restore_d1_json}"
        );
        let dl_d1_child = admin_client.download_to(group_id, d1_child_2.id, temp.path())?;
        let d1_child_bytes = fs::read(dl_d1_child.file.path())?;
        ensure!(
            d1_child_bytes == d1_c_v2,
            "restored DirGen1 child content mismatch"
        );

        // 1.3 Repeat / Duplicate Restore checks:
        // (a) Intent journal reuse must fail closed without mutation
        let replay_same_journal = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "restore",
                "--group",
                &group_id.to_string(),
                "--file",
                &f1_u.id.to_string(),
                "--parent",
                &s1_id.to_string(),
                "--name",
                "same-name-report.txt",
                "--kind",
                "file",
                "--version",
                "2",
                "--size",
                &f_gen1_v2.len().to_string(),
                "--sha1",
                &f1_sha1,
                "--intent-journal",
                f1_journal.to_str().unwrap(),
            ])
            .output()?;
        ensure!(!replay_same_journal.status.success());

        // (b) Repeat restore with fresh journal refuses at pre-flight (`refused_already_active`)
        let f1_repeat_journal = temp.path().join("f1-repeat-intent.jsonl");
        let repeat_f1_cmd = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "restore",
                "--group",
                &group_id.to_string(),
                "--file",
                &f1_u.id.to_string(),
                "--parent",
                &s1_id.to_string(),
                "--name",
                "same-name-report.txt",
                "--kind",
                "file",
                "--version",
                "2",
                "--size",
                &f_gen1_v2.len().to_string(),
                "--sha1",
                &f1_sha1,
                "--intent-journal",
                f1_repeat_journal.to_str().unwrap(),
            ])
            .output()?;
        ensure!(!repeat_f1_cmd.status.success());
        let repeat_f1_json: Value = serde_json::from_slice(&repeat_f1_cmd.stdout)?;
        ensure!(
            repeat_f1_json["outcome"] == json!("refused_preflight")
                && repeat_f1_json["mutation_attempted"] == json!(false)
                && repeat_f1_json["result"]["decision"] == json!("refused_already_active")
                && !f1_repeat_journal.exists(),
            "unexpected repeat restore pre-flight JSON: {repeat_f1_json}"
        );

        // (c) Raw server wire behavior on repeat restore (`faillist: fileNotExists`)
        let raw_repeat_wire_err = admin_client
            .recover_recycle_entries_once(&[(group_id, f1_u.id)])
            .expect_err("raw repeat restore must fail closed on faillist")
            .to_string();
        ensure!(raw_repeat_wire_err.contains("fileNotExists"));

        // 1.4 Target Conflict checks:
        // (a) Host pre-flight target-conflict refusal for both File Gen2 and Dir Gen2
        let f2_sha1 = sha1_hex(&f_gen2_v1);
        let f2_conflict_journal = temp.path().join("f2-conflict.jsonl");
        let conflict_f2_cmd = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "restore",
                "--group",
                &group_id.to_string(),
                "--file",
                &f2_c.id.to_string(),
                "--parent",
                &s1_id.to_string(),
                "--name",
                "same-name-report.txt",
                "--kind",
                "file",
                "--version",
                "1",
                "--size",
                &f_gen2_v1.len().to_string(),
                "--sha1",
                &f2_sha1,
                "--intent-journal",
                f2_conflict_journal.to_str().unwrap(),
            ])
            .output()?;
        ensure!(!conflict_f2_cmd.status.success());
        let conflict_f2_json: Value = serde_json::from_slice(&conflict_f2_cmd.stdout)?;
        ensure!(
            conflict_f2_json["outcome"] == json!("refused_preflight")
                && conflict_f2_json["mutation_attempted"] == json!(false)
                && conflict_f2_json["result"]["decision"] == json!("refused_target_conflict")
                && conflict_f2_json["result"]["occupying"]["file_id"] == json!(f1_u.id)
                && !f2_conflict_journal.exists(),
            "unexpected f2 target conflict preflight: {conflict_f2_json}"
        );

        let d2_conflict_journal = temp.path().join("d2-conflict.jsonl");
        let conflict_d2_cmd = Command::new(&exe)
            .args([
                "wps-recycle",
                "--storage",
                storage_path.to_str().unwrap(),
                "restore",
                "--group",
                &group_id.to_string(),
                "--file",
                &d2.id.to_string(),
                "--parent",
                &s1_id.to_string(),
                "--name",
                "same-name-folder",
                "--kind",
                "folder",
                "--version",
                "1",
                "--size",
                "0",
                "--intent-journal",
                d2_conflict_journal.to_str().unwrap(),
            ])
            .output()?;
        ensure!(!conflict_d2_cmd.status.success());
        let conflict_d2_json: Value = serde_json::from_slice(&conflict_d2_cmd.stdout)?;
        ensure!(
            conflict_d2_json["outcome"] == json!("refused_preflight")
                && conflict_d2_json["result"]["decision"] == json!("refused_target_conflict")
                && conflict_d2_json["result"]["occupying"]["file_id"] == json!(d1.id)
                && !d2_conflict_journal.exists(),
            "unexpected d2 target conflict preflight: {conflict_d2_json}"
        );

        // (b) Raw WPS server wire behavior when unguarded recover is sent over active target
        let raw_f2_wire = admin_client.recover_recycle_entries_once(&[(group_id, f2_c.id)])?;
        let raw_d2_wire = admin_client.recover_recycle_entries_once(&[(group_id, d2.id)])?;
        std::thread::sleep(Duration::from_secs(1));
        let s1_after_raw_conflict: Vec<Value> = admin_client
            .list_children(group_id, s1_id)?
            .into_iter()
            .map(|it| {
                json!({
                    "id": it.id,
                    "fname": it.fname,
                    "ftype": it.ftype,
                    "fver": it.fver,
                    "fsize": it.fsize,
                    "fsha": it.fsha,
                })
            })
            .collect();

        // =====================================================================
        // SCENARIO 2: Multi-Endpoint A/B Delete & Edit Concurrency + Dual Delete
        // =====================================================================
        let s2_name = "s2-ab-concurrency";
        let s2_dir = admin_client.create_folder(group_id, root_folder_id, s2_name)?;
        let s2_id = s2_dir.id;

        let mut ab_cfg = base_cfg.clone();
        ab_cfg.options.insert("scope".into(), "folders".into());
        ab_cfg
            .options
            .insert("folders".into(), format!("{group_id}:{s2_id}"));
        ab_cfg.options.insert("cloud_files".into(), "false".into());
        ab_cfg.options.insert("delete_local".into(), "true".into());
        ab_cfg.options.insert("delete_remote".into(), "true".into());
        ab_cfg
            .options
            .insert("enable_rapid_upload".into(), "false".into());

        let a_root = temp.path().join("ab-A-root");
        let a_state = temp.path().join("ab-A-state");
        let b_root = temp.path().join("ab-B-root");
        let b_state = temp.path().join("ab-B-state");
        for d in [&a_root, &a_state, &b_root, &b_state] {
            fs::create_dir_all(d)?;
        }

        let open_ab = |r: &Path, s: &Path| -> Result<WpsSync> { WpsSync::open(r, s, &ab_cfg) };

        // Initial sync creates local selected folder root `<root>/s2-ab-concurrency`
        {
            let mut a = open_ab(&a_root, &a_state)?;
            a.sync(true)?;
            let mut b = open_ab(&b_root, &b_state)?;
            b.sync(true)?;
        }

        // Seed 4 files from A and converge B
        let f_del_vs_edit = "ab-del-local-vs-edit-remote.txt";
        let f_edit_vs_del = "ab-edit-local-vs-del-remote.txt";
        let f_dual_del = "ab-dual-delete.txt";
        let f_same_name_gen = "ab-same-name-new-gen.txt";
        let f_sibling = "ab-untouched-sibling.txt";

        for (name, content) in [
            (f_del_vs_edit, format!("S2-1 v1 initial {run_nonce}\n")),
            (f_edit_vs_del, format!("S2-2 v1 initial {run_nonce}\n")),
            (f_dual_del, format!("S2-3 v1 dual delete {run_nonce}\n")),
            (f_same_name_gen, format!("S2-4 gen1 initial {run_nonce}\n")),
            (f_sibling, format!("S2-5 sibling keep {run_nonce}\n")),
        ] {
            fs::write(a_root.join(s2_name).join(name), content.as_bytes())?;
        }
        {
            let mut a = open_ab(&a_root, &a_state)?;
            a.sync(true)?;
            let mut b = open_ab(&b_root, &b_state)?;
            b.sync(true)?;
        }

        let base_s2_1_before =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_del_vs_edit}"))?.context("b1")?;
        let base_s2_2_before =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_edit_vs_del}"))?.context("b2")?;
        let base_s2_3_before =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_dual_del}"))?.context("b3")?;
        let base_s2_4_before =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_same_name_gen}"))?.context("b4")?;
        let base_sib_before =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_sibling}"))?.context("bsib")?;

        // 2.1 + 2.2 + 2.3 + 2.4 Concurrent actions before A syncs:
        // On B (synced to remote first):
        // - 2.1: B edits `f_del_vs_edit` -> remote advances to fver=2
        // - 2.2: B deletes `f_edit_vs_del` -> remote object deleted to recycle bin
        // - 2.3: B deletes `f_dual_del` -> remote object deleted to recycle bin
        // - 2.4: B deletes `f_same_name_gen` (gen1), syncs, then creates new `f_same_name_gen` (gen2) and syncs!
        let s2_1_v2_bytes =
            format!("S2-1 v2 EDITED BY B REMOTELY {run_nonce}\n").into_bytes();
        fs::write(b_root.join(s2_name).join(f_del_vs_edit), &s2_1_v2_bytes)?;
        fs::remove_file(b_root.join(s2_name).join(f_edit_vs_del))?;
        fs::remove_file(b_root.join(s2_name).join(f_dual_del))?;
        fs::remove_file(b_root.join(s2_name).join(f_same_name_gen))?;
        {
            let mut b = open_ab(&b_root, &b_state)?;
            b.sync(true)?;
        }
        let s2_4_gen2_bytes =
            format!("S2-4 gen2 BRAND NEW GENERATION BY B {run_nonce}\n").into_bytes();
        fs::write(b_root.join(s2_name).join(f_same_name_gen), &s2_4_gen2_bytes)?;
        {
            let mut b = open_ab(&b_root, &b_state)?;
            b.sync(true)?;
        }

        // Concurrently on A (still holding v1/gen1 baselines!):
        // - 2.1: A deletes `f_del_vs_edit` locally
        // - 2.2: A edits `f_edit_vs_del` locally (`s2_2_a_edit_bytes`)
        // - 2.3: A deletes `f_dual_del` locally
        // - 2.4: A deletes `f_same_name_gen` locally (intending gen1, must NOT delete B's gen2!)
        let s2_2_a_edit_bytes =
            format!("S2-2 v2 EDITED LOCALLY BY A SURVIVES REMOTE DELETE {run_nonce}\n")
                .into_bytes();
        fs::remove_file(a_root.join(s2_name).join(f_del_vs_edit))?;
        fs::write(a_root.join(s2_name).join(f_edit_vs_del), &s2_2_a_edit_bytes)?;
        fs::remove_file(a_root.join(s2_name).join(f_dual_del))?;
        fs::remove_file(a_root.join(s2_name).join(f_same_name_gen))?;

        // Now A runs sync(true), then B runs sync(true) to converge!
        {
            let mut a = open_ab(&a_root, &a_state)?;
            a.sync(true)?;
            let mut b = open_ab(&b_root, &b_state)?;
            b.sync(true)?;
        }

        // Verify 2.1: B's remote edit survived A's local delete & downloaded to A with exact (id, fver=2)
        let a_s2_1_after = fs::read(a_root.join(s2_name).join(f_del_vs_edit))?;
        let b_s2_1_after = fs::read(b_root.join(s2_name).join(f_del_vs_edit))?;
        let base_s2_1_after =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_del_vs_edit}"))?.context("b1_after")?;
        ensure!(
            a_s2_1_after == s2_1_v2_bytes
                && b_s2_1_after == s2_1_v2_bytes
                && base_s2_1_after["remote_id"] == base_s2_1_before["remote_id"]
                && base_s2_1_after["fver"] == json!(2),
            "2.1 A local delete vs B remote edit failed convergence"
        );

        // Verify 2.2: A's local edit survived B's remote delete & uploaded as new remote_id (fver=1) & pulled to B
        let a_s2_2_after = fs::read(a_root.join(s2_name).join(f_edit_vs_del))?;
        let b_s2_2_after = fs::read(b_root.join(s2_name).join(f_edit_vs_del))?;
        let base_s2_2_after =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_edit_vs_del}"))?.context("b2_after")?;
        ensure!(
            a_s2_2_after == s2_2_a_edit_bytes
                && b_s2_2_after == s2_2_a_edit_bytes
                && base_s2_2_after["remote_id"] != base_s2_2_before["remote_id"]
                && base_s2_2_after["fver"] == json!(1),
            "2.2 B remote delete vs A local edit failed convergence"
        );

        // Verify 2.3: Dual delete settled cleanly to None on A, B, and remote
        ensure!(
            !a_root.join(s2_name).join(f_dual_del).exists()
                && !b_root.join(s2_name).join(f_dual_del).exists()
                && read_baseline_row(&a_state, &format!("{s2_name}/{f_dual_del}"))?.is_none()
                && read_baseline_row(&b_state, &format!("{s2_name}/{f_dual_del}"))?.is_none(),
            "2.3 dual delete failed clean baseline settlement"
        );

        // Verify 2.4: B's same-name new generation (`gen2`) was NOT deleted by A's old-gen local delete!
        let a_s2_4_after = fs::read(a_root.join(s2_name).join(f_same_name_gen))?;
        let b_s2_4_after = fs::read(b_root.join(s2_name).join(f_same_name_gen))?;
        let base_s2_4_after = read_baseline_row(&a_state, &format!("{s2_name}/{f_same_name_gen}"))?
            .context("b4_after")?;
        ensure!(
            a_s2_4_after == s2_4_gen2_bytes
                && b_s2_4_after == s2_4_gen2_bytes
                && base_s2_4_after["remote_id"] != base_s2_4_before["remote_id"]
                && base_s2_4_after["fver"] == json!(1),
            "2.4 same-name new generation was mis-associated with old delete"
        );

        // Verify untouched sibling
        let base_sib_after =
            read_baseline_row(&a_state, &format!("{s2_name}/{f_sibling}"))?.context("bsib_after")?;
        ensure!(base_sib_after["remote_id"] == base_sib_before["remote_id"]);

        // =====================================================================
        // SCENARIO 3: Rapid Upload Switch (true vs false; Direct <20MiB & Multipart >=20MiB)
        // =====================================================================
        let s3_name = "s3-rapid-switch";
        let s3_dir = admin_client.create_folder(group_id, root_folder_id, s3_name)?;
        let s3_id = s3_dir.id;

        let run_single_upload_pass =
            |tag: &str, rapid_opt: Option<&str>, filename: &str, payload: &[u8]| -> Result<(Value, PathBuf)> {
                let ws_root = temp.path().join(format!("{tag}-root"));
                let ws_state = temp.path().join(format!("{tag}-state"));
                fs::create_dir_all(&ws_root)?;
                fs::create_dir_all(&ws_state)?;
                let mut cfg = base_cfg.clone();
                cfg.options.insert("scope".into(), "folders".into());
                cfg.options
                    .insert("folders".into(), format!("{group_id}:{s3_id}"));
                cfg.options.insert("cloud_files".into(), "false".into());
                cfg.options.insert("delete_local".into(), "false".into());
                cfg.options.insert("delete_remote".into(), "false".into());
                match rapid_opt {
                    Some(v) => {
                        cfg.options
                            .insert("enable_rapid_upload".into(), v.to_owned());
                    }
                    None => {
                        cfg.options.remove("enable_rapid_upload");
                    }
                }
                {
                    let mut sync = WpsSync::open(&ws_root, &ws_state, &cfg)?;
                    sync.sync(true)?;
                }
                fs::write(ws_root.join(s3_name).join(filename), payload)?;
                let t0 = Instant::now();
                {
                    let mut sync = WpsSync::open(&ws_root, &ws_state, &cfg)?;
                    sync.sync(true)?;
                }
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                let logical_path = format!("{s3_name}/{filename}");
                let base_row = read_baseline_row(&ws_state, &logical_path)?
                    .with_context(|| format!("missing baseline after {tag}"))?;
                let remote_id = base_row["remote_id"].as_i64().context("remote_id")?;
                let fver = base_row["fver"].as_i64().context("fver")?;
                let block_journals = count_block_session_files(&ws_state)?;

                // Independent full-byte readback via fresh download_to
                let dl_stage = temp.path().join(format!("{tag}-dl"));
                fs::create_dir_all(&dl_stage)?;
                let dl = admin_client.download_to(group_id, remote_id, &dl_stage)?;
                let read_bytes = fs::read(dl.file.path())?;
                ensure!(
                    read_bytes.len() == payload.len() && read_bytes == payload,
                    "{tag} readback byte mismatch"
                );
                let _ = fs::remove_dir_all(&dl_stage);

                Ok((
                    json!({
                        "tag": tag,
                        "enable_rapid_upload_option": rapid_opt.unwrap_or("<default:true>"),
                        "filename": filename,
                        "size_bytes": payload.len(),
                        "remote_id": remote_id,
                        "fver": fver,
                        "elapsed_ms": elapsed_ms,
                        "block_session_journals_in_state": block_journals,
                        "sha1": sha1_hex(&read_bytes),
                        "sha256": sha256_hex(&read_bytes),
                        "blake3": blake3_hex(&read_bytes),
                        "readback_exact_match": true,
                    }),
                    ws_state,
                ))
            };

        // 3.1 Small Direct (< 20 MiB): seed (false) -> rapid default/true -> forced ordinary direct (false)
        let small_payload =
            deterministic_stream(&format!("P3-S3-small-direct-{run_nonce}"), SMALL_DIRECT_SIZE);
        let (small_seed, _) = run_single_upload_pass(
            "s3-small-1-seed-off",
            Some("false"),
            "small-1-seed-off.bin",
            &small_payload,
        )?;
        let (small_rapid_default, _) = run_single_upload_pass(
            "s3-small-2-rapid-default-on",
            None,
            "small-2-rapid-default-on.bin",
            &small_payload,
        )?;
        let (small_forced_off, _) = run_single_upload_pass(
            "s3-small-3-rapid-off-after-existing",
            Some("false"),
            "small-3-rapid-off-after-existing.bin",
            &small_payload,
        )?;
        ensure!(
            small_seed["remote_id"] != small_rapid_default["remote_id"]
                && small_rapid_default["remote_id"] != small_forced_off["remote_id"],
            "distinct file_ids expected across small rapid comparison"
        );

        // 3.2 Large Multipart (>= 20 MiB: 21 MiB + 37 B):
        // Step 1: Seed with enable_rapid_upload=false -> real multipart (>= 2 parts in block journal)
        // Step 2: Upload identical 21 MiB + 37 B with enable_rapid_upload=true -> rapid hit (0 block journals!)
        // Step 3: Upload identical 21 MiB + 37 B AGAIN with enable_rapid_upload=false -> MUST execute real
        //         multipart upload (>= 2 parts + storage ETags in wps-block-session-<blake3>.json), proving
        //         rapid=false genuinely uploads parts rather than faking success via rapid hit!
        let large_payload = deterministic_stream(
            &format!("P3-S3-large-multipart-{run_nonce}"),
            LARGE_MULTIPART_SIZE,
        );
        let (large_seed, large_seed_state) = run_single_upload_pass(
            "s3-large-1-seed-multipart-off",
            Some("false"),
            "large-1-seed-multipart-off.bin",
            &large_payload,
        )?;
        let (_, seed_parts_count, seed_parts) = verify_block_session_journal(
            &large_seed_state,
            group_id,
            s3_id,
            "large-1-seed-multipart-off.bin",
            &large_payload,
            large_seed["remote_id"].as_i64().unwrap(),
            large_seed["fver"].as_i64().unwrap(),
        )?;

        let (large_rapid_on, large_on_state) = run_single_upload_pass(
            "s3-large-2-rapid-on",
            Some("true"),
            "large-2-rapid-on.bin",
            &large_payload,
        )?;
        ensure!(
            count_block_session_files(&large_on_state)? == 0,
            "enable_rapid_upload=true on existing >=20MiB payload should hit rapid upload with 0 block journals"
        );

        let (large_forced_off, large_off2_state) = run_single_upload_pass(
            "s3-large-3-rapid-off-after-existing",
            Some("false"),
            "large-3-rapid-off-after-existing.bin",
            &large_payload,
        )?;
        let (off2_journal_path, off2_parts_count, off2_parts) = verify_block_session_journal(
            &large_off2_state,
            group_id,
            s3_id,
            "large-3-rapid-off-after-existing.bin",
            &large_payload,
            large_forced_off["remote_id"].as_i64().unwrap(),
            large_forced_off["fver"].as_i64().unwrap(),
        )?;

        // Step 4: Verify block session journal non-replay guard (`create_new` fails closed if journal exists)
        let replay_src = temp.path().join("replay-check.bin");
        fs::write(&replay_src, &large_payload)?;
        let no_rapid_client_same_state =
            WpsClient::from_config(&direct_cfg, Some(&large_off2_state))?;
        let replay_block_err = no_rapid_client_same_state
            .upload_file(
                group_id,
                s3_id,
                "large-3-rapid-off-after-existing.bin",
                &replay_src,
                None,
            )
            .expect_err("existing wps-block-session journal must refuse automatic replay")
            .to_string();
        ensure!(
            replay_block_err.contains("block session evidence exists"),
            "unexpected block non-replay error: {replay_block_err}"
        );

        // Step 5: Verify WpsSync upload failure-retention (`wps_upload_revision` + `wps-upload-history-v1/<id>.revision`)
        // and non-replay ("A previous upload remains unconfirmed...") when a multipart session fails closed.
        let fail_ret_root = temp.path().join("s3-large-4-fail-ret-root");
        let fail_ret_state = temp.path().join("s3-large-4-fail-ret-state");
        fs::create_dir_all(&fail_ret_root)?;
        fs::create_dir_all(&fail_ret_state)?;
        let mut fail_ret_cfg = base_cfg.clone();
        fail_ret_cfg.options.insert("scope".into(), "folders".into());
        fail_ret_cfg
            .options
            .insert("folders".into(), format!("{group_id}:{s3_id}"));
        fail_ret_cfg.options.insert("cloud_files".into(), "false".into());
        fail_ret_cfg.options.insert("delete_local".into(), "false".into());
        fail_ret_cfg.options.insert("delete_remote".into(), "false".into());
        fail_ret_cfg
            .options
            .insert("enable_rapid_upload".into(), "false".into());
        {
            let mut sync = WpsSync::open(&fail_ret_root, &fail_ret_state, &fail_ret_cfg)?;
            sync.sync(true)?;
        }
        let fail_ret_name = "large-4-failure-retained.bin";
        let fail_ret_local = fail_ret_root.join(s3_name).join(fail_ret_name);
        fs::write(&fail_ret_local, &large_payload)?;
        let pre_scope = serde_json::to_vec(&json!([
            group_id,
            s3_id,
            fail_ret_name,
            large_payload.len() as u64,
            sha1_hex(&large_payload),
            sha256_hex(&large_payload)
        ]))?;
        let pre_journal = fail_ret_state.join(format!(
            "wps-block-session-{}.json",
            blake3::hash(&pre_scope).to_hex()
        ));
        fs::write(&pre_journal, b"{\"phase\":\"simulated-unresolved\"}\n")?;
        let first_fail_err = {
            let mut sync = WpsSync::open(&fail_ret_root, &fail_ret_state, &fail_ret_cfg)?;
            format!(
                "{:#}",
                sync.sync(true)
                    .expect_err("unresolved block session must fail closed")
            )
        };
        ensure!(
            first_fail_err.contains("block session evidence exists"),
            "unexpected first failure-retention error: {first_fail_err}"
        );
        // Confirm local file untouched, private upload archive preserved, and DB pending row unconfirmed
        ensure!(
            fs::read(&fail_ret_local)? == large_payload,
            "local source must remain untouched after upload failure"
        );
        let rev_db = rusqlite::Connection::open(fail_ret_state.join("wps-sync.db"))?;
        let (rev_id, rev_hash, rev_size, confirmed_id, confirmed_ver): (
            String,
            String,
            u64,
            Option<i64>,
            Option<i64>,
        ) = rev_db.query_row(
            "SELECT id, hash, size, confirmed_id, confirmed_ver FROM wps_upload_revision WHERE remote_name = ?1",
            [fail_ret_name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        drop(rev_db);
        let archive_bytes = fs::read(
            fail_ret_state
                .join("wps-upload-history-v1")
                .join(format!("{rev_id}.revision")),
        )?;
        ensure!(
            confirmed_id.is_none()
                && confirmed_ver.is_none()
                && rev_size == large_payload.len() as u64
                && rev_hash == blake3_hex(&large_payload)
                && archive_bytes == large_payload,
            "unconfirmed upload revision & private archive must be retained verbatim"
        );
        let second_hold_err = {
            let mut sync = WpsSync::open(&fail_ret_root, &fail_ret_state, &fail_ret_cfg)?;
            format!(
                "{:#}",
                sync.sync(true)
                    .expect_err("unconfirmed upload revision must refuse automatic retry")
            )
        };
        ensure!(
            second_hold_err.contains("A previous upload remains unconfirmed"),
            "unexpected unconfirmed revision hold error: {second_hold_err}"
        );

        Ok(json!({
            "schema": "cloudsync-p3-live-wps-acceptance-v1",
            "started_at_unix": started_unix,
            "completed_at_unix": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            "profile": "dot-wps-user-d5e767cd",
            "account_scope": {
                "group_id": group_id,
                "container_folder_id": container_id,
                "isolated_acceptance_folder": root_folder_name,
                "isolated_acceptance_folder_id": root_folder_id,
            },
            "binary": {
                "cloudsync_exe_size": exe_size,
                "cloudsync_exe_sha256": exe_sha256,
            },
            "historical_six_steps_reexecuted": false,
            "historical_six_steps_reference_sha256": "49AAD888C6C4491E4984A811D03E9023CC0230546DF954BF9B06B16FE304379F",
            "scenario_1_recycle_and_original_restore": {
                "subfolder_id": s1_id,
                "created_generations": {
                    "file_gen1_target": {
                        "id": f1_u.id,
                        "name": "same-name-report.txt",
                        "fver": f1_meta_before.version,
                        "size": f_gen1_v2.len(),
                        "sha1": f1_sha1,
                        "sha256": sha256_hex(&f_gen1_v2),
                        "blake3": blake3_hex(&f_gen1_v2),
                    },
                    "file_gen2_sibling": {
                        "id": f2_c.id,
                        "name": "same-name-report.txt",
                        "fver": f2_c.fver,
                        "size": f_gen2_v1.len(),
                        "sha1": f2_sha1,
                        "sha256": sha256_hex(&f_gen2_v1),
                    },
                    "dir_gen1_target": {
                        "id": d1.id,
                        "name": "same-name-folder",
                        "child_id": d1_child_2.id,
                        "child_name": "nested-spec.txt",
                        "child_fver": d1_child_2.fver,
                        "child_size": d1_c_v2.len(),
                        "child_sha1": sha1_hex(&d1_c_v2),
                        "child_sha256": sha256_hex(&d1_c_v2),
                    },
                    "dir_gen2_sibling": {
                        "id": d2.id,
                        "name": "same-name-folder",
                        "child_id": d2_child.id,
                        "child_fver": d2_child.fver,
                        "child_sha256": sha256_hex(&d2_c_v1),
                    },
                },
                "scoped_recycle_list_before_restore": list_json,
                "restored_file_gen1_cli_receipt": restore_f1_json,
                "restored_dir_gen1_cli_receipt": restore_d1_json,
                "restored_dir_gen1_child_readback": {
                    "child_id": d1_child_2.id,
                    "child_fver": 2,
                    "sha1": sha1_hex(&d1_child_bytes),
                    "sha256": sha256_hex(&d1_child_bytes),
                    "blake3": blake3_hex(&d1_child_bytes),
                    "exact_match": true,
                },
                "repeat_restore": {
                    "same_intent_journal_replay_rejected": true,
                    "host_preflight_fresh_journal": repeat_f1_json,
                    "raw_wire_faillist_rejection": raw_repeat_wire_err,
                },
                "target_conflict": {
                    "host_preflight_file_gen2_refusal": conflict_f2_json,
                    "host_preflight_dir_gen2_refusal": conflict_d2_json,
                    "raw_server_unguarded_wire_behavior": {
                        "file_gen2_ack": raw_f2_wire,
                        "dir_gen2_ack": raw_d2_wire,
                        "parent_listing_showing_silent_auto_rename": s1_after_raw_conflict,
                    },
                },
            },
            "scenario_2_ab_delete_edit_concurrency": {
                "subfolder_id": s2_id,
                "a_local_delete_vs_b_remote_edit": {
                    "initial_remote_id": base_s2_1_before["remote_id"],
                    "initial_fver": base_s2_1_before["fver"],
                    "converged_remote_id": base_s2_1_after["remote_id"],
                    "converged_fver": base_s2_1_after["fver"],
                    "converged_sha256": sha256_hex(&a_s2_1_after),
                    "b_edit_preserved_and_downloaded_to_a": true,
                },
                "b_remote_delete_vs_a_local_edit": {
                    "deleted_remote_id": base_s2_2_before["remote_id"],
                    "new_uploaded_remote_id": base_s2_2_after["remote_id"],
                    "new_fver": base_s2_2_after["fver"],
                    "converged_sha256": sha256_hex(&a_s2_2_after),
                    "a_edit_preserved_and_uploaded_as_new_generation": true,
                },
                "concurrent_dual_delete": {
                    "deleted_remote_id": base_s2_3_before["remote_id"],
                    "a_baseline_cleared": true,
                    "b_baseline_cleared": true,
                },
                "same_name_new_generation_during_pending_local_delete": {
                    "old_deleted_gen1_remote_id": base_s2_4_before["remote_id"],
                    "new_surviving_gen2_remote_id": base_s2_4_after["remote_id"],
                    "new_gen2_fver": base_s2_4_after["fver"],
                    "converged_sha256": sha256_hex(&a_s2_4_after),
                    "new_generation_not_misassociated_or_deleted": true,
                },
                "unrelated_sibling_untouched_remote_id": base_sib_after["remote_id"],
            },
            "scenario_3_rapid_upload_switch": {
                "subfolder_id": s3_id,
                "direct_under_20mib": {
                    "payload_size": SMALL_DIRECT_SIZE,
                    "payload_sha1": sha1_hex(&small_payload),
                    "payload_sha256": sha256_hex(&small_payload),
                    "payload_blake3": blake3_hex(&small_payload),
                    "seed_rapid_false": small_seed,
                    "rapid_default_true": small_rapid_default,
                    "forced_ordinary_direct_rapid_false_after_existing": small_forced_off,
                },
                "multipart_over_20mib": {
                    "payload_size": LARGE_MULTIPART_SIZE,
                    "payload_sha1": sha1_hex(&large_payload),
                    "payload_sha256": sha256_hex(&large_payload),
                    "payload_blake3": blake3_hex(&large_payload),
                    "seed_multipart_rapid_false": {
                        "upload": large_seed,
                        "verified_part_count": seed_parts_count,
                        "parts": seed_parts,
                    },
                    "rapid_true_hit_after_existing": large_rapid_on,
                    "forced_multipart_rapid_false_after_existing": {
                        "upload": large_forced_off,
                        "block_journal_filename": off2_journal_path.file_name().unwrap().to_string_lossy(),
                        "verified_part_count": off2_parts_count,
                        "parts": off2_parts,
                    },
                    "existing_block_journal_non_replay_verified": true,
                    "non_replay_error": replay_block_err,
                    "sync_failure_retention_and_unconfirmed_hold": {
                        "retained_revision_id": rev_id,
                        "retained_size_bytes": rev_size,
                        "retained_blake3": rev_hash,
                        "local_source_intact": true,
                        "private_archive_intact": true,
                        "first_failure_error": first_fail_err,
                        "second_unconfirmed_hold_error": second_hold_err,
                    },
                },
            },
        }))
    })();

    // Always clean up isolated remote acceptance tree and confirm container returns to pre-run set
    delete_tree_recursive(&admin_client, group_id, root_folder_id);
    let cleaned = wait_until_absent(&admin_client, group_id, container_id, root_folder_id);
    let after_container_ids: BTreeSet<i64> = admin_client
        .list_children(group_id, container_id)
        .unwrap_or_default()
        .into_iter()
        .map(|f| f.id)
        .collect();

    let mut receipt = outcome.expect("P3 live WPS acceptance suite succeeded");
    receipt["cleanup"] = json!({
        "isolated_folder_removed": cleaned,
        "container_matches_initial_children": before_container_ids == after_container_ids,
        "container_child_count_after": after_container_ids.len(),
    });
    assert!(cleaned, "isolated acceptance folder was not removed");
    assert_eq!(
        before_container_ids, after_container_ids,
        "container children differed after cleanup"
    );

    let pretty = serde_json::to_string_pretty(&receipt).unwrap();
    if let Ok(out_path) = std::env::var("CLOUDSYNC_P3_RECEIPT_OUT") {
        fs::write(&out_path, &pretty).expect("write CLOUDSYNC_P3_RECEIPT_OUT");
    }
    println!("P3_LIVE_ACCEPTANCE_RECEIPT_BEGIN\n{pretty}\nP3_LIVE_ACCEPTANCE_RECEIPT_END");
}
