//! Opt-in live protocol probe for WPS v5 recycle listing and v3 original-object
//! recovery inside an isolated `CloudSync-Acceptance-<32hex>` subfolder.
//! Never prints credentials or unrelated account/recycle items.

use serde_json::{json, Value};
use protocol_digest::Digest as _;
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wps365_sdk::{Config, WpsClient, WpsFile, WpsRecycleTarget};

fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = protocol_digest::Sha1::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = protocol_digest::Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sanitize_raw_entry(raw: &Value) -> Value {
    let Some(obj) = raw.as_object() else {
        return json!("non-object");
    };
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if matches!(
            k.as_str(),
            "creator" | "modifier" | "operator" | "user_nickname" | "nickname" | "avatar"
        ) {
            out.insert(k.clone(), json!("<redacted-principal>"));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn wait_until_absent(client: &WpsClient, group: i64, parent: i64, target_id: i64) -> bool {
    for _ in 0..20 {
        if let Ok(children) = client.list_children(group, parent) {
            if !children.iter().any(|f| f.id == target_id) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    false
}

fn wait_until_present(client: &WpsClient, group: i64, parent: i64, target_id: i64) -> Option<WpsFile> {
    for _ in 0..20 {
        if let Ok(children) = client.list_children(group, parent) {
            if let Some(found) = children.into_iter().find(|f| f.id == target_id) {
                return Some(found);
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    None
}

#[test]
#[ignore = "requires live WPS StorageConfig + DPAPI env secret"]
fn live_wps_recycle_protocol_probe() {
    let storage_path = std::env::var("CLOUDSYNC_P3_STORAGE_JSON")
        .expect("CLOUDSYNC_P3_STORAGE_JSON required");
    let raw_cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(&storage_path).expect("read StorageConfig"),
    )
    .expect("parse StorageConfig");
    let cookie_env = raw_cfg
        .pointer("/credentials/cookie")
        .and_then(Value::as_str)
        .expect("credentials.cookie env ref");
    let folders_str = raw_cfg
        .pointer("/options/folders")
        .and_then(Value::as_str)
        .expect("options.folders");
    let (group_str, container_str) = folders_str
        .split_once(':')
        .expect("group:folder in options.folders");
    let group_id: i64 = group_str.parse().expect("group_id");
    let container_id: i64 = container_str.parse().expect("container_id");

    let temp = tempfile::tempdir().expect("tempdir");
    let config = Config::wps()
        .with_cookie_env(cookie_env)
        .with_option("enable_rapid_upload", "false");
    let client = WpsClient::from_config(&config, Some(temp.path())).expect("build WpsClient");

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let probe_name = format!("CloudSync-Acceptance-{nonce}");
    let probe_folder = client
        .create_folder(group_id, container_id, &probe_name)
        .expect("create isolated acceptance folder");
    let probe_id = probe_folder.id;

    let run_result = (|| -> anyhow::Result<Value> {
        let mut tracked_ids = BTreeSet::new();

        // 1. Same-name file Generation 1 (create v1 -> update to v2 -> delete)
        let f1_v1_bytes = format!("P3 file gen1 v1 {nonce}\n").into_bytes();
        let f1_v2_bytes = format!("P3 file gen1 v2 updated payload {nonce}\n").into_bytes();
        let p_f1 = temp.path().join("f1.bin");
        std::fs::write(&p_f1, &f1_v1_bytes)?;
        let f1_created = client
            .upload_file(group_id, probe_id, "same-name.txt", &p_f1, None)?
            .expect("f1 v1 fileinfo");
        tracked_ids.insert(f1_created.id);
        std::fs::write(&p_f1, &f1_v2_bytes)?;
        let f1_updated = client
            .upload_file(group_id, probe_id, "same-name.txt", &p_f1, Some(&f1_created))?
            .expect("f1 v2 fileinfo");
        assert_eq!(f1_updated.id, f1_created.id);
        let f1_meta_before = client.observe_commit_metadata_exact(group_id, f1_updated.id)?;
        client.delete_node_once_acknowledged(group_id, f1_updated.id)?;
        assert!(wait_until_absent(&client, group_id, probe_id, f1_updated.id));

        // 2. Same-name file Generation 2 (different file_id, fver=1 -> delete)
        let f2_bytes = format!("P3 file gen2 distinct generation {nonce}\n").into_bytes();
        let p_f2 = temp.path().join("f2.bin");
        std::fs::write(&p_f2, &f2_bytes)?;
        let f2_created = client
            .upload_file(group_id, probe_id, "same-name.txt", &p_f2, None)?
            .expect("f2 v1 fileinfo");
        assert_ne!(f2_created.id, f1_updated.id);
        tracked_ids.insert(f2_created.id);
        let f2_meta_before = client.observe_commit_metadata_exact(group_id, f2_created.id)?;
        client.delete_node_once_acknowledged(group_id, f2_created.id)?;
        assert!(wait_until_absent(&client, group_id, probe_id, f2_created.id));

        // 3. Same-name directory Generation 1 + child file -> delete
        let d1 = client.create_folder(group_id, probe_id, "same-dir")?;
        tracked_ids.insert(d1.id);
        let c1_bytes = format!("P3 dir gen1 child {nonce}\n").into_bytes();
        let p_c1 = temp.path().join("c1.bin");
        std::fs::write(&p_c1, &c1_bytes)?;
        let c1 = client
            .upload_file(group_id, d1.id, "inside.txt", &p_c1, None)?
            .expect("c1 fileinfo");
        tracked_ids.insert(c1.id);
        client.delete_node_once_acknowledged(group_id, d1.id)?;
        assert!(wait_until_absent(&client, group_id, probe_id, d1.id));

        // 4. Same-name directory Generation 2 + child file -> delete
        let d2 = client.create_folder(group_id, probe_id, "same-dir")?;
        assert_ne!(d2.id, d1.id);
        tracked_ids.insert(d2.id);
        let c2_bytes = format!("P3 dir gen2 child {nonce} longer\n").into_bytes();
        let p_c2 = temp.path().join("c2.bin");
        std::fs::write(&p_c2, &c2_bytes)?;
        let c2 = client
            .upload_file(group_id, d2.id, "inside.txt", &p_c2, None)?
            .expect("c2 fileinfo");
        tracked_ids.insert(c2.id);
        client.delete_node_once_acknowledged(group_id, d2.id)?;
        assert!(wait_until_absent(&client, group_id, probe_id, d2.id));

        std::thread::sleep(Duration::from_secs(2));
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

        // 5. Scan recycles and inspect ONLY our synthetic tracked_ids
        let scan_res = client.scan_recycles(None, 100, 30, Some(now));
        let (scan_ok, expire_val, matched_entries, f1_qual, d1_qual) = match &scan_res {
            Ok(scan) => {
                let matched: Vec<Value> = scan
                    .entries
                    .iter()
                    .filter(|e| e.file_id.is_some_and(|id| tracked_ids.contains(&id)))
                    .map(|e| {
                        json!({
                            "file_id": e.file_id,
                            "group_id": e.group_id,
                            "parent_id": e.parent_id,
                            "record_id": e.record_id,
                            "name": e.name,
                            "ftype": e.ftype,
                            "version": e.version,
                            "size": e.size,
                            "sha1": e.sha1,
                            "deleted_at": e.deleted_at,
                            "remaining_days": e.remaining_days,
                            "expire_time": e.expire_time,
                            "deleted": e.deleted,
                            "expired": e.expired,
                            "duplicate": e.duplicate,
                            "raw_sanitized": sanitize_raw_entry(&e.raw),
                        })
                    })
                    .collect();

                let t_f1 = WpsRecycleTarget::new(
                    group_id,
                    f1_updated.id,
                    probe_id,
                    "same-name.txt",
                    "file",
                    f1_meta_before.version,
                    f1_v2_bytes.len() as i64,
                    Some(sha1_hex(&f1_v2_bytes)),
                )?;
                let q_f1 = match scan.find_unique_recoverable(&t_f1) {
                    Ok(e) => json!({"ok": true, "file_id": e.file_id, "version": e.version, "same_path_candidates": scan.same_path_candidate_count(group_id, probe_id, "same-name.txt")}),
                    Err(err) => json!({"ok": false, "error": err.to_string()}),
                };

                let t_d1 = WpsRecycleTarget::new(
                    group_id,
                    d1.id,
                    probe_id,
                    "same-dir",
                    "folder",
                    d1.fver.max(0),
                    d1.fsize.max(0),
                    None,
                )?;
                let q_d1 = match scan.find_unique_recoverable(&t_d1) {
                    Ok(e) => json!({"ok": true, "file_id": e.file_id, "version": e.version, "same_path_candidates": scan.same_path_candidate_count(group_id, probe_id, "same-dir")}),
                    Err(err) => json!({"ok": false, "error": err.to_string()}),
                };

                (true, scan.expire, matched, q_f1, q_d1)
            }
            Err(err) => (
                false,
                None,
                vec![json!({"scan_error": err.to_string()})],
                json!(null),
                json!(null),
            ),
        };

        // 6. Recover ONLY F1 (Gen 1, fver=2) while F2 stays in recycle bin
        let recover_f1 = match client.recover_recycle_entries_once(&[(group_id, f1_updated.id)]) {
            Ok(v) => json!({"ok": true, "response": v}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        };
        let f1_restored_listing = wait_until_present(&client, group_id, probe_id, f1_updated.id);
        let f1_post = if let Some(item) = &f1_restored_listing {
            let meta = client.observe_commit_metadata_exact(group_id, item.id)?;
            let dl = client.download_to(group_id, item.id, temp.path())?;
            let bytes = std::fs::read(dl.file.path())?;
            json!({
                "present": true,
                "id": item.id,
                "fname": item.fname,
                "fver": item.fver,
                "fsize": item.fsize,
                "fsha": item.fsha,
                "meta_version": meta.version,
                "meta_parent": meta.parent_id,
                "content_sha1": sha1_hex(&bytes),
                "content_sha256": sha256_hex(&bytes),
                "matches_gen1_v2_exact": bytes == f1_v2_bytes && item.id == f1_updated.id && item.fver == f1_meta_before.version,
            })
        } else {
            json!({"present": false})
        };

        // 7. Recover ONLY D1 (Dir Gen 1) while D2 stays in recycle bin
        let recover_d1 = match client.recover_recycle_entries_once(&[(group_id, d1.id)]) {
            Ok(v) => json!({"ok": true, "response": v}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        };
        let d1_restored_listing = wait_until_present(&client, group_id, probe_id, d1.id);
        let d1_post = if let Some(dir_item) = &d1_restored_listing {
            let children = client.list_children(group_id, dir_item.id)?;
            let child_info: Vec<Value> = children
                .iter()
                .map(|ch| {
                    let dl = client.download_to(group_id, ch.id, temp.path()).ok();
                    let sha256 = dl
                        .and_then(|d| std::fs::read(d.file.path()).ok())
                        .map(|b| sha256_hex(&b));
                    json!({
                        "id": ch.id,
                        "fname": ch.fname,
                        "fver": ch.fver,
                        "fsize": ch.fsize,
                        "fsha": ch.fsha,
                        "sha256": sha256,
                        "matches_c1_exact": ch.id == c1.id && sha256.as_deref() == Some(sha256_hex(&c1_bytes).as_str()),
                    })
                })
                .collect();
            json!({
                "present": true,
                "id": dir_item.id,
                "fname": dir_item.fname,
                "fver": dir_item.fver,
                "children": child_info,
            })
        } else {
            json!({"present": false})
        };

        // 8. Repeat restore of ALREADY-restored F1:
        // (a) Pre-flight scan qualification
        let scan_after_f1 = client.scan_recycles(None, 100, 30, Some(now))?;
        let f1_still_in_recycle = scan_after_f1
            .entries
            .iter()
            .any(|e| e.file_id == Some(f1_updated.id));
        let f2_still_in_recycle = scan_after_f1
            .entries
            .iter()
            .any(|e| e.file_id == Some(f2_created.id));
        let d2_still_in_recycle = scan_after_f1
            .entries
            .iter()
            .any(|e| e.file_id == Some(d2.id));
        // (b) Direct server call on already-restored F1
        let repeat_recover_f1_wire = match client.recover_recycle_entries_once(&[(group_id, f1_updated.id)]) {
            Ok(v) => json!({"ok": true, "response": v}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        };

        // 9. Target conflict on server: F1 ("same-name.txt") is currently active in probe_id;
        // what happens on the wire if recover_recycle_entries_once is called for F2 ("same-name.txt")?
        let conflict_recover_f2_wire = match client.recover_recycle_entries_once(&[(group_id, f2_created.id)]) {
            Ok(v) => json!({"ok": true, "response": v}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        };
        std::thread::sleep(Duration::from_secs(1));
        let after_conflict_children: Vec<Value> = client
            .list_children(group_id, probe_id)?
            .into_iter()
            .map(|item| {
                json!({
                    "id": item.id,
                    "fname": item.fname,
                    "ftype": item.ftype,
                    "fver": item.fver,
                    "fsize": item.fsize,
                    "fsha": item.fsha,
                })
            })
            .collect();

        Ok(json!({
            "probe_folder": {"name": probe_name, "group_id": group_id, "folder_id": probe_id},
            "created": {
                "f1": {"id": f1_updated.id, "fver": f1_meta_before.version, "size": f1_v2_bytes.len(), "sha1": sha1_hex(&f1_v2_bytes), "sha256": sha256_hex(&f1_v2_bytes)},
                "f2": {"id": f2_created.id, "fver": f2_meta_before.version, "size": f2_bytes.len(), "sha1": sha1_hex(&f2_bytes), "sha256": sha256_hex(&f2_bytes)},
                "d1": {"id": d1.id, "fver": d1.fver, "fsize": d1.fsize, "child_c1_id": c1.id, "child_c1_sha256": sha256_hex(&c1_bytes)},
                "d2": {"id": d2.id, "fver": d2.fver, "fsize": d2.fsize, "child_c2_id": c2.id, "child_c2_sha256": sha256_hex(&c2_bytes)},
            },
            "recycle_scan": {
                "scan_ok": scan_ok,
                "expire": expire_val,
                "matched_synthetic_entries": matched_entries,
                "f1_preflight_qualification": f1_qual,
                "d1_preflight_qualification": d1_qual,
            },
            "recover_f1": {
                "wire": recover_f1,
                "post_flight": f1_post,
            },
            "recover_d1": {
                "wire": recover_d1,
                "post_flight": d1_post,
            },
            "post_f1_recycle_presence": {
                "f1_still_in_recycle": f1_still_in_recycle,
                "f2_still_in_recycle": f2_still_in_recycle,
                "d2_still_in_recycle": d2_still_in_recycle,
            },
            "repeat_recover_f1_wire": repeat_recover_f1_wire,
            "target_conflict_f2_over_active_f1": {
                "wire": conflict_recover_f2_wire,
                "parent_listing_after": after_conflict_children,
            },
        }))
    })();

    // Always clean up isolated probe folder
    if let Ok(children) = client.list_children(group_id, probe_id) {
        for item in children {
            if item.is_folder() {
                if let Ok(sub) = client.list_children(group_id, item.id) {
                    for ch in sub {
                        let _ = client.delete_node(group_id, ch.id);
                    }
                }
            }
            let _ = client.delete_node(group_id, item.id);
        }
    }
    let _ = client.delete_node(group_id, probe_id);
    let _ = wait_until_absent(&client, group_id, container_id, probe_id);

    let summary = run_result.expect("live recycle probe succeeded");
    println!(
        "P3_RECYCLE_PROBE_JSON_BEGIN\n{}\nP3_RECYCLE_PROBE_JSON_END",
        serde_json::to_string_pretty(&summary).unwrap()
    );
}
