//! Synthetic 512 MiB ordinary custom-endpoint replacement. No real provider.
use super::*;
use anyhow::{ensure, Context, Result};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
const BIG: usize = 512 * 1024 * 1024;
const SAMPLE_MIN: u64 = 16 * 1024 * 1024;
fn bytes(label: &[u8]) -> Vec<u8> {
    let mut result = vec![0; BIG];
    blake3::Hasher::new().update(label).finalize_xof().fill(&mut result);
    result
}
fn digest(path: &Path) -> Result<(u64, String, String)> {
    let mut file = File::open(path)?;
    let id = cloudsync_transfer_io::source::full_file_identity_handle(&file)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0; 1024 * 1024];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        count += n as u64;
        h.update(&buf[..n]);
    }
    Ok((count, h.finalize().to_hex().to_string(), id))
}
fn find_named(root: &Path, name: &str) -> Result<PathBuf> {
    let paths: Vec<_> = walkdir::WalkDir::new(root).follow_links(false).into_iter()
        .filter_map(|v| v.ok()).filter(|e| e.file_type().is_file() && e.file_name() == name)
        .map(|e| e.into_path()).collect();
    ensure!(paths.len() == 1, "expected single owned file {name:?}, found {}", paths.len());
    Ok(paths[0].clone())
}
fn readonly(path: &Path) -> Result<rusqlite::Connection> {
    Ok(rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?)
}
#[derive(Default)]
struct Samples { polls: usize, max_payload_leaves: usize, max_total_bytes: u64, saw_bound: bool, saw_partial_stage: bool, paths: BTreeSet<String>, partial_bound_ids: BTreeSet<String> }
#[test]
#[ignore = "explicit owned 512 MiB custom nonexact native replacement; run separately"]
fn custom_nonexact_wps_512mib_replacement_single_final_inode() -> Result<()> {
    let mock = MockWps::start();
    let old = bytes(b"owned wps original 512 MiB");
    let old_b3 = blake3::hash(&old).to_hex().to_string();
    let id = mock.add_file(0, "custom-512.bin", &old);
    // Memoize fixture-side metadata hash only for each immutable version.
    let old_sha = sha1_hex(&old);
    { let mut s = lock(&mock.state); let n = s.nodes.get_mut(&id).unwrap(); n.fixed_metadata_sha1 = Some((n.fver,old_sha)); }
    drop(old);
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("workspace");
    let state = temp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;
    let family = cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp)?;
    let mut cfg = config(&mock, false);
    cfg.options.insert("delete_remote".into(), "false".into());
    cfg.options.insert("delete_local".into(), "false".into());
    ensure!(["drive_base", "account_base", "plus_base"].iter().all(|key| cfg.options.get(*key) == Some(&mock.url())), "fixture endpoint mismatch");
    let ordinary = WpsClient::from_config(&cfg, None)?;
    assert!(!ordinary.exact_download_supported(), "ordinary configured loopback must remain nonexact");
    drop(ordinary);
    let mut sync = WpsSync::open_test_registered(&temp, &family, &root, &state, &cfg)?;
    sync.sync(true)?;
    let active = root.join("Team").join("custom-512.bin");
    let (old_len, old_hash, old_id) = digest(&active)?;
    assert_eq!((old_len, old_hash.as_str()), (BIG as u64, old_b3.as_str()));
    let new = bytes(b"owned wps revised 512 MiB");
    let new_b3 = blake3::hash(&new).to_hex().to_string();
    let new_sha = sha1_hex(&new);
    let revision = mock.fixture_update(id, &new);
    { let mut s = lock(&mock.state); let n = s.nodes.get_mut(&id).unwrap(); n.fixed_metadata_sha1 = Some((n.fver,new_sha)); }
    drop(new);
    let state_db = find_named(temp.path(), "state.db")?;
    let before = mock.blob_body_downloads();
    mock.set_blob_response_delay(400);
    mock.set_blob_body_pace(5);
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let tree = temp.path().to_path_buf();
    let sampled_db = state_db.clone();
    let monitor = thread::spawn(move || -> Samples {
        let mut result = Samples::default();
        while !worker_stop.load(Ordering::Acquire) {
            result.polls += 1;
            let mut payloads = 0usize;
            let mut total = 0u64;
            for e in walkdir::WalkDir::new(&tree).follow_links(false).into_iter().filter_map(|v| v.ok()) {
                if !e.file_type().is_file() { continue; }
                if let Ok(m) = fs::symlink_metadata(e.path()) {
                    if m.len() >= SAMPLE_MIN {
                        payloads += 1;
                        total += m.len();
                        result.paths.insert(e.path().strip_prefix(&tree).unwrap_or(e.path()).to_string_lossy().into_owned());
                    }
                }
            }
            result.max_payload_leaves = result.max_payload_leaves.max(payloads);
            result.max_total_bytes = result.max_total_bytes.max(total);
            if let Ok(db) = readonly(&sampled_db) {
                let found: rusqlite::Result<(Vec<u8>,Vec<u8>)> = db.query_row("SELECT reserved,bound FROM native_replacement_intent WHERE target='Team/custom-512.bin' AND phase=-1 AND bound IS NOT NULL", [], |r| Ok((r.get(0)?,r.get(1)?)));
                if let Ok((reserved,bound))=found {
                    if let (Ok(r),Ok(b))=(serde_json::from_slice::<Value>(&reserved),serde_json::from_slice::<Value>(&bound)) {
                        if let (Some(leaf),Some(physical))=(r["stage_leaf"].as_str(),b["physical"].as_str()) {
                            result.saw_bound=true;
                            // Match the actual journal-reserved leaf to its known owned target parent.
                            // Do not open the Exclusive stage merely to sample (that could interfere).
                            if leaf.starts_with(".cloudsync-localapply-stage-") && leaf.ends_with(".tmp") && !leaf.contains(['/', '\\']) {
                                let stage=tree.join("workspace").join("Team").join(leaf);
                                if let Ok(m)=fs::symlink_metadata(stage) {
                                    if m.is_file() && m.len()>0 && m.len()<BIG as u64 {
                                        result.saw_partial_stage=true;
                                        result.partial_bound_ids.insert(physical.to_owned());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        result
    });
    let outcome = sync.sync(true);
    stop.store(true, Ordering::Release);
    let sample = monitor.join().map_err(|_| anyhow::anyhow!("owned monitor panicked"))?;
    eprintln!("WPS_CUSTOM_512_SAMPLES polls={} leaves={} bytes={} saw_bound={} saw_partial={} paths={:?}",sample.polls,sample.max_payload_leaves,sample.max_total_bytes,sample.saw_bound,sample.saw_partial_stage,sample.paths);
    outcome?;
    assert!(sample.polls >= 20 && sample.saw_bound && sample.saw_partial_stage, "sampling did not observe active physical final stage");
    assert_eq!(sample.max_payload_leaves, 2, "old and one new payload only");
    assert!(sample.max_total_bytes <= 2 * BIG as u64, "extra full-size disk payload observed");
    assert_eq!(mock.blob_body_downloads() - before, 1, "replacement should consume one complete body");
    let db = readonly(&state_db)?;
    let (phase, bound, intent, receipt, projection): (i64,Vec<u8>,Vec<u8>,Vec<u8>,String) = db.query_row(
        "SELECT phase,bound,raw,receipt,projection FROM native_replacement_intent WHERE target='Team/custom-512.bin'", [],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    assert_eq!(phase,8,"native receipt must be projected");
    assert!(!projection.is_empty());
    let bound: Value = serde_json::from_slice(&bound)?;
    let intent: Value = serde_json::from_slice(&intent)?;
    let receipt: Value = serde_json::from_slice(&receipt)?;
    let bound_id = bound["physical"].as_str().context("missing bound physical identity")?;
    assert_eq!(sample.partial_bound_ids, BTreeSet::from([bound_id.to_owned()]), "partial stage sample must bind the exact published native ID");
    let (new_len,new_hash,new_id) = digest(&active)?;
    assert_eq!((new_len,new_hash.as_str(),new_id.as_str()),(BIG as u64,new_b3.as_str(),bound_id));
    assert_eq!(receipt["new_visible"]["full_id"].as_str(),Some(bound_id));
    assert_eq!(receipt["old_archived"]["full_id"].as_str(),Some(old_id.as_str()));
    let archive_leaf = receipt["old_history_leaf"].as_str().context("archive leaf")?;
    let archive = find_named(temp.path(),archive_leaf)?;
    assert_eq!(digest(&archive)?, (BIG as u64,old_b3.clone(),old_id.clone()));
    let stage_leaf = intent["stage_leaf"].as_str().context("stage leaf")?;
    assert!(!walkdir::WalkDir::new(temp.path()).into_iter().filter_map(|e|e.ok()).any(|e|e.file_name()==stage_leaf), "staging path must move away");
    let index = readonly(&state.join("wps-sync.db"))?;
    let raw: String = index.query_row("SELECT data FROM wps_base WHERE path='Team/custom-512.bin'", [], |r|r.get(0))?;
    let base: Value = serde_json::from_str(&raw)?;
    assert_eq!(base["fver"].as_i64(),Some(revision));
    assert_eq!(base["hash"].as_str(),Some(new_b3.as_str()));
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    eprintln!("WPS_CUSTOM_512 PASS final_native={} old_native={} final_bytes={} old_bytes={} receipt_phase={}",new_id,old_id,new_len,old_len,phase);
    Ok(())
}

/// A known corrupt new payload must not replace an ordinary existing inode.
#[test]
fn custom_nonexact_wps_existing_bad_sha_preserves_old_inode_and_baseline() -> Result<()> {
    let mock=MockWps::start();
    let id=mock.add_file(0,"custom-bad-sha.bin",&data(71,1024*1024));
    let temp=tempfile::tempdir()?;
    let root=temp.path().join("workspace");
    let state=temp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state)?;
    let family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp)?;
    let cfg=config(&mock,false);
    assert!(!WpsClient::from_config(&cfg,None)?.exact_download_supported());
    let mut sync=WpsSync::open_test_registered(&temp,&family,&root,&state,&cfg)?;
    sync.sync(true)?;
    let active=root.join("Team").join("custom-bad-sha.bin");
    let old=digest(&active)?;
    let index_path=state.join("wps-sync.db");
    let raw=||->Result<String>{Ok(readonly(&index_path)?.query_row("SELECT data FROM wps_base WHERE path='Team/custom-bad-sha.bin'",[],|r|r.get(0))?)};
    let before=raw()?;
    mock.fixture_update(id,&data(72,2*1024*1024));
    let blob_before=mock.blob_body_downloads();
    mock.set_blob_behavior(false,false,true);
    let error=sync.sync(true).expect_err("corrupt replacement must be rejected");
    eprintln!("WPS_CUSTOM_BASHA error={error:#}");
    assert!(mock.blob_body_downloads()>blob_before,"must reach actual corrupt-body gate");
    assert_eq!(digest(&active)?,old,"corrupt replacement changed old file identity/content");
    assert_eq!(raw()?,before,"corrupt replacement projected a false baseline");
    let db=readonly(&find_named(temp.path(),"state.db")?)?;
    let committed:i64=db.query_row("SELECT COUNT(*) FROM native_replacement_intent WHERE target='Team/custom-bad-sha.bin' AND phase>=7",[],|r|r.get(0))?;
    assert_eq!(committed,0,"corrupt payload cannot have a positive native receipt");
    Ok(())
}
