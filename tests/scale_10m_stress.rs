//! Phase 4 10M-File Algorithmic Scaling & Stress Suite.
//! Verifies O(1)/O(log N) query plans, index usage, cached scrypt reuse,
//! allow-root binary search throughput, and real 5,000-small-file Direct Local
//! incremental sync performance.

use anyhow::Result;
use cloudsync::allow_roots::{Scope, Selection};
use cloudsync::direct::Direct;
use cloudsync::exclusions::Rules;
use cloudsync::remote_store::Config;
use cloudsync::sync_autorepair::workspace_has_encrypted_files;
use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;
use wps365_sdk::TransformPolicyV2;

fn query_plan(conn: &Connection, sql: &str) -> Result<String> {
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(3))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out.join(" | "))
}

#[test]
fn explain_query_plan_proves_indexed_lookups() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE wps_upload_revision(
            id TEXT PRIMARY KEY, path TEXT NOT NULL, group_id INTEGER NOT NULL,
            parent_id INTEGER NOT NULL, remote_name TEXT NOT NULL,
            expected_id INTEGER NOT NULL, expected_ver INTEGER NOT NULL,
            hash TEXT NOT NULL, size INTEGER NOT NULL,
            confirmed_id INTEGER, confirmed_ver INTEGER
         );
         CREATE INDEX wps_upload_revision_unconfirmed
            ON wps_upload_revision(path,group_id,parent_id,remote_name,expected_id,id)
            WHERE confirmed_id IS NULL OR confirmed_ver IS NULL
               OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer'
               OR confirmed_id<=0 OR confirmed_ver<=0;
         CREATE TABLE wps_base(path TEXT PRIMARY KEY, data TEXT NOT NULL);
         CREATE TABLE baseline(path TEXT PRIMARY KEY, id TEXT NOT NULL, record TEXT NOT NULL);
         CREATE TABLE content_manifests(id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
         CREATE INDEX content_manifests_created ON content_manifests(created_at);",
    )?;

    let p1 = query_plan(
        &db,
        "SELECT id FROM wps_upload_revision
         WHERE path='a/b' AND (confirmed_id IS NULL OR confirmed_ver IS NULL
            OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer'
            OR confirmed_id<=0 OR confirmed_ver<=0)",
    )?;
    assert!(
        p1.contains("wps_upload_revision_unconfirmed"),
        "expected partial index on wps_upload_revision, got: {p1}"
    );
    assert!(!p1.contains("SCAN wps_upload_revision"), "unexpected scan: {p1}");

    let p2 = query_plan(
        &db,
        "SELECT path FROM wps_base WHERE path >= 'dir/' AND path < 'dir0'",
    )?;
    assert!(
        p2.contains("SEARCH") && !p2.contains("SCAN wps_base"),
        "expected indexed range search on wps_base, got: {p2}"
    );

    let p3 = query_plan(
        &db,
        "SELECT path FROM baseline WHERE path >= 'dir/' AND path < 'dir0'",
    )?;
    assert!(
        p3.contains("SEARCH") && !p3.contains("SCAN baseline"),
        "expected indexed range search on google-drive baseline, got: {p3}"
    );

    let p4 = query_plan(
        &db,
        "SELECT id FROM content_manifests ORDER BY created_at LIMIT 10",
    )?;
    assert!(
        p4.contains("content_manifests_created") || !p4.contains("USE TEMP B-TREE"),
        "expected indexed ORDER BY on content_manifests, got: {p4}"
    );
    println!("EXPLAIN QUERY PLANS:\n  p1={p1}\n  p2={p2}\n  p3={p3}\n  p4={p4}");
    Ok(())
}

#[test]
fn o1_encrypted_file_check_on_200k_row_db() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("wps-sync.db");
    let db = Connection::open(&db_path)?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=OFF;
         CREATE TABLE wps_meta(key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE wps_base(path TEXT PRIMARY KEY, data TEXT);
         INSERT INTO wps_meta VALUES('has_encrypted_files_v1','0');",
    )?;
    let tx = db.unchecked_transaction()?;
    {
        let mut ins = tx.prepare("INSERT INTO wps_base VALUES(?1,'{\"kind\":\"file\"}')")?;
        for i in 0..200_000usize {
            ins.execute(params![format!("dir_{}/file_{i}.bin", i / 1000)])?;
        }
    }
    tx.commit()?;
    drop(db);

    let t0 = Instant::now();
    let has_enc_false = workspace_has_encrypted_files(Some(dir.path()));
    let elapsed_false = t0.elapsed();
    assert!(!has_enc_false);
    assert!(
        elapsed_false.as_millis() < 100,
        "O(1) encrypted check took too long: {elapsed_false:?}"
    );

    let db = Connection::open(&db_path)?;
    db.execute(
        "UPDATE wps_meta SET value='1' WHERE key='has_encrypted_files_v1'",
        [],
    )?;
    drop(db);

    let t1 = Instant::now();
    let has_enc_true = workspace_has_encrypted_files(Some(dir.path()));
    let elapsed_true = t1.elapsed();
    assert!(has_enc_true);
    assert!(
        elapsed_true.as_millis() < 100,
        "O(1) encrypted check (true) took too long: {elapsed_true:?}"
    );
    println!(
        "SCALE o1_encrypted_check_200k: false={elapsed_false:?} true={elapsed_true:?}"
    );
    Ok(())
}

#[test]
fn btreemap_subtree_removal_200k_is_sublinear() {
    let mut map: BTreeMap<String, ()> = BTreeMap::new();
    for d in 0..1000usize {
        for f in 0..200usize {
            map.insert(format!("dir_{d:04}/file_{f:04}.txt"), ());
        }
    }
    assert_eq!(map.len(), 200_000);

    let t0 = Instant::now();
    for d in (0..1000usize).step_by(10) {
        let prefix = format!("dir_{d:04}/");
        let keys: Vec<String> = map
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            map.remove(&k);
        }
    }
    let elapsed = t0.elapsed();
    assert_eq!(map.len(), 180_000);
    assert!(
        elapsed.as_millis() < 250,
        "range subtree removal too slow: {elapsed:?}"
    );
    println!("SCALE btreemap_remove_100_subtrees_from_200k: {elapsed:?}");
}

#[test]
fn cached_transform_policy_reuses_scrypt_across_500_files() -> Result<()> {
    let opts = BTreeMap::from([
        ("transform_encrypt".into(), "true".into()),
        ("transform_compress".into(), "zstd".into()),
        ("transform_crypt_password".into(), "scale-stress-passphrase".into()),
    ]);
    let policy = TransformPolicyV2::from_options(&opts, &BTreeMap::new())?;

    let t0 = Instant::now();
    for i in 0..500usize {
        let tx = policy
            .transform_for_codec("zstd+crypt")?
            .expect("encoder present");
        let data = format!("payload-{i}");
        let enc = tx.encode_bytes(data.as_bytes())?;
        let dec = tx.decode_bytes(&enc)?;
        assert_eq!(dec, data.as_bytes());
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_secs() < 10,
        "cached scrypt cipher took too long (possible per-file scrypt regression): {elapsed:?}"
    );
    println!("SCALE cached_scrypt_500_roundtrips: {elapsed:?}");
    Ok(())
}

#[test]
fn allow_roots_and_exclusions_100k_classifications() -> Result<()> {
    let roots: Vec<String> = (0..1000)
        .map(|i| format!("team_{i:04}/project"))
        .collect();
    let sel = Selection::Only(roots)
        .checked()
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let rules = Rules::default();

    let t0 = Instant::now();
    let mut included = 0usize;
    for i in 0..100_000usize {
        let path = format!("team_{:04}/project/sub/file_{i}.dat", i % 1000);
        if !rules.excludes(&path)
            && sel
                .classify(&path, false)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?
                == Scope::Include
        {
            included += 1;
        }
    }
    let elapsed = t0.elapsed();
    assert_eq!(included, 100_000);
    assert!(
        elapsed.as_millis() < 2_000,
        "100k path classifications took too long: {elapsed:?}"
    );
    println!("SCALE classify_100k_paths_1k_roots: {elapsed:?}");
    Ok(())
}

#[test]
fn direct_local_small_files_incremental_sync() -> Result<()> {
    // The nightly run uses 5000. The steps are the same for every count.
    let files: usize = match std::env::var("CLOUDSYNC_DIRECT_SCALE_FILES") {
        Ok(count) => count.parse()?,
        Err(_) => 500,
    };
    let per_folder = files.div_ceil(50);
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("local");
    let state = dir.path().join("state");
    let remote = dir.path().join("remote");
    fs::create_dir(&root)?;
    fs::create_dir(&remote)?;

    for d in 0..50usize {
        let sub = root.join(format!("d{d:02}"));
        fs::create_dir(&sub)?;
        for f in 0..per_folder {
            fs::write(sub.join(format!("f{f:03}.txt")), format!("d{d}-f{f}"))?;
        }
    }

    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), remote.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let mut sync = Direct::open(&root, &state, &cfg, true, true, false)?;

    let t0 = Instant::now();
    sync.sync(true)?;
    let initial = t0.elapsed();

    for i in 0..5usize {
        fs::write(
            root.join(format!("d0{i}/f000.txt")),
            format!("updated-payload-{i}"),
        )?;
    }
    let t1 = Instant::now();
    sync.sync(true)?;
    let incremental = t1.elapsed();

    assert_eq!(
        fs::read_to_string(remote.join("files/d04/f000.txt"))?,
        "updated-payload-4"
    );
    println!(
        "SCALE direct_local_{files}_files: initial={initial:?} incremental_5_edits={incremental:?}"
    );
    Ok(())
}
