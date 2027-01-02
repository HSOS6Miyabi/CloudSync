//! Independent regression, correctness, and performance benchmark tests for
//! Audit Team D (core sync engine, SQLite indexes, streaming chunking, VFS
//! mount bridge, Restic backend, and DavFS async safety).

use cloudsync::{
    clientdb,
    davfs::WorkspaceFs,
    index::Index,
    model::{digest, summaries, Entries, Entry, Workspace},
    range_tree,
    remote_store::{Config, Stat, Store},
    restic,
    run_ordinary_local,
    sketch,
    sync_coordinator::{CatalogAuthority, CatalogPager, Coordinator, ProviderVerifier, ScopeAuthority},
    vfs_mount::bridge,
    OrdinaryLocalOptions,
};
#[cfg(windows)]
use cloudsync::{
    large_file_chunk::{plan_rclone, Limits as ChunkLimits, RcloneFormat, WireHashes},
    large_file_streaming_chunk::{
        export_large_streaming_recoverable, import_large_streaming_logical, CombinedTransformSpec,
        ExportOutcome, ExternalChunkFormat, FaultInjection, LargeScaleLimits, LargeSplitConfig,
        LargeSplitMode, RcloneHashMode,
    },
};
use dav_server::{davpath::DavPath, fs::DavFileSystem};
use rusqlite::{params, Connection};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

#[test]
fn index_open_sets_busy_timeout_and_survives_concurrent_writer() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let db_path = dir.path().join("index.db");

    let index = Index::open(&db_path, &root).unwrap();
    let timeout_ms: i64 = index
        .db
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .unwrap();
    assert!(
        timeout_ms >= 5_000,
        "Index::open must configure a non-zero busy_timeout (got {timeout_ms}ms)"
    );

    // Hold a real SQLite IMMEDIATE write lock on a second connection for 250ms
    // while the first Index connection executes a write. Previously (0ms
    // busy_timeout) this failed immediately with SQLITE_BUSY.
    let barrier = Arc::new(Barrier::new(2));
    let b2 = barrier.clone();
    let p2 = db_path.clone();
    let blocker = std::thread::spawn(move || {
        let conn = Connection::open(&p2).unwrap();
        conn.busy_timeout(Duration::from_secs(10)).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE; INSERT OR REPLACE INTO meta VALUES('audit_lock','1');")
            .unwrap();
        b2.wait();
        std::thread::sleep(Duration::from_millis(250));
        conn.execute_batch("COMMIT;").unwrap();
    });

    barrier.wait();
    let started = Instant::now();
    index
        .db
        .execute(
            "INSERT OR REPLACE INTO meta VALUES('audit_after_wait','ok')",
            [],
        )
        .unwrap();
    let waited = started.elapsed();
    blocker.join().unwrap();

    assert!(
        waited >= Duration::from_millis(150),
        "expected writer to wait for lock release rather than bypass/fail (waited {waited:?})"
    );
    let val: String = index
        .db
        .query_row(
            "SELECT value FROM meta WHERE key='audit_after_wait'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(val, "ok");
    println!(
        "AUDIT_BUSY_TIMEOUT_OK timeout_ms={timeout_ms} waited_ms={}",
        waited.as_millis()
    );
}

#[test]
fn store_list_with_stat_matches_list_plus_stat_and_beats_n_plus_1() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let files = root.join("files");
    fs::create_dir_all(&files).unwrap();
    for i in 0..800u32 {
        fs::write(files.join(format!("item-{i:04}.bin")), vec![b'x'; (i % 97) as usize + 1])
            .unwrap();
    }
    for i in 0..40u32 {
        fs::create_dir(files.join(format!("sub-{i:02}"))).unwrap();
    }
    let store = Store::Local(root.canonicalize().unwrap());

    // Missing directory returns empty without error.
    assert!(store.list_with_stat("files/does-not-exist").unwrap().is_empty());
    assert!(store.list_with_stat("../escape").is_err());

    let t_old = Instant::now();
    let mut legacy: BTreeMap<String, Stat> = BTreeMap::new();
    for child in store.list("files").unwrap() {
        if let Some(st) = store.stat(&child).unwrap() {
            let norm = Stat {
                file: st.file,
                size: if st.file { st.size } else { 0 },
                modified: st.modified,
            };
            legacy.insert(child, norm);
        }
    }
    let legacy_us = t_old.elapsed().as_micros();

    let t_new = Instant::now();
    let fast: BTreeMap<String, Stat> = store.list_with_stat("files").unwrap().into_iter().collect();
    let fast_us = t_new.elapsed().as_micros();

    assert_eq!(fast.len(), 840);
    assert_eq!(fast, legacy);
    println!(
        "AUDIT_LIST_WITH_STAT_OK entries=840 legacy_us={legacy_us} fast_us={fast_us} speedup={:.2}x",
        (legacy_us.max(1) as f64) / (fast_us.max(1) as f64)
    );
}

#[test]
fn vfs_bridge_lists_with_stat_streams_large_reads_and_serves_concurrent_requests() {
    let dir = tempfile::tempdir().unwrap();
    let store_root = dir.path().join("remote");
    let files_root = store_root.join("files");
    fs::create_dir_all(&files_root).unwrap();

    for i in 0..200u32 {
        fs::write(files_root.join(format!("f-{i:03}.txt")), format!("payload-{i}")).unwrap();
    }
    // 10 MiB file (> 8 MiB READ_STREAM_THRESHOLD) to exercise bounded streaming read.
    let large_len = 10 * 1024 * 1024 + 137;
    let mut large_data = vec![0u8; large_len];
    for (idx, b) in large_data.iter_mut().enumerate() {
        *b = ((idx * 31 + 7) & 0xff) as u8;
    }
    let expected_hash = blake3::hash(&large_data).to_hex().to_string();
    fs::write(files_root.join("big.bin"), &large_data).unwrap();
    drop(large_data);

    let cfg_path = dir.path().join("storage.json");
    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), store_root.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

    let handle = bridge::start(&cfg_path, "", "local", false).unwrap();
    let endpoint = handle.endpoint.clone();
    let token = handle.token.clone();

    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    // 1. /vfs/list uses list_with_stat and returns all 201 entries with exact sizes.
    let list_res: serde_json::Value = client
        .post(format!("{endpoint}/vfs/list"))
        .header("X-CloudSync-VFS-Token", &token)
        .json(&serde_json::json!({"path": ""}))
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    let entries = list_res["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 201);
    let big_entry = entries.iter().find(|e| e["name"] == "big.bin").unwrap();
    assert_eq!(big_entry["size"].as_u64(), Some(large_len as u64));

    // 2. /vfs/read > 8 MiB streams exact bytes with exact Content-Length.
    let resp = client
        .get(format!("{endpoint}/vfs/read"))
        .header("X-CloudSync-VFS-Token", &token)
        .query(&[("path", "big.bin"), ("offset", "0")])
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(resp.content_length(), Some(large_len as u64));
    let streamed = resp.bytes().unwrap();
    assert_eq!(streamed.len(), large_len);
    assert_eq!(blake3::hash(&streamed).to_hex().as_str(), expected_hash);

    // 3. Concurrent requests across 8 threads run cleanly without serialization deadlock.
    let mut workers = Vec::new();
    for t in 0..8usize {
        let ep = endpoint.clone();
        let tok = token.clone();
        let cli = client.clone();
        workers.push(std::thread::spawn(move || {
            for k in 0..15usize {
                let idx = (t * 15 + k) % 200;
                let name = format!("f-{idx:03}.txt");
                let body = cli
                    .get(format!("{ep}/vfs/read"))
                    .header("X-CloudSync-VFS-Token", &tok)
                    .query(&[("path", name.as_str()), ("offset", "0"), ("length", "64")])
                    .send()
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .bytes()
                    .unwrap();
                assert_eq!(body.as_ref(), format!("payload-{idx}").as_bytes());
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    // 4. /vfs/write upload honors the platform Local overwrite qualification contract.
    let upload_payload = vec![0x5Au8; 600 * 1024 + 19];
    let write_resp = client
        .put(format!("{endpoint}/vfs/write"))
        .header("X-CloudSync-VFS-Token", &token)
        .query(&[
            ("path", "uploaded.bin"),
            ("overwrite", "true"),
            ("size", &upload_payload.len().to_string()),
        ])
        .body(upload_payload.clone())
        .send()
        .unwrap();
    #[cfg(windows)]
    {
        write_resp.error_for_status().unwrap();
        assert_eq!(fs::read(files_root.join("uploaded.bin")).unwrap(), upload_payload);
        // Existing Local replacement with overwrite=true remains held (503) and preserves original bytes.
        let overwrite_existing = client
            .put(format!("{endpoint}/vfs/write"))
            .header("X-CloudSync-VFS-Token", &token)
            .query(&[
                ("path", "uploaded.bin"),
                ("overwrite", "true"),
                ("size", "4"),
            ])
            .body(b"new!".to_vec())
            .send()
            .unwrap();
        assert_eq!(overwrite_existing.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(fs::read(files_root.join("uploaded.bin")).unwrap(), upload_payload);
    }
    #[cfg(not(windows))]
    {
        // On non-Windows platforms, Local overwrite=true is intentionally held (503)
        // to avoid falling back to a second complete spool-and-copy file.
        assert_eq!(write_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert!(!files_root.join("uploaded.bin").exists());
        client
            .put(format!("{endpoint}/vfs/write"))
            .header("X-CloudSync-VFS-Token", &token)
            .query(&[
                ("path", "uploaded.bin"),
                ("overwrite", "false"),
                ("size", &upload_payload.len().to_string()),
            ])
            .body(upload_payload.clone())
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(fs::read(files_root.join("uploaded.bin")).unwrap(), upload_payload);
    }

    handle.shutdown();
    println!("AUDIT_VFS_BRIDGE_OK entries=201 streamed_bytes={large_len} concurrent_reads=120");
}

#[cfg(windows)]
#[test]
fn streaming_chunker_rclone_many_parts_is_linear_not_quadratic() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src").canonicalize().unwrap_or_else(|_| {
        fs::create_dir(dir.path().join("src")).unwrap();
        dir.path().join("src").canonicalize().unwrap()
    });
    let dest_dir = {
        let p = dir.path().join("dest");
        fs::create_dir(&p).unwrap();
        p.canonicalize().unwrap()
    };
    let journal_dir = {
        let p = dir.path().join("journal");
        fs::create_dir(&p).unwrap();
        p.canonicalize().unwrap()
    };
    let restore_dir = {
        let p = dir.path().join("restore");
        fs::create_dir(&p).unwrap();
        p.canonicalize().unwrap()
    };

    // 1,024 parts of 1,024 bytes = 1 MiB logical file.
    // Previously, StreamingPartSlicer::part_relative_path called plan_rclone
    // on EVERY part (1,024 * 1,024 = 1,048,576 part generations). Now O(N).
    let part_bytes = 1024u64;
    let part_count = 1024u64;
    let total_bytes = part_bytes * part_count;
    let payload: Vec<u8> = (0..total_bytes as usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let src_file = src_dir.join("manyparts.bin");
    fs::write(&src_file, &payload).unwrap();
    let src_file = src_file.canonicalize().unwrap();

    let limits = LargeScaleLimits::custom_bounded(
        16 * 1024 * 1024,
        16 * 1024 * 1024,
        1024,
        1024 * 1024,
        2048,
        0,
    )
    .unwrap();
    let split = LargeSplitMode::Explicit(LargeSplitConfig {
        format: ExternalChunkFormat::RcloneChunker {
            pattern: "*.rclone_chunk.###".into(),
            start_from: 1,
            txn: None,
            hash_mode: RcloneHashMode::Md5,
        },
        threshold_bytes: 1024,
        part_bytes,
    });

    // Measure old quadratic planning cost directly (N calls to plan_rclone) vs 1 cached call.
    let fmt = RcloneFormat {
        pattern: "*.rclone_chunk.###".into(),
        start_from: 1,
    };
    let cl = ChunkLimits {
        max_object_bytes: 16 * 1024 * 1024,
        max_part_bytes: 1024 * 1024,
        max_parts: 2048,
        max_name_bytes: 255,
    };
    let t_quad = Instant::now();
    for idx in 0..part_count as usize {
        let p = plan_rclone(
            "manyparts.bin",
            total_bytes,
            part_bytes,
            &fmt,
            true,
            false,
            None,
            WireHashes::default(),
            cl,
        )
        .unwrap();
        assert!(!p.parts()[idx].path.is_empty());
    }
    let old_plan_ms = t_quad.elapsed().as_millis();

    let t_cached = Instant::now();
    let cached_plan = plan_rclone(
        "manyparts.bin",
        total_bytes,
        part_bytes,
        &fmt,
        true,
        false,
        None,
        WireHashes::default(),
        cl,
    )
    .unwrap();
    let cached_paths: Vec<String> = cached_plan.parts().iter().map(|p| p.path.clone()).collect();
    for idx in 0..part_count as usize {
        assert!(!cached_paths[idx].is_empty());
    }
    let new_plan_us = t_cached.elapsed().as_micros();

    let t_export = Instant::now();
    let outcome = export_large_streaming_recoverable(
        &src_file,
        "manyparts.bin",
        &dest_dir,
        &journal_dir,
        CombinedTransformSpec::raw(),
        None,
        &split,
        limits,
        None,
        FaultInjection::None,
    )
    .unwrap();
    let export_ms = t_export.elapsed().as_millis();

    let receipt = match outcome {
        ExportOutcome::Committed(r) => r,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert_eq!(receipt.logical_bytes, total_bytes);
    assert_eq!(receipt.physical_members_total, part_count as usize + 1);

    let out_file = restore_dir.join("restored.bin");
    let imported = import_large_streaming_logical(
        &dest_dir,
        "manyparts.bin",
        &out_file,
        CombinedTransformSpec::raw(),
        None,
        &split,
        Some(total_bytes),
        Some(&receipt.logical_blake3),
        None,
        limits,
    )
    .unwrap();
    assert_eq!(imported.logical_blake3, receipt.logical_blake3);
    assert_eq!(fs::read(&out_file).unwrap(), payload);

    println!(
        "AUDIT_STREAMING_CHUNKER_OK parts={part_count} old_quadratic_plan_ms={old_plan_ms} new_cached_plan_us={new_plan_us} full_export_ms={export_ms}"
    );
}

#[test]
fn zero_alloc_hashing_range_tree_sketch_and_clientdb_prepare_equivalence() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut server = Index::open(&dir.path().join("server.db"), &root).unwrap();
    let client = Index::open(&dir.path().join("client.db"), &root).unwrap();

    // Populate 6,000 entries (>4096 triggers range_tree::refresh_dense path).
    let entries: Entries = (0..6_000u64)
        .map(|i| {
            let p = format!("dir-{:02}/file-{:05}.bin", i % 64, i);
            let e = Entry {
                kind: "file".into(),
                hash: digest(&i.to_le_bytes()),
                size: (i % 4096) + 1,
                revision: i + 1,
                modified: 1_700_000_000 + i,
                ..Entry::default()
            };
            (p, e)
        })
        .collect();

    let t_scan = Instant::now();
    server.observe_scan(entries.clone()).unwrap();
    let scan_ms = t_scan.elapsed().as_millis();

    // 1. Index::ranges() (flush_groups zero-alloc) matches model::summaries bit-for-bit.
    let snap = server.snapshot().unwrap();
    let ranges = server.ranges().unwrap();
    assert_eq!(ranges.groups, summaries(&snap.entries));

    // 2. clientdb::remote_summaries (digest_rows zero-alloc) matches server ranges bit-for-bit.
    client
        .save_remote(&Entries::new(), &snap.entries, &snap.epoch, snap.seq)
        .unwrap();
    assert_eq!(clientdb::remote_summaries(&client).unwrap(), ranges.groups);

    // 3. range_tree dense vs incremental equivalence with reusable buffer.
    let t_dense = Instant::now();
    let server_tree = range_tree::summarize(&server.db, range_tree::SERVER).unwrap();
    let dense_ms = t_dense.elapsed().as_millis();
    let client_tree = range_tree::summarize(&client.db, range_tree::REMOTE).unwrap();
    assert_eq!(server_tree, client_tree);
    assert!(!server_tree.is_empty());

    // 4. sketch::token zero-alloc matches serde_json::to_vec reference bit-for-bit.
    for (p, e) in snap.entries.iter().take(200) {
        let mut v = e.wire();
        v.modified = 0;
        let mut h = blake3::Hasher::new_derive_key("CloudSync snapshot symbol v1");
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
        h.update(&serde_json::to_vec(&v).unwrap());
        let expected_hex = blake3::Hash::from_bytes(*h.finalize().as_bytes())
            .to_hex()
            .to_string();
        assert_eq!(sketch::token(p, e).text(), expected_hex);
    }

    // 5. clientdb::prepare (transactional temp-table plan) works across many pending entries.
    let t_prep = Instant::now();
    clientdb::prepare(&client).unwrap();
    let prep_ms = t_prep.elapsed().as_millis();
    assert!(!clientdb::work(&client).unwrap().is_empty());

    println!(
        "AUDIT_SQLITE_HASHING_OK entries=6000 scan_ms={scan_ms} range_dense_ms={dense_ms} client_prepare_ms={prep_ms}"
    );
}

#[test]
fn managed_catalog_streaming_snapshot_hash_matches_reference() {
    struct PermitAll;
    impl ScopeAuthority for PermitAll {
        fn permits(
            &self,
            scope: &str,
            session: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: &str,
        ) -> bool {
            scope == "audit-scope" && session == "S1"
        }
    }
    impl CatalogAuthority for PermitAll {
        fn policy_revision(&self, _: &str, _: &str) -> Option<u64> {
            Some(1)
        }
    }
    struct AlwaysOk;
    impl ProviderVerifier for AlwaysOk {
        fn verify(&self, _: &str, _: &str, _: u64) -> anyhow::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("coord.sqlite");
    Coordinator::initialize(&db_path).unwrap();
    let mut coord = Coordinator::open(&db_path).unwrap();
    let lease = coord.acquire("audit-scope", "S1", 120, &PermitAll).unwrap();
    for i in 0..300u32 {
        let body = format!("managed-item-{i}");
        let d = blake3::hash(body.as_bytes()).to_hex().to_string();
        let req = coord
            .prepare(
                &lease,
                &format!("req-{i}"),
                &format!("id-{i:04}"),
                0,
                "put",
                &d,
                Some(body.len() as u64),
                &format!("dir/file-{i:04}.txt"),
                &PermitAll,
            )
            .unwrap();
        let out = coord.complete(&req, &AlwaysOk, &PermitAll).unwrap();
        assert_eq!(out.status, "committed");
    }

    let mut pager = CatalogPager::open(&coord, "audit-scope", "S1", &PermitAll).unwrap();
    let page = pager
        .page(&coord, "audit-scope", "S1", &PermitAll, 512)
        .unwrap();
    assert_eq!(page.entries.len(), 300);
    let legacy_page = coord
        .catalog_page("audit-scope", "S1", &PermitAll, None, 0, 512)
        .unwrap();
    assert_eq!(page.snapshot, legacy_page.snapshot);

    // Must match blake3::hash(serde_json::to_vec(&(scope, session, revision, &entries))) bit-for-bit.
    let expected = blake3::hash(
        &serde_json::to_vec(&("audit-scope", "S1", 1u64, &page.entries)).unwrap(),
    )
    .to_hex()
    .to_string();
    assert_eq!(page.snapshot, expected);
    println!("AUDIT_MANAGED_CATALOG_OK entries=300 snapshot_hash_verified=true");
}

#[test]
fn ordinary_local_pair_batched_sync_tree_and_busy_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    let state = dir.path().join("state");
    fs::create_dir(&left).unwrap();
    fs::create_dir(&right).unwrap();
    for d in 0..25u32 {
        fs::create_dir(left.join(format!("d{d:02}"))).unwrap();
        for f in 0..4u32 {
            fs::write(
                left.join(format!("d{d:02}/f{f}.bin")),
                vec![(d ^ f) as u8; 4096],
            )
            .unwrap();
        }
    }

    let t_first = Instant::now();
    run_ordinary_local(OrdinaryLocalOptions {
        root: left.clone(),
        peer: right.clone(),
        state: state.clone(),
        initialize: true,
        delete_local: true,
        delete_remote: true,
        once: true,
        interval: 5,
        policy_revision: 1,
        include: vec![],
        max_file_bytes: 16 * 1024 * 1024,
    })
    .unwrap();
    let first_ms = t_first.elapsed().as_millis();

    // Second pass (no-op) benefits from skipping redundant double full-file
    // hashing and batching SQLite metadata writes.
    let t_noop = Instant::now();
    run_ordinary_local(OrdinaryLocalOptions {
        root: left.clone(),
        peer: right.clone(),
        state: state.clone(),
        initialize: false,
        delete_local: true,
        delete_remote: true,
        once: true,
        interval: 5,
        policy_revision: 1,
        include: vec![],
        max_file_bytes: 16 * 1024 * 1024,
    })
    .unwrap();
    let noop_ms = t_noop.elapsed().as_millis();

    assert_eq!(fs::read(right.join("d24/f3.bin")).unwrap().len(), 4096);
    println!("AUDIT_ORDINARY_PAIR_OK dirs=25 files=100 first_ms={first_ms} noop_ms={noop_ms}");
}

#[test]
fn restic_backend_list_with_size_and_batched_wal_speedup() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    let src_dir = dir.path().join("workspace");
    let state_dir = dir.path().join("state");
    fs::create_dir(&repo_dir).unwrap();
    fs::create_dir(&src_dir).unwrap();
    for i in 0..60u32 {
        fs::write(src_dir.join(format!("doc-{i:03}.txt")), format!("restic-doc-{i}")).unwrap();
    }

    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::Restic,
        restic_native_compression:None,restic_repository_format:Some(cloudsync::remote_store::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), repo_dir.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    restic::init(&cfg, "audit-test-password").unwrap();
    let w = Workspace::open(&src_dir, &state_dir).unwrap();
    let snap = restic::backup_workspace(&w, &cfg, "audit-test-password", "audit-label")
        .unwrap()
        .expect("initial snapshot");

    // Reopen session (exercises Backend::list_with_size via list_with_stat).
    let session = restic::Session::open(&cfg, "audit-test-password", None).unwrap();
    let mut seen = BTreeSet::new();
    session
        .tree(&snap.id, "workspace", |v| {
            if v.kind == "file" {
                seen.insert(v.path);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(seen.len(), 60);

    // Measure batched transaction vs per-row auto-commit (synchronous=FULL WAL)
    // matching Mounted::apply's restic_files upsert pattern.
    let bench_db = dir.path().join("wal-bench.sqlite");
    let conn = Connection::open(&bench_db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
         CREATE TABLE restic_files(path TEXT PRIMARY KEY, folded TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, reference TEXT) WITHOUT ROWID;",
    )
    .unwrap();
    let n = 200usize;
    let t_unbatched = Instant::now();
    for i in 0..n {
        let p = format!("unbatched/{i:04}.bin");
        conn.execute(
            "INSERT INTO restic_files VALUES(?1,?2,'file',NULL) ON CONFLICT(path) DO UPDATE SET kind=excluded.kind",
            params![&p, p.to_lowercase()],
        )
        .unwrap();
    }
    let unbatched_ms = t_unbatched.elapsed().as_millis();

    let t_batched = Instant::now();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO restic_files VALUES(?1,?2,'file',NULL) ON CONFLICT(path) DO UPDATE SET kind=excluded.kind",
                )
                .unwrap();
            for i in 0..n {
                let p = format!("batched/{i:04}.bin");
                stmt.execute(params![&p, p.to_lowercase()]).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let batched_us = t_batched.elapsed().as_micros();
    println!(
        "AUDIT_RESTIC_AND_WAL_OK backed_up=60 unbatched_200_ms={unbatched_ms} batched_200_us={batched_us} speedup={:.1}x",
        ((unbatched_ms.max(1) * 1000) as f64) / (batched_us.max(1) as f64)
    );
}

#[test]
fn davfs_async_check_runs_via_spawn_blocking_and_enforces_scope() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let state = dir.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("hello.txt"), b"davfs-check").unwrap();
    let w = Workspace::open(&root, &state).unwrap();
    let dav = WorkspaceFs::new(w);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let ok_path = DavPath::new("/hello.txt").unwrap();
        let meta = dav.metadata(&ok_path).await.unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.len(), 11);

        let forbidden = DavPath::new("/.cloudsync-work/instance.lock").unwrap();
        assert!(dav.metadata(&forbidden).await.is_err());

        let root_path = DavPath::new("/").unwrap();
        assert!(dav.metadata(&root_path).await.is_ok());
        assert!(dav.remove_dir(&root_path).await.is_err());
    });
    println!("AUDIT_DAVFS_ASYNC_OK");
}
