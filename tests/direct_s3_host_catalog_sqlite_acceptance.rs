//! Real-disk SQLite durable owner / catalog CAS acceptance suite (R3-9).
//!
//! Uses ONLY real on-disk SQLite files (WAL and DELETE modes, `synchronous=FULL`),
//! real OS threads for concurrent contention, real uncheckpointed WAL crash
//! reopening, real SQL tampering/drift checks, and a real loopback HTTP S3 head
//! server (`axum` + `reqwest`) for end-to-end `RemoteHeadEvidence` CAS + read-only
//! reconciliation. Never uses in-memory SQLite mocks.

use anyhow::{Context, Result, ensure};
use cloudsync::direct_s3_host_catalog_contract::{
    Catalog, CatalogCandidate, CatalogHold, FreshSplit, HeadDomain, HoldDisposition, HoldKind,
    HostSnapshot, ObservedSplitHead, PolicyRecipeBinding, RemoteHeadEvidence, UpdateSplit,
    extract_hold,
};
use cloudsync::direct_s3_host_catalog_sqlite::{
    EvidenceKind, JournalMode, ReconcileOutcome, RemoteObservation, Review, StoreConfig, begin,
    begin_update, checkpoint_wal, initialize, initialize_v1_compat, inspect_catalog_generation,
    inspect_committed, inspect_current_catalog, inspect_evidence_index, inspect_pending,
    inspect_pending_cold, migrate_v1_to_v2, open_existing_writer, open_readonly,
    open_reconcile_readonly, open_writer, reconcile_readonly, record_hold, settle, settle_update,
    settle_with_remote_evidence,
};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

fn h(c: char) -> String {
    c.to_string().repeat(64)
}

fn hex_digest(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

fn make_owner() -> HostSnapshot {
    HostSnapshot {
        binding_digest: h('a'),
        destination_digest: h('b'),
        root_identity_digest: h('c'),
        state_identity_digest: h('d'),
        owner_record_digest: h('e'),
        index_epoch_digest: h('f'),
        repo_id: h('1'),
        qualification_digest: h('2'),
        operator_root: "/r3-9-owned-s3-prefix/".into(),
        selection_revision: 10,
        policy_revision: 20,
        split_revision: 30,
    }
}

fn make_recipe(tag: char) -> PolicyRecipeBinding {
    PolicyRecipeBinding {
        domain: HeadDomain::DataSplit,
        selection_digest: h(tag),
        policy_digest: h('b'),
        recipe_digest: h('c'),
    }
}

fn make_fresh(path: &str, id_ch: char, src_ch: char, logical_bytes: u64) -> FreshSplit {
    FreshSplit {
        path: path.into(),
        logical_id: h(id_ch),
        source_identity_digest: h(src_ch),
        logical_digest: hex_digest(format!("logical:{path}:{src_ch}").as_bytes()),
        logical_bytes,
        prepared_manifest_digest: hex_digest(format!("manifest:{path}:{src_ch}:1").as_bytes()),
        prepared_head_digest: hex_digest(format!("head:{path}:{src_ch}:1").as_bytes()),
    }
}

fn make_observed_fresh(
    host: &HostSnapshot,
    fresh: &FreshSplit,
    etag: &str,
) -> Result<ObservedSplitHead> {
    Ok(ObservedSplitHead {
        key: host.split_head_key(&fresh.logical_id)?,
        generation: 1,
        path: fresh.path.clone(),
        logical_id: fresh.logical_id.clone(),
        source_identity_digest: fresh.source_identity_digest.clone(),
        logical_digest: fresh.logical_digest.clone(),
        logical_bytes: fresh.logical_bytes,
        manifest_digest: fresh.prepared_manifest_digest.clone(),
        head_digest: fresh.prepared_head_digest.clone(),
        etag: etag.into(),
        policy_revision: host.policy_revision,
        split_revision: host.split_revision,
    })
}

fn make_update(
    prior_head: ObservedSplitHead,
    new_src_ch: char,
    logical_bytes: u64,
    recipe: PolicyRecipeBinding,
) -> UpdateSplit {
    let next_gen = prior_head.generation + 1;
    let path = prior_head.path.clone();
    UpdateSplit {
        path: path.clone(),
        logical_id: prior_head.logical_id.clone(),
        source_identity_digest: h(new_src_ch),
        logical_digest: hex_digest(format!("logical:{path}:{new_src_ch}:{next_gen}").as_bytes()),
        logical_bytes,
        prepared_manifest_digest: hex_digest(
            format!("manifest:{path}:{new_src_ch}:{next_gen}").as_bytes(),
        ),
        prepared_head_digest: hex_digest(
            format!("head:{path}:{new_src_ch}:{next_gen}").as_bytes(),
        ),
        prior_head,
        recipe,
    }
}

fn make_observed_update(
    host: &HostSnapshot,
    upd: &UpdateSplit,
    etag: &str,
) -> Result<ObservedSplitHead> {
    Ok(ObservedSplitHead {
        key: host.split_head_key(&upd.logical_id)?,
        generation: upd.next_generation()?,
        path: upd.path.clone(),
        logical_id: upd.logical_id.clone(),
        source_identity_digest: upd.source_identity_digest.clone(),
        logical_digest: upd.logical_digest.clone(),
        logical_bytes: upd.logical_bytes,
        manifest_digest: upd.prepared_manifest_digest.clone(),
        head_digest: upd.prepared_head_digest.clone(),
        etag: etag.into(),
        policy_revision: host.policy_revision,
        split_revision: host.split_revision,
    })
}

fn assert_hold_kind(err: &anyhow::Error, expected_kind: HoldKind) {
    let hold = extract_hold(err).unwrap_or_else(|| {
        panic!("expected typed CatalogHold({expected_kind:?}), got untyped error: {err:#}")
    });
    assert_eq!(
        hold.kind, expected_kind,
        "unexpected HoldKind: got {hold:?}, expected {expected_kind:?}"
    );
}

fn assert_no_replay_hold(err: &anyhow::Error, expected_kind: HoldKind) {
    let hold = extract_hold(err).unwrap_or_else(|| {
        panic!("expected typed CatalogHold({expected_kind:?}), got untyped error: {err:#}")
    });
    assert_eq!(hold.kind, expected_kind, "got {hold:?}");
    assert_eq!(
        hold.disposition,
        HoldDisposition::HoldNoReplay,
        "expected HoldNoReplay disposition, got {hold:?}"
    );
}

fn file_bytes_and_sidecars(path: &Path) -> Result<(Vec<u8>, Vec<(String, bool)>)> {
    let main_bytes = fs::read(path)?;
    let mut sides = Vec::new();
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = PathBuf::from(format!("{}{suffix}", path.display()));
        sides.push((suffix.to_owned(), p.try_exists()?));
    }
    Ok((main_bytes, sides))
}

#[test]
fn real_disk_sqlite_two_generations_fresh_and_update_single_tx_cas_with_history_and_evidence()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("direct-s3-catalog-wal.sqlite");
    let host = make_owner();

    // 1. Initialize dedicated Direct S3 WAL catalog on real disk.
    let mut db = open_writer(&db_path, StoreConfig::default())?;
    let gen0 = initialize(&mut db, &host)?;
    assert_eq!(gen0.generation(), 0);
    assert!(gen0.rows().is_empty());

    // Verify dedicated namespace: exact 5 cs_s3_* tables, zero WPS or ordinary Direct tables.
    let tables: Vec<String> = {
        let mut s = db.prepare("SELECT name FROM main.sqlite_master ORDER BY name")?;
        let rows = s
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    assert_eq!(
        tables,
        vec![
            "cs_s3_catalog_v1",
            "cs_s3_evidence_v1",
            "cs_s3_history_v1",
            "cs_s3_pending_v1",
            "cs_s3_receipt_v1",
        ]
    );
    let user_version: i64 = db.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
    assert_eq!(user_version, 2);

    // 2. Generation 0 -> Generation 1 (fresh split docs/report.bin).
    let fresh_a = make_fresh("docs/report.bin", '3', '4', 262_144);
    let op1 = hex_digest(b"op-gen1-report");
    let rev1 = begin(
        &mut db,
        &host,
        &host,
        &gen0,
        &gen0.sealed_digest(&host)?,
        &fresh_a,
        None,
        &op1,
    )?;

    // Checkpoint WAL, close connection, verify cold read-only reopen mutates ZERO bytes on disk.
    checkpoint_wal(&mut db)?;
    drop(db);
    let (bytes_before_ro, _) = file_bytes_and_sidecars(&db_path)?;
    {
        let ro = open_readonly(&db_path)?;
        let (loaded_cat, loaded_pending) = inspect_pending_cold(&ro, &host)?;
        assert_eq!(loaded_cat, gen0);
        assert_eq!(loaded_pending.as_ref(), Some(&rev1));
        let obs_a1 = make_observed_fresh(&host, &fresh_a, "\"etag-a-gen1\"")?;
        assert!(inspect_committed(&ro, &host, &gen0, &rev1, &obs_a1)?.is_none());
        let rec = reconcile_readonly(
            &ro,
            &host,
            Some(&rev1),
            RemoteObservation::ConfirmedHead(&obs_a1),
        )?;
        assert!(matches!(rec, ReconcileOutcome::PendingReadyToSettle { .. }));
    }
    assert_eq!(fs::read(&db_path)?, bytes_before_ro);

    // Single-tx CAS commit for gen 0 -> gen 1.
    let mut db = open_existing_writer(&db_path, StoreConfig::default())?;
    let obs_a1 = make_observed_fresh(&host, &fresh_a, "\"etag-a-gen1\"")?;
    let (gen1, receipt1) = settle(
        &mut db,
        &host,
        &gen0,
        &fresh_a,
        &rev1,
        &obs_a1,
        || Ok(()),
        || Ok(()),
    )?;
    assert_eq!(gen1.generation(), 1);
    assert_eq!(receipt1.prior_generation, 0);
    assert_eq!(receipt1.next_generation, 1);
    assert_eq!(gen1.get_path("docs/report.bin")?, Some(&obs_a1));
    assert!(inspect_pending(&db, &host, &gen1)?.is_none());

    // 3. Generation 1 -> Generation 2 (in-place generational update of docs/report.bin: head gen 1 -> gen 2).
    let upd_a2 = make_update(obs_a1.clone(), '5', 524_288, make_recipe('9'));
    let op2 = hex_digest(b"op-gen2-report-update");
    let rev2 = begin_update(
        &mut db,
        &host,
        &host,
        &gen1,
        &gen1.sealed_digest(&host)?,
        &upd_a2,
        &obs_a1,
        &op2,
    )?;
    let obs_a2 = make_observed_update(&host, &upd_a2, "\"etag-a-gen2\"")?;
    let (gen2, receipt2) = settle_update(
        &mut db,
        &host,
        &gen1,
        &upd_a2,
        &rev2,
        &obs_a2,
        || Ok(()),
        || Ok(()),
    )?;
    assert_eq!(gen2.generation(), 2);
    assert_eq!(receipt2.prior_generation, 1);
    assert_eq!(receipt2.next_generation, 2);
    assert_eq!(gen2.get_path("docs/report.bin")?, Some(&obs_a2));
    assert_eq!(gen2.get_path("docs/report.bin")?.unwrap().generation, 2);

    // 4. Generation 2 -> Generation 3 (second logical path docs/archive.bin fresh gen 1).
    let fresh_b = make_fresh("docs/archive.bin", '6', '7', 1_048_576);
    let op3 = hex_digest(b"op-gen3-archive");
    let rev3 = begin(
        &mut db,
        &host,
        &host,
        &gen2,
        &gen2.sealed_digest(&host)?,
        &fresh_b,
        None,
        &op3,
    )?;
    let obs_b1 = make_observed_fresh(&host, &fresh_b, "\"etag-b-gen1\"")?;
    let (gen3, receipt3) = settle(
        &mut db,
        &host,
        &gen2,
        &fresh_b,
        &rev3,
        &obs_b1,
        || Ok(()),
        || Ok(()),
    )?;
    assert_eq!(gen3.generation(), 3);
    assert_eq!(receipt3.next_generation, 3);

    checkpoint_wal(&mut db)?;
    drop(db);

    // 5. Cold read-only reopen verifies old/new generations (0, 1, 2, 3) AND complete hash-chained evidence index.
    let before_final_ro = fs::read(&db_path)?;
    {
        let ro = open_readonly(&db_path)?;
        let cur = inspect_current_catalog(&ro, &host)?;
        assert_eq!(cur, gen3);
        assert_eq!(cur.rows().len(), 2);
        assert_eq!(cur.get_path("docs/report.bin")?, Some(&obs_a2));
        assert_eq!(cur.get_path("docs/archive.bin")?, Some(&obs_b1));

        // Verify historical generations are all consistent and sealed.
        assert_eq!(inspect_catalog_generation(&ro, &host, 0)?, Some(gen0.clone()));
        assert_eq!(inspect_catalog_generation(&ro, &host, 1)?, Some(gen1.clone()));
        assert_eq!(inspect_catalog_generation(&ro, &host, 2)?, Some(gen2.clone()));
        assert_eq!(inspect_catalog_generation(&ro, &host, 3)?, Some(gen3.clone()));

        // Verify evidence chain: init + 3*(intent + commit) = 7 records.
        let evidence = inspect_evidence_index(&ro, &host)?;
        assert_eq!(evidence.len(), 7);
        assert_eq!(evidence[0].kind, EvidenceKind::Initialized);
        assert_eq!(evidence[1].kind, EvidenceKind::IntentRecorded);
        assert_eq!(evidence[2].kind, EvidenceKind::CasCommitted);
        assert_eq!(evidence[3].kind, EvidenceKind::IntentRecorded);
        assert_eq!(evidence[4].kind, EvidenceKind::CasCommitted);
        assert_eq!(evidence[5].kind, EvidenceKind::IntentRecorded);
        assert_eq!(evidence[6].kind, EvidenceKind::CasCommitted);

        // Reconcile historical receipt1 and current receipt3 both return AlreadyCommitted!
        assert!(matches!(
            reconcile_readonly(&ro, &host, Some(&rev1), RemoteObservation::ConfirmedHead(&obs_a1))?,
            ReconcileOutcome::AlreadyCommitted { receipt, .. } if receipt == receipt1
        ));
        assert!(matches!(
            reconcile_readonly(&ro, &host, Some(&rev3), RemoteObservation::ConfirmedHead(&obs_b1))?,
            ReconcileOutcome::AlreadyCommitted { receipt, .. } if receipt == receipt3
        ));
    }
    assert_eq!(fs::read(&db_path)?, before_final_ro);
    Ok(())
}

#[test]
fn real_disk_sqlite_v1_migration_and_foreign_wps_db_refusal() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let host = make_owner();

    // Part A: Legacy ba36e7e V1 3-table DB safely migrates to V2 and accepts subsequent CAS.
    let v1_path = temp.path().join("legacy-v1.sqlite");
    {
        let mut db = open_writer(&v1_path, StoreConfig::default())?;
        let gen0 = initialize_v1_compat(&mut db, &host)?;
        assert_eq!(gen0.generation(), 0);
        // Opening V1 directly with V2 operations must hold until explicit migration.
        let err = inspect_current_catalog(&db, &host).unwrap_err();
        assert_no_replay_hold(&err, HoldKind::StorageIntegrityDrift);

        let migrated = migrate_v1_to_v2(&mut db, &host)?;
        assert_eq!(migrated, gen0);

        let evidence = inspect_evidence_index(&db, &host)?;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].kind, EvidenceKind::MigratedV1ToV2);

        // Now perform a gen 0 -> gen 1 commit on the migrated DB.
        let fresh = make_fresh("docs/post-migration.bin", '4', '5', 8192);
        let op = hex_digest(b"op-post-mig");
        let rev = begin(
            &mut db,
            &host,
            &host,
            &migrated,
            &migrated.sealed_digest(&host)?,
            &fresh,
            None,
            &op,
        )?;
        let obs = make_observed_fresh(&host, &fresh, "\"etag-mig-1\"")?;
        let (gen1, _) = settle(&mut db, &host, &migrated, &fresh, &rev, &obs, || Ok(()), || Ok(()))?;
        assert_eq!(gen1.generation(), 1);
        assert_eq!(inspect_catalog_generation(&db, &host, 0)?, Some(migrated));
        assert_eq!(inspect_catalog_generation(&db, &host, 1)?, Some(gen1));
    }

    // Part B: Foreign WPS DB and ordinary Direct DB MUST be refused with zero mutations.
    for (name, ddl) in [
        (
            "wps-foreign.sqlite",
            "CREATE TABLE wps_settlement_v1(id TEXT PRIMARY KEY, state TEXT NOT NULL);
             INSERT INTO wps_settlement_v1 VALUES('wps-1','held');",
        ),
        (
            "ordinary-direct-foreign.sqlite",
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE direct_files(path TEXT PRIMARY KEY, entry TEXT NOT NULL);
             INSERT INTO meta VALUES('epoch','ordinary-direct-epoch');",
        ),
    ] {
        let foreign_path = temp.path().join(name);
        {
            let db = open_writer(&foreign_path, StoreConfig { journal_mode: JournalMode::Delete, busy_timeout_ms: 5_000 })?;
            db.execute_batch(ddl)?;
        }
        let before = fs::read(&foreign_path)?;
        let mut db = open_existing_writer(
            &foreign_path,
            StoreConfig {
                journal_mode: JournalMode::Delete,
                busy_timeout_ms: 5_000,
            },
        )?;
        let init_err = initialize(&mut db, &host).unwrap_err();
        assert_hold_kind(&init_err, HoldKind::NamespaceOrMigrationHold);
        let mig_err = migrate_v1_to_v2(&mut db, &host).unwrap_err();
        assert_no_replay_hold(&mig_err, HoldKind::NamespaceOrMigrationHold);
        drop(db);
        assert_eq!(fs::read(&foreign_path)?, before);
    }

    Ok(())
}

#[test]
fn real_disk_sqlite_concurrent_and_mismatched_owner_epoch_selector_policy_path_reject_zero_corruption()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("concurrent-cas.sqlite");
    let host = make_owner();

    let mut db = open_writer(&db_path, StoreConfig::default())?;
    let gen0 = initialize(&mut db, &host)?;
    let fresh_a = make_fresh("Docs/Alpha.bin", '3', '4', 65_536);
    let op_a = hex_digest(b"op-alpha");
    let rev_a = begin(
        &mut db,
        &host,
        &host,
        &gen0,
        &gen0.sealed_digest(&host)?,
        &fresh_a,
        None,
        &op_a,
    )?;
    let obs_a = make_observed_fresh(&host, &fresh_a, "\"etag-alpha-1\"")?;
    let (gen1, _) = settle(&mut db, &host, &gen0, &fresh_a, &rev_a, &obs_a, || Ok(()), || Ok(()))?;

    // 1. Exhaustive mismatch matrix: wrong owner, epoch, endpoint, repo, selector, policy, split, path, alias, duplicate id/source.
    let owner_mutations: Vec<Box<dyn Fn(&mut HostSnapshot)>> = vec![
        Box::new(|x| x.binding_digest = h('9')),
        Box::new(|x| x.destination_digest = h('9')),
        Box::new(|x| x.root_identity_digest = h('9')),
        Box::new(|x| x.state_identity_digest = h('9')),
        Box::new(|x| x.owner_record_digest = h('9')),
        Box::new(|x| x.index_epoch_digest = h('9')),
        Box::new(|x| x.repo_id = h('9')),
        Box::new(|x| x.qualification_digest = h('9')),
        Box::new(|x| x.operator_root = "/other-prefix/".into()),
    ];
    let fresh_b = make_fresh("Docs/Beta.bin", '5', '6', 65_536);
    let gen1_seal = gen1.sealed_digest(&host)?;
    for mutate in owner_mutations {
        let mut wrong = host.clone();
        mutate(&mut wrong);
        let err = begin(
            &mut db,
            &host,
            &wrong,
            &gen1,
            &gen1_seal,
            &fresh_b,
            None,
            &hex_digest(b"op-wrong-owner"),
        )
        .unwrap_err();
        assert_hold_kind(&err, HoldKind::OwnerBindingMismatch);
        let ro_err = inspect_current_catalog(&db, &wrong).unwrap_err();
        assert_hold_kind(&ro_err, HoldKind::OwnerBindingMismatch);
    }

    for i in 0..3 {
        let mut drifted = host.clone();
        match i {
            0 => drifted.selection_revision += 1,
            1 => drifted.policy_revision += 1,
            _ => drifted.split_revision += 1,
        }
        let err = begin(
            &mut db,
            &host,
            &drifted,
            &gen1,
            &gen1_seal,
            &fresh_b,
            None,
            &hex_digest(b"op-wrong-policy"),
        )
        .unwrap_err();
        assert_hold_kind(&err, HoldKind::PolicyOrSelectionDrift);
        let ro_err = inspect_current_catalog(&db, &drifted).unwrap_err();
        assert_hold_kind(&ro_err, HoldKind::PolicyOrSelectionDrift);
    }

    // Wrong paths: reserved Direct namespace, case-alias collision, duplicate logical_id, duplicate source_identity.
    let bad_path_cases = [
        make_fresh(".cloudsync-direct/processor-v1/s3-split/escape", '7', '8', 1024),
        make_fresh("docs/ALPHA.BIN", '7', '8', 1024), // case-insensitive alias of Docs/Alpha.bin
        make_fresh("Docs/Other.bin", '3', '8', 1024), // duplicate logical_id '3'
        make_fresh("Docs/Other2.bin", '7', '4', 1024), // duplicate source_identity '4'
    ];
    for (idx, bad) in bad_path_cases.iter().enumerate() {
        let err = begin(
            &mut db,
            &host,
            &host,
            &gen1,
            &gen1_seal,
            bad,
            None,
            &hex_digest(format!("op-bad-path-{idx}").as_bytes()),
        )
        .unwrap_err();
        assert_hold_kind(&err, HoldKind::PathOrIdentityConflict);
    }

    // Wrong recipe on update settlement: begin with recipe '1', try settle with recipe '2'.
    let upd_r1 = make_update(obs_a.clone(), '8', 131_072, make_recipe('1'));
    let upd_r2 = make_update(obs_a.clone(), '8', 131_072, make_recipe('2'));
    let op_upd = hex_digest(b"op-recipe-check");
    let rev_upd = begin_update(&mut db, &host, &host, &gen1, &gen1_seal, &upd_r1, &obs_a, &op_upd)?;
    let obs_a2 = make_observed_update(&host, &upd_r1, "\"etag-alpha-2\"")?;
    let recipe_err = settle_update(&mut db, &host, &gen1, &upd_r2, &rev_upd, &obs_a2, || Ok(()), || Ok(())).unwrap_err();
    assert_no_replay_hold(&recipe_err, HoldKind::PolicyOrSelectionDrift);
    // Finish the legitimate update cleanly so gen2 is active before concurrency race.
    let (gen2, _) = settle_update(&mut db, &host, &gen1, &upd_r1, &rev_upd, &obs_a2, || Ok(()), || Ok(()))?;
    drop(db);

    // 2. Real multi-thread OS concurrency race on the SAME disk SQLite file!
    // 4 legitimate writers race to begin+settle gen 2 -> gen 3 simultaneously,
    // plus 2 adversarial threads with wrong epoch / stale gen-1 baseline!
    let barrier = Arc::new(Barrier::new(6));
    let wins = Arc::new(AtomicUsize::new(0));
    let rejected_holds = Arc::new(Mutex::new(Vec::<HoldKind>::new()));
    let gen2_seal = gen2.sealed_digest(&host)?;

    std::thread::scope(|scope| {
        for worker_id in 0..4usize {
            let db_path = db_path.clone();
            let host = host.clone();
            let gen2 = gen2.clone();
            let gen2_seal = gen2_seal.clone();
            let barrier = barrier.clone();
            let wins = wins.clone();
            let rejected_holds = rejected_holds.clone();
            scope.spawn(move || {
                let mut conn = open_existing_writer(
                    &db_path,
                    StoreConfig {
                        journal_mode: JournalMode::Wal,
                        busy_timeout_ms: 2_000,
                    },
                )
                .expect("open concurrent writer");
                let id_ch = char::from(b'a' + worker_id as u8);
                let src_ch = char::from(b'1' + worker_id as u8);
                let cand = make_fresh(&format!("Race/worker_{worker_id}.bin"), id_ch, src_ch, 4096);
                let op = hex_digest(format!("race-op-{worker_id}").as_bytes());
                barrier.wait();
                match begin(&mut conn, &host, &host, &gen2, &gen2_seal, &cand, None, &op) {
                    Ok(rev) => {
                        let obs = make_observed_fresh(
                            &host,
                            &cand,
                            &format!("\"etag-race-{worker_id}\""),
                        )
                        .expect("observed");
                        settle(&mut conn, &host, &gen2, &cand, &rev, &obs, || Ok(()), || Ok(()))
                            .expect("winner must settle cleanly");
                        wins.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(err) => {
                        let hold = extract_hold(&err)
                            .unwrap_or_else(|| panic!("untyped race error: {err:#}"));
                        assert!(
                            matches!(
                                hold.kind,
                                HoldKind::PendingConflictNoReplay
                                    | HoldKind::CatalogCasConflict
                                    | HoldKind::ConcurrencyBusyHold
                            ),
                            "unexpected race hold: {hold:?}"
                        );
                        rejected_holds.lock().unwrap().push(hold.kind);
                    }
                }
            });
        }

        // Thread 5: wrong epoch racer
        {
            let db_path = db_path.clone();
            let mut wrong_epoch = host.clone();
            wrong_epoch.index_epoch_digest = h('0');
            let gen2 = gen2.clone();
            let gen2_seal = gen2_seal.clone();
            let barrier = barrier.clone();
            let rejected_holds = rejected_holds.clone();
            scope.spawn(move || {
                let mut conn = open_existing_writer(&db_path, StoreConfig::default()).unwrap();
                let cand = make_fresh("Race/wrong_epoch.bin", 'e', 'e', 4096);
                barrier.wait();
                let err = begin(
                    &mut conn,
                    &wrong_epoch,
                    &wrong_epoch,
                    &gen2,
                    &gen2_seal,
                    &cand,
                    None,
                    &hex_digest(b"race-wrong-epoch"),
                )
                .unwrap_err();
                let hold = extract_hold(&err).expect("typed hold for wrong epoch");
                assert_eq!(hold.kind, HoldKind::OwnerBindingMismatch);
                rejected_holds.lock().unwrap().push(hold.kind);
            });
        }

        // Thread 6: stale predecessor (gen1) racer
        {
            let db_path = db_path.clone();
            let host = host.clone();
            let gen1 = gen1.clone();
            let gen1_seal = gen1.sealed_digest(&host).unwrap();
            let barrier = barrier.clone();
            let rejected_holds = rejected_holds.clone();
            scope.spawn(move || {
                let mut conn = open_existing_writer(&db_path, StoreConfig::default()).unwrap();
                let cand = make_fresh("Race/stale_gen1.bin", 'f', 'f', 4096);
                barrier.wait();
                let err = begin(
                    &mut conn,
                    &host,
                    &host,
                    &gen1,
                    &gen1_seal,
                    &cand,
                    None,
                    &hex_digest(b"race-stale-gen1"),
                )
                .unwrap_err();
                let hold = extract_hold(&err).expect("typed hold for stale gen1");
                assert!(
                    matches!(
                        hold.kind,
                        HoldKind::CatalogCasConflict | HoldKind::ConcurrencyBusyHold
                    ),
                    "unexpected stale gen1 hold: {hold:?}"
                );
                rejected_holds.lock().unwrap().push(hold.kind);
            });
        }
    });

    // Exactly ONE winner committed gen 3, all 5 losers rejected cleanly, zero corruption!
    assert_eq!(wins.load(Ordering::SeqCst), 1);
    assert_eq!(rejected_holds.lock().unwrap().len(), 5);

    let ro = open_readonly(&db_path)?;
    let final_cat = inspect_current_catalog(&ro, &host)?;
    assert_eq!(final_cat.generation(), 3);
    assert_eq!(final_cat.rows().len(), 2);
    assert!(inspect_pending(&ro, &host, &final_cat)?.is_none());
    assert_eq!(inspect_catalog_generation(&ro, &host, 0)?.unwrap().generation(), 0);
    assert_eq!(inspect_catalog_generation(&ro, &host, 1)?.unwrap().generation(), 1);
    assert_eq!(inspect_catalog_generation(&ro, &host, 2)?.unwrap().generation(), 2);
    assert_eq!(inspect_catalog_generation(&ro, &host, 3)?.unwrap(), final_cat);
    let ev = inspect_evidence_index(&ro, &host)?;
    assert_eq!(ev.len(), 7); // init + 3*(intent + commit)
    Ok(())
}

#[test]
fn real_disk_sqlite_lost_reply_restart_wal_reopen_readback_drift_and_unknown_commit_typed_hold()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    let host = make_owner();

    // --- Scenario 1: Before-commit rollback + After-commit lost reply + No replay ---
    let db_path = temp.path().join("lost-reply.sqlite");
    let mut db = open_writer(&db_path, StoreConfig::default())?;
    let gen0 = initialize(&mut db, &host)?;
    let fresh = make_fresh("docs/fault.bin", '3', '4', 16_384);
    let op = hex_digest(b"op-fault-1");
    let rev = begin(
        &mut db,
        &host,
        &host,
        &gen0,
        &gen0.sealed_digest(&host)?,
        &fresh,
        None,
        &op,
    )?;
    let obs = make_observed_fresh(&host, &fresh, "\"etag-fault-1\"")?;

    // Before-commit failure rolls back cleanly.
    let err_before = settle(
        &mut db,
        &host,
        &gen0,
        &fresh,
        &rev,
        &obs,
        || Err(CatalogHold::hold_no_replay(HoldKind::UnknownOutcomeHold, Some(op.clone()), "simulated crash before SQLite commit").into_error()),
        || panic!("after_commit must not run on rollback"),
    )
    .unwrap_err();
    assert_no_replay_hold(&err_before, HoldKind::UnknownOutcomeHold);
    checkpoint_wal(&mut db)?;
    drop(db);

    // Cold read-only reopen after rollback: check Unknown -> HOLD, ConfirmedAbsent -> PendingRemoteAbsent, ConfirmedHead -> PendingReadyToSettle!
    let before_ro = fs::read(&db_path)?;
    {
        let ro = open_readonly(&db_path)?;
        assert_eq!(inspect_current_catalog(&ro, &host)?, gen0);
        let unknown_rec = reconcile_readonly(&ro, &host, Some(&rev), RemoteObservation::Unknown)?;
        assert!(matches!(
            unknown_rec,
            ReconcileOutcome::Hold(ref h)
                if h.kind == HoldKind::UnknownOutcomeHold && h.disposition == HoldDisposition::HoldNoReplay
        ));
        let absent_rec =
            reconcile_readonly(&ro, &host, Some(&rev), RemoteObservation::ConfirmedAbsent)?;
        assert!(matches!(absent_rec, ReconcileOutcome::PendingRemoteAbsent { .. }));

        // Rival remote head (wrong manifest / weak ETag) -> typed HOLD, never confirms!
        let mut rival = obs.clone();
        rival.etag = "W/\"weak-etag\"".into();
        let rival_rec =
            reconcile_readonly(&ro, &host, Some(&rev), RemoteObservation::ConfirmedHead(&rival))?;
        assert!(matches!(
            rival_rec,
            ReconcileOutcome::Hold(ref h)
                if h.kind == HoldKind::RemoteEvidenceMismatch && h.disposition == HoldDisposition::HoldNoReplay
        ));

        let ready_rec =
            reconcile_readonly(&ro, &host, Some(&rev), RemoteObservation::ConfirmedHead(&obs))?;
        assert!(matches!(ready_rec, ReconcileOutcome::PendingReadyToSettle { .. }));
    }
    assert_eq!(fs::read(&db_path)?, before_ro);

    // Late physical source drift before settlement -> typed SourceLateDrift HOLD!
    let mut db = open_existing_writer(&db_path, StoreConfig::default())?;
    let mut drifted_source = fresh.clone();
    drifted_source.source_identity_digest = h('9');
    let drift_err = settle(
        &mut db,
        &host,
        &gen0,
        &drifted_source,
        &rev,
        &obs,
        || panic!("drifted source must not reach commit"),
        || Ok(()),
    )
    .unwrap_err();
    assert_no_replay_hold(&drift_err, HoldKind::SourceLateDrift);

    // After-commit lost reply: SQLite commit SUCCEEDS, then reply channel fails -> typed UnknownOutcomeHold (HoldNoReplay)!
    let lost_err = settle(
        &mut db,
        &host,
        &gen0,
        &fresh,
        &rev,
        &obs,
        || Ok(()),
        || anyhow::bail!("IPC/host ack lost after SQLite commit"),
    )
    .unwrap_err();
    assert_no_replay_hold(&lost_err, HoldKind::UnknownOutcomeHold);
    checkpoint_wal(&mut db)?;
    drop(db);

    // Reopen read-only after lost reply -> proves AlreadyCommitted, and replay attempt is rejected!
    {
        let ro = open_readonly(&db_path)?;
        let cur = inspect_current_catalog(&ro, &host)?;
        assert_eq!(cur.generation(), 1);
        let rec = reconcile_readonly(&ro, &host, Some(&rev), RemoteObservation::ConfirmedHead(&obs))?;
        assert!(matches!(rec, ReconcileOutcome::AlreadyCommitted { catalog_generation: 1, .. }));
        // Unknown remote observation with local receipt still holds until remote head confirmed!
        let rec_unk = reconcile_readonly(&ro, &host, Some(&rev), RemoteObservation::Unknown)?;
        assert!(matches!(
            rec_unk,
            ReconcileOutcome::Hold(ref h) if h.kind == HoldKind::UnknownOutcomeHold
        ));
    }
    {
        let mut db = open_existing_writer(&db_path, StoreConfig::default())?;
        let replay_err = settle(&mut db, &host, &gen0, &fresh, &rev, &obs, || panic!("replay must not commit"), || Ok(())).unwrap_err();
        assert_hold_kind(&replay_err, HoldKind::CatalogCasConflict);
        let cur = inspect_current_catalog(&db, &host)?;
        let reuse_op_err = begin(
            &mut db,
            &host,
            &host,
            &cur,
            &cur.sealed_digest(&host)?,
            &make_fresh("docs/other.bin", '8', '8', 1024),
            None,
            &op, // reusing already-committed operation ID!
        )
        .unwrap_err();
        assert_no_replay_hold(&reuse_op_err, HoldKind::PendingConflictNoReplay);
    }

    // --- Scenario 2: Real uncheckpointed WAL crash/restart simulation ---
    let wal_crash_path = temp.path().join("wal-crash.sqlite");
    let wal_sidecar = PathBuf::from(format!("{}-wal", wal_crash_path.display()));
    let gen1_expected: Catalog;
    let rev_wal: Review;
    let obs_wal: ObservedSplitHead;
    {
        let mut db = open_writer(&wal_crash_path, StoreConfig::default())?;
        let g0 = initialize(&mut db, &host)?;
        checkpoint_wal(&mut db)?;
        let main_before_wal = fs::read(&wal_crash_path)?;

        // Disable autocheckpoint so subsequent commit stays strictly inside -wal!
        db.pragma_update(None, "wal_autocheckpoint", 0i64)?;
        let f_wal = make_fresh("docs/wal-crash.bin", 'a', 'b', 32_768);
        let op_wal = hex_digest(b"op-wal-crash");
        rev_wal = begin(&mut db, &host, &host, &g0, &g0.sealed_digest(&host)?, &f_wal, None, &op_wal)?;
        obs_wal = make_observed_fresh(&host, &f_wal, "\"etag-wal-1\"")?;
        let (g1, _) = settle(&mut db, &host, &g0, &f_wal, &rev_wal, &obs_wal, || Ok(()), || Ok(()))?;
        gen1_expected = g1;

        ensure!(
            wal_sidecar.metadata()?.len() > 32,
            "expected uncheckpointed WAL frames on disk"
        );
        ensure!(
            fs::read(&wal_crash_path)? == main_before_wal,
            "main DB file should remain uncheckpointed before crash"
        );
        // Simulate abrupt crash (no clean SQLite close/checkpoint) by keeping WAL uncheckpointed;
        // on Windows, open a fresh read-only reconcile connection while uncheckpointed WAL holds gen1!
        let ro_crash = open_reconcile_readonly(&wal_crash_path)?;
        let recovered = inspect_current_catalog(&ro_crash, &host)?;
        assert_eq!(recovered, gen1_expected);
        let rec = reconcile_readonly(
            &ro_crash,
            &host,
            Some(&rev_wal),
            RemoteObservation::ConfirmedHead(&obs_wal),
        )?;
        assert!(matches!(rec, ReconcileOutcome::AlreadyCommitted { catalog_generation: 1, .. }));
        // Verify query_only=ON prevents any SQL mutation on the reconcile connection.
        assert!(
            ro_crash
                .execute("DELETE FROM main.cs_s3_receipt_v1", [])
                .is_err()
        );
        drop(ro_crash);
        // Note: drop `db` after test finishes so tempdir cleans up on Windows without file lock leak.
        drop(db);
    }

    // --- Scenario 3: SQL readback drift & tampering matrix -> ALL typed StorageIntegrityDrift (HoldNoReplay) ---
    // 3a: Weak synchronous mode
    {
        let p = temp.path().join("drift-sync.sqlite");
        let mut db = open_writer(&p, StoreConfig::default())?;
        let g0 = initialize(&mut db, &host)?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        let err = begin(
            &mut db,
            &host,
            &host,
            &g0,
            &g0.sealed_digest(&host)?,
            &make_fresh("docs/x.bin", '1', '2', 128),
            None,
            &hex_digest(b"op-sync"),
        )
        .unwrap_err();
        assert_no_replay_hold(&err, HoldKind::StorageIntegrityDrift);
    }

    // 3b: Tampered catalog_raw bytes (1 bit flip)
    {
        let p = temp.path().join("drift-blob.sqlite");
        let mut db = open_writer(&p, StoreConfig::default())?;
        let _g0 = initialize(&mut db, &host)?;
        let mut raw: Vec<u8> =
            db.query_row("SELECT catalog_raw FROM main.cs_s3_catalog_v1 WHERE slot=1", [], |r| r.get(0))?;
        raw[0] ^= 0x01;
        db.execute("UPDATE main.cs_s3_catalog_v1 SET catalog_raw=?1 WHERE slot=1", [raw])?;
        let err = inspect_current_catalog(&db, &host).unwrap_err();
        assert_no_replay_hold(&err, HoldKind::StorageIntegrityDrift);
    }

    // 3c: Tampered evidence index row
    {
        let p = temp.path().join("drift-evidence.sqlite");
        let mut db = open_writer(&p, StoreConfig::default())?;
        let _g0 = initialize(&mut db, &host)?;
        db.execute(
            "UPDATE main.cs_s3_evidence_v1 SET kind='cas_committed' WHERE seq=1",
            [],
        )?;
        let err = inspect_evidence_index(&db, &host).unwrap_err();
        assert_no_replay_hold(&err, HoldKind::StorageIntegrityDrift);
    }

    // 3d: Foreign table injected / trigger injected / TEMP object / ATTACH DATABASE
    {
        let p = temp.path().join("drift-schema.sqlite");
        let mut db = open_writer(&p, StoreConfig::default())?;
        let _g0 = initialize(&mut db, &host)?;
        db.execute_batch("CREATE TEMP TABLE shadow(x TEXT);")?;
        assert_no_replay_hold(&inspect_current_catalog(&db, &host).unwrap_err(), HoldKind::StorageIntegrityDrift);
        db.execute_batch("DROP TABLE temp.shadow;")?;

        let aux = temp.path().join("aux.sqlite");
        let _ = Connection::open(&aux)?;
        db.execute("ATTACH DATABASE ?1 AS aux_db", [aux.to_string_lossy().as_ref()])?;
        assert_no_replay_hold(&inspect_current_catalog(&db, &host).unwrap_err(), HoldKind::StorageIntegrityDrift);
        db.execute_batch("DETACH DATABASE aux_db;")?;

        db.execute_batch(
            "CREATE TRIGGER evil_trig AFTER INSERT ON cs_s3_pending_v1 BEGIN SELECT 1; END;",
        )?;
        assert_no_replay_hold(&inspect_current_catalog(&db, &host).unwrap_err(), HoldKind::StorageIntegrityDrift);
        db.execute_batch("DROP TRIGGER evil_trig;")?;

        db.execute_batch("CREATE TABLE wps_settlement_v1(id TEXT);")?;
        assert_no_replay_hold(&inspect_current_catalog(&db, &host).unwrap_err(), HoldKind::StorageIntegrityDrift);
    }

    Ok(())
}

#[test]
fn real_disk_sqlite_e2e_local_http_remote_head_evidence_commit_and_readonly_reconcile() -> Result<()> {
    use axum::body::{Body, to_bytes};
    use axum::extract::Request;
    use axum::http::{HeaderValue, Method, Response, StatusCode, header};
    use axum::Router;

    #[derive(Clone)]
    struct StoredObj {
        body: Vec<u8>,
        etag: String,
    }

    struct HttpS3State {
        objects: BTreeMap<String, StoredObj>,
        put_count: usize,
        get_count: usize,
        drop_next_put_reply: bool,
    }

    let state = Arc::new(Mutex::new(HttpS3State {
        objects: BTreeMap::new(),
        put_count: 0,
        get_count: 0,
        drop_next_put_reply: false,
    }));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let (base_url, stop_tx, server_task) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let router = Router::new().fallback({
            let state = state.clone();
            move |req: Request| {
                let state = state.clone();
                async move {
                    let method = req.method().clone();
                    let key = req.uri().path().trim_start_matches('/').to_owned();
                    let if_none_match = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let if_match = req
                        .headers()
                        .get(header::IF_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    if method == Method::PUT {
                        let body = to_bytes(req.into_body(), 1024 * 1024)
                            .await
                            .unwrap_or_default()
                            .to_vec();
                        let mut guard = state.lock().unwrap();
                        guard.put_count += 1;
                        let existing = guard.objects.get(&key).cloned();
                        if if_none_match.as_deref() == Some("*") {
                            if existing.is_some() {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        } else if let Some(want) = if_match {
                            match existing {
                                Some(ref cur) if cur.etag == want => {}
                                _ => {
                                    return Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                            }
                        } else {
                            return Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Body::empty())
                                .unwrap();
                        }
                        let digest = blake3::hash(&body).to_hex().to_string();
                        let etag = format!("\"{}\"", &digest[..32]);
                        guard.objects.insert(
                            key,
                            StoredObj {
                                body,
                                etag: etag.clone(),
                            },
                        );
                        if guard.drop_next_put_reply {
                            guard.drop_next_put_reply = false;
                            // Return 503 after committing remotely to simulate ambiguous lost reply!
                            return Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(Body::from("simulated reply drop after remote commit"))
                                .unwrap();
                        }
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, HeaderValue::from_str(&etag).unwrap())
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::GET {
                        let mut guard = state.lock().unwrap();
                        guard.get_count += 1;
                        let Some(obj) = guard.objects.get(&key).cloned() else {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        };
                        if let Some(want) = if_match {
                            if obj.etag != want {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        }
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, HeaderValue::from_str(&obj.etag).unwrap())
                            .body(Body::from(obj.body))
                            .unwrap();
                    }

                    Response::builder()
                        .status(StatusCode::METHOD_NOT_ALLOWED)
                        .body(Body::empty())
                        .unwrap()
                }
            }
        });
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            axum::serve(cloudsync::listener::low_latency(listener), router)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await
        });
        Ok::<_, anyhow::Error>((format!("http://{addr}"), tx, task))
    })?;

    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;

    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("e2e-http-catalog.sqlite");
    let host = make_owner();
    let mut db = open_writer(&db_path, StoreConfig::default())?;
    let gen0 = initialize(&mut db, &host)?;

    // Helper: publish remote head payload via conditional HTTP PUT, then independently GET readback.
    let publish_and_readback = |head_key: &str,
                                head_payload: &[u8],
                                cond_header: (&str, &str)|
     -> Result<(u16, String, Vec<u8>, String)> {
        let url = format!("{base_url}/{head_key}");
        let put_resp = client
            .put(&url)
            .header(cond_header.0, cond_header.1)
            .body(head_payload.to_vec())
            .send()?;
        let put_status = put_resp.status().as_u16();
        if put_status != 200 {
            return Ok((put_status, String::new(), Vec::new(), String::new()));
        }
        let put_etag = put_resp
            .headers()
            .get(reqwest::header::ETAG)
            .context("PUT response missing ETag")?
            .to_str()?
            .to_owned();
        // Independent conditional GET readback using If-Match: <put_etag>
        let get_resp = client
            .get(&url)
            .header(reqwest::header::IF_MATCH, &put_etag)
            .send()?;
        ensure!(get_resp.status().as_u16() == 200, "GET readback failed");
        let get_etag = get_resp
            .headers()
            .get(reqwest::header::ETAG)
            .context("GET response missing ETag")?
            .to_str()?
            .to_owned();
        ensure!(get_etag == put_etag, "GET ETag differed from PUT ETag");
        let body = get_resp.bytes()?.to_vec();
        let digest = hex_digest(&body);
        Ok((put_status, get_etag, body, digest))
    };

    // === E2E Step 1: Gen 0 -> Gen 1 fresh split via real HTTP If-None-Match: * ===
    let head1_body = br#"{"v":1,"path":"docs/e2e.bin","gen":1,"manifest":"m1"}"#.to_vec();
    let mut fresh1 = make_fresh("docs/e2e.bin", '3', '4', 262_144);
    fresh1.prepared_head_digest = hex_digest(&head1_body);
    let head_key = host.split_head_key(&fresh1.logical_id)?;
    let op1 = hex_digest(b"e2e-op-1");
    let rev1 = begin(
        &mut db,
        &host,
        &host,
        &gen0,
        &gen0.sealed_digest(&host)?,
        &fresh1,
        None,
        &op1,
    )?;

    let (status1, etag1, _body1, digest1) =
        publish_and_readback(&head_key, &head1_body, ("If-None-Match", "*"))?;
    assert_eq!(status1, 200);
    let obs1 = make_observed_fresh(&host, &fresh1, &etag1)?;
    let ev1 = RemoteHeadEvidence {
        observed: obs1.clone(),
        http_status: status1,
        request_condition: "If-None-Match: *".into(),
        response_etag: etag1.clone(),
        verified_head_body_digest: digest1,
        recipe: Some(make_recipe('1')),
    };
    let (gen1, receipt1) = settle_with_remote_evidence(
        &mut db,
        &host,
        &gen0,
        &CatalogCandidate::Fresh(fresh1.clone()),
        &rev1,
        &ev1,
    )?;
    assert_eq!(gen1.generation(), 1);

    // Close DB, cold read-only reconcile confirms AlreadyCommitted.
    checkpoint_wal(&mut db)?;
    drop(db);
    {
        let ro = open_readonly(&db_path)?;
        let rec = reconcile_readonly(&ro, &host, Some(&rev1), RemoteObservation::ConfirmedHead(&obs1))?;
        assert!(matches!(rec, ReconcileOutcome::AlreadyCommitted { receipt, .. } if receipt == receipt1));
    }

    // === E2E Step 2: Gen 1 -> Gen 2 update via real HTTP If-Match: <etag1> ===
    let mut db = open_existing_writer(&db_path, StoreConfig::default())?;
    let head2_body = br#"{"v":1,"path":"docs/e2e.bin","gen":2,"manifest":"m2"}"#.to_vec();
    let recipe2 = make_recipe('2');
    let mut upd2 = make_update(obs1.clone(), '5', 524_288, recipe2.clone());
    upd2.prepared_head_digest = hex_digest(&head2_body);
    let op2 = hex_digest(b"e2e-op-2");
    let rev2 = begin_update(
        &mut db,
        &host,
        &host,
        &gen1,
        &gen1.sealed_digest(&host)?,
        &upd2,
        &obs1,
        &op2,
    )?;
    let (status2, etag2, _body2, digest2) =
        publish_and_readback(&head_key, &head2_body, ("If-Match", &etag1))?;
    assert_eq!(status2, 200);
    let obs2 = make_observed_update(&host, &upd2, &etag2)?;
    let ev2 = RemoteHeadEvidence {
        observed: obs2.clone(),
        http_status: status2,
        request_condition: format!("If-Match: {etag1}"),
        response_etag: etag2.clone(),
        verified_head_body_digest: digest2,
        recipe: Some(recipe2.clone()),
    };
    let (gen2, receipt2) = settle_with_remote_evidence(
        &mut db,
        &host,
        &gen1,
        &CatalogCandidate::Update(upd2.clone()),
        &rev2,
        &ev2,
    )?;
    assert_eq!(gen2.generation(), 2);
    assert_eq!(receipt2.next_generation, 2);

    // === E2E Step 3: Lost HTTP reply AFTER remote commit on gen 2 -> gen 3 (ZERO replay!) ===
    let head3_body = br#"{"v":1,"path":"docs/e2e.bin","gen":3,"manifest":"m3"}"#.to_vec();
    let recipe3 = make_recipe('3');
    let mut upd3 = make_update(obs2.clone(), '6', 786_432, recipe3.clone());
    upd3.prepared_head_digest = hex_digest(&head3_body);
    let op3 = hex_digest(b"e2e-op-3-lost-http");
    let rev3 = begin_update(
        &mut db,
        &host,
        &host,
        &gen2,
        &gen2.sealed_digest(&host)?,
        &upd3,
        &obs2,
        &op3,
    )?;

    state.lock().unwrap().drop_next_put_reply = true;
    let puts_before_drop = state.lock().unwrap().put_count;
    let (drop_status, _, _, _) =
        publish_and_readback(&head_key, &head3_body, ("If-Match", &etag2))?;
    assert_eq!(drop_status, 503);
    assert_eq!(state.lock().unwrap().put_count, puts_before_drop + 1);

    // Record durable HOLD for unknown HTTP reply; close DB.
    let http_hold = CatalogHold::hold_no_replay(
        HoldKind::UnknownOutcomeHold,
        Some(op3.clone()),
        "HTTP 503 uncertain reply after conditional PUT; inspect read-only, do not replay",
    );
    record_hold(&mut db, &host, &http_hold)?;
    checkpoint_wal(&mut db)?;
    drop(db);

    // Reopen strictly read-only + independently GET remote head (NO second PUT!).
    let get_after_drop = client.get(format!("{base_url}/{head_key}")).send()?;
    assert_eq!(get_after_drop.status().as_u16(), 200);
    let etag3 = get_after_drop
        .headers()
        .get(reqwest::header::ETAG)
        .unwrap()
        .to_str()?
        .to_owned();
    let body3 = get_after_drop.bytes()?.to_vec();
    let digest3 = hex_digest(&body3);
    assert_eq!(digest3, upd3.prepared_head_digest);
    let obs3 = make_observed_update(&host, &upd3, &etag3)?;

    {
        let ro = open_readonly(&db_path)?;
        let rec = reconcile_readonly(&ro, &host, Some(&rev3), RemoteObservation::ConfirmedHead(&obs3))?;
        assert!(matches!(rec, ReconcileOutcome::PendingReadyToSettle { catalog_generation: 2, .. }));
    }
    // Single-tx local settle completes gen 3 with ZERO second PUT!
    let mut db = open_existing_writer(&db_path, StoreConfig::default())?;
    let ev3 = RemoteHeadEvidence {
        observed: obs3.clone(),
        http_status: 200,
        request_condition: format!("If-Match: {etag2}"),
        response_etag: etag3.clone(),
        verified_head_body_digest: digest3,
        recipe: Some(recipe3),
    };
    let (gen3, _) = settle_with_remote_evidence(
        &mut db,
        &host,
        &gen2,
        &CatalogCandidate::Update(upd3),
        &rev3,
        &ev3,
    )?;
    assert_eq!(gen3.generation(), 3);
    assert_eq!(state.lock().unwrap().put_count, puts_before_drop + 1);

    // === E2E Step 4: Rival writer causes HTTP 412 -> typed HOLD, old gen-3 catalog preserved! ===
    let head4_body = br#"{"v":1,"path":"docs/e2e.bin","gen":4,"manifest":"m4"}"#.to_vec();
    let recipe4 = make_recipe('4');
    let mut upd4 = make_update(obs3.clone(), '7', 1_048_576, recipe4);
    upd4.prepared_head_digest = hex_digest(&head4_body);
    let op4 = hex_digest(b"e2e-op-4-412-rival");
    let rev4 = begin_update(
        &mut db,
        &host,
        &host,
        &gen3,
        &gen3.sealed_digest(&host)?,
        &upd4,
        &obs3,
        &op4,
    )?;
    // Rival overwrites remote head using etag3!
    let rival_body = br#"{"v":1,"path":"docs/e2e.bin","gen":4,"manifest":"RIVAL"}"#.to_vec();
    let (rival_status, rival_etag, _, _) =
        publish_and_readback(&head_key, &rival_body, ("If-Match", &etag3))?;
    assert_eq!(rival_status, 200);
    // Our conditional PUT with If-Match: etag3 receives 412 Precondition Failed!
    let (our_status, _, _, _) =
        publish_and_readback(&head_key, &head4_body, ("If-Match", &etag3))?;
    assert_eq!(our_status, 412);

    // Independent readback sees rival head -> reconcile_readonly produces typed RemoteEvidenceMismatch HOLD!
    let mut rival_obs = make_observed_update(&host, &upd4, &rival_etag)?;
    rival_obs.head_digest = hex_digest(&rival_body);
    let rec4 = reconcile_readonly(
        &db,
        &host,
        Some(&rev4),
        RemoteObservation::ConfirmedHead(&rival_obs),
    )?;
    match rec4 {
        ReconcileOutcome::Hold(hold) => {
            assert_eq!(hold.kind, HoldKind::RemoteEvidenceMismatch);
            assert_eq!(hold.disposition, HoldDisposition::HoldNoReplay);
            record_hold(&mut db, &host, &hold)?;
        }
        other => panic!("expected RemoteEvidenceMismatch HOLD on 412 rival head, got {other:?}"),
    }

    // Old gen-3 catalog is 100% intact, pending rev4 preserved for operator/recovery, evidence chain unbroken!
    checkpoint_wal(&mut db)?;
    drop(db);
    {
        let ro = open_readonly(&db_path)?;
        let cur = inspect_current_catalog(&ro, &host)?;
        assert_eq!(cur, gen3);
        assert_eq!(inspect_catalog_generation(&ro, &host, 0)?.unwrap().generation(), 0);
        assert_eq!(inspect_catalog_generation(&ro, &host, 1)?.unwrap().generation(), 1);
        assert_eq!(inspect_catalog_generation(&ro, &host, 2)?.unwrap().generation(), 2);
        assert_eq!(inspect_catalog_generation(&ro, &host, 3)?.unwrap().generation(), 3);
        assert_eq!(inspect_pending(&ro, &host, &gen3)?, Some(rev4));
        let evidence = inspect_evidence_index(&ro, &host)?;
        // init(1) + op1(intent+commit=2) + op2(intent+commit=2) + op3(intent+hold+commit=3) + op4(intent+hold=2) = 10
        assert_eq!(evidence.len(), 10);
    }

    let _ = stop_tx.send(());
    let _ = rt.block_on(server_task);
    Ok(())
}
