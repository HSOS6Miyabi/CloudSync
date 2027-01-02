//! Real Windows NTFS no-copy history restore acceptance tests (RESTORE-P0).
use crate::server::{Server, Upload};
use crate::storage;
use anyhow::{ensure, Context, Result};
use cloudsync_base::managed_local_security as security;
use cloudsync_base::model::*;
use cloudsync_base::native_replacement_journal::Phase;
use cloudsync_engine::index::{Mutation, Pending, RestoreQuery};
use cloudsync_engine::server::server_replacement_stage;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Debug)]
#[allow(dead_code)]
struct CensusEntry {
    rel: String,
    len: u64,
    file_id: String,
    acl: String,
}

fn collect_dir(base: &Path, dir: &Path, skip_work: bool, out: &mut Vec<CensusEntry>) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let name = item.file_name();
        if skip_work && name == WORK {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_dir(base, &path, false, out)?;
        } else if meta.is_file() {
            let f = File::open(&path)?;
            let file_id = security::full_file_identity_handle(&f)?;
            let acl = security::acl_fingerprint_handle(&f)?;
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(CensusEntry {
                rel,
                len: meta.len(),
                file_id,
                acl,
            });
        }
    }
    Ok(())
}

fn workspace_census(root: &Path, work: &Path) -> Result<Vec<CensusEntry>> {
    let mut out = Vec::new();
    collect_dir(root, root, true, &mut out)?;
    if work.exists() {
        collect_dir(root, work, false, &mut out)?;
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

fn blake3_file(path: &Path) -> Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize().to_hex().to_string()))
}

fn fill_block(seed: &mut u32, block: &mut [u8]) {
    let mut s = *seed;
    for chunk in block.chunks_exact_mut(4) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        chunk.copy_from_slice(&s.to_le_bytes());
    }
    *seed = s;
}

/// Seed an existing `item.bin` with `prior` (becomes history `H`) and replace it
/// via live Server upload with `current` (becomes visible `O`).
fn seed_h_and_o(
    root: &Path,
    state: &Path,
    prior: &[u8],
    current: &[u8],
    policy: storage::Policy,
) -> Result<(Server, storage::Version)> {
    let live = root.join("item.bin");
    fs::write(&live, prior)?;
    let server = Server::open_with_policy(root, state, "restore-p0-fixture-token".into(), policy)?;
    let (initial, epoch) = {
        let db = server.db.lock().unwrap();
        (db.entry("item.bin")?, db.epoch()?)
    };
    let data = manifest(current)?;
    let m = Mutation {
        id: digest(format!("seed-o-{}", new_id()).as_bytes()),
        path: "item.bin".into(),
        epoch,
        basis: initial.revision,
        entry: data.entry(),
    };
    let u = Upload {
        mutation: m.clone(),
        manifest: data,
    };
    let missing = server.prepare_upload(u.clone())?;
    for i in missing.missing {
        let c = &u.manifest.chunks[i];
        server.accept_chunk(
            &m.id,
            i,
            &current[c.offset as usize..c.offset as usize + c.len as usize],
            false,
        )?;
    }
    server.commit_mutation(m)?;
    let h = {
        let db = server.db.lock().unwrap();
        let versions = storage::list(&db, Some("item.bin"), None, 16)?;
        ensure!(
            versions.len() == 1 && versions[0].entry.hash == digest(prior),
            "expected single seeded H archive"
        );
        versions.into_iter().next().unwrap()
    };
    Ok((server, h))
}

#[test]
#[ignore = "real native 512 MiB restore no-copy acceptance"]
fn server_restore_no_copy_512mib_real_ntfs_census() -> Result<()> {
    let started = Instant::now();
    let t = tempfile::tempdir()?;
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root)?;
    let neighbor = root.join("neighbor.bin");
    fs::write(&neighbor, b"healthy-sibling-payload-512mib-test")?;
    let neighbor_id = security::full_file_identity_handle(&File::open(&neighbor)?)?;
    let neighbor_acl = security::acl_fingerprint(&neighbor)?;

    let total_chunks = 512usize;
    let total_bytes = (total_chunks * MAX_CHUNK) as u64;
    ensure!(total_bytes == 512 * 1024 * 1024, "must be exact 512 MiB");

    // 1. Write 512 MiB high-entropy H directly to root/item.bin
    let active = root.join("item.bin");
    let mut seed_h = 0x1357_9bdfu32;
    let mut block = vec![0u8; MAX_CHUNK];
    let mut hasher_h = blake3::Hasher::new();
    {
        let mut f = File::create(&active)?;
        for _ in 0..total_chunks {
            fill_block(&mut seed_h, &mut block);
            hasher_h.update(&block);
            f.write_all(&block)?;
        }
        f.sync_all()?;
    }
    let hash_h = hasher_h.finalize().to_hex().to_string();

    let policy = storage::Policy {
        staging_bytes: total_bytes,
        history_bytes: 2 * 1024 * 1024 * 1024,
        ..Default::default()
    };
    let server = Server::open_with_policy(&root, &state, "restore-p0-512mib-token".into(), policy)?;
    let (epoch, init_entry) = {
        let db = server.db.lock().unwrap();
        (db.epoch()?, db.entry("item.bin")?)
    };
    ensure!(init_entry.size == total_bytes && init_entry.hash == hash_h);

    // 2. Replace item.bin with 512 MiB high-entropy O via native Server upload so H becomes retired-<H_id>
    let mut seed_o = 0x2468_ace1u32;
    let mut hasher_o = blake3::Hasher::new();
    let mut chunks_o = Vec::with_capacity(total_chunks);
    for n in 0..total_chunks as u64 {
        fill_block(&mut seed_o, &mut block);
        let ch = digest(&block);
        hasher_o.update(&block);
        chunks_o.push(Chunk {
            offset: n * MAX_CHUNK as u64,
            len: MAX_CHUNK as u32,
            hash: ch,
        });
    }
    let hash_o = hasher_o.finalize().to_hex().to_string();
    ensure!(hash_h != hash_o, "H and O must be distinct");
    let manifest_o = Manifest {
        size: total_bytes,
        hash: hash_o.clone(),
        chunks: chunks_o,
    };
    let m_o = Mutation {
        id: digest(b"restore-p0-512mib-seed-o"),
        path: "item.bin".into(),
        epoch: epoch.clone(),
        basis: init_entry.revision,
        entry: manifest_o.entry(),
    };
    let u_o = Upload {
        mutation: m_o.clone(),
        manifest: manifest_o.clone(),
    };
    let missing = server.prepare_upload(u_o)?;
    ensure!(missing.missing.len() == total_chunks);
    seed_o = 0x2468_ace1u32;
    for i in 0..total_chunks {
        fill_block(&mut seed_o, &mut block);
        server.accept_chunk(&m_o.id, i, &block, false)?;
    }
    server.commit_mutation(m_o)?;

    let (head, seq_before, ver_h) = {
        let db = server.db.lock().unwrap();
        let versions = storage::list(&db, Some("item.bin"), None, 16)?;
        ensure!(versions.len() == 1 && versions[0].entry.hash == hash_h);
        (db.entry("item.bin")?, db.seq()?, versions.into_iter().next().unwrap())
    };
    let h_path = server.w.work.join(format!("retired-{}", ver_h.id));
    let orig_h_id = security::full_file_identity_handle(&File::open(&h_path)?)?;
    let orig_h_acl = security::acl_fingerprint(&h_path)?;
    let orig_o_id = security::full_file_identity_handle(&File::open(&active)?)?;
    let orig_o_acl = security::acl_fingerprint(&active)?;
    let census_before = workspace_census(&root, &server.w.work)?;
    let big_before: Vec<_> = census_before.iter().filter(|e| e.len == total_bytes).collect();
    ensure!(
        big_before.len() == 2,
        "expected exactly 2 x 512 MiB payloads before restore, got {}",
        big_before.len()
    );

    // 3. Execute RESTORE-P0
    let restore_started = Instant::now();
    let q = RestoreQuery {
        id: ver_h.id.clone(),
        operation: digest(b"restore-p0-512mib-op"),
        epoch,
        basis: head.revision,
        path: Some("item.bin".into()),
    };
    let target = server.restore_target(&q)?;
    let restored = server.restore_version(q.clone(), target.clone())?;
    let restore_elapsed = restore_started.elapsed();
    ensure!(restored.size == total_bytes && restored.hash == hash_h);

    let stage_n_id =
        server_replacement_stage::bound_stage_physical(&server.w, &q.operation, &target)?
            .context("missing native restore replacement bound stage identity")?;

    // 4. Verify H untouched, O archived in-place, N == stage_N_id with O's ACL
    let after_h_id = security::full_file_identity_handle(&File::open(&h_path)?)?;
    let after_h_acl = security::acl_fingerprint(&h_path)?;
    let (after_h_len, after_h_b3) = blake3_file(&h_path)?;
    ensure!(
        after_h_id == orig_h_id && after_h_acl == orig_h_acl && after_h_len == total_bytes && after_h_b3 == hash_h,
        "historical source H was altered"
    );

    let final_n_id = security::full_file_identity_handle(&File::open(&active)?)?;
    let final_n_acl = security::acl_fingerprint(&active)?;
    let (final_n_len, final_n_b3) = blake3_file(&active)?;
    ensure!(
        final_n_id == stage_n_id
            && final_n_id != orig_h_id
            && final_n_id != orig_o_id
            && final_n_acl == orig_o_acl
            && final_n_len == total_bytes
            && final_n_b3 == hash_h,
        "restored visible N identity, ACL, or content differs"
    );

    let (archived_o_path, seq_after) = {
        let db = server.db.lock().unwrap();
        let versions = storage::list(&db, Some("item.bin"), None, 16)?;
        ensure!(versions.len() == 2 && db.pending()?.is_none());
        ensure!(db.restore_receipt(&q)? == Some((target.clone(), restored.clone())));
        let ver_o = versions
            .into_iter()
            .find(|v| v.id != ver_h.id && v.entry.hash == hash_o)
            .context("archived O history row missing")?;
        (server.w.work.join(format!("retired-{}", ver_o.id)), db.seq()?)
    };
    ensure!(seq_after == seq_before + 1);
    let archived_o_handle = security::private_archive_locked(&archived_o_path)?;
    let archived_o_id = security::full_file_identity_handle(&archived_o_handle)?;
    let archived_o_acl = security::acl_fingerprint_handle(&archived_o_handle)?;
    drop(archived_o_handle);
    let (archived_o_len, archived_o_b3) = blake3_file(&archived_o_path)?;
    ensure!(
        archived_o_id == orig_o_id
            && archived_o_len == total_bytes
            && archived_o_b3 == hash_o,
        "overwritten O was not retired in-place with exact FileID"
    );

    // 5. Complete census: at most 3 x 512 MiB payloads (H, O, N), ZERO 4th payload, ZERO leftovers
    let census_after = workspace_census(&root, &server.w.work)?;
    let big_after: Vec<_> = census_after.iter().filter(|e| e.len == total_bytes).collect();
    ensure!(
        big_after.len() == 3,
        "expected exactly 3 x 512 MiB payloads (H, O, N), found {}: {:?}",
        big_after.len(),
        big_after
    );
    for e in &census_after {
        ensure!(
            !e.rel.contains(".cloudsync-localapply-") && !e.rel.contains("restore-"),
            "unexpected leftover stage/quarantine file: {}",
            e.rel
        );
    }
    ensure!(storage::staging(&server.w)? == 0, "staging bytes not zero after restore");
    let usage = {
        let db = server.db.lock().unwrap();
        storage::usage(&server.w, &db)?
    };
    let neighbor_len = fs::metadata(&neighbor)?.len();
    ensure!(
        usage.live_bytes == total_bytes + neighbor_len
            && usage.staging_bytes == 0
            && usage.history_bytes == 2 * total_bytes,
        "unexpected storage usage: {:?}",
        usage
    );
    ensure!(
        security::full_file_identity_handle(&File::open(&neighbor)?)? == neighbor_id
            && security::acl_fingerprint(&neighbor)? == neighbor_acl
            && fs::read(&neighbor)? == b"healthy-sibling-payload-512mib-test",
        "healthy sibling altered"
    );

    // 6. Lost-response replay returns identical Entry with ZERO second publish
    let replay = server.restore_version(q.clone(), target.clone())?;
    ensure!(replay == restored);
    ensure!(
        security::full_file_identity_handle(&File::open(&active)?)? == final_n_id
            && security::full_file_identity_handle(&File::open(&archived_o_path)?)? == archived_o_id
            && security::full_file_identity_handle(&File::open(&h_path)?)? == orig_h_id
    );
    {
        let db = server.db.lock().unwrap();
        ensure!(db.seq()? == seq_after && storage::list(&db, Some("item.bin"), None, 16)?.len() == 2);
    }
    ensure!(
        server_replacement_stage::operation_phase(&server.w, &q.operation, &target)?
            == Some(Phase::Projected as i64)
    );

    println!(
        "RESTORE-P0 512 MiB CENSUS OK (total={:?}, restore={:?}):\n  H: id={} acl={} len={} b3={}\n  O->archived: orig_id={} archived_id={} priv_acl={} len={} b3={}\n  N: stage_id={} final_id={} acl={} (orig_O_acl={}) len={} b3={}\n  census_512mib_count={} staging={} usage={:?}",
        started.elapsed(),
        restore_elapsed,
        after_h_id,
        after_h_acl,
        after_h_len,
        after_h_b3,
        orig_o_id,
        archived_o_id,
        archived_o_acl,
        archived_o_len,
        archived_o_b3,
        stage_n_id,
        final_n_id,
        final_n_acl,
        orig_o_acl,
        final_n_len,
        final_n_b3,
        big_after.len(),
        storage::staging(&server.w)?,
        usage
    );
    Ok(())
}

#[test]
fn server_restore_no_copy_crash_recovery_all_phases() -> Result<()> {
    #[derive(Clone, Copy, Debug)]
    enum StopPoint {
        Phase0Prepared,
        Phase2OldQuarantined,
        Phase4NewVerified,
        Phase6Archived,
        Phase7CommittedBeforeIndex,
    }
    for stop in [
        StopPoint::Phase0Prepared,
        StopPoint::Phase2OldQuarantined,
        StopPoint::Phase4NewVerified,
        StopPoint::Phase6Archived,
        StopPoint::Phase7CommittedBeforeIndex,
    ] {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let prior = b"crash-recovery-historical-source-H-payload";
        let current = b"crash-recovery-overwritten-current-O-payload";
        let (server, ver_h) = seed_h_and_o(&root, &state, prior, current, storage::Policy::default())?;
        let live = root.join("item.bin");
        let h_path = server.w.work.join(format!("retired-{}", ver_h.id));
        let orig_h_id = security::full_file_identity_handle(&File::open(&h_path)?)?;
        let orig_o_id = security::full_file_identity_handle(&File::open(&live)?)?;
        let orig_o_acl = security::acl_fingerprint(&live)?;

        let (q, stage_id, history_leaf) = {
            let db = server.db.lock().unwrap();
            let epoch = db.epoch()?;
            let old = db.entry("item.bin")?;
            let q = RestoreQuery {
                id: ver_h.id.clone(),
                operation: digest(format!("crash-restore-{stop:?}").as_bytes()),
                epoch: epoch.clone(),
                basis: old.revision,
                path: Some("item.bin".into()),
            };
            let mut source = storage::download_file(&server.w, &ver_h)?;
            let stage = server_replacement_stage::BoundRestoreStage::create(&server.w, &q, &ver_h, &old)?;
            let stage_id = stage.bound_physical().to_owned();
            stage.write_from_source(&server.w, &mut source, &ver_h.entry)?;
            let intent = stage.seal(&server.w, &ver_h.entry)?;
            let history_leaf = intent.history_leaf_for_projection().to_owned();
            let m = Mutation {
                id: q.operation.clone(),
                path: "item.bin".into(),
                epoch,
                basis: q.basis,
                entry: ver_h.entry.clone(),
            };
            let p = Pending {
                apply: Apply {
                    path: "item.bin".into(),
                    old,
                    new: ver_h.entry.clone(),
                    stage: format!("native-restore-v2-{}", q.operation),
                    backup: history_leaf.clone(),
                },
                mutation: Some(m),
            };
            db.prepare_server_restore_replacement(&p, &q, &intent)?;
            match stop {
                StopPoint::Phase0Prepared => {}
                StopPoint::Phase2OldQuarantined => {
                    let res = server_replacement_stage::settle_with_hook(
                        &server.w,
                        &q.operation,
                        "item.bin",
                        &intent,
                        &mut |phase| {
                            if phase == Phase::OldQuarantined {
                                anyhow::bail!("injected crash after Phase 2 OldQuarantined");
                            }
                            Ok(())
                        },
                    );
                    ensure!(res.is_err());
                }
                StopPoint::Phase4NewVerified => {
                    let res = server_replacement_stage::settle_with_hook(
                        &server.w,
                        &q.operation,
                        "item.bin",
                        &intent,
                        &mut |phase| {
                            if phase == Phase::NewVerified {
                                anyhow::bail!("injected crash after Phase 4 NewVerified");
                            }
                            Ok(())
                        },
                    );
                    ensure!(res.is_err());
                }
                StopPoint::Phase6Archived => {
                    let res = server_replacement_stage::settle_with_hook(
                        &server.w,
                        &q.operation,
                        "item.bin",
                        &intent,
                        &mut |phase| {
                            if phase == Phase::Archived {
                                anyhow::bail!("injected crash after Phase 6 Archived");
                            }
                            Ok(())
                        },
                    );
                    ensure!(res.is_err());
                }
                StopPoint::Phase7CommittedBeforeIndex => {
                    server_replacement_stage::settle(&server.w, &q.operation, "item.bin", &intent)?;
                    ensure!(
                        server_replacement_stage::operation_phase(&server.w, &q.operation, "item.bin")?
                            == Some(Phase::Committed as i64)
                    );
                }
            }
            (q, stage_id, history_leaf)
        };
        // Simulate process crash & restart
        drop(server);
        let reopened = Server::open(&root, &state, "restore-p0-fixture-token".into())?;
        let archived_o_path = reopened.w.work.join(&history_leaf);
        ensure!(
            security::full_file_identity_handle(&File::open(&h_path)?)? == orig_h_id
                && fs::read(&h_path)? == prior,
            "{stop:?}: H altered"
        );
        ensure!(
            security::full_file_identity_handle(&File::open(&live)?)? == stage_id
                && security::acl_fingerprint(&live)? == orig_o_acl
                && fs::read(&live)? == prior,
            "{stop:?}: visible N identity/ACL/bytes differ"
        );
        let archived_handle = security::private_archive_locked(&archived_o_path)?;
        ensure!(
            security::full_file_identity_handle(&archived_handle)? == orig_o_id,
            "{stop:?}: archived O FileID differs"
        );
        drop(archived_handle);
        ensure!(fs::read(&archived_o_path)? == current);
        {
            let db = reopened.db.lock().unwrap();
            ensure!(db.pending()?.is_none(), "{stop:?}: pending not cleared");
            let receipt = db
                .restore_receipt(&q)?
                .context("missing restore receipt after recovery")?;
            ensure!(receipt.0 == "item.bin" && receipt.1.hash == digest(prior));
            ensure!(storage::list(&db, Some("item.bin"), None, 16)?.len() == 2);
        }
        ensure!(
            server_replacement_stage::operation_phase(&reopened.w, &q.operation, "item.bin")?
                == Some(Phase::Projected as i64),
            "{stop:?}: journal did not reach Phase 8 Projected"
        );
        ensure!(storage::staging(&reopened.w)? == 0, "{stop:?}: staging not 0");
        let replay = reopened.restore_version(q.clone(), "item.bin".into())?;
        ensure!(replay.hash == digest(prior));
        ensure!(security::full_file_identity_handle(&File::open(&live)?)? == stage_id);
    }
    Ok(())
}

#[test]
fn server_restore_no_copy_live_o_modified_or_foreign_inode_holds() -> Result<()> {
    for replace_same_bytes in [false, true] {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let prior = b"hold-test-H-bytes";
        let current = b"hold-test-O-bytes";
        let (server, ver_h) = seed_h_and_o(&root, &state, prior, current, storage::Policy::default())?;
        let live = root.join("item.bin");
        let h_path = server.w.work.join(format!("retired-{}", ver_h.id));
        let orig_h_id = security::full_file_identity_handle(&File::open(&h_path)?)?;
        let (head, epoch) = {
            let db = server.db.lock().unwrap();
            (db.entry("item.bin")?, db.epoch()?)
        };
        if replace_same_bytes {
            // Replace O with a brand new foreign inode containing the exact same bytes
            let foreign = root.join("foreign-tmp.bin");
            fs::write(&foreign, current)?;
            fs::remove_file(&live)?;
            fs::rename(&foreign, &live)?;
        } else {
            // Modify O in-place
            fs::write(&live, b"externally-mutated-live-O")?;
        }
        let live_id_before = security::full_file_identity_handle(&File::open(&live)?)?;
        let q = RestoreQuery {
            id: ver_h.id.clone(),
            operation: digest(format!("hold-restore-{replace_same_bytes}").as_bytes()),
            epoch,
            basis: head.revision,
            path: Some("item.bin".into()),
        };
        let res = server.restore_version(q.clone(), "item.bin".into());
        ensure!(
            res.is_err(),
            "restore must HOLD when live O was modified/replaced (replace_same_bytes={replace_same_bytes})"
        );
        ensure!(security::full_file_identity_handle(&File::open(&live)?)? == live_id_before);
        ensure!(
            security::full_file_identity_handle(&File::open(&h_path)?)? == orig_h_id
                && fs::read(&h_path)? == prior
        );
        {
            let db = server.db.lock().unwrap();
            ensure!(db.restore_receipt(&q)?.is_none() && db.pending()?.is_none());
        }
        ensure!(storage::staging(&server.w)? == 0);
    }
    Ok(())
}

#[test]
fn server_restore_no_copy_usn_off_holds_without_copy_fallback() -> Result<()> {
    if std::env::var("CLOUDSYNC_USN_ACCESS").as_deref() != Ok("off") {
        let exe = std::env::current_exe()?;
        let out = std::process::Command::new(exe)
            .env("CLOUDSYNC_USN_ACCESS", "off")
            .args([
                "--exact",
                "server_restore_no_copy_tests::server_restore_no_copy_usn_off_holds_without_copy_fallback",
                "--nocapture",
            ])
            .output()?;
        ensure!(
            out.status.success(),
            "child USN=off test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(());
    }
    let t = tempfile::tempdir()?;
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root)?;
    let prior = b"usn-off-H-bytes";
    let current = b"usn-off-O-bytes";
    let live = root.join("item.bin");
    fs::write(&live, current)?;
    let server = Server::open(&root, &state, "restore-p0-usn-off-token".into())?;
    let history_id = new_id();
    let h_path = server.w.work.join(format!("retired-{history_id}"));
    {
        let f = security::create_private_final_stage_io(&h_path)?;
        f.writer_at(0).write_all(prior)?;
        f.sync_all()?;
    }
    let prior_entry = manifest(&prior[..])?.entry();
    let (head, epoch) = {
        let db = server.db.lock().unwrap();
        storage::record_version(&db.db, &history_id, "item.bin", &prior_entry)?;
        (db.entry("item.bin")?, db.epoch()?)
    };
    let orig_o_id = security::full_file_identity_handle(&File::open(&live)?)?;
    let orig_h_id = security::full_file_identity_handle(&File::open(&h_path)?)?;
    let q = RestoreQuery {
        id: history_id,
        operation: digest(b"usn-off-restore-op"),
        epoch,
        basis: head.revision,
        path: Some("item.bin".into()),
    };
    ensure!(
        server.restore_version(q.clone(), "item.bin".into()).is_err(),
        "CLOUDSYNC_USN_ACCESS=off must HOLD without copy fallback"
    );
    ensure!(
        security::full_file_identity_handle(&File::open(&live)?)? == orig_o_id
            && fs::read(&live)? == current
            && security::full_file_identity_handle(&File::open(&h_path)?)? == orig_h_id
            && fs::read(&h_path)? == prior
    );
    ensure!(storage::staging(&server.w)? == 0);
    let db = server.db.lock().unwrap();
    ensure!(db.restore_receipt(&q)?.is_none() && db.pending()?.is_none());
    Ok(())
}

#[test]
fn server_restore_no_copy_quota_refusal_leaves_zero_stage() -> Result<()> {
    // 1. workspace_bytes exceeded
    {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let prior = vec![0x41u8; 4096];
        let current = b"tiny";
        let policy = storage::Policy {
            workspace_bytes: 1024,
            ..Default::default()
        };
        let (server, ver_h) = seed_h_and_o(&root, &state, &prior, current, storage::Policy::default())?;
        drop(server);
        let server = Server::open_with_policy(&root, &state, "restore-p0-quota-ws".into(), policy)?;
        let (head, epoch) = {
            let db = server.db.lock().unwrap();
            (db.entry("item.bin")?, db.epoch()?)
        };
        let q = RestoreQuery {
            id: ver_h.id,
            operation: digest(b"quota-workspace-exceeded"),
            epoch,
            basis: head.revision,
            path: Some("item.bin".into()),
        };
        ensure!(server.restore_version(q.clone(), "item.bin".into()).is_err());
        ensure!(fs::read(root.join("item.bin"))? == current);
        ensure!(storage::staging(&server.w)? == 0);
    }
    // 2. staging_bytes exceeded
    {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let prior = vec![0x42u8; 4096];
        let current = b"tiny";
        let (server, ver_h) = seed_h_and_o(&root, &state, &prior, current, storage::Policy::default())?;
        drop(server);
        let policy = storage::Policy {
            staging_bytes: 1024,
            ..Default::default()
        };
        let server = Server::open_with_policy(&root, &state, "restore-p0-quota-stage".into(), policy)?;
        let (head, epoch) = {
            let db = server.db.lock().unwrap();
            (db.entry("item.bin")?, db.epoch()?)
        };
        let q = RestoreQuery {
            id: ver_h.id,
            operation: digest(b"quota-staging-exceeded"),
            epoch,
            basis: head.revision,
            path: Some("item.bin".into()),
        };
        ensure!(server.restore_version(q.clone(), "item.bin".into()).is_err());
        ensure!(fs::read(root.join("item.bin"))? == current);
        ensure!(storage::staging(&server.w)? == 0);
    }
    Ok(())
}

#[test]
fn server_restore_no_copy_prune_history_and_corrupt_h_abandon() -> Result<()> {
    // 1. Corrupt H during copy -> abandon() cleanly removes ONLY the exact unpublished stage
    {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let prior = b"valid-source-H-before-corruption";
        let current = b"current-live-O-must-survive";
        let (server, ver_h) = seed_h_and_o(&root, &state, prior, current, storage::Policy::default())?;
        let live = root.join("item.bin");
        let orig_o_id = security::full_file_identity_handle(&File::open(&live)?)?;
        let h_path = server.w.work.join(format!("retired-{}", ver_h.id));
        // Corrupt H in-place so BLAKE3 mismatches version.entry.hash
        {
            let mut f = fs::OpenOptions::new().write(true).open(&h_path)?;
            f.write_all(b"CORRUPTED")?;
            f.sync_all()?;
        }
        let (head, epoch) = {
            let db = server.db.lock().unwrap();
            (db.entry("item.bin")?, db.epoch()?)
        };
        let q = RestoreQuery {
            id: ver_h.id,
            operation: digest(b"corrupt-h-abandon-op"),
            epoch,
            basis: head.revision,
            path: Some("item.bin".into()),
        };
        ensure!(server.restore_version(q.clone(), "item.bin".into()).is_err());
        ensure!(
            security::full_file_identity_handle(&File::open(&live)?)? == orig_o_id
                && fs::read(&live)? == current
        );
        ensure!(storage::staging(&server.w)? == 0);
        let census = workspace_census(&root, &server.w.work)?;
        for e in &census {
            ensure!(
                !e.rel.contains(".cloudsync-localapply-"),
                "leaked unpublished stage after corrupt H: {}",
                e.rel
            );
        }
    }
    // 2. prune_history preserves live/referenced archives; restoring H never deletes H
    {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let prior = b"gc-preserved-H-payload";
        let current = b"gc-overwritten-O-payload";
        let (server, ver_h) = seed_h_and_o(&root, &state, prior, current, storage::Policy::default())?;
        let h_path = server.w.work.join(format!("retired-{}", ver_h.id));
        let orig_h_id = security::full_file_identity_handle(&File::open(&h_path)?)?;
        let (head, epoch) = {
            let db = server.db.lock().unwrap();
            (db.entry("item.bin")?, db.epoch()?)
        };
        let q = RestoreQuery {
            id: ver_h.id.clone(),
            operation: digest(b"gc-restore-op"),
            epoch,
            basis: head.revision,
            path: Some("item.bin".into()),
        };
        server.restore_version(q, "item.bin".into())?;
        ensure!(h_path.exists() && security::full_file_identity_handle(&File::open(&h_path)?)? == orig_h_id);
        let pruned = {
            let db = server.db.lock().unwrap();
            storage::prune_history(&server.w, &db, &storage::Policy::default())?
        };
        ensure!(pruned == 0, "default policy must retain both fresh archives");
        ensure!(h_path.exists() && fs::read(&h_path)? == prior);
    }
    Ok(())
}
