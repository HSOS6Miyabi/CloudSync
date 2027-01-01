use axum::{
    body::{to_bytes, Body},
    http::{Method, Request, StatusCode},
    Router,
};
use cloudsync::{
    allow_roots::Binding,
    client::Client,
    immutable_pack::{
        append_generation, delete_entry, load_manifest, prepare_scoped, read_committed_record,
        rebuild_index, Domain, Format, GroupMode, Manifest as PackManifest, PackBuilder, Placement,
        DEFAULT_DATA_TARGET, DEFAULT_PREVIEW_SOFT,
    },
    index::Mutation,
    local_managed_repository::{Authority, LocalManagedRepository},
    model::*,
    repository_key_codec::{pack_binding, KeySuite, PublicParameters},
    server::{Missing, Server, Upload},
    storage::{Policy, Usage, Version},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::mpsc,
    time::Instant,
};
use tower::ServiceExt;

const TOKEN: &str = "task-e-acceptance-token-20261227";

/// Self-contained FIPS 180-4 SHA-256 implementation for deterministic byte & tree digests.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for b in sha256_bytes(data) {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn verify_sqlite_integrity(conn: &rusqlite::Connection, label: &str) -> String {
    let integrity: String = conn
        .query_row("PRAGMA main.integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("{label}: integrity_check query failed: {e}"));
    assert_eq!(integrity, "ok", "{label}: SQLite integrity_check != ok: {integrity}");
    let fk_errors = conn
        .prepare("PRAGMA main.foreign_key_check")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count();
    assert_eq!(fk_errors, 0, "{label}: SQLite foreign_key_check found {fk_errors} violations");
    integrity
}

fn tree_sha256(root: &Path) -> (usize, u64, String) {
    fn walk(base: &Path, dir: &Path, map: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case(".cloudsync-work")
                || name.eq_ignore_ascii_case(".cloudsync-managed-state")
            {
                continue;
            }
            if path.is_dir() {
                walk(base, &path, map);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                map.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files);
    let mut acc = Vec::new();
    let mut total_bytes = 0u64;
    for (rel, bytes) in &files {
        total_bytes += bytes.len() as u64;
        acc.extend_from_slice(&(rel.len() as u32).to_le_bytes());
        acc.extend_from_slice(rel.as_bytes());
        acc.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        acc.extend_from_slice(&sha256_bytes(bytes));
    }
    (files.len(), total_bytes, sha256_hex(&acc))
}

fn deterministic_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x as u8).wrapping_add((i & 0xFF) as u8)
        })
        .collect()
}

struct HostedServer {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    addr: std::net::SocketAddr,
    url: String,
}
impl HostedServer {
    fn start(server: &Server) -> Self {
        Self::start_at(server, "127.0.0.1:0".parse().unwrap())
    }
    fn start_at(server: &Server, target_addr: std::net::SocketAddr) -> Self {
        let s = server.clone();
        let (tx, rx) = mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let mut last_err = None;
                let mut bound = None;
                for _ in 0..40 {
                    match tokio::net::TcpListener::bind(target_addr).await {
                        Ok(l) => {
                            bound = Some(l);
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        }
                    }
                }
                let listener = bound.unwrap_or_else(|| panic!("bind {target_addr} failed: {:?}", last_err));
                let actual_addr = listener.local_addr().unwrap();
                tx.send(actual_addr).unwrap();
                axum::serve(cloudsync::listener::low_latency(listener), s.router())
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });
        let addr = rx.recv().unwrap();
        let url = format!("http://{addr}");
        Self { stop: Some(stop), thread: Some(thread), addr, url }
    }
    fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}
impl Drop for HostedServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn put_file(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

async fn app_req(app: &Router, method: Method, uri: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    (resp.status(), to_bytes(resp.into_body(), 32 * 1024 * 1024).await.unwrap().to_vec())
}

async fn app_upload_commit(app: &Router, m: Mutation, bytes: &[u8]) -> (StatusCode, Vec<u8>, usize, usize) {
    let mf = manifest(bytes).unwrap();
    let total_chunks = mf.chunks.len();
    let (st, b) = app_req(
        app,
        Method::POST,
        "/v1/upload",
        serde_json::to_vec(&Upload { mutation: m.clone(), manifest: mf.clone() }).unwrap(),
    )
    .await;
    if !st.is_success() {
        return (st, b, 0, total_chunks);
    }
    let missing: Missing = serde_json::from_slice(&b).unwrap();
    let missing_count = missing.missing.len();
    for idx in missing.missing {
        let c = &mf.chunks[idx];
        let slice = bytes[c.offset as usize..c.offset as usize + c.len as usize].to_vec();
        let (cst, cb) = app_req(
            app,
            Method::PUT,
            &format!("/v1/upload/chunk?id={}&index={idx}", m.id),
            slice,
        )
        .await;
        assert_eq!(cst, StatusCode::NO_CONTENT, "chunk PUT failed: {}", String::from_utf8_lossy(&cb));
    }
    let (cm_st, cm_b) = app_req(app, Method::POST, "/v1/commit", serde_json::to_vec(&m).unwrap()).await;
    (cm_st, cm_b, missing_count, total_chunks)
}

#[test]
fn e2e_dual_client_delta_conflict_rename_delete_archive_and_restore() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let started = Instant::now();
    let temp = tempfile::tempdir().unwrap();
    let srv_root = temp.path().join("server");
    let srv_state = temp.path().join("server-state");
    fs::create_dir(&srv_root).unwrap();
    let server = Server::open(&srv_root, &srv_state, TOKEN.into()).unwrap();
    let mut hosted = HostedServer::start(&server);

    let a_root = temp.path().join("client-a");
    let a_state = temp.path().join("client-a-state");
    let b_root = temp.path().join("client-b");
    let b_state = temp.path().join("client-b-state");
    fs::create_dir(&a_root).unwrap();
    fs::create_dir(&b_root).unwrap();
    let mut client_a = Client::open(&a_root, &a_state, hosted.url.clone(), TOKEN.into(), false).unwrap();
    let mut client_b = Client::open(&b_root, &b_state, hosted.url.clone(), TOKEN.into(), false).unwrap();

    // 1. Multi-chunk initial sync + partial edit with verified chunk reuse
    let base_multi = deterministic_payload(101, 2 * MAX_CHUNK + 16384);
    put_file(&a_root, "docs/large.bin", &base_multi);
    put_file(&a_root, "docs/rename_me.txt", b"rename lineage original");
    put_file(&a_root, "docs/delete_me.txt", b"ephemeral content before tombstone");
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();
    assert_eq!(fs::read(b_root.join("docs/large.bin")).unwrap(), base_multi);
    assert_eq!(tree_sha256(&a_root), tree_sha256(&b_root));
    assert_eq!(tree_sha256(&a_root), tree_sha256(&srv_root));

    let mut edited_multi = base_multi.clone();
    edited_multi.extend_from_slice(&deterministic_payload(202, 12288));
    let old_mf = manifest(&base_multi[..]).unwrap();
    let new_mf = manifest(&edited_multi[..]).unwrap();
    let shared_chunks = new_mf
        .chunks
        .iter()
        .filter(|nc| old_mf.chunks.iter().any(|oc| oc.hash == nc.hash))
        .count();
    assert!(shared_chunks >= 2, "expected prefix chunks to be reusable across partial append");

    put_file(&a_root, "docs/large.bin", &edited_multi);
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();
    assert_eq!(fs::read(b_root.join("docs/large.bin")).unwrap(), edited_multi);

    // 2. Concurrent offline writes -> deterministic winner + conflict copy preservation
    let concurrent_a = b"concurrent edit authored on client A".to_vec();
    let concurrent_b = b"concurrent edit authored on client B".to_vec();
    put_file(&a_root, "collab/shared.txt", b"common ancestor baseline");
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();

    put_file(&a_root, "collab/shared.txt", &concurrent_a);
    put_file(&b_root, "collab/shared.txt", &concurrent_b);
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();

    let collab_files_b: Vec<Vec<u8>> = fs::read_dir(b_root.join("collab"))
        .unwrap()
        .map(|e| fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(
        collab_files_b.contains(&concurrent_a) && collab_files_b.contains(&concurrent_b),
        "both concurrent versions must be preserved via live file + conflict copy"
    );
    assert_eq!(tree_sha256(&a_root), tree_sha256(&b_root));
    assert_eq!(tree_sha256(&a_root), tree_sha256(&srv_root));

    // 3. Rename & Delete -> archive verification
    fs::rename(a_root.join("docs/rename_me.txt"), a_root.join("docs/renamed_final.txt")).unwrap();
    fs::remove_file(a_root.join("docs/delete_me.txt")).unwrap();
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();
    assert!(!b_root.join("docs/rename_me.txt").exists());
    assert_eq!(fs::read(b_root.join("docs/renamed_final.txt")).unwrap(), b"rename lineage original");
    assert!(!b_root.join("docs/delete_me.txt").exists());
    assert!(!srv_root.join("docs/delete_me.txt").exists());

    // 4. History listing, download, restore (deleted + overwritten) & duplicate restore idempotency
    let http = reqwest::blocking::Client::new();
    let del_versions: Vec<Version> = http
        .get(format!("{}/v1/history?path=docs/delete_me.txt", hosted.url))
        .bearer_auth(TOKEN)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(del_versions.len(), 1);
    let archived_bytes = http
        .get(format!("{}/v1/history/file?id={}", hosted.url, del_versions[0].id))
        .bearer_auth(TOKEN)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .unwrap();
    assert_eq!(&archived_bytes[..], b"ephemeral content before tombstone");

    let (epoch, del_basis) = {
        let db = server.db.lock().unwrap();
        (db.epoch().unwrap(), db.entry("docs/delete_me.txt").unwrap().revision)
    };
    let restore_op = digest(b"dual-client-restore-deleted-op");
    let restore_body = serde_json::json!({
        "id": del_versions[0].id,
        "operation": restore_op,
        "epoch": epoch,
        "basis": del_basis,
        "path": "docs/delete_me.txt"
    });
    let r1: Entry = http
        .post(format!("{}/v1/history/restore", hosted.url))
        .bearer_auth(TOKEN)
        .json(&restore_body)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    let seq_after_first = server.db.lock().unwrap().seq().unwrap();
    // Replay identical restore request -> idempotent receipt, no double sequence bump
    let r2: Entry = http
        .post(format!("{}/v1/history/restore", hosted.url))
        .bearer_auth(TOKEN)
        .json(&restore_body)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(r1, r2, "duplicate restore replay must return exact same receipt entry");
    assert_eq!(server.db.lock().unwrap().seq().unwrap(), seq_after_first);

    // Also restore overwritten large.bin back to base_multi
    let large_versions: Vec<Version> = http
        .get(format!("{}/v1/history?path=docs/large.bin", hosted.url))
        .bearer_auth(TOKEN)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(large_versions.len(), 1);
    let large_basis = server.db.lock().unwrap().entry("docs/large.bin").unwrap().revision;
    let restore_large = serde_json::json!({
        "id": large_versions[0].id,
        "operation": digest(b"dual-client-restore-overwritten-large"),
        "epoch": epoch,
        "basis": large_basis,
        "path": "docs/large.bin"
    });
    let _: Entry = http
        .post(format!("{}/v1/history/restore", hosted.url))
        .bearer_auth(TOKEN)
        .json(&restore_large)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();

    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();
    assert_eq!(fs::read(a_root.join("docs/delete_me.txt")).unwrap(), b"ephemeral content before tombstone");
    assert_eq!(fs::read(b_root.join("docs/delete_me.txt")).unwrap(), b"ephemeral content before tombstone");
    assert_eq!(fs::read(a_root.join("docs/large.bin")).unwrap(), base_multi);
    assert_eq!(fs::read(b_root.join("docs/large.bin")).unwrap(), base_multi);

    let (count_s, bytes_s, digest_s) = tree_sha256(&srv_root);
    assert_eq!((count_s, bytes_s, digest_s.clone()), tree_sha256(&a_root));
    assert_eq!((count_s, bytes_s, digest_s.clone()), tree_sha256(&b_root));
    verify_sqlite_integrity(&server.db.lock().unwrap().db, "dual_client_server");
    verify_sqlite_integrity(&client_a.db.db, "dual_client_a");
    verify_sqlite_integrity(&client_b.db.db, "dual_client_b");
    hosted.shutdown();
    println!(
        "TASK_E_DUAL_CLIENT_PASS files={count_s} live_bytes={bytes_s} tree_sha256={digest_s} elapsed_ms={}",
        started.elapsed().as_millis()
    );
}

#[tokio::test]
async fn e2e_fault_injection_quota_staging_partial_replay_sqlite_and_restart() {
    let started = Instant::now();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("srv-root");
    let state = temp.path().join("srv-state");
    fs::create_dir(&root).unwrap();

    let tight_policy = Policy {
        workspace_bytes: 24 * 1024,
        staging_bytes: 24 * 1024,
        ..Policy::default()
    };
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), tight_policy).unwrap();
    let app = s.router();
    let epoch = s.db.lock().unwrap().epoch().unwrap();

    // Seed initial 8 KiB file via real upload path (8K upload + 8K publish candidate <= 24K stage)
    let v1 = deterministic_payload(301, 8192);
    let m1 = Mutation {
        id: digest(b"fault-seed-v1"),
        path: "item.bin".into(),
        epoch: epoch.clone(),
        basis: 0,
        entry: manifest(&v1[..]).unwrap().entry(),
    };
    assert_eq!(app_upload_commit(&app, m1.clone(), &v1).await.0, StatusCode::OK);
    let v1_entry = s.db.lock().unwrap().entry("item.bin").unwrap();
    let seq_v1 = s.db.lock().unwrap().seq().unwrap();

    // Fault 1: Staging quota exhaustion (> 24 KiB) preserves exact prior state
    let too_big_stage = deterministic_payload(302, 28 * 1024);
    let m_stage_quota = Mutation {
        id: digest(b"fault-stage-quota"),
        path: "item.bin".into(),
        epoch: epoch.clone(),
        basis: v1_entry.revision,
        entry: manifest(&too_big_stage[..]).unwrap().entry(),
    };
    let (st_sq, _, _, _) = app_upload_commit(&app, m_stage_quota.clone(), &too_big_stage).await;
    assert!(!st_sq.is_success(), "staging quota overflow must fail");
    assert_eq!(fs::read(root.join("item.bin")).unwrap(), v1);
    assert_eq!(s.db.lock().unwrap().seq().unwrap(), seq_v1);
    assert!(s.db.lock().unwrap().receipt(&m_stage_quota).unwrap().is_none());

    // Fault 2: Workspace live quota exhaustion (8 KiB + 20 KiB new file > 24 KiB)
    let second_10k = deterministic_payload(303, 10 * 1024);
    let m_second = Mutation {
        id: digest(b"fault-seed-second-10k"),
        path: "peer.bin".into(),
        epoch: epoch.clone(),
        basis: 0,
        entry: manifest(&second_10k[..]).unwrap().entry(),
    };
    assert_eq!(app_upload_commit(&app, m_second, &second_10k).await.0, StatusCode::OK);
    let seq_after_peer = s.db.lock().unwrap().seq().unwrap();

    let live_overflow = deterministic_payload(304, 10 * 1024); // 8K + 10K + 10K = 28K > 24K live, while 10K+10K <= 24K stage
    let m_live_quota = Mutation {
        id: digest(b"fault-live-quota"),
        path: "overflow.bin".into(),
        epoch: epoch.clone(),
        basis: 0,
        entry: manifest(&live_overflow[..]).unwrap().entry(),
    };
    let (st_lq, _, _, _) = app_upload_commit(&app, m_live_quota.clone(), &live_overflow).await;
    assert!(!st_lq.is_success(), "workspace live quota overflow must fail");
    assert!(!root.join("overflow.bin").exists());
    assert_eq!(s.db.lock().unwrap().seq().unwrap(), seq_after_peer);
    assert!(s.db.lock().unwrap().receipt(&m_live_quota).unwrap().is_none());

    // Fault 3: Partial/truncated chunk write, corrupted staging, and missing staging
    let v2 = deterministic_payload(305, 4096);
    let mf_v2 = manifest(&v2[..]).unwrap();
    let m_partial = Mutation {
        id: digest(b"fault-partial-and-corrupt"),
        path: "item.bin".into(),
        epoch: epoch.clone(),
        basis: v1_entry.revision,
        entry: mf_v2.entry(),
    };
    let (prep_st, _) = app_req(
        &app,
        Method::POST,
        "/v1/upload",
        serde_json::to_vec(&Upload { mutation: m_partial.clone(), manifest: mf_v2.clone() }).unwrap(),
    )
    .await;
    assert_eq!(prep_st, StatusCode::OK);
    // 3a: Truncated chunk write
    let (trunc_st, _) = app_req(
        &app,
        Method::PUT,
        &format!("/v1/upload/chunk?id={}&index=0", m_partial.id),
        v2[..v2.len() - 17].to_vec(),
    )
    .await;
    assert!(!trunc_st.is_success(), "truncated chunk must be rejected");
    assert!(!app_req(&app, Method::POST, "/v1/commit", serde_json::to_vec(&m_partial).unwrap()).await.0.is_success());

    // 3b: Valid chunk uploaded, then 1-byte corruption in staged file
    assert_eq!(
        app_req(
            &app,
            Method::PUT,
            &format!("/v1/upload/chunk?id={}&index=0", m_partial.id),
            v2.clone(),
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let stage_file = s.w.work.join(format!("upload-{}", m_partial.id));
    let mut corrupted = fs::read(&stage_file).unwrap();
    corrupted[0] ^= 0xFF;
    fs::write(&stage_file, &corrupted).unwrap();
    assert!(!app_req(&app, Method::POST, "/v1/commit", serde_json::to_vec(&m_partial).unwrap()).await.0.is_success());
    assert_eq!(fs::read(root.join("item.bin")).unwrap(), v1);

    // 3c: Missing stage file
    fs::remove_file(&stage_file).unwrap();
    assert!(!app_req(&app, Method::POST, "/v1/commit", serde_json::to_vec(&m_partial).unwrap()).await.0.is_success());
    assert_eq!(fs::read(root.join("item.bin")).unwrap(), v1);
    assert_eq!(s.db.lock().unwrap().seq().unwrap(), seq_after_peer);

    // Fault 4: Valid v2 commit + Duplicate commit replay + Mismatched ID reuse + Server Restart replay
    let m_v2_ok = Mutation {
        id: digest(b"fault-valid-v2-commit"),
        path: "item.bin".into(),
        epoch: epoch.clone(),
        basis: v1_entry.revision,
        entry: mf_v2.entry(),
    };
    let (ok_st, ok_body, _, _) = app_upload_commit(&app, m_v2_ok.clone(), &v2).await;
    assert_eq!(ok_st, StatusCode::OK);
    let ack1: Entry = serde_json::from_slice(&ok_body).unwrap();
    let seq_v2 = s.db.lock().unwrap().seq().unwrap();

    // Replay exact commit
    let (rep_st, rep_body) = app_req(&app, Method::POST, "/v1/commit", serde_json::to_vec(&m_v2_ok).unwrap()).await;
    assert_eq!(rep_st, StatusCode::OK);
    let ack2: Entry = serde_json::from_slice(&rep_body).unwrap();
    assert_eq!(ack1, ack2);
    assert_eq!(s.db.lock().unwrap().seq().unwrap(), seq_v2);
    assert_eq!(cloudsync::storage::list(&s.db.lock().unwrap(), Some("item.bin"), None, 16).unwrap().len(), 1);

    // Parameter-mismatched reuse of committed mutation ID must be rejected
    let mut m_tampered = m_v2_ok.clone();
    m_tampered.path = "other.bin".into();
    assert!(!app_req(&app, Method::POST, "/v1/commit", serde_json::to_vec(&m_tampered).unwrap()).await.0.is_success());

    // Pre-restart SQLite integrity check, then close & reopen Server with tighter quota so restore of 8 KiB fails!
    verify_sqlite_integrity(&s.db.lock().unwrap().db, "fault_server_pre_restart");
    let hist_id = cloudsync::storage::list(&s.db.lock().unwrap(), Some("item.bin"), None, 16).unwrap()[0].id.clone();
    drop(app);
    drop(s);

    // Reopen 1: Tight workspace_bytes = 15 KiB (current live = 4K + 10K = 14K; restoring 8K -> 18K > 15K!)
    let s_tight_restore = Server::open_with_policy(
        &root,
        &state,
        TOKEN.into(),
        Policy { workspace_bytes: 15 * 1024, staging_bytes: 24 * 1024, ..Policy::default() },
    )
    .unwrap();
    let app_tr = s_tight_restore.router();
    verify_sqlite_integrity(&s_tight_restore.db.lock().unwrap().db, "fault_server_post_restart_1");
    // Post-restart replay of committed m_v2_ok still returns exact receipt
    let (post_rep_st, post_rep_b) = app_req(&app_tr, Method::POST, "/v1/commit", serde_json::to_vec(&m_v2_ok).unwrap()).await;
    assert_eq!(post_rep_st, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&post_rep_b).unwrap(), ack1);

    let v2_live = s_tight_restore.db.lock().unwrap().entry("item.bin").unwrap();
    let restore_req = serde_json::json!({
        "id": hist_id,
        "operation": digest(b"fault-restore-quota-then-retry"),
        "epoch": epoch,
        "basis": v2_live.revision,
        "path": "item.bin"
    });
    let (rq_st, _) = app_req(&app_tr, Method::POST, "/v1/history/restore", serde_json::to_vec(&restore_req).unwrap()).await;
    assert!(!rq_st.is_success(), "restore exceeding workspace quota must be refused");
    assert_eq!(fs::read(root.join("item.bin")).unwrap(), v2);
    drop(app_tr);
    drop(s_tight_restore);

    // Reopen 2: Expanded policy (128 KiB) -> retry exact same restore operation ID succeeds once, then test SQLite disk-full
    let s_expanded = Server::open_with_policy(
        &root,
        &state,
        TOKEN.into(),
        Policy { workspace_bytes: 512 * 1024, staging_bytes: 256 * 1024, ..Policy::default() },
    )
    .unwrap();
    let app_ex = s_expanded.router();
    let (rok_st, _) = app_req(&app_ex, Method::POST, "/v1/history/restore", serde_json::to_vec(&restore_req).unwrap()).await;
    assert_eq!(rok_st, StatusCode::OK);
    assert_eq!(fs::read(root.join("item.bin")).unwrap(), v1);

    // Fault 5: SQLite disk-full / page exhaustion fault injection via PRAGMA max_page_count
    {
        let db = s_expanded.db.lock().unwrap();
        db.db.execute_batch("VACUUM;").unwrap();
        let pc: i64 = db.db.query_row("PRAGMA main.page_count", [], |r| r.get(0)).unwrap();
        let capped: i64 = db.db.query_row(&format!("PRAGMA main.max_page_count = {}", pc + 1), [], |r| r.get(0)).unwrap();
        assert_eq!(capped, pc + 1);
    }
    let mut hit_disk_full_at = None;
    for k in 0..24usize {
        let payload = deterministic_payload(900 + k as u64, 2048);
        let mk = Mutation {
            id: digest(format!("sqlite-full-probe-{k}").as_bytes()),
            path: format!("disk-probe-file-{k:02}-padding-for-btree-page-split.bin"),
            epoch: epoch.clone(),
            basis: 0,
            entry: manifest(&payload[..]).unwrap().entry(),
        };
        let (st, _, _, _) = app_upload_commit(&app_ex, mk.clone(), &payload).await;
        if !st.is_success() {
            hit_disk_full_at = Some((k, mk, payload));
            break;
        }
    }
    let (failed_k, failed_m, failed_payload) = hit_disk_full_at.expect("PRAGMA max_page_count cap must trigger SQLite full refusal");
    let was_post_prepare = {
        let db = s_expanded.db.lock().unwrap();
        verify_sqlite_integrity(&db.db, "fault_server_after_sqlite_full");
        assert!(db.receipt(&failed_m).unwrap().is_none(), "failed SQLite commit must not emit receipt");
        let pending_opt = db.pending().unwrap();
        if let Some(p) = &pending_opt {
            // SQLite full struck during finish() after prepare()+apply(): durable pending journal protects recovery.
            assert_eq!(p.apply.path, failed_m.path);
            assert_eq!(fs::read(root.join(&failed_m.path)).unwrap(), failed_payload);
            true
        } else {
            // SQLite full struck before prepare() committed: live tree must remain completely untouched.
            assert!(!root.join(&failed_m.path).exists(), "failed pre-prepare SQLite full must not publish live file");
            false
        }
    };
    {
        let db = s_expanded.db.lock().unwrap();
        let _: i64 = db.db.query_row("PRAGMA main.max_page_count = 1073741823", [], |r| r.get(0)).unwrap();
    }
    // Retry exact failed mutation after restoring disk space -> recovers pending or commits cleanly once!
    let retry_st = if was_post_prepare {
        app_req(&app_ex, Method::POST, "/v1/commit", serde_json::to_vec(&failed_m).unwrap()).await.0
    } else {
        app_upload_commit(&app_ex, failed_m.clone(), &failed_payload).await.0
    };
    assert_eq!(retry_st, StatusCode::OK);
    assert!(s_expanded.db.lock().unwrap().pending().unwrap().is_none());
    assert!(s_expanded.db.lock().unwrap().receipt(&failed_m).unwrap().is_some());
    assert_eq!(fs::read(root.join(&failed_m.path)).unwrap(), failed_payload);
    verify_sqlite_integrity(&s_expanded.db.lock().unwrap().db, "fault_server_final");
    println!(
        "TASK_E_FAULT_MATRIX_PASS sqlite_full_k={failed_k} final_seq={} elapsed_ms={}",
        s_expanded.db.lock().unwrap().seq().unwrap(),
        started.elapsed().as_millis()
    );
}

#[test]
fn e2e_large_directory_native_sqlite_sync_and_restart_audit() {
    let started = Instant::now();
    let temp = tempfile::tempdir().unwrap();
    let srv_root = temp.path().join("srv");
    let srv_state = temp.path().join("srv-state");
    let a_root = temp.path().join("a");
    let a_state = temp.path().join("a-state");
    let b_root = temp.path().join("b");
    let b_state = temp.path().join("b-state");
    for d in [&srv_root, &a_root, &b_root] {
        fs::create_dir(d).unwrap();
    }

    let server = Server::open(&srv_root, &srv_state, TOKEN.into()).unwrap();
    let mut hosted = HostedServer::start(&server);
    let mut client_a = Client::open(&a_root, &a_state, hosted.url.clone(), TOKEN.into(), false).unwrap();
    let mut client_b = Client::open(&b_root, &b_state, hosted.url.clone(), TOKEN.into(), false).unwrap();

    // 180 files across 18 nested directories (~2.1 MiB)
    for i in 0..180usize {
        let dir_idx = i / 10;
        let rel = format!("org-{:02}/team-{:02}/asset-{i:03}.dat", dir_idx / 3, dir_idx % 3);
        let len = 4096 + (i % 9) * 1536;
        put_file(&a_root, &rel, &deterministic_payload(10_000 + i as u64, len));
    }
    let t_seed = Instant::now();
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();
    let initial_sync_ms = t_seed.elapsed().as_millis();
    assert_eq!(tree_sha256(&a_root), tree_sha256(&b_root));
    assert_eq!(tree_sha256(&a_root), tree_sha256(&srv_root));

    // Mutation wave: 24 edits, 12 renames, 12 deletions, then 6 history restores
    for i in 0..24usize {
        let dir_idx = i / 10;
        let rel = format!("org-{:02}/team-{:02}/asset-{i:03}.dat", dir_idx / 3, dir_idx % 3);
        put_file(&a_root, &rel, &deterministic_payload(20_000 + i as u64, 6144 + i * 37));
    }
    for i in 120..132usize {
        let dir_idx = i / 10;
        let old_rel = format!("org-{:02}/team-{:02}/asset-{i:03}.dat", dir_idx / 3, dir_idx % 3);
        let new_rel = format!("org-{:02}/team-{:02}/renamed-{i:03}.dat", dir_idx / 3, dir_idx % 3);
        fs::rename(a_root.join(old_rel), a_root.join(new_rel)).unwrap();
    }
    let mut deleted_paths = Vec::new();
    for i in 150..162usize {
        let dir_idx = i / 10;
        let rel = format!("org-{:02}/team-{:02}/asset-{i:03}.dat", dir_idx / 3, dir_idx % 3);
        fs::remove_file(a_root.join(&rel)).unwrap();
        deleted_paths.push(rel);
    }
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();

    let http = reqwest::blocking::Client::new();
    let epoch = server.db.lock().unwrap().epoch().unwrap();
    for rel in deleted_paths.iter().take(6) {
        let versions: Vec<Version> = http
            .get(format!("{}/v1/history?path={rel}", hosted.url))
            .bearer_auth(TOKEN)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(versions.len(), 1);
        let basis = server.db.lock().unwrap().entry(rel).unwrap().revision;
        let body = serde_json::json!({
            "id": versions[0].id,
            "operation": digest(format!("large-restore-{rel}").as_bytes()),
            "epoch": epoch,
            "basis": basis,
            "path": rel
        });
        let _: Entry = http
            .post(format!("{}/v1/history/restore", hosted.url))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .unwrap();
    }
    client_a.sync_once(true).unwrap();
    client_b.sync_once(true).unwrap();

    // Pre-restart SQLite integrity + usage accounting check
    let pre_srv_ic = verify_sqlite_integrity(&server.db.lock().unwrap().db, "large_srv_pre_restart");
    let pre_a_ic = verify_sqlite_integrity(&client_a.db.db, "large_a_pre_restart");
    let pre_b_ic = verify_sqlite_integrity(&client_b.db.db, "large_b_pre_restart");
    let pre_usage: Usage = cloudsync::storage::usage(&server.w, &server.db.lock().unwrap()).unwrap();
    let pre_tree = tree_sha256(&srv_root);
    assert_eq!(pre_tree.0, 174); // 180 - 12 deleted + 6 restored = 174 live files
    assert_eq!(pre_usage.live_bytes, pre_tree.1);
    assert_eq!(pre_usage.staging_bytes, 0);
    assert_eq!(pre_usage.unmanaged_bytes, pre_usage.history_bytes);
    assert!(pre_usage.history_bytes > 0);

    // Full restart of Server, Client A, and Client B on the same endpoint port
    let saved_addr = hosted.addr;
    hosted.shutdown();
    drop(client_a);
    drop(client_b);
    drop(server);

    let server2 = Server::open(&srv_root, &srv_state, TOKEN.into()).unwrap();
    let mut hosted2 = HostedServer::start_at(&server2, saved_addr);
    let mut client_a2 = Client::open(&a_root, &a_state, hosted2.url.clone(), TOKEN.into(), false).unwrap();
    let mut client_b2 = Client::open(&b_root, &b_state, hosted2.url.clone(), TOKEN.into(), false).unwrap();

    let post_srv_ic = verify_sqlite_integrity(&server2.db.lock().unwrap().db, "large_srv_post_restart");
    let post_a_ic = verify_sqlite_integrity(&client_a2.db.db, "large_a_post_restart");
    let post_b_ic = verify_sqlite_integrity(&client_b2.db.db, "large_b_post_restart");
    client_a2.sync_once(true).unwrap();
    client_b2.sync_once(true).unwrap();

    let post_usage = cloudsync::storage::usage(&server2.w, &server2.db.lock().unwrap()).unwrap();
    assert_eq!(post_usage.live_bytes, pre_usage.live_bytes);
    assert_eq!(post_usage.history_bytes, pre_usage.history_bytes);
    assert_eq!(post_usage.unmanaged_bytes, pre_usage.unmanaged_bytes);
    assert_eq!(post_usage.staging_bytes, 0);
    assert_eq!(tree_sha256(&srv_root), pre_tree);
    assert_eq!(tree_sha256(&a_root), pre_tree);
    assert_eq!(tree_sha256(&b_root), pre_tree);
    hosted2.shutdown();
    println!(
        "TASK_E_LARGE_NATIVE_SQLITE_PASS files={} live_bytes={} history_bytes={} pre_ic={}/{}/{} post_ic={}/{}/{} tree_sha256={} init_sync_ms={} total_ms={}",
        pre_tree.0,
        pre_tree.1,
        post_usage.history_bytes,
        pre_srv_ic,
        pre_a_ic,
        pre_b_ic,
        post_srv_ic,
        post_a_ic,
        post_b_ic,
        pre_tree.2,
        initial_sync_ms,
        started.elapsed().as_millis()
    );
}

struct BenchPackGrant {
    root: PathBuf,
    binding: Binding,
    repo_id: String,
}
impl Authority for BenchPackGrant {
    fn root(&self, b: &Binding, r: &str, p: &Path) -> bool {
        b == &self.binding && r == self.repo_id && p == self.root
    }
    fn local_atomic(&self, p: &Path) -> bool {
        p == self.root
    }
    fn all_packs(&self, b: &Binding) -> bool {
        b == &self.binding
    }
    fn catalog(&self, b: &Binding) -> bool {
        b == &self.binding
    }
    fn object(&self, b: &Binding, _id: &str, _p: &str) -> bool {
        b == &self.binding
    }
    fn history(&self, b: &Binding, _id: &str, _p: &str) -> bool {
        b == &self.binding
    }
}

#[test]
fn e2e_large_directory_managed_pack_sqlite_and_cold_range_audit() {
    let started = Instant::now();
    let temp = tempfile::tempdir().unwrap();
    let stage_dir = temp.path().join("pack-stage");
    fs::create_dir(&stage_dir).unwrap();
    let repo_root = temp.path().canonicalize().unwrap().join("managed-pack-repo");
    let sqlite_path = temp.path().join("pack-companion-index.sqlite");

    let binding = Binding::new("local", "task-e-large-pack-audit", "owned-ntfs-root").unwrap();
    let repo_id = blake3::hash(b"task-e-large-pack-repository-20261227").to_hex().to_string();
    let grant = BenchPackGrant {
        root: repo_root.clone(),
        binding: binding.clone(),
        repo_id: repo_id.clone(),
    };
    let params = PublicParameters { scheme: 1, salt: [0x45; 32], key_version: 1 };
    let mk = KeySuite::new("synthetic-task-e-pack-master-key", &params, &binding).unwrap();
    let b_id = pack_binding(&binding).unwrap();
    let parent_id = blake3::hash(b"pack-root-parent").to_hex().to_string();

    let repo = LocalManagedRepository::initialize(&repo_root, binding.clone(), &repo_id, &grant).unwrap();
    let conn = rusqlite::Connection::open(&sqlite_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
         CREATE TABLE pack_generations (gen INTEGER PRIMARY KEY, pack_count INTEGER NOT NULL, entry_count INTEGER NOT NULL, manifest_sha256 TEXT NOT NULL);
         CREATE TABLE logical_files (logical_id TEXT PRIMARY KEY, dir_idx INTEGER NOT NULL, rel_path TEXT NOT NULL, rev INTEGER NOT NULL, plain_len INTEGER NOT NULL, sha256 TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);",
    )
    .unwrap();

    // Build 240 Data records across 24 directories (GroupMode::Directory per directory, Zstd + Crypt)
    let data_builder = PackBuilder::new(stage_dir.clone(), DEFAULT_DATA_TARGET).unwrap();
    let mut data_stages = Vec::new();
    let mut data_entries = Vec::with_capacity(240);
    let mut expected_data: BTreeMap<String, (String, u64, Vec<u8>)> = BTreeMap::new();
    for d in 0..24usize {
        let dir_id = blake3::hash(format!("pack-dir-{d:02}").as_bytes()).to_hex().to_string();
        let mut dir_records = Vec::with_capacity(10);
        for f in 0..10usize {
            let idx = d * 10 + f;
            let rel = format!("pack-dir-{d:02}/doc-{idx:03}.txt");
            let logical_id = blake3::hash(rel.as_bytes()).to_hex().to_string();
            let mut plain = format!("CloudSync Task-E Pack Record dir={d:02} file={idx:03} ").repeat(96).into_bytes();
            plain.extend_from_slice(&deterministic_payload(50_000 + idx as u64, 512));
            let src_ver = blake3::hash(&plain).to_hex().to_string();
            let enc = prepare_scoped(
                logical_id.clone(),
                src_ver,
                1,
                1,
                b_id.clone(),
                dir_id.clone(),
                Placement { parent_id: parent_id.clone(), temperature: 1 },
                Domain::Data,
                Format::Zstd,
                true,
                Some(1),
                &plain,
                &mk,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO logical_files VALUES (?1,?2,?3,1,?4,?5,0)",
                rusqlite::params![&logical_id, d as i64, &rel, plain.len() as i64, sha256_hex(&plain)],
            )
            .unwrap();
            expected_data.insert(logical_id, (dir_id.clone(), 1, plain));
            dir_records.push(enc);
        }
        let (st, en) = data_builder
            .build(Domain::Data, &dir_records, GroupMode::Directory, &mk)
            .unwrap();
        data_stages.extend(st);
        data_entries.extend(en);
    }
    assert_eq!(data_stages.len(), 24);
    assert_eq!(data_entries.len(), 240);
    let empty_manifest = PackManifest {
        generation: 0,
        binding_id: b_id.clone(),
        entries: BTreeMap::new(),
        packs: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    let m1 = append_generation(&repo, &empty_manifest, &data_stages, data_entries, &mk).unwrap();
    assert_eq!(m1.generation, 1);

    // Build 48 Preview records (~22 KiB incompressible each = ~1.05 MiB > 768 KiB -> multi-pack split!)
    let gallery_dir_id = blake3::hash(b"preview-gallery-dir").to_hex().to_string();
    let mut preview_records = Vec::with_capacity(48);
    let mut expected_previews: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for p in 0..48usize {
        let logical_id = blake3::hash(format!("preview-thumb-{p:03}").as_bytes()).to_hex().to_string();
        let thumb = deterministic_payload(70_000 + p as u64, 22 * 1024);
        let src_ver = blake3::hash(&thumb).to_hex().to_string();
        let enc = prepare_scoped(
            logical_id.clone(),
            src_ver,
            1,
            1,
            b_id.clone(),
            gallery_dir_id.clone(),
            Placement { parent_id: parent_id.clone(), temperature: 1 },
            Domain::Preview,
            Format::Raw,
            true,
            Some(1),
            &thumb,
            &mk,
        )
        .unwrap();
        expected_previews.insert(logical_id, thumb);
        preview_records.push(enc);
    }
    let preview_builder = PackBuilder::new(stage_dir.clone(), DEFAULT_PREVIEW_SOFT).unwrap();
    let (prev_stages, prev_entries) = preview_builder
        .build(Domain::Preview, &preview_records, GroupMode::Directory, &mk)
        .unwrap();
    assert!(prev_stages.len() >= 2, "48x22KiB previews must split across >= 2 packs under 768KiB target");
    let m2 = append_generation(&repo, &m1, &prev_stages, prev_entries, &mk).unwrap();
    assert_eq!(m2.generation, 2);

    // Incremental update (revision 2) for 16 Data records grouped by directory + tombstone deletion for 4 Data records
    let updated_ids: Vec<String> = expected_data.keys().take(16).cloned().collect();
    let mut updates_by_dir: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for (u_idx, lid) in updated_ids.iter().enumerate() {
        let (dir_id, _, _) = expected_data.get(lid).unwrap().clone();
        let new_plain = deterministic_payload(88_000 + u_idx as u64, 3072 + u_idx * 19);
        let src_ver = blake3::hash(&new_plain).to_hex().to_string();
        let enc = prepare_scoped(
            lid.clone(),
            src_ver,
            2,
            1,
            b_id.clone(),
            dir_id.clone(),
            Placement { parent_id: parent_id.clone(), temperature: 1 },
            Domain::Data,
            Format::Zstd,
            true,
            Some(1),
            &new_plain,
            &mk,
        )
        .unwrap();
        conn.execute(
            "UPDATE logical_files SET rev=2, plain_len=?1, sha256=?2 WHERE logical_id=?3",
            rusqlite::params![new_plain.len() as i64, sha256_hex(&new_plain), lid],
        )
        .unwrap();
        expected_data.insert(lid.clone(), (dir_id.clone(), 2, new_plain));
        updates_by_dir.entry(dir_id).or_default().push(enc);
    }
    let mut upd_stages = Vec::new();
    let mut upd_entries = Vec::new();
    for (_, group_recs) in &updates_by_dir {
        let (st, en) = data_builder
            .build(Domain::Data, group_recs, GroupMode::Directory, &mk)
            .unwrap();
        upd_stages.extend(st);
        upd_entries.extend(en);
    }
    let m3 = append_generation(&repo, &m2, &upd_stages, upd_entries, &mk).unwrap();
    assert_eq!(m3.generation, 3);

    let delete_ids: Vec<String> = expected_data.keys().skip(200).take(4).cloned().collect();
    let mut m_cur = m3;
    for lid in &delete_ids {
        let (_, rev, _) = expected_data.remove(lid).unwrap();
        m_cur = delete_entry(&repo, &m_cur, lid, Domain::Data, rev, &mk).unwrap();
        conn.execute("UPDATE logical_files SET deleted=1 WHERE logical_id=?1", [lid]).unwrap();
    }
    assert_eq!(m_cur.generation, 7);
    let gen7_bytes = fs::read(repo_root.join("pack-generations/generation-00000000000000000007")).unwrap();
    let gen7_sha256 = sha256_hex(&gen7_bytes);
    conn.execute(
        "INSERT INTO pack_generations VALUES (?1,?2,?3,?4)",
        rusqlite::params![m_cur.generation as i64, m_cur.packs.len() as i64, m_cur.entries.len() as i64, &gen7_sha256],
    )
    .unwrap();

    let pre_ic = verify_sqlite_integrity(&conn, "pack_sqlite_pre_restart");
    drop(conn);
    drop(repo);

    // Restart: reopen repository & SQLite database from disk, verify footer rebuild & cold range reads
    let repo2 = LocalManagedRepository::open(&repo_root, binding, &repo_id, &grant).unwrap();
    let conn2 = rusqlite::Connection::open(&sqlite_path).unwrap();
    let post_ic = verify_sqlite_integrity(&conn2, "pack_sqlite_post_restart");
    assert_eq!(repo2.latest_pack().unwrap(), 7);
    let loaded = load_manifest(&repo2, &b_id, 7, &mk).unwrap();
    assert_eq!(loaded, m_cur);

    let mut pack_bytes_total = 0u64;
    let mut pack_digest_acc = Vec::new();
    for (pid, pinfo) in &loaded.packs {
        let rebuilt = rebuild_index(&repo2, pinfo, &mk).unwrap();
        assert!(!rebuilt.is_empty());
        let raw_pack = fs::read(repo_root.join("packs").join(pid)).unwrap();
        assert_eq!(raw_pack.len() as u64, pinfo.len);
        pack_bytes_total += pinfo.len;
        pack_digest_acc.extend_from_slice(&sha256_bytes(&raw_pack));
    }
    let all_packs_sha256 = sha256_hex(&pack_digest_acc);

    // Verify cold range reads across tombstoned, updated, untouched Data & multi-pack Previews
    for lid in &delete_ids {
        assert!(read_committed_record(&repo2, &b_id, 7, lid, Domain::Data, &mk).is_err());
    }
    for (lid, (_, _, expected_bytes)) in expected_data.iter().step_by(7) {
        let got = read_committed_record(&repo2, &b_id, 7, lid, Domain::Data, &mk).unwrap();
        assert_eq!(&got, expected_bytes);
    }
    for (lid, expected_thumb) in expected_previews.iter().step_by(5) {
        let got = read_committed_record(&repo2, &b_id, 7, lid, Domain::Preview, &mk).unwrap();
        assert_eq!(&got, expected_thumb);
    }
    let live_sql_count: i64 = conn2
        .query_row("SELECT COUNT(*) FROM logical_files WHERE deleted=0", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_sql_count as usize, expected_data.len());
    println!(
        "TASK_E_LARGE_PACK_PASS data_live={} previews={} packs={} pack_bytes={} gen={} pre_ic={} post_ic={} gen7_sha256={} packs_sha256={} elapsed_ms={}",
        expected_data.len(),
        expected_previews.len(),
        loaded.packs.len(),
        pack_bytes_total,
        loaded.generation,
        pre_ic,
        post_ic,
        gen7_sha256,
        all_packs_sha256,
        started.elapsed().as_millis()
    );
}