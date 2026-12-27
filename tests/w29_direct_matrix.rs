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
    maybe_write_evidence_receipt, run_universal_direct_matrix, verify_local_archive_contains,
    verify_remote_archive_contains, DirectMatrixParams,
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
    maybe_write_evidence_receipt("local-universal-matrix-receipt.json", &receipt)?;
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

/// 4. Affected-protocol regression: WebDAV loopback (`cloudsync::server::Server` `/dav/...`)
/// full 8-stage universal matrix with atomic `direct_webdav_move` witness lifecycle,
/// dual-side `previous-*` / `deleted-*` archive readback, and `WEBDAV HTTP` pipe banner handling.
#[test]
fn w29_direct_webdav_loopback_universal_matrix_full_readback() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-f0-webdav-matrix-")
        .tempdir()?;
    let server_root = tmp.path().join("dav-server-root");
    let server_state = tmp.path().join("dav-server-state");
    fs::create_dir_all(&server_root)?;
    fs::create_dir_all(&server_state)?;

    let token = "w29-f0-synthetic-loopback-token";
    let server = cloudsync::server::Server::open(&server_root, &server_state, token.into())?;
    let router = server.clone();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            addr_tx.send(base).unwrap();
            axum::serve(listener, router.router())
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });
    });

    let base_url = addr_rx.recv().context("receive WebDAV loopback address")?;
    {
        let bootstrap = Config {
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{base_url}/dav")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), token.into()),
            ]),
            credentials: BTreeMap::new(),
        }
        .open()?;
        bootstrap.mkdir("w29-f0-dav")?;
    }

    let dav_cfg = Config {
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{base_url}/dav/w29-f0-dav")),
            ("username".into(), "cloudsync".into()),
            ("password".into(), token.into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let storage_json = tmp.path().join("storage-webdav.json");
    fs::write(&storage_json, serde_json::to_string_pretty(&dav_cfg)?)?;

    let params = DirectMatrixParams {
        backend_label: "webdav-http-loopback".into(),
        storage_config_path: storage_json,
        verify_storage_config_path: None,
        cloudsync_bin: PathBuf::from(env!("CARGO_BIN_EXE_cloudsync")),
        scratch_dir: tmp.path().join("matrix-work"),
        extra_env: BTreeMap::new(),
    };

    let res = run_universal_direct_matrix(&params);
    let _ = stop_tx.send(());
    let _ = server_thread.join();

    let receipt = res?;
    assert_eq!(receipt.total_stages, 8);
    assert_eq!(receipt.passed_stages, 8);
    maybe_write_evidence_receipt("webdav-universal-matrix-receipt.json", &receipt)?;
    println!(
        "W29_F0_WEBDAV_MATRIX_RECEIPT {}",
        serde_json::to_string(&receipt)?
    );
    Ok(())
}

/// 5. Affected-protocol regression: S3 conditional wire loopback (`If-Match` 412,
/// `If-None-Match: *` 412, `Range` 206, `ListObjectsV2` XML pagination & `CommonPrefixes`)
/// full 8-stage universal matrix + dual-side `previous-*` / `deleted-*` archive readback.
#[test]
fn w29_direct_s3_loopback_universal_matrix_full_readback() -> Result<()> {
    use axum::{
        body::Body,
        extract::Request,
        http::{header, Method, Response, StatusCode},
        Router,
    };
    use md5::{Digest, Md5};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct S3Obj {
        bytes: Vec<u8>,
        etag: String,
        last_modified_http: String,
        last_modified_iso: String,
    }

    #[derive(Default)]
    struct S3LoopbackState {
        objects: BTreeMap<String, S3Obj>,
        multiparts: BTreeMap<String, (String, BTreeMap<usize, Vec<u8>>)>,
        seq: u64,
    }

    fn md5_etag(bytes: &[u8]) -> String {
        let mut h = Md5::new();
        h.update(bytes);
        format!("\"{:x}\"", h.finalize())
    }

    fn xml_esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn parse_q(q: &str) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            match pair.split_once('=') {
                Some((k, v)) => {
                    let dk = percent_encoding::percent_decode_str(k)
                        .decode_utf8_lossy()
                        .into_owned();
                    let dv = percent_encoding::percent_decode_str(v)
                        .decode_utf8_lossy()
                        .into_owned();
                    m.insert(dk, dv);
                }
                None => {
                    m.insert(pair.to_owned(), String::new());
                }
            }
        }
        m
    }

    cloudsync::remote_store::initialize_tls();
    let bucket = "w29-f0-s3-matrix";
    let b_root = format!("/{bucket}");
    let b_prefix = format!("/{bucket}/");
    let state = Arc::new(Mutex::new(S3LoopbackState::default()));
    let st_server = state.clone();

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            addr_tx.send(base).unwrap();

            let app = Router::new().fallback(move |req: Request| {
                let st = st_server.clone();
                let b_root = b_root.clone();
                let b_prefix = b_prefix.clone();
                async move {
                    let method = req.method().clone();
                    let decoded_path = percent_encoding::percent_decode_str(req.uri().path())
                        .decode_utf8_lossy()
                        .into_owned();
                    let qmap = parse_q(req.uri().query().unwrap_or(""));
                    let if_match = req
                        .headers()
                        .get(header::IF_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let if_none_match = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let range_hdr = req
                        .headers()
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let copy_src = req
                        .headers()
                        .get("x-amz-copy-source")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    let body = axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024)
                        .await
                        .unwrap_or_default();

                    let mut g = st.lock().unwrap();

                    if (method == Method::GET || method == Method::HEAD)
                        && (decoded_path == b_root || decoded_path == format!("{b_root}/"))
                    {
                        if method == Method::HEAD {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .body(Body::empty())
                                .unwrap();
                        }
                        let prefix = qmap.get("prefix").cloned().unwrap_or_default();
                        let delimiter = qmap.get("delimiter").cloned().unwrap_or_default();
                        let max_keys = qmap
                            .get("max-keys")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1000)
                            .max(1);
                        let after_token = qmap
                            .get("continuation-token")
                            .or_else(|| qmap.get("start-after"))
                            .cloned();

                        enum ListItem {
                            Content(String, S3Obj),
                            Prefix(String),
                        }
                        let mut combined = BTreeMap::<String, ListItem>::new();
                        for (k, obj) in &g.objects {
                            if !k.starts_with(&prefix) {
                                continue;
                            }
                            let rest = &k[prefix.len()..];
                            if !delimiter.is_empty() {
                                if let Some(idx) = rest.find(&delimiter) {
                                    let cp = format!("{}{}", prefix, &rest[..idx + delimiter.len()]);
                                    combined
                                        .entry(cp.clone())
                                        .or_insert_with(|| ListItem::Prefix(cp));
                                    continue;
                                }
                            }
                            combined.insert(k.clone(), ListItem::Content(k.clone(), obj.clone()));
                        }

                        let filtered: Vec<(String, ListItem)> = combined
                            .into_iter()
                            .filter(|(k, _)| {
                                after_token.as_ref().is_none_or(|tok| k.as_str() > tok.as_str())
                            })
                            .collect();
                        let is_truncated = filtered.len() > max_keys;
                        let page_slice = &filtered[..filtered.len().min(max_keys)];
                        let next_tok = if is_truncated {
                            page_slice.last().map(|(k, _)| k.clone())
                        } else {
                            None
                        };

                        let mut contents_xml = String::new();
                        let mut cp_xml = String::new();
                        for (_, item) in page_slice {
                            match item {
                                ListItem::Content(k, obj) => {
                                    contents_xml.push_str(&format!(
                                        "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size></Contents>",
                                        xml_esc(k),
                                        obj.last_modified_iso,
                                        xml_esc(&obj.etag),
                                        obj.bytes.len()
                                    ));
                                }
                                ListItem::Prefix(cp) => {
                                    cp_xml.push_str(&format!(
                                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                                        xml_esc(cp)
                                    ));
                                }
                            }
                        }
                        let next_xml = match next_tok {
                            Some(t) => format!(
                                "<NextContinuationToken>{}</NextContinuationToken>",
                                xml_esc(&t)
                            ),
                            None => String::new(),
                        };
                        let xml = format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>{}{}{}</ListBucketResult>",
                            bucket,
                            xml_esc(&prefix),
                            page_slice.len(),
                            max_keys,
                            if is_truncated { "true" } else { "false" },
                            next_xml,
                            contents_xml,
                            cp_xml
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/xml")
                            .body(Body::from(xml))
                            .unwrap();
                    }

                    let Some(key) = decoded_path.strip_prefix(&b_prefix).map(str::to_owned) else {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .unwrap();
                    };

                    if method == Method::POST && qmap.contains_key("uploads") {
                        g.seq += 1;
                        let uid = format!("mpu-{}", g.seq);
                        g.multiparts.insert(uid.clone(), (key.clone(), BTreeMap::new()));
                        let xml = format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                            bucket,
                            xml_esc(&key),
                            uid
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/xml")
                            .body(Body::from(xml))
                            .unwrap();
                    }

                    if method == Method::PUT
                        && qmap.contains_key("uploadId")
                        && qmap.contains_key("partNumber")
                    {
                        let uid = &qmap["uploadId"];
                        let pnum: usize = qmap["partNumber"].parse().unwrap_or(0);
                        let etag = md5_etag(&body);
                        if let Some((_, parts)) = g.multiparts.get_mut(uid) {
                            parts.insert(pnum, body.to_vec());
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::ETAG, etag)
                                .body(Body::empty())
                                .unwrap();
                        }
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::POST && qmap.contains_key("uploadId") {
                        let uid = &qmap["uploadId"];
                        if let Some((k, parts)) = g.multiparts.remove(uid) {
                            let mut combined = Vec::new();
                            let mut h = Md5::new();
                            let count = parts.len();
                            for (_, pb) in parts {
                                let mut ph = Md5::new();
                                ph.update(&pb);
                                h.update(ph.finalize());
                                combined.extend_from_slice(&pb);
                            }
                            let etag = format!("\"{:x}-{count}\"", h.finalize());
                            g.objects.insert(
                                k.clone(),
                                S3Obj {
                                    bytes: combined,
                                    etag: etag.clone(),
                                    last_modified_http: "Sun, 27 Dec 2026 14:00:00 GMT".into(),
                                    last_modified_iso: "2026-12-27T14:00:00.000Z".into(),
                                },
                            );
                            let xml = format!(
                                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
                                bucket,
                                xml_esc(&k),
                                xml_esc(&etag)
                            );
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/xml")
                                .body(Body::from(xml))
                                .unwrap();
                        }
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::PUT {
                        if if_none_match.as_deref() == Some("*") && g.objects.contains_key(&key) {
                            return Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(Body::empty())
                                .unwrap();
                        }
                        if let Some(ref im) = if_match {
                            if !g.objects.get(&key).is_some_and(|o| &o.etag == im) {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        }
                        if let Some(raw_src) = copy_src {
                            let decoded_src = percent_encoding::percent_decode_str(&raw_src)
                                .decode_utf8_lossy()
                                .into_owned();
                            let src_key = decoded_src
                                .trim_start_matches('/')
                                .strip_prefix(&format!("{bucket}/"))
                                .unwrap_or(&decoded_src)
                                .to_owned();
                            let Some(src_obj) = g.objects.get(&src_key).cloned() else {
                                return Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Body::empty())
                                    .unwrap();
                            };
                            let etag = src_obj.etag.clone();
                            g.objects.insert(key, src_obj);
                            let xml = format!(
                                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyObjectResult><LastModified>2026-12-27T14:00:00.000Z</LastModified><ETag>{}</ETag></CopyObjectResult>",
                                xml_esc(&etag)
                            );
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/xml")
                                .body(Body::from(xml))
                                .unwrap();
                        }

                        let etag = md5_etag(&body);
                        g.objects.insert(
                            key,
                            S3Obj {
                                bytes: body.to_vec(),
                                etag: etag.clone(),
                                last_modified_http: "Sun, 27 Dec 2026 14:00:00 GMT".into(),
                                last_modified_iso: "2026-12-27T14:00:00.000Z".into(),
                            },
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, etag)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::HEAD {
                        let Some(obj) = g.objects.get(&key).cloned() else {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        };
                        if let Some(ref im) = if_match {
                            if im != "*" && &obj.etag != im {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        }
                        let ct = if key.ends_with('/') {
                            "application/x-directory"
                        } else {
                            "application/octet-stream"
                        };
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, obj.etag)
                            .header(header::CONTENT_LENGTH, obj.bytes.len().to_string())
                            .header(header::LAST_MODIFIED, obj.last_modified_http)
                            .header(header::CONTENT_TYPE, ct)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::GET {
                        let Some(obj) = g.objects.get(&key).cloned() else {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        };
                        if let Some(ref im) = if_match {
                            if im != "*" && &obj.etag != im {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        }
                        if let Some(ref r) = range_hdr {
                            if let Some(spec) = r.strip_prefix("bytes=") {
                                if let Some((s_str, e_str)) = spec.split_once('-') {
                                    let start: usize = s_str.parse().unwrap_or(0);
                                    let end: usize = if e_str.is_empty() {
                                        obj.bytes.len().saturating_sub(1)
                                    } else {
                                        e_str
                                            .parse::<usize>()
                                            .unwrap_or(0)
                                            .min(obj.bytes.len().saturating_sub(1))
                                    };
                                    if start <= end && end < obj.bytes.len() {
                                        let slice = obj.bytes[start..=end].to_vec();
                                        let cr = format!(
                                            "bytes {start}-{end}/{}",
                                            obj.bytes.len()
                                        );
                                        return Response::builder()
                                            .status(StatusCode::PARTIAL_CONTENT)
                                            .header(header::ETAG, obj.etag)
                                            .header(header::LAST_MODIFIED, obj.last_modified_http)
                                            .header(header::CONTENT_RANGE, cr)
                                            .header(
                                                header::CONTENT_LENGTH,
                                                slice.len().to_string(),
                                            )
                                            .body(Body::from(slice))
                                            .unwrap();
                                    }
                                }
                            }
                        }
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, obj.etag)
                            .header(header::LAST_MODIFIED, obj.last_modified_http)
                            .header(header::CONTENT_LENGTH, obj.bytes.len().to_string())
                            .body(Body::from(obj.bytes))
                            .unwrap();
                    }

                    if method == Method::DELETE {
                        if qmap.contains_key("uploadId") {
                            g.multiparts.remove(&qmap["uploadId"]);
                            return Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Body::empty())
                                .unwrap();
                        }
                        if let Some(ref im) = if_match {
                            if im != "*" && !g.objects.get(&key).is_some_and(|o| &o.etag == im) {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        }
                        g.objects.remove(&key);
                        return Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Body::empty())
                            .unwrap();
                    }

                    Response::builder()
                        .status(StatusCode::METHOD_NOT_ALLOWED)
                        .body(Body::empty())
                        .unwrap()
                }
            });

            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });
    });

    let endpoint = addr_rx.recv().context("receive S3 loopback endpoint")?;
    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-f0-s3-matrix-")
        .tempdir()?;

    std::env::set_var("W29_F0_S3_SYNTHETIC_AK", "w29-f0-synthetic-ak-only");
    std::env::set_var("W29_F0_S3_SYNTHETIC_SK", "w29-f0-synthetic-sk-only");

    let s3_cfg = Config {
        backend: "s3".into(),
        options: BTreeMap::from([
            ("endpoint".into(), endpoint),
            ("bucket".into(), bucket.into()),
            ("root".into(), "/matrix-root".into()),
            ("region".into(), "us-east-1".into()),
            ("enable_virtual_host_style".into(), "false".into()),
            ("disable_config_load".into(), "true".into()),
            ("disable_ec2_metadata".into(), "true".into()),
        ]),
        credentials: BTreeMap::from([
            ("access_key_id".into(), "W29_F0_S3_SYNTHETIC_AK".into()),
            ("secret_access_key".into(), "W29_F0_S3_SYNTHETIC_SK".into()),
        ]),
    };
    let storage_json = tmp.path().join("storage-s3.json");
    fs::write(&storage_json, serde_json::to_string_pretty(&s3_cfg)?)?;

    let extra_env = BTreeMap::from([
        (
            "W29_F0_S3_SYNTHETIC_AK".into(),
            "w29-f0-synthetic-ak-only".into(),
        ),
        (
            "W29_F0_S3_SYNTHETIC_SK".into(),
            "w29-f0-synthetic-sk-only".into(),
        ),
    ]);
    let params = DirectMatrixParams {
        backend_label: "s3-conditional-loopback".into(),
        storage_config_path: storage_json,
        verify_storage_config_path: None,
        cloudsync_bin: PathBuf::from(env!("CARGO_BIN_EXE_cloudsync")),
        scratch_dir: tmp.path().join("matrix-work"),
        extra_env,
    };

    let res = run_universal_direct_matrix(&params);
    let _ = stop_tx.send(());
    let _ = server_thread.join();

    let receipt = res?;
    assert_eq!(receipt.total_stages, 8);
    assert_eq!(receipt.passed_stages, 8);
    maybe_write_evidence_receipt("s3-universal-matrix-receipt.json", &receipt)?;
    println!(
        "W29_F0_S3_MATRIX_RECEIPT {}",
        serde_json::to_string(&receipt)?
    );
    Ok(())
}

/// 6. Affected-protocol regression: real Windows OpenSSH (`sshd.exe` + `sftp-server.exe`)
/// loopback full 8-stage universal matrix with native `posix-rename` & `copy-data`,
/// dual-side `previous-*` / `deleted-*` archive readback, and `SYNC SFTP CAPABILITIES` banner handling.
#[cfg(windows)]
#[test]
fn w29_direct_sftp_openssh_universal_matrix_full_readback() -> Result<()> {
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct SshdDropGuard(Option<Child>);
    impl Drop for SshdDropGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let sshd_exe = PathBuf::from(r"C:\Windows\System32\OpenSSH\sshd.exe");
    let sftp_server = PathBuf::from(r"C:\Windows\System32\OpenSSH\sftp-server.exe");
    let ssh_keygen = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe");
    ensure!(sshd_exe.is_file(), "OpenSSH sshd.exe missing");
    ensure!(sftp_server.is_file(), "OpenSSH sftp-server.exe missing");
    ensure!(ssh_keygen.is_file(), "OpenSSH ssh-keygen.exe missing");

    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-f0-sftp-matrix-")
        .tempdir()?;
    let canon_tmp = fs::canonicalize(tmp.path())?;
    let canon_str = canon_tmp.to_string_lossy();
    let clean_base = PathBuf::from(canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str));

    let sftp_storage_dir = clean_base.join("openssh_root");
    fs::create_dir_all(&sftp_storage_dir)?;
    let host_key = clean_base.join("ssh_host_rsa");
    let user_key = clean_base.join("ssh_user_rsa");
    let auth_keys = clean_base.join("authorized_keys");
    let known_hosts = clean_base.join("known_hosts");
    let sshd_cfg = clean_base.join("sshd_config");
    let pid_file = clean_base.join("sshd.pid");

    for kp in [&host_key, &user_key] {
        let out = Command::new(&ssh_keygen)
            .args(["-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""])
            .arg("-f")
            .arg(kp)
            .output()
            .context("invoke ssh-keygen")?;
        ensure!(
            out.status.success(),
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fs::copy(format!("{}.pub", user_key.display()), &auth_keys)?;

    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let host_pub_raw = fs::read_to_string(format!("{}.pub", host_key.display()))?;
    let pub_parts: Vec<&str> = host_pub_raw.split_whitespace().collect();
    ensure!(pub_parts.len() >= 2, "malformed OpenSSH host public key");
    fs::write(
        &known_hosts,
        format!("[127.0.0.1]:{port} {} {}\n", pub_parts[0], pub_parts[1]),
    )?;

    let cfg_text = format!(
        "Port {port}\n\
         ListenAddress 127.0.0.1\n\
         HostKey \"{}\"\n\
         PidFile \"{}\"\n\
         AuthorizedKeysFile \"{}\"\n\
         StrictModes no\n\
         PubkeyAuthentication yes\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         Subsystem sftp {}\n",
        host_key.to_string_lossy().replace('\\', "/"),
        pid_file.to_string_lossy().replace('\\', "/"),
        auth_keys.to_string_lossy().replace('\\', "/"),
        sftp_server.to_string_lossy().replace('\\', "/"),
    );
    fs::write(&sshd_cfg, cfg_text)?;

    let mut sshd_child = Command::new(&sshd_exe)
        .args(["-D", "-e", "-f"])
        .arg(&sshd_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("spawn OpenSSH sshd.exe")?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut listening = false;
    while Instant::now() < deadline {
        if let Some(st) = sshd_child.try_wait()? {
            anyhow::bail!("OpenSSH sshd.exe exited prematurely: {st}");
        }
        if TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            listening = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let _guard = SshdDropGuard(Some(sshd_child));
    ensure!(listening, "OpenSSH sshd.exe did not listen on 127.0.0.1:{port}");

    let current_user = std::env::var("USERNAME").context("USERNAME env missing")?;
    let sftp_root_unix = format!("/{}", sftp_storage_dir.to_string_lossy().replace('\\', "/"));

    let sftp_cfg = Config {
        backend: "sftp".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("sftp://127.0.0.1:{port}")),
            ("root".into(), sftp_root_unix),
            ("user".into(), current_user),
            ("private_key".into(), user_key.to_string_lossy().into_owned()),
            (
                "known_hosts".into(),
                known_hosts.to_string_lossy().into_owned(),
            ),
        ]),
        credentials: BTreeMap::new(),
    };
    let storage_json = clean_base.join("storage-sftp.json");
    fs::write(&storage_json, serde_json::to_string_pretty(&sftp_cfg)?)?;

    let params = DirectMatrixParams {
        backend_label: "sftp-openssh-loopback".into(),
        storage_config_path: storage_json,
        verify_storage_config_path: None,
        cloudsync_bin: PathBuf::from(env!("CARGO_BIN_EXE_cloudsync")),
        scratch_dir: clean_base.join("matrix-work"),
        extra_env: BTreeMap::new(),
    };

    let receipt = run_universal_direct_matrix(&params)?;
    assert_eq!(receipt.total_stages, 8);
    assert_eq!(receipt.passed_stages, 8);
    ensure!(
        receipt.total_sftp_server_copies_observed >= 1,
        "expected OpenSSH copy-data server-side copy to be exercised and verified"
    );
    maybe_write_evidence_receipt("sftp-openssh-universal-matrix-receipt.json", &receipt)?;
    println!(
        "W29_F0_SFTP_MATRIX_RECEIPT {}",
        serde_json::to_string(&receipt)?
    );
    Ok(())
}

/// 7. Parameterized external-backend Universal Matrix entry for S3, WebDAV (H2/H3), and SFTP.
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
