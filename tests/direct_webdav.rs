use cloudsync::remote_store::OpenStore;
use cloudsync::{direct::Direct, remote_store::Config, server::Server};
use std::{collections::BTreeMap, fs, sync::mpsc};

const TOKEN: &str = "native-integration-token";

#[test]
fn direct_webdav_refuses_unsafe_deletion_and_preserves_baselines() {
    let t = tempfile::tempdir().unwrap();
    let server_root = t.path().join("server");
    fs::create_dir(&server_root).unwrap();
    let server = Server::open(&server_root, &t.path().join("server-state"), TOKEN.into()).unwrap();
    let router = server.clone();
    let (tx, rx) = mpsc::channel();
    let (stop, done) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
            axum::serve(cloudsync::listener::low_latency(listener), router.router())
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
                .unwrap();
        });
    });
    let url = rx.recv().unwrap();
    let config = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{url}/dav/webdav-direct")),
            ("username".into(), "cloudsync".into()),
            ("password".into(), TOKEN.into()),
        ]),
        credentials: Default::default(),
    };
    {
        let store = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{url}/dav")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), TOKEN.into()),
            ]),
            credentials: Default::default(),
        }
        .open()
        .unwrap();
        store.mkdir("webdav-direct").unwrap();
    }
    let root = t.path().join("local");
    let state = t.path().join("state");
    fs::create_dir_all(root.join("dir/sub/deeper")).unwrap();
    fs::write(root.join("dir/a.txt"), b"a").unwrap();
    fs::write(root.join("dir/sub/b.txt"), b"b").unwrap();
    fs::write(root.join("dir/sub/deeper/c.txt"), b"c").unwrap();
    fs::write(root.join("keep.txt"), b"keep").unwrap();
    let mut direct = Direct::open(&root, &state, &config, true, false, true).unwrap();
    direct.sync(true).unwrap();
    let remote = server_root.join("webdav-direct");
    assert_eq!(fs::read(remote.join("files/dir/sub/deeper/c.txt")).unwrap(), b"c");
    fs::remove_dir_all(root.join("dir")).unwrap();
    let db = rusqlite::Connection::open(state.join("direct.db")).unwrap();
    let paths = [
        "dir",
        "dir/a.txt",
        "dir/sub",
        "dir/sub/b.txt",
        "dir/sub/deeper",
        "dir/sub/deeper/c.txt",
        "keep.txt",
    ];
    // Retrying the refused delete must preserve the same baseline and pending file.
    for _ in 0..2 {
        let err = direct.sync(true).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Direct identity-bound delete unavailable for this backend; preserve object and pending baseline"
        );
        assert!(!root.join("dir").exists());
        let files = remote.join("files");
        for dir in ["dir", "dir/sub", "dir/sub/deeper"] {
            assert!(files.join(dir).is_dir(), "missing remote directory {dir}");
        }
        assert_eq!(fs::read(files.join("dir/a.txt")).unwrap(), b"a");
        assert_eq!(fs::read(files.join("dir/sub/b.txt")).unwrap(), b"b");
        assert_eq!(fs::read(files.join("dir/sub/deeper/c.txt")).unwrap(), b"c");
        assert_eq!(fs::read(files.join("keep.txt")).unwrap(), b"keep");

        let baseline = db
            .prepare("SELECT path FROM direct_files ORDER BY path")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(baseline, paths);
        assert!(db
            .query_row("SELECT EXISTS(SELECT 1 FROM client_pending WHERE path='dir/a.txt')", [], |r| r.get::<_, bool>(0))
            .unwrap());

        let mut indexed = Vec::new();
        for entry in fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|x| x.to_str()) != Some("sqlite") {
                continue;
            }
            let index = rusqlite::Connection::open(path).unwrap();
            indexed.extend(
                index
                    .prepare("SELECT path FROM files")
                    .unwrap()
                    .query_map([], |r| r.get::<_, String>(0))
                    .unwrap()
                    .map(|r| r.unwrap()),
            );
        }
        indexed.sort();
        assert_eq!(indexed, paths);
    }
    let _ = stop.send(());
}

#[test]
fn direct_webdav_protocol_capabilities_strict_and_ca_gates() {
    let t = tempfile::tempdir().unwrap();
    let bad_ca = t.path().join("bad-ca.pem");
    fs::write(&bad_ca, b"not-a-valid-certificate").unwrap();

    // Plaintext HTTP must reject custom CA certificate
    let err = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), "http://127.0.0.1:1/dav".into()),
            ("tls_ca_file".into(), bad_ca.to_string_lossy().into_owned()),
        ]),
        credentials: Default::default(),
    }
    .open()
    .err()
    .expect("plaintext HTTP with tls_ca_file must fail")
    .to_string();
    assert!(err.contains("requires HTTPS"), "unexpected error: {err}");

    // HTTPS with invalid CA bytes must fail closed
    let err = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), "https://127.0.0.1:1/dav".into()),
            ("tls_ca_file".into(), bad_ca.to_string_lossy().into_owned()),
        ]),
        credentials: Default::default(),
    }
    .open()
    .err()
    .expect("malformed CA certificate must fail")
    .to_string();
    assert!(err.contains("certificate"), "unexpected error: {err}");

    #[cfg(not(feature = "webdav-http3"))]
    {
        let err = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), "https://127.0.0.1:1/dav".into()),
                ("http3_enabled".into(), "true".into()),
            ]),
            credentials: Default::default(),
        }
        .open()
        .err()
        .expect("default build must reject http3_enabled=true")
        .to_string();
        assert!(
            err.contains("WebDAV HTTP/3 is unavailable in this build"),
            "unexpected error: {err}"
        );
    }

    #[cfg(feature = "webdav-http3")]
    {
        // HTTP/3 requires HTTPS
        let err = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), "http://127.0.0.1:1/dav".into()),
                ("http3_enabled".into(), "true".into()),
            ]),
            credentials: Default::default(),
        }
        .open()
        .err()
        .expect("HTTP/3 on plaintext HTTP must fail")
        .to_string();
        assert!(
            err.contains("WebDAV HTTP/3 requires HTTPS"),
            "unexpected error: {err}"
        );

        // Strict HTTP/3 only (http2_enabled=false, http3_enabled=true, http_strict=true)
        // must fail closed when no QUIC/HTTP/3 peer answers on an unused ephemeral UDP port.
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        drop(udp);
        let store = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("https://127.0.0.1:{port}/dav")),
                ("http2_enabled".into(), "false".into()),
                ("http3_enabled".into(), "true".into()),
                ("http_strict".into(), "true".into()),
            ]),
            credentials: Default::default(),
        }
        .open()
        .unwrap();
        let err = store.stat("probe").unwrap_err().to_string();
        assert!(
            err.contains("WebDAV configured protocol could not be established"),
            "unexpected strict H3 error: {err}"
        );
    }
}

#[test]
fn direct_webdav_move_condition_412_lost_response_and_digest_mismatch_hold() {
    use axum::{
        extract::Request,
        http::StatusCode,
        middleware::{self, Next},
        response::IntoResponse,
    };
    use std::sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc,
    };

    let t = tempfile::tempdir().unwrap();
    let server_root = t.path().join("server");
    fs::create_dir(&server_root).unwrap();
    let server = Server::open(&server_root, &t.path().join("server-state"), TOKEN.into()).unwrap();
    let fault_mode = Arc::new(AtomicU8::new(0));
    let req_count = Arc::new(AtomicUsize::new(0));
    let sroot = server_root.clone();
    let fmode = fault_mode.clone();
    let rcount = req_count.clone();

    let app = server
        .router()
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let fmode = fmode.clone();
            let rcount = rcount.clone();
            let sroot = sroot.clone();
            async move {
                rcount.fetch_add(1, Ordering::SeqCst);
                let method = req.method().as_str().to_owned();
                let path = req.uri().path().to_owned();
                let mode = fmode.load(Ordering::SeqCst);
                let is_file_move = method == "MOVE" && path.contains("/files/.cloudsync-upload-");
                if is_file_move && mode == 1 {
                    // Mode 1: MOVE 412 Precondition Failed before target overwrite
                    return StatusCode::PRECONDITION_FAILED.into_response();
                }
                let resp = next.run(req).await;
                if is_file_move && mode == 2 {
                    // Mode 2: MOVE committed (204), but response lost (503)
                    assert!(resp.status().is_success());
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                if is_file_move && mode == 3 {
                    // Mode 3: MOVE committed (204), then foreign same-size byte tamper before readback
                    assert!(resp.status().is_success());
                    fs::write(sroot.join("case3/files/sample.txt"), b"FOREIGN-8").unwrap();
                    return resp;
                }
                resp
            }
        }));

    let (tx, rx) = mpsc::channel();
    let (stop, done) = tokio::sync::oneshot::channel();
    let worker = std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
            axum::serve(cloudsync::listener::low_latency(listener), app)
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
                .unwrap();
        });
    });
    let url = rx.recv().unwrap();
    let base_store = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{url}/dav")),
            ("username".into(), "cloudsync".into()),
            ("password".into(), TOKEN.into()),
            ("http2_enabled".into(), "false".into()),
        ]),
        credentials: Default::default(),
    }
    .open()
    .unwrap();

    for (case_name, mode_code, expected_remote_after) in [
        ("case1", 1u8, &b"INITIAL-9"[..]),
        ("case2", 2u8, &b"UPDATED-9"[..]),
        ("case3", 3u8, &b"FOREIGN-8"[..]),
    ] {
        base_store.mkdir(case_name).unwrap();
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{url}/dav/{case_name}")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), TOKEN.into()),
                ("http2_enabled".into(), "false".into()),
            ]),
            credentials: Default::default(),
        };
        let local = t.path().join(format!("local-{case_name}"));
        let state = t.path().join(format!("state-{case_name}"));
        fs::create_dir_all(&local).unwrap();
        let initial_bytes: &[u8] = if mode_code == 3 { b"INITIAL-8" } else { b"INITIAL-9" };
        let updated_bytes: &[u8] = if mode_code == 3 { b"UPDATED-8" } else { b"UPDATED-9" };
        fs::write(local.join("sample.txt"), initial_bytes).unwrap();

        fault_mode.store(0, Ordering::SeqCst);
        let mut direct = Direct::open(&local, &state, &cfg, true, false, false).unwrap();
        direct.sync(true).unwrap();
        assert_eq!(
            fs::read(server_root.join(format!("{case_name}/files/sample.txt"))).unwrap(),
            initial_bytes
        );

        fs::write(local.join("sample.txt"), updated_bytes).unwrap();
        fault_mode.store(mode_code, Ordering::SeqCst);
        let err = direct.sync(true).unwrap_err();
        fault_mode.store(0, Ordering::SeqCst);
        assert!(
            err.to_string().contains("WebDAV MOVE"),
            "unexpected error for {case_name}: {err:#}"
        );
        assert_eq!(
            fs::read(server_root.join(format!("{case_name}/files/sample.txt"))).unwrap(),
            expected_remote_after
        );
        assert_eq!(fs::read(local.join("sample.txt")).unwrap(), updated_bytes);

        let db = rusqlite::Connection::open(state.join("direct.db")).unwrap();
        let attempt_count: i64 = db
            .query_row("SELECT COUNT(*) FROM direct_webdav_move_v1", [], |r| r.get(0))
            .unwrap();
        let marker_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM meta WHERE key='direct_webdav_move_required_v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!((attempt_count, marker_count), (1, 1));

        // Subsequent sync or reopen must hold with ZERO new HTTP requests
        let before_reqs = req_count.load(Ordering::SeqCst);
        let hold_err = direct.sync(true).unwrap_err();
        assert!(hold_err.to_string().contains("unresolved"));
        assert_eq!(req_count.load(Ordering::SeqCst), before_reqs);
    }

    let _ = stop.send(());
    worker.join().unwrap();
}
