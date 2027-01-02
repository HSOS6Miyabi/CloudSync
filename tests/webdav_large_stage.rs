use cloudsync::remote_store::OpenStore;
use axum::{
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::IntoResponse,
};
use cloudsync::{remote_store::Config, server::Server};
use futures_util::StreamExt;
use std::{
    collections::BTreeMap,
    fs,
    sync::{
        atomic::{AtomicU8, Ordering},
        mpsc, Arc, Mutex,
    },
};

const TOKEN: &str = "synthetic-webdav-stage-test";
const SIZE: usize = 8 * 1024 * 1024 + 77;

#[derive(Debug)]
struct Call {
    method: String,
    path: String,
    length: Option<u64>,
    condition: Option<String>,
    partial: Option<usize>,
}

#[test]
fn large_webdav_stage_single_put_and_fault_retains_old_target() {
    let t = tempfile::tempdir().unwrap();
    let remote = t.path().join("remote");
    fs::create_dir(&remote).unwrap();
    let server = Server::open(&remote, &t.path().join("server-index"), TOKEN.into()).unwrap();
    let fault = Arc::new(AtomicU8::new(0));
    let observed = Arc::new(Mutex::new(Vec::<Call>::new()));
    let flag = fault.clone();
    let calls = observed.clone();
    let router = server
        .router()
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let flag = flag.clone();
            let calls = calls.clone();
            async move {
                let method = req.method().as_str().to_owned();
                let path = req.uri().path().to_owned();
                let length = req
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
                let condition = req
                    .headers()
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let large_put = method == "PUT"
                    && path.contains("/.cloudsync-upload-")
                    && length == Some(SIZE as u64);
                let current = flag.load(Ordering::SeqCst);
                if large_put && current == 1 {
                    let mut body = req.into_body().into_data_stream();
                    let partial = body.next().await.unwrap().unwrap().len();
                    assert!(partial > 0 && partial < SIZE);
                    calls.lock().unwrap().push(Call {
                        method,
                        path,
                        length,
                        condition,
                        partial: Some(partial),
                    });
                    // Owned local server rejects the request before storage mutation.
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                if large_put || method == "MOVE" {
                    calls.lock().unwrap().push(Call {
                        method,
                        path,
                        length,
                        condition,
                        partial: None,
                    });
                }
                let response = next.run(req).await;
                if large_put && current == 2 {
                    // The real owned provider has committed the staging object;
                    // conceal its success. A client must not MOVE or replay.
                    assert!(response.status().is_success());
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                if large_put && current == 3 {
                    // Real stage was written, but the success response exceeds
                    // the qualified response budget. Never MOVE on headers alone.
                    assert!(response.status().is_success());
                    return (StatusCode::CREATED, vec![0u8; 65 * 1024]).into_response();
                }
                response
            }
        }));
    let (tx, rx) = mpsc::channel();
    let (stop, done) = tokio::sync::oneshot::channel();
    let worker = std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            axum::serve(cloudsync::listener::low_latency(listener), router)
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
                .unwrap();
        })
    });
    let addr = rx.recv().unwrap();
    let config = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("http://{addr}/dav")),
            ("username".into(), "cloudsync".into()),
            ("password".into(), TOKEN.into()),
            ("http2_enabled".into(), "false".into()),
            ("http3_enabled".into(), "false".into()),
        ]),
        credentials: Default::default(),
    };
    let store = config.open().unwrap();
    store.mkdir("files").unwrap();
    store.put_bytes("files/a", b"last known revision").unwrap();
    store.put_bytes("files/neighbor", b"neighbor").unwrap();
    observed.lock().unwrap().clear();
    let source = t.path().join("source.bin");
    let bytes = (0..SIZE).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    fs::write(&source, &bytes).unwrap();

    for mode in [1, 2, 3, 0] {
        fault.store(mode, Ordering::SeqCst);
        observed.lock().unwrap().clear();
        let result = store.publish("files/a", &source);
        let calls = observed.lock().unwrap();
        let puts = calls
            .iter()
            .filter(|c| c.method == "PUT")
            .collect::<Vec<_>>();
        let moves = calls
            .iter()
            .filter(|c| c.method == "MOVE")
            .collect::<Vec<_>>();
        assert_eq!(puts.len(), 1, "exact one large staging PUT: {calls:?}");
        let put = puts[0];
        assert_eq!(put.length, Some(SIZE as u64));
        assert_eq!(put.condition.as_deref(), Some("*"));
        assert!(put.path.starts_with("/dav/files/.cloudsync-upload-"));
        if mode == 0 {
            result.unwrap();
            assert_eq!(moves.len(), 1);
            assert_eq!(fs::read(remote.join("files/a")).unwrap(), bytes);
        } else {
            assert!(result.is_err());
            assert!(
                moves.is_empty(),
                "no target MOVE after failed/ambiguous stage"
            );
            assert_eq!(
                fs::read(remote.join("files/a")).unwrap(),
                b"last known revision"
            );
            if mode == 1 {
                assert!(put.partial.is_some());
            }
            if mode == 2 || mode == 3 {
                let stage = put.path.strip_prefix("/dav/").unwrap();
                assert_eq!(fs::read(remote.join(stage)).unwrap(), bytes);
            }
        }
        assert_eq!(
            fs::read(remote.join("files/neighbor")).unwrap(),
            b"neighbor"
        );
        assert_eq!(fs::read(&source).unwrap(), bytes);
    }
    drop(store);
    stop.send(()).unwrap();
    worker.join().unwrap();
}
