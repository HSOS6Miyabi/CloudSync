use cloudsync::{direct::Direct, remote_store::Config, server::Server};
use std::{collections::BTreeMap, fs, sync::mpsc};

const TOKEN: &str = "native-integration-token";

#[test]
fn direct_webdav_directory_deletion_propagates_and_cleans_rows() {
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
            axum::serve(listener, router.router())
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
                .unwrap();
        });
    });
    let url = rx.recv().unwrap();
    let config = Config {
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
    direct.sync(true).unwrap();
    for p in [
        "files/dir",
        "files/dir/sub",
        "files/dir/sub/deeper",
        "files/dir/a.txt",
        "files/dir/sub/b.txt",
        "files/dir/sub/deeper/c.txt",
    ] {
        assert!(!remote.join(p).exists(), "leftover remote path {p}");
    }
    assert_eq!(fs::read(remote.join("files/keep.txt")).unwrap(), b"keep");
    let db = rusqlite::Connection::open(state.join("direct.db")).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM direct_files WHERE path='dir' OR path LIKE 'dir/%'",
            [],
            |r| r.get::<_, u64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM client_pending", [], |r| r.get::<_, u64>(0)).unwrap(),
        0
    );
    let mut indexed = Vec::new();
    for entry in fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|x| x.to_str()) != Some("sqlite") {
            continue;
        }
        let index = rusqlite::Connection::open(path).unwrap();
        indexed.extend(
            index
                .prepare("SELECT path FROM files ORDER BY path")
                .unwrap()
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap()),
        );
    }
    assert!(indexed.iter().all(|p| p != "dir" && !p.starts_with("dir/")), "stale index rows: {indexed:?}");
    assert!(indexed.iter().any(|p| p == "keep.txt"));
    // A repeated scan must stay clean and must not recreate the deleted directory.
    direct.sync(true).unwrap();
    assert!(!remote.join("files/dir").exists());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM client_pending", [], |r| r.get::<_, u64>(0)).unwrap(),
        0
    );
    let _ = stop.send(());
}

#[test]
fn cs_webdav_atomic_empty_collection_extension_preserves_unknown_children(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");
    fs::create_dir_all(root.join("tracked")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("ordinary.txt"),b"do not remove").unwrap();
    let server=Server::open(&root,&t.path().join("state"),TOKEN.into()).unwrap();
    let (tx,rx)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
    let thread=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
       let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
       tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
       axum::serve(listener,server.router()).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    }));
    let address=rx.recv().unwrap();
    let c=reqwest::blocking::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let method=reqwest::Method::from_bytes(b"CLOUDSYNC-REMOVE-EMPTY-COLLECTION").unwrap();
    let opts=c.request(reqwest::Method::OPTIONS,format!("{address}/dav/tracked")).basic_auth("cloudsync",Some(TOKEN)).send().unwrap();
    assert_eq!(opts.headers()["x-cloudsync-empty-collection"],"1");
    // The earlier listing/OPTIONS observed an empty folder, then an external
    // ordinary filesystem writer introduced an unknown child.
    fs::write(root.join("tracked/external.txt"),b"not owned by Direct").unwrap();
    let unauth=c.request(method.clone(),format!("{address}/dav/tracked")).send().unwrap();
    assert_eq!(unauth.status(),reqwest::StatusCode::UNAUTHORIZED);
    let result=c.request(method.clone(),format!("{address}/dav/tracked")).basic_auth("cloudsync",Some(TOKEN)).send().unwrap();
    assert_eq!(result.status(),reqwest::StatusCode::CONFLICT);
    assert_eq!(fs::read(root.join("tracked/external.txt")).unwrap(),b"not owned by Direct");
    let result=c.request(method.clone(),format!("{address}/dav/empty")).basic_auth("cloudsync",Some(TOKEN)).send().unwrap();
    assert_eq!(result.status(),reqwest::StatusCode::NO_CONTENT);assert!(!root.join("empty").exists());
    let result=c.request(method.clone(),format!("{address}/dav/")).basic_auth("cloudsync",Some(TOKEN)).send().unwrap();
    assert_eq!(result.status(),reqwest::StatusCode::FORBIDDEN);assert!(root.is_dir());
    let result=c.request(method,format!("{address}/dav/ordinary.txt")).basic_auth("cloudsync",Some(TOKEN)).send().unwrap();
    assert!(!result.status().is_success());assert_eq!(fs::read(root.join("ordinary.txt")).unwrap(),b"do not remove");
    stop.send(()).unwrap();thread.join().unwrap();
}
