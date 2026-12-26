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
