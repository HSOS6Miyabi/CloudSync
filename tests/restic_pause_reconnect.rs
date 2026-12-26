#[path = "support/watch.rs"]
mod watch;
use cloudsync::{remote_store::Config, restic};
use std::{fs, process::Command, thread, time::Duration};

#[test]
fn restic_watch_retains_paused_refresh_until_snapshot_after_reconnect() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("index");
    let repo = t.path().join("repo");
    for dir in [&root, &state, &repo] {
        fs::create_dir(dir).unwrap();
    }
    let cfg = Config {
        backend: "local".into(),
        options: std::collections::BTreeMap::from([("root".into(), repo.to_str().unwrap().into())]),
        credentials: Default::default(),
    };
    let storage = t.path().join("storage.json");
    fs::write(&storage, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let password = "synthetic-local-watch-fixture";
    restic::init(&cfg, password).unwrap();
    let launch = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        cmd.env("RESTIC_PASSWORD", password)
            .args(["restic", "--storage"])
            .arg(&storage)
            .args(["watch", "--root"])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .args([
                "--label",
                "pause-fixture",
                "--quiet-seconds",
                "0",
                "--max-delay-seconds",
                "2",
                "--min-interval-seconds",
                "1",
            ]);
        watch::Watch::launch(&mut cmd, &state)
    };
    let pause = state.join("pause.request");
    let refresh = state.join("sync.request");
    fs::write(&pause, b"0\n").unwrap();
    let mut child = launch();
    child.wait_for("SYNC PAUSED", Duration::from_secs(45));
    fs::write(root.join("pending.txt"), b"paused").unwrap();
    fs::write(&refresh, b"request-1").unwrap();
    thread::sleep(Duration::from_millis(2300));
    assert_eq!(fs::read(&refresh).unwrap(), b"request-1");
    assert!(child.stop());
    drop(child);
    assert!(restic::snapshots(&cfg, password).unwrap().is_empty());
    fs::write(root.join("pending.txt"), b"offline").unwrap();
    let mut child = launch();
    child.wait_for("SYNC PAUSED", Duration::from_secs(45));
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(fs::read(&refresh).unwrap(), b"request-1");
    fs::remove_file(&pause).unwrap();
    child.wait_for("SYNC RESUMED", Duration::from_secs(5));
    child.wait_for("SYNC OK", Duration::from_secs(60));
    assert!(!refresh.exists());
    assert!(child.stop());
    drop(child);
    let snapshots = restic::snapshots(&cfg, password).unwrap();
    assert_eq!(snapshots.len(), 1);
    let dest = t.path().join("restored.txt");
    restic::Session::open(&cfg, password, None)
        .unwrap()
        .export(&snapshots[0].id, "workspace/pending.txt", &dest)
        .unwrap();
    assert_eq!(fs::read(dest).unwrap(), b"offline");
}
