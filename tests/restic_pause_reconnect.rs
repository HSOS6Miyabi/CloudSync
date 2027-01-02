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
        processor_family:cloudsync::processor_family::ProcessorFamily::Restic,
        restic_native_compression:None,restic_repository_format:Some(cloudsync::remote_store::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: std::collections::BTreeMap::from([("root".into(), repo.to_str().unwrap().into())]),
        credentials: Default::default(),
    };
    let storage = t.path().join("storage.json");
    fs::write(&storage, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let password = "synthetic-local-watch-fixture";
    restic::init(&cfg, password).unwrap();
    let home = t.path().join("home");
    let mut enroll = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    watch::registered(&mut enroll, &home, true);
    let enrolled = enroll
        .env("RESTIC_PASSWORD", password)
        .args(["restic", "--storage"])
        .arg(&storage)
        .args(["backup", "--label", "pause-fixture", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .status()
        .unwrap();
    assert!(enrolled.success());
    assert_eq!(restic::snapshots(&cfg, password).unwrap().len(), 1);
    let launch = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        watch::registered(&mut cmd, &home, false);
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
    let before = restic::snapshots(&cfg, password).unwrap();
    assert_eq!(before.len(), 1, "a paused agent must not publish");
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
    assert_eq!(snapshots.len(), 2);
    let latest = snapshots.iter().find(|s| s.id != before[0].id).unwrap();
    let dest = t.path().join("restored.txt");
    restic::Session::open(&cfg, password, None)
        .unwrap()
        .export(&latest.id, "workspace/pending.txt", &dest)
        .unwrap();
    assert_eq!(fs::read(dest).unwrap(), b"offline");
}

// Retain the private tree even on failure. Never recursively delete a
// workspace which may still be registered with Windows.
#[cfg(windows)]
#[test]
#[ignore = "requires explicit Cloud Filter integration and a private NTFS TEMP"]
fn mounted_pause_reconnect_then_detach_preserves_original_and_offline_edit() {
    use cloudsync::cloud;
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"));
    cloud::expose_placeholders().unwrap();
    let mut temp = cloud::sync_root_tempdir("restic-mount-resume-").unwrap();
    temp.disable_cleanup(true);
    let base = temp.path().to_path_buf();
    eprintln!("Retained fixture {}", base.display());
    let root = base.join("root");
    let source = base.join("source");
    let state = base.join("index");
    let repo = base.join("repository");
    for dir in [&root, &source, &state, &repo] {
        fs::create_dir(dir).unwrap();
    }
    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::Restic,
        restic_native_compression:None,restic_repository_format:Some(cloudsync::remote_store::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: std::collections::BTreeMap::from([("root".into(), repo.to_str().unwrap().into())]),
        credentials: Default::default(),
    };
    let storage = base.join("storage.json");
    fs::write(&storage, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let password = "local-mount-pause-fixture";
    let label = "mounted-pause";
    let bytes: Vec<u8> = (0..131385).map(|i| (i % 251) as u8).collect();
    fs::write(source.join("original.bin"), &bytes).unwrap();
    restic::init(&cfg, password).unwrap();
    let first = restic::backup(&source, &base.join("seed-state"), &cfg, password, label)
        .unwrap()
        .unwrap();
    let home = base.join("home");
    let launch_with = |enroll: bool, extra: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        watch::registered(&mut cmd, &home, enroll);
        cmd.env("RESTIC_PASSWORD", password)
            .args(extra)
            .args(["restic", "--storage"])
            .arg(&storage)
            .args(["mount", "--root"])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .args([
                "--label",
                label,
                "--pause-hydration",
                "reject",
                "--remote-check-seconds",
                "0",
                "--quiet-seconds",
                "0",
                "--max-delay-seconds",
                "2",
                "--min-interval-seconds",
                "1",
            ]);
        watch::Watch::launch(&mut cmd, &state)
    };
    let launch = |enroll: bool| launch_with(enroll, &[]);
    let pause = state.join("pause.request");
    let refresh = state.join("sync.request");
    let original = root.join("original.bin");
    let edited = root.join("offline.txt");
    let check_cold = || {
        assert!(cloud::owned_root(&root).unwrap());
        if std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() == Ok("1") {
            assert!(cloud::explorer_registered(&root).unwrap());
        }
        assert!(cloud::restic_placeholder(&original).unwrap().is_some());
        assert_eq!(
            cloud::placeholder_on_disk_bytes(&original).unwrap(),
            Some(0)
        );
    };
    let timeout = Duration::from_secs(120);
    // Enrolling needs an empty state folder, so the first start is not paused.
    let mut child = launch(true);
    child.wait_for("SYNC OK", timeout);
    assert!(child.stop());
    drop(child);
    fs::write(&pause, b"0\n").unwrap();
    let mut child = launch(false);
    child.wait_for("SYNC PAUSED", timeout);
    eprintln!("Initial paused mount acknowledged");
    check_cold();
    fs::write(&edited, b"paused").unwrap();
    fs::write(&refresh, b"queued").unwrap();
    thread::sleep(Duration::from_millis(2200));
    assert_eq!(fs::read(&refresh).unwrap(), b"queued");
    check_cold();
    assert!(child.stop());
    drop(child);
    eprintln!("Paused mount exited normally");
    check_cold();
    assert_eq!(fs::read(&pause).unwrap(), b"0\n");
    let before = restic::snapshots(&cfg, password).unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].id, first.id);
    fs::write(&edited, b"edited while disconnected").unwrap();
    let mut child = launch(false);
    child.wait_for("SYNC PAUSED", timeout);
    let detach = state.join("detach.request");
    fs::write(&detach, b"1\n").unwrap();
    thread::sleep(Duration::from_millis(2200));
    assert!(
        !detach.exists(),
        "deferred detach must be rejected, never replayed"
    );
    assert_eq!(fs::read(&refresh).unwrap(), b"queued");
    assert_eq!(fs::read(&edited).unwrap(), b"edited while disconnected");
    check_cold();
    fs::remove_file(&pause).unwrap();
    child.wait_for("SYNC RESUMED", Duration::from_secs(10));
    child.wait_for("SYNC OK", timeout);
    eprintln!("Reconnected mount published the change");
    assert!(!refresh.exists());
    check_cold();
    // Read through the reconnected provider before detach can hydrate for us.
    assert_eq!(fs::read(&original).unwrap(), bytes);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let on_disk = cloud::placeholder_on_disk_bytes(&original).unwrap().unwrap();
        if on_disk >= bytes.len() as u64 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "hydrated Restic placeholder has not reached disk: {on_disk}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    fs::write(&detach, b"1\n").unwrap();
    child.wait_for("DETACH START", timeout);
    child.wait_for("DETACH OK", timeout);
    assert!(child.wait_exit(Duration::from_secs(15)));
    drop(child);
    assert!(!cloud::owned_root(&root).unwrap());
    assert!(!cloud::explorer_registered(&root).unwrap());
    cloud::ensure_plain_tree(&root).unwrap();
    assert_eq!(fs::read(&original).unwrap(), bytes);
    assert_eq!(fs::read(&edited).unwrap(), b"edited while disconnected");
    let after = restic::snapshots(&cfg, password).unwrap();
    assert_eq!(after.len(), 2);
    let latest = after.iter().find(|s| s.id != first.id).unwrap();
    let session = restic::Session::open(&cfg, password, None).unwrap();
    for name in ["original.bin", "offline.txt"] {
        let exported = base.join(name);
        session
            .export(&latest.id, &format!("workspace/{name}"), &exported)
            .unwrap();
        assert_eq!(
            fs::read(exported).unwrap(),
            fs::read(root.join(name)).unwrap()
        );
    }
    drop(session);
    // Connecting again with unchanged settings turns the mount on again.
    let mut child = launch_with(false, &["--transition-cloud-mode"]);
    child.wait_for("SYNC OK", timeout);
    assert!(cloud::owned_root(&root).unwrap());
    assert!(child.stop());
    drop(child);
    let mut child = launch(false);
    child.wait_for("SYNC OK", timeout);
    fs::write(&detach, b"1\n").unwrap();
    child.wait_for("DETACH OK", timeout);
    assert!(child.wait_exit(Duration::from_secs(15)));
    drop(child);
    assert!(!cloud::owned_root(&root).unwrap());
    assert_eq!(fs::read(&original).unwrap(), bytes);
    temp.disable_cleanup(false);
    println!("RESTIC_CF_COMPLETE mounted_pause_reconnect_then_detach_preserves_original_and_offline_edit");
}
