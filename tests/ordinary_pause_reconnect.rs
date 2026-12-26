#[path = "support/watch.rs"]
mod watch;
use std::{fs, path::Path, process::Command, thread, time::Duration};

fn launch(root: &Path, peer: &Path, state: &Path) -> watch::Watch {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.arg("ordinary-local")
        .arg("--root")
        .arg(root)
        .arg("--peer")
        .arg(peer)
        .arg("--state")
        .arg(state)
        .args(["--interval", "60"]);
    watch::Watch::launch(&mut cmd, state)
}

#[test]
fn ordinary_local_cli_stays_paused_across_disconnect_with_pending_sync_request() {
    let t = tempfile::tempdir().unwrap();
    let left = t.path().join("left");
    let right = t.path().join("right");
    let state = t.path().join("state");
    for dir in [&left, &right, &state] {
        fs::create_dir(dir).unwrap();
    }

    fs::write(left.join("left.txt"), b"left baseline").unwrap();
    fs::write(right.join("right.txt"), b"right baseline").unwrap();
    let initialized = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .arg("ordinary-local")
        .arg("--root")
        .arg(&left)
        .arg("--peer")
        .arg(&right)
        .arg("--state")
        .arg(&state)
        .args(["--initialize", "--once"])
        .output()
        .unwrap();
    assert!(
        initialized.status.success(),
        "ordinary pair initialization failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    assert_eq!(fs::read(right.join("left.txt")).unwrap(), b"left baseline");
    assert_eq!(fs::read(left.join("right.txt")).unwrap(), b"right baseline");

    let pause = state.join("pause.request");
    let sync_request = state.join("sync.request");
    let pause_bytes = b"0\n";
    let sync_request_bytes = b"1\n";
    let mut agent = launch(&left, &right, &state);
    agent.wait_for("SYNC OK", Duration::from_secs(10));
    fs::write(&pause, pause_bytes).unwrap();
    agent.wait_for("SYNC PAUSED", Duration::from_secs(10));
    fs::write(&sync_request, sync_request_bytes).unwrap();
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        fs::read(&pause).unwrap(),
        pause_bytes,
        "pause marker changed while paused"
    );
    assert_eq!(
        fs::read(&sync_request).unwrap(),
        sync_request_bytes,
        "pending sync request changed while paused"
    );
    assert!(
        agent.stop(),
        "paused ordinary CLI did not disconnect normally"
    );
    drop(agent);
    assert!(!state.join("stop.request").exists());
    assert_eq!(
        fs::read(&pause).unwrap(),
        pause_bytes,
        "disconnect changed the pause marker"
    );
    assert_eq!(
        fs::read(&sync_request).unwrap(),
        sync_request_bytes,
        "disconnect changed the pending sync request"
    );

    // Make distinct edits and additions at both ends while disconnected. The
    // queued wake must not turn the persisted pause into a sync pass.
    fs::write(left.join("left.txt"), b"left edit during disconnect").unwrap();
    fs::write(right.join("right.txt"), b"right edit during disconnect").unwrap();
    fs::write(left.join("left-new.txt"), b"new left bytes").unwrap();
    fs::write(right.join("right-new.txt"), b"new right bytes").unwrap();
    let mut agent = launch(&left, &right, &state);
    agent.wait_for("SYNC PAUSED", Duration::from_secs(10));
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        fs::read(&pause).unwrap(),
        pause_bytes,
        "restarted paused CLI changed the pause marker"
    );
    assert_eq!(
        fs::read(&sync_request).unwrap(),
        sync_request_bytes,
        "restarted paused CLI changed the pending sync request"
    );
    assert_eq!(fs::read(right.join("left.txt")).unwrap(), b"left baseline");
    assert_eq!(fs::read(left.join("right.txt")).unwrap(), b"right baseline");
    assert!(!right.join("left-new.txt").exists());
    assert!(!left.join("right-new.txt").exists());

    // Explicit resume owns clearing pause.request. The restarted CLI then
    // performs a real bidirectional reconciliation, including new paths.
    fs::remove_file(&pause).unwrap();
    agent.wait_for("SYNC RESUMED", Duration::from_secs(10));
    agent.wait_for("SYNC OK", Duration::from_secs(10));
    assert!(!pause.exists(), "pause marker must be gone after resume");
    assert!(!sync_request.exists());
    for (name, expected) in [
        ("left.txt", &b"left edit during disconnect"[..]),
        ("right.txt", &b"right edit during disconnect"[..]),
        ("left-new.txt", &b"new left bytes"[..]),
        ("right-new.txt", &b"new right bytes"[..]),
    ] {
        assert_eq!(fs::read(left.join(name)).unwrap(), expected);
        assert_eq!(fs::read(right.join(name)).unwrap(), expected);
    }
    assert!(
        agent.stop(),
        "restarted ordinary CLI did not disconnect normally"
    );
}
