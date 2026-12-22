
use std::{
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

struct Agent {
    child: Child,
    state: PathBuf,
}

impl Agent {
    fn stop(&mut self) -> bool {
        if let Ok(Some(status)) = self.child.try_wait() {
            return status.success();
        }
        let _ = fs::write(self.state.join("stop.request"), b"1\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.success();
            }
            thread::sleep(Duration::from_millis(25));
        }
        false
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if !self.stop() {
            // This handle belongs solely to the child launched by this test.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_line(rx: &Receiver<String>, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut events = Vec::new();
    loop {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|err| panic!("waiting for {expected}: {err}; saw {events:?}"));
        if line == expected {
            return;
        }
        events.push(line);
    }
}

#[test]
fn direct_local_cli_reports_real_pause_and_resume() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("workspace");
    let state = t.path().join("state");
    let remote = t.path().join("remote");
    for dir in [&root, &state, &remote] {
        fs::create_dir(dir).unwrap();
    }
    let config = t.path().join("storage.json");
    fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "backend": "local",
            "options": {"root": remote},
            "credentials": {}
        })).unwrap(),
    ).unwrap();
    fs::write(root.join("initial.txt"), b"first").unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .arg("direct")
        .arg("--root").arg(&root)
        .arg("--state").arg(&state)
        .arg("--storage").arg(config)
        .args(["--initialize", "--interval", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn().unwrap();
    let mut agent = Agent {child, state: state.clone()};
    let stdout = agent.child.stdout.take().unwrap();
    let (tx, rx)=mpsc::channel();
    let read=thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    wait_line(&rx, "SYNC OK");
    assert_eq!(fs::read(remote.join("files/initial.txt")).unwrap(), b"first");

    // The interval is 60 seconds; a real pause should be acknowledged in this
    // bounded wait instead of leaving the tray "pausing" until another pass.
    fs::write(state.join("pause.request"), b"0\n").unwrap();
    wait_line(&rx, "SYNC PAUSED");
    fs::write(root.join("changed-while-paused.txt"), b"second").unwrap();
    thread::sleep(Duration::from_millis(500));
    assert!(!remote.join("files/changed-while-paused.txt").exists());

    fs::remove_file(state.join("pause.request")).unwrap();
    wait_line(&rx, "SYNC RESUMED");
    wait_line(&rx, "SYNC OK");
    assert_eq!(
        fs::read(remote.join("files/changed-while-paused.txt")).unwrap(),
        b"second"
    );

    assert!(agent.stop(), "isolated subprocess did not exit normally");
    read.join().unwrap();
}
