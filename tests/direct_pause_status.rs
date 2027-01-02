
#[path = "support/typed_owner_fixture.rs"]
mod typed_owner_fixture;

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
    let app = t.path().join("app");
    for dir in [&root, &state, &remote] {
        fs::create_dir(dir).unwrap();
    }
    typed_owner_fixture::prepare_isolated_registry_root(&app).unwrap();
    let config = t.path().join("storage.json");
    fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "backend": "local",
            "processor_family":"cloudsync",
            "options": {"root": remote},
            "credentials": {}
        })).unwrap(),
    ).unwrap();
    fs::write(root.join("initial.txt"), b"first").unwrap();
    let launch = |initialize: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        typed_owner_fixture::apply_isolated_registry_env(&mut command, &app);
        typed_owner_fixture::apply_typed_profile_args(
            &mut command,
            "direct-pause-status",
            "cloudsync",
            initialize,
        );
        command
            .arg("direct")
            .arg("--root").arg(&root)
            .arg("--state").arg(&state)
            .arg("--storage").arg(&config)
            .args(["--interval", "60"]);
        if initialize { command.arg("--initialize"); }
        let child = command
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
        (agent, rx, read)
    };
    let (mut agent, rx, read) = launch(true);
    wait_line(&rx, "SYNC OK");
    assert_eq!(fs::read(remote.join("files/initial.txt")).unwrap(), b"first");

    // The interval is 60 seconds; a real pause should be acknowledged in this
    // bounded wait instead of leaving the tray "pausing" until another pass.
    fs::write(state.join("pause.request"), b"0\n").unwrap();
    wait_line(&rx, "SYNC PAUSED");
    fs::write(root.join("changed-while-paused.txt"), b"second").unwrap();
    thread::sleep(Duration::from_millis(500));
    assert!(!remote.join("files/changed-while-paused.txt").exists());

    // Reconnect must respect the persisted pause and reuse the existing index.
    fs::write(state.join("sync.request"), b"1\n").unwrap();
    assert!(agent.stop(), "paused disconnect did not exit normally");
    read.join().unwrap();
    drop(agent);
    assert!(!state.join("stop.request").exists());
    assert!(state.join("pause.request").is_file());
    assert!(state.join("sync.request").is_file());
    assert!(!remote.join("files/changed-while-paused.txt").exists());
    assert_eq!(fs::read(root.join("changed-while-paused.txt")).unwrap(), b"second");

    let (mut agent, rx, read) = launch(false);
    wait_line(&rx, "SYNC PAUSED");
    assert!(state.join("sync.request").is_file());
    assert!(!remote.join("files/changed-while-paused.txt").exists());
    fs::remove_file(state.join("pause.request")).unwrap();
    wait_line(&rx, "SYNC RESUMED");
    wait_line(&rx, "SYNC OK");
    assert_eq!(
        fs::read(remote.join("files/changed-while-paused.txt")).unwrap(),
        b"second"
    );

    assert!(!state.join("sync.request").exists());
    // The reconnected process must still accept an ordinary pause/resume cycle.
    fs::write(state.join("pause.request"), b"0\n").unwrap();
    wait_line(&rx, "SYNC PAUSED");
    fs::write(root.join("after-reconnect.txt"), b"third").unwrap();
    assert!(!remote.join("files/after-reconnect.txt").exists());
    fs::remove_file(state.join("pause.request")).unwrap();
    wait_line(&rx, "SYNC RESUMED");
    wait_line(&rx, "SYNC OK");
    assert_eq!(fs::read(remote.join("files/after-reconnect.txt")).unwrap(), b"third");
    assert!(agent.stop(), "isolated subprocess did not exit normally");
    read.join().unwrap();
}

#[test]
fn desktop_profile_registers_a_new_direct_workspace_and_reopens_it() {
    let t = tempfile::tempdir().unwrap();
    let [root, remote, app] = ["workspace", "remote", "app"].map(|name| t.path().join(name));
    for dir in [&root, &remote] {
        fs::create_dir(dir).unwrap();
    }
    typed_owner_fixture::prepare_isolated_registry_root(&app).unwrap();
    let config = t.path().join("storage.json");
    fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "backend": "local", "processor_family":"cloudsync", "options": {"root": remote}, "credentials": {}
        })).unwrap(),
    ).unwrap();
    let state = t.path().join("state");

    // Negative: fresh index without explicit enrollment must fail closed.
    let mut missing_enroll = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    typed_owner_fixture::apply_isolated_registry_env(&mut missing_enroll, &app);
    typed_owner_fixture::apply_typed_profile_args(
        &mut missing_enroll,
        "direct-first-start",
        "cloudsync",
        false,
    );
    let missing_out = missing_enroll
        .args(["direct", "--once", "--initialize", "--root"]).arg(&root)
        .arg("--state").arg(&state)
        .arg("--storage").arg(&config)
        .output().unwrap();
    assert!(!missing_out.status.success(), "fresh Direct index without enrollment must fail");
    let missing_stderr = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_stderr.contains("Direct fresh index requires explicit new workspace enrollment"),
        "unexpected stderr: {missing_stderr}"
    );
    assert!(!typed_owner_fixture::workspace_registration_path(&app, "direct-first-start").exists());

    for (name, initialize) in [("first.txt", true), ("second.txt", false)] {
        fs::write(root.join(name), name).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        typed_owner_fixture::apply_isolated_registry_env(&mut command, &app);
        typed_owner_fixture::apply_typed_profile_args(
            &mut command,
            "direct-first-start",
            "cloudsync",
            initialize,
        );
        command
            .args(["direct", "--once", "--root"]).arg(&root)
            .arg("--state").arg(&state)
            .arg("--storage").arg(&config);
        if initialize { command.arg("--initialize"); }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{name}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(fs::read(remote.join("files").join(name)).unwrap(), name.as_bytes());
        assert!(typed_owner_fixture::workspace_registration_path(&app, "direct-first-start").is_file());
    }

    // Negative: foreign profile must be refused against the existing owned workspace.
    let mut foreign = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    typed_owner_fixture::apply_isolated_registry_env(&mut foreign, &app);
    typed_owner_fixture::apply_typed_profile_args(
        &mut foreign,
        "direct-foreign-owner",
        "cloudsync",
        false,
    );
    let foreign_out = foreign
        .args(["direct", "--once", "--root"]).arg(&root)
        .arg("--state").arg(&state)
        .arg("--storage").arg(&config)
        .output().unwrap();
    assert!(!foreign_out.status.success(), "foreign profile must be rejected");
    assert!(!typed_owner_fixture::workspace_registration_path(&app, "direct-foreign-owner").exists());
}
