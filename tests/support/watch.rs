use std::{
    fs,
    io::BufRead,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
pub struct Watch {
    child: std::process::Child,
    state: PathBuf,
    lines: std::sync::mpsc::Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

/// Start as a registered desktop profile whose registry lives in `home`.
/// The first start enrolls the profile and needs an empty state folder.
#[allow(dead_code)]
pub fn registered(command: &mut Command, home: &Path, enroll: bool) {
    fs::create_dir_all(home).unwrap();
    let home = home.canonicalize().unwrap();
    for name in ["HOME", "XDG_STATE_HOME", "LOCALAPPDATA"] {
        command.env(name, &home);
    }
    command.args(["--desktop-profile", "watch-fixture", "--processor-family", "restic"]);
    if enroll {
        command.arg("--enroll-processor-family");
    }
}

impl Watch {
    pub fn launch(command: &mut Command, state: &Path) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start isolated watch agent");
        let stdout = child.stdout.take().expect("capture CLI status lines");
        let (tx, lines) = std::sync::mpsc::channel();
        let reader = thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            state: state.to_owned(),
            lines,
            reader: Some(reader),
        }
    }

    pub fn wait_for(&self, expected: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(remaining)
                .unwrap_or_else(|error| panic!("waiting for {expected}: {error}; saw {seen:?}"));
            if line == expected {
                return;
            }
            seen.push(line);
        }
    }

    #[cfg(windows)]
    #[allow(dead_code)]
    pub fn wait_exit(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.success();
            }
            thread::sleep(Duration::from_millis(25));
        }
        false
    }

    pub fn stop(&mut self) -> bool {
        if let Ok(Some(status)) = self.child.try_wait() {
            return status.success();
        }
        if fs::write(self.state.join("stop.request"), b"1\n").is_err() {
            return false;
        }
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

impl Drop for Watch {
    fn drop(&mut self) {
        if !self.stop() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
