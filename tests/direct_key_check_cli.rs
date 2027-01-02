//! The real command line refuses a Direct workspace whose key changed.
use std::{collections::BTreeMap, fs, path::{Path, PathBuf}, process::{Command, Output}};

const PASSWORD: &str = "owned-cli-key-fixture";
const MAGIC: &[u8] = b"RCLONE\0\0";

struct Workspace {
    temp: tempfile::TempDir,
    two_way: bool,
}

impl Workspace {
    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    fn run(&self, password: &str, first: bool, extra: &[&str]) -> Output {
        let storage = self.path("storage.json");
        fs::write(&storage, serde_json::to_vec(&serde_json::json!({
            "backend": "local",
            "processor_family": "cloudsync",
            "options": {
                "root": self.path("remote"),
                "transform_encrypt": "true",
                "transform_crypt_password": password,
            },
        })).unwrap()).unwrap();
        let app = self.path("app");
        let mut command = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        command
            .current_dir(self.temp.path())
            .env("LOCALAPPDATA", &app)
            .env("APPDATA", &app)
            .env("XDG_STATE_HOME", &app)
            .env("HOME", &app)
            .env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["--processor-family", "cloudsync", "--desktop-profile", "key-check"]);
        if first {
            command.arg("--enroll-processor-family");
        }
        command.arg("direct")
            .arg("--root").arg(self.path("root"))
            .arg("--state").arg(self.path("state"))
            .arg("--storage").arg(&storage)
            .arg("--once");
        if self.two_way {
            command.arg("--sync-bidirectional");
        }
        if first {
            command.arg("--initialize");
        }
        command.args(extra).output().unwrap()
    }
}

fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
    found
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_wrong_password_fails_the_command_and_leaves_the_remote_alone() {
    for two_way in [false, true] {
        let w = Workspace { temp: tempfile::tempdir().unwrap(), two_way };
        for dir in ["app", "root", "remote"] {
            fs::create_dir(w.path(dir)).unwrap();
        }
        fs::write(w.path("root/a.txt"), b"first version").unwrap();
        let first = w.run(PASSWORD, true, &[]);
        assert!(first.status.success(), "two-way {two_way}: {}", stderr(&first));
        assert!(fs::read(w.path("remote/files/a.txt")).unwrap().starts_with(MAGIC));

        fs::write(w.path("root/a.txt"), b"second version, longer").unwrap();
        fs::write(w.path("root/new.txt"), b"new").unwrap();
        for recorded in [true, false] {
            if !recorded {
                // The state after an upgrade: encrypted files, but no record.
                let db = rusqlite::Connection::open(w.path("state/state.db")).unwrap();
                db.execute_batch("DROP TABLE content_key; DELETE FROM schema_versions WHERE module='content_key'").unwrap();
            }
            let before = files(&w.path("remote"));
            let refused = w.run("owned-other-password", false, &[]);
            let text = stderr(&refused);
            assert!(!refused.status.success(), "two-way {two_way}, recorded {recorded}: {text}");
            assert!(text.contains("encryption key does not match"), "{text}");
            assert!(files(&w.path("remote")) == before, "two-way {two_way}, recorded {recorded}: remote changed");
        }

        let right = w.run(PASSWORD, false, &[]);
        assert!(right.status.success(), "two-way {two_way}: {}", stderr(&right));
        assert!(fs::read(w.path("remote/files/new.txt")).unwrap().starts_with(MAGIC));

        let accepted = w.run("owned-other-password", false, &["--accept-encryption-key"]);
        assert!(accepted.status.success(), "two-way {two_way}: {}", stderr(&accepted));
        for name in ["a.txt", "new.txt"] {
            assert!(stderr(&accepted).lines().any(|line| line.ends_with(&format!(": {name}"))), "{}", stderr(&accepted));
        }
    }
}
