//! Removes private work that a stopped process left behind in a state folder.
//! Only exact generated names, only after a week, and nothing that is still held.
//! Whatever cannot be removed stays for a later call.
use std::{fs, path::Path, time::{Duration, SystemTime}};

const KEEP: Duration = Duration::from_secs(7 * 24 * 3600);

/// Folders made by `tempfile` with one of these prefixes. The caller holds the
/// exclusive lock of the workspace that owns `parent`.
pub fn remove_folders(parent: &Path, prefixes: &[&str]) -> usize {
    sweep(parent, prefixes, SystemTime::now())
}
fn generated(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        name.strip_prefix(prefix).is_some_and(|r| r.len() == 6 && r.bytes().all(|b| b.is_ascii_alphanumeric()))
    })
}
fn sweep(parent: &Path, prefixes: &[&str], now: SystemTime) -> usize {
    if !ordinary(parent).is_some_and(|m| m.is_dir()) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(parent) else { return 0 };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_str().is_some_and(|name| generated(name, prefixes)))
        .filter(|entry| {
            let path = entry.path();
            // A time in the future counts as new.
            let old = ordinary(&path).is_some_and(|m| {
                m.is_dir() && m.modified().is_ok_and(|t| now.duration_since(t).is_ok_and(|age| age >= KEEP))
            });
            old && unheld(&path) && fs::remove_dir_all(&path).is_ok()
        })
        .count()
}
fn ordinary(path: &Path) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    #[cfg(windows)]
    if std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0 {
        return None;
    }
    (!meta.file_type().is_symlink()).then_some(meta)
}
/// A running operation holds its folder open without allowing its removal.
#[cfg(windows)]
fn unheld(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .is_ok()
}
#[cfg(not(windows))]
fn unheld(_path: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const OURS: &[&str] = &["operation-"];
    fn later() -> SystemTime {
        SystemTime::now() + KEEP + Duration::from_secs(60)
    }
    fn folder(root: &Path, name: &str) -> PathBuf {
        let path = root.join(name);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("part"), b"x").unwrap();
        path
    }

    #[test]
    fn only_old_folders_with_an_exact_generated_name_are_removed() {
        let root = tempfile::tempdir().unwrap();
        let old = folder(root.path(), "operation-aB3xY9");
        let foreign: Vec<_> = ["operation-mine", "operation-aB3xY", "operation-aB3xY99", "my-operation-aB3xY9", "operation-a.3xY9"]
            .iter()
            .filter(|name| !generated(name, OURS))
            .map(|name| folder(root.path(), name))
            .collect();
        // "mine" has four letters, so every name above is foreign.
        assert_eq!(foreign.len(), 5);
        let file = root.path().join("operation-zzzzzz");
        fs::write(&file, b"x").unwrap();
        assert_eq!(remove_folders(root.path(), OURS), 0);
        assert_eq!(sweep(root.path(), OURS, SystemTime::UNIX_EPOCH), 0);
        assert_eq!(sweep(root.path(), OURS, later()), 1);
        assert!(!old.exists() && file.exists() && foreign.iter().all(|p| p.join("part").exists()));
    }

    #[cfg(unix)]
    #[test]
    fn links_are_never_followed() {
        let root = tempfile::tempdir().unwrap();
        let user = folder(root.path(), "user");
        let state = folder(root.path(), "state");
        std::os::unix::fs::symlink(&user, state.join("operation-aB3xY9")).unwrap();
        assert_eq!(sweep(&state, OURS, later()), 0);
        folder(&state, "operation-bbbbbb");
        let linked = root.path().join("linked");
        std::os::unix::fs::symlink(&state, &linked).unwrap();
        assert_eq!(sweep(&linked, OURS, later()), 0);
        assert!(user.join("part").exists() && state.join("operation-bbbbbb").exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_in_use_by_another_process_is_kept() {
        use std::{io::{BufRead, BufReader, Read}, process::{Command, Stdio}};
        const HELD: &str = "CS_TEST_HELD_STAGE";
        if let Some(path) = std::env::var_os(HELD) {
            let _held = cloudsync_base::model::ordinary_directory_lease(Path::new(&path)).unwrap();
            println!("STAGE_HELD");
            let _ = std::io::stdin().read_line(&mut String::new());
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let live = folder(root.path(), "operation-aB3xY9");
        let mut other = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "stale_stages::tests::a_folder_in_use_by_another_process_is_kept", "--nocapture"])
            .env(HELD, &live)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // Kept open: the other process reports its result there.
        let mut out = BufReader::new(other.stdout.take().unwrap());
        let held = out.by_ref().lines().any(|l| l.unwrap().contains("STAGE_HELD"));
        let removed = sweep(root.path(), OURS, later());
        let intact = live.join("part").exists();
        drop(other.stdin.take());
        assert!(other.wait().unwrap().success());
        assert!(held && intact);
        assert_eq!(removed, 0);
        assert_eq!(sweep(root.path(), OURS, later()), 1);
    }
}
