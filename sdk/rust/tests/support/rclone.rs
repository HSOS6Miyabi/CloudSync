//! The rclone executable used as an independent oracle.
use std::{
    path::{Path, PathBuf},
    process::Command,
};

const MINIMUM: (u32, u32, u32) = (1, 76, 1);

/// The path named by `RCLONE_BIN`, otherwise rclone from `PATH`. `None` means
/// that it is not installed. Older releases cannot read the same formats, so
/// they fail here instead of as an unexplained difference in bytes.
pub fn find() -> Option<PathBuf> {
    let path = match std::env::var_os("RCLONE_BIN") {
        Some(path) => PathBuf::from(path),
        None => {
            let name = format!("rclone{}", std::env::consts::EXE_SUFFIX);
            std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(&name)).find(|path| path.is_file())?
        }
    };
    let text = version(&path);
    let mut numbers = text.trim_start_matches(|c: char| !c.is_ascii_digit()).split(|c: char| !c.is_ascii_digit()).map_while(|n| n.parse().ok());
    let found = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
    assert!(found >= MINIMUM, "{} is {text}; rclone v1.76.1 or newer is required", path.display());
    Some(path)
}

/// First line of `rclone version`, for example `rclone v1.76.1`.
pub fn version(rclone: &Path) -> String {
    let output = Command::new(rclone).arg("version").output().unwrap_or_else(|e| panic!("run {}: {e}", rclone.display()));
    assert!(output.status.success(), "{} version failed", rclone.display());
    String::from_utf8_lossy(&output.stdout).lines().next().unwrap_or_default().to_owned()
}
