//! Backup to Restic repositories, and workspaces that show one of them.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod restic;
#[cfg(windows)] pub mod restic_workspace;
