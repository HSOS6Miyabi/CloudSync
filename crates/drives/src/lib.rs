//! Two-way synchronization of ordinary files with OneDrive and Google Drive.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
#[cfg(test)]
mod connection_security_tests;
pub mod google_drive;
pub mod onedrive;
