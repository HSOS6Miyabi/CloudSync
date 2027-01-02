//! The storage client: one `Store` for local folders, SFTP, FTP, WebDAV, S3 and the
//! drives. It knows nothing about workspaces or synchronization.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
#[allow(dead_code)] #[doc(hidden)] pub mod direct_reverse_plan;
pub mod remote_store;
#[cfg(windows)] #[doc(hidden)] pub mod sftp_native;
#[doc(hidden)] pub mod ssh_io;
#[doc(hidden)] pub mod storage_management_advertisement;
