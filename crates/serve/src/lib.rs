//! Storage shared as a web page, WebDAV or S3, and as a virtual drive.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod direct_s3_host_catalog_contract;
pub mod direct_s3_host_catalog_sqlite;
pub mod native_connection_security_cli;
pub mod serve;
pub mod vfs_mount;
