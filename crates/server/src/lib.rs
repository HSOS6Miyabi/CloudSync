//! The CloudSync server, its client and the media server for local previews.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod client;
#[cfg(windows)] mod client_replacement;
pub mod document_indexer;
#[doc(hidden)] pub mod indexer_pipe;
#[doc(hidden)] pub mod indexer_shared_memory;
pub mod server;
#[cfg(all(test, windows))] mod server_restore_no_copy_tests;
#[path="storage_server_tests.rs"] pub mod storage;
#[path="wps_media.rs"] pub mod wps;
