//! Lowest layer of the sync engine: event protocol, coordination records and
//! wire formats that need neither a workspace, a store nor the desktop.
pub mod deferred_scan_paths;
pub mod large_file_chunk;
pub mod snapshot_policy;
pub mod storage_capability;
pub mod remote_history;
pub mod sync_coordinator;
pub mod sync_protocol;
pub mod trust_binding;
#[cfg(windows)]
pub mod windows_pipe;
