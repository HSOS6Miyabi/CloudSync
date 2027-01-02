//! Lowest layer of the sync engine: file identity, ordinary file access, policy,
//! events, transfers and wire formats that need neither an index, a store client
//! nor a sync driver. Items hidden from the documentation serve the engine crates
//! and are not part of the public interface of `cloudsync`.
#[doc(hidden)] pub mod deferred_scan_paths;
pub mod empty_file_policy;
pub mod large_file_chunk;
pub mod snapshot_policy;
pub mod storage_capability;
#[doc(hidden)] pub mod storage_object_metadata;
pub mod remote_history;
pub mod remote_recycle;
#[doc(hidden)] pub mod remote_recycle_transition;
#[doc(hidden)] pub mod storage_path;
pub mod sync_coordinator;
pub mod sync_protocol;
#[doc(hidden)] pub mod trust_binding;
#[cfg(windows)]
#[doc(hidden)] pub mod windows_pipe;
pub mod model;
#[doc(hidden)] pub mod cloud_native;
#[doc(hidden)] pub mod linux_mount_monitor;
#[doc(hidden)] pub mod platform;
#[doc(hidden)] pub mod owned_workspace_state;
#[doc(hidden)] pub mod native_replacement_journal;
#[cfg(windows)] #[doc(hidden)] pub mod native_replacement;
#[doc(hidden)] pub mod repository_reference;
pub mod observer;
pub mod transfer;
pub mod upload_source;
pub mod reconcile;
#[doc(hidden)] pub mod history_id;
#[doc(hidden)] pub mod rename;
pub mod exclusions;
pub mod allow_roots;
pub mod processor_policy;
pub mod processor_family;
pub mod extension_rules;
pub mod hybrid_policy_sync;
pub mod links;
#[doc(hidden)] pub mod storage_transforms;
#[doc(hidden)] pub mod content_key_check;
#[doc(hidden)] pub mod store_stream_decode;
pub mod logical_object;
#[cfg(windows)] #[doc(hidden)] pub mod managed_local_security;
#[cfg(windows)] #[doc(hidden)] pub mod owned_native_final_stage;
#[doc(hidden)] pub mod local_apply_contract;
#[cfg(windows)] #[doc(hidden)] pub mod local_apply_executor;
#[cfg(windows)] #[doc(hidden)] pub mod local_apply_journal;
#[doc(hidden)] pub mod storage_config;
pub mod db_recovery;
pub mod ordinary_file;
pub mod ordinary_reconcile;
pub mod workspace_paths;
pub mod sync_autorepair;
#[doc(hidden)] pub mod sync_decision;
pub mod sync_runtime;
