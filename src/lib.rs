pub use cloudsync_base::model;
#[cfg(test)]
mod boundary_tests;
pub use cloudsync_engine::index;
pub(crate) use cloudsync_engine::desktop_ipc_frame;
pub(crate) use cloudsync_engine::direct_s3_route_config;
pub(crate) use cloudsync_engine::workspace_policy_binding;
pub(crate) use cloudsync_engine::wps_index_path;
pub use cloudsync_server::server;
pub use cloudsync_server::client;
pub use cloudsync_serve::native_connection_security_cli;
pub use cloudsync_engine::pause_hydration;
#[path="cloud_policy_tests.rs"] pub mod cloud;
pub(crate) use cloudsync_base::cloud_native;
pub(crate) use cloudsync_base::platform;
pub(crate) use cloudsync_base::repository_reference;
pub use cloudsync_engine::listener;
pub use cloudsync_base::observer;
pub use cloudsync_base::transfer;
pub use cloudsync_base::upload_source;
pub(crate) use cloudsync_base::deferred_scan_paths;
pub use cloudsync_engine::davfs;
pub use cloudsync_base::reconcile;
pub use cloudsync_engine::catalog;
pub use cloudsync_engine::sketch;
pub use cloudsync_engine::journal;
pub use cloudsync_engine::moves;
pub(crate) use cloudsync_base::history_id;
pub(crate) use cloudsync_engine::remote_history_journal;
pub(crate) use cloudsync_engine::remote_history_logical_identity;
pub(crate) use cloudsync_engine::remote_delete_delay;
pub(crate) use cloudsync_engine::remote_history_transport;
pub(crate) use cloudsync_engine::remote_recycle_transport;
pub(crate) use cloudsync_store::storage_management_advertisement;
pub(crate) use cloudsync_base::rename;
pub use cloudsync_server::storage;
pub mod update;
pub use cloudsync_engine::clientdb;
pub use cloudsync_base::exclusions;
pub use cloudsync_base::allow_roots;
pub use cloudsync_engine::selection_tree;
#[cfg(windows)] pub use cloudsync_engine::direct_selection;
#[cfg(windows)] pub(crate) use cloudsync_engine::direct_initial_layout;
pub use cloudsync_direct::direct_remote_selection;
pub use cloudsync_base::processor_policy;
pub use cloudsync_base::processor_family;
#[path="processor_family_gate_tests.rs"] pub mod processor_family_gate;
#[cfg(windows)] #[doc(hidden)] pub mod drive_owner_policy;
#[cfg(all(feature="owned-workspace-family-fixture",not(debug_assertions)))]
compile_error!("owned-workspace-family-fixture is debug-test-only");
pub(crate) use cloudsync_engine::workspace_policy_state;
pub(crate) use cloudsync_engine::external_config_edit;
#[cfg(windows)] #[path="external_config_edit_native_tests.rs"] pub(crate) mod external_config_edit_native;
pub use cloudsync_base::extension_rules;
pub use cloudsync_base::links;
pub(crate) use cloudsync_base::storage_transforms;
#[cfg(windows)] pub(crate) use cloudsync_engine::local_ingress;
#[cfg(windows)] pub(crate) use cloudsync_engine::local_ingress_journal;
pub(crate) use cloudsync_base::store_stream_decode;
pub(crate) use cloudsync_engine::explorer_processor_policy_vector;
pub(crate) use cloudsync_engine::explorer_joint_policy_owner;
#[cfg(test)]
mod explorer_joint_v3_model;
#[cfg(test)]
mod explorer_joint_registration_version_model;
#[cfg(test)]
mod explorer_processor_menu_route_model;
pub use cloudsync_base::logical_object;
pub use cloudsync_formats::streaming_object;
pub use cloudsync_base::large_file_chunk;
pub use cloudsync_formats::large_file_chunk_policy;
pub use cloudsync_formats::large_file_chunk_manifest_v2;
#[cfg(windows)] pub(crate) use cloudsync_formats::large_file_chunk_read_v2;
#[cfg(windows)] pub(crate) use cloudsync_formats::large_file_chunk_decode_v2;
#[cfg(windows)] pub(crate) use cloudsync_formats::large_file_chunk_prepare_v2;
#[cfg(windows)] pub(crate) use cloudsync_formats::large_file_chunk_external_root_v2;
#[cfg(windows)] pub use cloudsync_formats::large_file_chunk_local;
#[cfg(windows)] pub use cloudsync_formats::large_file_streaming_chunk;
#[cfg(windows)] pub(crate) use cloudsync_formats::managed_streaming_catalog_v4_model;
#[cfg(windows)] pub(crate) use cloudsync_managed::managed_streaming_catalog_v4_explorer_bridge;
#[cfg(windows)] pub mod explorer_joint_v3_publisher;
#[cfg(windows)] pub mod explorer_joint_v3_cli;
pub use cloudsync_managed::local_managed_repository;
#[cfg(windows)]
pub(crate) use cloudsync_base::managed_local_security;
#[cfg(windows)]
pub(crate) use cloudsync_base::native_replacement;
pub(crate) use cloudsync_base::native_replacement_journal;
#[cfg(windows)]
pub(crate) use cloudsync_base::owned_native_final_stage;
#[cfg(windows)] pub use managed_local_security::own_created_objects;
#[cfg(windows)] pub(crate) use cloudsync_engine::managed_scope_gate;
#[cfg(all(feature="owned-wps-recycle-fixture",not(all(windows,debug_assertions))))]
compile_error!("owned WPS recycle fixture requires an explicit Windows debug test build");
#[cfg(all(windows,debug_assertions,feature="owned-wps-recycle-fixture"))] pub(crate) use cloudsync_wps::wps_local_recycle_host_adapter;
#[cfg(windows)] pub(crate) use cloudsync_engine::os_recycle_lookup;
pub(crate) use cloudsync_base::local_apply_contract;
#[cfg(windows)] pub use cloudsync_managed::managed_local_profile;
#[cfg(windows)] pub(crate) use cloudsync_managed::managed_active_selection_contract;
pub use cloudsync_base::storage_capability;
pub(crate) use cloudsync_formats::pack_maintenance;
pub(crate) use cloudsync_formats::stale_stages;
pub(crate) use cloudsync_formats::s3_data_pack_head;
pub use cloudsync_managed::immutable_pack;
pub use cloudsync_formats::repository_key_codec;
pub use cloudsync_base::sync_coordinator;
#[path="workspaces_retirement.rs"] pub mod workspaces;
pub mod desktop_ipc;
#[cfg(windows)] pub use cloudsync_engine::owner_control_ipc;
#[cfg(any(windows, test))]
mod key_backup;

pub use cloudsync_engine::range_tree;

pub use cloudsync_direct::remote_store;
pub(crate) use cloudsync_base::storage_config;
pub use cloudsync_base::db_recovery;
pub(crate) use cloudsync_store::ssh_io;
pub use cloudsync_drives::onedrive;
pub use cloudsync_drives::google_drive;
pub use cloudsync_direct::direct;
pub use cloudsync_server::wps;

pub use cloudsync_restic::restic;
pub use cloudsync_base::snapshot_policy;

#[cfg(windows)] pub use cloudsync_restic::restic_workspace;

pub use cloudsync_engine::backup_changes;
pub use cloudsync_server::document_indexer;
pub use cloudsync_formats::desktop_preview;
pub use cloudsync_managed::preview_pack;
pub use cloudsync_serve::vfs_mount;
#[cfg(windows)]
pub(crate) use cloudsync_base::windows_pipe;
pub(crate) use cloudsync_server::indexer_pipe;
pub(crate) use cloudsync_server::indexer_shared_memory;
#[cfg(unix)] pub(crate) use cloudsync_engine::owned_removal;
pub use cloudsync_base::ordinary_file;
pub use cloudsync_base::ordinary_reconcile;
pub(crate) mod ordinary_local_pair;
pub use ordinary_local_pair::{run_ordinary_local,OrdinaryLocalOptions};
pub(crate) mod ordinary_visible;
pub(crate) use cloudsync_managed::managed_store;
pub(crate) use cloudsync_managed::managed_tree_plan;
pub(crate) use cloudsync_managed::managed_tree_executor;

#[cfg(windows)] pub(crate) use cloudsync_store::sftp_native;
pub(crate) use cloudsync_base::trust_binding;

// Reverse sync has no default dispatcher. Native moves remain fixture-only.
pub(crate) use cloudsync_store::direct_reverse_plan;
pub(crate) use cloudsync_direct::direct_reverse_pull;
pub(crate) use cloudsync_direct::direct_gap_publish;

// Test-only advisory mailbox, not a live writer or producer.
#[cfg(test)]
mod native_progress_mailbox_model;

pub use cloudsync_direct::direct_s3_processor_route;
pub use cloudsync_direct::direct_s3_route_cli;
pub use cloudsync_serve::direct_s3_host_catalog_contract;
pub use cloudsync_serve::direct_s3_host_catalog_sqlite;
pub use cloudsync_direct::direct_s3_namespace_cas;
pub use cloudsync_direct::direct_s3_reconciliation;

#[cfg(test)]
mod explorer_joint_v3_retirement_model;

#[cfg(all(test, windows))]
mod explorer_joint_v3_projection_update_model;

#[cfg(windows)] pub use cloudsync_direct::direct_s3_catalog_enrollment;


pub use cloudsync_base::workspace_paths;
pub use cloudsync_base::sync_autorepair;
pub use cloudsync_base::sync_protocol;
pub(crate) use cloudsync_base::sync_decision;
pub use cloudsync_base::sync_runtime;
pub use cloudsync_serve::serve;
