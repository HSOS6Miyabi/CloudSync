//! The engine below every kind of synchronization: the index, registered workspaces,
//! Files On-Demand, family admission and the history and recycle journals.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod backup_changes;
pub mod catalog;
pub mod clientdb;
pub mod cloud;
pub mod davfs;
#[doc(hidden)] pub mod desktop_ipc_frame;
#[cfg(windows)] #[doc(hidden)] pub mod direct_initial_layout;
#[doc(hidden)] pub mod direct_s3_route_config;
#[cfg(windows)] pub mod direct_selection;
#[doc(hidden)] pub mod explorer_joint_policy_owner;
#[cfg(test)] mod explorer_native_selection_admission_model;
#[doc(hidden)] pub mod explorer_processor_policy_vector;
#[doc(hidden)] pub mod external_config_edit;
#[cfg(windows)] #[doc(hidden)] pub mod external_config_edit_native;
#[cfg(test)] mod history_metadata_codec;
pub mod index;
pub mod journal;
pub mod listener;
#[cfg(windows)] #[doc(hidden)] pub mod local_ingress;
#[cfg(windows)] #[doc(hidden)] pub mod local_ingress_journal;
#[cfg(windows)] #[doc(hidden)] pub mod managed_scope_gate;
pub mod moves;
#[cfg(windows)] #[doc(hidden)] pub mod os_recycle_lookup;
#[cfg(unix)] #[doc(hidden)] pub mod owned_removal;
#[cfg(windows)] pub mod owner_control_ipc;
pub mod pause_hydration;
pub mod processor_family_gate;
#[doc(hidden)] pub mod proof_stream;
pub mod range_tree;
#[doc(hidden)] pub mod remote_delete_delay;
#[doc(hidden)] pub mod remote_history_journal;
#[doc(hidden)] pub mod remote_history_logical_identity;
#[doc(hidden)] pub mod remote_history_transport;
#[doc(hidden)] pub mod remote_recycle_transport;
pub mod selection_tree;
pub mod sketch;
pub mod storage;
#[doc(hidden)] pub mod thumbnail_source;
#[doc(hidden)] pub mod usage_report;
#[doc(hidden)] pub mod workspace_policy_binding;
#[doc(hidden)] pub mod workspace_policy_state;
pub mod workspaces;
#[doc(hidden)] pub mod wps_contract;
#[doc(hidden)] pub mod wps_index_path;
#[doc(hidden)] #[path="server_stages.rs"] pub mod server;
