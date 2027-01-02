//! Managed repositories: packed, split and streamed catalogs with their own history.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
#[path="immutable_pack_store_tests.rs"] pub mod immutable_pack;
pub mod local_managed_repository;
#[cfg(windows)] #[doc(hidden)] pub mod managed_active_selection_contract;
#[cfg(test)] mod managed_authority_http;
#[cfg(windows)] pub mod managed_local_profile;
#[cfg(test)] mod managed_packed_sync_admission;
#[doc(hidden)] pub mod managed_store;
#[cfg(windows)] #[doc(hidden)] pub mod managed_streaming_catalog_v4_explorer_bridge;
#[doc(hidden)] pub mod managed_tree_executor;
#[doc(hidden)] pub mod managed_tree_plan;
#[path="preview_pack_repository_tests.rs"] pub mod preview_pack;
