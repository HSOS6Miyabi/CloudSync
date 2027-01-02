//! Direct synchronization with one remote store, and its packed S3 route.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod direct;
#[cfg(all(test, windows))] mod direct_gap_native;
#[allow(dead_code)] #[doc(hidden)] pub mod direct_gap_publish;
pub mod direct_remote_selection;
#[allow(dead_code)] #[doc(hidden)] pub mod direct_reverse_pull;
#[cfg(windows)] pub mod direct_s3_catalog_enrollment;
pub mod direct_s3_namespace_cas;
pub mod direct_s3_processor_route;
#[cfg(all(test, windows))] mod direct_s3_qualification_model;
pub mod direct_s3_reconciliation;
pub mod direct_s3_route_cli;
#[path="remote_store_direct.rs"] pub mod remote_store;
