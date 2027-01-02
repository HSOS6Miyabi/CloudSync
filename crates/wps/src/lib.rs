//! Two-way synchronization with WPS Cloud Drive.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod wps;
#[cfg(all(windows,debug_assertions,feature="owned-wps-recycle-fixture"))] #[doc(hidden)] pub mod wps_local_recycle_host_adapter;
#[cfg(all(windows,debug_assertions,test,feature="owned-wps-recycle-fixture"))] mod wps_shell_recycle_leaf_fixture;
