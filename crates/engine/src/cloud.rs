#[cfg(not(windows))]
use anyhow::Result;
use std::path::Path;
// Preserve provider-facing source compatibility for the shared bounded audit.
#[doc(hidden)] pub use cloudsync_base::cloud_native::{pending_walk,pending_proof};
#[cfg(windows)]
#[doc(hidden)] pub use cloudsync_base::cloud_native::pending_audit_directory;
#[cfg(not(windows))]
use cloudsync_base::model::Entry;
pub use cloudsync_base::cloud_native::{PendingAuditOutcome,PendingAuditScheduler,PendingProbe,ShellSyncState,audit_pending_generic,emit_pending_audit_notice,is_placeholder,local_thumbnail_available,mark_resident_synced,notify_sync_result,owned_root,placeholder,placeholder_at,probe_pending_status,root_or_selected_pending,shell_clear_warning,shell_processor_badges,shell_sync_status,shell_transfer_progress};
#[cfg_attr(not(windows),allow(unused_imports))]
#[doc(hidden)] pub use cloudsync_base::cloud_native::{ShellFeedbackState,exclude_internal_work_dir,is_local_excluded_handle,is_local_excluded_path,path_is_work_or_child,resident_placeholder_clean_hash,settle_synced_directory_now,shell_clear_decrypt_error,shell_clear_waiting_upload,shell_decrypt_error,shell_feedback_status,shell_waiting_upload};
#[cfg(windows)]
pub use cloudsync_base::cloud_native::{CustomStateEntry,ShellItemProperties,explorer_registered,file_id,placeholder_is_excluded,shell_read_item_properties,shell_read_sync_flags};
#[cfg(windows)]
#[doc(hidden)] pub use cloudsync_base::cloud_native::{DirectoryActivity,IssueTree,hide_local_directory,qualified_resident_upload_placeholder,refresh_verified_item,shell_display_transfer};
#[derive(Clone,Debug)]
pub struct ResticInfo{
    pub reference:cloudsync_base::repository_reference::Reference,pub clean:bool,pub pinned:i32,pub on_disk:u64,
}
#[cfg(not(windows))]
pub fn restic_placeholder(_:&Path)->Result<Option<ResticInfo>>{Ok(None)}
#[cfg(not(windows))]
pub fn excluded_placeholder(_:&Path)->Result<bool>{Ok(false)}
/// Only Windows keeps Files On-Demand state that has to be finished.
#[cfg(not(windows))]
#[doc(hidden)] pub fn finish_machine_terminal_if_plain(_:&Path)->Result<()>{Ok(())}
#[cfg(windows)]
#[path="cloud_windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(not(windows))]
pub fn wps_placeholder_at(_: &Path,_:&str)->Result<Option<wps365_sdk::client::WpsIdentity>>{Ok(None)}
#[cfg(not(windows))]
pub fn wps_identity_at(_: &Path)->Result<Option<wps365_sdk::client::WpsIdentity>>{Ok(None)}
#[cfg(not(windows))]
pub fn placeholder_on_disk_bytes(_: &Path)->Result<Option<u64>>{Ok(None)}
#[cfg(not(windows))]
pub struct WpsCloud;
#[cfg(not(windows))]
impl WpsCloud{
    pub fn start(_: &Path,_:std::sync::Arc<wps365_sdk::client::WpsClient>)->Result<Self>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn start_with_pause_hydration(_: &Path,_:std::sync::Arc<wps365_sdk::client::WpsClient>,_:bool)->Result<Self>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn start_with_pause_hydration_and_state(_: &Path,_:std::sync::Arc<wps365_sdk::client::WpsClient>,_:bool,_:Option<std::path::PathBuf>)->Result<Self>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn set_pause_hydration_reject(&self,_:bool)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn status(&self,_:i32){}
    pub fn reconcile_exclusions(&self,_:&cloudsync_base::model::Workspace,_:&[String],_:&cloudsync_base::exclusions::Rules)->Result<()>{Ok(())}
    #[doc(hidden)] pub fn force_refresh_exclusions(&self){}
    pub fn create(&self,_:&Path,_:&wps365_sdk::client::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn reidentify(&self,_:&Path,_:&wps365_sdk::client::WpsIdentity,_:&wps365_sdk::client::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn update(&self,_:&Path,_:&wps365_sdk::client::WpsIdentity,_:&wps365_sdk::client::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn remove(&self,_:&Path,_:&wps365_sdk::client::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn mark(&self,_:&Path,_:&wps365_sdk::client::WpsIdentity,_:&Entry)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn revert_local(&self,_:&Path)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn disconnect(&mut self)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
}
#[cfg(not(windows))]
pub struct Provider;
#[cfg(not(windows))]
impl Provider{
    pub fn start(_: &Path,_:String,_:String)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn start_with_pause_hydration(_: &Path,_:String,_:String,_:bool)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn start_with_options(_: &Path,_:String,_:String,_:bool,_:bool)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn start_with_connection_security(_: &Path,_:String,_:String,_:bool,_:bool,_:cloudsync_base::storage_config::ConnectionSecurity)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn set_pause_hydration_reject(&self,_:bool)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn install(&self,_:&Path,_:&str,_:&Entry,_:&Entry)->Result<bool>{Ok(false)}
    pub fn mark(&self,_:&Path,_:&str,_:&Entry)->Result<()>{Ok(())}
    pub fn status(&self,_:i32){}
    pub fn disconnect(&mut self)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn service_policy(&self,_:&cloudsync_base::model::Workspace,_:&cloudsync_base::observer::Scan,_:&cloudsync_base::exclusions::Rules,_:&crate::index::Index)->Result<()>{Ok(())}
    pub fn release_requests(&self,_:&cloudsync_base::model::Workspace,_:&crate::index::Index,_:&cloudsync_base::exclusions::Rules)->Result<()>{Ok(())}
}

#[cfg(not(windows))]
pub fn revert_tree(_: &Path,_:bool)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn hydrate_tree(_: &Path)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn ensure_plain_tree(_: &Path)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn unregister(_: &Path)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn detach(_: &Path,_:Option<String>,_:Option<String>)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn detach_with_security(_: &Path,_:Option<String>,_:Option<String>,_:cloudsync_base::storage_config::ConnectionSecurity)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}

#[cfg(not(windows))]
pub fn check_agent_idle()->Result<()>{anyhow::bail!("Windows installer maintenance requires Windows")}
#[cfg(not(windows))]
pub fn prepare_uninstall()->Result<()>{anyhow::bail!("Windows installer maintenance requires Windows")}

#[cfg(not(windows))]
pub fn expose_placeholders()->Result<()>{Ok(())}
#[cfg(not(windows))]
#[doc(hidden)]
pub fn sync_root_tempdir(prefix:&str)->Result<tempfile::TempDir>{
    Ok(tempfile::Builder::new().prefix(prefix).tempdir()?)
}

/// Non-Windows stub for the Windows pin reconciliation report.
#[cfg(not(windows))]
#[derive(Clone,Debug,Default)]
pub struct PinReconcileStats{
    pub examined:u32,pub hydrated:u32,pub dehydrated:u32,
    pub skipped_dirty:u32,pub skipped_not_synced:u32,pub skipped_excluded:u32,
    pub errors:u32,pub messages:Vec<String>,
}
#[cfg(not(windows))]
impl PinReconcileStats{
    pub fn changed(&self)->bool{self.hydrated>0||self.dehydrated>0}
}
#[cfg(not(windows))]
pub fn reconcile_pin_states(_:&Path)->Result<PinReconcileStats>{Ok(PinReconcileStats::default())}
#[cfg(not(windows))]
pub fn shell_notification_stats(_:bool)->Result<(u64,u64)>{Ok((0,0))}
#[cfg(not(windows))]
pub fn is_resident_placeholder(_:&Path)->bool{false}
#[cfg(not(windows))]
pub fn revert_resident_exact(_:&Path,_:&Entry)->Result<bool>{Ok(false)}

