use anyhow::Result;
use std::path::Path;
use crate::model::Entry;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i32)]
pub enum ShellSyncState {
    // Clear only this presentation's transfer indicator; older diagnostic
    // flags require a verified, separately owned resolution.
    Clear=0, Excluded=1, PermanentError=2, Conflict=3, RepresentationPending=4, Included=5,
}
impl ShellSyncState {
    pub(crate) fn after_verified_action(success:bool,representation_pending:bool)->Option<Self>{
        if !success { None }
        else if representation_pending { Some(Self::RepresentationPending) }
        else { Some(Self::Clear) }
    }
}
#[cfg(test)]
mod shell_feedback_tests {
    use super::ShellSyncState as S;
    #[test]
    fn commit_and_representation_are_distinct(){
        assert_eq!(S::after_verified_action(false,false),None);
        assert_eq!(S::after_verified_action(false,true),None);
        assert_eq!(S::after_verified_action(true,true),Some(S::RepresentationPending));
        assert_eq!(S::after_verified_action(true,false),Some(S::Clear));
    }
}
#[cfg(not(windows))]
pub fn shell_sync_status(_:&Path,_:ShellSyncState){}
#[derive(Clone,Debug)]
pub struct ResticInfo{
    pub reference:crate::restic::Reference,pub clean:bool,pub pinned:i32,pub on_disk:u64,
}
#[cfg(not(windows))]
pub fn restic_placeholder(_:&Path)->Result<Option<ResticInfo>>{Ok(None)}
#[cfg(not(windows))]
pub fn excluded_placeholder(_:&Path)->Result<bool>{Ok(false)}
#[cfg(not(windows))]
pub fn shell_transfer_progress(_:&Path,_:u64,_:u64,_:bool)->Result<()>{Ok(())}
#[cfg(not(windows))]
pub fn notify_sync_result(_:&Path){}
#[cfg(not(windows))]
pub fn local_thumbnail_available(p:&Path)->Result<bool>{
    let m=std::fs::symlink_metadata(p)?;
    Ok(m.is_file()&&!m.file_type().is_symlink())
}
#[cfg(windows)]
#[path="cloud_windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(not(windows))]
pub fn placeholder(_: &Path)->Result<Option<Entry>>{Ok(None)}
#[cfg(not(windows))]
pub fn placeholder_at(_: &Path,_:&str)->Result<Option<Entry>>{Ok(None)}
#[cfg(not(windows))]
pub fn is_placeholder(_: &Path)->bool{false}
#[cfg(not(windows))]
pub fn wps_placeholder_at(_: &Path,_:&str)->Result<Option<crate::wps::WpsIdentity>>{Ok(None)}
#[cfg(not(windows))]
pub fn wps_identity_at(_: &Path)->Result<Option<crate::wps::WpsIdentity>>{Ok(None)}
#[cfg(not(windows))]
pub struct WpsCloud;
#[cfg(not(windows))]
impl WpsCloud{
    pub fn start(_: &Path,_:std::sync::Arc<crate::wps::WpsClient>)->Result<Self>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn start_with_pause_hydration(_: &Path,_:std::sync::Arc<crate::wps::WpsClient>,_:bool)->Result<Self>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn set_pause_hydration_reject(&self,_:bool)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn status(&self,_:i32){}
    pub fn reconcile_exclusions(&self,_:&crate::model::Workspace,_:&[String],_:&crate::exclusions::Rules)->Result<()>{Ok(())}
    pub fn create(&self,_:&Path,_:&crate::wps::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn reidentify(&self,_:&Path,_:&crate::wps::WpsIdentity,_:&crate::wps::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn update(&self,_:&Path,_:&crate::wps::WpsIdentity,_:&crate::wps::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn remove(&self,_:&Path,_:&crate::wps::WpsIdentity)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn mark(&self,_:&Path,_:&crate::wps::WpsIdentity,_:&Entry)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn revert_local(&self,_:&Path)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn disconnect(&mut self)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
}
#[cfg(not(windows))]
pub struct Provider;
#[cfg(not(windows))]
impl Provider{
    pub fn start(_: &Path,_:String,_:String)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn start_with_pause_hydration(_: &Path,_:String,_:String,_:bool)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn set_pause_hydration_reject(&self,_:bool)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn install(&self,_:&Path,_:&str,_:&Entry,_:&Entry)->Result<bool>{Ok(false)}
    pub fn mark(&self,_:&Path,_:&str,_:&Entry)->Result<()>{Ok(())}
    pub fn status(&self,_:i32){}
    pub fn disconnect(&mut self)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn service_policy(&self,_:&crate::model::Workspace,_:&crate::observer::Scan,_:&crate::exclusions::Rules,_:&crate::index::Index)->Result<()>{Ok(())}
    pub fn release_requests(&self,_:&crate::model::Workspace,_:&crate::index::Index,_:&crate::exclusions::Rules)->Result<()>{Ok(())}
}

#[cfg(not(windows))]
pub fn owned_root(_: &Path)->Result<bool>{Ok(false)}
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
pub fn check_agent_idle()->Result<()>{anyhow::bail!("Windows installer maintenance requires Windows")}
#[cfg(not(windows))]
pub fn prepare_uninstall()->Result<()>{anyhow::bail!("Windows installer maintenance requires Windows")}

#[cfg(not(windows))]
pub fn expose_placeholders()->Result<()>{Ok(())}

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
