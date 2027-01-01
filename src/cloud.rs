#[cfg(not(windows))]
use anyhow::Result;
use std::path::Path;
#[path="cloud_pending_audit_walk.rs"] pub(crate) mod pending_walk;
#[path="cloud_pending_audit_proof.rs"] pub(crate) mod pending_proof;
#[cfg(not(windows))]
use crate::model::Entry;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i32)]
pub enum ShellSyncState {
    // Clear only this presentation's transfer indicator; older diagnostic
    // flags require a verified, separately owned resolution.
    Clear=0, Excluded=1, PermanentError=2, Conflict=3,
}
// Keep the public, exhaustively matchable legacy enum unchanged. New feedback
// semantics are private to the normal provider and use the existing native codes.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ShellFeedbackState {
    Legacy(ShellSyncState), RepresentationPending, Included, ResolvedBoth,
    RetryWarning, ResolvedError, ResolvedWarning, VerifiedCurrent, OutsideScope, VerifiedDirectory,
    DecryptError, WaitingUpload, ResolvedWaitingUpload,
}
impl ShellFeedbackState {
    pub(crate) fn native_code(self)->i32{
        match self { Self::Legacy(s)=>s as i32,Self::RepresentationPending=>4,Self::Included=>5,Self::ResolvedBoth=>6,
            Self::RetryWarning=>7,Self::ResolvedError=>8,Self::ResolvedWarning=>9,Self::VerifiedCurrent=>10,Self::OutsideScope=>11,Self::VerifiedDirectory=>12,
            Self::DecryptError=>13,Self::WaitingUpload=>14,Self::ResolvedWaitingUpload=>15 }
    }
    pub(crate) fn after_verified_action(success:bool,representation_pending:bool)->Option<Self>{
        if !success { None }
        else if representation_pending { Some(Self::RepresentationPending) }
        else { Some(Self::Legacy(ShellSyncState::Clear)) }
    }
}
#[cfg(windows)]
pub(crate) fn shell_feedback_status(p:&Path,state:ShellFeedbackState){windows::shell_feedback_status(p,state)}
#[cfg(not(windows))]
pub(crate) fn shell_feedback_status(_:&Path,_:ShellFeedbackState){}
// A user resolving a conflict has no authority to clear an independent
// blocking error. Only the owner of both flags may emit native state 6.
pub fn shell_clear_warning(p:&Path){shell_feedback_status(p,ShellFeedbackState::ResolvedWarning);}
pub(crate) fn shell_decrypt_error(p:&Path){shell_feedback_status(p,ShellFeedbackState::DecryptError);}
pub(crate) fn shell_clear_decrypt_error(p:&Path){shell_feedback_status(p,ShellFeedbackState::ResolvedError);}
// A verified external file-use observation is neither a failure nor a
// conflict. Only its own disappearance may clear the waiting-upload badge.
// Do not reuse ResolvedWarning/VerifiedCurrent, which own other state.
pub(crate) fn shell_waiting_upload(p:&Path){shell_feedback_status(p,ShellFeedbackState::WaitingUpload);}
pub(crate) fn shell_clear_waiting_upload(p:&Path){shell_feedback_status(p,ShellFeedbackState::ResolvedWaitingUpload);}
#[cfg(test)]
mod shell_feedback_tests {
    use super::{ShellFeedbackState as S,ShellSyncState as Legacy};
    #[test]
    fn commit_and_representation_are_distinct(){
        assert_eq!(S::after_verified_action(false,false),None);
        assert_eq!(S::after_verified_action(false,true),None);
        assert_eq!(S::after_verified_action(true,true),Some(S::RepresentationPending));
        assert_eq!(S::after_verified_action(true,false),Some(S::Legacy(Legacy::Clear)));
    }
    #[test]
    fn private_feedback_uses_existing_native_codes_without_public_variants(){
        for (state,code) in [(Legacy::Clear,0),(Legacy::Excluded,1),(Legacy::PermanentError,2),(Legacy::Conflict,3)] {
            assert_eq!(S::Legacy(state).native_code(),code);
        }
        assert_eq!(S::RepresentationPending.native_code(),4);
        assert_eq!(S::Included.native_code(),5);
        assert_eq!(S::ResolvedBoth.native_code(),6);
        assert_eq!(S::RetryWarning.native_code(),7);
        assert_eq!(S::ResolvedError.native_code(),8);
        assert_eq!(S::ResolvedWarning.native_code(),9);
        assert_eq!(S::VerifiedDirectory.native_code(),12);
        assert_eq!(S::DecryptError.native_code(),13);
        assert_eq!(S::WaitingUpload.native_code(),14);
        assert_eq!(S::ResolvedWaitingUpload.native_code(),15);
    }
}
#[cfg(not(windows))]
pub fn shell_sync_status(_:&Path,_:ShellSyncState){}
#[cfg(not(windows))]
pub fn shell_processor_badges(_:&Path,_:u32)->Result<bool>{Ok(false)}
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
    pub fn start_with_pause_hydration_and_state(_: &Path,_:std::sync::Arc<crate::wps::WpsClient>,_:bool,_:Option<std::path::PathBuf>)->Result<Self>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn set_pause_hydration_reject(&self,_:bool)->Result<()>{anyhow::bail!("WPS Files On-Demand requires Windows")}
    pub fn status(&self,_:i32){}
    pub fn reconcile_exclusions(&self,_:&crate::model::Workspace,_:&[String],_:&crate::exclusions::Rules)->Result<()>{Ok(())}
    pub(crate) fn force_refresh_exclusions(&self){}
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
    pub fn start_with_options(_: &Path,_:String,_:String,_:bool,_:bool)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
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
pub(crate) fn resident_placeholder_clean_hash(_:&Path,_:u64)->Result<Option<String>>{Ok(None)}
#[cfg(not(windows))]
pub fn mark_resident_synced(_:&Path,_:&Entry)->Result<bool>{Ok(false)}
#[cfg(not(windows))]
pub fn revert_resident_exact(_:&Path,_:&Entry)->Result<bool>{Ok(false)}
#[cfg(not(windows))]
pub(crate) fn settle_synced_directory_now(_:&str,_:&Path,_:&str)->Result<()>{Ok(())}

/// Pending-status witness returned by O(1) root/item probes across CFAPI and Shell.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct PendingProbe{
    pub cf_not_in_sync:bool,
    pub non_placeholder:bool,
    pub shell_sts_pending:bool,
    pub shell_provider_pending:bool,
}
impl PendingProbe{
    pub fn is_pending(self)->bool{
        self.cf_not_in_sync||self.non_placeholder||self.shell_sts_pending||self.shell_provider_pending
    }
}
/// Summary of a pending-root self-audit sweep (never mutates remote state).
#[derive(Clone,Debug,Default,serde::Serialize,serde::Deserialize)]
pub struct PendingAuditOutcome{
    pub pending_detected:bool,
    pub healed_files:u32,
    pub healed_dirs:u32,
    pub healed_excluded:u32,
    pub healed_badges:u32,
    pub needs_resync:bool,
    pub remaining_pending:Vec<String>,
}
impl PendingAuditOutcome{
    pub fn healed_total(&self)->u32{
        self.healed_files.saturating_add(self.healed_dirs).saturating_add(self.healed_excluded).saturating_add(self.healed_badges)
    }
}
pub fn emit_pending_audit_notice(driver:&str,outcome:&PendingAuditOutcome){
    if !outcome.pending_detected&&outcome.healed_total()==0&&outcome.remaining_pending.is_empty(){return;}
    crate::sync_protocol::emit_provider_notice(driver,"pending-audit-v1",&serde_json::json!({
        "pending_detected":outcome.pending_detected,
        "healed_files":outcome.healed_files,
        "healed_dirs":outcome.healed_dirs,
        "healed_excluded":outcome.healed_excluded,
        "healed_badges":outcome.healed_badges,
        "needs_resync":outcome.needs_resync,
        "remaining_pending":outcome.remaining_pending,
    }));
}
/// Bounded scheduler for post-startup and periodic O(1) sync-root pending checks.
pub struct PendingAuditScheduler{
    startup_done:bool,
    next_poll:std::time::Instant,
    base_interval:std::time::Duration,
    backoff_secs:u64,
}
impl Default for PendingAuditScheduler{
    fn default()->Self{Self::new()}
}
impl PendingAuditScheduler{
    pub fn new()->Self{
        let secs=std::env::var("CLOUDSYNC_PENDING_AUDIT_SECS")
            .ok()
            .and_then(|v|v.parse::<u64>().ok())
            .filter(|&s|s>=1)
            .unwrap_or(30);
        let base_interval=std::time::Duration::from_secs(secs);
        Self{startup_done:false,next_poll:std::time::Instant::now()+base_interval,base_interval,backoff_secs:secs}
    }
    pub fn should_run(&self,now:std::time::Instant)->bool{
        !self.startup_done||now>=self.next_poll
    }
    pub fn record_clean(&mut self,now:std::time::Instant){
        self.startup_done=true;
        self.backoff_secs=self.base_interval.as_secs();
        self.next_poll=now+self.base_interval;
    }
    pub fn record_healed(&mut self,now:std::time::Instant){
        self.startup_done=true;
        self.backoff_secs=self.base_interval.as_secs();
        self.next_poll=now+std::time::Duration::from_secs(self.backoff_secs.min(10));
    }
    pub fn record_unresolved(&mut self,now:std::time::Instant){
        self.startup_done=true;
        let next=self.backoff_secs.clamp(self.base_interval.as_secs().min(300),300);
        self.next_poll=now+std::time::Duration::from_secs(next);
        self.backoff_secs=(next.saturating_mul(2)).min(300);
    }
}
#[cfg(not(windows))]
pub(crate) fn path_is_work_or_child(_:&Path)->bool{false}
#[cfg(not(windows))]
pub(crate) fn is_local_excluded_handle(_:&std::fs::File)->bool{false}
#[cfg(not(windows))]
pub(crate) fn is_local_excluded_path(_:&Path)->bool{false}
#[cfg(not(windows))]
pub(crate) fn exclude_internal_work_dir(_:&Path)->u32{0}
#[cfg(not(windows))]
pub fn probe_pending_status(_:&Path,_:bool)->PendingProbe{PendingProbe::default()}
#[cfg(not(windows))]
pub fn root_or_selected_pending(_:&Path,_:&[std::path::PathBuf])->Option<Vec<(std::path::PathBuf,PendingProbe)>>{None}
#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
pub fn audit_pending_generic(
    _:&str,
    _:&Path,
    _:&crate::exclusions::Rules,
    scheduler:&mut PendingAuditScheduler,
    force:bool,
    _:impl Fn(&str)->Option<Entry>,
    _:impl Fn(&str)->u32,
    _:impl Fn(&str)->u32,
    _:impl Fn(&str,&Path,&str)->Result<()>,
)->PendingAuditOutcome{
    let now=std::time::Instant::now();
    if force||scheduler.should_run(now){scheduler.record_clean(now);}
    PendingAuditOutcome::default()
}
