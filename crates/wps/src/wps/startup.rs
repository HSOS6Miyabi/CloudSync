//! Fixed WPS startup protocol diagnostics. Never serialize an error body,
//! remote result, path, id, HTTP header or credential into these events.
use anyhow::{Error,Result};
use wps365_sdk::client::{ApiError,FolderMetadataType,FolderResolutionError};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Stage {Environment,Configuration,Options,Registration,Workspace,SessionConfiguration,SignIn,Spaces,Scope,Binding,Index,Transforms,CloudProvider,Synchronization}
impl Stage{
    pub const fn key(self)->&'static str{match self{
        Self::Environment=>"environment",Self::Configuration=>"configuration",Self::Options=>"options",Self::Registration=>"registration",
        Self::Workspace=>"workspace",Self::SessionConfiguration=>"session-configuration",Self::SignIn=>"sign-in",Self::Spaces=>"spaces",
        Self::Scope=>"scope",Self::Binding=>"binding",Self::Index=>"index",Self::Transforms=>"transforms",Self::CloudProvider=>"cloud-provider",
        Self::Synchronization=>"synchronization",
    }}
    const fn default_code(self)->Code{match self{
        Self::Environment=>Code::EnvironmentUnavailable,Self::Configuration=>Code::ConfigurationInvalid,Self::Options=>Code::OptionsInvalid,
        Self::Registration=>Code::RegistrationFailed,Self::Workspace=>Code::WorkspaceUnavailable,Self::SessionConfiguration=>Code::SessionConfigurationInvalid,
        Self::SignIn=>Code::SignInFailed,Self::Spaces=>Code::ListSpacesFailed,Self::Scope=>Code::ScopeUnverified,Self::Binding=>Code::BindingInvalid,
        Self::Index=>Code::IndexUnavailable,Self::Transforms=>Code::TransformInvalid,Self::CloudProvider=>Code::CloudProviderUnavailable,
        Self::Synchronization=>Code::SynchronizationFailed,
    }}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Code{
    EnvironmentUnavailable,ConfigurationInvalid,OptionsInvalid,RegistrationFailed,WorkspaceUnavailable,SessionConfigurationInvalid,
    SignInFailed,ListSpacesFailed,ScopeUnverified,BindingInvalid,IndexUnavailable,TransformInvalid,CloudProviderUnavailable,SynchronizationFailed,
    AuthenticationRequired,AccessDenied,NetworkUnavailable,RequestFailed,MetadataInvalid,IdentityInvalid,GroupMismatch,NotFolder,FolderUnconfirmed,ParentMissing,
    ScopeUnavailable,ReservedRoot,StateBindingMismatch,TransformMismatch,ReconciliationRequired,
    UploadTypeDenied,UploadBlockFailed,UploadSendFailed,UploadCommitPending,FileLocked,FileProtection,
}
impl Code{
    pub const fn key(self)->&'static str{match self{
        Self::EnvironmentUnavailable=>"environment-unavailable",Self::ConfigurationInvalid=>"configuration-invalid",Self::OptionsInvalid=>"options-invalid",
        Self::RegistrationFailed=>"registration-failed",Self::WorkspaceUnavailable=>"workspace-unavailable",Self::SessionConfigurationInvalid=>"session-configuration-invalid",
        Self::SignInFailed=>"sign-in-failed",Self::ListSpacesFailed=>"list-spaces-failed",Self::ScopeUnverified=>"scope-unverified",
        Self::BindingInvalid=>"binding-invalid",Self::IndexUnavailable=>"index-unavailable",Self::TransformInvalid=>"transform-invalid",
        Self::CloudProviderUnavailable=>"cloud-provider-unavailable",Self::SynchronizationFailed=>"synchronization-failed",
        Self::UploadTypeDenied=>"upload-type-denied",Self::UploadBlockFailed=>"upload-block-failed",
        Self::UploadSendFailed=>"upload-send-failed",Self::UploadCommitPending=>"upload-commit-pending",
        Self::FileLocked=>"file-locked",Self::FileProtection=>"file-protection",
        Self::AuthenticationRequired=>"authentication-required",Self::AccessDenied=>"access-denied",Self::NetworkUnavailable=>"network-unavailable",
        Self::RequestFailed=>"request-failed",Self::MetadataInvalid=>"metadata-invalid",Self::IdentityInvalid=>"identity-invalid",
        Self::GroupMismatch=>"selection-group-mismatch",Self::NotFolder=>"selection-not-folder",Self::FolderUnconfirmed=>"selection-type-unconfirmed",Self::ParentMissing=>"selection-parent-missing",
        Self::ScopeUnavailable=>"scope-unavailable",Self::ReservedRoot=>"reserved-root-name",Self::StateBindingMismatch=>"state-binding-mismatch",Self::TransformMismatch=>"transform-mismatch",Self::ReconciliationRequired=>"reconciliation-required",
    }}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Fault{pub stage:Stage,pub code:Code,pub metadata_type:Option<FolderMetadataType>}
impl std::fmt::Display for Fault{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"WPS startup stage {} ({})",self.stage.key(),self.code.key())}
}
impl std::error::Error for Fault{}

fn classify(stage:Stage,error:&Error)->Fault{
    if let Some(fault)=error.downcast_ref::<Fault>(){return *fault}
    let code=if let Some(metadata)=error.downcast_ref::<FolderResolutionError>(){
        match metadata{
            FolderResolutionError::InvalidMetadata=>Code::MetadataInvalid,FolderResolutionError::InvalidIdentity=>Code::IdentityInvalid,
            FolderResolutionError::DifferentGroup=>Code::GroupMismatch,FolderResolutionError::NotFolder=>Code::NotFolder,
            FolderResolutionError::TypeUnconfirmed=>Code::FolderUnconfirmed,FolderResolutionError::ParentMissing=>Code::ParentMissing,
        }
    }else if let Some(fault)=error.downcast_ref::<wps365_sdk::client::UploadFault>(){
        match fault.reason {
            "sign-in"=>Code::AuthenticationRequired,
            "permission-denied"=>Code::AccessDenied,
            "file-type-denied"=>Code::UploadTypeDenied,
            _=>match fault.stage {
                "block-init"|"part-ticket"|"part-send"|"merge-ticket"|"merge-send"=>Code::UploadBlockFailed,
                "upload-commit"=>Code::UploadCommitPending,
                _=>Code::UploadSendFailed,
            }
        }
    }else if let Some(api)=error.downcast_ref::<ApiError>(){
        if api.status==401||matches!(api.result.as_str(),"TokenInvalid"|"InvalidWpssid"|"PopTokenInvalid"|"userNotLogin"|"SessionIDNotExist"|"InvalidGrant"|"TokenExpired"){
            Code::AuthenticationRequired
        }else if api.status==403{Code::AccessDenied}else{Code::RequestFailed}
    }else if wps365_sdk::client::upload_ticket_fault_diagnostic(error).is_some(){
        Code::RequestFailed
    }else if error.downcast_ref::<reqwest::Error>().is_some_and(|e|e.is_timeout()||e.is_connect()){
        Code::NetworkUnavailable
    }else if cfg!(windows)&&error.downcast_ref::<std::io::Error>().is_some_and(|e|matches!(e.raw_os_error(),Some(32|33))){
        Code::FileLocked
    }else if cfg!(windows)&&error.downcast_ref::<std::io::Error>().is_some_and(|e|matches!(e.raw_os_error(),Some(225|226))){
        Code::FileProtection
    }else if error.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::PermissionDenied){
        Code::AccessDenied
    }else{stage.default_code()};
    Fault{stage,code,metadata_type:error.downcast_ref::<FolderMetadataType>().copied()}
}
pub fn tag(stage:Stage,error:Error)->Error{
    if error.downcast_ref::<Fault>().is_some(){return error}
    let fault=classify(stage,&error);error.context(fault)
}
pub fn explicit(stage:Stage,code:Code)->Error{Fault{stage,code,metadata_type:None}.into()}
#[derive(Debug)]
struct LocalRootMismatch;
impl std::fmt::Display for LocalRootMismatch{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("The local folder does not match this WPS index. Nothing was changed. Put the original folder back or use a new index directory.")
    }
}
pub(super) fn local_root_mismatch(detail:String)->Error{
    explicit(Stage::Binding,Code::BindingInvalid).context(detail).context(LocalRootMismatch)
}
// Only callers with an already-observed durable unresolved row may use this.
// Retain the old private reason for callers/tests, but public output is closed.
pub(crate) fn reconciliation_required(message:&'static str)->Error{
    explicit(Stage::Synchronization,Code::ReconciliationRequired).context(message)
}
pub fn stage(stage:Stage){
    eprintln!("STARTUP STAGE {}",serde_json::json!({"backend":"wps","stage":stage.key()}));
}
pub fn warning(stage:Stage,code:Code){
    eprintln!("STARTUP WARNING {}",serde_json::json!({"backend":"wps","stage":stage.key(),"code":code.key()}));
}
pub fn step<T>(phase:Stage,run:impl FnOnce()->Result<T>)->Result<T>{
    stage(phase);run().map_err(|e|tag(phase,e))
}
/// The process boundary reports fixed metadata plus an optional allowlisted,
/// redacted cause detail, without forwarding arbitrary provider error chains.
pub fn report_failure(error:Error)->Error{
    let fault=classify(Stage::Synchronization,&error);
    cloudsync_base::sync_protocol::emit_startup_error(&payload_with_error(fault,&error));
    // Keep the fixed recovery guidance, never the private index path.
    if error.is::<LocalRootMismatch>(){return Error::new(fault).context(LocalRootMismatch)}
    fault.into()
}
pub fn retry_failure(error:&Error)->Fault{
    let fault=classify(Stage::Synchronization,error);
    eprintln!("STARTUP RETRY {}",payload_with_error(fault,error));
    fault
}
/// Fixed watch/detach display, not a returned SDK error. Never format the
/// arbitrary error/source chain (it may contain a provider body or signed URL).
pub(crate) fn public_watch_failure(stage:Stage,error:&Error)->String{
    let fault=classify(stage,error);
    // Names a workspace file and contains no provider text.
    if let Some(kept)=error.downcast_ref::<super::sync::OwnUploadKept>(){return kept.to_string();}
    if let Some(folder)=error.downcast_ref::<super::sync::FolderMoveUnconfirmed>(){
        return format!("WPS watch stage {} ({}): {folder}",fault.stage.key(),fault.code.key());
    }
    if let Some(diag)=wps365_sdk::client::upload_ticket_fault_diagnostic(error){
        return format!("WPS watch stage {} ({}): {diag}",fault.stage.key(),fault.code.key());
    }
    format!("WPS watch stage {} ({})",fault.stage.key(),fault.code.key())
}
fn is_safe_ascii_ident(value:&str)->bool{
    !value.is_empty() && value.len()<=48 && value.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')
}
fn looks_sensitive_or_path(text:&str)->bool{
    let lower=text.to_ascii_lowercase();
    lower.contains("http://")||lower.contains("https://")||lower.contains("wps_sid")||lower.contains("cookie=")
        ||lower.contains("bearer ")||lower.contains("token=")||lower.contains("password=")||lower.contains("secret=")
        ||text.contains(":\\")||text.contains("\\\\")||lower.contains("/users/")
}
fn sanitize_single_line_capped(raw:&str,max_chars:usize)->String{
    let mut out=String::new();
    for ch in raw.chars(){
        let ch=if ch=='\r'||ch=='\n'||ch=='\t'{' '}else if ch.is_control(){continue}else{ch};
        if out.chars().count()>=max_chars{break;}
        out.push(ch);
    }
    out.trim().to_owned()
}
/// Extract a concise, strictly non-secret root-cause detail suitable for user
/// diagnostics when an unrecoverable/startup error occurs.
pub fn safe_error_detail(error:&Error)->Option<String>{
    if let Some(diag)=wps365_sdk::client::upload_ticket_fault_diagnostic(error){
        return Some(sanitize_single_line_capped(&diag,240));
    }
    const SAFE_PREFIXES:&[&str]=&[
        "WPS option ",
        "WPS polling interval",
        "WPS folders scope",
        "WPS check_seconds",
        "WPS deletion policy",
        "WPS fresh path-policy",
        "WPS sync requires",
        "WPS track_original_recovery",
        "WPS original tracking",
        "WPS encryption key",
        "WPS sync state belongs",
        "WPS local folder",
        "invalid WPS ",
        "parse WPS option ",
        "invalid transform ",
        "invalid base compression",
        "compression level",
        "transform rule",
        "transform_rules",
        "duplicate transform rule",
        "CloudSync auto-repaired",
        "Unconfirmed WPS ",
        "WPS Files On-Demand",
        "cannot change encryption key",
    ];
    for cause in error.chain(){
        if let Some(fault)=cause.downcast_ref::<wps365_sdk::client::UploadFault>(){
            return Some(format!("stage={} reason={} http={}",fault.stage,fault.reason,fault.http));
        }
        if let Some(api)=cause.downcast_ref::<ApiError>(){
            return Some(if is_safe_ascii_ident(&api.result){
                format!("HTTP {} ({})",api.status,api.result)
            }else{
                format!("HTTP {}",api.status)
            });
        }
        if let Some(req)=cause.downcast_ref::<reqwest::Error>(){
            return Some(if req.is_timeout(){
                "network timeout".to_owned()
            }else if req.is_connect(){
                "connection failed".to_owned()
            }else if let Some(status)=req.status(){
                format!("HTTP {}",status.as_u16())
            }else{
                "network transport error".to_owned()
            });
        }
        if let Some(sq)=cause.downcast_ref::<rusqlite::Error>(){
            return Some(match sq{
                rusqlite::Error::SqliteFailure(e,_)=>format!("SQLite error ({:?})",e.code),
                _=>"SQLite error".to_owned(),
            });
        }
        if let Some(io)=cause.downcast_ref::<std::io::Error>(){
            return Some(match io.raw_os_error(){
                Some(code)=>format!("OS error {code} ({:?})",io.kind()),
                None=>format!("I/O error ({:?})",io.kind()),
            });
        }
        let msg=cause.to_string();
        if SAFE_PREFIXES.iter().any(|p|msg.starts_with(p)){
            let cleaned=sanitize_single_line_capped(&msg,240);
            if !looks_sensitive_or_path(&cleaned){
                return Some(cleaned);
            }
            // Keep only the safe static prefix before the first ':'.
            if let Some((head,_))=cleaned.split_once(':'){
                let head=head.trim();
                if !head.is_empty()&&!looks_sensitive_or_path(head){
                    return Some(head.to_owned());
                }
            }
        }
    }
    None
}
pub fn payload(fault:Fault)->serde_json::Value{
    let mut v=serde_json::json!({"backend":"wps","stage":fault.stage.key(),"code":fault.code.key()});
    if let Some(category)=fault.metadata_type{v["metadata_type"]=serde_json::json!(category.key());}
    v
}
pub fn payload_with_error(fault:Fault,error:&Error)->serde_json::Value{
    let mut v=payload(fault);
    if let Some(detail)=safe_error_detail(error){
        v["detail"]=serde_json::json!(detail);
    }
    v
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn typed_folder_diagnostic_is_additive_and_closed(){
        for (category,reason,code) in [
            (FolderMetadataType::File,FolderResolutionError::NotFolder,Code::NotFolder),
            (FolderMetadataType::Shortcut,FolderResolutionError::NotFolder,Code::NotFolder),
            (FolderMetadataType::OtherNonempty,FolderResolutionError::TypeUnconfirmed,Code::FolderUnconfirmed),
            (FolderMetadataType::OtherNonempty,FolderResolutionError::NotFolder,Code::NotFolder),
            (FolderMetadataType::Missing,FolderResolutionError::ParentMissing,Code::ParentMissing),
            (FolderMetadataType::AliasConflict,FolderResolutionError::InvalidMetadata,Code::MetadataInvalid),
        ]{
            let e=Error::new(reason).context("synthetic-private-provider-value").context(category);
            let fault=classify(Stage::Scope,&tag(Stage::Scope,e));
            assert_eq!(fault.code,code);
            let p=payload(fault);
            assert_eq!(p["metadata_type"],category.key());
            assert!(!p.to_string().contains("synthetic-private-provider-value"));
        }
        let e=explicit(Stage::Scope,Code::NotFolder);
        assert!(payload(classify(Stage::Scope,&e)).get("metadata_type").is_none());
    }

    #[test]
    fn proven_pending_feedback_is_distinct_from_auth_access_and_unknown(){
        let previous="Unconfirmed WPS upload requires reconciliation; related baseline bookkeeping retained";
        let pending=reconciliation_required(previous);
        assert_eq!(pending.to_string(),previous);
        assert_eq!(classify(Stage::Synchronization,&pending).code,Code::ReconciliationRequired);
        assert_eq!(public_watch_failure(Stage::Synchronization,&pending),"WPS watch stage synchronization (reconciliation-required)");
        assert_eq!(payload(classify(Stage::Synchronization,&pending))["code"],"reconciliation-required");
        let auth=Error::new(ApiError{status:401,result:"TokenExpired".into(),message:"synthetic".into()});
        let denied=Error::new(ApiError{status:403,result:"Forbidden".into(),message:"synthetic".into()});
        let unknown=anyhow::anyhow!(previous); // text alone is not pending evidence
        assert_eq!(classify(Stage::Synchronization,&auth).code,Code::AuthenticationRequired);
        assert_eq!(classify(Stage::Synchronization,&denied).code,Code::AccessDenied);
        assert_eq!(classify(Stage::Synchronization,&unknown).code,Code::SynchronizationFailed);
    }
    #[test]
    fn upload_diagnostics_keep_stage_without_leaking_request_data(){
        use wps365_sdk::client::UploadFault;
        for (stage,reason,http,expected) in [
            ("part-send","storage-rejected",409,"upload-block-failed"),
            ("part-ticket","file-type-denied",403,"upload-type-denied"),
            ("part-send","permission-denied",403,"access-denied"),
            ("upload-commit","storage-timeout",0,"upload-commit-pending"),
            ("direct-send","send-failed",0,"upload-send-failed"),
        ]{
            let wrapped=Error::new(UploadFault{stage,reason,http}).context("private-signed-url-or-path");
            let summary=public_watch_failure(Stage::Synchronization,&wrapped);
            assert_eq!(summary,format!("WPS watch stage synchronization ({expected})"));
        }
    }
    #[test]
    fn watch_and_detach_diagnostics_keep_fixed_codes_and_drop_private_error_chain(){
        let fake="synthetic-only-private-provider-body-and-signed-url";
        let auth=Error::new(ApiError{status:401,result:"TokenInvalid".into(),message:fake.into()}).context(fake);
        let denied=Error::new(ApiError{status:403,result:fake.into(),message:fake.into()});
        let unknown=anyhow::anyhow!(fake).context(fake);
        let typed=tag(Stage::Scope,anyhow::anyhow!(fake));
        for (stage,error,expected) in [
            (Stage::Synchronization,&auth,"WPS watch stage synchronization (authentication-required)"),
            (Stage::CloudProvider,&denied,"WPS watch stage cloud-provider (access-denied)"),
            (Stage::Synchronization,&unknown,"WPS watch stage synchronization (synchronization-failed)"),
            (Stage::CloudProvider,&unknown,"WPS watch stage cloud-provider (cloud-provider-unavailable)"),
            (Stage::Synchronization,&typed,"WPS watch stage scope (scope-unverified)"),
        ]{
            let public=public_watch_failure(stage,error);
            assert_eq!(public,expected);
            assert!(!public.contains(fake));
        }
        // Only public rendering changes; the returned error chain is not
        // rewritten or discarded, and caller retry/cancel state is untouched.
        assert!(format!("{unknown:#}").contains(fake));
    }
    #[test]
    fn startup_diagnostic_codes_are_fixed_and_drop_private_provider_text(){
        let secret="synthetic-never-forward-this-body";
        let error=Error::new(ApiError{status:401,result:"TokenInvalid".into(),message:secret.into()});
        let fault=classify(Stage::SignIn,&error);assert_eq!(fault.code,Code::AuthenticationRequired);
        assert!(!payload(fault).to_string().contains(secret));
        let error=Error::new(ApiError{status:403,result:"arbitrary-private-result".into(),message:secret.into()});
        let fault=classify(Stage::Scope,&error);assert_eq!(fault.code,Code::AccessDenied);
        assert!(!payload(fault).to_string().contains("arbitrary-private-result"));
        for (err,code) in [(FolderResolutionError::NotFolder,Code::NotFolder),(FolderResolutionError::DifferentGroup,Code::GroupMismatch),(FolderResolutionError::ParentMissing,Code::ParentMissing)]{
            assert_eq!(classify(Stage::Scope,&Error::new(err)).code,code);
        }
        let unknown=tag(Stage::Registration,anyhow::anyhow!(secret));
        assert_eq!(classify(Stage::Synchronization,&unknown),Fault{stage:Stage::Registration,code:Code::RegistrationFailed,metadata_type:None});
        let safe=report_failure(unknown);
        assert!(!format!("{safe:#}").contains(secret));
        assert_eq!(safe.downcast_ref::<Fault>().unwrap().stage,Stage::Registration);
    }

    #[test]
    fn payload_with_error_includes_safe_detail_and_redacts_secrets_and_paths(){
        let opt=tag(Stage::Options,anyhow::anyhow!("WPS option conflict_policy must be copy, latest, local, or remote"));
        let p=payload_with_error(classify(Stage::Options,&opt),&opt);
        assert_eq!(p["detail"],"WPS option conflict_policy must be copy, latest, local, or remote");

        let io=tag(Stage::Workspace,Error::new(std::io::Error::from_raw_os_error(32)));
        let p=payload_with_error(classify(Stage::Workspace,&io),&io);
        assert!(p["detail"].as_str().unwrap().contains("OS error 32"));

        let api=tag(Stage::SignIn,Error::new(ApiError{status:401,result:"TokenExpired".into(),message:"secret-body".into()}));
        let p=payload_with_error(classify(Stage::SignIn,&api),&api);
        assert_eq!(p["detail"],"HTTP 401 (TokenExpired)");
        assert!(!p.to_string().contains("secret-body"));

        let sq=tag(Stage::Index,Error::new(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), Some("C:\\Users\\secret\\wps.db".into()))));
        let p=payload_with_error(classify(Stage::Index,&sq),&sq);
        assert!(p["detail"].as_str().unwrap().contains("SQLite error"));
        assert!(!p.to_string().contains("C:\\Users\\secret"));

        for leaky in [
            "synthetic-never-forward-this-body",
            "https://example.com/signed?wps_sid=secret",
            "WPS option cookie=wps_sid=secret",
            "WPS local folder missing: C:\\Users\\Alice\\Secret",
        ]{
            let e=tag(Stage::Options,anyhow::anyhow!(leaky));
            let p=payload_with_error(classify(Stage::Options,&e),&e);
            assert!(!p.to_string().contains("secret"),"leaked in {p}");
            assert!(!p.to_string().contains("never-forward"),"leaked in {p}");
        }
    }
}

// Private paired-desktop cooperative stop. Only the explicit WPS watch
// command installs an inherited anonymous byte-pipe read endpoint. A parent
// byte permanently latches stop because the child never consumes it. Unlike
// an arbitrary dispatcher handle, no wait can acquire or consume anything.
// The inherited reference is released by natural process exit.
#[cfg(windows)]
static DESKTOP_STOP:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
#[derive(Debug)]
struct DesktopStopRequested;
impl std::fmt::Display for DesktopStopRequested{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("WPS desktop stop requested")}
}
impl std::error::Error for DesktopStopRequested{}
#[cfg(windows)]
fn inherited_stop_status(raw:usize)->Result<bool>{
    use windows_sys::Win32::{Foundation::{GetHandleInformation,HANDLE_FLAG_INHERIT},
        Storage::FileSystem::{GetFileType,FILE_TYPE_PIPE},System::Pipes::{GetNamedPipeInfo,PIPE_REJECT_REMOTE_CLIENTS,PIPE_SERVER_END,PeekNamedPipe}};
    anyhow::ensure!(raw!=0&&raw!=usize::MAX,"invalid WPS desktop stop channel");
    let handle=raw as windows_sys::Win32::Foundation::HANDLE;
    let mut flags=0;
    anyhow::ensure!(unsafe{GetHandleInformation(handle,&mut flags)}!=0&&flags&HANDLE_FLAG_INHERIT!=0
        &&unsafe{GetFileType(handle)}==FILE_TYPE_PIPE,"WPS desktop stop channel is not an inherited pipe");
    let mut mode=0;
    anyhow::ensure!(unsafe{GetNamedPipeInfo(handle,&mut mode,std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut())}!=0
        // A byte pipe. The desktop creates it for this computer only.
        &&mode&!(PIPE_SERVER_END|PIPE_REJECT_REMOTE_CLIENTS)==0,"WPS desktop stop pipe type unavailable");
    // Peek requires the read endpoint and does not consume data. A wrong
    // endpoint or lost parent is rejected; no unsafe continuation.
    let mut ready=0u32;
    anyhow::ensure!(unsafe{PeekNamedPipe(handle,std::ptr::null_mut(),0,std::ptr::null_mut(),&mut ready,std::ptr::null_mut())}!=0,
        "WPS desktop stop pipe unavailable or disconnected");
    anyhow::ensure!(ready<=1,"WPS desktop stop pipe unexpected signal length");
    Ok(ready==1)
}
#[doc(hidden)]
pub fn install_desktop_stop_handle(raw:usize)->Result<()>{
    #[cfg(windows)] {
        let _=inherited_stop_status(raw)?;
        anyhow::ensure!(DESKTOP_STOP.compare_exchange(0,raw,std::sync::atomic::Ordering::AcqRel,std::sync::atomic::Ordering::Acquire).is_ok(),
            "WPS desktop stop channel already set");
        Ok(())
    }
    #[cfg(not(windows))]{let _=raw;anyhow::bail!("WPS desktop stop channel unsupported")}
}
#[doc(hidden)]
pub fn desktop_stop_requested()->Result<bool>{
    #[cfg(windows)]{
        let raw=DESKTOP_STOP.load(std::sync::atomic::Ordering::Acquire);
        if raw==0{return Ok(false)} inherited_stop_status(raw)
    }
    #[cfg(not(windows))]{Ok(false)}
}
#[doc(hidden)]
pub fn desktop_stop_checkpoint()->Result<()>{
    if desktop_stop_requested()?{return Err(DesktopStopRequested.into())} Ok(())
}
#[doc(hidden)]
pub fn is_desktop_stop(error:&Error)->bool{error.downcast_ref::<DesktopStopRequested>().is_some()}

#[cfg(all(windows,test))]
#[test]
fn desktop_stop_pipe_is_latched_and_rejects_wrong_objects()->Result<()>{
    use windows_sys::Win32::{Foundation::{CloseHandle,SetHandleInformation,HANDLE_FLAG_INHERIT,HANDLE,WAIT_OBJECT_0,WAIT_TIMEOUT},
        Storage::FileSystem::WriteFile,System::{Pipes::CreatePipe,Threading::{CreateEventW,CreateSemaphoreW,CreateMutexW,WaitForSingleObject}}};
    struct Owned(HANDLE);
    impl Drop for Owned{fn drop(&mut self){if !self.0.is_null(){unsafe{CloseHandle(self.0);}}}}
    let mut read=std::ptr::null_mut();let mut write=std::ptr::null_mut();
    anyhow::ensure!(unsafe{CreatePipe(&mut read,&mut write,std::ptr::null(),0)}!=0,"owned pipe unavailable");
    let read=Owned(read);let write=Owned(write);
    assert!(inherited_stop_status(0).is_err());
    assert!(inherited_stop_status(read.0 as usize).is_err());
    for handle in [read.0,write.0]{
        anyhow::ensure!(unsafe{SetHandleInformation(handle,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0,"fixture inherit flag");
    }
    assert!(!inherited_stop_status(read.0 as usize)?);
    assert!(inherited_stop_status(write.0 as usize).is_err());
    let mut n=0;let byte=[1u8];
    anyhow::ensure!(unsafe{WriteFile(write.0,byte.as_ptr(),1,&mut n,std::ptr::null_mut())}!=0&&n==1,"owned fixture signal");
    assert!(inherited_stop_status(read.0 as usize)?);
    assert!(inherited_stop_status(read.0 as usize)?); // no consumption
    anyhow::ensure!(unsafe{WriteFile(write.0,byte.as_ptr(),1,&mut n,std::ptr::null_mut())}!=0&&n==1,"owned excess signal fixture");
    assert!(inherited_stop_status(read.0 as usize).is_err());
    drop(write);assert!(!matches!(inherited_stop_status(read.0 as usize),Ok(false)));

    // Query rejection occurs before any wait. Prove a signalled auto-reset
    // event and semaphore remain signalled after our rejected inspection.
    let event=Owned(unsafe{CreateEventW(std::ptr::null(),0,1,std::ptr::null())});
    let sem=Owned(unsafe{CreateSemaphoreW(std::ptr::null(),1,1,std::ptr::null())});
    let mutex=Owned(unsafe{CreateMutexW(std::ptr::null(),0,std::ptr::null())});
    for handle in [event.0,sem.0,mutex.0]{
        anyhow::ensure!(!handle.is_null()&&unsafe{SetHandleInformation(handle,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0,"owned wrong-object fixture");
        assert!(inherited_stop_status(handle as usize).is_err());
    }
    for handle in [event.0,sem.0]{
        assert_eq!(unsafe{WaitForSingleObject(handle,0)},WAIT_OBJECT_0);
        assert_eq!(unsafe{WaitForSingleObject(handle,0)},WAIT_TIMEOUT);
    }
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
fn desktop_stop_local_only_named_pipe_is_latched() -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, GENERIC_READ, HANDLE,
            INVALID_HANDLE_VALUE,
        },
        Storage::FileSystem::{
            CreateFileW, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_READ_ATTRIBUTES,
            FILE_READ_DATA, OPEN_EXISTING, PIPE_ACCESS_OUTBOUND, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        },
        System::{
            Pipes::{
                CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeInfo,
                PIPE_READMODE_BYTE, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_BYTE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
            },
            Threading::{GetCurrentProcess, GetCurrentProcessId},
        },
    };

    struct Owned(HANDLE);
    impl Owned {
        fn new(handle: HANDLE) -> Result<Self> {
            anyhow::ensure!(!handle.is_null() && handle != INVALID_HANDLE_VALUE,
                "owned named stop pipe handle unavailable");
            Ok(Self(handle))
        }
        fn inheritable(&self, access: u32, options: u32) -> Result<Self> {
            let mut duplicate = std::ptr::null_mut();
            let process = unsafe { GetCurrentProcess() };
            anyhow::ensure!(unsafe {
                DuplicateHandle(process, self.0, process, &mut duplicate, access, 1, options)
            } != 0, "owned named stop pipe inheritance unavailable");
            Self::new(duplicate)
        }
        fn pipe_flags(&self) -> Result<u32> {
            let mut flags = 0;
            anyhow::ensure!(unsafe {
                GetNamedPipeInfo(self.0, &mut flags, std::ptr::null_mut(),
                    std::ptr::null_mut(), std::ptr::null_mut())
            } != 0, "owned named stop pipe flags unavailable");
            Ok(flags)
        }
    }
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0); }
        }
    }

    fn local_pair(kind: u32) -> Result<(Owned, Owned)> {
        // Match the desktop's outbound, first-instance, local-only pipe and
        // self-connected synchronous client. No existing/foreign pipe is opened.
        // The test writes only one-byte signals via a synchronous parent writer.
        let name: Vec<u16> = format!(r"\\.\pipe\cloudsync-wps-stop-test-{}", uuid::Uuid::new_v4())
            .encode_utf16().chain(std::iter::once(0)).collect();
        let writer = Owned::new(unsafe {
            CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                kind | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 0, 0, std::ptr::null())
        })?;
        let client = Owned::new(unsafe {
            CreateFileW(name.as_ptr(), GENERIC_READ, 0, std::ptr::null(), OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut())
        })?;
        let mut pid = 0;
        anyhow::ensure!(unsafe {
            GetNamedPipeClientProcessId(writer.0, &mut pid) != 0 && pid == GetCurrentProcessId()
        }, "owned named stop pipe does not belong to this test process");
        Ok((writer, client))
    }

    let (writer, client) = local_pair(PIPE_TYPE_BYTE | PIPE_READMODE_BYTE)?;
    assert!(inherited_stop_status(client.0 as usize).is_err()); // not inheritable
    // Same access rights as the child endpoint in child_pipe_iocp::Stream::In.
    let reader = client.inheritable(SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA, 0)?;
    drop(client);
    assert_ne!(reader.pipe_flags()? & PIPE_REJECT_REMOTE_CLIENTS, 0);
    assert!(!inherited_stop_status(reader.0 as usize)?);

    {
        let wrong = writer.inheritable(0, DUPLICATE_SAME_ACCESS)?;
        assert!(inherited_stop_status(wrong.0 as usize).is_err()); // inherited, but write-only
    }

    let signal = [1u8];
    let mut written = 0;
    anyhow::ensure!(unsafe {
        WriteFile(writer.0, signal.as_ptr(), 1, &mut written, std::ptr::null_mut())
    } != 0 && written == 1, "owned named pipe stop signal write failed");
    assert!(inherited_stop_status(reader.0 as usize)?);
    assert!(inherited_stop_status(reader.0 as usize)?); // no consumption
    anyhow::ensure!(unsafe {
        WriteFile(writer.0, signal.as_ptr(), 1, &mut written, std::ptr::null_mut())
    } != 0 && written == 1, "owned named pipe excess signal write failed");
    assert!(inherited_stop_status(reader.0 as usize).is_err());

    // The local-only flag must not admit an inherited message-mode pipe.
    let (_message_writer, message_client) = local_pair(PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE)?;
    let message = message_client.inheritable(SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA, 0)?;
    assert_eq!(message.pipe_flags()? & (PIPE_REJECT_REMOTE_CLIENTS | PIPE_TYPE_MESSAGE),
        PIPE_REJECT_REMOTE_CLIENTS | PIPE_TYPE_MESSAGE);
    assert!(inherited_stop_status(message.0 as usize).is_err());

    // A parent that disappears before sending the byte is not permission to continue.
    let (empty_writer, empty_client) = local_pair(PIPE_TYPE_BYTE | PIPE_READMODE_BYTE)?;
    let disconnected = empty_client.inheritable(SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA, 0)?;
    drop(empty_client);
    assert!(!inherited_stop_status(disconnected.0 as usize)?);
    drop(empty_writer);
    assert!(inherited_stop_status(disconnected.0 as usize).is_err());
    Ok(())
}
