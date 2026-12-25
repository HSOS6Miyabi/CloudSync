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
}
impl Code{
    pub const fn key(self)->&'static str{match self{
        Self::EnvironmentUnavailable=>"environment-unavailable",Self::ConfigurationInvalid=>"configuration-invalid",Self::OptionsInvalid=>"options-invalid",
        Self::RegistrationFailed=>"registration-failed",Self::WorkspaceUnavailable=>"workspace-unavailable",Self::SessionConfigurationInvalid=>"session-configuration-invalid",
        Self::SignInFailed=>"sign-in-failed",Self::ListSpacesFailed=>"list-spaces-failed",Self::ScopeUnverified=>"scope-unverified",
        Self::BindingInvalid=>"binding-invalid",Self::IndexUnavailable=>"index-unavailable",Self::TransformInvalid=>"transform-invalid",
        Self::CloudProviderUnavailable=>"cloud-provider-unavailable",Self::SynchronizationFailed=>"synchronization-failed",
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
    }else if let Some(api)=error.downcast_ref::<ApiError>(){
        if api.status==401||matches!(api.result.as_str(),"TokenInvalid"|"InvalidWpssid"|"PopTokenInvalid"|"userNotLogin"|"SessionIDNotExist"|"InvalidGrant"|"TokenExpired"){
            Code::AuthenticationRequired
        }else if api.status==403{Code::AccessDenied}else{Code::RequestFailed}
    }else if error.downcast_ref::<reqwest::Error>().is_some_and(|e|e.is_timeout()||e.is_connect()){
        Code::NetworkUnavailable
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
/// The process boundary reports only fixed metadata, then returns the fixed
/// fault without forwarding the arbitrary provider error chain to stdout.
pub fn report_failure(error:Error)->Error{
    let fault=classify(Stage::Synchronization,&error);
    eprintln!("STARTUP ERROR {}",payload(fault));
    fault.into()
}
pub fn retry_failure(error:&Error)->Fault{
    let fault=classify(Stage::Synchronization,error);
    eprintln!("STARTUP RETRY {}",payload(fault));
    fault
}
/// Fixed watch/detach display, not a returned SDK error. Never format the
/// arbitrary error/source chain (it may contain a provider body or signed URL).
pub(crate) fn public_watch_failure(stage:Stage,error:&Error)->String{
    let fault=classify(stage,error);
    format!("WPS watch stage {} ({})",fault.stage.key(),fault.code.key())
}
pub fn payload(fault:Fault)->serde_json::Value{
    let mut v=serde_json::json!({"backend":"wps","stage":fault.stage.key(),"code":fault.code.key()});
    if let Some(category)=fault.metadata_type{v["metadata_type"]=serde_json::json!(category.key());}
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
}
