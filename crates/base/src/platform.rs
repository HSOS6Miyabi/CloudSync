//! Platform execution boundary, selected at compile time. Storage/catalog
//! policy remains shared; concrete native adapters implement only OS effects
//! after the actual owning workflow qualifies the target. No runtime platform
//! branch, vtable or second policy engine.
use anyhow::Result;
use std::path::Path;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum PlatformKind{WindowsCfApi,MacOsFileProvider,LinuxFuture,Other}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum NativeSupport{
    /// Linked implementation, still needs actual root/volume/owner proof.
    RequiresRuntimeQualification,
    /// Read-only feasibility only; no production mutation activation.
    ObservationOnly,
    NotImplemented,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct CompiledCapabilities{
    pub kind:PlatformKind,
    pub presentation:NativeSupport,
    pub placeholder_hydration:NativeSupport,
    pub os_recycle_restore:NativeSupport,
    pub desktop_secret_store:NativeSupport,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum FileFeedback{
    ClearTransfer,Excluded,PermanentError,Conflict,RepresentationPending,
    Included,ResolvedBoth,RetryWarning,ResolvedError,ResolvedWarning,
    VerifiedCurrent,OutsideScope,VerifiedDirectory,DecryptFailed,DecryptResolved,
    WaitingUpload,ResolvedWaitingUpload,
}
impl FileFeedback{
    /// Shared presentation decision after an actually verified action. It
    /// never creates the verification, and dispatch never clears another
    /// independently owned diagnostic.
    #[inline]
    pub fn after_verified_action(success:bool,representation_pending:bool)->Option<Self>{
        if !success{None}
        else if representation_pending{Some(Self::RepresentationPending)}
        else{Some(Self::ClearTransfer)}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum FeedbackDispatch{
    /// Best-effort native presentation, not a positive shell state receipt.
    RequestedWithoutReceipt,
    Unavailable,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PresentationReceipt{Accepted,NotAccepted,Unavailable}
impl PresentationReceipt{
    #[inline]
    pub fn confirmed(self)->bool{self==Self::Accepted}
}
// Exactly one concrete implementation per target. macOS and Linux currently
// share explicit unimplemented stubs, not a simulated success.
#[cfg(windows)]
#[path="platform/windows.rs"]
mod selected;
#[cfg(target_os="macos")]
#[path="platform/unavailable.rs"]
mod selected;
#[cfg(target_os="linux")]
#[path="platform/unavailable.rs"]
mod selected;
#[cfg(not(any(windows,target_os="macos",target_os="linux")))]
#[path="platform/unavailable.rs"]
mod selected;

// Exact Windows-only native function aliases. No thunk or extra path
// conversion/metadata query. Non-Windows callers keep their existing
// filesystem-native metadata contracts instead of a fake identity.
#[cfg(windows)]
pub(crate) use selected::{native_file_identity,native_file_identity_and_cloud,hide_qualified_internal_directory};
#[inline]
pub(crate) const fn compiled_capabilities()->CompiledCapabilities{selected::CAPABILITIES}
#[inline]
pub(crate) fn file_feedback(path:&Path,event:FileFeedback)->FeedbackDispatch{
    selected::file_feedback(path,event)
}
/// Advisory unit adapter for existing statically generic callbacks. Its
/// omitted receipt is never a completed sync/hydration or permission proof.
#[inline]
pub fn publish_file_feedback(path:&Path,event:FileFeedback){
    let _=file_feedback(path,event);
}
#[inline]
pub(crate) fn request_file_refresh(path:&Path)->FeedbackDispatch{
    selected::request_file_refresh(path)
}
#[inline]
pub fn refresh_file(path:&Path){let _=request_file_refresh(path);}
/// The mask is the shared preprocessor semantic bitset. Platform-specific
/// icon/badge mapping never supplies policy or fabricates a positive receipt.
#[inline]
pub fn processor_indicators(path:&Path,mask:u32)->Result<PresentationReceipt>{
    selected::processor_indicators(path,mask)
}
/// Existing advisory transfer display action, statically selected. The
/// workflow fixes complete/clear/upload intent, not the OS implementation.
/// Unit success is not a completed transfer or a native acceptance proof.
pub(crate) use selected::display_transfer;
// Native callback and transfer leases use the same Windows ABI but retain
// their existing distinct pointer ownership/threading contracts.
#[cfg(windows)]
#[doc(hidden)] pub use selected::NativeDirectoryRead;
#[cfg(windows)]
pub(crate) use selected::NativeDirectoryTransfer;
/// Managed desktop secret lookup only. OS-specific retrieval is static;
/// the caller's shared purpose policy runs BEFORE any plaintext is returned.
#[inline]
pub(crate) fn managed_desktop_secret<F>(env_name:&str,validate_label:F)->Result<Option<String>>
where F:FnOnce(&str,Option<&str>)->bool {
    if !env_name.starts_with("CLOUDSYNC_UI_STORAGE_"){return Ok(None)}
    selected::managed_desktop_secret(env_name,validate_label)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[cfg(windows)]
    #[test]
    fn windows_transfer_display_is_same_native_function_item(){
        let selected=display_transfer as fn(&Path,u64,u64,bool,bool)->Result<()>;
        let original=crate::cloud_native::shell_display_transfer as fn(&Path,u64,u64,bool,bool)->Result<()>;
        assert!(std::ptr::fn_addr_eq(selected,original));
    }
    #[test]
    fn compiled_platform_capability_not_a_runtime_enable_receipt(){
        let caps=compiled_capabilities();
        #[cfg(windows)]{
            assert_eq!(caps.kind,PlatformKind::WindowsCfApi);
            assert_eq!(caps.presentation,NativeSupport::RequiresRuntimeQualification);
            assert_eq!(caps.placeholder_hydration,NativeSupport::RequiresRuntimeQualification);
            assert_eq!(caps.os_recycle_restore,NativeSupport::ObservationOnly);
            assert_eq!(caps.desktop_secret_store,NativeSupport::RequiresRuntimeQualification);
        }
        #[cfg(not(windows))]{
            #[cfg(target_os="macos")]assert_eq!(caps.kind,PlatformKind::MacOsFileProvider);
            #[cfg(target_os="linux")]assert_eq!(caps.kind,PlatformKind::LinuxFuture);
            #[cfg(not(any(target_os="linux",target_os="macos")))]assert_eq!(caps.kind,PlatformKind::Other);
            assert_eq!(caps.presentation,NativeSupport::NotImplemented);
            assert_eq!(caps.placeholder_hydration,NativeSupport::NotImplemented);
            assert_eq!(caps.os_recycle_restore,NativeSupport::NotImplemented);
            assert_eq!(caps.desktop_secret_store,NativeSupport::NotImplemented);
            assert!(managed_desktop_secret("CLOUDSYNC_UI_STORAGE_test",|_,_|panic!("unsupported adapter must not call label policy")).unwrap().is_none());
            let p=Path::new("unimplemented-presentation-does-not-read");
            assert_eq!(file_feedback(p,FileFeedback::DecryptFailed),FeedbackDispatch::Unavailable);
            assert_eq!(file_feedback(p,FileFeedback::DecryptResolved),FeedbackDispatch::Unavailable);
            assert_eq!(processor_indicators(p,63).unwrap(),PresentationReceipt::Unavailable);
            assert_eq!(request_file_refresh(p),FeedbackDispatch::Unavailable);
        }
        assert!(managed_desktop_secret("unmanaged fixture reference",|_,_|panic!("unmanaged prefix must not access native store")).unwrap().is_none());
        assert_eq!(FileFeedback::after_verified_action(false,true),None);
        assert_eq!(FileFeedback::after_verified_action(true,true),Some(FileFeedback::RepresentationPending));
        assert_eq!(FileFeedback::after_verified_action(true,false),Some(FileFeedback::ClearTransfer));
        assert!(!PresentationReceipt::Unavailable.confirmed());
        assert!(!PresentationReceipt::NotAccepted.confirmed());
        assert!(PresentationReceipt::Accepted.confirmed());
    }
}
