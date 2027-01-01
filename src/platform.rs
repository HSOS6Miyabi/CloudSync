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
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum FileFeedback{DecryptFailed,DecryptResolved}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum FeedbackDispatch{
    /// Best-effort native presentation, not a positive shell state receipt.
    RequestedWithoutReceipt,
    Unavailable,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum PresentationReceipt{Accepted,NotAccepted,Unavailable}
impl PresentationReceipt{
    #[inline]
    pub(crate) fn confirmed(self)->bool{self==Self::Accepted}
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

#[inline]
pub(crate) const fn compiled_capabilities()->CompiledCapabilities{selected::CAPABILITIES}
#[inline]
pub(crate) fn file_feedback(path:&Path,event:FileFeedback)->FeedbackDispatch{
    selected::file_feedback(path,event)
}
/// The mask is the shared preprocessor semantic bitset. Platform-specific
/// icon/badge mapping never supplies policy or fabricates a positive receipt.
#[inline]
pub(crate) fn processor_indicators(path:&Path,mask:u32)->Result<PresentationReceipt>{
    selected::processor_indicators(path,mask)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn compiled_platform_capability_not_a_runtime_enable_receipt(){
        let caps=compiled_capabilities();
        #[cfg(windows)]{
            assert_eq!(caps.kind,PlatformKind::WindowsCfApi);
            assert_eq!(caps.presentation,NativeSupport::RequiresRuntimeQualification);
            assert_eq!(caps.placeholder_hydration,NativeSupport::RequiresRuntimeQualification);
            assert_eq!(caps.os_recycle_restore,NativeSupport::ObservationOnly);
        }
        #[cfg(not(windows))]{
            #[cfg(target_os="macos")]assert_eq!(caps.kind,PlatformKind::MacOsFileProvider);
            #[cfg(target_os="linux")]assert_eq!(caps.kind,PlatformKind::LinuxFuture);
            #[cfg(not(any(target_os="linux",target_os="macos")))]assert_eq!(caps.kind,PlatformKind::Other);
            assert_eq!(caps.presentation,NativeSupport::NotImplemented);
            assert_eq!(caps.placeholder_hydration,NativeSupport::NotImplemented);
            assert_eq!(caps.os_recycle_restore,NativeSupport::NotImplemented);
            let p=Path::new("unimplemented-presentation-does-not-read");
            assert_eq!(file_feedback(p,FileFeedback::DecryptFailed),FeedbackDispatch::Unavailable);
            assert_eq!(file_feedback(p,FileFeedback::DecryptResolved),FeedbackDispatch::Unavailable);
            assert_eq!(processor_indicators(p,63).unwrap(),PresentationReceipt::Unavailable);
        }
        assert!(!PresentationReceipt::Unavailable.confirmed());
        assert!(!PresentationReceipt::NotAccepted.confirmed());
        assert!(PresentationReceipt::Accepted.confirmed());
    }
}
