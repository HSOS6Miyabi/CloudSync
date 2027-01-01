//! Windows implementation: existing CFAPI/Shell effects and status codes
//! stay in cloud_native_windows. This is a static thin selection boundary.
use super::{CompiledCapabilities,FeedbackDispatch,FileFeedback,NativeSupport,PlatformKind,PresentationReceipt};
use anyhow::Result;
use std::path::Path;
pub(super) const CAPABILITIES:CompiledCapabilities=CompiledCapabilities{
    kind:PlatformKind::WindowsCfApi,
    presentation:NativeSupport::RequiresRuntimeQualification,
    placeholder_hydration:NativeSupport::RequiresRuntimeQualification,
    // Existing read-only Recycle Bin qualification and detached native probe
    // do not confer production restore authority.
    os_recycle_restore:NativeSupport::ObservationOnly,
};
#[inline]
pub(super) fn file_feedback(path:&Path,event:FileFeedback)->FeedbackDispatch{
    match event{
        FileFeedback::DecryptFailed=>crate::cloud_native::shell_decrypt_error(path),
        FileFeedback::DecryptResolved=>crate::cloud_native::shell_clear_decrypt_error(path),
    };
    FeedbackDispatch::RequestedWithoutReceipt
}
#[inline]
pub(super) fn processor_indicators(path:&Path,mask:u32)->Result<PresentationReceipt>{
    crate::cloud_native::shell_processor_badges(path,mask).map(|accepted|
        if accepted{PresentationReceipt::Accepted}else{PresentationReceipt::NotAccepted})
}
