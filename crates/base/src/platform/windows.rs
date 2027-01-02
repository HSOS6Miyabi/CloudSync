//! Windows implementation: existing CFAPI/Shell effects and status codes
//! stay in cloud_native_windows. This is a static thin selection boundary.
use super::{CompiledCapabilities,FeedbackDispatch,FileFeedback,NativeSupport,PlatformKind,PresentationReceipt};
use anyhow::Result;
use std::path::Path;
// Existing native path operations, exported as the exact same function item.
// The caller retains its own identity/ownership/creation policy.
pub use crate::cloud_native::file_id as native_file_identity;
pub use crate::cloud_native::file_id_and_cloud as native_file_identity_and_cloud;
pub use crate::cloud_native::hide_local_directory as hide_qualified_internal_directory;
pub(super) const CAPABILITIES:CompiledCapabilities=CompiledCapabilities{
    kind:PlatformKind::WindowsCfApi,
    presentation:NativeSupport::RequiresRuntimeQualification,
    placeholder_hydration:NativeSupport::RequiresRuntimeQualification,
    // Existing read-only Recycle Bin qualification and detached native probe
    // do not confer production restore authority.
    os_recycle_restore:NativeSupport::ObservationOnly,
    desktop_secret_store:NativeSupport::RequiresRuntimeQualification,
};
#[inline]
pub(super) fn file_feedback(path:&Path,event:FileFeedback)->FeedbackDispatch{
    crate::cloud_native::shell_feedback_status(path,event.into());
    FeedbackDispatch::RequestedWithoutReceipt
}
#[inline]
pub(super) fn request_file_refresh(path:&Path)->FeedbackDispatch{
    crate::cloud_native::notify_sync_result(path);
    FeedbackDispatch::RequestedWithoutReceipt
}
#[inline]
pub(super) fn processor_indicators(path:&Path,mask:u32)->Result<PresentationReceipt>{
    crate::cloud_native::shell_processor_badges(path,mask).map(|accepted|
        if accepted{PresentationReceipt::Accepted}else{PresentationReceipt::NotAccepted})
}

// Preserve the existing native transfer property implementation, including
// its upload indicator. This Windows export is the original function item.
pub use crate::cloud_native::shell_display_transfer as display_transfer;

#[path="windows_directory_transfer.rs"]
mod directory_transfer;
pub use directory_transfer::NativeDirectoryRead;
pub(crate) use directory_transfer::NativeDirectoryTransfer;

#[path="windows_secret.rs"]
mod secret;
#[inline]
pub(super) fn managed_desktop_secret<F>(env_name:&str,validate_label:F)->Result<Option<String>>
where F:FnOnce(&str,Option<&str>)->bool {
    secret::read(env_name,validate_label)
}
