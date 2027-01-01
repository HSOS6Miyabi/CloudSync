//! Explicit unimplemented native integration for macOS File Provider, Linux,
//! and other targets. Ordinary sync remains independent; no OS mutation or
//! fabricated positive presentation receipt.
use super::{CompiledCapabilities,FeedbackDispatch,FileFeedback,NativeSupport,PlatformKind,PresentationReceipt};
use anyhow::Result;
use std::path::Path;
#[cfg(target_os="macos")]const KIND:PlatformKind=PlatformKind::MacOsFileProvider;
#[cfg(target_os="linux")]const KIND:PlatformKind=PlatformKind::LinuxFuture;
#[cfg(not(any(target_os="macos",target_os="linux")))]const KIND:PlatformKind=PlatformKind::Other;
pub(super) const CAPABILITIES:CompiledCapabilities=CompiledCapabilities{
    kind:KIND,
    presentation:NativeSupport::NotImplemented,
    placeholder_hydration:NativeSupport::NotImplemented,
    os_recycle_restore:NativeSupport::NotImplemented,
    desktop_secret_store:NativeSupport::NotImplemented,
};
#[inline]
pub(super) fn file_feedback(_:&Path,_:FileFeedback)->FeedbackDispatch{FeedbackDispatch::Unavailable}
#[inline]
pub(super) fn request_file_refresh(_:&Path)->FeedbackDispatch{FeedbackDispatch::Unavailable}
#[inline]
pub(super) fn processor_indicators(_:&Path,_:u32)->Result<PresentationReceipt>{Ok(PresentationReceipt::Unavailable)}

// Same pre-existing advisory no-op on targets without native presentation.
// Never interpret the unit result as an accepted Shell receipt.
#[inline]
pub fn display_transfer(path:&Path,done:u64,total:u64,active:bool,_upload:bool)->Result<()>{
    crate::cloud_native::shell_transfer_progress(path,done,total,active)
}

#[inline]
pub(super) fn managed_desktop_secret<F>(_:&str,_:F)->Result<Option<String>>
where F:FnOnce(&str,Option<&str>)->bool {Ok(None)}
