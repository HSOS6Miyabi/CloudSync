//! Thumbnails that an unlocked managed repository lends to the local server, and
//! what such a repository asks of the server and of a native client in return.
use anyhow::{ensure,Context,Result};

pub fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
// Partial production seam. Only a trusted active owner implementation may
// supply a freshly authenticated item/policy observation. No default grant,
// provider implementation, or request-selected witness source is installed.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ManagedPreviewScope{
 pub profile:cloudsync_formats::desktop_preview::ProfileBinding,
 pub owner_session:String,pub owner_epoch:String,pub owner_generation:u64,
 pub active_policy_generation:u64,pub active_policy_revision:u64,pub key_version:u32,
}
impl ManagedPreviewScope{
 pub fn valid(&self)->bool{
  !self.profile.profile.is_empty()&&!self.profile.root_identity.is_empty()&&
  opaque(&self.owner_session)&&opaque(&self.owner_epoch)&&self.owner_generation>0&&
  self.active_policy_generation>0&&self.active_policy_revision>0&&self.key_version>0
 }
}
// Private owner-bound HTTP source. The real owner must provide current
// authenticated witness/key/catalog authority; no configuration or UI path
// attaches this by default. Keep original bytes opener out of this interface.
pub struct ManagedThumbnailHttpRead{
 pub ticket:cloudsync_formats::preview_pack::PreviewTicket,pub generation:u64,pub manifest_digest:[u8;32],pub reference:Option<[u8;32]>,
 pub scope:ManagedPreviewScope,pub catalog_generation:u64,pub request:cloudsync_formats::desktop_preview::Request,pub preview:cloudsync_formats::desktop_preview::Preview,
}
pub trait ManagedThumbnailHttpSource:Send+Sync{
 fn profile(&self)->cloudsync_formats::desktop_preview::ProfileBinding;
 fn check_workspace(&self,w:&cloudsync_base::model::Workspace)->Result<()>;
 fn read(&self,w:&cloudsync_base::model::Workspace,q:&cloudsync_formats::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>;
 fn finish(&self,w:&cloudsync_base::model::Workspace,read:ManagedThumbnailHttpRead)->Result<cloudsync_formats::desktop_preview::Preview>;
}
// The authenticated session owner keeps this non-clone capability. Router clones
// keep only a deny-on-revocation source. Drop/logout never switches to another
// thumbnail source. In-flight operations retain their own reference until the
// observed final check; this is not an atomic backend lease.
pub type ThumbnailSlot=std::sync::Mutex<Option<std::sync::Arc<dyn ManagedThumbnailHttpSource>>>;
pub struct ManagedThumbnailOwnerLifetime{
 pub source:std::sync::Arc<ThumbnailSlot>,
}
pub struct ManagedThumbnailLogout(std::sync::Weak<ThumbnailSlot>);
impl ManagedThumbnailLogout{
 pub fn revoke(&self){
  if let Some(source)=self.0.upgrade(){
   let mut slot=source.lock().unwrap_or_else(|poison|poison.into_inner());
   let retired=slot.take();drop(slot);drop(retired);
  }
 }
}
impl ManagedThumbnailOwnerLifetime{
 pub fn logout_handle(&self)->ManagedThumbnailLogout{
  ManagedThumbnailLogout(std::sync::Arc::downgrade(&self.source))
 }
 pub fn revoke(&self){self.logout_handle().revoke();}
}
impl Drop for ManagedThumbnailOwnerLifetime{fn drop(&mut self){self.revoke();}}
pub struct RevocableManagedThumbnailSource{
 pub profile:cloudsync_formats::desktop_preview::ProfileBinding,
 pub source:std::sync::Arc<ThumbnailSlot>,
}
impl RevocableManagedThumbnailSource{
 fn current(&self)->Result<std::sync::Arc<dyn ManagedThumbnailHttpSource>>{
  self.source.lock().map_err(|_|anyhow::anyhow!("Managed owner lifecycle unavailable"))?
   .as_ref().cloned().context("Managed owner lifecycle revoked")
 }
 fn recheck(&self,expected:&std::sync::Arc<dyn ManagedThumbnailHttpSource>)->Result<()>{
  ensure!(std::sync::Arc::ptr_eq(&self.current()?,expected),"Managed owner lifecycle changed");Ok(())
 }
}
impl ManagedThumbnailHttpSource for RevocableManagedThumbnailSource{
 fn profile(&self)->cloudsync_formats::desktop_preview::ProfileBinding{self.profile.clone()}
 fn check_workspace(&self,w:&cloudsync_base::model::Workspace)->Result<()>{
  let source=self.current()?;source.check_workspace(w)?;self.recheck(&source)
 }
 fn read(&self,w:&cloudsync_base::model::Workspace,q:&cloudsync_formats::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>{
  let source=self.current()?;let read=source.read(w,q)?;self.recheck(&source)?;Ok(read)
 }
 fn finish(&self,w:&cloudsync_base::model::Workspace,read:ManagedThumbnailHttpRead)->Result<cloudsync_formats::desktop_preview::Preview>{
  let source=self.current()?;let preview=source.finish(w,read)?;self.recheck(&source)?;Ok(preview)
 }
}

/// The indexed observation of a native client, without any download.
pub trait NativePreviewClient{
 fn workspace(&self)->&cloudsync_base::model::Workspace;
 fn native_preview_indexed_observation(&self,path:&str)->Result<crate::index::NativeIndexedPreview>;
}
/// A local server that can serve the thumbnails of one managed repository.
pub trait ThumbnailServer:Sized{
 fn workspace(&self)->&cloudsync_base::model::Workspace;
 fn observe(&self,entries:std::collections::BTreeMap<String,cloudsync_base::model::Entry>)->Result<()>;
 fn attach(self,source:std::sync::Arc<dyn ManagedThumbnailHttpSource>)->Result<Self>;
 fn router(&self)->axum::Router;
 fn run(self,options:crate::listener::ListenOptions,interval:std::time::Duration)->impl std::future::Future<Output=Result<()>>+Send;
}
