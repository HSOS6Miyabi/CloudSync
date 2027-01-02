//! Shared immutable processor family authority for an explicitly owned Local
//! auxiliary scope. Currently only a Windows standalone VFS mount can ask
//! for this role. No registered sync workspace or default cache directory is
//! eligible by inference, and no source or exported namespace is created.
use super::{FamilyOwnerBinding,FreshProcessorEnrollment,VerifiedProcessorFamily,enroll_created_owner,load_bound_owner};
use crate::{managed_local_security as security,processor_family::ProcessorFamily,remote_store::Config};
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File},path::{Path,PathBuf}};
use std::os::windows::fs::MetadataExt;

const LOCK:&str="standalone-processor.lock";
const ROLE:&str="windows-local-vfs-v1";

/// Existing physical directory chain, never canonicalize through an unproved
/// original ancestor. The caller releases these short leases before DB I/O.
fn directory_chain(path:&Path)->Result<Vec<File>>{
 ensure!(path.is_absolute(),"standalone owner path must be explicit absolute");
 let mut paths=path.ancestors().collect::<Vec<_>>();paths.reverse();
 ensure!(paths.len()<=192,"standalone owner ancestry bound");
 let mut held=Vec::with_capacity(paths.len());
 for p in paths{
  let file=crate::model::ordinary_directory_lease(p)?;
  ensure!(file.metadata()?.file_attributes()&0x400==0,"standalone owner ancestor is a reparse point");
  held.push(file);
 }
 security::local_ntfs(path)?;Ok(held)
}
fn full(path:&Path,held:&[File])->Result<String>{
 let handle=held.last().context("standalone owner directory missing")?;
 let id=crate::model::ordinary_directory_full_identity_handle(handle)?;
 ensure!(crate::model::ordinary_directory_full_identity(path)?==id,"standalone directory changed");
 Ok(id)
}
struct Destination{
 root:PathBuf,export:PathBuf,prefix:String,root_full:String,export_full:String,export_legacy:String,scope:String,
}
impl Destination{
 fn inspect(config:&Config,prefix:&str)->Result<Self>{
  config.require_processor_family(ProcessorFamily::CloudSync)?;
  // This Local adapter has positive physical native directory identity;
  // other transports must supply their own real scoped owner proof rather
  // than claim a Local directory identity.
  ensure!(config.backend=="local","standalone Local owner transport not qualified");
  let original=PathBuf::from(config.options.get("root").context("Local root absent")?);
  let root_chain=directory_chain(&original)?;
  let root=original.canonicalize()?;let root_full=full(&root,&root_chain)?;
  ensure!(!prefix.is_empty(),"standalone selected export prefix absent");
  let export=crate::remote_store::local_path(&root,prefix)?;
  ensure!(export!=root&&export.starts_with(&root),"standalone selected export outside storage root");
  let export_chain=directory_chain(&export)?;
  let export_full=full(&export,&export_chain)?;
  let export_legacy=crate::model::ordinary_handle_identity(export_chain.last().context("export absent")?,true)?;
  let scope=blake3::hash(&serde_json::to_vec(&(ROLE,config.destination_fingerprint()?,prefix,&root_full,&export_full))?).to_hex().to_string();
  Ok(Self{root,export,prefix:prefix.into(),root_full,export_full,export_legacy,scope})
 }
 fn binding(&self,state:&Path,state_held:&[File],lock:&File)->Result<FamilyOwnerBinding>{
  let state_full=full(state,state_held)?;
  let state_legacy=crate::model::ordinary_handle_identity(state_held.last().context("standalone state missing")?,true)?;
  security::private_file_locked(lock)?;
  security::locked_path_matches(lock,&state.join(LOCK))?;
  let owner_id=format!("standalone:{ROLE}:{}",crate::remote_store::direct_local_file_id(lock)?);
  let mut out=FamilyOwnerBinding::from_verified_owner(&owner_id,&self.export_legacy,&state_legacy,&self.scope)?;
  out.root_full_native=self.export_full.clone();out.state_full_native=state_full;Ok(out)
 }
 fn require_disjoint_state(&self,state:&Path)->Result<()>{
  ensure!(!state.starts_with(&self.root)&&!self.root.starts_with(state),"standalone state overlaps actual selected storage root");Ok(())
 }
}
/// Actual standalone authority retains only its own exclusive physical state
/// lock. It cannot impersonate a registered workspace token or authorize use
/// of arbitrary paths or a different exported namespace.
pub(crate) struct StandaloneLocalProcessorOwner{
 state:PathBuf,destination:Destination,verified:VerifiedProcessorFamily,lock:File,
}
impl StandaloneLocalProcessorOwner{
 /// Explicit fresh enrollment. The requested state directory must genuinely
 /// not exist; never adopt a prior cache, registered state or partial attempt.
 pub(crate) fn enroll_vfs(config:&Config,prefix:&str,state:&Path)->Result<Self>{
  let destination=Destination::inspect(config,prefix)?;
  ensure!(state.is_absolute(),"explicit standalone state path required");
  let parent=state.parent().context("standalone state parent absent")?;
  let held=directory_chain(parent)?;
  let exact=parent.canonicalize()?.join(state.file_name().context("standalone state leaf absent")?);
  let _=full(exact.parent().context("standalone state parent absent")?,&held)?;
  destination.require_disjoint_state(&exact)?;
  ensure!(fs::symlink_metadata(&exact).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"standalone enrollment requires a genuinely new state directory");
  security::create_private(&exact)?;
  let state_held=directory_chain(&exact)?;
  let lock=security::create_owner_lock_new(&exact.join(LOCK))?;
  let binding=destination.binding(&exact,&state_held,&lock)?;
  drop(state_held);drop(held);
  let fresh=FreshProcessorEnrollment::from_fresh_owner(binding,ProcessorFamily::CloudSync,None)?;
  let mut conn=cloudsync_workspace_state::open(&exact)?;let verified=enroll_created_owner(&mut conn,&fresh)?;drop(conn);
  let owner=Self{state:exact,destination,verified,lock};
  owner.verify_current(config,prefix)?;Ok(owner)
 }
 /// Existing owner only. Opening the state directory or lock cannot create a
 /// replacement. Inspect the actual immutable SQLite row noncreating.
 pub(crate) fn open_vfs(config:&Config,prefix:&str,state:&Path)->Result<Self>{
  let destination=Destination::inspect(config,prefix)?;
  let held=directory_chain(state)?;let state=state.canonicalize()?;destination.require_disjoint_state(&state)?;
  let state_id=crate::model::ordinary_handle_identity(held.last().context("standalone existing state absent")?,true)?;
  ensure!(security::private_dir_identity(&state)?==state_id,"standalone state not the held private directory");
  let lock=security::existing_exclusive_lock(&state.join(LOCK))?;
  let binding=destination.binding(&state,&held,&lock)?;drop(held);
  let (_,verified)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|load_bound_owner(tx,&binding,ProcessorFamily::CloudSync,None))?;
  let owner=Self{state,destination,verified,lock};owner.verify_native(config,prefix)?;Ok(owner)
 }
 fn verify_native(&self,config:&Config,prefix:&str)->Result<()>{
  self.verified.cloudsync()?;
  let actual=Destination::inspect(config,prefix)?;
  ensure!(actual.root==self.destination.root&&actual.export==self.destination.export&&actual.prefix==self.destination.prefix&&actual.root_full==self.destination.root_full&&actual.scope==self.destination.scope,"standalone processor scope changed");
  let held=directory_chain(&self.state)?;
  ensure!(security::private_dir_identity(&self.state)?==crate::model::ordinary_handle_identity(held.last().context("standalone state absent")?,true)?,"standalone state private owner changed");
  ensure!(actual.binding(&self.state,&held,&self.lock)?==self.verified.binding,"standalone locked physical owner changed");Ok(())
 }
 pub(crate) fn verify_current(&self,config:&Config,prefix:&str)->Result<()>{
  self.verify_native(config,prefix)?;
  cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&self.state,None,|tx,_|load_bound_owner(tx,&self.verified.binding,ProcessorFamily::CloudSync,None))?;
  self.verify_native(config,prefix)
 }
 pub(crate) fn root(&self)->&Path{&self.destination.root}
 pub(crate) fn state(&self)->&Path{&self.state}
 pub(crate) fn prefix(&self)->&str{&self.destination.prefix}
 /// Persistence scope includes the actual native root, selected export and
 /// physically held owner, not an ephemeral loopback token or config path.
 pub(crate) fn ingress_scope(&self)->Result<String>{self.verified.binding.digest()}
}

#[cfg(test)]
mod tests{
 use super::*;
 fn local(root:&Path)->Config{
  Config{backend:"local".into(),processor_family:ProcessorFamily::CloudSync,restic_native_compression:None,
   options:std::collections::BTreeMap::from([("root".into(),root.to_string_lossy().into_owned())]),credentials:Default::default()}
 }
 #[test]
 fn standalone_scope_explicit_enrollment_and_exact_noncreating_reopen()->Result<()>{
  let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;let root=base.join("storage");security::create_private(&root)?;
  security::create_private(&root.join("files"))?;security::create_private(&root.join("other"))?;
  let cfg=local(&root);let state=base.join("state");
  assert!(StandaloneLocalProcessorOwner::open_vfs(&cfg,"files",&state).is_err());assert!(!state.exists());
  let owner=StandaloneLocalProcessorOwner::enroll_vfs(&cfg,"files",&state)?;
  let scope=owner.ingress_scope()?;assert_eq!(owner.root(),root.as_path());assert_eq!(owner.prefix(),"files");
  assert!(StandaloneLocalProcessorOwner::open_vfs(&cfg,"files",&state).is_err());drop(owner);
  assert!(StandaloneLocalProcessorOwner::enroll_vfs(&cfg,"files",&state).is_err());
  assert!(StandaloneLocalProcessorOwner::open_vfs(&cfg,"other",&state).is_err());
  let mut restic=cfg.clone();restic.processor_family=ProcessorFamily::Restic;
  assert!(StandaloneLocalProcessorOwner::open_vfs(&restic,"files",&state).is_err());
  let owner=StandaloneLocalProcessorOwner::open_vfs(&cfg,"files",&state)?;
  assert_eq!(owner.ingress_scope()?,scope);owner.verify_current(&cfg,"files")?;drop(owner);
  let unknown=base.join("unknown");security::create_private(&unknown)?;
  assert!(StandaloneLocalProcessorOwner::open_vfs(&cfg,"files",&unknown).is_err());
  assert!(StandaloneLocalProcessorOwner::enroll_vfs(&cfg,"files",&unknown).is_err());
  assert_eq!(fs::read_dir(&unknown)?.count(),0);assert_eq!(fs::read_dir(root.join("files"))?.count(),0);
  assert!(StandaloneLocalProcessorOwner::enroll_vfs(&cfg,"files",&root.join("state")).is_err());
  assert!(!root.join("state").exists());Ok(())
 }
}
