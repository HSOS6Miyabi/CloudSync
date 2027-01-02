//! Shared immutable processor family authority for an explicitly owned Local
//! auxiliary scope. Currently only a Windows standalone VFS mount can ask
//! for this role. No registered sync workspace or default cache directory is
//! eligible by inference, and no source or exported namespace is created.
use super::{FamilyOwnerBinding,FreshProcessorEnrollment,VerifiedProcessorFamily,enroll_created_owner,load_bound_owner};
use cloudsync_base::{managed_local_security as security,processor_family::ProcessorFamily};
use cloudsync_store::remote_store::Config;
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File},io::{Read,Write},path::{Path,PathBuf}};
use std::os::windows::fs::{MetadataExt,OpenOptionsExt};

const LOCK:&str="standalone-processor.lock";
const ROLE:&str="windows-local-vfs-v1";
// Reuse the actual Direct remote owner arbitration namespace. Its existing
// exact owner-match check rejects this distinct role marker; an existing
// Direct owner is never adopted by an auxiliary standalone writer.
const CONTROL:&str=".cloudsync-direct";
const MARKER:&str="owner.json";
const MODULE:&str="standalone_root_owner";
#[derive(Debug,Clone,PartialEq,Eq)]
struct RootMarkerReceipt{native:String,parent_full:String,acl:String,digest:String}
impl RootMarkerReceipt{
 fn capture(file:&File,path:&Path,parent_full:String,expected:&[u8])->Result<Self>{
  security::private_file_locked(file)?;security::locked_path_matches(file,path)?;
  Ok(Self{native:cloudsync_store::remote_store::direct_local_file_id(file)?,parent_full,acl:security::acl_fingerprint_handle(file)?,digest:blake3::hash(expected).to_hex().to_string()})
 }
}
fn marker_bytes(binding:&FamilyOwnerBinding)->Result<Vec<u8>>{
 Ok(serde_json::to_vec(&serde_json::json!({"version":2,"role":"standalone-local-processor","binding":binding.digest()?}))?)
}
fn capture_marker(destination:&Destination,binding:&FamilyOwnerBinding)->Result<(File,RootMarkerReceipt)>{
 use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
 let control=destination.root.join(CONTROL);let held=directory_chain(&control)?;
 let parent_id=full(&control,&held)?;
 ensure!(security::private_dir_identity(&control)?==cloudsync_base::model::ordinary_handle_identity(held.last().context("standalone control parent absent")?,true)?,"standalone control directory is not the held private owner");
 let path=control.join(MARKER);
 // Hold the existing immutable owner metadata itself, not a general writer
 // lock in the exported tree. Reads remain permitted. Never modify its ACL.
 let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
 let expected=marker_bytes(binding)?;
 let receipt=RootMarkerReceipt::capture(&file,&path,parent_id,&expected)?;
 let mut bytes=Vec::new();(&file).take(expected.len()as u64+1).read_to_end(&mut bytes)?;
 ensure!(bytes==expected,"standalone root marker differs; never adopt another role or owner");
 Ok((file,receipt))
}
fn create_marker(destination:&Destination,binding:&FamilyOwnerBinding)->Result<(File,RootMarkerReceipt)>{
 let held=directory_chain(&destination.root)?;
 ensure!(full(&destination.root,&held)?==destination.root_full,"standalone actual storage root changed");
 let control=destination.root.join(CONTROL);
 ensure!(fs::symlink_metadata(&control).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"existing Direct/standalone root control evidence; no adoption");
 security::create_private(&control)?;
 let local=directory_chain(&control)?;let parent_full=full(&control,&local)?;
 let path=control.join(MARKER);
 let file=security::create_private_final_stage_io(&path)?;
 let expected=marker_bytes(binding)?;
 let receipt=RootMarkerReceipt::capture(&file,&path,parent_full,&expected)?;
 file.writer().write_all(&expected)?;cloudsync_transfer_io::file::sync(&file)?;
 drop(file);drop(local);drop(held);
 let (file,actual)=capture_marker(destination,binding)?;
 ensure!(actual==receipt,"standalone root marker native receipt changed after creation");Ok((file,actual))
}
fn record_marker(conn:&mut rusqlite::Connection,receipt:&RootMarkerReceipt)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,MODULE,1,|tx|{
  tx.execute_batch("CREATE TABLE standalone_root_owner(id INTEGER PRIMARY KEY CHECK(id=1),native TEXT NOT NULL,parent_full TEXT NOT NULL,acl TEXT NOT NULL,digest TEXT NOT NULL);")?;
  tx.execute("INSERT INTO standalone_root_owner VALUES(1,?1,?2,?3,?4)",rusqlite::params![receipt.native,receipt.parent_full,receipt.acl,receipt.digest])?;Ok(())
 })
}
fn verify_marker(conn:&rusqlite::Connection,actual:&RootMarkerReceipt)->Result<()>{
 let version:i64=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).context("standalone root owner receipt missing; preserve marker and state")?;
 ensure!(version==1,"standalone root owner receipt schema unknown");
 let stored=conn.query_row("SELECT native,parent_full,acl,digest FROM standalone_root_owner WHERE id=1",[],|r|Ok(RootMarkerReceipt{native:r.get(0)?,parent_full:r.get(1)?,acl:r.get(2)?,digest:r.get(3)?}))?;
 ensure!(stored==*actual,"standalone root owner marker native receipt differs");Ok(())
}

/// Existing physical directory chain, never canonicalize through an unproved
/// original ancestor. The caller releases these short leases before DB I/O.
fn directory_chain(path:&Path)->Result<Vec<File>>{
 ensure!(path.is_absolute(),"standalone owner path must be explicit absolute");
 let mut paths=path.ancestors().collect::<Vec<_>>();paths.reverse();
 ensure!(paths.len()<=192,"standalone owner ancestry bound");
 let mut held=Vec::with_capacity(paths.len());
 for p in paths{
  let file=cloudsync_base::model::ordinary_directory_lease(p)?;
  ensure!(file.metadata()?.file_attributes()&0x400==0,"standalone owner ancestor is a reparse point");
  held.push(file);
 }
 security::local_ntfs(path)?;Ok(held)
}
fn full(path:&Path,held:&[File])->Result<String>{
 let handle=held.last().context("standalone owner directory missing")?;
 let id=cloudsync_base::model::ordinary_directory_full_identity_handle(handle)?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity(path)?==id,"standalone directory changed");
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
  let export=cloudsync_store::remote_store::local_path(&root,prefix)?;
  ensure!(export!=root&&export.starts_with(&root),"standalone selected export outside storage root");
  let export_chain=directory_chain(&export)?;
  let export_full=full(&export,&export_chain)?;
  let export_legacy=cloudsync_base::model::ordinary_handle_identity(export_chain.last().context("export absent")?,true)?;
  let scope=blake3::hash(&serde_json::to_vec(&(ROLE,config.destination_fingerprint()?,prefix,&root_full,&export_full))?).to_hex().to_string();
  Ok(Self{root,export,prefix:prefix.into(),root_full,export_full,export_legacy,scope})
 }
 fn binding(&self,state:&Path,state_held:&[File],lock:&File)->Result<FamilyOwnerBinding>{
  let state_full=full(state,state_held)?;
  let state_legacy=cloudsync_base::model::ordinary_handle_identity(state_held.last().context("standalone state missing")?,true)?;
  security::private_file_locked(lock)?;
  security::locked_path_matches(lock,&state.join(LOCK))?;
  let owner_id=format!("standalone:{ROLE}:{}",cloudsync_store::remote_store::direct_local_file_id(lock)?);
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
#[doc(hidden)] pub struct StandaloneLocalProcessorOwner{
 state:PathBuf,destination:Destination,verified:VerifiedProcessorFamily,lock:File,_root_marker:File,marker_receipt:RootMarkerReceipt,
}
impl StandaloneLocalProcessorOwner{
 /// Read-only parent/dry-run preflight. Existing owner can be inspected
 /// only through its actual existing lock and durable marker; no new state,
 /// output directory, lock or marker is created here.
 #[doc(hidden)] pub fn preflight_vfs(config:&Config,prefix:&str,state:&Path,enroll:bool)->Result<()>{
  if !enroll{return Self::open_vfs(config,prefix,state).map(drop)}
  let dest=Destination::inspect(config,prefix)?;
  ensure!(fs::symlink_metadata(dest.root.join(CONTROL)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"existing Direct/standalone root owner; no fresh enrollment");
  ensure!(state.is_absolute(),"explicit standalone state path required");
  let parent=state.parent().context("standalone fresh state parent absent")?;let held=directory_chain(parent)?;
  let exact=parent.canonicalize()?.join(state.file_name().context("standalone fresh state leaf absent")?);
  let _=full(exact.parent().context("standalone state parent absent")?,&held)?;dest.require_disjoint_state(&exact)?;
  ensure!(fs::symlink_metadata(&exact).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"standalone enrollment requires a genuinely new state directory");Ok(())
 }
 /// Explicit fresh enrollment. The requested state directory must genuinely
 /// not exist; never adopt a prior cache, registered state or partial attempt.
 #[doc(hidden)] pub fn enroll_vfs(config:&Config,prefix:&str,state:&Path)->Result<Self>{
  let destination=Destination::inspect(config,prefix)?;
  ensure!(fs::symlink_metadata(destination.root.join(CONTROL)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"existing Direct/standalone root owner; no second enrollment");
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
  let mut conn=cloudsync_workspace_state::open(&exact)?;let verified=enroll_created_owner(&mut conn,&fresh)?;
  // State family row and root marker are both required. An interrupted
  // enrollment retains incomplete owner evidence and is never inferred fresh.
  // Only this explicit enrollment may create the existing Direct owner leaf.
  let (marker,marker_receipt)=create_marker(&destination,&verified.binding)?;
  record_marker(&mut conn,&marker_receipt)?;drop(conn);
  let owner=Self{state:exact,destination,verified,lock,_root_marker:marker,marker_receipt};
  owner.verify_current(config,prefix)?;Ok(owner)
 }
 /// Existing owner only. Opening the state directory or lock cannot create a
 /// replacement. Inspect the actual immutable SQLite row noncreating.
 #[doc(hidden)] pub fn open_vfs(config:&Config,prefix:&str,state:&Path)->Result<Self>{
  let destination=Destination::inspect(config,prefix)?;
  let held=directory_chain(state)?;let state=state.canonicalize()?;destination.require_disjoint_state(&state)?;
  let state_id=cloudsync_base::model::ordinary_handle_identity(held.last().context("standalone existing state absent")?,true)?;
  ensure!(security::private_dir_identity(&state)?==state_id,"standalone state not the held private directory");
  let lock=security::existing_exclusive_lock(&state.join(LOCK))?;
  let binding=destination.binding(&state,&held,&lock)?;drop(held);
  let (marker,marker_receipt)=capture_marker(&destination,&binding)?;
  let (_,verified)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
   let verified=load_bound_owner(tx,&binding,ProcessorFamily::CloudSync,None)?;verify_marker(tx,&marker_receipt)?;Ok(verified)
  })?;
  let owner=Self{state,destination,verified,lock,_root_marker:marker,marker_receipt};owner.verify_native(config,prefix)?;Ok(owner)
 }
 fn verify_native(&self,config:&Config,prefix:&str)->Result<()>{
  self.verified.cloudsync()?;
  let actual=Destination::inspect(config,prefix)?;
  ensure!(actual.root==self.destination.root&&actual.export==self.destination.export&&actual.prefix==self.destination.prefix&&actual.root_full==self.destination.root_full&&actual.scope==self.destination.scope,"standalone processor scope changed");
  let held=directory_chain(&self.state)?;
  ensure!(security::private_dir_identity(&self.state)?==cloudsync_base::model::ordinary_handle_identity(held.last().context("standalone state absent")?,true)?,"standalone state private owner changed");
  ensure!(actual.binding(&self.state,&held,&self.lock)?==self.verified.binding,"standalone locked physical owner changed");Ok(())
 }
 pub(crate) fn verify_current(&self,config:&Config,prefix:&str)->Result<()>{
  self.verify_native(config,prefix)?;
  cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&self.state,None,|tx,_|{
   let v=load_bound_owner(tx,&self.verified.binding,ProcessorFamily::CloudSync,None)?;verify_marker(tx,&self.marker_receipt)?;Ok(v)
  })?;
  self.verify_native(config,prefix)
 }
 /// Shared replacement control proof derived from this actual retained
 /// immutable root marker, once for the existing-target transactional actor.
 pub(crate) fn replacement_control_proof(&self)->Result<cloudsync_base::native_replacement::NativeStandaloneControlProof>{
  cloudsync_base::native_replacement::NativeStandaloneControlProof::from_held_marker(&self.destination.root,&self._root_marker,&self.marker_receipt.digest)
 }
 #[doc(hidden)] pub fn root(&self)->&Path{&self.destination.root}
 #[doc(hidden)] pub fn state(&self)->&Path{&self.state}
 #[doc(hidden)] pub fn prefix(&self)->&str{&self.destination.prefix}
 /// Persistence scope includes the actual native root, selected export and
 /// physically held owner, not an ephemeral loopback token or config path.
 #[doc(hidden)] pub fn ingress_scope(&self)->Result<String>{self.verified.binding.digest()}
}

#[cfg(test)]
mod tests{
 use super::*;
 fn local(root:&Path)->Config{
  Config{backend:"local".into(),processor_family:ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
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
  let second=base.join("second-state");assert!(StandaloneLocalProcessorOwner::enroll_vfs(&cfg,"files",&second).is_err());assert!(!second.exists());
  let marker_path=root.join(CONTROL).join(MARKER);assert!(marker_path.exists());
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
  assert!(!root.join("state").exists());
  // Same marker bytes under a new native ID are not the historical receipt,
  // even on the actual original scope. Preserve both bytes and state.
  let bytes=fs::read(&marker_path)?;fs::remove_file(&marker_path)?;
  let file=security::create_private_final_stage_io(&marker_path)?;
  file.writer().write_all(&bytes)?;cloudsync_transfer_io::file::sync(&file)?;drop(file);
  assert!(StandaloneLocalProcessorOwner::open_vfs(&cfg,"files",&state).is_err());assert_eq!(fs::read(&marker_path)?,bytes);
  Ok(())
 }
}
