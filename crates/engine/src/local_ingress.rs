//! Shared fresh Local HTTP ingress: one owned unpublished destination stage.
//! No user-source lock, no whole ingress shadow, no by-name cleanup. Only a
//! qualified actual create-only route may publish via this helper.
use anyhow::{ensure,Context,Result};
use std::{collections::HashMap,path::{Path,PathBuf},sync::{Arc,LazyLock,Mutex}};
use cloudsync_base::managed_local_security as security;
use cloudsync_transfer_io::file::Exclusive;
use crate::local_ingress_journal::RawJournal;
const CHUNK:usize=128*1024;
type StageKey=(PathBuf,String);
static ACTIVE:LazyLock<Mutex<HashMap<StageKey,String>>>=LazyLock::new(||Mutex::new(HashMap::new()));
fn key(path:&Path)->Result<StageKey>{let parent=std::fs::canonicalize(path.parent().context("ingress stage parent")?)?;let leaf=path.file_name().and_then(|s|s.to_str()).context("ingress stage name")?.to_ascii_lowercase();Ok((parent,leaf))}
/// Only the exact current owned stage, never a broad filename-prefix match.
pub fn is_active(path:&Path)->Result<bool>{
 use std::os::windows::fs::OpenOptionsExt;
 use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};
 let active=ACTIVE.lock().unwrap_or_else(|e|e.into_inner());if active.is_empty(){return Ok(false)};
 let Some(leaf)=path.file_name().and_then(|s|s.to_str()).map(str::to_ascii_lowercase) else{return Ok(false)};
 // Never hide a candidate solely because a user chose a similar name.
 if !active.keys().any(|(_,n)|*n==leaf){return Ok(false)}
 let exact=key(path).ok().is_some_and(|k|active.contains_key(&k));
 let handle=match std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path){
  Ok(f)=>f,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(e) if exact=>return Err(e.into()),Err(_)=>return Ok(false),
 };
 let id=cloudsync_store::remote_store::direct_local_file_id(&handle)?;
 Ok(active.values().any(|owned|*owned==id))
}
pub fn has_active_descendant(dir:&Path)->Result<bool>{let active=ACTIVE.lock().unwrap_or_else(|e|e.into_inner());if active.is_empty(){return Ok(false)};let dir=std::fs::canonicalize(dir)?;Ok(active.keys().any(|(parent,_)|parent.starts_with(&dir)))}
struct ActiveRegistration(StageKey);
impl Drop for ActiveRegistration{fn drop(&mut self){ACTIVE.lock().unwrap_or_else(|e|e.into_inner()).remove(&self.0);}}
pub struct LocalIngress{stage:Option<Exclusive>,journal:Arc<RawJournal>,op:String,path:PathBuf,target:PathBuf,parent_id:String,native_id:String,registration:ActiveRegistration,seen:u64,hash:blake3::Hasher,sealed:bool,dispatched:bool,retained_mount_source:bool,replacement_source:bool}
impl LocalIngress{
 pub fn begin(root:&Path,relative:&str,journal:Arc<RawJournal>)->Result<Self>{
  Self::begin_inner(root,relative,journal,None,false,None)
 }
 fn begin_inner(root:&Path,relative:&str,journal:Arc<RawJournal>,source:Option<&LocalIngress>,retained_mount_source:bool,
  replacement:Option<&cloudsync_base::native_replacement::NativeReplacementSourceAdmission>)->Result<Self>{
  let(target,parents)=cloudsync_store::remote_store::direct_local_path_lease(root,relative)?.context("local ingress parent absent")?;
  if let Some(admission)=replacement{
   ensure!(retained_mount_source&&source.is_none(),"existing mounted source cannot be a fresh transform successor");
   journal.verify_replacement_target(root,relative,admission)?;
  }else{
   ensure!(target.symlink_metadata().is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"local ingress target occupied or unknown");
  }
  let parent_id=cloudsync_base::model::ordinary_handle_identity(parents.last().context("local ingress held parent absent")?,true)?;
  if retained_mount_source{
   // Only the exact existing private destination parent is qualified. Never
   // rewrite its ACL to make an otherwise shared destination eligible.
   ensure!(security::private_dir_identity(target.parent().context("mount source parent")?)?==parent_id,"mounted source parent is not the held private directory");
  }
  let name=format!(".cloudsync-local-ingress-{}",cloudsync_base::model::new_id());
  let stage_rel=relative.rsplit_once('/').map_or_else(||name.clone(),|(parent,_)|format!("{parent}/{name}"));
  let path=target.parent().context("local ingress parent")?.join(&name);
  drop(parents);
  // Persist intent before CREATE_NEW, with no parent lease across DB I/O.
  let op=if let Some(admission)=replacement{
   journal.reserve_retained_replacement_source(root,&stage_rel,&parent_id,admission)?
  }else if let Some(source)=source{
   source.verify_sealed_source()?;
   ensure!(Arc::ptr_eq(&source.journal,&journal)&&source.target==target&&source.parent_id==parent_id,"transformed ingress source scope or parent differs");
   journal.reserve_transform_successor(root,&source.op,&source.native_id,source.seen,&source.hash.finalize().to_hex().to_string(),relative,&stage_rel,&parent_id)?
  }else if retained_mount_source{journal.reserve_retained_mount_source(root,relative,&stage_rel,&parent_id)?}else{journal.reserve(root,relative,&stage_rel,&parent_id)?};
  let (now_target,parents)=cloudsync_store::remote_store::direct_local_path_lease(root,relative)?.context("local ingress parent changed")?;
  ensure!(now_target==target&&cloudsync_base::model::ordinary_handle_identity(parents.last().context("local ingress held parent")?,true)?==parent_id,"local ingress create parent changed");
  if retained_mount_source{
   ensure!(security::private_dir_identity(target.parent().context("mount source parent")?)?==parent_id,"mounted source parent private authority changed");
   if let Some(admission)=replacement{journal.verify_replacement_target(root,relative,admission)?;}
  }
  // Only the exact stage name registry mutex and actual parent leases while
  // creating the private inode; release both before waiting on any body I/O.
  let registration_key=key(&path)?;
  let mut active=ACTIVE.lock().unwrap_or_else(|e|e.into_inner());
  ensure!(!active.contains_key(&registration_key),"ingress stage name collision");
  let stage=match if retained_mount_source{security::create_private_final_stage_io(&path)}else{security::open_move_io(&path,true)}{Ok(s)=>s,Err(e)=>{drop(active);drop(parents);let _=journal.cancel_uncreated(&op,&stage_rel);return Err(e)}};
  let receipt=match journal.capture_created(&stage_rel,&path,&stage,&parents){Ok(r)=>r,Err(e)=>{let _=security::delete_locked(&stage);return Err(e)}};
  let native_id=receipt.native().to_owned();
  active.insert(registration_key.clone(),native_id.clone());drop(active);drop(parents);
  let registration=ActiveRegistration(registration_key);
  if let Err(e)=journal.created(&op,&receipt){
   // No successful native publication has been dispatched. Cleanup solely
   // the actual held stage; uncertain metadata keeps its existing row.
   let _=security::delete_locked(&stage);drop(stage);drop(registration);return Err(e)
  }
  Ok(Self{stage:Some(stage),journal,op,path,target,parent_id,native_id,registration,seen:0,hash:blake3::Hasher::new(),sealed:false,dispatched:false,retained_mount_source,replacement_source:replacement.is_some()})
 }
 fn stage(&self)->Result<&Exclusive>{self.stage.as_ref().context("local ingress stage unavailable")}
 pub async fn append(&mut self,mut b:&[u8],expected:Option<u64>)->Result<()>{
  ensure!(!self.sealed,"local ingress already sealed");ensure!(self.seen.checked_add(b.len()as u64).is_some_and(|end|expected.is_none_or(|n|end<=n)),"local ingress exceeds declared length");
  let writer=self.stage()?.writer();while !b.is_empty(){let amount=b.len().min(CHUNK);let n=writer.write_at(self.seen,b[..amount].to_vec()).await?;ensure!(n>0&&n<=amount,"local ingress write count");self.hash.update(&b[..n]);self.seen+=n as u64;b=&b[n..];}Ok(())
 }
 fn verify_sealed_source(&self)->Result<()>{
  ensure!(self.sealed&&!self.dispatched&&self.stage()?.metadata()?.len()==self.seen
   &&cloudsync_store::remote_store::direct_local_file_id(self.stage()?)?==self.native_id,"sealed ingress source identity changed");
  if self.retained_mount_source{security::private_file_locked(self.stage()?)?;}
  security::locked_path_matches(self.stage()?,&self.path)
 }
 /// Consume the bounded encoded producer into this exact fresh native
 /// final candidate. Synchronous on the existing storage worker, not on
 /// the HTTP network thread. No intermediate wire file or retry spool.
 /// A one-shot encoder feeds its final representation directly into the
 /// owned destination inode. The wire digest is measured as each write is
 /// accepted; seal() still independently verifies the actual native stage.
 pub fn append_encoded(&mut self,encode:impl FnOnce(&mut dyn std::io::Write)->Result<u64>)->Result<u64>{
  use std::io::Write;
  ensure!(!self.sealed&&self.seen==0&&!self.dispatched&&!self.retained_mount_source&&!self.replacement_source,"fresh encoded ingress stage unavailable");
  struct Sink<'a>{writer:cloudsync_transfer_io::file::Writer,hash:&'a mut blake3::Hasher,seen:&'a mut u64}
  impl Write for Sink<'_>{
   fn write(&mut self,b:&[u8])->std::io::Result<usize>{
    // Bound the measured count before accepting any bytes.
    self.seen.checked_add(b.len() as u64).ok_or_else(||std::io::Error::other("encoded ingress extent overflow"))?;
    let n=self.writer.write(b)?;
    self.hash.update(&b[..n]);*self.seen+=n as u64;Ok(n)
   }
   fn flush(&mut self)->std::io::Result<()>{self.writer.flush()}
  }
  let writer=self.stage()?.writer();
  let mut sink=Sink{writer,hash:&mut self.hash,seen:&mut self.seen};
  let written=encode(&mut sink)?;sink.flush()?;drop(sink);
  ensure!(written==self.seen,"encoder reported a different wire extent");Ok(written)
 }
 fn append_reader(&mut self,reader:&mut dyn std::io::Read,len:u64)->Result<()>{
  use std::io::Write;
  ensure!(!self.sealed&&self.seen==0,"ingress final wire candidate not fresh");
  let mut writer=self.stage()?.writer();let mut buf=[0u8;CHUNK];let mut remaining=len;
  while remaining>0{
   let count=remaining.min(buf.len() as u64)as usize;
   let n=reader.read(&mut buf[..count])?;
   ensure!(n>0&&n<=count,"ingress encoded producer short");
   writer.write_all(&buf[..n])?;self.hash.update(&buf[..n]);self.seen+=n as u64;remaining-=n as u64;
  }
  let mut eof=[0u8;1];ensure!(reader.read(&mut eof)?==0,"ingress encoded producer exceeds exact extent");
  writer.flush()?;Ok(())
 }
 /// Actual sealed HTTP logical source already is the first owned ingress
 /// inode. A compression no-op publishes THIS inode, while a real transform
 /// streams once into the one separately journal-owned final wire inode.
 /// A final unknown outcome retains original sealed logical source until
 /// the exact successor becomes terminal; neither payload is copied again.
 fn plan_held_wire(&self,logical_path:&str,transforms:&cloudsync_base::storage_transforms::WorkspaceTransforms)->Result<Option<wps365_sdk::transform::StreamingUploadPlan>>{
  self.verify_sealed_source()?;
  let logical_b3=self.hash.finalize().to_hex().to_string();
  let path=self.path.clone();let native=self.native_id.clone();let len=self.seen;
  let source=self.stage()?.checked_read_lease(move|file|{
   let checked=(||->Result<()>{ensure!(file.metadata()?.len()==len&&cloudsync_store::remote_store::direct_local_file_id(file)?==native,"held ingress source extent or identity differs");
    security::locked_path_matches(file,&path)})();
   checked.map_err(std::io::Error::other)
  });
  let plan=transforms.plan_held_ingress_for_path(logical_path,len,&logical_b3,move|offset|{
   ensure!(offset<=len,"held ingress positional read outside sealed extent");
   Ok(Box::new(source.reader_at(offset)?))
  })?;
  self.verify_sealed_source()?;Ok(plan)
 }
 pub(crate) fn plan_replacement_wire(&self,logical_path:&str,transforms:&cloudsync_base::storage_transforms::WorkspaceTransforms)->Result<Option<wps365_sdk::transform::StreamingUploadPlan>>{
  ensure!(self.replacement_source,"ordinary fresh ingress is not an existing-target source");
  self.plan_held_wire(logical_path,transforms)
 }
 pub fn publish_transformed_new(self,root:&Path,relative:&str,logical_path:&str,transforms:&cloudsync_base::storage_transforms::WorkspaceTransforms,
  revalidate:impl FnOnce()->Result<()>)->Result<cloudsync_store::remote_store::Stat>{
  ensure!(!self.replacement_source,"existing mounted source requires native replacement actor");
  let plan=self.plan_held_wire(logical_path,transforms)?;
  let Some(plan)=plan else{revalidate()?;return self.publish_new(root,relative)};
  let wire_len=plan.wire_len();
  // Transfer the one active target reservation only after actual adaptive
  // plan selected a transform. A no-op never allocates a second inode.
  let mut final_stage=Self::begin_inner(root,relative,self.journal.clone(),Some(&self),false,None)?;
  let mut reader=plan.start()?;final_stage.append_reader(&mut *reader,wire_len)?;drop(reader);
  self.verify_sealed_source()?;
  let final_stage=final_stage.seal(Some(wire_len))?;
  revalidate()?;
  final_stage.publish_new(root,relative)
 }
 /// For actual O_TRUNC replacement, consume the verified new logical source
 /// through the common adaptive plan directly into the existing native
 /// replacement actor's sole final-wire stage. No old logical source decode,
 /// wire intermediate, or generic Store.publish copy is introduced.
 pub(crate) fn prepare_replacement_wire<R:serde::Serialize+serde::de::DeserializeOwned+PartialEq>(
  self,logical_path:&str,transforms:&cloudsync_base::storage_transforms::WorkspaceTransforms,
  reservation:&cloudsync_base::native_replacement::NativeReplacementReservation<R>,
  admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission,
  journal:&mut cloudsync_base::native_replacement_journal::ReplacementJournal,
  owner:&dyn Fn()->Result<()>)->Result<PreparedMountedWire>{
  use std::io::Write;
  ensure!(self.replacement_source&&reservation.op()==admission.op(),"mounted replacement actor differs");
  self.verify_sealed_source()?;
  let logical_b3=self.hash.finalize().to_hex().to_string();
  self.journal.require_replacement_source_binding(&self.op,&self.native_id,self.seen,&logical_b3,admission)?;
  let plan=self.plan_replacement_wire(logical_path,transforms)?;
  let Some(plan)=plan else{
   // Do not copy this whole raw source to another final stage. A separately
   // qualified native ownership handoff must promote the same original inode.
   return Ok(PreparedMountedWire::PromoteOriginal(self))
  };
  let wire_len=plan.wire_len();let codec=plan.codec().to_owned();
  let (candidate,bound,path)=reservation.create_candidate(journal,owner)?;
  let wire_native=cloudsync_store::remote_store::direct_local_file_id(&candidate)?;
  let quarantine=reservation.bound_quarantine_path(&path)?;
  self.journal.bind_mounted_replacement_candidate(&self.op,&self.native_id,admission,&path,&quarantine,&wire_native)?;
  let mut reader=plan.start()?;let mut writer=candidate.writer();
  let measured=cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut writer,wire_len)?;
  ensure!(measured.size==wire_len,"mounted replacement wire extent differs");
  writer.flush()?;drop(writer);drop(reader);cloudsync_transfer_io::file::sync(&candidate)?;
  self.verify_sealed_source()?;
  let intent=reservation.seal_candidate(journal,&bound,&candidate,&measured.digest,wire_len,owner)?;
  ensure!(cloudsync_store::remote_store::direct_local_file_id(&candidate)?==wire_native,"mounted prepared candidate identity changed");
  self.journal.bind_mounted_replacement_prepared(&self.op,&self.native_id,admission,&wire_native,wire_len,&measured.digest,&codec)?;
  drop(candidate);
  Ok(PreparedMountedWire::Wire{source:self,intent,codec,wire:measured,wire_native})
 }

 /// Stage content verification occurs before the short parent leases; only
 /// native handle rename and exact postconditions happen under those leases.
 /// Caller has independently checked that its publication rule still allows
 /// the new logical object. Native no-clobber is authoritative for collisions.
 pub fn seal(mut self,expected:Option<u64>)->Result<Self>{
  ensure!(expected.is_none_or(|n|n==self.seen),"local ingress body incomplete");
  cloudsync_transfer_io::file::sync(self.stage()?)?;
  let digest=self.hash.finalize().to_hex().to_string();
  let actual=cloudsync_base::ordinary_file::copy_checked(&mut self.stage()?.reader(),&mut std::io::sink(),self.seen)?;
  ensure!(actual.size==self.seen&&actual.digest==digest&&cloudsync_store::remote_store::direct_local_file_id(self.stage()?)?==self.native_id,"local ingress stage proof differs");
  self.journal.seal(&self.op,&self.native_id,self.seen,&digest)?;self.sealed=true;Ok(self)
 }
 fn handle_known_unpublished_rejection(&mut self,digest:&str){
  let result=if self.retained_mount_source{
   self.journal.disarm_retained_known_unpublished(&self.op,&self.native_id,self.seen,digest)
  }else{
   self.journal.arm_cleanup_known_unpublished(&self.op,&self.native_id,true)
  };
  if result.is_ok(){self.dispatched=false;}
 }
 /// An already authenticated bounded immutable record has been decoded
 /// by the shared reader. Write it once into its single final native stage;
 /// independent disk B3/extent proof is still required. No second complete
 /// copy or redundant in-memory hashing on this operation-specific route.
 pub fn publish_verified_member(mut self,root:&Path,relative:&str,bytes:&[u8],expected_b3:&str,fence:impl FnOnce()->Result<()>)->Result<cloudsync_store::remote_store::Stat>{
  use std::io::Write;
  ensure!(!self.sealed&&self.seen==0&&!self.retained_mount_source&&!self.replacement_source&&bytes.len()<=cloudsync_formats::immutable_pack::MAX_RECORD&&cloudsync_base::model::valid_hash(expected_b3),"verified fresh ingress member invalid");
  self.stage()?.writer().write_all(bytes)?;
  self.seen=bytes.len() as u64;
  cloudsync_transfer_io::file::sync(self.stage()?)?;
  let actual=cloudsync_base::ordinary_file::copy_checked(&mut self.stage()?.reader(),&mut std::io::sink(),self.seen)?;
  ensure!(actual.size==self.seen&&actual.digest==expected_b3&&cloudsync_store::remote_store::direct_local_file_id(self.stage()?)?==self.native_id,"verified ingress member disk proof differs");
  self.journal.seal(&self.op,&self.native_id,self.seen,expected_b3)?;self.sealed=true;
  fence()?;
  self.publish_new_with_digest(root,relative,expected_b3)
 }
 pub fn publish_new(self,root:&Path,relative:&str)->Result<cloudsync_store::remote_store::Stat>{
  let digest=self.hash.finalize().to_hex().to_string();
  self.publish_new_with_digest(root,relative,&digest)
 }
 fn publish_new_with_digest(mut self,root:&Path,relative:&str,digest:&str)->Result<cloudsync_store::remote_store::Stat>{
  ensure!(!self.replacement_source,"existing mounted source requires native replacement actor; never fresh publish");
  ensure!(self.sealed&&self.stage()?.metadata()?.len()==self.seen&&cloudsync_store::remote_store::direct_local_file_id(self.stage()?)?==self.native_id,"local ingress not sealed or native identity changed");
  if self.retained_mount_source{
   security::private_file_locked(self.stage()?)?;
   ensure!(security::private_dir_identity(self.target.parent().context("mounted publication parent")?)?==self.parent_id,"mounted publication private parent changed");
  }
  self.journal.arm(&self.op,&self.native_id,self.seen,digest)?;
  self.dispatched=true;
  // No journal wait under parent leases. A positive pre-dispatch rejection
  // may return this held unpublished stage to exact owned cleanup.
  let qualified=(||->Result<_>{let(target,parents)=cloudsync_store::remote_store::direct_local_path_lease(root,relative)?.context("local ingress commit parent absent")?;
   ensure!(target==self.target&&cloudsync_base::model::ordinary_handle_identity(parents.last().context("local ingress commit parent")?,true)?==self.parent_id,"local ingress destination parent changed");
   security::locked_path_matches(self.stage()?,&self.path)?;
   if self.retained_mount_source{
    ensure!(security::private_dir_identity(target.parent().context("mounted publication parent")?)?==self.parent_id,"mounted publication private parent changed");
   }
   ensure!(target.symlink_metadata().is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"local ingress target occupied or unknown");Ok((target,parents))})();
  let(target,parents)=match qualified{Ok(v)=>v,Err(e)=>{self.handle_known_unpublished_rejection(digest);return Err(e)}};
  if let Err(e)=security::rename_locked(self.stage()?,&target){
   drop(parents);
   if matches!(e.downcast_ref::<security::LockedRenameIssue>(),Some(security::LockedRenameIssue::BeforeCall|security::LockedRenameIssue::SystemCallRejected)){self.handle_known_unpublished_rejection(digest);}
   return Err(e)
  }
  ensure!(cloudsync_store::remote_store::direct_local_file_id(self.stage()?)?==self.native_id,"local ingress final native identity differs");
  cloudsync_base::model::sync_dir(target.parent().context("local ingress sync parent")?)?;
  let m=self.stage()?.metadata()?;ensure!(m.len()==self.seen,"local ingress final size differs");drop(parents);
  self.journal.commit(&self.op,&self.native_id,self.seen,digest)?;
  let modified=m.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
  Ok(cloudsync_store::remote_store::Stat{file:true,size:self.seen,modified})
 }
}

/// A sealed logical source stays native-held until the actual replacement
/// receipt is durably projected. No-op has no additional wire candidate.
pub(crate) enum PreparedMountedWire{
 PromoteOriginal(LocalIngress),
 Wire{source:LocalIngress,intent:cloudsync_base::native_replacement::NativeReplacementIntent,codec:String,wire:cloudsync_base::ordinary_file::Identity,wire_native:String},
}

/// Actual native actor event, while the original new logical source remains
/// held. Raw source disposition is forbidden until its separate exact state
/// projection settles against this receipt.
pub(crate) struct CommittedMountedWire{
 source:LocalIngress,
 intent:cloudsync_base::native_replacement::NativeReplacementIntent,
 receipt:cloudsync_base::native_replacement::NativeReplacementReceipt,
 actual:cloudsync_base::native_replacement::NativeStandaloneWireReceipt,
 codec:String,
}
impl PreparedMountedWire{
 pub(crate) fn commit_wire(self,journal:&mut cloudsync_base::native_replacement_journal::ReplacementJournal,
  proof:&cloudsync_base::native_replacement::NativeStandaloneControlProof,owner:&dyn Fn()->Result<()>)->Result<CommittedMountedWire>{
  let Self::Wire{source,intent,codec,wire,wire_native}=self else{anyhow::bail!("raw/no-op mounted replacement must use exact native source handoff")};
  intent.require_standalone_control(proof)?;source.verify_sealed_source()?;
  source.journal.require_mounted_replacement_prepared(&source.op,&source.native_id,&wire_native,wire.size,&wire.digest,&codec)?;
  let positive=intent.recover(journal,owner,&mut |_|Ok(()))?;
  let (actual,receipt)=intent.standalone_committed_wire_receipt(journal,proof)?;
  ensure!(receipt==positive&&actual.wire_len()==wire.size&&actual.wire_b3()==wire.digest&&actual.wire_native()==wire_native,"mounted native terminal wire receipt differs");
  Ok(CommittedMountedWire{source,intent,receipt,actual,codec})
 }
}

impl CommittedMountedWire{
 /// Native event first, same authoritative state.db current logical/stored
 /// projection second, exact journal Projected CAS last. Only then does
 /// Drop qualify the distinct retained logical source for native disposal.
 pub(crate) fn project(self,prior:&crate::local_ingress_journal::MountedPublishedBasis,
  journal:&mut cloudsync_base::native_replacement_journal::ReplacementJournal,
  proof:&cloudsync_base::native_replacement::NativeStandaloneControlProof)->Result<cloudsync_base::native_replacement::NativeStandaloneWireReceipt>{
  self.intent.require_standalone_control(proof)?;self.source.verify_sealed_source()?;
  let digest=self.source.hash.finalize().to_hex().to_string();
  let projection=self.source.journal.project_mounted_replacement(&self.source.op,&self.source.native_id,self.source.seen,&digest,prior,&self.actual,&self.codec)?;
  let record=journal.load::<cloudsync_base::native_replacement::NativeReplacementIntent,cloudsync_base::native_replacement::NativeReplacementReceipt>(self.actual.op(),self.actual.target())?;
  ensure!(record.intent==self.intent&&record.receipt.as_ref()==Some(&self.receipt),"mounted native receipt changed before projection");
  if record.phase==cloudsync_base::native_replacement_journal::Phase::Projected{
   ensure!(record.projection.as_deref()==Some(&projection),"mounted native projection differs");
  }else{
   ensure!(record.phase==cloudsync_base::native_replacement_journal::Phase::Committed,"mounted native event no longer committed");
   journal.projected(self.actual.op(),&self.receipt,&projection)?;
  }
  Ok(self.actual)
 }
}

/// Fresh native mounted write session. It owns the same LocalIngress inode
/// and reservation as sequential HTTP ingress, but writes may be acknowledged
/// to another process before publication; the journal must retain this source.
/// No filesystem pathname is exposed as a write capability.
pub struct RandomLocalIngress{inner:LocalIngress}
impl RandomLocalIngress{
 pub fn begin(root:&Path,relative:&str,journal:Arc<RawJournal>)->Result<Self>{
  Ok(Self{inner:LocalIngress::begin_inner(root,relative,journal,None,true,None)?})
 }
 /// O_TRUNC existing target only. The complete NEW logical source starts
 /// empty, and the actual old wire inode remains untouched in its namespace.
 /// No prior logical body is read/decoded/copied during this admission.
 pub(crate) fn begin_replacement(root:&Path,relative:&str,journal:Arc<RawJournal>,admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission)->Result<Self>{
  Ok(Self{inner:LocalIngress::begin_inner(root,relative,journal,None,true,Some(admission))?})
 }
 pub fn resume(root:&Path,relative:&str,journal:Arc<RawJournal>,op:&str)->Result<Self>{
  let saved=journal.resume_retained_mounted_source(root,relative,op)?;
  ensure!(saved.sealed.is_none(),"mutable mounted resume unexpectedly sealed");
  Self::from_saved(journal,op,saved)
 }
 fn from_saved(journal:Arc<RawJournal>,op:&str,saved:crate::local_ingress_journal::ResumedMountSource)->Result<Self>{
  let registration_key=key(&saved.path)?;
  let mut active=ACTIVE.lock().unwrap_or_else(|e|e.into_inner());
  ensure!(!active.contains_key(&registration_key),"mounted retained source already active");
  active.insert(registration_key.clone(),saved.native.clone());drop(active);
  let registration=ActiveRegistration(registration_key);
  Ok(Self{inner:LocalIngress{stage:Some(saved.stage),journal,op:op.to_owned(),path:saved.path,
   target:saved.target,parent_id:saved.parent_id,native_id:saved.native,registration,
   seen:0,hash:blake3::Hasher::new(),sealed:false,dispatched:false,retained_mount_source:true,replacement_source:false}})
 }
 /// The opaque ID names the durable scope-bound existing intent, not a path.
 pub fn session_id(&self)->&str{&self.inner.op}
 pub fn len(&self)->Result<u64>{Ok(self.inner.stage()?.metadata()?.len())}
 /// Caller confines these requests to a serialized authenticated write session.
 /// The native moving/ownership handle denies external writes; no second file
 /// or change journal payload is allocated for overwriting a range.
 pub fn write_at(&mut self,offset:u64,bytes:&[u8])->Result<()>{
  use std::io::Write;
  ensure!(offset.checked_add(bytes.len()as u64).is_some_and(|end|end<=i64::MAX as u64),"mounted write extent invalid");
  if bytes.is_empty(){return Ok(())}
  self.inner.stage()?.writer_at(offset).write_all(bytes)?;Ok(())
 }
 pub fn read_at(&self,offset:u64,output:&mut [u8])->Result<usize>{
  use std::io::Read;
  ensure!(offset<=i64::MAX as u64,"mounted read offset invalid");
  let size=self.len()?;
  if offset>=size{return Ok(0)}
  let count=(size-offset).min(output.len()as u64)as usize;
  self.inner.stage()?.reader_at(offset).read_exact(&mut output[..count])?;
  Ok(count)
 }
 pub fn truncate(&mut self,len:u64)->Result<()>{
  ensure!(len<=i64::MAX as u64,"mounted truncate extent invalid");
  // No asynchronous operation is outstanding while this serialized owner
  // adjusts the already-held inode's EOF. The application sees ordinary holes.
  self.inner.stage()?.set_len(len)?;Ok(())
 }
 pub fn sync(&self)->Result<()>{
  cloudsync_transfer_io::file::sync(self.inner.stage()?)?;Ok(())
 }
 /// Random writes invalidate any incremental append-order digest. At commit,
 /// read the held final logical extent once, independent of request ordering.
 /// This is verification only, not a logical copy. The existing transform
 /// plan can then use the same verified inode via its positional read lease.
 fn exact_logical_hash(&self,expected:u64)->Result<blake3::Hasher>{
  use std::io::Read;
  self.sync()?;ensure!(self.len()?==expected,"mounted source extent changed");
  let mut reader=self.inner.stage()?.reader();let mut hash=blake3::Hasher::new();let mut buf=[0u8;CHUNK];let mut rem=expected;
  while rem>0{let need=rem.min(buf.len()as u64)as usize;let n=reader.read(&mut buf[..need])?;ensure!(n>0&&n<=need,"mounted source short");hash.update(&buf[..n]);rem-=n as u64;}
  let mut eof=[0u8;1];ensure!(reader.read(&mut eof)?==0,"mounted source exceeds sealed extent");drop(reader);
  ensure!(self.len()?==expected&&cloudsync_store::remote_store::direct_local_file_id(self.inner.stage()?)?==self.inner.native_id,"mounted source identity changed");
  security::private_file_locked(self.inner.stage()?)?;security::locked_path_matches(self.inner.stage()?,&self.inner.path)?;Ok(hash)
 }
 pub fn seal(mut self,expected:u64)->Result<LocalIngress>{
  let hash=self.exact_logical_hash(expected)?;
  self.inner.journal.seal(&self.inner.op,&self.inner.native_id,expected,&hash.finalize().to_hex().to_string())?;
  self.inner.seen=expected;self.inner.hash=hash;self.inner.sealed=true;Ok(self.inner)
 }
 pub fn resume_sealed(root:&Path,relative:&str,journal:Arc<RawJournal>,op:&str,expected:u64)->Result<LocalIngress>{
  let mut saved=journal.resume_retained_sealed_source(root,relative,op)?;
  let (len,digest,abandoned)=saved.sealed.take().context("sealed mounted receipt missing")?;
  ensure!(len==expected,"mounted retry expected extent differs");
  let mut session=Self::from_saved(journal,op,saved)?;
  let hash=session.exact_logical_hash(len)?;
  ensure!(hash.finalize().to_hex().as_str()==digest,"mounted retry sealed content differs");
  if let Some(abandoned)=abandoned{session.inner.journal.reset_retained_abandoned_successor(op,&session.inner.native_id,len,&digest,&abandoned)?;}
  session.inner.seen=len;session.inner.hash=hash;session.inner.sealed=true;Ok(session.inner)
 }
}

impl Drop for LocalIngress{fn drop(&mut self){
 if !self.dispatched{if let Some(stage)=self.stage.take(){
  let cleanup=if self.replacement_source{self.journal.arm_projected_replacement_source_cleanup(&self.op,&self.native_id)}else{self.journal.arm_cleanup_known_unpublished(&self.op,&self.native_id,false)};
  if cleanup.is_ok(){
   if security::delete_locked(&stage).is_ok(){drop(stage);if self.path.symlink_metadata().is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){let _=self.journal.cleanup_done(&self.op,&self.native_id);}}
   else{eprintln!("owned local ingress stage retained after cleanup failure");}
  }
 }}let _=&self.registration;
}}

/// Scope-bound existing-file raw O_TRUNC replacement actor.
/// Directly writes the new body into the target-parent final native candidate
/// (`NativeBoundCandidate`) without creating a separate logical or wire copy.
/// Never auto-deletes the candidate on drop; explicit resume or recovery owns it.
pub struct OwnedMountedReplacementSession{
 session_op:String,
 target:String,
 prior:crate::local_ingress_journal::MountedPublishedBasis,
 reservation:cloudsync_base::native_replacement::NativeReplacementReservation<crate::local_ingress_journal::MountedPublishedBasis>,
 bound:cloudsync_base::native_replacement::NativeBoundCandidate,
 candidate:Option<Exclusive>,
 _registration:ActiveRegistration,
 journal:Arc<RawJournal>,
 state_dir:PathBuf,
 scope:String,
}
impl OwnedMountedReplacementSession{
 pub fn begin(owner:&crate::processor_family_gate::StandaloneLocalProcessorOwner,
  config:&cloudsync_store::remote_store::Config,journal:Arc<RawJournal>,
  logical:&str,target:&str,recipe:&str,
  transforms:Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>)->Result<Self>{
  owner.verify_current(config,owner.prefix())?;
  ensure!(transforms.is_none(),"owned raw replacement unavailable with active transforms");
  let expected_recipe=cloudsync_base::storage_transforms::WorkspaceTransforms::mounted_source_recipe_v2(None,logical,target)?;
  ensure!(recipe==expected_recipe,"owned raw replacement recipe v2 differs");
  let prior=journal.committed_mounted_basis(target,logical)?;
  ensure!(prior.recipe()==recipe&&prior.logical_len()==prior.wire_len()&&prior.logical_b3()==prior.wire_b3(),
   "mounted prior basis is not an unchanged raw plain generation");
  let old_entry=prior.observe_old_entry(owner.root(),target)?;
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(config,owner.prefix());
  let scope=owner.ingress_scope()?;
  let session_op=cloudsync_base::model::new_id();
  let replace_op=blake3::hash(format!("mounted-raw-replace:{scope}:{session_op}:{target}").as_bytes()).to_hex().to_string();
  let history_id=cloudsync_base::model::new_id();
  let reservation=cloudsync_base::native_replacement::NativeReplacementReservation::capture_standalone_exact_old(
   owner.root(),&scope,&replace_op,target,&history_id,&old_entry,prior.wire_native(),prior.clone(),&proof,&authority)?;
  let mut native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(
   cloudsync_workspace_state::open_existing(owner.state())?,&scope)?;
  reservation.reserve_name(&mut native_journal)?;
  let admission=reservation.standalone_source_admission(&proof,prior.wire_native())?;
  let (candidate,bound,stage_path)=reservation.create_candidate(&mut native_journal,&authority)?;
  ensure!(candidate.metadata()?.len()==0,"mounted raw replacement candidate must start empty");
  let quarantine_path=reservation.bound_quarantine_path(&stage_path)?;
  let stage_rel=stage_path.strip_prefix(owner.root())?.to_str().context("mounted raw stage not Unicode")?.replace(std::path::MAIN_SEPARATOR,"/");
  let (leased_stage,parents)=cloudsync_store::remote_store::direct_local_path_lease(owner.root(),&stage_rel)?.context("mounted raw stage parent absent")?;
  ensure!(leased_stage==stage_path,"mounted raw stage locator differs");
  let parent_id=cloudsync_base::model::ordinary_handle_identity(parents.last().context("mounted raw parent absent")?,true)?;
  if let Err(err)=journal.register_mounted_raw_replacement(owner.root(),&session_op,logical,recipe,&prior,&admission,
   &stage_path,&quarantine_path,&candidate,&parents,&parent_id,bound.physical(),bound.private_acl()){
   drop(parents);drop(candidate);
   let _=reservation.discard_bound_unpublished(&mut native_journal,bound.physical(),bound.private_acl(),&authority);
   return Err(err)
  }
  drop(parents);
  let registration_key=key(&stage_path)?;
  let mut active=ACTIVE.lock().unwrap_or_else(|e|e.into_inner());
  ensure!(!active.contains_key(&registration_key),"mounted raw replacement stage already active");
  active.insert(registration_key.clone(),bound.physical().to_owned());drop(active);
  Ok(Self{session_op,target:target.to_owned(),prior,reservation,bound,candidate:Some(candidate),
   _registration:ActiveRegistration(registration_key),journal,state_dir:owner.state().to_owned(),scope})
 }
 pub fn resume(owner:&crate::processor_family_gate::StandaloneLocalProcessorOwner,
  config:&cloudsync_store::remote_store::Config,journal:Arc<RawJournal>,
  logical:&str,target:&str,recipe:&str,session_op:&str)->Result<Self>{
  owner.verify_current(config,owner.prefix())?;
  let rec=journal.load_mounted_raw_replacement(target,logical,session_op)?;
  ensure!(rec.recipe==recipe&&rec.phase==1,"mounted raw replacement not durably writable");
  let scope=owner.ingress_scope()?;
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(config,owner.prefix());
  let native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(
   cloudsync_workspace_state::open_existing(owner.state())?,&scope)?;
  let (reservation,saved_bound,phase)=native_journal.inspect_candidate::<
   cloudsync_base::native_replacement::NativeReplacementReservation<crate::local_ingress_journal::MountedPublishedBasis>,
   cloudsync_base::native_replacement::NativeBoundCandidate>(&rec.replacement_op,target)?;
  ensure!(phase==-1,"mounted raw replacement native candidate not writable");
  reservation.require_standalone_control(&proof)?;
  let prior=reservation.remote_basis().clone();
  ensure!(prior.op()==rec.prior_op&&prior.wire_native()==rec.prior_native,"mounted raw replacement prior basis differs");
  let saved_bound=saved_bound.context("mounted raw replacement bound candidate missing")?;
  ensure!(saved_bound.matches_bound_identity(&rec.candidate_native,&rec.candidate_acl),"mounted raw replacement candidate binding differs");
  let (candidate,bound,stage_path)=reservation.open_bound_candidate(&native_journal,&authority)?;
  ensure!(bound==saved_bound,"mounted raw replacement reopened candidate differs");
  let registration_key=key(&stage_path)?;
  let mut active=ACTIVE.lock().unwrap_or_else(|e|e.into_inner());
  ensure!(!active.contains_key(&registration_key),"mounted raw replacement stage already active");
  active.insert(registration_key.clone(),bound.physical().to_owned());drop(active);
  Ok(Self{session_op:session_op.to_owned(),target:target.to_owned(),prior,reservation,bound,candidate:Some(candidate),
   _registration:ActiveRegistration(registration_key),journal,state_dir:owner.state().to_owned(),scope})
 }
 fn candidate(&self)->Result<&Exclusive>{self.candidate.as_ref().context("mounted raw replacement candidate unavailable")}
 pub fn session_id(&self)->&str{&self.session_op}
 pub fn len(&self)->Result<u64>{Ok(self.candidate()?.metadata()?.len())}
 pub fn write_at(&mut self,offset:u64,bytes:&[u8])->Result<()>{
  use std::io::Write;
  ensure!(offset.checked_add(bytes.len()as u64).is_some_and(|end|end<=i64::MAX as u64),"mounted raw replacement write extent invalid");
  if bytes.is_empty(){return Ok(())}
  self.candidate()?.writer_at(offset).write_all(bytes)?;Ok(())
 }
 pub fn read_at(&self,offset:u64,output:&mut [u8])->Result<usize>{
  use std::io::Read;
  ensure!(offset<=i64::MAX as u64,"mounted raw replacement read offset invalid");
  let size=self.len()?;
  if offset>=size{return Ok(0)}
  let count=(size-offset).min(output.len()as u64)as usize;
  self.candidate()?.reader_at(offset).read_exact(&mut output[..count])?;
  Ok(count)
 }
 pub fn truncate(&mut self,len:u64)->Result<()>{
  ensure!(len<=i64::MAX as u64,"mounted raw replacement truncate extent invalid");
  self.candidate()?.set_len(len)?;Ok(())
 }
 pub fn sync(&self)->Result<()>{
  cloudsync_transfer_io::file::sync(self.candidate()?)?;Ok(())
 }
 /// Seal once (measuring the held candidate BLAKE3 in a single pass), commit
 /// via the shared NativeReplacementIntent state machine (with share-all +
 /// NTFS USN witness + brief rename fence), project raw same-inode current
 /// basis, and mark native journal Projected.
 pub fn commit(mut self,owner:&crate::processor_family_gate::StandaloneLocalProcessorOwner,
  config:&cloudsync_store::remote_store::Config,expected_len:u64)->Result<cloudsync_base::native_replacement::NativeStandaloneWireReceipt>{
  owner.verify_current(config,owner.prefix())?;
  self.sync()?;
  ensure!(self.len()?==expected_len,"mounted raw replacement logical extent differs");
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(config,owner.prefix());
  let mut native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(
   cloudsync_workspace_state::open_existing(&self.state_dir)?,&self.scope)?;
  let candidate=self.candidate()?;
  let (intent,measured_b3)=self.reservation.seal_measured_candidate(&mut native_journal,&self.bound,candidate,expected_len,&authority)?;
  let admission=self.reservation.standalone_source_admission(&proof,self.prior.wire_native())?;
  self.journal.seal_mounted_raw_replacement(&self.session_op,self.bound.physical(),admission.op(),admission.reservation_b3(),expected_len,&measured_b3)?;
  drop(self.candidate.take());
  let positive=intent.recover(&mut native_journal,&authority,&mut |_|Ok(()))?;
  let (actual,receipt)=intent.standalone_committed_wire_receipt(&native_journal,&proof)?;
  ensure!(receipt==positive&&actual.wire_native()==self.bound.physical()&&actual.wire_len()==expected_len&&actual.wire_b3()==measured_b3,
   "mounted raw replacement terminal wire receipt differs");
  let projection=self.journal.project_mounted_raw_replacement(&self.session_op,self.bound.physical(),expected_len,&measured_b3,&self.prior,&actual)?;
  native_journal.projected(actual.op(),&receipt,&projection)?;
  Ok(actual)
 }
 /// Complete a previously sealed (`Prepared`, phase 0) raw replacement after
 /// restart, without recreating or recopying the candidate.
 pub fn commit_sealed(owner:&crate::processor_family_gate::StandaloneLocalProcessorOwner,
  config:&cloudsync_store::remote_store::Config,journal:Arc<RawJournal>,
  logical:&str,target:&str,recipe:&str,session_op:&str,expected_len:u64)->Result<cloudsync_base::native_replacement::NativeStandaloneWireReceipt>{
  owner.verify_current(config,owner.prefix())?;
  let rec=journal.load_mounted_raw_replacement(target,logical,session_op)?;
  let (len,b3)=(rec.len.context("sealed raw replacement len missing")?,rec.b3.as_deref().context("sealed raw replacement b3 missing")?);
  ensure!(rec.recipe==recipe&&rec.phase==2&&len==expected_len,"sealed raw replacement binding differs");
  let scope=owner.ingress_scope()?;
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(config,owner.prefix());
  let mut native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(
   cloudsync_workspace_state::open_existing(owner.state())?,&scope)?;
  let (reservation,_,phase)=native_journal.inspect_candidate::<
   cloudsync_base::native_replacement::NativeReplacementReservation<crate::local_ingress_journal::MountedPublishedBasis>,
   cloudsync_base::native_replacement::NativeBoundCandidate>(&rec.replacement_op,target)?;
  ensure!(phase==0,"sealed raw replacement native phase is not Prepared");
  reservation.require_standalone_control(&proof)?;
  let prior=reservation.remote_basis().clone();
  let loaded=native_journal.load::<cloudsync_base::native_replacement::NativeReplacementIntent,cloudsync_base::native_replacement::NativeReplacementReceipt>(&rec.replacement_op,target)?;
  loaded.intent.require_standalone_control(&proof)?;
  let positive=loaded.intent.recover(&mut native_journal,&authority,&mut |_|Ok(()))?;
  let (actual,receipt)=loaded.intent.standalone_committed_wire_receipt(&native_journal,&proof)?;
  ensure!(receipt==positive&&actual.wire_native()==rec.candidate_native&&actual.wire_len()==expected_len&&actual.wire_b3()==b3,
   "sealed raw replacement terminal wire receipt differs");
  let projection=journal.project_mounted_raw_replacement(session_op,&rec.candidate_native,expected_len,b3,&prior,&actual)?;
  native_journal.projected(actual.op(),&receipt,&projection)?;
  Ok(actual)
 }
 /// Idempotently complete projection when native commit already succeeded
 /// (`Committed`, phase 7) before a crash/lost response. Never replays native
 /// rename or mutates any file.
 pub fn complete_projection(owner:&crate::processor_family_gate::StandaloneLocalProcessorOwner,
  config:&cloudsync_store::remote_store::Config,journal:Arc<RawJournal>,
  logical:&str,target:&str,recipe:&str,session_op:&str,expected_len:u64)->Result<cloudsync_base::native_replacement::NativeStandaloneWireReceipt>{
  owner.verify_current(config,owner.prefix())?;
  let rec=journal.load_mounted_raw_replacement(target,logical,session_op)?;
  let (len,b3)=(rec.len.context("committed raw replacement len missing")?,rec.b3.as_deref().context("committed raw replacement b3 missing")?);
  ensure!(rec.recipe==recipe&&matches!(rec.phase,2|4)&&len==expected_len,"committed raw replacement binding differs");
  let scope=owner.ingress_scope()?;
  let proof=owner.replacement_control_proof()?;
  let mut native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(
   cloudsync_workspace_state::open_existing(owner.state())?,&scope)?;
  let (reservation,_,phase)=native_journal.inspect_candidate::<
   cloudsync_base::native_replacement::NativeReplacementReservation<crate::local_ingress_journal::MountedPublishedBasis>,
   cloudsync_base::native_replacement::NativeBoundCandidate>(&rec.replacement_op,target)?;
  ensure!(phase==7||phase==8,"raw replacement native state is not positively committed");
  reservation.require_standalone_control(&proof)?;
  let prior=reservation.remote_basis().clone();
  let loaded=native_journal.load::<cloudsync_base::native_replacement::NativeReplacementIntent,cloudsync_base::native_replacement::NativeReplacementReceipt>(&rec.replacement_op,target)?;
  loaded.intent.require_standalone_control(&proof)?;
  let (actual,receipt)=loaded.intent.standalone_committed_wire_receipt(&native_journal,&proof)?;
  ensure!(actual.wire_native()==rec.candidate_native&&actual.wire_len()==expected_len&&actual.wire_b3()==b3,
   "committed raw replacement receipt differs");
  let projection=journal.project_mounted_raw_replacement(session_op,&rec.candidate_native,expected_len,b3,&prior,&actual)?;
  if loaded.phase==cloudsync_base::native_replacement_journal::Phase::Projected{
   ensure!(loaded.projection.as_deref()==Some(projection.as_str()),"mounted raw replacement projection differs");
  }else{
   native_journal.projected(actual.op(),&receipt,&projection)?;
  }
  Ok(actual)
 }
 /// Provenance check for hiding active target-parent candidates/quarantines
 /// in VFS list/stat/read. Requires durable ReplacementJournal + standalone
 /// control proof + exact native ID + ACL; never hides foreign same-prefix files.
 pub fn recognize_active_candidate(owner:&crate::processor_family_gate::StandaloneLocalProcessorOwner,
  config:&cloudsync_store::remote_store::Config,path:&Path)->Result<bool>{
  if !cloudsync_base::native_replacement::is_target_parent_candidate_name(path){return Ok(false)}
  let scope=owner.ingress_scope()?;
  let Some(native_journal)=cloudsync_base::native_replacement_journal::ReplacementJournal::open_existing_module(
   cloudsync_workspace_state::open_existing(owner.state())?,&scope)? else{return Ok(false)};
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(config,owner.prefix());
  Ok(cloudsync_base::native_replacement::recognize_standalone_target_parent_candidate::<crate::local_ingress_journal::MountedPublishedBasis>(
   &native_journal,owner.root(),path,&proof,&authority)?==cloudsync_base::native_replacement::NativeCandidateProvenance::OwnedActive)
 }
}
#[cfg(test)] mod tests{
 use super::*;
 #[test]
 fn owned_mounted_otrunc_transformed_existing_64m_actual_projection_no_old_copy()->Result<()>{
  let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;let root=base.join("storage");
  security::create_private(&root)?;security::create_private(&root.join("files"))?;
  let config=cloudsync_store::remote_store::Config{backend:"local".into(),processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
   options:std::collections::BTreeMap::from([("root".into(),root.to_string_lossy().into_owned()),("transform_compress".into(),"zstd".into()),
    ("transform_encrypt".into(),"true".into()),("transform_crypt_password".into(),"owned-O_TRUNC-fixture-crypt-key".into())]),credentials:Default::default()};
  let transforms=cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&config.options,&config.credentials)?.context("actual fixture transform absent")?;
  let state=base.join("owned-state");let owner=crate::processor_family_gate::StandaloneLocalProcessorOwner::enroll_vfs(&config,"files",&state)?;
  let scope=owner.ingress_scope()?;let journal=RawJournal::open(&state,&root,"files",&scope)?;
  let target="files/file.bin";let logical="file.bin";
  let recipe=transforms.held_source_recipe_stamp(logical)?;
  let mut initial=RandomLocalIngress::begin(&root,target,journal.clone())?;
  let initial_op=initial.session_id().to_owned();journal.bind_mounted_recipe(target,&initial_op,logical,&recipe)?;
  let old_logical=vec![0x37;1024*1024];let old_logical_b3=blake3::hash(&old_logical).to_hex().to_string();
  initial.write_at(0,&old_logical)?;initial.seal(old_logical.len()as u64)?.publish_transformed_new(&root,target,logical,&transforms,||Ok(()))?;
  let prior=journal.committed_mounted_basis(target,logical)?;
  assert_eq!(prior.logical_b3(),old_logical_b3);assert_eq!(prior.logical_len(),old_logical.len()as u64);
  // Old content is actual previously committed wire. O_TRUNC only uses
  // native metadata and the old stored B3 required by shared replacement.
  let old_entry=prior.observe_old_entry(&root,target)?;
  assert!(old_entry.size<old_logical.len()as u64);
  let old_id=prior.wire_native().to_owned();
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(&config,"files");
  let op=blake3::hash(b"actual transform O_TRUNC existing 64MiB").to_hex().to_string();let history=cloudsync_base::model::new_id();
  let reservation=cloudsync_base::native_replacement::NativeReplacementReservation::capture_standalone_exact_old(&root,&scope,&op,target,&history,&old_entry,
   prior.wire_native(),prior.clone(),&proof,&authority)?;
  let mut native=cloudsync_base::native_replacement_journal::ReplacementJournal::open(cloudsync_workspace_state::open_existing(&state)?,&scope)?;
  reservation.reserve_name(&mut native)?;
  let admission=reservation.standalone_source_admission(&proof,prior.wire_native())?;
  let mut source=RandomLocalIngress::begin_replacement(&root,target,journal.clone(),&admission)?;
  let source_op=source.session_id().to_owned();journal.bind_mounted_recipe(target,&source_op,logical,&recipe)?;
  let source_path=source.inner.path.clone();let source_native=source.inner.native_id.clone();
  assert_eq!(source.len()?,0); // O_TRUNC: never materializes old logical body
  let n=64*1024*1024u64;let mut block=vec![0x55;1024*1024];
  for i in (0..64u64).rev(){block[..8].copy_from_slice(&i.to_le_bytes());source.write_at(i*block.len()as u64,&block)?;}
  source.write_at(17,b"overlap")?;source.write_at(n,b"tail not committed")?;source.truncate(n)?;
  let mut expected=blake3::Hasher::new();
  for i in 0..64u64{block[..8].copy_from_slice(&i.to_le_bytes());if i==0{block[17..24].copy_from_slice(b"overlap");}else{block[17..24].fill(0x55);}expected.update(&block);}
  let expected=expected.finalize().to_hex().to_string();
  let sealed=source.seal(n)?;
  assert_eq!(sealed.hash.finalize().to_hex().as_str(),expected);
  let prepared=sealed.prepare_replacement_wire(logical,&transforms,&reservation,&admission,&mut native,&authority)?;
  let (wire_id,wire_len,wire_b3)=match &prepared{PreparedMountedWire::Wire{codec,wire,wire_native,..}=>{
   assert_eq!(codec,"zstd+crypt");assert!(wire.size<n);(wire_native.clone(),wire.size,wire.digest.clone())
  },_=>anyhow::bail!("actual fixture transform declined unexpectedly")};
  assert_ne!(source_native,wire_id);assert_ne!(old_id,wire_id);
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join(target))?)?,old_id);
  let committed=prepared.commit_wire(&mut native,&proof,&authority)?;
  assert!(source_path.exists()); // distinct source remains until projection
  let event=committed.project(&prior,&mut native,&proof)?;
  assert_eq!(event.wire_native(),wire_id);assert_eq!(event.wire_b3(),wire_b3);assert_eq!(event.wire_len(),wire_len);
  assert!(!source_path.exists());
  let current=journal.committed_mounted_basis(target,logical)?;
  assert_eq!(current.logical_len(),n);assert_eq!(current.logical_b3(),expected);assert_eq!(current.wire_native(),wire_id);
  let file=std::fs::File::open(root.join(target))?;
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,wire_id);
  let actual=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),wire_len)?;
  assert_eq!(actual.digest,wire_b3);
  struct Digest(blake3::Hasher);impl std::io::Write for Digest{
   fn write(&mut self,b:&[u8])->std::io::Result<usize>{self.0.update(b);Ok(b.len())}
   fn flush(&mut self)->std::io::Result<()>{Ok(())}
  }
  let mut output=Digest(blake3::Hasher::new());
  let (len,codec)=cloudsync_base::storage_transforms::decode_any_reader_with_logical_limit(Some(&transforms),logical,None,cloudsync_transfer_io::file::input(&file)?,wire_len,&mut output,Some(n))?;
  assert_eq!((len,codec),(n,"zstd+crypt"));assert_eq!(output.0.finalize().to_hex().as_str(),expected);drop(file);
  let archive=root.join(".cloudsync-direct").join(format!("retired-{history}"));let archived=std::fs::File::open(&archive)?;
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&archived)?,old_id);
  assert_eq!(cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&archived)?,&mut std::io::sink(),old_entry.size)?.digest,old_entry.hash);
  drop(archived);assert_eq!(std::fs::read_dir(root.join("files"))?.count(),1);
  drop(native);drop(journal);let journal=RawJournal::open(&state,&root,"files",&scope)?;
  assert_eq!(journal.committed_mounted_basis(target,logical)?,current);
  assert!(RandomLocalIngress::resume(&root,target,journal,&source_op).is_err());Ok(())
 }

 #[test]
 fn owned_mounted_otrunc_existing_keeps_old_native_wire_and_new_exact_source()->Result<()>{
  let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;let root=base.join("storage");
  security::create_private(&root)?;security::create_private(&root.join("files"))?;
  let config=cloudsync_store::remote_store::Config{backend:"local".into(),processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
   options:std::collections::BTreeMap::from([("root".into(),root.to_string_lossy().into_owned())]),credentials:Default::default()};
  let state=base.join("owned-state");
  let owner=crate::processor_family_gate::StandaloneLocalProcessorOwner::enroll_vfs(&config,"files",&state)?;
  let scope=owner.ingress_scope()?;let journal=RawJournal::open(&state,&root,"files",&scope)?;
  let mut old=RandomLocalIngress::begin(&root,"files/file.bin",journal.clone())?;
  let old_id=old.inner.native_id.clone();let op=old.session_id().to_owned();
  let recipe=blake3::hash(b"fixture plain").to_hex().to_string();
  journal.bind_mounted_recipe("files/file.bin",&op,"file.bin",&recipe)?;
  old.write_at(0,b"exact old wire")?;old.seal(14)?.publish_new(&root,"files/file.bin")?;
  let basis=journal.committed_mounted_basis("files/file.bin","file.bin")?;
  assert_eq!(basis.wire_native(),old_id);assert_eq!(basis.logical_b3(),blake3::hash(b"exact old wire").to_hex().as_str());
  let entry=basis.observe_old_entry(&root,"files/file.bin")?;
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(&config,"files");
  let replace_op=blake3::hash(b"fixture O_TRUNC replacement").to_hex().to_string();
  let reservation=cloudsync_base::native_replacement::NativeReplacementReservation::capture_standalone_exact_old(&root,&scope,&replace_op,"files/file.bin",&cloudsync_base::model::new_id(),
   &entry,basis.wire_native(),&basis,&proof,&authority)?;
  let conn=cloudsync_workspace_state::open_existing(&state)?;
  let mut replacements=cloudsync_base::native_replacement_journal::ReplacementJournal::open(conn,&scope)?;
  reservation.reserve_name(&mut replacements)?;
  let admission=reservation.standalone_source_admission(&proof,basis.wire_native())?;
  let mut new=RandomLocalIngress::begin_replacement(&root,"files/file.bin",journal.clone(),&admission)?;
  assert_eq!(new.len()?,0);assert_eq!(std::fs::read(root.join("files/file.bin"))?,b"exact old wire");
  let new_path=new.inner.path.clone();let new_id=new.inner.native_id.clone();assert_ne!(new_id,old_id);
  new.write_at(5,b"tail")?;new.write_at(0,b"new!!")?;new.truncate(8)?;new.sync()?;
  let sealed=new.seal(8)?;
  assert_eq!(sealed.hash.finalize().to_hex().as_str(),blake3::hash(b"new!!tai").to_hex().as_str());
  assert!(sealed.publish_new(&root,"files/file.bin").is_err()); // fresh primitive cannot adopt existing target
  assert_eq!(std::fs::read(&new_path)?,b"new!!tai");assert_eq!(std::fs::read(root.join("files/file.bin"))?,b"exact old wire");
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join("files/file.bin"))?)?,old_id);
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(&new_path)?)?,new_id);
  Ok(())
 }

 #[test]
 fn retained_mounted_known_prearm_rejection_retries_same_raw_inode_once()->Result<()>{
  let dir=tempfile::tempdir()?;let root=dir.path().canonicalize()?.join("owned");security::create_private(&root)?;let state=tempfile::tempdir()?;
  let scope=blake3::hash(b"owned-mounted-known-prearm").to_hex().to_string();let journal=RawJournal::open(state.path(),&root,"",&scope)?;
  let mut stage=RandomLocalIngress::begin(&root,"file.bin",journal.clone())?;
  stage.write_at(0,b"acknowledged")?;let op=stage.session_id().to_owned();let id=stage.inner.native_id.clone();let path=stage.inner.path.clone();
  let sealed=stage.seal(12)?;std::fs::write(root.join("file.bin"),b"foreign")?;
  assert!(sealed.publish_new(&root,"file.bin").is_err());assert_eq!(std::fs::read(root.join("file.bin"))?,b"foreign");assert_eq!(std::fs::read(&path)?,b"acknowledged");
  drop(journal);let journal=RawJournal::open(state.path(),&root,"",&scope)?;
  assert!(RandomLocalIngress::resume(&root,"file.bin",journal.clone(),&op).is_err());
  assert!(RandomLocalIngress::resume_sealed(&root,"file.bin",journal.clone(),&op,12).is_err());
  std::fs::remove_file(root.join("file.bin"))?; // owned synthetic conflicting leaf only
  let sealed=RandomLocalIngress::resume_sealed(&root,"file.bin",journal.clone(),&op,12)?;
  assert_eq!(sealed.native_id,id);sealed.publish_new(&root,"file.bin")?;
  assert!(!path.exists());assert_eq!(std::fs::read(root.join("file.bin"))?,b"acknowledged");
  assert!(RandomLocalIngress::resume_sealed(&root,"file.bin",journal,&op,12).is_err());Ok(())
 }
 #[test]
 fn retained_mounted_source_rejects_shared_parent_preserves_private_held_acl()->Result<()>{
  let dir=tempfile::tempdir()?;let parent=dir.path().canonicalize()?;let shared=parent.join("shared");security::fixture_inherited_workspace(&shared)?;
  let state=tempfile::tempdir()?;let scope=blake3::hash(b"fixture-private-mount-source").to_hex().to_string();
  let journal=RawJournal::open(state.path(),&shared,"",&scope)?;
  assert!(RandomLocalIngress::begin(&shared,"file.bin",journal.clone()).is_err());
  assert_eq!(std::fs::read_dir(&shared)?.count(),0);
  let private=parent.join("private");security::create_private(&private)?;
  let state2=tempfile::tempdir()?;let journal=RawJournal::open(state2.path(),&private,"",&scope)?;
  let before=security::private_dir_identity(&private)?;
  let mut stage=RandomLocalIngress::begin(&private,"file.bin",journal.clone())?;
  security::private_file_locked(stage.inner.stage()?)?;stage.write_at(0,b"protected payload")?;stage.sync()?;
  let native=stage.inner.native_id.clone();let path=stage.inner.path.clone();let op=stage.session_id().to_owned();drop(stage);drop(journal);
  security::private_file(&path)?;assert_eq!(security::private_dir_identity(&private)?,before);
  let journal=RawJournal::open(state2.path(),&private,"",&scope)?;
  let resumed=RandomLocalIngress::resume(&private,"file.bin",journal,&op)?;resumed.seal(17)?.publish_new(&private,"file.bin")?;
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(private.join("file.bin"))?)?,native);
  security::private_file(&private.join("file.bin"))?;assert_eq!(security::private_dir_identity(&private)?,before);
  Ok(())
 }

 #[test]
 fn real_retained_mounted_resume_exact_owner_stage_and_reject_wrong_target()->Result<()>{
  let dir=tempfile::tempdir()?;let root=dir.path().canonicalize()?.join("owned");security::create_private(&root)?;let state=tempfile::tempdir()?;
  let scope=blake3::hash(b"fixture-mounted-exact-resume").to_hex().to_string();
  let journal=RawJournal::open(state.path(),&root,"",&scope)?;
  let mut stage=RandomLocalIngress::begin(&root,"final.bin",journal.clone())?;
  stage.write_at(4,b"tail")?;stage.sync()?;
  let op=stage.session_id().to_owned();let native=stage.inner.native_id.clone();let path=stage.inner.path.clone();
  assert!(RandomLocalIngress::resume(&root,"final.bin",journal.clone(),&op).is_err());
  drop(stage);drop(journal);
  let journal=RawJournal::open(state.path(),&root,"",&scope)?;
  assert!(RandomLocalIngress::resume(&root,"other.bin",journal.clone(),&op).is_err());
  assert!(RandomLocalIngress::resume(&root,"final.bin",journal.clone(),"unknown").is_err());
  let foreign=RawJournal::open(state.path(),&root,"",&blake3::hash(b"foreign-mount-scope").to_hex().to_string())?;
  assert!(RandomLocalIngress::resume(&root,"final.bin",foreign,&op).is_err());
  let mut stage=RandomLocalIngress::resume(&root,"final.bin",journal.clone(),&op)?;
  assert_eq!(stage.inner.native_id,native);assert_eq!(stage.inner.path,path);
  stage.write_at(0,b"head")?;stage.sync()?;stage.seal(8)?.publish_new(&root,"final.bin")?;
  let final_file=std::fs::File::open(root.join("final.bin"))?;
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&final_file)?,native);
  assert_eq!(std::fs::read(root.join("final.bin"))?,b"headtail");
  assert!(RandomLocalIngress::resume(&root,"final.bin",journal,&op).is_err());
  assert!(!path.exists());Ok(())
 }

 #[test]
 fn real_retained_mounted_random_writes_truncate_promotes_one_64m_inode()->Result<()>{
  let dir=tempfile::tempdir()?;let root=dir.path().canonicalize()?.join("owned");security::create_private(&root)?;let state=tempfile::tempdir()?;
  let journal=RawJournal::open(state.path(),&root,"",&blake3::hash(b"fixture-owned-mounted-random").to_hex().to_string())?;
  let mut stage=RandomLocalIngress::begin(&root,"final.bin",journal.clone())?;
  let native=stage.inner.native_id.clone();let path=stage.inner.path.clone();let session=stage.session_id().to_owned();
  let block=vec![0x71;1024*1024];let n=64*1024*1024u64;
  // Write out of order, overlap an already written range, then truncate an
  // acknowledged extension. The final native inode is the original source.
  for i in (0..64u64).rev(){stage.write_at(i*block.len()as u64,&block)?;}
  stage.write_at(3,b"overwrite")?;stage.write_at(n,b"truncated tail")?;stage.truncate(n)?;stage.sync()?;
  let mut readback=[0;9];assert_eq!(stage.read_at(3,&mut readback)?,9);assert_eq!(&readback,b"overwrite");
  assert_eq!(stage.read_at(n,&mut readback)?,0);assert_eq!(stage.len()?,n);
  assert!(!root.join("final.bin").exists());assert!(path.exists());
  let sealed=stage.seal(n)?;
  let mut expected=blake3::Hasher::new();let mut head=block.clone();head[3..12].copy_from_slice(b"overwrite");expected.update(&head);
  for _ in 1..64{expected.update(&block);}
  assert_eq!(sealed.hash.finalize(),expected.finalize());sealed.publish_new(&root,"final.bin")?;
  assert!(!path.exists());assert_eq!(std::fs::read_dir(&root)?.count(),1);let file=std::fs::File::open(root.join("final.bin"))?;
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,native);
  let actual=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),n)?;
  assert_eq!(actual.digest,expected.finalize().to_hex().as_str());
  let db=cloudsync_workspace_state::open(state.path())?;
  let (phase,id):(i64,String)=db.query_row("SELECT phase,native FROM local_ingress_intent WHERE op=?1 AND retained_mount_source=1",[session],|r|Ok((r.get(0)?,r.get(1)?)))?;
  assert_eq!((phase,id),(4,native));assert_eq!(db.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,1);
  Ok(())
 }

 #[tokio::test]
 async fn real_fresh_local_ingress_single_native_stage_64m()->Result<()>{
  let root=tempfile::tempdir()?;let root=root.path().canonicalize()?;let target=root.join("final.bin");let state=tempfile::tempdir()?;let journal=RawJournal::open(state.path(),&root,"",&blake3::hash(b"fixture-local-root").to_hex().to_string())?;let mut stage=LocalIngress::begin(&root,"final.bin",journal.clone())?;
  let stage_path=stage.path.clone();let id=stage.native_id.clone();assert!(is_active(&stage_path)?);
  let sibling=root.join("unrelated");std::fs::create_dir(&sibling)?;let identical_name=sibling.join(stage_path.file_name().unwrap());std::fs::write(&identical_name,b"unrelated")?;assert!(!is_active(&identical_name)?);assert!(has_active_descendant(&root)?);assert!(!has_active_descendant(&sibling)?);
  let mut block=vec![0u8;1024*1024];for(i,b)in block.iter_mut().enumerate(){*b=(i%251)as u8;}
  let mut hash=blake3::Hasher::new();let n=64*1024*1024u64;for i in 0..64u64{block[..8].copy_from_slice(&i.to_le_bytes());stage.append(&block,Some(n)).await?;hash.update(&block);}
  let stage=stage.seal(Some(n))?;assert!(!target.exists());let stat=stage.publish_new(&root,"final.bin")?;assert_eq!(stat.size,n);assert!(!stage_path.exists());assert!(!is_active(&stage_path)?);
  let file=std::fs::File::open(&target)?;assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,id);let actual=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),n)?;assert_eq!(actual.digest,hash.finalize().to_hex().as_str());assert_eq!(std::fs::read(&identical_name)?,b"unrelated");Ok(())
 }
 #[tokio::test]
 async fn real_fresh_local_ingress_collision_and_abort_preserve_other()->Result<()>{
  let root=tempfile::tempdir()?;let root=root.path().canonicalize()?;let state=tempfile::tempdir()?;let journal=RawJournal::open(state.path(),&root,"",&blake3::hash(b"fixture-local-race").to_hex().to_string())?;let mut stage=LocalIngress::begin(&root,"existing.bin",journal.clone())?;let owned=stage.path.clone();stage.append(b"ours",Some(4)).await?;let stage=stage.seal(Some(4))?;
  std::fs::write(root.join("existing.bin"),b"theirs")?;assert!(stage.publish_new(&root,"existing.bin").is_err());assert!(!owned.exists());assert_eq!(std::fs::read(root.join("existing.bin"))?,b"theirs");
  let mut stage=LocalIngress::begin(&root,"cancelled.bin",journal.clone())?;let owned=stage.path.clone();stage.append(b"partial",None).await?;drop(stage);assert!(!owned.exists()&&!root.join("cancelled.bin").exists());Ok(())
 }

 #[cfg(debug_assertions)]
 #[test]
 fn owned_mounted_raw_otrunc_same_inode_resume_projection_faults_and_hold()->Result<()>{
  use cloudsync_transfer_io::fault::{arm,Fault};
  let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;let root=base.join("storage");
  security::create_private(&root)?;security::create_private(&root.join("files"))?;
  let config=cloudsync_store::remote_store::Config{backend:"local".into(),processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
   restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
   options:std::collections::BTreeMap::from([("root".into(),root.to_string_lossy().into_owned())]),credentials:Default::default()};
  let state=base.join("owned-state");
  let owner=crate::processor_family_gate::StandaloneLocalProcessorOwner::enroll_vfs(&config,"files",&state)?;
  let scope=owner.ingress_scope()?;let journal=RawJournal::open(&state,&root,"files",&scope)?;
  let target="files/file.bin";let logical="file.bin";
  let recipe=cloudsync_base::storage_transforms::WorkspaceTransforms::mounted_source_recipe_v2(None,logical,target)?;
  // 1. Fresh prior
  let mut initial=RandomLocalIngress::begin(&root,target,journal.clone())?;
  let initial_op=initial.session_id().to_owned();
  journal.bind_mounted_recipe_versioned(target,&initial_op,logical,&recipe,crate::local_ingress_journal::MountedRecipeVersion::KeyedV2)?;
  initial.write_at(0,b"prior raw content v1")?;
  initial.seal(20)?.publish_new(&root,target)?;
  let old_id=cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join(target))?)?;
  // 2. Raw O_TRUNC replacement -> write partial -> disk faults -> simulate crash -> resume same inode -> commit
  let mut session=OwnedMountedReplacementSession::begin(&owner,&config,journal.clone(),logical,target,&recipe,None)?;
  let session_id=session.session_id().to_owned();
  let candidate_id=session.bound.physical().to_owned();
  assert_ne!(candidate_id,old_id);assert_eq!(session.len()?,0);
  // Inject disk faults (Full, NoProgress, Sync): must fail without corrupting old or deleting candidate.
  for fault in [Fault::Full(0),Fault::NoProgress,Fault::Sync]{
   let guard=arm(&root,fault);
   let res=if matches!(fault,Fault::Sync){session.sync()}else{session.write_at(0,b"fault-test")};
   assert!(res.is_err(),"disk fault {fault:?} was accepted");
   assert!(guard.hits()>0,"disk fault {fault:?} not reached");
   drop(guard);
  }
  session.write_at(5,b"world!")?;session.write_at(0,b"hello")?;session.sync()?;
  assert_eq!(std::fs::read(root.join(target))?,b"prior raw content v1");
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join(target))?)?,old_id);
  drop(session);drop(journal);drop(owner);
  let owner=crate::processor_family_gate::StandaloneLocalProcessorOwner::open_vfs(&config,"files",&state)?;
  let journal=RawJournal::open(&state,&root,"files",&scope)?;
  assert_eq!(journal.mounted_session_mode(target,&session_id)?,crate::local_ingress_journal::MountedSessionMode::TruncateExistingRaw);
  assert_eq!(journal.mounted_raw_replacement_status(target,&session_id)?,crate::local_ingress_journal::MountedSourceStatus::Writable);
  let mut resumed=OwnedMountedReplacementSession::resume(&owner,&config,journal.clone(),logical,target,&recipe,&session_id)?;
  assert_eq!(resumed.bound.physical(),candidate_id);assert_eq!(resumed.len()?,11);
  let mut buf=[0u8;11];assert_eq!(resumed.read_at(0,&mut buf)?,11);assert_eq!(&buf,b"helloworld!");
  resumed.write_at(5,b" rust!")?;resumed.truncate(11)?;
  let receipt=resumed.commit(&owner,&config,11)?;
  assert_eq!(receipt.wire_native(),candidate_id);
  assert_eq!(std::fs::read(root.join(target))?,b"hello rust!");
  assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join(target))?)?,candidate_id);
  let basis2=journal.committed_mounted_basis(target,logical)?;
  assert_eq!(basis2.wire_native(),candidate_id);assert_eq!(basis2.logical_len(),11);
  assert_eq!(basis2.logical_b3(),blake3::hash(b"hello rust!").to_hex().as_str());
  // 3. Second consecutive raw replacement, simulating lost projection (native phase=7 Committed, not yet Projected)
  let mut session2=OwnedMountedReplacementSession::begin(&owner,&config,journal.clone(),logical,target,&recipe,None)?;
  let session2_id=session2.session_id().to_owned();
  let candidate2_id=session2.bound.physical().to_owned();
  session2.write_at(0,b"generation-3")?;session2.sync()?;
  let proof=owner.replacement_control_proof()?;
  let authority=||owner.verify_current(&config,owner.prefix());
  let mut native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(cloudsync_workspace_state::open_existing(&state)?,&scope)?;
  let (intent,b3)=session2.reservation.seal_measured_candidate(&mut native_journal,&session2.bound,session2.candidate()?,12,&authority)?;
  let admission=session2.reservation.standalone_source_admission(&proof,session2.prior.wire_native())?;
  journal.seal_mounted_raw_replacement(&session2_id,&candidate2_id,admission.op(),admission.reservation_b3(),12,&b3)?;
  drop(session2.candidate.take());
  let _=intent.recover(&mut native_journal,&authority,&mut |_|Ok(()))?;
  drop(session2);drop(native_journal);
  assert_eq!(journal.mounted_raw_replacement_status(target,&session2_id)?,crate::local_ingress_journal::MountedSourceStatus::ProjectionPending{logical_len:12});
  let r1=OwnedMountedReplacementSession::complete_projection(&owner,&config,journal.clone(),logical,target,&recipe,&session2_id,12)?;
  let r2=OwnedMountedReplacementSession::complete_projection(&owner,&config,journal.clone(),logical,target,&recipe,&session2_id,12)?;
  assert_eq!(r1,r2);assert_eq!(r1.wire_native(),candidate2_id);
  assert_eq!(journal.mounted_raw_replacement_status(target,&session2_id)?,crate::local_ingress_journal::MountedSourceStatus::Committed{logical_len:12});
  assert_eq!(journal.committed_mounted_basis(target,logical)?.wire_native(),candidate2_id);
  assert_eq!(std::fs::read(root.join(target))?,b"generation-3");
  // 4. Armed unknown phase (OldMoveArmed=1) -> HOLD, no blind replay or deletion!
  let mut session3=OwnedMountedReplacementSession::begin(&owner,&config,journal.clone(),logical,target,&recipe,None)?;
  let session3_id=session3.session_id().to_owned();
  let candidate3_id=session3.bound.physical().to_owned();
  session3.write_at(0,b"generation-4")?;session3.sync()?;
  let mut native_journal=cloudsync_base::native_replacement_journal::ReplacementJournal::open(cloudsync_workspace_state::open_existing(&state)?,&scope)?;
  let (intent3,b3_3)=session3.reservation.seal_measured_candidate(&mut native_journal,&session3.bound,session3.candidate()?,12,&authority)?;
  let admission3=session3.reservation.standalone_source_admission(&proof,session3.prior.wire_native())?;
  journal.seal_mounted_raw_replacement(&session3_id,&candidate3_id,admission3.op(),admission3.reservation_b3(),12,&b3_3)?;
  drop(session3.candidate.take());
  // Stop right after OldMoveArmed (phase=1) via after_phase hook
  let _=intent3.recover(&mut native_journal,&authority,&mut |p|{
   if p==cloudsync_base::native_replacement_journal::Phase::OldMoveArmed{anyhow::bail!("simulated crash at OldMoveArmed")}
   Ok(())
  });
  drop(session3);drop(native_journal);
  assert_eq!(journal.mounted_raw_replacement_status(target,&session3_id)?,crate::local_ingress_journal::MountedSourceStatus::Hold);
  assert!(OwnedMountedReplacementSession::resume(&owner,&config,journal.clone(),logical,target,&recipe,&session3_id).is_err());
  assert!(OwnedMountedReplacementSession::commit_sealed(&owner,&config,journal.clone(),logical,target,&recipe,&session3_id,12).is_err());
  assert!(OwnedMountedReplacementSession::complete_projection(&owner,&config,journal.clone(),logical,target,&recipe,&session3_id,12).is_err());
  assert_eq!(std::fs::read(root.join(target))?,b"generation-3");
  // 5. Foreign file without prior receipt & same-bytes different-ID refusal
  std::fs::write(root.join("files/foreign.bin"),b"stranger")?;
  let foreign_recipe=cloudsync_base::storage_transforms::WorkspaceTransforms::mounted_source_recipe_v2(None,"foreign.bin","files/foreign.bin")?;
  assert!(OwnedMountedReplacementSession::begin(&owner,&config,journal.clone(),"foreign.bin","files/foreign.bin",&foreign_recipe,None).is_err());
  assert_eq!(std::fs::read(root.join("files/foreign.bin"))?,b"stranger");
  Ok(())
 }
}
