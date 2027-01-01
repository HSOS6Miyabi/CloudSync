//! Single joint policy+ID1/ID2 queue with explicit, owner-qualified reopen.
//! Registration and WinRT/SetAsync stay in the publisher. No legacy migration.
//! A native owner must prove an exact physical item, typed ID2 cause or verified absence, real
//! authenticated per-path policy and durable never-published/receipt witness.
use anyhow::{ensure,Result};
use rusqlite::{Connection,OpenFlags,OptionalExtension,TransactionBehavior,params};
use std::{fs::{File,OpenOptions},io::Read,path::{Path,PathBuf}};
use serde::{Serialize,Deserialize};
use crate::explorer_processor_policy_vector::VerifiedPolicyGlyphState;
type Digest=[u8;32];
const MAX_ROWS:i64=8192;
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) struct ItemKey{pub root:Digest,pub item:Digest,pub physical:Digest}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) enum PositiveBadge{
 Failure{cause:Digest},Conflict{cause:Digest},
 WaitingUpload{cause:Digest},ResolvedWaitingUpload{proof:Digest},
 // Positive owner's proof that both typed ID2 causes are absent for this
 // exact current item. Not a missing record, native flags or an ACK/clear.
 KnownAbsent{proof:Digest},
}
impl PositiveBadge{
 fn valid(self)->bool{match self{
  Self::Failure{cause}|Self::Conflict{cause}|Self::WaitingUpload{cause}=>cause!=[0;32],
  Self::KnownAbsent{proof}|Self::ResolvedWaitingUpload{proof}=>proof!=[0;32],
 }}
 fn can_follow(self,prior:Self)->bool{
  // A downgrade requires an independently qualified exact ID2 resolution.
  // Even verified current absence cannot clear previously published ID2.
  !matches!((prior,self),
   (Self::Failure{..},Self::Conflict{..})|
   (Self::Failure{..}|Self::Conflict{..},Self::KnownAbsent{..}|Self::WaitingUpload{..}|Self::ResolvedWaitingUpload{..})|
   (Self::WaitingUpload{..},Self::KnownAbsent{..}))
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) struct JointItem{
 pub key:ItemKey,pub owner_scope:Digest,pub owner_epoch:Digest,pub logical_item:Digest,
 pub binding_digest:Digest,pub path_digest:Digest,pub scope_epoch:u64,pub excluded:bool,
 pub badge:PositiveBadge,
 // Only an actual fresh durable owner registration may attest never-attempted.
 // A missing queue row, absent property or user-supplied bool is not proof.
 pub fresh_never_attempted:Option<Digest>,
}
impl JointItem{
 fn valid(self)->bool{
  self.scope_epoch>0&&self.badge.valid()&&self.fresh_never_attempted!=Some([0;32])&&
  [self.key.root,self.key.item,self.key.physical,self.owner_scope,self.owner_epoch,self.logical_item,
   self.binding_digest,self.path_digest].into_iter().all(|v|v!=[0;32])
 }
 fn binds(self,p:VerifiedPolicyGlyphState)->bool{
  self.valid()&&p.valid()&&self.owner_scope==p.owner_scope&&self.owner_epoch==p.owner_epoch&&
  self.logical_item==p.logical_item&&self.binding_digest==p.binding_digest&&self.path_digest==p.path_digest
 }
}
/// Root worker's actual current physical/scope/ID2 owner. No implementation
/// in legacy host. PositiveBadge is derived from verified typed business cause
/// and exact live item, never arbitrary error strings or path/default guesses.
/// KnownAbsent additionally requires positive proof of absence of both causes;
/// unknown owner/item evidence remains None.
pub(crate) trait JointOwner{
 // This is a retained exclusive owner lease, not a transient snapshot. A
 // production implementation must keep its owner/item grant and private DB
 // identity locked until the borrow ends. Default deny; no legacy adapter.
 fn lease_id(&self)->Option<Digest>{None}
 fn may_create_database(&self,_path:&Path)->bool{false}
 // Separate authority for a known existing journal. Must prove this exact
 // durable file is the root's prior queue, under an exclusive owner lease
 // which also fences the ordinary parent and all SQLite sidecar names.
 // A path match or permission to create a new queue is not this proof.
 fn may_reopen_database(&self,_path:&Path,_held:&File)->bool{false}
 fn owns_database(&self,_path:&Path,_held:&File)->bool{false}
 fn current(&self)->Option<JointItem>{None}
 // Re-run the authenticated repository reader under the current grant; no cached snapshot is authority.
 fn current_policy(&self)->Option<VerifiedPolicyGlyphState>{None}
 // Separate live proof for ID1 re-inclusion only. Historical vectors, test
 // owners, and public callers must not imply authorization by default.
 fn scope_reinclude_current(&self,_old:FullVector,_next:FullVector)->bool{false}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) struct FullVector{
 pub item:JointItem,pub policy:VerifiedPolicyGlyphState,
 #[serde(default,skip_serializing_if="legacy_presentation")]
 pub presentation_revision:u8,
}
fn legacy_presentation(revision:&u8)->bool{*revision==0}
const DISPLAY_PRESENTATION_REVISION:u8=1;
impl FullVector{
 fn valid(self)->bool{self.presentation_revision<=DISPLAY_PRESENTATION_REVISION&&self.item.binds(self.policy)}
 // Ordered pure resource projection only; no Shell call/schema registration.
 // ID1 preserves the existing included/excluded selection resource. ID2 is
 // positive verified terminal failure or conflict, separate from ID1.
 // Known absence omits ID2 only under the fresh/monotonic admission
 // contract; resources alone are never permission to replace existing IDs.
 pub(crate) fn resources(self)->Option<Vec<(u8,u16)>>{
  if !self.valid(){return None}
  let mut result=vec![(1,if self.item.excluded{231}else{202})];
  match self.item.badge{
   PositiveBadge::Failure{..}=>result.push((2,232)),
   PositiveBadge::Conflict{..}=>result.push((2,233)),
   PositiveBadge::WaitingUpload{..}=>result.push((2,239)),
   PositiveBadge::KnownAbsent{..}|PositiveBadge::ResolvedWaitingUpload{..}=>{},
  }
  result.extend(self.policy.glyphs().into_iter().map(|g|(g.property_id,g.resource_id)));Some(result)
 }
 // Display projection only: omits Included ID1 (202) while preserving logical
 // scope authentication, Excluded ID1 (231), ID2 failures/conflicts, and ID3..6.
 #[allow(dead_code)]
 pub(crate) fn display_resources(self)->Option<Vec<(u8,u16)>>{
  Some(self.resources()?.into_iter().filter(|&r|r!=(1,202)).collect())
 }
 fn same_identity(self,old:Self)->bool{
  self.item.key==old.item.key&&self.item.owner_scope==old.item.owner_scope&&
  self.item.owner_epoch==old.item.owner_epoch&&self.item.logical_item==old.item.logical_item&&
  self.item.binding_digest==old.item.binding_digest&&self.item.path_digest==old.item.path_digest
 }
 fn monotonic(self,old:Self)->bool{
  self.same_identity(old)&&self.presentation_revision>=old.presentation_revision&&self.item.scope_epoch>=old.item.scope_epoch&&
  (self.item.scope_epoch>old.item.scope_epoch||self.item.excluded==old.item.excluded)&&
  self.policy.control_generation>=old.policy.control_generation&&self.policy.policy_revision>=old.policy.policy_revision&&
  self.policy.catalog_generation>=old.policy.catalog_generation&&
  (self.policy.control_generation>old.policy.control_generation||
    (self.policy.policy_revision==old.policy.policy_revision&&self.policy.policy_digest==old.policy.policy_digest&&self.policy.mask==old.policy.mask))&&
  (self.policy.catalog_generation>old.policy.catalog_generation||
    (self.policy.catalog_digest==old.policy.catalog_digest&&self.policy.manifest_digest==old.policy.manifest_digest&&self.policy.source_digest==old.policy.source_digest))
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Job{pub vector:FullVector,pub generation:i64}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Decision{UnknownRetained,ClearHeld,NoChange,Ready(Job),AttemptUncertain}
#[derive(Clone,Copy)]
struct Row{desired:FullVector,generation:i64,ack:Option<FullVector>,attempt:bool}
const SCHEMA:&str="CREATE TABLE explorer_joint_policy_item_v1(
 root BLOB NOT NULL CHECK(length(root)=32),item BLOB NOT NULL CHECK(length(item)=32),
 witness BLOB NOT NULL CHECK(length(witness)=32),generation INTEGER NOT NULL CHECK(generation>0),
 desired BLOB NOT NULL,ack BLOB,attempt INTEGER NOT NULL CHECK(attempt IN (0,1)),
 receipt BLOB CHECK(receipt IS NULL OR length(receipt)=32),
 PRIMARY KEY(root,item)) WITHOUT ROWID;";
/// No caller-supplied SQLite connection and no schema migration. Existing
/// journals require their own positive durable owner/identity grant.
/// The owner must hold the private ordinary parent and sidecar namespace
/// exclusively for the lifetime of the queue.
pub(crate) struct JointQueue{c:Connection,path:PathBuf,held:File,lease:Digest,reopened:bool}
fn durable(c:&Connection)->Result<()>{
 let journal:String=c.query_row("PRAGMA main.journal_mode",[],|r|r.get(0))?;
 let sync:i64=c.query_row("PRAGMA main.synchronous",[],|r|r.get(0))?;
 ensure!(journal.eq_ignore_ascii_case("delete")&&sync==2,"joint queue requires DELETE/FULL");
 ensure!(!c.is_readonly(rusqlite::DatabaseName::Main)?,"joint queue readonly");
 Ok(())
}
impl JointQueue{
 pub(crate) fn initialize_fresh(path:&Path,owner:&impl JointOwner)->Result<Self>{
  let lease=owner.lease_id().filter(|v|*v!=[0;32]).ok_or_else(||anyhow::anyhow!("joint owner lease absent"))?;
  ensure!(path.is_absolute()&&path.file_name().is_some()&&owner.may_create_database(path),"joint DB absolute private path required");
  // Existing files, including empty files, are never considered fresh.
  let mut options=OpenOptions::new();options.read(true).write(true).create_new(true);
  #[cfg(windows)]{use std::os::windows::fs::OpenOptionsExt;options.share_mode(3);}
  let held=options.open(path)?;
  ensure!(held.metadata()?.is_file()&&owner.owns_database(path,&held)&&owner.lease_id()==Some(lease),"joint DB ownership unproved");
  // No SQLITE_OPEN_CREATE: replacement/deletion and legacy opening are not recovery.
  let mut c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
  ensure!(c.query_row("SELECT count(*) FROM sqlite_master",[],|r|r.get::<_,i64>(0))?==0,"joint DB not empty");
  let _mode:String=c.query_row("PRAGMA main.journal_mode=DELETE",[],|r|r.get(0))?;
  c.execute_batch("PRAGMA main.synchronous=FULL;")?;durable(&c)?;
  let t=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  ensure!(owner.lease_id()==Some(lease)&&owner.owns_database(path,&held),"joint DB owner changed");
  t.execute_batch(SCHEMA)?;t.commit()?;
  let q=Self{c,path:path.to_path_buf(),held,lease,reopened:false};q.verify(owner)?;Ok(q)
 }
 /// Reopen only a previously known, clean rollback-journal database.
 /// Uncertain attempts are left untouched and never replayed. A hot or
 /// ambiguous journal remains HOLD; SQLite must not recover it on admission.
 pub(crate) fn reopen_existing(path:&Path,owner:&impl JointOwner)->Result<Self>{
  let lease=owner.lease_id().filter(|v|*v!=[0;32]).ok_or_else(||anyhow::anyhow!("joint owner lease absent"))?;
  ensure!(path.is_absolute()&&path.file_name().is_some(),"joint DB absolute private path required");
  ensure!(std::fs::symlink_metadata(path)?.file_type().is_file(),"joint DB ordinary file required");
  let mut options=OpenOptions::new();options.read(true).write(true);
  #[cfg(windows)]{use std::os::windows::fs::OpenOptionsExt;options.share_mode(3).custom_flags(0x0020_0000);}
  let held=options.open(path)?;
  let qualified=||owner.lease_id()==Some(lease)&&owner.owns_database(path,&held)&&owner.may_reopen_database(path,&held);
  ensure!(held.metadata()?.is_file()&&qualified(),"joint DB reopen ownership unproved");
  // Refuse all existing sidecars, including symlink/dangling names and empty
  // journals. The exclusive owner grant must hold this negative namespace
  // evidence against creation/replacement by other processes.
  for suffix in ["-journal","-wal","-shm"]{
   let mut side=path.as_os_str().to_os_string();side.push(suffix);
   match std::fs::symlink_metadata(PathBuf::from(side)){
    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
    Ok(_)=>anyhow::bail!("joint DB sidecar present; retain without recovery"),
    Err(e)=>return Err(e.into()),
   }
  }
  let mut header=[0u8;100];(&held).read_exact(&mut header)?;
  ensure!(&header[..16]==b"SQLite format 3\0"&&header[18]==1&&header[19]==1,"joint DB rollback format unproved");
  ensure!(qualified(),"joint DB reopen owner changed");
  // No CREATE, no journal-mode switch and no ALTER. FULL is a connection
  // setting, not a persisted migration. The exact SQL is from initialize_fresh.
  let c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
  c.execute_batch("PRAGMA main.synchronous=FULL;")?;durable(&c)?;
  ensure!(qualified(),"joint DB reopen owner changed");
  let objects:i64=c.query_row("SELECT count(*) FROM sqlite_master",[],|r|r.get(0))?;
  let sql:String=c.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name='explorer_joint_policy_item_v1'",[],|r|r.get(0))?;
  ensure!(objects==1&&sql==SCHEMA.trim_end_matches(';'),"joint DB schema mismatch");
  // Bounded validation of the actual persisted keys and ACK/attempt rows.
  // No UPDATE/INSERT/DELETE on reopen; malformed state remains on disk.
  let count:i64=c.query_row("SELECT count(*) FROM explorer_joint_policy_item_v1",[],|r|r.get(0))?;
  ensure!((0..=MAX_ROWS).contains(&count),"joint queue cap; no automatic eviction");
  {
   let mut stmt=c.prepare("SELECT root,item,witness FROM explorer_joint_policy_item_v1")?;
   let mut keys=stmt.query([])?;
   while let Some(key)=keys.next()?{
    let digest=|index:usize|->Result<Digest>{let bytes:Vec<u8>=key.get(index)?;bytes.try_into().map_err(|_|anyhow::anyhow!("joint DB key length"))};
    let k=ItemKey{root:digest(0)?,item:digest(1)?,physical:digest(2)?};
    let r=row(&c,k)?.ok_or_else(||anyhow::anyhow!("joint DB row absent"))?;
    ensure!(r.generation>0&&r.ack.is_none_or(|ack|r.desired.monotonic(ack)&&structural_positive(r.desired,ack))
      &&!(r.attempt&&r.ack==Some(r.desired)),"joint DB row state invalid; retain");
   }
  }
  ensure!(qualified(),"joint DB reopen owner changed");
  let q=Self{c,path:path.to_path_buf(),held,lease,reopened:true};q.verify(owner)?;Ok(q)
 }
 // Reuse the recorded witness and generation, never infer freshness from absence.
 pub(crate) fn prior(&self,owner:&impl JointOwner,key:ItemKey)->Result<Option<FullVector>>{
  self.verify(owner)?;
  let saved=row(&self.c,key)?.map(|r|r.desired);
  self.verify(owner)?;
  Ok(saved)
 }
 /// Only recognize the exact current durable pending row. No insert, update,
 /// replay or receipt reconstruction; the caller still needs independent proof.
 pub(crate) fn pending_exact(&self,owner:&impl JointOwner,p:Option<VerifiedPolicyGlyphState>,job:Job)->Result<bool>{
  self.verify(owner)?;
  let matching=current(owner,self.lease,p)==Some(job.vector)&&row(&self.c,job.vector.item.key)?
   .is_some_and(|r|r.attempt&&r.generation==job.generation&&r.desired==job.vector&&pending_scope_permitted(owner,r,job.vector));
  self.verify(owner)?;
  Ok(matching&&current(owner,self.lease,p)==Some(job.vector))
 }
 // Determine whether the exact existing row needs its separate live ID1
 // clearance proof, including a restart between desired and ACK.
 // A legacy acknowledged Included display may be reprojected only from a
 // current qualified owner and exact live legacy display. No old pending
 // attempt is ever promoted to presentation authority.
 pub(crate) fn legacy_included_ack(&self,owner:&impl JointOwner,key:ItemKey)->Result<Option<FullVector>>{
  self.verify(owner)?;
  let old=row(&self.c,key)?.and_then(|r|(!r.attempt).then_some(r.ack).flatten())
      .filter(|a|a.presentation_revision==0&&!a.item.excluded);
  self.verify(owner)?;
  Ok(old)
 }
 pub(crate) fn scope_reinclude_pending(&self,owner:&impl JointOwner,key:ItemKey)->Result<bool>{
  self.verify(owner)?;
  let needed=row(&self.c,key)?.is_some_and(|r|r.desired.item.excluded||r.ack.is_some_and(|a|a.item.excluded));
  self.verify(owner)?;
  Ok(needed)
 }
 pub(crate) fn database_file(&self)->&File{&self.held}
 fn verify(&self,owner:&impl JointOwner)->Result<()>{
  ensure!(owner.lease_id()==Some(self.lease)&&owner.owns_database(&self.path,&self.held)
    &&(!self.reopened||owner.may_reopen_database(&self.path,&self.held)),"joint DB owner lease changed");
  durable(&self.c)
 }
}
fn decode(raw:&[u8])->Result<FullVector>{
 ensure!(raw.len()<=16384,"joint vector bound");let v:FullVector=serde_json::from_slice(raw)?;
 ensure!(v.valid()&&serde_json::to_vec(&v)?==raw,"joint vector invalid");Ok(v)
}
fn row(c:&Connection,key:ItemKey)->Result<Option<Row>>{
 let v:Option<(Vec<u8>,i64,Vec<u8>,Option<Vec<u8>>,bool,Option<Vec<u8>>)>=c.query_row(
 "SELECT witness,generation,desired,ack,attempt,receipt FROM explorer_joint_policy_item_v1 WHERE root=?1 AND item=?2",
 params![key.root.as_slice(),key.item.as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
 let Some((w,g,d,a,attempt,receipt))=v else{return Ok(None)};
 ensure!(w.as_slice()==key.physical,"joint witness changed; retain");
 // A persisted ACK is neither absent nor valid without its matching
 // nonzero receipt. Reject inconsistent rows without writing or replaying.
 ensure!(a.is_some()==receipt.is_some()&&receipt.as_ref().is_none_or(|r|r.len()==32&&r.iter().any(|v|*v!=0)),
  "joint acknowledgement receipt missing or invalid; retain");
 let desired=decode(&d)?;let ack=a.as_deref().map(decode).transpose()?;
 ensure!(desired.item.key==key&&ack.is_none_or(|v|desired.same_identity(v)),"joint row identity");
 Ok(Some(Row{desired,generation:g,ack,attempt}))
}
fn current(owner:&impl JointOwner,lease:Digest,p:Option<VerifiedPolicyGlyphState>)->Option<FullVector>{
 if lease==[0;32]||owner.lease_id()!=Some(lease){return None}
 let item=owner.current()?;let policy=p?;
 let v=FullVector{item,policy,presentation_revision:DISPLAY_PRESENTATION_REVISION};
 (v.valid()&&owner.current_policy()==Some(policy)&&owner.current()==Some(item)&&owner.current_policy()==Some(policy)&&owner.current()==Some(item)&&owner.lease_id()==Some(lease)).then_some(v)
}
fn structural_positive(next:FullVector,old:FullVector)->bool{
 old.policy.mask&!next.policy.mask==0&&next.item.badge.can_follow(old.item.badge)
 // Persisted V1 bytes retain their original format. A pending ID1-only
 // re-inclusion is structurally valid solely at a newer scope epoch. This
 // is not authorization to dispatch or acknowledge it after reopen.
 &&(!old.item.excluded||next.item.excluded||next.item.scope_epoch>old.item.scope_epoch)
}
#[cfg(test)]
fn positive(next:FullVector,old:FullVector)->bool{
 structural_positive(next,old)&&(!old.item.excluded||next.item.excluded)
}
fn permitted(owner:&impl JointOwner,next:FullVector,old:FullVector)->bool{
 structural_positive(next,old)&&next.monotonic(old)&&
 (!old.item.excluded||next.item.excluded||owner.scope_reinclude_current(old,next))
}
fn pending_scope_permitted(owner:&impl JointOwner,row:Row,next:FullVector)->bool{
 permitted(owner,next,row.desired)&&row.ack.is_none_or(|ack|permitted(owner,next,ack))
}
/// Store only complete current authenticated positive vectors. Unknown, stale,
/// unsupported clear and uncertain attempts leave durable prior bytes untouched.
pub(crate) fn observe(q:&mut JointQueue,owner:&impl JointOwner,p:Option<VerifiedPolicyGlyphState>)->Result<Decision>{
 q.verify(owner)?;let lease=q.lease;let reopened=q.reopened;let path=&q.path;let held=&q.held;let c=&mut q.c;
 let Some(v)=current(owner,lease,p)else{return Ok(Decision::UnknownRetained)};
 let t=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let Some(old)=row(&t,v.item.key)? else{
  if reopened||v.item.fresh_never_attempted.is_none(){return Ok(Decision::UnknownRetained)}
  let n:i64=t.query_row("SELECT count(*) FROM explorer_joint_policy_item_v1",[],|r|r.get(0))?;
  ensure!(n<MAX_ROWS,"joint queue cap; no automatic eviction");
  if (!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(v.policy))!=Some(v){return Ok(Decision::UnknownRetained)}
  let bytes=serde_json::to_vec(&v)?;
  t.execute("INSERT INTO explorer_joint_policy_item_v1(root,item,witness,generation,desired,ack,attempt,receipt) VALUES(?1,?2,?3,1,?4,NULL,0,NULL)",
   params![v.item.key.root.as_slice(),v.item.key.item.as_slice(),v.item.key.physical.as_slice(),bytes])?;
  if (!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(v.policy))!=Some(v){return Ok(Decision::UnknownRetained)}
  t.commit()?;return Ok(Decision::Ready(Job{vector:v,generation:1}))
 };
 if old.attempt{return Ok(Decision::AttemptUncertain)}
 if !v.monotonic(old.desired){return Ok(Decision::UnknownRetained)}
 if !pending_scope_permitted(owner,old,v){return Ok(Decision::ClearHeld)}
 // Acknowledged old exclusion already has the same visible projection.
 // Avoid new native writes for a presentation-only no-op on excluded items.
 if v.item.excluded&&old.desired.presentation_revision==0&&old.ack==Some(old.desired)&&
      v.item==old.desired.item&&v.policy==old.desired.policy{return Ok(Decision::NoChange)}
 if v==old.desired{
  return Ok(if old.ack==Some(v){Decision::NoChange}else{Decision::Ready(Job{vector:v,generation:old.generation})})
 }
 if (!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(v.policy))!=Some(v)||!pending_scope_permitted(owner,old,v){return Ok(Decision::UnknownRetained)}
 let next=old.generation.checked_add(1).ok_or_else(||anyhow::anyhow!("joint generation exhausted"))?;
 ensure!(t.execute("UPDATE explorer_joint_policy_item_v1 SET desired=?4,generation=?5 WHERE root=?1 AND item=?2 AND witness=?3 AND generation=?6 AND attempt=0",
  params![v.item.key.root.as_slice(),v.item.key.item.as_slice(),v.item.key.physical.as_slice(),serde_json::to_vec(&v)?,next,old.generation])?==1,"joint CAS");
 if (!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(v.policy))!=Some(v)||!pending_scope_permitted(owner,old,v){return Ok(Decision::UnknownRetained)}
 t.commit()?;Ok(Decision::Ready(Job{vector:v,generation:next}))
}
/// Persist the exact pending full-vector attempt *before* any eventual native
/// call. No caller/SetAsync is installed; uncertainty is intentionally sticky.
pub(crate) fn begin_attempt(q:&mut JointQueue,owner:&impl JointOwner,p:Option<VerifiedPolicyGlyphState>,wanted:Job)->Result<bool>{
 q.verify(owner)?;let lease=q.lease;let reopened=q.reopened;let path=&q.path;let held=&q.held;let c=&mut q.c;
 if current(owner,lease,p)!=Some(wanted.vector){return Ok(false)}
 let k=wanted.vector.item.key;let t=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let Some(r)=row(&t,k)?else{return Ok(false)};
 if r.attempt||r.generation!=wanted.generation||r.desired!=wanted.vector||r.ack==Some(wanted.vector)||!pending_scope_permitted(owner,r,wanted.vector){return Ok(false)}
 if (!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(wanted.vector.policy))!=Some(wanted.vector){return Ok(false)}
 let n=t.execute("UPDATE explorer_joint_policy_item_v1 SET attempt=1 WHERE root=?1 AND item=?2 AND witness=?3 AND generation=?4 AND attempt=0",
  params![k.root.as_slice(),k.item.as_slice(),k.physical.as_slice(),wanted.generation])?;
 if n!=1||(!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(wanted.vector.policy))!=Some(wanted.vector)||!pending_scope_permitted(owner,r,wanted.vector){return Ok(false)}
 t.commit()?;Ok(true)
}
/// The publisher rechecks the exact job, item and policy before accepting
/// a readback receipt and again before committing the acknowledgement.
pub(crate) trait JointPublicationProof{
 fn verified(&self,_owner_lease:Digest,_job:Job,_receipt:Digest)->bool{false}
}
pub(crate) fn acknowledge(q:&mut JointQueue,owner:&impl JointOwner,p:Option<VerifiedPolicyGlyphState>,wanted:Job,receipt:Digest,proof:&impl JointPublicationProof)->Result<bool>{
 q.verify(owner)?;let lease=q.lease;let reopened=q.reopened;let path=&q.path;let held=&q.held;let c=&mut q.c;
 if receipt==[0;32]||current(owner,lease,p)!=Some(wanted.vector)||!proof.verified(lease,wanted,receipt){return Ok(false)}
 let k=wanted.vector.item.key;let t=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let Some(r)=row(&t,k)?else{return Ok(false)};
 if !r.attempt||r.generation!=wanted.generation||r.desired!=wanted.vector||current(owner,lease,Some(wanted.vector.policy))!=Some(wanted.vector)||!pending_scope_permitted(owner,r,wanted.vector){return Ok(false)}
 if owner.lease_id()!=Some(lease)||(!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||!proof.verified(lease,wanted,receipt)||current(owner,lease,Some(wanted.vector.policy))!=Some(wanted.vector){return Ok(false)}
 let n=t.execute("UPDATE explorer_joint_policy_item_v1 SET ack=desired,attempt=0,receipt=?5 WHERE root=?1 AND item=?2 AND witness=?3 AND generation=?4 AND attempt=1",
  params![k.root.as_slice(),k.item.as_slice(),k.physical.as_slice(),wanted.generation,receipt.as_slice()])?;
 // Failed final verification drops and rolls back this immediate transaction,
 // retaining the sticky attempt; a successful native call alone is not ACK.
 if n!=1||!proof.verified(lease,wanted,receipt)||owner.lease_id()!=Some(lease)||(!owner.owns_database(path,held)||(reopened&&!owner.may_reopen_database(path,held)))||current(owner,lease,Some(wanted.vector.policy))!=Some(wanted.vector)||!pending_scope_permitted(owner,r,wanted.vector){return Ok(false)}
 t.commit()?;Ok(true)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) struct V2SameSemanticsRepublishFence{
 pub key:ItemKey,
 pub owner_scope:Digest,
 pub owner_epoch:Digest,
 pub logical_item:Digest,
 pub binding_digest:Digest,
 pub path_digest:Digest,
 pub policy_digest:Digest,
 pub control_generation:u64,
 pub policy_revision:u64,
 pub catalog_generation:u64,
 pub prior_receipt:Digest,
}
/// Explicit authorization/epoch/physical-item fence for re-sending an existing
/// acknowledged V2 record with identical logical semantics (e.g., removing
/// legacy default `+` from display projection without upgrading the V2 root).
/// Any mismatch, unacknowledged/sticky attempt, or missing receipt fails closed.
#[allow(dead_code)]
pub(crate) fn authorize_v2_same_semantics_republish(
 q:&JointQueue,
 owner:&impl JointOwner,
 p:Option<VerifiedPolicyGlyphState>,
 fence:V2SameSemanticsRepublishFence,
)->Result<bool>{
 q.verify(owner)?;
 if fence.prior_receipt==[0;32]{return Ok(false)}
 let Some(v)=current(owner,q.lease,p)else{return Ok(false)};
 if v.item.excluded{return Ok(false)}
 if v.item.key!=fence.key||v.item.owner_scope!=fence.owner_scope||v.item.owner_epoch!=fence.owner_epoch||
    v.item.logical_item!=fence.logical_item||v.item.binding_digest!=fence.binding_digest||
    v.item.path_digest!=fence.path_digest||v.policy.policy_digest!=fence.policy_digest||
    v.policy.control_generation!=fence.control_generation||v.policy.policy_revision!=fence.policy_revision||
    v.policy.catalog_generation!=fence.catalog_generation{
  return Ok(false);
 }
 let stored:Option<(Option<Vec<u8>>,Option<Vec<u8>>)>=q.c.query_row(
  "SELECT ack,receipt FROM explorer_joint_policy_item_v1 WHERE root=?1 AND item=?2 AND witness=?3 AND attempt=0",
  params![fence.key.root.as_slice(),fence.key.item.as_slice(),fence.key.physical.as_slice()],
  |r|Ok((r.get(0)?,r.get(1)?)),
 ).optional()?;
 let Some((Some(ack_bytes),Some(receipt_bytes)))=stored else{return Ok(false)};
 let ack_vec=decode(&ack_bytes)?;
 let ok=ack_vec==v&&receipt_bytes.as_slice()==fence.prior_receipt.as_slice()&&current(owner,q.lease,p)==Some(v);
 q.verify(owner)?;
 Ok(ok)
}
#[cfg(test)]mod tests{
 use super::*;use std::cell::Cell;
 struct Owner(Cell<Option<JointItem>>,Cell<Option<VerifiedPolicyGlyphState>>,PathBuf,Cell<bool>);
 impl JointOwner for Owner{
  fn current(&self)->Option<JointItem>{self.0.get()} fn current_policy(&self)->Option<VerifiedPolicyGlyphState>{self.1.get()}
  fn lease_id(&self)->Option<Digest>{self.3.get().then_some([21;32])}
  fn may_create_database(&self,p:&Path)->bool{self.3.get()&&p==self.2}
  fn owns_database(&self,p:&Path,f:&File)->bool{self.may_create_database(p)&&f.metadata().is_ok_and(|m|m.is_file())}
 }
 struct Reopen<'a>{owner:&'a Owner,granted:Cell<bool>}
 impl JointOwner for Reopen<'_>{
  fn current(&self)->Option<JointItem>{self.owner.current()}
  fn current_policy(&self)->Option<VerifiedPolicyGlyphState>{self.owner.current_policy()}
  fn lease_id(&self)->Option<Digest>{self.owner.lease_id()}
  fn owns_database(&self,p:&Path,f:&File)->bool{self.owner.owns_database(p,f)}
  fn may_reopen_database(&self,p:&Path,f:&File)->bool{self.granted.get()&&self.owner.owns_database(p,f)}
 }
 struct ScopeOwner<'a>{base:&'a Owner,allow:Cell<bool>}
 impl JointOwner for ScopeOwner<'_>{
  fn current(&self)->Option<JointItem>{self.base.current()}
  fn current_policy(&self)->Option<VerifiedPolicyGlyphState>{self.base.current_policy()}
  fn lease_id(&self)->Option<Digest>{self.base.lease_id()}
  fn may_create_database(&self,p:&Path)->bool{self.base.may_create_database(p)}
  fn owns_database(&self,p:&Path,f:&File)->bool{self.base.owns_database(p,f)}
  fn may_reopen_database(&self,p:&Path,f:&File)->bool{self.owns_database(p,f)}
  fn scope_reinclude_current(&self,_:FullVector,_:FullVector)->bool{self.allow.get()}
 }
 #[test]fn exact_scope_reinclude_requires_live_owner_before_dispatch_and_ack_after_reopen()->Result<()>{
  let temp=tempfile::tempdir()?;let path=temp.path().join("joint.db");
  let(i,p)=fixture();let excluded=JointItem{excluded:true,..i};
  let base=Owner(Cell::new(Some(excluded)),Cell::new(Some(p)),path.clone(),Cell::new(true));
  let owner=ScopeOwner{base:&base,allow:Cell::new(false)};
  let mut q=JointQueue::initialize_fresh(&path,&owner)?;
  let Decision::Ready(first)=observe(&mut q,&owner,Some(p))? else{panic!("excluded ready")};
  assert!(begin_attempt(&mut q,&owner,Some(p),first)?);
  assert!(acknowledge(&mut q,&owner,Some(p),first,[1;32],&Proof(true))?);
  let included=JointItem{excluded:false,scope_epoch:excluded.scope_epoch+1,..excluded};
  base.0.set(Some(included));
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::ClearHeld);
  owner.allow.set(true);
  let Decision::Ready(next)=observe(&mut q,&owner,Some(p))? else{panic!("qualified ID1 ready")};
  assert_eq!(next.vector.resources().unwrap()[0],(1,202));
  assert_eq!(next.vector.resources().unwrap()[1],(2,233)); // retain same conflict
  drop(q);
  owner.allow.set(false);
  let mut q=JointQueue::reopen_existing(&path,&owner)?;
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::ClearHeld);
  assert!(!begin_attempt(&mut q,&owner,Some(p),next)?);
  owner.allow.set(true);assert!(begin_attempt(&mut q,&owner,Some(p),next)?);
  owner.allow.set(false);
  assert!(!q.pending_exact(&owner,Some(p),next)?);
  assert!(!acknowledge(&mut q,&owner,Some(p),next,[2;32],&Proof(true))?);
  owner.allow.set(true);
  assert!(q.pending_exact(&owner,Some(p),next)?);
  assert!(acknowledge(&mut q,&owner,Some(p),next,[2;32],&Proof(true))?);
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::NoChange);
  base.0.set(Some(JointItem{badge:PositiveBadge::KnownAbsent{proof:[51;32]},..included}));
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::ClearHeld);
  Ok(())
 }
 struct Proof(bool);impl JointPublicationProof for Proof{fn verified(&self,lease:Digest,_:Job,_:Digest)->bool{lease==[21;32]&&self.0}}
 fn fixture()->(JointItem,VerifiedPolicyGlyphState){
  let i=JointItem{key:ItemKey{root:[1;32],item:[2;32],physical:[3;32]},owner_scope:[4;32],owner_epoch:[5;32],logical_item:[6;32],
   binding_digest:[7;32],path_digest:[8;32],scope_epoch:1,excluded:false,badge:PositiveBadge::Conflict{cause:[9;32]},fresh_never_attempted:Some([10;32])};
  let p=VerifiedPolicyGlyphState{owner_scope:i.owner_scope,owner_epoch:i.owner_epoch,logical_item:i.logical_item,binding_digest:i.binding_digest,
   path_digest:i.path_digest,catalog_generation:1,catalog_digest:[11;32],manifest_digest:[12;32],source_digest:[13;32],control_generation:1,
   policy_revision:1,policy_digest:[14;32],mask:2};(i,p)
 }
 #[test]fn known_absence_can_project_fresh_glyphs_but_never_clear_prior_id2(){
  let(i,p)=fixture();let p=VerifiedPolicyGlyphState{mask:15,..p};
  let healthy=FullVector{item:JointItem{badge:PositiveBadge::KnownAbsent{proof:[20;32]},..i},policy:p,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  let unknown=FullVector{item:JointItem{badge:PositiveBadge::KnownAbsent{proof:[0;32]},..i},policy:p,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  let conflict=FullVector{item:i,policy:p,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  let failure=FullVector{item:JointItem{badge:PositiveBadge::Failure{cause:[21;32]},..i},policy:p,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  // Preserve the existing serialized positive variants exactly.
  let conflict_cause=[9u8;32];let failure_cause=[21u8;32];
  for (wire,badge) in [
   (serde_json::json!({"Conflict":{"cause":conflict_cause}}),i.badge),
   (serde_json::json!({"Failure":{"cause":failure_cause}}),failure.item.badge),
  ]{
   assert_eq!(serde_json::from_value::<PositiveBadge>(wire.clone()).unwrap(),badge);
   assert_eq!(serde_json::to_value(badge).unwrap(),wire);
  }
  assert_eq!(unknown.resources(),None);
  assert_eq!(healthy.resources(),Some(vec![(1,202),(3,241),(4,242),(5,243),(6,244)]));
  assert_eq!(conflict.resources().unwrap()[1],(2,233));
  assert_eq!(failure.resources().unwrap()[1],(2,232));
  assert!(positive(healthy,healthy)&&positive(conflict,healthy)&&positive(failure,healthy));
  assert!(!positive(healthy,conflict)&&!positive(healthy,failure)&&!positive(conflict,failure));
  let waiting=FullVector{item:JointItem{badge:PositiveBadge::WaitingUpload{cause:[22;32]},..i},..healthy};
  let resolved=FullVector{item:JointItem{badge:PositiveBadge::ResolvedWaitingUpload{proof:[23;32]},..i},..healthy};
  assert_eq!(waiting.resources().unwrap()[1],(2,239));
  assert_eq!(resolved.resources(),healthy.resources());
  assert!(positive(waiting,healthy)&&positive(resolved,waiting));
  assert!(positive(failure,waiting)&&positive(conflict,waiting));
  assert!(!positive(waiting,failure)&&!positive(waiting,conflict));
  assert!(!positive(resolved,failure)&&!positive(resolved,conflict)&&!positive(healthy,waiting));
  // Badge absence does not change scope or processor clear guards.
  let excluded=FullVector{item:JointItem{scope_epoch:2,excluded:true,..healthy.item},policy:p,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  let fewer=FullVector{policy:VerifiedPolicyGlyphState{mask:7,..p},..healthy};
  assert!(positive(excluded,healthy));assert!(!positive(healthy,excluded));assert!(!positive(fewer,healthy));
 }
 #[test]fn legacy_presentation_bytes_and_one_current_revision_cas()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let mut q=JointQueue::initialize_fresh(&owner.2,&owner)?;
  let legacy=FullVector{item:i,policy:p,presentation_revision:0};
  let bytes=serde_json::to_vec(&legacy)?;
  assert!(!String::from_utf8(bytes.clone())?.contains("presentation_revision"));
  assert_eq!(decode(&bytes)?,legacy);
  q.c.execute("INSERT INTO explorer_joint_policy_item_v1(root,item,witness,generation,desired,ack,attempt,receipt) VALUES(?1,?2,?3,1,?4,?4,0,?5)",
      params![i.key.root.as_slice(),i.key.item.as_slice(),i.key.physical.as_slice(),bytes,[33u8;32].as_slice()])?;
  assert_eq!(q.legacy_included_ack(&owner,i.key)?,Some(legacy));
  let Decision::Ready(job)=observe(&mut q,&owner,Some(p))?else{panic!("qualified presentation revision")};
  assert_eq!(job.generation,2);assert_eq!(job.vector.presentation_revision,1);
  assert_eq!(job.vector.item,legacy.item);assert_eq!(job.vector.policy,legacy.policy);
  assert_eq!(job.vector.resources(),legacy.resources());
  assert_eq!(row(&q.c,i.key)?.unwrap().ack,Some(legacy));
  assert!(begin_attempt(&mut q,&owner,Some(p),job)?);
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::AttemptUncertain);
  assert!(q.legacy_included_ack(&owner,i.key)?.is_none());
  assert!(acknowledge(&mut q,&owner,Some(p),job,[34;32],&Proof(true))?);
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::NoChange);
  assert_eq!(row(&q.c,i.key)?.unwrap().ack,Some(job.vector));
  Ok(())
 }
 #[test]fn unknown_fresh_and_uncertain_attempt_never_clear_or_replay()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(JointItem{fresh_never_attempted:None,..i})),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let mut c=JointQueue::initialize_fresh(&owner.2,&owner)?;
  assert_eq!(observe(&mut c,&owner,Some(p))?,Decision::UnknownRetained);assert!(row(&c.c,i.key)?.is_none());
  owner.0.set(Some(i));assert_eq!(observe(&mut c,&owner,None)?,Decision::UnknownRetained);
  let Decision::Ready(j)=observe(&mut c,&owner,Some(p))?else{panic!("ready")};
  assert!(begin_attempt(&mut c,&owner,Some(p),j)?);assert!(!begin_attempt(&mut c,&owner,Some(p),j)?);
  owner.0.set(None);assert_eq!(observe(&mut c,&owner,Some(p))?,Decision::UnknownRetained);assert!(row(&c.c,i.key)?.unwrap().attempt);
  owner.0.set(Some(i));assert_eq!(observe(&mut c,&owner,Some(p))?,Decision::AttemptUncertain);
  assert!(!acknowledge(&mut c,&owner,Some(p),j,[15;32],&Proof(false))?);assert!(row(&c.c,i.key)?.unwrap().attempt);
  assert!(acknowledge(&mut c,&owner,Some(p),j,[15;32],&Proof(true))?);
  assert_eq!(observe(&mut c,&owner,Some(p))?,Decision::NoChange);Ok(())
 }
 #[test]fn reopened_empty_queue_cannot_mint_first_publication()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  drop(JointQueue::initialize_fresh(&owner.2,&owner)?);
  let before=std::fs::read(&owner.2)?;
  let permit=Reopen{owner:&owner,granted:Cell::new(true)};
  let mut reopened=JointQueue::reopen_existing(&owner.2,&permit)?;
  assert_eq!(reopened.prior(&permit,i.key)?,None);
  assert_eq!(observe(&mut reopened,&permit,Some(p))?,Decision::UnknownRetained);
  drop(reopened);
  assert_eq!(std::fs::read(&owner.2)?,before);
  Ok(())
 }
 #[test]fn existing_joint_queue_requires_new_grant_and_retains_attempt_and_ack()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let file=&owner.2;let permit=Reopen{owner:&owner,granted:Cell::new(true)};
  // A reopen never creates the file; creation authority alone is insufficient.
  assert!(JointQueue::reopen_existing(file,&permit).is_err());assert!(!file.exists());
  let mut q=JointQueue::initialize_fresh(file,&owner)?;
  let Decision::Ready(j)=observe(&mut q,&owner,Some(p))?else{panic!("ready")};
  assert!(begin_attempt(&mut q,&owner,Some(p),j)?);drop(q);
  let before=std::fs::read(file)?;
  assert!(JointQueue::reopen_existing(file,&owner).is_err());
  permit.granted.set(false);assert!(JointQueue::reopen_existing(file,&permit).is_err());
  permit.granted.set(true);
  let foreign=d.path().join("foreign.db");std::fs::write(&foreign,&before)?;
  assert!(JointQueue::reopen_existing(&foreign,&permit).is_err());
  // Any existing journal/sidecar is unresolved; don't let SQLite replay it.
  for suffix in ["-journal","-wal","-shm"]{
   let mut side=file.as_os_str().to_os_string();side.push(suffix);let side=PathBuf::from(side);
   std::fs::write(&side,b"ambiguous journal")?;
   assert!(JointQueue::reopen_existing(file,&permit).is_err());
   assert_eq!(std::fs::read(&side)?,b"ambiguous journal");
   std::fs::remove_file(&side)?;
  }
  let mut q=JointQueue::reopen_existing(file,&permit)?;
  assert_eq!(observe(&mut q,&permit,Some(p))?,Decision::AttemptUncertain);
  assert!(!begin_attempt(&mut q,&permit,Some(p),j)?);
  assert!(row(&q.c,i.key)?.unwrap().attempt);
  permit.granted.set(false);
  assert!(acknowledge(&mut q,&permit,Some(p),j,[15;32],&Proof(true)).is_err());
  permit.granted.set(true);drop(q);assert_eq!(std::fs::read(file)?,before);
  // Exact independent terminal proof may acknowledge this attempt; reopen
  // after the ACK must preserve NoChange and never infer a fresh item.
  let mut q=JointQueue::reopen_existing(file,&permit)?;
  // A grant revoked after the UPDATE but before commit must roll back the ACK.
  struct Revokes<'a>{grant:&'a Cell<bool>,calls:Cell<u8>}
  impl JointPublicationProof for Revokes<'_>{
   fn verified(&self,_:Digest,_:Job,_:Digest)->bool{
    let calls=self.calls.get()+1;self.calls.set(calls);
    if calls==3{self.grant.set(false);}
    true
   }
  }
  assert!(!acknowledge(&mut q,&permit,Some(p),j,[15;32],&Revokes{grant:&permit.granted,calls:Cell::new(0)})?);
  assert!(row(&q.c,i.key)?.unwrap().attempt);
  permit.granted.set(true);
  assert_eq!(row(&q.c,i.key)?.unwrap().ack,None);
  assert!(acknowledge(&mut q,&permit,Some(p),j,[15;32],&Proof(true))?);drop(q);
  let acked=std::fs::read(file)?;
  let mut q=JointQueue::reopen_existing(file,&permit)?;
  assert_eq!(observe(&mut q,&permit,Some(p))?,Decision::NoChange);
  assert!(!begin_attempt(&mut q,&permit,Some(p),j)?);drop(q);
  assert_eq!(std::fs::read(file)?,acked);
  // Foreign schema or malformed sticky state is held, not replaced/repaired.
  let q=JointQueue::reopen_existing(file,&permit)?;
  q.c.execute_batch("CREATE TABLE wrong_schema (id INTEGER);")?;drop(q);
  let malformed=std::fs::read(file)?;
  assert!(JointQueue::reopen_existing(file,&permit).is_err());
  assert_eq!(std::fs::read(file)?,malformed);
  Ok(())
 }
 #[test]fn joint_policy_generation_and_badge_clear_are_fail_closed()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let mut c=JointQueue::initialize_fresh(&owner.2,&owner)?;
  let Decision::Ready(j)=observe(&mut c,&owner,Some(p))?else{panic!("ready")};
  let changed=VerifiedPolicyGlyphState{control_generation:2,policy_revision:2,policy_digest:[16;32],mask:10,..p};
  assert_eq!(observe(&mut c,&owner,Some(changed))?,Decision::UnknownRetained);
  owner.1.set(Some(changed));
  let Decision::Ready(next)=observe(&mut c,&owner,Some(changed))?else{panic!("new generation")};
  assert!(!begin_attempt(&mut c,&owner,Some(changed),j)?);
  let clear=VerifiedPolicyGlyphState{control_generation:3,policy_revision:3,policy_digest:[17;32],mask:2,..changed};
  owner.1.set(Some(clear));assert_eq!(observe(&mut c,&owner,Some(clear))?,Decision::ClearHeld);owner.1.set(Some(changed));
  assert_eq!(observe(&mut c,&owner,Some(p))?,Decision::UnknownRetained);
  let foreign=VerifiedPolicyGlyphState{path_digest:[99;32],..changed};
  assert_eq!(observe(&mut c,&owner,Some(foreign))?,Decision::UnknownRetained);
  assert!(begin_attempt(&mut c,&owner,Some(changed),next)?);assert!(acknowledge(&mut c,&owner,Some(changed),next,[18;32],&Proof(true))?);
  let failed=JointItem{badge:PositiveBadge::Failure{cause:[19;32]},..i};owner.0.set(Some(failed));
  assert!(matches!(observe(&mut c,&owner,Some(changed))?,Decision::Ready(_)));
  owner.0.set(Some(i));assert_eq!(observe(&mut c,&owner,Some(changed))?,Decision::ClearHeld);
  assert_eq!(row(&c.c,i.key)?.unwrap().ack,Some(next.vector));Ok(())
 }
 #[test]fn fresh_owned_full_sync_and_ack_recheck_retain_attempt()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(false));
  assert!(JointQueue::initialize_fresh(&owner.2,&owner).is_err());assert!(!owner.2.exists());
  owner.3.set(true);
  assert!(JointQueue::initialize_fresh(&d.path().join("foreign.db"),&owner).is_err());
  assert!(!d.path().join("foreign.db").exists());
  let mut q=JointQueue::initialize_fresh(&owner.2,&owner)?;
  assert!(JointQueue::initialize_fresh(&owner.2,&owner).is_err());
  assert!(durable(&q.c).is_ok());
  q.c.execute_batch("PRAGMA main.synchronous=OFF;")?;
  assert!(observe(&mut q,&owner,Some(p)).is_err());
  q.c.execute_batch("PRAGMA main.synchronous=FULL;")?;
  let Decision::Ready(j)=observe(&mut q,&owner,Some(p))?else{panic!("ready")};
  assert!(begin_attempt(&mut q,&owner,Some(p),j)?);
  struct Revoked(Cell<u8>,u8);impl JointPublicationProof for Revoked{
   fn verified(&self,lease:Digest,_:Job,_:Digest)->bool{let n=self.0.get()+1;self.0.set(n);lease==[21;32]&&n<self.1}
  }
  for limit in [2,3]{
   assert!(!acknowledge(&mut q,&owner,Some(p),j,[23;32],&Revoked(Cell::new(0),limit))?);
   let r=row(&q.c,i.key)?.unwrap();assert!(r.attempt);assert!(r.ack.is_none());
  }
  owner.3.set(false);assert!(acknowledge(&mut q,&owner,Some(p),j,[23;32],&Proof(true)).is_err());
  owner.3.set(true);assert!(row(&q.c,i.key)?.unwrap().attempt);
  // Same item and policy with a replaced owner lease is still stale.
  struct Switch<'a>{owner:&'a Owner,calls:Cell<u8>}
  impl JointOwner for Switch<'_>{
   fn lease_id(&self)->Option<Digest>{let n=self.calls.get()+1;self.calls.set(n);Some(if n==1{[21;32]}else{[99;32]})}
   fn current(&self)->Option<JointItem>{self.owner.current()}
   fn current_policy(&self)->Option<VerifiedPolicyGlyphState>{self.owner.current_policy()}
   fn owns_database(&self,p:&Path,f:&File)->bool{self.owner.owns_database(p,f)}
  }
  let switched=Switch{owner:&owner,calls:Cell::new(0)};
  assert!(!acknowledge(&mut q,&switched,Some(p),j,[23;32],&Proof(true))?);
  assert!(row(&q.c,i.key)?.unwrap().attempt);
  assert!(acknowledge(&mut q,&owner,Some(p),j,[23;32],&Proof(true))?);Ok(())
 }
 #[test]fn inconsistent_ack_receipt_rows_never_become_no_change_or_replay()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let mut q=JointQueue::initialize_fresh(&owner.2,&owner)?;
  let Decision::Ready(j)=observe(&mut q,&owner,Some(p))?else{panic!("ready")};
  assert!(begin_attempt(&mut q,&owner,Some(p),j)?);
  assert!(acknowledge(&mut q,&owner,Some(p),j,[15;32],&Proof(true))?);
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::NoChange);
  // Deliberately inconsistent rows in this disposable test-only database.
  let good_ack=serde_json::to_vec(&j.vector)?;
  let receipt=vec![15u8;32];
  let snapshot=|q:&JointQueue|->Result<(Vec<u8>,Option<Vec<u8>>,bool,Option<Vec<u8>>,i64)>{
   Ok(q.c.query_row("SELECT desired,ack,attempt,receipt,generation FROM explorer_joint_policy_item_v1",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?)
  };
  for (ack,bad_receipt) in [(Some(good_ack.clone()),None),(Some(good_ack.clone()),Some(vec![0u8;32])),(None,Some(receipt.clone()))]{
   q.c.execute("UPDATE explorer_joint_policy_item_v1 SET ack=?1,receipt=?2",params![ack,bad_receipt])?;
   let before=snapshot(&q)?;
   assert!(observe(&mut q,&owner,Some(p)).is_err());
   assert!(begin_attempt(&mut q,&owner,Some(p),j).is_err());
   assert!(acknowledge(&mut q,&owner,Some(p),j,[15;32],&Proof(true)).is_err());
   assert_eq!(snapshot(&q)?,before);
  }
  q.c.execute("UPDATE explorer_joint_policy_item_v1 SET ack=?1,receipt=?2",params![good_ack,receipt])?;
  assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::NoChange);
  Ok(())
 }
 #[test]fn joint_vector_assets_order_and_late_receipt_never_regress()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let mut q=JointQueue::initialize_fresh(&owner.2,&owner)?;
  let Decision::Ready(old)=observe(&mut q,&owner,Some(p))?else{panic!("ready")};
  assert_eq!(old.vector.resources(),Some(vec![(1,202),(2,233),(4,242)]));
  assert!(begin_attempt(&mut q,&owner,Some(p),old)?);
  assert!(acknowledge(&mut q,&owner,Some(p),old,[31;32],&Proof(true))?);
  let next_item=JointItem{scope_epoch:2,excluded:true,badge:PositiveBadge::Failure{cause:[32;32]},..i};
  let next_policy=VerifiedPolicyGlyphState{control_generation:2,policy_revision:2,policy_digest:[33;32],mask:15,..p};
  owner.0.set(Some(next_item));owner.1.set(Some(next_policy));
  let Decision::Ready(next)=observe(&mut q,&owner,Some(next_policy))?else{panic!("next")};
  assert!(next.generation>old.generation);
  let expected=vec![(1,231),(2,232),(3,241),(4,242),(5,243),(6,244)];
  assert_eq!(next.vector.resources(),Some(expected.clone()));
  assert!(begin_attempt(&mut q,&owner,Some(next_policy),next)?);
  assert!(!acknowledge(&mut q,&owner,Some(p),old,[31;32],&Proof(true))?);
  assert!(!acknowledge(&mut q,&owner,Some(next_policy),old,[31;32],&Proof(true))?);
  let retained=row(&q.c,i.key)?.unwrap();assert!(retained.attempt);assert_eq!(retained.ack,Some(old.vector));
  assert!(acknowledge(&mut q,&owner,Some(next_policy),next,[34;32],&Proof(true))?);
  owner.0.set(None);assert_eq!(observe(&mut q,&owner,None)?,Decision::UnknownRetained);
  assert_eq!(row(&q.c,i.key)?.unwrap().ack.unwrap().resources(),Some(expected));
  owner.0.set(Some(i));owner.1.set(Some(p));assert_eq!(observe(&mut q,&owner,Some(p))?,Decision::UnknownRetained);
  assert_eq!(row(&q.c,i.key)?.unwrap().ack,Some(next.vector));
  // Bind the projection to actual checked-in resource definitions and actual
  // generator inputs, not an invented mock icon set. No rendered view claim.
  let rc=include_str!("../windows/assets/app.rc.in");
  let generator=include_str!("../windows/assets/make-assets.ps1");
  let native=include_str!("../native/shell_processor_glyph_map.inc");
  for (id,file) in [(202,"verb-include-light.ico"),(231,"explorer-state-excluded.ico"),(232,"explorer-state-permanent-error.ico"),(233,"explorer-state-conflict.ico"),(241,"processor-crypt.ico"),(242,"processor-compress.ico"),(243,"processor-pack.ico"),(244,"processor-preview.ico")] {
   assert_eq!(rc.lines().filter(|line|line.trim()==format!("{id} ICON \"@ASSET_DIR@/{file}\"")).count(),1);
  }
  assert!(generator.contains("@('crypt','compress','pack','preview','decrypt-error')"));
  assert!(generator.contains("@('excluded','permanent-error','conflict','retry','syncing','paused','synced','offline')"));
  for (bit,prop,icon) in [(1,3,241),(2,4,242),(4,5,243),(8,6,244)]{assert!(native.contains(&format!("{{{bit},{prop},{icon},")));}
  Ok(())
 }
 #[test]fn v2_display_projection_and_same_semantics_republish_fence()->Result<()>{
  let d=tempfile::tempdir()?;let(i,p)=fixture();
  let plain_policy=VerifiedPolicyGlyphState{mask:0,..p};
  let plain_healthy=FullVector{item:JointItem{badge:PositiveBadge::KnownAbsent{proof:[20;32]},..i},policy:plain_policy,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  assert_eq!(plain_healthy.resources(),Some(vec![(1,202)]));
  assert_eq!(plain_healthy.display_resources(),Some(vec![]));
  let excluded=FullVector{item:JointItem{excluded:true,..plain_healthy.item},policy:plain_policy,presentation_revision:DISPLAY_PRESENTATION_REVISION};
  assert_eq!(excluded.display_resources(),Some(vec![(1,231)]));
  let conflict_all=FullVector{item:i,policy:VerifiedPolicyGlyphState{mask:15,..p},presentation_revision:DISPLAY_PRESENTATION_REVISION};
  assert_eq!(conflict_all.display_resources(),Some(vec![(2,233),(3,241),(4,242),(5,243),(6,244)]));

  let owner=Owner(Cell::new(Some(i)),Cell::new(Some(p)),d.path().join("joint.db"),Cell::new(true));
  let mut q=JointQueue::initialize_fresh(&owner.2,&owner)?;
  let Decision::Ready(job)=observe(&mut q,&owner,Some(p))?else{panic!("ready")};
  let receipt=[42u8;32];
  let fence=V2SameSemanticsRepublishFence{
   key:i.key,owner_scope:i.owner_scope,owner_epoch:i.owner_epoch,logical_item:i.logical_item,
   binding_digest:i.binding_digest,path_digest:i.path_digest,policy_digest:p.policy_digest,
   control_generation:p.control_generation,policy_revision:p.policy_revision,
   catalog_generation:p.catalog_generation,prior_receipt:receipt,
  };
  // Unacknowledged / pending attempt must NEVER authorize same-semantics re-send!
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),fence)?);
  assert!(begin_attempt(&mut q,&owner,Some(p),job)?);
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),fence)?);
  assert!(acknowledge(&mut q,&owner,Some(p),job,receipt,&Proof(true))?);
  // Exact current authorization + epoch + physical item + receipt passes!
  assert!(authorize_v2_same_semantics_republish(&q,&owner,Some(p),fence)?);
  // Any drifted authorization / epoch / physical item / receipt fails closed!
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),V2SameSemanticsRepublishFence{owner_epoch:[99;32],..fence})?);
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),V2SameSemanticsRepublishFence{key:ItemKey{physical:[99;32],..i.key},..fence})?);
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),V2SameSemanticsRepublishFence{binding_digest:[99;32],..fence})?);
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),V2SameSemanticsRepublishFence{policy_digest:[99;32],..fence})?);
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),V2SameSemanticsRepublishFence{prior_receipt:[99;32],..fence})?);
  assert!(!authorize_v2_same_semantics_republish(&q,&owner,Some(p),V2SameSemanticsRepublishFence{prior_receipt:[0;32],..fence})?);
  Ok(())
 }
}
