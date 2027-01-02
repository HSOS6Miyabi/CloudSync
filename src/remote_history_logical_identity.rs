//! Shared logical identity metadata (not a provider mutation or index authority).
//! All writes use the active owner's existing IMMEDIATE state.db transaction.
//! The caller must supply exact committed membership/terminal readback from the
//! existing owner, never raw user input, a watcher event or bare provider stat.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,OptionalExtension,Transaction,Connection};
use serde::{Serialize,Deserialize};
const MODULE:&str="remote_history_logical_identity";
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="representation",rename_all="snake_case",deny_unknown_fields)]
pub(crate) enum StoredMember{
 Ordinary{stored_relative:String,object_id:String,object_version:String,stored_bytes:u64},
 Packed{pack_id:String,member_id:String,manifest_revision:String,offset:u64,stored_bytes:u64,stored_b3:[u8;32]},
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishedMember{
 pub logical_relative:String,pub logical_len:u64,pub logical_b3:[u8;32],
 pub stored:StoredMember,
 // Existing owner-qualified committed row + exact physical membership proof.
 pub committed_membership_proof:[u8;32],
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum IdentityState{Live,Recycled,PermanentlyDeleted}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogicalIdentity{
 pub scope:[u8;32],pub owner:[u8;32],pub logical_id:[u8;32],
 pub sequence:u64,pub state:IdentityState,pub member:PublishedMember,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum IdentityAction{Enroll,Rename,Replace,Recycle,PermanentDelete,Restore,Reactivate}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityReceipt{action:IdentityAction,prior:Option<LogicalIdentity>,next:LogicalIdentity,terminal:[u8;32]}
fn id(v:&str)->bool{!v.is_empty()&&v.len()<=2048&&!v.chars().any(char::is_control)}
fn path(v:&str)->bool{wps365_sdk::model::valid_path(v)&&!wps365_sdk::model::has_reserved_dot_segment(v)}
fn digest<T:Serialize>(v:&T)->Result<(Vec<u8>,String)>{let raw=serde_json::to_vec(v)?;ensure!(raw.len()<=128*1024,"logical identity metadata limit");let b=blake3::hash(&raw).to_hex().to_string();Ok((raw,b))}
fn decode<T:serde::de::DeserializeOwned>(raw:&[u8],b:&str)->Result<T>{ensure!(raw.len()<=128*1024&&blake3::hash(raw).to_hex().as_str()==b,"logical identity digest differs");Ok(serde_json::from_slice(raw)?)}
impl PublishedMember{
 fn keys(&self)->Result<(String,String)>{
  ensure!(path(&self.logical_relative)&&self.logical_b3!=[0;32]&&self.committed_membership_proof!=[0;32],"current logical membership unqualified");
  let physical=match &self.stored{
   StoredMember::Ordinary{stored_relative,object_id,object_version,..}=>{
    ensure!(path(stored_relative)&&id(object_id)&&id(object_version),"ordinary stored member unqualified");
    digest(&("ordinary",object_id))?.1
   }
   StoredMember::Packed{pack_id,member_id,manifest_revision,offset,stored_bytes,stored_b3}=>{
    ensure!(id(pack_id)&&id(member_id)&&id(manifest_revision)&&offset.checked_add(*stored_bytes).is_some()&&*stored_b3!=[0;32],"packed stored member unqualified");
    digest(&("packed",pack_id,member_id))?.1
   }
  };
  Ok((self.logical_relative.to_lowercase(),physical))
 }
}
pub(crate) fn ensure_schema(conn:&mut Connection)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,MODULE,1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_logical_identity(
   scope TEXT NOT NULL,owner TEXT NOT NULL,logical_id TEXT NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>=1),
   state INTEGER NOT NULL CHECK(state IN(0,1,2)),path_guard TEXT NOT NULL,physical_guard TEXT NOT NULL,
   raw BLOB NOT NULL,b3 TEXT NOT NULL,PRIMARY KEY(scope,logical_id)
  ) WITHOUT ROWID;
  CREATE UNIQUE INDEX remote_history_logical_live_path ON remote_history_logical_identity(scope,path_guard) WHERE state=0;
  CREATE UNIQUE INDEX remote_history_logical_live_physical ON remote_history_logical_identity(scope,physical_guard) WHERE state=0;
  CREATE INDEX remote_history_logical_path_history ON remote_history_logical_identity(scope,path_guard,state);
  CREATE TABLE remote_history_logical_receipt(
   scope TEXT NOT NULL,logical_id TEXT NOT NULL,sequence INTEGER NOT NULL,owner TEXT NOT NULL,
   raw BLOB NOT NULL,b3 TEXT NOT NULL,PRIMARY KEY(scope,logical_id,sequence),
   FOREIGN KEY(scope,logical_id) REFERENCES remote_history_logical_identity(scope,logical_id)
  ) WITHOUT ROWID;")?;Ok(())
 })?;
 Ok(())
}
fn phase(v:IdentityState)->i64{match v{IdentityState::Live=>0,IdentityState::Recycled=>1,IdentityState::PermanentlyDeleted=>2}}
fn valid_scope(scope:[u8;32],owner:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&owner!=[0;32],"logical identity scope/owner absent");Ok(())}
fn read_row(row:(String,i64,i64,String,String,Vec<u8>,String),scope:[u8;32],owner:[u8;32])->Result<LogicalIdentity>{
 let (logical,seq,state,path_key,physical,raw,b3)=row;
 let value:LogicalIdentity=decode(&raw,&b3)?;
 let (p,k)=value.member.keys()?;
 ensure!(value.scope==scope&&value.owner==owner&&value.logical_id!=[0;32]&&hex::encode(value.logical_id)==logical&&i64::try_from(value.sequence)?==seq&&phase(value.state)==state&&p==path_key&&k==physical,"logical identity binding differs");
 Ok(value)
}
type Row=(String,i64,i64,String,String,Vec<u8>,String);
fn read_row_sql(r:&rusqlite::Row<'_>)->rusqlite::Result<Row>{Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))}
/// Indexed single-path lookup. Does not infer a logical identity from path.
/// A casing alias or different physical membership remains HOLD.
pub(crate) fn lookup_live(tx:&Connection,scope:[u8;32],owner:[u8;32],member:&PublishedMember)->Result<Option<LogicalIdentity>>{
 let Some(value)=lookup_live_row(tx,scope,owner,member)? else{return Ok(None)};
 ensure!(&value.member==member,"live logical membership differs; explicit owner transition required");
 Ok(Some(value))
}
fn lookup_live_row(tx:&Connection,scope:[u8;32],owner:[u8;32],member:&PublishedMember)->Result<Option<LogicalIdentity>>{
 valid_scope(scope,owner)?;
 let (p,_)=member.keys()?;
 let row=tx.query_row("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND path_guard=?2 AND state=0",params![hex::encode(scope),p],read_row_sql).optional()?;
 row.map(|r|read_row(r,scope,owner)).transpose()
}
/// Internal read-only equality check for an independent actual owner adapter
/// observation. The witness domain can differ from the publication receipt;
/// all semantic/physical content fields must be identical. Never overwrite the
/// persisted receipt or sequence, never enroll on absence, and never infer a
/// logical ID from a path/hash. The returned *original* row is the exact CAS
/// predecessor; caller must retain its actual typed native/owner fence.
/// Only the typed actual member adapter invokes this (not user/IPC input).
pub(crate) fn reobserve_live(tx:&Connection,scope:[u8;32],owner:[u8;32],observed:&PublishedMember)->Result<Option<LogicalIdentity>>{
 let Some(value)=lookup_live_row(tx,scope,owner,observed)? else{return Ok(None)};
 let prior=&value.member;
 ensure!(prior.logical_relative==observed.logical_relative&&prior.logical_len==observed.logical_len&&prior.logical_b3==observed.logical_b3&&prior.stored==observed.stored,
  "reobserved logical or physical membership differs; explicit owner transition required");
 // lookup_live_row validates both stored and observed proof nonzero.
 Ok(Some(value))
}
/// Explicit enrollment decision, produced only after the owner's committed
/// membership and existing history/recycle/pending census are qualified.
/// No old identity may be guessed from the filename or content digest.
pub(crate) enum NewIdentityAdmission{
 FirstKnownCommitted{absence_proof:[u8;32]},
 AfterConfirmedDeletion{prior:LogicalIdentity,settled_delete:[u8;32],no_reactivation:[u8;32]},
}
fn insert_receipt(tx:&Transaction<'_>,receipt:&IdentityReceipt)->Result<()>{
 let v=&receipt.next;let(raw,b3)=digest(receipt)?;
 tx.execute("INSERT INTO remote_history_logical_receipt(scope,logical_id,sequence,owner,raw,b3) VALUES(?1,?2,?3,?4,?5,?6)",params![hex::encode(v.scope),hex::encode(v.logical_id),i64::try_from(v.sequence)?,hex::encode(v.owner),raw,b3])?;
 Ok(())
}
/// Reuse exact committed logical ID mapping without path-derived enrollment.
pub(crate) fn require_ordinary_version(tx:&Connection,scope:[u8;32],owner:[u8;32],logical_id:[u8;32],relative:&str,object_id:&str,object_version:&str,stored_bytes:Option<u64>,state:IdentityState)->Result<LogicalIdentity>{
 valid_scope(scope,owner)?;
 let row=tx.query_row("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND logical_id=?2",params![hex::encode(scope),hex::encode(logical_id)],read_row_sql)?;
 let value=read_row(row,scope,owner)?;
 ensure!(value.state==state&&value.member.logical_relative==relative,"logical version state/path mismatch");
 match &value.member.stored{
  StoredMember::Ordinary{object_id:id,object_version:ver,stored_bytes:n,..}=>ensure!(id==object_id&&ver==object_version&&stored_bytes==Some(*n),"logical version exact provider membership mismatch"),
  _=>anyhow::bail!("packed member requires qualified catalog reference transition"),
 }
 Ok(value)
}
pub(crate) fn require_settled_replace(conn:&Connection,scope:[u8;32],owner:[u8;32],logical_id:[u8;32],sequence:u64,terminal:[u8;32])->Result<(LogicalIdentity,LogicalIdentity)>{
 require_settled_publication(conn,scope,owner,logical_id,sequence,terminal,IdentityAction::Replace,IdentityState::Live)
}
pub(crate) fn require_settled_reactivation(conn:&Connection,scope:[u8;32],owner:[u8;32],logical_id:[u8;32],sequence:u64,terminal:[u8;32])->Result<(LogicalIdentity,LogicalIdentity)>{
 require_settled_publication(conn,scope,owner,logical_id,sequence,terminal,IdentityAction::Reactivate,IdentityState::Recycled)
}
fn require_settled_publication(conn:&Connection,scope:[u8;32],owner:[u8;32],logical_id:[u8;32],sequence:u64,terminal:[u8;32],action:IdentityAction,prior_state:IdentityState)->Result<(LogicalIdentity,LogicalIdentity)>{
 valid_scope(scope,owner)?;
 let(raw,b3):(Vec<u8>,String)=conn.query_row("SELECT raw,b3 FROM remote_history_logical_receipt WHERE scope=?1 AND owner=?2 AND logical_id=?3 AND sequence=?4",params![hex::encode(scope),hex::encode(owner),hex::encode(logical_id),i64::try_from(sequence)?],|r|Ok((r.get(0)?,r.get(1)?)))?;
 let receipt:IdentityReceipt=decode(&raw,&b3)?;
 let prior=receipt.prior.context("replacement predecessor absent")?;let next=receipt.next;
 ensure!(receipt.action==action&&receipt.terminal==terminal&&prior.scope==scope&&next.scope==scope&&prior.owner==owner&&next.owner==owner&&prior.logical_id==logical_id&&next.logical_id==logical_id&&prior.sequence.checked_add(1)==Some(sequence)&&next.sequence==sequence&&prior.state==prior_state&&next.state==IdentityState::Live,"replacement receipt binding differs");
 let row=conn.query_row("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND logical_id=?2",params![hex::encode(scope),hex::encode(logical_id)],read_row_sql)?;
 ensure!(read_row(row,scope,owner)?==next,"replacement no longer current");Ok((prior,next))
}
pub(crate) fn require_settled_restore(conn:&Connection,scope:[u8;32],owner:[u8;32],logical_id:[u8;32],sequence:u64,terminal:[u8;32])->Result<(LogicalIdentity,LogicalIdentity)>{
 valid_scope(scope,owner)?;
 let(raw,b3):(Vec<u8>,String)=conn.query_row("SELECT raw,b3 FROM remote_history_logical_receipt WHERE scope=?1 AND owner=?2 AND logical_id=?3 AND sequence=?4",params![hex::encode(scope),hex::encode(owner),hex::encode(logical_id),i64::try_from(sequence)?],|r|Ok((r.get(0)?,r.get(1)?)))?;
 let receipt:IdentityReceipt=decode(&raw,&b3)?;
 let prior=receipt.prior.context("restore predecessor absent")?;let next=receipt.next;
 ensure!(receipt.action==IdentityAction::Restore&&receipt.terminal==terminal&&prior.scope==scope&&next.scope==scope&&prior.owner==owner&&next.owner==owner&&prior.logical_id==logical_id&&next.logical_id==logical_id&&prior.sequence.checked_add(1)==Some(sequence)&&next.sequence==sequence&&prior.state==IdentityState::Recycled&&next.state==IdentityState::Live,"restore receipt binding differs");
 let row=conn.query_row("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND logical_id=?2",params![hex::encode(scope),hex::encode(logical_id)],read_row_sql)?;
 ensure!(read_row(row,scope,owner)?==next,"restore no longer current");Ok((prior,next))
}
fn require_current(tx:&Transaction<'_>,v:&LogicalIdentity)->Result<()>{
 let row=tx.query_row("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND logical_id=?2",params![hex::encode(v.scope),hex::encode(v.logical_id)],read_row_sql)?;
 ensure!(read_row(row,v.scope,v.owner)?==*v,"stale logical identity CAS");Ok(())
}
/// Before an initial native dispatch, reject all prior logical identities,
/// including terminal tombstones. A known prior needs explicit reactivation
/// or independently confirmed deletion/no-reactivation admission.
/// Unique old live/tombstone resolution for explicit non-reactivating reuse.
/// Multiple path identities or a live member are not first-known.
pub(crate) fn unique_recycled_prior(conn:&Connection,scope:[u8;32],owner:[u8;32],relative:&str)->Result<Option<(LogicalIdentity,[u8;32])>>{
 valid_scope(scope,owner)?;ensure!(path(relative),"recycled prior path invalid");
 let mut stmt=conn.prepare("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND path_guard=?2 LIMIT 2")?;
 let mut rows=stmt.query(params![hex::encode(scope),relative.to_lowercase()])?;
 let Some(row)=rows.next()? else{return Ok(None)};
 let prior=read_row(read_row_sql(row)?,scope,owner)?;
 ensure!(rows.next()?.is_none()&&prior.member.logical_relative==relative&&prior.state==IdentityState::Recycled,"prior identity ambiguous or not confirmed recycled");
 let(raw,b3):(Vec<u8>,String)=conn.query_row("SELECT raw,b3 FROM remote_history_logical_receipt WHERE scope=?1 AND owner=?2 AND logical_id=?3 AND sequence=?4",params![hex::encode(scope),hex::encode(owner),hex::encode(prior.logical_id),i64::try_from(prior.sequence)?],|r|Ok((r.get(0)?,r.get(1)?)))?;
 let receipt:IdentityReceipt=decode(&raw,&b3)?;
 ensure!(receipt.action==IdentityAction::Recycle&&receipt.next==prior&&receipt.terminal!=[0;32],"prior exact recycle receipt differs");Ok(Some((prior,receipt.terminal)))
}
pub(crate) fn require_first_known_path(conn:&Connection,scope:[u8;32],owner:[u8;32],relative:&str)->Result<()>{
 valid_scope(scope,owner)?;ensure!(path(relative),"new logical path invalid");
 let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_logical_identity WHERE scope=?1 AND path_guard=?2)",params![hex::encode(scope),relative.to_lowercase()],|r|r.get(0))?;
 ensure!(!exists,"prior logical identity exists; explicit terminal-deletion route required");Ok(())
}
pub(crate) fn require_settled_first_enroll(conn:&Connection,value:&LogicalIdentity,terminal:[u8;32])->Result<()>{
 valid_scope(value.scope,value.owner)?;ensure!(value.sequence==1&&value.state==IdentityState::Live&&terminal!=[0;32],"fresh publication logical receipt invalid");
 let(raw,b3):(Vec<u8>,String)=conn.query_row("SELECT raw,b3 FROM remote_history_logical_receipt WHERE scope=?1 AND owner=?2 AND logical_id=?3 AND sequence=1",params![hex::encode(value.scope),hex::encode(value.owner),hex::encode(value.logical_id)],|r|Ok((r.get(0)?,r.get(1)?)))?;
 let receipt:IdentityReceipt=decode(&raw,&b3)?;
 ensure!(receipt.action==IdentityAction::Enroll&&receipt.prior.is_none()&&receipt.next==*value&&receipt.terminal==terminal,"fresh publication logical enrollment receipt differs");
 let row=conn.query_row("SELECT logical_id,sequence,state,path_guard,physical_guard,raw,b3 FROM remote_history_logical_identity WHERE scope=?1 AND logical_id=?2",params![hex::encode(value.scope),hex::encode(value.logical_id)],read_row_sql)?;
 ensure!(read_row(row,value.scope,value.owner)?==*value,"fresh publication logical identity changed before projection");Ok(())
}
pub(crate) fn enroll(tx:&Transaction<'_>,scope:[u8;32],owner:[u8;32],member:PublishedMember,admission:NewIdentityAdmission)->Result<LogicalIdentity>{
 valid_scope(scope,owner)?;
 let (path_key,physical)=member.keys()?;
 let terminal=match admission{
  NewIdentityAdmission::FirstKnownCommitted{absence_proof}=>{
   let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_logical_identity WHERE scope=?1 AND path_guard=?2)",params![hex::encode(scope),path_key],|r|r.get(0))?;
   ensure!(!exists,"prior logical identity exists; explicit confirmed-deletion route required");absence_proof
  }
  NewIdentityAdmission::AfterConfirmedDeletion{prior,settled_delete,no_reactivation}=>{
   ensure!(prior.scope==scope&&prior.owner==owner&&prior.state!=IdentityState::Live&&prior.member.logical_relative==member.logical_relative&&settled_delete!=[0;32]&&no_reactivation!=[0;32],"new identity lacks prior terminal deletion/no-reactivation proof");
   require_current(tx,&prior)?;
   let(raw,b3):(Vec<u8>,String)=tx.query_row("SELECT raw,b3 FROM remote_history_logical_receipt WHERE scope=?1 AND logical_id=?2 AND sequence=?3",params![hex::encode(scope),hex::encode(prior.logical_id),i64::try_from(prior.sequence)?],|r|Ok((r.get(0)?,r.get(1)?)))?;
   let receipt:IdentityReceipt=decode(&raw,&b3)?;
   ensure!(receipt.next==prior&&receipt.terminal==settled_delete&&matches!(receipt.action,IdentityAction::Recycle|IdentityAction::PermanentDelete),"prior deletion receipt differs");
   *blake3::hash(&serde_json::to_vec(&(settled_delete,no_reactivation))?).as_bytes()
  }
 };
 ensure!(terminal!=[0;32],"logical admission proof absent");
 let mut logical_id=[0;32];getrandom::fill(&mut logical_id).map_err(|e|anyhow::anyhow!("logical identity random: {e}"))?;
 ensure!(logical_id!=[0;32],"zero logical identity");
 let next=LogicalIdentity{scope,owner,logical_id,sequence:1,state:IdentityState::Live,member};
 let(raw,b3)=digest(&next)?;
 tx.execute("INSERT INTO remote_history_logical_identity(scope,owner,logical_id,sequence,state,path_guard,physical_guard,raw,b3) VALUES(?1,?2,?3,1,0,?4,?5,?6,?7)",params![hex::encode(scope),hex::encode(owner),hex::encode(logical_id),path_key,physical,raw,b3])?;
 insert_receipt(tx,&IdentityReceipt{action:IdentityAction::Enroll,prior:None,next:next.clone(),terminal})?;
 Ok(next)
}
/// Called in the SAME transaction that persists the real settled owner action.
/// "terminal" must be the actual operation receipt, not a locally guessed ACK.
/// Unknown/in-flight never enter this API. Reactivation callers must qualify
/// the shared CS-owned recent history route; native recycle never qualifies.
pub(crate) fn settle(tx:&Transaction<'_>,prior:&LogicalIdentity,action:IdentityAction,next_member:Option<PublishedMember>,terminal:[u8;32])->Result<LogicalIdentity>{
 valid_scope(prior.scope,prior.owner)?;require_current(tx,prior)?;
 ensure!(terminal!=[0;32],"logical owner terminal receipt absent");
 let (state,member)=match (prior.state,action,next_member){
  (IdentityState::Live,IdentityAction::Rename,Some(v))=>{
   ensure!(v.logical_relative!=prior.member.logical_relative&&v.logical_b3==prior.member.logical_b3&&v.logical_len==prior.member.logical_len,"rename logical contents differ");
   (IdentityState::Live,v)
  }
  (IdentityState::Live,IdentityAction::Replace,Some(v))=>{
   ensure!(v.logical_relative==prior.member.logical_relative,"replace path differs");(IdentityState::Live,v)
  }
  (IdentityState::Live,IdentityAction::Recycle,None)=>(IdentityState::Recycled,prior.member.clone()),
  (IdentityState::Live|IdentityState::Recycled,IdentityAction::PermanentDelete,None)=>(IdentityState::PermanentlyDeleted,prior.member.clone()),
  (IdentityState::Recycled,IdentityAction::Restore,Some(v))=>{
   ensure!(v.logical_b3==prior.member.logical_b3&&v.logical_len==prior.member.logical_len,"restore logical contents differ");(IdentityState::Live,v)
  }
  (IdentityState::Recycled,IdentityAction::Reactivate,Some(v))=>{
   ensure!(v.logical_relative==prior.member.logical_relative,"reactivation path differs");(IdentityState::Live,v)
  }
  _=>anyhow::bail!("invalid logical identity transition"),
 };
 let (p,k)=member.keys()?;
 let next=LogicalIdentity{scope:prior.scope,owner:prior.owner,logical_id:prior.logical_id,sequence:prior.sequence.checked_add(1).context("logical sequence exhausted")?,state,member};
 let(raw,b3)=digest(&next)?;
 ensure!(tx.execute("UPDATE remote_history_logical_identity SET sequence=?4,state=?5,path_guard=?6,physical_guard=?7,raw=?8,b3=?9 WHERE scope=?1 AND owner=?2 AND logical_id=?3 AND sequence=?10",params![hex::encode(next.scope),hex::encode(next.owner),hex::encode(next.logical_id),i64::try_from(next.sequence)?,phase(state),p,k,raw,b3,i64::try_from(prior.sequence)?])?==1,"logical identity CAS lost");
 insert_receipt(tx,&IdentityReceipt{action,prior:Some(prior.clone()),next:next.clone(),terminal})?;
 Ok(next)
}
#[cfg(test)]
mod tests{
 use super::*;
 use rusqlite::TransactionBehavior;
 fn member(path:&str,id:&str,version:&str,b:u8)->PublishedMember{
  PublishedMember{logical_relative:path.into(),logical_len:9,logical_b3:[b;32],committed_membership_proof:[b+1;32],stored:StoredMember::Ordinary{stored_relative:format!("files/{path}"),object_id:id.into(),object_version:version.into(),stored_bytes:9}}
 }
 #[test]fn unique_recycled_prior_requires_terminal_and_never_chooses_filename_latest()->Result<()>{
  let state=tempfile::tempdir()?;let mut conn=cloudsync_workspace_state::open(state.path())?;ensure_schema(&mut conn)?;
  let(scope,owner)=([33;32],[34;32]);let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  assert!(unique_recycled_prior(&tx,scope,owner,"reuse.txt")?.is_none());
  let old=enroll(&tx,scope,owner,member("reuse.txt","older","v1",3),NewIdentityAdmission::FirstKnownCommitted{absence_proof:[5;32]})?;
  assert!(unique_recycled_prior(&tx,scope,owner,"reuse.txt").is_err());
  let prior=settle(&tx,&old,IdentityAction::Recycle,None,[7;32])?;
  assert_eq!(unique_recycled_prior(&tx,scope,owner,"reuse.txt")?,Some((prior.clone(),[7;32])));
  assert!(unique_recycled_prior(&tx,scope,owner,"REUSE.txt").is_err());
  assert!(unique_recycled_prior(&tx,scope,[99;32],"reuse.txt").is_err());
  assert!(enroll(&tx,scope,owner,member("reuse.txt","newer","v1",8),NewIdentityAdmission::AfterConfirmedDeletion{prior:prior.clone(),settled_delete:[9;32],no_reactivation:[10;32]}).is_err());
  let fresh=enroll(&tx,scope,owner,member("reuse.txt","newer","v1",8),NewIdentityAdmission::AfterConfirmedDeletion{prior:prior.clone(),settled_delete:[7;32],no_reactivation:[10;32]})?;
  assert_ne!(fresh.logical_id,prior.logical_id);
  let _=settle(&tx,&fresh,IdentityAction::Recycle,None,[11;32])?;
  assert!(unique_recycled_prior(&tx,scope,owner,"reuse.txt").is_err());
  tx.commit()?;Ok(())
 }
 #[test]fn stable_logical_identity_cas_and_reappearance()->Result<()>{
  let state=tempfile::tempdir()?;let mut conn=cloudsync_workspace_state::open(state.path())?;ensure_schema(&mut conn)?;
  let(scope,owner)=([1;32],[2;32]);let a=member("a.txt","obj-1","v1",3);
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let old=enroll(&tx,scope,owner,a.clone(),NewIdentityAdmission::FirstKnownCommitted{absence_proof:[5;32]})?;
  assert_eq!(lookup_live(&tx,scope,owner,&a)?,Some(old.clone()));
  let mut observed=a.clone();observed.committed_membership_proof=[77;32];
  // Distinct actual observation domain does not replace publication proof.
  assert!(lookup_live(&tx,scope,owner,&observed).is_err());
  assert_eq!(reobserve_live(&tx,scope,owner,&observed)?,Some(old.clone()));
  assert!(reobserve_live(&tx,scope,[9;32],&observed).is_err());
  let mut wrong=observed.clone();wrong.committed_membership_proof=[0;32];assert!(reobserve_live(&tx,scope,owner,&wrong).is_err());
  let mut wrong=observed.clone();wrong.logical_b3=[9;32];assert!(reobserve_live(&tx,scope,owner,&wrong).is_err());
  let mut wrong=observed.clone();wrong.logical_relative="A.txt".into();assert!(reobserve_live(&tx,scope,owner,&wrong).is_err());
  let mut wrong=observed.clone();wrong.logical_len+=1;assert!(reobserve_live(&tx,scope,owner,&wrong).is_err());
  let mut wrong=observed.clone();if let StoredMember::Ordinary{object_version,..}=&mut wrong.stored{*object_version="v-other".into();}assert!(reobserve_live(&tx,scope,owner,&wrong).is_err());
  let mut wrong=observed.clone();if let StoredMember::Ordinary{stored_relative,..}=&mut wrong.stored{*stored_relative="files/other.txt".into();}assert!(reobserve_live(&tx,scope,owner,&wrong).is_err());
  assert_eq!(lookup_live(&tx,scope,owner,&a)?,Some(old.clone()));
  assert!(lookup_live(&tx,scope,[9;32],&a).is_err());
  assert!(enroll(&tx,scope,owner,a.clone(),NewIdentityAdmission::FirstKnownCommitted{absence_proof:[5;32]}).is_err());tx.commit()?;
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let renamed=settle(&tx,&old,IdentityAction::Rename,Some(member("b.txt","obj-1","v2",3)),[6;32])?;
  assert_eq!(renamed.logical_id,old.logical_id);
  assert!(settle(&tx,&old,IdentityAction::Recycle,None,[7;32]).is_err());
  let recycled=settle(&tx,&renamed,IdentityAction::Recycle,None,[7;32])?;
  assert!(lookup_live(&tx,scope,owner,&renamed.member)?.is_none());
  assert!(enroll(&tx,scope,owner,renamed.member.clone(),NewIdentityAdmission::FirstKnownCommitted{absence_proof:[8;32]}).is_err());
  let reactivated=settle(&tx,&recycled,IdentityAction::Reactivate,Some(member("b.txt","obj-2","v1",4)),[8;32])?;
  assert_eq!(reactivated.logical_id,old.logical_id);tx.commit()?;
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let deleted=settle(&tx,&reactivated,IdentityAction::PermanentDelete,None,[9;32])?;
  let fresh=enroll(&tx,scope,owner,member("b.txt","obj-3","v1",5),NewIdentityAdmission::AfterConfirmedDeletion{prior:deleted,settled_delete:[9;32],no_reactivation:[10;32]})?;
  assert_ne!(fresh.logical_id,old.logical_id);tx.rollback()?;
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  assert_eq!(lookup_live(&tx,scope,owner,&reactivated.member)?,Some(reactivated));Ok(())
 }
}
