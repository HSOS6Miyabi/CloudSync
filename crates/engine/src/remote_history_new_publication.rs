//! Shared new ordinary publication intent. The transport publishes exactly
//! once after durable arm; metadata-only SQLite link precedes index projection.
use super::*;
use crate::remote_history_logical_identity::{self as logical,LogicalIdentity,NewIdentityAdmission,PublishedMember,StoredMember};
use crate::remote_history_transport::HistoryObjectReceipt;
const NEW_MODULE:&str="remote_history_new_publication";
const DDL:&str="CREATE TABLE remote_history_new_publication(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,path_guard TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,phase INTEGER NOT NULL,receipt BLOB,receipt_b3 TEXT,projected TEXT,PRIMARY KEY(scope,op),CHECK(phase IN(1,2,3)),CHECK((phase>=2)=(receipt IS NOT NULL)),CHECK((receipt IS NULL)=(receipt_b3 IS NULL)),CHECK((phase=3)=(projected IS NOT NULL))) WITHOUT ROWID";
fn schema_present(conn:&Connection)->Result<bool>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[NEW_MODULE],|r|r.get(0)).optional()?;
 let sql:Option<String>=conn.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",[NEW_MODULE],|r|r.get(0)).optional()?;
 if version.is_none(){ensure!(sql.is_none(),"orphan new publication metadata");return Ok(false)}
 ensure!(version==Some(1)&&sql.as_deref()==Some(DDL),"new publication schema differs");Ok(true)
}
pub(crate) fn require_new_publication_settled(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<()>{
 if !schema_present(conn)?{return Ok(())}
 let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_new_publication WHERE scope=?1 AND (owner<>?2 OR phase<>3))",params![hex(scope),hex(owner)],|r|r.get(0))?;
 ensure!(!pending,"new ordinary publication or its index projection unresolved");Ok(())
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPublicationPlan{
 pub relative:String,pub stored_relative:String,pub native_source_identity:String,pub logical_bytes:u64,pub logical_blake3:[u8;32],pub source_proof:[u8;32],pub absence_proof:[u8;32],
}
impl NewPublicationPlan{
 fn validate(&self)->Result<()>{
  ensure!(wps365_sdk::model::valid_path(&self.relative)&&!wps365_sdk::model::has_reserved_dot_segment(&self.relative)
   &&wps365_sdk::model::valid_path(&self.stored_relative)&&!wps365_sdk::model::has_reserved_dot_segment(&self.stored_relative)
   &&identity(&self.native_source_identity)&&self.logical_blake3!=[0;32]&&self.source_proof!=[0;32]&&self.absence_proof!=[0;32],"new publication source/absence evidence invalid");Ok(())
 }
}
/// Opaque current recycle-only decision; produced from actual complete
/// managed group census plus exact durable terminal identity receipt.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct RecycleOnlyNewAdmission{prior:LogicalIdentity,settled_delete:[u8;32],no_reactivation:[u8;32]}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="admission",rename_all="snake_case",deny_unknown_fields)]
enum NewAdmission{FirstKnown,RecycledNoReactivation{prior:RecycleOnlyNewAdmission}}
impl NewAdmission{
 fn validate_prior(&self,conn:&Connection,scope:[u8;32],owner:[u8;32],plan:&NewPublicationPlan)->Result<()>{
  match self{
   Self::FirstKnown=>logical::require_first_known_path(conn,scope,owner,&plan.relative),
   Self::RecycledNoReactivation{prior}=>{
    let actual=logical::unique_recycled_prior(conn,scope,owner,&plan.relative)?;
    ensure!(actual.as_ref().is_some_and(|(p,t)|p==&prior.prior&&t==&prior.settled_delete)&&prior.no_reactivation!=[0;32],"prior recycle identity/receipt changed");Ok(())
   }
  }
 }
 fn identity_admission(&self,plan:&NewPublicationPlan)->NewIdentityAdmission{
  match self{
   Self::FirstKnown=>NewIdentityAdmission::FirstKnownCommitted{absence_proof:plan.absence_proof},
   Self::RecycledNoReactivation{prior}=>NewIdentityAdmission::AfterConfirmedDeletion{prior:prior.prior.clone(),settled_delete:prior.settled_delete,no_reactivation:prior.no_reactivation},
  }
 }
 fn enrollment_terminal(&self,plan:&NewPublicationPlan)->Result<[u8;32]>{
  Ok(match self{
   Self::FirstKnown=>plan.absence_proof,
   Self::RecycledNoReactivation{prior}=>*blake3::hash(&serde_json::to_vec(&(prior.settled_delete,prior.no_reactivation))?).as_bytes(),
  })
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ArmedNewPlan{plan:NewPublicationPlan,admission:NewAdmission}
#[doc(hidden)] pub struct ArmedNewPublication{scope:[u8;32],owner:[u8;32],op:String,plan:NewPublicationPlan,admission:NewAdmission}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPublicationReceipt{plan:NewPublicationPlan,admission:NewAdmission,current:LogicalIdentity,terminal:[u8;32]}
pub struct ConfirmedNewProjection{scope:[u8;32],owner:[u8;32],op:String,receipt:NewPublicationReceipt}
impl ConfirmedNewProjection{
 #[doc(hidden)] pub fn op(&self)->&str{&self.op}
 #[doc(hidden)] pub fn current(&self)->&LogicalIdentity{&self.receipt.current}
 #[doc(hidden)] pub fn plan(&self)->&NewPublicationPlan{&self.receipt.plan}
 #[doc(hidden)] pub fn terminal(&self)->[u8;32]{self.receipt.terminal}
}
impl HistoryJournal{
 /// Call only after actual committed namespace absence and source proof. The
 /// first implementation supports first-known paths; past tombstones HOLD.
 #[doc(hidden)] pub fn qualify_recycle_only_new_admission(&self,relative:&str,history:&cloudsync_base::remote_history::HistoryStatus,
  recycle:&cloudsync_base::remote_recycle::RecycleStatus,inventory:&cloudsync_base::remote_recycle::RecycleGroupInventory)->Result<Option<RecycleOnlyNewAdmission>>{
  use cloudsync_base::remote_recycle::{recent_reactivation_status,RecentReactivationStatus,RecycleRoute,RecycleStrategy,RecyclePurgeSelection};
  ensure!(!history.requested&&!history.enabled&&recycle.route==RecycleRoute::ManagedEnabled&&recycle.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)
   &&recycle.effective_enabled==Some(true)&&recent_reactivation_status(history,recycle)==RecentReactivationStatus::NotApplicableDisabled,"actual recycle-only non-reactivating policy required");
  let Some((prior,terminal,_))=self.observe_recycled_new_prior(relative,inventory)? else{return Ok(None)};
  let inventory_digest=inventory.purge_preview(&RecyclePurgeSelection::All)?.digest;
  let no_reactivation=*blake3::hash(&serde_json::to_vec(&("CS/recycle-only-new-identity/v1",self.scope,self.owner,relative,prior.logical_id,terminal,inventory_digest,history,recycle,RecentReactivationStatus::NotApplicableDisabled))?).as_bytes();
  Ok(Some(RecycleOnlyNewAdmission{prior,settled_delete:terminal,no_reactivation}))
 }
 /// Actual complete census and exact terminal identity common to the
 /// two non-reactivating managed origins. Selection remains caller-specific.
 fn observe_recycled_new_prior<'a>(&self,relative:&str,inventory:&'a cloudsync_base::remote_recycle::RecycleGroupInventory)->Result<Option<(LogicalIdentity,[u8;32],&'a cloudsync_base::remote_recycle::RecycledGroupRecord)>>{
  use cloudsync_base::remote_recycle::RecycledGroupOrigin;
  use cloudsync_base::remote_history::{HistoryGroupMember,HistoryGroupAction};
  inventory.require_binding(self.scope,self.owner,RecycledGroupOrigin::Managed)?;
  let Some((prior,terminal))=logical::unique_recycled_prior(&self.conn,self.scope,self.owner,relative)? else{return Ok(None)};
  let mut groups=inventory.records().iter().filter(|g|g.plan.logical_id==prior.logical_id);
  let group=groups.next().context("actual complete managed census lacks prior recycled group")?;
  ensure!(groups.next().is_none()&&group.origin==RecycledGroupOrigin::Managed,"prior managed group ambiguous");
  let mut currents=group.plan.members.iter().filter_map(|m|match m{HistoryGroupMember::Current(v)=>Some(v),_=>None});
  let current=currents.next().context("prior group current member absent")?;
  let StoredMember::Ordinary{object_id,object_version,stored_bytes,..}=&prior.member.stored else{anyhow::bail!("prior packed membership requires catalog route")};
  ensure!(currents.next().is_none()&&current.logical_id==prior.logical_id&&current.relative==relative&&current.object_id==*object_id&&current.object_version==*object_version&&current.stored_bytes==Some(*stored_bytes),"actual prior group member differs");
  let receipt=self.settled_group_action_receipt(&group.group_op,HistoryGroupAction::Recycle)?;
  ensure!(receipt.scope==self.scope&&receipt.owner==self.owner&&receipt.origin==Some(RecycledGroupOrigin::Managed)&&receipt.proof==terminal&&receipt.member_count==group.plan.members.len()&&receipt.confirmed_unix_ms==group.confirmed_unix_ms,"prior actual terminal group receipt differs");
  Ok(Some((prior,terminal,group)))
 }
 #[doc(hidden)] pub fn qualify_expired_recycled_new_admission(&mut self,authority:&super::RecentHistoryAuthority,relative:&str,
  history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
  inventory:&cloudsync_base::remote_recycle::RecycleGroupInventory,now_ms:u64,window_seconds:u32)->Result<Option<RecycleOnlyNewAdmission>>{
  use cloudsync_base::remote_recycle::{recent_reactivation_status,RecentReactivationStatus,RecyclePurgeSelection};
  use cloudsync_base::remote_history::RecentDeleteDecision;
  ensure!(recent_reactivation_status(history,recycle)==RecentReactivationStatus::Active,"actual combined recent route required");
  ensure!(self.recent_delete_decision(Some(authority),relative,now_ms,window_seconds)?==RecentDeleteDecision::NewLogical,"recent deletion is eligible or unresolved");
  let Some((prior,terminal,group))=self.observe_recycled_new_prior(relative,inventory)? else{return Ok(None)};
  let expired=self.require_expired_recent_receipt(authority,group,relative,now_ms,window_seconds)?;
  let inventory_digest=inventory.purge_preview(&RecyclePurgeSelection::All)?.digest;
  let no_reactivation=*blake3::hash(&serde_json::to_vec(&("CS/expired-recent-new-identity/v1",self.scope,self.owner,relative,prior.logical_id,terminal,inventory_digest,history,recycle,expired,now_ms,window_seconds))?).as_bytes();
  Ok(Some(RecycleOnlyNewAdmission{prior,settled_delete:terminal,no_reactivation}))
 }
 #[doc(hidden)] pub fn arm_first_new_publication(&mut self,op:&str,plan:NewPublicationPlan)->Result<ArmedNewPublication>{
  self.arm_new_publication(op,plan,NewAdmission::FirstKnown)
 }
 #[doc(hidden)] pub fn arm_recycle_only_new_publication(&mut self,op:&str,plan:NewPublicationPlan,prior:RecycleOnlyNewAdmission)->Result<ArmedNewPublication>{
  self.arm_new_publication(op,plan,NewAdmission::RecycledNoReactivation{prior})
 }
 fn arm_new_publication(&mut self,op:&str,plan:NewPublicationPlan,admission:NewAdmission)->Result<ArmedNewPublication>{
  plan.validate()?;ensure!(op_id(op),"new publication operation invalid");
  require_new_publication_settled(&self.conn,self.scope,self.owner)?;
  if !schema_present(&self.conn)?{
   cloudsync_workspace_state::ensure_schema(&mut self.conn,NEW_MODULE,1,|tx|{tx.execute_batch(DDL)?;Ok(())})?;
  }
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  require_new_publication_settled(&tx,self.scope,self.owner)?;
  admission.validate_prior(&tx,self.scope,self.owner,&plan)?;
  flow::require_no_pending_projection(&tx,self.scope,self.owner,&plan.relative)?;
  let(raw,b3)=canonical(&ArmedNewPlan{plan:plan.clone(),admission:admission.clone()})?;
  tx.execute("INSERT INTO remote_history_new_publication(scope,owner,op,path_guard,raw,b3,phase) VALUES(?1,?2,?3,?4,?5,?6,1)",params![hex(self.scope),hex(self.owner),op,plan.relative.to_lowercase(),raw,b3])?;
  tx.commit()?;Ok(ArmedNewPublication{scope:self.scope,owner:self.owner,op:op.into(),plan,admission})
 }
 /// Exact positive post-close native publication receipt, atomically enrolled
 /// with its logical identity. No reconstruction from a later path alone.
 #[doc(hidden)] pub fn confirm_first_new_publication(&mut self,ticket:ArmedNewPublication,object:HistoryObjectReceipt,publication_proof:[u8;32])->Result<ConfirmedNewProjection>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner,"new publication owner differs");
  object.validate()?;let plan=ticket.plan;let admission=ticket.admission;plan.validate()?;
  ensure!(object.relative==plan.relative&&object.stored_bytes==Some(plan.logical_bytes)&&publication_proof!=[0;32],"new ordinary publication readback differs");
  let member=PublishedMember{logical_relative:plan.relative.clone(),logical_len:plan.logical_bytes,logical_b3:plan.logical_blake3,
   committed_membership_proof:publication_proof,stored:StoredMember::Ordinary{stored_relative:plan.stored_relative.clone(),object_id:object.object_id,object_version:object.object_version,stored_bytes:plan.logical_bytes}};
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  admission.validate_prior(&tx,self.scope,self.owner,&plan)?;
  let(raw,b3)=canonical(&ArmedNewPlan{plan:plan.clone(),admission:admission.clone()})?;
  let armed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_new_publication WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=1 AND raw=?4 AND b3=?5)",params![hex(self.scope),hex(self.owner),ticket.op,raw,b3],|r|r.get(0))?;
  ensure!(armed,"new publication dispatch receipt not armed");
  let current=logical::enroll(&tx,self.scope,self.owner,member,admission.identity_admission(&plan))?;
  let receipt=NewPublicationReceipt{plan,admission,current,terminal:publication_proof};let(result,result_b3)=canonical(&receipt)?;
  ensure!(tx.execute("UPDATE remote_history_new_publication SET phase=2,receipt=?6,receipt_b3=?7 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=1 AND raw=?4 AND b3=?5",params![hex(self.scope),hex(self.owner),ticket.op,raw,b3,result,result_b3])?==1,"new publication terminal CAS refused");
  tx.commit()?;Ok(ConfirmedNewProjection{scope:self.scope,owner:self.owner,op:ticket.op,receipt})
 }
 /// Restart may project only a positive terminal receipt, never replay an
 /// armed unknown publication. Bound query; no live namespace census here.
 #[doc(hidden)] pub fn pending_new_publication_projections(&self,limit:usize)->Result<Vec<ConfirmedNewProjection>>{
  ensure!((1..=256).contains(&limit),"new projection query limit");
  if !schema_present(&self.conn)?{return Ok(Vec::new())}
  let unknown:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_new_publication WHERE scope=?1 AND (owner<>?2 OR phase=1))",params![hex(self.scope),hex(self.owner)],|r|r.get(0))?;
  ensure!(!unknown,"armed unknown new publication; HOLD");
  let mut stmt=self.conn.prepare("SELECT op,path_guard,raw,b3,receipt,receipt_b3 FROM remote_history_new_publication WHERE scope=?1 AND owner=?2 AND phase=2 ORDER BY path_guard LIMIT ?3")?;
  let mut rows=stmt.query(params![hex(self.scope),hex(self.owner),limit])?;let mut result=Vec::new();
  while let Some(row)=rows.next()?{
   let op:String=row.get(0)?;let guard:String=row.get(1)?;let armed:ArmedNewPlan=decode(&row.get::<_,Vec<u8>>(2)?,&row.get::<_,String>(3)?)?;let plan=armed.plan;
   let receipt:NewPublicationReceipt=decode(&row.get::<_,Vec<u8>>(4)?,&row.get::<_,String>(5)?)?;
   ensure!(op_id(&op)&&plan==receipt.plan&&armed.admission==receipt.admission&&guard==plan.relative.to_lowercase()&&receipt.current.member.logical_relative==plan.relative&&receipt.current.member.committed_membership_proof==receipt.terminal,"new publication projection metadata differs");
   logical::require_settled_first_enroll(&self.conn,&receipt.current,receipt.admission.enrollment_terminal(&plan)?)?;
   result.push(ConfirmedNewProjection{scope:self.scope,owner:self.owner,op,receipt});
  }
  Ok(result)
 }
 #[doc(hidden)] pub fn settle_new_publication_projected(&mut self,ticket:&ConfirmedNewProjection,index_proof:[u8;32])->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner&&index_proof!=[0;32],"new projection owner/proof differs");
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  logical::require_settled_first_enroll(&tx,&ticket.receipt.current,ticket.receipt.admission.enrollment_terminal(&ticket.receipt.plan)?)?;
  let(raw,b3)=canonical(&ticket.receipt)?;
  ensure!(tx.execute("UPDATE remote_history_new_publication SET phase=3,projected=?6 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=2 AND receipt=?4 AND receipt_b3=?5",params![hex(self.scope),hex(self.owner),ticket.op,raw,b3,hex(index_proof)])?==1,"new publication index projection CAS refused");
  tx.commit()?;Ok(())
 }
}

#[cfg(test)]
#[test]
fn first_new_publication_phase_arm_confirm_projection_and_no_replay()->Result<()>{
 let d=tempfile::tempdir()?;let scope=[1;32];let owner=[2;32];
 let c=cloudsync_workspace_state::open(d.path())?;
 let mut journal=HistoryJournal::open(c,scope,owner)?;
 let plan=NewPublicationPlan{relative:"new.txt".into(),stored_relative:"files/new.txt".into(),native_source_identity:"synthetic-source".into(),logical_bytes:12,logical_blake3:[3;32],source_proof:[4;32],absence_proof:[5;32]};
 assert!(journal.pending_new_publication_projections(8)?.is_empty());
 let t=journal.arm_first_new_publication("11111111111111111111111111111111",plan.clone())?;
 assert!(journal.pending_new_publication_projections(8).is_err());
 assert!(journal.arm_first_new_publication("22222222222222222222222222222222",plan.clone()).is_err());
 // Metadata state-machine fixture only. Actual adapter must supply a held
 // native post-close identity/extent/B3 receipt before invoking confirm.
 let object=HistoryObjectReceipt{relative:"new.txt".into(),object_id:"synthetic-object".into(),object_version:"synthetic-generation".into(),stored_bytes:Some(12)};
 let confirmed=journal.confirm_first_new_publication(t,object,[6;32])?;
 assert_eq!(confirmed.current().sequence,1);
 assert!(require_new_publication_settled(&journal.conn,scope,owner).is_err());
 drop(journal);
 let conn=cloudsync_workspace_state::open_existing(d.path())?;
 let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let recovered=journal.pending_new_publication_projections(8)?;
 assert_eq!(recovered.len(),1);assert_eq!(recovered[0].current(),confirmed.current());
 journal.settle_new_publication_projected(&recovered[0],[7;32])?;
 assert!(journal.pending_new_publication_projections(8)?.is_empty());
 assert!(require_new_publication_settled(&journal.conn,scope,owner).is_ok());
 assert!(journal.arm_first_new_publication("33333333333333333333333333333333",plan).is_err());
 Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn actual_bound_parent_first_new_publication_receipt_no_clobber()->Result<()>{
 use cloudsync_store::remote_store::{Store,DirectDispatch};
 let d=tempfile::tempdir()?;
 let root=d.path().join("remote");std::fs::create_dir(&root)?;
 let root=root.canonicalize()?;std::fs::create_dir(root.join("files"))?;
 let local=d.path().join("source");std::fs::write(&local,b"actual new ordinary fixture")?;
 let source=cloudsync_base::upload_source::StableUploadSource::open(&local)?;
 let stored=cloudsync_base::extension_rules::ordinary_files_namespace_path("new.txt")?;
 let (_path,parents)=cloudsync_store::remote_store::direct_local_path_lease(&root,&stored)?.context("actual destination parent")?;
 let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("fixture actual parent")?)?;
 let bytes=std::fs::read(&local)?;let hash=blake3::hash(&bytes);let expected=cloudsync_base::ordinary_file::Identity{size:bytes.len() as u64,digest:hash.to_hex().to_string()};
 let scope=[21;32];let owner=[22;32];let state=d.path().join("state");std::fs::create_dir(&state)?;
 let conn=cloudsync_workspace_state::open(&state)?;let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let plan=NewPublicationPlan{relative:"new.txt".into(),stored_relative:stored.clone(),native_source_identity:source.generation_fingerprint()?,logical_bytes:expected.size,logical_blake3:*hash.as_bytes(),source_proof:[23;32],absence_proof:[24;32]};
 let armed=journal.arm_first_new_publication("55555555555555555555555555555555",plan)?;
 let store=Store::Local(root.clone());let dispatch=DirectDispatch::default();
 let lease=store.direct_publish_local_new_bound_parent(&stored,&parent_id,&source,&expected,&dispatch)?;
 let(lease,object)=lease.history_publication_receipt(&root,"new.txt",&stored,&expected)?;
 assert_eq!(object.stored_bytes,Some(expected.size));assert_eq!(lease.physical()?,object.object_id);
 let proof=*blake3::hash(&serde_json::to_vec(&object)?).as_bytes();
 let projection=journal.confirm_first_new_publication(armed,object,proof)?;
 assert_eq!(projection.current().member.logical_b3,*hash.as_bytes());
 drop(lease);drop(parents);
 assert_eq!(std::fs::read(root.join(&stored))?,bytes);
 assert!(store.direct_publish_local_new_bound_parent(&stored,&parent_id,&source,&expected,&dispatch).is_err());
 assert_eq!(std::fs::read(root.join(&stored))?,bytes);
 // This synthetic direct-index proof exercises terminal metadata phase only;
 // actual product index projection is covered by separate Direct fixture.
 journal.settle_new_publication_projected(&projection,[25;32])?;
 assert!(journal.pending_new_publication_projections(8)?.is_empty());Ok(())
}
