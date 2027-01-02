//! Durable logical current+history group. No physical copies or remote calls.
//! Exact provider-specific recycle/restore/permanent-delete adapter receives
//! one-use member dispatch tickets. Any armed uncertainty leaves all group
//! metadata live, and cannot be retried by reissuing an arm.
use super::*;
use crate::remote_recycle_transport::RestoreStoredLayout;
use cloudsync_base::remote_history::{GroupDeleteKind,HistoryDeleteGroup,HistoryGroupAction,HistoryGroupLocation,HistoryGroupMember,HistoryGroupReceipt,QualifiedHistoryGroup,HistoryGroupRestorePlan,GroupRestoreChoice,RecentDeletedGroup,RecentDeleteDecision,recent_window_ms,decide_recent_delete,ReactivateHistoryPlan,QualifiedHistoryReactivation,CurrentFileVersion};
pub(super) fn ensure_group_schema(conn:&mut Connection)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_recycle_group",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_recycle_group(
   scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,logical_guard TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,
   phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 5),followup_proof TEXT,PRIMARY KEY(scope,op)
  ) WITHOUT ROWID;
  CREATE UNIQUE INDEX remote_history_active_group ON remote_history_recycle_group(scope,logical_guard) WHERE phase IN(0,1,3,5);
  CREATE TABLE remote_history_group_member(
   scope TEXT NOT NULL,op TEXT NOT NULL,ordinal INTEGER NOT NULL,archive_guard TEXT,raw BLOB NOT NULL,b3 TEXT NOT NULL,
   delete_state INTEGER NOT NULL DEFAULT 0 CHECK(delete_state BETWEEN 0 AND 2),deleted BLOB,deleted_b3 TEXT,
   restore_state INTEGER NOT NULL DEFAULT 0 CHECK(restore_state BETWEEN 0 AND 2),restored BLOB,restored_b3 TEXT,
   purge_state INTEGER NOT NULL DEFAULT 0 CHECK(purge_state BETWEEN 0 AND 2),purged BLOB,purged_b3 TEXT,
   PRIMARY KEY(scope,op,ordinal),
   CHECK((deleted IS NULL)=(deleted_b3 IS NULL)),CHECK((delete_state=2)=(deleted IS NOT NULL)),
   CHECK((restored IS NULL)=(restored_b3 IS NULL)),CHECK((restore_state=2)=(restored IS NOT NULL)),
   CHECK((purged IS NULL)=(purged_b3 IS NULL)),CHECK((purge_state=2)=(purged IS NOT NULL))
  ) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_group_restore",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_group_restore(scope TEXT NOT NULL,op TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,PRIMARY KEY(scope,op)) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_recent_delete",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_recent_receipt(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,PRIMARY KEY(scope,op)) WITHOUT ROWID;
    CREATE TABLE remote_history_recent_lookup(scope TEXT NOT NULL,owner TEXT NOT NULL,path_guard TEXT NOT NULL,op TEXT NOT NULL,
      confirmed_ms INTEGER NOT NULL,expires_ms INTEGER NOT NULL,PRIMARY KEY(scope,op),CHECK(expires_ms>=confirmed_ms)) WITHOUT ROWID;
    CREATE INDEX remote_history_recent_path ON remote_history_recent_lookup(scope,owner,path_guard,confirmed_ms,expires_ms);
    CREATE INDEX remote_history_recent_expiry ON remote_history_recent_lookup(scope,owner,expires_ms);
    CREATE TABLE remote_history_recent_clock(scope TEXT PRIMARY KEY,owner TEXT NOT NULL,last_ms INTEGER NOT NULL,window_seconds INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE remote_history_group_path(scope TEXT NOT NULL,owner TEXT NOT NULL,path_guard TEXT NOT NULL,op TEXT NOT NULL,PRIMARY KEY(scope,op)) WITHOUT ROWID;
    CREATE INDEX remote_history_group_path_lookup ON remote_history_group_path(scope,owner,path_guard);")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_group_action_receipt",1,|tx|{
 tx.execute_batch("CREATE TABLE remote_history_group_action_receipt(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,action TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,PRIMARY KEY(scope,op,action)) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_group_completion",1,|tx|{
 tx.execute_batch("CREATE TABLE remote_history_group_completion(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,confirmed_ms INTEGER NOT NULL,proof TEXT NOT NULL,PRIMARY KEY(scope,op)) WITHOUT ROWID; CREATE TABLE remote_history_group_completion_clock(scope TEXT PRIMARY KEY,owner TEXT NOT NULL,last_ms INTEGER NOT NULL) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_group_delay",1,|tx|{
 tx.execute_batch("CREATE TABLE remote_history_group_delay(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,dispatch_proof TEXT NOT NULL,final_proof TEXT,PRIMARY KEY(scope,op)) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_group_origin",1,|tx|{
 tx.execute_batch("CREATE TABLE remote_history_group_origin(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,owned_trash BLOB,owned_trash_b3 TEXT,history_binding BLOB NOT NULL,history_binding_b3 TEXT NOT NULL,PRIMARY KEY(scope,op),CHECK((owned_trash IS NULL)=(owned_trash_b3 IS NULL))) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_reactivation",1,|tx|{
 tx.execute_batch("CREATE TABLE remote_history_reactivation(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,target_guard TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2),preflight TEXT NOT NULL,source_proof TEXT NOT NULL,source_raw BLOB NOT NULL,source_b3 TEXT NOT NULL,publication_proof TEXT,PRIMARY KEY(scope,op)) WITHOUT ROWID;
 CREATE UNIQUE INDEX remote_history_reactivation_target ON remote_history_reactivation(scope,target_guard) WHERE phase<2;
 CREATE TABLE remote_history_reactivation_result(scope TEXT NOT NULL,op TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,proof TEXT NOT NULL,PRIMARY KEY(scope,op)) WITHOUT ROWID;
 CREATE TABLE remote_history_reactivation_member(scope TEXT NOT NULL,op TEXT NOT NULL,ordinal INTEGER NOT NULL,state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 2),receipt BLOB,receipt_b3 TEXT,PRIMARY KEY(scope,op,ordinal),CHECK((receipt IS NULL)=(receipt_b3 IS NULL)),CHECK((state=2)=(receipt IS NOT NULL))) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_reactivation_projection",1,|tx|{
 tx.execute_batch("CREATE TABLE remote_history_reactivation_projection(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,path_guard TEXT NOT NULL,logical_id TEXT NOT NULL,sequence INTEGER NOT NULL,terminal TEXT NOT NULL,projected TEXT,PRIMARY KEY(scope,op)) WITHOUT ROWID;
 CREATE UNIQUE INDEX remote_history_reactivation_projection_pending ON remote_history_reactivation_projection(scope,path_guard) WHERE projected IS NULL;
 CREATE INDEX remote_history_reactivation_terminal ON remote_history_reactivation(scope,phase);")?;Ok(())
 })
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i64)]
enum Phase{Deleting=0,Recycled=1,PermanentlyDeleted=2,Restoring=3,Restored=4,Purging=5}
impl Phase{
 fn decode(v:i64)->Result<Self>{Ok(match v{0=>Self::Deleting,1=>Self::Recycled,2=>Self::PermanentlyDeleted,3=>Self::Restoring,4=>Self::Restored,5=>Self::Purging,_=>anyhow::bail!("invalid history group phase")})}
 fn active_action(self,kind:GroupDeleteKind)->Result<HistoryGroupAction>{
  Ok(match self{Self::Deleting=>match kind{GroupDeleteKind::Recycle=>HistoryGroupAction::Recycle,GroupDeleteKind::Permanent=>HistoryGroupAction::PermanentDelete},
   Self::Restoring=>HistoryGroupAction::Restore,Self::Purging=>HistoryGroupAction::PurgeRecycle,_=>anyhow::bail!("history group has no active phase")})
 }
}
fn columns(action:HistoryGroupAction)->(&'static str,&'static str,&'static str){
 match action{HistoryGroupAction::Recycle|HistoryGroupAction::PermanentDelete=>("delete_state","deleted","deleted_b3"),
  HistoryGroupAction::Restore=>("restore_state","restored","restored_b3"),HistoryGroupAction::PurgeRecycle=>("purge_state","purged","purged_b3"),HistoryGroupAction::ReactivateHistory=>unreachable!("separate reactivation state")}
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRestorePlan{plan:HistoryGroupRestorePlan,layout:RestoreStoredLayout}
/// Cannot be created outside the durable member arm CAS.
#[doc(hidden)] pub struct ArmedHistoryGroupMember{
 scope:[u8;32],owner:[u8;32],op:String,ordinal:usize,action:HistoryGroupAction,
 member:HistoryGroupMember,source_id:String,source_version:String,recycle_locator:Option<String>,restore_target:Option<String>,restore_layout:Option<RestoreStoredLayout>,owned_trash:Option<TrashRootProof>,
}
impl ArmedHistoryGroupMember{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 #[doc(hidden)] pub fn op(&self)->&str{&self.op}
 pub(crate) fn ordinal(&self)->usize{self.ordinal}
 pub(crate) fn action(&self)->HistoryGroupAction{self.action}
 pub(crate) fn member(&self)->&HistoryGroupMember{&self.member}
 pub(crate) fn source_id(&self)->&str{&self.source_id}
 pub(crate) fn source_version(&self)->&str{&self.source_version}
 pub(crate) fn recycle_locator(&self)->Option<&str>{self.recycle_locator.as_deref()}
 pub(crate) fn restore_target(&self)->Option<&str>{self.restore_target.as_deref()}
 pub(crate) fn restore_layout(&self)->Option<&RestoreStoredLayout>{self.restore_layout.as_ref()}
 pub(crate) fn owned_trash(&self)->Option<&TrashRootProof>{self.owned_trash.as_ref()}
}
/// The same shared group can contain only current. Never create a history
/// root merely to recycle a file, or adopt an unknown existing history root.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="kind",rename_all="snake_case")]
enum HistoryGroupBinding{Owned{proof:ScopeProof},KnownAbsent{root_id:String,absence_proof:[u8;32]}}
pub struct GroupHistoryAuthority{scope:[u8;32],owner:[u8;32],binding:HistoryGroupBinding}
impl GroupHistoryAuthority{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn history_proof(&self)->Option<&ScopeProof>{match &self.binding{HistoryGroupBinding::Owned{proof}=>Some(proof),_=>None}}
 pub(crate) fn root_id(&self)->&str{match &self.binding{HistoryGroupBinding::Owned{proof}=>&proof.root_id,HistoryGroupBinding::KnownAbsent{root_id,..}=>root_id}}
}
impl HistoryJournal{
 #[doc(hidden)] pub fn bind_group_owned_history(&self,proof:&ScopeProof)->Result<GroupHistoryAuthority>{
  self.require_owned_root(proof)?;Ok(GroupHistoryAuthority{scope:self.scope,owner:self.owner,binding:HistoryGroupBinding::Owned{proof:proof.clone()}})
 }
 /// Independent actual remote-root/absence probe from adapter is mandatory.
 /// If a history root was ever reserved or any row exists, this cannot issue
 /// an empty-history authority. History OFF alone proves nothing.
 #[doc(hidden)] pub fn bind_group_no_owned_history(&self,root_id:&str,actual_absence:[u8;32])->Result<GroupHistoryAuthority>{
  ensure!(identity(root_id)&&actual_absence!=[0;32],"actual history root absence not proved");
  let scope=hex(self.scope);let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_root WHERE scope=?1) OR EXISTS(SELECT 1 FROM remote_history_archive WHERE scope=?1) OR EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1) OR EXISTS(SELECT 1 FROM remote_history_purge WHERE scope=?1) OR EXISTS(SELECT 1 FROM remote_history_directory WHERE scope=?1)",params![scope],|r|r.get(0))?;
  ensure!(!exists,"owned history evidence exists; cannot claim no history root");
  Ok(GroupHistoryAuthority{scope:self.scope,owner:self.owner,binding:HistoryGroupBinding::KnownAbsent{root_id:root_id.into(),absence_proof:actual_absence}})
 }
 pub(crate) fn require_group_binding(&self,a:&GroupHistoryAuthority)->Result<()>{
  self.read_view().require_group_binding(a)
 }
 /// Resume against actual live remote root and the exact durably recorded
 /// group binding, not a guessed history root. For a current-only group
 /// originally observed absent, later history enrolment does not alter that
 /// immutable old group membership.
 pub(crate) fn resume_group_history_authority(&self,op:&str,actual_root_id:&str,actual_history:Option<&ScopeProof>)->Result<GroupHistoryAuthority>{
  self.read_view().resume_group_history_authority(op,actual_root_id,actual_history)
 }
 #[doc(hidden)] pub fn group_archive_metadata_census(&self,a:&GroupHistoryAuthority)->Result<(u64,Vec<ArchivedVersion>)>{
  self.require_group_binding(a)?;
  if let Some(proof)=a.history_proof(){return self.archive_metadata_census(proof)}
  let HistoryGroupBinding::KnownAbsent{root_id,absence_proof}=&a.binding else{unreachable!()};
  self.bind_group_no_owned_history(root_id,*absence_proof)?;
  let scope=hex(self.scope);
  let pending:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recycle_group WHERE scope=?1 AND phase IN(0,3,5)) OR EXISTS(SELECT 1 FROM remote_history_reactivation WHERE scope=?1 AND phase<2)",params![scope],|r|r.get(0))?;
  ensure!(!pending,"current-only group inventory unresolved");
  let seq:u64=self.conn.query_row("SELECT 1+(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND delete_state=2)+(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND restore_state=2)+(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND purge_state=2)",params![scope],|r|r.get(0))?;
  Ok((seq,Vec::new()))
 }
}
/// Persisted follow-up authority, used only for local receipt settlement.
/// Never produces a new operation ticket or adopts a provider object.
pub(super) struct PositiveRecycleRecoveryGroup{
 pub(super) authority:GroupHistoryAuthority,
 pub(super) plan:HistoryDeleteGroup,
 pub(super) action:HistoryGroupAction,
 pub(super) origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,
 pub(super) followup_proof:[u8;32],
 pub(super) trash:Option<TrashRootProof>,
}
pub(super) struct PositiveRecycleRecoveryMember{
 pub(super) receipt:HistoryGroupReceipt,
 pub(super) object_id:String,
 pub(super) object_version:String,
 pub(super) locator:String,
 pub(super) stored_bytes:Option<u64>,
}
impl HistoryJournal{
 pub(super) fn positive_recycle_recovery_group(&self,op:&str)->Result<PositiveRecycleRecoveryGroup>{
  ensure!(op_id(op),"invalid durable recycle recovery op");
  let scope=hex(self.scope);let owner=hex(self.owner);
  let(raw,b3,phase,logical,preflight):(Vec<u8>,String,i64,String,String)=self.conn.query_row(
   "SELECT raw,b3,phase,logical_guard,followup_proof FROM remote_history_recycle_group WHERE scope=?1 AND owner=?2 AND op=?3",
   params![scope,owner,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
  let plan:HistoryDeleteGroup=decode(&raw,&b3)?;
  ensure!(plan.kind==GroupDeleteKind::Recycle&&plan.scope==self.scope&&plan.owner==self.owner&&plan.logical_id!=[0;32]
   &&logical==hex(plan.logical_id)&&!plan.members.is_empty(),"durable recycle recovery group differs");
  let phase=Phase::decode(phase)?;
  ensure!(matches!(phase,Phase::Restoring|Phase::Purging),"recycle recovery group is not an active follow-up");
  let action=phase.active_action(plan.kind)?;
  let (r,b):(Vec<u8>,String)=self.conn.query_row("SELECT history_binding,history_binding_b3 FROM remote_history_group_origin WHERE scope=?1 AND owner=?2 AND op=?3",
   params![scope,owner,op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let authority=GroupHistoryAuthority{scope:self.scope,owner:self.owner,binding:decode(&r,&b)?};
  self.require_group_binding(&authority)?;
  ensure!(self.group(&authority,op,&plan)?==phase,"recycle recovery phase drift");
  let trash=self.group_owned_trash(op)?;
  ensure!(trash.as_ref().is_none_or(|p|p.root_id==authority.root_id()),"recycle recovery trash root differs");
  let origin=if trash.is_some(){cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed}else{cloudsync_base::remote_recycle::RecycledGroupOrigin::Native};
  let prior=self.settled_group_action_receipt(op,HistoryGroupAction::Recycle)?;
  ensure!(prior.scope==self.scope&&prior.owner==self.owner&&prior.group_op==op&&prior.origin==Some(origin),"recycle recovery original receipt differs");
  self.require_no_reactivation(op)?;
  logical_group_version(&self.conn,self.scope,self.owner,&plan,crate::remote_history_logical_identity::IdentityState::Recycled)?;
  let followup_proof=*blake3::Hash::from_hex(preflight)?.as_bytes();
  ensure!(followup_proof!=[0;32],"recycle recovery follow-up proof absent");
  if action==HistoryGroupAction::Restore{self.group_restore_binding(op,&plan)?;}
  Ok(PositiveRecycleRecoveryGroup{authority,plan,action,origin,followup_proof,trash})
 }
 pub(super) fn positive_recycle_recovery_member(&self,group:&PositiveRecycleRecoveryGroup,op:&str,ordinal:usize)->Result<Option<PositiveRecycleRecoveryMember>>{
  let member=group.plan.members.get(ordinal).context("recycle recovery ordinal out of range")?;
  let(state,col,col_b3)=columns(group.action);
  let(m,mb,n,r,rb):(Vec<u8>,String,i64,Option<Vec<u8>>,Option<String>)=self.conn.query_row(
   &format!("SELECT raw,b3,{state},{col},{col_b3} FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=?3"),
   params![hex(self.scope),op,ordinal],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
  ensure!(&decode::<HistoryGroupMember>(&m,&mb)?==member,"recycle recovery member plan differs");
  if n==0||n==1{ensure!(r.is_none()&&rb.is_none(),"recycle recovery incomplete member has a receipt");return Ok(None)}
  ensure!(n==2,"invalid recycle recovery member state");
  let receipt:HistoryGroupReceipt=decode(&r.context("positive recycle recovery receipt absent")?,&rb.context("positive recycle recovery digest absent")?)?;
  let(object_id,object_version,locator)=self.member_source(op,ordinal,group.action,member)?;
  if group.action==HistoryGroupAction::Restore{
   let target=self.group_restore_plan(op,&group.plan)?;
   receipt.validate_restore_to(&object_id,&object_version,member,target.target_relatives.get(ordinal).context("recycle recovery restore target absent")?)?;
  }else{receipt.validate(group.action,&object_id,&object_version,member)?;}
  let stored_bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
  Ok(Some(PositiveRecycleRecoveryMember{receipt,object_id,object_version,locator:locator.context("recycle recovery locator absent")?,stored_bytes}))
 }
 fn group(&self,authority:&GroupHistoryAuthority,op:&str,plan:&HistoryDeleteGroup)->Result<Phase>{
  self.read_view().group(authority,op,plan)
 }
 /// The caller independently verified complete actual provider inventory and
 /// exact current source. Recheck all durable CS rows before reserving the
 /// entire group. No history member is physically altered during reserve.
 pub(crate) fn reserve_delete_group(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,owned_route:Option<&OwnedTrashRoute>)->Result<()>{
  self.reserve_delete_group_inner(authority,cap,op,plan,owned_route,None)
 }
 pub(crate) fn reserve_delayed_delete_group(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,owned_route:Option<&OwnedTrashRoute>,delay:&crate::remote_delete_delay::ArmedDelayedDelete)->Result<()>{
  self.reserve_delete_group_inner(authority,cap,op,plan,owned_route,Some(delay))
 }
 fn reserve_delete_group_inner(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,owned_route:Option<&OwnedTrashRoute>,delay:Option<&crate::remote_delete_delay::ArmedDelayedDelete>)->Result<()>{
  self.require_group_binding(authority)?;cap.require(self.scope,plan.kind)?;
  let owned_trash=if let Some(route)=owned_route{ensure!(plan.kind==GroupDeleteKind::Recycle,"owned trash route cannot permanently delete");self.require_owned_trash_route(route)?;ensure!(route.proof().root_id==authority.root_id(),"trash and group root differ");Some(canonical(route.proof())?)}else{None};
  ensure!(op_id(op)&&plan.scope==self.scope&&plan.owner==self.owner&&plan.logical_id!=[0;32],"history group scope invalid");
  let (seq,records)=self.group_archive_metadata_census(authority)?;
  ensure!(seq==plan.inventory_sequence,"history group inventory changed");
  let current=match plan.members.last(){Some(HistoryGroupMember::Current(v))=>v,_=>anyhow::bail!("history group current file absent")};
  ensure!(current.logical_id==plan.logical_id&&identity(&current.object_id)&&identity(&current.object_version)&&wps365_sdk::model::valid_path(&current.relative)&&!wps365_sdk::model::has_reserved_dot_segment(&current.relative),"history group current identity invalid");
  let archived:Vec<_>=records.into_iter().filter(|v|v.logical_id==plan.logical_id).map(HistoryGroupMember::Archived).collect();
  ensure!(plan.members.len()==archived.len()+1&&plan.members[..archived.len()]==archived
   &&archived.iter().all(|m|m.object_id()!=current.object_id),"history group incomplete or current/archive alias");
  let(raw,b3)=canonical(plan)?;let(hb,hbb)=canonical(&authority.binding)?;let scope=hex(self.scope);
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  use crate::remote_history_logical_identity as ids;
  flow::require_no_pending_projection(&tx,self.scope,self.owner,&current.relative)?;
  let live_identity=ids::require_ordinary_version(&tx,self.scope,self.owner,current.logical_id,&current.relative,&current.object_id,&current.object_version,current.stored_bytes,ids::IdentityState::Live)?;
  if let Some(delay)=delay{
   ensure!(delay.intent().baseline_proof==live_identity.member.committed_membership_proof,"delayed group committed baseline proof differs");
  }
  let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND logical_guard=?2 AND phase<4)",params![scope,hex(plan.logical_id)],|r|r.get(0))?;
  ensure!(!active,"history replacement remains pending for this logical file");
  tx.execute("INSERT INTO remote_history_recycle_group(scope,owner,op,logical_guard,raw,b3,phase) VALUES(?1,?2,?3,?4,?5,?6,0)",params![scope,hex(self.owner),op,hex(plan.logical_id),raw,b3])?;
  let(trash,trash_b3)=owned_trash.map(|(a,b)|(Some(a),Some(b))).unwrap_or((None,None));
  tx.execute("INSERT INTO remote_history_group_origin(scope,owner,op,owned_trash,owned_trash_b3,history_binding,history_binding_b3) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![scope,hex(self.owner),op,trash,trash_b3,hb,hbb])?;
  tx.execute("INSERT INTO remote_history_group_path(scope,owner,path_guard,op) VALUES(?1,?2,?3,?4)",params![scope,hex(self.owner),current.relative.to_lowercase(),op])?;
  for (ordinal,member) in plan.members.iter().enumerate(){
   let(raw,b3)=canonical(member)?;let archive=match member{HistoryGroupMember::Archived(v)=>Some(v.archive_relative.to_lowercase()),_=>None};
   tx.execute("INSERT INTO remote_history_group_member(scope,op,ordinal,archive_guard,raw,b3) VALUES(?1,?2,?3,?4,?5,?6)",params![scope,op,ordinal,archive,raw,b3])?;
  }
  if let Some(delay)=delay{
   let d=delay.intent();ensure!(delay.scope()==self.scope&&delay.owner()==self.owner&&d.logical_id==current.logical_id&&d.relative==current.relative&&d.expected_remote_id==current.object_id&&d.expected_remote_version==current.object_version,"delayed group predecessor differs");
   let(raw,b3,dispatch)=crate::remote_delete_delay::bind_armed_group(&tx,delay,op)?;
   tx.execute("INSERT INTO remote_history_group_delay(scope,owner,op,raw,b3,dispatch_proof) VALUES(?1,?2,?3,?4,?5,?6)",params![scope,hex(self.owner),op,raw,b3,dispatch])?;
  }
  tx.commit()?;Ok(())
 }
 fn group_owned_trash(&self,op:&str)->Result<Option<TrashRootProof>>{
  self.read_view().group_owned_trash(op)
 }
 fn member_source(&self,op:&str,ordinal:usize,action:HistoryGroupAction,member:&HistoryGroupMember)->Result<(String,String,Option<String>)>{
  if matches!(action,HistoryGroupAction::Recycle|HistoryGroupAction::PermanentDelete){
   return Ok((member.object_id().into(),member.object_version().into(),None));
  }
  let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT deleted,deleted_b3 FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=?3 AND delete_state=2",params![hex(self.scope),op,ordinal],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let receipt:HistoryGroupReceipt=decode(&raw,&b3)?;
  receipt.validate(HistoryGroupAction::Recycle,member.object_id(),member.object_version(),member)?;
  match receipt.location{HistoryGroupLocation::Recycled{locator,object_id,object_version}=>Ok((object_id,object_version,Some(locator))),_=>anyhow::bail!("exact member recycle receipt absent")}
 }
 fn group_restore_binding(&self,op:&str,plan:&HistoryDeleteGroup)->Result<(HistoryGroupRestorePlan,Option<RestoreStoredLayout>,String)>{
  let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT raw,b3 FROM remote_history_group_restore WHERE scope=?1 AND op=?2",params![hex(self.scope),op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let(target,layout)=if let Ok(bound)=decode::<StoredRestorePlan>(&raw,&b3){(bound.plan,Some(bound.layout))}
   else{(decode::<HistoryGroupRestorePlan>(&raw,&b3)?,None)};
  ensure!(plan.restore_plan(target.choice.clone())?==target,"durable group restore plan differs");
  if let Some(l)=&layout{
   let logical=target.target_relatives.last().context("restore logical target absent")?;
   ensure!(l.scope==self.scope&&l.owner==self.owner&&l.group_op==op&&&l.logical==logical
    &&cloudsync_base::extension_rules::ordinary_files_namespace_path(logical)?==l.stored&&!l.parent_id.is_empty()&&!l.root_id.is_empty()&&l.content_b3!=[0;32],"durable encoded group restore layout differs");
  }
  Ok((target,layout,b3))
 }
 fn group_restore_plan(&self,op:&str,plan:&HistoryDeleteGroup)->Result<HistoryGroupRestorePlan>{Ok(self.group_restore_binding(op,plan)?.0)}
 /// Read-only exact recycled predecessor for an actual platform adapter.
 #[doc(hidden)] pub fn restore_prior_member(&self,record:&cloudsync_base::remote_recycle::RecycledGroupRecord)->Result<crate::remote_history_logical_identity::LogicalIdentity>{
  self.read_view().restore_prior_member(record)
 }
 pub(crate) fn arm_group_member(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,ordinal:usize)->Result<ArmedHistoryGroupMember>{
  cap.require(self.scope,plan.kind)?;let phase=self.group(authority,op,plan)?;let action=phase.active_action(plan.kind)?;
  logical_group_version(&self.conn,self.scope,self.owner,plan,if phase==Phase::Deleting{crate::remote_history_logical_identity::IdentityState::Live}else{crate::remote_history_logical_identity::IdentityState::Recycled})?;
  let member=plan.members.get(ordinal).context("history group ordinal")?;
  let(source_id,source_version,recycle_locator)=self.member_source(op,ordinal,action,member)?;
  let owned_trash=self.group_owned_trash(op)?;
  let(restore_target,restore_layout)=if action==HistoryGroupAction::Restore{
   let(target,layout,_)=self.group_restore_binding(op,plan)?;
   let current=matches!(member,HistoryGroupMember::Current(_));
   if let Some(l)=&layout{ensure!(l.root_id==authority.root_id(),"restore stored root differs")}
   (Some(target.target_relatives.get(ordinal).context("restore target ordinal")?.clone()),if current{layout}else{None})
  }else{(None,None)};
  let(raw,b3)=canonical(member)?;let(state,_,_)=columns(action);let scope=hex(self.scope);
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let prior:bool=tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal<?3 AND {state}<>2)"),params![scope,op,ordinal],|r|r.get(0))?;
  ensure!(!prior,"history group predecessor not confirmed");
  ensure!(tx.execute(&format!("UPDATE remote_history_group_member SET {state}=1 WHERE scope=?1 AND op=?2 AND ordinal=?3 AND raw=?4 AND b3=?5 AND {state}=0"),params![scope,op,ordinal,raw,b3])?==1,"history group member arm CAS refused");
  tx.commit()?;Ok(ArmedHistoryGroupMember{scope:self.scope,owner:self.owner,op:op.into(),ordinal,action,member:member.clone(),source_id,source_version,recycle_locator,restore_target,restore_layout,owned_trash})
 }
 /// The actual adapter supplies independently verified receipt after the
 /// issued member operation, or exact reconciliation of the armed member.
 /// A provider success code or a guessed recycled path is insufficient.
 pub(crate) fn record_group_member(&mut self,authority:&GroupHistoryAuthority,op:&str,plan:&HistoryDeleteGroup,ordinal:usize,receipt:&HistoryGroupReceipt)->Result<()>{
  let phase=self.group(authority,op,plan)?;let action=phase.active_action(plan.kind)?;
  let member=plan.members.get(ordinal).context("history group ordinal")?;
  let(id,version,_)=self.member_source(op,ordinal,action,member)?;
  if action==HistoryGroupAction::Restore{let target=self.group_restore_plan(op,plan)?;receipt.validate_restore_to(&id,&version,member,target.target_relatives.get(ordinal).context("restore target ordinal")?)?;}else{receipt.validate(action,&id,&version,member)?;}
  let(raw,b3)=canonical(member)?;let(rr,rb)=canonical(receipt)?;let(state,col,col_b3)=columns(action);
  ensure!(self.conn.execute(&format!("UPDATE remote_history_group_member SET {state}=2,{col}=?6,{col_b3}=?7 WHERE scope=?1 AND op=?2 AND ordinal=?3 AND raw=?4 AND b3=?5 AND {state}=1"),params![hex(self.scope),op,ordinal,raw,b3,rr,rb])?==1,"history group receipt CAS refused");Ok(())
 }
 /// A restore/purge follows a complete recycled group only. The actual
 /// adapter has verified all exact recycled members and, for restore, every
 /// target absent under its verified parent BEFORE any dispatch. Purge
 /// requires the existing explicit irreversible whole-object confirmation.
 pub(crate) fn begin_group_restore(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,target:&HistoryGroupRestorePlan,preflight:[u8;32])->Result<()>{
  self.begin_group_restore_bound(authority,cap,op,plan,target,preflight,None)
 }
 pub(crate) fn begin_group_restore_bound(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,target:&HistoryGroupRestorePlan,preflight:[u8;32],layout:Option<RestoreStoredLayout>)->Result<()>{
  self.begin_group_restore_with_local_projection(authority,cap,op,plan,target,preflight,layout,None)
 }
 pub(crate) fn begin_group_restore_with_local_projection(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,target:&HistoryGroupRestorePlan,preflight:[u8;32],layout:Option<RestoreStoredLayout>,local:Option<super::restore_projection::LocalRestorePlan>)->Result<()>{
  let prior=logical_group_version(&self.conn,self.scope,self.owner,plan,crate::remote_history_logical_identity::IdentityState::Recycled)?;
  if let Some(local)=&local{
   local.validate()?;
   ensure!(self.group_owned_trash(op)?.is_some()&&local.scope==self.scope&&local.owner==self.owner&&local.group_op==op
    &&local.logical_id==prior.logical_id&&local.bytes==prior.member.logical_len&&local.blake3==prior.member.logical_b3
    &&target.target_relatives.last()==Some(&local.relative),"local restore intent differs from exact group/target");
  }
  let crate::remote_history_logical_identity::StoredMember::Ordinary{stored_relative,..}=&prior.member.stored else{anyhow::bail!("packed restore requires catalog")};
  if let Some(l)=&layout{
   let logical=target.target_relatives.last().context("restore logical target absent")?;
   ensure!(self.group_owned_trash(op)?.is_some()&&l.scope==self.scope&&l.owner==self.owner&&l.root_id==authority.root_id()
    &&l.group_op==op&&&l.logical==logical&&l.content_b3==prior.member.logical_b3&&!l.parent_id.is_empty()
    &&cloudsync_base::extension_rules::ordinary_files_namespace_path(&prior.member.logical_relative)?==*stored_relative
    &&cloudsync_base::extension_rules::ordinary_files_namespace_path(logical)?==l.stored,"actual encoded restore layout differs");
  }else{ensure!(stored_relative==&prior.member.logical_relative,"encoded restore requires actual physical target mapping; HOLD before dispatch")}
  cap.require(self.scope,GroupDeleteKind::Recycle)?; self.require_no_reactivation(op)?;
  ensure!(plan.kind==GroupDeleteKind::Recycle&&self.group(authority,op,plan)?==Phase::Recycled&&preflight!=[0;32]
    &&plan.restore_plan(target.choice.clone())?==*target,"history group restore target or preflight differs");
  let(raw,b3)=match layout{Some(layout)=>canonical(&StoredRestorePlan{plan:target.clone(),layout})?,None=>canonical(target)?};let scope=hex(self.scope);
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  tx.execute("INSERT INTO remote_history_group_restore(scope,op,raw,b3) VALUES(?1,?2,?3,?4)",params![scope,op,raw,b3])?;
  if let Some(local)=local.as_ref(){super::restore_projection::reserve(&tx,local)?;}
  ensure!(tx.execute("UPDATE remote_history_recycle_group SET phase=3,followup_proof=?3 WHERE scope=?1 AND op=?2 AND phase=1",params![scope,op,hex(preflight)])?==1,"history group restore CAS refused");
  tx.commit()?;Ok(())
 }
 pub(crate) fn begin_group_followup(&mut self,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup,action:HistoryGroupAction,preflight:[u8;32],irreversible_confirmed:bool)->Result<()>{
  cap.require(self.scope,GroupDeleteKind::Recycle)?;self.require_no_reactivation(op)?;ensure!(plan.kind==GroupDeleteKind::Recycle&&self.group(authority,op,plan)?==Phase::Recycled&&preflight!=[0;32],"history group followup preflight invalid");
  if action==HistoryGroupAction::Restore{return self.begin_group_restore(authority,cap,op,plan,&plan.restore_plan(GroupRestoreChoice::Original)?,preflight)}
  logical_group_version(&self.conn,self.scope,self.owner,plan,crate::remote_history_logical_identity::IdentityState::Recycled)?;
  let phase=match action{HistoryGroupAction::PurgeRecycle if irreversible_confirmed=>Phase::Purging,_=>anyhow::bail!("history group followup not explicitly authorized")};
  ensure!(self.conn.execute("UPDATE remote_history_recycle_group SET phase=?3,followup_proof=?4 WHERE scope=?1 AND op=?2 AND phase=1",params![hex(self.scope),op,phase as i64,hex(preflight)])?==1,"history group followup CAS refused");Ok(())
 }
 /// Finish only after EVERY exact member receipt. Recycled history is
 /// excluded from normal history inventory but retained in the durable group.
 /// Restoration rebinds the original archive records to their actual new
 /// provider IDs/versions. Permanent delete marks exact own records purged.
 /// Current configured window rotation; only auxiliary lookup rows expire.
 /// Never delete a durable group, recycle receipt or any provider object.
 /// SQLite index query is bounded, no memory LRU or full-table load.
 pub(crate) fn rotate_recent_delete_lookup(&mut self,proof:&ScopeProof,now_ms:u64,window_seconds:u32)->Result<()>{
  self.require_owned_root(proof)?;let ttl=recent_window_ms(window_seconds)?;
  ensure!(now_ms<=i64::MAX as u64&&now_ms.checked_add(ttl).is_some_and(|x|x<=i64::MAX as u64),"recent deletion clock range");
  let scope=hex(self.scope);let owner=hex(self.owner);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let prior:Option<(String,u64,u32)>=tx.query_row("SELECT owner,last_ms,window_seconds FROM remote_history_recent_clock WHERE scope=?1",params![scope],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
  if let Some((old_owner,last,old_window))=prior{
   ensure!(old_owner==owner&&now_ms>=last,"recent deletion clock or owner changed; HOLD");
   if old_window!=window_seconds{
    tx.execute("UPDATE remote_history_recent_lookup SET expires_ms=confirmed_ms+?3 WHERE scope=?1 AND owner=?2",params![scope,owner,ttl])?;
   }
  }
  tx.execute("INSERT INTO remote_history_recent_clock(scope,owner,last_ms,window_seconds) VALUES(?1,?2,?3,?4)
    ON CONFLICT(scope) DO UPDATE SET last_ms=excluded.last_ms,window_seconds=excluded.window_seconds",params![scope,owner,now_ms,window_seconds])?;
  tx.execute("DELETE FROM remote_history_recent_lookup WHERE scope=?1 AND owner=?2 AND expires_ms<?3",params![scope,owner,now_ms])?;
  tx.commit()?;Ok(())
 }
 /// Complete bounded lookup immediately during actual local/remote reconcile,
 /// not from a watcher event. Recent index row must match retained durable
 /// group receipt, exact current path, and confirmed recycled phase. Multiple
 /// matches are HOLD. Any active group transition for that same path is HOLD.
 pub(crate) fn recent_delete_decision(&mut self,authority:Option<&RecentHistoryAuthority>,relative:&str,now_ms:u64,window_seconds:u32)->Result<RecentDeleteDecision>{
  // Native or disabled route must not execute any recent lookup. Actual
  // reconcile still independently fences in-flight current operations.
  let Some(authority)=authority else{return Ok(RecentDeleteDecision::NewLogical)};
  self.require_recent_history_authority(authority)?;self.rotate_recent_delete_lookup(authority.history(),now_ms,window_seconds)?;
  ensure!(wps365_sdk::model::valid_path(relative)&&!wps365_sdk::model::has_reserved_dot_segment(relative),"invalid recent path");
  let scope=hex(self.scope);let owner=hex(self.owner);let path=relative.to_lowercase();
  let tx=self.conn.unchecked_transaction()?;
  // Composite normalized-path index, no JSON scan or entire table materialization.
  // Old group schema created before this cohort has no runtime callers yet;
  // unexpected orphan group path authority is a HOLD rather than absence.
  let orphan:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recycle_group g LEFT JOIN remote_history_group_path p ON g.scope=p.scope AND g.op=p.op AND g.owner=p.owner WHERE g.scope=?1 AND g.owner=?2 AND g.phase IN(0,1,3,5) AND p.op IS NULL)",params![scope,owner],|r|r.get(0))?;
  ensure!(!orphan,"recent deletion group path index incomplete");
  let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_group_path p JOIN remote_history_recycle_group g ON p.scope=g.scope AND p.op=g.op AND p.owner=g.owner WHERE p.scope=?1 AND p.owner=?2 AND p.path_guard=?3 AND (g.phase IN(0,3,5) OR EXISTS(SELECT 1 FROM remote_history_reactivation a WHERE a.scope=g.scope AND a.op=g.op AND a.phase<2)))",params![scope,owner,path],|r|r.get(0))?;
  if pending{return Ok(RecentDeleteDecision::Hold)}
  let records={
   let mut stmt=tx.prepare("SELECT r.raw,r.b3,g.raw,g.b3,g.phase,l.confirmed_ms,o.owned_trash,o.owned_trash_b3 FROM remote_history_recent_lookup l
    LEFT JOIN remote_history_recent_receipt r ON l.scope=r.scope AND l.op=r.op AND l.owner=r.owner
    LEFT JOIN remote_history_recycle_group g ON l.scope=g.scope AND l.op=g.op AND l.owner=g.owner
    LEFT JOIN remote_history_group_origin o ON o.scope=l.scope AND o.op=l.op AND o.owner=l.owner
    WHERE l.scope=?1 AND l.owner=?2 AND l.path_guard=?3 AND l.expires_ms>=?4 ORDER BY l.confirmed_ms DESC LIMIT 2")?;
   let rows=stmt.query_map(params![scope,owner,path,now_ms],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,u64>(5)?,r.get::<_,Vec<u8>>(6)?,r.get::<_,String>(7)?)))?;
   let mut out=Vec::new();
   for row in rows{
    let(r,rb,g,gb,phase,confirmed,trash,tb)=row?;ensure!(&decode::<TrashRootProof>(&trash,&tb)?==authority.trash(),"recent group is not same CS-owned trash");let receipt:RecentDeletedGroup=decode(&r,&rb)?;let plan:HistoryDeleteGroup=decode(&g,&gb)?;
    ensure!(phase==Phase::Recycled as i64&&plan.scope==self.scope&&plan.owner==self.owner&&plan.logical_id==receipt.logical_id&&receipt.confirmed_unix_ms==confirmed,"recent deletion durable receipt mismatch");
    let current=match plan.members.last(){Some(HistoryGroupMember::Current(v))=>v,_=>anyhow::bail!("recent group current missing")};
    ensure!(current.relative==receipt.original_relative,"recent group actual path differs");out.push(receipt);
   }
   out
  };
  tx.commit()?;decide_recent_delete(self.scope,self.owner,relative,now_ms,window_seconds,true,true,true,false,&records)
 }
 /// A missing recent lookup alone never authorizes a fresh identity.
 /// Require the retained positive receipt and its exact original trash
 /// binding, still recycled, and strictly past the current owner's window.
 pub(super) fn require_expired_recent_receipt(&self,authority:&RecentHistoryAuthority,group:&cloudsync_base::remote_recycle::RecycledGroupRecord,relative:&str,now_ms:u64,window_seconds:u32)->Result<RecentDeletedGroup>{
  self.require_recent_history_authority(authority)?;
  let (raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT raw,b3 FROM remote_history_recent_receipt WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(self.scope),hex(self.owner),group.group_op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let receipt:RecentDeletedGroup=decode(&raw,&b3)?;
  ensure!(receipt.scope==self.scope&&receipt.owner==self.owner&&receipt.logical_id==group.plan.logical_id&&receipt.original_relative==relative&&receipt.group_op==group.group_op&&receipt.confirmed_unix_ms==group.confirmed_unix_ms
   &&self.group_owned_trash(&group.group_op)?.as_ref()==Some(authority.trash()),"expired durable recent receipt differs");
  let expiry=receipt.confirmed_unix_ms.checked_add(recent_window_ms(window_seconds)?).context("recent expiry overflow")?;
  ensure!(now_ms>expiry,"recent deletion has not expired");
  let pending:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recent_lookup WHERE scope=?1 AND owner=?2 AND op=?3)",params![hex(self.scope),hex(self.owner),group.group_op],|r|r.get(0))?;
  ensure!(!pending,"expired recent lookup still present");
  Ok(receipt)
 }
 pub(crate) fn finish_group_phase(&mut self,authority:&GroupHistoryAuthority,op:&str,plan:&HistoryDeleteGroup,confirmed_now_ms:u64,window_seconds:u32,recent:Option<&RecentHistoryAuthority>)->Result<()>{
  let phase=self.group(authority,op,plan)?;let action=phase.active_action(plan.kind)?;
  let owned_origin=self.group_owned_trash(op)?;
  let recent=if let Some(a)=recent{self.require_recent_history_authority(a)?;ensure!(authority.history_proof()==Some(a.history())&&owned_origin.as_ref()==Some(a.trash()),"recent receipt origin differs");Some(a)}else{None};
  if let Some(a)=recent{self.rotate_recent_delete_lookup(a.history(),confirmed_now_ms,window_seconds)?;} 
  let(restore,restore_layout,target_digest)=if action==HistoryGroupAction::Restore{let(p,l,d)=self.group_restore_binding(op,plan)?;(Some(p),l,Some(d))}else{(None,None,None)};
  let (state,col,col_b3)=columns(action);let scope=hex(self.scope);
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let count:usize=tx.query_row(&format!("SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND {state}=2"),params![scope,op],|r|r.get(0))?;
  ensure!(count==plan.members.len(),"history group incomplete; retain");
  let fence_origin=if owned_origin.is_some(){cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed}else{cloudsync_base::remote_recycle::RecycledGroupOrigin::Native};
  let fences=super::recycle_flow::positive_recovery::terminal_recycle_fences(&tx,self.scope,self.owner,op,action,plan.members.len(),authority.root_id(),fence_origin)?;
  let mut member_receipts=Vec::new();let mut restored_current=None;
  for (ordinal,member) in plan.members.iter().enumerate(){
   let(raw,b3):(Vec<u8>,String)=tx.query_row(&format!("SELECT {col},{col_b3} FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=?3 AND {state}=2"),params![scope,op,ordinal],|r|Ok((r.get(0)?,r.get(1)?)))?;
   let receipt:HistoryGroupReceipt=decode(&raw,&b3)?;member_receipts.push(b3.clone());
   // Reconstruct prior exact receipt source on follow-up, authenticate
   // persisted result context again before adjusting durable metadata.
   let(id,version,prior_locator)=if matches!(action,HistoryGroupAction::Recycle|HistoryGroupAction::PermanentDelete){(member.object_id().to_owned(),member.object_version().to_owned(),None)}
    else{let(r,b):(Vec<u8>,String)=tx.query_row("SELECT deleted,deleted_b3 FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=?3",params![scope,op,ordinal],|r|Ok((r.get(0)?,r.get(1)?)))?;
     let old:HistoryGroupReceipt=decode(&r,&b)?;old.validate(HistoryGroupAction::Recycle,member.object_id(),member.object_version(),member)?;
     match old.location{HistoryGroupLocation::Recycled{locator,object_id,object_version}=>(object_id,object_version,Some(locator)),_=>anyhow::bail!("history group recycle receipt missing")}}
   ;
   if let Some(fences)=&fences{fences[ordinal].verify_receipt(&receipt,prior_locator.as_deref())?;}
   if let Some(target)=&restore{receipt.validate_restore_to(&id,&version,member,target.target_relatives.get(ordinal).context("restore target ordinal")?)?;}else{receipt.validate(action,&id,&version,member)?;}
   if let HistoryGroupMember::Current(_)=member{
    if let HistoryGroupLocation::Restored{relative,object_id,object_version,stored_bytes}=&receipt.location{
     restored_current=Some((relative.clone(),object_id.clone(),object_version.clone(),*stored_bytes));
    }
   }
   if let HistoryGroupMember::Archived(v)=member{
    let(old,old_b3)=canonical(v)?;let guard=v.archive_relative.to_lowercase();
    match receipt.location{
     HistoryGroupLocation::Recycled{..}=>{},
     HistoryGroupLocation::PermanentlyAbsent=>{
      ensure!(tx.execute("UPDATE remote_history_archive SET purged=1 WHERE scope=?1 AND archive_guard=?2 AND raw=?3 AND b3=?4 AND purged=0",params![scope,guard,old,old_b3])?==1,"history group permanent deletion archive record drift");
     }
     HistoryGroupLocation::Restored{relative,object_id,object_version,stored_bytes}=>{
      let original_relative=match &restore.as_ref().context("durable restore plan absent")?.choice{GroupRestoreChoice::Original=>v.original_relative.clone(),GroupRestoreChoice::Alternate{relative,..}=>relative.clone()};
      ensure!(relative==archive_path(&original_relative,v.unix_ms)?,"restored historical path differs");
      let next=ArchivedVersion{object_id,object_version,stored_bytes,original_relative,archive_relative:relative,..v.clone()};let(n,b)=canonical(&next)?;
      // New guard must not already belong to another logical archived object;
      // PK uniqueness and exact previous row CAS fail closed.
      ensure!(tx.execute("UPDATE remote_history_archive SET object_id=?5,raw=?6,b3=?7,archive_guard=?8 WHERE scope=?1 AND archive_guard=?2 AND raw=?3 AND b3=?4 AND purged=0",params![scope,guard,old,old_b3,next.object_id,n,b,next.archive_relative.to_lowercase()])?==1,"history group restore archive identity drift");
     }
    }
   }
  }
  let next=match action{HistoryGroupAction::Recycle=>Phase::Recycled,HistoryGroupAction::Restore=>Phase::Restored,_=>Phase::PermanentlyDeleted};
  ensure!(tx.execute("UPDATE remote_history_recycle_group SET phase=?3 WHERE scope=?1 AND op=?2 AND phase=?4",params![scope,op,next as i64,phase as i64])?==1,"history group final CAS refused");
  if phase==Phase::Deleting{
   ensure!(confirmed_now_ms<=i64::MAX as u64,"group completion clock invalid");
   let prior:Option<(String,u64)>=tx.query_row("SELECT owner,last_ms FROM remote_history_group_completion_clock WHERE scope=?1",params![scope],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
   ensure!(prior.is_none_or(|(owner,last)|owner==hex(self.owner)&&last<=confirmed_now_ms),"group completion clock or owner regressed; HOLD");
   tx.execute("INSERT INTO remote_history_group_completion_clock(scope,owner,last_ms) VALUES(?1,?2,?3) ON CONFLICT(scope) DO UPDATE SET last_ms=excluded.last_ms",params![scope,hex(self.owner),confirmed_now_ms])?;
   let completion=*blake3::hash(&serde_json::to_vec(&("group-completion-v1",self.scope,self.owner,op,plan,next as i64,confirmed_now_ms,&member_receipts))?).as_bytes();
   tx.execute("INSERT INTO remote_history_group_completion(scope,owner,op,confirmed_ms,proof) VALUES(?1,?2,?3,?4,?5)",params![scope,hex(self.owner),op,confirmed_now_ms,hex(completion)])?;
   let linked:Option<(Vec<u8>,String,String)>=tx.query_row("SELECT raw,b3,dispatch_proof FROM remote_history_group_delay WHERE scope=?1 AND owner=?2 AND op=?3 AND final_proof IS NULL",params![scope,hex(self.owner),op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
   if let Some((raw,b3,dispatch))=linked{
    let actual=*blake3::hash(&serde_json::to_vec(&("confirmed-group-delete-v1",self.scope,self.owner,op,plan,next as i64,&member_receipts,&dispatch))?).as_bytes();
    crate::remote_delete_delay::confirm_linked_group(&tx,self.scope,self.owner,op,&raw,&b3,&dispatch,actual)?;
    ensure!(tx.execute("UPDATE remote_history_group_delay SET final_proof=?4 WHERE scope=?1 AND owner=?2 AND op=?3 AND final_proof IS NULL",params![scope,hex(self.owner),op,hex(actual)])?==1,"linked group receipt CAS refused");
   }
  }
  let origin=if plan.kind==GroupDeleteKind::Permanent{None}else{Some(if owned_origin.is_some(){cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed}else{cloudsync_base::remote_recycle::RecycledGroupOrigin::Native})};
  let preflight:Option<String>=if phase==Phase::Deleting{None}else{tx.query_row("SELECT followup_proof FROM remote_history_recycle_group WHERE scope=?1 AND owner=?2 AND op=?3",params![scope,hex(self.owner),op],|r|r.get(0))?};
  let actual=group_action_receipt(self.scope,self.owner,op,origin,action,confirmed_now_ms,plan,&member_receipts,preflight.as_deref(),target_digest.as_deref())?;
  let(raw,b3)=canonical(&actual)?;let action_key=group_action_key(action)?;
  tx.execute("INSERT INTO remote_history_group_action_receipt(scope,owner,op,action,raw,b3) VALUES(?1,?2,?3,?4,?5,?6)",params![scope,hex(self.owner),op,action_key,raw,b3])?;
  use crate::remote_history_logical_identity as ids;
  let prior=logical_group_version(&tx,self.scope,self.owner,plan,if phase==Phase::Deleting{ids::IdentityState::Live}else{ids::IdentityState::Recycled})?;
  let (id_action,new_member)=match action{
   HistoryGroupAction::Recycle=>(ids::IdentityAction::Recycle,None),
   HistoryGroupAction::PermanentDelete|HistoryGroupAction::PurgeRecycle=>(ids::IdentityAction::PermanentDelete,None),
   HistoryGroupAction::Restore=>{
    let (relative,object_id,object_version,bytes)=restored_current.context("exact restored current absent")?;
    let stored_relative=if let Some(l)=&restore_layout{
     ensure!(l.logical==relative&&l.content_b3==prior.member.logical_b3&&l.root_id==authority.root_id(),"restored actual stored layout changed");
     l.stored.clone()
    }else{
     ensure!(matches!(&prior.member.stored,ids::StoredMember::Ordinary{stored_relative,..} if stored_relative==&prior.member.logical_relative),"encoded restore actual physical mapping absent");
     relative.clone()
    };
    let v=ids::PublishedMember{logical_relative:relative.clone(),logical_len:prior.member.logical_len,logical_b3:prior.member.logical_b3,committed_membership_proof:actual.proof,stored:ids::StoredMember::Ordinary{stored_relative,object_id,object_version,stored_bytes:bytes.context("restored current extent missing")?}};
    (ids::IdentityAction::Restore,Some(v))
   }
   _=>anyhow::bail!("reactivation uses its own terminal transaction")
  };
  let current=ids::settle(&tx,&prior,id_action,new_member,actual.proof)?;
  if action==HistoryGroupAction::Recycle&&owned_origin.is_some(){super::local_native::capture_recycled(&tx,&prior,op,actual.proof,confirmed_now_ms)?;}
  if action==HistoryGroupAction::Restore{
   let local:Option<(Vec<u8>,String)>=tx.query_row("SELECT plan,plan_b3 FROM remote_history_restore_projection WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=0",
    params![scope,hex(self.owner),op],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
   if let Some((raw,b3))=local{
    let local:super::restore_projection::LocalRestorePlan=decode(&raw,&b3)?;
    super::restore_projection::confirm_remote(&tx,&local,&current,actual.proof)?;
   }
  }
  if next==Phase::Recycled&&recent.is_some(){
   let current=match plan.members.last(){Some(HistoryGroupMember::Current(v))=>v,_=>anyhow::bail!("recent group current absent")};
   let receipt=RecentDeletedGroup{scope:self.scope,owner:self.owner,logical_id:plan.logical_id,original_relative:current.relative.clone(),group_op:op.into(),confirmed_unix_ms:confirmed_now_ms};
   let(r,b)=canonical(&receipt)?;let expires=confirmed_now_ms.checked_add(recent_window_ms(window_seconds)?).context("recent deletion expiry overflow")?;
   tx.execute("INSERT INTO remote_history_recent_receipt(scope,owner,op,raw,b3) VALUES(?1,?2,?3,?4,?5)",params![scope,hex(self.owner),op,r,b])?;
   tx.execute("INSERT INTO remote_history_recent_lookup(scope,owner,path_guard,op,confirmed_ms,expires_ms) VALUES(?1,?2,?3,?4,?5,?6)",params![scope,hex(self.owner),current.relative.to_lowercase(),op,confirmed_now_ms,expires])?;
  }else{
   // Explicit user restore or permanent group purge => never resurrect via
   // recent lookup. Keep durable recent receipt and actual group receipts.
   tx.execute("DELETE FROM remote_history_recent_lookup WHERE scope=?1 AND op=?2",params![scope,op])?;
  }
  tx.commit()?;Ok(())
 }
}


// Separate durable operation; existing recycle receipt and group plan are
// immutable. An armed move or publication must never be sent again.
#[doc(hidden)] pub struct ArmedHistoryReactivationMember{
 scope:[u8;32],owner:[u8;32],op:String,ordinal:usize,member:HistoryGroupMember,trash:TrashRootProof,
 source_id:String,source_version:String,recycle_locator:String,target:String,
}
impl ArmedHistoryReactivationMember{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 #[doc(hidden)] pub fn op(&self)->&str{&self.op}
 pub(crate) fn ordinal(&self)->usize{self.ordinal}
 pub(crate) fn member(&self)->&HistoryGroupMember{&self.member}
 pub(crate) fn source_id(&self)->&str{&self.source_id}
 pub(crate) fn source_version(&self)->&str{&self.source_version}
 pub(crate) fn recycle_locator(&self)->&str{&self.recycle_locator}
 pub(crate) fn target(&self)->&str{&self.target}
 pub(crate) fn trash(&self)->&TrashRootProof{&self.trash}
}
#[doc(hidden)] pub struct ArmedHistoryReactivationPublish{plan:ReactivateHistoryPlan,source_proof:[u8;32]}
impl ArmedHistoryReactivationPublish{
 #[doc(hidden)] pub fn plan(&self)->&ReactivateHistoryPlan{&self.plan}
 #[doc(hidden)] pub fn source_proof(&self)->[u8;32]{self.source_proof}
}
impl HistoryJournal{
 fn require_no_reactivation(&self,op:&str)->Result<()>{
  let busy:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_reactivation WHERE scope=?1 AND op=?2)",params![hex(self.scope),op],|r|r.get(0))?;
  ensure!(!busy,"recycle group reactivation already reserved; HOLD");Ok(())
 }
 fn reactivation(&self,authority:&RecentHistoryAuthority,group:&HistoryDeleteGroup,plan:&ReactivateHistoryPlan,source_proof:[u8;32])->Result<i64>{
  self.require_recent_history_authority(authority)?;ensure!(self.group_owned_trash(&plan.group_op)?.as_ref()==Some(authority.trash()),"reactivation trash origin differs");
  ensure!(self.group(&self.bind_group_owned_history(authority.history())?,&plan.group_op,group)?==Phase::Recycled&&source_proof!=[0;32],"reactivation group no longer recycled");
  let(raw,b3,phase,source,source_raw,source_b3):(Vec<u8>,String,i64,String,Vec<u8>,String)=self.conn.query_row("SELECT raw,b3,phase,source_proof,source_raw,source_b3 FROM remote_history_reactivation WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(self.scope),hex(self.owner),plan.group_op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
  let source_plan:flow::ReplacementSourcePlan=decode(&source_raw,&source_b3)?;
  ensure!(reactivation_source_binding(&source_plan)?==source_proof,"reactivation durable source plan digest differs");
  ensure!(&decode::<ReactivateHistoryPlan>(&raw,&b3)?==plan&&source==hex(source_proof),"reactivation plan or local stable source changed");Ok(phase)
 }
 /// Actual CS-owned recent group only. Return its durable previously
 /// published ordinary membership, not a path-derived identity or physical
 /// authority. The adapter must independently qualify its exact stored
 /// destination and parent before any member dispatch.
 pub(crate) fn recent_ordinary_destination(&mut self,authority:&RecentHistoryAuthority,relative:&str,now_ms:u64,window_seconds:u32)->Result<Option<(RecentDeletedGroup,crate::remote_history_logical_identity::LogicalIdentity)>>{
  let recent=match self.recent_delete_decision(Some(authority),relative,now_ms,window_seconds)?{
   RecentDeleteDecision::NewLogical=>return Ok(None),
   RecentDeleteDecision::Hold=>anyhow::bail!("recent ordinary destination unresolved"),
   RecentDeleteDecision::Reactivate(v)=>v,
  };
  let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT raw,b3 FROM remote_history_recycle_group WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=1",params![hex(self.scope),hex(self.owner),recent.group_op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let group:HistoryDeleteGroup=decode(&raw,&b3)?;
  ensure!(group.logical_id==recent.logical_id&&self.group_owned_trash(&recent.group_op)?.as_ref()==Some(authority.trash()),"recent ordinary group authority differs");
  let prior=logical_group_version(&self.conn,self.scope,self.owner,&group,crate::remote_history_logical_identity::IdentityState::Recycled)?;
  ensure!(prior.member.logical_relative==relative,"recent ordinary logical spelling differs; exact rename mapping required");
  Ok(Some((recent,prior)))
 }
 pub(crate) fn begin_reactivation(&mut self,authority:&RecentHistoryAuthority,cap:&QualifiedHistoryReactivation,group:&HistoryDeleteGroup,plan:&ReactivateHistoryPlan,now_ms:u64,window_seconds:u32,preflight:[u8;32],source_plan:&flow::ReplacementSourcePlan)->Result<()>{
  let prior=logical_group_version(&self.conn,self.scope,self.owner,group,crate::remote_history_logical_identity::IdentityState::Recycled)?;
  ensure!(prior.member.logical_relative==plan.new_current_relative,"reactivation exact logical spelling differs; rename qualification required");
  cap.require_scope(self.scope)?;let source_proof=reactivation_source_binding(source_plan)?;
  ensure!(source_plan.logical_id==plan.logical_id&&source_plan.relative==plan.new_current_relative&&identity(&source_plan.native_source_identity)&&source_plan.logical_blake3!=[0;32]&&source_plan.source_proof!=[0;32],"reactivation exact source plan differs");
  self.require_recent_history_authority(authority)?;ensure!(self.group_owned_trash(&plan.group_op)?.as_ref()==Some(authority.trash()),"reactivation origin not CS owned");
  ensure!(preflight!=[0;32]&&source_proof!=[0;32]&&self.group(&self.bind_group_owned_history(authority.history())?,&plan.group_op,group)?==Phase::Recycled,"reactivation not qualified");
  self.require_no_reactivation(&plan.group_op)?;
  let recent=match self.recent_delete_decision(Some(authority),&plan.new_current_relative,now_ms,window_seconds)?{RecentDeleteDecision::Reactivate(r)=>r,_=>anyhow::bail!("no unique current recent group")};
  ensure!(group.plan_reactivate_history(&recent,&plan.new_current_relative,plan.new_archive_unix_ms)?==*plan,"reactivation exact plan drift");
  // Reject any conflicting durable archive target even if provider listing
  // says absent. Former current requires a new history name.
  let target=plan.target_relatives.last().context("reactivation current target absent")?;
  let(raw,b3)=canonical(plan)?;let(sr,sb)=canonical(source_plan)?;let scope=hex(self.scope);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let occupied:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_archive WHERE scope=?1 AND archive_guard=?2) OR EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND archive_guard=?2 AND phase<4)",params![scope,target.to_lowercase()],|r|r.get(0))?;
  ensure!(!occupied,"reactivation archive target reserved");
  tx.execute("INSERT INTO remote_history_reactivation(scope,owner,op,target_guard,raw,b3,phase,preflight,source_proof,source_raw,source_b3) VALUES(?1,?2,?3,?4,?5,?6,0,?7,?8,?9,?10)",params![scope,hex(self.owner),plan.group_op,target.to_lowercase(),raw,b3,hex(preflight),hex(source_proof),sr,sb])?;
  for ordinal in 0..group.members.len(){tx.execute("INSERT INTO remote_history_reactivation_member(scope,op,ordinal,state) VALUES(?1,?2,?3,0)",params![scope,plan.group_op,ordinal])?;}
  tx.commit()?;Ok(())
 }
 pub(crate) fn arm_reactivation_member(&mut self,authority:&RecentHistoryAuthority,cap:&QualifiedHistoryReactivation,group:&HistoryDeleteGroup,plan:&ReactivateHistoryPlan,ordinal:usize,source_proof:[u8;32])->Result<ArmedHistoryReactivationMember>{
  cap.require_scope(self.scope)?;ensure!(self.reactivation(authority,group,plan,source_proof)?==0,"reactivation not moving");
  let member=group.members.get(ordinal).context("reactivation member absent")?;
  let (source_id,source_version,locator)=self.member_source(&plan.group_op,ordinal,HistoryGroupAction::ReactivateHistory,member)?;
  let target=plan.target_relatives.get(ordinal).context("reactivation target absent")?.clone();
  let recycle_locator=locator.context("exact recycle locator absent")?;let scope=hex(self.scope);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let prior:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_reactivation_member WHERE scope=?1 AND op=?2 AND ordinal<?3 AND state<>2)",params![scope,plan.group_op,ordinal],|r|r.get(0))?;
  ensure!(!prior&&tx.execute("UPDATE remote_history_reactivation_member SET state=1 WHERE scope=?1 AND op=?2 AND ordinal=?3 AND state=0",params![scope,plan.group_op,ordinal])?==1,"reactivation member arm refused");
  tx.commit()?;Ok(ArmedHistoryReactivationMember{scope:self.scope,owner:self.owner,op:plan.group_op.clone(),ordinal,member:member.clone(),trash:authority.trash().clone(),source_id,source_version,recycle_locator,target})
 }
 pub(crate) fn record_reactivation_member(&mut self,authority:&RecentHistoryAuthority,group:&HistoryDeleteGroup,plan:&ReactivateHistoryPlan,ordinal:usize,source_proof:[u8;32],receipt:&HistoryGroupReceipt)->Result<()>{
  ensure!(self.reactivation(authority,group,plan,source_proof)?==0,"reactivation not moving");let member=group.members.get(ordinal).context("reactivation member absent")?;
  let(id,version,_)=self.member_source(&plan.group_op,ordinal,HistoryGroupAction::ReactivateHistory,member)?;
  receipt.validate_reactivation_to(&id,&version,member,plan.target_relatives.get(ordinal).context("reactivation target absent")?)?;
  let(raw,b3)=canonical(receipt)?;
  ensure!(self.conn.execute("UPDATE remote_history_reactivation_member SET state=2,receipt=?4,receipt_b3=?5 WHERE scope=?1 AND op=?2 AND ordinal=?3 AND state=1",params![hex(self.scope),plan.group_op,ordinal,raw,b3])?==1,"reactivation receipt CAS refused");Ok(())
 }
 pub(crate) fn arm_reactivation_publication(&mut self,authority:&RecentHistoryAuthority,group:&HistoryDeleteGroup,plan:&ReactivateHistoryPlan,source_proof:[u8;32],actual_no_clobber_preflight:[u8;32])->Result<ArmedHistoryReactivationPublish>{
  ensure!(actual_no_clobber_preflight!=[0;32]&&self.reactivation(authority,group,plan,source_proof)?==0,"reactivation publish preflight differs");
  let scope=hex(self.scope);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let settled:usize=tx.query_row("SELECT count(*) FROM remote_history_reactivation_member WHERE scope=?1 AND op=?2 AND state=2",params![scope,plan.group_op],|r|r.get(0))?;
  ensure!(settled==group.members.len()&&tx.execute("UPDATE remote_history_reactivation SET phase=1,publication_proof=?3 WHERE scope=?1 AND op=?2 AND phase=0",params![scope,plan.group_op,hex(actual_no_clobber_preflight)])?==1,"reactivation publish arm refused");
  tx.commit()?;Ok(ArmedHistoryReactivationPublish{plan:plan.clone(),source_proof})
 }
 /// Positive actual new-current publication (under retained logical ID)
 /// only. Unknown leaves phase=1 and no caller may issue another ticket.
 pub(crate) fn finish_reactivation(&mut self,authority:&RecentHistoryAuthority,group:&HistoryDeleteGroup,plan:&ReactivateHistoryPlan,source_proof:[u8;32],current:&CurrentFileVersion,publication:&flow::VerifiedReplacement)->Result<()>{
  let exact_publication_proof=publication.exact_publication_proof;
  let retained_source=self.reactivation_source_plan(&plan.group_op)?;
  ensure!(reactivation_source_binding(&retained_source)?==source_proof&&publication.logical_id==retained_source.logical_id&&publication.logical_bytes==retained_source.logical_bytes&&publication.logical_blake3==retained_source.logical_blake3,"reactivation publication logical source proof differs");
  ensure!(publication.logical_id==current.logical_id&&publication.object.relative==current.relative&&publication.object.object_id==current.object_id&&publication.object.object_version==current.object_version&&publication.object.stored_bytes==current.stored_bytes,"reactivation logical membership and receipt differ");
  ensure!(self.reactivation(authority,group,plan,source_proof)?==1&&exact_publication_proof!=[0;32]&&current.logical_id==plan.logical_id&&current.relative==plan.new_current_relative&&identity(&current.object_id)&&identity(&current.object_version),"reactivation publication not verified");
  let mut versions=Vec::new();
  for(ordinal,member) in group.members.iter().enumerate(){
   let(id,version,_)=self.member_source(&plan.group_op,ordinal,HistoryGroupAction::ReactivateHistory,member)?;
   let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT receipt,receipt_b3 FROM remote_history_reactivation_member WHERE scope=?1 AND op=?2 AND ordinal=?3 AND state=2",params![hex(self.scope),plan.group_op,ordinal],|r|Ok((r.get(0)?,r.get(1)?)))?;
   let r:HistoryGroupReceipt=decode(&raw,&b3)?;r.validate_reactivation_to(&id,&version,member,&plan.target_relatives[ordinal])?;
   let(relative,object_id,object_version,stored_bytes)=match r.location{HistoryGroupLocation::Restored{relative,object_id,object_version,stored_bytes}=>(relative,object_id,object_version,stored_bytes),_=>anyhow::bail!("reactivation exact archive receipt absent")};
   ensure!(object_id!=current.object_id,"new current aliases archived object");
   let(next,old)=match member{HistoryGroupMember::Archived(v)=>(ArchivedVersion{object_id,object_version,stored_bytes,archive_relative:relative,..v.clone()},Some(v.clone())),
    HistoryGroupMember::Current(v)=>(ArchivedVersion{logical_id:plan.logical_id,original_relative:v.relative.clone(),archive_relative:relative,unix_ms:plan.new_archive_unix_ms,object_id,object_version,stored_bytes},None)};
   versions.push((next,old));
  }
  let scope=hex(self.scope);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  for(next,old) in versions{
   let(raw,b3)=canonical(&next)?;
   if let Some(old)=old{let(o,ob)=canonical(&old)?;ensure!(tx.execute("UPDATE remote_history_archive SET object_id=?5,raw=?6,b3=?7 WHERE scope=?1 AND archive_guard=?2 AND raw=?3 AND b3=?4 AND purged=0",params![scope,old.archive_relative.to_lowercase(),o,ob,next.object_id,raw,b3])?==1,"reactivation archive drift");}
   else{tx.execute("INSERT INTO remote_history_archive(scope,object_id,archive_guard,logical_guard,unix_ms,raw,b3) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![scope,next.object_id,next.archive_relative.to_lowercase(),hex(next.logical_id),next.unix_ms,raw,b3])?;}
  }
  // Preserve exact new current receipt and proof, separate from the old
  // immutable recycle receipt. Phase 4 removes group from recycle view,
  // but the linked reactivation row must distinguish it from user restore.
  let(raw,b3)=canonical(current)?;
  tx.execute("INSERT INTO remote_history_reactivation_result(scope,op,raw,b3,proof) VALUES(?1,?2,?3,?4,?5)",params![scope,plan.group_op,raw,b3,hex(exact_publication_proof)])?;
  ensure!(tx.execute("UPDATE remote_history_reactivation SET phase=2 WHERE scope=?1 AND op=?2 AND phase=1",params![scope,plan.group_op])?==1&&tx.execute("UPDATE remote_history_recycle_group SET phase=4 WHERE scope=?1 AND op=?2 AND phase=1",params![scope,plan.group_op])?==1,"reactivation terminal CAS refused");
  use crate::remote_history_logical_identity as ids;
  let prior=logical_group_version(&tx,self.scope,self.owner,group,ids::IdentityState::Recycled)?;
  ensure!(matches!(&prior.member.stored,ids::StoredMember::Ordinary{stored_relative,..} if stored_relative==&publication.stored_relative)&&prior.member.logical_relative==current.relative,"reactivation actual publication destination differs from durable ordinary locator");
  let next=ids::settle(&tx,&prior,ids::IdentityAction::Reactivate,Some(publication.membership()?),exact_publication_proof)?;
  tx.execute("INSERT INTO remote_history_reactivation_projection(scope,owner,op,path_guard,logical_id,sequence,terminal) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![scope,hex(self.owner),plan.group_op,current.relative.to_lowercase(),hex(next.logical_id),next.sequence,hex(exact_publication_proof)])?;
  tx.execute("DELETE FROM remote_history_recent_lookup WHERE scope=?1 AND op=?2",params![scope,plan.group_op])?;tx.commit()?;Ok(())
 }
}

impl HistoryJournal{
 /// Durable metadata only; independently re-observe every exact provider
 /// object and scoped completeness before constructing RecycleGroupInventory.
 /// A changed route does not relabel existing rows. Unknown partial group
 /// means the whole requested origin is not complete; never present empty.
 pub(crate) fn recycle_group_metadata_census(&self,actual_root_id:&str,actual_history:Option<&ScopeProof>,origin:cloudsync_base::remote_recycle::RecycledGroupOrigin)->Result<(u64,Vec<cloudsync_base::remote_recycle::RecycledGroupRecord>)>{
  let tx=self.conn.unchecked_transaction()?;
  let view=HistoryReadView{conn:&tx,scope:self.scope,owner:self.owner};
  let result=view.recycle_group_metadata_census(actual_root_id,actual_history,origin)?;
  tx.commit()?;Ok(result)
 }
}


impl HistoryJournal{
 /// Exact confirmed delay and still-terminal group; never issue provider
 /// action during restart. Returning the original durable logical row lets
 /// the index owner compare only its exact old baseline or exact absence.
 #[doc(hidden)] pub fn validate_confirmed_delete_projection(&self,ticket:&crate::remote_delete_delay::ConfirmedGroupProjection)->Result<crate::remote_history_logical_identity::LogicalIdentity>{
  use crate::remote_history_logical_identity::IdentityState;
  ensure!(ticket.scope()==self.scope&&ticket.owner()==self.owner,"confirmed delete projection owner differs");
  let(raw,b3,phase,delay_raw,delay_b3,dispatch,proof):(Vec<u8>,String,i64,Vec<u8>,String,String,String)=self.conn.query_row("SELECT g.raw,g.b3,g.phase,d.raw,d.b3,d.dispatch_proof,d.final_proof FROM remote_history_recycle_group g JOIN remote_history_group_delay d ON d.scope=g.scope AND d.owner=g.owner AND d.op=g.op WHERE g.scope=?1 AND g.owner=?2 AND g.op=?3",params![hex(self.scope),hex(self.owner),ticket.op()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
  let group:HistoryDeleteGroup=decode(&raw,&b3)?;
  let delay_intent:crate::remote_delete_delay::PendingDeleteIntent=decode(&delay_raw,&delay_b3)?;
  ensure!(&delay_intent==ticket.intent()&&dispatch==ticket.dispatch()&&proof==hex(ticket.proof()),"linked delay projection receipt differs");
  let(action,state)=match (Phase::decode(phase)?,group.kind){(Phase::Recycled,GroupDeleteKind::Recycle)=>(HistoryGroupAction::Recycle,IdentityState::Recycled),(Phase::PermanentlyDeleted,GroupDeleteKind::Permanent)=>(HistoryGroupAction::PermanentDelete,IdentityState::PermanentlyDeleted),_=>anyhow::bail!("group changed after delete; projection HOLD")};
  self.settled_group_action_receipt(ticket.op(),action)?;
  let identity=logical_group_version(&self.conn,self.scope,self.owner,&group,state)?;
  ensure!(identity.logical_id==delay_intent.logical_id&&identity.member.logical_relative==delay_intent.relative&&identity.member.committed_membership_proof==delay_intent.baseline_proof,"confirmed deletion baseline logical receipt differs");Ok(identity)
 }
 /// Exact immutable group deletion receipt for baseline projection. No
 /// remote body is replayed; unknown group yields error, not a new ticket.
 pub(crate) fn delayed_group_completion_proof(&self,op:&str)->Result<[u8;32]>{
  let value:String=self.conn.query_row("SELECT d.final_proof FROM remote_history_group_delay d JOIN remote_history_recycle_group g ON d.scope=g.scope AND d.owner=g.owner AND d.op=g.op WHERE d.scope=?1 AND d.owner=?2 AND d.op=?3 AND d.final_proof IS NOT NULL AND g.phase IN(1,2,3,4,5)",params![hex(self.scope),hex(self.owner),op],|r|r.get(0))?;
  let digest=blake3::Hash::from_hex(value.as_bytes())?;Ok(*digest.as_bytes())
 }
}

fn logical_group_version(conn:&Connection,scope:[u8;32],owner:[u8;32],group:&HistoryDeleteGroup,state:crate::remote_history_logical_identity::IdentityState)->Result<crate::remote_history_logical_identity::LogicalIdentity>{
 let current=match group.members.last(){Some(HistoryGroupMember::Current(v))=>v,_=>anyhow::bail!("logical group current absent")};
 crate::remote_history_logical_identity::require_ordinary_version(conn,scope,owner,group.logical_id,&current.relative,&current.object_id,&current.object_version,current.stored_bytes,state)
}
fn group_action_key(action:HistoryGroupAction)->Result<&'static str>{Ok(match action{
 HistoryGroupAction::Recycle=>"recycle",HistoryGroupAction::PermanentDelete=>"permanent_delete",
 HistoryGroupAction::Restore=>"restore",HistoryGroupAction::PurgeRecycle=>"purge_recycle",
 HistoryGroupAction::ReactivateHistory=>anyhow::bail!("reactivation has its own verified publication receipt")
})}
fn group_action_receipt(scope:[u8;32],owner:[u8;32],op:&str,origin:Option<cloudsync_base::remote_recycle::RecycledGroupOrigin>,action:HistoryGroupAction,confirmed_ms:u64,plan:&HistoryDeleteGroup,member_digests:&[String],preflight:Option<&str>,target_digest:Option<&str>)->Result<cloudsync_base::remote_recycle::SettledGroupActionReceipt>{
 ensure!(scope!=[0;32]&&owner!=[0;32]&&op_id(op)&&plan.scope==scope&&plan.owner==owner&&member_digests.len()==plan.members.len()&&!member_digests.is_empty()&&confirmed_ms<=i64::MAX as u64,"terminal group receipt context differs");
 let followup=matches!(action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle);
 ensure!(followup==preflight.is_some()&&(action==HistoryGroupAction::Restore)==target_digest.is_some(),"terminal group preflight/target absent");
 let proof=*blake3::hash(&serde_json::to_vec(&("settled-group-action-v1",scope,owner,op,origin,action,confirmed_ms,plan,member_digests,preflight,target_digest))?).as_bytes();
 Ok(cloudsync_base::remote_recycle::SettledGroupActionReceipt{scope,owner,group_op:op.into(),origin,action,member_count:member_digests.len(),confirmed_unix_ms:confirmed_ms,proof})
}
impl HistoryJournal{
 /// Non-mutating actual owner terminal receipt. Rebuild digest from exact
 /// durable member records; never return a fabricated count or partial group.
 pub(crate) fn settled_group_action_receipt(&self,op:&str,action:HistoryGroupAction)->Result<cloudsync_base::remote_recycle::SettledGroupActionReceipt>{
  let key=group_action_key(action)?;let scope=hex(self.scope);let owner=hex(self.owner);
  let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT raw,b3 FROM remote_history_group_action_receipt WHERE scope=?1 AND owner=?2 AND op=?3 AND action=?4",params![scope,owner,op,key],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let receipt:cloudsync_base::remote_recycle::SettledGroupActionReceipt=decode(&raw,&b3)?;
  let(raw,b3,phase,followup):(Vec<u8>,String,i64,Option<String>)=self.conn.query_row("SELECT raw,b3,phase,followup_proof FROM remote_history_recycle_group WHERE scope=?1 AND owner=?2 AND op=?3",params![scope,owner,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
  let plan:HistoryDeleteGroup=decode(&raw,&b3)?;let phase=Phase::decode(phase)?;
  let good=match action{HistoryGroupAction::Recycle=>plan.kind==GroupDeleteKind::Recycle&&phase!=Phase::Deleting,
   HistoryGroupAction::PermanentDelete=>plan.kind==GroupDeleteKind::Permanent&&phase==Phase::PermanentlyDeleted,
   HistoryGroupAction::Restore=>plan.kind==GroupDeleteKind::Recycle&&phase==Phase::Restored,
   HistoryGroupAction::PurgeRecycle=>plan.kind==GroupDeleteKind::Recycle&&phase==Phase::PermanentlyDeleted,
   HistoryGroupAction::ReactivateHistory=>false};
  ensure!(good,"group action terminal phase differs");
  let origin=if plan.kind==GroupDeleteKind::Permanent{None}else{Some(if self.group_owned_trash(op)?.is_some(){cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed}else{cloudsync_base::remote_recycle::RecycledGroupOrigin::Native})};
  let(restore,target_digest)=if action==HistoryGroupAction::Restore{let(p,_,d)=self.group_restore_binding(op,&plan)?;(Some(p),Some(d))}else{(None,None)};
  let(state,col,col_b3)=columns(action);let mut receipts=Vec::new();
  for(ordinal,member)in plan.members.iter().enumerate(){
   let(raw,b3):(Vec<u8>,String)=self.conn.query_row(&format!("SELECT {col},{col_b3} FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=?3 AND {state}=2"),params![scope,op,ordinal],|r|Ok((r.get(0)?,r.get(1)?)))?;
   let actual:HistoryGroupReceipt=decode(&raw,&b3)?;let(id,version,_)=self.member_source(op,ordinal,action,member)?;
   if let Some(target)=&restore{actual.validate_restore_to(&id,&version,member,target.target_relatives.get(ordinal).context("terminal restore target absent")?)?;}else{actual.validate(action,&id,&version,member)?;}
   receipts.push(b3)
  }
  let preflight=if matches!(action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle){followup.as_deref()}else{None};
  let rebuilt=group_action_receipt(self.scope,self.owner,op,origin,action,receipt.confirmed_unix_ms,&plan,&receipts,preflight,target_digest.as_deref())?;
  ensure!(receipt==rebuilt,"terminal group receipt integrity differs");Ok(receipt)
 }
}

pub(crate) fn reactivation_source_binding(source:&flow::ReplacementSourcePlan)->Result<[u8;32]>{Ok(*blake3::hash(&serde_json::to_vec(&("recent-source-v1",source))?).as_bytes())}
impl HistoryJournal{
 /// Recovery reads the original exact logical B3/length/native identity
 /// without re-deriving missing facts from today's potentially edited file.
 /// This is evidence, not a new publication authorization.
 pub(crate) fn reactivation_source_plan(&self,op:&str)->Result<flow::ReplacementSourcePlan>{
  let(raw,b3,binding):(Vec<u8>,String,String)=self.conn.query_row("SELECT source_raw,source_b3,source_proof FROM remote_history_reactivation WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(self.scope),hex(self.owner),op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  let source:flow::ReplacementSourcePlan=decode(&raw,&b3)?;
  ensure!(hex(reactivation_source_binding(&source)?)==binding,"reactivation source receipt drift");Ok(source)
 }
}

/// Projection-only evidence. Neither this ticket nor its acknowledgement
/// permits replay of a provider/native operation.
#[doc(hidden)] pub struct ConfirmedReactivationProjection{scope:[u8;32],owner:[u8;32],op:String,prior:crate::remote_history_logical_identity::LogicalIdentity,current:crate::remote_history_logical_identity::LogicalIdentity,publication:flow::VerifiedReplacement,source:flow::ReplacementSourcePlan}
impl ConfirmedReactivationProjection{
 #[doc(hidden)] pub fn op(&self)->&str{&self.op}
 pub(crate) fn prior(&self)->&crate::remote_history_logical_identity::LogicalIdentity{&self.prior}
 #[doc(hidden)] pub fn current(&self)->&crate::remote_history_logical_identity::LogicalIdentity{&self.current}
 #[doc(hidden)] pub fn publication(&self)->&flow::VerifiedReplacement{&self.publication}
 #[doc(hidden)] pub fn source(&self)->&flow::ReplacementSourcePlan{&self.source}
}
pub(super) fn require_no_pending_reactivation_projection(conn:&Connection,scope:[u8;32],owner:[u8;32],relative:&str)->Result<()>{
 let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_reactivation_projection WHERE scope=?1 AND path_guard=?2 AND (owner<>?3 OR projected IS NULL)) OR EXISTS(SELECT 1 FROM remote_history_reactivation a JOIN remote_history_group_path g ON g.scope=a.scope AND g.op=a.op LEFT JOIN remote_history_reactivation_projection p ON p.scope=a.scope AND p.op=a.op WHERE a.scope=?1 AND g.path_guard=?2 AND a.phase=2 AND p.op IS NULL)",params![hex(scope),relative.to_lowercase(),hex(owner)],|r|r.get(0))?;
 ensure!(!pending,"reactivation index projection unresolved; HOLD");Ok(())
}
impl HistoryJournal{
 #[doc(hidden)] pub fn pending_reactivation_projection_paths(&self,limit:usize)->Result<Vec<String>>{
  ensure!((1..=256).contains(&limit),"reactivation projection query limit");
  let mut stmt=self.conn.prepare("SELECT p.path_guard,p.owner,p.op,p.terminal,a.raw,a.b3,a.phase,r.proof,g.phase FROM remote_history_reactivation_projection p LEFT JOIN remote_history_reactivation a ON a.scope=p.scope AND a.owner=p.owner AND a.op=p.op LEFT JOIN remote_history_reactivation_result r ON r.scope=p.scope AND r.op=p.op LEFT JOIN remote_history_recycle_group g ON g.scope=p.scope AND g.owner=p.owner AND g.op=p.op WHERE p.scope=?1 AND p.projected IS NULL ORDER BY p.path_guard LIMIT ?2")?;
  let rows=stmt.query_map(params![hex(self.scope),limit],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<Vec<u8>>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<i64>>(6)?,r.get::<_,Option<String>>(7)?,r.get::<_,Option<i64>>(8)?)))?;
  let mut out=Vec::new();for row in rows{let(guard,owner,op,terminal,raw,b3,phase,proof,group_phase)=row?;
   ensure!(owner==hex(self.owner)&&op_id(&op)&&phase==Some(2)&&group_phase==Some(4)&&proof.as_ref()==Some(&terminal)&&blake3::Hash::from_hex(&terminal).is_ok(),"reactivation projection link differs");
   let plan:ReactivateHistoryPlan=decode(&raw.context("reactivation projection plan absent")?,&b3.context("reactivation projection digest absent")?)?;
   ensure!(plan.group_op==op&&plan.scope==self.scope&&plan.owner==self.owner&&plan.new_current_relative.to_lowercase()==guard,"reactivation projection path differs");out.push(plan.new_current_relative);
  }Ok(out)
 }
 #[doc(hidden)] pub fn confirmed_reactivation_projection(&self,relative:&str)->Result<Option<ConfirmedReactivationProjection>>{
  use crate::remote_history_logical_identity as ids;
  let row:Option<(String,String,String,u64,String,Vec<u8>,String,Vec<u8>,String,Vec<u8>,String,String)>=self.conn.query_row("SELECT p.owner,p.op,p.logical_id,p.sequence,p.terminal,a.raw,a.b3,a.source_raw,a.source_b3,r.raw,r.b3,a.source_proof FROM remote_history_reactivation_projection p JOIN remote_history_reactivation a ON a.scope=p.scope AND a.owner=p.owner AND a.op=p.op JOIN remote_history_reactivation_result r ON r.scope=p.scope AND r.op=p.op JOIN remote_history_recycle_group g ON g.scope=p.scope AND g.owner=p.owner AND g.op=p.op WHERE p.scope=?1 AND p.path_guard=?2 AND p.projected IS NULL AND a.phase=2 AND g.phase=4 AND r.proof=p.terminal",params![hex(self.scope),relative.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?,r.get(11)?))).optional()?;
  let Some((owner,op,id,seq,terminal,plan_raw,plan_b3,source_raw,source_b3,result_raw,result_b3,source_proof))=row else{require_no_pending_reactivation_projection(&self.conn,self.scope,self.owner,relative)?;return Ok(None)};
  let logical_id=*blake3::Hash::from_hex(id)?.as_bytes();let proof=*blake3::Hash::from_hex(terminal)?.as_bytes();
  let plan:ReactivateHistoryPlan=decode(&plan_raw,&plan_b3)?;let source:flow::ReplacementSourcePlan=decode(&source_raw,&source_b3)?;let receipt:CurrentFileVersion=decode(&result_raw,&result_b3)?;
  ensure!(owner==hex(self.owner)&&proof!=[0;32]&&plan.scope==self.scope&&plan.owner==self.owner&&plan.group_op==op&&plan.logical_id==logical_id&&plan.new_current_relative==relative&&source.logical_id==logical_id&&source.relative==relative&&hex(reactivation_source_binding(&source)?)==source_proof&&identity(&source.native_source_identity)&&source.source_proof!=[0;32]&&receipt.logical_id==logical_id&&receipt.relative==relative,"reactivation projection exact plan/source/receipt differs");
  let(prior,current)=ids::require_settled_reactivation(&self.conn,self.scope,self.owner,logical_id,seq,proof)?;
  let ids::StoredMember::Ordinary{stored_relative,object_id,object_version,stored_bytes}=&current.member.stored else{anyhow::bail!("reactivation ordinary membership absent")};
  ensure!(current.member.logical_relative==relative&&prior.member.logical_relative==relative&&current.member.logical_len==source.logical_bytes&&current.member.logical_b3==source.logical_blake3&&current.member.committed_membership_proof==proof&&receipt.object_id==*object_id&&receipt.object_version==*object_version&&receipt.stored_bytes==Some(*stored_bytes)&&matches!(&prior.member.stored,ids::StoredMember::Ordinary{stored_relative:old,..} if old==stored_relative),"reactivation projected publication differs");
  let publication=flow::VerifiedReplacement{logical_id,logical_bytes:source.logical_bytes,logical_blake3:source.logical_blake3,object:crate::remote_history_transport::HistoryObjectReceipt{relative:receipt.relative,object_id:receipt.object_id,object_version:receipt.object_version,stored_bytes:receipt.stored_bytes},stored_relative:stored_relative.clone(),exact_publication_proof:proof};
  ensure!(publication.membership()?==current.member,"reactivation exact publication reconstruction differs");
  Ok(Some(ConfirmedReactivationProjection{scope:self.scope,owner:self.owner,op,prior,current,publication,source}))
 }
 #[doc(hidden)] pub fn settle_reactivation_projected(&mut self,ticket:&ConfirmedReactivationProjection,index_projection_proof:[u8;32])->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner&&index_projection_proof!=[0;32],"reactivation projection owner/proof differs");
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let(prior,current)=crate::remote_history_logical_identity::require_settled_reactivation(&tx,self.scope,self.owner,ticket.current.logical_id,ticket.current.sequence,ticket.publication.exact_publication_proof)?;
  ensure!(prior==ticket.prior&&current==ticket.current,"reactivation projection CAS predecessor changed");
  ensure!(tx.execute("UPDATE remote_history_reactivation_projection SET projected=?6 WHERE scope=?1 AND owner=?2 AND op=?3 AND sequence=?4 AND terminal=?5 AND projected IS NULL",params![hex(self.scope),hex(self.owner),ticket.op,ticket.current.sequence,hex(ticket.publication.exact_publication_proof),hex(index_projection_proof)])?==1,"reactivation projection CAS refused");
  tx.commit()?;Ok(())
 }
}

impl HistoryReadView<'_>{
 pub(crate) fn require_group_binding(&self,a:&GroupHistoryAuthority)->Result<()>{
  ensure!(a.scope==self.scope&&a.owner==self.owner,"group history owner differs");
  match &a.binding{HistoryGroupBinding::Owned{proof}=>self.require_owned_root(proof),HistoryGroupBinding::KnownAbsent{root_id,absence_proof}=>{ensure!(identity(root_id)&&*absence_proof!=[0;32],"group history absence binding invalid");Ok(())}}
 }
 pub(crate) fn resume_group_history_authority(&self,op:&str,actual_root_id:&str,actual_history:Option<&ScopeProof>)->Result<GroupHistoryAuthority>{
  let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT history_binding,history_binding_b3 FROM remote_history_group_origin WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(self.scope),hex(self.owner),op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  let binding:HistoryGroupBinding=decode(&raw,&b3)?;
  let a=GroupHistoryAuthority{scope:self.scope,owner:self.owner,binding};
  ensure!(a.root_id()==actual_root_id&&a.history_proof().is_none_or(|p|actual_history==Some(p)),"group actual remote root changed");
  self.require_group_binding(&a)?;Ok(a)
 }
 fn group(&self,authority:&GroupHistoryAuthority,op:&str,plan:&HistoryDeleteGroup)->Result<Phase>{
  self.require_group_binding(authority)?;
  let pinned=self.resume_group_history_authority(op,authority.root_id(),authority.history_proof())?;ensure!(pinned.binding==authority.binding,"group history binding drift");
  ensure!(plan.scope==self.scope&&plan.owner==self.owner,"history group owner differs");
  let(raw,b3,phase):(Vec<u8>,String,i64)=self.conn.query_row("SELECT raw,b3,phase FROM remote_history_recycle_group WHERE scope=?1 AND op=?2 AND owner=?3",params![hex(self.scope),op,hex(self.owner)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  ensure!(&decode::<HistoryDeleteGroup>(&raw,&b3)?==plan,"history group plan changed");Phase::decode(phase)
 }
 fn group_owned_trash(&self,op:&str)->Result<Option<TrashRootProof>>{
  let(raw,b3):(Option<Vec<u8>>,Option<String>)=self.conn.query_row("SELECT owned_trash,owned_trash_b3 FROM remote_history_group_origin WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(self.scope),hex(self.owner),op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  match(raw,b3){(Some(raw),Some(b3))=>{let proof:TrashRootProof=decode(&raw,&b3)?;self.require_owned_trash_root(&proof)?;Ok(Some(proof))},(None,None)=>Ok(None),_=>anyhow::bail!("recycle origin corrupt")}
 }
 pub(crate) fn recycle_group_metadata_census(&self,actual_root_id:&str,actual_history:Option<&ScopeProof>,origin:cloudsync_base::remote_recycle::RecycledGroupOrigin)->Result<(u64,Vec<cloudsync_base::remote_recycle::RecycledGroupRecord>)>{
  use cloudsync_base::remote_recycle::{RecycledGroupOrigin,RecycledGroupRecord};
  ensure!(identity(actual_root_id),"actual recycle remote root not known");
  let scope=hex(self.scope);let owner=hex(self.owner);
  let tx=self.conn;
  let orphan:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recycle_group g LEFT JOIN remote_history_group_origin o ON o.scope=g.scope AND o.op=g.op AND o.owner=g.owner WHERE g.scope=?1 AND (g.owner<>?2 OR o.op IS NULL))",params![scope,owner],|r|r.get(0))?;
  ensure!(!orphan,"recycle group origin incomplete");
  let managed=origin==RecycledGroupOrigin::Managed;
  let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recycle_group g JOIN remote_history_group_origin o ON o.scope=g.scope AND o.op=g.op AND o.owner=g.owner WHERE g.scope=?1 AND g.owner=?2 AND (o.owned_trash IS NOT NULL)=?3 AND (g.phase IN(0,3,5) OR EXISTS(SELECT 1 FROM remote_history_reactivation a WHERE a.scope=g.scope AND a.op=g.op AND a.phase<2)))",params![scope,owner,managed],|r|r.get(0))?;
  ensure!(!pending,"recycle origin has incomplete group operation");
  let seq:u64=tx.query_row("SELECT 1+(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND delete_state=2)+(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND restore_state=2)+(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND purge_state=2)+(SELECT count(*) FROM remote_history_reactivation_member WHERE scope=?1 AND state=2)",params![scope],|r|r.get(0))?;
  let records={
   let mut stmt=tx.prepare("SELECT g.op,g.raw,g.b3 FROM remote_history_recycle_group g JOIN remote_history_group_origin o ON o.scope=g.scope AND o.op=g.op AND o.owner=g.owner WHERE g.scope=?1 AND g.owner=?2 AND g.phase=1 AND (o.owned_trash IS NOT NULL)=?3 ORDER BY g.op")?;
   let rows=stmt.query_map(params![scope,owner,managed],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?)))?;
   let mut records=Vec::new();
   for row in rows{let(op,raw,b3)=row?;let plan:HistoryDeleteGroup=decode(&raw,&b3)?;
    let authority=self.resume_group_history_authority(&op,actual_root_id,actual_history)?;
    ensure!(self.group(&authority,&op,&plan)?==Phase::Recycled&&plan.kind==GroupDeleteKind::Recycle,"recycled group binding differs");
    ensure!(self.group_owned_trash(&op)?.is_some()==managed,"recycle origin differs");
    let mut receipts=Vec::new();for(ordinal,member)in plan.members.iter().enumerate(){
      let(raw,b3):(Vec<u8>,String)=tx.query_row("SELECT deleted,deleted_b3 FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=?3 AND delete_state=2",params![scope,op,ordinal],|r|Ok((r.get(0)?,r.get(1)?)))?;
      let receipt:HistoryGroupReceipt=decode(&raw,&b3)?;receipt.validate(HistoryGroupAction::Recycle,member.object_id(),member.object_version(),member)?;receipts.push(receipt);
    }
    let(confirmed_unix_ms,completion):(u64,String)=tx.query_row("SELECT confirmed_ms,proof FROM remote_history_group_completion WHERE scope=?1 AND owner=?2 AND op=?3",params![scope,owner,op],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let mut receipt_digests=Vec::new();for receipt in &receipts{receipt_digests.push(canonical(receipt)?.1);}
    let expected=*blake3::hash(&serde_json::to_vec(&("group-completion-v1",self.scope,self.owner,&op,&plan,Phase::Recycled as i64,confirmed_unix_ms,&receipt_digests))?).as_bytes();
    ensure!(completion==hex(expected),"recycle group completion receipt drift");
    records.push(RecycledGroupRecord{group_op:op,origin,confirmed_unix_ms,plan,receipts});
   }
   records
  };
  Ok((seq,records))
 }
}

impl HistoryReadView<'_>{
 #[doc(hidden)] pub fn restore_prior_member(&self,record:&cloudsync_base::remote_recycle::RecycledGroupRecord)->Result<crate::remote_history_logical_identity::LogicalIdentity>{
  ensure!(record.plan.scope==self.scope&&record.plan.owner==self.owner&&record.origin==cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed&&self.group_owned_trash(&record.group_op)?.is_some(),"restore actual owned group differs");
  logical_group_version(&self.conn,self.scope,self.owner,&record.plan,crate::remote_history_logical_identity::IdentityState::Recycled)
 }
}
