//! Shared logical group lifecycle; only the actual primitive adapter differs.
//! No dispatch decision, retention, per-member journal or strategy fallback
//! lives in a storage driver. Generic static interface, no runtime vtable.
use super::*;
use crate::remote_history_transport::HistoryObjectReceipt;
use crate::remote_recycle_transport::{
 compute_recycle_fence_id,preflight_recycle_mutation_batch,preflight_recycle_purge_batch,
 ConditionalObjectPrecondition,DurableFenceArmProof,GroupMutationTransport,HistoryPruneContract,
 HistoryPruneMode,IrreversiblePurgeApproval,RecycleMutationPermit,RecycleTransport,
 VerifiedNativeLeafObservation,VerifiedRecycleOwnerContext,
};
use std::collections::BTreeMap;
use crate::remote_history_transport::HistoryTransport;
use cloudsync_base::remote_history::{CurrentFileVersion,HistoryInventory,HistoryStatus,HistoryDeleteGroup,HistoryGroupAction,HistoryGroupLocation,GroupDeleteKind,GroupRestoreChoice,QualifiedHistoryGroup,QualifiedHistoryReactivation,QualifiedPermanentDelete,PurgePreview,RecentDeleteDecision,RecentDeletedGroup,ReactivateHistoryPlan,recent_window_ms};
use cloudsync_base::remote_recycle::{RecycleStatus,RecycleRoute,RecycleStrategy,RecycledGroupOrigin,RecycleGroupInventory,RecyclePurgeSelection,RecyclePurgePreview,RecycleOpEvidence,RecentReactivationStatus,SettledGroupActionReceipt,recent_reactivation_status};
use super::flow::{ReplacementSourcePlan,VerifiedReplacement};
#[path="remote_recycle_positive_recovery.rs"] pub(super) mod positive_recovery;
#[cfg(test)] #[path="remote_recycle_combo_tests.rs"] mod combo_tests;
const RECYCLE_FENCE_MODULE:&str="remote_recycle_mutation_fence";
const RECYCLE_FENCE_SQL:&str="CREATE TABLE remote_recycle_mutation_fence(
 scope TEXT NOT NULL,owner TEXT NOT NULL,fence_id TEXT NOT NULL,group_op TEXT NOT NULL,
 ordinal INTEGER NOT NULL,action TEXT NOT NULL,origin TEXT NOT NULL,account_id TEXT NOT NULL,
 root_id TEXT NOT NULL,object_id TEXT NOT NULL,expected_version TEXT NOT NULL,
 expected_parent_id TEXT NOT NULL,locator TEXT NOT NULL,
 state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3),
 issued_ms INTEGER NOT NULL,expires_ms INTEGER NOT NULL,
 raw BLOB NOT NULL,b3 TEXT NOT NULL,outcome_note TEXT,settled_proof TEXT,
 PRIMARY KEY(scope,fence_id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX remote_recycle_fence_active_member
 ON remote_recycle_mutation_fence(scope,group_op,ordinal,action) WHERE state=1;";

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum RecycleFenceState{
 ArmedUnknown=1,
 ConfirmedSettled=2,
 ReconciledHeld=3,
}
impl RecycleFenceState{
 fn decode(v:i64)->Result<Self>{
  Ok(match v{1=>Self::ArmedUnknown,2=>Self::ConfirmedSettled,3=>Self::ReconciledHeld,_=>anyhow::bail!("invalid recycle fence state")})
 }
}

/// Inspectable durable unknown-commit fence record persisted in shared
/// `state.db` BEFORE any remote recycle mutation is dispatched. Survives
/// restarts and blocks blind replay until explicit reconciliation.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnknownCommitFenceRecord{
 pub(crate) scope:[u8;32],
 pub(crate) owner:[u8;32],
 pub(crate) fence_id:[u8;32],
 pub(crate) group_op:String,
 pub(crate) ordinal:usize,
 pub(crate) action:HistoryGroupAction,
 pub(crate) origin:RecycledGroupOrigin,
 pub(crate) account_id:String,
 pub(crate) root_id:String,
 pub(crate) object_id:String,
 pub(crate) expected_version:String,
 pub(crate) expected_parent_id:String,
 pub(crate) locator:String,
 pub(crate) preflight_digest:[u8;32],
 pub(crate) state:RecycleFenceState,
 pub(crate) issued_ms:u64,
 pub(crate) expires_ms:u64,
 pub(crate) outcome_note:Option<String>,
 pub(crate) settled_proof:Option<[u8;32]>,
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFenceIntent{
 scope:[u8;32],
 owner:[u8;32],
 fence_id:[u8;32],
 group_op:String,
 ordinal:usize,
 action:HistoryGroupAction,
 origin:RecycledGroupOrigin,
 account_id:String,
 root_id:String,
 object_id:String,
 expected_version:String,
 expected_parent_id:String,
 locator:String,
 preflight_digest:[u8;32],
 issued_ms:u64,
 expires_ms:u64,
 // Legacy fences did not retain descendant/extent precondition data.
 // Preserve their exact canonical bytes when absent; new rows bind every
 // precondition needed to independently verify the original fence digest.
 #[serde(default,skip_serializing_if="Option::is_none")]
 precondition:Option<ConditionalObjectPrecondition>,
}

fn fence_action_key(action:HistoryGroupAction)->Result<&'static str>{
 Ok(match action{
  HistoryGroupAction::Recycle=>"recycle",
  HistoryGroupAction::PermanentDelete=>"permanent_delete",
  HistoryGroupAction::Restore=>"restore",
  HistoryGroupAction::PurgeRecycle=>"purge_recycle",
  HistoryGroupAction::ReactivateHistory=>"reactivate_history",
 })
}
fn fence_origin_key(origin:RecycledGroupOrigin)->&'static str{
 match origin{RecycledGroupOrigin::Native=>"native",RecycledGroupOrigin::Managed=>"managed"}
}
fn fence_schema_present(conn:&rusqlite::Connection)->Result<bool>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[RECYCLE_FENCE_MODULE],|r|r.get(0)).optional()?;
 let table:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_recycle_mutation_fence')",[],|r|r.get(0))?;
 if version.is_none(){
  ensure!(!table,"orphan remote_recycle_mutation_fence schema without version");
  return Ok(false);
 }
 ensure!(version==Some(1)&&table,"remote_recycle_mutation_fence schema version mismatch");
 Ok(true)
}
fn ensure_fence_schema(conn:&mut rusqlite::Connection)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,RECYCLE_FENCE_MODULE,1,|tx|{
  tx.execute_batch(RECYCLE_FENCE_SQL)?;
  Ok(())
 })
}
fn load_recycle_fences(journal:&HistoryJournal,only_unresolved:bool)->Result<Vec<UnknownCommitFenceRecord>>{
 if !fence_schema_present(&journal.conn)?{return Ok(Vec::new())}
 let scope_hex=hex(journal.scope);
 let owner_hex=hex(journal.owner);
 let foreign:bool=journal.conn.query_row(
  "SELECT EXISTS(SELECT 1 FROM remote_recycle_mutation_fence WHERE scope=?1 AND owner<>?2)",
  params![scope_hex,owner_hex],|r|r.get(0),
 )?;
 ensure!(!foreign,"foreign owner recycle mutation fence detected; HOLD");
 let sql=if only_unresolved{
  "SELECT fence_id,state,raw,b3,outcome_note,settled_proof FROM remote_recycle_mutation_fence WHERE scope=?1 AND owner=?2 AND state<>2 ORDER BY issued_ms,group_op,ordinal"
 }else{
  "SELECT fence_id,state,raw,b3,outcome_note,settled_proof FROM remote_recycle_mutation_fence WHERE scope=?1 AND owner=?2 ORDER BY issued_ms,group_op,ordinal"
 };
 let mut stmt=journal.conn.prepare(sql)?;
 let rows=stmt.query_map(params![scope_hex,owner_hex],|r|{
  Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?))
 })?;
 let mut out=Vec::new();
 for row in rows{
  let(fid_hex,state_raw,raw,b3,outcome_note,settled_hex)=row?;
  let state=RecycleFenceState::decode(state_raw)?;
  let intent:StoredFenceIntent=decode(&raw,&b3)?;
  ensure!(intent.scope==journal.scope&&intent.owner==journal.owner&&hex(intent.fence_id)==fid_hex,
   "recycle mutation fence row integrity mismatch");
  let settled_proof=match settled_hex{
   Some(s)=>{
    let h=blake3::Hash::from_hex(s.as_bytes())?;
    Some(*h.as_bytes())
   }
   None=>None,
  };
  ensure!((state==RecycleFenceState::ConfirmedSettled)==settled_proof.is_some(),
   "recycle mutation fence settled_proof invariant broken");
  out.push(UnknownCommitFenceRecord{
   scope:intent.scope,owner:intent.owner,fence_id:intent.fence_id,group_op:intent.group_op,
   ordinal:intent.ordinal,action:intent.action,origin:intent.origin,account_id:intent.account_id,
   root_id:intent.root_id,object_id:intent.object_id,expected_version:intent.expected_version,
   expected_parent_id:intent.expected_parent_id,locator:intent.locator,
   preflight_digest:intent.preflight_digest,state,issued_ms:intent.issued_ms,
   expires_ms:intent.expires_ms,outcome_note,settled_proof,
  });
 }
 Ok(out)
}

/// Non-creating inspection of unresolved unknown-commit recycle fences in
/// shared `state.db`. Returns every `ArmedUnknown` / `ReconciledHeld` record
/// so restart recovery or operators can inspect without blind replay.
pub(crate) fn inspect_unknown_commit_fences(journal:&HistoryJournal)->Result<Vec<UnknownCommitFenceRecord>>{
 load_recycle_fences(journal,true)
}

/// Inspect all durable recycle fence records (including settled) for audit.
pub(crate) fn inspect_all_recycle_fences(journal:&HistoryJournal)->Result<Vec<UnknownCommitFenceRecord>>{
 load_recycle_fences(journal,false)
}

/// Fail closed (HOLD) whenever any unresolved unknown-commit recycle fence
/// exists in `state.db` for this workspace, including across restarts.
pub(crate) fn require_no_unresolved_recycle_fences(journal:&HistoryJournal)->Result<()>{
 let pending=inspect_unknown_commit_fences(journal)?;
 ensure!(pending.is_empty(),
  "HOLD: {} unresolved unknown-commit recycle mutation fence(s) present in state.db; inspect without blind replay",
  pending.len()
 );
 Ok(())
}

/// Explicitly transition an `ArmedUnknown` fence to `ReconciledHeld` with an
/// inspection note. Still retains HOLD semantics and NEVER authorizes blind
/// replay of the failed/unknown remote mutation.
pub(crate) fn mark_unknown_commit_fence_reconciled_held(
 journal:&mut HistoryJournal,fence_id:[u8;32],note:&str,
)->Result<()>{
 ensure!(fence_schema_present(&journal.conn)?&&fence_id!=[0;32]&&!note.is_empty()&&note.len()<=1024,
  "invalid fence reconciliation note");
 let updated=journal.conn.execute(
  "UPDATE remote_recycle_mutation_fence SET state=3,outcome_note=?4 WHERE scope=?1 AND owner=?2 AND fence_id=?3 AND state=1",
  params![hex(journal.scope),hex(journal.owner),hex(fence_id),note],
 )?;
 ensure!(updated==1,"unknown-commit recycle fence not found in ArmedUnknown state");
 Ok(())
}

#[allow(clippy::too_many_arguments)]
fn arm_unknown_commit_fence(
 journal:&mut HistoryJournal,
 owner_ctx:&VerifiedRecycleOwnerContext,
 group_op:&str,
 ordinal:usize,
 action:HistoryGroupAction,
 locator:&str,
 precondition:&ConditionalObjectPrecondition,
 preflight_digest:[u8;32],
 issued_ms:u64,
 expires_ms:u64,
)->Result<DurableFenceArmProof>{
 require_no_unresolved_recycle_fences(journal)?;
 ensure_fence_schema(&mut journal.conn)?;
 let fence_id=compute_recycle_fence_id(
  owner_ctx.scope(),owner_ctx.owner(),owner_ctx.account_id(),owner_ctx.selected_root_id(),
  owner_ctx.origin(),group_op,ordinal,action,locator,precondition,preflight_digest,issued_ms,expires_ms,
 )?;
 let intent=StoredFenceIntent{
  scope:owner_ctx.scope(),owner:owner_ctx.owner(),fence_id,group_op:group_op.into(),ordinal,action,
  origin:owner_ctx.origin(),account_id:owner_ctx.account_id().into(),root_id:owner_ctx.selected_root_id().into(),
  object_id:precondition.object_id.clone(),expected_version:precondition.expected_version_etag.clone(),
  expected_parent_id:precondition.expected_parent_id.clone(),locator:locator.into(),
  preflight_digest,issued_ms,expires_ms,precondition:Some(precondition.clone()),
 };
 let(raw,b3)=canonical(&intent)?;
 let tx=journal.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
 tx.execute(
  "INSERT INTO remote_recycle_mutation_fence(
   scope,owner,fence_id,group_op,ordinal,action,origin,account_id,root_id,object_id,
   expected_version,expected_parent_id,locator,state,issued_ms,expires_ms,raw,b3
  ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,1,?14,?15,?16,?17)",
  params![
   hex(owner_ctx.scope()),hex(owner_ctx.owner()),hex(fence_id),group_op,ordinal,
   fence_action_key(action)?,fence_origin_key(owner_ctx.origin()),owner_ctx.account_id(),
   owner_ctx.selected_root_id(),&precondition.object_id,&precondition.expected_version_etag,
   &precondition.expected_parent_id,locator,issued_ms,expires_ms,raw,b3,
  ],
 )?;
 tx.commit()?;
 DurableFenceArmProof::from_persisted_fence_row(
  fence_id,owner_ctx.scope(),owner_ctx.owner(),group_op.into(),ordinal,action,
 )
}

fn record_unknown_commit_failure(journal:&mut HistoryJournal,fence_id:[u8;32],note:&str)->Result<()>{
 let truncated:String=note.chars().filter(|c|!c.is_control()).take(512).collect();
 let updated=journal.conn.execute(
  "UPDATE remote_recycle_mutation_fence SET outcome_note=?4 WHERE scope=?1 AND owner=?2 AND fence_id=?3 AND state=1",
  params![hex(journal.scope),hex(journal.owner),hex(fence_id),truncated],
 )?;
 ensure!(updated==1,"unknown-commit fence missing during failure recording");
 Ok(())
}

fn settle_unknown_commit_fence(
 journal:&mut HistoryJournal,fence_id:[u8;32],receipt:&cloudsync_base::remote_history::HistoryGroupReceipt,
)->Result<[u8;32]>{
 let settled_proof=*blake3::hash(&serde_json::to_vec(&(
  "CS/recycle-fence-settled/v1",journal.scope,journal.owner,fence_id,receipt,
 ))?).as_bytes();
 let updated=journal.conn.execute(
  "UPDATE remote_recycle_mutation_fence SET state=2,settled_proof=?4,outcome_note=NULL WHERE scope=?1 AND owner=?2 AND fence_id=?3 AND state=1",
  params![hex(journal.scope),hex(journal.owner),hex(fence_id),hex(settled_proof)],
 )?;
 ensure!(updated==1,"unknown-commit fence CAS to ConfirmedSettled refused");
 Ok(settled_proof)
}

fn require_transport<T:GroupMutationTransport>(journal:&HistoryJournal,transport:&T)->Result<()>{
 ensure!(journal.scope==transport.scope()&&journal.owner==transport.owner()&&identity(transport.root_id()),"recycle transport scope/owner/root differs");Ok(())
}
pub(crate) struct ObservedRecycleInventory<'a,T:RecycleTransport>{inventory:RecycleGroupInventory,transport:&'a T}
impl<'a,T:RecycleTransport> ObservedRecycleInventory<'a,T>{
 pub(crate) fn inventory(&self)->&RecycleGroupInventory{&self.inventory}
}
/// Actual owner obtains this once within its current serialized dispatch.
/// Never serialize/store across UI confirmation or return to another owner.
pub(crate) fn observe_recycle_inventory<'a,T:RecycleTransport>(journal:&HistoryJournal,transport:&'a T)->Result<ObservedRecycleInventory<'a,T>>{
 let inventory=require_inventory(journal,transport)?;Ok(ObservedRecycleInventory{inventory,transport})
}
fn require_inventory<T:RecycleTransport>(journal:&HistoryJournal,transport:&T)->Result<RecycleGroupInventory>{
 require_transport(journal,transport)?;
 let inventory=transport.census(journal)?;
 inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;Ok(inventory)
}
/// Positive actual receipt only. A failing member keeps the durable group
/// and previous receipts; restart performs reconciliation, not re-arm/replay.
fn execute_members<T:GroupMutationTransport>(journal:&mut HistoryJournal,transport:&T,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup)->Result<()>{
 for ordinal in 0..plan.members.len(){
  let ticket=journal.arm_group_member(authority,cap,op,plan,ordinal)?;
  let receipt=transport.mutate_group_member(journal,ticket,cap)?;
  journal.record_group_member(authority,op,plan,ordinal,&receipt)?;
 }
 Ok(())
}
/// Called once after the real per-path delete delay has armed and actual local
/// absence/old remote predecessor have been rechecked. Inventory is the actual
/// history observation, including exact known-zero proof for current-only.
pub(crate) fn recycle_current_group<T:RecycleTransport>(
 journal:&mut HistoryJournal,transport:&T,authority:&GroupHistoryAuthority,history_inventory:&HistoryInventory,
 history_status:&HistoryStatus,recycle_status:&RecycleStatus,owned_route:Option<&OwnedTrashRoute>,recent:Option<&RecentHistoryAuthority>,
 cap:&QualifiedHistoryGroup,delay_ticket:crate::remote_delete_delay::ArmedDelayedDelete,op:&str,current:CurrentFileVersion,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<(HistoryDeleteGroup,[u8;32])>{
 require_no_unresolved_recycle_fences(journal)?;
 require_transport(journal,transport)?;ensure!(authority.root_id()==transport.root_id(),"group actual root differs");history_inventory.require_binding(journal.scope,journal.owner)?;
 let d=delay_ticket.intent();
 ensure!(delay_ticket.scope()==journal.scope&&delay_ticket.owner()==journal.owner&&d.logical_id==current.logical_id&&d.relative==current.relative&&d.expected_remote_id==current.object_id&&d.expected_remote_version==current.object_version,"current recycle delayed predecessor changed");
 ensure!(recycle_status.effective_enabled==Some(true)&&recycle_status.operations.send==RecycleOpEvidence::Qualified,"recycle route not enabled/qualified");
 recent_window_ms(window_seconds)?;
 let reactivation=recent_reactivation_status(history_status,recycle_status);
 match recycle_status.selected_strategy{
  Some(RecycleStrategy::NativeProvider)=>ensure!(recycle_status.route==RecycleRoute::NativeRequired&&transport.origin()==RecycledGroupOrigin::Native&&owned_route.is_none()&&recent.is_none()&&reactivation==RecentReactivationStatus::NotApplicableNative,"native selected cannot use owned fallback or recent lookup"),
  Some(RecycleStrategy::MoveToOwnedTrash)=>{ensure!(recycle_status.route==RecycleRoute::ManagedEnabled&&transport.origin()==RecycledGroupOrigin::Managed&&owned_route.is_some(),"CS owned route unqualified");
   // Second-layer behavior must be actually available before claiming the
   // enabled combined route. Otherwise HOLD, do not silently downgrade.
   ensure!(history_status.enabled==recent.is_some()&&(!history_status.enabled||reactivation==RecentReactivationStatus::Active),"combined owned history reactivation qualification differs");
  }
  _=>anyhow::bail!("recycle route unknown")
 };
 transport.validate_current_layout(&journal.require_current_ordinary_member(&current)?)?;
 let plan=history_inventory.plan_current_delete_group(current,GroupDeleteKind::Recycle)?;
 journal.reserve_delayed_delete_group(authority,cap,op,&plan,owned_route,&delay_ticket)?;
 execute_members(journal,transport,authority,cap,op,&plan)?;
 journal.finish_group_phase(authority,op,&plan,confirmed_now_ms()?,window_seconds,recent)?;
 // Terminal group and delay receipt are atomically committed. Caller only
 // projects the confirmed receipt into existing baseline, never redispatch.
 Ok((plan,journal.delayed_group_completion_proof(op)?))
}
/// Existing explicit permanent deletion when recycle is disabled, not a
/// synthetic send-to-trash+purge. Provider capability must be actual.
pub(crate) fn permanently_delete_current_group<T:GroupMutationTransport>(
 journal:&mut HistoryJournal,transport:&T,authority:&GroupHistoryAuthority,history_inventory:&HistoryInventory,
 recycle_status:&RecycleStatus,cap:&QualifiedHistoryGroup,delay_ticket:crate::remote_delete_delay::ArmedDelayedDelete,
 op:&str,current:CurrentFileVersion,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<(HistoryDeleteGroup,[u8;32])>{
 require_no_unresolved_recycle_fences(journal)?;
 require_transport(journal,transport)?;ensure!(authority.root_id()==transport.root_id(),"group actual root differs");history_inventory.require_binding(journal.scope,journal.owner)?;
 let d=delay_ticket.intent();
 ensure!(delay_ticket.scope()==journal.scope&&delay_ticket.owner()==journal.owner&&d.logical_id==current.logical_id&&d.relative==current.relative&&d.expected_remote_id==current.object_id&&d.expected_remote_version==current.object_version,"current permanent delete delayed predecessor changed");
 ensure!(recycle_status.effective_enabled==Some(false)&&matches!(recycle_status.route,RecycleRoute::NativeDisabled|RecycleRoute::ManagedOff)&&recycle_status.limitation==cloudsync_base::remote_recycle::RecycleLimitation::None,"permanent current route not explicitly available");
 cap.require(journal.scope,GroupDeleteKind::Permanent)?;
 transport.validate_current_layout(&journal.require_current_ordinary_member(&current)?)?;
 let plan=history_inventory.plan_current_delete_group(current,GroupDeleteKind::Permanent)?;
 journal.reserve_delayed_delete_group(authority,cap,op,&plan,None,&delay_ticket)?;
 execute_members(journal,transport,authority,cap,op,&plan)?;
 journal.finish_group_phase(authority,op,&plan,confirmed_now_ms()?,window_seconds,None)?;
 Ok((plan,journal.delayed_group_completion_proof(op)?))
}
/// Restore group by exact original or explicitly chosen alternate. The
/// caller's display token is resolved to actual fresh inventory and digest;
/// no implicit same-name adoption. Keeps old origin after route switches.
pub(crate) fn restore_group<T:RecycleTransport>(
 journal:&mut HistoryJournal,transport:&T,cap:&QualifiedHistoryGroup,
 group_op:&str,expected_inventory_digest:&str,expected_preflight:[u8;32],choice:GroupRestoreChoice,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<SettledGroupActionReceipt>{
 let observed=observe_recycle_inventory(journal,transport)?;
 restore_group_from_observed(journal,observed,cap,group_op,expected_inventory_digest,expected_preflight,choice,confirmed_now_ms,window_seconds)
}
pub(crate) fn restore_group_from_observed<T:RecycleTransport>(
 journal:&mut HistoryJournal,observed:ObservedRecycleInventory<'_,T>,cap:&QualifiedHistoryGroup,
 group_op:&str,expected_inventory_digest:&str,expected_preflight:[u8;32],choice:GroupRestoreChoice,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<SettledGroupActionReceipt>{
 restore_group_from_observed_with_local_projection(journal,observed,cap,group_op,expected_inventory_digest,expected_preflight,choice,confirmed_now_ms,window_seconds,None)
}
/// Owner-qualified local projection plan is bound BEFORE any remote member
/// is dispatched. Remote group terminal and local projection phase1 are
/// written in the same authority transaction, never two separate journals.
/// One deterministic confirmation subject for both actual destinations.
/// If local materialization is requested, a remote-only preview cannot
/// authorize it. The same local target proof is persisted with remote arm.
pub(crate) fn local_and_remote_restore_preflight(remote:[u8;32],local:Option<&super::restore_projection::LocalRestorePlan>)->Result<[u8;32]>{
 ensure!(remote!=[0;32],"remote restore preflight absent");
 if let Some(local)=local{local.validate()?;Ok(*blake3::hash(&serde_json::to_vec(&("CS/remote-and-local-restore-preflight/v1",remote,local))?).as_bytes())}else{Ok(remote)}
}
pub(crate) fn restore_group_from_observed_with_local_projection<T:RecycleTransport>(
 journal:&mut HistoryJournal,observed:ObservedRecycleInventory<'_,T>,cap:&QualifiedHistoryGroup,
 group_op:&str,expected_inventory_digest:&str,expected_preflight:[u8;32],choice:GroupRestoreChoice,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
 local:Option<super::restore_projection::LocalRestorePlan>,
)->Result<SettledGroupActionReceipt>{
 let ObservedRecycleInventory{inventory,transport}=observed;
 require_no_unresolved_recycle_fences(journal)?;
 require_transport(journal,transport)?;inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;
 ensure!(inventory.purge_preview(&RecyclePurgeSelection::All)?.digest==expected_inventory_digest,"recycle inventory changed");
 let record=inventory.select_group(group_op)?.clone();
 let authority=journal.resume_group_history_authority(group_op,transport.root_id(),transport.history_proof())?;
 let plan=record.plan.restore_plan(choice)?;
 cap.require(journal.scope,GroupDeleteKind::Recycle)?;
 if let Some(local)=&local{
  let prior=journal.restore_prior_member(&record)?;local.validate()?;
  ensure!(local.scope==journal.scope&&local.owner==journal.owner&&local.group_op==group_op&&local.logical_id==prior.logical_id&&local.bytes==prior.member.logical_len&&local.blake3==prior.member.logical_b3&&plan.target_relatives.last()==Some(&local.relative),"actual local restore subject differs before directory creation");
 }
 let prepared=transport.restore_preparation(journal,&record,&plan)?;
 let confirmed=local_and_remote_restore_preflight(prepared.preview,local.as_ref())?;
 ensure!(confirmed==expected_preflight,"restore preflight changed from confirmed exact absent target/parent proof");
 let(preflight,layout)=if let Some(parents)=prepared.parents{
  ensure!(transport.origin()==RecycledGroupOrigin::Managed,"native provider restore cannot create CS owned archive parents");
  journal.restore_prior_member(&record)?;
  let root=transport.history_proof().context("actual restore history root absent")?;
  parents.validate(transport.scope(),transport.owner(),group_op,root,&plan)?;
  journal.require_owned_root(root)?;
  let mut parent_id=parents.first_parent_id.clone();let mut created=Vec::new();
  // Only after exact confirmation. Each next parent comes from the actual
  // one-use native create receipt, never from a guessed path.
  for relative in &parents.missing{
   let actual=transport.observe_restore_archive_parent(journal,relative)?.context("planned restore directory no longer absent")?;
   ensure!(actual==parent_id,"planned restore archive parent changed");
   journal.reserve_directory(root,relative,&actual)?;
   let ticket=journal.arm_directory_create(root,relative,&actual)?;
   let id=transport.create_restore_archive_parent(journal,&ticket)?;
   journal.verify_created_directory(root,ticket,&id)?;
   created.push((relative.clone(),actual,id.clone()));parent_id=id;
  }
  let after=transport.restore_preparation(journal,&record,&plan)?;
  ensure!(after.parents.is_none()&&after.layout==prepared.layout&&after.current_parent==prepared.current_parent&&after.preview!=[0;32],
   "actual post-create restore targets/current parent differ");
  let fully_bound=*blake3::hash(&serde_json::to_vec(&("CS/restore-confirmed-created-parents/v1",confirmed,&parents,created,after.preview))?).as_bytes();
  (fully_bound,after.layout)
 }else{(confirmed,prepared.layout)};
 journal.begin_group_restore_with_local_projection(&authority,cap,group_op,&record.plan,&plan,preflight,layout,local)?;
 execute_members(journal,transport,&authority,cap,group_op,&record.plan)?;
 journal.finish_group_phase(&authority,group_op,&record.plan,confirmed_now_ms()?,window_seconds,None)?;
 journal.settled_group_action_receipt(group_op,HistoryGroupAction::Restore)
}
/// Per-origin actual complete preview or selected group permanent deletion.
 /// A provider-wide emptyTrash is never an implementation of this workflow.
pub(crate) fn purge_recycled_groups<T:RecycleTransport>(
 journal:&mut HistoryJournal,transport:&T,cap:&QualifiedHistoryGroup,
 selection:&RecyclePurgeSelection,preview:&RecyclePurgePreview,irreversible_confirmed:bool,
 confirmed_now_ms:impl FnMut()->Result<u64>,window_seconds:u32,
)->Result<Vec<SettledGroupActionReceipt>>{
 let observed=observe_recycle_inventory(journal,transport)?;
 purge_recycled_groups_from_observed(journal,observed,cap,selection,preview,irreversible_confirmed,confirmed_now_ms,window_seconds)
}
pub(crate) fn purge_recycled_groups_from_observed<T:RecycleTransport>(
 journal:&mut HistoryJournal,observed:ObservedRecycleInventory<'_,T>,cap:&QualifiedHistoryGroup,
 selection:&RecyclePurgeSelection,preview:&RecyclePurgePreview,irreversible_confirmed:bool,
 mut confirmed_now_ms:impl FnMut()->Result<u64>,window_seconds:u32,
)->Result<Vec<SettledGroupActionReceipt>>{
 let ObservedRecycleInventory{inventory,transport}=observed;
 require_no_unresolved_recycle_fences(journal)?;
 require_transport(journal,transport)?;inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;
 cap.require(journal.scope,GroupDeleteKind::Permanent)?;
 let records=inventory.confirmed_purge(selection,preview,irreversible_confirmed)?;
 // Reject predictable locator/origin mismatches in the entire selected
 // batch before arming an earlier irreversible group. Actual leaf capability,
 // same-owner readback and durable per-group receipts remain mandatory.
 preflight_recycle_purge_batch(transport.origin(),&records)?;
 let mut receipts=Vec::new();
 for record in &records{
  let authority=journal.resume_group_history_authority(&record.group_op,transport.root_id(),transport.history_proof())?;
  // Bind independent fresh exact inventory digest and actual group ID; each
  // irreversible member must then verify exact live locator before dispatch.
  let preflight=*blake3::hash(&serde_json::to_vec(&("confirmed-recycle-group-purge-v1",&preview.digest,&record))?).as_bytes();
  journal.begin_group_followup(&authority,cap,&record.group_op,&record.plan,HistoryGroupAction::PurgeRecycle,preflight,irreversible_confirmed)?;
  execute_members(journal,transport,&authority,cap,&record.group_op,&record.plan)?;
  journal.finish_group_phase(&authority,&record.group_op,&record.plan,confirmed_now_ms()?,window_seconds,None)?;
  receipts.push(journal.settled_group_action_receipt(&record.group_op,HistoryGroupAction::PurgeRecycle)?);
 }
 Ok(receipts)
}

/// Issue a single-use, opaque, non-cloneable `RecycleMutationPermit` for one
/// exact recycled group member. Persists the durable `ArmedUnknown` fence in
/// shared `state.db` BEFORE returning the permit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn issue_recycle_mutation_permit(
 journal:&mut HistoryJournal,
 authority:&GroupHistoryAuthority,
 owner_ctx:&VerifiedRecycleOwnerContext,
 record:&cloudsync_base::remote_recycle::RecycledGroupRecord,
 ordinal:usize,
 precondition:ConditionalObjectPrecondition,
 native_leaf_proof:Option<&VerifiedNativeLeafObservation>,
 preflight_digest:[u8;32],
 issued_at_ms:u64,
 ttl_ms:u64,
)->Result<RecycleMutationPermit>{
 require_no_unresolved_recycle_fences(journal)?;
 ensure!(owner_ctx.scope()==journal.scope&&owner_ctx.owner()==journal.owner
  &&owner_ctx.selected_root_id()==authority.root_id()
  &&owner_ctx.origin()==record.origin,
  "recycle mutation permit owner context differs from journal, root, or prior origin");
 let receipt=record.receipts.get(ordinal).context("durable recycle member receipt absent")?;
 let HistoryGroupLocation::Recycled{locator,..}=&receipt.location else{
  anyhow::bail!("durable recycle member locator absent");
 };
 let expires_at_ms=issued_at_ms.checked_add(ttl_ms).context("recycle permit expiry overflow")?;
 ensure!((1..=RecycleMutationPermit::MAX_PERMIT_TTL_MS).contains(&ttl_ms)&&expires_at_ms<=i64::MAX as u64,
  "recycle permit TTL out of range");
 let ticket=journal.arm_group_member(authority,owner_ctx.group_cap(),&record.group_op,&record.plan,ordinal)?;
 let fence_proof=arm_unknown_commit_fence(
  journal,owner_ctx,&record.group_op,ordinal,ticket.action(),locator,&precondition,
  preflight_digest,issued_at_ms,expires_at_ms,
 )?;
 RecycleMutationPermit::mint(
  owner_ctx,record,ticket,precondition,native_leaf_proof,preflight_digest,
  issued_at_ms,ttl_ms,fence_proof,
 )
}

/// Consume a single-use `RecycleMutationPermit` by value and dispatch one
/// exact member mutation. On unknown/error outcome, preserves the durable
/// `ArmedUnknown` fence in `state.db` with an inspectable note so restarts
/// HOLD without blind replay.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_recycle_mutation_with_permit<T:GroupMutationTransport>(
 journal:&mut HistoryJournal,
 transport:&T,
 authority:&GroupHistoryAuthority,
 owner_ctx:&VerifiedRecycleOwnerContext,
 plan:&HistoryDeleteGroup,
 permit:RecycleMutationPermit,
 expected_parent_id:&str,
 dispatch_now_ms:u64,
)->Result<cloudsync_base::remote_history::HistoryGroupReceipt>{
 require_transport(journal,transport)?;
 ensure!(owner_ctx.scope()==journal.scope&&owner_ctx.owner()==journal.owner
  &&owner_ctx.selected_root_id()==transport.root_id()&&authority.root_id()==transport.root_id(),
  "dispatch owner context differs from transport/authority");
 let ordinal=permit.ordinal();
 let group_op=permit.group_op().to_owned();
 let fence_id=permit.fence_id();
 let consumed=permit.consume_for_dispatch(
  owner_ctx.scope(),owner_ctx.owner(),owner_ctx.account_id(),owner_ctx.selected_root_id(),
  owner_ctx.origin(),&group_op,expected_parent_id,dispatch_now_ms,
 )?;
 let ticket=consumed.into_ticket();
 match transport.mutate_group_member(journal,ticket,owner_ctx.group_cap()){
  Ok(receipt)=>{
   journal.record_group_member(authority,&group_op,plan,ordinal,&receipt)?;
   settle_unknown_commit_fence(journal,fence_id,&receipt)?;
   Ok(receipt)
  }
  Err(err)=>{
   let _=record_unknown_commit_failure(journal,fence_id,&format!("unknown commit after dispatch: {err}"));
   Err(err)
  }
 }
}

/// Permit-gated selected recycle purge:
/// 1) Rejects any prior unresolved unknown-commit fence (HOLD across restarts).
/// 2) Verifies opaque `IrreversiblePurgeApproval` (no raw bool) against fresh
///    inventory preview.
/// 3) Preflights the ENTIRE selected batch + per-object strong ETag and
///    parent/descendant preconditions + durable group authorities BEFORE
///    arming ANY group or dispatching ANY provider mutation (0 mutations on
///    preflight failure; never claims batch-wide atomicity across providers).
/// 4) Mints & consumes one single-use `RecycleMutationPermit` per member with
///    durable `state.db` unknown-commit fencing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn purge_recycled_groups_with_permit<T:RecycleTransport>(
 journal:&mut HistoryJournal,
 observed:ObservedRecycleInventory<'_,T>,
 owner_ctx:&VerifiedRecycleOwnerContext,
 approval:IrreversiblePurgeApproval,
 preconditions:&BTreeMap<(String,usize),ConditionalObjectPrecondition>,
 native_leaves:Option<&BTreeMap<String,VerifiedNativeLeafObservation>>,
 mut confirmed_now_ms:impl FnMut()->Result<u64>,
 permit_ttl_ms:u64,
 window_seconds:u32,
)->Result<Vec<SettledGroupActionReceipt>>{
 let ObservedRecycleInventory{inventory,transport}=observed;
 require_no_unresolved_recycle_fences(journal)?;
 require_transport(journal,transport)?;
 ensure!(owner_ctx.scope()==transport.scope()&&owner_ctx.owner()==transport.owner()
  &&owner_ctx.selected_root_id()==transport.root_id()&&owner_ctx.origin()==transport.origin(),
  "purge owner context differs from recycle transport");
 inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;
 let records=approval.require_matches(owner_ctx,&inventory)?;
 let batch=preflight_recycle_mutation_batch(owner_ctx,HistoryGroupAction::PurgeRecycle,&records,preconditions,native_leaves)?;
 batch.require_binding(owner_ctx,HistoryGroupAction::PurgeRecycle)?;
 // Verify ALL durable group authorities before arming group 0 so a late
 // foreign/unregistered record causes 0 mutations dispatched.
 let mut authorities=Vec::with_capacity(records.len());
 for record in &records{
  authorities.push(journal.resume_group_history_authority(&record.group_op,transport.root_id(),transport.history_proof())?);
 }
 let mut receipts=Vec::with_capacity(records.len());
 for(record,authority)in records.iter().zip(authorities.iter()){
  let preflight=*blake3::hash(&serde_json::to_vec(&(
   "confirmed-recycle-group-purge-permit-v1",batch.batch_digest(),approval.approval_digest(),record,
  ))?).as_bytes();
  journal.begin_group_followup(authority,owner_ctx.group_cap(),&record.group_op,&record.plan,HistoryGroupAction::PurgeRecycle,preflight,true)?;
  for ordinal in 0..record.plan.members.len(){
   let pre=preconditions.get(&(record.group_op.clone(),ordinal)).context("preflighted precondition missing")?.clone();
   let leaf=if owner_ctx.origin()==RecycledGroupOrigin::Native{
    let leaves=native_leaves.context("native leaf census missing")?;
    Some(leaves.get(&pre.object_id).context("native leaf observation missing")?)
   }else{None};
   let now=confirmed_now_ms()?;
   let parent=pre.expected_parent_id.clone();
   let permit=issue_recycle_mutation_permit(
    journal,authority,owner_ctx,record,ordinal,pre,leaf,preflight,now,permit_ttl_ms,
   )?;
   dispatch_recycle_mutation_with_permit(journal,transport,authority,owner_ctx,&record.plan,permit,&parent,now)?;
  }
  journal.finish_group_phase(authority,&record.group_op,&record.plan,confirmed_now_ms()?,window_seconds,None)?;
  receipts.push(journal.settled_group_action_receipt(&record.group_op,HistoryGroupAction::PurgeRecycle)?);
 }
 Ok(receipts)
}

/// Permit-gated group restore retaining the group's original `record.origin`
/// even after workspace recycle-policy switches (never auto-migrating old
/// items). Enforces per-member conditional metadata, parent/descendant
/// preconditions, single-use `RecycleMutationPermit`, and `state.db` unknown-
/// commit fencing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_group_with_permit<T:RecycleTransport>(
 journal:&mut HistoryJournal,
 observed:ObservedRecycleInventory<'_,T>,
 owner_ctx:&VerifiedRecycleOwnerContext,
 group_op:&str,
 expected_inventory_digest:&str,
 expected_preflight:[u8;32],
 choice:GroupRestoreChoice,
 preconditions:&BTreeMap<(String,usize),ConditionalObjectPrecondition>,
 native_leaves:Option<&BTreeMap<String,VerifiedNativeLeafObservation>>,
 mut confirmed_now_ms:impl FnMut()->Result<u64>,
 permit_ttl_ms:u64,
 window_seconds:u32,
)->Result<SettledGroupActionReceipt>{
 let ObservedRecycleInventory{inventory,transport}=observed;
 require_no_unresolved_recycle_fences(journal)?;
 require_transport(journal,transport)?;
 ensure!(owner_ctx.scope()==transport.scope()&&owner_ctx.owner()==transport.owner()
  &&owner_ctx.selected_root_id()==transport.root_id()&&owner_ctx.origin()==transport.origin(),
  "restore owner context differs from recycle transport");
 inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;
 ensure!(inventory.purge_preview(&RecyclePurgeSelection::All)?.digest==expected_inventory_digest,"recycle inventory changed");
 let record=inventory.select_group(group_op)?.clone();
 ensure!(record.origin==owner_ctx.origin(),"old-origin group remains bound to its original origin; policy switch cannot migrate");
 let batch=preflight_recycle_mutation_batch(owner_ctx,HistoryGroupAction::Restore,std::slice::from_ref(&record),preconditions,native_leaves)?;
 batch.require_binding(owner_ctx,HistoryGroupAction::Restore)?;
 let authority=journal.resume_group_history_authority(group_op,transport.root_id(),transport.history_proof())?;
 let plan=record.plan.restore_plan(choice)?;
 let prepared=transport.restore_preparation(journal,&record,&plan)?;
 ensure!(prepared.preview==expected_preflight&&prepared.parents.is_none(),
  "restore preflight changed or requires archive parent creation");
 journal.begin_group_restore_with_local_projection(&authority,owner_ctx.group_cap(),group_op,&record.plan,&plan,prepared.preview,prepared.layout,None)?;
 for ordinal in 0..record.plan.members.len(){
  let pre=preconditions.get(&(record.group_op.clone(),ordinal)).context("preflighted restore precondition missing")?.clone();
  let leaf=if owner_ctx.origin()==RecycledGroupOrigin::Native{
   let leaves=native_leaves.context("native restore leaf census missing")?;
   Some(leaves.get(&pre.object_id).context("native restore leaf observation missing")?)
  }else{None};
  let now=confirmed_now_ms()?;
  let parent=pre.expected_parent_id.clone();
  let permit=issue_recycle_mutation_permit(
   journal,&authority,owner_ctx,&record,ordinal,pre,leaf,batch.batch_digest(),now,permit_ttl_ms,
  )?;
  dispatch_recycle_mutation_with_permit(journal,transport,&authority,owner_ctx,&record.plan,permit,&parent,now)?;
 }
 journal.finish_group_phase(&authority,group_op,&record.plan,confirmed_now_ms()?,window_seconds,None)?;
 journal.settled_group_action_receipt(group_op,HistoryGroupAction::Restore)
}
pub(crate) struct ReactivatedCurrent{pub plan:ReactivateHistoryPlan,pub current:VerifiedReplacement,pub needs_source_rescan:bool}
/// Only actual CS own + history active. No native provider branch; no raw
/// watcher event; bounded recent SQL match and actual complete group census.
pub(crate) fn reactivate_recent_group<T:RecycleTransport,H:HistoryTransport>(
 journal:&mut HistoryJournal,transport:&T,history_transport:&H,authority:&RecentHistoryAuthority,qualification:&QualifiedHistoryReactivation,
 source:&ReplacementSourcePlan,now_ms:u64,window_seconds:u32,archive_unix_ms:u64,
 source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedHistoryReactivationPublish)->Result<VerifiedReplacement>,
)->Result<Option<ReactivatedCurrent>>{
 Ok(reactivate_recent_group_held(journal,transport,history_transport,authority,qualification,source,now_ms,window_seconds,archive_unix_ms,source_fence,
  |ticket|Ok((publish_once(ticket)?,())),|_,current|history_transport.observe_original(&current.object.relative)?.context("reactivation current absent"))?
  .map(|(outcome,())|outcome))
}
/// Positive native readback lease remains held through durable settlement
/// and the caller's index projection; no path re-open or body copy here.
pub(crate) fn reactivate_recent_group_held<T:RecycleTransport,H:HistoryTransport,L>(
 journal:&mut HistoryJournal,transport:&T,history_transport:&H,authority:&RecentHistoryAuthority,qualification:&QualifiedHistoryReactivation,
 source:&ReplacementSourcePlan,now_ms:u64,window_seconds:u32,archive_unix_ms:u64,
 mut source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedHistoryReactivationPublish)->Result<(VerifiedReplacement,L)>,
 verify_held:impl FnOnce(&L,&VerifiedReplacement)->Result<HistoryObjectReceipt>,
)->Result<Option<(ReactivatedCurrent,L)>>{
 require_transport(journal,transport)?;journal.require_recent_history_authority(authority)?;qualification.require_scope(journal.scope)?;
 ensure!(transport.origin()==RecycledGroupOrigin::Managed&&transport.root_id()==authority.trash().root_id&&history_transport.scope()==journal.scope&&history_transport.owner()==journal.owner&&history_transport.root()==authority.history(),"reactivation transport owner/root/origin differs");
 source_fence(source)?;
 let recent=match journal.recent_delete_decision(Some(authority),&source.relative,now_ms,window_seconds)?{
  RecentDeleteDecision::NewLogical=>return Ok(None),RecentDeleteDecision::Hold=>anyhow::bail!("recent group unresolved"),RecentDeleteDecision::Reactivate(v)=>v};
 let inventory=require_inventory(journal,transport)?;let record=inventory.select_group(&recent.group_op)?.clone();
 ensure!(source.logical_id==recent.logical_id&&identity(&source.native_source_identity)&&source.logical_blake3!=[0;32]&&source.source_proof!=[0;32],"reactivation new logical source binding differs");
 let source_binding=super::group::reactivation_source_binding(source)?;
 let plan=record.plan.plan_reactivate_history(&recent,&source.relative,archive_unix_ms)?;
 let preflight=transport.reactivate_preflight(journal,authority,&record,&plan)?;
 ensure!(preflight!=[0;32],"reactivation exact member/destination proof absent");
 journal.begin_reactivation(authority,qualification,&record.plan,&plan,now_ms,window_seconds,preflight,source)?;
 for ordinal in 0..record.plan.members.len(){
  let ticket=journal.arm_reactivation_member(authority,qualification,&record.plan,&plan,ordinal,source_binding)?;
  let receipt=transport.reactivate_member(journal,authority,ticket,qualification)?;
  journal.record_reactivation_member(authority,&record.plan,&plan,ordinal,source_binding,&receipt)?;
 }
 source_fence(source)?;
 ensure!(history_transport.observe_original(&source.relative)?.is_none(),"reactivation current target occupied");
 // Existing actual no-clobber publisher rechecks source and destination
 // again and yields positive final logical/actual provider receipt.
 let final_preflight=*blake3::hash(&serde_json::to_vec(&("reactivation-publication-v1",&plan,source_binding,preflight))?).as_bytes();
 let ticket=journal.arm_reactivation_publication(authority,&record.plan,&plan,source_binding,final_preflight)?;
 let(current,lease)=publish_once(ticket)?;current.object.validate()?;
 ensure!(current.logical_id==source.logical_id&&current.logical_bytes==source.logical_bytes&&current.logical_blake3==source.logical_blake3&&current.object.relative==source.relative&&current.exact_publication_proof!=[0;32],"reactivation current result differs");
 history_transport.validate_publication_layout(&current.object.relative,&current.stored_relative)?;
 ensure!(verify_held(&lease,&current)?==current.object,"reactivation actual current readback differs");
 let receipt=CurrentFileVersion{logical_id:current.logical_id,relative:current.object.relative.clone(),object_id:current.object.object_id.clone(),object_version:current.object.object_version.clone(),stored_bytes:current.object.stored_bytes};
 journal.finish_reactivation(authority,&record.plan,&plan,source_binding,&receipt,&current)?;
 let needs_source_rescan=source_fence(source).is_err();
 Ok(Some((ReactivatedCurrent{plan,current,needs_source_rescan},lease)))
}

/// Shared two-tier reappearance decision combining:
/// 1) Adjustable first-tier fast debounce (default 4s / 4000ms): same-name
///    reappearance before remote dispatch cancels pending delete and treats
///    the write as Replace/overwrite (archiving old current if history ON).
/// 2) Adjustable second-tier SQLite recent-deletion lookup (default 3600s):
///    ONLY active for `CS-own + history ON`. Native recycle route gets ONLY
///    the first tier and never queries or writes SQLite recent lookup.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum ReappearanceRoute{
 OverwriteSameLogical{archive_old_current:bool},
 ReactivateCsOwnedGroup(RecentDeletedGroup),
 NewLogicalFile,
 Hold,
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_reappearance_route(
 delay:&mut crate::remote_delete_delay::RemoteDeleteDelay,
 journal:&mut HistoryJournal,
 intent:&crate::remote_delete_delay::PendingDeleteIntent,
 actual_present_proof:[u8;32],
 history_status:&HistoryStatus,
 recycle_status:&RecycleStatus,
 recent_authority:Option<&RecentHistoryAuthority>,
 now_ms:u64,
 window_seconds:u32,
)->Result<ReappearanceRoute>{
 use crate::remote_delete_delay::Reappeared;
 recent_window_ms(window_seconds)?;
 match delay.observe_reappeared(intent,actual_present_proof)?{
  Reappeared::CancelledBeforeDispatchReplaceSameLogical=>{
   // First tier (default 4s): same-name reappearance treated as overwrite,
   // preserving original logical ID without any remote recycle roundtrip.
   if history_status.requested&&!history_status.enabled{
    return Ok(ReappearanceRoute::Hold);
   }
   Ok(ReappearanceRoute::OverwriteSameLogical{archive_old_current:history_status.enabled})
  }
  Reappeared::PendingDispatchHold|Reappeared::NoPending=>Ok(ReappearanceRoute::Hold),
  Reappeared::ConfirmedDeletionNewOrRecentLogical=>{
   // Only an actual confirmed delayed deletion can reach this planning
   // branch. Explicit non-applicability avoids recent lookup, but a new
   // logical file still requires the independent stable identity admission.
   match recent_reactivation_status(history_status,recycle_status){
    RecentReactivationStatus::Unqualified=>return Ok(ReappearanceRoute::Hold),
    RecentReactivationStatus::NotApplicableNative|RecentReactivationStatus::NotApplicableDisabled=>
     return Ok(ReappearanceRoute::NewLogicalFile),
    RecentReactivationStatus::Active=>{}
   }
   let Some(authority)=recent_authority else{return Ok(ReappearanceRoute::Hold)};
   match journal.recent_delete_decision(Some(authority),&intent.relative,now_ms,window_seconds)?{
    RecentDeleteDecision::Reactivate(group)=>Ok(ReappearanceRoute::ReactivateCsOwnedGroup(group)),
    RecentDeleteDecision::NewLogical=>Ok(ReappearanceRoute::NewLogicalFile),
    RecentDeleteDecision::Hold=>Ok(ReappearanceRoute::Hold),
   }
  }
 }
}

/// One-click prune-old-versions action/contract over CS-owned history.
/// Versioning is toggleable (pruning remains available even while capture is
/// toggled OFF), retention count is configurable, and pruned archived versions
/// are permanently deleted directly without ever entering the recycle bin or
/// affecting current live files / provider native versions.
pub(crate) fn prune_old_history_versions_one_click<T:HistoryTransport>(
 journal:&mut HistoryJournal,
 transport:&T,
 qualification:&QualifiedPermanentDelete,
 history_status:&HistoryStatus,
 contract:HistoryPruneContract,
 preview:&PurgePreview,
 irreversible_confirmed:bool,
 operation_ids:&[String],
)->Result<usize>{
 ensure!(contract.bypasses_recycle_bin,"history prune must permanently delete directly without entering recycle");
 ensure!(contract.versioning_enabled==history_status.enabled,"history prune status differs from observed versioning toggle");
 ensure!(contract.configured_max_versions==history_status.max_versions,"history prune retention setting differs");
 let action=match contract.mode{
  HistoryPruneMode::ExcessAboveLimit(limit)=>super::flow::HistoryPurgeAction::ConfirmedRetention{
   max_versions:limit,preview,irreversible_confirmed,
  },
  HistoryPruneMode::PruneAllOwnedOldVersions=>super::flow::HistoryPurgeAction::ConfirmedAll{
   preview,irreversible_confirmed,
  },
 };
 super::flow::apply_history_purge(journal,transport,qualification,history_status,action,operation_ids)
}

#[cfg(test)]
mod remote_recycle_combination_tests{
 use super::*;
 use crate::remote_delete_delay::{DelayObservation,PendingDeleteIntent,RemoteDeleteDelay};
 use crate::remote_history_logical_identity::{self as ids,NewIdentityAdmission,PublishedMember,StoredMember};
 use crate::remote_history_transport::{HistoryObjectReceipt,HistoryTransport,VerifiedNativeArchive};
 use crate::remote_recycle_transport::{
  forbid_account_wide_empty_trash_locator,native_group_leaf_plan,native_group_leaf_plan_from_consumed,
  native_recycle_inventory,native_recycle_inventory_with_leaves,owned_group_leaf_plan,
  owned_reactivation_leaf_plan,owned_recycle_inventory,validate_strong_conditional_etag,
  AuthenticatedNativeTrashCensus,ConditionalObjectPrecondition,IrreversiblePurgeApproval,
  MemberStorageKind,NativeRecycleLeafPlan,OwnedRecycleLeafPlan,PackedReferenceClosure,
  RecycleCombinationPolicy,RecycledObject,VerifiedNativeLeafObservation,
  VerifiedRecycleOwnerContext,
 };
 use cloudsync_base::remote_history::{
  HistoryFamily,HistoryGroupMember,HistoryGroupObservation,HistoryGroupReceipt,HistoryMoveObservation,
  HistoryReactivationObservation,PermanentDeleteObservation,ProviderHistory,QualifiedHistoryMove,
  DEFAULT_RECENT_DELETE_WINDOW_SECONDS,history_status,
 };
 use cloudsync_base::remote_recycle::{
  NativeDeletionObservation,NativeRecyclePresence,NativeTrashPathSegment,
  PackedManagementDisposition,RecycleAdvertisement,RecycleOperations,RecycleViewOrigin,
  ScopedOwnedRecycleCapabilities,ScopedRecycleCapabilities,UnqualifiedNativeTrashMember,
  DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,
 };
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use std::cell::RefCell;
 use std::collections::BTreeMap;

 const SCOPE:[u8;32]=[0x11;32];
 const OWNER:[u8;32]=[0x22;32];
 const ACCOUNT_ID:&str="acct-verified-owner-1";
 const ROOT_ID:&str="root-ws-1";

 fn op_hex(n:u8)->String{format!("{n:032x}")}

 fn native_owner_ctx()->Result<VerifiedRecycleOwnerContext>{
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  VerifiedRecycleOwnerContext::for_native_owner(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,ad,Some(&cap),qualified_group(SCOPE))
 }
 fn managed_owner_ctx()->Result<VerifiedRecycleOwnerContext>{
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let own=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  VerifiedRecycleOwnerContext::for_managed_owner(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,&own,qualified_group(SCOPE))
 }

 fn qualified_group(scope:[u8;32])->QualifiedHistoryGroup{
  QualifiedHistoryGroup::measured(HistoryGroupObservation{
   scope,exact_member_id_version:true,no_payload_copy:true,
   native_recycle_no_clobber:true,native_restore_no_clobber:true,
   permanent_delete_exact:true,exact_readbacks_and_negative_guards:true,
  }).unwrap()
 }
 fn qualified_move(scope:[u8;32])->QualifiedHistoryMove{
  QualifiedHistoryMove::measured(HistoryMoveObservation{
   scope,native_move_without_copy:true,source_version_condition_seen:true,
   occupied_target_refused:true,stale_source_refused:true,loser_source_preserved:true,
   exact_source_removed_and_target_readback:true,isolated_cleanup_verified:true,
  }).unwrap()
 }
 fn qualified_perm(scope:[u8;32])->QualifiedPermanentDelete{
  QualifiedPermanentDelete::measured(PermanentDeleteObservation{
   scope,exact_object_version_condition_seen:true,stale_version_refused:true,
   irreversible_provider_primitive:true,exact_absence_readback:true,isolated_cleanup_verified:true,
  }).unwrap()
 }
 fn qualified_react(scope:[u8;32])->QualifiedHistoryReactivation{
  QualifiedHistoryReactivation::measured(HistoryReactivationObservation{
   scope,exact_recycled_member_version:true,native_no_copy:true,
   target_no_clobber:true,exact_readback:true,negative_guard_verified:true,
  }).unwrap()
 }

 fn enroll_roots(journal:&mut HistoryJournal,own_cap:&ScopedOwnedRecycleCapabilities)->Result<(ScopeProof,TrashRootProof)>{
  let h_proof=ScopeProof{root_id:ROOT_ID.into(),history_folder_id:"hist-root".into(),marker_id:"hist-marker".into(),marker_version:"v1".into(),marker_b3:[0x31;32]};
  journal.reserve_root(ROOT_ID,&op_hex(0xa1))?;
  let h_ticket=journal.arm_root_create(ROOT_ID,&op_hex(0xa1))?;
  journal.verify_created_root(h_ticket,&h_proof)?;

  let t_proof=TrashRootProof{root_id:ROOT_ID.into(),trash_folder_id:"trash-root".into(),marker_id:"trash-marker".into(),marker_version:"v1".into(),marker_b3:[0x32;32]};
  journal.reserve_trash_root(ROOT_ID,&op_hex(0xa2),[0x42;32],own_cap)?;
  let t_ticket=journal.arm_trash_root_create(ROOT_ID,&op_hex(0xa2),[0x42;32])?;
  journal.verify_created_trash_root(t_ticket,&t_proof,[0x42;32],[0x52;32])?;
  Ok((h_proof,t_proof))
 }

 fn enroll_live_file(conn:&mut rusqlite::Connection,relative:&str,obj_id:&str,obj_ver:&str,bytes:u64,proof:[u8;32])->Result<CurrentFileVersion>{
  let member=PublishedMember{
   logical_relative:relative.into(),logical_len:bytes,logical_b3:[0x77;32],
   committed_membership_proof:proof,
   stored:StoredMember::Ordinary{stored_relative:relative.into(),object_id:obj_id.into(),object_version:obj_ver.into(),stored_bytes:bytes},
  };
  let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
  let enrolled=ids::enroll(&tx,SCOPE,OWNER,member,NewIdentityAdmission::FirstKnownCommitted{absence_proof:proof})?;
  tx.commit()?;
  Ok(CurrentFileVersion{logical_id:enrolled.logical_id,relative:relative.into(),object_id:obj_id.into(),object_version:obj_ver.into(),stored_bytes:Some(bytes)})
 }

 /// Minimal in-memory mock transport backed by the real SQLite `HistoryJournal`
 /// for testing ordinary CS-owned and native group lifecycles, 4s debounce,
 /// 3600s SQLite recent lookup + expiry rotation, and one-click history pruning.
 struct MockTransport{
  origin:RecycledGroupOrigin,
  history_root:ScopeProof,
  ad:RecycleAdvertisement,
  /// Live + archive + trash objects keyed by path.
  objects:RefCell<BTreeMap<String,HistoryObjectReceipt>>,
  /// Simulated native trash objects keyed by object_id (for Native origin).
  native_trash:RefCell<BTreeMap<String,(HistoryObjectReceipt,String)>>,
  next_ver:RefCell<u64>,
  dispatch_count:RefCell<usize>,
  fail_next_mutation:RefCell<Option<String>>,
 }
 impl MockTransport{
  fn new(origin:RecycledGroupOrigin,history_root:ScopeProof,ad:RecycleAdvertisement)->Self{
   Self{
    origin,history_root,ad,objects:RefCell::new(BTreeMap::new()),
    native_trash:RefCell::new(BTreeMap::new()),next_ver:RefCell::new(10),
    dispatch_count:RefCell::new(0),fail_next_mutation:RefCell::new(None),
   }
  }
  fn put(&self,relative:&str,id:&str,ver:&str,bytes:u64){
   self.objects.borrow_mut().insert(relative.into(),HistoryObjectReceipt{relative:relative.into(),object_id:id.into(),object_version:ver.into(),stored_bytes:Some(bytes)});
  }
  fn bump_ver(&self)->String{let mut v=self.next_ver.borrow_mut();*v+=1;format!("v{}",*v)}
  fn dispatches(&self)->usize{*self.dispatch_count.borrow()}
  fn reset_dispatches(&self){*self.dispatch_count.borrow_mut()=0;}
  fn inject_next_mutation_error(&self,msg:&str){*self.fail_next_mutation.borrow_mut()=Some(msg.into());}
  fn observed_native_members(&self)->Vec<UnqualifiedNativeTrashMember>{
   self.native_trash.borrow().values().map(|(item,_)|UnqualifiedNativeTrashMember{
    root_id:ROOT_ID.into(),
    chain:vec![
     NativeTrashPathSegment{object_id:ROOT_ID.into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:Some(false)},
     NativeTrashPathSegment{object_id:item.object_id.clone(),object_version:item.object_version.clone(),display_name:item.relative.clone(),directory:false,deleted_or_trashed:true,explicitly_trashed:Some(true)},
    ],
    first_explicit_trash_id:Some(item.object_id.clone()),
    observation:NativeDeletionObservation::ProviderTrash,
    stored_bytes:item.stored_bytes,
   }).collect()
  }
  fn verified_native_leaves(&self,journal:&HistoryJournal,owner_ctx:&VerifiedRecycleOwnerContext)->Result<BTreeMap<String,VerifiedNativeLeafObservation>>{
   let(seq,records)=journal.recycle_group_metadata_census(ROOT_ID,Some(&self.history_root),RecycledGroupOrigin::Native)?;
   let census=AuthenticatedNativeTrashCensus::verify(owner_ctx,seq,true,[0x5a;32],self.observed_native_members())?;
   Ok(native_recycle_inventory_with_leaves(census,records)?.1)
  }
 }
 impl HistoryTransport for MockTransport{
  fn scope(&self)->[u8;32]{SCOPE}
  fn owner(&self)->[u8;32]{OWNER}
  fn root(&self)->&ScopeProof{&self.history_root}
  fn observe_original(&self,relative:&str)->Result<Option<HistoryObjectReceipt>>{Ok(self.objects.borrow().get(relative).cloned())}
  fn observe_archive(&self,_journal:&HistoryJournal,archive_relative:&str)->Result<Option<HistoryObjectReceipt>>{Ok(self.objects.borrow().get(archive_relative).cloned())}
  fn move_old(&self,_journal:&HistoryJournal,ticket:ArmedHistoryMove,_cap:&QualifiedHistoryMove)->Result<VerifiedNativeArchive>{
   let intent=ticket.intent();
   let mut objs=self.objects.borrow_mut();
   let old=objs.remove(&intent.original_relative).context("move_old source missing")?;
   ensure!(old.object_id==intent.old_id&&old.object_version==intent.old_version,"move_old version drift");
   ensure!(!objs.contains_key(&intent.archive_relative),"move_old target occupied");
   let moved=HistoryObjectReceipt{relative:intent.archive_relative.clone(),object_id:old.object_id,object_version:self.bump_ver(),stored_bytes:old.stored_bytes};
   objs.insert(intent.archive_relative.clone(),moved.clone());
   Ok(VerifiedNativeArchive{object:moved,native_move_proof:[0x61;32]})
  }
  fn list_complete(&self,_journal:&HistoryJournal)->Result<Vec<HistoryObjectReceipt>>{
   Ok(self.objects.borrow().iter().filter(|(k,_)|k.starts_with(".cloudsync-history/")).map(|(_,v)|v.clone()).collect())
  }
  fn purge_version(&self,_journal:&HistoryJournal,ticket:ArmedPermanentPurge,_cap:&QualifiedPermanentDelete)->Result<[u8;32]>{
   let rec=ticket.record();
   let mut objs=self.objects.borrow_mut();
   let removed=objs.remove(&rec.archive_relative).context("purge_version missing")?;
   ensure!(removed.object_id==rec.object_id&&removed.object_version==rec.object_version,"purge_version drift");
   Ok([0x62;32])
  }
 }
 impl GroupMutationTransport for MockTransport{
  fn scope(&self)->[u8;32]{SCOPE}
  fn owner(&self)->[u8;32]{OWNER}
  fn root_id(&self)->&str{ROOT_ID}
  fn mutate_group_member(&self,_journal:&HistoryJournal,ticket:ArmedHistoryGroupMember,_cap:&QualifiedHistoryGroup)->Result<HistoryGroupReceipt>{
   *self.dispatch_count.borrow_mut()+=1;
   if let Some(err)=self.fail_next_mutation.borrow_mut().take(){
    anyhow::bail!("{err}");
   }
   let action=ticket.action();
   if ticket.owned_trash().is_some(){
    let plan=owned_group_leaf_plan(&ticket)?;
    let mut objs=self.objects.borrow_mut();
    match plan{
     OwnedRecycleLeafPlan::Move{source,target,action:HistoryGroupAction::Recycle}=>{
      let old=objs.remove(&source).context("managed recycle source missing")?;
      ensure!(!objs.contains_key(&target),"managed recycle target occupied");
      let ver=self.bump_ver();
      objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
      Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::Recycled{locator:target,object_id:old.object_id,object_version:ver},proof:[0x63;32]})
     }
     OwnedRecycleLeafPlan::Move{source,target,action:HistoryGroupAction::Restore}=>{
      let old=objs.remove(&source).context("managed restore source missing")?;
      ensure!(!objs.contains_key(&target),"managed restore target occupied");
      let ver=self.bump_ver();
      objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
      Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::Restored{relative:target,object_id:old.object_id,object_version:ver,stored_bytes:old.stored_bytes},proof:[0x64;32]})
     }
     OwnedRecycleLeafPlan::Purge{source}=>{
      let removed=objs.remove(&source).context("managed purge source missing")?;
      ensure!(removed.object_id==ticket.source_id()&&removed.object_version==ticket.source_version(),"managed purge version drift");
      Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::PermanentlyAbsent,proof:[0x65;32]})
     }
     _=>anyhow::bail!("unexpected managed plan"),
    }
   }else{
    let plan=native_group_leaf_plan(&ticket)?;
    let mut objs=self.objects.borrow_mut();
    let mut nt=self.native_trash.borrow_mut();
    match plan{
     NativeRecycleLeafPlan::Trash{source_id,source_version,relative}=>{
      let old=objs.remove(&relative).context("native trash source missing")?;
      ensure!(old.object_id==source_id&&old.object_version==source_version,"native trash version drift");
      let ver=self.bump_ver();
      let loc=format!("native://item/{}",old.object_id);
      nt.insert(old.object_id.clone(),(HistoryObjectReceipt{relative:relative.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes},loc.clone()));
      Ok(HistoryGroupReceipt{action,source_id,source_version,location:HistoryGroupLocation::Recycled{locator:loc,object_id:old.object_id,object_version:ver},proof:[0x66;32]})
     }
     NativeRecycleLeafPlan::Restore{source_id,source_version,target,..}=>{
      let(old,_)=nt.remove(&source_id).context("native restore source missing")?;
      ensure!(old.object_version==source_version&&!objs.contains_key(&target),"native restore drift or target occupied");
      let ver=self.bump_ver();
      objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
      Ok(HistoryGroupReceipt{action,source_id,source_version,location:HistoryGroupLocation::Restored{relative:target,object_id:old.object_id,object_version:ver,stored_bytes:old.stored_bytes},proof:[0x67;32]})
     }
     NativeRecycleLeafPlan::PermanentDelete{source_id,source_version,..}=>{
      let(old,_)=nt.remove(&source_id).context("native purge source missing")?;
      ensure!(old.object_version==source_version,"native purge version drift");
      Ok(HistoryGroupReceipt{action,source_id,source_version,location:HistoryGroupLocation::PermanentlyAbsent,proof:[0x68;32]})
     }
    }
   }
  }
 }
 impl RecycleTransport for MockTransport{
  fn origin(&self)->RecycledGroupOrigin{self.origin}
  fn history_proof(&self)->Option<&ScopeProof>{Some(&self.history_root)}
  fn advertisement(&self)->RecycleAdvertisement{self.ad}
  fn census(&self,journal:&HistoryJournal)->Result<RecycleGroupInventory>{
   let(seq,records)=journal.recycle_group_metadata_census(ROOT_ID,Some(&self.history_root),self.origin)?;
   if self.origin==RecycledGroupOrigin::Managed{
    let actual:Vec<_>=self.objects.borrow().iter().filter(|(k,_)|k.starts_with(".cloudsync-trash/")).map(|(_,v)|v.clone()).collect();
    owned_recycle_inventory(SCOPE,OWNER,seq,records,actual)
   }else{
    let owner_ctx=native_owner_ctx()?;
    let census=AuthenticatedNativeTrashCensus::verify(&owner_ctx,seq,true,[0x59;32],self.observed_native_members())?;
    native_recycle_inventory(census,records)
   }
  }
  fn restore_preflight(&self,_journal:&HistoryJournal,record:&cloudsync_base::remote_recycle::RecycledGroupRecord,plan:&cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<[u8;32]>{
   for t in &plan.target_relatives{ensure!(!self.objects.borrow().contains_key(t),"restore target occupied");}
   Ok(*blake3::hash(&serde_json::to_vec(&("mock-restore-preflight",&record.group_op,plan))?).as_bytes())
  }
  fn reactivate_preflight(&self,_journal:&HistoryJournal,_auth:&RecentHistoryAuthority,record:&cloudsync_base::remote_recycle::RecycledGroupRecord,plan:&ReactivateHistoryPlan)->Result<[u8;32]>{
   for t in &plan.target_relatives{ensure!(!self.objects.borrow().contains_key(t),"reactivate target occupied");}
   Ok(*blake3::hash(&serde_json::to_vec(&("mock-reactivate-preflight",&record.group_op,plan))?).as_bytes())
  }
  fn preview_range(&self,_item:&RecycledObject,_offset:u64,_length:u64,_out:&mut dyn std::io::Write)->Result<u64>{Ok(0)}
  fn reactivate_member(&self,_journal:&HistoryJournal,_auth:&RecentHistoryAuthority,ticket:ArmedHistoryReactivationMember,_cap:&QualifiedHistoryReactivation)->Result<HistoryGroupReceipt>{
   let OwnedRecycleLeafPlan::Move{source,target,action}=owned_reactivation_leaf_plan(&ticket)? else{anyhow::bail!("expected reactivation move")};
   let mut objs=self.objects.borrow_mut();
   let old=objs.remove(&source).context("reactivate source missing")?;
   ensure!(!objs.contains_key(&target),"reactivate target occupied");
   let ver=self.bump_ver();
   objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
   Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::Restored{relative:target,object_id:old.object_id,object_version:ver,stored_bytes:old.stored_bytes},proof:[0x69;32]})
  }
 }

 #[test]
 fn remote_recycle_defaults_packing_and_empty_trash_guards()->Result<()>{
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let non_native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let h_on=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),true,Some(3),false);

  let packed_kind=MemberStorageKind::PackedVerified{catalog_scope:SCOPE,member_ref_digest:[0x44;32]};
  // 1. Native-capable defaults to native (first tier 4s ONLY, packed drops logical ref only).
  let nat_default=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::NativeScopedInventory,h_on,DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,DEFAULT_RECENT_DELETE_WINDOW_SECONDS,packed_kind)?;
  assert_eq!(nat_default.recycle_status.selected_strategy,Some(RecycleStrategy::NativeProvider));
  assert_eq!(nat_default.delete_delay_ms,4000);
  assert!(!nat_default.second_tier_sqlite_lookup_active);
  assert_eq!(nat_default.recent_reactivation,RecentReactivationStatus::NotApplicableNative);
  assert_eq!(nat_default.packed_disposition,PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle);
  assert_eq!(nat_default.packed_allows_history_or_recycle(),(false,false));
  assert!(!nat_default.allows_ordinary_group_recycle());
  assert!(nat_default.account_wide_empty_trash_forbidden);

  // 2. Native-capable switchable to CS-own; CS-own protects packed versions via reference closure (NO raw bool GC permit!).
  let cs_switch=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory,h_on,DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,DEFAULT_RECENT_DELETE_WINDOW_SECONDS,packed_kind)?;
  assert_eq!(cs_switch.recycle_status.selected_strategy,Some(RecycleStrategy::MoveToOwnedTrash));
  assert_eq!(cs_switch.packed_disposition,PackedManagementDisposition::ManagedReferences{history:true,recycle:true});
  assert_eq!(cs_switch.packed_allows_history_or_recycle(),(true,true));
  let perm_q=qualified_perm(SCOPE);
  let foreign_perm=qualified_perm([0x99;32]);
  let mut closure=PackedReferenceClosure{live_refs:0,history_refs:1,trash_refs:1,unknown_or_pending_refs:0,retained_generation_refs:0};
  assert!(closure.authorize_physical_pack_gc(SCOPE,&perm_q,[0x55;32]).is_err());
  closure.history_refs=0;assert!(closure.authorize_physical_pack_gc(SCOPE,&perm_q,[0x55;32]).is_err());
  closure.trash_refs=0;closure.unknown_or_pending_refs=1;assert!(closure.authorize_physical_pack_gc(SCOPE,&perm_q,[0x55;32]).is_err());
  closure.unknown_or_pending_refs=0;closure.retained_generation_refs=1;assert!(closure.authorize_physical_pack_gc(SCOPE,&perm_q,[0x55;32]).is_err());
  closure.retained_generation_refs=0;
  assert!(closure.authorize_physical_pack_gc(SCOPE,&foreign_perm,[0x55;32]).is_err(),"foreign scope perm must fail");
  assert!(closure.authorize_physical_pack_gc(SCOPE,&perm_q,[0;32]).is_err(),"zero reachability digest must fail");
  let gc_auth=closure.authorize_physical_pack_gc(SCOPE,&perm_q,[0x55;32])?;
  assert_eq!(gc_auth.scope(),SCOPE);
  assert_eq!(gc_auth.reachability_digest(),[0x55;32]);

  // 3. Non-native defaults to CS-own OFF; user can opt in.
  let non_nat_off=RecycleCombinationPolicy::evaluate(false,SCOPE,non_native_ad,None,Some(owned_cap),RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::ManagedScopedInventory,h_on,4,3600,MemberStorageKind::Ordinary)?;
  assert!(non_nat_off.is_non_native_default_off());
  assert!(!non_nat_off.second_tier_sqlite_lookup_active);
  let non_nat_on=RecycleCombinationPolicy::evaluate(false,SCOPE,non_native_ad,None,Some(owned_cap),RecycleStrategy::ProviderDefault,Some(true),RecycleViewOrigin::ManagedScopedInventory,h_on,4,3600,MemberStorageKind::Ordinary)?;
  assert_eq!(non_nat_on.recycle_status.route,RecycleRoute::ManagedEnabled);
  assert!(non_nat_on.second_tier_sqlite_lookup_active);

  // 4. DeletedFacetOnly observation (OneDrive) cannot qualify a native recycle inventory.
  let deleted_facet=UnqualifiedNativeTrashMember{
   root_id:ROOT_ID.into(),
   chain:vec![
    NativeTrashPathSegment{object_id:ROOT_ID.into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:None},
    NativeTrashPathSegment{object_id:"od-1".into(),object_version:"e1".into(),display_name:"a.txt".into(),directory:false,deleted_or_trashed:true,explicitly_trashed:None},
   ],
   first_explicit_trash_id:None,observation:NativeDeletionObservation::DeletedFacetOnly,stored_bytes:Some(10),
  };
  let nat_ctx=native_owner_ctx()?;
  assert!(AuthenticatedNativeTrashCensus::verify(&nat_ctx,1,true,[0x58;32],vec![deleted_facet]).is_err());

  // 5. Account-wide emptyTrash locators strictly rejected.
  for bad in ["emptyTrash","empty_trash","/drive/v3/files/trash","native://account/trash","https://fixture.invalid/drive/v3/files/trash/"]{
   assert!(forbid_account_wide_empty_trash_locator(bad).is_err());
  }
  assert!(forbid_account_wide_empty_trash_locator("native://item/emptyTrash-example").is_ok());
  Ok(())
 }

 #[test]
 fn recycle_purge_batch_preflights_entire_selection_and_preserves_managed_user_name()->Result<()>{
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:ops};
  let(h_proof,t_proof)=enroll_roots(&mut journal,&owned_cap)?;
  let historical=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  let managed_status=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
  let native_status=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let owned_route=journal.bind_owned_trash_route(&t_proof,&owned_cap,&managed_status)?;
  let authority=journal.bind_group_owned_history(&h_proof)?;
  let cap=qualified_group(SCOPE);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  ids::ensure_schema(&mut id_conn)?;
  let managed=MockTransport::new(RecycledGroupOrigin::Managed,h_proof.clone(),ad);
  let current=enroll_live_file(&mut id_conn,"emptyTrash.txt","managed-user","v1",12,[0x82;32])?;
  managed.put(&current.relative,&current.object_id,&current.object_version,12);
  let intent=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),expected_remote_version:current.object_version.clone(),baseline_proof:[0x82;32]};
  delay.observe_missing(&intent,10_000,4,[0x91;32])?;
  let armed=delay.arm_due(&intent,15_000,4,[0x92;32],[0x93;32])?;
  let inv=super::flow::observe_history_inventory(&journal,&managed)?;
  recycle_current_group(&mut journal,&managed,&authority,&inv,&historical,&managed_status,Some(&owned_route),None,&cap,armed,&op_hex(9),current,||Ok(16_000),3600)?;
  let observed=observe_recycle_inventory(&journal,&managed)?;
  let preview=observed.inventory().purge_preview(&RecyclePurgeSelection::All)?;
  let location=match &observed.inventory().records()[0].receipts[0].location{
   HistoryGroupLocation::Recycled{locator,..}=>locator.clone(),_=>anyhow::bail!("managed fixture missing recycle locator")
  };
  assert!(location.ends_with("/emptyTrash.txt")&&managed.objects.borrow().contains_key(&location));
  assert_eq!(purge_recycled_groups_from_observed(&mut journal,observed,&cap,&RecyclePurgeSelection::All,&preview,true,||Ok(17_000),3600)?.len(),1);
  assert!(!managed.objects.borrow().contains_key(&location));

  let native=MockTransport::new(RecycledGroupOrigin::Native,h_proof,ad);
  let current=enroll_live_file(&mut id_conn,"native.txt","native-valid","v1",17,[0x84;32])?;
  native.put(&current.relative,&current.object_id,&current.object_version,17);
  let intent=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),expected_remote_version:current.object_version.clone(),baseline_proof:[0x84;32]};
  delay.observe_missing(&intent,20_000,4,[0x94;32])?;
  let armed=delay.arm_due(&intent,25_000,4,[0x95;32],[0x96;32])?;
  let inv=super::flow::observe_history_inventory(&journal,&native)?;
  recycle_current_group(&mut journal,&native,&authority,&inv,&historical,&native_status,None,None,&cap,armed,&op_hex(10),current,||Ok(26_000),3600)?;
  let observed=observe_recycle_inventory(&journal,&native)?;
  let mut records=observed.inventory().records().to_vec();
  let mut bad=records[0].clone();bad.group_op=op_hex(255);bad.plan.logical_id=[0x53;32];
  let HistoryGroupMember::Current(member)=&mut bad.plan.members[0] else{anyhow::bail!("native fixture member missing")};
  member.logical_id=bad.plan.logical_id;member.object_id="fixture-invalid-prior".into();member.relative="other.txt".into();
  bad.receipts[0].source_id=member.object_id.clone();
  let HistoryGroupLocation::Recycled{locator,object_id,..}=&mut bad.receipts[0].location else{anyhow::bail!("native invalid fixture location missing")};
  *locator="native://account/trash".into();*object_id="fixture-invalid-trashed".into();
  records.push(bad);
  let counterfeit=RecycleGroupInventory::from_complete_observation(SCOPE,OWNER,observed.inventory().sequence(),RecycledGroupOrigin::Native,records,true)?;
  let preview=counterfeit.purge_preview(&RecyclePurgeSelection::All)?;
  let staged=ObservedRecycleInventory{inventory:counterfeit,transport:&native};
  assert!(purge_recycled_groups_from_observed(&mut journal,staged,&cap,&RecyclePurgeSelection::All,&preview,true,||Ok(27_000),3600).is_err());
  // First group is a real durable group ahead of the malformed second
  // record. It must still have its original trash receipt and object.
  assert!(native.native_trash.borrow().contains_key("native-valid"));
  let again=observe_recycle_inventory(&journal,&native)?;
  assert_eq!(again.inventory().records().len(),1);
  Ok(())
 }

 #[test]
 fn remote_recycle_debounce_sqlite_3600s_rotation_and_one_click_history_prune()->Result<()>{
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let (h_proof,t_proof)=enroll_roots(&mut journal,&owned_cap)?;

  let h_on=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),true,Some(2),false);
  let rs_cs=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let owned_route=journal.bind_owned_trash_route(&t_proof,&owned_cap,&rs_cs)?;
  let recent_auth=journal.bind_recent_history_authority(&h_proof,&t_proof,&h_on,&rs_cs,&owned_cap,&qualified_react(SCOPE))?;
  let g_auth=journal.bind_group_owned_history(&h_proof)?;
  let g_cap=qualified_group(SCOPE);

  // --- Part A: Adjustable 4s fast debounce (4000ms) -> same-name reappearance treated as overwrite ---
  let logical_debounce=[0x33;32];
  let intent_fast=PendingDeleteIntent{logical_id:logical_debounce,relative:"doc.txt".into(),expected_remote_id:"obj-fast".into(),expected_remote_version:"v1".into(),baseline_proof:[0x81;32]};
  assert_eq!(evaluate_reappearance_route(&mut delay,&mut journal,&intent_fast,[0x90;32],&h_on,&rs_nat,None,9_000,3600)?,ReappearanceRoute::Hold);
  assert_eq!(delay.observe_missing(&intent_fast,10_000,DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,[0x91;32])?,DelayObservation::Waiting{due_ms:14_000});
  // Reappears within 4s -> Replace/overwrite on BOTH CS-own and Native without any recycle roundtrip.
  let route_fast=evaluate_reappearance_route(&mut delay,&mut journal,&intent_fast,[0x92;32],&h_on,&rs_nat,None,12_000,DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  assert_eq!(route_fast,ReappearanceRoute::OverwriteSameLogical{archive_old_current:true});

  // --- Part B: Native recycle route gets ONLY first tier (4s), NEVER writes SQLite 3600s recent lookup ---
  let native_transport=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  let cur_nat=enroll_live_file(&mut id_conn,"native.txt","nat-1","v1",12,[0x82;32])?;
  let logical_nat=cur_nat.logical_id;
  native_transport.put("native.txt","nat-1","v1",12);
  let intent_nat=PendingDeleteIntent{logical_id:logical_nat,relative:"native.txt".into(),expected_remote_id:"nat-1".into(),expected_remote_version:"v1".into(),baseline_proof:[0x82;32]};
  assert_eq!(delay.observe_missing(&intent_nat,20_000,4,[0x93;32])?,DelayObservation::Waiting{due_ms:24_000});
  let armed_nat=delay.arm_due(&intent_nat,25_000,4,[0x94;32],[0x95;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&native_transport)?;
  // Native route MUST reject recent_authority if passed.
  assert!(recycle_current_group(&mut journal,&native_transport,&g_auth,&h_inv,&h_on,&rs_nat,None,Some(&recent_auth),&g_cap,armed_nat,&op_hex(1),cur_nat.clone(),||Ok(26_000),3600).is_err());
  // Re-open fresh delay for native recycle with recent=None.
  let cur_nat2=enroll_live_file(&mut id_conn,"native2.txt","nat-2","v1",15,[0x83;32])?;
  let logical_nat2=cur_nat2.logical_id;
  native_transport.put("native2.txt","nat-2","v1",15);
  let intent_nat2=PendingDeleteIntent{logical_id:logical_nat2,relative:"native2.txt".into(),expected_remote_id:"nat-2".into(),expected_remote_version:"v1".into(),baseline_proof:[0x83;32]};
  delay.observe_missing(&intent_nat2,30_000,4,[0x96;32])?;
  let armed_nat2=delay.arm_due(&intent_nat2,35_000,4,[0x97;32],[0x98;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&native_transport)?;
  recycle_current_group(&mut journal,&native_transport,&g_auth,&h_inv,&h_on,&rs_nat,None,None,&g_cap,armed_nat2,&op_hex(2),cur_nat2,||Ok(36_000),3600)?;
  let unqualified=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,None,None,RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::Unavailable);
  assert_eq!(evaluate_reappearance_route(&mut delay,&mut journal,&intent_nat2,[0x99;32],&h_on,&unqualified,None,37_000,3600)?,ReappearanceRoute::Hold);
  // Reappearing after confirmed native recycle MUST be NewLogicalFile (no second-tier lookup).
  assert_eq!(evaluate_reappearance_route(&mut delay,&mut journal,&intent_nat2,[0x99;32],&h_on,&rs_nat,Some(&recent_auth),37_000,3600)?,ReappearanceRoute::NewLogicalFile);
  let lookup_count:i64=id_conn.query_row("SELECT count(*) FROM remote_history_recent_lookup",[],|r|r.get(0))?;
  assert_eq!(lookup_count,0,"native recycle must write zero SQLite recent-lookup rows");

  // --- Part C: CS-own + history ON: archive, delete current+history together, 3600s SQLite lookup, expiry rotation WITHOUT deleting data group, restore together, permanent delete together ---
  let cs_transport=MockTransport::new(RecycledGroupOrigin::Managed,h_proof.clone(),native_ad);
  let cur_v1=enroll_live_file(&mut id_conn,"combo.txt","cs-1","v1",20,[0x84;32])?;
  let logical_cs=cur_v1.logical_id;
  cs_transport.put("combo.txt","cs-1","v1",20);
  // Replace once with history ON -> creates archived version for logical_cs.
  let repl_src=ReplacementSourcePlan{logical_id:logical_cs,relative:"combo.txt".into(),native_source_identity:"src-1".into(),logical_bytes:24,logical_blake3:[0x78;32],source_proof:[0x85;32]};
  let repl_out=super::flow::archive_then_replace(&mut journal,&cs_transport,&qualified_move(SCOPE),&h_on,&op_hex(3),&cur_v1,40_000,&repl_src,|_|Ok(()),|_ticket|{
   cs_transport.put("combo.txt","cs-2","v2",24);
   Ok(VerifiedReplacement{logical_id:logical_cs,logical_bytes:24,logical_blake3:[0x78;32],object:HistoryObjectReceipt{relative:"combo.txt".into(),object_id:"cs-2".into(),object_version:"v2".into(),stored_bytes:Some(24)},stored_relative:"combo.txt".into(),exact_publication_proof:[0x86;32]})
  })?;
  let proj=journal.confirmed_history_projection("combo.txt")?.unwrap();
  journal.settle_history_projected(&proj,[0x87;32])?;

  // Delete current + archived history together into CS-owned recycle bin.
  let cur_v2=CurrentFileVersion{logical_id:logical_cs,relative:"combo.txt".into(),object_id:repl_out.current.object.object_id.clone(),object_version:repl_out.current.object.object_version.clone(),stored_bytes:Some(24)};
  let intent_cs=PendingDeleteIntent{logical_id:logical_cs,relative:"combo.txt".into(),expected_remote_id:"cs-2".into(),expected_remote_version:"v2".into(),baseline_proof:[0x86;32]};
  delay.observe_missing(&intent_cs,50_000,4,[0x9a;32])?;
  let armed_cs=delay.arm_due(&intent_cs,55_000,4,[0x9b;32],[0x9c;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&cs_transport)?;
  assert_eq!(h_inv.purge_preview()?.count,1);
  let(del_plan,_)=recycle_current_group(&mut journal,&cs_transport,&g_auth,&h_inv,&h_on,&rs_cs,Some(&owned_route),Some(&recent_auth),&g_cap,armed_cs,&op_hex(4),cur_v2,||Ok(56_000),DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  assert_eq!(del_plan.members.len(),2,"current + archived history must recycle together");

  // Within 3600s window -> exact owner/group SQLite lookup hits and preserves original logical ID!
  let hit=evaluate_reappearance_route(&mut delay,&mut journal,&intent_cs,[0x9d;32],&h_on,&rs_cs,Some(&recent_auth),56_000+10_000,DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  match hit{
   ReappearanceRoute::ReactivateCsOwnedGroup(recent)=>{
    assert_eq!(recent.logical_id,logical_cs);
    assert_eq!(recent.group_op,op_hex(4));
   }
   other=>panic!("expected ReactivateCsOwnedGroup, got {other:?}"),
  }

  // After 3600s expiry -> SQLite lookup row rotates away WITHOUT deleting the recycled data group!
  let expired=evaluate_reappearance_route(&mut delay,&mut journal,&intent_cs,[0x9e;32],&h_on,&rs_cs,Some(&recent_auth),56_000+3_600_001,DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  assert_eq!(expired,ReappearanceRoute::NewLogicalFile);
  let remaining_lookup:i64=id_conn.query_row("SELECT count(*) FROM remote_history_recent_lookup",[],|r|r.get(0))?;
  assert_eq!(remaining_lookup,0,"expired lookup row must be rotated out");
  // Recycled data group STILL intact (both current + history members)!
  let obs_after_rot=observe_recycle_inventory(&journal,&cs_transport)?;
  assert_eq!(obs_after_rot.inventory().records().len(),1);
  assert_eq!(obs_after_rot.inventory().records()[0].plan.members.len(),2);

  // Restore current + history group together!
  let rec=obs_after_rot.inventory().select_group(&op_hex(4))?.clone();
  let inv_digest=obs_after_rot.inventory().purge_preview(&RecyclePurgeSelection::All)?.digest;
  let rplan=rec.plan.restore_plan(GroupRestoreChoice::Original)?;
  let rpreflight=cs_transport.restore_preflight(&journal,&rec,&rplan)?;
  let restored_receipt=restore_group(&mut journal,&cs_transport,&g_cap,&op_hex(4),&inv_digest,rpreflight,GroupRestoreChoice::Original,||Ok(56_000+3_601_000),3600)?;
  assert_eq!(restored_receipt.member_count,2,"current + history must restore together");
  assert!(cs_transport.observe_original("combo.txt")?.is_some());
  assert_eq!(super::flow::observe_history_inventory(&journal,&cs_transport)?.purge_preview()?.count,1);

  // --- Part D: Toggle versioning OFF, then one-click prune-old-versions permanently deletes CS history directly (bypassing recycle) ---
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  assert!(!h_off.enabled);
  let hist_inv_before_prune=super::flow::observe_history_inventory(&journal,&cs_transport)?;
  let prune_preview=hist_inv_before_prune.purge_preview()?;
  assert_eq!(prune_preview.count,1);
  let contract=HistoryPruneContract::new(false,Some(2),HistoryPruneMode::PruneAllOwnedOldVersions)?;
  let pruned=prune_old_history_versions_one_click(&mut journal,&cs_transport,&qualified_perm(SCOPE),&h_off,contract,&prune_preview,true,&[op_hex(5)])?;
  assert_eq!(pruned,1);
  assert_eq!(super::flow::observe_history_inventory(&journal,&cs_transport)?.purge_preview()?.count,0);
  // Current file untouched & recycle bin received zero pruned history items!
  assert!(cs_transport.observe_original("combo.txt")?.is_some());
  assert_eq!(observe_recycle_inventory(&journal,&cs_transport)?.inventory().records().len(),0);

  // --- Part E: Permanent delete of recycled native group succeeds per-member without emptyTrash ---
  let nat_obs=observe_recycle_inventory(&journal,&native_transport)?;
  let nat_prev=nat_obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
  assert_eq!(nat_prev.groups,1);
  let purged_nat=purge_recycled_groups_from_observed(&mut journal,nat_obs,&g_cap,&RecyclePurgeSelection::All,&nat_prev,true,||Ok(56_000+3_602_000),3600)?;
  assert_eq!(purged_nat.len(),1);
  assert_eq!(observe_recycle_inventory(&journal,&native_transport)?.inventory().records().len(),0);
  Ok(())
 }

 fn build_preconditions_for_records(
  records:&[cloudsync_base::remote_recycle::RecycledGroupRecord],
  parent_id:&str,
 )->BTreeMap<(String,usize),ConditionalObjectPrecondition>{
  let mut map=BTreeMap::new();
  for rec in records{
   for(ordinal,(member,receipt))in rec.plan.members.iter().zip(&rec.receipts).enumerate(){
    let HistoryGroupLocation::Recycled{object_id,object_version,..}=&receipt.location else{continue};
    let bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
    map.insert((rec.group_op.clone(),ordinal),ConditionalObjectPrecondition{
     object_id:object_id.clone(),
     expected_version_etag:object_version.clone(),
     expected_parent_id:parent_id.into(),
     expected_stored_bytes:bytes,
     leaf_only:true,
     descendant_exclusion_proof:Some([0xab;32]),
    });
   }
  }
  map
 }

 #[test]
 fn remote_recycle_permit_single_use_and_forged_expired_foreign_drifted_rejection()->Result<()>{
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let adv_ops=RecycleOperations::all(RecycleOpEvidence::Advertised);
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};

  // 1. Advertised-only / missing scoped capability MUST be refused before permit issuance.
  assert!(VerifiedRecycleOwnerContext::for_native_owner(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,native_ad,None,qualified_group(SCOPE)).is_err());
  let adv_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:adv_ops,native_permanent_bypass:RecycleOpEvidence::Advertised};
  let adv_ctx=VerifiedRecycleOwnerContext::for_native_owner(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,native_ad,Some(&adv_cap),qualified_group(SCOPE))?;
  assert!(adv_ctx.require_operation_qualified(HistoryGroupAction::PurgeRecycle).is_err());
  assert!(adv_ctx.require_operation_qualified(HistoryGroupAction::Restore).is_err());
  assert!(adv_ctx.require_operation_qualified(HistoryGroupAction::Recycle).is_err());
  assert!(adv_ctx.require_operation_qualified(HistoryGroupAction::ReactivateHistory).is_err());
  // Foreign scope capability refused.
  let foreign_cap=ScopedRecycleCapabilities{scope:[0xee;32],native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  assert!(VerifiedRecycleOwnerContext::for_native_owner(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,native_ad,Some(&foreign_cap),qualified_group(SCOPE)).is_err());

  // 2. Weak, wildcard, duplicate ETags and non-leaf native preconditions refused.
  for bad_etag in ["","*","W/\"v1\"","w/\"v1\"","v1,v2","v1\n"]{
   assert!(validate_strong_conditional_etag(bad_etag).is_err(),"bad etag {bad_etag:?} must fail");
  }
  let non_leaf=ConditionalObjectPrecondition{
   object_id:"nat-1".into(),expected_version_etag:"v11".into(),expected_parent_id:ROOT_ID.into(),
   expected_stored_bytes:Some(10),leaf_only:false,descendant_exclusion_proof:Some([0x12;32]),
  };
  assert!(non_leaf.validate(RecycledGroupOrigin::Native,HistoryGroupAction::PurgeRecycle).is_err());
  let no_desc_proof=ConditionalObjectPrecondition{
   object_id:"nat-1".into(),expected_version_etag:"v11".into(),expected_parent_id:ROOT_ID.into(),
   expected_stored_bytes:Some(10),leaf_only:true,descendant_exclusion_proof:None,
  };
  assert!(no_desc_proof.validate(RecycledGroupOrigin::Native,HistoryGroupAction::PurgeRecycle).is_err());

  // 3. Issue a real durable RecycleMutationPermit and verify single-use + expired/foreign/drifted rejection.
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let(h_proof,_t_proof)=enroll_roots(&mut journal,&owned_cap)?;
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let g_auth=journal.bind_group_owned_history(&h_proof)?;
  let g_cap=qualified_group(SCOPE);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  ids::ensure_schema(&mut id_conn)?;
  let native_transport=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);

  // Recycle two files so we can test expired/foreign/drifted rejection on group 1 and single-use success on group 2.
  let cur1=enroll_live_file(&mut id_conn,"p1.txt","nat-p1","v1",11,[0x71;32])?;
  native_transport.put("p1.txt","nat-p1","v1",11);
  let i1=PendingDeleteIntent{logical_id:cur1.logical_id,relative:cur1.relative.clone(),expected_remote_id:cur1.object_id.clone(),expected_remote_version:cur1.object_version.clone(),baseline_proof:[0x71;32]};
  delay.observe_missing(&i1,1_000,4,[0x61;32])?;
  let a1=delay.arm_due(&i1,6_000,4,[0x62;32],[0x63;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&native_transport)?;
  recycle_current_group(&mut journal,&native_transport,&g_auth,&h_inv,&h_off,&rs_nat,None,None,&g_cap,a1,&op_hex(0x21),cur1,||Ok(7_000),3600)?;

  let nat_ctx=native_owner_ctx()?;
  let leaves=native_transport.verified_native_leaves(&journal,&nat_ctx)?;
  let obs=observe_recycle_inventory(&journal,&native_transport)?;
  let rec1=obs.inventory().select_group(&op_hex(0x21))?.clone();
  let pre1=build_preconditions_for_records(std::slice::from_ref(&rec1),ROOT_ID).remove(&(rec1.group_op.clone(),0)).unwrap();
  let leaf1=leaves.get("nat-p1").unwrap();
  let auth1=journal.resume_group_history_authority(&rec1.group_op,ROOT_ID,Some(&h_proof))?;
  journal.begin_group_followup(&auth1,&g_cap,&rec1.group_op,&rec1.plan,HistoryGroupAction::PurgeRecycle,[0x41;32],true)?;
  native_transport.reset_dispatches();

  // Mint permit with 5s TTL.
  let permit=issue_recycle_mutation_permit(&mut journal,&auth1,&nat_ctx,&rec1,0,pre1.clone(),Some(leaf1),[0x41;32],10_000,5_000)?;
  // Attempting to mint a second permit for the same armed member MUST fail (durable fence + arm CAS)!
  assert!(issue_recycle_mutation_permit(&mut journal,&auth1,&nat_ctx,&rec1,0,pre1.clone(),Some(leaf1),[0x41;32],10_001,5_000).is_err());

  // Consuming with expired timestamp -> rejected (0 mutations dispatched).
  let expired_err=permit.consume_for_dispatch(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,RecycledGroupOrigin::Native,&rec1.group_op,ROOT_ID,15_001);
  assert!(expired_err.is_err(),"expired permit must be refused");
  assert_eq!(native_transport.dispatches(),0);

  // Fresh directory for foreign/drifted & single-use consumption checks.
  let dir2=tempfile::tempdir()?;
  let mut journal2=HistoryJournal::open(cloudsync_workspace_state::open(dir2.path())?,SCOPE,OWNER)?;
  let mut delay2=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir2.path())?,SCOPE,OWNER)?;
  let(h_proof2,_)=enroll_roots(&mut journal2,&owned_cap)?;
  let g_auth2=journal2.bind_group_owned_history(&h_proof2)?;
  let mut id_conn2=cloudsync_workspace_state::open(dir2.path())?;
  ids::ensure_schema(&mut id_conn2)?;
  let nt2=MockTransport::new(RecycledGroupOrigin::Native,h_proof2.clone(),native_ad);
  let cur2=enroll_live_file(&mut id_conn2,"p2.txt","nat-p2","v1",13,[0x72;32])?;
  nt2.put("p2.txt","nat-p2","v1",13);
  let i2=PendingDeleteIntent{logical_id:cur2.logical_id,relative:cur2.relative.clone(),expected_remote_id:cur2.object_id.clone(),expected_remote_version:cur2.object_version.clone(),baseline_proof:[0x72;32]};
  delay2.observe_missing(&i2,1_000,4,[0x64;32])?;
  let a2=delay2.arm_due(&i2,6_000,4,[0x65;32],[0x66;32])?;
  let h_inv2=super::flow::observe_history_inventory(&journal2,&nt2)?;
  recycle_current_group(&mut journal2,&nt2,&g_auth2,&h_inv2,&h_off,&rs_nat,None,None,&g_cap,a2,&op_hex(0x22),cur2,||Ok(7_000),3600)?;
  let leaves2=nt2.verified_native_leaves(&journal2,&nat_ctx)?;
  let obs2=observe_recycle_inventory(&journal2,&nt2)?;
  let rec2=obs2.inventory().select_group(&op_hex(0x22))?.clone();
  let pre2=build_preconditions_for_records(std::slice::from_ref(&rec2),ROOT_ID).remove(&(rec2.group_op.clone(),0)).unwrap();
  let leaf2=leaves2.get("nat-p2").unwrap();
  let auth2=journal2.resume_group_history_authority(&rec2.group_op,ROOT_ID,Some(&h_proof2))?;
  journal2.begin_group_followup(&auth2,&g_cap,&rec2.group_op,&rec2.plan,HistoryGroupAction::PurgeRecycle,[0x42;32],true)?;
  nt2.reset_dispatches();

  // Foreign parent/account/root check on single-use permit, then verify clean single-use consumption.
  let permit2=issue_recycle_mutation_permit(&mut journal2,&auth2,&nat_ctx,&rec2,0,pre2,Some(leaf2),[0x42;32],20_000,5_000)?;
  // Consume by value with drifted parent -> refused (0 dispatches)!
  assert!(permit2.consume_for_dispatch(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,RecycledGroupOrigin::Native,&rec2.group_op,"foreign-parent",21_000).is_err());
  assert_eq!(nt2.dispatches(),0);

  // Fresh directory for positive single-use consumption + native_group_leaf_plan_from_consumed.
  let dir3=tempfile::tempdir()?;
  let mut journal3=HistoryJournal::open(cloudsync_workspace_state::open(dir3.path())?,SCOPE,OWNER)?;
  let mut delay3=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir3.path())?,SCOPE,OWNER)?;
  let(h_proof3,_)=enroll_roots(&mut journal3,&owned_cap)?;
  let g_auth3=journal3.bind_group_owned_history(&h_proof3)?;
  let mut id_conn3=cloudsync_workspace_state::open(dir3.path())?;
  ids::ensure_schema(&mut id_conn3)?;
  let nt3=MockTransport::new(RecycledGroupOrigin::Native,h_proof3.clone(),native_ad);
  let cur3=enroll_live_file(&mut id_conn3,"p3.txt","nat-p3","v1",19,[0x73;32])?;
  nt3.put("p3.txt","nat-p3","v1",19);
  let i3=PendingDeleteIntent{logical_id:cur3.logical_id,relative:cur3.relative.clone(),expected_remote_id:cur3.object_id.clone(),expected_remote_version:cur3.object_version.clone(),baseline_proof:[0x73;32]};
  delay3.observe_missing(&i3,1_000,4,[0x67;32])?;
  let a3=delay3.arm_due(&i3,6_000,4,[0x68;32],[0x69;32])?;
  let h_inv3=super::flow::observe_history_inventory(&journal3,&nt3)?;
  recycle_current_group(&mut journal3,&nt3,&g_auth3,&h_inv3,&h_off,&rs_nat,None,None,&g_cap,a3,&op_hex(0x23),cur3,||Ok(7_000),3600)?;
  let leaves3=nt3.verified_native_leaves(&journal3,&nat_ctx)?;
  let obs3=observe_recycle_inventory(&journal3,&nt3)?;
  let rec3=obs3.inventory().select_group(&op_hex(0x23))?.clone();
  let pre3=build_preconditions_for_records(std::slice::from_ref(&rec3),ROOT_ID).remove(&(rec3.group_op.clone(),0)).unwrap();
  let leaf3=leaves3.get("nat-p3").unwrap();
  let auth3=journal3.resume_group_history_authority(&rec3.group_op,ROOT_ID,Some(&h_proof3))?;
  journal3.begin_group_followup(&auth3,&g_cap,&rec3.group_op,&rec3.plan,HistoryGroupAction::PurgeRecycle,[0x43;32],true)?;
  let permit3=issue_recycle_mutation_permit(&mut journal3,&auth3,&nat_ctx,&rec3,0,pre3,Some(leaf3),[0x43;32],30_000,5_000)?;
  let consumed=permit3.consume_for_dispatch(SCOPE,OWNER,ACCOUNT_ID,ROOT_ID,RecycledGroupOrigin::Native,&rec3.group_op,ROOT_ID,31_000)?;
  let leaf_plan=native_group_leaf_plan_from_consumed(&consumed)?;
  assert!(matches!(leaf_plan,NativeRecycleLeafPlan::PermanentDelete{..}));
  Ok(())
 }

 #[test]
 fn remote_recycle_deleted_facet_only_and_directory_chain_refusal()->Result<()>{
  let nat_ctx=native_owner_ctx()?;
  // 1. DeletedFacetOnly (OneDrive) strictly refused.
  let deleted_facet=UnqualifiedNativeTrashMember{
   root_id:ROOT_ID.into(),
   chain:vec![
    NativeTrashPathSegment{object_id:ROOT_ID.into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:Some(false)},
    NativeTrashPathSegment{object_id:"od-leaf".into(),object_version:"etag-1".into(),display_name:"a.txt".into(),directory:false,deleted_or_trashed:true,explicitly_trashed:None},
   ],
   first_explicit_trash_id:None,observation:NativeDeletionObservation::DeletedFacetOnly,stored_bytes:Some(42),
  };
  assert!(AuthenticatedNativeTrashCensus::verify(&nat_ctx,1,true,[0x51;32],vec![deleted_facet]).is_err());

  // 2. Directory leaf (recursive native folder mutation) strictly refused.
  let dir_leaf=UnqualifiedNativeTrashMember{
   root_id:ROOT_ID.into(),
   chain:vec![
    NativeTrashPathSegment{object_id:ROOT_ID.into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:Some(false)},
    NativeTrashPathSegment{object_id:"gd-dir".into(),object_version:"etag-2".into(),display_name:"folder".into(),directory:true,deleted_or_trashed:true,explicitly_trashed:Some(true)},
   ],
   first_explicit_trash_id:Some("gd-dir".into()),observation:NativeDeletionObservation::ProviderTrash,stored_bytes:None,
  };
  assert!(AuthenticatedNativeTrashCensus::verify(&nat_ctx,1,true,[0x51;32],vec![dir_leaf]).is_err());

  // 3. Foreign root_id & cyclic chain & incomplete census strictly refused.
  let foreign_root=UnqualifiedNativeTrashMember{
   root_id:"other-root".into(),
   chain:vec![
    NativeTrashPathSegment{object_id:"other-root".into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:Some(false)},
    NativeTrashPathSegment{object_id:"gd-leaf".into(),object_version:"etag-3".into(),display_name:"b.txt".into(),directory:false,deleted_or_trashed:true,explicitly_trashed:Some(true)},
   ],
   first_explicit_trash_id:Some("gd-leaf".into()),observation:NativeDeletionObservation::ProviderTrash,stored_bytes:Some(10),
  };
  assert!(AuthenticatedNativeTrashCensus::verify(&nat_ctx,1,true,[0x51;32],vec![foreign_root]).is_err());
  assert!(AuthenticatedNativeTrashCensus::verify(&nat_ctx,1,false,[0x51;32],vec![]).is_err(),"incomplete census must fail");
  Ok(())
 }

 #[test]
 fn remote_recycle_batch_preflight_failure_dispatches_zero_mutations()->Result<()>{
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let(h_proof,_)=enroll_roots(&mut journal,&owned_cap)?;
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let g_auth=journal.bind_group_owned_history(&h_proof)?;
  let g_cap=qualified_group(SCOPE);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  ids::ensure_schema(&mut id_conn)?;
  let nt=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);

  for(idx,(name,id,op_b))in [("b1.txt","nat-b1",0x31u8),("b2.txt","nat-b2",0x32u8)].into_iter().enumerate(){
   let cur=enroll_live_file(&mut id_conn,name,id,"v1",20+idx as u64,[0x80+idx as u8;32])?;
   nt.put(name,id,"v1",20+idx as u64);
   let intent=PendingDeleteIntent{logical_id:cur.logical_id,relative:cur.relative.clone(),expected_remote_id:cur.object_id.clone(),expected_remote_version:cur.object_version.clone(),baseline_proof:[0x80+idx as u8;32]};
   let base=10_000+idx as u64*10_000;
   delay.observe_missing(&intent,base,4,[0x90+idx as u8;32])?;
   let armed=delay.arm_due(&intent,base+5_000,4,[0xa0+idx as u8;32],[0xb0+idx as u8;32])?;
   let h_inv=super::flow::observe_history_inventory(&journal,&nt)?;
   recycle_current_group(&mut journal,&nt,&g_auth,&h_inv,&h_off,&rs_nat,None,None,&g_cap,armed,&op_hex(op_b),cur,||Ok(base+6_000),3600)?;
  }

  let nat_ctx=native_owner_ctx()?;
  let leaves=nt.verified_native_leaves(&journal,&nat_ctx)?;
  nt.reset_dispatches();

  // Case A: Group 0 valid, Group 1 missing precondition -> 0 mutations dispatched!
  let obs=observe_recycle_inventory(&journal,&nt)?;
  let preview=obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
  assert_eq!(preview.groups,2);
  let mut pre_missing=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
  pre_missing.remove(&(op_hex(0x32),0));
  let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview.clone(),[0xaa;32])?;
  assert!(purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_missing,Some(&leaves),||Ok(50_000),30_000,3600).is_err());
  assert_eq!(nt.dispatches(),0,"missing precondition on group 1 must dispatch 0 mutations");
  assert!(inspect_all_recycle_fences(&journal)?.is_empty());

  // Case B: Group 0 valid, Group 1 has drifted/weak ETag -> 0 mutations dispatched!
  let obs=observe_recycle_inventory(&journal,&nt)?;
  let mut pre_weak=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
  pre_weak.get_mut(&(op_hex(0x32),0)).unwrap().expected_version_etag="W/\"weak\"".into();
  let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview.clone(),[0xab;32])?;
  assert!(purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_weak,Some(&leaves),||Ok(51_000),30_000,3600).is_err());
  assert_eq!(nt.dispatches(),0,"weak ETag on group 1 must dispatch 0 mutations");

  // Case C: Group 0 valid, Group 1 has mismatched parent_id -> 0 mutations dispatched!
  let obs=observe_recycle_inventory(&journal,&nt)?;
  let mut pre_parent=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
  pre_parent.get_mut(&(op_hex(0x32),0)).unwrap().expected_parent_id="wrong-parent".into();
  let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview.clone(),[0xac;32])?;
  assert!(purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_parent,Some(&leaves),||Ok(52_000),30_000,3600).is_err());
  assert_eq!(nt.dispatches(),0,"parent mismatch on group 1 must dispatch 0 mutations");
  assert!(nt.native_trash.borrow().contains_key("nat-b1")&&nt.native_trash.borrow().contains_key("nat-b2"));

  // Case D: Valid preconditions across entire batch -> both purge cleanly with 2 settled fences!
  let obs=observe_recycle_inventory(&journal,&nt)?;
  let pre_ok=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
  let batch_check=preflight_recycle_mutation_batch(&nat_ctx,HistoryGroupAction::PurgeRecycle,obs.inventory().records(),&pre_ok,Some(&leaves))?;
  assert!(batch_check.non_transactional_per_object_only(),"must never claim batch-wide provider atomicity");
  let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview,[0xad;32])?;
  let settled=purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_ok,Some(&leaves),||Ok(53_000),30_000,3600)?;
  assert_eq!(settled.len(),2);
  assert_eq!(nt.dispatches(),2);
  assert!(inspect_unknown_commit_fences(&journal)?.is_empty());
  assert_eq!(inspect_all_recycle_fences(&journal)?.len(),2);
  Ok(())
 }

 #[test]
 fn remote_recycle_unknown_commit_persists_in_state_db_and_holds_across_restart()->Result<()>{
  let dir=tempfile::tempdir()?;
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let g_cap=qualified_group(SCOPE);
  let nat_ctx=native_owner_ctx()?;

  let(h_proof,preview,pre_ok,leaves,nt)={
   let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
   let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
   let(h_proof,_)=enroll_roots(&mut journal,&owned_cap)?;
   let g_auth=journal.bind_group_owned_history(&h_proof)?;
   let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
   ids::ensure_schema(&mut id_conn)?;
   let nt=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);
   let cur=enroll_live_file(&mut id_conn,"uncertain.txt","nat-u1","v1",33,[0x88;32])?;
   nt.put("uncertain.txt","nat-u1","v1",33);
   let intent=PendingDeleteIntent{logical_id:cur.logical_id,relative:cur.relative.clone(),expected_remote_id:cur.object_id.clone(),expected_remote_version:cur.object_version.clone(),baseline_proof:[0x88;32]};
   delay.observe_missing(&intent,10_000,4,[0x91;32])?;
   let armed=delay.arm_due(&intent,15_000,4,[0x92;32],[0x93;32])?;
   let h_inv=super::flow::observe_history_inventory(&journal,&nt)?;
   recycle_current_group(&mut journal,&nt,&g_auth,&h_inv,&h_off,&rs_nat,None,None,&g_cap,armed,&op_hex(0x41),cur,||Ok(16_000),3600)?;

   let leaves=nt.verified_native_leaves(&journal,&nat_ctx)?;
   let obs=observe_recycle_inventory(&journal,&nt)?;
   let preview=obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
   let pre_ok=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
   let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview.clone(),[0xca;32])?;

   // Simulate transport timeout / ambiguous 502 after remote request left the process!
   nt.reset_dispatches();
   nt.inject_next_mutation_error("HTTP 502 gateway timeout after request sent");
   assert!(purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_ok,Some(&leaves),||Ok(20_000),30_000,3600).is_err());
   assert_eq!(nt.dispatches(),1);
   (h_proof,preview,pre_ok,leaves,nt)
  };
  // ^ HistoryJournal dropped! Now simulate full process restart from shared state.db.
  let mut restarted=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let unresolved=inspect_unknown_commit_fences(&restarted)?;
  assert_eq!(unresolved.len(),1,"unknown-commit fence must survive restart");
  let fence=&unresolved[0];
  assert_eq!(fence.state,RecycleFenceState::ArmedUnknown);
  assert_eq!(fence.group_op,op_hex(0x41));
  assert_eq!(fence.object_id,"nat-u1");
  assert_eq!(fence.expected_parent_id,ROOT_ID);
  assert_eq!(fence.origin,RecycledGroupOrigin::Native);
  assert!(fence.outcome_note.as_deref().unwrap_or("").contains("502"));
  assert!(fence.settled_proof.is_none());

  // Restart MUST HOLD — zero blind replay on permit OR legacy paths!
  assert!(require_no_unresolved_recycle_fences(&restarted).is_err());
  nt.reset_dispatches();
  let counterfeit_inv=RecycleGroupInventory::from_complete_observation(SCOPE,OWNER,99,RecycledGroupOrigin::Native,vec![],true)?;
  let staged=ObservedRecycleInventory{inventory:counterfeit_inv,transport:&nt};
  let approval2=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview,[0xcb;32])?;
  assert!(purge_recycled_groups_with_permit(&mut restarted,staged,&nat_ctx,approval2,&pre_ok,Some(&leaves),||Ok(25_000),30_000,3600).is_err());
  assert_eq!(nt.dispatches(),0,"restarted unknown-commit HOLD must dispatch 0 blind replays");

  // Explicit operator inspection marks fence ReconciledHeld — STILL holds without blind replay!
  mark_unknown_commit_fence_reconciled_held(&mut restarted,fence.fence_id,"inspected after restart; awaiting manual verification")?;
  let held=inspect_unknown_commit_fences(&restarted)?;
  assert_eq!(held.len(),1);
  assert_eq!(held[0].state,RecycleFenceState::ReconciledHeld);
  assert!(require_no_unresolved_recycle_fences(&restarted).is_err());
  // Original history root proof still valid and untouched.
  let _=h_proof;
  Ok(())
 }


 #[test]
 fn remote_recycle_positive_receipt_local_restart_settlement_and_negative_evidence()->Result<()>{
  // The documented OUT-15B witness used a real SQLite TEMP trigger after
  // the provider returned success and before fence settlement. Reproduce
  // that exact cut. Legacy=true reconstructs the *original* persisted v1
  // fence shape (full precondition was not saved by 84723072).
  #[derive(Clone,Copy,Debug,PartialEq,Eq)]
  enum Cut{LegacyPositive,NewPositive,RestorePositive,AfterFence,MissingReceipt,BadB3,WrongVersion,WrongAction,WrongOrdinal,WrongOwner,ExplicitHeld,LegacyUnprovedParent,Ambiguous}
  for cut in [Cut::LegacyPositive,Cut::NewPositive,Cut::RestorePositive,Cut::AfterFence,Cut::MissingReceipt,Cut::BadB3,Cut::WrongVersion,Cut::WrongAction,Cut::WrongOrdinal,Cut::WrongOwner,Cut::ExplicitHeld,Cut::LegacyUnprovedParent,Cut::Ambiguous]{
   let dir=tempfile::tempdir()?;
   let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
   let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
   let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
   let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
   let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
   let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
   let g_cap=qualified_group(SCOPE);
   let nat_ctx=native_owner_ctx()?;
   let op=op_hex(0x41);
   let (nt,logical_id,fence_id,pre_state)={
    let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
    let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
    let(h_proof,_)=enroll_roots(&mut journal,&owned_cap)?;
    let g_auth=journal.bind_group_owned_history(&h_proof)?;
    let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
    ids::ensure_schema(&mut id_conn)?;
    let nt=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);
    let cur=enroll_live_file(&mut id_conn,"uncertain.txt","nat-u1","v1",33,[0x88;32])?;
    let logical_id=cur.logical_id;
    nt.put("uncertain.txt","nat-u1","v1",33);
    let intent=PendingDeleteIntent{logical_id:cur.logical_id,relative:cur.relative.clone(),expected_remote_id:cur.object_id.clone(),expected_remote_version:cur.object_version.clone(),baseline_proof:[0x88;32]};
    delay.observe_missing(&intent,10_000,4,[0x91;32])?;
    let armed=delay.arm_due(&intent,15_000,4,[0x92;32],[0x93;32])?;
    let h_inv=super::flow::observe_history_inventory(&journal,&nt)?;
    recycle_current_group(&mut journal,&nt,&g_auth,&h_inv,&h_off,&rs_nat,None,None,&g_cap,armed,&op,cur,||Ok(16_000),3600)?;

    let leaves=nt.verified_native_leaves(&journal,&nat_ctx)?;
    let obs=observe_recycle_inventory(&journal,&nt)?;
    let preview=obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
    let pre_ok=build_preconditions_for_records(obs.inventory().records(),ROOT_ID);
    nt.reset_dispatches();
    ensure_fence_schema(&mut journal.conn)?;
    if cut==Cut::AfterFence{
     journal.conn.execute_batch("CREATE TEMP TRIGGER fixture_abort_group_finish BEFORE UPDATE OF phase ON remote_history_recycle_group WHEN OLD.phase=5 AND NEW.phase=2 BEGIN SELECT RAISE(ABORT, 'fixture cut after fence settled'); END;")?;
    }else{
     journal.conn.execute_batch("CREATE TEMP TRIGGER fixture_abort_settle BEFORE UPDATE OF state ON remote_recycle_mutation_fence WHEN NEW.state=2 BEGIN SELECT RAISE(ABORT, 'fixture cut after positive receipt'); END;")?;
    }
    let error=if cut==Cut::RestorePositive{
     let rec=obs.inventory().select_group(&op)?.clone();
     let plan=rec.plan.restore_plan(GroupRestoreChoice::Original)?;
     let preflight=nt.restore_preflight(&journal,&rec,&plan)?;
     restore_group_with_permit(&mut journal,obs,&nat_ctx,&op,&preview.digest,preflight,GroupRestoreChoice::Original,&pre_ok,Some(&leaves),||Ok(20_000),30_000,3600)
      .err().context("fault must abort restore settlement")?
    }else{
     let approval=IrreversiblePurgeApproval::from_verified_preview(&nat_ctx,RecyclePurgeSelection::All,preview,[0xca;32])?;
     purge_recycled_groups_with_permit(&mut journal,obs,&nat_ctx,approval,&pre_ok,Some(&leaves),||Ok(20_000),30_000,3600)
      .err().context("fault must abort purge settlement")?
    };
    assert!(format!("{error:#}").contains(if cut==Cut::AfterFence{"fixture cut after fence settled"}else{"fixture cut after positive receipt"}),"{cut:?} {error:#}");
    assert!(!nt.native_trash.borrow().contains_key("nat-u1"),"positive provider action must actually remove object from native trash");
    assert_eq!(nt.dispatches(),1);
    if cut==Cut::RestorePositive{assert!(nt.objects.borrow().contains_key("uncertain.txt"))}
    let fences=inspect_all_recycle_fences(&journal)?;
    assert_eq!(fences.len(),1);
    let fence=fences[0].clone();
    let expected_state=if cut==Cut::AfterFence{RecycleFenceState::ConfirmedSettled}else{RecycleFenceState::ArmedUnknown};
    assert_eq!(fence.state,expected_state);
    let (state,raw,b3):(i64,Vec<u8>,String)=if cut==Cut::RestorePositive{
     journal.conn.query_row("SELECT restore_state,restored,restored_b3 FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=0",params![hex(SCOPE),&op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?
    }else{
     journal.conn.query_row("SELECT purge_state,purged,purged_b3 FROM remote_history_group_member WHERE scope=?1 AND op=?2 AND ordinal=0",params![hex(SCOPE),&op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?
    };
    assert_eq!(state,2);assert_eq!(blake3::hash(&raw).to_hex().to_string(),b3);
    let mut receipt:HistoryGroupReceipt=decode(&raw,&b3)?;
    assert_eq!(receipt.source_id,fence.object_id);assert_eq!(receipt.source_version,fence.expected_version);
    let(fid,fraw,fb3):(String,Vec<u8>,String)=journal.conn.query_row("SELECT fence_id,raw,b3 FROM remote_recycle_mutation_fence WHERE scope=?1 AND owner=?2 AND group_op=?3",params![hex(SCOPE),hex(OWNER),&op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let mut saved:StoredFenceIntent=decode(&fraw,&fb3)?;
    match cut{
     Cut::LegacyPositive|Cut::LegacyUnprovedParent|Cut::Ambiguous=>{
      // Remove only the new optional field; original v1 rows have exactly
      // these fields/digests. Preserve the original opaque fence ID.
      saved.precondition=None;
      if cut==Cut::LegacyUnprovedParent{saved.expected_parent_id="unproved-parent".into();}
      let(r,b)=canonical(&saved)?;
      journal.conn.execute("UPDATE remote_recycle_mutation_fence SET raw=?4,b3=?5,expected_parent_id=?6 WHERE scope=?1 AND owner=?2 AND fence_id=?3",
       params![hex(SCOPE),hex(OWNER),fid,r,b,saved.expected_parent_id])?;
      if cut==Cut::Ambiguous{
       saved.fence_id=[0x91;32];let(r,b)=canonical(&saved)?;
       journal.conn.execute("INSERT INTO remote_recycle_mutation_fence(scope,owner,fence_id,group_op,ordinal,action,origin,account_id,root_id,object_id,expected_version,expected_parent_id,locator,state,issued_ms,expires_ms,raw,b3,outcome_note)
        SELECT scope,owner,?4,group_op,ordinal,action,origin,account_id,root_id,object_id,expected_version,expected_parent_id,locator,3,issued_ms,expires_ms,?5,?6,'ambiguous held' FROM remote_recycle_mutation_fence WHERE scope=?1 AND owner=?2 AND fence_id=?3",
        params![hex(SCOPE),hex(OWNER),fid,hex(saved.fence_id),r,b])?;
      }
     }
     Cut::MissingReceipt=>{journal.conn.execute("UPDATE remote_history_group_member SET purge_state=1,purged=NULL,purged_b3=NULL WHERE scope=?1 AND op=?2 AND ordinal=0",params![hex(SCOPE),&op])?;}
     Cut::BadB3=>{journal.conn.execute("UPDATE remote_history_group_member SET purged_b3=?3 WHERE scope=?1 AND op=?2 AND ordinal=0",params![hex(SCOPE),&op,"00".repeat(32)])?;}
     Cut::WrongVersion|Cut::WrongAction=>{
      if cut==Cut::WrongVersion{receipt.source_version="wrong-version".into();}else{receipt.action=HistoryGroupAction::Restore;}
      let(r,b)=canonical(&receipt)?;
      journal.conn.execute("UPDATE remote_history_group_member SET purged=?3,purged_b3=?4 WHERE scope=?1 AND op=?2 AND ordinal=0",params![hex(SCOPE),&op,r,b])?;
     }
     Cut::WrongOrdinal=>{journal.conn.execute("UPDATE remote_recycle_mutation_fence SET ordinal=1 WHERE scope=?1 AND owner=?2 AND fence_id=?3",params![hex(SCOPE),hex(OWNER),fid])?;}
     Cut::WrongOwner=>{journal.conn.execute("UPDATE remote_recycle_mutation_fence SET owner=?4 WHERE scope=?1 AND owner=?2 AND fence_id=?3",params![hex(SCOPE),hex(OWNER),fid,hex([0x89;32])])?;}
     Cut::ExplicitHeld=>{mark_unknown_commit_fence_reconciled_held(&mut journal,fence.fence_id,"explicit operator hold")?;}
     _=>{}
    }
    (nt,logical_id,fence.fence_id,expected_state)
   }; // Close actual state.db connection and TEMP fault trigger.
   nt.reset_dispatches();
   let result=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER);
   let success=matches!(cut,Cut::LegacyPositive|Cut::NewPositive|Cut::RestorePositive|Cut::AfterFence);
   if success{
    let journal=result?;
    assert!(inspect_unknown_commit_fences(&journal)?.is_empty(),"positive {cut:?} was not recovered");
    require_no_unresolved_recycle_fences(&journal)?;
    let fences=inspect_all_recycle_fences(&journal)?;
    assert_eq!(fences.len(),1);assert_eq!(fences[0].fence_id,fence_id);
    assert_eq!(fences[0].state,RecycleFenceState::ConfirmedSettled);
    assert!(fences[0].settled_proof.is_some());
    let action=if cut==Cut::RestorePositive{HistoryGroupAction::Restore}else{HistoryGroupAction::PurgeRecycle};
    let receipt=journal.settled_group_action_receipt(&op,action)?;
    assert_eq!(receipt.member_count,1);assert_eq!(receipt.action,action);
    let state:i64=journal.conn.query_row("SELECT state FROM remote_history_logical_identity WHERE scope=?1 AND owner=?2 AND logical_id=?3",params![hex(SCOPE),hex(OWNER),hex(logical_id)],|r|r.get(0))?;
    assert_eq!(state,if cut==Cut::RestorePositive{0}else{2});
    let proof=fences[0].settled_proof;
    drop(journal);
    let journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
    assert_eq!(journal.settled_group_action_receipt(&op,action)?,receipt);
    assert_eq!(inspect_all_recycle_fences(&journal)?[0].settled_proof,proof);
    assert!(inspect_unknown_commit_fences(&journal)?.is_empty());
    println!("OUT15B-RECOVER-POSITIVE {cut:?} original={pre_state:?} terminal={:?} member_count={} replay={}",RecycleFenceState::ConfirmedSettled,receipt.member_count,nt.dispatches());
   }else{
    if let Ok(journal)=result{assert!(require_no_unresolved_recycle_fences(&journal).is_err(),"negative {cut:?} became dispatchable");drop(journal);}
    // Independent actual SQLite reread: invalid evidence was not settled.
    let raw=cloudsync_workspace_state::open(dir.path())?;
    let state:i64=raw.query_row("SELECT state FROM remote_recycle_mutation_fence WHERE scope=?1 AND fence_id=?2",params![hex(SCOPE),hex(fence_id)],|r|r.get(0))?;
    assert_ne!(state,2,"negative {cut:?} was settled");
    let phase:i64=raw.query_row("SELECT phase FROM remote_history_recycle_group WHERE scope=?1 AND op=?2",params![hex(SCOPE),&op],|r|r.get(0))?;
    assert_eq!(phase,5,"negative {cut:?} group was settled");
    let logical:i64=raw.query_row("SELECT state FROM remote_history_logical_identity WHERE scope=?1 AND owner=?2 AND logical_id=?3",params![hex(SCOPE),hex(OWNER),hex(logical_id)],|r|r.get(0))?;
    assert_eq!(logical,1,"negative {cut:?} logical state was changed");
    println!("OUT15B-RECOVER-HOLD {cut:?} fence_state={state} group_phase={phase} replay={}",nt.dispatches());
   }
   assert_eq!(nt.dispatches(),0,"restart must dispatch zero provider mutations");
  }
  Ok(())
 }

 #[test]
 fn remote_recycle_policy_switch_retains_prior_origin_and_cs_own_group_vs_native_packing()->Result<()>{
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let(h_proof,t_proof)=enroll_roots(&mut journal,&owned_cap)?;

  let h_on=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),true,Some(3),false);
  let rs_cs=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let owned_route=journal.bind_owned_trash_route(&t_proof,&owned_cap,&rs_cs)?;
  let recent_auth=journal.bind_recent_history_authority(&h_proof,&t_proof,&h_on,&rs_cs,&owned_cap,&qualified_react(SCOPE))?;
  let g_auth=journal.bind_group_owned_history(&h_proof)?;
  let g_cap=qualified_group(SCOPE);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  ids::ensure_schema(&mut id_conn)?;

  // 1. Recycle a 2-member CS-own + history group (current + archived version move together).
  let cs_transport=MockTransport::new(RecycledGroupOrigin::Managed,h_proof.clone(),native_ad);
  let cur_cs1=enroll_live_file(&mut id_conn,"owned-group.txt","cs-g1","v1",40,[0x61;32])?;
  cs_transport.put("owned-group.txt","cs-g1","v1",40);
  let repl=ReplacementSourcePlan{logical_id:cur_cs1.logical_id,relative:"owned-group.txt".into(),native_source_identity:"src-g1".into(),logical_bytes:44,logical_blake3:[0x79;32],source_proof:[0x62;32]};
  let repl_out=super::flow::archive_then_replace(&mut journal,&cs_transport,&qualified_move(SCOPE),&h_on,&op_hex(0x51),&cur_cs1,10_000,&repl,|_|Ok(()),|_t|{
   cs_transport.put("owned-group.txt","cs-g2","v2",44);
   Ok(VerifiedReplacement{logical_id:cur_cs1.logical_id,logical_bytes:44,logical_blake3:[0x79;32],object:HistoryObjectReceipt{relative:"owned-group.txt".into(),object_id:"cs-g2".into(),object_version:"v2".into(),stored_bytes:Some(44)},stored_relative:"owned-group.txt".into(),exact_publication_proof:[0x63;32]})
  })?;
  let proj=journal.confirmed_history_projection("owned-group.txt")?.unwrap();
  journal.settle_history_projected(&proj,[0x64;32])?;
  let cur_cs2=CurrentFileVersion{logical_id:cur_cs1.logical_id,relative:"owned-group.txt".into(),object_id:repl_out.current.object.object_id,object_version:repl_out.current.object.object_version,stored_bytes:Some(44)};
  let i_cs=PendingDeleteIntent{logical_id:cur_cs2.logical_id,relative:cur_cs2.relative.clone(),expected_remote_id:cur_cs2.object_id.clone(),expected_remote_version:cur_cs2.object_version.clone(),baseline_proof:[0x63;32]};
  delay.observe_missing(&i_cs,20_000,4,[0x65;32])?;
  let a_cs=delay.arm_due(&i_cs,25_000,4,[0x66;32],[0x67;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&cs_transport)?;
  let(cs_plan,_)=recycle_current_group(&mut journal,&cs_transport,&g_auth,&h_inv,&h_on,&rs_cs,Some(&owned_route),Some(&recent_auth),&g_cap,a_cs,&op_hex(0x52),cur_cs2,||Ok(26_000),3600)?;
  assert_eq!(cs_plan.members.len(),2,"CS-own current + history must move to trash together");

  // 2. Also recycle a Native-origin group.
  let nat_transport=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);
  let cur_nat=enroll_live_file(&mut id_conn,"native-origin.txt","nat-o1","v1",25,[0x68;32])?;
  nat_transport.put("native-origin.txt","nat-o1","v1",25);
  let i_nat=PendingDeleteIntent{logical_id:cur_nat.logical_id,relative:cur_nat.relative.clone(),expected_remote_id:cur_nat.object_id.clone(),expected_remote_version:cur_nat.object_version.clone(),baseline_proof:[0x68;32]};
  delay.observe_missing(&i_nat,30_000,4,[0x69;32])?;
  let a_nat=delay.arm_due(&i_nat,35_000,4,[0x6a;32],[0x6b;32])?;
  let h_inv_nat=super::flow::observe_history_inventory(&journal,&nat_transport)?;
  recycle_current_group(&mut journal,&nat_transport,&g_auth,&h_inv_nat,&h_on,&rs_nat,None,None,&g_cap,a_nat,&op_hex(0x53),cur_nat,||Ok(36_000),3600)?;

  // 3. Switch workspace policy! Old-origin items MUST stay bound to their original origin (never auto-migrate!).
  let switched_to_cs=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory,h_on,4,3600,MemberStorageKind::Ordinary)?;
  let switched_to_nat=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory,h_on,4,3600,MemberStorageKind::Ordinary)?;
  let nat_obs=observe_recycle_inventory(&journal,&nat_transport)?;
  let cs_obs=observe_recycle_inventory(&journal,&cs_transport)?;
  let nat_rec=nat_obs.inventory().select_group(&op_hex(0x53))?.clone();
  let cs_rec=cs_obs.inventory().select_group(&op_hex(0x52))?.clone();
  assert_eq!(switched_to_cs.origin_for_existing_group(&nat_rec),RecycledGroupOrigin::Native,"switching to CS-own must NOT migrate existing Native group");
  assert_eq!(switched_to_nat.origin_for_existing_group(&cs_rec),RecycledGroupOrigin::Managed,"switching to Native must NOT migrate existing Managed group");

  // Attempting to restore old Native group using a Managed owner context MUST fail with 0 dispatches!
  let cs_ctx=managed_owner_ctx()?;
  let nat_ctx=native_owner_ctx()?;
  let nat_leaves=nat_transport.verified_native_leaves(&journal,&nat_ctx)?;
  let nat_pre=build_preconditions_for_records(std::slice::from_ref(&nat_rec),ROOT_ID);
  let nat_digest=nat_obs.inventory().purge_preview(&RecyclePurgeSelection::All)?.digest;
  let nat_rplan=nat_rec.plan.restore_plan(GroupRestoreChoice::Original)?;
  let nat_rpreflight=nat_transport.restore_preflight(&journal,&nat_rec,&nat_rplan)?;
  nat_transport.reset_dispatches();
  assert!(restore_group_with_permit(&mut journal,nat_obs,&cs_ctx,&op_hex(0x53),&nat_digest,nat_rpreflight,GroupRestoreChoice::Original,&nat_pre,Some(&nat_leaves),||Ok(40_000),30_000,3600).is_err());
  assert_eq!(nat_transport.dispatches(),0,"cross-origin restore must dispatch 0 mutations");

  // Restoring old Native group under its original Native origin succeeds!
  let nat_obs2=observe_recycle_inventory(&journal,&nat_transport)?;
  let restored_nat=restore_group_with_permit(&mut journal,nat_obs2,&nat_ctx,&op_hex(0x53),&nat_digest,nat_rpreflight,GroupRestoreChoice::Original,&nat_pre,Some(&nat_leaves),||Ok(41_000),30_000,3600)?;
  assert_eq!(restored_nat.origin,Some(RecycledGroupOrigin::Native));
  assert_eq!(restored_nat.member_count,1);

  // Purging old CS-own 2-member group (current + history together!) under its original Managed origin succeeds!
  let cs_prev=cs_obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
  assert_eq!(cs_prev.groups,1);
  assert_eq!(cs_prev.members,2);
  let cs_pre=build_preconditions_for_records(cs_obs.inventory().records(),"trash-root");
  let cs_approval=IrreversiblePurgeApproval::from_verified_preview(&cs_ctx,RecyclePurgeSelection::All,cs_prev,[0xd1;32])?;
  let purged_cs=purge_recycled_groups_with_permit(&mut journal,cs_obs,&cs_ctx,cs_approval,&cs_pre,None,||Ok(42_000),30_000,3600)?;
  assert_eq!(purged_cs.len(),1);
  assert_eq!(purged_cs[0].origin,Some(RecycledGroupOrigin::Managed));
  assert_eq!(purged_cs[0].member_count,2,"CS-own current + history must purge together");

  // 4. Native + Packing skips history & recycle (unlist logical ref only for qualified GC) vs CS-own + Packing.
  let packed_kind=MemberStorageKind::PackedVerified{catalog_scope:SCOPE,member_ref_digest:[0x9f;32]};
  let nat_packed=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory,h_on,4,3600,packed_kind)?;
  assert_eq!(nat_packed.packed_disposition,PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle);
  assert_eq!(nat_packed.packed_allows_history_or_recycle(),(false,false));
  assert!(!nat_packed.allows_ordinary_group_recycle());
  assert!(!nat_packed.second_tier_sqlite_lookup_active);
  // Only zero active refs + QualifiedPermanentDelete + reachability digest allows physical pack GC.
  let dropped_closure=PackedReferenceClosure::default();
  assert!(dropped_closure.authorize_physical_pack_gc(SCOPE,&qualified_perm(SCOPE),[0xef;32]).is_ok());

  let cs_packed=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory,h_on,4,3600,packed_kind)?;
  assert_eq!(cs_packed.packed_disposition,PackedManagementDisposition::ManagedReferences{history:true,recycle:true});
  assert_eq!(cs_packed.packed_allows_history_or_recycle(),(true,true));
  let retained_closure=PackedReferenceClosure{live_refs:0,history_refs:1,trash_refs:0,unknown_or_pending_refs:0,retained_generation_refs:0};
  assert!(retained_closure.authorize_physical_pack_gc(SCOPE,&qualified_perm(SCOPE),[0xef;32]).is_err());
  Ok(())
 }
}
