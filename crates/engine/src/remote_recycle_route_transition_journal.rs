//! Durable metadata-only route switch receipt in the same workspace state.db.
//! The receipt is provenance, never a native/managed capability or policy
//! activation. No product caller may commit until real old/target adapters
//! and complete independent origin proof are available.
use super::*;
use cloudsync_base::remote_recycle_transition::{RecycleRouteTransitionPlan,RecycleRouteTarget};
const SWITCH_MODULE:&str="remote_recycle_route_transition";
const SWITCH_SQL:&str="CREATE TABLE remote_recycle_route_transition(scope TEXT NOT NULL,owner TEXT NOT NULL,generation INTEGER NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,PRIMARY KEY(scope,generation)) WITHOUT ROWID";
fn schema_present(conn:&Connection)->Result<bool>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[SWITCH_MODULE],|r|r.get(0)).optional()?;
 let sql:Option<String>=conn.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",[SWITCH_MODULE],|r|r.get(0)).optional()?;
 if version.is_none(){
  ensure!(sql.is_none()&&!conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name GLOB 'remote_recycle_route_transition*')",[],|r|r.get::<_,bool>(0))?,"orphan recycle switch receipt schema");return Ok(false)
 }
 ensure!(version==Some(1)&&sql.as_deref()==Some(SWITCH_SQL),"recycle switch receipt schema differs");Ok(true)
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecycleSwitchReceipt{
 plan:RecycleRouteTransitionPlan,old:ActiveManagementPolicyStamp,new:ActiveManagementPolicyStamp,confirmation:[u8;32],preview_binding:[u8;32],native_warning_confirmed:bool,
}
impl RecycleSwitchReceipt{
 pub(crate) fn scope(&self)->[u8;32]{self.plan.scope()}
 pub(crate) fn owner(&self)->[u8;32]{self.plan.owner()}
 pub(crate) fn target(&self)->RecycleRouteTarget{self.plan.target()}
 pub(crate) fn old_selected(&self)->cloudsync_base::remote_recycle::RecycleStrategy{self.plan.old_selected()}
 pub(crate) fn old(&self)->&ActiveManagementPolicyStamp{&self.old}
 pub(crate) fn new(&self)->&ActiveManagementPolicyStamp{&self.new}
 pub(crate) fn proof(&self)->Result<[u8;32]>{Ok(*blake3::hash(&serde_json::to_vec(&("CS/recycle-route-switch-receipt/v1",self))?).as_bytes())}
 fn validate(&self)->Result<()>{
  ensure!(self.confirmation!=[0;32]&&self.preview_binding==preview_binding(&self.plan,&self.old,&self.new)?
   &&self.native_warning_confirmed==self.plan.native_warning_required(),"recycle switch receipt confirmation differs");Ok(())
 }
}
pub(crate) fn preview_binding(plan:&RecycleRouteTransitionPlan,old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp)->Result<[u8;32]>{
 old.validate()?;new.validate()?;
 ensure!(plan.old_digest()==old.policy_digest&&plan.new_digest()==new.policy_digest
  &&old.control_generation.checked_add(1)==Some(new.control_generation)&&old.policy_revision==new.policy_revision&&old.split_revision==new.split_revision
  &&old.actual_config_owner_seal!=new.actual_config_owner_seal&&old.readiness==new.readiness,"recycle switch exact policy/root stamp differs");
 Ok(*blake3::hash(&serde_json::to_vec(&("CS/recycle-route-switch-owner-preview/v1",plan.digest()?,old,new))?).as_bytes())
}
fn require_owner_rows(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<()>{
 ensure!(scope!=[0;32]&&owner!=[0;32],"recycle switch owner scope absent");
 if schema_present(conn)?{
  let foreign:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_recycle_route_transition WHERE scope<>?1 OR owner<>?2)",params![hex(scope),hex(owner)],|r|r.get(0))?;
  ensure!(!foreign,"foreign recycle switch receipt owner");
 }
 Ok(())
}
/// Explicit switch preview is read-only and does not create schema. Root
/// set changes must be separately verified by actual owner, not by plan.
pub(crate) fn inspect_switch_preview(conn:&Connection,plan:&RecycleRouteTransitionPlan,old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp)->Result<[u8;32]>{
 require_owner_rows(conn,plan.scope(),plan.owner())?;
 crate::remote_delete_delay::require_remote_management_policy_transition_settled(conn,plan.scope(),plan.owner(),false)?;
 crate::workspace_policy_state::require_recycle_switch_policy_stamp(conn,old)?;
 preview_binding(plan,old,new)
}
/// Lazy metadata schema only once AFTER explicit confirmation. Policy, root
/// restamp and switch receipt must be committed together in the following
/// immediate transaction; an empty table never authorizes a route.
#[cfg(windows)]
pub(crate) fn initialize_after_confirm(conn:&mut Connection,preview:&RecycleRouteTransitionPlan,fresh:&RecycleRouteTransitionPlan,
 old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp,approval:&crate::owner_control_ipc::ConfirmedManagementPolicy)->Result<()>{
 verify_approval(conn,preview,fresh,old,new,approval)?;
 if !schema_present(conn)?{
  cloudsync_workspace_state::ensure_schema(conn,SWITCH_MODULE,1,|tx|{tx.execute_batch(SWITCH_SQL)?;Ok(())})?;
 }
 Ok(())
}
#[cfg(windows)]
fn verify_approval(conn:&Connection,preview:&RecycleRouteTransitionPlan,fresh:&RecycleRouteTransitionPlan,old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp,
 approval:&crate::owner_control_ipc::ConfirmedManagementPolicy)->Result<RecycleSwitchReceipt>{
 preview.require_confirmed(fresh,approval.nonce())?;
 let binding=inspect_switch_preview(conn,fresh,old,new)?;
 ensure!(approval.change()==(crate::owner_control_ipc::ManagementPolicyChange::SwitchRecycleRoute{target:fresh.target()})
  &&approval.probe_proof().is_none()&&approval.binding()==binding&&approval.native_warning_confirmed()==fresh.native_warning_required(),"recycle actual owner preview confirmation differs");
 let receipt=RecycleSwitchReceipt{plan:fresh.clone(),old:old.clone(),new:new.clone(),confirmation:approval.nonce(),preview_binding:binding,native_warning_confirmed:approval.native_warning_confirmed()};
 receipt.validate()?;Ok(receipt)
}
/// Prepared metadata transaction, not a dispatch permission. The exact same
/// immediate SQLite transaction is borrowed through current policy CAS and
/// owned root disposition/restamp. Native/managed adapters are not called.
#[cfg(windows)]
pub(crate) struct PreparedSwitchReceipt<'a,'conn>{tx:&'a rusqlite::Transaction<'conn>,receipt:RecycleSwitchReceipt}
#[cfg(windows)]
pub(crate) fn prepare_in_tx<'a,'conn>(tx:&'a rusqlite::Transaction<'conn>,preview:&RecycleRouteTransitionPlan,fresh:&RecycleRouteTransitionPlan,old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp,
 approval:&crate::owner_control_ipc::ConfirmedManagementPolicy)->Result<PreparedSwitchReceipt<'a,'conn>>{
 ensure!(schema_present(tx)?,"recycle switch receipt schema absent");
 let receipt=verify_approval(tx,preview,fresh,old,new,approval)?;
 Ok(PreparedSwitchReceipt{tx,receipt})
}
#[cfg(windows)]
impl PreparedSwitchReceipt<'_,'_>{
 /// Called only from future qualified policy/root CAS wrapper. Receipt
 /// existence alone is not a capability; actual current root dispositions
 /// and route adapter must also independently qualify before dispatch.
 /// Consumes one exact same-transaction switch receipt plus independently
 /// observed existing root set. Neither receipt nor root restamp can be
 /// committed through this API separately.
 pub(crate) fn finish_with_root_restamp(self,roots:&super::VerifiedRecycleSwitchRoots<'_>,
  writer:&cloudsync_store::remote_store::StorageLock)->Result<RecycleSwitchReceipt>{
  writer.verify()?;
  let tx=self.tx;
  let receipt=self.record_after_policy_cas()?;
  super::restamp_recycle_switch_roots_in_tx(tx,&receipt,roots)?;
  writer.verify()?;Ok(receipt)
 }
 fn record_after_policy_cas(self)->Result<RecycleSwitchReceipt>{
  let Self{tx,receipt}=self;
  let policy=crate::workspace_policy_state::require_recycle_switch_policy_stamp(tx,receipt.new())?;
  let(strategy,enabled)=receipt.target().setting();
  ensure!(policy.policy.recycle_strategy()==strategy&&policy.policy.recycle_enabled()==Some(enabled),"recycle switch resulting target differs");
  require_owner_rows(tx,receipt.scope(),receipt.owner())?;
  let(raw,b3)=canonical(&receipt)?;
  ensure!(tx.execute("INSERT INTO remote_recycle_route_transition(scope,owner,generation,raw,b3) VALUES(?1,?2,?3,?4,?5)",
   params![hex(receipt.scope()),hex(receipt.owner()),receipt.new.control_generation,raw,b3])?==1,"recycle switch receipt insert failed");
  let readback=load_exact_receipt(tx,receipt.scope(),receipt.owner(),receipt.new.control_generation,receipt.proof()?)?;
  ensure!(readback==receipt,"recycle switch exact receipt readback differs");Ok(receipt)
 }
}
/// Noncreating provenance lookup; no current provider membership or native
/// operation qualification can be inferred from an older receipt.
pub(crate) fn load_exact_receipt(conn:&Connection,scope:[u8;32],owner:[u8;32],generation:u64,expected:[u8;32])->Result<RecycleSwitchReceipt>{
 require_owner_rows(conn,scope,owner)?;ensure!(schema_present(conn)?&&expected!=[0;32],"recycle switch provenance absent");
 let(raw,b3):(Vec<u8>,String)=conn.query_row("SELECT raw,b3 FROM remote_recycle_route_transition WHERE scope=?1 AND owner=?2 AND generation=?3",
  params![hex(scope),hex(owner),generation],|r|Ok((r.get(0)?,r.get(1)?)))?;
 let receipt:RecycleSwitchReceipt=decode(&raw,&b3)?;receipt.validate()?;
 ensure!(receipt.scope()==scope&&receipt.owner()==owner&&receipt.new.control_generation==generation&&receipt.proof()?==expected,"recycle switch provenance differs");Ok(receipt)
}
