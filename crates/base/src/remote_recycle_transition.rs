//! Common metadata-only recycle route switch. This is preview/confirmation
//! identity, never provider mutation permission or a capability constructor.
//! Actual owner must independently qualify both route adapters and exact
//! persisted origin inventories, and atomically commit the resulting policy.
use anyhow::{ensure,Result};
use serde::{Serialize,Deserialize};
use crate::processor_policy::{Policy,ManagedWriteRecipe};
use crate::remote_history::{QualifiedHistoryGroup,GroupDeleteKind};
use crate::remote_recycle::{NativeRecyclePresence,RecycleGroupInventory,RecyclePurgeSelection,RecycleRoute,RecycleLimitation,RecycleOpEvidence,RecycleStatus,RecycleStrategy,RecycleViewOrigin,RecycledGroupOrigin};

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycleRouteTarget{Native,Managed,DisabledNative,DisabledManaged}
impl RecycleRouteTarget{
 pub fn setting(self)->(RecycleStrategy,bool){
  match self{Self::Native=>(RecycleStrategy::NativeProvider,true),Self::Managed=>(RecycleStrategy::MoveToOwnedTrash,true),
   Self::DisabledNative=>(RecycleStrategy::NativeProvider,false),Self::DisabledManaged=>(RecycleStrategy::MoveToOwnedTrash,false)}
 }
 fn origin(self)->RecycledGroupOrigin{match self{Self::Native|Self::DisabledNative=>RecycledGroupOrigin::Native,_=>RecycledGroupOrigin::Managed}}
 fn disabled(self)->bool{matches!(self,Self::DisabledNative|Self::DisabledManaged)}
}
/// Independent observation of this workspace's own historical origin. A
/// no-owned-receipt witness is NOT an empty provider account/trash census
/// and exposes no list/restore/purge availability by itself.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="observation",rename_all="snake_case",deny_unknown_fields)]
enum OriginSummary{
 Observed{view:RecycleViewOrigin,sequence:u64,groups:usize,members:usize,stored_bytes:Option<u64>,digest:String},
 NoCsOwnedReceipts,
 Unknown,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecycleTransitionOriginEvidence{scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin,readback:[u8;32],summary:OriginSummary}
impl RecycleTransitionOriginEvidence{
 /// Actual owner adapter only: the inventory represents this explicit
 /// origin's complete CS-owned scope, never the provider's system bin.
 pub fn observed(scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin,view:RecycleViewOrigin,inventory:&RecycleGroupInventory,readback:[u8;32])->Result<Self>{
  inventory.require_binding(scope,owner,origin)?;
  ensure!(readback!=[0;32]&&matches!((origin,view),
   (RecycledGroupOrigin::Native,RecycleViewOrigin::NativeScopedInventory|RecycleViewOrigin::OwnedNativeReceiptIndex)
   |(RecycledGroupOrigin::Managed,RecycleViewOrigin::ManagedScopedInventory)),"recycle origin readback/view differs");
  let preview=inventory.purge_preview(&RecyclePurgeSelection::All)?;
  Ok(Self{scope,owner,origin,readback,summary:OriginSummary::Observed{view,sequence:inventory.sequence(),groups:preview.groups,members:preview.members,stored_bytes:preview.stored_bytes,digest:preview.digest}})
 }
 /// Actual native owner and state adapter has proved no prior CS-owned
 /// receipt for this origin. This does not imply any provider-native data
 /// is absent. Unknown evidence must use unknown(), never this constructor.
 pub fn no_cs_owned_receipts(scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin,readback:[u8;32])->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32]&&readback!=[0;32],"origin absence evidence unqualified");
  Ok(Self{scope,owner,origin,readback,summary:OriginSummary::NoCsOwnedReceipts})
 }
 pub fn unknown(scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin)->Self{Self{scope,owner,origin,readback:[0;32],summary:OriginSummary::Unknown}}
 fn require(&self,scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin)->Result<()>{
  ensure!(scope!=[0;32]&&owner!=[0;32]&&self.scope==scope&&self.owner==owner&&self.origin==origin&&self.readback!=[0;32]&&!matches!(self.summary,OriginSummary::Unknown),"recycle origin unknown or scope differs");
  Ok(())
 }
 pub fn groups(&self)->Option<usize>{match &self.summary{OriginSummary::Observed{groups,..}=>Some(*groups),_=>None}}
 pub fn view(&self)->RecycleViewOrigin{match &self.summary{OriginSummary::Observed{view,..}=>*view,_=>RecycleViewOrigin::Unavailable}}
}
/// Exact immutable preview. Inventory digests and old/new FULL policy
/// digests invalidate a confirmation if any unrelated processor setting or
/// prior-origin observation changed. No raw provider locators.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecycleRouteTransitionPlan{
 scope:[u8;32],owner:[u8;32],old_digest:String,new_digest:String,revision:u64,
 old_strategy:RecycleStrategy,old_requested:Option<bool>,old_selected:RecycleStrategy,target:RecycleRouteTarget,
 old_qualification:[u8;32],new_qualification:[u8;32],pending_clear:[u8;32],
 native:RecycleTransitionOriginEvidence,managed:RecycleTransitionOriginEvidence,
 prior_native_presence:NativeRecyclePresence,prospective_native_presence:NativeRecyclePresence,
 explicit_permanent_scope:bool,
}
impl RecycleRouteTransitionPlan{
 pub fn target(&self)->RecycleRouteTarget{self.target}
 pub fn old_selected(&self)->RecycleStrategy{self.old_selected}
 pub fn old_digest(&self)->&str{&self.old_digest}
 pub fn new_digest(&self)->&str{&self.new_digest}
 pub fn scope(&self)->[u8;32]{self.scope}
 pub fn owner(&self)->[u8;32]{self.owner}
 pub fn native(&self)->&RecycleTransitionOriginEvidence{&self.native}
 pub fn managed(&self)->&RecycleTransitionOriginEvidence{&self.managed}
 pub fn explicit_permanent_scope(&self)->bool{self.explicit_permanent_scope}
 /// Separate prospective native warning when choosing CS-managed send
 /// despite present/unknown vendor recycle behavior. This warning never
 /// grants the independent permanent group route.
 pub fn native_warning_required(&self)->bool{self.target==RecycleRouteTarget::Managed&&self.prospective_native_presence!=NativeRecyclePresence::Absent}
 pub fn digest(&self)->Result<[u8;32]>{Ok(*blake3::hash(&serde_json::to_vec(&("CS/recycle-route-transition-preview/v1",self))?).as_bytes())}
 pub fn require_confirmed(&self,fresh:&Self,confirmation:[u8;32])->Result<()>{
  ensure!(confirmation!=[0;32]&&self==fresh,"recycle route preview differs or explicit confirmation absent");Ok(())
 }
}
fn qualified_on(status:&RecycleStatus,origin:RecycledGroupOrigin)->bool{
 let expected=match origin{RecycledGroupOrigin::Native=>(RecycleRoute::NativeRequired,RecycleStrategy::NativeProvider),RecycledGroupOrigin::Managed=>(RecycleRoute::ManagedEnabled,RecycleStrategy::MoveToOwnedTrash)};
 status.route==expected.0&&status.selected_strategy==Some(expected.1)&&status.effective_enabled==Some(true)&&status.limitation==RecycleLimitation::None
 &&[status.operations.send,status.operations.restore,status.operations.permanent_delete,status.operations.purge].into_iter().all(|x|x==RecycleOpEvidence::Qualified)
}
/// Only an actually qualified enabled old route can use this *switch*
/// planner. Initial selection (default/None without an active route) and
/// retained-off re-enrollment use their own authority transitions.
pub fn plan_recycle_route_transition(old:&Policy,target:RecycleRouteTarget,scope:[u8;32],owner:[u8;32],old_status:&RecycleStatus,new_status:&RecycleStatus,
 old_qualification:[u8;32],new_qualification:[u8;32],pending_clear:[u8;32],native:RecycleTransitionOriginEvidence,managed:RecycleTransitionOriginEvidence,
 permanent:Option<&QualifiedHistoryGroup>)->Result<(Policy,RecycleRouteTransitionPlan)>{
 ensure!(scope!=[0;32]&&owner!=[0;32]&&old_qualification!=[0;32]&&new_qualification!=[0;32]&&pending_clear!=[0;32],"recycle switch actual owner/capability/pending proof absent");
 native.require(scope,owner,RecycledGroupOrigin::Native)?;managed.require(scope,owner,RecycledGroupOrigin::Managed)?;
 ensure!(old_status.requested_strategy==old.recycle_strategy()&&old_status.requested==old.recycle_enabled(),"old recycle selected policy observation differs");
 let old_selected=old_status.selected_strategy.filter(|v|*v!=RecycleStrategy::ProviderDefault).ok_or_else(||anyhow::anyhow!("old effective recycle strategy missing"))?;
 let old_origin=match old_selected{RecycleStrategy::NativeProvider=>RecycledGroupOrigin::Native,RecycleStrategy::MoveToOwnedTrash=>RecycledGroupOrigin::Managed,_=>anyhow::bail!("old actual route unresolved")};
 ensure!(qualified_on(old_status,old_origin),"old actual recycle route not fully qualified");
 let(strategy,enabled)=target.setting();
 ensure!(!enabled||old_selected!=strategy,"recycle route switch must change selected route");
 ensure!(new_status.requested_strategy==strategy&&new_status.requested==Some(enabled),"prospective actual policy observation differs");
 if enabled{
  ensure!(permanent.is_none()&&qualified_on(new_status,target.origin()),"target actual recycle route not separately qualified");
 }else{
  let cap=permanent.ok_or_else(||anyhow::anyhow!("explicit permanent group capacity required"))?;
  cap.require(scope,GroupDeleteKind::Permanent)?;
  // A separately measured explicit CS-owned permanent route may be
  // previewed even with unknown provider-native behavior. This does NOT
  // alter native presence/status; owner commit must bind the exact explicit
  // future-permanent confirmation, not silently authorize from this plan.
  if target==RecycleRouteTarget::DisabledNative{
   ensure!(new_status.route==RecycleRoute::NativeDisabled&&new_status.selected_strategy==Some(strategy)
     &&new_status.effective_enabled==Some(false)&&new_status.limitation==RecycleLimitation::None,"actual native permanent bypass unqualified");
  }else{
   ensure!(new_status.route==RecycleRoute::ManagedOff&&new_status.selected_strategy==Some(strategy)&&new_status.effective_enabled==Some(false)&&new_status.limitation==RecycleLimitation::None
     ||new_status.native_presence==NativeRecyclePresence::Unknown&&new_status.route==RecycleRoute::PresenceUnknownHold,
     "actual owned permanent selected scope unqualified");
  }
 }
 let next=old.clone().with_recycle(Some(enabled),strategy,old.recycle_retention())?;
 let old_digest=ManagedWriteRecipe::policy_digest(old)?;let new_digest=ManagedWriteRecipe::policy_digest(&next)?;
 ensure!(old_digest!=new_digest&&next.revision()==old.revision(),"route switch must preserve content revision and change selected policy");
 Ok((next,RecycleRouteTransitionPlan{scope,owner,old_digest,new_digest,revision:old.revision(),old_strategy:old.recycle_strategy(),old_requested:old.recycle_enabled(),old_selected,target,
  old_qualification,new_qualification,pending_clear,native,managed,prior_native_presence:old_status.native_presence,prospective_native_presence:new_status.native_presence,explicit_permanent_scope:target.disabled()}))
}
#[cfg(test)]
mod tests{
 use super::*;
 use crate::allow_roots::Binding;
 use crate::processor_policy::Effective;
 use crate::remote_recycle::{RecycleAdvertisement,RecycleOperations,ScopedRecycleCapabilities,ScopedOwnedRecycleCapabilities,recycle_status_for_strategy,RecycleRetention};
 #[test]fn switch_preview_binds_independent_origins_policy_and_target() -> Result<()>{
  let scope=[1;32];let owner=[2;32];let ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let advertisement=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:ops};
  let actual=ScopedRecycleCapabilities{scope,native_presence:NativeRecyclePresence::Present,operations:ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let owned=ScopedOwnedRecycleCapabilities{scope,operations:ops};
  let policy=Policy::new(Binding::new("direct","fixture","fixture-root").map_err(|e|anyhow::anyhow!("fixture allow-roots binding: {e:?}"))?,Effective::default(),vec![])?.with_history(true,Some(3),Default::default())?
   .with_recycle(Some(true),RecycleStrategy::NativeProvider,RecycleRetention{days:Some(7),max_bytes:None})?.for_initial_direct_processor_catalog()?;
  let old=recycle_status_for_strategy(false,scope,advertisement,Some(actual),Some(owned),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::OwnedNativeReceiptIndex);
  let next=recycle_status_for_strategy(false,scope,advertisement,Some(actual),Some(owned),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
  let native=RecycleTransitionOriginEvidence::no_cs_owned_receipts(scope,owner,RecycledGroupOrigin::Native,[3;32])?;
  let inventory=RecycleGroupInventory::from_complete_observation(scope,owner,1,RecycledGroupOrigin::Managed,vec![],true)?;
  let managed=RecycleTransitionOriginEvidence::observed(scope,owner,RecycledGroupOrigin::Managed,RecycleViewOrigin::ManagedScopedInventory,&inventory,[4;32])?;
  let (result,preview)=plan_recycle_route_transition(&policy,RecycleRouteTarget::Managed,scope,owner,&old,&next,[5;32],[6;32],[7;32],native.clone(),managed.clone(),None)?;
  assert_eq!(result,policy.clone().with_recycle(Some(true),RecycleStrategy::MoveToOwnedTrash,policy.recycle_retention())?);
  assert_eq!(result.revision(),policy.revision());assert!(result.history_enabled());
  assert_eq!(preview.native().groups(),None);assert_eq!(preview.native().view(),RecycleViewOrigin::Unavailable);
  assert_eq!(preview.managed().groups(),Some(0));
  assert!(preview.require_confirmed(&preview,[0;32]).is_err());preview.require_confirmed(&preview,[8;32])?;
  let unknown=RecycleTransitionOriginEvidence::unknown(scope,owner,RecycledGroupOrigin::Native);
  assert!(plan_recycle_route_transition(&policy,RecycleRouteTarget::Managed,scope,owner,&old,&next,[5;32],[6;32],[7;32],unknown,managed.clone(),None).is_err());
  let unqualified=recycle_status_for_strategy(false,scope,advertisement,Some(actual),None,RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::Unavailable);
  assert!(plan_recycle_route_transition(&policy,RecycleRouteTarget::Managed,scope,owner,&old,&unqualified,[5;32],[6;32],[7;32],native.clone(),managed.clone(),None).is_err());
  let (_,changed)=plan_recycle_route_transition(&policy,RecycleRouteTarget::Managed,scope,owner,&old,&next,[5;32],[6;32],[9;32],native,managed,None)?;
  assert_ne!(preview.digest()?,changed.digest()?);assert!(preview.require_confirmed(&changed,[8;32]).is_err());Ok(())
 }
}
