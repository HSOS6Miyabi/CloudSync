//! Common recycle capability policy. Native recycle is never emulated by
//! copying user payloads or exposing a CS-managed directory as provider trash.
//! UI availability is evidence, not mutation authorization.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};

/// Canonical stateless owner inventory cursor. The digest must be checked
/// by the actual inventory owner; offset alone never grants selection.
pub fn inventory_cursor_parts(s:&str)->Result<(u64,&str)>{
 let (offset,digest)=s.split_once(':').context("invalid inventory page cursor")?;
 let lower=|v:&str,n|v.len()==n&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
 ensure!(lower(offset,16)&&lower(digest,64),"invalid inventory page cursor");
 Ok((u64::from_str_radix(offset,16)?,digest))
}
pub fn inventory_cursor(offset:u64,digest:&str)->Result<String>{
 let cursor=format!("{offset:016x}:{digest}");
 inventory_cursor_parts(&cursor)?;Ok(cursor)
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum NativeRecyclePresence{Present,Absent,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycleOpEvidence{Qualified,Advertised,Unsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecycleOperations{
 pub send:RecycleOpEvidence,pub list:RecycleOpEvidence,pub preview:RecycleOpEvidence,
 pub restore:RecycleOpEvidence,pub permanent_delete:RecycleOpEvidence,pub purge:RecycleOpEvidence,
}
impl RecycleOperations{
 pub const fn all(value:RecycleOpEvidence)->Self{Self{send:value,list:value,preview:value,restore:value,permanent_delete:value,purge:value}}
 /// Clear is always a scoped collection of exact per-member irreversible
 /// operations. An account-wide emptyTrash endpoint is not this capability.
 pub fn can_purge_scope(self,census_complete:bool,view:RecycleViewOrigin)->bool{
  let scoped_view=match view{
   RecycleViewOrigin::OwnedNativeReceiptIndex=>true,
   RecycleViewOrigin::NativeScopedInventory|RecycleViewOrigin::ManagedScopedInventory=>self.list==RecycleOpEvidence::Qualified,
   RecycleViewOrigin::Unavailable=>false,
  };
  census_complete&&scoped_view&&self.permanent_delete==RecycleOpEvidence::Qualified&&self.purge==RecycleOpEvidence::Qualified
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub struct RecycleAdvertisement{pub native_presence:NativeRecyclePresence,pub operations:RecycleOperations}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycleViewOrigin{
 Unavailable,
 /// Provider actually enumerates the qualified selected workspace tree.
 NativeScopedInventory,
 /// Metadata-only CS index of exact provider native delete receipts. This
 /// does not claim complete visibility of the provider's system recycle bin.
 OwnedNativeReceiptIndex,
 /// Positive CS-owned remote trash inventory; never called provider native.
 ManagedScopedInventory,
}
/// A narrowly observed native member, NOT a complete scoped census, logical
/// group receipt, provider permission, or mutation grant. A host may display
/// this only alongside its own independently admitted prior membership.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct UnqualifiedNativeTrashMember{
 pub root_id:String,
 /// Stable provider-ID chain from the selected root (inclusive) to the
 /// observed trashed member. Names are display metadata, never identity.
 pub chain:Vec<NativeTrashPathSegment>,
 /// First ancestor whose native trash state is direct, not inherited.
 pub first_explicit_trash_id:Option<String>,
 pub observation:NativeDeletionObservation,
 pub stored_bytes:Option<u64>,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct NativeTrashPathSegment{
 pub object_id:String,pub object_version:String,pub display_name:String,
 pub directory:bool,pub deleted_or_trashed:bool,pub explicitly_trashed:Option<bool>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum NativeDeletionObservation{
 /// Provider positively reported trashed state, including inheritance.
 ProviderTrash,
 /// Graph deleted facet only: not proof of a currently restorable member.
 DeletedFacetOnly,
}
pub const RECYCLE_ROOT:&str=".cloudsync-trash";
pub const DEFAULT_RECYCLE_DELETE_DELAY_SECONDS:u32=4;
pub const MAX_RECYCLE_DELETE_DELAY_SECONDS:u32=300;
pub fn recycle_delete_delay_ms(seconds:u32)->Result<u64>{
 ensure!((1..=MAX_RECYCLE_DELETE_DELAY_SECONDS).contains(&seconds),"recycle delete delay positive seconds out of range");Ok(u64::from(seconds)*1000)
}

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycleStrategy{#[default] ProviderDefault,NativeProvider,MoveToOwnedTrash}
impl RecycleStrategy{pub fn is_default(&self)->bool{*self==Self::ProviderDefault}}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecycleRetention{
 #[serde(default,skip_serializing_if="Option::is_none")]pub days:Option<u32>,
 #[serde(default,skip_serializing_if="Option::is_none")]pub max_bytes:Option<u64>,
}
impl RecycleRetention{
 pub fn is_empty(&self)->bool{self.days.is_none()&&self.max_bytes.is_none()}
 pub fn validate(&self)->Result<()>{ensure!(self.days!=Some(0)&&self.max_bytes!=Some(0),"recycle retention limits must be positive");Ok(())}
}
/// Actual per-workspace capability, separately qualified from advertised
/// provider protocol. A static advertisement may not itself prove an action.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedRecycleCapabilities{
 pub scope:[u8;32],pub native_presence:NativeRecyclePresence,pub operations:RecycleOperations,
 pub native_permanent_bypass:RecycleOpEvidence,
}
/// Independent actual qualification of CS-owned trash operations. A
/// native provider can expose both routes; native protocol advertisement
/// does not establish owned-namespace move/restore/permanent-delete.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedOwnedRecycleCapabilities{pub scope:[u8;32],pub operations:RecycleOperations}
impl ScopedOwnedRecycleCapabilities{
 pub fn fully_qualified(&self,scope:[u8;32])->bool{
  self.scope==scope&&scope!=[0;32]&&[self.operations.send,self.operations.list,self.operations.restore,self.operations.permanent_delete,self.operations.purge].into_iter().all(|v|v==RecycleOpEvidence::Qualified)
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycleRoute{
 NativeRequired,NativeDisabled,ManagedOff,ManagedQualificationHold,ManagedEnabled,PresenceUnknownHold,ResticQualificationHold,ScopeUnknownHold
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycleLimitation{None,ScopeUnknown,CapabilityUnknown,NativeCannotDisable,OperationUnqualified,ResticSnapshots}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecycleStatus{
 pub route:RecycleRoute,pub requested:Option<bool>,pub effective_enabled:Option<bool>,
 pub native_presence:NativeRecyclePresence,pub operations:RecycleOperations,pub view:RecycleViewOrigin,
 pub strategy_locked_native:bool,pub can_toggle_on:bool,pub can_toggle_off:bool,pub limitation:RecycleLimitation,
 pub requested_strategy:RecycleStrategy,pub selected_strategy:Option<RecycleStrategy>,pub can_select_native:bool,pub can_select_managed:bool,
 pub native_operations:RecycleOperations,pub managed_operations:RecycleOperations,
}
/// Legacy default projection (no explicit strategy): useful during rollout,
/// never infers owned qualification on a provider that reports native.
pub fn recycle_status(restic_family:bool,scope:[u8;32],native:RecycleAdvertisement,actual:Option<ScopedRecycleCapabilities>,requested:Option<bool>,view:RecycleViewOrigin)->RecycleStatus{
 let owned=actual.filter(|a|a.native_presence==NativeRecyclePresence::Absent).map(|a|ScopedOwnedRecycleCapabilities{scope:a.scope,operations:a.operations});
 recycle_status_for_strategy(restic_family,scope,native,actual,owned,RecycleStrategy::ProviderDefault,requested,view)
}
/// Default native when present, managed OFF when absent. Explicit self-managed
/// route does not fall back to native on failure or vice versa. Existing items
/// retain their own origin, even when the new-item route changes.
pub fn recycle_status_for_strategy(restic_family:bool,scope:[u8;32],native:RecycleAdvertisement,
 actual:Option<ScopedRecycleCapabilities>,owned:Option<ScopedOwnedRecycleCapabilities>,strategy:RecycleStrategy,requested:Option<bool>,view:RecycleViewOrigin)->RecycleStatus{
 use NativeRecyclePresence::{Present,Absent,Unknown};
 use RecycleOpEvidence::{Qualified,Unsupported};
 use RecycleStrategy::{ProviderDefault,NativeProvider,MoveToOwnedTrash};
 let actual=actual.filter(|a|scope!=[0;32]&&a.scope==scope&&a.native_presence==native.native_presence);
 let owned=owned.filter(|a|scope!=[0;32]&&a.scope==scope);
 let down=|v|if v==Qualified{RecycleOpEvidence::Advertised}else{v};
 let n=native.operations;
 let native_ops=if native.native_presence==Present{actual.map(|a|a.operations).unwrap_or(RecycleOperations{send:down(n.send),list:down(n.list),preview:down(n.preview),restore:down(n.restore),permanent_delete:down(n.permanent_delete),purge:down(n.purge)})}else{RecycleOperations::all(if native.native_presence==Absent{Unsupported}else{RecycleOpEvidence::Unknown})};
 let managed_ops=owned.map(|a|a.operations).unwrap_or(RecycleOperations::all(RecycleOpEvidence::Unknown));
 let native_qualified=!restic_family&&native.native_presence==Present&&actual.is_some()&&native_ops.send==Qualified;
 let managed_qualified=!restic_family&&native.native_presence!=Unknown&&owned.is_some_and(|a|a.fully_qualified(scope));
 let selected=if restic_family||native.native_presence==Unknown{None}else{match strategy{
  ProviderDefault=>Some(if native.native_presence==Present{NativeProvider}else{MoveToOwnedTrash}),
  NativeProvider if native.native_presence==Present=>Some(NativeProvider),
  MoveToOwnedTrash=>Some(MoveToOwnedTrash),_=>None}};
 // View describes an independently qualified observation of old items, not
 // the current selected route. A receipt-only native view is explicitly such.
 let verified_view=if restic_family{RecycleViewOrigin::Unavailable}else{match view{
  RecycleViewOrigin::NativeScopedInventory if actual.is_some()&&native.native_presence==Present&&native_ops.list==Qualified=>view,
  RecycleViewOrigin::OwnedNativeReceiptIndex if actual.is_some()&&native.native_presence==Present=>view,
  RecycleViewOrigin::ManagedScopedInventory if owned.is_some()&&managed_ops.list==Qualified=>view,
  _=>RecycleViewOrigin::Unavailable}};
 let bypass=actual.is_some_and(|a|a.native_permanent_bypass==Qualified);
 let mut ops=RecycleOperations::all(RecycleOpEvidence::Unknown);
 let (route,effective,limitation,can_toggle_on,can_toggle_off)=if restic_family{
  (RecycleRoute::ResticQualificationHold,Some(false),RecycleLimitation::ResticSnapshots,false,false)
 }else{match selected{
  Some(NativeProvider)=>{ops=native_ops;
   if requested==Some(false)&&bypass{ops.send=Unsupported;(RecycleRoute::NativeDisabled,Some(false),RecycleLimitation::None,native_qualified,true)}
   // The native route/default is a policy selection, not a positively
   // operating workspace capability. An advertisement-only owner must not
   // look enabled in the UI or be treated as actual effective state.
   else if requested==Some(false){(RecycleRoute::NativeRequired,native_qualified.then_some(true),RecycleLimitation::NativeCannotDisable,native_qualified,false)}
   else{(RecycleRoute::NativeRequired,native_qualified.then_some(true),if native_qualified{RecycleLimitation::None}else{RecycleLimitation::OperationUnqualified},native_qualified,bypass)}},
  Some(MoveToOwnedTrash)=>{ops=managed_ops;
   if requested!=Some(true){ops.send=Unsupported;
    if native.native_presence==Present&&!bypass{(RecycleRoute::ManagedQualificationHold,None,RecycleLimitation::NativeCannotDisable,managed_qualified,false)}
    else{(RecycleRoute::ManagedOff,Some(false),RecycleLimitation::None,managed_qualified,true)}}
   else if managed_qualified{(RecycleRoute::ManagedEnabled,Some(true),RecycleLimitation::None,true,true)}
   else{(RecycleRoute::ManagedQualificationHold,Some(false),if owned.is_none(){RecycleLimitation::ScopeUnknown}else{RecycleLimitation::OperationUnqualified},false,true)}},
  _=>(RecycleRoute::PresenceUnknownHold,None,RecycleLimitation::CapabilityUnknown,false,false)
 }};
 RecycleStatus{route,requested,effective_enabled:effective,native_presence:native.native_presence,operations:ops,view:verified_view,
  strategy_locked_native:false,can_toggle_on,can_toggle_off,limitation,requested_strategy:strategy,selected_strategy:selected,
  can_select_native:native_qualified,can_select_managed:managed_qualified,native_operations:native_ops,managed_operations:managed_ops}
}
/// Catalog-level policy for a confirmed packed member, never an entire pack.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum PackedManagementDisposition{UnlistOnlyNoHistoryOrRecycle,ManagedReferences{history:bool,recycle:bool},Hold}
pub fn packed_management_disposition(history:&crate::remote_history::HistoryStatus,recycle:&RecycleStatus)->PackedManagementDisposition{
 use PackedManagementDisposition::*;use RecycleStrategy::*;
 match recycle.selected_strategy{
  Some(NativeProvider)=>UnlistOnlyNoHistoryOrRecycle,
  Some(MoveToOwnedTrash) if matches!(recycle.route,RecycleRoute::ManagedEnabled|RecycleRoute::ManagedOff)&&(!history.requested||history.enabled)=>ManagedReferences{history:history.enabled,recycle:recycle.effective_enabled==Some(true)},
  _=>Hold
 }
}
/// Shared fallback trash group naming. This type is URI/path layout only;
/// actual typed member/ownership receipt remains the group journal authority.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum RecycleMemberKind{Current,History}
pub fn recycle_group_member_path(group:&str,kind:RecycleMemberKind,relative:&str)->Result<String>{
 ensure!(group.len()==32&&group.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),"invalid recycle group operation ID");
 use wps365_sdk::model::{valid_path,has_reserved_dot_segment};
 let(relative,domain)=match kind{
  RecycleMemberKind::Current=>(relative,"current"),
  RecycleMemberKind::History=>(relative.strip_prefix(crate::remote_history::HISTORY_ROOT).and_then(|p|p.strip_prefix('/')).ok_or_else(||anyhow::anyhow!("not exact history namespace"))?,"history"),
 };
 ensure!(valid_path(relative)&&!has_reserved_dot_segment(relative)&&relative.split('/').all(|s|s.encode_utf16().count()<=255),"invalid recycle member path");
 let path=format!("{RECYCLE_ROOT}/{group}/{domain}/{relative}");ensure!(valid_path(&path),"recycle destination too long");Ok(path)
}
/// Common local reuse optimization: caller holds exact workspace identity
/// and a verified *logical* desired byte proof, not a provider wire hash.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub struct LocalRestoreExpectation{
 pub scope:[u8;32],pub relative:String,pub expected_bytes:u64,pub expected_blake3:[u8;32],
}
impl LocalRestoreExpectation{
 pub fn validate(&self)->Result<()>{
  ensure!(self.scope!=[0;32]&&self.expected_blake3!=[0;32]&&wps365_sdk::model::valid_path(&self.relative)&&!wps365_sdk::model::has_reserved_dot_segment(&self.relative),"invalid local restore expectation");
  Ok(())
 }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum LocalRestoreOutcome{
 /// Native same-inode, no-copy restoration with exact post-readback proof.
 Restored{scope:[u8;32],relative:String,native_id:String,bytes:u64,blake3:[u8;32]},
 /// Positive no-effect: candidate absent/unqualified or no move dispatched;
 /// ordinary provider download/publication may proceed.
 NoEffect,
 /// Mutation dispatched but final location/identity/bytes unconfirmed.
 /// Reconcile actual filesystem first, never blind fallback overwrite.
 Uncertain,
}
impl LocalRestoreOutcome{
 pub fn verify_restored(&self,expected:&LocalRestoreExpectation)->Result<bool>{
  expected.validate()?;
  match self{
   Self::Restored{scope,relative,native_id,bytes,blake3}=>{
    ensure!(*scope==expected.scope&&relative==&expected.relative&&!native_id.is_empty()&&*bytes==expected.expected_bytes&&*blake3==expected.expected_blake3,"local restore receipt differs");
    Ok(true)
   }
   Self::NoEffect=>Ok(false),
   Self::Uncertain=>anyhow::bail!("local restore outcome unknown; do not replay or overwrite"),
  }
 }
}
pub trait LocalRestoreHook{
 /// Adapter obtains actual OS recycle object and destination from verified
 /// owner; caller cannot supply arbitrary recycle source path.
 fn try_restore(&self,expected:&LocalRestoreExpectation)->Result<LocalRestoreOutcome>;
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn native_advertisement_never_reports_effective_enable_or_scoped_actions(){
  let scope=[7;32];
  // Even a mistakenly elevated *static* descriptor cannot be a scoped proof.
  let native=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
  let foreign=ScopedRecycleCapabilities{scope:[8;32],native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Qualified),native_permanent_bypass:RecycleOpEvidence::Qualified};
  for actual in [None,Some(foreign)]{for requested in [None,Some(false),Some(true)]{
   let s=recycle_status_for_strategy(false,scope,native,actual,None,RecycleStrategy::ProviderDefault,requested,RecycleViewOrigin::NativeScopedInventory);
   assert_eq!(s.route,RecycleRoute::NativeRequired);assert_eq!(s.selected_strategy,Some(RecycleStrategy::NativeProvider));
   assert_eq!(s.effective_enabled,None);assert_eq!(s.view,RecycleViewOrigin::Unavailable);
   assert!(!s.can_toggle_on&&!s.can_toggle_off&&!s.can_select_native&&!s.can_select_managed);
   assert_eq!(s.operations.send,RecycleOpEvidence::Advertised);
   assert!(!s.native_operations.can_purge_scope(true,s.view));
  }}
  let actual=ScopedRecycleCapabilities{scope,..foreign};
  let s=recycle_status_for_strategy(false,scope,native,Some(actual),None,RecycleStrategy::ProviderDefault,Some(true),RecycleViewOrigin::NativeScopedInventory);
  assert_eq!(s.effective_enabled,Some(true));assert!(s.can_select_native);assert_eq!(s.view,RecycleViewOrigin::NativeScopedInventory);
  assert!(s.native_operations.can_purge_scope(true,s.view));
 }
 #[test]fn native_required_unless_explicit_qualified_permanent_bypass(){
  let scope=[7;32];let mut ops=RecycleOperations::all(RecycleOpEvidence::Qualified);ops.restore=RecycleOpEvidence::Unsupported;
  let native=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Advertised)};
  let mut cap=ScopedRecycleCapabilities{scope,native_presence:NativeRecyclePresence::Present,operations:ops,native_permanent_bypass:RecycleOpEvidence::Unsupported};
  let status=recycle_status(false,scope,native,Some(cap),None,RecycleViewOrigin::OwnedNativeReceiptIndex);
  assert_eq!(status.route,RecycleRoute::NativeRequired);assert_eq!(status.operations.restore,RecycleOpEvidence::Unsupported);
  assert_eq!(status.view,RecycleViewOrigin::OwnedNativeReceiptIndex);
  let off=recycle_status(false,scope,native,Some(cap),Some(false),RecycleViewOrigin::OwnedNativeReceiptIndex);
  assert_eq!(off.limitation,RecycleLimitation::NativeCannotDisable);assert_eq!(off.effective_enabled,Some(true));
  cap.native_permanent_bypass=RecycleOpEvidence::Qualified;
  let off=recycle_status(false,scope,native,Some(cap),Some(false),RecycleViewOrigin::OwnedNativeReceiptIndex);
  assert_eq!(off.route,RecycleRoute::NativeDisabled);assert_eq!(off.effective_enabled,Some(false));assert_eq!(off.view,RecycleViewOrigin::OwnedNativeReceiptIndex);
 }
 #[test]fn managed_off_preserves_existing_inventory_and_actual_scope_controls(){
  let scope=[7;32];let native=RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)};
  let ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let cap=ScopedRecycleCapabilities{scope,native_presence:NativeRecyclePresence::Absent,operations:ops,native_permanent_bypass:RecycleOpEvidence::Unsupported};
  let status=recycle_status(false,scope,native,Some(cap),None,RecycleViewOrigin::ManagedScopedInventory);
  assert_eq!(status.route,RecycleRoute::ManagedOff);assert_eq!(status.operations.send,RecycleOpEvidence::Unsupported);assert_eq!(status.operations.restore,RecycleOpEvidence::Qualified);
  assert!(status.operations.can_purge_scope(true,status.view));
  assert_eq!(recycle_status(false,scope,native,Some(cap),Some(true),RecycleViewOrigin::ManagedScopedInventory).route,RecycleRoute::ManagedEnabled);
  assert_eq!(recycle_status(false,[8;32],native,Some(cap),Some(true),RecycleViewOrigin::ManagedScopedInventory).route,RecycleRoute::ManagedQualificationHold);
  assert_eq!(recycle_status(true,scope,native,Some(cap),Some(true),RecycleViewOrigin::ManagedScopedInventory).route,RecycleRoute::ResticQualificationHold);
 }
 #[test]fn local_restore_unknown_and_wrong_scope_do_not_fallback()->Result<()>{
  let expected=LocalRestoreExpectation{scope:[1;32],relative:"file.txt".into(),expected_bytes:3,expected_blake3:[2;32]};
  assert!(!LocalRestoreOutcome::NoEffect.verify_restored(&expected)?);
  assert!(LocalRestoreOutcome::Uncertain.verify_restored(&expected).is_err());
  let wrong=LocalRestoreOutcome::Restored{scope:[3;32],relative:"file.txt".into(),native_id:"native".into(),bytes:3,blake3:[2;32]};
  assert!(wrong.verify_restored(&expected).is_err());Ok(())
 }
}

/// Only the actual CS-owned history+trash combination owns the second
/// reappearance window. Native providers always use first-layer delay only.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecentReactivationStatus{Active,NotApplicableNative,NotApplicableDisabled,Unqualified}
pub fn recent_reactivation_status(history:&crate::remote_history::HistoryStatus,recycle:&RecycleStatus)->RecentReactivationStatus{
 use RecentReactivationStatus::*;
 if recycle.selected_strategy==Some(RecycleStrategy::NativeProvider){return NotApplicableNative}
 if !history.requested||recycle.requested==Some(false)||recycle.route==RecycleRoute::ManagedOff{return NotApplicableDisabled}
 if history.enabled&&recycle.route==RecycleRoute::ManagedEnabled&&recycle.effective_enabled==Some(true)&&recycle.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)&&recycle.operations.send==RecycleOpEvidence::Qualified&&recycle.operations.restore==RecycleOpEvidence::Qualified{return Active}
 Unqualified
}


#[cfg(test)]
mod selectable_route_tests{
 use super::*;
 #[test]fn native_default_explicit_owned_and_packed_exclusion(){
  let scope=[9;32];let ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let native=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:ops};
  let cap=ScopedRecycleCapabilities{scope,native_presence:NativeRecyclePresence::Present,operations:ops,native_permanent_bypass:RecycleOpEvidence::Unsupported};
  let own=ScopedOwnedRecycleCapabilities{scope,operations:ops};
  let default=recycle_status_for_strategy(false,scope,native,Some(cap),Some(own),RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::OwnedNativeReceiptIndex);
  assert_eq!(default.selected_strategy,Some(RecycleStrategy::NativeProvider));assert!(default.can_select_managed);
  let cs=recycle_status_for_strategy(false,scope,native,Some(cap),Some(own),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::OwnedNativeReceiptIndex);
  assert_eq!(cs.route,RecycleRoute::ManagedEnabled);assert_eq!(cs.view,RecycleViewOrigin::OwnedNativeReceiptIndex);
  let no_proof=recycle_status_for_strategy(false,scope,native,Some(cap),None,RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::OwnedNativeReceiptIndex);
  assert_eq!(no_proof.route,RecycleRoute::ManagedQualificationHold);
  use crate::remote_history::{HistoryStatus,ProviderHistory,MoveEvidence,HistoryAvailability,HistoryStrategy};
  let h=HistoryStatus{native_history:ProviderHistory::Unsupported,native_move:MoveEvidence::Qualified,availability:HistoryAvailability::Optional,requested:true,enabled:true,max_versions:Some(3),history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required:false};
  assert_eq!(packed_management_disposition(&h,&default),PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle);
  assert_eq!(recent_reactivation_status(&h,&default),RecentReactivationStatus::NotApplicableNative);
  assert_eq!(packed_management_disposition(&h,&cs),PackedManagementDisposition::ManagedReferences{history:true,recycle:true});
  assert_eq!(recent_reactivation_status(&h,&cs),RecentReactivationStatus::Active);
  assert_eq!(packed_management_disposition(&h,&no_proof),PackedManagementDisposition::Hold);
 }
}

/// One recycle group always retains its actual dispatch origin. This is
/// independent of current route selection and is not a provider bin listing.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RecycledGroupOrigin{Native,Managed}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecycledGroupRecord{
 pub group_op:String,pub origin:RecycledGroupOrigin,pub confirmed_unix_ms:u64,
 pub plan:crate::remote_history::HistoryDeleteGroup,pub receipts:Vec<crate::remote_history::HistoryGroupReceipt>,
}
impl RecycledGroupRecord{
 pub fn stored_summary(&self)->Result<(usize,Option<u64>)>{
  let count=self.plan.members.len();let mut total=Some(0u64);
  for m in &self.plan.members{let size=match m{crate::remote_history::HistoryGroupMember::Current(v)=>v.stored_bytes,crate::remote_history::HistoryGroupMember::Archived(v)=>v.stored_bytes};total=total.zip(size).and_then(|(a,b)|a.checked_add(b));}
  Ok((count,total))
 }
 fn validate(&self,scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin)->Result<()>{
  use crate::remote_history::{GroupDeleteKind,HistoryGroupMember,HistoryGroupAction,HistoryGroupLocation};
  ensure!(self.group_op.len()==32&&self.group_op.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&self.origin==origin&&self.confirmed_unix_ms<=i64::MAX as u64
   &&self.plan.scope==scope&&self.plan.owner==owner&&self.plan.kind==GroupDeleteKind::Recycle&&self.plan.logical_id!=[0;32]
   &&self.receipts.len()==self.plan.members.len()&&!self.receipts.is_empty(),"recycle group authority or member count differs");
  ensure!(matches!(self.plan.members.last(),Some(HistoryGroupMember::Current(v)) if v.logical_id==self.plan.logical_id),"recycle current identity differs");
  let mut source=std::collections::BTreeSet::new();let mut locations=std::collections::BTreeSet::new();let mut objects=std::collections::BTreeSet::new();
  for(i,(m,r))in self.plan.members.iter().zip(&self.receipts).enumerate(){
   ensure!(source.insert(m.object_id())&&match m{HistoryGroupMember::Archived(v)=>i+1<self.plan.members.len()&&v.logical_id==self.plan.logical_id,HistoryGroupMember::Current(v)=>i+1==self.plan.members.len()&&v.logical_id==self.plan.logical_id},"recycle logical group member differs");
   r.validate(HistoryGroupAction::Recycle,m.object_id(),m.object_version(),m)?;
   let(location,id,version)=match &r.location{HistoryGroupLocation::Recycled{locator,object_id,object_version}=>(locator,object_id,object_version),_=>anyhow::bail!("exact recycle receipt absent")};
   ensure!(locations.insert(location)&&objects.insert(id),"duplicate/aliased recycled member");
  }
  Ok(())
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case",tag="selection")]
pub enum RecyclePurgeSelection{All,Group{group_op:String}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecyclePurgePreview{pub groups:usize,pub members:usize,pub stored_bytes:Option<u64>,pub digest:String}
pub struct RecycleGroupInventory{scope:[u8;32],owner:[u8;32],sequence:u64,origin:RecycledGroupOrigin,records:Vec<RecycledGroupRecord>}
impl RecycleGroupInventory{
 /// Actual retained heap extent: nested vectors and every owned string;
 /// spare capacities must count even when the visible page is very small.
 pub fn retained_metadata_extent(&self)->(usize,usize){
  use crate::remote_history::{HistoryGroupLocation,HistoryGroupMember,HistoryGroupReceipt};
  let mut total=self.records.capacity().saturating_mul(std::mem::size_of::<RecycledGroupRecord>());
  for r in &self.records{
   total=total.saturating_add(r.group_op.capacity())
       .saturating_add(r.plan.members.capacity().saturating_mul(std::mem::size_of::<HistoryGroupMember>()))
       .saturating_add(r.receipts.capacity().saturating_mul(std::mem::size_of::<HistoryGroupReceipt>()));
   for m in &r.plan.members{
    match m{
     HistoryGroupMember::Current(v)=>for x in [&v.relative,&v.object_id,&v.object_version]{total=total.saturating_add(x.capacity());},
     HistoryGroupMember::Archived(v)=>for x in [&v.original_relative,&v.archive_relative,&v.object_id,&v.object_version]{total=total.saturating_add(x.capacity());},
    }
   }
   for r in &r.receipts{
    for x in [&r.source_id,&r.source_version]{total=total.saturating_add(x.capacity());}
    match &r.location{
     HistoryGroupLocation::Recycled{locator,object_id,object_version}=>for x in [locator,object_id,object_version]{total=total.saturating_add(x.capacity());},
     HistoryGroupLocation::Restored{relative,object_id,object_version,..}=>for x in [relative,object_id,object_version]{total=total.saturating_add(x.capacity());},
     HistoryGroupLocation::PermanentlyAbsent=>{}
    }
   }
  }
  (self.records.len(),total)
 }
}
impl RecycleGroupInventory{
 /// Caller must have independently observed actual exact receipts, not
 /// merely read metadata. Native receipts can be complete for CS-owned index
 /// only; never assert full provider system trash enumeration.
 pub fn from_complete_observation(scope:[u8;32],owner:[u8;32],sequence:u64,origin:RecycledGroupOrigin,mut records:Vec<RecycledGroupRecord>,complete:bool)->Result<Self>{
  ensure!(complete&&scope!=[0;32]&&owner!=[0;32]&&sequence>0,"recycle inventory incomplete");
  let mut ids=std::collections::BTreeSet::new();let mut logical=std::collections::BTreeSet::new();let mut locators=std::collections::BTreeSet::new();let mut recycled_objects=std::collections::BTreeSet::new();
  for r in &records{r.validate(scope,owner,origin)?;ensure!(ids.insert(r.group_op.as_str())&&logical.insert(r.plan.logical_id),"duplicate recycled logical group");
   for receipt in &r.receipts{if let crate::remote_history::HistoryGroupLocation::Recycled{locator,object_id,object_version}=&receipt.location{ensure!(locators.insert(locator)&&recycled_objects.insert(object_id),"shared recycle locator or object version");}}
  }
  records.sort_by(|a,b|a.group_op.cmp(&b.group_op));Ok(Self{scope,owner,sequence,origin,records})
 }
 pub fn records(&self)->&[RecycledGroupRecord]{&self.records}
 pub fn sequence(&self)->u64{self.sequence}
 pub fn require_binding(&self,scope:[u8;32],owner:[u8;32],origin:RecycledGroupOrigin)->Result<()>{ensure!(scope==self.scope&&owner==self.owner&&origin==self.origin,"recycle scope/origin binding differs");Ok(())}
 pub fn select_group(&self,op:&str)->Result<&RecycledGroupRecord>{self.records.iter().find(|r|r.group_op==op).ok_or_else(||anyhow::anyhow!("recycle group not in exact observed origin"))}
 fn selected(&self,selection:&RecyclePurgeSelection)->Result<Vec<&RecycledGroupRecord>>{Ok(match selection{RecyclePurgeSelection::All=>self.records.iter().collect(),RecyclePurgeSelection::Group{group_op}=>vec![self.select_group(group_op)?]})}
 pub fn purge_preview(&self,selection:&RecyclePurgeSelection)->Result<RecyclePurgePreview>{
  let selected=self.selected(selection)?;let mut members=0usize;let mut bytes=Some(0u64);
  for group in &selected{let(count,group_bytes)=group.stored_summary()?;members=members.checked_add(count).ok_or_else(||anyhow::anyhow!("recycle member count overflow"))?;bytes=bytes.zip(group_bytes).and_then(|(a,b)|a.checked_add(b));}

  let raw=serde_json::to_vec(&("recycle-group-purge-v1",self.scope,self.owner,self.sequence,self.origin,selection,&self.records,&selected))?;
  Ok(RecyclePurgePreview{groups:selected.len(),members,stored_bytes:bytes,digest:blake3::hash(&raw).to_hex().to_string()})
 }
 pub fn confirmed_purge(&self,selection:&RecyclePurgeSelection,preview:&RecyclePurgePreview,irreversible_confirmed:bool)->Result<Vec<RecycledGroupRecord>>{
  let actual=self.purge_preview(selection)?;ensure!(&actual==preview&&(actual.groups==0||irreversible_confirmed),"recycle purge preview changed or irreversible confirmation absent");
  Ok(self.selected(selection)?.into_iter().cloned().collect())
 }
}


impl RecycleGroupInventory{
 /// Automatic retention applies only explicit persisted days/capacity
 /// policy. None/None is never automatic cleanup. Whole logical group is
 /// the unit. Byte limit requires independently reliable size of every
 /// retained member; unknown cannot silently become zero or eviction.
 pub fn retention_excess(&self,policy:RecycleRetention,now_ms:u64)->Result<Vec<RecycledGroupRecord>>{
  policy.validate()?;ensure!(now_ms<=i64::MAX as u64,"recycle retention clock invalid");
  if policy.is_empty(){return Ok(Vec::new())}
  ensure!(self.origin==RecycledGroupOrigin::Managed,"automatic retention is CS-owned origin only; native provider retention independent");
  let mut order=self.records.iter().collect::<Vec<_>>();order.sort_by(|a,b|(a.confirmed_unix_ms,&a.group_op).cmp(&(b.confirmed_unix_ms,&b.group_op)));
  let mut selected=std::collections::BTreeSet::new();
  let age_ms=policy.days.map(|n|u64::from(n).checked_mul(86_400_000).ok_or_else(||anyhow::anyhow!("recycle age overflow"))).transpose()?;
  for g in &order{
   ensure!(now_ms>=g.confirmed_unix_ms,"recycle retention clock regressed");
   if age_ms.is_some_and(|age|now_ms-g.confirmed_unix_ms>=age){selected.insert(g.group_op.as_str());}
  }
  if let Some(cap)=policy.max_bytes{
   let mut total=0u64;
   for g in &order{
    let(_,size)=g.stored_summary()?;let size=size.ok_or_else(||anyhow::anyhow!("recycle capacity size unknown"))?;
    if !selected.contains(g.group_op.as_str()){total=total.checked_add(size).ok_or_else(||anyhow::anyhow!("recycle capacity overflow"))?;}
   }
   for g in &order{
    if total<=cap{break}
    if selected.insert(g.group_op.as_str()){
     let(_,size)=g.stored_summary()?;total=total.checked_sub(size.ok_or_else(||anyhow::anyhow!("recycle capacity size unknown"))?).ok_or_else(||anyhow::anyhow!("recycle capacity underflow"))?;
    }
   }
   ensure!(total<=cap,"recycle capacity cannot be satisfied");
  }
  Ok(order.into_iter().filter(|g|selected.contains(g.group_op.as_str())).cloned().collect())
 }
 /// Useful for policy edits/enable, exact preview of candidate automatic
 /// cleanup. Not a physical-space reclaim estimate for packed refs.
 pub fn retention_preview(&self,policy:RecycleRetention,now_ms:u64)->Result<RecyclePurgePreview>{
  let records=self.retention_excess(policy,now_ms)?;
  let mut members=0usize;let mut bytes=Some(0u64);
  for r in &records{let(n,b)=r.stored_summary()?;members=members.checked_add(n).ok_or_else(||anyhow::anyhow!("recycle member count overflow"))?;bytes=bytes.zip(b).and_then(|(a,b)|a.checked_add(b));}
  let raw=serde_json::to_vec(&("recycle-retention-v1",self.scope,self.owner,self.sequence,self.origin,policy,now_ms,&self.records,&records))?;
  Ok(RecyclePurgePreview{groups:records.len(),members,stored_bytes:bytes,digest:blake3::hash(&raw).to_hex().to_string()})
 }
 pub fn confirmed_retention(&self,policy:RecycleRetention,preview_now_ms:u64,preview:&RecyclePurgePreview,irreversible_confirmed:bool)->Result<Vec<RecycledGroupRecord>>{
  let actual=self.retention_preview(policy,preview_now_ms)?;
  ensure!(&actual==preview&&(actual.groups==0||irreversible_confirmed),"recycle retention preview changed or irreversible confirmation absent");
  self.retention_excess(policy,preview_now_ms)
 }
}

/// Exact terminal group receipt, persisted by actual owner from all verified
/// member results. No raw provider locator is exposed in this owner response.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettledGroupActionReceipt{
 pub scope:[u8;32],pub owner:[u8;32],pub group_op:String,
 pub origin:Option<RecycledGroupOrigin>,pub action:crate::remote_history::HistoryGroupAction,
 pub member_count:usize,pub confirmed_unix_ms:u64,pub proof:[u8;32],
}

#[cfg(test)]
mod group_alias_tests{
 use super::*;
 use crate::remote_history::{HistoryDeleteGroup,GroupDeleteKind,HistoryGroupMember,CurrentFileVersion,HistoryGroupReceipt,HistoryGroupAction,HistoryGroupLocation};
 #[test]fn recycle_alias_rejected_and_native_retention_independent()->anyhow::Result<()>{
  let scope=[1;32];let owner=[2;32];let make=|n:u8,locator:&str,origin|RecycledGroupRecord{
   group_op:format!("{n:032x}"),origin,confirmed_unix_ms:1000+u64::from(n),
   plan:HistoryDeleteGroup{scope,owner,logical_id:[n;32],inventory_sequence:1,kind:GroupDeleteKind::Recycle,members:vec![HistoryGroupMember::Current(CurrentFileVersion{logical_id:[n;32],relative:format!("{n}.txt"),object_id:format!("source-{n}"),object_version:"v1".into(),stored_bytes:Some(10)})]},
   receipts:vec![HistoryGroupReceipt{action:HistoryGroupAction::Recycle,source_id:format!("source-{n}"),source_version:"v1".into(),location:HistoryGroupLocation::Recycled{locator:locator.into(),object_id:format!("trash-{n}"),object_version:"v2".into()},proof:[8;32]}]
  };
  let native=RecycledGroupOrigin::Native;let managed=RecycledGroupOrigin::Managed;
  assert!(RecycleGroupInventory::from_complete_observation(scope,owner,1,native,vec![make(3,"same",native),make(4,"same",native)],true).is_err());
  let inv=RecycleGroupInventory::from_complete_observation(scope,owner,1,native,vec![make(3,"one",native)],true)?;
  assert!(inv.retention_excess(RecycleRetention{days:Some(1),max_bytes:None},100000000).is_err());
  assert_eq!(inv.retention_excess(RecycleRetention::default(),100000000)?.len(),0);
  let inv=RecycleGroupInventory::from_complete_observation(scope,owner,2,managed,vec![make(3,"one",managed),make(4,"two",managed)],true)?;
  assert_eq!(inv.retention_excess(RecycleRetention{days:None,max_bytes:Some(10)},10000)?[0].plan.logical_id,[3;32]);
  assert_eq!(inv.retention_preview(RecycleRetention::default(),10000)?.groups,0);
  Ok(())
 }
 #[test]fn recycle_retained_metadata_extent_charges_spare_vec_and_string_capacity()->anyhow::Result<()>{
  let scope=[1;32];let owner=[2;32];let managed=RecycledGroupOrigin::Managed;
  let mut recs=Vec::with_capacity(32);
  let mut group_op=String::with_capacity(512);group_op.push_str(&format!("{:032x}",1u8));
  let mut locator=String::with_capacity(4096);locator.push_str("managed-loc-1");
  let mut members=Vec::with_capacity(16);
  members.push(HistoryGroupMember::Current(CurrentFileVersion{
   logical_id:[1;32],relative:"a.txt".into(),object_id:"s1".into(),object_version:"v1".into(),stored_bytes:Some(10),
  }));
  let mut receipts=Vec::with_capacity(16);
  receipts.push(HistoryGroupReceipt{
   action:HistoryGroupAction::Recycle,source_id:"s1".into(),source_version:"v1".into(),
   location:HistoryGroupLocation::Recycled{locator,object_id:"t1".into(),object_version:"v2".into()},proof:[8;32],
  });
  recs.push(RecycledGroupRecord{
   group_op,origin:managed,confirmed_unix_ms:1001,
   plan:HistoryDeleteGroup{scope,owner,logical_id:[1;32],inventory_sequence:1,kind:GroupDeleteKind::Recycle,members},
   receipts,
  });
  let inv=RecycleGroupInventory::from_complete_observation(scope,owner,1,managed,recs,true)?;
  let (count,bytes)=inv.retained_metadata_extent();
  assert_eq!(count,1);
  assert!(bytes>=32*std::mem::size_of::<RecycledGroupRecord>()
   +16*std::mem::size_of::<HistoryGroupMember>()
   +16*std::mem::size_of::<HistoryGroupReceipt>()
   +512+4096);
  Ok(())
 }
}
