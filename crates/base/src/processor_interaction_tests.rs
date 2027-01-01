//! Pure policy matrix only. The independent actual platform/provider/512 MiB
//! acceptance suite is separate; no I/O, native behavior or GC claimed here.
use super::{Effective,Compression,NameMode};
use crate::remote_history::{HistoryFamily,HistoryMoveObservation,QualifiedHistoryMove,ProviderHistory,history_status};
use crate::storage_capability::NativeMoveAvailability;
use crate::remote_recycle::*;
#[test]
fn processor_interaction_matrix_576_pure_policy_cases()->anyhow::Result<()>{
 let scope=[8;32];
 let qualified=QualifiedHistoryMove::measured(HistoryMoveObservation{scope,native_move_without_copy:true,source_version_condition_seen:true,occupied_target_refused:true,stale_source_refused:true,loser_source_preserved:true,exact_source_removed_and_target_readback:true,isolated_cleanup_verified:true})?;
 let qualified_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
 let advertisement=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Advertised)};
 let native=ScopedRecycleCapabilities{scope,native_presence:NativeRecyclePresence::Present,operations:qualified_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
 let own=ScopedOwnedRecycleCapabilities{scope,operations:qualified_ops};
 let mut cases=0usize;
 for compress in [Compression::Off,Compression::Gzip,Compression::Zstd]{
 for content_crypt in [false,true]{
 for name in [NameMode::Plain,NameMode::StandardBase32,NameMode::StandardBase64]{
 for pack in [false,true]{
 for self_preview in [false,true]{
 for history_enabled in [false,true]{
 for (strategy,recycle_enabled) in [(RecycleStrategy::NativeProvider,true),(RecycleStrategy::NativeProvider,false),(RecycleStrategy::MoveToOwnedTrash,true),(RecycleStrategy::MoveToOwnedTrash,false)]{
  let desired=Effective{compress,content_crypt,name,pack,self_preview};
  let bytes=serde_json::to_vec(&desired)?;assert_eq!(serde_json::from_slice::<Effective>(&bytes)?,desired);
  let history=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,Some(&qualified),history_enabled,Some(3),false);
  assert_eq!(history.enabled,history_enabled);
  let recycle=recycle_status_for_strategy(false,scope,advertisement,Some(native),Some(own),strategy,Some(recycle_enabled),RecycleViewOrigin::Unavailable);
  assert_eq!(recycle.selected_strategy,Some(strategy));assert_eq!(recycle.effective_enabled,Some(recycle_enabled));
  let second=recent_reactivation_status(&history,&recycle);
  if strategy==RecycleStrategy::NativeProvider{
   assert_eq!(second,RecentReactivationStatus::NotApplicableNative);
   // Only actual packed members use this route; desired pack flag is not
   // proof that a currently ordinary object is stored in a pack.
   assert_eq!(packed_management_disposition(&history,&recycle),PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle);
  }else{
   assert_eq!(second,if history_enabled&&recycle_enabled{RecentReactivationStatus::Active}else{RecentReactivationStatus::NotApplicableDisabled});
   assert_eq!(packed_management_disposition(&history,&recycle),PackedManagementDisposition::ManagedReferences{history:history_enabled,recycle:recycle_enabled});
  }
  cases+=1;
 }}}}}}}
 assert_eq!(cases,576);
 Ok(())
}
#[test]
fn processor_interaction_negative_routes_do_not_fallback()->anyhow::Result<()>{
 let scope=[8;32];let advertised=RecycleOperations::all(RecycleOpEvidence::Advertised);
 let native=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:advertised};
 let unknown_owned=recycle_status_for_strategy(false,scope,native,None,None,RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::Unavailable);
 assert_eq!(unknown_owned.route,RecycleRoute::ManagedQualificationHold);
 let restic=recycle_status_for_strategy(true,scope,native,None,None,RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::Unavailable);
 assert_eq!(restic.route,RecycleRoute::ResticQualificationHold);
 let history=history_status(HistoryFamily::Restic,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,None,true,Some(3),false);
 assert!(!history.enabled);assert_eq!(packed_management_disposition(&history,&restic),PackedManagementDisposition::Hold);
 let absent=RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)};
 let default=recycle_status_for_strategy(false,scope,absent,None,None,RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::Unavailable);
 assert_eq!(default.selected_strategy,Some(RecycleStrategy::MoveToOwnedTrash));assert_eq!(default.effective_enabled,Some(false));
 let impossible=recycle_status_for_strategy(false,scope,absent,None,None,RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::Unavailable);
 assert_eq!(impossible.selected_strategy,None);
 let unknown=RecycleAdvertisement{native_presence:NativeRecyclePresence::Unknown,operations:RecycleOperations::all(RecycleOpEvidence::Unknown)};
 let unresolved=recycle_status_for_strategy(false,scope,unknown,None,None,RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::Unavailable);
 assert_eq!(unresolved.effective_enabled,None);
 assert!(serde_json::from_str::<RecycleStrategy>(r#""unknown_strategy""#).is_err());
 Ok(())
}
