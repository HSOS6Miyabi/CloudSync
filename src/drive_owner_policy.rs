//! Registered Drive owner runtime adapter. The provider crates only supply
//! authenticated I/O observations and the existing static wake boundary.
//! Unproven write operations are strictly held (`HeldBeforeAttempt`) and never
//! advertised as qualified over `OwnerControlQueue`.
use anyhow::{ensure,Result};
use std::path::Path;
use crate::{model::Workspace,processor_family_gate::VerifiedProcessorFamily,remote_store::Config,owner_control_ipc::{OwnerControlQueue,PolicyResult,PolicyEditWire,HistoryEditWire,RecycleEditWire}};
use cloudsync_base::{
    remote_history::{HistoryStatus,HistoryTransportAdvertisement},
    remote_recycle::{packed_management_disposition,RecycleAdvertisement,RecycleOpEvidence,RecycleStatus},
};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum DriveNativeRecycleObservationKind{
    /// Google Drive exposes selected-root ancestor-chain + reverse readback
    /// read-only observation primitives; account-wide `emptyTrash` is forbidden
    /// and live-account write qualification remains separate.
    GoogleDriveScopedReadonly,
    /// OneDrive Personal exposes ID-only `includeDeletedItems=true` read-only
    /// metadata (`DeletedFacetOnly`), which is NOT proof of restorability or
    /// workspace-scoped purge.
    OneDriveDeletedFacetPersonalReadonly,
    /// OneDrive Business / DocumentLibrary / unknown drive type has no proven
    /// native recycle observation or write path; strictly HOLD.
    OneDriveUnqualifiedHold,
}

impl DriveNativeRecycleObservationKind{
    fn wire_mode(self)->&'static str{
        match self{
            Self::GoogleDriveScopedReadonly=>"scoped_selected_root_readonly",
            Self::OneDriveDeletedFacetPersonalReadonly=>"deleted_facet_id_readonly",
            Self::OneDriveUnqualifiedHold=>"unqualified_hold",
        }
    }
}

/// Only explicitly read-only observations, generation-0 policy seed, and
/// inactive checksum preference are admitted on Drive `OwnerControlQueue`.
/// All unproven provider write/mutation/purge operations remain strictly held.
fn drive_policy_action_allowed(edit:&PolicyEditWire)->bool{
    matches!(
        edit,
        PolicyEditWire::History{request:HistoryEditWire::Observe}
            |PolicyEditWire::Recycle{request:RecycleEditWire::Observe}
            |PolicyEditWire::InitializeOwnerPolicy
            |PolicyEditWire::ObserveChecksumCompatibility
            |PolicyEditWire::SetChecksumCompatibility{..}
    )
}

/// Decorate Drive `HistoryObserved` / `RecycleObserved` snapshots with exact
/// read-only native recycle boundaries and combination disposition without
/// ever advertising unproven write operations or account-wide `emptyTrash`.
fn decorate_drive_observe_snapshot(
    result:&mut PolicyResult,
    kind:DriveNativeRecycleObservationKind,
    history_status:Option<&HistoryStatus>,
    recycle_status:Option<&RecycleStatus>,
){
    let (is_recycle,snapshot)=match result{
        PolicyResult::RecycleObserved{snapshot}=>(true,snapshot),
        PolicyResult::HistoryObserved{snapshot}=>(false,snapshot),
        _=>return,
    };
    snapshot["native_recycle_observation_mode"]=serde_json::json!(kind.wire_mode());
    snapshot["native_recycle_write_qualified"]=serde_json::json!(false);
    snapshot["account_wide_empty_trash_forbidden"]=serde_json::json!(true);
    snapshot["qualification_preview_supported"]=serde_json::json!(false);
    snapshot["qualification_purposes"]=serde_json::json!([]);
    snapshot["management_policy_inactive_retention_supported"]=serde_json::json!(false);
    if let (Some(hs),Some(rs))=(history_status,recycle_status){
        snapshot["packed_management_disposition"]=serde_json::json!(packed_management_disposition(hs,rs));
    }
    if is_recycle{
        snapshot["recycle_inventory_qualified"]=serde_json::json!(false);
        snapshot["selected_scope_native_trash_observe_available"]=serde_json::json!(
            matches!(kind,DriveNativeRecycleObservationKind::GoogleDriveScopedReadonly)
        );
        snapshot["deleted_facet_only_not_restorable_proof"]=serde_json::json!(
            matches!(kind,DriveNativeRecycleObservationKind::OneDriveDeletedFacetPersonalReadonly)
        );
        snapshot["native_recycle_strict_leaf_etag_required"]=serde_json::json!(
            matches!(kind,DriveNativeRecycleObservationKind::GoogleDriveScopedReadonly)
        );
        snapshot["native_recycle_leaf_etag_is_whole_subtree_cas"]=serde_json::json!(false);
        snapshot["native_recycle_real_account_evidence_hold"]=serde_json::json!(true);
    }
}

fn service<'a>(queue:&mut Option<OwnerControlQueue>,verified:&VerifiedProcessorFamily,storage:&Path,config:&Config,
    actual:impl Fn()->Result<(&'a Workspace,String)>,history:impl Fn()->HistoryTransportAdvertisement,
    recycle:impl Fn()->RecycleAdvertisement,kind:impl Fn(&RecycleAdvertisement)->DriveNativeRecycleObservationKind)->Result<bool>{
    let Some(queue)=queue.as_mut()else{return Ok(false)};
    Ok(queue.service_policy(|command|{
        if !drive_policy_action_allowed(&command.edit){return PolicyResult::HeldBeforeAttempt}
        if command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
        let Ok((workspace,scope))=actual()else{return PolicyResult::HeldBeforeAttempt};
        let same=(||->Result<()>{let current=Config::read(storage)?;
            ensure!(current.processor_family==config.processor_family&&current.backend==config.backend&&current.restic_native_compression==config.restic_native_compression&&current.restic_repository_format==config.restic_repository_format&&current.cloudsync_checksum_compatibility_seed==config.cloudsync_checksum_compatibility_seed&&current.options==config.options&&current.credentials==config.credentials,"actual configuration changed; owner re-admission required");Ok(())})();
        if same.is_err(){return PolicyResult::HeldBeforeAttempt}
        if matches!(&command.edit,PolicyEditWire::ObserveChecksumCompatibility|PolicyEditWire::SetChecksumCompatibility{..}){
            return crate::managed_local_profile::processor_policy_control::service_owned_checksum_preference(workspace,verified,storage,config,&scope,&command)
        }
        if matches!(&command.edit,PolicyEditWire::InitializeOwnerPolicy){
            return match crate::managed_local_profile::processor_policy_control::initialize_owned_ordinary_policy(workspace,verified,storage,config,&scope){Ok(snapshot)=>PolicyResult::Applied{snapshot},Err(_)=>PolicyResult::UnknownAfterAttempt}
        }
        let recycle_ad=recycle();
        let history_ad=history();
        let obs_kind=kind(&recycle_ad);
        match crate::managed_local_profile::processor_policy_control::observe_owned_remote_management_unqualified(workspace,verified,storage,config,&scope,&command,recycle_ad,history_ad){
            Ok(mut observed)=>{
                let (hs,rs)=match &observed{
                    PolicyResult::HistoryObserved{snapshot}=>(serde_json::from_value::<HistoryStatus>(snapshot["status"].clone()).ok(),None),
                    PolicyResult::RecycleObserved{snapshot}=>(None,serde_json::from_value::<RecycleStatus>(snapshot["status"].clone()).ok()),
                    _=>return observed,
                };
                decorate_drive_observe_snapshot(&mut observed,obs_kind,hs.as_ref(),rs.as_ref());
                observed
            }
            Err(_)=>PolicyResult::HeldBeforeAttempt
        }
    }))
}

#[doc(hidden)]
pub fn run_onedrive(sync:&mut crate::onedrive::Sync,verified:&VerifiedProcessorFamily,storage:&Path,config:&Config,once:bool,interval:u64)->Result<()>{
    let host=if once{None}else{verified.owner_control_host(sync.owner_workspace(),config,"onedrive",false).ok()};
    sync.run_with_owner_callback(once,interval,move |wake|Ok(host.and_then(|host|OwnerControlQueue::start_policy_with_wake(host,Some(wake.clone())).ok())),
       |queue,drive|service(queue,verified,storage,config,
           ||drive.authenticated_owner_observation(verified,config),
           ||drive.owner_history_advertisement(),
           ||drive.owner_recycle_advertisement(),
           |ad|if ad.operations.restore==RecycleOpEvidence::Advertised{
               DriveNativeRecycleObservationKind::OneDriveDeletedFacetPersonalReadonly
           }else{
               DriveNativeRecycleObservationKind::OneDriveUnqualifiedHold
           }))
}
#[doc(hidden)]
pub fn run_google_drive(drive:crate::google_drive::Drive,workspace:Workspace,verified:&VerifiedProcessorFamily,storage:&Path,config:&Config,once:bool,interval:u64,delete_local:bool,delete_remote:bool)->Result<()>{
    let host=if once{None}else{verified.owner_control_host(&workspace,config,"google-drive",false).ok()};
    drive.run_owned_with_storage_and_callback(workspace,verified,config,Some(storage),once,interval,delete_local,delete_remote,
      move |wake|Ok(host.and_then(|host|OwnerControlQueue::start_policy_with_wake(host,Some(wake.clone())).ok())),
      |queue,actual|service(queue,verified,storage,config,
          ||actual.authenticated_owner_observation(verified,config),
          ||actual.owner_history_advertisement(),
          ||actual.owner_recycle_advertisement(),
          |_|DriveNativeRecycleObservationKind::GoogleDriveScopedReadonly))
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::owner_control_ipc::{ManagementPolicyChange,ManagementPolicyEditWire,QualificationEditWire,QualificationPurpose};
    use cloudsync_base::remote_recycle::RecycledGroupOrigin;

    #[test]
    fn drive_owner_policy_refuses_unproven_write_operations_and_decorates_readonly_observe(){
        assert!(drive_policy_action_allowed(&PolicyEditWire::Recycle{request:RecycleEditWire::Observe}));
        assert!(drive_policy_action_allowed(&PolicyEditWire::History{request:HistoryEditWire::Observe}));
        assert!(drive_policy_action_allowed(&PolicyEditWire::InitializeOwnerPolicy));
        assert!(drive_policy_action_allowed(&PolicyEditWire::ObserveChecksumCompatibility));

        let token="a".repeat(64);
        for forbidden in [
            PolicyEditWire::Recycle{request:RecycleEditWire::List{origin:RecycledGroupOrigin::Native,cursor:None,limit:10}},
            PolicyEditWire::Recycle{request:RecycleEditWire::Restore{origin:RecycledGroupOrigin::Native,group_token:token.clone(),alternate_relative:None,preview_token:token.clone(),restore_preflight:token.clone()}},
            PolicyEditWire::Recycle{request:RecycleEditWire::PermanentDelete{origin:RecycledGroupOrigin::Native,group_token:token.clone(),preview_token:token.clone(),confirm_irreversible:true}},
            PolicyEditWire::Recycle{request:RecycleEditWire::Empty{origin:RecycledGroupOrigin::Native,preview_token:token.clone(),confirm_irreversible:true}},
            PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:token.clone(),confirm_irreversible:true}},
            PolicyEditWire::Qualification{request:QualificationEditWire::Preview{purpose:QualificationPurpose::HistoryMoveAndArchive{max_versions:3}}},
            PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Preview{change:ManagementPolicyChange::History{enabled:true,max_versions:Some(3)},probe_proof:Some(token)}},
        ]{
            assert!(!drive_policy_action_allowed(&forbidden),"unproven write op must be held");
        }

        let mut gd=PolicyResult::RecycleObserved{snapshot:serde_json::json!({"recycle_inventory_qualified":false})};
        decorate_drive_observe_snapshot(&mut gd,DriveNativeRecycleObservationKind::GoogleDriveScopedReadonly,None,None);
        let PolicyResult::RecycleObserved{snapshot}=gd else{panic!("expected RecycleObserved")};
        assert_eq!(snapshot["native_recycle_observation_mode"],"scoped_selected_root_readonly");
        assert_eq!(snapshot["native_recycle_write_qualified"],false);
        assert_eq!(snapshot["account_wide_empty_trash_forbidden"],true);
        assert_eq!(snapshot["recycle_inventory_qualified"],false);
        assert_eq!(snapshot["selected_scope_native_trash_observe_available"],true);
        assert_eq!(snapshot["deleted_facet_only_not_restorable_proof"],false);
        assert_eq!(snapshot["native_recycle_strict_leaf_etag_required"],true);
        assert_eq!(snapshot["native_recycle_leaf_etag_is_whole_subtree_cas"],false);
        assert_eq!(snapshot["native_recycle_real_account_evidence_hold"],true);

        let mut od=PolicyResult::RecycleObserved{snapshot:serde_json::json!({"recycle_inventory_qualified":false})};
        decorate_drive_observe_snapshot(&mut od,DriveNativeRecycleObservationKind::OneDriveDeletedFacetPersonalReadonly,None,None);
        let PolicyResult::RecycleObserved{snapshot}=od else{panic!("expected RecycleObserved")};
        assert_eq!(snapshot["native_recycle_observation_mode"],"deleted_facet_id_readonly");
        assert_eq!(snapshot["native_recycle_write_qualified"],false);
        assert_eq!(snapshot["account_wide_empty_trash_forbidden"],true);
        assert_eq!(snapshot["selected_scope_native_trash_observe_available"],false);
        assert_eq!(snapshot["deleted_facet_only_not_restorable_proof"],true);
        assert_eq!(snapshot["native_recycle_strict_leaf_etag_required"],false);
        assert_eq!(snapshot["native_recycle_leaf_etag_is_whole_subtree_cas"],false);
        assert_eq!(snapshot["native_recycle_real_account_evidence_hold"],true);
    }
}
