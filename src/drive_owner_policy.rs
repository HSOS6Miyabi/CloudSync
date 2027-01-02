//! Registered Drive owner runtime adapter. The provider crates only supply
//! authenticated I/O observations and the existing static wake boundary.
use anyhow::{ensure,Result};
use std::path::Path;
use crate::{model::Workspace,processor_family_gate::VerifiedProcessorFamily,remote_store::Config,owner_control_ipc::{OwnerControlQueue,PolicyResult,PolicyEditWire,HistoryEditWire,RecycleEditWire}};
use cloudsync_base::{remote_history::HistoryTransportAdvertisement,remote_recycle::RecycleAdvertisement};

fn service<'a>(queue:&mut Option<OwnerControlQueue>,verified:&VerifiedProcessorFamily,storage:&Path,config:&Config,
    actual:impl Fn()->Result<(&'a Workspace,String)>,history:impl Fn()->HistoryTransportAdvertisement,recycle:impl Fn()->RecycleAdvertisement)->Result<bool>{
    let Some(queue)=queue.as_mut()else{return Ok(false)};
    Ok(queue.service_policy(|command|{
        let observe=matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe}|PolicyEditWire::Recycle{request:RecycleEditWire::Observe});
        let initialize=matches!(&command.edit,PolicyEditWire::InitializeOwnerPolicy);
        let checksum=matches!(&command.edit,PolicyEditWire::ObserveChecksumCompatibility|PolicyEditWire::SetChecksumCompatibility{..});
        if !observe&&!initialize&&!checksum{return PolicyResult::HeldBeforeAttempt}
        if command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
        let Ok((workspace,scope))=actual()else{return PolicyResult::HeldBeforeAttempt};
        let same=(||->Result<()>{let current=Config::read(storage)?;
            ensure!(current.processor_family==config.processor_family&&current.backend==config.backend&&current.restic_native_compression==config.restic_native_compression&&current.restic_repository_format==config.restic_repository_format&&current.cloudsync_checksum_compatibility_seed==config.cloudsync_checksum_compatibility_seed&&current.options==config.options&&current.credentials==config.credentials,"actual configuration changed; owner re-admission required");Ok(())})();
        if same.is_err(){return PolicyResult::HeldBeforeAttempt}
        if checksum{return crate::managed_local_profile::processor_policy_control::service_owned_checksum_preference(workspace,verified,storage,config,&scope,&command)}
        if initialize{return match crate::managed_local_profile::processor_policy_control::initialize_owned_ordinary_policy(workspace,verified,storage,config,&scope){Ok(snapshot)=>PolicyResult::Applied{snapshot},Err(_)=>PolicyResult::UnknownAfterAttempt}}
        match crate::managed_local_profile::processor_policy_control::observe_owned_remote_management_unqualified(workspace,verified,storage,config,&scope,&command,recycle(),history()){
            Ok(observed)=>observed,Err(_)=>PolicyResult::HeldBeforeAttempt}
    }))
}

#[doc(hidden)]
pub fn run_onedrive(sync:&mut crate::onedrive::Sync,verified:&VerifiedProcessorFamily,storage:&Path,config:&Config,once:bool,interval:u64)->Result<()>{
    let host=if once{None}else{verified.owner_control_host(sync.owner_workspace(),config,"onedrive",false).ok()};
    sync.run_with_owner_callback(once,interval,move |wake|Ok(host.and_then(|host|OwnerControlQueue::start_policy_with_wake(host,Some(wake.clone())).ok())),
       |queue,drive|service(queue,verified,storage,config,||drive.authenticated_owner_observation(verified,config),||drive.owner_history_advertisement(),||drive.owner_recycle_advertisement()))
}
#[doc(hidden)]
pub fn run_google_drive(drive:crate::google_drive::Drive,workspace:Workspace,verified:&VerifiedProcessorFamily,storage:&Path,config:&Config,once:bool,interval:u64,delete_local:bool,delete_remote:bool)->Result<()>{
    let host=if once{None}else{verified.owner_control_host(&workspace,config,"google-drive",false).ok()};
    drive.run_owned_with_storage_and_callback(workspace,verified,config,Some(storage),once,interval,delete_local,delete_remote,
      move |wake|Ok(host.and_then(|host|OwnerControlQueue::start_policy_with_wake(host,Some(wake.clone())).ok())),
      |queue,actual|service(queue,verified,storage,config,||actual.authenticated_owner_observation(verified,config),||actual.owner_history_advertisement(),||actual.owner_recycle_advertisement()))
}
