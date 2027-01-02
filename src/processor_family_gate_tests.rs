//! A test of the family admission that needs the managed policy control. The
//! admission itself is in cloudsync-engine.
pub use cloudsync_engine::processor_family_gate::*;
#[cfg(all(test,windows))]
mod tests{
 use super::*;
 use {anyhow::{Context,Result},crate::processor_family::ProcessorFamily};
 #[test]fn actual_owned_inactive_checksum_preference_cas_and_stale_hold()->Result<()>{
  use crate::{remote_store::Config,workspaces::Registry,large_file_chunk_policy::ExternalHashCompatibility as Mode,owner_control_ipc::{PolicyEditCommand,PolicyEditWire,PolicyResult}};
  let t=tempfile::tempdir()?;let parent=t.path().canonicalize()?;
  let root=parent.join("root");let state=parent.join("state");let remote=parent.join("remote");let storage=parent.join("storage.json");
  std::fs::create_dir(&root)?;std::fs::create_dir(&remote)?;
  let registry=Registry::owned_fixture(&t)?;
  let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":remote.to_string_lossy()},"cloudsync_checksum_compatibility_seed":"off"}))?;
  std::fs::write(&storage,serde_json::to_vec(&cfg)?)?;
  let route=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"checksum-cas",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
  let (w,verified)=route.open(&cfg)?;
  let b=crate::workspace_policy_binding::workspace_explorer_policy_binding(&w.root,&w.state)?;
  let (old,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&b)?;
  let old=old.context("initial policy missing")?;assert_eq!(split.context("split missing")?.checksum_compatibility(),Mode::Off);
  let scope=blake3::hash(b"owned synthetic config fixture scope").to_hex().to_string();
  let call=|generation,split_revision,edit|crate::managed_local_profile::processor_policy_control::service_owned_checksum_preference(&w,&verified,&storage,&cfg,&scope,
      &PolicyEditCommand{expected_control_generation:generation,expected_revision:1,expected_split_revision:split_revision,target:None,edit});
  match call(1,1,PolicyEditWire::ObserveChecksumCompatibility){
   PolicyResult::ChecksumCompatibilityObserved{snapshot}=>{assert_eq!(snapshot["split_checksum_compatibility"],"off");assert_eq!(snapshot["split_checksum_compatibility_editable"],true);},
   _=>anyhow::bail!("qualified checksum preference observation absent")
  }
  match call(1,1,PolicyEditWire::SetChecksumCompatibility{requested:Mode::RcloneSha1OpenListSha256}){
   PolicyResult::Applied{snapshot}=>{assert_eq!(snapshot["expected_control_generation"],2);assert_eq!(snapshot["expected_split_revision"],2);assert_eq!(snapshot["split_checksum_compatibility"],"rclone_sha1_open_list_sha256");},
   _=>anyhow::bail!("actual checksum CAS receipt absent")
  }
  assert!(matches!(call(1,1,PolicyEditWire::SetChecksumCompatibility{requested:Mode::Off}),PolicyResult::HeldBeforeAttempt));
  let(policy,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&b)?;
  let policy=policy.context("new policy absent")?;let split=split.context("new split absent")?;
  assert_eq!(policy.policy,old.policy);assert_eq!(policy.policy_digest,old.policy_digest);assert_eq!(policy.control_generation,2);assert_eq!(split.revision(),2);assert_eq!(split.checksum_compatibility(),Mode::RcloneSha1OpenListSha256);
  std::fs::create_dir(w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR))?;
  assert!(matches!(call(2,2,PolicyEditWire::SetChecksumCompatibility{requested:Mode::Off}),PolicyResult::HeldBeforeAttempt));
  let(_,held)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&b)?;assert_eq!(held,Some(split));Ok(())
 }
}
