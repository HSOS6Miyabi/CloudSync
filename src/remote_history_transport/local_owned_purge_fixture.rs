use super::*;
fn run_actual_owned_recycle_purge(empty:bool)->Result<()>{
 use cloudsync_base::remote_history::{HistoryInventory,CurrentFileVersion,HistoryGroupObservation,GroupRestoreChoice,history_status,HistoryFamily,ProviderHistory};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use cloudsync_base::remote_recycle::RecyclePurgeSelection;
 use crate::remote_delete_delay::{RemoteDeleteDelay,PendingDeleteIntent,DelayObservation};
 use crate::remote_history_journal::recycle_flow::{recycle_current_group,observe_recycle_inventory,purge_recycled_groups_from_observed};
 use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence,
  NativeRecyclePresence,RecycleAdvertisement,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy};
 let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
 let store=Store::Local(root.clone());let scope=[31;32];let owner=[32;32];
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let cap=ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
 let status=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,
  operations:RecycleOperations::all(RecycleOpEvidence::Advertised)},None,Some(cap),RecycleStrategy::MoveToOwnedTrash,
  Some(true),RecycleViewOrigin::ManagedScopedInventory);
 let (root_id,absence)=observe_fresh_trash_root(&store)?.context("fresh trash root")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_trash_root(&root_id,nonce,absence,&cap)?;
 let t=journal.arm_trash_root_create(&root_id,nonce,absence)?;
 let(proof,create)=create_fresh_trash_root(&store,&t)?;
 journal.verify_created_trash_root(t,&proof,absence,create)?;
 let auth=journal.require_owned_trash_root(&proof)?;
 let transport=LocalOwnedTrashTransport::open(&store,&journal,&auth)?;
 let route=journal.bind_owned_trash_route(&proof,&cap,&status)?;
 let op="1234567890abcdef1234567890abcdef";
 for relative in [op.to_owned(),format!("{op}/current")]{
  let(parent,abs)=transport.observe_fresh_directory(&journal,&relative)?.context("fresh group child")?;
  journal.reserve_trash_directory(&proof,&relative,&parent,abs)?;
  let t=journal.arm_trash_directory_create(&proof,&relative,&parent)?;
  let(id,created)=transport.create_owned_directory(&journal,&t)?;
  journal.verify_created_trash_directory(&proof,t,&id,created)?;
 }
 let history_absence=observe_fresh_root(&store)?.context("actual history absent")?;
 assert_eq!(history_absence,root_id);
 let group_auth=journal.bind_group_no_owned_history(&root_id,observation_digest(("fixture-history-absence",&root_id))?)?;
 let qualification=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:true,no_payload_copy:true,
  native_recycle_no_clobber:true,native_restore_no_clobber:true,permanent_delete_exact:true,exact_readbacks_and_negative_guards:true})?;
 fs::write(root.join("original.bin"),b"synthetic content")?;
 let(old,logical)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,"original.bin",b"synthetic content",&root_id)?;
 let(seq,versions)=journal.group_archive_metadata_census(&group_auth)?;
 let history_inventory=HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)?;
 let current=CurrentFileVersion{
  logical_id:logical.logical_id,relative:"original.bin".into(),object_id:old.object_id.clone(),object_version:old.object_version.clone(),stored_bytes:old.stored_bytes};
 let pending=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),
  expected_remote_version:current.object_version.clone(),baseline_proof:observation_digest(("fixture-existing-baseline",&current))?};
 // Separate synthetic local source namespace, not the remote Store's path.
 let local=d.path().join("local");fs::create_dir(&local)?;
 let local_absence=||->Result<[u8;32]>{
  ensure!(absent(&local.join("original.bin"))?,"fixture local path is present");
  observation_digest(("fixture-owned-local-absence",crate::model::ordinary_directory_full_identity(&local)?,"original.bin"))
 };
 let live_predecessor=||->Result<[u8;32]>{
  let file=open_observe(&root.join("original.bin"))?;let fresh=receipt(&file,"original.bin")?;
  ensure!(fresh==old,"fixture remote predecessor changed");
  observation_digest(("fixture-remote-live",&fresh))
 };
 let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 assert_eq!(delay.observe_missing(&pending,1000,4,local_absence()?)?,DelayObservation::Waiting{due_ms:5000});
 assert!(delay.arm_due(&pending,4999,4,local_absence()?,live_predecessor()?).is_err());
 assert!(root.join("original.bin").exists());
 let ticket=delay.arm_due(&pending,5000,4,local_absence()?,live_predecessor()?)?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&auth,None)?;
 let hstatus=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Unsupported,scope,None,false,None,false);
 let (plan,group_proof)=recycle_current_group(&mut journal,&adapter,&group_auth,&history_inventory,&hstatus,&status,Some(&route),None,
  &qualification,ticket,op,current,||Ok(5001),3600)?;
 assert_ne!(group_proof,[0;32]);
 assert_eq!(journal.delayed_group_completion_proof(op)?,group_proof);
 assert_eq!(delay.observe_missing(&pending,5002,4,local_absence()?)?,DelayObservation::AlreadyConfirmed);
 assert!(delay.due_paths(5003,4,16)?.is_empty());
 assert!(absent(&root.join("original.bin"))?);
 fs::write(root.join("original.bin"),b"foreign new content")?;

 use crate::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,RecycleEditWire,RecycleOwnerInventory,RecyclePolicyInput,RecycleMutationReceipt};
 use cloudsync_base::remote_recycle::{RecycledGroupOrigin,RecycleRetention};
 let observed=observe_recycle_inventory(&journal,&adapter)?;
 let origin=RecycledGroupOrigin::Managed;
 let input=RecyclePolicyInput{recycle_enabled:Some(true),recycle_strategy:RecycleStrategy::MoveToOwnedTrash,recycle_retention:RecycleRetention::default(),recycle_delete_delay_seconds:4};
 let ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Advertised)};
 let envelope=RecycleOwnerInventory::from_actual_owner(scope,owner,(1,1,0),origin,input,ad,None,Some(cap),RecycleViewOrigin::ManagedScopedInventory,observed.inventory())?;
 let mut cmd=PolicyEditCommand{expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,edit:PolicyEditWire::Recycle{request:RecycleEditWire::List{origin,cursor:None,limit:5}}};
 let listed=envelope.list(&cmd)?;let group_token=listed["rows"][0]["group_token"].as_str().context("actual group token")?.to_owned();
 cmd.edit=PolicyEditWire::Recycle{request:if empty{RecycleEditWire::PreviewEmpty{origin}}else{RecycleEditWire::PreviewPermanentDelete{origin,group_token:group_token.clone()}}};
 let preview=envelope.preview_purge(&cmd)?;
 assert_eq!(preview.deletion_preview.groups,1);assert_eq!(preview.deletion_preview.members,plan.members.len());assert!(preview.irreversible_confirmation_required);
 let confirm=|token:String,irreversible:bool,origin|PolicyEditWire::Recycle{request:if empty{RecycleEditWire::Empty{origin,preview_token:token,confirm_irreversible:irreversible}}else{RecycleEditWire::PermanentDelete{origin,group_token:group_token.clone(),preview_token:token,confirm_irreversible:irreversible}}};
 cmd.edit=confirm(preview.preview_token.clone(),false,origin);assert!(envelope.confirmed_purge_plan(&cmd).is_err());
 cmd.edit=confirm("a".repeat(64),true,origin);assert!(envelope.confirmed_purge_plan(&cmd).is_err());
 cmd.edit=confirm(preview.preview_token.clone(),true,RecycledGroupOrigin::Native);assert!(envelope.confirmed_purge_plan(&cmd).is_err());
 assert_eq!(adapter.census(&journal)?.records().len(),1);
 cmd.edit=confirm(preview.preview_token.clone(),true,origin);
 let(selection,confirmed)=envelope.confirmed_purge_plan(&cmd)?;drop(envelope);
 let receipts=purge_recycled_groups_from_observed(&mut journal,observed,&qualification,&selection,&confirmed,true,||Ok(5004),3600)?;
 let terminal=RecycleMutationReceipt::from_settled(&cmd,scope,owner,confirmed.groups,confirmed.members,receipts)?;
 assert_eq!(terminal.groups,1);assert_eq!(terminal.members,plan.members.len());assert!(!terminal.proof_digest.is_empty());
 assert!(adapter.census(&journal)?.records().is_empty());
 assert_eq!(fs::read(root.join("original.bin"))?,b"foreign new content");
 assert!(absent(&root.join(".cloudsync-history"))?);
 Ok(())
}
#[test]
fn actual_owned_selected_recycle_permanent_purge_requires_confirmation()->Result<()>{run_actual_owned_recycle_purge(false)}
#[test]
fn actual_owned_recycle_empty_requires_exact_complete_origin()->Result<()>{run_actual_owned_recycle_purge(true)}
